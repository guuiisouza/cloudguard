#!/usr/bin/env bash
#
# Smoke test of the running CloudGuard container.
#
# Run from the repository root, after starting the container with the README
# command:
#
#   docker compose -f docker/docker-compose.yml up --build -d
#   bash docker/smoke-test.sh
#
# Unit tests exercise the application in-process; this script checks the
# artifact that is actually shipped: the image, started with the hardening of
# docker-compose.yml, answering real HTTP requests. It also verifies, from the
# kernel's point of view, that the hardening options are really in effect.
#
# It only reads: it never changes the container. Exits non-zero on the first
# failed check.

set -euo pipefail

COMPOSE_FILE="docker/docker-compose.yml"
SERVICE="cloudguard"
BASE_URL="http://127.0.0.1:${CLOUDGUARD_HOST_PORT:-8000}"
HEALTH_TIMEOUT_SECONDS="${HEALTH_TIMEOUT_SECONDS:-120}"
EXPECTED_UID=10001

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

CID="$(docker compose -f "$COMPOSE_FILE" ps -q "$SERVICE")"
[ -n "$CID" ] || fail "container '$SERVICE' is not running (start it with docker compose up)"

inspect() { docker inspect --format "$1" "$CID"; }

# --- 1. The container becomes healthy through the image HEALTHCHECK --------------
echo "Waiting up to ${HEALTH_TIMEOUT_SECONDS}s for the HEALTHCHECK..."
deadline=$((SECONDS + HEALTH_TIMEOUT_SECONDS))
while :; do
    state="$(inspect '{{.State.Status}}')"
    health="$(inspect '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}')"
    [ "$state" = "running" ] || fail "container is '$state', not running"
    case "$health" in
        healthy) break ;;
        none) fail "the image defines no HEALTHCHECK" ;;
        unhealthy) fail "container reported unhealthy: $(inspect '{{json .State.Health.Log}}')" ;;
    esac
    [ "$SECONDS" -lt "$deadline" ] || fail "not healthy after ${HEALTH_TIMEOUT_SECONDS}s (status: $health)"
    sleep 3
done
pass "container is healthy (HEALTHCHECK on /api/health)"

# --- 2. The hardening options are applied to the container ---------------------
[ "$(inspect '{{.HostConfig.ReadonlyRootfs}}')" = "true" ] \
    || fail "root filesystem is not read-only"
pass "HostConfig.ReadonlyRootfs = true"

cap_drop="$(inspect '{{json .HostConfig.CapDrop}}')"
grep -q '"ALL"' <<< "$cap_drop" || fail "capabilities not dropped: CapDrop=$cap_drop"
pass "HostConfig.CapDrop = $cap_drop"

security_opt="$(inspect '{{json .HostConfig.SecurityOpt}}')"
grep -q 'no-new-privileges' <<< "$security_opt" \
    || fail "no-new-privileges not set: SecurityOpt=$security_opt"
pass "HostConfig.SecurityOpt = $security_opt"

# --- 3. ...and the kernel enforces them on the server process (PID 1) ----------
# /proc/1/status describes the uvicorn process itself, not a `docker exec`
# shell, so this is the identity and privileges the server actually runs with.
docker exec "$CID" cat /proc/1/status > "$WORK_DIR/status"
docker exec "$CID" cat /proc/mounts > "$WORK_DIR/mounts"

field() { awk -v k="$1:" '$1 == k { $1 = ""; sub(/^ /, ""); print }' "$WORK_DIR/status"; }

# Uid: real, effective, saved, filesystem. None of them may be root.
uids="$(field Uid)"
for uid in $uids; do
    [ "$uid" != "0" ] || fail "server process runs with uid 0 (Uid: $uids)"
done
read -r _ euid _ <<< "$uids"
[ "$euid" = "$EXPECTED_UID" ] || fail "effective uid is $euid, expected $EXPECTED_UID"
pass "server process (PID 1) effective uid = $euid, not root (Uid: $uids)"

exec_uid="$(docker exec "$CID" id -u)"
[ "$exec_uid" = "$EXPECTED_UID" ] || fail "default user of the image is uid $exec_uid"
pass "image default user: $(docker exec "$CID" id)"

[ "$(field NoNewPrivs)" = "1" ] || fail "NoNewPrivs is not set on the server process"
pass "NoNewPrivs = 1 (setuid binaries cannot grant privileges)"

# CapBnd is the bounding set: the most the process could ever obtain. Zero
# means cap_drop ALL is in effect, not merely that a non-root user has none.
for cap in CapEff CapPrm CapBnd; do
    value="$(field "$cap")"
    [ "$((16#$value))" -eq 0 ] || fail "$cap = $value, expected no capability"
done
pass "CapEff, CapPrm and CapBnd are all 0 (every capability dropped)"

root_opts="$(awk '$2 == "/" { print $4 }' "$WORK_DIR/mounts" | tail -n 1)"
tr ',' '\n' <<< "$root_opts" | grep -qx ro || fail "/ is mounted '$root_opts', not ro"
pass "/ mounted read-only (${root_opts%%,*})"

tmp_opts="$(awk '$2 == "/tmp" { print $4 }' "$WORK_DIR/mounts" | tail -n 1)"
tr ',' '\n' <<< "$tmp_opts" | grep -qx noexec || fail "/tmp is mounted '$tmp_opts', not noexec"
pass "/tmp is a noexec tmpfs ($tmp_opts)"

# --- 4. Real HTTP requests ------------------------------------------------------
# request METHOD PATH NAME: stores the body in $WORK_DIR/NAME.body and the
# response headers in $WORK_DIR/NAME.headers; prints the status code.
request() {
    curl --silent --show-error --max-time 10 -X "$1" \
         -D "$WORK_DIR/$3.headers" -o "$WORK_DIR/$3.body" \
         -w '%{http_code}' "$BASE_URL$2"
}

expect_status() {  # METHOD PATH NAME EXPECTED
    local status
    status="$(request "$1" "$2" "$3")"
    [ "$status" = "$4" ] || fail "$1 $2 returned $status, expected $4: $(head -c 300 "$WORK_DIR/$3.body")"
    pass "$1 $2 -> $status"
}

expect_status GET /api/health health 200
python3 - "$WORK_DIR/health.body" <<'PY'
import json, sys
body = json.load(open(sys.argv[1], encoding="utf-8"))
assert body.get("status") == "ok", body
assert body.get("scan_mode") == "demo", body
PY
pass "health reports status=ok, scan_mode=demo"

expect_status POST /api/scan scan 200
python3 - "$WORK_DIR/scan.body" <<'PY'
import json, sys
scan = json.load(open(sys.argv[1], encoding="utf-8"))
findings = scan["findings"]
assert scan["mode"] == "demo", scan["mode"]
assert findings, "scan returned no findings"
assert scan["summary"]["total_findings"] == len(findings), scan["summary"]
assert scan["errors"] == [], scan["errors"]
checks = sorted({f["check_id"] for f in findings})
print(f"PASS: scan returned {len(findings)} findings from {len(checks)} checks: "
      + ", ".join(checks) + f"; score {scan['summary']['score']}")
PY

expect_status GET / dashboard 200
grep -q '<title>CloudGuard' "$WORK_DIR/dashboard.body" || fail "/ did not return the dashboard page"
grep -qi '^content-security-policy:' "$WORK_DIR/dashboard.headers" \
    || fail "dashboard served without Content-Security-Policy"
pass "dashboard page loads (title and CSP present)"

expect_status GET /js/app.js app_js 200
pass "dashboard script is served"

# Production mode in the container: the interactive docs are disabled.
expect_status GET /docs docs 404

# --- 5. No response announces the server software ------------------------------
for name in health scan dashboard app_js docs; do
    if grep -qi '^server:' "$WORK_DIR/$name.headers"; then
        fail "'server' header present in the $name response: $(grep -i '^server:' "$WORK_DIR/$name.headers")"
    fi
done
pass "no 'server' header in any response"

echo "Smoke test passed."
