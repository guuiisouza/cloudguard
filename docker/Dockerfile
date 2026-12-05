# syntax=docker/dockerfile:1
#
# CloudGuard container image (demo mode, simulated data only).
#
# Build from the repository root (the build context must contain backend/ and
# frontend/):
#
#   docker build -f docker/Dockerfile -t cloudguard:0.1.0 .
#
# or simply `docker compose -f docker/docker-compose.yml up --build`.
#
# Two stages: "build" installs the Python dependencies into a virtualenv;
# "runtime" starts again from a clean base and receives only that virtualenv
# plus the application code. Whatever the build stage needed (pip caches,
# requirements file, build metadata) never reaches the final image.

# --- Base image ---------------------------------------------------------------
# Official Python image, explicit version (never "latest"): the same Dockerfile
# always starts from the same Python and Debian release, and an upgrade is a
# reviewed change in this file instead of a surprise on the next build.
#
# A tag is still mutable: the publisher can re-point "3.14.10-slim-trixie" to a
# new build (for example after Debian security updates). Pinning by digest,
#   FROM python:3.14.10-slim-trixie@sha256:<digest>
# refers to the exact image content: a tampered or compromised registry tag
# cannot change what is built, and builds are reproducible byte for byte. The
# cost is that security patches only arrive when the digest is bumped on
# purpose (normally by an automated dependency-update tool). Not done yet:
# Dependabot (.github/dependabot.yml) now proposes new tags of this image, and
# the runtime stage applies Debian security updates at build time (see below),
# so a digest pin is the next step, not a prerequisite.

# =============================================================================
# Stage 1: build (dependencies only)
# =============================================================================
FROM python:3.14.10-slim-trixie AS build

# PYTHONDONTWRITEBYTECODE: do not write .pyc files into the image.
# PYTHONUNBUFFERED: send stdout/stderr straight to the container log.
# PIP_NO_CACHE_DIR / --no-cache-dir: no download cache left in the layer.
# PIP_DISABLE_PIP_VERSION_CHECK: no network call to check for pip updates.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# A virtualenv keeps every dependency under one directory, so the runtime
# stage can copy exactly that and nothing else.
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Only the runtime packages, at the exact tested versions of
# backend/requirements.lock (requirements.txt only states ranges, and a new
# upstream release could otherwise change the image between two builds of the
# same commit). requirements-dev.txt (pytest, ruff, bandit, pip-audit) is
# never installed in the image. --no-deps: nothing outside the lock is pulled,
# and `pip check` fails the build if the lock is missing a dependency.
# The application never installs packages at runtime, so pip is then removed
# from the virtualenv.
COPY backend/requirements.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --no-deps -r /tmp/requirements.lock \
    && pip check \
    && pip uninstall --yes pip

# =============================================================================
# Stage 2: runtime
# =============================================================================
FROM python:3.14.10-slim-trixie AS runtime

# Same interpreter settings as the build stage. Only non-secret configuration
# is set here: no credential, token or key is ever passed through ENV or ARG,
# because both are stored in the image metadata (`docker history`,
# `docker image inspect`) for anyone who can pull the image.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    CLOUDGUARD_SCAN_MODE=demo

# Debian security updates. The official image is rebuilt only from time to
# time, so a fixed version can be published by Debian days before a new
# python:<tag> includes it (the CI image scan, Trivy, fails on such fixable
# HIGH/CRITICAL vulnerabilities). Upgrading at build time applies every fix
# available today. Trade-off: two builds of the same commit can contain
# different Debian package versions; that is accepted, because the
# alternative is shipping known, already fixed vulnerabilities. Only packages
# already in the image are upgraded (no new package is installed) and the apt
# indexes are removed in the same layer.
RUN apt-get update     && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends     && rm -rf /var/lib/apt/lists/*

# Unprivileged user with fixed numeric ids, no home directory and no login
# shell. A fixed UID lets orchestrators (e.g. Kubernetes runAsNonRoot) verify
# the image does not run as root. The base image's pip is removed as well: no
# package manager for Python is left for an intruder to use.
RUN groupadd --system --gid 10001 cloudguard \
    && useradd --system --uid 10001 --gid cloudguard \
       --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin cloudguard \
    && python -m pip uninstall --yes pip

# Dependencies from the build stage, then only the application code and the
# static dashboard. No tests, no dev tools, no .git, no .env (see
# docker/Dockerfile.dockerignore). The files stay owned by root and are only
# readable by the cloudguard user, so the running process cannot modify its
# own code or dependencies.
COPY --from=build /opt/venv /opt/venv
COPY backend/app /opt/cloudguard/backend/app
COPY frontend /opt/cloudguard/frontend

WORKDIR /opt/cloudguard/backend

# Every instruction from here on, and the container process itself, runs as
# the unprivileged user. The numeric form avoids depending on /etc/passwd.
USER 10001:10001

# Documentation of the port the server listens on (publishing is done by
# `docker run -p` or docker-compose).
EXPOSE 8000

# Liveness probe through the real API. The slim image has no curl, so the
# standard library is used; any error or non-200 status marks it unhealthy.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3).status == 200 else 1)"]

# Exec form: uvicorn is PID 1 and receives SIGTERM directly for a clean stop.
# 0.0.0.0 is required inside the container to accept the published port;
# docker-compose restricts the host side to 127.0.0.1.
# --no-server-header: do not announce "server: uvicorn" in every response,
# which would tell an attacker which software (and which CVEs) to try.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
