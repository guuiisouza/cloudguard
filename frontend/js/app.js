// Application entry point: routing, scan flow and view rendering.

import { api } from "./api.js";
import { renderServiceBars, renderSeverityDonut } from "./charts.js";
import { byId, clear, externalLink, formatCount, h } from "./dom.js";
import {
  clearFilters,
  failedBySeverity,
  getResult,
  serviceBreakdown,
  setFilter,
  setResult,
  sortedFindings,
  subscribe,
  toggleExpanded,
} from "./state.js";
import { initReports, renderReports } from "./reports.js";
import { renderFilterOptions, renderFindingsTable, severityBadge, statusBadge } from "./table.js";

const ROUTES = {
  dashboard: "Dashboard",
  findings: "Findings",
  checks: "Checks",
  reports: "Reports",
  about: "About",
};

let scanning = false;
let firstRoute = true;

// --- Routing (hash based: #/findings, #/findings/<finding_id>) -----------------

function parseHash() {
  const [, route = "dashboard", param = null] = location.hash.split("/");
  return { route: route in ROUTES ? route : "dashboard", param };
}

function showRoute() {
  const { route, param } = parseHash();
  for (const view of document.querySelectorAll("[data-view]")) {
    view.hidden = view.dataset.view !== route;
  }
  for (const link of document.querySelectorAll("[data-route]")) {
    if (link.dataset.route === route) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  byId("view-title").textContent = ROUTES[route];
  document.title = `${ROUTES[route]} - CloudGuard`;

  if (route === "findings" && param && getResult()) {
    toggleExpanded(param, true);
    const toggle = document.querySelector(`[data-toggle="${CSS.escape(param)}"]`);
    if (toggle) {
      toggle.scrollIntoView({ block: "center" });
      toggle.focus();
      return;
    }
  }
  // Move focus to the new heading so keyboard and screen reader users land on the view.
  if (!firstRoute) byId("view-title").focus();
  firstRoute = false;
}

// --- Alerts --------------------------------------------------------------------

function showError(title, message) {
  byId("alert-title").textContent = title;
  byId("alert-message").textContent = message;
  byId("alert").hidden = false;
}

function hideError() {
  byId("alert").hidden = true;
}

function announce(message) {
  byId("announcer").textContent = message;
}

// --- Scan ----------------------------------------------------------------------

function setScanning(active) {
  scanning = active;
  for (const button of document.querySelectorAll("#run-scan, [data-action='scan']")) {
    button.setAttribute("aria-busy", String(active));
    button.setAttribute("aria-disabled", String(active));
    button.textContent = active ? "Scanning…" : "Run scan";
  }
}

async function runScan() {
  if (scanning) return;
  hideError();
  setScanning(true);
  announce("Scan started.");
  try {
    const result = await api.scan();
    setResult(result);
    const failed = result.summary.by_status.FAIL ?? 0;
    announce(`Scan complete: ${result.summary.total_findings} findings, ${failed} failed.`);
  } catch (error) {
    showError(error.status === 501 ? "Scan mode not available" : "Scan failed", error.message);
    announce(`Scan failed. ${error.message}`);
  } finally {
    setScanning(false);
  }
}

// --- Dashboard -------------------------------------------------------------------

function toggleFilled(viewId, hasData) {
  const view = byId(viewId);
  view.querySelector("[data-empty]").hidden = hasData;
  view.querySelector("[data-filled]").hidden = !hasData;
}

function renderScanMeta(result) {
  const meta = byId("scan-meta");
  if (!result) {
    meta.textContent = "No scan yet";
    return;
  }
  const time = new Date(result.finished_at).toISOString().replace("T", " ").slice(0, 19);
  meta.textContent =
    `Last scan ${time} UTC · ${result.duration_seconds}s · ` +
    `account ${result.account_id ?? "-"} · ${result.regions.join(", ")}`;
}

function renderDashboard(result) {
  const summary = result.summary;
  const byStatus = summary.by_status;
  const failedCounts = failedBySeverity(result.findings);

  // Score: null means nothing was evaluated, which is not the same as 0 or 100.
  byId("kpi-score").textContent = summary.score === null ? "n/a" : summary.score.toFixed(1);
  byId("kpi-total").textContent = formatCount(summary.total_findings);
  byId("kpi-total-help").textContent =
    `${formatCount(byStatus.NOT_APPLICABLE ?? 0)} not applicable · ` +
    `${formatCount(byStatus.ERROR ?? 0)} errors`;
  byId("kpi-fail").textContent = formatCount(byStatus.FAIL ?? 0);
  byId("kpi-fail-help").textContent =
    `${failedCounts.CRITICAL} critical · ${failedCounts.HIGH} high · ` +
    `${failedCounts.MEDIUM} medium · ${failedCounts.LOW} low`;
  byId("kpi-pass").textContent = formatCount(byStatus.PASS ?? 0);

  renderSeverityDonut(byId("severity-donut"), byId("severity-legend"), failedCounts);
  renderServiceBars(byId("service-bars"), serviceBreakdown(result.findings));

  const errorsBox = byId("scan-errors");
  errorsBox.hidden = result.errors.length === 0;
  clear(byId("scan-errors-list")).append(...result.errors.map((e) => h("li", {}, e)));

  const top = sortedFindings().filter((f) => f.status === "FAIL").slice(0, 5);
  const list = clear(byId("top-findings"));
  if (top.length === 0) {
    list.append(h("li", { class: "muted" }, "No failed findings in this scan."));
  }
  for (const finding of top) {
    list.append(
      h("li", {},
        severityBadge(finding.severity),
        h("span", { class: "truncate" },
          h("a", { href: `#/findings/${finding.finding_id}` }, finding.resource_id),
          h("span", { class: "meta" }, ` · ${finding.title}`)),
        h("span", { class: "mono meta" }, finding.check_id))
    );
  }
}

// --- Findings ----------------------------------------------------------------------

async function copyCommand(text, preId, statusId) {
  const status = byId(statusId);
  try {
    await navigator.clipboard.writeText(text);
    status.textContent = "Copied to clipboard.";
  } catch {
    // Clipboard API unavailable (e.g. insecure context): select the text instead.
    const range = document.createRange();
    range.selectNodeContents(byId(preId));
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    status.textContent = "Copy is not available here: the command is selected, press Ctrl+C.";
  }
}

function renderFindings() {
  renderFilterOptions();
  renderFindingsTable({
    onToggle: (id) => {
      toggleExpanded(id);
      // Keep keyboard focus on the toggle that was activated after re-render.
      const toggle = document.querySelector(`[data-toggle="${CSS.escape(id)}"]`);
      if (toggle) toggle.focus();
    },
    onCopy: copyCommand,
  });
}

// --- Checks catalog ---------------------------------------------------------------------

function renderChecks(checks) {
  const container = clear(byId("checks-list"));
  for (const check of checks) {
    container.append(
      h("article", { class: "panel check-card", "aria-labelledby": `check-${check.id}` },
        h("div", { class: "check-card-head" },
          h("span", { class: "mono" }, check.id),
          h("h2", { id: `check-${check.id}` }, check.title),
          h("span", { class: "meta" }, "default"),
          severityBadge(check.default_severity),
          h("span", { class: "tag" }, check.service)),
        h("p", {}, check.description),
        h("aside", { class: "fp-note", "aria-label": `False-positive note for ${check.id}` },
          h("h3", {}, "Known false positives and limitations"),
          h("p", {}, check.false_positive_note)),
        h("div", { class: "grid-two" },
          h("section", { class: "detail-section" },
            h("h3", { class: "meta" }, "References"),
            h("ul", { class: "refs" },
              check.references.map((ref) =>
                h("li", {}, externalLink(ref.url, ref.title))))),
          h("section", { class: "detail-section" },
            h("h3", { class: "meta" }, "Tags"),
            h("div", { class: "tags" }, check.tags.map((tag) => h("span", { class: "tag" }, tag))))))
    );
  }
}

async function loadChecks() {
  try {
    renderChecks(await api.checks());
  } catch (error) {
    clear(byId("checks-list")).append(
      h("div", { class: "alert", role: "alert" },
        h("div", { class: "alert-body" },
          h("strong", {}, "Could not load the check catalog"),
          h("p", {}, error.message)))
    );
  }
}

// --- Health ----------------------------------------------------------------------------

async function loadHealth() {
  try {
    const health = await api.health();
    byId("health-mode").textContent = health.scan_mode;
    byId("health-version").textContent = health.version;
    byId("health-status").textContent = "online";
    if (health.scan_mode !== "demo") {
      byId("banner-label").textContent = `MODE: ${health.scan_mode.toUpperCase()} (NOT AVAILABLE)`;
      byId("banner-text").textContent =
        `Scan mode "${health.scan_mode}" is configured but not implemented yet; scans will ` +
        "fail. No AWS account is connected.";
    }
  } catch {
    byId("health-status").textContent = "unreachable";
  }
}

// --- Wiring -------------------------------------------------------------------------------

function render() {
  const result = getResult();
  const hasData = Boolean(result);
  renderScanMeta(result);
  toggleFilled("view-dashboard", hasData);
  toggleFilled("view-findings", hasData);
  toggleFilled("view-reports", hasData);
  if (hasData) {
    renderDashboard(result);
    renderFindings();
    renderReports();
  }
}

function init() {
  for (const button of document.querySelectorAll("#run-scan, [data-action='scan']")) {
    button.addEventListener("click", runScan);
  }
  byId("alert-close").addEventListener("click", hideError);

  for (const name of ["severity", "service", "status"]) {
    byId(`filter-${name}`).addEventListener("change", (event) => setFilter(name, event.target.value));
  }
  byId("filters").addEventListener("reset", (event) => {
    event.preventDefault();
    clearFilters();
    byId("filter-severity").focus();
  });
  byId("filters").addEventListener("submit", (event) => event.preventDefault());
  initReports({ onError: showError });

  subscribe(render);
  window.addEventListener("hashchange", showRoute);

  render();
  showRoute();
  loadHealth();
  loadChecks();
}

init();
