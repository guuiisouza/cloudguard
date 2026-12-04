// Reports view: export the current scan result (all or filtered) as CSV/JSON.
//
// The scan result is sent to the API in the request body; the server keeps
// no state and never re-runs the scan, so the file contains exactly what this
// page shows. The download uses a same-origin fetch (allowed by
// connect-src 'self') and a temporary object URL on an <a download>: no
// external library, no inline script and no change to the CSP.

import { api } from "./api.js";
import { byId, clear, formatCount, h } from "./dom.js";
import { filteredFindings, getFilters, getResult, sortedFindings, STATUS_LABELS } from "./state.js";

let exporting = false;

function activeFilters() {
  const filters = getFilters();
  const labels = [];
  if (filters.severity) labels.push(`severity ${filters.severity}`);
  if (filters.service) labels.push(`service ${filters.service}`);
  if (filters.status) labels.push(`status ${STATUS_LABELS[filters.status] ?? filters.status}`);
  return labels;
}

function selectedScope() {
  return byId("report-form").elements.scope.value === "filtered" ? "filtered" : "all";
}

/** The ScanResult to send: same scan, findings in table order, optionally filtered. */
function reportPayload(scope) {
  const result = getResult();
  const findings = scope === "filtered" ? filteredFindings() : sortedFindings();
  return { ...result, findings };
}

export function renderReports() {
  const result = getResult();
  if (!result) return;
  const total = result.findings.length;
  const filtered = filteredFindings().length;
  const filters = activeFilters();
  const time = new Date(result.finished_at).toISOString().replace("T", " ").slice(0, 19);

  // Each part is an unbreakable unit: an account id must never wrap mid-number.
  clear(byId("report-scan")).append(
    h("span", { class: "nowrap" }, `${time} UTC`), " · ",
    h("span", { class: "nowrap" }, result.mode), " · ",
    h("span", { class: "nowrap" }, `account ${result.account_id ?? "-"}`));
  byId("report-total").textContent = formatCount(total);
  byId("report-filtered").textContent = formatCount(filtered);
  byId("report-filters").textContent = filters.length ? filters.join(" · ") : "none";
  byId("report-scope-all").textContent = `All findings (${formatCount(total)})`;
  byId("report-scope-filtered").textContent = `Only filtered findings (${formatCount(filtered)})`;
  byId("report-scope-help").textContent = filters.length
    ? "The filtered export contains only the findings visible in the Findings table. " +
      "The JSON summary still describes the whole scan."
    : "No filter is active: both options export the same findings. " +
      "Set filters on the Findings page to export a subset.";

  const demo = result.mode === "demo";
  byId("report-data-label").textContent = demo ? "Simulated data" : `Scan mode: ${result.mode}`;
  byId("report-data-note").textContent = demo
    ? "This report reflects the simulated demo environment (fictional account " +
      `${result.account_id ?? "000000000000"}). It does not describe any real AWS account.`
    : "Review the scan mode before sharing this report.";
}

function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.hidden = true;
  document.body.append(link);
  link.click();
  link.remove();
  // Revoke later: revoking synchronously can cancel the download in some browsers.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function exportReport(format, button, onError) {
  if (exporting || !getResult()) return;
  exporting = true;
  const status = byId("report-status");
  const label = button.textContent;
  button.setAttribute("aria-busy", "true");
  button.textContent = "Preparing…";
  try {
    const payload = reportPayload(selectedScope());
    const { blob, filename } = await api.report(format, payload);
    triggerDownload(blob, filename);
    status.textContent =
      `Downloaded ${filename} (${formatCount(payload.findings.length)} findings).`;
  } catch (error) {
    status.textContent = "";
    onError("Export failed", error.message);
  } finally {
    button.removeAttribute("aria-busy");
    button.textContent = label;
    exporting = false;
  }
}

export function initReports({ onError }) {
  for (const button of document.querySelectorAll("#report-form [data-format]")) {
    button.addEventListener("click", () => exportReport(button.dataset.format, button, onError));
  }
  byId("report-form").addEventListener("submit", (event) => event.preventDefault());
}
