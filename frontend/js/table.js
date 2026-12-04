// Findings table, filters and the expandable finding detail.

import { byId, clear, externalLink, h } from "./dom.js";
import {
  SEVERITIES,
  STATUSES,
  STATUS_LABELS,
  distinct,
  filteredFindings,
  getFilters,
  getResult,
  isExpanded,
} from "./state.js";

const COLUMN_COUNT = 7;

export function severityBadge(severity) {
  return h("span", { class: `badge sev-${severity}` }, severity);
}

export function statusBadge(status) {
  return h("span", { class: `status status-${status}` }, STATUS_LABELS[status] ?? status);
}

/** Fill the filter <select>s with the values present in the last scan. */
export function renderFilterOptions() {
  const filters = getFilters();
  const present = {
    severity: new Set(distinct("severity")),
    service: distinct("service"),
    status: new Set(distinct("status")),
  };
  fillSelect(byId("filter-severity"), "All severities",
    SEVERITIES.filter((v) => present.severity.has(v)).map((v) => [v, v]), filters.severity);
  fillSelect(byId("filter-service"), "All services",
    present.service.map((v) => [v, v]), filters.service);
  fillSelect(byId("filter-status"), "All statuses",
    STATUSES.filter((v) => present.status.has(v)).map((v) => [v, STATUS_LABELS[v]]),
    filters.status);
}

function fillSelect(select, allLabel, options, selected) {
  clear(select).append(h("option", { value: "" }, allLabel));
  for (const [value, label] of options) {
    select.append(h("option", { value, selected: value === selected }, label));
  }
  select.value = selected;
}

/** Render the table body and the result counter. */
export function renderFindingsTable({ onToggle, onCopy }) {
  const result = getResult();
  const rows = filteredFindings();
  const total = result ? result.findings.length : 0;
  byId("result-count").textContent =
    rows.length === total
      ? `Showing all ${total} findings`
      : `Showing ${rows.length} of ${total} findings`;

  const body = clear(byId("findings-body"));
  if (rows.length === 0) {
    body.append(
      h("tr", {},
        h("td", { colspan: COLUMN_COUNT, class: "muted" },
          "No finding matches the selected filters. Use “Clear filters” to see all findings."))
    );
    return;
  }

  for (const finding of rows) {
    const open = isExpanded(finding.finding_id);
    const detailId = `detail-${finding.finding_id}`;
    const toggle = h("button", {
      class: "btn btn-icon",
      type: "button",
      "aria-expanded": String(open),
      "aria-controls": detailId,
      "aria-label": `${open ? "Hide" : "Show"} details for ${finding.resource_id}`,
      "data-toggle": finding.finding_id,
      onclick: (event) => {
        event.stopPropagation();
        onToggle(finding.finding_id);
      },
    }, open ? "−" : "+");

    const row = h("tr", {
      class: `finding-row${open ? " row-expanded" : ""}`,
      onclick: () => onToggle(finding.finding_id),
    },
      h("td", { class: "col-toggle", "data-label": "Details" }, toggle),
      h("td", { "data-label": "Severity" }, severityBadge(finding.severity)),
      h("td", { "data-label": "Status" }, statusBadge(finding.status)),
      h("td", { "data-label": "Check" },
        h("span", { class: "check-cell" },
          h("span", { class: "mono" }, finding.check_id),
          h("span", { class: "meta" }, finding.title))),
      h("td", { "data-label": "Service", class: "mono" }, finding.service),
      h("td", { "data-label": "Resource", class: "mono" }, finding.resource_id),
      h("td", { "data-label": "Region", class: "mono" }, finding.region ?? "global"));
    body.append(row);

    if (open) {
      body.append(
        h("tr", { class: "detail-row", id: detailId },
          h("td", { colspan: COLUMN_COUNT }, renderDetail(finding, onCopy)))
      );
    }
  }
}

function section(title, ...content) {
  return h("section", { class: "detail-section" }, h("h3", {}, title), ...content);
}

function renderDetail(finding, onCopy) {
  const remediation = finding.remediation;
  const commandId = `cmd-${finding.finding_id}`;
  const copyStatusId = `copy-status-${finding.finding_id}`;

  const parts = [
    h("div", { class: "detail-section detail-full" },
      h("p", {}, finding.description),
      h("dl", { class: "kv" },
        h("dt", {}, "Finding ID"), h("dd", {}, finding.finding_id),
        h("dt", {}, "Resource type"), h("dd", {}, finding.resource_type),
        finding.resource_arn && [h("dt", {}, "ARN"), h("dd", {}, finding.resource_arn)],
        h("dt", {}, "Account"), h("dd", {}, finding.account_id ?? "-"),
        h("dt", {}, "Region"), h("dd", {}, finding.region ?? "global"),
        h("dt", {}, "Detected"), h("dd", {}, finding.detected_at))),
  ];

  if (finding.false_positive_note) {
    parts.push(
      h("aside", { class: "fp-note detail-full", "aria-label": "False-positive note" },
        h("h3", {}, "Before acting: when this check can be wrong"),
        h("p", {}, finding.false_positive_note))
    );
  }

  const remediationContent = [h("p", {}, remediation.summary)];
  if (remediation.steps && remediation.steps.length) {
    remediationContent.push(h("ol", { class: "steps" }, remediation.steps.map((step) => h("li", {}, step))));
  }
  if (remediation.cli_command) {
    remediationContent.push(
      h("div", { class: "command-row" },
        h("pre", { class: "code-block", id: commandId, tabindex: "0", "aria-label": "AWS CLI command" },
          remediation.cli_command),
        h("button", {
          class: "btn btn-small",
          type: "button",
          "aria-describedby": copyStatusId,
          onclick: () => onCopy(remediation.cli_command, commandId, copyStatusId),
        }, "Copy")),
      h("span", { class: "copy-status", id: copyStatusId, role: "status", "aria-live": "polite" }),
      h("p", { class: "meta" },
        "Review before running: this command changes your AWS configuration.")
    );
  }
  if (remediation.console_path) {
    remediationContent.push(
      h("p", { class: "meta" }, "Console: ", h("span", { class: "mono" }, remediation.console_path))
    );
  }
  parts.push(section("Remediation", ...remediationContent));

  parts.push(
    section("Evidence (raw collected data)",
      h("pre", { class: "code-block", tabindex: "0", "aria-label": "Evidence JSON" },
        JSON.stringify(finding.evidence, null, 2)))
  );

  if (finding.references && finding.references.length) {
    parts.push(
      section("References",
        h("ul", { class: "refs" },
          finding.references.map((ref) =>
            h("li", {}, externalLink(ref.url, ref.title)))))
    );
  }

  return h("div", { class: "detail" }, ...parts);
}
