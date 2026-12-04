// In-memory application state.
//
// The API is stateless and this page persists nothing either: the last
// ScanResult lives only in memory (no localStorage) and is gone on reload.

export const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
export const STATUSES = ["FAIL", "ERROR", "PASS", "NOT_APPLICABLE"];

export const STATUS_LABELS = {
  FAIL: "Fail",
  ERROR: "Error",
  PASS: "Pass",
  NOT_APPLICABLE: "Not applicable",
};

const SEVERITY_RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, i]));
const STATUS_RANK = Object.fromEntries(STATUSES.map((s, i) => [s, i]));

const EMPTY_FILTERS = Object.freeze({ severity: "", service: "", status: "" });

const state = {
  result: null,
  filters: { ...EMPTY_FILTERS },
  expanded: new Set(),
};

const listeners = new Set();

function notify() {
  for (const listener of listeners) listener();
}

/** Register a callback run after every state change. Returns an unsubscribe function. */
export function subscribe(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function setResult(result) {
  state.result = result;
  state.filters = { ...EMPTY_FILTERS };
  state.expanded.clear();
  notify();
}

export function getResult() {
  return state.result;
}

export function getFilters() {
  return { ...state.filters };
}

export function setFilter(name, value) {
  if (!(name in EMPTY_FILTERS)) throw new Error(`unknown filter ${name}`);
  state.filters[name] = value;
  notify();
}

export function clearFilters() {
  state.filters = { ...EMPTY_FILTERS };
  notify();
}

export function isExpanded(findingId) {
  return state.expanded.has(findingId);
}

export function toggleExpanded(findingId, force) {
  const open = force ?? !state.expanded.has(findingId);
  if (open) state.expanded.add(findingId);
  else state.expanded.delete(findingId);
  notify();
}

function compareFindings(a, b) {
  return (
    SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
    STATUS_RANK[a.status] - STATUS_RANK[b.status] ||
    a.check_id.localeCompare(b.check_id) ||
    a.resource_id.localeCompare(b.resource_id)
  );
}

/** All findings of the last scan, most severe first. */
export function sortedFindings() {
  if (!state.result) return [];
  return [...state.result.findings].sort(compareFindings);
}

/** Findings matching every active filter (filters combine with AND). */
export function filteredFindings() {
  const { severity, service, status } = state.filters;
  return sortedFindings().filter(
    (f) =>
      (!severity || f.severity === severity) &&
      (!service || f.service === service) &&
      (!status || f.status === status)
  );
}

/** Counts of FAIL findings per severity, in severity order. */
export function failedBySeverity(findings) {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  for (const f of findings) if (f.status === "FAIL") counts[f.severity] += 1;
  return counts;
}

/** Per service: failed counts by severity, passed and other counts. */
export function serviceBreakdown(findings) {
  const services = new Map();
  for (const f of findings) {
    if (!services.has(f.service)) {
      services.set(f.service, { service: f.service, failed: failedBySeverity([]), passed: 0, other: 0 });
    }
    const entry = services.get(f.service);
    if (f.status === "FAIL") entry.failed[f.severity] += 1;
    else if (f.status === "PASS") entry.passed += 1;
    else entry.other += 1;
  }
  return [...services.values()].sort((a, b) => a.service.localeCompare(b.service));
}

/** Distinct values of a field in the last scan, for filter options. */
export function distinct(field) {
  if (!state.result) return [];
  return [...new Set(state.result.findings.map((f) => f[field]))].sort();
}
