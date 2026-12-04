// HTTP client for the CloudGuard API (same origin only).

export class ApiError extends Error {
  constructor(message, { status = 0, errorId = null } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.errorId = errorId;
  }
}

function describeFailure(status, body) {
  if (status === 501) {
    return (
      "The configured scan mode is not implemented yet. CloudGuard can only scan " +
      "the simulated demo data for now (CLOUDGUARD_SCAN_MODE=demo)."
    );
  }
  if (status >= 500) {
    const reference = body && body.error_id ? ` Reference: ${body.error_id}.` : "";
    return `The server could not complete the request (HTTP ${status}).${reference}`;
  }
  if (body && typeof body.detail === "string") {
    return `${body.detail} (HTTP ${status})`;
  }
  return `The request failed (HTTP ${status}).`;
}

async function request(path, options = {}) {
  let response;
  try {
    response = await fetch(path, {
      ...options,
      headers: { Accept: "application/json" },
      credentials: "same-origin",
    });
  } catch {
    throw new ApiError(
      "Could not reach the CloudGuard API. Check that the server is running."
    );
  }

  let body = null;
  try {
    body = await response.json();
  } catch {
    body = null;
  }

  if (!response.ok) {
    throw new ApiError(describeFailure(response.status, body), {
      status: response.status,
      errorId: body && body.error_id,
    });
  }
  return body;
}

/** Extract the file name from a Content-Disposition header, or use the fallback. */
function filenameFrom(header, fallback) {
  const match = /filename="([^"]+)"/.exec(header || "");
  // Keep only safe characters: the name ends up on the user's disk.
  return match ? match[1].replace(/[^A-Za-z0-9._-]/g, "_") : fallback;
}

/** POST a ScanResult to a report endpoint and return the file as a Blob. */
async function report(format, scanResult) {
  let response;
  try {
    response = await fetch(`/api/reports/${format}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(scanResult),
      credentials: "same-origin",
    });
  } catch {
    throw new ApiError("Could not reach the CloudGuard API. Check that the server is running.");
  }
  if (!response.ok) {
    let body = null;
    try {
      body = await response.json();
    } catch {
      body = null;
    }
    const message =
      response.status === 422
        ? "The server rejected the scan result as invalid (HTTP 422). Run a new scan and try again."
        : describeFailure(response.status, body);
    throw new ApiError(message, { status: response.status, errorId: body && body.error_id });
  }
  return {
    blob: await response.blob(),
    filename: filenameFrom(response.headers.get("Content-Disposition"), `cloudguard-findings.${format}`),
  };
}

export const api = {
  health: () => request("/api/health"),
  checks: () => request("/api/checks"),
  scan: () => request("/api/scan", { method: "POST" }),
  report,
};
