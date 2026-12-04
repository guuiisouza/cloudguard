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

export const api = {
  health: () => request("/api/health"),
  checks: () => request("/api/checks"),
  scan: () => request("/api/scan", { method: "POST" }),
};
