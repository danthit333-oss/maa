const API_ROOT = (import.meta.env.VITE_PART3_API_URL || "").replace(/\/$/, "");

export class ApiError extends Error {
  constructor(message, status = 0) {
    super(message);
    this.status = status;
  }
}

async function authHeaders(auth) {
  if (typeof auth === "string") return { "X-API-Key": auth };
  if (auth?.token) return { Authorization: `Bearer ${await auth.token()}` };
  return {};
}

async function request(path, auth) {
  const response = await fetch(`${API_ROOT}${path}`, {
    headers: { ...(await authHeaders(auth)), Accept: "application/json" },
  });
  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const body = await response.json();
      detail = body.detail || detail;
    } catch {
      detail = response.statusText || detail;
    }
    throw new ApiError(detail, response.status);
  }
  return response.json();
}

export function loadSummary(auth, hours = 24) {
  return request(`/api/v1/stats/summary?hours=${hours}`, auth);
}

export function loadEvents(auth, filters = {}) {
  const params = new URLSearchParams({ limit: "50", offset: "0" });
  Object.entries(filters).forEach(([key, value]) => {
    if (value) params.set(key, value);
  });
  return request(`/api/v1/events?${params}`, auth);
}

export async function downloadExport(auth, filters = {}) {
  const params = new URLSearchParams();
  Object.entries(filters).forEach(([key, value]) => {
    if (value) params.set(key, value);
  });
  const response = await fetch(`${API_ROOT}/api/v1/events/export.csv?${params}`, {
    headers: await authHeaders(auth),
  });
  if (!response.ok) throw new ApiError(`HTTP ${response.status}`, response.status);
  const url = URL.createObjectURL(await response.blob());
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "honeypot-events.csv";
  anchor.click();
  URL.revokeObjectURL(url);
}
