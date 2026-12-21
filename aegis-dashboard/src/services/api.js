export const API_BASE = import.meta.env.VITE_API_BASE || "http://localhost:8000";

/** Error thrown when the backend rejects the token (expired / invalid). */
export class UnauthorizedError extends Error {
  constructor(message = "Session expired — please sign in again") {
    super(message);
    this.name = "UnauthorizedError";
  }
}

async function errorMessage(res, fallback) {
  const err = await res.json().catch(() => ({}));
  if (Array.isArray(err.detail)) return err.detail.map((d) => d.msg).join(", ");
  if (typeof err.detail === "string") return err.detail;
  if (typeof err.error === "string") return err.error; // slowapi rate-limit responses
  return fallback;
}

async function request(path, { token, fallbackError, ...options } = {}) {
  const headers = { ...(options.headers || {}) };
  if (token) headers.Authorization = `Bearer ${token}`;

  let res;
  try {
    res = await fetch(`${API_BASE}${path}`, { ...options, headers });
  } catch {
    throw new Error("Could not reach the backend");
  }

  if (res.status === 401 && token) throw new UnauthorizedError();
  if (!res.ok) throw new Error(await errorMessage(res, fallbackError || "Request failed"));
  if (res.status === 204) return null;
  return res.json();
}

export function loginRequest(email, password) {
  const body = new URLSearchParams();
  body.append("username", email);
  body.append("password", password);
  return request("/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
    fallbackError: "Login failed",
  });
}

export function registerUser(payload) {
  return request("/api/auth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    fallbackError: "Registration failed",
  });
}

export function fetchIncidentsSummary(token) {
  return request("/api/incidents/summary", { token, fallbackError: "Failed to fetch incidents summary" });
}

export function fetchIncidents(token) {
  return request("/api/incidents/", { token, fallbackError: "Failed to fetch incidents" });
}

export function createIncident(token, payload) {
  return request("/api/incidents/", {
    method: "POST",
    token,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    fallbackError: "Failed to create incident",
  });
}
