export const API_BASE = import.meta.env.VITE_API_BASE || "http://localhost:8000";

/**
 * Session model: the backend keeps the signed session in an httpOnly cookie that page
 * scripts cannot read. Every request sends it (credentials: "include"). State-changing
 * requests also send the session's CSRF token, which lives only in this module's memory.
 */
let csrfToken = null;

export function setCsrfToken(token) {
  csrfToken = token || null;
}

/** Error thrown when the backend rejects the session (expired / invalid / signed out). */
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

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

async function request(path, { fallbackError, sessionErrors = true, ...options } = {}) {
  const method = (options.method || "GET").toUpperCase();
  const headers = { ...(options.headers || {}) };
  if (!SAFE_METHODS.has(method) && csrfToken) headers["X-CSRF-Token"] = csrfToken;

  let res;
  try {
    res = await fetch(`${API_BASE}${path}`, { ...options, method, headers, credentials: "include" });
  } catch {
    throw new Error("Could not reach the backend");
  }

  // 401 = no valid session. (Login's own 401 means wrong password, so it opts out.)
  if (res.status === 401 && sessionErrors) throw new UnauthorizedError();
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
    sessionErrors: false,
    fallbackError: "Login failed",
  });
}

export function logoutRequest() {
  return request("/api/auth/logout", { method: "POST", sessionErrors: false });
}

export function registerUser(payload) {
  return request("/api/auth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    fallbackError: "Registration failed",
  });
}

/** Authenticated GET. */
export function apiGet(path) {
  return request(path, { fallbackError: "Failed to load data" });
}

/** Authenticated POST / PATCH / DELETE with an optional JSON body. */
export function apiSend(method, path, body) {
  return request(path, {
    method,
    headers: body === undefined ? {} : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    fallbackError: "Request failed",
  });
}
