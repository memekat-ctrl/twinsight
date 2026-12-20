/** The one place the browser talks to the backend.
 * - every call goes to /api/... (the dev server forwards it), with the session cookie;
 * - every change (POST, PUT, PATCH, DELETE) carries the CSRF token from its cookie;
 * - errors become ApiError with the backend's own message, never a raw crash. */

export const CSRF_COOKIE = "twinsight_csrf";
export const CSRF_HEADER = "X-CSRF-Token";

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
    this.name = "ApiError";
  }
}

let onUnauthorized: (() => void) | null = null;
/** Called when the session has expired, so the app can return to the login page. */
export function setUnauthorizedHandler(handler: (() => void) | null) {
  onUnauthorized = handler;
}

export function readCookie(name: string): string | null {
  const match = document.cookie.split("; ").find((part) => part.startsWith(`${name}=`));
  return match ? decodeURIComponent(match.slice(name.length + 1)) : null;
}

function detailMessage(body: unknown, status: number): string {
  if (body && typeof body === "object" && "detail" in body) {
    const detail = (body as { detail: unknown }).detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail) && detail[0]?.msg) return String(detail[0].msg);
  }
  if (status >= 500) return "The server could not complete the request. Try again, and check that the backend is running.";
  return `Request failed (${status}).`;
}

export async function api<T>(path: string, options: RequestInit & { json?: unknown } = {}): Promise<T> {
  const method = (options.method ?? "GET").toUpperCase();
  const headers = new Headers(options.headers);
  if (method !== "GET" && method !== "HEAD") {
    const token = readCookie(CSRF_COOKIE);
    if (token) headers.set(CSRF_HEADER, token);
  }
  let body = options.body;
  if (options.json !== undefined) {
    headers.set("Content-Type", "application/json");
    body = JSON.stringify(options.json);
  }
  let response: Response;
  try {
    response = await fetch(`/api${path}`, { ...options, method, headers, body, credentials: "same-origin" });
  } catch {
    throw new ApiError(0, "Cannot reach the TwinSight backend. Check that it is running.");
  }
  if (response.status === 204) return undefined as T;
  const contentType = response.headers.get("Content-Type") ?? "";
  const data = contentType.includes("application/json") ? await response.json().catch(() => null) : await response.text();
  if (!response.ok) {
    if (response.status === 401 && path !== "/auth/login" && path !== "/auth/me") onUnauthorized?.();
    throw new ApiError(response.status, detailMessage(data, response.status));
  }
  return data as T;
}
