import { vi } from "vitest";

/** A tiny stand-in for the backend: routes "METHOD /path" to a status and JSON body. */
export type Route = { status?: number; body?: unknown };

export function fakeBackend(routes: Record<string, Route | ((init: RequestInit) => Route | Promise<Route>)>) {
  const calls: { method: string; path: string; init: RequestInit }[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init = {}) => {
    const path = String(input).replace(/^\/api/, "");
    const method = (init.method ?? "GET").toUpperCase();
    calls.push({ method, path, init });
    // Exact match first (a test may name "GET /x?run_id=9"), then the same path without its query string.
    const entry = routes[`${method} ${path}`] ?? routes[`${method} ${path.split("?")[0]}`];
    const route = typeof entry === "function" ? await entry(init) : entry ?? { status: 404, body: { detail: "Not found." } };
    if (route.status === 0) throw new TypeError("Failed to fetch"); // simulate an unreachable backend
    const status = route.status ?? 200;
    return new Response(status === 204 ? null : JSON.stringify(route.body ?? {}), {
      status, headers: { "Content-Type": "application/json" },
    });
  });
  return calls;
}
