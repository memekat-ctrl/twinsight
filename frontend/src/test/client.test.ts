import { describe, expect, it } from "vitest";
import { api, ApiError } from "../api/client";
import { fakeBackend } from "./fakeBackend";

describe("api client", () => {
  it("adds the CSRF token to changes but not to reads", async () => {
    document.cookie = "twinsight_csrf=tok123";
    const calls = fakeBackend({ "GET /snapshots": { body: [] }, "POST /auth/logout": { status: 204 } });
    await api("/snapshots");
    await api("/auth/logout", { method: "POST" });
    expect(new Headers(calls[0].init.headers).get("X-CSRF-Token")).toBeNull();
    expect(new Headers(calls[1].init.headers).get("X-CSRF-Token")).toBe("tok123");
    expect(calls[1].init.credentials).toBe("same-origin");
  });

  it("turns backend errors into readable messages", async () => {
    fakeBackend({ "POST /x": { status: 409, body: { detail: "An analysis of this snapshot is already in progress." } } });
    await expect(api("/x", { method: "POST" })).rejects.toEqual(new ApiError(409, "An analysis of this snapshot is already in progress."));
  });

  it("explains when the backend cannot be reached", async () => {
    globalThis.fetch = (() => Promise.reject(new TypeError("fail"))) as typeof fetch;
    await expect(api("/snapshots")).rejects.toMatchObject({ status: 0, message: expect.stringContaining("backend") });
  });
});
