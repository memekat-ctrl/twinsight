/** Regression tests for the Build 1 review: sign-out failures, snapshot races and errors,
 * sign-in error wording, and mobile link names. */
import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { ApiError } from "../api/client";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { signInError } from "../pages/LoginPage";
import css from "../styles/app.css?raw";
import { fakeBackend, type Route } from "./fakeBackend";

const USER = { id: 1, email: "maria@example.com", role: "admin" };
const snap = (id: number, name: string) => ({ id, name, company_label: "Demo Company", synthetic: true, status: "ready",
                                             uploaded_at: "2026-10-20T08:00:00" });
const overview = (id: number, open: number) => ({ snapshot: snap(id, `Snapshot ${id}`), findings: { total: open, open },
  active_version: { id: 100 + id, number: 0, parent_id: null, candidate_id: null, created_at: "x", state: "ready", counts: null,
                    issues: { open, projected: 0, not_confirmed: 0, closed: 0 } } });

function renderApp(path = "/") {
  return render(<MemoryRouter initialEntries={[path]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
}

function deferred() {
  let resolve!: (route: Route) => void;
  const promise = new Promise<Route>((r) => { resolve = r; });
  return { promise, resolve };
}

describe("sign-out failures", () => {
  async function openMenuAndSignOut() {
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: /Account menu/ }));
    await user.click(screen.getByRole("menuitem", { name: "Sign out" }));
    return user;
  }

  it("stays signed in, explains, and lets you retry when the server fails", async () => {
    let attempts = 0;
    fakeBackend({
      "GET /auth/me": { body: USER }, "GET /snapshots": { body: [] },
      "POST /auth/logout": () => (++attempts === 1 ? { status: 500, body: {} } : { status: 204 }),
    });
    renderApp("/");
    const user = await openMenuAndSignOut();
    expect(await screen.findByRole("alert")).toHaveTextContent("You are still signed in");
    expect(screen.getByRole("navigation", { name: "Main" })).toBeInTheDocument(); // still in the app
    await user.click(screen.getByRole("menuitem", { name: "Try signing out again" }));
    expect(await screen.findByRole("heading", { name: "Sign in to TwinSight" })).toBeInTheDocument();
    expect(attempts).toBe(2);
  });

  it("stays signed in when the backend cannot be reached", async () => {
    fakeBackend({ "GET /auth/me": { body: USER }, "GET /snapshots": { body: [] }, "POST /auth/logout": { status: 0 } });
    renderApp("/");
    await openMenuAndSignOut();
    expect(await screen.findByRole("alert")).toHaveTextContent("Cannot reach the TwinSight backend");
    expect(screen.queryByRole("heading", { name: "Sign in to TwinSight" })).not.toBeInTheDocument();
  });

  it("counts an already-expired session as signed out", async () => {
    fakeBackend({ "GET /auth/me": { body: USER }, "GET /snapshots": { body: [] }, "POST /auth/logout": { status: 401 } });
    renderApp("/");
    await openMenuAndSignOut();
    expect(await screen.findByRole("heading", { name: "Sign in to TwinSight" })).toBeInTheDocument();
  });
});

describe("snapshot list and overview", () => {
  it("shows a slow answer only if it belongs to the snapshot selected now", async () => {
    const slowFirst = deferred();
    fakeBackend({
      "GET /auth/me": { body: USER },
      "GET /snapshots": { body: [snap(1, "Snapshot 1"), snap(2, "Snapshot 2")] },
      "GET /snapshots/1/overview": () => slowFirst.promise,
      "GET /snapshots/2/overview": { body: overview(2, 5) },
    });
    renderApp("/");
    const picker = await screen.findByRole("combobox", { name: "Snapshot" });
    expect(await screen.findByText("Loading alerts…")).toBeInTheDocument(); // snapshot 1 still loading
    await userEvent.setup().selectOptions(picker, "2");
    expect(await screen.findByRole("link", { name: /5 open alerts/ })).toBeInTheDocument();
    await act(async () => { slowFirst.resolve({ body: overview(1, 1) }); await slowFirst.promise; });
    expect(screen.getByRole("link", { name: /5 open alerts/ })).toBeInTheDocument(); // not overwritten by 1
    expect(screen.queryByText(/1 open alert\b/)).not.toBeInTheDocument();
  });

  it("does not show the previous snapshot's count while the new one loads", async () => {
    const slowSecond = deferred();
    fakeBackend({
      "GET /auth/me": { body: USER },
      "GET /snapshots": { body: [snap(1, "Snapshot 1"), snap(2, "Snapshot 2")] },
      "GET /snapshots/1/overview": { body: overview(1, 3) },
      "GET /snapshots/2/overview": () => slowSecond.promise,
    });
    renderApp("/");
    expect(await screen.findByRole("link", { name: /3 open alerts/ })).toBeInTheDocument();
    await userEvent.setup().selectOptions(screen.getByRole("combobox", { name: "Snapshot" }), "2");
    expect(screen.queryByRole("link", { name: /3 open alerts/ })).not.toBeInTheDocument();
    expect(within(screen.getByRole("banner")).getByRole("status")).toHaveTextContent("Loading alerts…");
    await act(async () => { slowSecond.resolve({ body: overview(2, 0) }); await slowSecond.promise; });
    expect(await screen.findByRole("link", { name: /No open alerts/ })).toBeInTheDocument();
  });

  it("tells a failed list apart from an empty one, and retries (with only ONE error shown)", async () => {
    window.localStorage.setItem(`twinsight.selectedSnapshot:${USER.id}`, "7"); // a remembered snapshot must not add a 2nd error
    let attempts = 0;
    fakeBackend({
      "GET /auth/me": { body: USER },
      "GET /snapshots": () => (++attempts === 1 ? { status: 500, body: {} } : { body: [snap(1, "Snapshot 1")] }),
      "GET /snapshots/1/overview": { body: overview(1, 2) },
    });
    renderApp("/");
    const header = await screen.findByRole("banner");
    const alert = await within(header).findByRole("alert");
    expect(within(header).getAllByRole("alert")).toHaveLength(1);
    expect(alert).toHaveTextContent("Could not load snapshots");
    expect(screen.queryByText("No snapshot uploaded yet")).not.toBeInTheDocument();
    await userEvent.setup().click(within(alert).getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("combobox", { name: "Snapshot" })).toHaveDisplayValue("Demo Company · Snapshot 1");
  });

  it("shows loading first, then a genuinely empty list", async () => {
    const slow = deferred();
    fakeBackend({ "GET /auth/me": { body: USER }, "GET /snapshots": () => slow.promise });
    renderApp("/");
    const header = await screen.findByRole("banner");
    expect(await within(header).findByText("Loading snapshots…")).toBeInTheDocument();
    await act(async () => { slow.resolve({ body: [] }); await slow.promise; });
    expect(await within(header).findByText("No snapshot uploaded yet")).toBeInTheDocument();
  });

  it("offers a retry when the alert count fails", async () => {
    let attempts = 0;
    fakeBackend({
      "GET /auth/me": { body: USER },
      "GET /snapshots": { body: [snap(1, "Snapshot 1")] },
      "GET /snapshots/1/overview": () => (++attempts === 1 ? { status: 500, body: {} } : { body: overview(1, 4) }),
    });
    renderApp("/");
    const alert = await within(await screen.findByRole("banner")).findByRole("alert");
    expect(alert).toHaveTextContent("Alert count unavailable");
    await userEvent.setup().click(within(alert).getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("link", { name: /4 open alerts/ })).toBeInTheDocument();
  });
});

describe("sign-in error wording", () => {
  it("gives lockout advice only when the credentials were refused", () => {
    const refused = signInError(new ApiError(401, "Invalid email or password, or the account is temporarily locked."));
    expect(refused.rejected).toBe(true);
    expect(refused.text).toContain("After 5 failed attempts");
    for (const err of [new ApiError(0, "x"), new ApiError(500, "x"), new ApiError(503, "x"), new Error("x")]) {
      const result = signInError(err);
      expect(result.rejected).toBe(false);
      expect(result.text).not.toMatch(/password|attempts|locked/i);
    }
  });

  it("keeps the typed password when the backend is unreachable", async () => {
    fakeBackend({ "GET /auth/me": { status: 401 }, "POST /auth/login": { status: 0 } });
    renderApp("/login");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Email"), "maria@example.com");
    await user.type(screen.getByLabelText("Password"), "correct-password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Cannot reach TwinSight");
    expect(screen.getByLabelText("Password")).toHaveValue("correct-password");
  });
});

describe("mobile navigation", () => {
  it("never removes the link names from screen readers", () => {
    const start = css.indexOf("@media (max-width: 760px)");
    const next = css.indexOf("@media", start + 1);
    const rule = css.slice(start, next === -1 ? undefined : next);
    expect(rule).toMatch(/\.nav-label\s*\{[^}]*clip:/);
    expect(rule).not.toMatch(/\.nav-label[^{]*\{[^}]*display:\s*none/);
    expect(css).not.toMatch(/\.nav-label\s*\{[^}]*display:\s*none/);
  });

  it("gives every page link an accessible name", async () => {
    fakeBackend({ "GET /auth/me": { body: USER }, "GET /snapshots": { body: [] } });
    renderApp("/");
    const nav = await screen.findByRole("navigation", { name: "Main" });
    for (const name of ["Overview", "Alerts", "Inventory", "Compliance", "TwinSight AI"]) {
      expect(within(nav).getByRole("link", { name })).toBeInTheDocument();
    }
    // the network pages sit in one expandable group: its toggle is named, and so is every link inside it
    await userEvent.setup().click(within(nav).getByRole("button", { name: "Network", expanded: false }));
    for (const name of ["Network map", "Simulation Lab", "Versions"]) {
      expect(within(nav).getByRole("link", { name })).toBeInTheDocument();
    }
  });
});
