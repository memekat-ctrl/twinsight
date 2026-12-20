import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { fakeBackend } from "./fakeBackend";

const USER = { id: 1, email: "maria@example.com", role: "analyst" };
const SNAPSHOT = { id: 3, name: "Snapshot 01", company_label: "Demo Company", synthetic: true, status: "ready",
                   uploaded_at: "2026-10-20T08:00:00" };

function renderApp(path = "/") {
  return render(<MemoryRouter initialEntries={[path]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
}

describe("login", () => {
  it("shows the sign-in form when there is no session", async () => {
    fakeBackend({ "GET /auth/me": { status: 401, body: { detail: "Not signed in." } } });
    renderApp("/alerts");
    // Wait on the exact text (cheap), then check it really is the heading. A role-and-name query rescans the
    // whole page, including the large login illustration, on every retry, which timed out under a full run.
    const heading = await screen.findByText("Sign in to TwinSight");
    expect(heading.closest("h1, h2")).not.toBeNull();
  });

  it("shows the backend's message on a failed sign-in and clears the password", async () => {
    fakeBackend({
      "GET /auth/me": { status: 401 },
      "POST /auth/login": { status: 401, body: { detail: "Invalid email or password, or the account is temporarily locked." } },
    });
    renderApp("/login");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Email"), "maria@example.com");
    await user.type(screen.getByLabelText("Password"), "wrong-password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Invalid email or password");
    expect(screen.getByLabelText("Password")).toHaveValue("");
  });

  it("signs in and opens the app with the snapshot and findings count", async () => {
    let signedIn = false;
    fakeBackend({
      "GET /auth/me": () => (signedIn ? { body: USER } : { status: 401 }),
      "POST /auth/login": () => { signedIn = true; return { body: USER }; },
      "GET /snapshots": { body: [SNAPSHOT] },
      "GET /snapshots/3/overview": { body: { snapshot: SNAPSHOT, findings: { total: 3, open: 3 },
        active_version: { id: 103, number: 0, parent_id: null, candidate_id: null, created_at: "x", state: "ready", counts: null, issues: { open: 3, projected: 0, not_confirmed: 0, closed: 0 } } } },
    });
    renderApp("/login");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Email"), "maria@example.com");
    await user.type(screen.getByLabelText("Password"), "correct-password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("navigation", { name: "Main" })).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: /3 open alerts/ })).toHaveAttribute("href", "/alerts?view=alerts");
    expect(screen.getByRole("combobox", { name: "Snapshot" })).toHaveDisplayValue("Demo Company · Snapshot 01");
  });
});

describe("app shell", () => {
  it("lists every page and marks the current one", async () => {
    fakeBackend({ "GET /auth/me": { body: USER }, "GET /snapshots": { body: [] } });
    renderApp("/alerts");
    const nav = await screen.findByRole("navigation", { name: "Main" });
    for (const label of ["Overview", "Network", "Network map", "Simulation Lab", "Versions", "Alerts", "Inventory", "Compliance", "TwinSight AI"]) {
      expect(nav).toHaveTextContent(label);
    }
    expect(screen.getByRole("link", { name: "Alerts" })).toHaveAttribute("aria-current", "page");
    expect(await screen.findByText("No snapshot uploaded yet")).toBeInTheDocument();
  });

  it("signs out with the CSRF token and returns to the login page", async () => {
    document.cookie = "twinsight_csrf=tok456";
    const calls = fakeBackend({
      "GET /auth/me": { body: USER }, "GET /snapshots": { body: [] }, "POST /auth/logout": { status: 204 },
    });
    renderApp("/");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: /Account menu/ }));
    expect(screen.getByRole("menu")).toHaveTextContent("Analyst");
    await user.click(screen.getByRole("menuitem", { name: "Sign out" }));
    await waitFor(() => expect(screen.getByRole("heading", { name: "Sign in to TwinSight" })).toBeInTheDocument());
    const logout = calls.find((c) => c.path === "/auth/logout")!;
    expect(new Headers(logout.init.headers).get("X-CSRF-Token")).toBe("tok456");
  });
});
