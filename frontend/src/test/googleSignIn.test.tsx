/** Sign in with Google (6 Dec 2026): the login page shows the Google link only when the server has it configured,
 *  the link is a navigation to the backend's start URL (never a fetch of Google), callback error codes become plain
 *  messages, and the account menu offers Connect / Disconnect against the same backend. */
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { fakeBackend } from "./fakeBackend";

const USER = { id: 1, email: "maria@example.com", role: "admin" };
const renderAt = (url: string) => render(<MemoryRouter initialEntries={[url]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
const signedOut = (extra: Record<string, unknown> = {}) => fakeBackend({
  "GET /auth/me": { status: 401, body: { detail: "Not signed in." } },
  "GET /auth/google/config": { body: { enabled: true, redirect_uri: "http://127.0.0.1:8080/api/auth/google/callback" } },
  ...(extra as Record<string, never>),
});

describe("Sign in with Google", () => {
  it("shows the Google link only when configured, pointing at the backend start URL", async () => {
    signedOut();
    renderAt("/login");
    const link = await screen.findByRole("link", { name: /Sign in with Google/ });
    expect(link).toHaveAttribute("href", "/api/auth/google/start?mode=login");
    expect(link.nextElementSibling).toBeNull();   // no auto_create flag = company mode: nothing under the button
    expect(screen.queryByText(/administrator created/)).toBeNull();
  });

  it("company mode (default): no note under the Google button, and google_no_account explains what to do", async () => {
    signedOut({ "GET /auth/google/config": { body: { enabled: true, redirect_uri: "http://127.0.0.1:8080/api/auth/google/callback", auto_create: false } } });
    renderAt("/login?error=google_no_account");
    await screen.findByRole("link", { name: /Sign in with Google/ });
    expect(screen.queryByText(/administrator created/)).toBeNull();
    expect(screen.queryByText(/New to TwinSight/)).toBeNull();
    expect(document.querySelector(".login-alt small")).toBeNull();
    expect(screen.getByRole("alert")).toHaveTextContent("Ask your administrator for an account");
  });

  it("demo mode: the note invites first-time Google sign-up", async () => {
    signedOut({ "GET /auth/google/config": { body: { enabled: true, redirect_uri: "http://127.0.0.1:8080/api/auth/google/callback", auto_create: true } } });
    renderAt("/login");
    await screen.findByRole("link", { name: /Sign in with Google/ });
    expect(screen.getByText(/New to TwinSight\? Sign in with Google to create an account/)).toBeInTheDocument();
  });

  it("hides the Google link when the server has no Google credentials", async () => {
    signedOut({ "GET /auth/google/config": { body: { enabled: false, redirect_uri: null } } });
    renderAt("/login");
    await screen.findByRole("button", { name: "Sign in" });
    expect(screen.queryByRole("link", { name: /Sign in with Google/ })).not.toBeInTheDocument();
  });

  it("turns the callback's error code into a plain message on the login page", async () => {
    signedOut();
    renderAt("/login?error=google_email_in_use");
    expect(await screen.findByRole("alert")).toHaveTextContent("This email already has a TwinSight account");
    expect(screen.getByRole("link", { name: /Sign in with Google/ })).toBeInTheDocument();
  });

  it("explains a callback that arrived in a different browser (google_browser)", async () => {
    signedOut();
    renderAt("/login?error=google_browser");
    expect(await screen.findByRole("alert")).toHaveTextContent("Finish Google sign-in in the same browser where you started it");
  });

  it("account menu: Connect Google is a link to the backend; Disconnect calls DELETE with the CSRF header", async () => {
    const calls = fakeBackend({
      "GET /auth/me": { body: USER },
      "GET /snapshots": { body: [] },
      "GET /auth/google/link": { body: { enabled: true, linked: false, email: null, linked_at: null } },
    });
    renderAt("/?google=linked");
    expect(await screen.findByText("Google account connected. You can now sign in with Google.")).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: `Account menu for ${USER.email}` }));
    const menu = await screen.findByRole("menu");
    const connect = await within(menu).findByRole("menuitem", { name: "Connect Google account" });
    expect(connect).toHaveAttribute("href", "/api/auth/google/start?mode=link");
    expect(calls.some((c) => c.method === "GET" && c.path === "/auth/google/link")).toBe(true);
  });

  it("account menu: a connected Google account is shown and can be disconnected", async () => {
    document.cookie = "twinsight_csrf=csrf-token-1";
    const calls = fakeBackend({
      "GET /auth/me": { body: USER },
      "GET /snapshots": { body: [] },
      "GET /auth/google/link": { body: { enabled: true, linked: true, email: "maria@gmail.com", linked_at: "2026-12-06T10:00:00" } },
      "DELETE /auth/google/link": { status: 204, body: null },
    });
    renderAt("/");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: `Account menu for ${USER.email}` }));
    const menu = await screen.findByRole("menu");
    expect(await within(menu).findByText("Google: maria@gmail.com")).toBeInTheDocument();
    await user.click(within(menu).getByRole("menuitem", { name: "Disconnect Google" }));
    expect(await within(menu).findByRole("menuitem", { name: "Connect Google account" })).toBeInTheDocument();
    const del = calls.find((c) => c.method === "DELETE" && c.path === "/auth/google/link")!;
    expect(new Headers(del.init.headers as HeadersInit).get("X-CSRF-Token")).toBe("csrf-token-1");
  });
});
