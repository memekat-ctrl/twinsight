/** UI polish (7 Dec 2026): on the login page a password error sits by the password form and a Google callback error
 *  sits under the Google button, so neither hides the other sign-in option; on an empty workspace the upload card is
 *  the primary, full-width card and its file picker stays reachable from the keyboard. */
import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import appCss from "../styles/app.css?raw";
import homeCss from "../pages/home/home.css?raw";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { fakeBackend } from "./fakeBackend";

const me = { id: 1, email: "test@example.com", role: "admin" };
const renderAt = (url: string) => render(<MemoryRouter initialEntries={[url]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
const config = { "GET /auth/google/config": { body: { enabled: true, redirect_uri: "http://127.0.0.1:8080/api/auth/google/callback" } } };
const before = (a: Element, b: Element) => (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0;

describe("login page: errors stay next to their sign-in option", () => {
  it("a Google callback error is shown directly under the Google button, with the password form untouched above it", async () => {
    fakeBackend({ "GET /auth/me": { status: 401, body: { detail: "Not signed in." } }, ...config });
    renderAt("/login?error=google_browser");
    const google = await screen.findByRole("link", { name: /Sign in with Google/ });
    const alert = screen.getByRole("alert");
    expect(alert).toHaveTextContent("Finish Google sign-in in the same browser where you started it.");
    const signIn = screen.getByRole("button", { name: "Sign in" });
    expect(before(signIn, google)).toBe(true);           // Google stays below the password form
    expect(before(google, alert)).toBe(true);            // the alert follows the Google button
    expect(alert.nextElementSibling).toBeNull();         // nothing follows the alert: no helper note in company mode
    expect(screen.getByLabelText("Password")).toBeInTheDocument();
  });

  it("the login brand lines up with the form's left edge and its wordmark takes the lilac accent token", async () => {
    fakeBackend({ "GET /auth/me": { status: 401, body: { detail: "Not signed in." } }, ...config });
    renderAt("/login");
    await screen.findByRole("button", { name: "Sign in" });
    const wordmark = document.querySelector(".login-brand .brand-logo > span")!;
    expect(wordmark).toHaveTextContent("TwinSight");
    expect((wordmark as HTMLElement).style.color).toBe("");                      // no inline colour to beat the stylesheet
    const word = appCss.match(/\.login-brand \.brand-logo > span\s*\{([^}]*)\}/)![1];
    expect(word).toMatch(/color:\s*var\(--accent\)/);
    expect(word).not.toMatch(/#[0-9a-f]{3,8}\b/i);                               // the token, never a new hex value
    // the koi image carries transparent padding, so the mark is pulled left by it; nothing centres the brand
    expect(appCss).toMatch(/\.login-brand \.brand-logo\s*\{[^}]*margin-left:\s*-10px/);
    expect(appCss).not.toMatch(/\.login-brand[^{]*\{[^}]*(justify-(self|content)|text-align):\s*center/);
    expect(appCss).not.toMatch(/login-guide-link/);
  });

  it("a refused password is reported by the password form, above the Sign in button, and the Google button stays", async () => {
    fakeBackend({ "GET /auth/me": { status: 401, body: { detail: "Not signed in." } }, ...config,
      "POST /auth/login": { status: 401, body: { detail: "Email or password is incorrect." } } });
    renderAt("/login");
    const user = userEvent.setup();
    await screen.findByRole("link", { name: /Sign in with Google/ });
    await user.type(screen.getByLabelText("Email"), "maria@example.com");
    await user.type(screen.getByLabelText("Password"), "wrong");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("After 5 failed attempts, sign-in is paused for 15 minutes.");
    expect(before(screen.getByLabelText("Password"), alert)).toBe(true);
    expect(before(alert, screen.getByRole("button", { name: "Sign in" }))).toBe(true);
    expect(before(alert, screen.getByRole("link", { name: /Sign in with Google/ }))).toBe(true);
    expect(screen.getAllByRole("alert")).toHaveLength(1);
  });

  it("submitting the password form clears a stale Google error; Google stays plain (no extra styling)", async () => {
    fakeBackend({ "GET /auth/me": { status: 401, body: { detail: "Not signed in." } }, ...config,
      "POST /auth/login": { status: 401, body: { detail: "Email or password is incorrect." } } });
    renderAt("/login?error=google_denied");
    const user = userEvent.setup();
    expect(await screen.findByRole("alert")).toHaveTextContent("Google sign-in was cancelled.");
    expect(screen.getByRole("link", { name: /Sign in with Google/ }).className).toBe("btn btn-google");
    await user.type(screen.getByLabelText("Email"), "maria@example.com");
    await user.type(screen.getByLabelText("Password"), "wrong");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    const alerts = await screen.findAllByRole("alert");
    expect(alerts).toHaveLength(1);
    expect(alerts[0]).not.toHaveTextContent("cancelled");
  });

  it("a Google error is still readable when the server has no Google client (button hidden)", async () => {
    fakeBackend({ "GET /auth/me": { status: 401, body: { detail: "Not signed in." } },
      "GET /auth/google/config": { body: { enabled: false, redirect_uri: null } } });
    renderAt("/login?error=google_state");
    expect(await screen.findByRole("alert")).toHaveTextContent("could not be verified");
    expect(screen.queryByRole("link", { name: /Sign in with Google/ })).toBeNull();
  });

  it("the login alert keeps the whole message readable: no inner scroll box, tighter than the page notice", () => {
    const rule = appCss.match(/\.login-notice\s*\{([^}]*)\}/)![1];
    expect(rule).not.toMatch(/overflow|max-height/);
    expect(rule).toMatch(/font-size:\s*0\.9rem/);
    expect(appCss).toMatch(/@media \(max-height: 700px\)[\s\S]*?\.login-form \{ gap: 12px; \}/);
  });
});

describe("empty workspace: the welcome's picker is the primary action", () => {
  it("offers one picker while there are no snapshots, and it opens from the keyboard", async () => {
    fakeBackend({ "GET /auth/me": { body: me }, "GET /snapshots": { body: [] } });
    renderAt("/");
    await screen.findByText(/Welcome to TwinSight/);                                 // the snapshot list has loaded: empty
    const input = screen.getByLabelText("Choose network package");
    const card = input.closest("section")!;
    expect(card).toHaveClass("home-welcome");
    expect(screen.getAllByLabelText(/Choose network package/)).toHaveLength(1);     // one file-picker control
    expect(card.querySelectorAll("input[type=file]")).toHaveLength(1);
    expect(input).not.toHaveAttribute("tabindex", "-1");                             // in the natural tab order
    expect(input.closest("label")).not.toHaveAttribute("tabindex");                  // no extra tab stop on the label
    const user = userEvent.setup();
    await user.tab(); while (document.activeElement !== input && document.activeElement !== document.body) await user.tab();
    expect(document.activeElement).toBe(input);
    let opened = 0;
    input.addEventListener("click", () => { opened += 1; });
    fireEvent.keyDown(input, { key: "Enter" }); fireEvent.click(input);              // the browser maps Enter/Space to click on a file input
    expect(opened).toBe(1);
    expect(homeCss).toMatch(/\.home-welcome-choose:focus-within \{ outline: 2px solid var\(--accent\)/);
  });

  it("once a snapshot exists the upload card is gone and the top bar's Upload control replaces it", async () => {
    const snapshot = { id: 1, name: "Test package", synthetic: true, status: "ready", uploaded_at: "2026-10-28T09:00:00" };
    const latest = { id: 12, status: "done", started_at: "2026-10-28T09:00:00", finished_at: "2026-10-28T09:01:00", error: null,
      parse_gate: { gate: "passed", files_read: 12, cables_read: 11, known_warnings: 0, problems: [] } };
    fakeBackend({ "GET /auth/me": { body: me }, "GET /snapshots": { body: [snapshot] },
      "GET /snapshots/1/overview": { body: { snapshot, latest_run: latest, results_run: latest, runs_total: 1,
        package_check: { result: "ready", summary: { devices: 12, cables: 11, configs: 12 }, errors: 0, warnings: 0 }, requirements: null,
        findings: { total: 0, open: 0, latest: [], by_type: {} } } },
      "GET /snapshots/1": { body: { ...snapshot, package_check: { result: "ready", summary: { devices: 12, cables: 11, configs: 12 }, issues: [] } } },
      "GET /runs/12": { body: { ...latest, snapshot_id: 1, kind: "original" } } });
    renderAt("/");
    expect(await screen.findByRole("button", { name: "Upload a network package" })).toBeInTheDocument();
    expect(document.querySelector("section.home-upload, section.home-welcome")).toBeNull();
    expect(screen.getAllByLabelText("Choose network package")).toHaveLength(1);       // still one picker: the top bar's
    expect(screen.getByLabelText("Choose network package").closest(".topbar")).toBeInTheDocument();
  });
});
