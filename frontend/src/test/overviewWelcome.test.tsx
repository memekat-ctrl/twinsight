/** Empty Overview (9 Dec 2026): a centred welcome with one button, no strip and no drop zone; choosing a file shows
 *  its name and Upload & validate in the same place; pressing Upload & validate brings the progress strip to the top;
 *  once a snapshot exists the welcome is gone and the strip stays above the usual Overview. */
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import homeCss from "../pages/home/home.css?raw";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { fakeBackend } from "./fakeBackend";

const USER = { id: 1, email: "maria@example.com", role: "analyst" };
const SUMMARY = { devices: 12, configs: 12, cables: 11, access_requirements: 17, service_requirements: 3, interface_requirements: 6, evidence_files: 9 };
const snapshot = { id: 1, name: "GulfTech r6", synthetic: false, status: "ready", uploaded_at: "2026-12-06T09:00:00" };
const detail = { ...snapshot, company_label: "GulfTech", captured_at: null, package_hash: "abc", owner_id: 1, format_version: "1",
  package_check: { result: "ready", summary: SUMMARY, issues: [], note: "Static package check only." } };
const latest = { id: 12, status: "done", started_at: "2026-12-06T09:00:00", finished_at: "2026-12-06T09:01:00", error: null,
  parse_gate: { gate: "passed", files_read: 12, cables_read: 11, known_warnings: 0, problems: [] } };
const overview = (opts: object = {}) => ({ snapshot, latest_run: null, results_run: null, runs_total: 0,
  package_check: { result: "ready", summary: SUMMARY, errors: 0, warnings: 0 }, requirements: null, findings: null, ...opts });
const renderHome = () => render(<MemoryRouter initialEntries={["/"]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
const workspace = () => document.querySelector(".home-workspace")!;

describe("empty Overview: the welcome screen", () => {
  it("first arrival: heading, one line and two lilac buttons (choose a file, read the guide), centred, with nothing else on the page", async () => {
    fakeBackend({ "GET /auth/me": { body: USER }, "GET /snapshots": { body: [] } });
    renderHome();
    const heading = await screen.findByRole("heading", { name: "Welcome to TwinSight" });
    const section = heading.closest("section")!;
    expect(section).toHaveClass("home-welcome");
    expect(section).toHaveAttribute("aria-labelledby", heading.id);
    expect(within(section).getByText("Upload a network package to get started.")).toBeInTheDocument();
    const choose = within(section).getByLabelText("Choose network package").closest("label")!;
    expect(choose).toHaveTextContent("Choose a ZIP file");
    expect(choose).toHaveClass("btn", "btn-primary");                                          // lilac
    expect(document.querySelector(".home-page")).toHaveClass("is-welcome");
    // nothing else: no strip, no drop zone, no card, no Upload & validate yet; the welcome is the only workspace child
    expect(screen.queryByRole("list", { name: "Progress" })).toBeNull();
    expect(document.querySelector(".dropzone, .panel.home-upload, .home-upload-row")).toBeNull();
    expect(screen.queryByRole("button", { name: "Upload & validate" })).toBeNull();
    expect(Array.from(workspace().children)).toEqual([section]);
    expect(screen.getAllByRole("heading").map((h) => h.textContent)).toEqual(["Overview", "Welcome to TwinSight"]);
    // centring is done in CSS: the page fills the main column and the welcome centres both ways
    expect(homeCss).toMatch(/\.home-page\.is-welcome \{ flex: 1; display: flex; flex-direction: column; \}/);
    expect(homeCss).toMatch(/\.home-page \.home-welcome \{[^}]*align-items: center; justify-content: center; text-align: center;/);
  });

  it("choosing a file shows its name and Upload & validate in the same place; the picker stays keyboard-reachable", async () => {
    fakeBackend({ "GET /auth/me": { body: USER }, "GET /snapshots": { body: [] } });
    renderHome();
    await screen.findByRole("heading", { name: "Welcome to TwinSight" });
    const user = userEvent.setup({ applyAccept: false });
    const input = screen.getByLabelText("Choose network package");
    // keyboard: Tab reaches the hidden input inside the button-styled label; Enter/Space map to click on a file input
    await user.tab(); while (document.activeElement !== input && document.activeElement !== document.body) await user.tab();
    expect(document.activeElement).toBe(input);
    expect(input.closest("label")).not.toHaveAttribute("tabindex");
    // validation is the existing one
    await user.upload(input, new File(["x"], "notes.txt", { type: "text/plain" }));
    expect(screen.getByRole("alert")).toHaveTextContent("Choose a .zip network package.");
    expect(screen.queryByRole("button", { name: "Upload & validate" })).toBeNull();
    await user.upload(input, new File(["zip"], "gulftech.zip", { type: "application/zip" }));
    const section = screen.getByRole("heading", { name: "Welcome to TwinSight" }).closest("section")!;
    expect(within(section).getByText("gulftech.zip")).toBeInTheDocument();
    expect(within(section).getByRole("button", { name: "Upload & validate" })).toBeEnabled();
    expect(within(section).getByLabelText("Choose network package").closest("label")).toHaveTextContent("Choose a different file");
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByRole("list", { name: "Progress" })).toBeNull();                      // still no strip
  });

  it("Upload & validate brings the strip to the top; after the upload the welcome is gone and the Overview follows the strip", async () => {
    let uploaded = false; let finish!: () => void;
    fakeBackend({ "GET /auth/me": { body: USER },
      "GET /snapshots": () => ({ body: uploaded ? [snapshot] : [] }),
      "POST /snapshots": () => new Promise<{ status: number; body: object }>((resolve) => { finish = () => { uploaded = true; resolve({ status: 201, body: detail }); }; }),
      "GET /snapshots/1": { body: detail },
      "GET /snapshots/1/overview": { body: overview() } });
    renderHome();
    await screen.findByRole("heading", { name: "Welcome to TwinSight" });
    const user = userEvent.setup();
    await user.upload(screen.getByLabelText("Choose network package"), new File(["zip"], "gulftech.zip", { type: "application/zip" }));
    await user.click(screen.getByRole("button", { name: "Upload & validate" }));
    // during the upload: strip at the top (Uploading running), welcome still centred below it, button busy
    const strip = await screen.findByRole("list", { name: "Progress" });
    expect(workspace().firstElementChild).toBe(strip);
    expect(within(strip).getByText("Uploading").closest("li")).toHaveClass("step-running");
    expect(screen.getByRole("heading", { name: "Welcome to TwinSight" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Uploading and checking…" })).toBeDisabled();
    finish();
    // afterwards: no welcome, the strip stays first, the usual Overview (package check, analysis) below it; uploads now
    // start from the top bar, and the result is reported where the card used to be
    expect(await screen.findByText("Package check")).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Welcome to TwinSight" })).toBeNull();
    expect(document.querySelector(".home-page")).not.toHaveClass("is-welcome");
    const after = screen.getByRole("list", { name: "Progress" });
    expect(within(after).getByText("Upload").closest("li")).toHaveClass("step-done");
    expect(screen.queryByText("Network package")).toBeNull();
    expect(screen.getByRole("button", { name: "Upload a network package" })).toBeInTheDocument();
    expect(screen.getByText(/The package check passed/).closest(".home-upload-result")).toBeInTheDocument();   // survived the switch
    expect(homeCss).toMatch(/\.home-workspace > \.home-stepper \{ order: 0; \}/);
  });

  it("with an existing snapshot there is no welcome: the strip is on top and the existing content below", async () => {
    fakeBackend({ "GET /auth/me": { body: USER }, "GET /snapshots": { body: [snapshot] },
      "GET /snapshots/1/overview": { body: overview({ latest_run: latest, results_run: latest, runs_total: 1, findings: { total: 0, open: 0, latest: [], by_type: {} } }) },
      "GET /snapshots/1": { body: detail },
      "GET /runs/12": { body: { ...latest, snapshot_id: 1, kind: "original" } } });
    renderHome();
    await screen.findByText("Package check");
    expect(screen.queryByRole("heading", { name: "Welcome to TwinSight" })).toBeNull();
    expect(screen.queryByText("Choose a ZIP file")).toBeNull();
    const strip = screen.getByRole("list", { name: "Progress" });
    expect(strip.querySelectorAll("li.step-done")).toHaveLength(4);
    expect(screen.queryByText("Network package")).toBeNull();                              // the card moved to the top bar
    expect(screen.getByRole("button", { name: "Upload a network package" })).toBeInTheDocument();
  });
});
