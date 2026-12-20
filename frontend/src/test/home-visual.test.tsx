import { fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import homeCss from "../pages/home/home.css?raw";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { fakeBackend } from "./fakeBackend";

const me = { id: 1, email: "test@example.com", role: "admin" };
const snapshot = { id: 1, name: "Test package", synthetic: true, status: "ready", uploaded_at: "2026-10-28T09:00:00" };
const summary = { devices: 12, cables: 11, configs: 12 };
const parse = { gate: "passed", files_read: 12, cables_read: 11, known_warnings: 11, problems: [] };
function home() { render(<MemoryRouter initialEntries={["/"]}><AuthProvider><App /></AuthProvider></MemoryRouter>); }

const withSnapshot = () => ({ "GET /auth/me": { body: me }, "GET /snapshots": { body: [snapshot] },
  "GET /snapshots/1/overview": { body: { snapshot, latest_run: null, results_run: null, runs_total: 0,
    package_check: { result: "ready", summary, errors: 0, warnings: 0 }, requirements: null, findings: null } },
  "GET /snapshots/1": { body: { ...snapshot, package_check: { result: "ready", summary, issues: [] } } } });

// The card (and its drop zone) remains only when the snapshot list cannot be loaded: with a snapshot, uploads start
// from the top bar (Overview redesign, phase 2).
const listFails = () => ({ "GET /auth/me": { body: me }, "GET /snapshots": { status: 500, body: { detail: "Database unavailable." } } });

it("keeps Home, removes the subtitle, and clears the drag highlight after a drop", async () => {
  fakeBackend(listFails());
  home();
  const input = await screen.findByLabelText("Choose network package");
  expect(screen.getByRole("heading", { name: "Overview" })).toBeInTheDocument();
  expect(screen.queryByText("Upload a network package, check it, run the analysis and review what it finds.")).not.toBeInTheDocument();
  const zone = input.closest("label")!;
  fireEvent.dragEnter(zone, { dataTransfer: { files: [] } });
  expect(zone).toHaveClass("is-dragging");
  fireEvent.drop(zone, { dataTransfer: { files: [new File(["zip"], "dragged.zip")] } });
  expect(zone).not.toHaveClass("is-dragging");
  expect(screen.getByText("dragged.zip")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Upload & validate" })).toBeEnabled();
});

it("shows activity only while an upload is pending and stops it on failure", async () => {
  let rejectUpload!: (reason: Error) => void;
  fakeBackend({ "GET /auth/me": { body: me }, "GET /snapshots": { body: [] },
    "POST /snapshots": () => new Promise((_, reject) => { rejectUpload = reject; }) });
  home();
  const user = userEvent.setup();
  await user.upload(await screen.findByLabelText("Choose network package"), new File(["zip"], "upload.zip"));
  await user.click(screen.getByRole("button", { name: "Upload & validate" }));
  const guide = screen.getByRole("list", { name: "Progress" });
  expect(guide.querySelectorAll(".step-running")).toHaveLength(1);
  expect(within(guide).getByText("Uploading").closest("li")).toHaveAttribute("aria-current", "step");
  rejectUpload(new Error("Offline"));
  expect(await screen.findByRole("alert")).toHaveTextContent("Upload refused: Cannot reach the TwinSight backend.");
  expect(screen.queryByRole("list", { name: "Progress" })).toBeNull();           // back to the welcome: the strip goes too
  expect(screen.getByRole("button", { name: "Upload & validate" })).toBeEnabled();
});

it("animates the running analysis, leaves Review pending, and preserves the warning explanation", async () => {
  const latest = { id: 12, status: "running", started_at: "2026-10-28T09:00:00", finished_at: null, error: null, parse_gate: parse };
  fakeBackend({ "GET /auth/me": { body: me }, "GET /snapshots": { body: [snapshot] },
    "GET /snapshots/1/overview": { body: { snapshot, latest_run: latest, results_run: { ...latest, id: 10, status: "done" }, runs_total: 2,
      package_check: { result: "ready", summary, errors: 0, warnings: 0 }, requirements: null,
      findings: { total: 1, open: 1, latest: [], by_type: {} } } },
    "GET /snapshots/1": { body: { ...snapshot, package_check: { result: "ready", summary, issues: [] } } },
    "GET /runs/12": { body: { ...latest, snapshot_id: 1, kind: "original" } } });
  home();
  const guide = await screen.findByRole("list", { name: "Progress" });
  expect(within(guide).getByText("Analysing").closest("li")).toHaveClass("step-running");
  expect(within(guide).getByText("Review").closest("li")).not.toHaveAttribute("aria-current");
  const disclosure = (await screen.findByText("Read more about parsing warnings")).closest("details")!;
  expect(disclosure).not.toHaveAttribute("open");
  await userEvent.setup().click(within(disclosure).getByText("Read more about parsing warnings"));
  expect(disclosure).toHaveAttribute("open");
  expect(within(disclosure).getByText('set schedule "always"')).toBeVisible();
});


/* The approved Home layout: compact, no oversized upload area, no tinted cards. Overview phase 4 (approved by Maria)
 * replaced the four progress cards with one compact stepper; Simulation Lab keeps its step cards (.guide).
 * These checks fail if a rejected design returns, which behaviour-only tests did not catch. */
describe("Home keeps the approved compact layout", () => {
  const rules = homeCss.replace(/\/\*[\s\S]*?\*\//g, "");   // ignore comments

  it("progress is one compact stepper: a single row joined by a line, small markers; the shared .guide cards untouched", () => {
    expect(rules).toMatch(/\.home-stepper\s*\{[^}]*display:\s*flex/);
    expect(rules).toMatch(/\.stepper-step:not\(:last-child\)::after\s*\{[^}]*height:\s*2px/);
    expect(rules).toMatch(/\.stepper-num\s*\{[^}]*width:\s*28px/);
    expect(rules).not.toMatch(/\.stepper-num\s*\{[^}]*width:\s*(?:[3-9]\d|\d{3})px/);    // no large step circles
    expect(rules).not.toMatch(/\.guide\b/);                                              // Simulation Lab's cards stay as they are
  });

  it("the upload area stays compact", () => {
    expect(rules).not.toMatch(/\.dropzone\s*\{[^}]*min-height/);
    expect(rules).not.toMatch(/home-upload-icon/);
  });

  it("package check counts are plain aligned text, not boxes or chips", () => {
    expect(rules).not.toMatch(/home-facts/);
    expect(rules).not.toMatch(/\.facts li\s*\{[^}]*(?:border|background):/);
  });

  it("the results strip and the findings panel keep the one neutral panel background", () => {
    expect(rules).not.toMatch(/\.(?:results-strip|home-findings|home-finding)\s*\{[^}]*background(?:-color)?:/);
  });

  it("renders the approved markup: no chips or icon tiles, no upload card once a snapshot exists", async () => {
    fakeBackend(withSnapshot());
    const { container } = render(<MemoryRouter initialEntries={["/"]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
    const progress = await screen.findByRole("list", { name: "Progress" });
    expect(progress).toHaveClass("home-stepper");
    expect(progress).not.toHaveClass("guide");
    expect(progress.querySelectorAll("li.stepper-step")).toHaveLength(4);
    expect(container.querySelector(".home-facts, .home-upload-icon, .home-upload-actions")).toBeNull();
    expect(container.querySelector(".panel.home-upload, .dropzone")).toBeNull();
    expect(screen.getByRole("button", { name: "Upload a network package" })).toBeInTheDocument();
  });

  it("the fallback card (snapshot list unavailable) keeps its full-width upload button", async () => {
    fakeBackend(listFails());
    home();
    await screen.findByLabelText("Choose network package");
    expect(screen.getByRole("button", { name: "Upload & validate" })).toHaveClass("btn-block");
    expect(screen.queryByRole("button", { name: "Upload a network package" })).toBeNull();
  });
});
