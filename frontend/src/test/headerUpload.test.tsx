/** Upload moves to the header (Overview redesign, phase 2): once a snapshot exists, the Overview has no upload card and
 *  the top bar has a small Upload control between the snapshot selector and the version/bell/account icons. It opens
 *  the same .zip picker and runs the same upload and check; the progress strip and the result appear on the Overview,
 *  where the card used to be. The empty Overview keeps its welcome and has no header control. */
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import topbarCss from "../components/topbarUpload.css?raw";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { fakeBackend, type Route } from "./fakeBackend";

const USER = { id: 3, email: "analyst@example.com", role: "analyst" };
const SUMMARY = { devices: 9, configs: 9, cables: 8 };
const first = { id: 4, name: "Campus east", synthetic: false, status: "ready", uploaded_at: "2026-12-01T09:00:00" };
const second = { id: 5, name: "Campus west", synthetic: false, status: "ready", uploaded_at: "2026-12-13T09:00:00" };
const detail = (s: typeof first, status = "ready") => ({ ...s, status, company_label: null, captured_at: null, package_hash: "h", owner_id: 3,
  format_version: "1", package_check: { result: status, summary: SUMMARY, issues: [], note: "" } });
const overview = (s: typeof first) => ({ snapshot: s, latest_run: null, results_run: null, runs_total: 0,
  package_check: { result: "ready", summary: SUMMARY, errors: 0, warnings: 0 }, requirements: null, findings: null });

function backend(post: Route | (() => Route | Promise<Route>) = { status: 201, body: detail(second) }) {
  let uploaded = false;
  const calls = fakeBackend({
    "GET /auth/me": { body: USER },
    "GET /snapshots": () => ({ body: uploaded ? [second, first] : [first] }),
    "GET /snapshots/4": { body: detail(first) }, "GET /snapshots/4/overview": { body: overview(first) },
    "GET /snapshots/5": { body: detail(second) }, "GET /snapshots/5/overview": { body: overview(second) },
    "GET /alerts": { body: [] },
    "POST /snapshots": async () => {
      const answer = typeof post === "function" ? await post() : post;
      if ((answer.status ?? 200) < 300) uploaded = true;
      return answer;
    },
  });
  return calls;
}
const renderAt = (path = "/") => render(<MemoryRouter initialEntries={[path]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
const topbar = () => document.querySelector<HTMLElement>(".topbar")!;
const headerPicker = () => topbar().querySelector<HTMLInputElement>("input[type=file]")!;
const zip = (name = "campus-west.zip") => new File(["zip"], name, { type: "application/zip" });

describe("Upload control in the top bar", () => {
  it("appears once a snapshot exists: right of the snapshot selector, left of the version/bell/account icons", async () => {
    backend();
    renderAt();
    const button = await screen.findByRole("button", { name: "Upload a network package" });
    expect(button).toHaveTextContent("Upload");
    expect(button).toHaveAttribute("title", "Upload a network package (.zip)");
    expect(button.querySelector("svg")).toBeInTheDocument();                         // the file-up icon
    const order = Array.from(topbar().children).map((el) => el.className || el.tagName.toLowerCase());
    expect(order.indexOf("snapshot-select")).toBeLessThan(order.indexOf("btn topbar-upload"));
    expect(order.indexOf("btn topbar-upload")).toBeLessThan(order.indexOf("topbar-spacer"));
    expect(order.indexOf("topbar-spacer")).toBeLessThan(order.indexOf("user-menu"));
    expect(headerPicker()).toHaveAttribute("accept", ".zip,application/zip");
    expect(headerPicker()).toHaveAttribute("tabindex", "-1");                        // the button is the one tab stop
    // the Overview has no upload card any more
    await screen.findByText("Package check");
    expect(document.querySelector(".panel.home-upload, .dropzone")).toBeNull();
  });

  it("is not shown on the empty Overview: the welcome keeps its own big button", async () => {
    fakeBackend({ "GET /auth/me": { body: USER }, "GET /snapshots": { body: [] } });
    renderAt();
    const welcome = (await screen.findByRole("heading", { name: "Welcome to TwinSight" })).closest("section")!;
    expect(within(welcome).getByLabelText("Choose network package").closest("label")).toHaveTextContent("Choose a ZIP file");
    expect(screen.queryByRole("button", { name: "Upload a network package" })).toBeNull();
    expect(topbar().querySelector("input[type=file]")).toBeNull();
  });

  it("choosing a .zip runs the same upload and check: the strip shows Uploading, then the new snapshot and its result", async () => {
    let finish!: () => void;
    const calls = backend(() => new Promise<Route>((resolve) => { finish = () => resolve({ status: 201, body: detail(second) }); }));
    renderAt();
    await screen.findByText("Package check");
    const user = userEvent.setup();
    await user.upload(headerPicker(), zip());
    // the same request as the card: POST /snapshots with the file as multipart form data
    const post = calls.find((c) => c.method === "POST" && c.path === "/snapshots")!;
    expect((post.init.body as FormData).get("file")).toMatchObject({ name: "campus-west.zip" });
    const strip = screen.getByRole("list", { name: "Progress" });
    expect(within(strip).getByText("Uploading").closest("li")).toHaveClass("step-running");
    expect(screen.getByRole("button", { name: "Uploading and checking…" })).toBeDisabled();
    finish();
    const result = await screen.findByText("Uploaded campus-west.zip. The package check passed; you can now run the analysis.");
    expect(result.closest(".home-upload-result")).toBeInTheDocument();              // where the card used to be
    expect(result).toHaveAttribute("role", "status");
    await waitFor(() => expect(screen.getByRole("combobox", { name: "Snapshot" })).toHaveValue("5"));   // the new one is selected
    expect(screen.getByRole("button", { name: "Upload a network package" })).toBeEnabled();
    expect(calls.filter((c) => c.method === "GET" && c.path === "/snapshots").length).toBeGreaterThan(1);   // list reloaded
  });

  it("a refused upload is reported in the same place, as an alert", async () => {
    backend({ status: 422, body: { detail: "The package has no manifest." } });
    renderAt();
    await screen.findByText("Package check");
    await userEvent.setup().upload(headerPicker(), zip("broken.zip"));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Upload refused: The package has no manifest.");
    expect(alert.closest(".home-upload-result")).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Progress" })?.querySelector(".step-running") ?? null).toBeNull();
  });

  it("a file that is not a .zip is refused before anything is sent", async () => {
    const calls = backend();
    renderAt();
    await screen.findByText("Package check");
    await userEvent.setup({ applyAccept: false }).upload(headerPicker(), new File(["x"], "notes.txt", { type: "text/plain" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Choose a .zip network package.");
    expect(calls.some((c) => c.method === "POST")).toBe(false);
  });

  it("from another page it opens the Overview, where the strip and the result appear; leaving clears the message", async () => {
    backend();
    renderAt("/alerts");
    await screen.findByRole("button", { name: "Upload a network package" });
    const user = userEvent.setup();
    await user.upload(headerPicker(), zip());
    expect(await screen.findByRole("heading", { name: "Overview" })).toBeInTheDocument();
    expect(await screen.findByText(/Uploaded campus-west\.zip/)).toBeInTheDocument();
    await user.click(screen.getByRole("link", { name: "Alerts" }));
    await user.click(screen.getByRole("link", { name: "Overview" }));
    await screen.findByText("Package check");
    expect(screen.queryByText(/Uploaded campus-west\.zip/)).toBeNull();
  });

  it("shows a short label on wide screens and the icon alone on narrow ones (name kept)", () => {
    const narrow = topbarCss.slice(topbarCss.indexOf("@media (max-width: 1100px)"));
    expect(narrow).toMatch(/\.topbar \.topbar-upload-label \{ position: absolute; width: 1px; height: 1px; overflow: hidden; clip:/);
    expect(topbarCss.slice(0, topbarCss.indexOf("@media"))).not.toMatch(/topbar-upload-label/);
  });
});

/** "…you can now run the analysis." describes ONE stage: the uploaded snapshot before its first run. Once a run exists
 *  (queued, running or finished) the progress strip and the Analysis card say what is happening, and the message goes. */
describe("the upload result is stage-aware", () => {
  const PASSED = "Uploaded campus-west.zip. The package check passed; you can now run the analysis.";
  const runInfo = (id: number, status: string) => ({ id, status, started_at: "2026-12-13T09:05:00",
    finished_at: status === "done" ? "2026-12-13T09:06:00" : null, error: null, parse_gate: null });
  const fullRun = (id: number, snapshotId: number, status: string) => ({ ...runInfo(id, status), snapshot_id: snapshotId, kind: "original" });
  /** The uploaded snapshot (5) answers with whatever run the test says its overview knows about. */
  function stageBackend(opts: { overviewRun?: () => ReturnType<typeof runInfo> | null; extra?: Record<string, Route | (() => Route)> } = {}) {
    let uploaded = false;
    return fakeBackend({
      "GET /auth/me": { body: USER },
      "GET /snapshots": () => ({ body: uploaded ? [second, first] : [first] }),
      "GET /snapshots/4": { body: detail(first) }, "GET /snapshots/4/overview": { body: overview(first) },
      "GET /snapshots/5": { body: detail(second) },
      "GET /snapshots/5/overview": () => {
        const known = opts.overviewRun?.() ?? null;
        return { body: { ...overview(second), latest_run: known, runs_total: known ? 1 : 0 } };
      },
      "GET /alerts": { body: [] },
      "POST /snapshots": () => { uploaded = true; return { status: 201, body: detail(second) }; },
      ...opts.extra,
    });
  }
  async function uploadFromHeader() {
    renderAt();
    await screen.findByText("Package check");
    const user = userEvent.setup();
    await user.upload(headerPicker(), zip());
    await waitFor(() => expect(screen.getByRole("combobox", { name: "Snapshot" })).toHaveValue("5"));
    return user;
  }

  it("is shown, with its text unchanged, while the uploaded snapshot has no analysis run", async () => {
    stageBackend();
    await uploadFromHeader();
    expect(await screen.findByText(PASSED)).toHaveAttribute("role", "status");
    expect(screen.getByRole("button", { name: "Run analysis" })).toBeEnabled();
  });

  it("goes as soon as a run is started, before the overview has caught up with it", async () => {
    stageBackend({ extra: {                                   // the overview keeps answering "no run yet"
      "POST /snapshots/5/analyse": { status: 202, body: fullRun(21, 5, "queued") },
      "GET /runs/21": { body: fullRun(21, 5, "running") } } });
    const user = await uploadFromHeader();
    expect(await screen.findByText(PASSED)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Run analysis" }));
    expect(await screen.findByText(/Run #21 is/)).toBeInTheDocument();                 // the Analysis card takes over
    expect(screen.queryByText(/Uploaded campus-west\.zip/)).toBeNull();
    expect(document.querySelector(".home-upload-result")).toBeNull();                  // no empty row left behind
  });

  it.each(["queued", "running", "done", "failed"])("is not shown when the snapshot's overview already reports a %s run", async (status) => {
    stageBackend({ overviewRun: () => runInfo(33, status), extra: { "GET /runs/33": { body: fullRun(33, 5, status) } } });
    await uploadFromHeader();
    expect(await screen.findByText(/Run #33/)).toBeInTheDocument();
    expect(screen.queryByText(/Uploaded campus-west\.zip/)).toBeNull();
    expect(document.querySelector(".home-upload-result")).toBeNull();
  });

  it("stays gone after the run that was started finishes and the overview reports it", async () => {
    let known: ReturnType<typeof runInfo> | null = null;
    stageBackend({ overviewRun: () => known, extra: {
      "POST /snapshots/5/analyse": () => { known = runInfo(21, "done"); return { status: 202, body: fullRun(21, 5, "queued") }; },
      "GET /runs/21": { body: fullRun(21, 5, "done") } } });
    const user = await uploadFromHeader();
    expect(await screen.findByText(PASSED)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Run analysis" }));
    expect(await screen.findByRole("button", { name: "Run analysis again" })).toBeInTheDocument();   // finished
    expect(screen.queryByText(/Uploaded campus-west\.zip/)).toBeNull();
  });

  it("belongs to the uploaded snapshot: not shown over another snapshot, back when returning to it before any run", async () => {
    stageBackend();
    const user = await uploadFromHeader();
    expect(await screen.findByText(PASSED)).toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: "Snapshot" }), "4");
    await screen.findByRole("button", { name: "Run analysis" });                       // snapshot 4 has loaded
    expect(screen.queryByText(/Uploaded campus-west\.zip/)).toBeNull();
    await user.selectOptions(screen.getByRole("combobox", { name: "Snapshot" }), "5");
    expect(await screen.findByText(PASSED)).toBeInTheDocument();
  });

  it("a blocked package's message is a different stage and is left alone", async () => {
    stageBackend({ extra: { "POST /snapshots": { status: 201, body: detail(second, "blocked") },
      "GET /snapshots": { body: [second, first] } } });
    await uploadFromHeader();
    expect(await screen.findByText("Uploaded campus-west.zip, but the package check found critical issues (see below).")).toBeInTheDocument();
  });
});
