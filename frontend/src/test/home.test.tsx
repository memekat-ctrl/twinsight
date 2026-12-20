/** Home: upload, package check vs Batfish parsing, live analysis, older-run labelling, retry rules,
 * and polling that stops (in the UI only) when another snapshot is selected. */
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it } from "vitest";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { pollSettings } from "../pages/home/hooks";
import { fakeBackend } from "./fakeBackend";
import { FORBIDDEN_ON_SCREEN, visibleText } from "./plainLanguage";

/** One count in the results strip ("24 passed"): its number is bold, so the text spans two elements. */
const countItem = (text: string) => (_: string, el: Element | null) => el?.tagName === "LI" && el.textContent === text;

const USER = { id: 1, email: "maria@example.com", role: "admin" };
const SUMMARY = { devices: 12, configs: 12, cables: 11, access_requirements: 17, service_requirements: 3,
                  interface_requirements: 6, service_records: 3, interface_records: 6 };
const listItem = (id: number, status = "ready") => ({ id, name: `Snapshot ${id}`, synthetic: true, status, uploaded_at: "2026-10-20T08:00:00" });
const detail = (id: number, status = "ready", issues: unknown[] = []) => ({
  ...listItem(id, status), company_label: "Demo Company", captured_at: null, package_hash: "abc", owner_id: 1, format_version: "1",
  package_check: { result: status, summary: SUMMARY, issues, note: "Static package check only." },
});
const gate = (problems: unknown[] = []) => ({ gate: problems.length ? "blocked" : "passed", files_read: 12, cables_read: 11, known_warnings: 1, problems });
const runInfo = (id: number, status: string, extra: object = {}) => ({
  id, status, started_at: "2026-10-20T08:00:00", finished_at: status === "done" ? "2026-10-20T08:01:00" : null,
  error: null, parse_gate: { ...gate(), problems: 0 }, ...extra });
const run = (id: number, snapshot: number, status: string, extra: object = {}) => ({
  id, snapshot_id: snapshot, kind: "original", status, started_at: "2026-10-20T08:00:00", finished_at: null,
  parse_gate: status === "queued" ? null : gate(), error: null, ...extra });
function overview(id: number, opts: { status?: string; latest?: object | null; results?: object | null; open?: number } = {}) {
  const results = opts.results ?? null;
  return {
    snapshot: { id, name: `Snapshot ${id}`, company_label: "Demo Company", synthetic: true, status: opts.status ?? "ready" },
    package_check: { result: opts.status ?? "ready", summary: SUMMARY, errors: 0, warnings: 0 },
    runs_total: opts.latest ? 1 : 0, latest_run: opts.latest ?? null, results_run: results,
    requirements: results ? { total: { pass: 24, fail: 1, unknown: 1 }, by_kind: { access: { pass: 15, fail: 1, unknown: 1 },
                                                                                   service: { pass: 3, fail: 0, unknown: 0 },
                                                                                   interface: { pass: 6, fail: 0, unknown: 0 } },
                              coverage: { sample: 17, recorded: 9 } } : null,
    findings: results ? { total: opts.open ?? 1, open: opts.open ?? 1, by_type: { policy_deny: 1 },
                          latest: (opts.open ?? 1) === 0 ? [] : [{ id: 50, type: "policy_deny", title: "Required access blocked by a firewall policy",
                                     summary: "REQ-05: APP-S → DB-S TCP/1433 is blocked at I-FW by policy 40.", device: "I-FW",
                                     requirement_codes: ["REQ-05"], review_status: "open" }] } : null,
    note: null,
  };
}

function renderHome() {
  return render(<MemoryRouter initialEntries={["/"]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
}

beforeEach(() => { pollSettings.intervalMs = 10; });

describe("Home: empty state and upload", () => {
  it("greets a new user with the centred welcome: one button, no strip, no drop zone", async () => {
    fakeBackend({ "GET /auth/me": { body: USER }, "GET /snapshots": { body: [] } });
    renderHome();
    expect(await screen.findByRole("heading", { name: "Welcome to TwinSight" })).toBeInTheDocument();
    expect(screen.getByText("Upload a network package to get started.")).toBeInTheDocument();
    expect(screen.getByLabelText("Choose network package").closest("label")).toHaveTextContent("Choose a ZIP file");
    expect(screen.queryByRole("list", { name: "Progress" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Upload & validate" })).toBeNull();
    expect(document.querySelector(".dropzone, .panel.home-upload")).toBeNull();
  });

  it("uploads, selects the new snapshot and shows its package check", async () => {
    let uploaded = false;
    const calls = fakeBackend({
      "GET /auth/me": { body: USER },
      "GET /snapshots": () => ({ body: uploaded ? [listItem(5)] : [] }),
      "POST /snapshots": () => { uploaded = true; return { status: 201, body: detail(5) }; },
      "GET /snapshots/5": { body: detail(5) },
      "GET /snapshots/5/overview": { body: overview(5) },
    });
    renderHome();
    const user = userEvent.setup();
    await user.upload(await screen.findByLabelText("Choose network package"), new File(["zip"], "demo.zip", { type: "application/zip" }));
    expect(screen.getByText("demo.zip")).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Progress" })).toBeNull();            // still the welcome: no strip yet
    await user.click(screen.getByRole("button", { name: "Upload & validate" }));
    expect(await screen.findByText(/The package check passed/)).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Welcome to TwinSight" })).toBeNull();   // the welcome is gone
    expect(screen.getByRole("list", { name: "Progress" })).toBeInTheDocument();    // the strip stays at the top from here on
    expect(await screen.findByText("Ready for analysis")).toBeInTheDocument();
    expect(screen.queryByText(/Batfish parsing is checked separately/)).not.toBeInTheDocument(); // removed by design
    expect(screen.getByRole("button", { name: "Run analysis" })).toBeEnabled();
    expect(calls.find((c) => c.method === "POST" && c.path === "/snapshots")!.init.body).toBeInstanceOf(FormData);
  });

  it("refuses a file that is not a .zip before uploading", async () => {
    fakeBackend({ "GET /auth/me": { body: USER }, "GET /snapshots": { body: [] } });
    renderHome();
    await userEvent.setup({ applyAccept: false }).upload(await screen.findByLabelText("Choose network package"),
      new File(["x"], "notes.txt", { type: "text/plain" }));
    expect(screen.getByRole("alert")).toHaveTextContent("Choose a .zip network package.");
    expect(screen.queryByRole("button", { name: "Upload & validate" })).toBeNull();    // nothing chosen, nothing to upload
  });

  it("shows the backend's reason when an upload is refused", async () => {
    fakeBackend({ "GET /auth/me": { body: USER }, "GET /snapshots": { body: [] },
                  "POST /snapshots": { status: 400, body: { detail: "The archive contains a path outside the package." } } });
    renderHome();
    const user = userEvent.setup();
    await user.upload(await screen.findByLabelText("Choose network package"), new File(["z"], "bad.zip"));
    await user.click(screen.getByRole("button", { name: "Upload & validate" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Upload refused: The archive contains a path outside the package.");
  });
});

describe("Home: package check is separate from Batfish", () => {
  it("a blocked package lists its issues and offers no analysis, only re-upload", async () => {
    fakeBackend({
      "GET /auth/me": { body: USER }, "GET /snapshots": { body: [listItem(2, "blocked")] },
      "GET /snapshots/2": { body: detail(2, "blocked", [{ severity: "error", code: "missing_config", message: "Config for SW2 is missing.", file: "network/configs/sw2.cfg" }]) },
      "GET /snapshots/2/overview": { body: overview(2, { status: "blocked" }) },
    });
    renderHome();
    expect(await screen.findByText("Config for SW2 is missing.")).toBeInTheDocument();
    expect(screen.getByText(/Blocked: 1 critical issue/)).toBeInTheDocument();
    expect(screen.getByText(/Fix these in the package and upload it again/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Run analysis/ })).not.toBeInTheDocument();
    expect(within(screen.getByRole("list", { name: "Progress" })).getByText("Check").closest("li")).toHaveClass("step-problem");
  });

  it("a passed package check can still be stopped by Batfish parsing: no retry, upload again", async () => {
    const problems = [{ code: "file_not_parsed", message: "i-fw.cfg was not parsed (status FAILED)." }];
    fakeBackend({
      "GET /auth/me": { body: USER }, "GET /snapshots": { body: [listItem(3)] },
      "GET /snapshots/3": { body: detail(3) },
      "GET /snapshots/3/overview": { body: overview(3, { latest: runInfo(7, "blocked", { parse_gate: { ...gate(problems), problems: 1 } }) }) },
      "GET /runs/7": { body: run(7, 3, "blocked", { parse_gate: gate(problems) }) },
    });
    renderHome();
    expect(await screen.findByText("Ready for analysis")).toBeInTheDocument(); // package check passed...
    expect(await screen.findByText("i-fw.cfg was not parsed (status FAILED).")).toBeInTheDocument(); // ...Batfish did not
    expect(screen.getByText("Why the analysis stopped")).toBeInTheDocument();
    expect(screen.getByText(/upload the package again/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Run analysis/ })).not.toBeInTheDocument();
  });
});

describe("Home: running the analysis", () => {
  it("starts, follows the run live, and then leads to Review", async () => {
    let checks = 0;
    let finished = false;
    fakeBackend({
      "GET /auth/me": { body: USER }, "GET /snapshots": { body: [listItem(4)] },
      "GET /snapshots/4": { body: detail(4) },
      "GET /snapshots/4/overview": () => ({ body: finished
        ? overview(4, { latest: runInfo(9, "done"), results: runInfo(9, "done"), open: 1 }) : overview(4) }),
      "POST /snapshots/4/analyse": { status: 202, body: run(9, 4, "queued") },
      "GET /runs/9/findings": { body: [{ id: 50, run_id: 9, type: "policy_deny", title: "Required access blocked by a firewall policy",
        summary: "REQ-05: APP-S → DB-S TCP/1433 is blocked at I-FW by policy 40.", device: "I-FW", grouping_key: null,
        review_status: "open", requirement_codes: ["REQ-05"] }] },
      "GET /findings/50": { body: { id: 50, run_id: 9, type: "policy_deny", title: "t", summary: "s", device: "I-FW", grouping_key: null,
        review_status: "open", requirement_codes: ["REQ-05"], evidence: { flow: { src: "10.0.30.5", dst: "10.0.40.7", protocol: "tcp", port: 1433 } } } },
      "GET /runs/9": () => {
        checks += 1;
        if (checks >= 3) { finished = true; return { body: { ...run(9, 4, "done"), finished_at: "2026-10-20T08:01:00" } }; }
        return { body: run(9, 4, "running") };
      },
    });
    renderHome();
    await userEvent.setup().click(await screen.findByRole("button", { name: "Run analysis" }));
    expect(await screen.findByText(/Run #9 is (waiting to start|running)/)).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "Results of run #9" })).toBeInTheDocument();
    const latestList = await screen.findByRole("list", { name: "Open findings, newest first" });
    expect(within(latestList).getByRole("link")).toHaveAttribute("href", "/alerts/50");
    expect(within(latestList).getByRole("link")).toHaveTextContent("Policy blockI-FW10.0.30.5 → 10.0.40.7REQ-05");
    // "done" = analysis finished, NOT "everything passed": Review is the next step because findings exist
    const review = within(screen.getByRole("list", { name: "Progress" })).getByText("Review").closest("li")!;
    expect(review).toHaveAttribute("aria-current", "step");
    expect(review).toHaveTextContent("1 open finding to review");
    expect(screen.getByText(countItem("1 failed"))).toBeInTheDocument();
    expect(visibleText()).not.toMatch(FORBIDDEN_ON_SCREEN);              // plain language: no engine/model/fixture words
  });

  it("a failed run shows its reason and may be retried (the backend allows it)", async () => {
    fakeBackend({
      "GET /auth/me": { body: USER }, "GET /snapshots": { body: [listItem(6)] }, "GET /snapshots/6": { body: detail(6) },
      "GET /snapshots/6/overview": { body: overview(6, { latest: runInfo(12, "failed", { error: "ConnectionError: the analysis engine is not reachable" }) }) },
      "GET /runs/12": { body: run(12, 6, "failed", { error: "ConnectionError: the analysis engine is not reachable", parse_gate: null }) },
    });
    renderHome();
    expect(await screen.findByText(/Reason: ConnectionError: the analysis engine is not reachable/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Run analysis again" })).toBeEnabled();
  });

  it("shows the backend's refusal when a run cannot start", async () => {
    fakeBackend({
      "GET /auth/me": { body: USER }, "GET /snapshots": { body: [listItem(8)] }, "GET /snapshots/8": { body: detail(8) },
      "GET /snapshots/8/overview": { body: overview(8) },
      "POST /snapshots/8/analyse": { status: 409, body: { detail: "An analysis of this snapshot is already in progress." } },
    });
    renderHome();
    await userEvent.setup().click(await screen.findByRole("button", { name: "Run analysis" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("already in progress");
  });
});

describe("Home: older results are labelled", () => {
  it("names the older run and keeps the latest run's failure visible", async () => {
    fakeBackend({
      "GET /auth/me": { body: USER }, "GET /snapshots": { body: [listItem(9)] }, "GET /snapshots/9": { body: detail(9) },
      "GET /snapshots/9/overview": { body: overview(9, { latest: runInfo(4, "failed", { error: "The analysis engine timed out" }), results: runInfo(3, "done") }) },
      "GET /runs/4": { body: run(4, 9, "failed", { error: "The analysis engine timed out" }) },
    });
    renderHome();
    expect(await screen.findByRole("heading", { name: "Results of run #3" })).toBeInTheDocument();
    expect(screen.getByRole("note")).toHaveTextContent("older run (#3)");
    expect(screen.getByRole("note")).toHaveTextContent("latest run (#4) is failed");
    expect(await screen.findByText(/Run #4 failed/)).toBeInTheDocument();
    expect(screen.getByText(/Reason: The analysis engine timed out/)).toBeInTheDocument();
  });
});

describe("Home: switching snapshots", () => {
  it("stops watching the previous snapshot's run without saying it was cancelled", async () => {
    let checksOfRun11 = 0;
    fakeBackend({
      "GET /auth/me": { body: USER }, "GET /snapshots": { body: [listItem(1), listItem(2)] },
      "GET /snapshots/1": { body: detail(1) }, "GET /snapshots/2": { body: detail(2) },
      "GET /snapshots/1/overview": { body: overview(1, { latest: runInfo(11, "running") }) },
      "GET /snapshots/2/overview": { body: overview(2) },
      "GET /runs/11": () => { checksOfRun11 += 1; return { body: run(11, 1, "running") }; },
    });
    renderHome();
    expect(await screen.findByText(/Run #11 is running/)).toBeInTheDocument();
    expect(within(screen.getByRole("region", { name: "Analysis" }))
      .getByRole("progressbar", { name: "Analysis in progress" })).not.toHaveAttribute("aria-valuenow");
    await waitFor(() => expect(checksOfRun11).toBeGreaterThan(1)); // polling is live
    await userEvent.setup().selectOptions(screen.getByRole("combobox", { name: "Snapshot" }), "2");
    expect(await screen.findByRole("button", { name: "Run analysis" })).toBeInTheDocument();
    const afterSwitch = checksOfRun11;
    await new Promise((r) => setTimeout(r, 120)); // ~12 polling intervals
    expect(checksOfRun11).toBe(afterSwitch);
    expect(screen.queryByText(/Run #11/)).not.toBeInTheDocument();
    expect(screen.queryByRole("progressbar", { name: "Analysis in progress" })).not.toBeInTheDocument();
    expect(screen.queryByText(/cancel/i)).not.toBeInTheDocument();
  });
});


describe("Home: a run that is already over when first checked", () => {
  function quickRunBackend(opts: { overviewStaysStale?: boolean; firstRunCheckFails?: boolean } = {}) {
    let overviewCalls = 0;
    let runChecks = 0;
    const calls = fakeBackend({
      "GET /auth/me": { body: USER }, "GET /snapshots": { body: [listItem(4)] }, "GET /snapshots/4": { body: detail(4) },
      "GET /snapshots/4/overview": () => {
        overviewCalls += 1;
        const stale = overviewCalls === 1 || opts.overviewStaysStale;
        return { body: stale ? overview(4, { latest: runInfo(9, "running") })
                             : overview(4, { latest: runInfo(9, "done"), results: runInfo(9, "done"), open: 1 }) };
      },
      "GET /runs/9": () => {
        runChecks += 1;
        if (opts.firstRunCheckFails && runChecks === 1) return { status: 500, body: {} };
        return { body: { ...run(9, 4, "done"), finished_at: "2026-10-20T08:01:00" } };
      },
    });
    return { calls, overviewCount: () => overviewCalls };
  }

  it("loads the results when the first check already says finished (quick run)", async () => {
    const backend = quickRunBackend();
    renderHome();
    expect(await screen.findByRole("heading", { name: "Results of run #9" })).toBeInTheDocument();
    expect(screen.getByText(/Run #9 finished/)).toBeInTheDocument();
    expect(screen.queryByRole("progressbar", { name: "Analysis in progress" })).not.toBeInTheDocument();
    expect(backend.overviewCount()).toBe(2); // the initial overview + exactly one refresh
  });

  it("never loops when the overview stays out of date", async () => {
    const backend = quickRunBackend({ overviewStaysStale: true });
    renderHome();
    expect(await screen.findByText(/Run #9 finished/)).toBeInTheDocument();
    await waitFor(() => expect(backend.overviewCount()).toBe(2));
    await new Promise((r) => setTimeout(r, 150)); // many polling intervals
    expect(backend.overviewCount()).toBe(2);
  });

  it("loads the results after retrying a failed status check", async () => {
    quickRunBackend({ firstRunCheckFails: true });
    renderHome();
    const alert = await screen.findByText(/Could not check the run/);
    await userEvent.setup().click(within(alert).getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("heading", { name: "Results of run #9" })).toBeInTheDocument();
  });

  it("loads the results when returning to Home after the run ended elsewhere", async () => {
    let finished = false;
    let overviewCalls = 0;
    fakeBackend({
      "GET /auth/me": { body: USER }, "GET /snapshots": { body: [listItem(4)] }, "GET /snapshots/4": { body: detail(4) },
      "GET /snapshots/4/overview": () => {
        overviewCalls += 1;
        // the overview fetched before leaving Home still says "running"; it is only refreshed on request
        return { body: overviewCalls > 1 ? overview(4, { latest: runInfo(9, "done"), results: runInfo(9, "done"), open: 1 })
                                         : overview(4, { latest: runInfo(9, "running") }) };
      },
      "GET /runs/9": () => ({ body: finished ? { ...run(9, 4, "done"), finished_at: "2026-10-20T08:01:00" } : run(9, 4, "running") }),
    });
    renderHome();
    expect(await screen.findByText(/Run #9 is running/)).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole("link", { name: "Alerts" }));          // leave Home: watching stops
    finished = true;                                                         // the run ends meanwhile
    await user.click(screen.getByRole("link", { name: "Overview" }));            // come back
    expect(await screen.findByRole("heading", { name: "Results of run #9" })).toBeInTheDocument();
  });
});

describe("Home: wording when a run has no findings", () => {
  it("does not claim everything passed, and keeps the pass/fail/unknown counts", async () => {
    fakeBackend({
      "GET /auth/me": { body: USER }, "GET /snapshots": { body: [listItem(5)] }, "GET /snapshots/5": { body: detail(5) },
      "GET /snapshots/5/overview": { body: overview(5, { latest: runInfo(2, "done"), results: runInfo(2, "done"), open: 0 }) },
    });
    renderHome();
    expect(await screen.findByText(/No findings were generated for this run\./)).toBeInTheDocument();
    expect(screen.queryByText(/behaved as required/)).not.toBeInTheDocument();
    expect(screen.getByText(countItem("24 passed"))).toBeInTheDocument();
    expect(screen.getByText(countItem("1 failed"))).toBeInTheDocument();
    expect(screen.getByText(countItem("1 unknown"))).toBeInTheDocument();
  });
});
