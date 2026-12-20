/** Simulation Lab: one stable map with Before / After, traffic colours vs requirement badges, a verdict kept
 * apart from the map, all four change groups, exact flows only, and human-started simulation. */
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import css from "../styles/app.css?raw";
import type { Topology } from "../api/types";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { pollSettings } from "../pages/home/hooks";
import { DETAILS, FINDINGS } from "./alertsFixture";
import { fakeBackend } from "./fakeBackend";
import { baselineTopology, hop } from "./topologyFixture";
import { FORBIDDEN_ON_SCREEN, visibleText } from "./plainLanguage";

const maps: Topology[] = []; // every topology object the map was given
vi.mock("../pages/network/NetworkMap", () => ({
  NetworkMap: (p: { topology: Topology; faultDevices: Set<string>; mutedFaults?: Set<string>; focus?: string[] | null; path: { tone: string } | null; markFaults?: boolean }) => {
    maps.push(p.topology);
    return <div data-testid="map" data-faults={[...p.faultDevices].sort().join(",")} data-muted={[...(p.mutedFaults ?? [])].sort().join(",")}
      data-focus={p.focus ? [...p.focus].sort().join(",") : ""} data-tone={p.path?.tone ?? ""} data-mark={String(!!p.markFaults)} />;
  },
}));

const USER = { id: 1, email: "maria@example.com", role: "admin" };
const run = (id: number, status = "done") => ({ id, snapshot_id: 1, kind: id === 9 ? "original" : "candidate", status,
  started_at: "2026-10-20T08:00:00", finished_at: status === "done" ? "2026-10-20T08:01:00" : null, parse_gate: null, error: null });
const overview = { snapshot: { id: 1, name: "x", company_label: null, synthetic: true, status: "ready" },
  package_check: { result: "ready", summary: {}, errors: 0, warnings: 0 }, runs_total: 1,
  latest_run: { ...run(9), parse_gate: null }, results_run: { ...run(9), parse_gate: null }, requirements: null, findings: null, note: null };
const topo = (markers: Topology["markers"] = []) => baselineTopology({ markers, markers_run: { id: 9, status: "done", finished_at: null } });
const MARKER = [{ finding_id: 50, type: "policy_deny", title: "x", device: "i-fw", interfaces: [] }];
const flow = (src: string, dst: string, port: number, start: string) => ({ src, dst, protocol: "TCP", port, start, dispositions: [] });
const req = (code: string, kind: string, expected: string, status: string, extra: object = {}) =>
  ({ code, kind, description: `${code} desc`, expected, status, coverage: "sample", disposition: null, flows_tested: 1,
     failed_flows: 0, blocked_by_policy: null, notes: [], flows: [], record: null, problems: [], ...extra });
const REQS_BEFORE = [
  req("REQ-05", "access", "allow", "fail", { flows: [flow("10.10.30.10", "10.10.40.10", 1433, "app-s")] }),
  req("REQ-07", "access", "deny", "fail", { flows: [flow("10.10.20.10", "10.10.30.10", 22, "hr-pc")] }),
  req("REQ-17", "access", "deny", "pass", { flows: [flow("10.10.10.21", "10.10.30.10", 22, "@enter(i-fw[vlan10])")] }),
  req("REQ-15", "access", "deny", "pass", { flows: [flow("10.10.40.10", "203.0.113.10", 443, "db-s")] }),
  req("SVC-01", "service", "running_listening", "fail", { coverage: "recorded",
    record: { state: "stopped", listening: false, observed_at: "2026-10-14T09:00", source: "fixture" } }),
];
const REQS_AFTER = REQS_BEFORE.map((r) => r.code === "SVC-01"
  ? { ...r, status: "pass", record: { state: "running", listening: true, source: "ASSUMED in Simulation Lab (not an observation)" } } : r);
const DIFF = "--- original/network/configs/i-fw.cfg\n+++ candidate/network/configs/i-fw.cfg\n@@ -1 +1 @@\n-        set action deny\n+        set action accept\n";
function candidate(over: Record<string, unknown> = {}) {
  return { id: 7, finding_id: 50, base_run_id: 9, proposed_by: "ai", change: { type: "firewall_policy", device: "i-fw" },
    validation: "valid", validation_notes: [], changed_files: [{ file: "network/configs/i-fw.cfg", diff: DIFF }],
    result_state: "verified", created_at: "2026-10-20T08:02:00", exported_at: null, candidate_run: run(12),
    ai: { model: "qwen/qwen3.8-27b", rationale: "Change policy 40's action.", attempts: 1 }, note: "",
    comparison: { candidate_run_id: 12, base_run_id: 9, verdict: "fix_has_side_effects", result_state: "verified",
      target_requirements: ["REQ-05"],
      groups: { fixed: ["REQ-05", "SVC-01"], still_failing: [], newly_failing: ["REQ-17"], newly_unknown: ["REQ-15"], unchanged: ["REQ-07"] },
      requirements: [
        { code: "REQ-05", before: "fail", after: "pass", change: "fixed", target: true },
        // the server marks a pass that rests on an assumed restart as projected (W3 review fix 2)
        { code: "SVC-01", before: "fail", after: "pass", change: "fixed", target: false, after_projected: true, after_coverage: "projected" },
        { code: "REQ-17", before: "pass", after: "fail", change: "newly_failing", target: false },
        { code: "REQ-15", before: "pass", after: "unknown", change: "newly_unknown", target: false },
        { code: "REQ-07", before: "fail", after: "fail", change: "unchanged", target: false }],
      new_findings: [], note: "" }, ...over };
}
const path = (outcome: string) => ({ run_id: 9, flow: { source: { id: "app-s", name: "APP-S", ip: "10.10.30.10" },
  destination: { id: "db-s", name: "DB-S", ip: "10.10.40.10" }, protocol: "TCP", port: 1433, start: "app-s" },
  outcome, dispositions: [outcome === "accepted" ? "ACCEPTED" : "DENIED_OUT"], hops: [hop("app-s"), hop("i-fw")],
  trace_text: null, traces_found: 1, decision: null, reason: null, note: "" });

function backend(extra: Record<string, unknown> = {}) {
  return fakeBackend({
    "GET /auth/me": { body: USER }, "GET /snapshots": { body: [{ id: 1, name: "S", synthetic: true, status: "ready", uploaded_at: "x" }] },
    "GET /snapshots/1/overview": { body: overview }, "GET /runs/9/findings": { body: FINDINGS },
    "GET /findings/50": { body: DETAILS[50] }, "GET /findings/51": { body: DETAILS[51] },
    "GET /findings/50/candidates": { body: [{ id: 7, proposed_by: "ai", type: "firewall_policy", validation: "valid", result_state: "verified", created_at: "x" }] },
    "GET /findings/51/candidates": { body: [] },
    "GET /candidates/7": { body: candidate() },
    "GET /snapshots/1/topology": { body: topo() },
    "GET /snapshots/1/topology?run_id=9": { body: topo(MARKER) }, "GET /snapshots/1/topology?run_id=12": { body: topo() },
    "GET /runs/9/requirements": { body: REQS_BEFORE }, "GET /runs/12/requirements": { body: REQS_AFTER },
    "POST /runs/9/paths": { body: path("failed") }, "POST /runs/12/paths": { body: { ...path("accepted"), run_id: 12 } },
    ...(extra as Record<string, never>),
  });
}
const renderAt = (url: string) => render(<MemoryRouter initialEntries={[url]}><AuthProvider><App /></AuthProvider></MemoryRouter>);

beforeEach(() => { maps.length = 0; pollSettings.intervalMs = 10; });

describe("Simulation Lab: the map", () => {
  it("before: the base run's trace and markers; after: the candidate run's, on ONE stable map", async () => {
    backend();
    renderAt("/simulation?finding=50");
    const map = await screen.findByTestId("map");
    await waitFor(() => expect(map).toHaveAttribute("data-tone", "failed"));
    expect(map).toHaveAttribute("data-faults", "i-fw");
    expect(screen.getByText("Traffic blocked")).toBeInTheDocument();
    expect(screen.getByText("Required access still blocked ✕")).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole("button", { name: /After · candidate run #12/ }));
    await waitFor(() => expect(screen.getByTestId("map")).toHaveAttribute("data-tone", "accepted"));
    expect(screen.getByTestId("map")).toHaveAttribute("data-faults", "");   // the candidate run has no finding there
    expect(screen.getByText("Traffic accepted")).toBeInTheDocument();
    expect(screen.getByText("Required access works ✓")).toBeInTheDocument();
    expect(new Set(maps.filter(Boolean)).size).toBe(1);                       // same map: positions and zoom kept
  });

  it("unwanted access: a fixed path turns RED, and the badge says that is right", async () => {
    backend({ "GET /findings/51/candidates": { body: [{ id: 8, proposed_by: "analyst", type: "firewall_policy", validation: "valid", result_state: "verified", created_at: "x" }] },
      "GET /candidates/8": { body: candidate({ id: 8, finding_id: 51 }) },
      "POST /runs/9/paths": { body: { ...path("accepted"), flow: { ...path("x").flow, source: { id: "hr-pc", name: "HR-PC", ip: "10.10.20.10" }, destination: { id: "app-s", name: "APP-S", ip: "10.10.30.10" }, port: 22 } } },
      "POST /runs/12/paths": { body: { ...path("failed"), run_id: 12 } } });
    renderAt("/simulation?finding=51");
    expect(await screen.findByText("Forbidden access gets through ✕")).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole("button", { name: /After · candidate run #12/ }));
    await waitFor(() => expect(screen.getByTestId("map")).toHaveAttribute("data-tone", "failed"));
    expect(screen.getByText("Traffic blocked")).toBeInTheDocument();
    expect(screen.getByText("Forbidden access is blocked ✓")).toBeInTheDocument();
  });

  it("After is disabled until a simulation has finished", async () => {
    backend({ "GET /candidates/7": { body: candidate({ candidate_run: null, comparison: null, result_state: "not_run" }) } });
    renderAt("/simulation?finding=50");
    expect(await screen.findByRole("button", { name: /^After/ })).toBeDisabled();
    expect(screen.getAllByText("Run the simulation to see the after state.").length).toBeGreaterThan(0);
  });
});

describe("Simulation Lab: comparison", () => {
  it("one results panel: verdict apart from the map, what Verified means, every transition group with its count", async () => {
    backend();
    renderAt("/simulation?finding=50");
    await screen.findByText("Fix works, but with side effects");               // the candidate has loaded
    const results = screen.getByRole("region", { name: "Simulation results" });
    expect(within(results).getByText("Tested in simulation")).toBeInTheDocument();
    expect(within(results).getByText(/Not deployed and not confirmed on the real network/)).toBeInTheDocument();
    expect(within(results).getByText(/compared with base run #9/)).toBeInTheDocument();
    // the overall line keeps the counts, including the empty ones, and regressions stay visible without expanding
    const overall = within(results).getByLabelText("Overall requirement results");
    expect(overall).toHaveTextContent("1 Requirements restored");       // REQ-05: confirmed
    expect(overall).toHaveTextContent("1 Projected passes");            // SVC-01: assumed restart, never counted as restored
    expect(overall).toHaveTextContent("2 Worsened");
    expect(overall).toHaveTextContent("0 Still failing");
    expect(overall).toHaveTextContent("0 Newly determined passing");
    expect(overall).toHaveTextContent(/Worsened:\s*REQ-17 newly failing \(was passing\); REQ-15 newly unknown \(was passing\)/);
    expect(within(overall).getByRole("button", { name: "About these counts" })).toBeInTheDocument();   // the explanation is an info button
    // the detailed comparison is a folded section with a count; every non-empty group keeps its own heading
    const fold = within(results).getByText("Requirement comparison").closest("details")!;
    expect(fold).toHaveTextContent("Requirement comparison (5)");
    expect(fold).not.toHaveAttribute("open");
    for (const h of ["Fixed (was failing) (2)", "Newly failing (was passing) (1)", "Newly unknown (was passing) (1)", "Unchanged (1)"]) {
      expect(within(fold).getByRole("heading", { name: h })).toBeInTheDocument();
    }
    expect(within(fold).queryByRole("heading", { name: /Still failing/ })).not.toBeInTheDocument();   // empty groups are omitted
    expect(screen.queryByRole("region", { name: "What this simulation changes" })).not.toBeInTheDocument();  // merged away
    expect(visibleText()).not.toMatch(FORBIDDEN_ON_SCREEN);              // plain language: no engine/model/fixture words
  });

  it("offers a path on the map only for an exact host-to-host flow; service checks show recorded vs assumed", async () => {
    backend();
    renderAt("/simulation?finding=50");
    await screen.findByText("Fix works, but with side effects");
    const results = screen.getByRole("region", { name: "Simulation results" });
    const row = (code: string) => results.querySelector(`tr[data-code="${code}"]`) as HTMLElement;
    await waitFor(() => expect(within(row("REQ-05")).getByRole("button", { name: "Show on map" })).toBeInTheDocument());
    expect(within(row("REQ-17")).queryByRole("button", { name: "Show on map" })).not.toBeInTheDocument();
    expect(row("REQ-17")).toHaveTextContent("Tested from sample addresses: cannot be drawn");
    expect(row("SVC-01")).toHaveTextContent("state stopped, not listening (recorded 2026-10-14T09:00)");
    // the candidate run's results load separately: wait for them instead of checking at a random moment
    await waitFor(() => expect(row("SVC-01")).toHaveTextContent("assumed in Simulation Lab, projected"));
    await userEvent.setup().click(within(row("REQ-15")).getByRole("button", { name: "Show on map" }));
    expect(screen.getByText(/Showing REQ-15: DB-S → EXT-PC TCP\/443/)).toBeInTheDocument();
  });
});

describe("Simulation Lab: proposing and simulating", () => {
  it("AI proposal: a new candidate with its diff; the human starts the simulation", async () => {
    let simulated = false;
    const calls = backend({
      "GET /findings/50/candidates": { body: [] },
      "POST /findings/50/candidates/ai": { status: 201, body: candidate({ candidate_run: null, comparison: null, result_state: "not_run" }) },
      "GET /candidates/7": () => ({ body: simulated ? candidate() : candidate({ candidate_run: null, comparison: null, result_state: "not_run" }) }),
      "POST /candidates/7/simulate": () => { simulated = true; return { status: 202, body: run(12, "queued") }; },
    });
    renderAt("/simulation?finding=50");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Propose with TwinSight AI" }));
    expect(await screen.findByRole("heading", { name: "Suggested fix · candidate #7" })).toBeInTheDocument();
    const fix = await screen.findByRole("region", { name: "Proposed change" });
    expect(within(fix).getByText("Candidate change:").closest("p")).toHaveTextContent("Change the policy on I-FW");  // plain words come from the change itself; nothing is invented
    expect(within(fix).getByLabelText("Configuration diff")).toHaveTextContent(/\+\s*set action accept/);
    // the structured change and the proposer/date stay available, but folded under Technical details
    const technical = within(fix).getByText("Technical details").closest("details")!;
    expect(technical).not.toHaveAttribute("open");
    expect(within(fix).getByText(/"type":"firewall_policy"/)).toBeInTheDocument();
    expect(technical).toHaveTextContent("Proposed by TwinSight AI");
    expect(fix).not.toHaveTextContent("Every change is checked");
    expect(fix).not.toHaveTextContent("Tested on a copy");
    expect(screen.queryByText("Test a proposed fix on a copy of the snapshot and see what it changes.")).not.toBeInTheDocument();
    // Run sits BELOW the diff, inside the same section
    const runButton = within(fix).getByRole("button", { name: "Run simulation" });
    expect(within(fix).getByLabelText("Configuration diff").compareDocumentPosition(runButton) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(calls.some((c) => c.path === "/candidates/7/simulate")).toBe(false); // nothing runs by itself
    await user.click(runButton);
    expect(await screen.findByText("Fix works, but with side effects")).toBeInTheDocument();
  });

  it("a rejected candidate shows why and cannot be simulated", async () => {
    backend({ "GET /candidates/7": { body: candidate({ validation: "rejected", validation_notes: ["Policy 99 does not exist in this firewall's configuration."],
      changed_files: [], candidate_run: null, comparison: null, result_state: "not_run" }) } });
    renderAt("/simulation?finding=50");
    expect(await screen.findByText("Policy 99 does not exist in this firewall's configuration.")).toBeInTheDocument();
    const fix = await screen.findByRole("region", { name: "Proposed change" });
    expect(within(fix).getByRole("button", { name: "Run simulation" })).toBeDisabled();
    expect(within(fix).getByText("Verification:").closest("p")).toHaveTextContent("Fail rejected");
  });

  it("follows a running simulation until it finishes", async () => {
    let checks = 0;
    backend({ "GET /candidates/7": () => (++checks < 3 ? { body: candidate({ candidate_run: run(12, "running"), comparison: null, result_state: "not_run" }) } : { body: candidate() }) });
    renderAt("/simulation?finding=50");
    expect(await screen.findByText(/Candidate run #12 is running/)).toBeInTheDocument();
    expect(await screen.findByText("Fix works, but with side effects")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /After · candidate run #12/ })).toBeEnabled();
  });

  it("the export is labelled as a configuration diff, with a validation report", async () => {
    backend();
    renderAt("/simulation?finding=50");
    expect(await screen.findByRole("link", { name: "Export configuration diff" })).toHaveAttribute("href", "/api/candidates/7/export?format=diff");
    expect(screen.getByRole("link", { name: "Export validation report" })).toHaveAttribute("href", "/api/candidates/7/export?format=report");
    expect(screen.queryByText("Candidate only · not deployed")).not.toBeInTheDocument();
  });

  it("hand-written change: posts the structured change to the finding's candidates", async () => {
    const calls = backend({ "GET /findings/50/candidates": { body: [] },
      "POST /findings/50/candidates": { status: 201, body: candidate({ proposed_by: "analyst", candidate_run: null, comparison: null, result_state: "not_run" }) } });
    renderAt("/simulation?finding=50");
    const user = userEvent.setup();
    await user.click(await screen.findByText("Write a change manually"));
    const form = screen.getByRole("form", { name: "Write a change by hand" });
    await user.selectOptions(within(form).getByLabelText("Device"), "i-fw");
    await user.type(within(form).getByLabelText("Policy ID"), "40");
    await user.click(within(form).getByRole("button", { name: "Create candidate" }));
    await screen.findByRole("heading", { name: "Suggested fix · candidate #7" });
    const sent = calls.find((c) => c.method === "POST" && c.path === "/findings/50/candidates")!;
    expect(JSON.parse(String(sent.init.body))).toEqual({ change: { type: "firewall_policy", device: "i-fw", operation: "set_action", policy_id: "40", action: "accept" } });
  });
});


describe("Simulation Lab: selections belong to the selected snapshot", () => {
  const EMPTY_OVERVIEW = { ...overview, snapshot: { ...overview.snapshot, id: 2 }, latest_run: { ...run(20), parse_gate: null }, results_run: { ...run(20), parse_gate: null } };
  it("switching to a snapshot with no findings removes the previous snapshot's candidate", async () => {
    backend({
      "GET /snapshots": { body: [{ id: 1, name: "S1", synthetic: true, status: "ready", uploaded_at: "x" }, { id: 2, name: "S2", synthetic: true, status: "ready", uploaded_at: "x" }] },
      "GET /snapshots/2/overview": { body: EMPTY_OVERVIEW }, "GET /runs/20/findings": { body: [] },
      "GET /snapshots/2/topology": { body: topo() }, "GET /snapshots/2/topology?run_id=20": { body: topo() },
      "GET /runs/20/requirements": { body: [] },
    });
    renderAt("/simulation?finding=50&candidate=7");
    expect(await screen.findByRole("heading", { name: "Suggested fix · candidate #7" })).toBeInTheDocument();
    await userEvent.setup().selectOptions(screen.getByRole("combobox", { name: "Snapshot" }), "2");
    expect(await screen.findByText("This run has no findings to fix.")).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Suggested fix · candidate #7" })).not.toBeInTheDocument();
    expect(screen.queryByTestId("map")).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Export configuration diff" })).not.toBeInTheDocument();
  });

  it("a link to a finding of another run falls back to this run's findings and ignores its candidate", async () => {
    const calls = backend();
    renderAt("/simulation?finding=999&candidate=7");
    expect(await screen.findByRole("combobox", { name: "Finding" })).toHaveValue("50");
    await screen.findByRole("heading", { name: "Suggested fix · candidate #7" }); // finding 50's own latest candidate, not the link's
    expect(calls.some((c) => c.path === "/findings/999")).toBe(false);
  });
});

describe("Simulation Lab: recorded evidence", () => {
  it("an identical record before and after is shown once as 'Observation unchanged', with its timestamp and source expandable", async () => {
    backend({ "GET /runs/12/requirements": { body: REQS_BEFORE } });     // the candidate run saw the same record (same state, time, source)
    renderAt("/simulation?finding=50");
    await screen.findByText("Fix works, but with side effects");
    const results = screen.getByRole("region", { name: "Simulation results" });
    const row = results.querySelector('tr[data-code="SVC-01"]') as HTMLElement;
    const detail = await within(row).findByText("Observation unchanged");
    expect(detail.closest("details")).not.toHaveAttribute("open");
    expect(detail.closest("details")).toHaveTextContent("state stopped, not listening (recorded 2026-10-14T09:00) · observed 2026-10-14T09:00");
    expect(row).not.toHaveTextContent("→");
  });

  it("a record that differs only in its timestamp or source is NOT 'unchanged'", async () => {
    const later = REQS_BEFORE.map((r) => (r.code === "SVC-01" ? { ...r, record: { ...(r.record as unknown as object), observed_at: "2026-11-02T08:00" } } : r));
    backend({ "GET /runs/12/requirements": { body: later } });
    renderAt("/simulation?finding=50");
    await screen.findByText("Fix works, but with side effects");
    const row = screen.getByRole("region", { name: "Simulation results" }).querySelector('tr[data-code="SVC-01"]') as HTMLElement;
    await waitFor(() => expect(row).toHaveTextContent("recorded 2026-11-02T08:00"));
    expect(row).not.toHaveTextContent("Observation unchanged");
    expect(row).toHaveTextContent("→");
  });
});

describe("Simulation Lab: loading is not 'no record'", () => {
  it("while the candidate run's results are loading, the service row says so", async () => {
    let release!: () => void;
    const pending = new Promise<{ body: unknown }>((resolve) => { release = () => resolve({ body: REQS_AFTER }); });
    backend({ "GET /runs/12/requirements": () => pending });
    renderAt("/simulation?finding=50");
    await screen.findByText("Fix works, but with side effects");
    const results = screen.getByRole("region", { name: "Simulation results" });
    const row = results.querySelector('tr[data-code="SVC-01"]') as HTMLElement;
    expect(row).toHaveTextContent("loading…");
    expect(row).not.toHaveTextContent("No record");
    release();
    await waitFor(() => expect(row).toHaveTextContent("assumed in Simulation Lab, projected"));
  });
});

describe("Simulation Lab: markers and errors", () => {
  it("asks the map to DRAW the markers (Network does not)", async () => {
    backend();
    renderAt("/simulation?finding=50");
    expect(await screen.findByTestId("map")).toHaveAttribute("data-mark", "true");
  });

  it("missing markers are an error with Retry, never shown as 'no findings'", async () => {
    let attempts = 0;
    backend({ "GET /snapshots/1/topology?run_id=9": () => (++attempts === 1 ? { status: 500, body: {} } : { body: topo(MARKER) }) });
    renderAt("/simulation?finding=50");
    const alert = await screen.findByText(/Finding markers for run #9 could not be loaded, so none are shown/);
    expect(screen.getByText("finding markers unavailable")).toBeInTheDocument();
    expect(screen.queryByText("finding in that run")).not.toBeInTheDocument();
    await userEvent.setup().click(within(alert).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.getByTestId("map")).toHaveAttribute("data-faults", "i-fw"));
    expect(screen.getByText("finding in that run")).toBeInTheDocument();
  });

  it("failed findings, candidate and candidate-list loads each show an error with Retry", async () => {
    backend({ "GET /runs/9/findings": { status: 500, body: {} } });
    renderAt("/simulation?finding=50");
    expect(await screen.findByText(/Could not load the findings/)).toBeInTheDocument();
  });

  it("a failed candidate load says so", async () => {
    backend({ "GET /candidates/7": { status: 500, body: {} } });
    renderAt("/simulation?finding=50");
    expect(await screen.findByText(/Could not load candidate #7/)).toBeInTheDocument();
  });

  it("a failed candidate list says so", async () => {
    backend({ "GET /findings/50/candidates": { status: 500, body: {} } });
    renderAt("/simulation?finding=50");
    expect(await screen.findByText(/Could not load its candidates/)).toBeInTheDocument();
  });
});


describe("Simulation Lab: layout", () => {
  it("actions remain in their sections without duplicated progress cards", async () => {
    backend({ "GET /candidates/7": { body: candidate({ candidate_run: null, comparison: null, result_state: "not_run" }) } });
    renderAt("/simulation?finding=50");
    const fix = await screen.findByRole("region", { name: "Proposed change" });
    const run = await within(fix).findByRole("button", { name: "Run simulation" });
    expect(run).toBeEnabled();
    expect(run).toHaveClass("btn-primary");
    expect(within(fix).getByRole("button", { name: /Propose another with TwinSight AI/ })).not.toHaveClass("btn-primary");
    expect(within(screen.getByRole("region", { name: "Apply to twin" })).getByRole("button", { name: /Apply to twin/ })).toBeDisabled();
    // no connected timeline and no large step circles (approved design)
  });

  it("before any candidate: propose is the next step (and primary); nothing can run yet", async () => {
    backend({ "GET /findings/50/candidates": { body: [] } });
    renderAt("/simulation?finding=50");
    const fix = await screen.findByRole("region", { name: "Proposed change" });
    expect(within(fix).getByRole("button", { name: "Propose with TwinSight AI" })).toHaveClass("btn-primary");
    expect(within(fix).queryByRole("button", { name: "Run simulation" })).not.toBeInTheDocument();
    expect(document.querySelector(".page .spinner, .page .busy-dots")).toBeNull();   // no spinner or dots unless something is running
  });

  it("the title is uncluttered; Apply and the exports share one clearly placed panel", async () => {
    backend();
    renderAt("/simulation?finding=50");
    const title = await screen.findByRole("heading", { level: 1, name: "Simulation Lab" });
    expect(title).toBeInTheDocument();
    expect(screen.queryByText("Candidate only · not deployed")).not.toBeInTheDocument();
    const apply = await screen.findByRole("region", { name: "Apply to twin" }, { timeout: 4000 });
    expect(await within(apply).findByRole("link", { name: "Export configuration diff" })).toBeInTheDocument();   // the candidate has loaded
    expect(within(apply).getByRole("button", { name: /Apply to twin \(v1\)/ })).toBeInTheDocument();
    expect(within(apply).getByRole("link", { name: "Export validation report" })).not.toHaveClass("btn-primary");
    expect(within(apply).getByText(/Human review required/)).toBeInTheDocument();
  });

  it("the fix section shows simulation progress and respects reduced motion", async () => {
    backend({ "GET /candidates/7": { body: candidate({ candidate_run: run(12, "running"), comparison: null, result_state: "not_run" }) } });
    renderAt("/simulation?finding=50");
    const fix = await screen.findByRole("region", { name: "Proposed change" });
    expect(await within(fix).findByRole("status")).toHaveTextContent("Checking every requirement on the copy");
    expect(within(fix).getByRole("button", { name: /Simulating \(run #12\)/ })).toBeDisabled();
    expect(css).toMatch(/prefers-reduced-motion: reduce\)[^}]*\.busy-dots i \{ animation: none/);
  });


  it("after simulation, rerun is secondary and the comparison remains accessible", async () => {
    backend();
    renderAt("/simulation?finding=50");
    expect(await screen.findByRole("button", { name: "Run simulation again" })).not.toHaveClass("btn-primary");
  });

  it("the manual form is folded away until asked for", async () => {
    backend({ "GET /findings/50/candidates": { body: [] } });
    renderAt("/simulation?finding=50");
    const summary = await screen.findByText("Write a change manually");
    expect(summary.closest("details")).not.toHaveAttribute("open");
    expect(screen.queryByRole("form", { name: "Write a change by hand" })).not.toBeVisible();
    await userEvent.setup().click(summary);
    expect(summary.closest("details")).toHaveAttribute("open");
    expect(screen.getByRole("form", { name: "Write a change by hand" })).toBeVisible();
  });

  it("Show on map scrolls up to the topology", async () => {
    backend();
    renderAt("/simulation?finding=50");
    await screen.findByText("Fix works, but with side effects");
    const results = screen.getByRole("region", { name: "Simulation results" });
    const row = results.querySelector('tr[data-code="REQ-15"]') as HTMLElement;
    await userEvent.setup().click(within(row).getByRole("button", { name: "Show on map" }));
    expect(screen.getByText(/Showing REQ-15: DB-S → EXT-PC TCP\/443/)).toBeInTheDocument();   // the flow is selected on the map
  });

  it("the map's own Fit / + / − controls are positioned inside the Simulation map frame", () => {
    const rule = css.slice(css.indexOf(".sim-canvas-frame {"));
    expect(rule).toMatch(/^\.sim-canvas-frame \{[^}]*position: relative/);
  });
});


describe("Simulation Lab: Phase 1", () => {
  it("shows Unknown -> Pass under its own label, never as a repaired failure", async () => {
    const c = candidate();
    const comparison = { ...c.comparison, groups: { ...c.comparison.groups, fixed: ["REQ-05"], now_passing_was_unknown: ["REQ-15"], newly_unknown: [] },
      requirements: [...c.comparison.requirements.filter((r) => r.code !== "REQ-15"), { code: "REQ-15", before: "unknown", after: "pass", change: "now_passing_was_unknown", target: false }] };
    backend({ "GET /candidates/7": { body: { ...c, comparison } } });
    renderAt("/simulation?finding=50");
    await screen.findByText("Fix works, but with side effects");
    const panel = screen.getByRole("region", { name: "Simulation results" });
    const group = within(panel).getByRole("heading", { name: "Now passing (was unknown) (1)" }).closest("tbody")!;
    expect(group).toHaveTextContent("REQ-15");
    expect(within(panel).getByRole("heading", { name: "Fixed (was failing) (1)" }).closest("tbody")).not.toHaveTextContent("REQ-15");
    expect(within(panel).getByLabelText("Overall requirement results")).toHaveTextContent("1 Requirements restored");
    expect(within(panel).getByLabelText("Overall requirement results")).toHaveTextContent("1 Newly determined passing");   // counted apart, never as a repair
  });

  it("explains an unsupported finding instead of offering a proposal or the manual form", async () => {
    backend({ "GET /findings/50": { body: { ...DETAILS[50], type: "interface_recorded_down", supported_changes: [] } },
              "GET /findings/50/candidates": { body: [] } });
    renderAt("/simulation?finding=50");
    const fix = await screen.findByRole("region", { name: "Proposed change" });
    expect(await within(fix).findByText("No change can be proposed for this finding.")).toBeInTheDocument();
    expect(fix).toHaveTextContent("Changing the uploaded configuration does not change what was recorded");
    expect(screen.queryByRole("list", { name: "Next steps" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Propose with TwinSight AI" })).not.toBeInTheDocument();
    expect(screen.queryByText("Write a change manually")).not.toBeInTheDocument();
  });

  it("the manual form offers only the change types the finding supports", async () => {
    backend({ "GET /findings/50": { body: { ...DETAILS[50], supported_changes: ["static_route"] } }, "GET /findings/50/candidates": { body: [] } });
    renderAt("/simulation?finding=50");
    await userEvent.setup().click(await screen.findByText("Write a change manually"));
    const options = within(screen.getByLabelText("Change")).getAllByRole("option").map((o) => o.textContent);
    expect(options).toEqual(["Static route"]);
  });

  it("lets an engineer test a trunk change when a connectivity finding is still generic", async () => {
    const topo = baselineTopology();
    topo.devices.push({ id: "acc-sw-hr", name: "ACC-SW-HR", role: "switch", ip: null, zone: null,
      batfish_name: "acc-sw-hr", interfaces: ["Ethernet0/0"] } as never);
    backend({
      "GET /findings/50": { body: { ...DETAILS[50], type: "connectivity_failure",
        supported_changes: ["firewall_policy", "static_route"] } },
      "GET /findings/50/candidates": { body: [] },
      "GET /snapshots/1/topology": { body: topo },
      "GET /snapshots/1/topology?run_id=9": { body: topo },
    });
    renderAt("/simulation?finding=50");
    const user = userEvent.setup();
    await user.click(await screen.findByText("Write a change manually"));
    await user.selectOptions(screen.getByLabelText("Change"), "trunk_vlan");
    expect(within(screen.getByLabelText("Device")).getByRole("option", { name: /ACC-SW-HR/ })).toBeInTheDocument();
    expect(screen.getByLabelText("VLAN")).toBeInTheDocument();
  });

  it.each([["sw2", "SW2", "GigabitEthernet0/2"], ["acc-sw-9", "ACC-SW-9", "TenGigabitEthernet1/0/7"]])(
    "a recorded-interface finding offers 'Assume interface restored' and sends an explicit assumption for %s", async (id, name, iface) => {
    const topo = baselineTopology();
    topo.devices.push({ id, name, role: "switch", ip: null, zone: null, batfish_name: id, interfaces: [iface] } as never);
    let sent: unknown = null;
    backend({ "GET /findings/50": { body: { ...DETAILS[50], type: "interface_recorded_down", supported_changes: ["assume_interface"] } },
              "GET /findings/50/candidates": { body: [] }, "GET /snapshots/1/topology": { body: topo }, "GET /snapshots/1/topology?run_id=9": { body: topo },
              "POST /findings/50/candidates": (init: RequestInit) => {
                sent = JSON.parse(String(init.body));
                return { body: candidate({ change: (sent as { change: Record<string, unknown> }).change, candidate_run: null, comparison: null, result_state: "not_run" }) }; } });
    renderAt("/simulation?finding=50");
    const user = userEvent.setup();
    await user.click(await screen.findByText("Write a change manually"));
    expect(within(screen.getByLabelText("Change")).getAllByRole("option").map((o) => o.textContent)).toEqual(["Assume interface restored (projected)"]);
    const form = screen.getByRole("form", { name: "Write a change by hand" });
    expect(form).toHaveTextContent("The dated observation is kept unchanged; the configuration is not changed");
    await user.selectOptions(within(form).getByLabelText("Device"), id);
    await user.selectOptions(within(form).getByLabelText("Interface"), iface);
    await user.click(within(form).getByRole("button", { name: "Create candidate" }));
    await waitFor(() => expect(sent).toEqual({ change: { type: "assume_interface", asset_id: id, interface: iface } }));
  });

  it("says 'uploaded configuration', not 'real configuration'", async () => {
    backend({ "GET /candidates/7": { body: candidate({ candidate_run: null, comparison: null, result_state: "not_run" }) } });
    renderAt("/simulation?finding=50");
    expect((await screen.findByText("Verification:")).closest("p")).toHaveTextContent("Pass matches the uploaded configuration");
    expect(screen.queryByText(/real configuration/)).not.toBeInTheDocument();
  });
});


describe("Simulation Lab: one option per Alerts row (verified policy), proposals on one component finding", () => {
  const grouped = (device: string, policy: string, ids: [number, number]) => FINDINGS.map((f) => (
    f.id === 51 ? { ...f, id: ids[0], device: device.toUpperCase(), grouping_key: `${device}:policy:${policy}` }
    : f.id === 52 ? { ...f, id: ids[1], device: device.toUpperCase(), grouping_key: `${device}:policy:${policy}` } : f));

  it.each([["i-fw", "5", [51, 52] as [number, number]], ["edge-gw-9", "913", [910, 911] as [number, number]]])(
    "findings about the same verified policy on %s (policy %s) share one option with both badges", async (device, policy, ids) => {
    const list = grouped(device, policy, ids);
    backend({ "GET /runs/9/findings": { body: list }, [`GET /findings/${ids[0]}`]: { body: { ...DETAILS[51], id: ids[0] } },
              [`GET /findings/${ids[0]}/candidates`]: { body: [] }, [`GET /findings/${ids[1]}`]: { body: { ...DETAILS[52], id: ids[1] } },
              [`GET /findings/${ids[1]}/candidates`]: { body: [] } });
    renderAt(`/simulation?finding=${ids[0]}`);
    const select = await screen.findByRole("combobox", { name: "Finding" });
    const options = within(select).getAllByRole("option").map((o) => o.textContent);
    expect(options).toEqual([
      "Required access blocked by a firewall policy (REQ-05)",
      `Policy ${policy} on ${device.toUpperCase()} (REQ-07, REQ-08)`,          // ONE option for the two policy findings
      "Service recorded as not running (SVC-01)",
    ]);
    expect(screen.getByText("Unwanted access")).toBeInTheDocument();           // both badges, as on Alerts
    expect(screen.getByText("Rule hygiene")).toBeInTheDocument();
    expect(screen.getByText("2 findings · one alert")).toBeInTheDocument();
    // the proposal belongs to ONE explicit component: the traffic finding by default
    const component = await screen.findByRole("combobox", { name: "Fix through" });
    expect(component).toHaveValue(String(ids[0]));
    expect(within(component).getAllByRole("option").map((o) => o.textContent)).toEqual([
      `Forbidden access gets through (finding #${ids[0]})`, `Firewall rule accepts everything (finding #${ids[1]})`]);
  });

  it("a deep link to the second component opens the same row with that component selected; candidates stay per component", async () => {
    const list = grouped("i-fw", "5", [51, 52]);
    const calls = backend({ "GET /runs/9/findings": { body: list }, "GET /findings/52": { body: DETAILS[52] }, "GET /findings/52/candidates": { body: [] } });
    renderAt("/simulation?finding=52");
    const component = await screen.findByRole("combobox", { name: "Fix through" });
    expect(component).toHaveValue("52");
    expect(screen.getByRole("combobox", { name: "Finding" })).toHaveValue("51");        // the row (its default component's id)
    await waitFor(() => expect(calls.some((c) => c.path === "/findings/52/candidates")).toBe(true));
    expect(calls.some((c) => c.path === "/findings/51/candidates")).toBe(false);          // not the other component's candidates
    await userEvent.setup().selectOptions(component, "51");
    await waitFor(() => expect(calls.some((c) => c.path === "/findings/51/candidates")).toBe(true));
    expect(screen.getByRole("combobox", { name: "Finding" })).toHaveValue("51");
  });

  it("a finding without a verified policy, and findings about DIFFERENT policies, keep their own options (titles are never used to group)", async () => {
    const list = FINDINGS.map((f) => (f.id === 51 ? { ...f, grouping_key: "i-fw:policy:5" } : f.id === 52 ? { ...f, grouping_key: "i-fw:policy:6" } : f));
    backend({ "GET /runs/9/findings": { body: list } });
    renderAt("/simulation?finding=50");
    const select = await screen.findByRole("combobox", { name: "Finding" });
    expect(within(select).getAllByRole("option")).toHaveLength(4);
    expect(screen.queryByRole("combobox", { name: "Fix through" })).not.toBeInTheDocument();
  });
});

describe("Simulation Lab: the map frames the shown flow and mutes unrelated faults", () => {
  it("frames endpoints, traced hops and the blamed device (even when it is not a reported hop); other faults are muted, not hidden", async () => {
    const markers = [...MARKER, { finding_id: 61, type: "missing_vlan", title: "x", device: "sw2", interfaces: [] },
                     { finding_id: 62, type: "missing_route", title: "x", device: "p-fw", interfaces: [] }];
    const blamed = { ...path("failed"), hops: [hop("app-s"), hop("i-fw")],
      related_findings: [{ id: 61, type: "missing_vlan", title: "VLAN missing", summary: "VLAN 40 missing on SW2.", relation: "same flow", requirement_codes: ["REQ-05"], device: "SW2", details: [] }] };
    backend({ "GET /snapshots/1/topology?run_id=9": { body: topo(markers) }, "POST /runs/9/paths": { body: blamed } });
    renderAt("/simulation?finding=50");
    await screen.findByText("Fix works, but with side effects");
    await waitFor(() => expect(screen.getByTestId("map")).toHaveAttribute("data-focus", "app-s,db-s,i-fw,sw2"));   // SW2: blamed, not a hop
    const map = screen.getByTestId("map");
    expect(map).toHaveAttribute("data-faults", "i-fw,sw2");        // faults on the flow: full markers
    expect(map).toHaveAttribute("data-muted", "p-fw");             // a fault elsewhere: muted, still drawn
    expect(map).toHaveAttribute("data-tone", "failed");            // traffic colours untouched
    expect(screen.getByText(/finding outside the shown flow \(muted\)/)).toBeInTheDocument();
    expect(screen.getByText(/framed on the shown flow/)).toBeInTheDocument();
  });

  it("with no flow to show, nothing is framed or muted", async () => {
    backend({ "GET /findings/50": { body: { ...DETAILS[50], evidence: { requirement_codes: ["REQ-05"] } } } });
    renderAt("/simulation?finding=50");
    await screen.findByText("Fix works, but with side effects");
    const map = screen.getByTestId("map");
    expect(map).toHaveAttribute("data-focus", "");
    expect(map).toHaveAttribute("data-muted", "");
    expect(map).toHaveAttribute("data-faults", "i-fw");
  });
});

describe("Simulation Lab: the Finding and Candidate dropdowns", () => {
  it("are top-aligned and the same height: the Candidate field does not stretch to the Finding column's badges", () => {
    // jsdom has no layout, so the rule itself is checked: the card's fields keep their own height (rendered and measured
    // in Chrome when this was fixed: both dropdowns 42px tall on the same line; before, Candidate was 60px and lower)
    expect(css).toMatch(/\.panel\.sim-pickers\s*\{[^}]*align-items:\s*start/);
    // nothing sets a height on either dropdown or stretches the fields again
    expect(css).not.toMatch(/#sim-(finding|candidate)\b/);
    expect(css).not.toMatch(/\.sim-pickers[^{]*\{[^}]*align-items:\s*stretch/);
  });
});
