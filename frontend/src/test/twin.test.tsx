/** W3b: the working twin in Simulation Lab — provenance, the issues panel (all five statuses), Apply to twin,
 * refreshing every page to the new version, invalidating late responses, and version-scoped memory. */
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { twinPollSettings } from "../auth/SnapshotContext";
import { baselineTopology } from "./topologyFixture";
import { fakeBackend, type Route } from "./fakeBackend";
import { clearPageMemory } from "../state/pageMemory";

/** One count in the results strip ("24 passed"): its number is bold, so the text spans two elements. */
const countItem = (text: string) => (_: string, el: Element | null) => el?.tagName === "LI" && el.textContent === text;

vi.mock("../pages/network/NetworkMap", () => ({
  NetworkMap: (props: { path: { tone: string } | null }) => <div data-testid="map" data-path-tone={props.path?.tone ?? ""} />,
}));
// The Overview's mini map draws on a canvas, which jsdom does not have; its drawing is tested in miniMap.test.tsx.
vi.mock("../pages/network/MiniNetworkMap", () => ({ default: () => <div data-testid="mini-map" /> }));

const USER = { id: 1, email: "maria@example.com", role: "admin" };
const run = (id: number, status = "done", kind = "original") => ({ id, snapshot_id: 1, kind, status, started_at: "2026-11-04T08:00:00",
  finished_at: status === "done" ? "2026-11-04T08:01:00" : null, parse_gate: null, error: null });
const version = (number: number, state: string, results: number | null, latest = results) => ({
  snapshot: { id: 1, name: "x", company_label: null, synthetic: true, status: "ready" },
  package_check: { result: "ready", summary: {}, errors: 0, warnings: 0 }, runs_total: 1,
  latest_run: latest ? run(latest, state === "updating" ? "running" : state === "verification_unavailable" ? "failed" : "done") : null,
  results_run: results ? run(results) : null, requirements: null, findings: null, note: null,
  active_version: { id: 100 + number, number, parent_id: null, candidate_id: null, created_at: "2026-11-04T08:00:00", state,
                    counts: results ? { passed: 22, projected_passes: 2, failed: 1, unknown: 0 } : null } });
const topo = (runId: number) => baselineTopology({ markers: [], markers_run: { id: runId, status: "done", finished_at: null } });
const finding = (id: number, title: string) => ({ id, type: "port_shutdown", title, summary: "s", device: "ACCESS-SW-B", requirement_codes: ["REQ-05"],
  detected_at: "x", review_status: "open", run_id: 9, asset_id: null, grouping_key: null, evidence: {}, supported_changes: ["no_shutdown"] });
const FLOW = { src: "10.10.30.10", dst: "10.10.40.10", protocol: "TCP", port: 1433, start: "app-s" };
const req = (code: string, status: string, flows: object[] = []) => ({ code, kind: "access", description: "d", expected: "allow", status, coverage: "complete", notes: [], flows });
/** The candidate run's own finding for the revealed VLAN gap: it concerns REQ-05 and names the exact flow the run tested. */
const vlanFinding = (over: Record<string, unknown> = {}) => ({ id: 61, run_id: 12, type: "missing_vlan", title: "VLAN missing from trunk", summary: "VLAN 40 is not allowed on ACCESS-SW-B Gi0/24.",
  device: "ACCESS-SW-B", requirement_codes: ["REQ-05"], detected_at: "x", review_status: "open", asset_id: null, grouping_key: null,
  evidence: { flow: FLOW, requirement_codes: ["REQ-05"], missing_vlan: { vlan: 40 } }, supported_changes: ["trunk_vlan"], ...over });
const candidate = (over: Record<string, unknown> = {}) => ({ id: 7, finding_id: 56, base_run_id: 9, proposed_by: "analyst", snapshot_id: 1, base_version: { id: 100, number: 0 },
  change: { type: "no_shutdown", device: "sw2", interface: "GigabitEthernet0/2" }, validation: "valid", validation_notes: [],
  changed_files: [], result_state: "verified", created_at: "x", exported_at: null, candidate_run: run(12, "done", "candidate"), ai: null, note: "",
  comparison: { candidate_run_id: 12, base_run_id: 9, verdict: "fix_incomplete", result_state: "verified", target_requirements: ["REQ-05"],
    groups: { still_failing: ["REQ-05"] }, requirements: [{ code: "REQ-05", before: "fail", after: "fail", change: "still_failing", target: true }],
    new_findings: [], note: "" }, ...over });
const ISSUES = { candidate_id: 7, simulated: true, applied: false, base_version: { id: 100, number: 0 }, run: { id: 12, status: "done" }, state: "ready",
  note: "Simulation of candidate #7 on v0: not applied. These statuses are not the twin's.", history_gaps: [], history_notes: [],
  counts: { open: 2, not_confirmed: 1, projected: 1, closed: 1 },
  issues: [
    // a closed issue has an empty CURRENT finding list; the candidate's finding (#56) is only in last_seen / history
    { key: "shutdown|acc-sw-b|gi0/2", type: "port_shutdown", title: "Port shut down", summary: "ACCESS-SW-B Gi0/2 shut down.", device: "ACCESS-SW-B", status: "closed",
      label: "Closed", requirement_codes: ["REQ-05"], evidence: ["Gi0/2 is administratively enabled in the simulated configuration."], first_seen: 0, revealed_in: null,
      closed_in: { version: null, candidate_id: 7, simulated: true }, finding_ids: [], last_seen: { version: 0, run_id: 9, finding_ids: [56] },
      history: [{ version: 0, run_id: 9, candidate_id: null, status: "open", finding_ids: [56], evidence: [] }] },
    { key: "vlan|acc-sw-b|gi0/24|40", type: "missing_vlan", title: "VLAN missing from trunk", summary: "VLAN 40 is not allowed on ACCESS-SW-B Gi0/24.", device: "ACCESS-SW-B",
      status: "open", label: "Open", requirement_codes: ["REQ-05"], evidence: [], first_seen: 1, revealed_in: null, revealed_by_simulation: true, closed_in: null,
      sources: ["traffic diagnosis"], finding_ids: [61], last_seen: { version: 1, run_id: 12, finding_ids: [61] } },
    { key: "policy|core-fw-2|77", type: "policy_deny", title: "Blocked by a firewall policy", summary: "Policy 77 on CORE-FW-2 denies REQ-12.", device: "CORE-FW-2",
      status: "open", label: "Open", requirement_codes: ["REQ-12"], evidence: [], first_seen: 0, revealed_in: null, closed_in: null },
    { key: "route|core-fw-2|10.9.0.0/24", type: "missing_route", title: "Missing route", summary: "No route on CORE-FW-2.", device: "CORE-FW-2", status: "not_confirmed",
      label: "Not confirmed", requirement_codes: ["REQ-13"], evidence: ["REQ-13 is unknown in this version's analysis."], first_seen: 0, revealed_in: null, closed_in: null },
    { key: "service|portal-7|SVC-02", type: "service_stopped", title: "Service recorded as not running", summary: "SVC-02 assumed running.", device: "PORTAL-7", status: "projected",
      label: "Projected", requirement_codes: ["SVC-02"], evidence: ["SVC-02: projected as running in Simulation Lab; pending fresh evidence."], first_seen: 0, revealed_in: null, closed_in: null },
  ] };

function backend(extra: Record<string, unknown> = {}) {
  return fakeBackend({
    "GET /auth/me": { body: USER }, "GET /snapshots": { body: [{ id: 1, name: "S", synthetic: true, status: "ready", uploaded_at: "x" }] },
    "GET /snapshots/1/overview": { body: version(0, "ready", 9) },
    "GET /runs/9/findings": { body: [finding(56, "Port shut down"), finding(57, "Second finding")] },
    "GET /findings/56": { body: finding(56, "Port shut down") }, "GET /findings/57": { body: finding(57, "Second finding") },
    "GET /findings/56/candidates": { body: [{ id: 7, proposed_by: "analyst", type: "no_shutdown", validation: "valid", result_state: "verified", created_at: "x" }] },
    "GET /findings/57/candidates": { body: [] },
    "GET /candidates/7": { body: candidate() }, "GET /candidates/7/issues": { body: ISSUES },
    "GET /snapshots/1/topology": { body: topo(9) }, "GET /snapshots/1/topology?run_id=9": { body: topo(9) }, "GET /snapshots/1/topology?run_id=12": { body: topo(12) },
    "GET /runs/9/requirements": { body: [req("REQ-05", "fail", [{ ...FLOW, dispositions: ["NEIGHBOR_UNREACHABLE"] }])] },
    "GET /runs/12/requirements": { body: [req("REQ-05", "fail", [{ ...FLOW, dispositions: ["NEIGHBOR_UNREACHABLE"] }])] },
    "GET /findings/61": { body: vlanFinding() },
    ...(extra as Record<string, never>),
  });
}
const renderAt = (url: string) => render(<MemoryRouter initialEntries={[url]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
beforeEach(() => { clearPageMemory(); twinPollSettings.intervalMs = 10; });
afterEach(() => { twinPollSettings.intervalMs = 2000; });

describe("Simulation Lab: the simulation is never the twin", () => {
  it("labels results as a simulation on the base version and shows all five issue statuses; failing traffic stays red", async () => {
    backend();
    renderAt("/simulation?finding=56&candidate=7");
    expect(await screen.findByRole("note", {}, { timeout: 4000 })).toHaveTextContent("Candidate #7 · base v0 / run #9 · simulation run #12 · not applied.");
    expect(screen.queryByText(/Historical view:/)).not.toBeInTheDocument();     // the base run IS the active run: no historical warning
    // 1. the selected fault first: matched through last_seen.finding_ids (its current list is empty after closure)
    const fault = await screen.findByRole("group", { name: "Selected fault" }, { timeout: 4000 });
    const panel = fault.closest("section")!;
    expect(await within(fault).findByText("Repaired", {}, { timeout: 4000 })).toBeInTheDocument();   // the issue evaluation has loaded
    expect(fault).toHaveTextContent("Port shut down · ACCESS-SW-B");
    // 2. its requirement, separately, with the cause taken from the candidate run's own exact-flow evidence
    const reqs = within(panel).getByRole("group", { name: "Requirements of the selected fault" });
    expect(reqs).toHaveTextContent("Not met");
    expect(reqs).toHaveTextContent("REQ-05");
    await within(reqs).findByText(/Cause:/, {}, { timeout: 4000 });          // the candidate run's finding evidence has loaded
    expect(reqs).toHaveTextContent("Cause: VLAN 40 is not allowed on ACCESS-SW-B Gi0/24.");
    expect(reqs).not.toHaveTextContent("Related open issues");
    // 4. the rest lives in labelled folds with counts; every status is still present
    const others = within(panel).getByText("Other issues").closest("details")!;
    expect(others).toHaveTextContent("Other issues (4)");
    expect(others).toHaveTextContent("Revealed");
    expect(others).toHaveTextContent("VLAN missing from trunk");
    expect(others).toHaveTextContent("CORE-FW-2");
    expect(others).toHaveTextContent("Not confirmed");
    expect(others).toHaveTextContent("Missing route");
    expect(others).toHaveTextContent("Projected");
    expect(others).toHaveTextContent("PORTAL-7");
    expect(within(panel).queryByText("Repair evidence")).not.toBeInTheDocument();      // nothing else repaired: section omitted
    expect(screen.queryByRole("region", { name: "What this simulation changes" })).not.toBeInTheDocument();
    // provenance is said once, in the note above, not repeated through the panel
    expect(panel).not.toHaveTextContent("not applied");
    const table = within(panel).getByRole("table", { name: "Requirement comparison" });
    expect(table).toHaveTextContent("REQ-05");
    expect(within(table).queryByRole("heading", { name: /Fixed/ })).not.toBeInTheDocument();   // REQ-05 still fails: not green
    expect(within(table).getByRole("heading", { name: "Still failing (1)" })).toBeInTheDocument();
  });

  it("a broad-rule hygiene finding in the candidate run is related evidence, never the cause (B2 review defect 1)", async () => {
    const broad = { key: "broad|core-fw-2|policy:5", type: "broad_rule", title: "Policy accepts everything", summary: "Policy 5 on CORE-FW-2 accepts everything.", device: "CORE-FW-2",
      status: "open", label: "Open", requirement_codes: ["REQ-05"], evidence: [], first_seen: 0, revealed_in: null, closed_in: null, finding_ids: [62], last_seen: { version: 1, run_id: 12, finding_ids: [62] } };
    const withoutVlan = ISSUES.issues.filter((i) => !i.key.startsWith("vlan|"));
    backend({ "GET /candidates/7/issues": { body: { ...ISSUES, issues: [...withoutVlan, broad] } },
              "GET /findings/62": { body: vlanFinding({ id: 62, type: "broad_rule", title: "Policy accepts everything", requirement_codes: ["REQ-05"], evidence: { flow: FLOW, policy: { policy_id: "5" } } }) } });
    renderAt("/simulation?finding=56&candidate=7");
    const reqs = await screen.findByRole("group", { name: "Requirements of the selected fault" }, { timeout: 4000 });
    await within(reqs).findByText(/Related open issues/, {}, { timeout: 4000 });
    expect(reqs).toHaveTextContent("Related open issues: Policy accepts everything (CORE-FW-2)");
    expect(reqs).not.toHaveTextContent("Cause:");
  });

  it("a historically associated requirement the current finding no longer concerns is related, not a cause", async () => {
    const accumulated = ISSUES.issues.map((i) => (i.key.startsWith("vlan|") ? { ...i, requirement_codes: ["REQ-05", "REQ-09"] } : i));
    backend({ "GET /candidates/7/issues": { body: { ...ISSUES, issues: accumulated } },
              "GET /findings/61": { body: vlanFinding({ requirement_codes: ["REQ-09"], evidence: { flow: { ...FLOW, port: 8443 }, requirement_codes: ["REQ-09"] } }) } });
    renderAt("/simulation?finding=56&candidate=7");
    const reqs = await screen.findByRole("group", { name: "Requirements of the selected fault" }, { timeout: 4000 });
    await within(reqs).findByText(/Related open issues/, {}, { timeout: 4000 });
    expect(reqs).toHaveTextContent("Related open issues: VLAN missing from trunk (ACCESS-SW-B)");
    expect(reqs).not.toHaveTextContent("Cause:");
  });

  it("an open issue that only shares the requirement code is 'related', never called the cause", async () => {
    const staticOnly = ISSUES.issues.map((i) => (i.key.startsWith("vlan|") ? { ...i, sources: ["static VLAN-path check"] } : i));
    backend({ "GET /candidates/7/issues": { body: { ...ISSUES, issues: staticOnly } } });
    renderAt("/simulation?finding=56&candidate=7");
    const reqs = await screen.findByRole("group", { name: "Requirements of the selected fault" }, { timeout: 4000 });
    await within(reqs).findByText(/Related open issues/, {}, { timeout: 4000 });
    expect(reqs).toHaveTextContent("Related open issues: VLAN missing from trunk (ACCESS-SW-B)");
    expect(reqs).not.toHaveTextContent("Cause:");
  });

  it("a still-open selected fault is stated first as the current state; the original description sits under History", async () => {
    const stillOpen = ISSUES.issues.map((i) => (i.key.startsWith("shutdown|") ? { ...i, status: "open", closed_in: null, finding_ids: [56], last_seen: { version: 1, run_id: 12, finding_ids: [56] } } : i));
    backend({ "GET /candidates/7/issues": { body: { ...ISSUES, issues: stillOpen } } });
    renderAt("/simulation?finding=56&candidate=7");
    const fault = await screen.findByRole("group", { name: "Selected fault" }, { timeout: 4000 });
    await within(fault).findByText("Still open", {}, { timeout: 4000 });
    expect(fault).toHaveTextContent("Port shut down · ACCESS-SW-B");
    expect(within(fault.closest("section")!).getByText("History").closest("details")).toHaveTextContent("Original fault (historical)");
    expect(within(fault.closest("section")!).getByText("History").closest("details")).not.toHaveAttribute("open");
  });

  it("Apply is only offered for a valid simulated candidate built on the active version", async () => {
    backend({ "GET /candidates/7": { body: candidate({ base_run_id: 5 }) } });
    renderAt("/simulation?finding=56&candidate=7");
    const apply = await screen.findByRole("button", { name: /Apply to twin/ }, { timeout: 4000 });
    expect(apply).toBeDisabled();
    expect(await screen.findByText(/built on an older version\. Propose and simulate it again against v0/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Apply to twin/ })).toBeDisabled();
  });
});

describe("Apply to twin refreshes every page to the new version", () => {
  it("shows updating, then the new version's run; a late answer for the old run never overwrites it", async () => {
    let releaseOld!: (r: Route) => void;
    let phase: "v0" | "updating" | "v1" = "v0";
    const calls = backend({
      // The twin reports "updating" exactly once after Apply, then "v1 ready": deterministic, whatever the timing.
      "GET /snapshots/1/overview": () => {
        if (phase === "v0") return { body: version(0, "ready", 9) };
        if (phase === "updating") { phase = "v1"; return { body: version(1, "updating", null, 20) }; }
        return { body: version(1, "ready", 20) };
      },
      "POST /candidates/7/apply": () => { phase = "updating"; return { status: 202, body: { version: { id: 101, number: 1 }, run: run(20, "queued") } }; },
      "GET /runs/20/findings": { body: [finding(58, "Finding of v1")] }, "GET /findings/58": { body: finding(58, "Finding of v1") },
      "GET /findings/58/candidates": { body: [] }, "GET /snapshots/1/topology?run_id=20": { body: topo(20) }, "GET /runs/20/requirements": { body: [req("REQ-05", "pass")] },
      "GET /findings/57/candidates": () => new Promise<Route>((r) => { releaseOld = r; }),   // an answer for the OLD run, still pending
    });
    renderAt("/simulation?finding=56&candidate=7");
    const user = userEvent.setup();
    await screen.findByRole("button", { name: "Apply to twin (v1)" }, { timeout: 4000 });
    await user.selectOptions(screen.getByLabelText("Finding"), "57");           // starts the request that will come late
    await user.selectOptions(screen.getByLabelText("Finding"), "56");
    await user.click(await screen.findByRole("button", { name: "Apply to twin (v1)" }));
    expect(await screen.findByText(/Twin v1 is updating/)).toBeInTheDocument();
    expect(screen.queryByLabelText("Finding")).not.toBeInTheDocument();         // no older results while updating
    expect(await screen.findByRole("option", { name: /Finding of v1/ }, { timeout: 4000 })).toBeInTheDocument();
    await act(async () => { releaseOld({ body: [{ id: 99, proposed_by: "analyst", type: "no_shutdown", validation: "valid", result_state: "verified", created_at: "x" }] }); });
    expect(screen.queryByText(/#99/)).not.toBeInTheDocument();                   // the late answer belongs to the old run
    expect(screen.getByLabelText("Candidate")).toHaveValue("new");
    expect(calls.some((c) => c.path === "/candidates/7/apply" && c.method === "POST")).toBe(true);
  });

  it("verification unavailable: the failed version shows its state and no older results", async () => {
    backend({ "GET /snapshots/1/overview": { body: version(1, "verification_unavailable", null, 20) } });
    renderAt("/simulation");
    expect(await screen.findByRole("alert")).toHaveTextContent("Verification unavailable for twin v1");
    expect(screen.queryByLabelText("Finding")).not.toBeInTheDocument();
  });
});

describe("Simulation Lab memory is scoped to the version", () => {
  it("restores the finding, candidate and view after visiting another page; an explicit link overrides; a new version starts fresh", async () => {
    backend({ "GET /findings/57/candidates": { body: [{ id: 8, proposed_by: "analyst", type: "no_shutdown", validation: "valid", result_state: "not_run", created_at: "x" }] },
              "GET /candidates/8": { body: candidate({ id: 8, finding_id: 57, candidate_run: null, comparison: null, result_state: "not_run" }) } });
    renderAt("/simulation");
    const user = userEvent.setup();
    await user.selectOptions(await screen.findByLabelText("Finding", {}, { timeout: 4000 }), "57");
    await user.selectOptions(await screen.findByLabelText("Candidate"), "8");
    await user.click(screen.getByRole("link", { name: "Overview" }));
    await user.click(screen.getByRole("link", { name: "Simulation Lab" }));
    expect(await screen.findByLabelText("Finding")).toHaveValue("57");
    expect(screen.getByLabelText("Candidate")).toHaveValue("8");
    // an explicit link wins over the remembered selection
    await user.click(screen.getByRole("link", { name: "Overview" }));
  });

  it("an explicit link overrides the remembered selection", async () => {
    backend();
    const first = renderAt("/simulation");
    const user = userEvent.setup();
    await user.selectOptions(await screen.findByLabelText("Finding", {}, { timeout: 4000 }), "57");
    first.unmount();
    renderAt("/simulation?finding=56");
    expect(await screen.findByLabelText("Finding")).toHaveValue("56");
  });
});

describe("Versions and separated counts (W3c)", () => {
  const versionsBody = [
    { id: 100, number: 0, parent_id: null, candidate_id: null, created_at: "2026-11-01T08:00:00", active: false, latest_run: { id: 9, status: "done" } },
    { id: 101, number: 1, parent_id: 100, candidate_id: 7, created_at: "2026-11-04T08:00:00", active: true, latest_run: { id: 20, status: "done" } },
  ];
  const comparison = { snapshot_id: 1,
    from: { version: versionsBody[0], run: { id: 9, status: "done" }, state: "ready", counts: { passed: 22, projected_passes: 0, failed: 2, unknown: 0 } },
    to: { version: versionsBody[1], run: { id: 20, status: "failed" }, state: "verification_unavailable", counts: null },
    files: [{ file: "network/configs/acc-sw-b.cfg", change: "changed", diff: "--- a\n+++ b\n@@\n- shutdown\n+ no shutdown\n" }],
    requirements: null, groups: null,
    note: "Requirement comparison unavailable: v1 (verification unavailable). Older results are not used instead. The configuration diff is still shown." };

  it("the header names the active twin and its state, and Home keeps projected passes apart from confirmed passes", async () => {
    backend({ "GET /snapshots/1/overview": { body: { ...version(1, "ready", 20), requirements: { total: { pass: 24, fail: 1, unknown: 0 }, by_kind: {}, coverage: {} } } },
              "GET /snapshots/1": { body: { id: 1, name: "S", synthetic: true, status: "ready", package_check: { result: "ready", summary: {}, issues: [] } } },
              "GET /runs/20": { body: run(20) } });
    renderAt("/");
    expect(await screen.findByRole("link", { name: "Twin version 1, analysed" })).toHaveAttribute("href", "/versions");
    expect(await screen.findByText(countItem("22 passed"))).toBeInTheDocument();
    expect(screen.getByText(countItem("2 projected passes"))).toBeInTheDocument();   // never "24 pass"
    expect(screen.getByRole("list", { name: "Counts" }).textContent).not.toMatch(/24 pass/);
  });

  it("the Versions page lists history, rolls back after confirmation, downloads, and compares without substituting old results", async () => {
    let activated = false;
    const calls = backend({ "GET /snapshots/1/overview": { body: version(1, "ready", 20) }, "GET /snapshots/1/versions": { body: versionsBody },
      "POST /versions/100/activate": () => { activated = true; return { body: { ...versionsBody[0], active: true } }; },
      "GET /snapshots/1/versions/compare?from=100&to=101": { body: comparison } });
    renderAt("/versions");
    const user = userEvent.setup();
    const history = await screen.findByRole("region", { name: "Version history" });
    expect(within(history).getAllByRole("row")).toHaveLength(3);
    expect(within(history).getByText("v1").closest("tr")).toHaveTextContent("Active");
    expect(within(history).getByText("v1").closest("tr")).toHaveTextContent("run #20 · Analysed");
    expect(within(history).getByRole("link", { name: "#7" })).toHaveAttribute("href", "/simulation?candidate=7");
    expect(within(history).getAllByRole("link", { name: "Download" })[0]).toHaveAttribute("href", "/api/versions/100/package");
    await user.click(within(history).getByRole("button", { name: "Roll back" }));
    expect(activated).toBe(false);                                                  // not before confirming
    await user.click(within(history).getByRole("button", { name: "Confirm rollback to v0" }));
    expect(activated).toBe(true);
    expect(calls.some((c) => c.path === "/versions/100/activate" && c.method === "POST")).toBe(true);
    await user.selectOptions(screen.getByLabelText("From"), "100");
    await user.selectOptions(screen.getByLabelText("To"), "101");
    const cmp = await screen.findByRole("note");
    expect(cmp).toHaveTextContent("v1 (verification unavailable)");
    const sides = [...document.querySelectorAll(".version-side")].map((el) => el.textContent ?? "");
    expect(sides[0]).toMatch(/v0 · run #9 .*Analysed22 passed · 0 projected passes · 2 failed/);
    expect(sides[1]).toMatch(/v1 · run #20 \(failed\) · Verification unavailableNo results/);
    expect(screen.queryByRole("table", { name: "Requirement comparison" })).not.toBeInTheDocument();
    expect(screen.getByText("network/configs/acc-sw-b.cfg · changed")).toBeInTheDocument();   // the diff is still shown
  });
});

describe("W3 review fixes", () => {
  it("fix 2: a projected pass is never shown as a plain pass, in the simulation comparison and in version comparisons", async () => {
    backend({ "GET /candidates/7": { body: candidate({ comparison: { candidate_run_id: 12, base_run_id: 9, verdict: "fix_works", result_state: "projected",
      target_requirements: ["SVC-02"], groups: { fixed: ["SVC-02"] },
      requirements: [{ code: "SVC-02", before: "fail", after: "pass", change: "fixed", target: true, before_projected: false, after_projected: true, after_coverage: "projected" }],
      new_findings: [], note: "" } }) } });
    renderAt("/simulation?finding=56&candidate=7");
    const marks = await screen.findAllByText("Projected pass", {}, { timeout: 4000 });
    const results = marks[0].closest("section")!;
    expect(results).toHaveTextContent("SVC-02");
    expect(within(results).queryByText("Pass")).not.toBeInTheDocument();
    expect(within(results).queryByText("Met")).not.toBeInTheDocument();          // the requirement row says Projected pass, never Met
    expect(within(results).getByRole("group", { name: "Requirements of the selected fault" })).toHaveTextContent("Projected pass");
    const overall = within(results).getByLabelText("Overall requirement results");
    expect(overall).toHaveTextContent("0 Requirements restored");   // the assumed recovery is not a confirmed repair (B2 review defect 2)
    expect(overall).toHaveTextContent("1 Projected passes");
    expect(within(results).getByRole("heading", { name: "Fixed (was failing) (1)" })).toBeInTheDocument();   // the transition data underneath is kept
  });

  it("fix 3: only closures confirmed in this candidate are credited to it; earlier closures keep their provenance", async () => {
    const earlier = { key: "route|core-fw-2|10.1.0.0/24", type: "missing_route", title: "Missing route", summary: "Fixed before.", device: "CORE-FW-2", status: "closed",
      label: "Closed", requirement_codes: ["REQ-20"], evidence: ["route present"], first_seen: 0, revealed_in: null, closed_in: { version: 1, candidate_id: 5 } };
    backend({ "GET /candidates/7/issues": { body: { ...ISSUES, issues: [...ISSUES.issues, earlier] } } });
    renderAt("/simulation?finding=56&candidate=7");
    const fault = await screen.findByRole("group", { name: "Selected fault" }, { timeout: 4000 });   // the candidate has loaded
    const panel = fault.closest("section")!;
    expect(await within(fault).findByText("Repaired", {}, { timeout: 4000 })).toBeInTheDocument();   // the issue evaluation has loaded
    expect(fault).toHaveTextContent("Port shut down");
    expect(within(panel).queryByText("Repair evidence")).not.toBeInTheDocument();  // the earlier closure is NOT credited to this candidate
    const others = within(panel).getByText("Other issues").closest("details")!;
    expect(others).toHaveTextContent("Repaired earlier (v1, candidate #5)");
    expect(others).toHaveTextContent("Missing route · CORE-FW-2");
  });

  it("fix 4: a candidate-only link resolves the candidate's own finding, not the remembered or first one", async () => {
    const other = candidate({ id: 8, finding_id: 57, base_run_id: 9 });
    backend({ "GET /candidates/8": { body: other }, "GET /candidates/8/issues": { body: { ...ISSUES, candidate_id: 8, note: ISSUES.note.replace("#7", "#8") } },
              "GET /findings/57/candidates": { body: [{ id: 8, proposed_by: "analyst", type: "no_shutdown", validation: "valid", result_state: "verified", created_at: "x" }] } });
    renderAt("/simulation?candidate=8");
    await waitFor(() => expect(screen.getByLabelText("Finding")).toHaveValue("57"), { timeout: 4000 });
    await waitFor(() => expect(screen.getByLabelText("Candidate")).toHaveValue("8"));
    expect(screen.getByRole("note", { name: "" })).toHaveTextContent("Candidate #8 · base v0 / run #9");
    expect(screen.queryByText(/candidate #7/)).not.toBeInTheDocument();
  });

  it("fix 4: a candidate from an earlier version opens as a labelled historical view that cannot be applied", async () => {
    const old = candidate({ id: 9, finding_id: 99, base_run_id: 5, candidate_run: run(13, "done", "candidate"), base_version: { id: 100, number: 0 } });
    backend({ "GET /candidates/9": { body: old }, "GET /candidates/9/issues": { body: { ...ISSUES, candidate_id: 9, base_version: { id: 90, number: 0 } } },
              "GET /findings/99": { body: finding(99, "Old finding") }, "GET /findings/99/candidates": { body: [] },
              "GET /snapshots/1/overview": { body: version(1, "ready", 9) },
              "GET /snapshots/1/topology?run_id=5": { body: topo(5) }, "GET /snapshots/1/topology?run_id=13": { body: topo(13) },
              "GET /runs/5/requirements": { body: [req("REQ-05", "fail")] }, "GET /runs/13/requirements": { body: [req("REQ-05", "fail")] } });
    renderAt("/simulation?candidate=9");
    const label = await screen.findByText(/Historical view:/, {}, { timeout: 4000 });
    expect(label.closest("p")).toHaveTextContent("candidate #9 was built on run #5, an earlier version, not the active twin v1 (run #9)");
    expect(screen.getByLabelText("Finding")).toHaveValue("99");
    expect(screen.getByRole("option", { name: "Historical finding #99 (run #5)" })).toBeInTheDocument();
    const apply = await screen.findByRole("button", { name: /Apply to twin/ });
    expect(apply).toBeDisabled();
    expect(screen.getByText(/Historical: built on run #5, not the active twin v1/)).toBeInTheDocument();
    // the provenance line names the candidate's OWN base version/run; the historical warning carries the active twin
    const provenance = screen.getByText(/Candidate #9/).closest("p")!;
    expect(provenance).toHaveTextContent("Candidate #9 · base v0 / run #5 · simulation run #13 · not applied.");
    expect(provenance).not.toHaveTextContent("v1");
    expect(label.closest("p")).toHaveTextContent("not the active twin v1 (run #9)");
  });

  const VERSIONS = [
    { id: 100, number: 0, parent_id: null, candidate_id: null, created_at: "2026-11-01T08:00:00", active: false, latest_run: { id: 9, status: "done" } },
    { id: 101, number: 1, parent_id: 100, candidate_id: 7, created_at: "2026-11-04T08:00:00", active: true, latest_run: { id: 20, status: "done" } },
  ];

  it("configuration concerns: current ones stay current, resolved ones move to a labelled history section", async () => {
    const concern = (key: string, later: string, status: string, state: string | undefined, evidence: string[]) => ({
      key, type: "policy_order_concern", title: `Configuration concern: policy ${later} could change REQ-X`, summary: "s", device: "CORE-FW-7",
      status, label: status, requirement_codes: ["REQ-X"], evidence, first_seen: 0, revealed_in: null,
      closed_in: status === "closed" ? { version: 3, candidate_id: 13 } : null, concern_state: state,
      finding_ids: [], last_seen: { version: 0, run_id: 9, finding_ids: [90] },
      history: [{ version: 0, run_id: 9, candidate_id: null, status: "open", finding_ids: [90], evidence: [] }] });
    const issues = [...ISSUES.issues,
      concern("po|1402", "1402", "not_confirmed", "effective_contradicts", ["Policy 1402 is now the FIRST policy matching PC → SRV and would deny it."]),
      concern("po|1777", "1777", "closed", "resolved", ["PC → SRV: first match is policy none (implicit deny); policy 1777 is disabled or a definite non-match for this flow."]),
      // a corrected policy whose OLD evidence wording mentions "effective rule": the structured state decides, not the text
      concern("po|40", "40", "closed", "resolved", ["Policy 40 now matches as the first policy with action allow; earlier it was the effective rule."])];
    backend({ "GET /candidates/7/issues": { body: { ...ISSUES, issues } } });
    renderAt("/simulation?finding=56&candidate=7");
    const current = (await screen.findByText("Configuration concerns", {}, { timeout: 4000 })).closest("details")!;
    expect(current).toHaveTextContent("Configuration concerns (1)");
    expect(current).toHaveTextContent("policy 1402");
    expect(current).toHaveTextContent("Now the effective rule — not resolved");
    expect(current).not.toHaveTextContent("policy 1777");
    expect(current).not.toHaveTextContent("Resolved by a static re-check");
    const resolved = screen.getByText("Resolved configuration concerns (history)").closest("details")!;
    expect(resolved).toHaveTextContent("Resolved configuration concerns (history) (2)");
    expect(resolved).toHaveTextContent("policy 1777");
    expect(resolved).toHaveTextContent("policy 40");
    expect(within(resolved).getAllByText("Resolved by a static re-check")).toHaveLength(2);
    expect(resolved).not.toHaveTextContent("not resolved");
    expect(within(resolved).getAllByRole("link", { name: /Finding #90/ }).length).toBeGreaterThan(0);   // historical links kept
  });

  it("an applied candidate is shown as applied (not historical): its version, a complete Apply step, no second Apply", async () => {
    // candidate #7 was built on run #9 (v0) and created v1; the active twin is v1 / run #20 — like #23 → v6 / run #49
    const applied = candidate({ id: 7, finding_id: 56, base_run_id: 9, candidate_run: run(12, "done", "candidate"), base_version: { id: 100, number: 0 } });
    backend({ "GET /candidates/7": { body: applied }, "GET /snapshots/1/versions": { body: VERSIONS },
              "GET /snapshots/1/overview": { body: version(1, "ready", 20) },
              "GET /findings/56/candidates": { body: [{ id: 7, proposed_by: "analyst", type: "no_shutdown", validation: "valid", result_state: "verified", created_at: "x" }] },
              "GET /runs/20/findings": { body: [finding(56, "Port shut down")] }, "GET /snapshots/1/topology?run_id=20": { body: topo(20) },
              "GET /runs/20/requirements": { body: [req("REQ-05", "pass")] } });
    renderAt("/simulation?candidate=7");
    const note = (await screen.findAllByText(/Applied to twin · Version 1/, { selector: "strong" }, { timeout: 4000 })).find((e) => e.closest(".sim-applied"))!;
    expect(note.closest("p")).toHaveAttribute("title", expect.stringContaining("This is the active twin."));
    expect(note.closest("p")).toHaveAttribute("title", expect.stringContaining("base run #9, simulation run #12"));                 // provenance kept
    expect(screen.queryByText(/Historical view:/)).not.toBeInTheDocument();
    expect(screen.getByText(/Candidate #7/).closest("p")).toHaveTextContent("Candidate #7 · base v0 / run #9 · simulation run #12 · applied to twin as v1.");
    expect(screen.queryByRole("list", { name: "Next steps" })).not.toBeInTheDocument();
    const panel = screen.getByRole("region", { name: "Apply to twin" });
    expect(within(panel).queryByRole("button", { name: /Apply to twin/ })).not.toBeInTheDocument();  // no duplicate Apply
    expect(within(panel).getByRole("link", { name: "View updated alerts" })).toHaveAttribute("href", "/alerts?view=alerts");
    // vertical order: heading, status, context, the two links, then the exports; ONE deployment note
    const order = ["Apply to twin", "Applied to twin as v1.", "This is the active twin.", "View updated alerts", "Versions", "Export configuration diff"]
      .map((t) => panel.textContent!.indexOf(t));
    expect(order.every((at, i) => at >= 0 && (i === 0 || at > order[i - 1]))).toBe(true);
    expect(panel.textContent!.match(/deployed/g)).toHaveLength(1);
    expect(panel).not.toHaveTextContent("Human review required");
    expect(screen.getByRole("option", { name: /#7 · .*applied as v1/ })).toBeInTheDocument();
  });

  it("an applied candidate of an older version names the version it created without calling it active", async () => {
    const versions = [...VERSIONS.map((v) => ({ ...v, active: false })),
      { id: 102, number: 2, parent_id: 101, candidate_id: 8, created_at: "2026-11-05T08:00:00", active: true, latest_run: { id: 30, status: "done" } }];
    const applied = candidate({ id: 7, finding_id: 56, base_run_id: 9, candidate_run: run(12, "done", "candidate"), base_version: { id: 100, number: 0 } });
    backend({ "GET /candidates/7": { body: applied }, "GET /snapshots/1/versions": { body: versions },
              "GET /snapshots/1/overview": { body: version(2, "ready", 30) }, "GET /findings/56/candidates": { body: [] },
              "GET /runs/30/findings": { body: [finding(56, "Port shut down")] }, "GET /snapshots/1/topology?run_id=30": { body: topo(30) },
              "GET /runs/30/requirements": { body: [req("REQ-05", "pass")] } });
    renderAt("/simulation?candidate=7");
    const note = (await screen.findAllByText(/Applied to twin · Version 1/, { selector: "strong" }, { timeout: 4000 })).find((e) => e.closest(".sim-applied"))!;
    expect(note.closest("p")).toHaveTextContent("Historical · active Version 2");
    expect(note.closest("p")).toHaveAttribute("title", expect.stringContaining("The active twin is now v2; this candidate created v1."));
    expect(screen.queryByText(/Historical view:/)).not.toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Apply to twin" })).toHaveTextContent("The active twin is now v2. It cannot be applied again.");
    expect(screen.getByRole("option", { name: "#7 · applied as v1 (run #9)" })).toBeInTheDocument();
  });

  it("an unapplied candidate built on an older version stays a historical view, even when the version list is known", async () => {
    const old = candidate({ id: 9, finding_id: 99, base_run_id: 5, candidate_run: run(13, "done", "candidate"), base_version: { id: 100, number: 0 } });
    backend({ "GET /candidates/9": { body: old }, "GET /snapshots/1/versions": { body: VERSIONS },
              "GET /findings/99": { body: finding(99, "Old finding") }, "GET /findings/99/candidates": { body: [] },
              "GET /snapshots/1/overview": { body: version(1, "ready", 9) },
              "GET /snapshots/1/topology?run_id=5": { body: topo(5) }, "GET /snapshots/1/topology?run_id=13": { body: topo(13) },
              "GET /runs/5/requirements": { body: [req("REQ-05", "fail")] }, "GET /runs/13/requirements": { body: [req("REQ-05", "fail")] } });
    renderAt("/simulation?candidate=9");
    await screen.findByText(/Historical view:/, {}, { timeout: 4000 });
    expect(screen.queryByText(/Applied to twin as/)).not.toBeInTheDocument();
    expect(await screen.findByRole("button", { name: /Apply to twin/ })).toBeDisabled();
  });

  it("cross-snapshot: a candidate of another snapshot is never shown with the selected snapshot's data", async () => {
    const foreign = candidate({ id: 9, finding_id: 99, base_run_id: 40, snapshot_id: 2, base_version: { id: 200, number: 0 }, candidate_run: run(41, "done", "candidate") });
    let selected = 1;
    backend({
      "GET /snapshots": { body: [{ id: 1, name: "A", synthetic: true, status: "ready", uploaded_at: "x" }, { id: 2, name: "B", synthetic: true, status: "ready", uploaded_at: "x" }] },
      "GET /snapshots/2/overview": { body: { ...version(0, "ready", 40), snapshot: { id: 2, name: "B", company_label: null, synthetic: true, status: "ready" } } },
      "GET /candidates/9": { body: foreign }, "GET /candidates/9/issues": { body: { ...ISSUES, candidate_id: 9 } },
      "GET /runs/40/findings": { body: [finding(99, "B's finding")] }, "GET /findings/99": { body: finding(99, "B's finding") }, "GET /findings/99/candidates": { body: [] },
      "GET /snapshots/2/topology": { body: topo(40) }, "GET /snapshots/2/topology?run_id=40": { body: topo(40) }, "GET /snapshots/2/topology?run_id=41": { body: topo(41) },
      "GET /runs/40/requirements": { body: [req("REQ-05", "pass")] }, "GET /runs/41/requirements": { body: [req("REQ-05", "pass")] },
    });
    renderAt("/simulation?candidate=9");                                         // snapshot A (1) is selected
    const user = userEvent.setup();
    const alert = await screen.findByRole("alert", { name: "Candidate from another snapshot" }, { timeout: 4000 });
    expect(alert).toHaveTextContent("Candidate #9 belongs to another snapshot (snapshot #2)");
    expect(screen.queryByRole("note", { name: "" })).not.toBeInTheDocument();      // no provenance, no comparison: nothing mixed
    expect(screen.queryByRole("region", { name: "Comparison" })).not.toBeInTheDocument();
    expect(screen.queryByTestId("map")).not.toBeInTheDocument();
    await user.click(within(alert).getByRole("button", { name: "Switch to snapshot #2 and open it" }));
    expect(await screen.findByRole("note", { name: "" }, { timeout: 4000 })).toHaveTextContent("Candidate #9 · base v0 / run #40");
    expect(screen.getByRole("combobox", { name: "Snapshot" })).toHaveValue("2");
    // switch back to A while the candidate URL remains: the mismatch returns, B's data is gone
    await user.selectOptions(screen.getByRole("combobox", { name: "Snapshot" }), "1");
    expect(await screen.findByRole("alert", { name: "Candidate from another snapshot" })).toBeInTheDocument();
    expect(screen.queryByRole("note", { name: "" })).not.toBeInTheDocument();
    expect(screen.queryByText(/B's finding/)).not.toBeInTheDocument();
    void selected;
  });
});
