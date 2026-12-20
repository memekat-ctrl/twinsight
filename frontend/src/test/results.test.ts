/** Merged Simulation results: the selected fault is matched through every finding id an issue ever carried, a cause is
 * named only on the candidate run's own exact-flow fault evidence, and classes/transitions follow the issue's data. */
import { describe, expect, it } from "vitest";
import type { FindingDetail, Issue, TestedFlow } from "../api/types";
import { concernTransition, splitConcerns, explainFailure, findingIdsOf, issueClass, overallCounts, targetFault } from "../pages/simulation/results";

const NAMES = [
  { sw: "ACCESS-SW-B", code: "REQ-05", vlan: 40, fid: 56, vid: 61, run: 12 },
  { sw: "core-sw-9", code: "ACC-713", vlan: 217, fid: 9001, vid: 9002, run: 77 },
];
const issue = (over: Partial<Issue> & { key: string; type: string; status: Issue["status"] }): Issue =>
  ({ title: over.type, summary: "", device: null, label: "", requirement_codes: [], evidence: [], first_seen: 0, revealed_in: null, closed_in: null, ...over });

describe.each(NAMES)("selected fault and causes ($sw)", (n) => {
  const closedShutdown = issue({ key: "s", type: "port_shutdown", status: "closed", device: n.sw, requirement_codes: [n.code],
    closed_in: { version: null, candidate_id: 7, simulated: true }, finding_ids: [], last_seen: { version: 0, run_id: 9, finding_ids: [n.fid] } });
  const vlanByTraffic = issue({ key: "v", type: "missing_vlan", status: "open", device: n.sw, requirement_codes: [n.code], revealed_by_simulation: true,
    summary: `VLAN ${n.vlan} is not allowed on ${n.sw}`, sources: ["traffic diagnosis", "static VLAN-path check"], finding_ids: [n.vid],
    last_seen: { version: 1, run_id: n.run, finding_ids: [n.vid] } });
  const vlanStaticOnly = { ...vlanByTraffic, key: "v2", sources: ["static VLAN-path check"] };
  const concern = issue({ key: "c", type: "policy_order_concern", status: "open", requirement_codes: [n.code], finding_ids: [5], last_seen: { version: 1, run_id: n.run, finding_ids: [5] } });
  const elsewhere = { ...vlanByTraffic, key: "v3", finding_ids: [], last_seen: { version: 0, run_id: 9, finding_ids: [n.vid + 9] } };   // last seen in another run

  it("matches the candidate's finding through last_seen and history, even when the current list is empty", () => {
    expect(findingIdsOf(closedShutdown)).toEqual([n.fid]);
    expect(targetFault({ issues: [closedShutdown, vlanByTraffic] }, n.fid)).toMatchObject({ state: "repaired", issue: { key: "s" } });
    const historical = { ...closedShutdown, last_seen: undefined, history: [{ version: 0, run_id: 9, candidate_id: null, status: "open" as const, finding_ids: [n.fid], evidence: [] }] };
    expect(targetFault({ issues: [historical] }, n.fid)?.state).toBe("repaired");
    expect(targetFault({ issues: [vlanByTraffic] }, n.fid)).toBeNull();
  });

  it("maps every status to a fault state; projected is never repaired", () => {
    expect(targetFault({ issues: [{ ...closedShutdown, status: "projected" }] }, n.fid)?.state).toBe("projected");
    expect(targetFault({ issues: [{ ...closedShutdown, status: "open" }] }, n.fid)?.state).toBe("open");
    expect(targetFault({ issues: [{ ...closedShutdown, status: "not_confirmed" }] }, n.fid)?.state).toBe("unconfirmed");
    expect(targetFault({ issues: [{ ...closedShutdown, closed_in: { version: 1, candidate_id: 3 } }] }, n.fid)?.state).toBe("unconfirmed"); // closed earlier, not by this simulation
  });

  it("names a cause only from the candidate run's own current finding evidence and its exact tested flow", () => {
    const flow = { src: "10.10.30.10", dst: "10.10.40.10", protocol: "TCP", port: 1433, start: "app-s" };
    const tested: TestedFlow[] = [{ ...flow, dispositions: ["NEIGHBOR_UNREACHABLE"] }];
    const detail = (id: number, over: Partial<FindingDetail> = {}): FindingDetail =>
      ({ id, run_id: n.run, type: "missing_vlan", title: "", summary: "", device: n.sw, grouping_key: null, review_status: "open",
         requirement_codes: [n.code], evidence: { flow, requirement_codes: [n.code] }, ...over });
    const details = new Map<number, FindingDetail | null>([[n.vid, detail(n.vid)]]);
    const report = { issues: [closedShutdown, vlanByTraffic, vlanStaticOnly, concern, elsewhere] };
    const why = explainFailure(report, n.code, "s", n.run, details, tested);
    expect(why.pending).toBe(false);
    expect(why.causes.map((i) => i.key)).toEqual(["v"]);
    expect(why.related.map((i) => i.key).sort()).toEqual(["c", "v2", "v3"]);   // static only, a concern, another run: related
    expect(explainFailure(report, n.code, "s", null, details, tested).causes).toEqual([]);      // no candidate run: nothing is a cause
    expect(explainFailure(report, "OTHER-" + n.code, "s", n.run, details, tested)).toEqual({ causes: [], related: [], pending: false });
  });

  it("a broad-rule hygiene finding in the current run is related evidence, never a cause (B2 review defect 1)", () => {
    const flow = { src: "10.10.30.10", dst: "10.10.40.10", protocol: "TCP", port: 1433, start: "app-s" };
    const tested: TestedFlow[] = [{ ...flow, dispositions: ["DENIED_OUT"] }];
    const broad = issue({ key: "b", type: "broad_rule", status: "open", device: "I-FW", requirement_codes: [n.code],
      finding_ids: [n.vid + 5], last_seen: { version: 1, run_id: n.run, finding_ids: [n.vid + 5] } });
    const details = new Map<number, FindingDetail | null>([[n.vid + 5, { id: n.vid + 5, run_id: n.run, type: "broad_rule", title: "", summary: "", device: "I-FW",
      grouping_key: null, review_status: "open", requirement_codes: [n.code], evidence: { flow, requirement_codes: [n.code] } }]]);
    const why = explainFailure({ issues: [broad] }, n.code, null, n.run, details, tested);
    expect(why.causes).toEqual([]);
    expect(why.related.map((i) => i.key)).toEqual(["b"]);
    expect(issueClass(broad)).toBe("fault");   // the class alone is not enough: the type must be a diagnosed cause
  });

  it("a historically associated requirement the current finding no longer concerns is related, not a cause", () => {
    const flow = { src: "10.10.30.10", dst: "10.10.40.10", protocol: "TCP", port: 1433, start: "app-s" };
    const tested: TestedFlow[] = [{ ...flow, dispositions: ["NEIGHBOR_UNREACHABLE"] }];
    const other = "OTHER-" + n.code;
    const accumulated = { ...vlanByTraffic, requirement_codes: [n.code, other] };            // codes accumulate on the tracked issue
    const current: FindingDetail = { id: n.vid, run_id: n.run, type: "missing_vlan", title: "", summary: "", device: n.sw, grouping_key: null,
      review_status: "open", requirement_codes: [other], evidence: { flow: { ...flow, port: 8443 }, requirement_codes: [other] } };
    const details = new Map<number, FindingDetail | null>([[n.vid, current]]);
    const why = explainFailure({ issues: [accumulated] }, n.code, null, n.run, details, tested);
    expect(why.causes).toEqual([]);
    expect(why.related.map((i) => i.key)).toEqual(["v"]);
    // the same finding IS the cause of the requirement it currently concerns, when its flow was tested for it
    const testedOther: TestedFlow[] = [{ ...flow, port: 8443, dispositions: ["NEIGHBOR_UNREACHABLE"] }];
    expect(explainFailure({ issues: [accumulated] }, other, null, n.run, details, testedOther).causes.map((i) => i.key)).toEqual(["v"]);
    // a flow that is not this requirement's tested flow does not establish a cause either
    expect(explainFailure({ issues: [accumulated] }, other, null, n.run, details, tested).causes).toEqual([]);
  });

  it("is pending while the finding details are still loading, and related when they fail to load", () => {
    const tested: TestedFlow[] = [{ src: "a", dst: "b", protocol: "TCP", port: 1, start: "a", dispositions: ["DENIED_IN"] }];
    const loading = explainFailure({ issues: [vlanByTraffic] }, n.code, null, n.run, new Map(), tested);
    expect(loading.pending).toBe(true);
    expect(loading.causes).toEqual([]);
    const failed = explainFailure({ issues: [vlanByTraffic] }, n.code, null, n.run, new Map([[n.vid, null]]), tested);
    expect(failed).toMatchObject({ pending: false, causes: [] });
    expect(failed.related.map((i) => i.key)).toEqual(["v"]);
  });
});

describe("classes and transitions", () => {
  it("follow the issue's own type and sources", () => {
    expect(issueClass({ type: "policy_order_concern" })).toBe("concern");
    expect(issueClass({ type: "missing_vlan", sources: ["static VLAN-path check"] })).toBe("static_gap");
    expect(issueClass({ type: "missing_vlan", sources: ["static VLAN-path check", "traffic diagnosis"] })).toBe("fault");
    expect(issueClass({ type: "missing_vlan" })).toBe("fault");
    expect(issueClass({ type: "service_stopped" })).toBe("recorded");
  });
  it("say when a concern became the effective rule, from the server's structured state — never from evidence wording", () => {
    const base = issue({ key: "c", type: "policy_order_concern", status: "not_confirmed" });
    expect(concernTransition({ ...base, concern_state: "effective_contradicts" })).toEqual({ label: "Now the effective rule — not resolved", tone: "fail" });
    expect(concernTransition({ ...base, concern_state: "later_contradicts" }).label).toBe("Still contradicts the requirement");
    expect(concernTransition({ ...base, concern_state: "not_determined" }).label).toBe("No longer reported — not confirmed resolved");
    // stale wording in the evidence no longer decides the label (it used to, and kept a corrected policy "not resolved")
    expect(concernTransition({ ...base, evidence: ["Policy 913 is now the FIRST policy matching the flow: the concern has become the effective rule"] }).label)
      .toBe("No longer reported — not confirmed resolved");
    expect(concernTransition({ ...base, status: "open", revealed_by_simulation: true }).label).toBe("Revealed by this change");
    expect(concernTransition({ ...base, status: "open" }).label).toBe("Still a concern");
    expect(concernTransition({ ...base, status: "closed", concern_state: "resolved" }).label).toBe("Resolved by a static re-check");
  });

  it("split current concerns (open, reopened, not confirmed) from resolved ones; traffic faults are neither", () => {
    const c = (key: string, status: Issue["status"], type = "policy_order_concern") => issue({ key, type, status });
    const { current, resolved } = splitConcerns([c("p1402", "not_confirmed"), c("p1777", "closed"), c("p913", "open"), c("p40", "reopened"),
      c("gap", "closed", "missing_vlan"), c("deny", "open", "policy_deny")]);
    expect(current.map((i) => i.key)).toEqual(["p1402", "p913", "p40"]);
    expect(resolved.map((i) => i.key)).toEqual(["p1777"]);       // a missing_vlan without static-only sources is a traffic fault, not a concern
  });
});

describe("overall counts", () => {
  const c = { candidate_run_id: 12, base_run_id: 9, verdict: "fix_needs_review", result_state: "projected", target_requirements: ["SVC-02"],
    groups: { fixed: ["SVC-02", "REQ-01"], now_passing_was_unknown: ["REQ-02", "SVC-03"], newly_failing: ["REQ-03"], newly_unknown: ["REQ-04"], now_failing_was_unknown: ["REQ-06"], still_failing: ["REQ-07"], now_unknown_was_failing: [], unchanged: [] },
    requirements: [{ code: "SVC-02", before: "fail", after: "pass", change: "fixed", target: true, after_projected: true }, { code: "REQ-01", before: "fail", after: "pass", change: "fixed", target: false },
                   { code: "REQ-02", before: "unknown", after: "pass", change: "now_passing_was_unknown", target: false }, { code: "SVC-03", before: "unknown", after: "pass", change: "now_passing_was_unknown", target: false, after_projected: true }],
    new_findings: [], note: "" } as never;
  it("keeps projected passes out of the confirmed counts (B2 review defect 2) and counts regressions as a group", () => {
    const counts = overallCounts(c);
    expect(counts).toMatchObject({ fixed: 1, nowPassingWasUnknown: 1, regressions: 3, stillFailing: 1 });
    expect(counts.projected.sort()).toEqual(["SVC-02", "SVC-03"]);
    expect(counts.fixed + counts.projected.length).toBe(3);   // the transition data underneath is untouched
  });
});
