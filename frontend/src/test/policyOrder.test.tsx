/** Slice 2: "Required access blocked by policy order" in the UI.
 * - the way in is the same as for every finding: "Propose with TwinSight AI" (the backend only accepts a move for this
 *   finding) or the manual form, which can now write a move; the wording of a move candidate names both policies;
 * - one fault is ONE finding (both requirements) and one option; a plain deny by the same policy still joins its row;
 * - the evidence checklist states the order and the candidate repair; the type has a plain-language name;
 * - a withheld AI sentence is said to be withheld, and why, while the change is shown as proposed. */
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Finding, FindingDetail } from "../api/types";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { pollSettings } from "../pages/home/hooks";
import { FINDING_TYPE } from "../pages/home/format";
import { categoryOf, checklist } from "../pages/alerts/evidence";
import { changeText } from "../pages/simulation/logic";
import { alertRows, policyOf } from "../pages/simulation/picker";
import { DETAILS, FINDINGS } from "./alertsFixture";
import { fakeBackend } from "./fakeBackend";
import { baselineTopology } from "./topologyFixture";

vi.mock("../pages/network/NetworkMap", () => ({ NetworkMap: () => <div data-testid="map" /> }));

const USER = { id: 1, email: "maria@example.com", role: "admin" };
const run9 = { id: 9, snapshot_id: 1, kind: "original", status: "done", started_at: "2026-10-20T08:00:00", finished_at: "2026-10-20T08:01:00", parse_gate: null, error: null };
const overview = { snapshot: { id: 1, name: "x", company_label: null, synthetic: true, status: "ready" },
  package_check: { result: "ready", summary: {}, errors: 0, warnings: 0 }, runs_total: 1, latest_run: run9, results_run: run9, requirements: null, findings: null, note: null };
const topo = baselineTopology({ markers: [], markers_run: { id: 9, status: "done", finished_at: null } });

/** The finding of the new type as the backend emits it: ONE finding for one fault, covering the TCP and the ICMP
 * requirement; and a second firewall's finding, which is a different fault. */
const ORDER = (id: number, codes: string[], node: string, flows: { code: string; protocol: string; port: number | null }[]): FindingDetail => ({
  id, run_id: 9, type: "policy_order_blocks_access", title: "Required access blocked by policy order", device: node.toUpperCase(),
  grouping_key: `${node}:policy-order-block:40:41`, review_status: "open", requirement_codes: codes,
  summary: `${codes.join(", ")}: APP-S → DB-S TCP/1433 and ICMP are blocked at ${node.toUpperCase()} by policy 40, which comes first. A later policy, policy 41 (app-to-db), matches the same traffic and would accept it, but is never reached. Candidate repair: test moving policy 41 above policy 40 in Simulation Lab, then compare every requirement before and after.`,
  evidence: {
    requirement_codes: codes,
    flow: { src: "10.10.30.10", dst: "10.10.40.10", protocol: flows[0].protocol, port: flows[0].port, start: "app-s" },
    trace: { disposition: "DENIED_OUT", text: "", hops: [{ node: "app-s", steps: [] }, { node, steps: [] }] },
    decision_point: { node, input_interface: "port2", output_interface: "port3", routes: [] },
    policy: { policy_id: "40", policy_name: null, action: "DENY", evidence: [], lookup: { status: "verified" } },
    policy_order: { firewall: node, effective_policy: "40", effective_name: null, effective_action: "deny", later_policy: "41", later_name: "app-to-db",
                    later_action: "accept", between: [], expected: "allow", cross_check: "agrees",
                    flows: flows.map((f) => ({ src: "10.10.30.10", dst: "10.10.40.10", protocol: f.protocol, port: f.port, start: "app-s", code: f.code,
                                               in_iface: "port2", out_iface: "port3", text: `APP-S → DB-S ${f.protocol}${f.port ? `/${f.port}` : ""}` })) },
    candidate_repair: { operation: "move_policy", device: node, policy_id: "41", before: "40", status: "candidate — not verified" },
  },
  supported_changes: ["firewall_policy"],
});
const HTTP = ORDER(60, ["REQ-05", "REQ-06"], "i-fw", [{ code: "REQ-05", protocol: "TCP", port: 1433 }, { code: "REQ-06", protocol: "ICMP", port: null }]);
const OTHER = ORDER(61, ["REQ-09"], "p-fw", [{ code: "REQ-09", protocol: "TCP", port: 8443 }]);
const asFinding = (d: FindingDetail): Finding => { const { evidence: _e, supported_changes: _s, ...f } = d; return f; };
const MOVE = { type: "firewall_policy", device: "i-fw", operation: "move_policy", policy_id: "41", before: "40" };
const created = (over: Record<string, unknown> = {}) => ({ id: 70, finding_id: 60, base_run_id: 9, proposed_by: "analyst", change: MOVE,
  validation: "valid", validation_notes: [], result_state: "not_run", created_at: "2026-10-20T08:02:00", exported_at: null, candidate_run: null, comparison: null, ai: null, note: "",
  changed_files: [{ file: "network/configs/i-fw.cfg", diff: "--- original/network/configs/i-fw.cfg\n+++ candidate/network/configs/i-fw.cfg\n@@ -1 +1 @@\n-    edit 40\n+    edit 40\n" }], ...over });

function backend(extra: Record<string, unknown> = {}) {
  return fakeBackend({
    "GET /auth/me": { body: USER }, "GET /snapshots": { body: [{ id: 1, name: "S", synthetic: true, status: "ready", uploaded_at: "x" }] },
    "GET /snapshots/1/overview": { body: overview },
    "GET /runs/9/findings": { body: [...FINDINGS.slice(0, 1), asFinding(HTTP), asFinding(OTHER)] },
    "GET /findings/50": { body: DETAILS[50] }, "GET /findings/60": { body: HTTP }, "GET /findings/61": { body: OTHER },
    "GET /findings/50/candidates": { body: [] }, "GET /findings/60/candidates": { body: [] }, "GET /findings/61/candidates": { body: [] },
    "GET /snapshots/1/topology": { body: topo }, "GET /snapshots/1/topology?run_id=9": { body: topo },
    "GET /runs/9/requirements": { body: [] },
    ...(extra as Record<string, never>),
  });
}
const renderAt = (url: string) => render(<MemoryRouter initialEntries={[url]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
beforeEach(() => { pollSettings.intervalMs = 10; });

describe("policy order: logic", () => {
  it("a move candidate is worded with both policies and the device name; nothing is invented", () => {
    expect(changeText(MOVE, topo)).toBe("Move policy 41 above policy 40 on I-FW");
    expect(changeText({ ...MOVE, before: undefined, after: "40" }, topo)).toBe("Move policy 41 below policy 40 on I-FW");
    expect(changeText({ ...MOVE, before: undefined }, topo)).toBe("Move policy 41 on I-FW");
    expect(changeText({ ...MOVE, device: "ghost-fw" }, topo)).toBe("Move policy 41 above policy 40 on ghost-fw");
  });

  it("one fault is one finding and one option; a policy_deny about the same policy joins its row, another firewall never does", () => {
    expect(policyOf(HTTP)).toEqual({ device: "i-fw", id: "40" });
    expect(policyOf({ type: "policy_deny", grouping_key: "i-fw:policy:40" })).toEqual({ device: "i-fw", id: "40" });
    expect(policyOf({ type: "policy_order_concern", grouping_key: "i-fw:policy-order:40:41" })).toBeNull();   // a concern is not a verified policy
    const rows = alertRows([asFinding(HTTP), asFinding(OTHER), FINDINGS[1]]);
    expect(rows.map((r) => r.title)).toEqual([HTTP.title, OTHER.title, FINDINGS[1].title]);                 // no grouping: one finding each
    expect(rows[0].requirementCodes).toEqual(["REQ-05", "REQ-06"]);
    const deny = { ...FINDINGS[0], grouping_key: "i-fw:policy:40" };                                        // a plain deny by the SAME policy
    const grouped = alertRows([asFinding(HTTP), deny]);
    expect(grouped.map((r) => r.title)).toEqual(["Policy 40 on I-FW"]);
    expect(grouped[0].components.map((c) => c.id).sort()).toEqual([50, 60]);
  });

  it("the type has a plain name, is 'access broken', and its checklist states the order and the candidate", () => {
    expect(FINDING_TYPE.policy_order_blocks_access).toBe("Blocked by policy order");
    expect(categoryOf("policy_order_blocks_access")).toBe("access_broken");
    const lines = checklist(HTTP).map((l) => l.text);
    expect(lines[0]).toBe("Required by REQ-05, REQ-06: 10.10.30.10 → 10.10.40.10 TCP/1433");
    expect(lines).toContain("Also required by REQ-06: 10.10.30.10 → 10.10.40.10 ICMP");
    expect(lines.filter((t) => t.startsWith("Also required")).length).toBe(1);                          // the primary flow is not repeated
    expect(lines).toContain("Matched policy 40");
    expect(lines).toContain("Policy order on I-FW: policy 40 (deny) comes first, then policy 41 (app-to-db) (accept) — never reached for this traffic");
    expect(lines).toContain("Candidate repair: move policy 41 above policy 40. Not verified: simulate it and compare every requirement before and after");
    expect(lines.at(-1)).toMatch(/^Outcome: .*the required traffic does not get through$/);
    const between = { ...HTTP, evidence: { ...HTTP.evidence, policy_order: { ...(HTTP.evidence.policy_order as object), between: ["44"] } } };
    expect(checklist(between).map((l) => l.text)).toContain("Policy order on I-FW: policy 40 (deny) comes first, then 44 (deny), then policy 41 (app-to-db) (accept) — never reached for this traffic");
    expect(checklist(DETAILS[50]).map((l) => l.text).some((t) => t.startsWith("Policy order on"))).toBe(false);
  });
});

describe("policy order: Simulation Lab", () => {
  it("the way in is the usual one: Propose with TwinSight AI is the primary action; the AI proposal creates the move", async () => {
    const calls = backend({ "POST /findings/60/candidates/ai": { status: 201, body: created({ proposed_by: "ai", ai: { model: "m", rationale: "Test moving policy 41 above policy 40 as a candidate.", attempts: 1 } }) },
      "GET /candidates/70": { body: created({ proposed_by: "ai", ai: { model: "m", rationale: "Test moving policy 41 above policy 40 as a candidate.", attempts: 1 } }) } });
    renderAt("/simulation?finding=60");
    const fix = await screen.findByRole("region", { name: "Proposed change" });
    expect(screen.queryByText(/Candidate repair from the finding/)).not.toBeInTheDocument();   // no separate path for this finding
    const propose = within(fix).getByRole("button", { name: "Propose with TwinSight AI" });
    expect(propose).toHaveClass("btn-primary");
    await userEvent.setup().click(propose);
    await screen.findByRole("heading", { name: "Suggested fix · candidate #70" });
    expect(calls.some((c) => c.method === "POST" && c.path === "/findings/60/candidates/ai")).toBe(true);
    expect(screen.getByText(/Candidate change:/).closest("p")).toHaveTextContent("Move policy 41 above policy 40 on I-FW");
    expect(screen.getByText("Test moving policy 41 above policy 40 as a candidate.")).toBeInTheDocument();
  });

  it("one fault is ONE option in the Finding picker, with both requirements and no 'Fix through'", async () => {
    backend();
    renderAt("/simulation?finding=60");
    const picker = await screen.findByLabelText("Finding");
    expect(within(picker).getByRole("option", { name: "Required access blocked by policy order (REQ-05, REQ-06)" })).toBeInTheDocument();
    await screen.findByRole("region", { name: "Proposed change" });
    expect(screen.queryByText(/findings · one alert/)).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Fix through")).not.toBeInTheDocument();
    expect(screen.queryByText(/This alert groups/)).not.toBeInTheDocument();
  });

  it("the manual form writes a move: position and the other policy's id, posted as before/after", async () => {
    const calls = backend({ "GET /findings/50/candidates": { body: [] },
      "POST /findings/50/candidates": { status: 201, body: created({ id: 71, finding_id: 50, change: { ...MOVE, policy_id: "40", before: "41" } }) },
      "GET /candidates/71": { body: created({ id: 71, finding_id: 50 }) } });
    renderAt("/simulation?finding=50");
    const user = userEvent.setup();
    await user.click(await screen.findByText("Write a change manually"));
    const form = screen.getByRole("form", { name: "Write a change by hand" });
    await user.selectOptions(within(form).getByLabelText("Device"), "i-fw");
    await user.selectOptions(within(form).getByLabelText("Operation"), "move_policy");
    expect(within(form).getByRole("button", { name: "Create candidate" })).toBeDisabled();   // no target yet
    await user.type(within(form).getByLabelText("Policy ID"), "40");
    await user.type(within(form).getByLabelText("Other policy ID"), "41");
    await user.click(within(form).getByRole("button", { name: "Create candidate" }));
    await screen.findByRole("heading", { name: "Suggested fix · candidate #71" });
    let sent = calls.filter((c) => c.method === "POST" && c.path === "/findings/50/candidates").at(-1)!;
    expect(JSON.parse(String(sent.init.body))).toEqual({ change: { type: "firewall_policy", device: "i-fw", operation: "move_policy", policy_id: "40", before: "41" } });
    await user.click(screen.getByRole("button", { name: "New candidate" }));
    await user.click(await screen.findByText("Write a change manually"));
    const again = screen.getByRole("form", { name: "Write a change by hand" });
    await user.selectOptions(within(again).getByLabelText("Device"), "i-fw");
    await user.selectOptions(within(again).getByLabelText("Operation"), "move_policy");
    await user.selectOptions(within(again).getByLabelText("Position"), "after");
    await user.clear(within(again).getByLabelText("Policy ID"));                   // the form keeps its last values
    await user.type(within(again).getByLabelText("Policy ID"), "40");
    await user.clear(within(again).getByLabelText("Other policy ID"));
    await user.type(within(again).getByLabelText("Other policy ID"), "41");
    await user.click(within(again).getByRole("button", { name: "Create candidate" }));
    await screen.findByRole("heading", { name: "Suggested fix · candidate #71" });
    sent = calls.filter((c) => c.method === "POST" && c.path === "/findings/50/candidates").at(-1)!;
    expect(JSON.parse(String(sent.init.body))).toEqual({ change: { type: "firewall_policy", device: "i-fw", operation: "move_policy", policy_id: "40", after: "41" } });
  });

  it("a withheld AI sentence is said to be withheld, with the reason; the change is still shown as proposed", async () => {
    const ai = created({ proposed_by: "ai", ai: { model: "m", rationale: null, attempts: 2,
      rationale_rejected: { text: "Move policy 41 above policy 40, thereby allowing the traffic.", problems: ["The rationale presents the move as a proven fix ('thereby allowing'); it is a candidate until every requirement is compared before and after simulation."] } } });
    backend({ "GET /findings/60/candidates": { body: [{ id: 70, proposed_by: "ai", type: "firewall_policy", validation: "valid", result_state: "not_run", created_at: "x" }] },
      "GET /candidates/70": { body: ai } });
    renderAt("/simulation?finding=60&candidate=70");
    const note = (await screen.findByText(/sentence about this change was withheld/)).closest("p")!;
    expect(note).toHaveTextContent("presents the move as a proven fix");
    expect(screen.queryByText(/thereby allowing the traffic\./)).not.toBeInTheDocument();           // the withheld sentence is not shown as advice
    expect(screen.getByText(/Candidate change:/).closest("p")).toHaveTextContent("Move policy 41 above policy 40 on I-FW");
  });
});
