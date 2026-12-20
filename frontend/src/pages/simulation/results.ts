/** Pure rules behind the merged "Simulation results" panel. Nothing here recomputes a status: every status, closure
 * and transition comes from the server's candidate issue report and comparison; these helpers only select and word. */
import type { Comparison, FindingDetail, Issue, TestedFlow, Topology } from "../../api/types";

/* ------------------------------------------------------------------ what each issue proves */
export type IssueClass = "fault" | "concern" | "static_gap" | "recorded";

/** From the issue's own type and `sources`: a policy-order concern is a configuration reading; a VLAN gap found ONLY
 * by the static trunk check is configuration, not traffic; a recorded observation is dated evidence; the rest was
 * established by the traffic analysis. */
export function issueClass(issue: Pick<Issue, "type"> & { sources?: string[] }): IssueClass {
  if (issue.type === "policy_order_concern") return "concern";
  const sources = issue.sources ?? [];
  if (issue.type === "missing_vlan" && sources.length > 0 && sources.every((s) => /static/i.test(s))) return "static_gap";
  if (issue.type === "service_stopped" || issue.type === "interface_recorded_down") return "recorded";
  return "fault";
}

export const CLASS_TEXT: Record<IssueClass, string> = {
  fault: "Confirmed by the traffic analysis",
  concern: "Configuration concern — a reading of the policy order, not a traffic outcome",
  static_gap: "Configuration gap — found by the static trunk check, not reached by traffic",
  recorded: "Recorded observation — dated evidence a configuration change cannot alter",
};

/** Concern transitions in words, from the server's status and, for policy-order concerns, the structured
 * `concern_state` of THIS version (the server's static re-evaluation). Evidence wording is never parsed. */
export function concernTransition(issue: Issue): { label: string; tone: "fail" | "warn" | "unknown" | "pass" } {
  const open = issue.status === "open" || issue.status === "reopened";
  if (open && issue.revealed_by_simulation) return { label: "Revealed by this change", tone: "fail" };
  if (open) return { label: "Still a concern", tone: "warn" };
  if (issue.status === "closed") return { label: "Resolved by a static re-check", tone: "pass" };
  if (issue.status === "not_confirmed") {
    if (issue.concern_state === "effective_contradicts") return { label: "Now the effective rule — not resolved", tone: "fail" };
    if (issue.concern_state === "later_contradicts") return { label: "Still contradicts the requirement", tone: "warn" };
    return { label: "No longer reported — not confirmed resolved", tone: "unknown" };
  }
  return { label: issue.label, tone: "unknown" };
}

/** Current concerns (still to act on, including not confirmed) apart from resolved ones (history). */
export function splitConcerns(issues: Issue[]): { current: Issue[]; resolved: Issue[] } {
  const concerns = issues.filter((i) => ["concern", "static_gap"].includes(issueClass(i)));
  return { current: concerns.filter((i) => i.status !== "closed"), resolved: concerns.filter((i) => i.status === "closed") };
}

/* ------------------------------------------------------------------ hostnames beside known IPs (this panel only) */
const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
export function withHostnames(text: string, topology: Topology | null): string {
  if (!topology) return text;
  const names = new Map(topology.devices.filter((d) => d.ip).map((d) => [d.ip as string, d.name]));
  return text.replace(IPV4, (ip, offset: number) => {
    const name = names.get(ip);
    if (!name) return ip;
    const around = text.slice(Math.max(0, offset - name.length - 12), offset + ip.length + name.length + 12).toUpperCase();
    return around.includes(name.toUpperCase()) ? ip : `${ip} (${name})`;
  });
}

/* ------------------------------------------------------------------ the selected fault */
export type FaultState = "repaired" | "projected" | "open" | "unconfirmed";
export const FAULT_TEXT: Record<FaultState, { label: string; tone: "pass" | "warn" | "fail" | "unknown"; detail: string }> = {
  repaired: { label: "Repaired", tone: "pass", detail: "Confirmed by the simulated analysis of the copy; not applied to the twin." },
  projected: { label: "Projected", tone: "warn", detail: "Assumed only (for example a service restart). Pending fresh evidence; never a confirmed repair." },
  open: { label: "Still open", tone: "fail", detail: "The simulated analysis still reports this fault." },
  unconfirmed: { label: "Not confirmed", tone: "unknown", detail: "No longer reported, but the simulation could not prove it is resolved (hidden, untested or unknown)." },
};

/** Every finding id an issue has ever carried: its current list, the last run it was seen in, and its history.
 * A closed issue has an empty current list, so the historical ids are what match the candidate's finding. */
export function findingIdsOf(issue: Issue): number[] {
  return [...new Set([...(issue.finding_ids ?? []), ...(issue.last_seen?.finding_ids ?? []), ...(issue.history ?? []).flatMap((h) => h.finding_ids)])];
}

export function targetFault(report: { issues: Issue[] | null } | null, findingId: number): { issue: Issue; state: FaultState } | null {
  const issue = report?.issues?.find((i) => findingIdsOf(i).includes(findingId));
  if (!issue) return null;
  if (issue.status === "closed" && issue.closed_in?.simulated) return { issue, state: "repaired" };
  if (issue.status === "projected") return { issue, state: "projected" };
  if (issue.status === "open" || issue.status === "reopened") return { issue, state: "open" };
  return { issue, state: "unconfirmed" };
}

/* ------------------------------------------------------------------ why a requirement still fails */
/** Finding types the analysis raises as the DIAGNOSED cause of an exact flow. Hygiene findings (broad rules),
 * policy-order concerns and recorded observations are never a diagnosed traffic cause. */
export const DIAGNOSIS_TYPES = new Set(["port_shutdown", "missing_vlan", "missing_route", "policy_deny", "no_policy_permits",
                                        "policy_order_blocks_access", "connectivity_failure", "excess_access"]);

/** Exact flow: same src, dst, protocol and port, and the same start when both record one (rule 4). */
export function sameFlow(a: { src?: unknown; dst?: unknown; protocol?: unknown; port?: unknown; start?: unknown },
                         b: { src?: unknown; dst?: unknown; protocol?: unknown; port?: unknown; start?: unknown }): boolean {
  if (String(a.src) !== String(b.src) || String(a.dst) !== String(b.dst) || String(a.protocol ?? "").toUpperCase() !== String(b.protocol ?? "").toUpperCase()
      || String(a.port ?? "") !== String(b.port ?? "")) return false;
  return !(a.start && b.start) || String(a.start) === String(b.start);
}

export interface Explanation { causes: Issue[]; related: Issue[]; pending: boolean }

/** Open issues naming the requirement, split into the CAUSE and RELATED open issues.
 *
 * An issue is a cause only when the candidate run's OWN current finding evidence establishes it: the issue is a
 * diagnosed-cause type, one of its CURRENT findings (not a historical id) belongs to the candidate run, that finding's
 * own requirement codes (not the issue's accumulated ones) include the requirement, and the finding's evidence names an
 * exact flow that the candidate run tested for this requirement. Anything short of that — a hygiene finding, a static
 * reading, a recorded observation, a historically associated code, a flow that is not this requirement's, or evidence
 * not yet loaded — is "related". `pending` is true while needed finding details are still loading. */
export function explainFailure(report: { issues: Issue[] | null } | null, code: string, exclude: string | null, candidateRunId: number | null,
                               details: Map<number, FindingDetail | null>, testedFlows: TestedFlow[]): Explanation {
  const open = (report?.issues ?? []).filter((i) => i.key !== exclude && (i.status === "open" || i.status === "reopened")
    && i.requirement_codes.includes(code));
  let pending = false;
  const isCause = (i: Issue): boolean => {
    if (issueClass(i) !== "fault" || !DIAGNOSIS_TYPES.has(i.type) || candidateRunId === null) return false;
    const current = i.finding_ids ?? [];
    if (current.length === 0 || testedFlows.length === 0) return false;
    return current.some((id) => {
      if (!details.has(id)) { pending = true; return false; }
      const d = details.get(id);
      if (!d || d.run_id !== candidateRunId || !d.requirement_codes.includes(code)) return false;
      const flow = (d.evidence as { flow?: Record<string, unknown> }).flow;
      return !!flow && testedFlows.some((t) => sameFlow(flow, t));
    });
  };
  const causes = open.filter(isCause);
  return { causes, related: open.filter((i) => !causes.includes(i)), pending };
}

/* ------------------------------------------------------------------ overall counts and regressions */
export const REGRESSION_GROUPS = ["newly_failing", "now_failing_was_unknown", "newly_unknown"] as const;

export function overallCounts(c: Comparison) {
  const g = (k: string) => (c.groups as Record<string, string[]>)[k] ?? [];
  // A projected pass rests on an assumption: it is never counted as a confirmed repair or a confirmed newly-passing
  // requirement. The transition groups underneath keep the full data.
  const projectedSet = new Set(c.requirements.filter((r) => r.after === "pass" && r.after_projected).map((r) => r.code));
  const confirmed = (codes: string[]) => codes.filter((code) => !projectedSet.has(code)).length;
  return {
    fixed: confirmed(g("fixed")), nowPassingWasUnknown: confirmed(g("now_passing_was_unknown")),
    regressions: REGRESSION_GROUPS.reduce((n, k) => n + g(k).length, 0), stillFailing: g("still_failing").length,
    nowUnknownWasFailing: g("now_unknown_was_failing").length, unchanged: g("unchanged").length,
    projected: [...projectedSet], total: c.requirements.length,
  };
}
