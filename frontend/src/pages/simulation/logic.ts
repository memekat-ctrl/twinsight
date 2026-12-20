/** Pure rules for Simulation Lab, kept apart from React so they can be tested directly. */
import type { EvidenceRecord, FindingDetail, PathResult, TestedFlow, Topology } from "../../api/types";

export interface PathQuery { source: string; destination: string; protocol: "TCP" | "UDP" | "ICMP"; port: number | null }

/** A tested flow can be drawn only when Batfish started it at a HOST and sent it to a HOST of the map
 * (exactly what the path endpoint re-tests). Flows from sample addresses injected at a gateway cannot. */
export function drawable(flow: Pick<TestedFlow, "src" | "dst" | "protocol" | "port"> & { start?: string | null },
                         topology: Topology): PathQuery | null {
  const host = (ip: string) => topology.devices.find((d) => d.ip === ip);
  const src = host(flow.src);
  const dst = host(flow.dst);
  const protocol = String(flow.protocol).toUpperCase();
  if (!src || !dst || src.id === dst.id || !["TCP", "UDP", "ICMP"].includes(protocol)) return null;
  if (flow.start && flow.start.toLowerCase() !== src.batfish_name.toLowerCase()) return null;
  return { source: src.id, destination: dst.id, protocol: protocol as PathQuery["protocol"],
           port: protocol === "ICMP" ? null : flow.port };
}

/** The flow a finding's own evidence names (required access that fails, or forbidden access that passes). */
export function findingFlow(finding: FindingDetail): (TestedFlow & { start?: string }) | null {
  const ev = finding.evidence as Record<string, unknown>;
  const flow = ev.flow as TestedFlow | undefined;
  if (flow?.src) return flow;
  const violations = ev.violations as { flows?: TestedFlow[] }[] | undefined;
  return violations?.[0]?.flows?.[0] ?? null;
}

export const queryKey = (runId: number, q: PathQuery) => `${runId}|${q.source}|${q.destination}|${q.protocol}|${q.port ?? ""}`;

/** Whether the traffic outcome satisfies the requirement. Traffic colour is separate: green = accepted. */
export function requirementBadge(expected: string | undefined, outcome: PathResult["outcome"]): { tone: "pass" | "fail" | "unknown"; text: string } {
  if (outcome === "unknown") return { tone: "unknown", text: "Outcome unknown: the requirement cannot be judged" };
  if (expected === "allow") return outcome === "accepted"
    ? { tone: "pass", text: "Required access works ✓" } : { tone: "fail", text: "Required access still blocked ✕" };
  if (expected === "deny") return outcome === "failed"
    ? { tone: "pass", text: "Forbidden access is blocked ✓" } : { tone: "fail", text: "Forbidden access gets through ✕" };
  return { tone: "unknown", text: "No requirement states the intended result for this flow" };
}

/** A service/interface record in words, saying whether it was OBSERVED or ASSUMED (projected). */
export function recordText(record: EvidenceRecord | null | undefined): string {
  if (!record) return "No record";
  const parts = [record.state && `state ${record.state}`, record.listening !== undefined && record.listening !== null && (record.listening ? "listening" : "not listening"),
                 record.admin_state && `admin ${record.admin_state}`, record.oper_state && `oper ${record.oper_state}`].filter(Boolean);
  const assumed = /assumed/i.test(record.source ?? "");
  return `${parts.join(", ") || "recorded"} (${assumed ? "assumed in Simulation Lab, projected" : `recorded${record.observed_at ? ` ${record.observed_at}` : ""}`})`;
}

export const VERDICT: Record<string, { tone: "pass" | "fail" | "warn"; text: string }> = {
  fix_works: { tone: "pass", text: "Fix works for the tested requirements" },
  // The target passes, but only with a projected (assumed) result or beside a new configuration concern: review it.
  fix_needs_review: { tone: "warn", text: "Review required — new configuration concerns or projected results" },
  fix_has_side_effects: { tone: "warn", text: "Fix works, but with side effects" },
  fix_incomplete: { tone: "fail", text: "Fix incomplete" },
};

/** A candidate change in plain words. Device ids are shown by their names when the topology knows them; a field the
 * change does not carry is left out rather than guessed. The structured change stays under "Technical details". */
export function changeText(change: Record<string, unknown>, topology: Topology | null): string {
  const name = (id: unknown) => topology?.devices.find((d) => d.id === id)?.name ?? (id === undefined || id === null ? "the device" : String(id));
  const c = change as Record<string, string | number | string[] | undefined>;
  const policy = c.policy_id === undefined ? "the policy" : `policy ${c.policy_id}`;
  switch (c.type) {
    case "firewall_policy":
      if (c.operation === "set_action") return `Set the action of ${policy} on ${name(c.device)} to ${c.action ?? "the given action"}`;
      if (c.operation === "set_source") return `Set the source of ${policy} on ${name(c.device)} to ${(c.srcaddr as string[] | undefined)?.join(", ") || "the given address objects"}`;
      if (c.operation === "delete_policy") return `Delete ${policy} on ${name(c.device)}`;
      if (c.operation === "move_policy") {
        if (c.before !== undefined && c.before !== null) return `Move ${policy} above policy ${c.before} on ${name(c.device)}`;
        if (c.after !== undefined && c.after !== null) return `Move ${policy} below policy ${c.after} on ${name(c.device)}`;
        return `Move ${policy} on ${name(c.device)}`;
      }
      return `Change ${policy} on ${name(c.device)}`;
    case "asa_acl":
    case "ios_acl": {
      const word = c.type === "ios_acl" ? "router access-list" : "access-list";
      const entry = c.entry as unknown as { action?: string; protocol?: string; source?: string; destination?: string; port?: string } | undefined;
      const where = c.entry_index === undefined || c.entry_index === null ? "" : ` entry ${c.entry_index}`;
      if (c.operation === "delete_entry") return `Remove ${word} ${c.acl ?? "?"}${where} on ${name(c.device)}${c.entry_text ? ` (${c.entry_text})` : ""}`;
      if (c.operation === "move_entry") return `Move ${word} ${c.acl ?? "?"}${where} above entry ${c.target_index ?? "?"} on ${name(c.device)}${c.entry_text ? ` (${c.entry_text})` : ""} — the new order applies to every flow that entry matches`;
      if (c.operation === "set_action") {
        const before = typeof c.entry_text === "string" ? c.entry_text : "";
        const after = before.replace(/^(\d+\s+)?(permit|deny)\b/, (_m, seq: string | undefined) => `${seq ?? ""}${c.action ?? "?"}`);
        return `Change ${word} ${c.acl ?? "?"}${where} on ${name(c.device)} to ${c.action ?? "?"}${before ? `: "${before}" becomes "${after}"` : ""} — every other field is kept`;
      }
      const text = entry ? `${entry.action ?? "permit"} ${entry.protocol ?? "ip"} ${entry.source ?? "?"} ${entry.destination ?? "?"}${entry.port ? ` eq ${entry.port}` : ""}` : "an entry";
      const pos = c.position === "end" ? "at the end of" : `${c.position ?? "before"}${where} of`;
      return `Insert "${text}" ${pos} ${word} ${c.acl ?? "?"} on ${name(c.device)}`;
    }
    case "static_route": return `Add a static route to ${c.network ?? "the network"} via ${c.gateway ?? "the next hop"}${c.interface ? ` out ${c.interface}` : ""} on ${name(c.device)}`;
    case "trunk_vlan": return `Allow VLAN ${c.vlan ?? "?"} on trunk ${c.interface ?? "?"} of ${name(c.device)}`;
    case "no_shutdown": return `Re-enable interface ${c.interface ?? "?"} on ${name(c.device)} (no shutdown)`;
    case "assume_interface": return `Assume interface ${c.interface ?? "?"} on ${name(c.asset_id)} is restored (admin up, oper up; projected, not an observation)`;
    case "assume_service": return `Assume the ${c.service ?? ""} service on ${name(c.asset_id)} is restarted (projected, not an observation)`;
    default: return "Configuration change";
  }
}

export const STATE_TEXT: Record<string, { label: string; line: string }> = {
  verified: { label: "Tested in simulation", line: "Checked on a simulated copy of the uploaded configuration against the tested requirements. Not deployed and not confirmed on the real network." },
  projected: { label: "Projected", line: "Assumes the service is restarted; this is not tested by the simulation. Not deployed and not confirmed on the real network." },
  not_run: { label: "Not simulated yet", line: "Run the simulation to compare this candidate with its base run." },
};

export const GROUP_LABEL: Record<string, string> = {
  fixed: "Fixed (was failing)", now_passing_was_unknown: "Now passing (was unknown)", still_failing: "Still failing",
  newly_failing: "Newly failing (was passing)", now_failing_was_unknown: "Now failing (was unknown)",
  newly_unknown: "Newly unknown (was passing)", now_unknown_was_failing: "Now unknown (was failing)", unchanged: "Unchanged",
};
/** The order groups are shown in: repairs first, then what is still or newly wrong. */
export const GROUP_ORDER = ["fixed", "now_passing_was_unknown", "still_failing", "newly_failing", "now_failing_was_unknown",
                            "newly_unknown", "now_unknown_was_failing"] as const;

/** Why a finding cannot get a candidate change, in words. */
export function unsupportedReason(type: string): string {
  return type === "interface_recorded_down" || type === "service_stopped"
    ? "This finding is a dated observation. Changing the uploaded configuration does not change what was recorded; only an explicit, projected assumption can be simulated, and it is not available for this finding."
    : "TwinSight has no supported change type for this kind of finding, so it cannot propose or simulate a fix for it.";
}
