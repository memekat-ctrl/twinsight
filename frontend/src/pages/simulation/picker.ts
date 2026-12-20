/** One Simulation Lab option per Alerts row. Findings about the same VERIFIED firewall policy share a row; the
 * identity comes from `grouping_key` (device + policy id, set by the server from each finding's own evidence), never
 * from titles. Every other finding is a row of its own. */
import type { Finding } from "../../api/types";

export const POLICY_TYPES = ["excess_access", "policy_deny", "policy_order_blocks_access", "broad_rule"] as const;
/** Which component carries the proposal by default when a row groups several findings: the traffic finding first. */
const COMPONENT_ORDER: Record<string, number> = { excess_access: 0, policy_order_blocks_access: 1, policy_deny: 1, broad_rule: 2 };

export interface AlertRow {
  /** Stable key: the verified policy for a grouped row, else the finding id. */
  key: string;
  title: string;
  policy: { device: string; id: string } | null;
  /** Component findings in proposal order; the first is the default one proposals attach to. */
  components: Finding[];
  requirementCodes: string[];
}

export function policyOf(f: Pick<Finding, "type" | "grouping_key">): { device: string; id: string } | null {
  // "<device>:policy:<id>" for a verified policy; "<device>:policy-order-block:<blocking id>:<unreached id>" for an
  // order-blocked flow, which is about the BLOCKING policy (the one that decided the traffic).
  const m = /^([^:]+):policy(?:-order-block)?:([^:]+)(?::.+)?$/.exec(f.grouping_key ?? "");
  return m && (POLICY_TYPES as readonly string[]).includes(f.type) ? { device: m[1].toLowerCase(), id: m[2] } : null;
}

export function alertRows(findings: Finding[]): AlertRow[] {
  const byPolicy = new Map<string, Finding[]>();
  for (const f of findings) {
    const p = policyOf(f);
    if (!p) continue;
    const key = `policy|${p.device}|${p.id}`;
    byPolicy.set(key, [...(byPolicy.get(key) ?? []), f]);
  }
  const placed = new Set<number>();
  const rows: AlertRow[] = [];
  for (const f of findings) {
    if (placed.has(f.id)) continue;
    const p = policyOf(f);
    const members = p ? byPolicy.get(`policy|${p.device}|${p.id}`)! : [f];
    members.forEach((m) => placed.add(m.id));
    const components = [...members].sort((a, b) => (COMPONENT_ORDER[a.type] ?? 9) - (COMPONENT_ORDER[b.type] ?? 9) || a.id - b.id);
    const grouped = p !== null && members.length > 1;
    rows.push({
      key: grouped ? `policy|${p!.device}|${p!.id}` : `finding|${f.id}`,
      title: grouped ? `Policy ${p!.id} on ${(f.device ?? p!.device).toUpperCase()}` : f.title,
      policy: grouped ? p : null, components,
      requirementCodes: [...new Set(members.flatMap((m) => m.requirement_codes))].sort(),
    });
  }
  return rows;
}

export function rowOfFinding(rows: AlertRow[], findingId: number | null): AlertRow | null {
  return findingId === null ? null : rows.find((r) => r.components.some((c) => c.id === findingId)) ?? null;
}
