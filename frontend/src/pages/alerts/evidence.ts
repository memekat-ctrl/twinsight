import { plainDisposition } from "../../plain";
/** Turns a finding's stored evidence into plain checklist lines, using ONLY fields the backend recorded.
 * Markers: "fact" (neutral, a fact that is not itself a failure), "fail" (the failed outcome),
 * "pass" (something that works), "warn" (a recorded observation or a hygiene concern). */
import type { FindingDetail } from "../../api/types";

export type Category = "access_broken" | "unwanted_access" | "rule_hygiene" | "recorded";

export const CATEGORY: Record<Category, { label: string; hint: string; tone: "fail" | "warn" }> = {
  access_broken: { label: "Access broken", hint: "Required traffic does not get through", tone: "fail" },
  unwanted_access: { label: "Unwanted access", hint: "Forbidden traffic proven to get through", tone: "fail" },
  rule_hygiene: { label: "Rule hygiene", hint: "Rules that accept everything", tone: "warn" },
  recorded: { label: "Recorded evidence", hint: "Recorded service or interface state", tone: "warn" },
};
export const CATEGORY_ORDER: Category[] = ["access_broken", "unwanted_access", "rule_hygiene", "recorded"];

const TYPE_CATEGORY: Record<string, Category> = {
  policy_deny: "access_broken", no_policy_permits: "access_broken", missing_route: "access_broken", policy_order_blocks_access: "access_broken",
  port_shutdown: "access_broken", missing_vlan: "access_broken", policy_order_concern: "rule_hygiene", connectivity_failure: "access_broken",
  excess_access: "unwanted_access", broad_rule: "rule_hygiene",
  service_stopped: "recorded", interface_recorded_down: "recorded",
};
export function categoryOf(type: string): Category {
  return TYPE_CATEGORY[type] ?? "access_broken";
}

/** A rule-hygiene concern (a rule that accepts everything, a policy-order concern), not a failure: amber on the
 *  Overview's map and badges, where anything else a finding reports is red. */
export function isHygieneConcern(type: string): boolean {
  return categoryOf(type) === "rule_hygiene";
}

export type Marker = "fact" | "fail" | "pass" | "warn";
export interface Line { marker: Marker; text: string }

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj | null => (v && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : null);
const str = (v: unknown): string | null => (v === null || v === undefined || v === "" ? null : String(v));
const up = (v: unknown) => String(v ?? "").toUpperCase();

function flowText(flow: Obj | null): string | null {
  if (!flow) return null;
  const port = flow.port === null || flow.port === undefined ? "" : `/${flow.port}`;
  return `${flow.src} → ${flow.dst} ${flow.protocol}${port}`;
}

function traceLines(trace: Obj | null, out: Line[]) {
  const hops = Array.isArray(trace?.hops) ? (trace!.hops as Obj[]) : [];
  if (hops.length) out.push({ marker: "fact", text: `Path traced: ${hops.map((h) => up(h.node)).join(" → ")}` });
}

export function checklist(finding: FindingDetail): Line[] {
  const ev = finding.evidence ?? {};
  const out: Line[] = [];
  const flow = obj(ev.flow);
  const trace = obj(ev.trace);
  const point = obj(ev.decision_point);
  const policy = obj(ev.policy);
  const codes = finding.requirement_codes.join(", ");

  switch (categoryOf(finding.type)) {
    case "access_broken": {
      if (flowText(flow)) out.push({ marker: "fact", text: `Required by ${codes}: ${flowText(flow)}` });
      // an order-blocked finding may cover several flows of one fault (TCP and ICMP, say): each is a fact
      const more = (Array.isArray(obj(ev.policy_order)?.flows) ? (obj(ev.policy_order)!.flows as Obj[]) : [])
        .filter((r) => r.src && flowText(r) !== flowText(flow));
      for (const r of more) out.push({ marker: "fact", text: `Also required by ${r.code ?? codes}: ${flowText(r)}` });
      traceLines(trace, out);
      if (point) out.push({ marker: "fact", text: `Decided at ${up(point.node)} (in ${str(point.input_interface) ?? "?"}, out ${str(point.output_interface) ?? "?"})` });
      // Cisco access-lists (ASA or IOS router): the deciding entry — verified, implicit, or unverified — replaces the
      // policy lines, so the alert and the AI explanation read from the same evidence
      const aclEntry = obj(ev.acl_entry);
      if (aclEntry) {
        const listWord = aclEntry.platform === "ios" ? "Router access-list" : "Access-list";
        const binds = Array.isArray(aclEntry.bindings) ? (aclEntry.bindings as Record<string, unknown>[]) : [];
        const where = binds.length ? ` (applied ${binds[0].direction} on ${binds[0].nameif ?? binds[0].interface})` : "";
        if (aclEntry.verified) out.push({ marker: "fact", text: `${listWord} ${aclEntry.acl} entry ${aclEntry.index}${where}: ${aclEntry.body} — verified as the deciding entry` });
        else if (aclEntry.status === "implicit") out.push({ marker: "fact", text: `No entry of ${listWord.toLowerCase()} ${aclEntry.acl}${where} permits this traffic; its implicit deny applies` });
        else out.push({ marker: "fact", text: `Denied by ${listWord.toLowerCase()} ${aclEntry.acl}${where}; deciding entry unverified${aclEntry.reason ? `: ${aclEntry.reason}` : ""}` });
      } else if (policy?.policy_id) {
        out.push({ marker: "fact", text: `Matched policy ${policy.policy_id}${policy.policy_name ? ` (${policy.policy_name})` : ""}` });
        if (policy.action) out.push({ marker: "fact", text: `Policy action: ${up(policy.action)}` });
      } else if (point && policy) {
        out.push({ marker: "fact", text: "No firewall policy matched on this path" });
      }
      const order = obj(ev.policy_order);
      if (order && finding.type === "policy_order_blocks_access") {
        const later = `policy ${order.later_policy}${order.later_name ? ` (${order.later_name})` : ""}`;
        const between = Array.isArray(order.between) ? (order.between as unknown[]).map(String) : [];
        out.push({ marker: "fact", text: `Policy order on ${up(order.firewall)}: policy ${order.effective_policy} (deny) comes first${between.length ? `, then ${between.join(", ")} (deny)` : ""}, then ${later} (accept) — never reached for this traffic` });
        out.push({ marker: "fact", text: `Candidate repair: move policy ${order.later_policy} above policy ${order.effective_policy}. Not verified: simulate it and compare every requirement before and after` });
      }
      // Cisco ASA rule order: both entries, which wins, the overlap and the candidate repairs
      const aclOrder = obj(ev.acl_order);
      const laterPermit = aclOrder ? obj(aclOrder.later_permit) : null;
      const decidingEntry = aclOrder ? obj(aclOrder.deciding) : null;
      if (aclOrder && laterPermit && decidingEntry) {
        out.push({ marker: "fact", text: `Rule order on ${up(aclOrder.firewall)} ${aclOrder.acl}: entry ${decidingEntry.index} (deny) comes first; entry ${laterPermit.index} (permit: ${laterPermit.body}) also matches this flow but is never reached` });
        if (aclOrder.overlap) out.push({ marker: "fact", text: String(aclOrder.overlap) });
        out.push({ marker: "fact", text: `Candidate repairs: remove entry ${decidingEntry.index}, or insert a permit for exactly this flow before it. Not verified: simulate and compare every requirement before and after` });
      }
      const route = obj(ev.missing_route);
      if (route) {
        out.push({ marker: "fact", text: `${up(route.node)} has no route to ${route.network}; it used the default route out ${route.used_interface}` });
        out.push({ marker: "fact", text: `${up(route.neighbour)} owns ${route.network} via ${up(route.node)} ${route.expected_interface}${route.next_hop ? ` (next hop ${route.next_hop})` : ""}` });
      }
      const shut = obj(ev.shutdown_interface);
      if (shut) out.push({ marker: "fact", text: `${up(shut.node)} ${shut.interface} is shut down in the configuration` });
      const vlan = obj(ev.missing_vlan);
      if (vlan) {
        const port = Array.isArray(vlan.switch_port) ? (vlan.switch_port as unknown[]).map(String) : [];
        if (port.length === 2) out.push({ marker: "fact", text: `${port[0].toUpperCase()} ${port[1]} is in VLAN ${vlan.vlan}` });
        const trunks = obj(vlan.trunks) ?? {};
        for (const [trunk, allowed] of Object.entries(trunks)) {
          out.push({ marker: "fact", text: `Trunk ${trunk.toUpperCase()} allows VLANs ${allowed ?? "none"}` });
        }
      }
      if (trace?.disposition) {
        out.push({ marker: "fail", text: `Outcome: ${plainDisposition(up(trace.disposition))}; the required traffic does not get through` });
      }
      break;
    }
    case "unwanted_access": {
      const violations = Array.isArray(ev.violations) ? (ev.violations as Obj[]) : [];
      for (const v of violations) {
        const vp = obj(v.policy);
        const node = str(v.node);
        if (vp?.policy_id) out.push({ marker: "fact", text: `${v.code}: permitted by policy ${vp.policy_id}${vp.policy_name ? ` (${vp.policy_name})` : ""}${node ? ` on ${node.toUpperCase()}` : ""}` });
        const flows = Array.isArray(v.flows) ? (v.flows as Obj[]) : [];
        const first = flows[0];
        if (first) {
          const extra = flows.length > 1 ? ` (+${flows.length - 1} more tested flow${flows.length > 2 ? "s" : ""})` : "";
          out.push({ marker: "fail", text: `Forbidden by ${v.code}, yet it gets through: ${flowText(first)}${extra}` });
        }
      }
      break;
    }
    case "rule_hygiene": {
      if (policy?.policy_id) {
        const from = Array.isArray(policy.srcintf) ? (policy.srcintf as string[]).join(", ") : "any";
        const to = Array.isArray(policy.dstintf) ? (policy.dstintf as string[]).join(", ") : "any";
        out.push({ marker: "fact", text: `Policy ${policy.policy_id}${policy.name ? ` (${policy.name})` : ""} on ${finding.device ?? "the firewall"}: from ${from} to ${to}` });
      } else if (ev.line) {
        out.push({ marker: "fact", text: `Access-list line on ${finding.device ?? "the device"}: ${ev.line}` });
      }
      out.push({ marker: "warn", text: "Accepts any source, any destination and any service" });
      out.push(finding.requirement_codes.length
        ? { marker: "fail", text: `Linked to forbidden traffic that gets through: ${codes}` }
        : { marker: "fact", text: "No tested requirement is violated through it" });
      break;
    }
    case "recorded": {
      const record = obj(ev.record);
      if (record?.observed_at || record?.source) {
        out.push({ marker: "fact", text: `Recorded at ${record?.observed_at ?? "?"}; not a live test` });
      }
      const problems = Array.isArray(ev.problems) ? (ev.problems as string[]) : [];
      if (problems.length) out.push({ marker: "warn", text: `Recorded: ${problems.join(", ")}` });
      const related = obj(ev.related_access);
      const passing = Array.isArray(related?.pass) ? (related!.pass as string[]) : [];
      const failing = Array.isArray(related?.fail) ? (related!.fail as string[]) : [];
      if (passing.length) out.push({ marker: "pass", text: `Network paths to it pass: ${passing.join(", ")}` });
      if (failing.length) out.push({ marker: "fail", text: `Network path also fails: ${failing.join(", ")}` });
      if (finding.type === "interface_recorded_down") out.push({ marker: "fact", text: "The cause is not inferred" });
      break;
    }
  }
  return out;
}

/** The finding endpoint returns "**WHAT HAPPENED:** … **SUGGESTED NEXT STEP:** …". */
export function explanationParts(text: string): { happened: string; next: string } | null {
  const match = text.match(/\*{0,2}WHAT HAPPENED:?\*{0,2}\s*([\s\S]*?)\s*\*{0,2}SUGGESTED NEXT STEP:?\*{0,2}\s*([\s\S]*)$/i);
  return match ? { happened: match[1].trim(), next: match[2].trim() } : null;
}
