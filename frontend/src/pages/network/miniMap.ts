/** The Overview's mini map: what to draw, from ONE run's own results. Pure (no drawing), so it is tested directly.
 *
 * - Diagnosed devices: the devices the run's findings name (topology markers: the finding's device and the devices of
 *   its interfaces), the same set the Network page marks. A device whose ONLY findings are rule-hygiene concerns (a
 *   broad rule, a policy-order concern) is a concern: amber ring, no pulse. One failing finding makes it red (red wins).
 * - Failing paths: each finding of a FAILING access requirement that stored its own trace (evidence.trace, the exact
 *   flow it diagnosed). Its cables are red; they "move" from the source up to the diagnosed device and stop there;
 *   cables after it stay red without moving. A diagnosed device that is not on the trace stops the movement where the
 *   trace stopped, with ONE exception: when the trace stopped at a device directly cabled to the diagnosed device (and
 *   to exactly one of the finding's diagnosed devices), that single cable is drawn too, moving, ending at the diagnosed
 *   device. Never more than that one cable, and never through a switch.
 * - Verified paths: every stored trace of every PASSING access requirement (a deny requirement passes when the traffic
 *   is blocked, so its line ends at the device that blocked it): green, never moving.
 * - Everything else stays neutral. Hops are mapped onto cables with pathSegments: a direct cable, or the one and only
 *   switch route; anything else (no route, several routes) is not drawn. Red wins over green on a shared cable. */
import type { FindingDetail, RequirementResult, Topology, TraceHop } from "../../api/types";
import { plainText } from "../../plain";
import { isHygieneConcern } from "../alerts/evidence";
import { adjacency, hopDeviceIds, pathSegments, type Segment } from "./graph";

export type EdgeTone = "fail" | "pass";
export interface PlannedEdge { a: string; b: string; tone: EdgeTone; moving: boolean; from: string; to: string }
export interface MiniMapPlan {
  /** device id → the findings naming it (run order), for the pulse, the tooltip and the click */
  diagnosed: Map<string, { id: number; title: string }[]>;
  /** marked devices whose findings are all hygiene concerns (amber); every other marked device is red */
  concernOnly: Set<string>;
  /** cable (unordered device pair, "a|b" with a < b) → how it is drawn; from → to is the direction of travel */
  edges: Map<string, PlannedEdge>;
  failingPaths: number;
  verifiedPaths: number;
  /** devices on a drawn failing / verified path (tooltip wording) */
  onFailing: Set<string>;
  onVerified: Set<string>;
}

export const pairKey = (a: string, b: string) => (a < b ? `${a}|${b}` : `${b}|${a}`);
const asHops = (nodes: string[]): TraceHop[] => nodes.map((node) => ({ node, steps: [] }));

/** The cables of a path in travel order, each with the index of the hop it leaves from. */
function cablesOf(segments: Segment[]): { from: string; to: string; hop: number }[] {
  const out: { from: string; to: string; hop: number }[] = [];
  segments.forEach((s, hop) => {
    if (s.kind === "trace") out.push({ from: s.from, to: s.to, hop });
    if (s.kind === "via-switch") {
      const chain = [s.from, ...s.through, s.to];
      chain.slice(1).forEach((id, i) => out.push({ from: chain[i], to: id, hop }));
    }
  });
  return out;
}

function traceNodes(evidence: Record<string, unknown>): string[] | null {
  const trace = evidence.trace as { hops?: { node?: unknown }[] } | undefined;
  if (!trace || !Array.isArray(trace.hops)) return null;
  return trace.hops.map((h) => (typeof h?.node === "string" ? h.node : "")).filter(Boolean);
}

export function miniMapPlan(topology: Topology, requirements: RequirementResult[], findings: FindingDetail[]): MiniMapPlan {
  const diagnosed = new Map<string, { id: number; title: string }[]>();
  const markerDevices = new Map<number, Set<string>>();
  const failingDevice = new Set<string>();
  for (const m of topology.markers) {
    const ids = new Set([m.device, ...m.interfaces.map((i) => i.device)].filter((x): x is string => !!x));
    markerDevices.set(m.finding_id, ids);
    ids.forEach((id) => diagnosed.set(id, [...(diagnosed.get(id) ?? []), { id: m.finding_id, title: m.title }]));
    if (!isHygieneConcern(m.type)) ids.forEach((id) => failingDevice.add(id));
  }
  const concernOnly = new Set([...diagnosed.keys()].filter((id) => !failingDevice.has(id)));
  const adj = adjacency(topology);
  const access = requirements.filter((r) => r.kind === "access");
  const failing = new Set(access.filter((r) => r.status === "fail").map((r) => r.code));
  const edges = new Map<string, PlannedEdge>();
  const onFailing = new Set<string>();
  const onVerified = new Set<string>();
  let failingPaths = 0;
  let verifiedPaths = 0;

  // Verified (green) first, so a failing path drawn later always wins its cables.
  for (const req of access.filter((r) => r.status === "pass")) {
    for (const flow of req.flows ?? []) {
      for (const trace of flow.traces ?? []) {
        const cables = cablesOf(pathSegments(topology, asHops(trace.nodes)));
        if (cables.length === 0) continue;
        verifiedPaths += 1;
        hopDeviceIds(topology, asHops(trace.nodes)).forEach((id) => onVerified.add(id));
        for (const c of cables) {
          const key = pairKey(c.from, c.to);
          if (!edges.has(key)) edges.set(key, { a: c.from < c.to ? c.from : c.to, b: c.from < c.to ? c.to : c.from, tone: "pass", moving: false, from: c.from, to: c.to });
        }
      }
    }
  }

  for (const f of findings) {
    if (!f.requirement_codes.some((code) => failing.has(code))) continue;      // a concern on a passing rule is not a failing path
    const nodes = traceNodes(f.evidence ?? {});
    if (!nodes) continue;
    const ids = hopDeviceIds(topology, asHops(nodes));
    let cables = cablesOf(pathSegments(topology, asHops(nodes)));
    const blamed = markerDevices.get(f.id) ?? new Set<string>();
    const found = ids.findIndex((id) => blamed.has(id));
    let stop = found >= 0 ? found : ids.length - 1;                          // not on the trace: where the trace stopped
    if (found < 0 && ids.length > 0) {
      // the trace stopped next to the diagnosed device: the one cable between them, and nothing further
      const last = ids[ids.length - 1];
      const next = [...blamed].filter((id) => adj.get(last)?.has(id));
      if (next.length === 1) {
        cables = [...cables, { from: last, to: next[0], hop: ids.length - 1 }];
        stop = ids.length;
        ids.push(next[0]);
      }
    }
    if (cables.length === 0) continue;
    failingPaths += 1;
    ids.forEach((id) => onFailing.add(id));
    for (const c of cables) {
      const key = pairKey(c.from, c.to);
      const moving = c.hop < stop;
      const prev = edges.get(key);
      if (prev?.tone === "fail" && (prev.moving || !moving)) continue;      // already red (and moving if it should)
      edges.set(key, { a: c.from < c.to ? c.from : c.to, b: c.from < c.to ? c.to : c.from, tone: "fail", moving, from: c.from, to: c.to });
    }
  }
  return { diagnosed, concernOnly, edges, failingPaths, verifiedPaths, onFailing, onVerified };
}

/** Classes for one drawn cable (edge source/target as drawn) and one device. Motion classes only when motion is allowed. */
export function edgeClasses(plan: MiniMapPlan, source: string, target: string, motion: boolean): string[] {
  const e = plan.edges.get(pairKey(source, target));
  if (!e) return [];
  if (e.tone === "pass") return ["flow-pass"];
  if (!e.moving) return ["flow-fail", "flow-beyond"];
  return motion ? ["flow-fail", "flow-moving", e.from === source ? "flow-fwd" : "flow-rev"] : ["flow-fail"];
}

export function nodeClasses(plan: MiniMapPlan, id: string, motion: boolean): string[] {
  if (!plan.diagnosed.has(id)) return [];
  if (plan.concernOnly.has(id)) return ["concern"];                       // amber ring, never a pulse
  return motion ? ["diagnosed", "pulse"] : ["diagnosed"];
}

/** Hover text for a device: its name and what this run says about it. */
export function nodeTooltip(plan: MiniMapPlan, id: string, name: string, role: string): string {
  const found = plan.diagnosed.get(id);
  const what = found && (found.length === 1 ? plainText(found[0].title) : `${found.length} findings`);
  const result = found
    ? `${plan.concernOnly.has(id) ? "Concern (hygiene)" : "Diagnosed"}: ${what} (click to open)`
    : plan.onFailing.has(id) ? "On a failing path"
    : plan.onVerified.has(id) ? "Verified (requirement passes)"
    : "Not tested";
  return `${name} · ${role}\n${result}`;
}
