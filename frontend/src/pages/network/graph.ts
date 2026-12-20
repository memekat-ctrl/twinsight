/** Pure functions for the Network map: a layout arranged by the CABLING (no invented zones), and the
 * path segments a trace supports. Kept free of React and Cytoscape so they can be tested directly. */
import type { Topology, TopologyDevice, TraceHop } from "../../api/types";

export type Adjacency = Map<string, Set<string>>;

export function adjacency(topology: Topology): Adjacency {
  const adj: Adjacency = new Map(topology.devices.map((d) => [d.id, new Set<string>()]));
  for (const { a, b } of topology.links) {
    if (adj.has(a.device) && adj.has(b.device) && a.device !== b.device) {
      adj.get(a.device)!.add(b.device);
      adj.get(b.device)!.add(a.device);
    }
  }
  return adj;
}

export interface Position { x: number; y: number }

/** An endpoint is a leaf host: a device with an address and at most one cable. A host with two cables
 * carries traffic, so it is laid out with the infrastructure. */
function isLeafHost(d: TopologyDevice, adj: Adjacency): boolean {
  return d.kind === "endpoint" && (adj.get(d.id)?.size ?? 0) <= 1;
}

/** Breadth-first distances over a subset of devices. */
function distances(adj: Adjacency, start: string | string[], within: Set<string>): Map<string, number> {
  const starts = Array.isArray(start) ? start : [start];
  const depth = new Map(starts.map((id) => [id, 0]));
  const queue = [...starts];
  while (queue.length) {
    const node = queue.shift()!;
    for (const next of [...adj.get(node)!].filter((n) => within.has(n)).sort()) {
      if (!depth.has(next)) { depth.set(next, depth.get(node)! + 1); queue.push(next); }
    }
  }
  return depth;
}

/** The layout's starting point for one connected part: the infrastructure device (not a leaf host) at
 * the centre of the infrastructure graph, so the whole picture spreads out from the core instead of
 * from one workstation. Ties: more cables, then id. A part with no infrastructure uses the same rule
 * over its hosts. Input order never matters. */
export function chooseRoot(devices: TopologyDevice[], adj: Adjacency, among: Set<string>): string {
  const inPart = devices.filter((d) => among.has(d.id)).sort((a, b) => a.id.localeCompare(b.id));
  let infra = inPart.filter((d) => !isLeafHost(d, adj));
  if (infra.length === 0) infra = inPart;
  const within = new Set(infra.map((d) => d.id));
  let best = infra[0].id;
  let bestKey = [Infinity, 0];
  for (const d of infra) {
    const ecc = Math.max(...distances(adj, d.id, within).values());
    const key = [ecc, -(adj.get(d.id)?.size ?? 0)];
    if (key[0] < bestKey[0] || (key[0] === bestKey[0] && key[1] < bestKey[1])) { best = d.id; bestKey = key; }
  }
  return best;
}

/** The root's redundant twin, if the cabling shows one: a device of the same role, cabled directly to the
 * root, whose infrastructure neighbours (apart from each other) overlap the root's strongly: at least two
 * in common and at least half of each one's. Two devices are never paired just for sharing a role, and
 * an ambiguous structure (a chain of two firewalls with different neighbours, say) keeps the normal
 * layout. Ties: more shared neighbours, then id. */
export function corePartner(root: string, devices: TopologyDevice[], adj: Adjacency, among: Set<string>): string | null {
  const byId = new Map(devices.map((d) => [d.id, d]));
  const infra = (id: string) => [...adj.get(id)!].filter((n) => among.has(n) && !isLeafHost(byId.get(n)!, adj));
  const role = byId.get(root)?.role ?? null;
  let best: string | null = null;
  let bestShared = 0;
  for (const cand of infra(root).sort()) {
    if ((byId.get(cand)?.role ?? null) !== role) continue;
    const mine = new Set(infra(root).filter((n) => n !== cand));
    const theirs = infra(cand).filter((n) => n !== root);
    const shared = theirs.filter((n) => mine.has(n)).length;
    if (shared >= 2 && shared * 2 >= Math.min(mine.size, theirs.length) && shared > bestShared) { best = cand; bestShared = shared; }
  }
  return best;
}

const mean = (xs: number[]) => xs.reduce((s, x) => s + x, 0) / xs.length;

/** Rows for one side of a part. Each arm (everything hanging off one neighbour of the root) gets its own
 * vertical band: the biggest arm is centred on the root's row and the others are packed above and below
 * it, so a large arm never climbs away from the core. Arm heads are
 * pinned to their band centres; every other device is ordered within its column (barycentre sweeps) and
 * then placed on the average row of its cabled neighbours in the previous column, while the column keeps
 * its order and a minimum spacing. Deterministic: ties by id. */
function placeColumns(columns: string[][], adj: Adjacency, side: Set<string>, gapY: number,
                      armOf: (id: string) => string): Map<string, number> {
  const y = new Map<string, number>();
  if (columns[0]) columns[0].forEach((id, i) => y.set(id, i * gapY)); // the root, then its partner under it
  const colOf = new Map<string, number>();
  columns.forEach((col, c) => col.forEach((id) => colOf.set(id, c)));
  if (columns[1]) {
    // Each arm is a band: its devices in column c occupy n(c) rows centred on the arm's row. Arms cabled to
    // EVERY core device come first (a pair's shared neighbours): with a pair, the first two take the pair's
    // own rows, so each shared switch sits level with one firewall and the other two cables form a plain X
    // between the columns. The biggest other arm is centred on the core; the rest are packed above and
    // below in turn, each as close as its columns allow (skyline), so a lone device still sits right beside
    // the core and a wide arm's hosts never collide with it.
    const core = columns[0] ?? [];
    const occupancy = (head: string) => columns.map((col) => col.filter((id) => armOf(id) === head).length);
    const count = (head: string) => [...colOf.keys()].filter((id) => armOf(id) === head).length;
    const shared = (head: string) => core.every((c) => adj.get(head)!.has(c)) ? 1 : 0;
    const heads = [...columns[1]].sort((a, b) => shared(b) - shared(a) || count(b) - count(a) || a.localeCompare(b));
    const top = columns.map(() => Infinity), bottom = columns.map(() => -Infinity); // rows taken, per column
    const place = (head: string, row: number) => {
      y.set(head, row * gapY);
      occupancy(head).forEach((n, c) => { if (n) { top[c] = Math.min(top[c], row - (n - 1) / 2); bottom[c] = Math.max(bottom[c], row + (n - 1) / 2); } });
    };
    const pairRows = core.length > 1 && heads.length > 1 && shared(heads[0]) && shared(heads[1]);
    const centre = core.length > 1 ? 0.5 : 0;
    let placed = 0;
    if (pairRows) {
      place(heads[0], 0);
      // level with the partner, or just below if the first arm's deeper columns already reach that row
      const n = occupancy(heads[1]);
      place(heads[1], Math.max(1, ...n.map((k, c) => (k && bottom[c] > -Infinity ? bottom[c] + 1 + (k - 1) / 2 : 1))));
      placed = 2;
    }
    else if (heads.length) { place(heads[0], centre); placed = 1; }
    heads.slice(placed).forEach((head, i) => {
      const n = occupancy(head);
      const below = core.length > 1 ? i % 2 === 0 : i % 2 === 1;
      const row = below ? Math.max(...n.map((k, c) => (k && bottom[c] > -Infinity ? bottom[c] + 1 + (k - 1) / 2 : -Infinity)))
                        : Math.min(...n.map((k, c) => (k && top[c] < Infinity ? top[c] - 1 - (k - 1) / 2 : Infinity)));
      place(head, Number.isFinite(row) ? row : centre);
    });
    columns[1] = [...columns[1]].sort((a, b) => y.get(a)! - y.get(b)!);
  }
  const index = new Map<string, number>();
  columns.forEach((col) => col.forEach((id, i) => index.set(id, i)));
  const neighboursIn = (id: string, c: number) => [...adj.get(id)!].filter((n) => side.has(n) && colOf.get(n) === c).sort();
  // Reorder the devices of column c by the average index of their neighbours in column ref. A device with
  // no neighbour there keeps its slot, so a column without a counterpart cannot scramble it.
  const sweep = (c: number, ref: number) => {
    const col = columns[c];
    const bary = new Map<string, number>();
    col.forEach((id) => { const ns = neighboursIn(id, ref); if (ns.length) bary.set(id, mean(ns.map((n) => index.get(n)!))); });
    const movable = col.filter((id) => bary.has(id))
      .sort((a, b) => bary.get(a)! - bary.get(b)! || index.get(a)! - index.get(b)! || a.localeCompare(b));
    let k = 0;
    const next = col.map((id) => (bary.has(id) ? movable[k++] : id));
    next.forEach((id, i) => { col[i] = id; index.set(id, i); });
  };
  for (let pass = 0; pass < 4; pass++) {
    for (let c = columns.length - 2; c >= 2; c--) sweep(c, c + 1);
    for (let c = 2; c < columns.length; c++) sweep(c, c - 1);
  }
  // Rows for one column: as close as possible to the wanted rows (least squares) while keeping the column's
  // order and at least gapY between neighbours. Exact, by pooling adjacent violators on (wanted - i*gapY):
  // a crowded group spreads out around its own wanted rows and a device with room keeps its wanted row.
  const spaced = (wanted: number[]): number[] => {
    const blocks: { sum: number; n: number }[] = [];
    wanted.forEach((w, i) => {
      blocks.push({ sum: w - i * gapY, n: 1 });
      while (blocks.length > 1 && blocks[blocks.length - 2].sum / blocks[blocks.length - 2].n > blocks[blocks.length - 1].sum / blocks[blocks.length - 1].n) {
        const b = blocks.pop()!;
        blocks[blocks.length - 1].sum += b.sum; blocks[blocks.length - 1].n += b.n;
      }
    });
    const out: number[] = [];
    blocks.forEach((b) => { for (let k = 0; k < b.n; k++) out.push(b.sum / b.n + out.length * gapY); });
    return out;
  };
  const relax = (c: number, refs: number[]) => {
    const col = columns[c];
    const wanted = col.map((id) => {
      const ns = refs.flatMap((r) => neighboursIn(id, r)).filter((n) => y.has(n));
      return ns.length ? mean(ns.map((n) => y.get(n)!)) : (y.get(id) ?? 0);
    });
    spaced(wanted).forEach((row, i) => y.set(col[i], row));
  };
  // Outward only: each column is centred on the rows of its neighbours in the column before it, so a
  // group of devices sits centred under its parents and nothing drifts along a long chain of columns.
  for (let c = 2; c < columns.length; c++) relax(c, [c - 1]);
  return y;
}

/** The map's positions, from the cabling and the device roles only.
 *
 * For each connected part: the root is the centre of its infrastructure (chooseRoot). Every other
 * device gets ONE position in the column of its cable distance from the root; every cable is drawn
 * between the two positions, so redundant links, cycles and shared neighbours stay visible (devices with
 * two parents are pulled between them). The root's neighbours start "arms": the largest arm extends to
 * the right, the others to the left, and an arm holding an external host always goes left, so the
 * outside is on the left and the core in the middle. A device reachable through several arms belongs
 * to the arm that reaches it first in breadth-first order (ties by id). Unconnected parts stack below. */
export function cablingLayout(topology: Topology, gapX = 170, gapY = 110): Map<string, Position> {
  const adj = adjacency(topology);
  const devices = [...topology.devices].sort((a, b) => a.id.localeCompare(b.id));
  const byId = new Map(devices.map((d) => [d.id, d]));
  const positions = new Map<string, Position>();
  const remaining = new Set(devices.map((d) => d.id));
  let offsetY = 0; // the top of the next part
  while (remaining.size) {
    const root = chooseRoot(devices, adj, remaining);
    const partner = corePartner(root, devices, adj, remaining);
    const core = partner ? [root, partner] : [root];
    const depth = distances(adj, core, remaining);
    // arms: the core's neighbour through which each device is first reached
    const arm = new Map<string, string>(core.map((id) => [id, root]));
    const order = [...depth.entries()].sort((a, b) => a[1] - b[1] || a[0].localeCompare(b[0])).map(([id]) => id);
    for (const id of order) {
      if (core.includes(id)) continue;
      if (depth.get(id) === 1) { arm.set(id, id); continue; }
      const parents = [...adj.get(id)!].filter((n) => depth.get(n) === depth.get(id)! - 1 && arm.has(n)).sort();
      const votes = new Map<string, number>();
      parents.forEach((p) => votes.set(arm.get(p)!, (votes.get(arm.get(p)!) ?? 0) + 1));
      arm.set(id, [...votes.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0][0]);
    }
    const arms = [...new Set([...arm.values()])].filter((a) => a !== root);
    const size = (a: string) => [...arm.values()].filter((v) => v === a).length;
    const external = (a: string) => [...arm.entries()].some(([id, v]) => v === a && (byId.get(id)?.role ?? "").includes("external"));
    // Sides: an arm with an external host goes left. The others are dealt out largest first to the side
    // with fewer devices so far (ties: the side it shares more cables with, then right), so the picture
    // spreads both ways from the core instead of forming one long chain.
    const bySize = [...arms].sort((a, b) => size(b) - size(a) || a.localeCompare(b));
    const sides: [number, Set<string>][] = [[1, new Set(core)], [-1, new Set(core)]];
    const members = (a: string) => [...arm.entries()].filter(([, v]) => v === a).map(([id]) => id);
    const affinity = (a: string, side: Set<string>) =>
      members(a).reduce((n, id) => n + [...adj.get(id)!].filter((x) => side.has(x) && !core.includes(x)).length, 0);
    for (const a of bySize) {
      const [right, left] = [sides[0][1], sides[1][1]];
      const pick = external(a) ? left
        : left.size < right.size ? left : right.size < left.size ? right
        : affinity(a, left) > affinity(a, right) ? left : right;
      members(a).forEach((id) => pick.add(id));
    }
    for (const [sign, members] of sides) {
      const columns: string[][] = [];
      for (const id of order) if (members.has(id)) (columns[depth.get(id)!] ??= []).push(id);
      columns[0] = [...core]; // the root first, its partner under it
      if (columns.length <= 1 && sign === -1) continue;
      const rows = placeColumns(columns, adj, members, gapY, (id) => arm.get(id)!);
      for (const [id, y] of rows) positions.set(id, { x: sign * depth.get(id)! * gapX, y });
    }
    // Pack this part below the previous one using its ACTUAL extent.
    const ys = [...depth.keys()].map((id) => positions.get(id)!.y);
    const top = Math.min(...ys);
    for (const id of depth.keys()) {
      positions.set(id, { x: positions.get(id)!.x, y: positions.get(id)!.y - top + offsetY });
      remaining.delete(id);
    }
    offsetY += Math.max(...ys) - top + 2 * gapY; // its height plus one empty row
  }
  return positions;
}

export interface CableElement { id: string; source: string; target: string; detour?: number }

/** The drawn footprint of a device: its 64px icon box and the two-line label under it (about 110px wide,
 * from 40px to 74px below the centre), plus the gap a straight cable must keep from either. Exported for
 * the tests. */
export const FOOTPRINT = { icon: 32, labelHalfWidth: 55, labelTop: 40, labelBottom: 74, gap: 6 };

function rectDistance(p: { x: number; y: number }, cx: number, cy: number, hw: number, hh: number): number {
  const dx = Math.max(Math.abs(p.x - cx) - hw, 0), dy = Math.max(Math.abs(p.y - cy) - hh, 0);
  return Math.hypot(dx, dy);
}

/** The least distance between the straight cable a-b and a device drawn at p (icon or label), sampled
 * along the cable every few pixels. */
export function cableClearance(a: Position, b: Position, p: Position): number {
  const steps = Math.max(1, Math.ceil(Math.hypot(b.x - a.x, b.y - a.y) / 4));
  let best = Infinity;
  for (let i = 0; i <= steps; i++) {
    const s = { x: a.x + (b.x - a.x) * (i / steps), y: a.y + (b.y - a.y) * (i / steps) };
    const icon = rectDistance(s, p.x, p.y, FOOTPRINT.icon, FOOTPRINT.icon);
    const label = rectDistance(s, p.x, (FOOTPRINT.labelTop + FOOTPRINT.labelBottom) / 2 + p.y,
                               FOOTPRINT.labelHalfWidth, (FOOTPRINT.labelBottom - FOOTPRINT.labelTop) / 2);
    best = Math.min(best, icon, label);
  }
  return best;
}

/** The device a straight cable comes too close to, if any, and on which side of the cable it lies
 * (+1 right of travel, -1 left, 0 on the line). */
function nearest(a: Position, b: Position, others: Position[]): { distance: number; side: number } {
  let best = { distance: Infinity, side: 0 };
  for (const p of others) {
    const distance = cableClearance(a, b, p) - FOOTPRINT.gap;
    if (distance < best.distance) {
      const cross = (b.x - a.x) * (p.y - a.y) - (b.y - a.y) * (p.x - a.x);
      best = { distance, side: Math.sign(cross) };
    }
  }
  return best;
}

/** One drawn cable per link, in link order, with the link's own endpoints: nothing is merged or dropped,
 * so two cables between the same devices are two elements. A cable whose straight line would pass through
 * or touch a device it is not cabled to (icon or label) is given a detour: a sideways bow (pixels) to the
 * other side of that device, so a cable passing a device is never mistaken for a connection to it. A cable
 * between devices in the same column bows towards the core (x = 0), wider the more rows it spans. The
 * top-left endpoint is written first so the bow's side does not depend on the link's own order. */
export function cableElements(topology: Topology, positions: Map<string, Position>, gapY = 110): CableElement[] {
  return topology.links.map((l, i) => {
    const [p, q] = [positions.get(l.a.device), positions.get(l.b.device)];
    const element: CableElement = { id: `cable-${i}`, source: l.a.device, target: l.b.device };
    if (!p || !q) return element;
    const aFirst = p.x < q.x || (p.x === q.x && p.y <= q.y);
    const [a, b, source, target] = aFirst ? [p, q, l.a.device, l.b.device] : [q, p, l.b.device, l.a.device];
    const others = topology.devices.filter((d) => d.id !== l.a.device && d.id !== l.b.device)
      .map((d) => positions.get(d.id)).filter((x): x is Position => !!x);
    const near = nearest(a, b, others);
    if (near.distance >= 0) return element;
    if (a.x === b.x) {
      const rows = Math.max(1, Math.round((b.y - a.y) / gapY));
      // travelling down, a positive bow goes to the viewer's left; bow towards the core (x = 0), where the
      // cables of the devices passed fan in, rather than through their own outward cables
      return { id: element.id, source, target, detour: (a.x > 0 ? 1 : -1) * 28 * rows };
    }
    return { id: element.id, source, target, detour: (near.side || 1) * -1 * 48 };
  });
}

export type Segment =
  | { kind: "trace"; from: string; to: string }                        // two consecutive hops, directly cabled
  | { kind: "via-switch"; from: string; to: string; through: string[] } // the ONLY switch route in the cabling
  | { kind: "multiple-routes"; from: string; to: string }               // more than one switch route: not chosen
  | { kind: "no-route"; from: string; to: string };                     // no cable or switch route supports it

/** Switch-only routes between two devices, of ANY length. Without forwarding evidence a longer route is as
 * possible as a shorter one, so this stops as soon as a second route is found: the answer is only ever
 * "none", "exactly this one" or "more than one". */
function switchRoutes(adj: Adjacency, devices: Map<string, TopologyDevice>, from: string, to: string, limit = 2): string[][] {
  const isSwitch = (id: string) => (devices.get(id)?.role ?? "") === "switch";
  const found: string[][] = [];
  const walk = (node: string, path: string[], seen: Set<string>) => {
    for (const next of [...(adj.get(node) ?? [])].sort()) {
      if (found.length >= limit) return;
      if (next === to) { found.push([...path, next]); continue; }
      if (isSwitch(next) && !seen.has(next)) {
        seen.add(next);
        walk(next, [...path, next], seen);
        seen.delete(next);
      }
    }
  };
  walk(from, [from], new Set([from]));
  return found;
}

/** Map Batfish's routing hops onto the cabling. Only segments the trace or the cabling SUPPORT are drawn:
 * a direct cable, or the one and only switch route between two hops. Nothing is guessed otherwise. */
export function pathSegments(topology: Topology, hops: TraceHop[]): Segment[] {
  const adj = adjacency(topology);
  const byBatfish = new Map(topology.devices.map((d) => [d.batfish_name.toLowerCase(), d.id]));
  const devices = new Map(topology.devices.map((d) => [d.id, d]));
  const ids = hops.map((h) => byBatfish.get(h.node.toLowerCase())).filter((id): id is string => !!id);
  const segments: Segment[] = [];
  for (let i = 0; i + 1 < ids.length; i++) {
    const [from, to] = [ids[i], ids[i + 1]];
    if (adj.get(from)?.has(to)) { segments.push({ kind: "trace", from, to }); continue; }
    const routes = switchRoutes(adj, devices, from, to);
    segments.push(routes.length === 1 ? { kind: "via-switch", from, to, through: routes[0].slice(1, -1) }
      : routes.length === 0 ? { kind: "no-route", from, to } : { kind: "multiple-routes", from, to });
  }
  return segments;
}

/** Device ids of the hops, in order (hop names are Batfish node names). */
export function hopDeviceIds(topology: Topology, hops: TraceHop[]): string[] {
  const byBatfish = new Map(topology.devices.map((d) => [d.batfish_name.toLowerCase(), d.id]));
  return hops.map((h) => byBatfish.get(h.node.toLowerCase())).filter((id): id is string => !!id);
}

const ROLE_WORDS: Record<string, string> = {
  firewall: "Firewall", router: "Router", switch: "Switch", user_pc: "User PC", web_server: "Web server",
  application_server: "Application server", database_server: "Database server", external_test_host: "External host",
};
export function roleText(role: string | null): string {
  if (!role) return "Device";
  return ROLE_WORDS[role] ?? role.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase());
}
