import { describe, expect, it } from "vitest";
import type { Topology, TopologyDevice } from "../api/types";
import { adjacency, cableClearance, cableElements, cablingLayout, chooseRoot, corePartner, FOOTPRINT, pathSegments } from "../pages/network/graph";
import { baselineTopology, hop } from "./topologyFixture";
import { campusTopology } from "./campusFixture";

/** Crossings between cables that join the same two neighbouring columns (the only ones a layered layout can avoid). */
function crossings(topology: Topology, pos: Map<string, { x: number; y: number }>): number {
  const cables = topology.links.map(({ a, b }) => [pos.get(a.device)!, pos.get(b.device)!])
    .map(([p, q]) => (p.x <= q.x ? [p, q] : [q, p]));
  let n = 0;
  for (let i = 0; i < cables.length; i++) {
    for (let j = i + 1; j < cables.length; j++) {
      const [[a1, b1], [a2, b2]] = [cables[i], cables[j]];
      const sameColumns = a1.x === a2.x && b1.x === b2.x && a1.x !== b1.x;
      if (sameColumns && (a1.y - a2.y) * (b1.y - b2.y) < 0) n += 1;
    }
  }
  return n;
}
/** A naive layered layout with the same root and columns, each column in id order: the reference the
 * real layout must beat on crossings. */
function naiveLayout(topology: Topology, gap = 100) {
  const pos = cablingLayout(topology, gap, gap);
  const columns = new Map<number, string[]>();
  for (const [id, p] of pos) (columns.get(p.x) ?? columns.set(p.x, []).get(p.x)!).push(id);
  const naive = new Map<string, { x: number; y: number }>();
  for (const [x, ids] of columns) ids.sort().forEach((id, i) => naive.set(id, { x, y: i * gap }));
  return naive;
}
const shuffle = <T,>(xs: T[], seed: number) => xs.map((x, i) => [Math.sin(seed * (i + 1)) * 1000, x] as const)
  .sort((a, b) => a[0] - b[0]).map(([, x]) => x);

describe("layout by cabling", () => {
  it("starts from the infrastructure, with the external host at the left edge", () => {
    const t = baselineTopology();
    expect(chooseRoot(t.devices, adjacency(t), new Set(t.devices.map((d) => d.id)))).toBe("i-fw");
    const pos = cablingLayout(t, 100, 100);
    const column = (id: string) => pos.get(id)!.x / 100;
    expect(column("ext-pc")).toBe(Math.min(...[...pos.values()].map((p) => p.x / 100)));
    expect(column("ext-pc") < column("rt1") && column("rt1") < column("p-fw") && column("p-fw") < column("i-fw")).toBe(true);
    expect(column("sw1")).toBe(column("i-fw") + 1);
    expect(column("sw2")).toBe(column("i-fw") + 1);
    expect(["it-pc", "hr-pc", "app-s", "db-s"].map(column)).toEqual([2, 2, 2, 2].map((n) => column("i-fw") + n));
    expect(crossings(t, pos)).toBe(0);
  });

  it("never starts from a workstation: the root of the campus is a core device", () => {
    const t = campusTopology();
    const root = chooseRoot(t.devices, adjacency(t), new Set(t.devices.map((d) => d.id)));
    expect(t.devices.find((d) => d.id === root)!.kind).toBe("network_device");
    expect(["firewall", "router", "switch"]).toContain(t.devices.find((d) => d.id === root)!.role);
  });

  it("is stable, overlap-free and independent of input order", () => {
    const a = cablingLayout(baselineTopology());
    const b = cablingLayout(baselineTopology());
    expect([...a.entries()]).toEqual([...b.entries()]);
    for (const t of [baselineTopology(), campusTopology()]) {
      const ref = cablingLayout(t);
      for (const seed of [3, 7]) {
        const shuffled = { ...t, devices: shuffle(t.devices, seed), links: shuffle(t.links, seed).map(({ a, b }) => (seed % 2 ? { a: b, b: a } : { a, b })) };
        const got = cablingLayout(shuffled);
        for (const [id, p] of ref) expect(got.get(id)).toEqual(p);
      }
      const byColumn = new Map<number, number[]>();
      for (const p of ref.values()) (byColumn.get(p.x) ?? byColumn.set(p.x, []).get(p.x)!).push(p.y);
      for (const ys of byColumn.values()) {
        ys.sort((p, q) => p - q);
        for (let i = 1; i < ys.length; i++) expect(ys[i] - ys[i - 1]).toBeGreaterThanOrEqual(110 - 1e-6);
      }
    }
  });

  it("keeps hosts beside their switch and redundant pairs together on the campus", () => {
    const t = campusTopology();
    const pos = cablingLayout(t, 100, 100);
    const adj = adjacency(t);
    for (const d of t.devices.filter((x) => x.kind === "endpoint")) {
      const [sw] = [...adj.get(d.id)!];
      const [p, q] = [pos.get(d.id)!, pos.get(sw)!];
      expect(Math.abs(p.x - q.x)).toBe(100);                 // the next column out from its switch
      expect(Math.abs(p.y - q.y)).toBeLessThanOrEqual(300);  // and close to it
    }
    const near = (a: string, b: string) => Math.abs(pos.get(a)!.x - pos.get(b)!.x) <= 100 && Math.abs(pos.get(a)!.y - pos.get(b)!.y) <= 200;
    expect(near("dist-sw-01", "dist-sw-02")).toBe(true);
    expect(near("fw-asa-01", "fw-asa-02")).toBe(true);
    // every device has one position; every cable joins two placed devices
    expect(pos.size).toBe(31);
    for (const { a, b } of t.links) { expect(pos.has(a.device)).toBe(true); expect(pos.has(b.device)).toBe(true); }
    // each branch is compact: router, switch and PC in three consecutive columns on the same side
    for (const [router, sw, pc] of [["doha", "r29", "d-pc"], ["dubai", "r30", "du-pc"], ["riyadh", "r18", "r-pc"]]) {
      const xs = [router, sw, pc].map((id) => pos.get(id)!.x);
      expect(Math.sign(xs[1] - xs[0])).toBe(Math.sign(xs[2] - xs[1]));
      expect(Math.abs(xs[2] - xs[0])).toBe(200);
    }
  });

  it("spreads the campus both ways from the core and crosses fewer cables than an id-ordered layering", () => {
    const t = campusTopology();
    const pos = cablingLayout(t, 100, 100);
    const xs = [...pos.values()].map((p) => p.x);
    expect(Math.min(...xs)).toBeLessThan(0);
    expect(Math.max(...xs)).toBeGreaterThan(0);
    const columns = new Set(xs).size;
    expect(columns).toBeLessThanOrEqual(12);
    expect(crossings(t, pos)).toBeLessThan(crossings(t, naiveLayout(t)));
    expect(crossings(t, pos)).toBeLessThanOrEqual(6);
    // the two big arms run along the root's row instead of climbing away from it: the devices on the
    // campus spine (SW2 → IPS → SW3) and the WAN hub keep the root's row; the pair's other shared
    // neighbours sit level with (or just under) the partner
    const adj = adjacency(t);
    const all = new Set(t.devices.map((d) => d.id));
    const root = chooseRoot(t.devices, adj, all);
    const partner = corePartner(root, t.devices, adj, all)!;
    for (const id of ["sw2", "ips", "sw3", "manamahq"]) expect(Math.abs(pos.get(id)!.y - pos.get(root)!.y)).toBeLessThan(1);
    for (const id of ["isolate", "dmz-sw"]) expect(pos.get(id)!.y - pos.get(partner)!.y).toBeGreaterThanOrEqual(-1);
    expect(pos.get(partner)!.x).toBe(pos.get(root)!.x);
    expect(pos.get(partner)!.y - pos.get(root)!.y).toBe(100);
  });
});

describe("redundant core pair and cable drawing", () => {
  const dev = (id: string, role: string, ip: string | null = null): TopologyDevice =>
    ({ id, name: id.toUpperCase(), batfish_name: id, kind: ip ? "endpoint" : "network_device", role, zone: null, ip, interfaces: [] });
  const cable = (a: string, b: string) => ({ a: { device: a, interface: "x" }, b: { device: b, interface: "y" } });
  const all = (t: Topology) => new Set(t.devices.map((d) => d.id));

  it("stacks the campus firewall pair in one column and surrounds it with the shared switches", () => {
    const t = campusTopology();
    const pos = cablingLayout(t, 100, 100);
    expect(corePartner("fw-asa-01", t.devices, adjacency(t), all(t))).toBe("fw-asa-02");
    expect(pos.get("fw-asa-02")!.x).toBe(pos.get("fw-asa-01")!.x);
    expect(pos.get("fw-asa-02")!.y - pos.get("fw-asa-01")!.y).toBe(100);
    for (const id of ["sw2", "isolate"]) expect(pos.get(id)!.x).toBe(pos.get("fw-asa-01")!.x - 100);
    for (const id of ["sw1", "dmz-sw"]) expect(pos.get(id)!.x).toBe(pos.get("fw-asa-01")!.x + 100);
  });

  it("does not pair a firewall chain, a single firewall or two unrelated firewalls", () => {
    const lab = baselineTopology(); // p-fw and i-fw are cabled directly but share no neighbour: a chain
    expect(corePartner("i-fw", lab.devices, adjacency(lab), all(lab))).toBeNull();
    expect(corePartner("p-fw", lab.devices, adjacency(lab), all(lab))).toBeNull();
    const single = baselineTopology({
      devices: [dev("fw", "firewall"), dev("sa", "switch"), dev("sb", "switch"), dev("h1", "user_pc", "10.0.0.1"), dev("h2", "user_pc", "10.0.0.2")],
      links: [cable("fw", "sa"), cable("fw", "sb"), cable("sa", "h1"), cable("sb", "h2")] });
    expect(chooseRoot(single.devices, adjacency(single), all(single))).toBe("fw");
    expect(corePartner("fw", single.devices, adjacency(single), all(single))).toBeNull();
    const unrelated = baselineTopology({
      devices: [dev("fw-a", "firewall"), dev("fw-b", "firewall"), dev("core", "router"), dev("s1", "switch"), dev("s2", "switch"),
                dev("s3", "switch"), dev("s4", "switch"), dev("ha", "user_pc", "10.0.1.1"), dev("hb", "user_pc", "10.0.2.1")],
      links: [cable("fw-a", "core"), cable("fw-b", "core"), cable("fw-a", "s1"), cable("fw-a", "s2"), cable("fw-b", "s3"),
              cable("fw-b", "s4"), cable("s1", "ha"), cable("s3", "hb")] });
    const adj = adjacency(unrelated);
    for (const id of ["fw-a", "fw-b", "core"]) expect(corePartner(id, unrelated.devices, adj, all(unrelated))).toBeNull();
    const pos = cablingLayout(unrelated, 100, 100);
    expect(pos.get("fw-a")!.x).not.toBe(pos.get("fw-b")!.x); // normal layout: the two firewalls are arms of the core
  });

  it("pairs by connectivity, not by role name: two routers sharing their switches are a pair", () => {
    const t = baselineTopology({
      devices: [dev("edge-a", "router"), dev("edge-b", "router"), dev("sw-x", "switch"), dev("sw-y", "switch"), dev("sw-z", "switch"),
                dev("up", "router"), dev("h", "user_pc", "10.9.9.9"), dev("k", "user_pc", "10.9.9.8")],
      links: [cable("edge-a", "edge-b"), cable("edge-a", "sw-x"), cable("edge-b", "sw-x"), cable("edge-a", "sw-y"), cable("edge-b", "sw-y"),
              cable("edge-a", "sw-z"), cable("edge-b", "sw-z"), cable("up", "edge-a"), cable("sw-x", "h"), cable("sw-y", "k")] });
    const adj = adjacency(t);
    const root = chooseRoot(t.devices, adj, all(t));
    const partner = corePartner(root, t.devices, adj, all(t));
    expect(new Set([root, partner])).toEqual(new Set(["edge-a", "edge-b"]));
    const pos = cablingLayout(t, 100, 100);
    expect(pos.get("edge-a")!.x).toBe(pos.get("edge-b")!.x);
    expect(Math.abs(pos.get("edge-a")!.y - pos.get("edge-b")!.y)).toBe(100);
  });

  it("draws exactly the input cables: one element per link, same endpoints, duplicates kept", () => {
    for (const t of [baselineTopology(), campusTopology()]) {
      const pos = cablingLayout(t);
      const els = cableElements(t, pos);
      expect(els).toHaveLength(t.links.length);
      expect(new Set(els.map((e) => e.id)).size).toBe(t.links.length);
      els.forEach((e, i) => expect(new Set([e.source, e.target])).toEqual(new Set([t.links[i].a.device, t.links[i].b.device])));
    }
    const campus = cableElements(campusTopology(), cablingLayout(campusTopology()));
    const between = (a: string, b: string) => campus.filter((e) => new Set([e.source, e.target]).size === 2 && [e.source, e.target].includes(a) && [e.source, e.target].includes(b));
    expect(between("fw-asa-01", "fw-asa-02")).toHaveLength(2);
    expect(between("dist-sw-01", "dist-sw-02")).toHaveLength(2);
    expect(between("sw3", "ips")).toHaveLength(2);
  });

  it("no straight cable touches a device it is not cabled to; only cables that would get a detour", () => {
    for (const t of [baselineTopology(), campusTopology()]) {
      const pos = cablingLayout(t);
      for (const e of cableElements(t, pos)) {
        const [a, b] = [pos.get(e.source)!, pos.get(e.target)!];
        const worst = Math.min(...t.devices.filter((d) => d.id !== e.source && d.id !== e.target).map((d) => cableClearance(a, b, pos.get(d.id)!)));
        if (e.detour) expect(worst).toBeLessThan(FOOTPRINT.gap);
        else expect(worst).toBeGreaterThanOrEqual(FOOTPRINT.gap);
      }
    }
  });

  it("bows a same-column cable past the devices between its ends, and the bow side does not depend on link order", () => {
    const t = campusTopology();
    const pos = cablingLayout(t);
    const flipped = { ...t, links: t.links.map(({ a, b }) => ({ a: b, b: a })) };
    const byPair = (els: ReturnType<typeof cableElements>) => new Map(els.map((e) => [[e.source, e.target].sort().join("|"), e]));
    const one = byPair(cableElements(t, pos)), two = byPair(cableElements(flipped, pos));
    const dr = one.get("doha|riyadh")!;
    expect(dr.detour).toBeDefined();
    expect(Math.abs(dr.detour!)).toBeGreaterThan(Math.abs(one.get("dubai|riyadh")!.detour!)); // three rows bow wider than two
    for (const [k, e] of one) { expect(two.get(k)!.detour).toBe(e.detour); if (e.detour) expect(two.get(k)!.source).toBe(e.source); }
  });
});

describe("layout of disconnected parts", () => {
  const dev = (id: string, role: string, ip: string | null = null): TopologyDevice =>
    ({ id, name: id.toUpperCase(), batfish_name: id, kind: ip ? "endpoint" : "network_device", role, zone: null, ip, interfaces: [] });
  const cable = (a: string, b: string) => ({ a: { device: a, interface: "x" }, b: { device: b, interface: "y" } });

  it("reproduction: a 2-device part, then an external host with five leaves, gets 8 distinct positions", () => {
    const t = baselineTopology({
      devices: [dev("ext-a", "external_test_host", "1.1.1.1"), dev("r1", "router"),
                dev("ext-b", "external_test_host", "2.2.2.2"),
                ...[1, 2, 3, 4, 5].map((n) => dev(`leaf${n}`, "user_pc", `10.0.0.${n}`))],
      links: [cable("ext-a", "r1"), ...[1, 2, 3, 4, 5].map((n) => cable("ext-b", `leaf${n}`))],
    });
    const pos = cablingLayout(t);
    expect(new Set([...pos.values()].map((p) => `${p.x},${p.y}`)).size).toBe(8);
  });

  it("keeps every part's devices below the previous part's devices", () => {
    const parts = [3, 1, 6, 2, 4];
    const devices = parts.flatMap((leaves, p) => [dev(`hub${p}`, "external_test_host", `1.0.0.${p}`),
      ...Array.from({ length: leaves }, (_, i) => dev(`p${p}l${i}`, "user_pc", `10.${p}.0.${i}`))]);
    const links = parts.flatMap((leaves, p) => Array.from({ length: leaves }, (_, i) => cable(`hub${p}`, `p${p}l${i}`)));
    const pos = cablingLayout(baselineTopology({ devices, links }), 100, 100);
    expect(new Set([...pos.values()].map((q) => `${q.x},${q.y}`)).size).toBe(devices.length);
    const bounds = parts.map((leaves, p) => {
      const ys = [`hub${p}`, ...Array.from({ length: leaves }, (_, i) => `p${p}l${i}`)].map((id) => pos.get(id)!.y);
      return [Math.min(...ys), Math.max(...ys)];
    }).sort((a, b) => a[0] - b[0]);
    for (let i = 1; i < bounds.length; i++) expect(bounds[i][0]).toBeGreaterThan(bounds[i - 1][1]);
  });
});

describe("path segments", () => {
  it("draws a direct cable as a traced segment", () => {
    expect(pathSegments(baselineTopology(), [hop("rt1"), hop("p-fw")])).toEqual([{ kind: "trace", from: "rt1", to: "p-fw" }]);
  });

  it("goes through a switch only when the cabling has exactly one such route", () => {
    expect(pathSegments(baselineTopology(), [hop("app-s"), hop("i-fw")]))
      .toEqual([{ kind: "via-switch", from: "app-s", to: "i-fw", through: ["sw2"] }]);
  });

  it("does not guess when two switch routes are equally short", () => {
    const t = baselineTopology();
    t.devices.push({ id: "sw9", name: "SW9", batfish_name: "sw9", kind: "network_device", role: "switch", zone: null, ip: null, interfaces: [] });
    t.links.push({ a: { device: "i-fw", interface: "port9" }, b: { device: "sw9", interface: "x" } },
                 { a: { device: "sw9", interface: "y" }, b: { device: "app-s", interface: "z" } });
    expect(pathSegments(t, [hop("app-s"), hop("i-fw")])).toEqual([{ kind: "multiple-routes", from: "app-s", to: "i-fw" }]);
  });

  it("does not present the SHORTER of two switch routes as established", () => {
    const t = baselineTopology();
    const sw = (id: string) => ({ id, name: id.toUpperCase(), batfish_name: id, kind: "network_device" as const,
                                  role: "switch", zone: null, ip: null, interfaces: [] });
    t.devices.push(sw("sw8"), sw("sw9"));
    // a second, LONGER route: app-s - sw8 - sw9 - i-fw (the existing one is app-s - sw2 - i-fw)
    t.links.push({ a: { device: "app-s", interface: "e1" }, b: { device: "sw8", interface: "e1" } },
                 { a: { device: "sw8", interface: "e2" }, b: { device: "sw9", interface: "e1" } },
                 { a: { device: "sw9", interface: "e2" }, b: { device: "i-fw", interface: "port8" } });
    expect(pathSegments(t, [hop("app-s"), hop("i-fw")])).toEqual([{ kind: "multiple-routes", from: "app-s", to: "i-fw" }]);
  });

  it("says when no cable or switch route supports two consecutive hops", () => {
    // IT-PC and APP-S are only joined through I-FW, which is not a switch
    expect(pathSegments(baselineTopology(), [hop("it-pc"), hop("app-s")])).toEqual([{ kind: "no-route", from: "it-pc", to: "app-s" }]);
  });
});
