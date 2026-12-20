/** The Overview's mini network map (Overview redesign, phase 3). Renamed devices, addresses and requirement ids
 *  throughout: nothing here is one of the demo packages. */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import cytoscape from "cytoscape";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import networkMapSource from "../pages/network/NetworkMap.tsx?raw";
import networkPageSource from "../pages/network/NetworkPage.tsx?raw";
import homeCss from "../pages/home/home.css?raw";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import type { FindingDetail, RequirementResult, Topology } from "../api/types";
import { applyMiniMapClasses, clearHighlight, HALO, haloAt, highlightDevice, MINI_NODE, miniElements, miniStyles, placeNodes,
  startMapMotion, stretchFor } from "../pages/network/MiniNetworkMap";
import { cablingLayout } from "../pages/network/graph";
import type { MapColours } from "../pages/network/mapStyle";
import { edgeClasses, miniMapPlan, nodeClasses, nodeTooltip, pairKey } from "../pages/network/miniMap";
import { fakeBackend } from "./fakeBackend";

/* ------------------------------------------------------------------ a small renamed network
 *   ws-21 ── acc-sw ── edge-fw ── core-r9 ── app-77
 *                         └────── db-12
 */
const dev = (id: string, role: string, ip: string | null = null) =>
  ({ id, name: id.toUpperCase(), batfish_name: id, kind: ip ? "endpoint" : "network_device", role, zone: null, ip, interfaces: [] }) as Topology["devices"][number];
const link = (a: string, b: string) => ({ a: { device: a, interface: "e0" }, b: { device: b, interface: "e1" } });
const TOPOLOGY: Topology = {
  snapshot_id: 8,
  devices: [dev("ws-21", "user_pc", "172.16.4.21"), dev("acc-sw", "switch"), dev("edge-fw", "firewall"), dev("core-r9", "router"),
            dev("app-77", "application_server", "172.16.9.77"), dev("db-12", "database_server", "172.16.9.12")],
  links: [link("ws-21", "acc-sw"), link("acc-sw", "edge-fw"), link("edge-fw", "core-r9"), link("core-r9", "app-77"), link("edge-fw", "db-12")],
  zones: [], markers_run: { id: 44, status: "done", finished_at: "2026-12-10T10:00:00" }, requirement_counts: { pass: 1, fail: 2, unknown: 1 },
  markers: [
    { finding_id: 301, type: "excess_access", title: "Forbidden access allowed", device: "edge-fw", interfaces: [] },
    { finding_id: 302, type: "broad_rule", title: "Broad rule", device: "core-r9", interfaces: [] },
    { finding_id: 303, type: "port_shutdown", title: "Port shut down", device: null, interfaces: [{ device: "db-12", interface: "e1" }] },
  ],
  note: null,
};
const flow = (nodes: string[][], dispositions = ["ACCEPTED"]) => ({ src: "a", dst: "b", protocol: "TCP", port: 8443, start: "x", dispositions,
  traces: nodes.map((n) => ({ disposition: dispositions[0], nodes: n })) });
const req = (code: string, status: RequirementResult["status"], flows: ReturnType<typeof flow>[]) =>
  ({ code, kind: "access", description: "", expected: "", status, coverage: "", disposition: null, flows_tested: flows.length, failed_flows: 0,
     blocked_by_policy: null, notes: [], flows }) as RequirementResult;
const REQUIREMENTS: RequirementResult[] = [
  req("ZX-FAIL-1", "fail", [flow([["ws-21", "edge-fw", "core-r9", "app-77"]])]),      // forbidden traffic got through
  req("ZX-PASS-2", "pass", [flow([["ws-21", "edge-fw", "db-12"]])]),                    // verified
  req("ZX-FAIL-3", "fail", [flow([["ws-21", "edge-fw"]], ["NEIGHBOR_UNREACHABLE"])]),
  req("ZX-UNK-4", "unknown", [{ ...flow([]), traces: [] }]),
  { ...req("ZX-SVC-5", "fail", []), kind: "service" },
];
const finding = (id: number, codes: string[], nodes: string[] | null): FindingDetail =>
  ({ id, run_id: 44, type: "t", title: "t", summary: "", device: null, grouping_key: null, review_status: "open", requirement_codes: codes,
     evidence: nodes ? { flow: {}, trace: { disposition: "X", hops: nodes.map((node) => ({ node, steps: [] })) } } : {} });
const FINDINGS: FindingDetail[] = [
  finding(301, ["ZX-FAIL-1"], ["ws-21", "edge-fw", "core-r9", "app-77"]),   // diagnosed at edge-fw, mid-path
  finding(302, [], null),                                                    // a rule-hygiene finding: no trace
  finding(303, ["ZX-FAIL-3"], ["ws-21", "edge-fw"]),                         // blames db-12, which the trace never reached
];

describe("what the mini map draws (miniMapPlan)", () => {
  const plan = miniMapPlan(TOPOLOGY, REQUIREMENTS, FINDINGS);
  const edge = (a: string, b: string) => plan.edges.get(pairKey(a, b));

  it("diagnosed devices are the ones the run's findings name, by device or by interface", () => {
    expect([...plan.diagnosed.keys()].sort()).toEqual(["core-r9", "db-12", "edge-fw"]);
    expect(plan.diagnosed.get("edge-fw")).toEqual([{ id: 301, title: "Forbidden access allowed" }]);
  });

  it("a failing path moves from the source up to the diagnosed device and stops there; beyond it stays red, still", () => {
    expect(edge("ws-21", "acc-sw")).toMatchObject({ tone: "fail", moving: true, from: "ws-21", to: "acc-sw" });   // through the switch
    expect(edge("acc-sw", "edge-fw")).toMatchObject({ tone: "fail", moving: true, from: "acc-sw", to: "edge-fw" });
    expect(edge("edge-fw", "core-r9")).toMatchObject({ tone: "fail", moving: false });
    expect(edge("core-r9", "app-77")).toMatchObject({ tone: "fail", moving: false });
  });

  it("a verified path is green and still; red wins a shared cable", () => {
    const green = miniMapPlan(TOPOLOGY, REQUIREMENTS, FINDINGS.slice(0, 2));
    expect(green.edges.get(pairKey("edge-fw", "db-12"))).toMatchObject({ tone: "pass", moving: false });
    expect(edge("edge-fw", "db-12")?.tone).toBe("fail");                     // finding 303's one extra cable wins it
    expect(edge("ws-21", "acc-sw")?.tone).toBe("fail");
    expect(plan.verifiedPaths).toBe(1);
    expect(plan.failingPaths).toBe(2);
  });

  it("a diagnosed device the trace never reached, directly cabled to where it stopped: that one cable moves into it", () => {
    const only = miniMapPlan(TOPOLOGY, REQUIREMENTS, [FINDINGS[2]]);
    expect(only.edges.get(pairKey("acc-sw", "edge-fw"))).toMatchObject({ tone: "fail", moving: true });
    expect(only.edges.get(pairKey("edge-fw", "db-12"))).toMatchObject({ tone: "fail", moving: true, from: "edge-fw", to: "db-12" });
    expect(only.onFailing.has("db-12")).toBe(true);
  });

  it("the extra cable is never more than one: a diagnosed device two cables away (even through a switch) gets none", () => {
    const blamedAt = (device: string): Topology => ({ ...TOPOLOGY, markers: [{ finding_id: 360, type: "t", title: "t", device, interfaces: [] }] });
    const failing = [req("ZX-FAIL-6", "fail", [])];
    // the trace never left the workstation: one hop, no cable of its own
    const next = miniMapPlan(blamedAt("acc-sw"), failing, [finding(360, ["ZX-FAIL-6"], ["ws-21"])]);
    expect([...next.edges.keys()]).toEqual([pairKey("ws-21", "acc-sw")]);
    expect(next.edges.get(pairKey("ws-21", "acc-sw"))).toMatchObject({ tone: "fail", moving: true, from: "ws-21", to: "acc-sw" });
    const far = miniMapPlan(blamedAt("edge-fw"), failing, [finding(360, ["ZX-FAIL-6"], ["ws-21"])]);
    expect(far.edges.size).toBe(0);                                            // ws-21 ─ acc-sw ─ edge-fw: two cables, not drawn
    expect(far.failingPaths).toBe(0);
    const farther = miniMapPlan(blamedAt("app-77"), failing, [finding(360, ["ZX-FAIL-6"], ["ws-21", "edge-fw"])]);
    expect(farther.edges.has(pairKey("edge-fw", "core-r9"))).toBe(false);       // stops where the trace stopped
    expect(farther.edges.has(pairKey("core-r9", "app-77"))).toBe(false);
    expect([...farther.edges.values()].every((e) => e.tone === "fail" && e.moving)).toBe(true);
  });

  it("the extra cable needs exactly one diagnosed neighbour: two candidates are ambiguous, nothing is added", () => {
    const two: Topology = { ...TOPOLOGY, markers: [{ finding_id: 361, type: "t", title: "t", device: "core-r9", interfaces: [{ device: "db-12", interface: "e1" }] }] };
    const plan = miniMapPlan(two, [req("ZX-FAIL-7", "fail", [])], [finding(361, ["ZX-FAIL-7"], ["ws-21", "edge-fw"])]);
    expect(plan.edges.has(pairKey("edge-fw", "core-r9"))).toBe(false);
    expect(plan.edges.has(pairKey("edge-fw", "db-12"))).toBe(false);
  });

  it("draws nothing it would have to guess, and nothing for unknown results, findings without a trace or passing rules", () => {
    const guessy = miniMapPlan(TOPOLOGY, [req("ZX-PASS-9", "pass", [flow([["ws-21", "db-12"], ["no-such-node", "ws-21"]])])], []);
    expect(guessy.edges.size).toBe(0);                                       // no cable or single switch route: not drawn
    const concern = miniMapPlan(TOPOLOGY, [req("ZX-PASS-2", "pass", [])], [finding(390, ["ZX-PASS-2"], ["ws-21", "edge-fw"])]);
    expect(concern.edges.size).toBe(0);                                       // a finding on a passing rule is not a failing path
    expect(miniMapPlan(TOPOLOGY, [REQUIREMENTS[3]], []).edges.size).toBe(0);
  });

  it("older runs without stored traces: no paths, the diagnosed devices still marked", () => {
    const older = REQUIREMENTS.map((r) => ({ ...r, flows: r.flows?.map((f) => ({ ...f, traces: undefined })) }));
    const bare = miniMapPlan(TOPOLOGY, older, FINDINGS.map((f) => ({ ...f, evidence: {} })));
    expect(bare.edges.size).toBe(0);
    expect(bare.diagnosed.size).toBe(3);
  });

  it("tooltips name the device, its role and what this run says about it", () => {
    expect(nodeTooltip(plan, "edge-fw", "EDGE-FW", "Firewall")).toBe("EDGE-FW · Firewall\nDiagnosed: Forbidden access allowed (click to open)");
    expect(nodeTooltip(plan, "app-77", "APP-77", "Application server")).toBe("APP-77 · Application server\nOn a failing path");
    expect(nodeTooltip(plan, "ws-21", "WS-21", "User PC")).toMatch(/On a failing path/);
    const green = miniMapPlan(TOPOLOGY, [REQUIREMENTS[1]], []);
    expect(nodeTooltip(green, "ws-21", "WS-21", "User PC")).toBe("WS-21 · User PC\nVerified (requirement passes)");
    expect(nodeTooltip(green, "app-77", "APP-77", "Application server")).toBe("APP-77 · Application server\nNot tested");
  });
});

/* ------------------------------------------------------------------ on a real (headless) graph */
function graph() {
  return cytoscape({ headless: true, styleEnabled: true, elements: [
    ...TOPOLOGY.devices.map((d) => ({ data: { id: d.id } })),
    { data: { id: "c1", source: "acc-sw", target: "ws-21" } },               // drawn against the direction of travel
    { data: { id: "c2", source: "acc-sw", target: "edge-fw" } },
    { data: { id: "c3", source: "edge-fw", target: "core-r9" } },
    { data: { id: "c4", source: "core-r9", target: "app-77" } },
    { data: { id: "c5", source: "edge-fw", target: "db-12" } },
  ] });
}

describe("classes on the drawn map", () => {
  const plan = miniMapPlan(TOPOLOGY, REQUIREMENTS, FINDINGS);

  it("diagnosed devices pulse; failing cables move towards the diagnosed hop and stop at it; verified cables are green", () => {
    const cy = graph();
    applyMiniMapClasses(cy, plan, true);
    expect(cy.$("node.pulse").map((n) => n.id()).sort()).toEqual(["db-12", "edge-fw"]);
    expect(cy.$("node.diagnosed").length).toBe(2);
    expect(cy.$("node.concern").map((n) => n.id())).toEqual(["core-r9"]);     // its only finding is a broad rule
    // one soft halo under each pulsing device, on the device, below the cables
    expect(cy.$("node.halo").map((n) => n.data("of")).sort()).toEqual(["db-12", "edge-fw"]);
    expect(cy.getElementById("halo:edge-fw").position()).toEqual(cy.getElementById("edge-fw").position());
    expect(cy.$("edge.flow-moving").map((e) => e.id()).sort()).toEqual(["c1", "c2", "c5"]);
    expect(cy.getElementById("c1").hasClass("flow-rev")).toBe(true);           // cable drawn acc-sw → ws-21, travel ws-21 → acc-sw
    expect(cy.getElementById("c2").hasClass("flow-fwd")).toBe(true);
    expect(cy.$("edge.flow-beyond").map((e) => e.id()).sort()).toEqual(["c3", "c4"]);
    expect(cy.$("edge.flow-fail.flow-moving.flow-beyond").length).toBe(0);
    expect(cy.$("edge.flow-pass").length).toBe(0);                          // the only green cable is taken by red
    const greenOnly = graph();
    applyMiniMapClasses(greenOnly, miniMapPlan(TOPOLOGY, REQUIREMENTS, FINDINGS.slice(0, 2)), true);
    expect(greenOnly.$("edge.flow-pass").map((e) => e.id())).toEqual(["c5"]);
  });

  it("with reduced motion no element carries a motion class: colours only", () => {
    const cy = graph();
    applyMiniMapClasses(cy, plan, false);
    expect(cy.$(".flow-moving, .flow-fwd, .flow-rev, .pulse").length).toBe(0);
    expect(cy.$("edge.flow-fail").length).toBe(5);
    expect(cy.$("node.diagnosed").length).toBe(2);
    expect(cy.$("node.concern").length).toBe(1);
    expect(cy.$("node.halo").length).toBe(0);                                  // no glow without motion
    expect(edgeClasses(plan, "acc-sw", "edge-fw", false)).toEqual(["flow-fail"]);
  });
});

/* ------------------------------------------------------------------ polish: sizes on screen, fill, hover */
const COLOURS: MapColours = { warn: "#ffcc00", text: "#eeeeee", line: "#333333", bg: "#111111", node: "#222222", accent: "#cc99ff",
  fail: "#ff0000", pass: "#00ff00", unknown: "#999999" };
const styleSelectors = (styles: ReturnType<typeof miniStyles>) => styles.map((r) => String(r.selector));
const rule = (styles: ReturnType<typeof miniStyles>, selector: string) =>
  Object.assign({}, ...styles.filter((r) => r.selector === selector).map((r) => r.style)) as Record<string, unknown>;

describe("the mini map's look (sizes are screen pixels at any zoom)", () => {
  it("at zoom 0.5: 11px muted labels with a dark halo, 1px neutral cables at 35%, 2.5px green and red cables, red dashed 8/6", () => {
    const st = miniStyles(COLOURS, 0.5, true);
    expect(rule(st, "node")).toMatchObject({ width: MINI_NODE, "font-size": 22, color: COLOURS.unknown,
      "text-outline-color": COLOURS.bg, "text-outline-width": 6 });
    expect(MINI_NODE / 64).toBeCloseTo(1.6, 1);                                 // 1.6 times the full map's devices
    expect(rule(st, "edge")).toMatchObject({ width: 2, "line-color": COLOURS.unknown, "line-opacity": 0.35 });
    expect(rule(st, "edge.flow-pass")).toMatchObject({ width: 5, "line-color": COLOURS.pass, "line-opacity": 1 });
    expect(rule(st, "edge.flow-pass")["line-style"]).toBeUndefined();          // solid
    expect(rule(st, "edge.flow-fail")).toMatchObject({ width: 5, "line-color": COLOURS.fail, "line-style": "dashed", "line-dash-pattern": [16, 12] });
    expect(rule(st, "node.diagnosed")).toMatchObject({ "background-color": COLOURS.fail, "background-opacity": 0.15,
      "border-width": 4, "border-color": COLOURS.fail });
    expect(rule(st, "node.concern")).toMatchObject({ "border-width": 4, "border-color": COLOURS.warn });
    expect(rule(st, "node.diagnosed")["underlay-opacity"]).toBeUndefined();   // no square outline: the glow is its own round node
    expect(rule(st, "node.halo")).toMatchObject({ shape: "ellipse", "background-fill": "radial-gradient",
      "background-gradient-stop-colors": `${COLOURS.fail} ${COLOURS.fail} ${COLOURS.bg}`, "z-index": 0, events: "no" });
    expect(rule(st, "edge")["z-index"]).toBeGreaterThan(rule(st, "node.halo")["z-index"] as number);   // under the cables
    expect(styleSelectors(st).some((sel) => /hover-dim/.test(sel))).toBe(false);
    expect(rule(miniStyles(COLOURS, 1, true), "edge.flow-fail")["line-dash-pattern"]).toEqual([8, 6]);
  });

  it("hover eases only when motion is allowed; with reduced motion it is instant", () => {
    expect(rule(miniStyles(COLOURS, 1, true), "node")["transition-duration"]).toBeGreaterThan(0);
    expect(rule(miniStyles(COLOURS, 1, false), "node")["transition-property"]).toBeUndefined();
    expect(rule(miniStyles(COLOURS, 1, false), "edge")["transition-property"]).toBeUndefined();
  });

  it("hover: only the device and its own cables brighten; everything else stays exactly as it is; mouseout restores", () => {
    const cy = graph();
    cy.style(miniStyles(COLOURS, 1, false));
    const look = (id: string) => ["opacity", "line-opacity", "line-color", "width", "border-width"]
      .map((k) => String(cy.getElementById(id).style(k)));
    const before = Object.fromEntries(cy.elements().map((e) => [e.id(), look(e.id())]));
    highlightDevice(cy, "edge-fw");
    expect(cy.$(".hover-raise").map((e) => e.id()).sort()).toEqual(["c2", "c3", "c5", "edge-fw"]);
    for (const e of cy.elements().not(".hover-raise")) expect(look(e.id())).toEqual(before[e.id()]);   // nothing dimmed
    expect(look("c2")).not.toEqual(before.c2);                                 // its own cable is brighter
    expect(Number.parseFloat(String(cy.getElementById("c2").style("line-opacity")))).toBe(1);
    expect(cy.getElementById("edge-fw").style("border-color")).toBe("rgb(238,238,238)");
    highlightDevice(cy, "app-77");                                              // moving to another device moves the highlight
    expect(cy.$(".hover-raise").map((e) => e.id()).sort()).toEqual(["app-77", "c4"]);
    clearHighlight(cy);
    expect(cy.$(".hover-raise").length).toBe(0);
    for (const e of cy.elements()) expect(look(e.id())).toEqual(before[e.id()]);
  });

  it("fills the stage: a wide layout is spread in rows only (capped), a tall one in columns only (capped)", () => {
    const wide = stretchFor({ w: 1870, h: 385 }, { w: 661, h: 390 });
    expect(wide.sx).toBe(1);
    expect(wide.sy).toBeGreaterThan(1);
    // the spread layout (with device size) now has the stage's shape inside the 24px padding
    expect((1870 + MINI_NODE) / (385 * wide.sy + MINI_NODE)).toBeCloseTo((661 - 48) / (390 - 48), 5);
    expect(stretchFor({ w: 3000, h: 100 }, { w: 400, h: 600 }).sy).toBe(3);    // never more than 3 times apart
    const tall = stretchFor({ w: 300, h: 900 }, { w: 1000, h: 500 });
    expect(tall.sy).toBe(1);
    expect(tall.sx).toBe(1.5);
    expect(stretchFor({ w: 900, h: 0 }, { w: 600, h: 500 })).toEqual({ sx: 1, sy: 1 });   // one row: nothing to spread
    expect(stretchFor({ w: 900, h: 300 }, { w: 0, h: 0 })).toEqual({ sx: 1, sy: 1 });     // not laid out yet
  });

  it("spreading is always from the layout: fitting again (a resize) never spreads an already spread map", () => {
    const positions = cablingLayout(TOPOLOGY);
    const before = JSON.stringify([...positions]);
    const cy = cytoscape({ headless: true, styleEnabled: true, elements: miniElements(TOPOLOGY, positions, COLOURS) });
    placeNodes(cy, positions, 1, 2);
    placeNodes(cy, positions, 1, 2);                                            // the second fit
    for (const [id, p] of positions) expect(cy.getElementById(id).position()).toEqual({ x: p.x, y: p.y * 2 });
    expect(JSON.stringify([...positions])).toBe(before);                        // the layout itself is untouched
    expect(cy.edges().length).toBe(TOPOLOGY.links.length);                      // every cable drawn
  });
});

describe("diagnosed vs concern (precedence)", () => {
  const withMarkers = (markers: Topology["markers"]): Topology => ({ ...TOPOLOGY, markers });
  const mark = (finding_id: number, type: string, device: string) => ({ finding_id, type, title: type, device, interfaces: [] });

  it("hygiene only: amber ring, no pulse; any failing finding: red ring and pulse; red wins when both", () => {
    const plan = miniMapPlan(withMarkers([
      mark(501, "broad_rule", "core-r9"),                                        // concern only
      mark(502, "policy_order_concern", "acc-sw"), mark(503, "broad_rule", "acc-sw"),   // two concerns: still amber
      mark(504, "broad_rule", "edge-fw"), mark(505, "missing_route", "edge-fw"),  // both: red wins
      mark(506, "service_stopped", "db-12"),                                     // a recorded failure: red
    ]), REQUIREMENTS, []);
    expect([...plan.concernOnly].sort()).toEqual(["acc-sw", "core-r9"]);
    expect(nodeClasses(plan, "core-r9", true)).toEqual(["concern"]);
    expect(nodeClasses(plan, "acc-sw", true)).toEqual(["concern"]);
    expect(nodeClasses(plan, "edge-fw", true)).toEqual(["diagnosed", "pulse"]);
    expect(nodeClasses(plan, "db-12", true)).toEqual(["diagnosed", "pulse"]);
    expect(nodeClasses(plan, "edge-fw", false)).toEqual(["diagnosed"]);
    expect(nodeClasses(plan, "ws-21", true)).toEqual([]);
    expect(nodeTooltip(plan, "core-r9", "CORE-R9", "Router")).toMatch(/^CORE-R9 · Router\nConcern \(hygiene\): broad_rule \(click to open\)$/);
    expect(nodeTooltip(plan, "edge-fw", "EDGE-FW", "Firewall")).toMatch(/\nDiagnosed: 2 findings/);
    // the order of the findings does not matter: red still wins
    const reversed = miniMapPlan(withMarkers([mark(505, "missing_route", "edge-fw"), mark(504, "broad_rule", "edge-fw")]), REQUIREMENTS, []);
    expect(nodeClasses(reversed, "edge-fw", true)).toEqual(["diagnosed", "pulse"]);
  });
});

describe("the motion loop", () => {
  function env(hidden = false) {
    const queue = new Map<number, FrameRequestCallback>();
    let next = 1;
    const listeners: (() => void)[] = [];
    const doc = { visibilityState: hidden ? "hidden" : "visible",
      addEventListener: (_: string, fn: () => void) => listeners.push(fn),
      removeEventListener: (_: string, fn: () => void) => listeners.splice(listeners.indexOf(fn), 1) } as unknown as Document;
    return { doc, queue, listeners,
      raf: (cb: FrameRequestCallback) => { queue.set(next, cb); return next++; },
      caf: (id: number) => { queue.delete(id); },
      tick(t: number) { const due = [...queue.values()]; queue.clear(); due.forEach((cb) => cb(t)); },
      setHidden(value: boolean) { (doc as { visibilityState: string }).visibilityState = value ? "hidden" : "visible"; listeners.forEach((fn) => fn()); } };
  }
  const plan = miniMapPlan(TOPOLOGY, REQUIREMENTS, FINDINGS);

  it("moves the dashes source → destination and breathes the pulse; pauses while the tab is hidden; stops cleanly", () => {
    const cy = graph();
    applyMiniMapClasses(cy, plan, true);
    const e = env();
    const stop = startMapMotion(cy, e);
    e.tick(1000); e.tick(1200);
    const fwd = Number.parseFloat(String(cy.getElementById("c2").style("line-dash-offset")));
    const rev = Number.parseFloat(String(cy.getElementById("c1").style("line-dash-offset")));
    expect(fwd).toBeLessThan(0);
    expect(rev).toBeGreaterThan(0);
    expect(e.queue.size).toBe(1);
    e.setHidden(true);
    expect(e.queue.size).toBe(0);                                              // nothing scheduled while hidden
    e.setHidden(false);
    expect(e.queue.size).toBe(1);
    stop();
    expect(e.queue.size).toBe(0);
    expect(e.listeners).toHaveLength(0);
  });

  it("the dashes travel at the same screen speed at any zoom", () => {
    const at = (zoom: number) => {
      const cy = graph();
      cy.zoom(zoom);
      applyMiniMapClasses(cy, plan, true);
      const e = env();
      startMapMotion(cy, e);
      e.tick(200);
      return Number.parseFloat(String(cy.getElementById("c2").style("line-dash-offset")));
    };
    expect(at(0.5)).toBeCloseTo(at(1) * 2, 5);
  });

    it("the halo breathes smoothly: 40% and smallest at the start, 0% and largest mid-cycle, never a jump", () => {
    expect(haloAt(0)).toEqual({ opacity: HALO.peak, size: MINI_NODE * HALO.rest });
    expect(haloAt(HALO.cycleMs / 2).opacity).toBeCloseTo(0, 10);
    expect(haloAt(HALO.cycleMs / 2).size).toBeCloseTo(MINI_NODE * (HALO.rest + HALO.grow), 10);
    expect(haloAt(HALO.cycleMs).opacity).toBeCloseTo(HALO.peak, 10);          // back where it started: the loop has no seam
    for (let t = 0; t < 2 * HALO.cycleMs; t += 33) {
      expect(Math.abs(haloAt(t + 33).opacity - haloAt(t).opacity)).toBeLessThan(0.025);   // one frame: a tiny change
      expect(Math.abs(haloAt(t + 33).size - haloAt(t).size)).toBeLessThan(3);
    }
    const cy = graph();
    cy.style(miniStyles(COLOURS, 1, true));
    applyMiniMapClasses(cy, miniMapPlan(TOPOLOGY, REQUIREMENTS, FINDINGS), true);
    const e = env();
    startMapMotion(cy, e);
    e.tick(500);
    const halo = cy.getElementById("halo:edge-fw");
    expect(Number.parseFloat(String(halo.style("background-opacity")))).toBeCloseTo(haloAt(500).opacity, 5);
    expect(halo.width()).toBeCloseTo(haloAt(500).size, 5);
  });

  it("does not start when nothing moves (reduced motion, or no failing path and no diagnosed device)", () => {
    const cy = graph();
    applyMiniMapClasses(cy, plan, false);
    const e = env();
    startMapMotion(cy, e);
    expect(e.queue.size).toBe(0);
    expect(e.listeners).toHaveLength(0);
  });

  it("does not start in a hidden tab", () => {
    const cy = graph();
    applyMiniMapClasses(cy, plan, true);
    const e = env(true);
    startMapMotion(cy, e);
    expect(e.queue.size).toBe(0);
  });

  it("the full Network page has none of it", () => {
    expect(networkMapSource).not.toMatch(/requestAnimationFrame|flow-moving|line-dash-offset|pulse/);
    expect(networkPageSource).not.toMatch(/MiniNetworkMap|miniMap/);
  });
});

/* ------------------------------------------------------------------ the Overview panel */
const { seen } = vi.hoisted(() => ({ seen: [] as { motion: boolean; data: unknown }[] }));
// The drawn map needs a real canvas; here a stand-in records what the panel hands it. The pure parts stay real.
vi.mock("../pages/network/MiniNetworkMap", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../pages/network/MiniNetworkMap")>()),
  default: (props: { motion: boolean; data: unknown; onOpenFinding: (id: number) => void }) => {
    seen.push({ motion: props.motion, data: props.data });
    return <button type="button" data-testid="mini-map" onClick={() => props.onOpenFinding(301)}>map</button>;
  },
}));

const USER = { id: 6, email: "analyst@example.com", role: "analyst" };
const snapshot = { id: 8, name: "Site Z", synthetic: false, status: "ready", uploaded_at: "2026-12-10T09:00:00" };
const run = { id: 44, status: "done", started_at: "2026-12-10T09:58:00", finished_at: "2026-12-10T10:00:00", error: null,
  parse_gate: { gate: "passed", files_read: 6, cables_read: 5, known_warnings: 0, problems: [] } };
const overview = (analysed: boolean) => ({ snapshot, latest_run: analysed ? run : null, results_run: analysed ? run : null, runs_total: analysed ? 1 : 0,
  package_check: { result: "ready", summary: { devices: 6 }, errors: 0, warnings: 0 }, requirements: null,
  findings: analysed ? { total: 3, open: 3, latest: [], by_type: {} } : null });
function overviewBackend(analysed: boolean) {
  return fakeBackend({
    "GET /auth/me": { body: USER }, "GET /snapshots": { body: [snapshot] },
    "GET /snapshots/8/overview": { body: overview(analysed) },
    "GET /snapshots/8": { body: { ...snapshot, package_check: { result: "ready", summary: { devices: 6 }, issues: [] } } },
    "GET /snapshots/8/topology?run_id=44": { body: TOPOLOGY },
    "GET /runs/44/requirements": { body: REQUIREMENTS },
    "GET /findings/301": { body: FINDINGS[0] }, "GET /findings/302": { body: FINDINGS[1] }, "GET /findings/303": { body: FINDINGS[2] },
    "GET /runs/44": { body: { ...run, snapshot_id: 8, kind: "original" } },
  });
}
const renderAt = (path = "/") => render(<MemoryRouter initialEntries={[path]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
const originalMatchMedia = window.matchMedia;
function motionPreference(reduce: boolean) {
  window.matchMedia = ((query: string) => ({ matches: reduce && query.includes("reduce"), media: query, onchange: null,
    addEventListener: () => {}, removeEventListener: () => {}, addListener: () => {}, removeListener: () => {}, dispatchEvent: () => false })) as typeof window.matchMedia;
}
afterEach(() => { window.matchMedia = originalMatchMedia; seen.length = 0; });

describe("Overview: the mini network map panel", () => {
  it("appears only once the snapshot has an analysed run", async () => {
    const calls = overviewBackend(false);
    renderAt();
    await screen.findByText("Package check");
    expect(screen.queryByRole("heading", { name: "Network map" })).toBeNull();
    expect(calls.some((c) => c.path.includes("/topology") || c.path.includes("/requirements"))).toBe(false);
  });

  it("with an analysed run: the hero under the strip, a legend with exact wording and Open full map", async () => {
    motionPreference(false);
    const calls = overviewBackend(true);
    renderAt();
    const panel = (await screen.findByRole("heading", { name: "Network map" })).closest("section")!;
    expect(panel).toHaveClass("panel", "home-map");
    expect(within(panel).getByRole("link", { name: "Open full map" })).toHaveAttribute("href", "/network");
    const legend = within(panel).getByRole("list", { name: "Map legend" });
    expect(within(legend).getAllByRole("listitem").map((li) => li.textContent))
      .toEqual(["Failing / diagnosed", "Concern (hygiene)", "Verified (requirement passes)", "Not tested"]);
    expect(within(panel).queryByText(/Run #|Analysis replay/)).toBeNull();     // the run is named in the results strip
    expect(await within(panel).findByTestId("mini-map")).toBeInTheDocument();
    // the same run everywhere: topology for run 44, its requirements, and every marked finding's detail
    for (const path of ["/snapshots/8/topology?run_id=44", "/runs/44/requirements", "/findings/301", "/findings/302", "/findings/303"]) {
      expect(calls.some((c) => c.path === path)).toBe(true);
    }
    expect(seen.at(-1)?.motion).toBe(true);
    // phase 4: the map shares a row with Latest findings, under the results strip
    expect(panel.parentElement).toHaveClass("home-row");
    expect(homeCss).toMatch(/\.home-workspace > \.home-row \{ order: 4; \}/);
  });

  it("reduced motion: the map is told not to move (colours and the legend still shown)", async () => {
    motionPreference(true);
    overviewBackend(true);
    renderAt();
    await screen.findByTestId("mini-map");
    expect(seen.at(-1)?.motion).toBe(false);
    expect(screen.getByRole("list", { name: "Map legend" })).toBeInTheDocument();
  });

  it("clicking a diagnosed device opens its finding in Alerts", async () => {
    motionPreference(false);
    overviewBackend(true);
    renderAt();
    fireEvent.click(await screen.findByTestId("mini-map"));
    // the finding detail page for finding 301 (its own title as the heading)
    expect(await screen.findByRole("heading", { name: "t", level: 1 })).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole("heading", { name: "Network map" })).toBeNull());
  });
});
