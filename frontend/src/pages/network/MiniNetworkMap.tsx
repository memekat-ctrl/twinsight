/** The Overview's mini map (loaded on demand, like the Network page). Read-only: no zoom, pan, drag or selection;
 * a hover tooltip on devices and a click on a diagnosed device (opens its finding). It draws what miniMapPlan decided
 * from the run's own results, on the same layout, icons and colours as the Network page. Motion (moving dashes on
 * failing paths, a soft glow breathing behind diagnosed devices) runs only here, only when motion is allowed, and pauses while the
 * tab is hidden. */
import cytoscape, { type Core } from "cytoscape";
import { useEffect, useMemo, useRef } from "react";
import { cableElements, cablingLayout, roleText, type Position } from "./graph";
import type { RunMapData } from "./hooks";
import type { Topology } from "../../api/types";
import { edgeClasses, miniMapPlan, nodeClasses, nodeTooltip, type MiniMapPlan } from "./miniMap";
import { glyph, mapColours, mapStyles, SHAPES, type MapColours } from "./mapStyle";

/** Screen sizes (pixels on the page, whatever the zoom): dashes, cable widths, ring, label. */
export const DASH = [8, 6];
const PATTERN = DASH[0] + DASH[1];
export const PAD = 24;
/** Device size in layout units: 1.6 times the Network page's. */
export const MINI_NODE = 102;
const COLUMN = 170;   // the cabling layout's column spacing (graph.ts cablingLayout)

/** The halo behind a diagnosed device: round, its size at rest (times the device size), and its breath. */
export const HALO = { rest: 1.45, grow: 0.5, peak: 0.4, cycleMs: 2000 };

/** The halo at time t: a smooth breath (ease-in-out, no steps) — brightest (40%) and smallest at the start of the
 *  cycle, fading to 0% while it grows, then back. */
export function haloAt(t: number) {
  const s = 0.5 - 0.5 * Math.cos((2 * Math.PI * t) / HALO.cycleMs);
  return { opacity: HALO.peak * (1 - s), size: MINI_NODE * (HALO.rest + HALO.grow * s) };
}

/** The mini map's own styles, on top of the Network page's. Everything that should keep a screen size is divided by
 *  the zoom: 11px labels with a dark halo, 1px neutral cables at 35% (they recede), 2.5px verified (solid green) and
 *  failing (red, dashed 8/6) cables, a 2px red ring on a diagnosed device with a 15% red fill, a 2px amber ring on a
 *  device with hygiene concerns only. Hover brightens one device and its own cables; nothing else changes. The glow
 *  behind a diagnosed device is its own round node, drawn under the cables, red at the centre fading to the map's
 *  background at its edge (no hard edge). */
export function miniStyles(c: MapColours, zoom = 1, motion = true): cytoscape.StylesheetStyle[] {
  const px = (n: number) => n / zoom;
  const ease = motion ? { "transition-property": "line-opacity, line-color, width, border-width", "transition-duration": 0.15 } : {};
  return [
    ...mapStyles(c),
    // drawing order by z-index only: halos (0) under cables (1-3) under devices (5)
    { selector: "node, edge", style: { "z-index-compare": "manual" } as never },
    { selector: "node", style: { "z-index": 5,
      width: MINI_NODE, height: MINI_NODE, "font-size": px(11), color: c.unknown, "text-margin-y": px(4),
      "text-outline-color": c.bg, "text-outline-width": px(3), "text-outline-opacity": 0.9,
      "text-wrap": "ellipsis", "text-max-width": `${Math.max(COLUMN * 1.35 - px(8), 40)}px`, ...ease } as never },
    { selector: "edge", style: { width: px(1), "line-color": c.unknown, "line-opacity": 0.35, "z-index": 1, ...ease } as never },
    // hover: the device and its own cables brighter (coloured cables keep their colour and width; see below)
    { selector: "node.hover-raise", style: { "border-width": px(1.5), "border-color": c.text, "border-opacity": 1 } },
    { selector: "edge.hover-raise", style: { "line-color": c.text, "line-opacity": 1, width: px(1.75) } },
    { selector: "edge.flow-pass", style: { "line-color": c.pass, width: px(2.5), "line-opacity": 1, "z-index": 2 } },
    { selector: "edge.flow-pass.hover-raise", style: { width: px(3.5) } },
    { selector: "edge.flow-fail", style: { "line-color": c.fail, width: px(2.5), "line-opacity": 1, "z-index": 3,
      "line-style": "dashed", "line-dash-pattern": DASH.map(px) as never, "line-dash-offset": 0 } },
    { selector: "edge.flow-fail.hover-raise", style: { width: px(3.5) } },
    { selector: "node.diagnosed", style: {
      "background-color": c.fail, "background-opacity": 0.15, "border-width": px(2), "border-color": c.fail, "border-opacity": 1 } },
    { selector: "node.concern", style: { "border-width": px(2), "border-color": c.warn, "border-opacity": 1 } },
    { selector: "node.halo", style: {
      shape: "ellipse", width: MINI_NODE * HALO.rest, height: MINI_NODE * HALO.rest, label: "", events: "no", "z-index": 0,
      "background-image": "none", "border-width": 0, "background-opacity": HALO.peak,
      "background-fill": "radial-gradient", "background-gradient-stop-colors": `${c.fail} ${c.fail} ${c.bg}`,
      // red up to about the device's own edge, then fading to the map's background at the halo's rim (50% of the
      // gradient radius is the circle's edge): the visible part is a soft ring of light, no hard edge
      "background-gradient-stop-positions": "0 30 50" } as never },
  ];
}

/** Hover: the device and its own cables brighter; everything else stays exactly as it is. */
export function highlightDevice(cy: Core, id: string) {
  const node = cy.getElementById(id);
  if (node.empty() || node.hasClass("halo")) return;
  cy.batch(() => {
    cy.elements().removeClass("hover-raise");
    node.union(node.connectedEdges()).addClass("hover-raise");
  });
}
export function clearHighlight(cy: Core) {
  cy.batch(() => cy.elements().removeClass("hover-raise"));
}

/** One halo node under each device that pulses (motion on, a failing finding). None with reduced motion. */
export function syncHalos(cy: Core) {
  cy.batch(() => {
    cy.remove(cy.nodes(".halo"));
    cy.add(cy.nodes(".pulse").map((n) => ({ group: "nodes" as const, data: { id: `halo:${n.id()}`, of: n.id() }, classes: "halo",
      position: { ...n.position() }, selectable: false, grabbable: false })));
  });
}

/** How far to spread the layout so it fills the stage: rows apart (a wide layout) or columns apart (a tall one),
 *  capped so the picture stays the same layout. Only spacing changes; the order and every cable stay. */
export function stretchFor(layout: { w: number; h: number }, stage: { w: number; h: number }, node = MINI_NODE, pad = PAD) {
  const availW = stage.w - 2 * pad, availH = stage.h - 2 * pad;
  if (availW <= 0 || availH <= 0) return { sx: 1, sy: 1 };
  const target = availW / availH;
  const aspect = (layout.w + node) / (layout.h + node);
  const clamp = (v: number, hi: number) => (Number.isFinite(v) ? Math.min(Math.max(v, 1), hi) : 1);
  if (aspect > target) return { sx: 1, sy: layout.h > 0 ? clamp(((layout.w + node) / target - node) / layout.h, 3) : 1 };
  return { sx: layout.w > 0 ? clamp(((layout.h + node) * target - node) / layout.w, 1.5) : 1, sy: 1 };
}

/** The drawn devices and cables. Each device gets a COPY of its layout position: the drawing moves its own copy when
 *  it spreads the layout, so the layout itself never changes (otherwise every resize would spread it again). Cable
 *  detours are decided on the layout as computed. */
export function miniElements(topology: Topology, positions: Map<string, Position>, icons: MapColours): cytoscape.ElementDefinition[] {
  return [
    ...topology.devices.map((d) => ({
      data: { id: d.id, label: d.name, icon: glyph(d.role, icons), shape: SHAPES[d.role ?? ""] ?? "round-rectangle" },
      position: { ...(positions.get(d.id) ?? { x: 0, y: 0 }) },
    })),
    ...cableElements(topology, positions).map((c) => ({ data: c })),
  ];
}

/** Puts every device at its layout position spread by sx, sy (always from the layout, never from where it is now). */
export function placeNodes(cy: Core, positions: Map<string, Position>, sx: number, sy: number) {
  cy.batch(() => cy.nodes().positions((n) => {
    const p = positions.get(n.data("of") ?? n.id()) ?? { x: 0, y: 0 };      // a halo sits on its device
    return { x: p.x * sx, y: p.y * sy };
  }));
}

export function extent(positions: Map<string, Position>) {
  const xs = [...positions.values()].map((p) => p.x), ys = [...positions.values()].map((p) => p.y);
  return xs.length ? { w: Math.max(...xs) - Math.min(...xs), h: Math.max(...ys) - Math.min(...ys) } : { w: 0, h: 0 };
}

export function applyMiniMapClasses(cy: Core, plan: MiniMapPlan, motion: boolean) {
  cy.batch(() => {
    cy.elements().removeClass("flow-pass flow-fail flow-beyond flow-moving flow-fwd flow-rev diagnosed concern pulse");
    cy.edges().forEach((e) => { const cls = edgeClasses(plan, e.source().id(), e.target().id(), motion); if (cls.length) e.addClass(cls.join(" ")); });
    cy.nodes(":not(.halo)").forEach((n) => { const cls = nodeClasses(plan, n.id(), motion); if (cls.length) n.addClass(cls.join(" ")); });
  });
  syncHalos(cy);
}

interface MotionEnv { doc: Document; raf: (cb: FrameRequestCallback) => number; caf: (id: number) => void }

/** One animation loop (about 30 frames a second) for the moving dashes and the pulse; stopped while the tab is hidden.
 * Returns the stop function. Nothing runs when nothing is marked to move. */
export function startMapMotion(cy: Core, env: MotionEnv = { doc: document, raf: (cb) => requestAnimationFrame(cb), caf: (id) => cancelAnimationFrame(id) }) {
  if (cy.$(".flow-moving, .halo").length === 0) return () => {};
  let handle = 0;
  let last = -Infinity;
  const frame = (t: number) => {
    handle = env.raf(frame);
    if (t - last < 33) return;
    last = t;
    const zoom = cy.zoom();
    const phase = ((t / 40) % PATTERN) / zoom;                               // ~25 screen px a second along the cable
    const halo = haloAt(t);                                                  // a 2 s breath, eased, no steps
    cy.batch(() => {
      cy.edges(".flow-moving.flow-fwd").style("line-dash-offset", -phase);   // dashes travel source → destination
      cy.edges(".flow-moving.flow-rev").style("line-dash-offset", phase);
      cy.nodes(".halo").style({ "background-opacity": halo.opacity, width: halo.size, height: halo.size });
    });
  };
  const run = () => { if (!handle && env.doc.visibilityState !== "hidden") handle = env.raf(frame); };
  const pause = () => { if (handle) { env.caf(handle); handle = 0; } };
  const visibility = () => (env.doc.visibilityState === "hidden" ? pause() : run());
  env.doc.addEventListener("visibilitychange", visibility);
  run();
  return () => { pause(); env.doc.removeEventListener("visibilitychange", visibility); };
}

export default function MiniNetworkMap({ data, runId, motion, onOpenFinding }: {
  data: RunMapData; runId: number; motion: boolean; onOpenFinding: (findingId: number) => void;
}) {
  const { topology } = data;
  const container = useRef<HTMLDivElement>(null);
  const open = useRef(onOpenFinding);
  open.current = onOpenFinding;
  const plan = useMemo(() => miniMapPlan(topology, data.requirements, data.findings), [topology, data.requirements, data.findings]);
  const positions = useMemo(() => cablingLayout(topology), [topology]);

  useEffect(() => {
    const box = container.current;
    if (!box) return;
    // icons drawn in the text colour (brighter than the full map's muted grey); firewalls keep the accent
    const colours = mapColours();
    const icons = { ...colours, unknown: colours.text };
    const cy = cytoscape({
      container: box,
      elements: miniElements(topology, positions, icons),
      layout: { name: "preset", fit: false },
      minZoom: 0.05, maxZoom: 1.6,
      userZoomingEnabled: false, userPanningEnabled: false, autoungrabify: true, autounselectify: true, boxSelectionEnabled: false,
      style: miniStyles(colours, 1, motion),
    });
    applyMiniMapClasses(cy, plan, motion);
    // spread the layout to the stage's shape, fit it with 24px padding, then set the screen-sized styles for that zoom
    const size = extent(positions);
    const fill = () => {
      const { sx, sy } = stretchFor(size, { w: box.clientWidth, h: box.clientHeight });
      placeNodes(cy, positions, sx, sy);
      cy.resize();
      const drawn = cy.elements().not(".halo");                               // the glow may reach past the padding
      cy.fit(drawn, PAD);
      cy.style(miniStyles(colours, cy.zoom(), motion));
      cy.fit(drawn, PAD);                                                     // labels changed size: fit once more
    };
    fill();
    const names = new Map(topology.devices.map((d) => [d.id, d]));
    cy.on("mouseover", "node", (event) => {
      const d = names.get(event.target.id());
      if (!d) return;
      box.title = nodeTooltip(plan, d.id, d.name, roleText(d.role));
      box.classList.toggle("is-pointing", plan.diagnosed.has(d.id));
      highlightDevice(cy, d.id);
    });
    cy.on("mouseout", "node", () => { box.title = ""; box.classList.remove("is-pointing"); clearHighlight(cy); });
    cy.on("tap", "node", (event) => {
      const found = plan.diagnosed.get(event.target.id());
      if (found) open.current(found[0].id);
    });
    const stop = motion ? startMapMotion(cy) : () => {};
    const observer = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(fill);
    observer?.observe(box);
    return () => { stop(); observer?.disconnect(); cy.destroy(); };
  }, [topology, positions, plan, motion]);

  const nameOf = (id: string) => topology.devices.find((d) => d.id === id)?.name ?? id;
  const diagnosedNames = [...plan.diagnosed.keys()].filter((id) => !plan.concernOnly.has(id)).map(nameOf);
  const concernNames = [...plan.concernOnly].map(nameOf);
  const summary = `Network map of run #${runId}: ${topology.devices.length} devices and ${topology.links.length} cables; `
    + `${plan.failingPaths} failing path${plan.failingPaths === 1 ? "" : "s"}, ${plan.verifiedPaths} verified path${plan.verifiedPaths === 1 ? "" : "s"}`
    + (diagnosedNames.length ? `; diagnosed: ${diagnosedNames.join(", ")}` : "; no diagnosed devices")
    + (concernNames.length ? `; concerns (hygiene): ${concernNames.join(", ")}.` : ".");
  return <div ref={container} className="home-map-canvas" role="img" aria-label={summary} data-motion={motion ? "on" : "off"} />;
}
