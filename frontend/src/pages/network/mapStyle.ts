/** The map's drawing helpers (icons, shapes, token colours, base styles), shared by the Network map and the
 * Overview mini map. Kept apart from NetworkMap.tsx so the mini map does not depend on that component's module. */
import type cytoscape from "cytoscape";

export const glyph = (role: string | null, colours: MapColours, tone?: string) => {
 const stroke = tone === "failed" ? colours.fail : tone === "accepted" ? colours.pass : tone === "unknown" ? colours.unknown : role === "firewall" ? colours.accent : colours.unknown;
 const paths = role?.includes("external") ? '<path d="M14 45h39a13 13 0 0 0 0-26 20 20 0 0 0-38-3A15 15 0 0 0 14 45Z"/>'
 : role === "router" ? '<circle cx="32" cy="32" r="25"/><path d="M18 32h28m-8-8 8 8-8 8m-12-16-8 8 8 8"/>'
 : role === "firewall" ? '<path d="m32 4 25 14v28L32 60 7 46V18Z"/><path d="M20 21h24v23H20zm0 8h24m-24 7h24m-12-15v8m-6 0v7m12 0v8"/>'
 : role === "switch" ? '<rect x="5" y="16" width="54" height="32" rx="7"/><path d="M15 26h34M15 36h34"/><circle cx="14" cy="21" r="1"/>'
 : role === "user_pc" ? '<rect x="8" y="8" width="48" height="36" rx="5"/><path d="M32 44v12m-12 0h24"/>'
 : '<rect x="15" y="4" width="34" height="56" rx="5"/><path d="M22 20h20m-20 12h20m-20 12h20"/><circle cx="23" cy="12" r="1"/>';
 return 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(`<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="-6 -6 76 76"><g fill="${colours.node}" stroke="${stroke}" stroke-width="2.4" stroke-linejoin="round" stroke-linecap="round">${paths}</g></svg>`);
};

export const SHAPES: Record<string, cytoscape.Css.NodeShape> = {
  firewall: "octagon", router: "ellipse", switch: "rectangle",
};

function token(name: string, fallback: string): string {
  const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return value || fallback;
}

export interface MapColours { text: string; line: string; bg: string; node: string; accent: string; fail: string; pass: string; unknown: string; warn: string }
/** The map's colours, read from the design tokens (fallbacks only if a token is missing). */
export function mapColours(): MapColours {
  return {
    text: token("--text", "#dfe5ef"), line: token("--line", "#343741"), bg: token("--bg", "#141519"),
    node: token("--surface-raised", "#25262e"), accent: token("--accent", "#c4a1f5"), fail: token("--fail", "#ff6666"),
    pass: token("--pass", "#7de2d1"), unknown: token("--unknown", "#98a2b3"), warn: token("--warn", "#ffce7a"),
  };
}
export const NODE_SIZE = 64;

/** The map's styles. Path highlighting is split by element type: a highlighted DEVICE only changes its
 * border colour (it keeps its 46px size); a highlighted CABLE gets the colour and a thicker line. */
export function mapStyles(c: MapColours): cytoscape.StylesheetStyle[] {
  return [
    { selector: "node", style: {
      shape: "data(shape)" as never, width: NODE_SIZE, height: NODE_SIZE, "background-color": c.node,
      "background-image": "data(icon)", "background-fit": "contain", "background-clip": "none", "background-opacity": 0,
      "border-width": 0, "border-color": c.line, label: "data(label)", color: c.text,
      "font-family": "IBM Plex Sans, system-ui, sans-serif", "font-size": 13, "text-wrap": "wrap",
      "text-valign": "bottom", "text-margin-y": 8, "text-background-color": c.bg,
      "text-background-opacity": 0, "text-background-padding": "2px" } },
    // "bezier" draws a single cable straight and fans out several cables between the same two devices, so
    // both links of a redundant pair stay visible; a detour cable bows past the devices it would cross.
    { selector: "edge", style: { width: 2, "line-color": c.line, "curve-style": "bezier", "control-point-step-size": 22 } },
    { selector: "edge[detour]", style: { "curve-style": "unbundled-bezier", "control-point-distances": "data(detour)" as never, "control-point-weights": 0.5 as never } },
    { selector: "node:selected", style: { "border-color": c.accent, "border-width": 0, "underlay-color": c.accent, "underlay-opacity": 0.12, "underlay-padding": 9 } },
    { selector: "node.path-accepted", style: { "background-image": "data(acceptedIcon)", "border-color": c.pass, "border-width": 0 } },
    { selector: "node.path-failed", style: { "background-image": "data(failedIcon)", "border-color": c.fail, "border-width": 0 } },
    { selector: "node.path-unknown", style: { "background-image": "data(unknownIcon)", "border-color": c.unknown, "border-width": 0 } },
    { selector: "edge.path-accepted", style: { "line-color": c.pass, width: 4 } },
    { selector: "edge.path-failed", style: { "line-color": c.fail, width: 4 } },
    { selector: "edge.path-unknown", style: { "line-color": c.unknown, width: 4 } },
    { selector: "edge.via-switch", style: { "line-style": "dashed" } },
    { selector: "node.stopped", style: { "border-width": 0, "underlay-color": c.fail, "underlay-opacity": 0.13, "underlay-padding": 10 } },
    // Opt-in finding marker (Simulation Lab only): a double red ring that stays visible over path highlighting.
    { selector: "node.fault-marker", style: { "border-width": 5, "border-style": "double", "border-color": c.fail, "border-opacity": 1 } },
    // A finding outside the shown flow: the same ring, faint, so the whole topology stays readable.
    { selector: "node.fault-muted", style: { "border-width": 5, "border-style": "double", "border-color": c.fail, "border-opacity": 0.3 } },
  ];
}
