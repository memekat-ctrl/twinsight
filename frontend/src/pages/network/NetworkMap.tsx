/** The drawn map (Cytoscape). It only DISPLAYS what it is given: positions from the cabling layout,
 * fault markers from the named run, and path segments supported by the trace or the cabling. */
import cytoscape, { type Core } from "cytoscape";
import { useEffect, useRef } from "react";
import type { Topology } from "../../api/types";
import type { Position, Segment } from "./graph";
import { cableElements, roleText } from "./graph";
import { glyph, mapColours, mapStyles, SHAPES } from "./mapStyle";

export type PathTone = "accepted" | "failed" | "unknown";
export interface MapPath { tone: PathTone; devices: string[]; segments: Segment[]; stoppedAt: string | null }

interface Props {
  topology: Topology;
  positions: Map<string, Position>;
  faultDevices: Set<string>;
  path: MapPath | null;
  selected: string | null;
  onSelect: (id: string | null) => void;
  /** Draw a visible ring on devices with findings (Simulation Lab). Off by default, so the Network page's
   * approved appearance is unchanged. */
  markFaults?: boolean;
  /** Devices with findings OUTSIDE the shown flow (Simulation Lab): drawn with a faint ring, never hidden. */
  mutedFaults?: Set<string>;
  /** Device ids to frame (Simulation Lab: the shown flow's endpoints, hops and blamed device). null = whole map. */
  focus?: string[] | null;
}

export { glyph, mapColours, mapStyles, NODE_SIZE, SHAPES, type MapColours } from "./mapStyle";

export function NetworkMap({ topology, positions, faultDevices, path, selected, onSelect, markFaults = false, mutedFaults, focus = null }: Props) {
  const container = useRef<HTMLDivElement>(null);
  const cy = useRef<Core | null>(null);
  const select = useRef(onSelect);
  select.current = onSelect;
  // The devices currently framed (empty = the whole map); Fit map clears it.
  const frame = useRef<string[]>([]);
  const framed = (instance: Core) => {
    const col = frame.current.reduce((acc, id) => acc.union(instance.getElementById(id)), instance.collection());
    return col.length ? col : undefined;
  };

  // Build the graph once per topology.
  useEffect(() => {
    if (!container.current) return;
    const colours = mapColours();
    const instance = cytoscape({
      container: container.current,
      elements: [
        ...topology.devices.map((d) => ({
          data: { id: d.id, label: d.zone ? `${d.name}\nZone: ${d.zone}` : `${d.name}\n${roleText(d.role)}`,
                  icon: glyph(d.role, colours), failedIcon: glyph(d.role, colours, "failed"), acceptedIcon: glyph(d.role, colours, "accepted"), unknownIcon: glyph(d.role, colours, "unknown"), shape: SHAPES[d.role ?? ""] ?? "round-rectangle" },
          position: positions.get(d.id) ?? { x: 0, y: 0 },
        })),
        ...cableElements(topology, positions).map((c) => ({ data: c })),
      ],
      layout: { name: "preset", fit: true, padding: 24 },
      minZoom: 0.05, maxZoom: 2.5, autoungrabify: true, boxSelectionEnabled: false,
      style: mapStyles(colours),
    });
    instance.on("tap", "node", (event) => select.current(event.target.id()));
    instance.on("tap", (event) => { if (event.target === instance) select.current(null); });
    cy.current = instance;
    const observer = new ResizeObserver(() => { instance.resize(); const col = framed(instance); instance.fit(col, col ? 60 : 24); });
    observer.observe(container.current);
    return () => { observer.disconnect(); instance.destroy(); cy.current = null; };
  }, [topology, positions]);

  // Fault markers, selection and the tested path are classes on the existing graph.
  useEffect(() => {
    const instance = cy.current;
    if (!instance) return;
    instance.batch(() => {
      instance.elements().removeClass("fault fault-marker fault-muted path-accepted path-failed path-unknown via-switch stopped");
      instance.nodes().unselect();
      faultDevices.forEach((id) => instance.getElementById(id).addClass(markFaults ? "fault fault-marker" : "fault"));
      mutedFaults?.forEach((id) => { if (!faultDevices.has(id)) instance.getElementById(id).addClass(markFaults ? "fault-muted" : "fault"); });
      if (selected) instance.getElementById(selected).select();
      if (path) {
        const cls = `path-${path.tone}`;
        // On a FAILED path the cables show the failed traffic, but devices that only passed it on are not coloured as
        // failed: only the device the evidence blames (stoppedAt) is. Accepted and unknown paths colour every hop.
        if (path.tone !== "failed") path.devices.forEach((id) => instance.getElementById(id).addClass(cls));
        const edgeBetween = (a: string, b: string) => instance.getElementById(a).edgesWith(instance.getElementById(b));
        for (const s of path.segments) {
          if (s.kind === "trace") edgeBetween(s.from, s.to).addClass(cls);
          if (s.kind === "via-switch") {
            const chain = [s.from, ...s.through, s.to];
            chain.slice(1).forEach((id, i) => edgeBetween(chain[i], id).addClass(`${cls} via-switch`));
            if (path.tone !== "failed") s.through.forEach((id) => instance.getElementById(id).addClass(cls));
          }
        }
        if (path.stoppedAt) instance.getElementById(path.stoppedAt).addClass(path.tone === "failed" ? "stopped path-failed" : "stopped");
      }
    });
  }, [faultDevices, mutedFaults, path, selected, markFaults]);

  // Framing: known device ids only; an empty or unknown set frames the whole map.
  useEffect(() => {
    const instance = cy.current;
    frame.current = (focus ?? []).filter((id) => instance && instance.getElementById(id).length > 0);
    if (instance) { const col = framed(instance); instance.fit(col, col ? 60 : 24); }
  }, [focus, topology]);

  const cables = topology.links.length;
  return (
    <>
    <div ref={container} className="network-canvas" role="img"
      aria-label={`Network map: ${topology.devices.length} devices and ${cables} cables. Use Find device to select a device and read its details.`} />
    <div className="network-map-controls" aria-label="Map controls">
      <button className="btn" onClick={() => { frame.current = []; cy.current?.fit(undefined, 24); }}>Fit map</button>
      <button className="btn" aria-label="Zoom in" onClick={() => { const c = cy.current; if (c) c.zoom({ level: Math.min(c.maxZoom(), c.zoom() * 1.25), renderedPosition: { x: c.width() / 2, y: c.height() / 2 } }); }}>+</button>
      <button className="btn" aria-label="Zoom out" onClick={() => { const c = cy.current; if (c) c.zoom({ level: Math.max(c.minZoom(), c.zoom() / 1.25), renderedPosition: { x: c.width() / 2, y: c.height() / 2 } }); }}>−</button>
    </div>
    </>
  );
}
