/** Uses the REAL Cytoscape style engine (headless) with the map's actual styles. */
import cytoscape from "cytoscape";
import { describe, expect, it } from "vitest";
import { mapStyles, NODE_SIZE, type MapColours } from "../pages/network/NetworkMap";

const C: MapColours = { warn: "#ffce7a", text: "#ffffff", line: "#26305a", bg: "#0b1022", node: "#19213f", accent: "#a5a3ff",
                        fail: "#f2788a", pass: "#5bd69b", unknown: "#9aa1c2" };

function graph() {
  return cytoscape({
    headless: true, styleEnabled: true, style: mapStyles(C),
    elements: [{ data: { id: "a", label: "A", shape: "octagon" } }, { data: { id: "b", label: "B", shape: "ellipse" } },
               { data: { id: "ab", source: "a", target: "b" } }],
  });
}

describe("map styles (real Cytoscape renderer)", () => {
  for (const tone of ["accepted", "failed", "unknown"] as const) {
    it(`a ${tone} path keeps devices ${NODE_SIZE}px and thickens only the cable`, () => {
      const cy = graph();
      cy.elements().addClass(`path-${tone}`);
      const node = cy.getElementById("a");
      const edge = cy.getElementById("ab");
      expect(node.style("width")).toBe(`${NODE_SIZE}px`);
      expect(node.style("height")).toBe(`${NODE_SIZE}px`);
      expect(edge.style("width")).toBe("4px");
      const colour = { accepted: C.pass, failed: C.fail, unknown: C.unknown }[tone];
      expect(node.style("border-color")).toBe(cy.getElementById("b").style("border-color"));
      expect(edge.style("line-color")).toBe(cy.getElementById("ab").style("line-color"));
      const expectRgb = (hex: string) => `rgb(${parseInt(hex.slice(1, 3), 16)},${parseInt(hex.slice(3, 5), 16)},${parseInt(hex.slice(5, 7), 16)})`;
      expect(node.style("border-color")).toBe(expectRgb(colour));
      expect(edge.style("line-color")).toBe(expectRgb(colour));
      cy.destroy();
    });
  }

  it("an unhighlighted cable stays thin", () => {
    const cy = graph();
    expect(cy.getElementById("ab").style("width")).toBe("2px");
    cy.destroy();
  });
});


describe("finding markers (opt-in, Simulation Lab)", () => {
  it("draw a visible double ring, even on a highlighted path", () => {
    const cy = graph();
    const node = cy.getElementById("a");
    node.addClass("path-accepted fault fault-marker");
    expect(node.style("border-width")).toBe("5px");
    expect(node.style("border-style")).toBe("double");
    expect(node.style("border-color")).toBe(`rgb(${parseInt(C.fail.slice(1, 3), 16)},${parseInt(C.fail.slice(3, 5), 16)},${parseInt(C.fail.slice(5, 7), 16)})`);
    cy.destroy();
  });

  it("without the opt-in, the plain 'fault' class changes nothing (Network's appearance)", () => {
    const cy = graph();
    const plain = cy.getElementById("b").style("border-width");
    cy.getElementById("a").addClass("fault");
    expect(cy.getElementById("a").style("border-width")).toBe(plain);
    cy.destroy();
  });

  it("a muted fault keeps the same double ring, faint, so the device is still marked but recedes", () => {
    const cy = graph();
    cy.getElementById("a").addClass("fault-marker");
    cy.getElementById("b").addClass("fault-muted");
    const full = cy.getElementById("a"), muted = cy.getElementById("b");
    expect(muted.style("border-style")).toBe(full.style("border-style"));
    expect(muted.style("border-width")).toBe(full.style("border-width"));
    expect(Number(full.style("border-opacity"))).toBe(1);
    expect(Number(muted.style("border-opacity"))).toBeLessThan(0.5);
    expect(Number(muted.style("border-opacity"))).toBeGreaterThan(0);          // muted, never hidden
  });
});
