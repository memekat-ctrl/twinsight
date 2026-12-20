import { describe, expect, it } from "vitest";
import { changeText, drawable, recordText, requirementBadge, VERDICT } from "../pages/simulation/logic";
import { baselineTopology } from "./topologyFixture";

describe("which tested flows can be drawn", () => {
  const t = baselineTopology();
  it("a flow from one host to another, started at that host", () => {
    expect(drawable({ src: "10.10.30.10", dst: "10.10.40.10", protocol: "TCP", port: 1433, start: "app-s" }, t))
      .toEqual({ source: "app-s", destination: "db-s", protocol: "TCP", port: 1433 });
  });
  it("not a flow from a sample address injected at a gateway", () => {
    expect(drawable({ src: "10.10.10.21", dst: "10.10.30.10", protocol: "TCP", port: 22, start: "@enter(i-fw[vlan10])" }, t)).toBeNull();
    expect(drawable({ src: "10.10.10.10", dst: "10.10.30.10", protocol: "TCP", port: 22, start: "@enter(i-fw[vlan10])" }, t)).toBeNull();
  });
  it("ICMP has no port", () => {
    expect(drawable({ src: "10.10.10.10", dst: "10.10.30.10", protocol: "icmp", port: null }, t)?.port).toBeNull();
  });
});

describe("traffic outcome vs requirement", () => {
  it("green is not always good: the badge says whether the outcome meets the requirement", () => {
    expect(requirementBadge("allow", "accepted")).toEqual({ tone: "pass", text: "Required access works ✓" });
    expect(requirementBadge("allow", "failed").tone).toBe("fail");
    expect(requirementBadge("deny", "failed")).toEqual({ tone: "pass", text: "Forbidden access is blocked ✓" });
    expect(requirementBadge("deny", "accepted")).toEqual({ tone: "fail", text: "Forbidden access gets through ✕" });
    expect(requirementBadge("allow", "unknown").tone).toBe("unknown");
    expect(requirementBadge(undefined, "accepted").tone).toBe("unknown");
  });
});

describe("recorded vs assumed values", () => {
  it("says whether a value was observed or assumed", () => {
    expect(recordText({ state: "stopped", listening: false, observed_at: "2026-10-14T09:00", source: "fixture" }))
      .toBe("state stopped, not listening (recorded 2026-10-14T09:00)");
    expect(recordText({ state: "running", listening: true, source: "ASSUMED in Simulation Lab (not an observation)" }))
      .toBe("state running, listening (assumed in Simulation Lab, projected)");
  });
});

describe("verdict labels", () => {
  it("every verdict the server can return has a label; a reviewed fix is a warning, never a plain pass", () => {
    for (const v of ["fix_works", "fix_needs_review", "fix_has_side_effects", "fix_incomplete"]) expect(VERDICT[v]).toBeDefined();
    expect(VERDICT.fix_needs_review.tone).toBe("warn");
    expect(VERDICT.fix_needs_review.text).toMatch(/review/i);
  });
});

describe("a candidate change in plain words", () => {
  const t = baselineTopology();
  it("names the device and policy from the change itself, for any device or policy id", () => {
    expect(changeText({ type: "firewall_policy", device: "i-fw", operation: "set_action", policy_id: "40", action: "accept" }, t))
      .toBe("Set the action of policy 40 on I-FW to accept");
    expect(changeText({ type: "firewall_policy", device: "edge-gw-9", operation: "set_source", policy_id: "913", srcaddr: ["OPS-NET"] }, t))
      .toBe("Set the source of policy 913 on edge-gw-9 to OPS-NET");
    expect(changeText({ type: "no_shutdown", device: "sw2", interface: "GigabitEthernet0/2" }, t)).toBe("Re-enable interface GigabitEthernet0/2 on SW2 (no shutdown)");
    expect(changeText({ type: "trunk_vlan", device: "sw2", interface: "GigabitEthernet0/24", vlan: 217 }, t)).toBe("Allow VLAN 217 on trunk GigabitEthernet0/24 of SW2");
    expect(changeText({ type: "static_route", device: "p-fw", network: "172.31.64.0/20", gateway: "10.0.0.6" }, t)).toBe("Add a static route to 172.31.64.0/20 via 10.0.0.6 on P-FW");
    expect(changeText({ type: "assume_interface", asset_id: "sw2", interface: "GigabitEthernet0/2" }, t))
      .toBe("Assume interface GigabitEthernet0/2 on SW2 is restored (admin up, oper up; projected, not an observation)");
    expect(changeText({ type: "assume_service", asset_id: "web-s", service: "web" }, t)).toMatch(/^Assume the web service on WEB-S is restarted \(projected/);
  });
  it("never invents a missing field", () => {
    expect(changeText({ type: "firewall_policy", device: "i-fw" }, t)).toBe("Change the policy on I-FW");
    expect(changeText({ type: "mystery" }, null)).toBe("Configuration change");
  });
});
