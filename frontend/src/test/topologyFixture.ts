import type { Topology } from "../api/types";

/** The 12-device baseline, as GET /snapshots/{id}/topology returns it. */
const d = (id: string, role: string, zone: string | null, ip: string | null, interfaces: string[]) =>
  ({ id, name: id.toUpperCase(), batfish_name: id, kind: ip ? "endpoint" : "network_device", role, zone, ip, interfaces }) as const;
const c = (a: string, ai: string, b: string, bi: string) => ({ a: { device: a, interface: ai }, b: { device: b, interface: bi } });

export function baselineTopology(overrides: Partial<Topology> = {}): Topology {
  return {
    snapshot_id: 1,
    devices: [
      d("app-s", "application_server", "Application", "10.10.30.10", ["GigabitEthernet0/0"]),
      d("db-s", "database_server", "Database", "10.10.40.10", ["GigabitEthernet0/0"]),
      d("ext-pc", "external_test_host", "External", "203.0.113.10", ["GigabitEthernet0/0"]),
      d("hr-pc", "user_pc", "HR", "10.10.20.10", ["GigabitEthernet0/0"]),
      d("i-fw", "firewall", null, null, ["port1", "port2", "port3"]),
      d("it-pc", "user_pc", "IT", "10.10.10.10", ["GigabitEthernet0/0"]),
      d("p-fw", "firewall", null, null, ["port1", "port2", "port3"]),
      d("rt1", "router", null, null, ["GigabitEthernet0/0", "GigabitEthernet0/1"]),
      d("sw1", "switch", null, null, ["GigabitEthernet0/1", "GigabitEthernet0/2", "GigabitEthernet0/24"]),
      d("sw2", "switch", null, null, ["GigabitEthernet0/1", "GigabitEthernet0/2", "GigabitEthernet0/24"]),
      d("sw3", "switch", null, null, ["GigabitEthernet0/1", "GigabitEthernet0/24"]),
      d("web-s", "web_server", "DMZ", "10.10.50.10", ["GigabitEthernet0/0"]),
    ],
    links: [
      c("ext-pc", "GigabitEthernet0/0", "rt1", "GigabitEthernet0/0"), c("rt1", "GigabitEthernet0/1", "p-fw", "port1"),
      c("p-fw", "port2", "i-fw", "port1"), c("p-fw", "port3", "sw3", "GigabitEthernet0/24"),
      c("sw3", "GigabitEthernet0/1", "web-s", "GigabitEthernet0/0"), c("i-fw", "port2", "sw1", "GigabitEthernet0/24"),
      c("sw1", "GigabitEthernet0/1", "it-pc", "GigabitEthernet0/0"), c("sw1", "GigabitEthernet0/2", "hr-pc", "GigabitEthernet0/0"),
      c("i-fw", "port3", "sw2", "GigabitEthernet0/24"), c("sw2", "GigabitEthernet0/1", "app-s", "GigabitEthernet0/0"),
      c("sw2", "GigabitEthernet0/2", "db-s", "GigabitEthernet0/0"),
    ],
    zones: [{ name: "Application", devices: ["app-s"] }],
    markers_run: null, requirement_counts: null, markers: [], note: "No completed analysis run yet: no fault markers.",
    ...overrides,
  };
}

export const hop = (node: string, ...actions: string[]) => ({
  node, steps: actions.map((action) => ({ action, input_interface: null, output_interface: null, filter: null })) });
