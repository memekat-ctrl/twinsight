/** Cisco ASA in Simulation Lab (2 Dec 2026): choosing an ASA shows access-list controls read from the uploaded
 *  configuration, the verified deciding entry is preselected, and the two operations post `asa_acl` changes through the
 *  same candidate endpoint as every other change. A FortiGate keeps the policy form. */
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { DeviceAcls, Topology } from "../api/types";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { pollSettings } from "../pages/home/hooks";
import { DETAILS, FINDINGS } from "./alertsFixture";
import { fakeBackend } from "./fakeBackend";
import { baselineTopology } from "./topologyFixture";

vi.mock("../pages/network/NetworkMap", () => ({ NetworkMap: () => <div data-testid="map" /> }));

const USER = { id: 1, email: "maria@example.com", role: "admin" };
const run = { id: 9, snapshot_id: 1, kind: "original", status: "done", started_at: "x", finished_at: "y", parse_gate: null, error: null };
const overview = { snapshot: { id: 1, name: "GulfTech", company_label: null, synthetic: true, status: "ready" },
  package_check: { result: "ready", summary: {}, errors: 0, warnings: 0 }, runs_total: 1, latest_run: run, results_run: run, requirements: null, findings: null, note: null };
const DENY = "deny tcp host 172.16.20.3 object DMZ-WEB eq 443";
const entry = (index: number, body: string): DeviceAcls["acls"][number]["entries"][number] =>
  ({ index, line_no: 50 + index, text: `access-list INSIDE-OUT extended ${body}`, body, action: body.split(" ")[0], fields: null });
const ACLS: DeviceAcls = {
  device: "fw-asa-01", config_file: "network/configs/fw-asa-01.cfg", platform: "asa",
  acls: [
    { name: "INSIDE-OUT", bindings: [{ direction: "in", nameif: "inside", interface: "Ethernet0" }], remarks: [],
      entries: [entry(1, "permit tcp object-group OG_INSIDE_USERS any eq 80"), entry(2, DENY), entry(3, "permit tcp object-group OG_INSIDE_USERS any eq 443")] },
    { name: "OUTSIDE-IN", bindings: [{ direction: "in", nameif: "outside", interface: "Ethernet3" }], remarks: [], entries: [entry(1, "permit tcp any object DMZ-WEB eq 443")] },
  ],
  objects: ["DMZ-MAIL", "DMZ-WEB"], object_groups: ["OG_INSIDE_USERS"], nameifs: { inside: "Ethernet0", outside: "Ethernet3" },
  protocols: ["ip", "tcp", "udp", "icmp"], port_names: ["https", "smtp"],
  deciding: { acl: "INSIDE-OUT", verified: true, index: 2, body: DENY, status: "verified" },
};
const topo = (): Topology => baselineTopology({ devices: [...baselineTopology().devices,
  { id: "fw-asa-01", name: "FW-ASA-01", batfish_name: "fw-asa-01", kind: "network_device", role: "firewall", zone: null, ip: null, interfaces: ["Ethernet0", "Ethernet3"] }] });
const created = { id: 7, finding_id: 50, base_run_id: 9, proposed_by: "analyst", change: {}, validation: "valid", validation_notes: [],
  changed_files: [{ file: "network/configs/fw-asa-01.cfg", diff: "--- a\n+++ b\n@@\n-access-list INSIDE-OUT extended deny tcp host 172.16.20.3 object DMZ-WEB eq 443\n" }],
  result_state: "not_run", created_at: "x", exported_at: null, candidate_run: null, ai: null, note: "", comparison: null };

function backend(extra: Record<string, unknown> = {}) {
  return fakeBackend({
    "GET /auth/me": { body: USER }, "GET /snapshots": { body: [{ id: 1, name: "GulfTech", synthetic: true, status: "ready", uploaded_at: "x" }] },
    "GET /snapshots/1/overview": { body: overview }, "GET /runs/9/findings": { body: FINDINGS },
    "GET /findings/50": { body: { ...DETAILS[50], supported_changes: ["asa_acl"] } }, "GET /findings/50/candidates": { body: [] },
    "GET /snapshots/1/topology": { body: topo() }, "GET /snapshots/1/topology?run_id=9": { body: topo() },
    "GET /runs/9/requirements": { body: [] }, "POST /runs/9/paths": { status: 409, body: { detail: "no" } },
    "GET /findings/50/devices/fw-asa-01/acls": { body: ACLS },
    "GET /findings/50/devices/i-fw/acls": { body: { ...ACLS, device: "i-fw", platform: "fortigate", acls: [], deciding: null } },
    "POST /findings/50/candidates": { status: 201, body: created }, "GET /candidates/7": { body: created },
    ...(extra as Record<string, never>),
  });
}
const renderAt = (url: string) => render(<MemoryRouter initialEntries={[url]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
beforeEach(() => { pollSettings.intervalMs = 10; });

async function openForm() {
  const user = userEvent.setup();
  await user.click(await screen.findByText("Write a change manually"));
  return { user, form: screen.getByRole("form", { name: "Write a change by hand" }) };
}

describe("Simulation Lab: Cisco ASA access-list changes", () => {
  it("selecting the ASA shows its access-lists with the verified deciding entry preselected", async () => {
    backend();
    renderAt("/simulation?finding=50");
    const { user, form } = await openForm();
    expect(within(form).getByLabelText("Change")).toHaveValue("firewall_policy");
    await user.selectOptions(within(form).getByLabelText("Device"), "fw-asa-01");
    const acl = await within(form).findByLabelText("Access-list");
    expect(acl).toHaveValue("INSIDE-OUT");
    expect(within(acl).getByRole("option", { name: "INSIDE-OUT · applied in on inside (Ethernet0)" })).toBeInTheDocument();
    expect(within(form).getByLabelText("Entry to remove")).toHaveValue("2");
    expect(within(form).getByRole("option", { name: `#2 ${DENY} — deciding entry (verified)` })).toBeInTheDocument();
    expect(within(form).queryByLabelText("Policy ID")).not.toBeInTheDocument();      // no FortiOS controls for an ASA
  });

  it("remove an entry: posts asa_acl delete_entry with the entry's index and text", async () => {
    const calls = backend();
    renderAt("/simulation?finding=50");
    const { user, form } = await openForm();
    await user.selectOptions(within(form).getByLabelText("Device"), "fw-asa-01");
    await within(form).findByLabelText("Entry to remove");
    await user.click(within(form).getByRole("button", { name: "Create candidate" }));
    await screen.findByRole("heading", { name: "Suggested fix · candidate #7" });
    const sent = calls.find((c) => c.method === "POST" && c.path === "/findings/50/candidates")!;
    expect(JSON.parse(String(sent.init.body))).toEqual({ change: { type: "asa_acl", device: "fw-asa-01", acl: "INSIDE-OUT", operation: "delete_entry",
      entry_index: 2, entry_text: DENY } });
  });

  it("insert a narrow entry before the deciding entry: posts the position, anchor and entry", async () => {
    const calls = backend();
    renderAt("/simulation?finding=50");
    const { user, form } = await openForm();
    await user.selectOptions(within(form).getByLabelText("Device"), "fw-asa-01");
    await user.selectOptions(await within(form).findByLabelText("Operation"), "insert_entry");
    expect(within(form).getByLabelText("Position")).toHaveValue("before");
    expect(within(form).getByLabelText("Relative to entry")).toHaveValue("2");
    await user.type(within(form).getByLabelText("Source"), "host 172.16.20.3");
    await user.type(within(form).getByLabelText("Destination"), "object DMZ-WEB");
    await user.type(within(form).getByLabelText("Port"), "443");
    expect(within(form).getByText(/access-list INSIDE-OUT extended permit tcp host 172.16.20.3 object DMZ-WEB eq 443/)).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Create candidate" }));
    await screen.findByRole("heading", { name: "Suggested fix · candidate #7" });
    const sent = calls.find((c) => c.method === "POST" && c.path === "/findings/50/candidates")!;
    expect(JSON.parse(String(sent.init.body))).toEqual({ change: { type: "asa_acl", device: "fw-asa-01", acl: "INSIDE-OUT", operation: "insert_entry",
      entry_index: 2, entry_text: DENY, position: "before",
      entry: { action: "permit", protocol: "tcp", source: "host 172.16.20.3", destination: "object DMZ-WEB", port: "443" } } });
  });

  it("an unverified deciding entry says so and leaves the choice to the analyst", async () => {
    backend({ "GET /findings/50/devices/fw-asa-01/acls": { body: { ...ACLS,
      deciding: { acl: "INSIDE-OUT", verified: false, index: null, status: "no_match", reason: "the engine's deciding line matches no entry of access-list INSIDE-OUT" } } } });
    renderAt("/simulation?finding=50");
    const { user, form } = await openForm();
    await user.selectOptions(within(form).getByLabelText("Device"), "fw-asa-01");
    expect(await within(form).findByRole("note")).toHaveTextContent("Traffic denied at FW-ASA-01; deciding ACL entry unverified");
    expect(within(form).getByLabelText("Entry to remove")).toHaveValue("");
    expect(within(form).getByRole("button", { name: "Create candidate" })).toBeDisabled();
    await user.selectOptions(within(form).getByLabelText("Entry to remove"), "2");
    expect(within(form).getByRole("button", { name: "Create candidate" })).toBeEnabled();
  });

  it("a Cisco IOS router gets the router access-list kind: remove one verified entry only", async () => {
    const DENY_IOS = "deny icmp host 192.168.80.3 host 192.168.100.3";
    const IOS: DeviceAcls = { device: "riyadh", config_file: "network/configs/riyadh.cfg", platform: "ios",
      acls: [{ name: "BRANCH-LAN-IN", bindings: [{ direction: "in", nameif: "Ethernet0/2", interface: "Ethernet0/2" }], remarks: [],
        entries: [{ ...entry(1, DENY_IOS), text: DENY_IOS }, { ...entry(2, "permit ip any any"), text: "permit ip any any" }] }],
      objects: [], object_groups: [], nameifs: {}, protocols: ["ip", "tcp", "udp", "icmp"], port_names: [],
      deciding: { acl: "BRANCH-LAN-IN", verified: true, index: 1, body: DENY_IOS, status: "verified", platform: "ios" } };
    const calls = backend({
      "GET /findings/50": { body: { ...DETAILS[50], supported_changes: ["ios_acl"] } },
      "GET /snapshots/1/topology": { body: baselineTopology({ devices: [...baselineTopology().devices,
        { id: "riyadh", name: "Riyadh", batfish_name: "riyadh", kind: "network_device", role: "router", zone: null, ip: null, interfaces: ["Ethernet0/0", "Ethernet0/2"] }] }) },
      "GET /findings/50/devices/riyadh/acls": { body: IOS },
    });
    renderAt("/simulation?finding=50");
    const { user, form } = await openForm();
    expect(within(form).getByLabelText("Change")).toHaveValue("ios_acl");
    await user.selectOptions(within(form).getByLabelText("Device"), "riyadh");
    expect(await within(form).findByLabelText("Router access-list")).toHaveValue("BRANCH-LAN-IN");
    expect(within(form).getByRole("option", { name: "BRANCH-LAN-IN · applied in on Ethernet0/2 (Ethernet0/2)" })).toBeInTheDocument();
    expect(within(form).getByLabelText("Entry to remove")).toHaveValue("1");
    await user.click(within(form).getByRole("button", { name: "Create candidate" }));
    await screen.findByRole("heading", { name: "Suggested fix · candidate #7" });
    const sent = calls.find((c) => c.method === "POST" && c.path === "/findings/50/candidates")!;
    expect(JSON.parse(String(sent.init.body))).toEqual({ change: { type: "ios_acl", device: "riyadh", acl: "BRANCH-LAN-IN", operation: "delete_entry",
      entry_index: 1, entry_text: DENY_IOS } });
  });

  it("move: the verified later permit is preselected to move above the deciding deny", async () => {
    const calls = backend({ "GET /findings/50/devices/fw-asa-01/acls": { body: { ...ACLS,
      order: { acl: "INSIDE-OUT", verified: true, deciding: { index: 2, body: DENY }, later_permit: { index: 3, body: "permit tcp object-group OG_INSIDE_USERS any eq 443" } } } } });
    renderAt("/simulation?finding=50");
    const { user, form } = await openForm();
    await user.selectOptions(within(form).getByLabelText("Device"), "fw-asa-01");
    await user.selectOptions(await within(form).findByLabelText("Operation"), "move_entry");
    expect(within(form).getByLabelText("Entry to move")).toHaveValue("3");
    expect(within(form).getByRole("option", { name: "#3 permit tcp object-group OG_INSIDE_USERS any eq 443 — later permit that matches this flow (verified)" })).toBeInTheDocument();
    expect(within(form).getByLabelText("Above entry")).toHaveValue("2");
    await user.click(within(form).getByRole("button", { name: "Create candidate" }));
    await screen.findByRole("heading", { name: "Suggested fix · candidate #7" });
    const sent = calls.find((c) => c.method === "POST" && c.path === "/findings/50/candidates")!;
    expect(JSON.parse(String(sent.init.body))).toEqual({ change: { type: "asa_acl", device: "fw-asa-01", acl: "INSIDE-OUT", operation: "move_entry",
      entry_index: 3, entry_text: "permit tcp object-group OG_INSIDE_USERS any eq 443", target_index: 2, target_text: DENY } });
  });

  it("a Cisco IOS router can also insert a narrow host-to-host entry before the verified deny", async () => {
    const DENY_IOS = "deny icmp host 192.168.80.3 host 192.168.100.3";
    const IOS: DeviceAcls = { device: "riyadh", config_file: "network/configs/riyadh.cfg", platform: "ios",
      acls: [{ name: "BRANCH-LAN-IN", bindings: [{ direction: "in", nameif: "Ethernet0/2", interface: "Ethernet0/2" }], remarks: [],
        entries: [{ ...entry(1, DENY_IOS), text: DENY_IOS }, { ...entry(2, "permit ip any any"), text: "permit ip any any" }] }],
      objects: [], object_groups: [], nameifs: {}, protocols: ["ip", "tcp", "udp", "icmp"], port_names: [],
      deciding: { acl: "BRANCH-LAN-IN", verified: true, index: 1, body: DENY_IOS, status: "verified", platform: "ios" },
      order: { acl: "BRANCH-LAN-IN", verified: true, deciding: { index: 1, body: DENY_IOS }, later_permit: { index: 2, body: "permit ip any any" } } };
    const calls = backend({
      "GET /findings/50": { body: { ...DETAILS[50], supported_changes: ["ios_acl"] } },
      "GET /snapshots/1/topology": { body: baselineTopology({ devices: [...baselineTopology().devices,
        { id: "riyadh", name: "Riyadh", batfish_name: "riyadh", kind: "network_device", role: "router", zone: null, ip: null, interfaces: ["Ethernet0/0", "Ethernet0/2"] }] }) },
      "GET /findings/50/devices/riyadh/acls": { body: IOS },
    });
    renderAt("/simulation?finding=50");
    const { user, form } = await openForm();
    await user.selectOptions(within(form).getByLabelText("Device"), "riyadh");
    const operation = await within(form).findByLabelText("Operation");
    expect(within(operation).getByRole("option", { name: "Move an entry above another" })).toBeInTheDocument();
    await user.selectOptions(operation, "insert_entry");
    expect(within(form).getByLabelText("Relative to entry")).toHaveValue("1");
    await user.selectOptions(within(form).getByLabelText("Protocol"), "icmp");
    await user.type(within(form).getByLabelText("Source"), "host 192.168.80.3");
    await user.type(within(form).getByLabelText("Destination"), "host 192.168.100.3");
    expect(within(form).getByText("permit icmp host 192.168.80.3 host 192.168.100.3")).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Create candidate" }));
    await screen.findByRole("heading", { name: "Suggested fix · candidate #7" });
    const sent = calls.find((c) => c.method === "POST" && c.path === "/findings/50/candidates")!;
    expect(JSON.parse(String(sent.init.body))).toEqual({ change: { type: "ios_acl", device: "riyadh", acl: "BRANCH-LAN-IN", operation: "insert_entry",
      entry_index: 1, entry_text: DENY_IOS, position: "before", entry: { action: "permit", protocol: "icmp", source: "host 192.168.80.3", destination: "host 192.168.100.3" } } });
  });

  it("change action: previews the complete changed ASA rule and posts set_action", async () => {
    const calls = backend();
    renderAt("/simulation?finding=50");
    const { user, form } = await openForm();
    await user.selectOptions(within(form).getByLabelText("Device"), "fw-asa-01");
    await user.selectOptions(await within(form).findByLabelText("Operation"), "set_action");
    expect(within(form).getByLabelText("Entry to change")).toHaveValue("2");                       // the verified deciding entry
    expect(within(form).getByText("access-list INSIDE-OUT extended permit tcp host 172.16.20.3 object DMZ-WEB eq 443")).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Create candidate" }));
    await screen.findByRole("heading", { name: "Suggested fix · candidate #7" });
    const sent = calls.find((c) => c.method === "POST" && c.path === "/findings/50/candidates")!;
    expect(JSON.parse(String(sent.init.body))).toEqual({ change: { type: "asa_acl", device: "fw-asa-01", acl: "INSIDE-OUT", operation: "set_action",
      entry_index: 2, entry_text: DENY, action: "permit" } });
  });

  it("IOS: move the later permit above the deny and change action keep sequence numbers in the preview", async () => {
    const DENY_IOS = "10 deny icmp host 192.168.80.3 host 192.168.100.3";
    const IOS: DeviceAcls = { device: "riyadh", config_file: "network/configs/riyadh.cfg", platform: "ios",
      acls: [{ name: "BRANCH-LAN-IN", bindings: [{ direction: "in", nameif: "Ethernet0/2", interface: "Ethernet0/2" }], remarks: [],
        entries: [{ ...entry(1, "deny icmp host 192.168.80.3 host 192.168.100.3"), text: DENY_IOS, body: "deny icmp host 192.168.80.3 host 192.168.100.3" },
                  { ...entry(2, "permit ip any any"), text: "20 permit ip any any" }] }],
      objects: [], object_groups: [], nameifs: {}, protocols: ["ip", "tcp", "udp", "icmp"], port_names: [],
      deciding: { acl: "BRANCH-LAN-IN", verified: true, index: 1, body: "deny icmp host 192.168.80.3 host 192.168.100.3", status: "verified", platform: "ios" },
      order: { acl: "BRANCH-LAN-IN", verified: true, deciding: { index: 1, body: "deny icmp host 192.168.80.3 host 192.168.100.3" }, later_permit: { index: 2, body: "permit ip any any" } } };
    const calls = backend({
      "GET /findings/50": { body: { ...DETAILS[50], supported_changes: ["ios_acl"] } },
      "GET /snapshots/1/topology": { body: baselineTopology({ devices: [...baselineTopology().devices,
        { id: "riyadh", name: "Riyadh", batfish_name: "riyadh", kind: "network_device", role: "router", zone: null, ip: null, interfaces: ["Ethernet0/0", "Ethernet0/2"] }] }) },
      "GET /findings/50/devices/riyadh/acls": { body: IOS },
    });
    renderAt("/simulation?finding=50");
    const { user, form } = await openForm();
    await user.selectOptions(within(form).getByLabelText("Device"), "riyadh");
    await user.selectOptions(await within(form).findByLabelText("Operation"), "move_entry");
    expect(within(form).getByLabelText("Entry to move")).toHaveValue("2");
    expect(within(form).getByLabelText("Above entry")).toHaveValue("1");
    await user.click(within(form).getByRole("button", { name: "Create candidate" }));
    await screen.findByRole("heading", { name: "Suggested fix · candidate #7" });
    let sent = calls.filter((c) => c.method === "POST" && c.path === "/findings/50/candidates").at(-1)!;
    expect(JSON.parse(String(sent.init.body))).toEqual({ change: { type: "ios_acl", device: "riyadh", acl: "BRANCH-LAN-IN", operation: "move_entry",
      entry_index: 2, entry_text: "permit ip any any", target_index: 1, target_text: "deny icmp host 192.168.80.3 host 192.168.100.3" } });
    // change action on the same list
    cleanup();
    const actionCalls = backend({ "GET /findings/50": { body: { ...DETAILS[50], supported_changes: ["ios_acl"] } },
      "GET /snapshots/1/topology": { body: baselineTopology({ devices: [...baselineTopology().devices,
        { id: "riyadh", name: "Riyadh", batfish_name: "riyadh", kind: "network_device", role: "router", zone: null, ip: null, interfaces: ["Ethernet0/0", "Ethernet0/2"] }] }) },
      "GET /findings/50/devices/riyadh/acls": { body: IOS } });
    renderAt("/simulation?finding=50");
    const second = await openForm();
    await second.user.selectOptions(within(second.form).getByLabelText("Device"), "riyadh");
    await second.user.selectOptions(await within(second.form).findByLabelText("Operation"), "set_action");
    expect(within(second.form).getByLabelText("Entry to change")).toHaveValue("1");
    const entryToChange = within(second.form).getByLabelText("Entry to change");
    await second.user.selectOptions(entryToChange, "2");
    expect(within(second.form).getByText("deny ip any any")).toBeInTheDocument();
    await second.user.selectOptions(entryToChange, "1");
    expect(within(second.form).getByText("permit icmp host 192.168.80.3 host 192.168.100.3")).toBeInTheDocument();
    await second.user.click(within(second.form).getByRole("button", { name: "Create candidate" }));
    await screen.findByRole("heading", { name: /Suggested fix .* candidate #7/ });
    const submitted = actionCalls.filter((c) => c.method === "POST" && c.path === "/findings/50/candidates").at(-1)!;
    expect(JSON.parse(String(submitted.init.body))).toEqual({ change: { type: "ios_acl", device: "riyadh", acl: "BRANCH-LAN-IN",
      operation: "set_action", entry_index: 1, entry_text: "deny icmp host 192.168.80.3 host 192.168.100.3", action: "permit" } });
  });

  it("a FortiGate keeps the policy controls", async () => {
    backend({ "GET /findings/50": { body: { ...DETAILS[50], supported_changes: ["firewall_policy"] } } });
    renderAt("/simulation?finding=50");
    const { user, form } = await openForm();
    await user.selectOptions(within(form).getByLabelText("Device"), "i-fw");
    expect(await within(form).findByText("FortiGate: policies by ID.")).toBeInTheDocument();
    expect(within(form).getByLabelText("Policy ID")).toBeInTheDocument();
    expect(within(form).queryByLabelText("Access-list")).not.toBeInTheDocument();
  });
});
