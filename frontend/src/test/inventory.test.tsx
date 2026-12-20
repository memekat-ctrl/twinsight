/** Inventory: package data before analysis, every observation shown separately as recorded, links to
 * requirements by the backend's exact match, honest wording, run naming, errors and snapshot switching. */
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { fakeBackend } from "./fakeBackend";
import { baselineTopology } from "./topologyFixture";
import { FORBIDDEN_ON_SCREEN, visibleText } from "./plainLanguage";

const USER = { id: 1, email: "maria@example.com", role: "admin" };
const runInfo = (id: number, status = "done") => ({ id, status, started_at: "2026-10-20T08:00:00", finished_at: "2026-10-20T08:01:00", error: null, parse_gate: null });
const overview = (results: object | null, latest: object | null = results, id = 1) => ({
  snapshot: { id, name: "x", company_label: null, synthetic: true, status: "ready" },
  package_check: { result: "ready", summary: {}, errors: 0, warnings: 0 }, runs_total: 1,
  latest_run: latest, results_run: results, requirements: null, findings: null, note: null });
const EVIDENCE = { snapshot_id: 1, note: "Recorded observations from the uploaded package. They are not live status.",
  services: { file: "evidence/services.json", records: [
    { index: 0, asset_id: "web-s", service: "web", protocol: "TCP", port: 443, state: "running", listening: true, observed_at: "2026-10-14T09:00:00+03:00", source: "fixture-a" },
    { index: 1, asset_id: "web-s", service: "web", protocol: "TCP", port: 443, state: "stopped", listening: false, observed_at: "2026-10-14T10:00:00+03:00", source: "fixture-b" },
    { index: 2, asset_id: "app-s", service: "application", protocol: "TCP", port: 8443, state: "running", listening: true, observed_at: "2026-10-14T09:00:00+03:00", source: "fixture-a" }] },
  interfaces: { file: "evidence/interfaces.json", records: [
    { index: 0, asset_id: "sw2", interface: "GigabitEthernet0/2", admin_state: "up", oper_state: "up", observed_at: "2026-10-14T09:00:00+03:00", source: "fixture-a" }] } };
const req = (code: string, kind: string, status: string, extra: object = {}) => ({ code, kind, description: `${code} description`,
  expected: "allow", status, coverage: kind === "access" ? "sample" : "recorded", disposition: null, flows_tested: 1, failed_flows: 0,
  blocked_by_policy: null, notes: [], flows: [], record: null, problems: [], target_asset: null, target_interface: null,
  record_index: null, matching_records: [], record_match_known: true, enforced_by: [], ...extra });
const REQS = [
  req("REQ-05", "access", "fail", { flows: [{ src: "10.10.30.10", dst: "10.10.40.10", protocol: "TCP", port: 1433, start: "app-s", dispositions: ["DENIED_OUT"] }], enforced_by: ["i-fw"] }),
  req("SVC-01", "service", "unknown", { target_asset: "web-s", matching_records: [0, 1] }),
  req("SVC-02", "service", "pass", { target_asset: "app-s", record_index: 2, matching_records: [2] }),
  req("SVC-03", "service", "unknown", { target_asset: "db-s" }),
  req("IF-05", "interface", "pass", { target_asset: "sw2", target_interface: "GigabitEthernet0/2", record_index: 0, matching_records: [0] }),
];
const FINDINGS = [{ id: 50, run_id: 9, type: "policy_deny", title: "Required access blocked by a firewall policy", summary: "s", device: "I-FW",
  grouping_key: null, review_status: "open", requirement_codes: ["REQ-05"] }];

function backend(extra: Record<string, unknown> = {}) {
  return fakeBackend({
    "GET /auth/me": { body: USER }, "GET /snapshots": { body: [{ id: 1, name: "S1", synthetic: true, status: "ready", uploaded_at: "x" }] },
    "GET /snapshots/1/overview": { body: overview(runInfo(9)) }, "GET /snapshots/1/topology": { body: baselineTopology() },
    "GET /snapshots/1/evidence": { body: EVIDENCE }, "GET /runs/9/requirements": { body: REQS }, "GET /runs/9/findings": { body: FINDINGS },
    ...(extra as Record<string, never>),
  });
}
const renderInventory = () => render(<MemoryRouter initialEntries={["/inventory"]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
async function openDevice(name: string) {
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name }));
  const panel = screen.getByRole("complementary", { name: `Device ${name}` });
  for (let pass=0;pass<3;pass++) for (const d of panel.querySelectorAll("details")) {
    if (!d.open) await user.click(d.querySelector("summary")!);
  }
  return panel;
}

describe("Inventory: devices", () => {
  it("names the run, offers the three tabs, and filters by name, role and zone", async () => {
    backend();
    renderInventory();
    expect(await screen.findByText("Run #9", {exact:true})).toBeInTheDocument();
    expect(await screen.findByRole("tab", { name: "Devices (12)" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Recorded evidence (4)" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Connections (11)" })).toBeInTheDocument();
    const user = userEvent.setup();
    const table = () => within(screen.getByRole("region", { name: "Devices" })).getByRole("table");
    await user.selectOptions(screen.getByRole("combobox", { name: "Role" }), "firewall");
    expect(within(table()).getAllByRole("row")).toHaveLength(3); // header + P-FW + I-FW
    await user.selectOptions(screen.getByRole("combobox", { name: "Role" }), "");
    await user.selectOptions(screen.getByRole("combobox", { name: "Zone" }), "__none__");
    expect(within(table()).queryByRole("button", { name: "APP-S" })).not.toBeInTheDocument();
    expect(within(table()).getByRole("button", { name: "SW1" })).toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: "Zone" }), "");
    await user.type(screen.getByRole("searchbox", { name: "Search devices" }), "10.10.40");
    expect(within(table()).getAllByRole("row")).toHaveLength(2);
  });

  it("device details: cabling, no recorded status for declared interfaces, declared enforcement and findings", async () => {
    backend();
    renderInventory();
    const detail = await openDevice("I-FW");
    expect(detail).toHaveTextContent("No zone in the package");
    expect(detail).toHaveTextContent("P-FW · port2");
    expect(within(detail).queryByText("No recorded status")).not.toBeInTheDocument(); // declared, but nothing recorded
    expect(detail).toHaveTextContent("Declared enforcement 1");
    expect(detail).not.toHaveTextContent("Declared in the package; Batfish decides");
    expect(within(detail).getByRole("link", { name: "Required access blocked by a firewall policy" })).toHaveAttribute("href", "/alerts/50");
    expect(visibleText()).not.toMatch(FORBIDDEN_ON_SCREEN);              // plain language: no engine/model/fixture words
  });

  it("every observation is shown separately with its time and source; duplicates are not decided", async () => {
    backend();
    renderInventory();
    const detail = await openDevice("WEB-S");
    const items = within(detail).getAllByText(/^web$/).map((el) => el.closest("li")!);
    expect(items).toHaveLength(2);
    expect(items[0]).toHaveTextContent("state running");
    expect(items[0]).not.toHaveTextContent("fixture");                            // no internal source labels
    expect(items[1]).toHaveTextContent("state stopped");
    expect(items[1]).toHaveTextContent("Recorded");
    for (const item of items) {
      expect(item).toHaveTextContent("not a live status");
      expect(item).toHaveTextContent("2 matches"); // never one picked as "current"
    }
  });

  it("links a record to its requirement only through the backend's exact match", async () => {
    backend();
    renderInventory();
    const detail = await openDevice("APP-S");
    const record = within(detail).getByText("application").closest("li")!;
    expect(within(record).getByText("SVC-02")).toBeInTheDocument();
    expect(within(record).getByText("Pass")).toBeInTheDocument();
    expect(detail).toHaveTextContent("Traffic checks 1"); // REQ-05 via its exact flow
  });

  it("a check that passes only by an assumption reads 'Projected pass' beside the unchanged recorded observation", async () => {
    backend({ "GET /runs/9/requirements": { body: REQS.map((q) => (q.code === "SVC-02" ? { ...q, coverage: "projected" } : q)) } });
    renderInventory();
    const detail = await openDevice("APP-S");
    const record = within(detail).getByText("application").closest("li")!;
    expect(within(record).getByText("Projected pass")).toBeInTheDocument();
    expect(within(record).queryByText("Pass")).not.toBeInTheDocument();
    expect(within(record).getByText("SVC-02").closest(".check-ref")).toHaveAttribute("title", expect.stringContaining("the recorded observation is unchanged"));
  });
});

describe("Inventory: recorded evidence and connections", () => {
  it("lists every record, and says a missing record means unknown, not down", async () => {
    backend();
    renderInventory();
    await userEvent.setup().click(await screen.findByRole("tab", { name: "Recorded evidence (4)" }));
    const region = screen.getByRole("region", { name: "Recorded evidence" });
    expect(within(region).getAllByRole("table")[0].querySelectorAll("tbody tr")).toHaveLength(3);
    expect(within(region).getByRole("region", {name:"Services"})).toBeInTheDocument();
    const missing = within(region).getByText("SVC-03").closest("li")!;
    expect(missing).toHaveTextContent('No matching observation');
  });

  it("shows cables, and interfaces with no cable without calling them disconnected", async () => {
    const t = baselineTopology();
    t.devices.find((d) => d.id === "sw3")!.interfaces.push("GigabitEthernet0/9");
    backend({ "GET /snapshots/1/topology": { body: t } });
    renderInventory();
    await userEvent.setup().click(await screen.findByRole("tab", { name: "Connections (11)" }));
    const region = screen.getByRole("region", { name: "Connections" });
    expect(region).toHaveTextContent("Interfaces with no cable in the package (1)");
    expect(region).toHaveTextContent("That does not mean they are disconnected.");
    expect(region).toHaveTextContent("SW3 GigabitEthernet0/9");
  });
});

describe("Inventory: runs analysed before the match was recorded", () => {
  it("say the link is not recorded, instead of 'not checked' or 'no record'", async () => {
    backend({ "GET /runs/9/requirements": { body: REQS.map((q) => ({ ...q, record_index: null, matching_records: [], record_match_known: false })) } });
    renderInventory();
    await userEvent.setup().click(await screen.findByRole("tab", { name: "Recorded evidence (4)" }));
    const region = screen.getByRole("region", { name: "Recorded evidence" });
    expect(region).toHaveTextContent("This run predates evidence linking.");
    expect(region).not.toHaveTextContent("Not checked by a requirement");
    expect(region).not.toHaveTextContent("no record: unknown");
  });
});

describe("Inventory: states", () => {
  it("works before any analysis, and says where results will come from", async () => {
    backend({ "GET /snapshots/1/overview": { body: overview(null, null) } });
    renderInventory();
    expect(await screen.findByRole("tab", {name:"Devices (12)"})).toBeInTheDocument();
    expect(screen.queryByText("Run #9", {exact:true})).not.toBeInTheDocument();
    const detail = await openDevice("I-FW");
    expect(within(detail).getAllByText("Available after an analysis.").length).toBe(2);
  });

  it("labels an older run like the other pages", async () => {
    backend({ "GET /snapshots/1/overview": { body: overview(runInfo(9), runInfo(10, "failed")) } });
    renderInventory();
    expect((await screen.findByText(/older run \(#9\)/)).closest("p")).toHaveTextContent("The latest run (#10) is failed");
  });

  it("a failed evidence load shows an error with Retry", async () => {
    let attempts = 0;
    backend({ "GET /snapshots/1/evidence": () => (++attempts === 1 ? { status: 500, body: {} } : { body: EVIDENCE }) });
    renderInventory();
    const alert = await screen.findByText(/Could not load the recorded evidence/);
    await userEvent.setup().click(within(alert).getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("tab", { name: "Recorded evidence (4)" })).toBeInTheDocument();
  });

  it("switching snapshots never mixes their devices", async () => {
    const other = baselineTopology({ snapshot_id: 2, devices: [{ id: "lab-pc", name: "LAB-PC", batfish_name: "lab-pc", kind: "endpoint",
      role: "user_pc", zone: "Lab", ip: "192.168.1.10", interfaces: ["eth0"] }], links: [] });
    backend({ "GET /snapshots": { body: [{ id: 1, name: "S1", synthetic: true, status: "ready", uploaded_at: "x" }, { id: 2, name: "S2", synthetic: true, status: "ready", uploaded_at: "x" }] },
      "GET /snapshots/2/overview": { body: overview(null, null, 2) }, "GET /snapshots/2/topology": { body: other },
      "GET /snapshots/2/evidence": { body: { ...EVIDENCE, snapshot_id: 2, services: null, interfaces: null } } });
    renderInventory();
    expect(await screen.findByRole("button", { name: "I-FW" })).toBeInTheDocument();
    await userEvent.setup().selectOptions(screen.getByRole("combobox", { name: "Snapshot" }), "2");
    expect(await screen.findByRole("button", { name: "LAB-PC" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "I-FW" })).not.toBeInTheDocument();
  });

  it("never invents health, online or offline status", async () => {
    backend();
    renderInventory();
    await openDevice("SW2");
    expect(screen.queryByText(/\b(online|offline|healthy|health score)\b/i)).not.toBeInTheDocument();
  });
});


describe("Inventory: device details while data is loading or failed", () => {
  function deferred<T>() {
    let resolve!: (v: { body: T }) => void;
    const promise = new Promise<{ body: T }>((r) => { resolve = r; });
    return { promise, resolve };
  }

  it("reproduction: WEB-S opened while evidence loads says loading, never 'no records'", async () => {
    const evidence = deferred<typeof EVIDENCE>();
    backend({ "GET /snapshots/1/evidence": () => evidence.promise });
    renderInventory();
    const detail = await openDevice("WEB-S");
    expect(within(detail).getAllByText("Loading recorded evidence…").length).toBeGreaterThan(0);
    expect(detail).not.toHaveTextContent("No service records for this device.");
    expect(detail).not.toHaveTextContent("No recorded status");
    await act(async () => { evidence.resolve({ body: EVIDENCE }); await evidence.promise; });
    await waitFor(() => expect(within(detail).getAllByText(/^web$/)).toHaveLength(2));
  });

  it("failed evidence: an error with Retry inside the details, then the records", async () => {
    let attempts = 0;
    backend({ "GET /snapshots/1/evidence": () => (++attempts === 1 ? { status: 500, body: {} } : { body: EVIDENCE }) });
    renderInventory();
    const detail = await openDevice("WEB-S");
    const alert = await within(detail).findByText(/Could not load recorded evidence/); // shown once, with one Retry
    expect(detail).not.toHaveTextContent("No service records for this device.");
    expect(detail).not.toHaveTextContent("Recorded services unavailable: see the error above.");
    expect(within(detail).getAllByText("Recorded status unavailable").length).toBeGreaterThan(0);
    await userEvent.setup().click(within(alert).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(within(detail).getAllByText(/^web$/)).toHaveLength(2));
  });

  it("only a successful empty load says there are no records", async () => {
    backend({ "GET /snapshots/1/evidence": { body: { ...EVIDENCE, services: { file: "evidence/services.json", records: [] },
                                                     interfaces: { file: "evidence/interfaces.json", records: [] } } } });
    renderInventory();
    const detail = await openDevice("WEB-S");
    expect(detail).toHaveTextContent("Recorded services 0");
    expect(within(detail).queryByText("No recorded status")).not.toBeInTheDocument();
  });

  it("requirements and findings: loading and failure are not 'analyse first'", async () => {
    const reqs = deferred<typeof REQS>();
    let findingAttempts = 0;
    backend({ "GET /runs/9/requirements": () => reqs.promise,
              "GET /runs/9/findings": () => (++findingAttempts === 1 ? { status: 500, body: {} } : { body: FINDINGS }) });
    renderInventory();
    const detail = await openDevice("I-FW");
    expect(within(detail).getByText("Loading requirement results…")).toBeInTheDocument();
    const findingsError = await within(detail).findByText(/Could not load findings/);
    expect(detail).not.toHaveTextContent("Available after an analysis.");
    await userEvent.setup().click(within(findingsError).getByRole("button", { name: "Retry" }));
    expect(await within(detail).findByRole("link", { name: "Required access blocked by a firewall policy" })).toBeInTheDocument();
    await act(async () => { reqs.resolve({ body: REQS }); await reqs.promise; });
    await waitFor(() => expect(detail).toHaveTextContent("Declared enforcement 1"));
  });

  it("the evidence tab's 'Checked by' says loading while requirement results load", async () => {
    const reqs = deferred<typeof REQS>();
    backend({ "GET /runs/9/requirements": () => reqs.promise });
    renderInventory();
    await userEvent.setup().click(await screen.findByRole("tab", { name: "Recorded evidence (4)" }));
    const region = screen.getByRole("region", { name: "Recorded evidence" });
    expect(within(region).getAllByText("Loading requirement results…").length).toBeGreaterThan(0);
    expect(region).not.toHaveTextContent("Requirement results after analysis");
  });
});

 it("device drawer closes and restores the full device table", async () => {
   backend(); renderInventory();
   await openDevice("APP-S");
   expect(screen.getByRole("dialog", {name:"APP-S details"})).toBeInTheDocument();
   await userEvent.setup().click(screen.getByRole("button", {name:"Close device details"}));
   expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
   expect(screen.getByRole("button", {name:"APP-S"})).toHaveFocus();
 });

 it("drawer sections start collapsed and empty enforcement is omitted", async () => {
   backend(); renderInventory();
   await userEvent.setup().click(await screen.findByRole("button",{name:"APP-S"}));
   const panel=screen.getByRole("complementary",{name:"Device APP-S"});
   const sections=panel.querySelectorAll("details.inv-disclosure");
   expect(sections).toHaveLength(4);
   for(const section of sections) expect(section).not.toHaveAttribute("open");
   expect(panel).not.toHaveTextContent("Declared enforcement");
   expect(panel).not.toHaveTextContent("None in this run");
   await userEvent.setup().click(within(panel).getByText("Recorded services",{exact:false,selector:"summary"}));
   expect(within(panel).getByText("application")).toBeVisible();
 });


describe("Inventory: page state survives navigating away and back", () => {
  it("keeps the open tab", async () => {
    backend();
    renderInventory();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("tab", { name: "Connections (11)" }));
    await user.click(screen.getByRole("link", { name: "Alerts" }));
    await user.click(await screen.findByRole("link", { name: "Inventory" }));
    expect(await screen.findByRole("tab", { name: "Connections (11)" })).toHaveAttribute("aria-selected", "true");
  });

  it("keeps the selected device", async () => {
    backend();
    renderInventory();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "I-FW" }));
    await user.click(screen.getByRole("link", { name: "Alerts" }));
    await user.click(await screen.findByRole("link", { name: "Inventory" }));
    expect(await screen.findByRole("complementary", { name: "Device I-FW" })).toBeInTheDocument();
  });
});
