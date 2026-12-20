/** Network page: topology before analysis, the run behind markers and paths, path outcomes and colours,
 * clearing stale results, and the accessible device list. The canvas map is replaced by a stand-in that
 * shows exactly what it was asked to draw. */
import { act, cleanup, configure, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import type { PathResult } from "../api/types";
import { evidenceKey, sameEvidence, SnapshotNetwork } from "../pages/network/NetworkPage";
import { SnapshotProvider } from "../auth/SnapshotContext";
import type { Topology } from "../api/types";
import { fakeBackend, type Route } from "./fakeBackend";
import { baselineTopology, hop } from "./topologyFixture";
import { FORBIDDEN_ON_SCREEN, visibleText } from "./plainLanguage";
import css from "../styles/app.css?raw";

vi.mock("../pages/network/NetworkMap", () => ({
  NetworkMap: (props: { faultDevices: Set<string>; path: { tone: string; devices: string[]; segments: { kind: string }[] } | null;
                        onSelect: (id: string) => void }) => (
    <div data-testid="map" data-faults={[...props.faultDevices].sort().join(",")}
      data-path-tone={props.path?.tone ?? ""} data-path-devices={props.path?.devices.join(",") ?? ""}
      data-segments={props.path?.segments.map((s) => s.kind).join(",") ?? ""}
      data-stopped={(props.path as { stoppedAt?: string | null } | null)?.stoppedAt ?? ""} data-mark={String(!!(props as { markFaults?: boolean }).markFaults)}>
      <button onClick={() => props.onSelect("app-s")}>map: select APP-S</button>
    </div>
  ),
}));

configure({ asyncUtilTimeout: 5000 });
HTMLDialogElement.prototype.showModal = function () { this.setAttribute("open", ""); };
HTMLDialogElement.prototype.close = function () { this.removeAttribute("open"); };
/** Matches the rendered AI answer by its whole text (Emphasis splits it into bold parts and lines). */
const aiAnswer = (re: RegExp) => (_: string, el: Element | null) =>
  !!el && el.classList.contains("ai-answer") && re.test(el.textContent ?? "");

async function analysisResult() {
 await userEvent.setup().click(await screen.findByRole("button", { name: "View analysis" }));
 return screen.findByRole("region", { name: "APP-S → DB-S" });
}


const USER = { id: 1, email: "maria@example.com", role: "admin" };
const item = (id: number) => ({ id, name: `Snapshot ${id}`, synthetic: true, status: "ready", uploaded_at: "2026-10-20T08:00:00" });
const RUN = { id: 9, status: "done", finished_at: "2026-10-20T08:01:00" };
const analysed = (snapshot = 1) => baselineTopology({
  snapshot_id: snapshot, markers_run: RUN, note: null, requirement_counts: { pass: 25, fail: 1, unknown: 0 },
  markers: [{ finding_id: 50, type: "policy_deny", title: "Required access blocked by a firewall policy", device: "i-fw",
              interfaces: [{ device: "i-fw", interface: "vlan40" }] }],
});
const overview = (snapshot: number, latest: object | null) => ({ snapshot: { id: snapshot, name: "x", company_label: null, synthetic: true, status: "ready" },
  package_check: { result: "ready", summary: {}, errors: 0, warnings: 0 }, runs_total: 1, latest_run: latest, results_run: null,
  requirements: null, findings: null, note: null });
const latestRun = (id: number, status: string) => ({ id, status, started_at: "2026-10-20T08:00:00", finished_at: null, error: null, parse_gate: null });
const flow = (outcome: string, extra: object = {}) => ({
  run_id: 9, flow: { source: { id: "app-s", name: "APP-S", ip: "10.10.30.10" }, destination: { id: "db-s", name: "DB-S", ip: "10.10.40.10" },
                     protocol: "TCP", port: 1433, start: "app-s" },
  outcome, dispositions: [], hops: [], trace_text: null, traces_found: 1, decision: null, reason: null,
  note: "Modelled forward flow in this run's snapshot. Not a live test; return traffic is not checked.", ...extra });

function backend(extra: Record<string, unknown> = {}, topo = analysed(), latest: object | null = latestRun(9, "done")) {
  return fakeBackend({
    "GET /auth/me": { body: USER }, "GET /snapshots": { body: [item(1)] },
    "GET /snapshots/1/overview": { body: overview(1, latest) },
    "GET /snapshots/1/topology": { body: topo },
    ...(extra as Record<string, never>),
  });
}

function renderNetwork() {
  return render(<MemoryRouter initialEntries={["/network"]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
}

async function fillPath(source = "app-s", destination = "db-s", port = "1433") {
  const user = userEvent.setup();
  await user.selectOptions(await screen.findByLabelText("Source"), source);
  await user.selectOptions(screen.getByLabelText("Destination"), destination);
  if (port) await user.type(screen.getByLabelText("Port"), port);
  return user;
}

describe("Network: topology", () => {
  it("shows the topology before any analysis, with path testing waiting for a run", async () => {
    backend({}, baselineTopology(), null);
    renderNetwork();
    expect(await screen.findByRole("region", { name: "Network topology" })).toBeInTheDocument();
    expect(screen.getByText(/has not been analysed yet/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Test path" })).toBeDisabled();
    expect(screen.getByText("Path testing needs a completed analysis.")).toBeInTheDocument();
    expect(screen.getByTestId("map")).toHaveAttribute("data-faults", "");
    expect(screen.getByTestId("map")).toHaveAttribute("data-mark", "false"); // Network keeps its approved look
  });

  it("names the run behind the markers and labels an older run", async () => {
    backend({}, analysed(), latestRun(10, "failed"));
    renderNetwork();
    expect(await screen.findByText((_, el) => !!el?.classList.contains("run-source") && /run #9/.test(el.textContent ?? ""))).toBeInTheDocument();
    expect(screen.getByText(/older run \(#9\)/).closest("p")).toHaveTextContent("The latest run (#10) is failed");
    expect(screen.getByTestId("map")).toHaveAttribute("data-faults", "i-fw");
  });

  it("offers only hosts as sources and destinations", async () => {
    backend();
    renderNetwork();
    const source = await screen.findByLabelText("Source");
    const options = within(source).getAllByRole("option").map((o) => o.textContent);
    expect(options).toContain("APP-S (10.10.30.10)");
    expect(options.some((o) => /SW1|I-FW|RT1/.test(o ?? ""))).toBe(false);
  });

  it("selecting a device shows its zone, labelled as a zone, and its findings with the run", async () => {
    backend();
    renderNetwork();
    const user = userEvent.setup();
    await user.selectOptions(await screen.findByLabelText("Find device"), "i-fw");
    const panel = screen.getByRole("region", { name: "Selected device: I-FW" });
    expect(panel).toHaveTextContent("Firewall");
    expect(panel).toHaveTextContent("No zone in the package");
    expect(panel).toHaveTextContent("Findings at this device (run #9)");
    await user.click(screen.getByRole("button", { name: "map: select APP-S" }));
    expect(screen.getByRole("region", { name: "Selected device: APP-S" })).toHaveTextContent("Application");
  });

  it("explains a topology error and retries", async () => {
    let attempts = 0;
    backend({ "GET /snapshots/1/topology": () => (++attempts === 1 ? { status: 500, body: {} } : { body: analysed() }) });
    renderNetwork();
    const alert = await screen.findByText(/Could not load the topology/);
    await userEvent.setup().click(within(alert).getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("region", { name: "Network topology" })).toBeInTheDocument();
  });
});

describe("Network: path form", () => {
  it("needs a port for TCP and hides it for ICMP", async () => {
    backend();
    renderNetwork();
    const user = await fillPath("app-s", "db-s", "");
    expect(screen.getByRole("button", { name: "Test path" })).toBeDisabled();
    expect(screen.getByText("Enter a port from 1 to 65535.")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Protocol"), "ICMP");
    expect(screen.queryByLabelText("Port")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Test path" })).toBeEnabled();
  });
});

describe("Network: path results", () => {
  it("accepted: green, every hop passed, sent to the named run", async () => {
    const calls = backend({ "POST /runs/9/paths": { body: flow("accepted", { dispositions: ["ACCEPTED"],
      hops: [hop("app-s", "ORIGINATED"), hop("i-fw", "FORWARDED"), hop("db-s", "ACCEPTED")] }) } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    const result = await analysisResult();
    expect(result).toHaveTextContent("Traffic allowed");
    expect(screen.getByTestId("map")).toHaveAttribute("data-path-tone", "accepted");
    expect(screen.getByTestId("map")).toHaveAttribute("data-segments", "via-switch,via-switch");
    const sent = calls.find((c) => c.method === "POST")!;
    expect(sent.path).toBe("/runs/9/paths");
    expect(JSON.parse(String(sent.init.body))).toEqual({ source: "app-s", destination: "db-s", protocol: "TCP", port: 1433 });
  });

  it("selected-path strip: TCP shows protocol/port, ICMP shows the protocol alone (issue 8)", async () => {
    backend({ "POST /runs/9/paths": { body: flow("accepted", { dispositions: ["ACCEPTED"],
      hops: [hop("app-s", "ORIGINATED"), hop("db-s", "ACCEPTED")] }) } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await analysisResult();
    expect(screen.getByText("APP-S → DB-S · TCP/1433")).toBeInTheDocument();
    cleanup();
    backend({ "POST /runs/9/paths": { body: flow("accepted", { dispositions: ["ACCEPTED"], hops: [hop("app-s", "ORIGINATED"), hop("db-s", "ACCEPTED")],
      flow: { ...flow("accepted").flow, protocol: "ICMP", port: null } }) } });
    renderNetwork();
    const user2 = await fillPath();
    await user2.selectOptions(screen.getByLabelText("Protocol"), "ICMP");
    await user2.click(screen.getByRole("button", { name: "Test path" }));
    await analysisResult();
    expect(screen.getByText("APP-S → DB-S · ICMP")).toBeInTheDocument();    // no "ICMP/" with a dangling separator
  });

  it("failed: red, stops at the deciding firewall, destination not reached, policy named", async () => {
    backend({ "POST /runs/9/paths": { body: flow("failed", { dispositions: ["DENIED_OUT"],
      hops: [hop("app-s", "ORIGINATED"), hop("i-fw", "DENIED")],
      decision: { device: "i-fw", input_interface: "vlan30", output_interface: "vlan40", policy_id: "40",
                  policy_name: "allow-app-db", action: "DENY", routes: [] } }) } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    const result = await analysisResult();
    expect(result).toHaveTextContent("Traffic blocked");                        // a policy denied it
    expect(result).toHaveTextContent("policy 40 (allow-app-db) · DENY");
    expect(result).toHaveTextContent("Blocked here");                // the policy denied it at this hop
    expect(result).toHaveTextContent("Not reached");
    expect(screen.getByTestId("map")).toHaveAttribute("data-path-tone", "failed");
  });

  it("unknown: neutral, with the analysis's reason, never shown as failed", async () => {
    backend({ "POST /runs/9/paths": { body: flow("unknown", { reason: "The analysis could not test this flow: No matching source locations" }) } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    const result = await analysisResult();
    expect(result).toHaveTextContent("Outcome unknown");
    expect(result).toHaveTextContent("No matching source locations");
    expect(result).not.toHaveTextContent(/Traffic blocked|not delivered/);
    expect(screen.getByTestId("map")).toHaveAttribute("data-path-tone", "unknown");
  });

  it("shows the backend's message when the analysis engine lost the snapshot", async () => {
    backend({ "POST /runs/9/paths": { status: 503, body: { detail: "The analysis engine no longer has this run's snapshot (it may have restarted). Run the analysis again." } } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Run the analysis again.");
  });

  it("clears the result as soon as an input changes", async () => {
    backend({ "POST /runs/9/paths": { body: flow("accepted", { hops: [hop("app-s"), hop("db-s")] }) } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    expect(await analysisResult()).toBeInTheDocument();
    await user.type(screen.getByLabelText("Port"), "0");
    expect(screen.queryByRole("region", { name: "APP-S → DB-S" })).not.toBeInTheDocument();
    expect(screen.getByTestId("map")).toHaveAttribute("data-path-tone", "");
  });

  it("clears the result when the snapshot changes", async () => {
    fakeBackend({
      "GET /auth/me": { body: USER }, "GET /snapshots": { body: [item(1), item(2)] },
      "GET /snapshots/1/overview": { body: overview(1, latestRun(9, "done")) },
      "GET /snapshots/2/overview": { body: overview(2, latestRun(9, "done")) },
      "GET /snapshots/1/topology": { body: analysed(1) }, "GET /snapshots/2/topology": { body: analysed(2) },
      "POST /runs/9/paths": { body: flow("accepted", { hops: [hop("app-s"), hop("db-s")] }) },
    });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    expect(await analysisResult()).toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: "Snapshot" }), "2");
    expect(await screen.findByLabelText("Source")).toHaveValue("");
    expect(screen.queryByRole("region", { name: "APP-S → DB-S" })).not.toBeInTheDocument();
  });
});


describe("Network: explaining what is not drawn", () => {
  it("says when the trace's next hop has no supporting cable or switch route", async () => {
    backend({ "POST /runs/9/paths": { body: flow("accepted", { hops: [hop("it-pc"), hop("app-s")] }) } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    expect(await screen.findByText(/No cable or switch route in the package connects IT-PC and APP-S/)).toBeInTheDocument();
    expect(screen.queryByText(/more than one switch route/)).not.toBeInTheDocument();
  });

  it("says when several switch routes exist and none is drawn", async () => {
    const t = analysed();
    t.devices.push({ id: "sw9", name: "SW9", batfish_name: "sw9", kind: "network_device", role: "switch", zone: null, ip: null, interfaces: [] });
    t.links.push({ a: { device: "app-s", interface: "e1" }, b: { device: "sw9", interface: "e1" } },
                 { a: { device: "sw9", interface: "e2" }, b: { device: "i-fw", interface: "port9" } });
    backend({ "POST /runs/9/paths": { body: flow("failed", { hops: [hop("app-s"), hop("i-fw", "DENIED")] }) } }, t);
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    expect(await screen.findByText(/allows more than one switch route between APP-S and I-FW/)).toBeInTheDocument();
    expect(screen.getByTestId("map")).toHaveAttribute("data-segments", "multiple-routes");
  });
});

describe("Network: AI explanation and remediation (dedicated endpoint)", () => {
  const FAILED = flow("failed", { dispositions: ["DENIED_OUT"], hops: [hop("app-s"), hop("i-fw", "DENIED")],
    decision: { device: "i-fw", input_interface: "vlan30", output_interface: "vlan40", policy_id: "40",
                policy_name: "allow-app-db", action: "DENY", routes: [] } });
  const answer = (kind: string, text: string, evidence: object = FAILED, problems: string[] = []) => ({
    id: 1, kind, run_id: 9, text, passed: problems.length === 0, problems, attempts: 1, model: "test-model",
    created_at: "2026-10-20T08:02:00", retry_error: null, intended_access: [], evidence, note: "" });
  const EXPLANATION = "1. Result: Traffic from APP-S to DB-S on TCP/1433 was denied. 2. Deciding evidence: policy 40 on i-fw. 3. Limits: rule not provided.";
  const REMEDIATION = "1. Review: Confirm REQ-05. 2. Candidate change: If REQ-05 requires it, change policy 40's action. 3. Verification: Re-run the analysis.";

  it("an answer that still fails its checks is shown apart from TwinSight's computed diagnosis", async () => {
    const diag = [{ id: 70, type: "missing_route", title: "Route missing", device: "EDGE-7", summary: "EDGE-7 has no route to 172.31.4.0/24.",
                    details: ["next hop CORE-3 lan2 (172.31.0.2)"] }];
    backend({ "POST /runs/9/paths": { body: FAILED },
              "POST /runs/9/paths/explain": { body: { ...answer("explanation", EXPLANATION, FAILED, ["It does not mention the cause this run diagnosed for this flow (missing route)."]),
                                                      attempts: 2, computed_diagnosis: diag } } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await user.click(await screen.findByRole("button", { name: "Generate explanation" }));
    const note = (await screen.findByText(/TwinSight's computed diagnosis/)).closest(".computed-diagnosis")!;
    expect(note).toHaveTextContent("TwinSight's computed diagnosis (from the analysis, not written by TwinSight AI)");
    expect(note).toHaveTextContent("EDGE-7 has no route to 172.31.4.0/24.");
    expect(note).toHaveTextContent("TwinSight AI's answer (did not pass every check)");
  });

  it("a passing answer shows no computed-diagnosis block", async () => {
    backend({ "POST /runs/9/paths": { body: FAILED },
              "POST /runs/9/paths/explain": { body: { ...answer("explanation", EXPLANATION), computed_diagnosis: [{ id: 1, type: "policy_deny", title: "t", device: "I-FW", summary: "s", details: [] }] } } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await user.click(await screen.findByRole("button", { name: "Generate explanation" }));
    await screen.findByText(aiAnswer(/was denied\.\s*2\. Deciding evidence/));
    expect(screen.queryByText(/TwinSight's computed diagnosis/)).not.toBeInTheDocument();
  });

  function explainBackend(extra: Record<string, unknown> = {}) {
    return backend({
      "POST /runs/9/paths": { body: FAILED },
      "POST /runs/9/paths/explain": (init: RequestInit) => {
        const kind = JSON.parse(String(init.body)).kind;
        return { body: answer(kind, kind === "explanation" ? EXPLANATION : REMEDIATION) };
      },
      ...extra,
    });
  }

  it("asks the dedicated endpoint with the path inputs only, never the chat, and only on request", async () => {
    const calls = explainBackend();
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await screen.findByRole("button", { name: "Generate explanation" });
    expect(calls.some((c) => c.path.includes("/explain"))).toBe(false);
    await user.click(screen.getByRole("button", { name: "Generate explanation" }));
    expect(await screen.findByText(aiAnswer(/was denied\.\s*2\. Deciding evidence/))).toBeInTheDocument();
    const sent = calls.find((c) => c.path === "/runs/9/paths/explain")!;
    expect(JSON.parse(String(sent.init.body))).toEqual({ source: "app-s", destination: "db-s", protocol: "TCP", port: 1433, kind: "explanation" });
    expect(calls.some((c) => c.path.includes("/chat"))).toBe(false);
    expect(screen.getByText(/Automated checks passed/)).toBeInTheDocument();
  });

  it("keeps both answers when the analysis popup opens and closes", async () => {
    explainBackend();
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await user.click(await screen.findByRole("button", { name: "Generate explanation" }));
    await user.click(screen.getByRole("button", { name: "Generate remediation" }));
    expect(await screen.findByText(aiAnswer(/If REQ-05 requires it/))).toBeInTheDocument();
    await analysisResult();                                                   // open the popup
    await user.click(screen.getByRole("button", { name: "Close analysis" })); // and close it
    expect(screen.getByText(aiAnswer(/was denied\.\s*2\. Deciding evidence/))).toBeInTheDocument();
    expect(screen.getByText(aiAnswer(/If REQ-05 requires it/))).toBeInTheDocument();
  });

  it("clears both answers when a path input changes", async () => {
    explainBackend();
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await user.click(await screen.findByRole("button", { name: "Generate explanation" }));
    expect(await screen.findByText(aiAnswer(/was denied\.\s*2\. Deciding evidence/))).toBeInTheDocument();
    await user.type(screen.getByLabelText("Port"), "0");
    expect(screen.queryByText(aiAnswer(/was denied\.\s*2\. Deciding evidence/))).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Test path" })); // a new result for the new inputs
    expect(await screen.findByRole("button", { name: "Generate explanation" })).toBeInTheDocument();
    expect(screen.queryByText(aiAnswer(/was denied\.\s*2\. Deciding evidence/))).not.toBeInTheDocument(); // the old answer is gone
  });

  it("clears both answers when the snapshot changes", async () => {
    fakeBackend({
      "GET /auth/me": { body: USER }, "GET /snapshots": { body: [item(1), item(2)] },
      "GET /snapshots/1/overview": { body: overview(1, latestRun(9, "done")) },
      "GET /snapshots/2/overview": { body: overview(2, latestRun(9, "done")) },
      "GET /snapshots/1/topology": { body: analysed(1) }, "GET /snapshots/2/topology": { body: analysed(2) },
      "POST /runs/9/paths": { body: FAILED },
      "POST /runs/9/paths/explain": { body: answer("explanation", EXPLANATION) },
    });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await user.click(await screen.findByRole("button", { name: "Generate explanation" }));
    expect(await screen.findByText(aiAnswer(/was denied\.\s*2\. Deciding evidence/))).toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: "Snapshot" }), "2");
    expect(await screen.findByLabelText("Source")).toHaveValue("");
    expect(screen.queryByText(aiAnswer(/was denied\.\s*2\. Deciding evidence/))).not.toBeInTheDocument();
  });

  it("updates the display when the re-tested evidence differs, and drops the other answer", async () => {
    const ACCEPTED = flow("accepted", { dispositions: ["ACCEPTED"], hops: [hop("app-s"), hop("i-fw"), hop("db-s", "ACCEPTED")] });
    let explainCalls = 0;
    explainBackend({ "POST /runs/9/paths/explain": (init: RequestInit) => {
      const kind = JSON.parse(String(init.body)).kind;
      explainCalls += 1;
      return { body: explainCalls === 1 ? answer(kind, EXPLANATION)
        : answer(kind, "1. Review: Confirm REQ-05. 2. Candidate change: If REQ-05 requires it, keep as is. 3. Verification: Re-run.", ACCEPTED) };
    } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    expect(screen.getByTestId("map")).toHaveAttribute("data-path-tone", "failed");
    await user.click(await screen.findByRole("button", { name: "Generate explanation" }));
    expect(await screen.findByText(aiAnswer(/was denied\.\s*2\. Deciding evidence/))).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Generate remediation" }));     // the config changed meanwhile
    expect(await screen.findByText(/the result has changed since it was displayed/)).toBeInTheDocument();
    expect(screen.getByTestId("map")).toHaveAttribute("data-path-tone", "accepted");     // display follows the evidence
    expect(screen.queryByText(aiAnswer(/was denied\.\s*2\. Deciding evidence/))).not.toBeInTheDocument(); // old explanation dropped
    expect(screen.getByText(/keep as is/)).toBeInTheDocument();
  });

  it("shows the checker's remaining warnings with the answer", async () => {
    explainBackend({ "POST /runs/9/paths/explain": { body: answer("explanation", "1. Result: denied. 2. Deciding evidence: x. 3. Limits: y.", FAILED,
      ["The Deciding evidence point does not name policy 40."]) } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await user.click(await screen.findByRole("button", { name: "Generate explanation" }));
    expect(await screen.findByText("1 checker warning", { exact: false })).toBeInTheDocument();
    expect(screen.getByText("The Deciding evidence point does not name policy 40.")).toBeInTheDocument();
  });

  it("shows the backend's message when the AI is unavailable", async () => {
    explainBackend({ "POST /runs/9/paths/explain": { status: 503, body: { detail: "The AI service is busy (rate limit). Please try again in a minute." } } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await user.click(await screen.findByRole("button", { name: "Generate remediation" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("busy");
  });
});


describe("Network: evidence comparison is complete", () => {
  const base = () => flow("unknown", { reason: "The analysis could not test this flow: No matching source locations",
    hops: [{ node: "app-s", steps: [{ action: "ORIGINATED", input_interface: null, output_interface: "GigabitEthernet0/0", filter: null }] }] }) as unknown as PathResult;

  it("treats a changed unknown-result reason as different evidence", () => {
    expect(sameEvidence(base(), { ...base(), reason: "The analysis could not test this flow: something else" })).toBe(false);
  });

  it("treats a changed interface inside a hop as different evidence, even with the same node", () => {
    const changed = base();
    changed.hops[0].steps[0].output_interface = "GigabitEthernet0/1";
    expect(sameEvidence(base(), changed)).toBe(false);
  });

  it("also notices a different run or flow", () => {
    expect(sameEvidence(base(), { ...base(), run_id: 10 })).toBe(false);
    expect(sameEvidence(base(), { ...base(), flow: { ...base().flow, port: 1434 } })).toBe(false);
  });

  it("ignores key order and the fixed note", () => {
    const reverse = (value: unknown): unknown => Array.isArray(value) ? value.map(reverse)
      : value && typeof value === "object" ? Object.fromEntries(Object.entries(value).reverse().map(([k, v]) => [k, reverse(v)])) : value;
    const reordered = reverse(base()) as PathResult;
    expect(JSON.stringify(reordered)).not.toBe(JSON.stringify(base())); // really in a different order
    expect(evidenceKey(reordered)).toBe(evidenceKey(base()));
    expect(sameEvidence(base(), { ...base(), note: "different wording" })).toBe(true);
  });
});

describe("Network: AI answers follow the evidence", () => {
  const STEP = (output: string) => ({ action: "FORWARDED", input_interface: "vlan30", output_interface: output, filter: null });
  const FAILED = (output = "vlan40") => flow("failed", { dispositions: ["DENIED_OUT"],
    hops: [hop("app-s"), { node: "i-fw", steps: [STEP(output), { action: "DENIED", input_interface: null, output_interface: null, filter: "policy~40" }] }],
    // the decision stays identical: ONLY the hop step's output interface differs between the two results
    decision: { device: "i-fw", input_interface: "vlan30", output_interface: "vlan40", policy_id: "40", policy_name: "allow-app-db", action: "DENY", routes: [] } });
  const UNKNOWN = (reason: string) => flow("unknown", { reason });
  const reply = (kind: string, text: string, evidence: object) => ({
    id: 1, kind, run_id: 9, text, passed: true, problems: [], attempts: 1, model: "test-model",
    created_at: "2026-10-20T08:02:00", retry_error: null, intended_access: [], evidence, note: "" });

  async function testPath() {
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await screen.findByRole("button", { name: "Generate explanation" });
    return user;
  }

  it("updates the display when only the unknown reason changed, and drops the other answer", async () => {
    let n = 0;
    backend({ "POST /runs/9/paths": { body: UNKNOWN("Reason A") },
              "POST /runs/9/paths/explain": (init: RequestInit) => {
                const kind = JSON.parse(String(init.body)).kind;
                n += 1;
                return { body: n === 1 ? reply(kind, "EXPLANATION ABOUT REASON A", UNKNOWN("Reason A"))
                                       : reply(kind, "REMEDIATION ABOUT REASON B", UNKNOWN("Reason B")) };
              } });
    renderNetwork();
    const user = await testPath();
    await user.click(screen.getByRole("button", { name: "Generate explanation" }));
    expect(await screen.findByText("EXPLANATION ABOUT REASON A")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Generate remediation" }));
    expect(await screen.findByText(/the result has changed since it was displayed/)).toBeInTheDocument();
    expect(screen.queryByText("EXPLANATION ABOUT REASON A")).not.toBeInTheDocument();
    expect(screen.getByText("REMEDIATION ABOUT REASON B")).toBeInTheDocument();
  });

  it("updates the display when only a hop's interface changed, and drops the other answer", async () => {
    let n = 0;
    backend({ "POST /runs/9/paths": { body: FAILED("vlan40") },
              "POST /runs/9/paths/explain": (init: RequestInit) => {
                const kind = JSON.parse(String(init.body)).kind;
                n += 1;
                return { body: n === 1 ? reply(kind, "EXPLANATION VIA VLAN40", FAILED("vlan40"))
                                       : reply(kind, "REMEDIATION VIA VLAN41", FAILED("vlan41")) };
              } });
    renderNetwork();
    const user = await testPath();
    await user.click(screen.getByRole("button", { name: "Generate explanation" }));
    expect(await screen.findByText("EXPLANATION VIA VLAN40")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Generate remediation" }));
    expect(await screen.findByText(/the result has changed since it was displayed/)).toBeInTheDocument();
    expect(screen.queryByText("EXPLANATION VIA VLAN40")).not.toBeInTheDocument();
    const analysis = await analysisResult();
    expect(analysis).toHaveTextContent("vlan41");                 // the analysis shows the new interface
    expect(analysis).not.toHaveTextContent("out vlan40");
  });

  it("a late answer about older evidence never restores it, after another answer updated the evidence", async () => {
    let releaseExplanation!: (route: Route) => void;
    const lateExplanation = new Promise<Route>((resolve) => { releaseExplanation = resolve; });
    backend({ "POST /runs/9/paths": { body: FAILED("vlan40") },
              "POST /runs/9/paths/explain": (init: RequestInit) =>
                JSON.parse(String(init.body)).kind === "explanation" ? lateExplanation
                  : { body: reply("remediation", "REMEDIATION FOR THE ALLOWED RESULT", flow("accepted", { dispositions: ["ACCEPTED"], hops: [hop("app-s"), hop("db-s", "ACCEPTED")] })) } });
    renderNetwork();
    const user = await testPath();
    await user.click(screen.getByRole("button", { name: "Generate explanation" }));     // slow, about the FAILED result
    await user.click(screen.getByRole("button", { name: "Generate remediation" }));     // fast, evidence is now ACCEPTED
    expect(await screen.findByText("REMEDIATION FOR THE ALLOWED RESULT")).toBeInTheDocument();
    expect(screen.getByTestId("map")).toHaveAttribute("data-path-tone", "accepted");
    await act(async () => {                                                               // the old answer arrives late
      releaseExplanation({ body: reply("explanation", "OUTDATED EXPLANATION OF THE DENY", FAILED("vlan40")) });
      await lateExplanation;
    });
    expect(screen.queryByText("OUTDATED EXPLANATION OF THE DENY")).not.toBeInTheDocument();
    expect(screen.getByTestId("map")).toHaveAttribute("data-path-tone", "accepted");     // not switched back
    expect(screen.getByText("REMEDIATION FOR THE ALLOWED RESULT")).toBeInTheDocument();
    expect(screen.getByText(/changed while this answer was being generated/)).toBeInTheDocument();
  });

  it("a pending answer from before a re-test never appears, even when the re-test gives identical evidence", async () => {
    let releaseOld!: (route: Route) => void;
    const oldAnswer = new Promise<Route>((resolve) => { releaseOld = resolve; });
    let explainCalls = 0;
    backend({ "POST /runs/9/paths": { body: FAILED("vlan40") },            // both tests return the SAME evidence
              "POST /runs/9/paths/explain": () => (++explainCalls === 1 ? oldAnswer
                : { body: reply("explanation", "FRESH EXPLANATION", FAILED("vlan40")) }) });
    renderNetwork();
    const user = await testPath();
    await user.click(screen.getByRole("button", { name: "Generate explanation" }));   // pending...
    await user.click(screen.getByRole("button", { name: "Test path" }));              // ...test again: identical result
    await screen.findByRole("button", { name: "Generate explanation" });
    await act(async () => {
      releaseOld({ body: reply("explanation", "STALE EXPLANATION FROM THE EARLIER TEST", FAILED("vlan40")) });
      await oldAnswer;
    });
    expect(screen.queryByText("STALE EXPLANATION FROM THE EARLIER TEST")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Generate explanation" }));   // a new request still works
    expect(await screen.findByText("FRESH EXPLANATION")).toBeInTheDocument();
  });
});


describe("Network: hops on the left; the cause and verdict once, on the right", () => {
  const cardOf = async () => { await analysisResult(); return screen.getByRole("region", { name: "Root cause" }); };

  it("accepted traffic that a requirement forbids: violation, exact-flow cause, separate context and records", async () => {
    backend({ "POST /runs/9/paths": { body: flow("accepted", { dispositions: ["ACCEPTED"],
      hops: [hop("app-s", "ORIGINATED"), hop("i-fw", "FORWARDED"), hop("db-s", "ACCEPTED")],
      requirements: [{ code: "REQ-07", expected: "deny", status: "fail", description: "HR to APP SSH denied", met: false }],
      related_findings: [{ id: 51, type: "excess_access", title: "Forbidden traffic gets through", summary: "REQ-07 is permitted by policy 5.",
                           relation: "same flow", requirement_codes: ["REQ-07"], details: ["deciding policy 5 (broad-internal-allow-all)"], device: "I-FW" },
                         { id: 60, type: "missing_route", title: "Route missing on P-FW", summary: "No route to the APP subnet.",
                           relation: "at a device on this path (context only)", requirement_codes: ["REQ-04"], details: [], device: "P-FW" }],
      records: [{ kind: "service", asset_id: "db-s", service: "database", state: "running", observed_at: "2026-10-14T09:00:00+03:00", source: "fixture" }] }) } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    const card = await cardOf();
    expect(within(card).getByRole("heading", { name: "Permitted by a firewall policy on I-FW" })).toBeInTheDocument();
    expect(within(card).getByRole("region", { name: "Diagnosed cause" })).toHaveTextContent("deciding policy 5 (broad-internal-allow-all)");
    expect(within(card).getByRole("region", { name: "Requirement verdict" })).toHaveTextContent("REQ-07expects deny✕Fail");     // a labelled failure status, not a bare symbol
    // related findings: a folded section with its count, apart from the established cause; each item stacks its
    // clickable title above a short explanation
    const related = within(card).getByText("Related findings (1)").closest("details")!;
    expect(related).not.toHaveAttribute("open");
    expect(related).toHaveTextContent("Route missing on P-FW");
    const item = within(related).getByRole("link", { name: "Route missing on P-FW" }).closest("li")!;
    expect(item.firstElementChild).toBe(within(related).getByRole("link", { name: "Route missing on P-FW" }));
    expect(item.lastElementChild).toHaveTextContent("at a device on this path (context only)");
    expect(within(card).getByRole("region", { name: "Diagnosed cause" })).not.toHaveTextContent("No route to the APP subnet");
    const observations = within(card).getByText("Recorded observations (1)").closest("details")!;
    expect(observations).not.toHaveAttribute("open");
    expect(observations).toHaveTextContent("recorded");
    expect(observations).not.toHaveTextContent("fixture");
    const detailed = within(card).getByText("Detailed analysis results").closest("details")!;
    expect(detailed).not.toHaveAttribute("open");
    expect(detailed).toHaveTextContent("Outcome: delivered");
    expect(detailed).not.toHaveTextContent("ACCEPTED");                           // no raw outcome code on screen
    // the modelled-path note appears once, in the header; the header names the analysed run
    const dialog = card.closest("dialog")!;
    const header = dialog.querySelector(".analysis-dialog-header") as HTMLElement;
    expect(header).toHaveTextContent("Run #9 · APP-S → DB-S · Modelled forward path for this run; not a live test. Return traffic is not checked.");
    expect(dialog.textContent!.split("Modelled forward").length - 1).toBe(1);   // said once: the hop panel's own note is not repeated here
    expect(within(header).getByRole("button", { name: "Close analysis" })).toBeInTheDocument();
    const left = screen.getByRole("region", { name: "APP-S → DB-S" });              // hops only: nothing repeated
    expect(left).not.toHaveTextContent("Requirement verdict");
    expect(left).not.toHaveTextContent("REQ-07");
  });

  it("the heading comes from the run's own finding and device name (renamed device)", async () => {
    backend({ "POST /runs/9/paths": { body: flow("failed", { dispositions: ["DENIED_OUT"],
      related_findings: [{ id: 70, type: "missing_route", title: "Required access fails: no route", summary: "EDGE-7 has no route to 172.31.4.0/24.",
                           relation: "same flow", requirement_codes: ["REQ-12"], device: "EDGE-7",
                           details: ["no route to 172.31.4.0/24 on edge-7; it used wan0; CORE-3 owns it via lan2, next hop CORE-3 lan2 (172.31.0.2)"] }] }) } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    const card = await cardOf();
    expect(within(card).getByRole("heading", { name: "Missing route on EDGE-7" })).toBeInTheDocument();
    expect(card).toHaveTextContent("next hop CORE-3 lan2 (172.31.0.2)");            // named from the uploaded configuration
  });

  it("says plainly when no requirement tests the flow and nothing was diagnosed", async () => {
    backend({ "POST /runs/9/paths": { body: flow("accepted", { dispositions: ["ACCEPTED"], requirements: [], related_findings: [], records: [] }) } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    const card = await cardOf();
    expect(card).toHaveTextContent("No requirement in this run tests exactly this flow.");
    expect(card).toHaveTextContent("No finding in this run diagnoses this exact flow.");
    expect(within(card).queryByText(/Related findings/)).not.toBeInTheDocument();
    expect(within(card).queryByText(/Recorded observations/)).not.toBeInTheDocument();   // empty sections are omitted
  });

  it("the modal keeps the selected run's own diagnosis even when a later analysis exists; header and body are laid out to scroll apart", async () => {
    // the overview's results run is #9 (the base); a later run #12 exists (e.g. a candidate run). Path analysis is asked
    // for run #9 and shows run #9's diagnosis: nothing from the later run is substituted.
    const shutdown = { id: 81, type: "port_shutdown", title: "Port shut down", summary: "ACCESS-SW-B GigabitEthernet0/2 is shut down in the uploaded configuration.",
      relation: "same flow", requirement_codes: ["REQ-05"], device: "ACCESS-SW-B", details: [] };
    backend({ "POST /runs/9/paths": { body: flow("failed", { dispositions: ["NEIGHBOR_UNREACHABLE"], run_id: 9, related_findings: [shutdown] }) },
              "POST /runs/12/paths": { body: flow("accepted", { dispositions: ["ACCEPTED"], run_id: 12, related_findings: [] }) } },
            analysed(), latestRun(12, "done"));
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    const card = await cardOf();
    expect(within(card).getByRole("heading", { name: "Interface shut down on ACCESS-SW-B" })).toBeInTheDocument();
    const dialog = card.closest("dialog")!;
    const header = dialog.querySelector(".analysis-dialog-header") as HTMLElement;
    expect(header).toHaveTextContent("Run #9 ·");
    expect(dialog.textContent).not.toContain("Run #12");
    // layout: only the body scrolls, the header is a fixed flex row; panels are content-sized
    expect(css).toMatch(/\.analysis-dialog\[open\] \{display:flex;flex-direction:column;\}/);
    expect(css).toMatch(/\.analysis-dialog-body \{overflow:auto;min-height:0;/);
    expect(css).toMatch(/\.analysis-cards \{[^}]*align-items:start;/);
    expect(css).toMatch(/\.related-list li \{display:grid;[^}]*overflow-wrap:anywhere;/);
    // the close button sits in the fixed header; closing keeps the page's result (Escape and focus return are the
    // native <dialog> behaviours, which jsdom does not implement: checked in the rendered browser instead)
    await user.click(within(header).getByRole("button", { name: "Close analysis" }));
    expect(screen.queryByRole("region", { name: "Root cause" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "View analysis" })).toBeInTheDocument();
  });
});


describe("Network: page state survives navigating away and back", () => {
  it("keeps the tested path, its result and the inputs after visiting another page", async () => {
    backend({ "POST /runs/9/paths": { body: flow("accepted", { dispositions: ["ACCEPTED"], hops: [hop("app-s"), hop("i-fw"), hop("db-s", "ACCEPTED")] }) },
              "GET /runs/9/findings": { body: [] }, "GET /runs/9/requirements": { body: [] } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await screen.findByRole("button", { name: "View analysis" });
    await user.click(screen.getByRole("link", { name: "Alerts" }));
    await screen.findByRole("heading", { name: "Alerts" });
    if (screen.getByRole("button", { name: "Network" }).getAttribute("aria-expanded") === "false") await user.click(screen.getByRole("button", { name: "Network" }));
    await user.click(screen.getByRole("link", { name: "Network map" }));
    expect(await screen.findByLabelText("Source")).toHaveValue("app-s");
    expect(screen.getByLabelText("Port")).toHaveValue("1433");
    expect(screen.getByRole("button", { name: "View analysis" })).toBeInTheDocument();   // the result is still there
    expect(screen.getByTestId("map")).toHaveAttribute("data-path-tone", "accepted");
  });
});


describe("Network: page memory isolation (0.1)", () => {
  function twoSnapshots(extra: Record<string, unknown> = {}) {
    return fakeBackend({
      "GET /auth/me": { body: USER }, "GET /snapshots": { body: [item(1), item(2)] },
      "GET /snapshots/1/overview": { body: overview(1, latestRun(9, "done")) },
      "GET /snapshots/2/overview": { body: overview(2, latestRun(9, "done")) },
      "GET /snapshots/1/topology": { body: analysed(1) }, "GET /snapshots/2/topology": { body: analysed(2) },
      ...(extra as Record<string, never>),
    });
  }

  it("returning to a previously viewed snapshot restores its path and result; the other snapshot stays clean", async () => {
    twoSnapshots({ "POST /runs/9/paths": { body: flow("accepted", { hops: [hop("app-s"), hop("db-s")] }) } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await screen.findByRole("button", { name: "View analysis" });
    await user.selectOptions(screen.getByRole("combobox", { name: "Snapshot" }), "2");
    expect(await screen.findByLabelText("Source")).toHaveValue("");
    expect(screen.queryByRole("button", { name: "View analysis" })).not.toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: "Snapshot" }), "1");
    await waitFor(() => expect(screen.getByLabelText("Source")).toHaveValue("app-s"));
    expect(screen.getByRole("button", { name: "View analysis" })).toBeInTheDocument();
  });

  it("an old path request finishing after a snapshot switch never appears in the new snapshot", async () => {
    let release!: (r: Route) => void;
    twoSnapshots({ "POST /runs/9/paths": () => new Promise<Route>((r) => { release = r; }) });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await user.selectOptions(screen.getByRole("combobox", { name: "Snapshot" }), "2");
    expect(await screen.findByLabelText("Source")).toHaveValue("");
    await act(async () => { release({ body: flow("accepted", { hops: [hop("app-s"), hop("db-s")] }) }); });
    expect(screen.queryByRole("button", { name: "View analysis" })).not.toBeInTheDocument();
    expect(screen.getByTestId("map")).toHaveAttribute("data-path-tone", "");
  });

});


describe("Network: the run changes on a MOUNTED page while a path test is pending", () => {
  it("clears the pending state, keeps the new run usable, and the late answer cannot overwrite it", async () => {
    let releaseOld!: (r: Route) => void;
    const calls = fakeBackend({
      "GET /auth/me": { body: USER }, "GET /snapshots": { body: [item(1)] },
      "GET /snapshots/1/overview": { body: overview(1, latestRun(9, "done")) },
      "POST /runs/9/paths": () => new Promise<Route>((r) => { releaseOld = r; }),
      "POST /runs/12/paths": { body: { ...flow("failed", { hops: [hop("app-s"), hop("i-fw")] }), run_id: 12 } },
    });
    const run9 = analysed(1);
    const run12: Topology = { ...run9, markers_run: { ...run9.markers_run!, id: 12 } };
    const page = (topology: Topology) => (
      <MemoryRouter><AuthProvider><SnapshotProvider><SnapshotNetwork topology={topology} /></SnapshotProvider></AuthProvider></MemoryRouter>);
    const view = render(page(run9));
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    expect(screen.getByRole("button", { name: "Testing…" })).toBeDisabled();       // run 9's test is pending

    view.rerender(page(run12));                                                     // same component, new run
    expect(screen.queryByRole("button", { name: "Testing…" })).not.toBeInTheDocument(); // not stuck "Testing…"
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.getByLabelText("Source")).toHaveValue("");                        // run 12 starts clean
    expect(screen.getByTestId("map")).toHaveAttribute("data-path-tone", "");

    await act(async () => { releaseOld({ body: flow("accepted", { hops: [hop("app-s"), hop("db-s")] }) }); });
    expect(screen.queryByRole("button", { name: "View analysis" })).not.toBeInTheDocument(); // the late answer is dropped
    expect(screen.getByTestId("map")).toHaveAttribute("data-path-tone", "");

    await fillPath();                                                               // the new run is usable
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await screen.findByRole("button", { name: "View analysis" });
    expect(screen.getByTestId("map")).toHaveAttribute("data-path-tone", "failed");  // run 12's answer
    expect(calls.filter((c) => c.method === "POST").map((c) => c.path)).toEqual(["/runs/9/paths", "/runs/12/paths"]);
  });

  it("the page tests the run its topology was loaded for, the overview's results run", async () => {
    const calls = fakeBackend({
      "GET /auth/me": { body: USER }, "GET /snapshots": { body: [item(1)] },
      "GET /snapshots/1/overview": { body: { ...overview(1, latestRun(12, "done")), results_run: latestRun(12, "done") } },
      "GET /snapshots/1/topology?run_id=12": { body: { ...analysed(1), markers_run: { ...analysed(1).markers_run!, id: 12 } } },
      "POST /runs/12/paths": { body: { ...flow("accepted", { hops: [hop("app-s"), hop("db-s")] }), run_id: 12 } },
    });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await screen.findByRole("button", { name: "View analysis" });
    expect(calls.some((c) => c.path === "/snapshots/1/topology?run_id=12")).toBe(true);
    expect(calls.filter((c) => c.method === "POST").map((c) => c.path)).toEqual(["/runs/12/paths"]);
  });
});


describe("Network: one diagnosis everywhere; the last hop is not blamed by default (0.2)", () => {
  // A renamed switch: nothing here depends on the demo device names.
  const renamed = () => {
    const t = analysed(1);
    return { ...t, devices: t.devices.map((d) => (d.id === "sw2" ? { ...d, name: "ACCESS-SW-B" } : d)) };
  };
  const SHUTDOWN = { id: 81, type: "port_shutdown", title: "Port shut down", summary: "ACCESS-SW-B GigabitEthernet0/2 is shut down in the uploaded configuration.",
    relation: "same flow", requirement_codes: ["REQ-05"], details: ["ACCESS-SW-B GigabitEthernet0/2 shut down in the configuration"], device: "ACCESS-SW-B" };
  const failedNoDecision = () => flow("failed", { dispositions: ["NEIGHBOR_UNREACHABLE"], decision: null,
    hops: [hop("app-s", "ORIGINATED"), hop("i-fw", "FORWARDED")],
    requirements: [{ code: "REQ-05", expected: "allow", status: "fail", description: "APP to DB", met: false }],
    related_findings: [SHUTDOWN] });

  it("labels the last hop neutrally and shows the diagnosed faulty device; the map marks that device", async () => {
    backend({ "GET /snapshots/1/topology": { body: renamed() }, "POST /runs/9/paths": { body: failedNoDecision() } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    const left = await analysisResult();
    const hops = within(left).getAllByRole("listitem");
    const ifw = hops.find((li) => li.textContent?.startsWith("I-FW"))!;
    expect(ifw).toHaveTextContent("Last reported hop");                       // not "Stopped here"
    expect(ifw).not.toHaveTextContent("Diagnosed fault");
    expect(hops.some((li) => li.textContent?.includes("ACCESS-SW-B"))).toBe(false);   // not presented as a hop
    expect(within(left).getByLabelText("Diagnosed fault")).toHaveTextContent("Diagnosed fault ACCESS-SW-B");
    expect(screen.getByTestId("map")).toHaveAttribute("data-stopped", "sw2");  // the blamed device, not the last hop
  });

  it("the Overall cause drawer shows the same diagnosis and verdict as the full analysis", async () => {
    backend({ "GET /snapshots/1/topology": { body: renamed() }, "POST /runs/9/paths": { body: failedNoDecision() } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await screen.findByRole("button", { name: "View analysis" });
    const drawer = screen.getByLabelText("Overall cause");
    expect(within(drawer).getByRole("heading", { name: "Interface shut down on ACCESS-SW-B" })).toBeInTheDocument();
    expect(drawer).toHaveTextContent(SHUTDOWN.summary);
    expect(drawer).toHaveTextContent("REQ-05expects allow✕Fail");
    expect(drawer).not.toHaveTextContent("neighbour");                        // no generic message
    expect(within(drawer).getByText("Fail").closest(".mark")).toHaveClass("mark-fail");
    await user.click(screen.getByRole("button", { name: "View analysis" }));
    const card = screen.getByRole("region", { name: "Root cause" });
    expect(within(card).getByRole("heading", { name: "Interface shut down on ACCESS-SW-B" })).toBeInTheDocument();
    expect(card).toHaveTextContent(SHUTDOWN.summary);
  });

  it("with no diagnosis and no policy decision, nothing is blamed", async () => {
    backend({ "POST /runs/9/paths": { body: flow("failed", { dispositions: ["NO_ROUTE"], decision: null,
      hops: [hop("app-s", "ORIGINATED"), hop("i-fw", "FORWARDED")], related_findings: [] }) } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    const left = await analysisResult();
    expect(left).not.toHaveTextContent("Diagnosed fault");
    expect(left).not.toHaveTextContent("Blocked here");
    expect(left).toHaveTextContent("Last reported hop");
    expect(screen.getByTestId("map")).toHaveAttribute("data-stopped", "");
  });
});


describe("Map: on a failed path only the blamed device is drawn as failed (0.2)", () => {
  it("passes the blamed device as the stopping point, and the map colours only it", async () => {
    const { NetworkMap } = await vi.importActual<typeof import("../pages/network/NetworkMap")>("../pages/network/NetworkMap");
    expect(typeof NetworkMap).toBe("function");     // the real map is exercised in mapStyles.test.ts; here: the rule's source
    const src = (await import("../pages/network/NetworkMap.tsx?raw")).default as string;
    expect(src).toMatch(/if \(path\.tone !== "failed"\) path\.devices\.forEach/);
    expect(src).toMatch(/addClass\(path\.tone === "failed" \? "stopped path-failed" : "stopped"\)/);
  });
});


describe("Network: 0.3 service observation, bold names and the diagnosed fault line", () => {
  const renamedPortal = () => { const t = analysed(1); return { ...t, devices: t.devices.map((d) => (d.id === "db-s" ? { ...d, name: "PORTAL-7" } : d)) }; };
  const accepted = (records: object[]) => flow("accepted", { dispositions: ["ACCEPTED"], hops: [hop("app-s"), hop("db-s", "ACCEPTED")],
    requirements: [{ code: "REQ-12", expected: "allow", status: "pass", description: "x", met: true }], related_findings: [], records });
  const FAILED = flow("failed", { dispositions: ["DENIED_OUT"], hops: [hop("app-s"), hop("i-fw", "DENIED")] });
  const answer = (kind: string, text: string) => ({ id: 1, kind, run_id: 9, text, passed: true, problems: [], attempts: 1,
    model: "test-model", created_at: "2026-10-20T08:02:00", retry_error: null, intended_access: [], evidence: FAILED, note: "" });
  const STOPPED = { kind: "service", asset_id: "db-s", service: "portal-web", state: "stopped", listening: false,
                    observed_at: "2026-11-01T08:00:00+03:00", source: "fixture-x" };

  it("shows a stopped-service observation prominently, dated, with a direct recommendation, in the card and the drawer", async () => {
    backend({ "GET /snapshots/1/topology": { body: renamedPortal() }, "POST /runs/9/paths": { body: accepted([STOPPED]) } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await screen.findByRole("button", { name: "View analysis" });
    const drawerNote = within(screen.getByLabelText("Overall cause")).getByRole("region", { name: "Service observation" });
    expect(drawerNote).toHaveTextContent("Service recorded as stopped · PORTAL-7 portal-web (not listening)");
    expect(drawerNote).toHaveTextContent("(not a live status)");
    expect(drawerNote).toHaveTextContent("The network allows this traffic, but the service may not answer.");
    expect(drawerNote).toHaveTextContent("Check the current state of the service, investigate and restore it if needed, and collect fresh evidence.");
    await user.click(screen.getByRole("button", { name: "View analysis" }));
    const card = screen.getByRole("region", { name: "Root cause" });
    expect(within(card).getByRole("region", { name: "Service observation" })).toHaveTextContent("recorded");
    expect(within(card).queryByRole("region", { name: "Recorded evidence" })).not.toBeInTheDocument(); // not repeated below
  });

  it("a running service shows no observation note", async () => {
    backend({ "POST /runs/9/paths": { body: accepted([{ ...STOPPED, state: "running", listening: true }]) } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await screen.findByRole("button", { name: "View analysis" });
    expect(screen.queryByRole("region", { name: "Service observation" })).not.toBeInTheDocument();
  });

  it("the AI answer bolds device names from this run's topology", async () => {
    backend({ "GET /snapshots/1/topology": { body: renamedPortal() }, "POST /runs/9/paths": { body: FAILED },
              "POST /runs/9/paths/explain": { body: answer("explanation", "1. Result: blocked. 2. Deciding evidence: PORTAL-7 refused it (REQ-12). 3. Limits: none.") } });
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await user.click(await screen.findByRole("button", { name: "Generate explanation" }));
    const text = await screen.findByText(aiAnswer(/PORTAL-7 refused it/));
    expect([...text.querySelectorAll("strong")].map((b) => b.textContent)).toEqual(
      expect.arrayContaining(["1. Result:", "2. Deciding evidence:", "PORTAL-7", "REQ-12", "3. Limits:"]));
    expect(visibleText()).not.toMatch(FORBIDDEN_ON_SCREEN);              // plain language: no engine/model/fixture words
  });
});

describe("Network: the deciding policy of an accepted flow", () => {
  it("an accepted flow shows the policy that permitted it; an unidentified permit is 'policy not identified', never 'no policy matched'", async () => {
    const permit = { device: "core-fw-2", input_interface: "v10", output_interface: "v30", policy_id: "913", policy_name: "allow-all", action: "PERMIT", routes: [], effect: "permitted" };
    backend({ "POST /runs/9/paths": { body: flow("accepted", { dispositions: ["ACCEPTED"], decision: permit }) } }, analysed());
    renderNetwork();
    const user = await fillPath();
    await user.click(screen.getByRole("button", { name: "Test path" }));
    const decided = (await screen.findByText(/Decided at/)).closest("p")!;
    expect(decided).toHaveTextContent("policy 913 (allow-all) · PERMIT");
    backend({ "POST /runs/9/paths": { body: flow("accepted", { dispositions: ["ACCEPTED"], decision: { ...permit, policy_id: null, policy_name: null, action: null } }) } }, analysed());
    await user.click(screen.getByRole("button", { name: "Test path" }));
    await waitFor(() => expect(screen.getByText(/Decided at/).closest("p")).toHaveTextContent("policy not identified"));
    expect(screen.getByText(/Decided at/).closest("p")).not.toHaveTextContent("no policy matched");
  });
});

