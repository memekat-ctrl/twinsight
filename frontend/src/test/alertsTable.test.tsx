/** The unified Alerts table (Qualys-style): tracked-issue data, Status header filter (Open by default), Reopened badge,
 * consistent counts, ⓘ definitions, deep links that never lock navigation, and the slide-over drawer. */
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { clearPageMemory } from "../state/pageMemory";
import { fakeBackend } from "./fakeBackend";
import { FORBIDDEN_ON_SCREEN, visibleText } from "./plainLanguage";

const USER = { id: 1, email: "maria@example.com", role: "admin" };
const run = (id: number, status = "done") => ({ id, snapshot_id: 1, kind: "original", status, started_at: "2026-11-05T08:00:00",
  finished_at: status === "done" ? "2026-11-05T08:01:00" : null, parse_gate: null, error: null });
const finding = (id: number, type: string, title: string, device: string, changes: string[] = []) => ({ id, type, title, summary: `${title} on ${device}.`, device,
  requirement_codes: ["REQ-12"], detected_at: "x", review_status: "open", run_id: 31, asset_id: null, grouping_key: null, evidence: {}, supported_changes: changes });
const issue = (over: Record<string, unknown>) => ({ key: "k", type: "port_shutdown", title: "Port shut down", summary: "ACC-SW-B Gi0/7 is shut down.",
  device: "ACC-SW-B", status: "open", label: "Open", requirement_codes: ["REQ-12"], evidence: [], first_seen: 0, revealed_in: null, closed_in: null,
  status_since: 0, last_seen: { version: 0, run_id: 25, finding_ids: [61] }, history: [{ version: 0, run_id: 25, candidate_id: null, status: "open", finding_ids: [61], evidence: [] }], ...over });
const ISSUES = [
  issue({ key: "shutdown|acc-sw-b|gi0/7", status: "closed", label: "Closed", closed_in: { version: 1, candidate_id: 15 }, status_since: 1,
          evidence: ["ACC-SW-B Gi0/7 is administratively enabled in v1's configuration (no shutdown)."],
          history: [{ version: 0, run_id: 25, candidate_id: null, status: "open", finding_ids: [61], evidence: [] }, { version: 1, run_id: 31, candidate_id: 15, status: "closed", finding_ids: [], evidence: ["enabled"] }] }),
  issue({ key: "vlan|acc-sw-b|gi0/24|314", type: "missing_vlan", title: "VLAN missing from trunk", summary: "VLAN 314 is not allowed on ACC-SW-B Gi0/24.",
          status: "open", revealed_in: 1, first_seen: 1, last_seen: { version: 1, run_id: 31, finding_ids: [71] },
          history: [{ version: 1, run_id: 31, candidate_id: 15, status: "open", finding_ids: [71], evidence: [] }] }),
  issue({ key: "policy|core-fw-2|77", type: "policy_deny", title: "Blocked by a firewall policy", summary: "Policy 77 on CORE-FW-2 denies REQ-20.", device: "CORE-FW-2",
          status: "reopened", label: "Reopened", requirement_codes: ["REQ-20"], status_since: 1, last_seen: { version: 1, run_id: 31, finding_ids: [72] } }),
  issue({ key: "route|core-fw-2|10.9.0.0/24", type: "missing_route", title: "Missing route", summary: "No route to 10.9.0.0/24 on CORE-FW-2.", device: "CORE-FW-2",
          status: "not_confirmed", label: "Not confirmed", requirement_codes: ["REQ-21"], status_since: 1, evidence: ["REQ-21 is unknown in v1's analysis."] }),
  issue({ key: "service|portal-7|SVC-03", type: "service_stopped", title: "Service assumed running (projected)", summary: "SVC-03: a restart is assumed in v1.",
          device: "PORTAL-7", status: "projected", label: "Projected", requirement_codes: ["SVC-03"], status_since: 1, evidence: ["SVC-03: pending fresh evidence."] }),
];
const REPORT = { snapshot_id: 1, version: { id: 101, number: 1 }, run: { id: 31, status: "done" }, state: "ready", note: null, history_gaps: [], history_notes: [],
  counts: { open: 2, not_confirmed: 1, projected: 1, closed: 1 }, issues: ISSUES };
const overview = (state = "ready") => ({ snapshot: { id: 1, name: "S", company_label: null, synthetic: true, status: "ready" },
  package_check: { result: "ready", summary: {}, errors: 0, warnings: 0 }, runs_total: 2, latest_run: run(31, state === "updating" ? "running" : "done"),
  results_run: state === "ready" ? run(31) : null, requirements: null, findings: state === "ready" ? { total: 2, open: 2, by_type: {}, latest: [] } : null, note: null,
  active_version: { id: 101, number: 1, parent_id: 100, candidate_id: 15, created_at: "x", state, counts: null,
                    issues: state === "ready" ? { open: 2, not_confirmed: 1, projected: 1, closed: 1 } : null } });
const REQS = [{ code: "REQ-12", kind: "access", description: "d", expected: "allow", status: "pass", coverage: "complete", notes: [], flows: [] },
              { code: "SVC-03", kind: "service", description: "d", expected: "running", status: "pass", coverage: "projected", notes: [], flows: [] }];

function backend(extra: Record<string, unknown> = {}) {
  return fakeBackend({
    "GET /auth/me": { body: USER }, "GET /snapshots": { body: [{ id: 1, name: "S", synthetic: true, status: "ready", uploaded_at: "x" }] },
    "GET /snapshots/1/overview": { body: overview() }, "GET /snapshots/1/issues": { body: REPORT },
    "GET /runs/31/findings": { body: [finding(71, "missing_vlan", "VLAN missing from trunk", "ACC-SW-B", ["trunk_vlan"]), finding(72, "policy_deny", "Blocked by a firewall policy", "CORE-FW-2")] },
    "GET /runs/31/requirements": { body: REQS }, "GET /snapshots/1/runs": { body: [run(31)] },
    "GET /findings/71": { body: finding(71, "missing_vlan", "VLAN missing from trunk", "ACC-SW-B", ["trunk_vlan"]) },
    "GET /findings/72": { body: finding(72, "policy_deny", "Blocked by a firewall policy", "CORE-FW-2") },
    ...(extra as Record<string, never>),
  });
}
const renderAt = (url: string) => render(<MemoryRouter initialEntries={[url]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
const rowsOf = () => within(screen.getByRole("table", { name: "Alerts of the active twin version" })).getAllByRole("row").slice(1);
beforeEach(() => clearPageMemory());

describe("Alerts table", () => {
  it("shows Open alerts by default with a Reopened badge, and the Status header filter switches views", async () => {
    backend();
    renderAt("/alerts");
    const user = userEvent.setup();
    const table = await screen.findByRole("table", { name: "Alerts of the active twin version" });
    expect(within(table).getAllByRole("columnheader").map((h) => h.textContent)).toEqual(expect.arrayContaining(["Type", "Alert name", "Device", "Requirement IDs"]));
    const filter = screen.getByRole("combobox", { name: "Status filter" });
    expect(filter).toHaveValue("open");
    expect(rowsOf()).toHaveLength(2);
    const reopened = rowsOf().find((r) => r.textContent?.includes("Blocked by a firewall policy"))!;
    expect(within(reopened).getByText("Reopened", { selector: ".chip" })).toBeInTheDocument();
    expect(within(reopened).getByText("Open", { selector: ".mark" })).toBeInTheDocument();
    expect(table).not.toHaveTextContent("Port shut down");                               // Closed never in Open
    expect(table).not.toHaveTextContent("administratively enabled");                     // no evidence in rows
    await user.selectOptions(filter, "closed");
    expect(rowsOf()).toHaveLength(1); expect(rowsOf()[0]).toHaveTextContent("Port shut down");
    await user.selectOptions(filter, "all");
    expect(rowsOf()).toHaveLength(5);
    expect(within(filter).getByRole("option", { name: "Not confirmed (1)" })).toBeInTheDocument();
    expect(visibleText()).not.toMatch(FORBIDDEN_ON_SCREEN);
  });

  it("the chart shows this run's requirements with projected passes apart; the cards count OPEN tracked alerts independently of the filter", async () => {
    backend();
    renderAt("/alerts");
    const user = userEvent.setup();
    const chart = await screen.findByRole("region", { name: "Requirement results" });
    expect(await within(chart).findByRole("img")).toHaveAttribute("aria-label", "1 pass, 1 projected pass, 0 fail, 0 unknown");
    expect(within(chart).getByText("Projected pass")).toBeInTheDocument();
    const cards = screen.getByRole("group", { name: "Open tracked alerts by category" });
    const card = (label: string) => within(cards).getByText(label).closest(".counter")!;
    await waitFor(() => expect(card("Access broken")).toHaveTextContent("REQ-12"));
    expect(card("Access broken")).toHaveTextContent("2");                              // the VLAN alert and the REOPENED policy alert
    expect(card("Access broken")).toHaveTextContent("REQ-12, REQ-20 · at ACC-SW-B, CORE-FW-2");
    expect(card("Recorded evidence")).toHaveTextContent("0");                          // the Projected one is not open
    expect(cards).not.toHaveTextContent("independent of the table filter");          // no repeated sentence on the cards
    expect(within(cards).getAllByRole("button", { name: "About these counts" })).toHaveLength(1);   // explained once
    await user.selectOptions(screen.getByRole("combobox", { name: "Status filter" }), "closed");
    expect(card("Access broken")).toHaveTextContent("2");                              // unchanged by the filter (Closed never counts)
    expect(screen.getByRole("region", { name: "Alerts" })).toHaveTextContent("Showing 1 of 5 · Closed");
    expect(screen.getByRole("link", { name: /2 open alerts/ })).toHaveTextContent(/^2$/);   // the header bell: count shown, phrase in its name
    expect(screen.queryByRole("link", { name: /open findings/ })).not.toBeInTheDocument();
    // the table uses the Requirements table's own styles and one pill per row
    const table = screen.getByRole("table", { name: "Alerts of the active twin version" });
    expect(table).toHaveClass("data-table");
    expect(table.closest(".table-wrap")).not.toBeNull();
    expect(table.closest("section")).toHaveClass("panel");
    const firstRow = rowsOf()[0];
    expect(within(firstRow).getAllByRole("cell")[0].textContent).toBe("Access broken");  // pill only, no description
    expect(within(firstRow).getByText("REQ-12")).toHaveClass("chip");
  });

  it("status definitions sit behind an accessible ⓘ button", async () => {
    backend();
    renderAt("/alerts");
    const user = userEvent.setup();
    const info = await screen.findByRole("button", { name: "What the statuses mean" });
    expect(screen.queryByRole("dialog", { name: "Status definitions" })).not.toBeInTheDocument();
    await user.click(info);
    expect(screen.getByRole("dialog", { name: "Status definitions" })).toHaveTextContent("Never closed just because a finding disappeared");
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "Status definitions" })).not.toBeInTheDocument();
  });
});

describe("Alerts drawer", () => {
  it("opens over the table with result, evidence, history and actions; closes with X and Escape; restores focus", async () => {
    backend();
    renderAt("/alerts?status=closed");
    const user = userEvent.setup();
    const name = await screen.findByRole("button", { name: "Port shut down" });
    await user.click(name);
    const drawer = screen.getByRole("dialog", { name: "Port shut down" });
    expect(drawer).toHaveAttribute("aria-modal", "true");
    const result = within(drawer).getByRole("region", { name: "Current result" });
    expect(result).toHaveTextContent("Closed in v1 by candidate #15");
    expect(result).toHaveTextContent("Resolved. Confirmed by this version's own analysis");
    expect(result).toHaveTextContent("administratively enabled in v1's configuration");
    expect(result).not.toHaveTextContent("is shut down");                                   // the old fault is not "current"
    expect(within(drawer).getByRole("region", { name: "Original fault (historical)" })).toHaveTextContent("ACC-SW-B Gi0/7 is shut down");
    const history = within(drawer).getByRole("region", { name: "Version history" });
    expect(history).toHaveTextContent("v0 · run #25 · Open · finding #61 (historical)");
    expect(history).toHaveTextContent("v1 · run #31 · candidate #15 · Closed");
    const actions = within(drawer).getByRole("region", { name: "Actions" });
    expect(within(actions).getByRole("link", { name: "Historical finding #61 (run #25)" })).toHaveAttribute("href", "/alerts/61");
    expect(within(actions).getByRole("link", { name: "Historical candidate #15 (applied in v1)" })).toHaveAttribute("href", "/simulation?candidate=15");
    expect(within(actions).queryByRole("link", { name: "Simulate a fix" })).not.toBeInTheDocument();  // not a current repair
    expect(screen.getByRole("table", { name: "Alerts of the active twin version" })).toBeInTheDocument();  // still there underneath
    await user.click(within(drawer).getByRole("button", { name: "Close details" }));
    expect(screen.queryByRole("dialog", { name: "Port shut down" })).not.toBeInTheDocument();
    await act(async () => { await new Promise((r) => requestAnimationFrame(r)); });
    expect(name).toHaveFocus();                                                            // focus restored
    expect(rowsOf()[0]).toHaveAttribute("aria-selected", "true");                           // selection kept
    expect(screen.getByRole("combobox", { name: "Status filter" })).toHaveValue("closed");   // filter kept
    await user.keyboard("{Enter}");                                                        // keyboard reopen
    expect(screen.getByRole("dialog", { name: "Port shut down" })).toBeInTheDocument();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "Port shut down" })).not.toBeInTheDocument();
  });

  it("offers Simulate a fix only for a supported finding of the current run", async () => {
    backend();
    renderAt("/alerts");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "VLAN missing from trunk" }));
    const actions = within(screen.getByRole("dialog", { name: "VLAN missing from trunk" })).getByRole("region", { name: "Actions" });
    expect(await within(actions).findByRole("link", { name: "Simulate a fix" })).toHaveAttribute("href", "/simulation?finding=71");
    expect(within(actions).getByRole("link", { name: "Open full alert details" })).toHaveAttribute("href", "/alerts/71");
    await user.keyboard("{Escape}");
    await user.click(screen.getByRole("button", { name: "Blocked by a firewall policy" }));      // no supported change
    const actions2 = within(screen.getByRole("dialog", { name: "Blocked by a firewall policy" })).getByRole("region", { name: "Actions" });
    expect(await within(actions2).findByRole("link", { name: "Open full alert details" })).toBeInTheDocument();
    expect(within(actions2).queryByRole("link", { name: "Simulate a fix" })).not.toBeInTheDocument();
  });

  it("deep links open the drawer and set the filter without locking later navigation", async () => {
    backend();
    renderAt(`/alerts?status=all&alert=${encodeURIComponent("vlan|acc-sw-b|gi0/24|314")}`);
    const user = userEvent.setup();
    expect(await screen.findByRole("dialog", { name: "VLAN missing from trunk" })).toBeInTheDocument();
    await user.keyboard("{Escape}");
    expect(screen.getByRole("combobox", { name: "Status filter" })).toHaveValue("all");
    await user.selectOptions(screen.getByRole("combobox", { name: "Status filter" }), "projected");
    expect(rowsOf()).toHaveLength(1);
    const main = within(screen.getByRole("tablist", { name: "Alerts" }));
    await user.click(main.getByRole("tab", { name: /^Requirements/ }));
    expect(main.getByRole("tab", { name: /^Requirements/ })).toHaveAttribute("aria-selected", "true");
    await user.click(main.getByRole("tab", { name: "Analysis history" }));
    await user.click(main.getByRole("tab", { name: /^Alerts/ }));
    expect(screen.getByRole("combobox", { name: "Status filter" })).toHaveValue("projected");    // filter remembered
    await user.click(screen.getByRole("link", { name: /2 open alerts/ }));           // header shortcut
    expect(main.getByRole("tab", { name: /^Alerts/ })).toHaveAttribute("aria-selected", "true");
  });

  it("while the twin is updating, no table, badge or statuses from earlier versions", async () => {
    backend({ "GET /snapshots/1/overview": { body: overview("updating") } });
    renderAt("/alerts");
    expect(await screen.findByText(/Twin v1 is updating/)).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /open alerts/ })).not.toBeInTheDocument();
  });
});


describe("Alerts drawer: wording and deep-link focus (review fixes)", () => {
  it("Closed without evidence, Not confirmed and Projected show their status first and never invent a resolution", async () => {
    const closedNoEvidence = issue({ key: "route|edge-9|10.1.0.0/24", type: "missing_route", title: "Missing route", summary: "No route to 10.1.0.0/24 on EDGE-9.", device: "EDGE-9",
      status: "closed", label: "Closed", closed_in: { version: 1, candidate_id: 15 }, status_since: 1, evidence: [] });
    backend({ "GET /snapshots/1/issues": { body: { ...REPORT, issues: [...ISSUES, closedNoEvidence], counts: { ...REPORT.counts, closed: 2 } } } });
    renderAt("/alerts?status=all");
    const user = userEvent.setup();
    const rowWith = (status: string) => rowsOf().find((r) => r.textContent?.includes("Missing route") && within(r).queryByText(status, { selector: ".mark" }));
    // Wait for the Closed "Missing route" ROW itself (the table can render before its rows are filtered in).
    await waitFor(() => expect(rowWith("Closed")).toBeDefined());
    await user.click(within(rowWith("Closed")!).getByRole("button", { name: "Missing route" }));
    let result = within(screen.getByRole("dialog", { name: "Missing route" })).getByRole("region", { name: "Current result" });
    expect(result).toHaveTextContent("Marked closed, but no confirmation evidence is recorded");
    expect(result).not.toHaveTextContent("Resolved.");
    await user.keyboard("{Escape}");
    await user.click(screen.getByRole("button", { name: "Service assumed running (projected)" }));
    result = within(screen.getByRole("dialog", { name: "Service assumed running (projected)" })).getByRole("region", { name: "Current result" });
    expect(result).toHaveTextContent("Projected, pending fresh evidence. The service is only assumed running");
    expect(within(screen.getByRole("dialog", { name: "Service assumed running (projected)" })).getByRole("region", { name: "Original fault (historical)" })).toHaveTextContent("a restart is assumed in v1");
    await user.keyboard("{Escape}");
    await waitFor(() => expect(rowWith("Not confirmed")).toBeDefined());
    await user.click(within(rowWith("Not confirmed")!).getByRole("button", { name: "Missing route" }));
    const dlg = screen.getByRole("dialog", { name: "Missing route" });
    expect(within(dlg).getByRole("region", { name: "Current result" })).toHaveTextContent("Not confirmed. The fault is no longer reported");
    expect(within(dlg).getByRole("region", { name: "Current result" })).toHaveTextContent("REQ-21 is unknown");
    expect(within(dlg).getByRole("region", { name: "Original fault (historical)" })).toHaveTextContent("No route to 10.9.0.0/24");
  });

  it("a deep-linked alert outside the default filter is revealed, and Escape restores focus to its opener", async () => {
    backend();
    renderAt(`/alerts?alert=${encodeURIComponent("shutdown|acc-sw-b|gi0/7")}`);               // a CLOSED alert, no status param
    const user = userEvent.setup();
    expect(await screen.findByRole("dialog", { name: "Port shut down" })).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Status filter" })).toHaveValue("closed");    // revealed
    await user.keyboard("{Escape}");
    await act(async () => { await new Promise((r) => requestAnimationFrame(r)); });
    expect(screen.getByRole("button", { name: "Port shut down" })).toHaveFocus();
    expect(document.activeElement).not.toBe(document.body);
  });

  it("if no opener is visible when the drawer closes, focus goes to the Status filter, never to the body", async () => {
    backend();
    renderAt(`/alerts?status=open&alert=${encodeURIComponent("shutdown|acc-sw-b|gi0/7")}`);   // explicit filter hides the linked row
    const user = userEvent.setup();
    expect(await screen.findByRole("dialog", { name: "Port shut down" })).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Status filter" })).toHaveValue("closed");    // the row is revealed instead
    await user.selectOptions(screen.getByRole("combobox", { name: "Status filter" }), "open"); // hide it while the drawer is open
    await user.keyboard("{Escape}");
    await act(async () => { await new Promise((r) => requestAnimationFrame(r)); });
    expect(screen.getByRole("combobox", { name: "Status filter" })).toHaveFocus();
  });
});


describe("Alerts drawer: overlays only the table area", () => {
  it("is anchored to the table card's outer edges, scrolls internally, keeps the head fixed, and leaves the page header, chart, cards and tabs undimmed", async () => {
    backend();
    renderAt("/alerts?status=all");
    const user = userEvent.setup();
    // jsdom has no layout: give the tabs and the table section measurable boxes
    const tabs = await screen.findByRole("tablist", { name: "Alerts" });
    tabs.getBoundingClientRect = () => ({ top: 300, bottom: 340, left: 180, right: 1400, width: 1220, height: 40, x: 180, y: 300, toJSON: () => ({}) });
    const section = await screen.findByRole("region", { name: "Alerts" });
    section.getBoundingClientRect = () => ({ top: 352, bottom: 900, left: 180, right: 1400, width: 1220, height: 548, x: 180, y: 352, toJSON: () => ({}) });
    Object.defineProperty(window, "innerWidth", { value: 1440, configurable: true });
    await user.click(await screen.findByRole("button", { name: "Port shut down" }));
    const drawer = screen.getByRole("dialog", { name: "Port shut down" });
    expect(drawer.style.top).toBe("352px");                           // the table card's measured outer top, not the tabs
    expect(drawer.style.right).toBe("40px");
    const scrim = document.querySelector(".drawer-scrim") as HTMLElement;
    expect(scrim.style.top).toBe("352px"); expect(scrim.style.left).toBe("180px"); expect(scrim.style.right).toBe("40px");
    expect(drawer.querySelector(".drawer-body")).not.toBeNull();     // body scrolls; the head holds title and close
    expect(within(drawer.querySelector(".drawer-head")!).getByRole("button", { name: "Close details" })).toBeInTheDocument();
    expect(within(drawer.querySelector(".drawer-head")!).getByRole("heading", { name: "Port shut down" })).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Requirement results" })).toBeVisible();
    expect(screen.getByRole("group", { name: "Open tracked alerts by category" })).toBeVisible();
    // the anchor follows a scroll: the tabs move up by 100px
    tabs.getBoundingClientRect = () => ({ top: 200, bottom: 240, left: 180, right: 1400, width: 1220, height: 40, x: 180, y: 200, toJSON: () => ({}) });
    section.getBoundingClientRect = () => ({ top: 252, bottom: 800, left: 180, right: 1400, width: 1220, height: 548, x: 180, y: 252, toJSON: () => ({}) });
    await act(async () => { window.dispatchEvent(new Event("scroll")); });
    expect(drawer.style.top).toBe("252px");
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "Port shut down" })).not.toBeInTheDocument();
  });
});


describe("Alerts drawer: room for the drawer with a short table", () => {
  const box = (top: number, bottom: number, left: number, right: number) =>
    () => ({ top, bottom, left, right, width: right - left, height: bottom - top, x: left, y: top, toJSON: () => ({}) });

  /** A page model for jsdom (no layout): the table card sits at `cardDocTop` in the document, the sticky header is 56px,
   * and window.scrollTo really moves the page, clamped to `maxScroll()` — so every frame re-check sees where the card
   * actually is after the previous scroll, as in a browser. */
  function scrollablePage(section: HTMLElement, cardDocTop: number, maxScroll: () => number = () => 10_000) {
    let y = 0;
    Object.defineProperty(window, "scrollY", { get: () => y, configurable: true });
    const scrollTo = vi.fn((opts: ScrollToOptions) => { y = Math.max(0, Math.min(maxScroll(), opts.top ?? y)); });
    window.scrollTo = scrollTo as unknown as typeof window.scrollTo;
    (document.querySelector(".topbar") as HTMLElement).getBoundingClientRect = box(0, 56, 0, 1440);
    section.getBoundingClientRect = () => box(cardDocTop - y, cardDocTop - y + 90, 180, 1400)();
    return { scrollTo, cardTop: () => cardDocTop - y, scrollBy: (dy: number) => { y = Math.max(0, y + dy); } };
  }
  const frames = () => new Promise((r) => setTimeout(r, 80));                // enough for the three frame re-checks

  it("opening an alert scrolls the table card just under the sticky header and gives the card enough height for the drawer; closing takes it back", async () => {
    backend();
    renderAt("/alerts?status=all");
    const user = userEvent.setup();
    Object.defineProperty(window, "innerWidth", { value: 1440, configurable: true });
    Object.defineProperty(window, "innerHeight", { value: 800, configurable: true });
    const section = await screen.findByRole("region", { name: "Alerts" });
    const page = scrollablePage(section, 810);                                // a two-row table near the bottom of the page
    page.scrollBy(120);                                                        // the user is already 120px down: card at 690
    await user.click(await screen.findByRole("button", { name: "Port shut down" }));
    expect(screen.getByRole("dialog", { name: "Port shut down" })).toBeInTheDocument();
    // the card can fill the viewport below the header (800 - 56 - 8), so the page can scroll that far ...
    expect(section.style.minHeight).toBe("736px");
    await frames();
    // ... and ONE instant scroll puts the card's top 8px under the header (120 + 690 - 56 - 8); the frame re-checks
    // then find it in place and do nothing more
    expect(page.scrollTo).toHaveBeenCalledTimes(1);
    expect(page.scrollTo.mock.calls[0][0]).toMatchObject({ top: 746, behavior: "instant" });
    expect(page.cardTop()).toBe(64);
    // focusing the drawer does not move the page
    expect(document.activeElement).toBe(within(screen.getByRole("dialog", { name: "Port shut down" })).getByRole("button", { name: "Close details" }));
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "Port shut down" })).not.toBeInTheDocument();
    expect(section.style.minHeight).toBe("");                                 // no permanent blank area
  });

  it("opening another alert after scrolling back up brings the card up again", async () => {
    backend();
    renderAt("/alerts?status=all");
    const user = userEvent.setup();
    Object.defineProperty(window, "innerHeight", { value: 800, configurable: true });
    const section = await screen.findByRole("region", { name: "Alerts" });
    const page = scrollablePage(section, 690);
    await user.click(await screen.findByRole("button", { name: "Port shut down" }));
    await frames();
    expect(page.scrollTo).toHaveBeenCalledTimes(1);                           // one scroll per open; the re-checks find it in place
    expect(page.cardTop()).toBe(64);
    await user.keyboard("{Escape}");
    page.scrollBy(-190);                                                       // the user scrolls part of the way back: card at 254
    expect(page.cardTop()).toBe(254);
    await user.click(await screen.findByRole("button", { name: "VLAN missing from trunk" }));
    await frames();
    expect(page.scrollTo).toHaveBeenCalledTimes(2);
    expect(page.scrollTo.mock.calls[1][0]).toMatchObject({ top: 626, behavior: "instant" });   // 436 + 254 - 56 - 8
    expect(page.cardTop()).toBe(64);
  });

  it("a scroll that lands short while the page is still growing is corrected by the frame re-check", async () => {
    backend();
    renderAt("/alerts?status=all");
    const user = userEvent.setup();
    Object.defineProperty(window, "innerHeight", { value: 800, configurable: true });
    const section = await screen.findByRole("region", { name: "Alerts" });
    // the first scroll is clamped (the extra height is not laid out yet); from the next frame the page is tall enough
    let calls = 0;
    const page = scrollablePage(section, 690, () => (calls++ === 0 ? 100 : 10_000));
    await user.click(await screen.findByRole("button", { name: "Port shut down" }));
    await frames();
    expect(page.scrollTo).toHaveBeenCalledTimes(2);                           // the second call is the correction
    expect(page.cardTop()).toBe(64);
  });

  it("a table that already sits under the header is not scrolled", async () => {
    backend();
    renderAt("/alerts?status=all");
    const user = userEvent.setup();
    Object.defineProperty(window, "innerHeight", { value: 800, configurable: true });
    const section = await screen.findByRole("region", { name: "Alerts" });
    const page = scrollablePage(section, 60);
    await user.click(await screen.findByRole("button", { name: "Port shut down" }));
    await frames();
    expect(page.scrollTo).not.toHaveBeenCalled();
    expect(section.style.minHeight).toBe("736px");
  });
});

describe("Alerts drawer: width and sticky header (v7)", () => {
  const box = (top: number, bottom: number, left: number, right: number) =>
    () => ({ top, bottom, left, right, width: right - left, height: bottom - top, x: left, y: top, toJSON: () => ({}) });

  it("on a narrow screen the drawer and scrim never extend outside the table area", async () => {
    backend();
    renderAt("/alerts?status=all");
    const user = userEvent.setup();
    Object.defineProperty(window, "innerWidth", { value: 600, configurable: true });
    (await screen.findByRole("tablist", { name: "Alerts" })).getBoundingClientRect = box(300, 340, 180, 580);
    (await screen.findByRole("region", { name: "Alerts" })).getBoundingClientRect = box(352, 900, 180, 580);
    expect(screen.getByText("Select an alert to view evidence and history")).toBeInTheDocument();
    await user.click(await screen.findByRole("button", { name: "Port shut down" }));
    const drawer = screen.getByRole("dialog", { name: "Port shut down" });
    expect(drawer.style.width).toBe("400px");                         // 600 − 180 left − 20 right, not 100vw
    expect(drawer.style.right).toBe("20px");
    const scrim = document.querySelector(".drawer-scrim") as HTMLElement;
    expect([scrim.style.left, scrim.style.right]).toEqual(["180px", "20px"]);
    Object.defineProperty(window, "innerWidth", { value: 1440, configurable: true });
  });

  it("after scrolling past the tabs, the drawer's title and close button stay below the sticky header", async () => {
    backend();
    renderAt("/alerts?status=all");
    const user = userEvent.setup();
    Object.defineProperty(window, "innerWidth", { value: 1440, configurable: true });
    const tabs = await screen.findByRole("tablist", { name: "Alerts" });
    const section = await screen.findByRole("region", { name: "Alerts" });
    const header = document.querySelector(".topbar") as HTMLElement;
    header.getBoundingClientRect = box(0, 56, 160, 1440);
    tabs.getBoundingClientRect = box(300, 340, 180, 1400);
    section.getBoundingClientRect = box(352, 900, 180, 1400);
    await user.click(await screen.findByRole("button", { name: "Port shut down" }));
    const drawer = screen.getByRole("dialog", { name: "Port shut down" });
    expect(drawer.style.top).toBe("352px");
    tabs.getBoundingClientRect = box(-200, -160, 180, 1400);           // scrolled well past the tabs
    section.getBoundingClientRect = box(-148, 400, 180, 1400);
    await act(async () => { window.dispatchEvent(new Event("scroll")); });
    expect(drawer.style.top).toBe("56px");                           // the header's bottom, not under it
    const head = drawer.querySelector(".drawer-head")!;
    expect(within(head as HTMLElement).getByRole("heading", { name: "Port shut down" })).toBeInTheDocument();
    expect(within(head as HTMLElement).getByRole("button", { name: "Close details" })).toBeInTheDocument();
    expect((document.querySelector(".drawer-scrim") as HTMLElement).style.top).toBe("56px");
  });
});


describe("W4 visual corrections", () => {
  it("info buttons are one plain 'i'; popovers render in the page body (never clipped), wrap, and close with Escape and click-away", async () => {
    backend();
    renderAt("/alerts");
    const user = userEvent.setup();
    const info = await screen.findByRole("button", { name: "What the statuses mean" });
    expect(info.textContent).toBe("i");                                                // not a circled character in a circle
    await user.click(info);
    const pop = screen.getByRole("dialog", { name: "Status definitions" });
    expect(pop.parentElement).toBe(document.body);                                     // a portal: no table container can clip it
    expect(pop).toHaveTextContent("Never closed just because a finding disappeared");
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "Status definitions" })).not.toBeInTheDocument();
    expect(info).toHaveFocus();
    await user.click(screen.getByRole("button", { name: "What a projected pass means" }));
    expect(screen.getByRole("dialog", { name: "Projected pass" })).toHaveTextContent("Passes under an assumption, such as a service restart. Pending fresh evidence.");
    await user.click(document.body);                                                   // click-away
    expect(screen.queryByRole("dialog", { name: "Projected pass" })).not.toBeInTheDocument();
  });

  it("drawer actions: Open full alert details is primary, Simulate a fix is outlined", async () => {
    backend();
    renderAt("/alerts");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "VLAN missing from trunk" }));
    const actions = within(screen.getByRole("dialog", { name: "VLAN missing from trunk" })).getByRole("region", { name: "Actions" });
    expect(within(actions).getByRole("link", { name: "Open full alert details" })).toHaveClass("btn-primary");
    const simulate = await within(actions).findByRole("link", { name: "Simulate a fix" });
    expect(simulate).toHaveClass("btn-outline"); expect(simulate).not.toHaveClass("btn-primary");
  });

  it("the Requirements table has no Coverage column and shows projected results as amber 'Projected pass'", async () => {
    backend();
    renderAt("/alerts?view=requirements");
    const table = await screen.findByRole("table");
    expect(within(table).queryByRole("columnheader", { name: "Coverage" })).not.toBeInTheDocument();
    const svc = within(table).getByText("SVC-03").closest("tr")!;
    expect(within(svc).getByText("Projected pass").closest(".mark")).toHaveClass("mark-warn");
    expect(within(svc).queryByText("Pass", { exact: true })).not.toBeInTheDocument();
  });
});


describe("Alerts rows: one row per verified firewall policy", () => {
  const policyIssues = [
    issue({ key: "forbidden|edge-fw-3|12", type: "excess_access", title: "Forbidden access allowed", summary: "Policy 12 lets REQ-7 traffic through.", device: "EDGE-FW-3",
            status: "open", label: "Open", requirement_codes: ["REQ-7", "REQ-16"], policy: { device: "edge-fw-3", policy_id: "12" } }),
    issue({ key: "broad|edge-fw-3|policy:12", type: "broad_rule", title: "Rule allows everything", summary: "Policy 12 allows any source to any destination.", device: "EDGE-FW-3",
            status: "not_confirmed", label: "Not confirmed", requirement_codes: ["REQ-17"], status_since: 1, evidence: ["REQ-17 is unknown in v1."], policy: { device: "edge-fw-3", policy_id: "12" } }),
  ];
  const rows = [
    { key: "policy|edge-fw-3|12", kind: "policy", status: "open", mixed: true, title: "Policy 12 on EDGE-FW-3", device: "EDGE-FW-3", policy_id: "12",
      components: [{ key: "forbidden|edge-fw-3|12", type: "excess_access", status: "open", title: "Forbidden access allowed" },
                   { key: "broad|edge-fw-3|policy:12", type: "broad_rule", status: "not_confirmed", title: "Rule allows everything" }],
      requirement_codes: ["REQ-16", "REQ-17", "REQ-7"] },
    ...ISSUES.map((i) => ({ key: i.key, kind: "issue", status: i.status, mixed: false, title: i.title, device: i.device,
                            components: [{ key: i.key, type: i.type, status: i.status, title: i.title }], requirement_codes: i.requirement_codes })),
  ];
  it("shows both category badges and one status, counts the policy once, and explains differing component statuses in the drawer", async () => {
    backend({ "GET /snapshots/1/issues": { body: { ...REPORT, issues: [...policyIssues, ...ISSUES], rows, counts: { open: 3, not_confirmed: 1, projected: 1, closed: 1 } } },
              "GET /snapshots/1/overview": { body: { ...overview(), active_version: { ...overview().active_version, issues: { open: 3, not_confirmed: 1, projected: 1, closed: 1 } } } } });
    renderAt("/alerts");
    const user = userEvent.setup();
    const row = (await screen.findByRole("button", { name: "Policy 12 on EDGE-FW-3" })).closest("tr")!;
    const cells = within(row).getAllByRole("cell");
    expect(cells[0]).toHaveTextContent("Unwanted access"); expect(cells[0]).toHaveTextContent("Rule hygiene");   // both badges
    expect(within(row).getByText("Open", { selector: ".mark" })).toBeInTheDocument();
    expect(within(row).getByText("Mixed")).toBeInTheDocument();
    expect(within(row).getByText("REQ-16")).toHaveClass("chip");
    expect(screen.queryAllByRole("button", { name: /Rule allows everything|Forbidden access allowed/ })).toHaveLength(0);  // no separate rows
    expect(screen.getByRole("link", { name: /3 open alerts/ })).toBeInTheDocument();                                   // counts once
    expect(screen.getByRole("region", { name: "Alerts" })).toHaveTextContent("Showing 3 of 6 · Open");
    await user.click(screen.getByRole("button", { name: "Policy 12 on EDGE-FW-3" }));
    const drawer = screen.getByRole("dialog", { name: "Policy 12 on EDGE-FW-3" });
    expect(drawer).toHaveTextContent("reported by 2 checks. Their statuses differ; each is explained below.");
    const forbidden = within(drawer).getByLabelText("Forbidden access allowed"), broad = within(drawer).getByLabelText("Rule allows everything");
    expect(within(forbidden).getByText("Open", { selector: ".mark" })).toBeInTheDocument();
    expect(within(broad).getByText("Not confirmed", { selector: ".mark" })).toBeInTheDocument();
    expect(within(broad).getByRole("region", { name: "Version history" })).toBeInTheDocument();                       // history kept per check
    expect(within(forbidden).getByRole("region", { name: "Actions" })).toBeInTheDocument();
    await user.keyboard("{Escape}");
    // a deep link to a COMPONENT key opens the containing policy row
    renderAt(`/alerts?alert=${encodeURIComponent("broad|edge-fw-3|policy:12")}`);
    expect((await screen.findAllByRole("dialog", { name: "Policy 12 on EDGE-FW-3" })).length).toBeGreaterThan(0);
  });
});
