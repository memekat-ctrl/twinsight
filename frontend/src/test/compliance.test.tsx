/** Compliance page: manual assessment of the ACTIVE twin version, five distinct states, counts that reconcile with the rows,
 * scope from the profile AS APPLIED, evidence with line numbers in the drawer, failed latest attempts with history kept
 * historical, no inheritance across versions, late answers discarded, Inventory links, plain wording. */
import { StrictMode } from "react";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import complianceCss from "../pages/compliance/compliance.css?raw";
import { AuthProvider } from "../auth/AuthContext";
import { twinPollSettings } from "../auth/SnapshotContext";
import { clearPageMemory } from "../state/pageMemory";
import { assessed, failed, notAssessed, PROFILE } from "./complianceFixture";
import { fakeBackend, type Route } from "./fakeBackend";
import { FORBIDDEN_ON_SCREEN, visibleText } from "./plainLanguage";
import { baselineTopology } from "./topologyFixture";

const USER = { id: 1, email: "maria@example.com", role: "admin" };
const twin = (id: number, number: number, state = "ready") => ({ id, number, parent_id: null, candidate_id: null, created_at: "2026-11-20T08:00:00", state, counts: null, issues: null });
const overview = (version = twin(10, 0), snapshotId = 1) => ({
  snapshot: { id: snapshotId, name: "S", company_label: null, synthetic: true, status: "ready" },
  package_check: { result: "ready", summary: {}, errors: 0, warnings: 0 }, runs_total: 0, latest_run: null, results_run: null,
  requirements: null, findings: null, note: null, active_version: version });
type Routes = Record<string, Route | ((init: RequestInit) => Route | Promise<Route>)>;

function backend(extra: Routes = {}, version = twin(10, 0)) {
  return fakeBackend({
    "GET /auth/me": { body: USER },
    "GET /snapshots": { body: [{ id: 1, name: "S1", synthetic: true, status: "ready", uploaded_at: "x" }, { id: 2, name: "S2", synthetic: true, status: "ready", uploaded_at: "x" }] },
    "GET /snapshots/1/overview": { body: overview(version) },
    "GET /snapshots/2/overview": { body: overview(twin(20, 0), 2) },
    "GET /compliance/profiles": { body: [PROFILE] },
    "GET /versions/10/compliance": { body: assessed() },
    "GET /versions/20/compliance": { body: notAssessed({ id: 20, number: 0, snapshot_id: 2, active: true }) },
    ...extra,
  });
}
const renderAt = (path = "/compliance") => render(<MemoryRouter initialEntries={[path]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
afterEach(() => { clearPageMemory(); vi.restoreAllMocks(); twinPollSettings.intervalMs = 2000; });

describe("Compliance page: states", () => {
  it("shows Not assessed with the version, the selected profile's scope and an Assess now button", async () => {
    backend({ "GET /versions/10/compliance": { body: notAssessed() } });
    renderAt();
    expect(await screen.findByText(/Not assessed\./)).toBeInTheDocument();
    expect(screen.getByText(/has not been assessed with profile bench-x-subset/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Assess now" })).toBeEnabled();
    const scope = screen.getByRole("region", { name: "Assessment scope" });
    expect(within(scope).getByText(/Example Firewall Benchmark 9\.x v9\.1/)).toBeInTheDocument();
    expect(within(scope).getByText("Profile selected")).toBeInTheDocument();
    expect(within(scope).getByText(/3 selected — Level 1: 2 · Level 2: 1/)).toBeInTheDocument();
    expect(within(scope).getByText(/FortiOS 7\.2\.0 up to, but not including, 7\.3\.0/)).toBeInTheDocument();
    expect(within(scope).getByText(/selected subset of 3 recommendations .* not a full benchmark compliance assessment/)).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
    expect(visibleText()).not.toMatch(FORBIDDEN_ON_SCREEN);
  });

  it("shows results: counts derived from the rows, the not-assessed line that reconciles, the table and the applied profile", async () => {
    backend();
    renderAt();
    const counts = await screen.findByRole("list", { name: "Results by verdict" });
    const card = (name: string) => within(counts).getByRole("button", { name: new RegExp(`^\\d+${name}`) });
    expect(card("Pass")).toHaveTextContent(/^3Pass/);
    expect(card("Fail")).toHaveTextContent(/^1Fail/);
    expect(card("Unknown")).toHaveTextContent(/^1Unknown/);
    expect(card("Not applicable")).toHaveTextContent(/^1Not applicable/);
    const skipped = screen.getByText(/^Not assessed:/).closest("p")!;
    expect(skipped).toHaveTextContent("Not assessed: 4 devices — 2 endpoint stand-in, 1 no software information, 1 version not covered.");
    expect(skipped).toHaveTextContent("never counted with the verdicts above");
    const table = screen.getByRole("table", { name: "Compliance results" });
    const headers = within(table).getAllByRole("columnheader").map((h) => h.textContent);
    expect(headers).toEqual(["Device", "Recommendation", "Level", "Result", "Reason"]);
    expect(within(table).getAllByRole("row")).toHaveLength(1 + 6);
    const first = within(table).getAllByRole("row")[1];
    expect(first).toHaveTextContent("EDGE-A");
    expect(first).toHaveTextContent("4.1.2 Encrypted management only");
    expect(first).toHaveTextContent("1✕Fail");
    expect(first).toHaveTextContent("Unencrypted administrative access is enabled: mgmt9 allows telnet.");   // the full reason is in the row text
    expect(screen.getByText(/Showing 6 of 6 results across 2 assessed devices/)).toBeInTheDocument();
    const scope = screen.getByRole("region", { name: "Assessment scope" });
    expect(within(scope).getByText("Profile applied")).toBeInTheDocument();
    expect(screen.getByText(/assessment #31 · profile bench-x-subset v1/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Assess again" })).toBeEnabled();
    expect(visibleText()).not.toMatch(FORBIDDEN_ON_SCREEN);
    expect(visibleText()).not.toMatch(/\bCIS compliant\b|\bcompliance score\b|\d+ ?%/i);
  });

  it("lists not-assessed devices separately with their software and reason", async () => {
    backend();
    renderAt();
    const user = userEvent.setup();
    await user.click(await screen.findByText("Not assessed devices"));
    const rows = within(screen.getByText("Not assessed devices").closest("details")!).getAllByRole("row");
    expect(rows).toHaveLength(1 + 4);
    expect(rows[4]).toHaveTextContent("OLD-FW");
    expect(rows[4]).toHaveTextContent("FortiOS 7.0.12 (declared)");
    expect(rows[4]).toHaveTextContent("outside the versions this profile covers");
    expect(rows[1]).toHaveTextContent("endpoint stand-in");
  });

  it("explains that compliance is separate when the network analysis is blocked", async () => {
    backend({}, twin(10, 0, "verification_unavailable"));
    renderAt();
    await screen.findByRole("list", { name: "Results by verdict" });
    expect(screen.getByText(/Network analysis for twin v0 is verification unavailable\. Compliance is a separate assessment/)).toBeInTheDocument();
    expect(await screen.findByRole("list", { name: "Results by verdict" })).toBeInTheDocument();   // results still shown
  });
});

describe("Compliance page: filters and drawer", () => {
  it("filters by result card, device and level; the drawer shows the full reason, evidence lines, reference and correction", async () => {
    backend();
    renderAt();
    const user = userEvent.setup();
    const counts = await screen.findByRole("list", { name: "Results by verdict" });
    await user.click(within(counts).getByRole("button", { name: /^1Fail/ }));
    expect(screen.getByText(/Showing 1 of 6 results/)).toBeInTheDocument();
    await user.click(within(counts).getByRole("button", { name: /^1Fail/ }));          // toggles back
    await user.selectOptions(screen.getByRole("combobox", { name: "Device" }), "edge-b");
    await user.selectOptions(screen.getByRole("combobox", { name: "Level" }), "2");
    expect(screen.getByText(/Showing 1 of 6 results/)).toBeInTheDocument();
    expect(screen.getAllByRole("row")[1]).toHaveTextContent("7.2.1");
    await user.selectOptions(screen.getByRole("combobox", { name: "Device" }), "");
    await user.selectOptions(screen.getByRole("combobox", { name: "Level" }), "");
    await user.click(screen.getByRole("button", { name: "Details for EDGE-A 4.1.2" }));
    const dialog = screen.getByRole("dialog", { name: "EDGE-A · 4.1.2 — Encrypted management only" });
    expect(within(dialog).getByRole("region", { name: "Why it failed" })).toHaveTextContent("Unencrypted administrative access is enabled: mgmt9 allows telnet.");
    const evidence = within(dialog).getByRole("region", { name: "Evidence" });
    expect(within(evidence).getByText("network/configs/edge-a.cfg")).toBeInTheDocument();
    const line = within(evidence).getAllByRole("row")[1];
    expect(line).toHaveTextContent("41");
    expect(line).toHaveTextContent("set allowaccess ping https telnet");
    const reference = within(dialog).getByRole("region", { name: "Reference" });
    expect(reference).toHaveTextContent("Example Firewall Benchmark 9.x v9.1 (Example Publisher)");
    expect(reference).not.toHaveTextContent(/Printed pages|61-62/);                 // dropped
    expect(reference).toHaveTextContent("Level1");
    expect(within(dialog).getByRole("region", { name: "Suggested correction" })).toHaveTextContent("keeping only encrypted access (https, ssh)");
    expect(within(dialog).getByText(/Twin v0 · profile bench-x-subset v1 · assessed .* · assessment #31/)).toBeInTheDocument();
    expect(within(dialog).getByRole("link", { name: "View device in Inventory" })).toHaveAttribute("href", "/inventory");
    await user.click(within(dialog).getByRole("button", { name: "Close compliance result" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    // no recorded correction and no evidence lines each say so, muted
    await user.click(screen.getByRole("button", { name: "Details for EDGE-B 7.2.1" }));
    const d2 = screen.getByRole("dialog");
    expect(within(d2).getByRole("region", { name: "Suggested correction" })).toHaveTextContent("No correction recorded for this check");
    expect(within(within(d2).getByRole("region", { name: "Suggested correction" })).getByText("No correction recorded for this check")).toHaveClass("muted");
    expect(within(d2).getByText("No matching configuration line found")).toBeInTheDocument();
    expect(within(d2).getByRole("region", { name: "Why it doesn't apply" })).toBeInTheDocument();
    expect(d2.querySelector(".mark.mark-na")).toHaveTextContent("–Not applicable");
  });

  it("drawer order: verdict, device and recommendation first; then Why / Evidence / Suggested correction / Reference; criteria folded", async () => {
    backend();
    renderAt();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Details for EDGE-A 4.1.2" }));
    const dialog = screen.getByRole("dialog");
    // header: status + "Fail" + device on one line; the recommendation id and title under it; a Level chip
    const head = dialog.querySelector(".cd-head")!;
    expect(head.querySelector(".cd-verdict-line")).toHaveTextContent(/^.?Fail\s*EDGE-A$/);
    expect(head.querySelector(".cd-rec")).toHaveTextContent(/^4\.1\.2 Encrypted management only$/);
    expect(within(head as HTMLElement).getByText("Level 1")).toHaveClass("chip");
    expect(dialog).not.toHaveTextContent(/Result:\s*Fail/);                                // the duplicated line is gone
    // plain headings, in this order, no ALL-CAPS styling
    expect([...dialog.querySelectorAll("h3")].map((h) => h.textContent)).toEqual(["Why it failed", "Evidence", "Suggested correction", "Reference"]);
    expect(complianceCss).not.toMatch(/\.compliance-drawer h3 \{[^}]*text-transform: uppercase/);
    const reference = within(dialog).getByRole("region", { name: "Reference" });
    expect([...reference.querySelectorAll("dt")].map((d) => d.textContent)).toEqual(["Benchmark", "Recommendation", "Level", "Assessment type", "Source"]);
    // criteria: folded, in words; the raw values one more fold down
    const criteria = dialog.querySelector<HTMLDetailsElement>("details.cd-criteria")!;
    expect(criteria.open).toBe(false);
    const sentence = within(criteria).getByText((_, el) => el?.classList.contains("cd-criteria-text") ?? false);
    expect(sentence).not.toBeVisible();
    await user.click(within(criteria).getByText("Criteria applied"));
    expect(sentence).toBeVisible();
    expect(sentence.textContent).toBe("Checks that no interface allows http or telnet access.");
    expect([...sentence.querySelectorAll("code")].map((c) => c.textContent)).toEqual(["http", "telnet"]);
    const raw = criteria.querySelector<HTMLDetailsElement>("details.cd-raw")!;
    expect(within(raw).getByText("forbidden access")).not.toBeVisible();                // raw table hidden until toggled
    await user.click(within(raw).getByText("Show raw criteria"));
    expect(within(raw).getByText("forbidden access")).toBeVisible();
    // footer stays: provenance, Inventory link, Close
    const footer = dialog.querySelector(".cd-footer")!;
    expect(footer).toHaveTextContent(/Twin v0 · profile bench-x-subset v1 · assessed .* · assessment #31/);
    expect(within(footer as HTMLElement).getByRole("link", { name: "View device in Inventory" })).toBeInTheDocument();
    expect(within(footer as HTMLElement).getByRole("button", { name: "Close" })).toBeInTheDocument();
    // spacing: 20px between sections, one divider style
    expect(complianceCss).toMatch(/\.compliance-drawer \.compliance-drawer-body \{[^}]*gap: 20px;/);
    expect(complianceCss).toMatch(/\.compliance-drawer \.cd-section, \.compliance-drawer \.cd-criteria, \.compliance-drawer \.cd-footer \{[^}]*border-top: 1px solid var\(--line\); padding-top: 20px;/);
  });

  it("an Unknown result explains why it could not be decided; a scoped result shows the scope as a muted chip", async () => {
    backend();
    renderAt();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Details for EDGE-A 4.3.9" }));
    const unknown = screen.getByRole("dialog");
    expect(unknown.querySelector(".cd-verdict-line")).toHaveTextContent(/Unknown\s*EDGE-A/);
    expect(within(unknown).getByRole("region", { name: "Why it couldn't be decided" })).toHaveTextContent("admin-lockout-duration is not stated");
    await user.click(within(unknown).getByRole("button", { name: "Close" }));
    await user.click(screen.getByRole("button", { name: "Details for EDGE-A 7.2.1" }));
    const scoped = screen.getByRole("dialog");
    expect(within(scoped).getByText("Scope: VDOM root")).toHaveClass("chip", "cd-chip-muted");
    expect(scoped.querySelector(".cd-head")).toContainElement(within(scoped).getByText("Scope: VDOM root"));
  });

  it("withholds evidence text when the file no longer matches, and shows the note", async () => {
    const view = assessed();
    const dev = view.status === "assessed" ? view.devices[0] : null!;
    dev.evidence_available = false;
    dev.results[0].evidence = [{ file: "network/configs/edge-a.cfg", line: 41, text: null }];
    dev.results[0].evidence_note = "The configuration file no longer matches the assessed copy; evidence text withheld.";
    backend({ "GET /versions/10/compliance": { body: view } });
    renderAt();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Details for EDGE-A 4.1.2" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText("text withheld")).toBeInTheDocument();
    expect(within(dialog).getByText(/no longer matches the assessed copy/)).toBeInTheDocument();
  });
});

describe("Compliance page: donut hover", () => {
  const segment = (v: string) => document.querySelector<SVGCircleElement>(`.compliance-donut circle.compliance-seg[data-verdict="${v}"]`)!;
  const others = (v: string) => [...document.querySelectorAll(".compliance-seg, .compliance-chart-legend .counter")]
    .filter((el) => !el.matches(`[data-verdict="${v}"], .counter-${v}`));

  it("hovering a segment brightens it and its legend row; hovering a legend row does the same; nothing else changes", async () => {
    backend();
    renderAt();
    const legend = await screen.findByRole("list", { name: "Results by verdict" });
    const row = (name: string) => within(legend).getByRole("button", { name: new RegExp(`^\\d+${name}`) });
    const user = userEvent.setup();
    // the segment's tooltip: its count and label
    expect(segment("pass").querySelector("title")?.textContent).toBe("3 Pass");
    expect(segment("fail").querySelector("title")?.textContent).toBe("1 Fail");
    // segment → segment and legend row
    await user.hover(segment("fail"));
    expect(segment("fail")).toHaveClass("is-hovered");
    expect(row("Fail")).toHaveClass("is-hovered");
    expect(others("fail").some((el) => el.classList.contains("is-hovered"))).toBe(false);   // no dimming, no other highlight
    expect(document.querySelector(".is-dimmed, .is-muted")).toBeNull();
    await user.unhover(segment("fail"));
    expect(document.querySelector(".is-hovered")).toBeNull();
    // legend row → segment and legend row
    await user.hover(row("Pass"));
    expect(segment("pass")).toHaveClass("is-hovered");
    expect(row("Pass")).toHaveClass("is-hovered");
    expect(others("pass").some((el) => el.classList.contains("is-hovered"))).toBe(false);
    await user.unhover(row("Pass"));
    expect(document.querySelector(".is-hovered")).toBeNull();
    // keyboard focus on a legend row highlights too
    act(() => row("Unknown").focus());
    expect(segment("unknown")).toHaveClass("is-hovered");
  });

  it("styles: status tokens only, full saturation, ~10% lighter, a 1px halo in the segment's own colour, instant under reduced motion", () => {
    expect(complianceCss).toMatch(/\.compliance-seg\.seg-pass \{ stroke: var\(--pass\); --seg: var\(--pass\); \}/);
    expect(complianceCss).toMatch(/\.compliance-seg\.seg-fail \{ stroke: var\(--fail\); --seg: var\(--fail\); \}/);
    expect(complianceCss).toMatch(/\.compliance-seg\.is-hovered \{ filter: saturate\(2\) brightness\(1\.1\) drop-shadow\(0 0 1px var\(--seg\)\); \}/);
    expect(complianceCss).toMatch(/\.compliance-seg \{ transition: filter \.15s ease; \}/);
    expect(complianceCss).toMatch(/@media \(prefers-reduced-motion: reduce\) \{\s*\.compliance-seg,[^}]*transition: none;/);
    expect(complianceCss).not.toMatch(/\.compliance-seg:not|:has\(\.is-hovered\)|is-dimmed/);   // nothing dims the others
  });
});

describe("Compliance page: running an assessment", () => {
  it("Assess now posts to the active version with the profile, then shows the new assessment", async () => {
    let posted = 0;
    const calls = backend({
      "GET /versions/10/compliance": { body: notAssessed() },
      "POST /versions/10/compliance": () => { posted += 1; return { status: 201, body: assessed(40) }; },
    });
    renderAt();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Assess now" }));
    expect(await screen.findByText(/assessment #40/)).toBeInTheDocument();
    expect(posted).toBe(1);
    const post = calls.find((c) => c.method === "POST")!;
    expect(post.path).toBe("/versions/10/compliance?profile_id=bench-x-subset");
    expect(await screen.findByRole("list", { name: "Results by verdict" })).toBeInTheDocument();
  });

  it("completes an assessment under StrictMode (double mount) instead of freezing on Assessing…", async () => {
    backend({ "GET /versions/10/compliance": { body: notAssessed() }, "POST /versions/10/compliance": { status: 201, body: assessed(42) } });
    render(<StrictMode><MemoryRouter initialEntries={["/compliance"]}><AuthProvider><App /></AuthProvider></MemoryRouter></StrictMode>);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Assess now" }));
    expect(await screen.findByText(/assessment #42/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Assess again" })).toBeEnabled();
    expect(screen.queryByRole("button", { name: "Assessing…" })).not.toBeInTheDocument();
    expect(screen.getByRole("list", { name: "Results by verdict" })).toBeInTheDocument();
  });

  it("keeps the previous results visible, labelled, while a new attempt runs", async () => {
    let release!: (r: Route) => void;
    const pending = new Promise<Route>((resolve) => { release = resolve; });
    backend({ "POST /versions/10/compliance": () => pending });
    renderAt();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Assess again" }));
    expect(screen.getByText("Previous assessment shown while the new attempt runs")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Assessing…" })).toBeDisabled();
    expect(screen.getByText(/assessment #31/)).toBeInTheDocument();
    await act(async () => { release({ status: 201, body: assessed(41) }); });
    expect(await screen.findByText(/assessment #41/)).toBeInTheDocument();
    expect(screen.queryByText("Previous assessment shown while the new attempt runs")).not.toBeInTheDocument();
  });

  it("a failed attempt is exposed as the latest; the earlier success is only reachable as history, under a banner", async () => {
    let state: "ok" | "failed" = "ok";
    backend({
      "GET /versions/10/compliance": () => ({ body: state === "ok" ? assessed() : failed(32, 31) }),
      "POST /versions/10/compliance": () => { state = "failed"; return { status: 422, body: { detail: "The assessment could not be completed: AnalysisError: Package file is missing: assets.json" } }; },
      "GET /compliance/assessments/31": { body: assessed(31) },
    });
    renderAt();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Assess again" }));
    const band = (await screen.findByText(/The latest assessment attempt failed/)).closest(".notice") as HTMLElement;
    expect(band).toHaveAttribute("role", "alert");
    expect(screen.getAllByRole("alert")).toHaveLength(1);                                       // the 422 is not reported twice
    expect(band).toHaveTextContent(/\): Package file is missing: assets\.json\./);   // no exception class on screen
    expect(band).toHaveTextContent("It is historical, not current.");
    expect(screen.queryByRole("list", { name: "Results by verdict" })).not.toBeInTheDocument();   // no results shown as current
    await user.click(within(band).getByRole("button", { name: "View historical result" }));
    const banner = await screen.findByRole("note", { name: "Historical assessment" });
    expect(banner).toHaveTextContent("Historical assessment #31");
    expect(banner).toHaveTextContent("not the current state of twin v0");
    expect(screen.getByRole("list", { name: "Results by verdict" })).toBeInTheDocument();
    await user.click(within(banner).getByRole("button", { name: "Back to current" }));
    expect(screen.getByText(/The latest assessment attempt failed/)).toBeInTheDocument();
    expect(screen.queryByRole("note", { name: "Historical assessment" })).not.toBeInTheDocument();
  });

  it("a failed latest attempt without any earlier success says so", async () => {
    backend({ "GET /versions/10/compliance": { body: failed(32, null) } });
    renderAt();
    expect(await screen.findByText(/No earlier assessment of this version exists/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "View historical result" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Assess now" })).toBeEnabled();
  });

  it("renders a historical assessment from its own stored profile, not today's profile", async () => {
    const today = { ...PROFILE, version: 2, name: "Bench X 9.1 — revised", recommendations: PROFILE.recommendations.slice(0, 1) };
    const stored = assessed(31, { profile_note: "Historical: assessed with profile version 1; the catalogue now holds version 2. Details shown are the ones recorded at assessment time." });
    backend({ "GET /compliance/profiles": { body: [today] }, "GET /versions/10/compliance": { body: failed(32, 31) }, "GET /compliance/assessments/31": { body: stored } });
    renderAt();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "View historical result" }));
    const scope = await screen.findByRole("region", { name: "Assessment scope" });
    expect(within(scope).getByText(/Bench X 9\.1 — selected items/)).toBeInTheDocument();   // the stored v1 profile
    expect(within(scope).getByText(/\(v1\)/)).toBeInTheDocument();
    expect(within(scope).getByText(/3 selected/)).toBeInTheDocument();                       // three as applied, not today's one
    expect(screen.getByText(/Historical: assessed with profile version 1/)).toBeInTheDocument();
    expect(screen.getByRole("note", { name: "Historical assessment" })).toHaveTextContent("Historical assessment #31");
  });
});

describe("Compliance page: versions and late answers", () => {
  it("shows the version's own latest assessment, never another version's: new version → Not assessed, rollback → its own result", async () => {
    let active = twin(10, 0);
    backend({
      "GET /snapshots/1/overview": () => ({ body: overview(active) }),
      "GET /versions/11/compliance": { body: notAssessed({ id: 11, number: 1, snapshot_id: 1, active: true }) },
    });
    const { unmount } = renderAt();
    expect(await screen.findByText(/assessment #31/)).toBeInTheDocument();
    unmount();
    active = twin(11, 1);                                   // Apply created v1
    const second = renderAt();
    expect(await screen.findByText(/Twin v1 has not been assessed/)).toBeInTheDocument();
    expect(screen.queryByText(/assessment #31/)).not.toBeInTheDocument();
    second.unmount();
    active = twin(10, 0);                                   // rollback to v0: its own assessment again
    renderAt();
    expect(await screen.findByText(/assessment #31/)).toBeInTheDocument();
  });

  it("discards a slow answer for a previously selected snapshot and a slow POST after a profile switch", async () => {
    let releaseOld!: (r: Route) => void;
    const old = new Promise<Route>((resolve) => { releaseOld = resolve; });
    const other = { ...PROFILE, id: "bench-y", name: "Bench Y" };
    let releasePost!: (r: Route) => void;
    const slowPost = new Promise<Route>((resolve) => { releasePost = resolve; });
    backend({
      "GET /compliance/profiles": { body: [PROFILE, other] },
      "GET /versions/10/compliance?profile_id=bench-x-subset": () => old,
      "GET /versions/10/compliance?profile_id=bench-y": { body: notAssessed() },
      "POST /versions/10/compliance?profile_id=bench-y": () => slowPost,
      "GET /versions/20/compliance?profile_id=bench-x-subset": { body: notAssessed({ id: 20, number: 0, snapshot_id: 2, active: true }) },
    });
    renderAt();
    const user = userEvent.setup();
    expect(await screen.findByText("Loading the compliance results…")).toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: "Assessment profile" }), "bench-y");
    expect(await screen.findByText(/Not assessed\./)).toBeInTheDocument();
    await act(async () => { releaseOld({ body: assessed(77) }); });     // late answer for the old profile
    expect(screen.queryByText(/assessment #77/)).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Assess now" }));
    expect(screen.getByRole("button", { name: "Assessing…" })).toBeDisabled();
    await user.selectOptions(screen.getByRole("combobox", { name: "Assessment profile" }), "bench-x-subset");   // switch while the POST is in flight
    await act(async () => { releasePost({ status: 201, body: assessed(78) }); });
    expect(screen.queryByText(/assessment #78/)).not.toBeInTheDocument();  // never shown under the other profile
    await user.selectOptions(screen.getByRole("combobox", { name: "Assessment profile" }), "bench-y");
    expect(await screen.findByText(/Not assessed\./)).toBeInTheDocument();  // re-read from the backend, not from the stale POST
  });

  it("switching snapshot shows the other snapshot's active version only", async () => {
    backend();
    renderAt();
    const user = userEvent.setup();
    expect(await screen.findByText(/assessment #31/)).toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: /snapshot/i }), "2");
    expect(await screen.findByText(/Not assessed\./)).toBeInTheDocument();
    expect(screen.queryByText(/assessment #31/)).not.toBeInTheDocument();
  });

  it("reports load failures with Retry and never fabricates a state", async () => {
    let fail = true;
    backend({ "GET /versions/10/compliance": () => (fail ? { status: 500, body: { detail: "boom" } } : { body: assessed() }) });
    renderAt();
    const user = userEvent.setup();
    expect(await screen.findByText(/Could not load the compliance results/)).toBeInTheDocument();
    fail = false;
    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText(/assessment #31/)).toBeInTheDocument();
  });
});

describe("Compliance page: firmware verification", () => {
  it("shows the profile's coverage label, per-control compatibility and readable per-setting criteria", async () => {
    const fwProfile = { ...PROFILE, id: "bench-x-fw6", name: "Bench X controls — Firmware 6", version: 2,
      applies_to: { ...PROFILE.applies_to, min_version: "6.0.0", max_version_exclusive: "6.1.0",
                    basis: "Selected controls applied to firmware 6.0.3. Source benchmark targets newer firmware; compatibility verified per supported control." },
      firmware_verification: { firmware: "Firmware 6", method: "Checked against the vendor's 6.0 CLI reference.",
        controls: { "4.1.2": { status: "verified", documents: ["https://example.org/fw6/interface"], finding: "allowaccess lists http and telnet." } },
        not_assessed: { "9.9": "setting not documented for this firmware" } } };
    const view = assessed(31, { profile: fwProfile, profile_id: fwProfile.id, profile_version: 2 });
    backend({ "GET /compliance/profiles": { body: [fwProfile] }, "GET /versions/10/compliance": { body: view } });
    renderAt();
    await screen.findByRole("button", { name: "Assess again" });
    const scope = screen.getByRole("region", { name: "Assessment scope" });
    expect(within(scope).getByText(/compatibility verified per supported control/)).toBeInTheDocument();
    expect(within(scope).getByText(/It is not a full benchmark compliance assessment/)).not.toBeVisible();
    expect(within(scope).getByText(/assessment #31 · profile bench-x-fw6 v2/)).not.toBeVisible();
    await userEvent.click(within(scope).getByText("Assessment method and source"));
    expect(within(scope).getByText(/It is not a full benchmark compliance assessment/)).toBeVisible();
    expect(within(scope).getByText(/assessment #31 · profile bench-x-fw6 v2/)).toBeVisible();
    expect(within(scope).getByText("Not assessed on Firmware 6: 9.9 (setting not documented for this firmware).")).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Details for EDGE-A 4.1.2" }));
    const reference = within(screen.getByRole("dialog")).getByRole("region", { name: "Reference" });
    expect(reference).toHaveTextContent("Firmware compatibilityVerified for Firmware 6: allowaccess lists http and telnet.");
    expect(within(reference).getByRole("link", { name: "vendor documentation" })).toHaveAttribute("href", "https://example.org/fw6/interface");
  });
});

describe("Inventory links", () => {
  const inventoryRoutes: Routes = {
    "GET /snapshots/1/topology": { body: baselineTopology({ devices: [
      { id: "edge-a", name: "EDGE-A", batfish_name: "edge-a", kind: "network_device", role: "firewall", zone: null, ip: null, interfaces: ["port1"] },
      { id: "host-1", name: "HOST-1", batfish_name: "host-1", kind: "endpoint", role: "user_pc", zone: "Users", ip: "10.9.9.9", interfaces: ["Gi0/0"] },
      { id: "core-sw", name: "CORE-SW", batfish_name: "core-sw", kind: "network_device", role: "switch", zone: null, ip: null, interfaces: ["Gi0/1"] },
    ], links: [] }) },
    "GET /snapshots/1/evidence": { body: { snapshot_id: 1, services: null, interfaces: null, note: "Recorded observations from the uploaded package. They are not live status." } },
  };

  it("no compliance banner or column in the devices table; the device panel shows the line and links to the page filtered to that device", async () => {
    // Two profiles; the page's default would be the FIRST one. The link must retain the profile that produced the result.
    const other = { ...PROFILE, id: "bench-y", name: "Bench Y" };
    const calls = backend({ ...inventoryRoutes, "GET /compliance/profiles": { body: [other, PROFILE] },
                            "GET /versions/10/compliance?profile_id=bench-y": { body: notAssessed() } });
    renderAt("/inventory");
    const user = userEvent.setup();
    const rows = await screen.findAllByRole("row");
    expect(within(rows[0]).getAllByRole("columnheader").map((h) => h.textContent))
      .toEqual(["Device", "Type", "Zone", "IP", "Interfaces", "Findings"]);           // no Compliance column
    await waitFor(() => expect(calls.some((c) => c.path === "/versions/10/compliance")).toBe(true));
    expect(screen.queryByText(/Compliance shown/)).toBeNull();                       // no banner
    expect(screen.queryByRole("link", { name: /choose another profile/ })).toBeNull();
    const table = rows[0].closest("table")!;
    expect(table).not.toHaveTextContent(/Pass 1|Not assessed|Compliance/);
    await user.click(screen.getByRole("button", { name: "HOST-1" }));
    expect(screen.getByRole("complementary", { name: "Device HOST-1" })).toHaveTextContent("Not assessed — endpoint stand-in");
    await user.click(screen.getByRole("button", { name: "EDGE-A" }));
    const panel = screen.getByRole("complementary", { name: "Device EDGE-A" });
    expect(panel).toHaveTextContent("Pass 1 · Fail 1 · Unknown 1");
    const link = within(panel).getByRole("link", { name: "View compliance" });
    expect(link).toHaveAttribute("href", "/compliance?device=edge-a&profile=bench-x-subset");   // the assessed profile
    await user.click(link);
    expect(await screen.findByText(/Showing 3 of 6 results/)).toBeInTheDocument();   // filtered to EDGE-A once
    expect(screen.getByRole("combobox", { name: "Device" })).toHaveValue("edge-a");
    expect(screen.getByRole("combobox", { name: "Assessment profile" })).toHaveValue("bench-x-subset");   // not the default
    expect(calls.some((c) => c.path === "/versions/10/compliance?profile_id=bench-x-subset")).toBe(true);
    expect(calls.some((c) => c.path === "/versions/10/compliance?profile_id=bench-y")).toBe(false);
    expect(visibleText()).not.toMatch(FORBIDDEN_ON_SCREEN);
  });

  it("follows an in-place change of the active version without unmounting Inventory or any analysis run", async () => {
    twinPollSettings.intervalMs = 10;
    let polls = 0;
    let release = false;   // v0 is served until the test has read v0's line in the device panel
    backend({ ...inventoryRoutes,
      // v0 (id 10) still "updating" so the context polls; once released: v1 (id 11), never analysed
      "GET /snapshots/1/overview": () => { polls++; return { body: overview(release ? twin(11, 1, "not_analysed") : twin(10, 0, "updating")) }; },
      "GET /versions/11/compliance": { body: notAssessed({ id: 11, number: 1, snapshot_id: 1, active: true }) },
    });
    renderAt("/inventory");
    const user = userEvent.setup();
    const row = (await screen.findAllByRole("row")).find((r) => r.textContent?.includes("EDGE-A"))!;
    await user.click(within(row).getByRole("button", { name: "EDGE-A" }));
    const panel = screen.getByRole("complementary", { name: "Device EDGE-A" });
    expect(await within(panel).findByText(/Pass 1 · Fail 1 · Unknown 1/)).toBeInTheDocument();   // v0's own assessment
    release = true;
    const table = row.closest("table")!;
    expect((await screen.findAllByText(/Twin v1 not assessed yet/, {}, { timeout: 3000 })).length).toBeGreaterThan(0);
    expect(document.body.contains(table)).toBe(true);                     // same Inventory instance, no remount
    expect(screen.queryByText("Pass 1 · Fail 1 · Unknown 1")).not.toBeInTheDocument();   // v0's summary is gone
    expect(polls).toBeGreaterThanOrEqual(2);
  });

  it("says when the active version is not assessed or its latest attempt failed, and degrades when the call fails", async () => {
    const user = userEvent.setup();
    const openEdge = async () => { await user.click(await screen.findByRole("button", { name: "EDGE-A" }));
      return screen.getByRole("complementary", { name: "Device EDGE-A" }); };
    backend({ ...inventoryRoutes, "GET /versions/10/compliance": { body: notAssessed() } });
    const first = renderAt("/inventory");
    expect(await within(await openEdge()).findByText(/Twin v0 not assessed yet/)).toBeInTheDocument();
    first.unmount(); vi.restoreAllMocks();
    backend({ ...inventoryRoutes, "GET /versions/10/compliance": { body: failed(32, 31) } });
    const second = renderAt("/inventory");
    expect(await within(await openEdge()).findByText(/Latest assessment failed/)).toBeInTheDocument();
    second.unmount(); vi.restoreAllMocks();
    backend({ ...inventoryRoutes, "GET /versions/10/compliance": { status: 500, body: { detail: "x" } } });
    renderAt("/inventory");
    expect(await within(await openEdge()).findByText(/Compliance unavailable/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "EDGE-A" })).toBeInTheDocument();      // the rest of Inventory still works
  });
});


describe("Compliance profile refresh persistence", () => {
  it("restores the selected profile and its saved results after page memory is lost", async () => {
    const other = { ...PROFILE, id: "second-profile", name: "FortiGate selected profile" };
    backend({
      "GET /compliance/profiles": { body: [PROFILE, other] },
      "GET /versions/10/compliance?profile_id=bench-x-subset": { body: assessed() },
      "GET /versions/10/compliance?profile_id=second-profile": { body: assessed(55, { profile: other, profile_id: other.id }) },
    });
    const first = renderAt();
    await screen.findByRole("button", { name: "Assess again" });
    await userEvent.selectOptions(screen.getByRole("combobox", { name: "Assessment profile" }), other.id);
    await screen.findByText(/assessment #55/);
    expect(window.localStorage.getItem("twinsight.compliance.profile:1:1")).toBe(other.id);
    first.unmount();
    clearPageMemory(); // a full browser refresh loses module memory, but keeps localStorage
    renderAt();
    await screen.findByText(/assessment #55/);
    expect(screen.getByRole("combobox", { name: "Assessment profile" })).toHaveValue(other.id);
    expect(screen.getByRole("list", { name: "Results by verdict" })).toBeInTheDocument();
  });
});
