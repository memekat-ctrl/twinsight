/** Overview phase 4: the compact stepper, the results strip, Latest findings beside the map, and a header that fits
 * down to 1024px. Renamed devices, addresses and requirement IDs throughout (none from the demo packages). */
import { render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import topbarCss from "../components/topbarFit.css?raw";
import homeCss from "../pages/home/home.css?raw";
import { App } from "../App";
import type { Finding, Overview, RunStatus } from "../api/types";
import { AuthProvider } from "../auth/AuthContext";
import { FINDING_BADGE, FINDING_TYPE, findingBadge } from "../pages/home/format";
import { flowAddresses, latestOpen, percentText, resultsSummary } from "../pages/home/results";
import { fakeBackend, type Route } from "./fakeBackend";

// The map draws on a canvas, which jsdom does not have; its drawing is tested in miniMap.test.tsx.
vi.mock("../pages/network/MiniNetworkMap", () => ({ default: () => <div data-testid="mini-map" /> }));

const USER = { id: 4, email: "reviewer@example.com", role: "analyst" };
const snapshot = { id: 3, name: "Harbour campus r2", company_label: null, synthetic: true, status: "ready", uploaded_at: "2026-12-01T09:00:00" };
const detail = { ...snapshot, package_check: { result: "ready", summary: { devices: 9 }, issues: [] } };
const runInfo = (id: number, status: RunStatus = "done") => ({ id, status, started_at: "2026-12-01T09:00:00",
  finished_at: status === "done" ? "2026-12-01T09:02:00" : null, error: null, parse_gate: null });

function overview(extra: Partial<Overview> = {}): Overview {
  return {
    snapshot: { id: 3, name: snapshot.name, company_label: null, synthetic: true, status: "ready" },
    package_check: { result: "ready", summary: { devices: 9 }, errors: 0, warnings: 0 },
    runs_total: 1, latest_run: runInfo(31), results_run: runInfo(31),
    requirements: { total: { pass: 4, fail: 7, unknown: 2 }, by_kind: {}, coverage: {}, projected_pass: 1 },
    findings: { total: 8, open: 7, by_type: {}, latest: [] },
    note: null,
    ...extra,
  } as Overview;
}

const finding = (id: number, over: Partial<Finding> = {}): Finding => ({ id, run_id: 31, type: "missing_route", title: `Finding ${id}`,
  summary: "s", device: `harbour-r${id}`, grouping_key: null, review_status: "open", requirement_codes: [`HB-${id}`], ...over });

function backend(ov: Overview, routes: Record<string, Route | (() => Route)> = {}) {
  return fakeBackend({ "GET /auth/me": { body: USER }, "GET /snapshots": { body: [snapshot] },
    "GET /snapshots/3/overview": { body: ov }, "GET /snapshots/3": { body: detail },
    "GET /runs/31": { body: { ...runInfo(31), snapshot_id: 3, kind: "original" } }, ...routes });
}
const renderHome = () => render(<MemoryRouter initialEntries={["/"]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
const stepOf = (name: string) => within(screen.getByRole("list", { name: "Progress" })).getByText(name).closest("li")!;

/* ------------------------------------------------------------------ stepper */
describe("the stepper: one row, the same steps and states as before", () => {
  it("analysed with open findings: Upload, Check and Analyse done, Review current (accent)", async () => {
    backend(overview());
    renderHome();
    const progress = await screen.findByRole("list", { name: "Progress" });
    expect(progress).toHaveClass("home-stepper");
    expect(within(progress).getAllByRole("listitem").map((li) => li.querySelector("strong")!.textContent))
      .toEqual(["Upload", "Check", "Analyse", "Review"]);
    for (const name of ["Upload", "Check", "Analyse"]) expect(stepOf(name)).toHaveClass("step-done");
    expect(stepOf("Review")).toHaveClass("step-current");
    expect(stepOf("Review")).toHaveAttribute("aria-current", "step");
    expect(stepOf("Review")).toHaveTextContent("7 open findings to review");
    expect(progress.querySelectorAll("[aria-current]")).toHaveLength(1);
    expect(homeCss).toMatch(/\.step-current \.stepper-num \{[^}]*background: var\(--accent\)/);
    expect(homeCss).toMatch(/\.step-current \.stepper-text strong \{ color: var\(--accent\); \}/);
  });

  it("not analysed yet: Analyse is the current step, Review later", async () => {
    backend(overview({ latest_run: null, results_run: null, requirements: null, findings: null, runs_total: 0 }));
    renderHome();
    await screen.findByRole("list", { name: "Progress" });
    expect(stepOf("Analyse")).toHaveAttribute("aria-current", "step");
    expect(stepOf("Review")).toHaveClass("step-todo");
    expect(screen.queryByRole("heading", { name: /Results of run/ })).toBeNull();
    expect(screen.queryByRole("heading", { name: "Latest findings" })).toBeNull();
  });

  it("an analysis running: the Analysing step spins (and stops spinning under reduced motion)", async () => {
    backend(overview({ latest_run: runInfo(32, "running"), results_run: runInfo(31) }),
      { "GET /runs/32": { body: { ...runInfo(32, "running"), snapshot_id: 3, kind: "original" } } });
    renderHome();
    await screen.findByRole("list", { name: "Progress" });
    expect(stepOf("Analysing")).toHaveClass("step-running");
    expect(homeCss).toMatch(/prefers-reduced-motion: reduce\)[\s\S]*\.step-running \.stepper-num::after[^{]*\{ animation: none; \}/);
  });

  it("a blocked package: Check needs attention", async () => {
    backend(overview({ snapshot: { id: 3, name: snapshot.name, company_label: null, synthetic: true, status: "blocked" },
      latest_run: null, results_run: null, requirements: null, findings: null }));
    renderHome();
    await screen.findByRole("list", { name: "Progress" });
    expect(stepOf("Check")).toHaveClass("step-problem");
    expect(stepOf("Check").querySelector(".stepper-num")).toHaveTextContent("!");
  });
});

/* ------------------------------------------------------------------ results strip */
describe("the results strip", () => {
  it("counts: projected passes stay apart, the percentage counts confirmed passes only and never rounds up", () => {
    const s = resultsSummary(overview())!;
    expect(s).toEqual({ total: 13, passed: 3, projected: 1, failed: 7, unknown: 2, open: 7, percent: "23%" });   // 3/13 = 23.07
    const withCounts = resultsSummary(overview({ active_version: { id: 1, number: 2, parent_id: null, candidate_id: null, created_at: "x",
      state: "ready", counts: { passed: 199, projected_passes: 0, failed: 1, unknown: 0 } } }))!;
    expect(withCounts.percent).toBe("99%");                                    // 99.5% is not "100%" while one fails
    expect(percentText(1, 300)).toBe("<1%");
    expect(percentText(0, 5)).toBe("0%");
    expect(percentText(0, 0)).toBeNull();
    expect(resultsSummary(overview({ requirements: null }))).toBeNull();
  });

  it("one row: the lilac percentage, the bar (no label of its own), the count chips; the run and time as a small header", async () => {
    backend(overview(), { "GET /runs/31/findings": { body: [] } });
    renderHome();
    const strip = (await screen.findByRole("heading", { name: "Results of run #31" })).closest("section")!;
    expect(strip.querySelector(".results-strip-head")?.textContent).toBe("Results of run #31");   // no finished time
    const row = strip.querySelector<HTMLElement>(".results-row")!;
    expect(row.querySelector(".results-percent")).toHaveTextContent("23%");
    expect(row.querySelector(".results-line")).toHaveTextContent("23% requirements passed");
    expect(within(strip).queryByText("Requirements passed")).toBeNull();          // no visible label beside the bar
    const bar = within(row).getByRole("group", { name: "Requirements passed" });   // still named for screen readers
    const segments = within(bar).getAllByRole("img");
    expect(segments.map((s) => s.getAttribute("aria-label")))
      .toEqual(["3 passed", "1 projected pass", "7 failed", "2 unknown or not tested"]);
    expect(segments.map((s) => s.getAttribute("class"))).toEqual(["bar-pass", "bar-projected", "bar-fail", "bar-unknown"]);
    // widths in proportion, laid end to end across the whole bar
    const widths = segments.map((s) => Number(s.getAttribute("width")));
    expect(widths.map((w) => Math.round(w * 13))).toEqual([300, 100, 700, 200]);
    expect(Number(segments[3].getAttribute("x")) + widths[3]).toBeCloseTo(100);
    const counts = within(row).getByRole("list", { name: "Counts" });
    expect(within(counts).getAllByRole("listitem").map((li) => li.textContent))
      .toEqual(["3 passed", "1 projected pass", "7 failed", "2 unknown", "7 open findings"]);
    expect([...counts.querySelectorAll("strong")].map((b) => b.textContent)).toEqual(["3", "1", "7", "2", "7"]);   // numbers bold
    expect(counts.querySelector(".chip, .results-chip")).toBeNull();                 // plain text, not chips
    expect(homeCss).toMatch(/\.results-counts li \+ li::before \{[^}]*width: 1px;[^}]*background: var\(--line\);/);   // thin pipes
    // each count on one line: the number large, bold and coloured, its word in --text right beside it
    expect([...counts.querySelectorAll("li")].map((li) => li.className.replace("results-count ", "")))
      .toEqual(["count-pass", "count-projected", "count-fail", "count-unknown", "count-open"]);
    expect([...counts.querySelectorAll("li")].every((li) => li.firstElementChild?.matches("strong.count-num")
      && li.lastElementChild?.matches("span.count-word"))).toBe(true);
    expect(homeCss).not.toMatch(/\.results-counts li \{[^}]*flex-direction: column;/);   // not stacked
    expect(homeCss).toMatch(/\.results-counts li \{[^}]*display: flex; align-items: baseline;/);
    expect(homeCss).toMatch(/\.results-counts \.count-num \{[^}]*font-size: 1\.5rem; font-weight: 700;/);
    expect(homeCss).toMatch(/\.results-counts \.count-word \{ font-size: 1rem; color: var\(--text\); \}/);
    // coloured by meaning: passed green, failed red, open findings amber
    expect(homeCss).toMatch(/\.count-pass \.count-num \{ color: var\(--pass\); \}/);
    expect(homeCss).toMatch(/\.count-fail \.count-num \{ color: var\(--fail\); \}/);
    expect(homeCss).toMatch(/\.count-open \.count-num \{ color: var\(--warn\); \}/);
    // the counts take about 38% of the row (but never less than they need); the bar takes what is left
    expect(homeCss).toMatch(/\.results-counts \{[^}]*flex: 0 0 38%; min-width: max-content;/);
    expect(homeCss).toMatch(/\.results-bar \{[^}]*flex: 1 1 200px;/);
    expect(homeCss).toMatch(/\.results-line \{[^}]*flex: none;/);   // the percentage block keeps its size, on the left
    expect(row.firstElementChild).toBe(row.querySelector(".results-line"));
    expect(homeCss).toMatch(/\.results-label \{ color: var\(--accent\); font-size: 1\.1rem; \}/);
    expect(strip.querySelectorAll(".results-row")).toHaveLength(1);
    expect(homeCss).toMatch(/\.results-percent \{ color: var\(--accent\);/);
  });

  it("unknown appears only when there is any: no grey segment and no unknown chip", async () => {
    backend(overview({ requirements: { total: { pass: 5, fail: 1, unknown: 0 }, by_kind: {}, coverage: {} },
      findings: { total: 1, open: 1, by_type: {}, latest: [] } }), { "GET /runs/31/findings": { body: [] } });
    renderHome();
    const strip = (await screen.findByRole("heading", { name: "Results of run #31" })).closest("section")!;
    expect(strip.querySelector(".results-percent")).toHaveTextContent("83%");
    expect(within(strip).getAllByRole("img").map((s) => s.getAttribute("aria-label"))).toEqual(["5 passed", "1 failed"]);
    expect(within(strip).getByRole("list", { name: "Counts" }).textContent).not.toMatch(/unknown|projected/);
    expect(strip).toHaveTextContent("1 open finding");
  });
});

/* ------------------------------------------------------------------ latest findings */
describe("Latest findings beside the map", () => {
  const all = [
    finding(401), finding(402, { type: "policy_deny" }), finding(403, { review_status: "closed" }),
    finding(404, { type: "missing_vlan" }), finding(405, { type: "broad_rule", requirement_codes: [] }),
    finding(406, { type: "service_stopped" }), finding(407), finding(408, { review_status: "closed" }), finding(409),
  ];
  const evidence = (id: number) => (id === 405 ? {} : { flow: { src: `172.31.${id - 400}.10`, dst: "192.0.2.80", protocol: "tcp", port: 8443 } });

  it("selection: open only, newest first, at most five; addresses only when both were recorded", () => {
    expect(latestOpen(all).map((f) => f.id)).toEqual([409, 407, 406, 405, 404]);
    expect(latestOpen(all.slice(0, 2)).map((f) => f.id)).toEqual([402, 401]);
    expect(flowAddresses({ flow: { src: "10.9.9.1", dst: "10.9.9.2" } })).toEqual({ src: "10.9.9.1", dst: "10.9.9.2" });
    expect(flowAddresses({ flow: { src: "10.9.9.1" } })).toBeNull();
    expect(flowAddresses({})).toBeNull();
    expect(flowAddresses(null)).toBeNull();
  });

  it("badges are shorter names for the existing finding types only", () => {
    expect(Object.keys(FINDING_BADGE).sort()).toEqual(Object.keys(FINDING_TYPE).sort());
    expect(findingBadge("missing_route")).toBe("Missing route");
    expect(findingBadge("missing_vlan")).toBe("VLAN missing");
    expect(findingBadge("some_future_type")).toBe("some_future_type");
  });

  it("lists the five newest open findings as links to their alerts, with mono chips, and View all findings", async () => {
    const device = (name: string, role: string | null) => ({ id: name, name, batfish_name: name, kind: "network_device", role, zone: null, ip: null, interfaces: [] });
    const routes: Record<string, Route> = { "GET /runs/31/findings": { body: all },
      // the run's topology: roles for two devices, none recorded for harbour-r407, harbour-r405 not in it at all
      "GET /snapshots/3/topology": { body: { snapshot_id: 3, devices: [device("harbour-r409", "router"), device("harbour-r404", "switch"),
        device("harbour-r407", null)], links: [], zones: [], markers_run: null, requirement_counts: null, markers: [], note: null } } };
    for (const f of all) routes[`GET /findings/${f.id}`] = f.id === 406 ? { status: 500, body: { detail: "x" } } : { body: { ...f, evidence: evidence(f.id) } };
    const calls = backend(overview(), routes);
    renderHome();
    const list = await screen.findByRole("list", { name: "Open findings, newest first" });
    const links = within(list).getAllByRole("link");
    expect(links.map((a) => a.getAttribute("href"))).toEqual(["/alerts/409", "/alerts/407", "/alerts/406", "/alerts/405", "/alerts/404"]);
    expect(links[0].querySelector(".home-finding-type")).toHaveTextContent("Missing route");
    expect(links[0].querySelector(".home-finding-device")).toHaveTextContent("harbour-r409");
    expect([...links[0].querySelectorAll(".chip")].map((c) => c.textContent)).toEqual(["172.31.9.10 → 192.0.2.80", "HB-409"]);
    expect(links[0].querySelector(".home-finding-type")).toHaveClass("badge", "tone-fail");
    expect(links[0].querySelectorAll(".chip")).toHaveLength(2);                        // the address pair and the requirement
    expect(links[2]).toHaveTextContent("Service stopped");                             // its detail failed: kept, no address
    expect(links[2].querySelector(".home-finding-type")).toHaveClass("tone-fail");    // a recorded failure: red, as on the map
    expect(links[3].querySelector(".home-finding-type")).toHaveClass("tone-warn");    // a broad rule: amber, as on the map
    expect(links[2]).not.toHaveTextContent("→");
    expect(links[3]).toHaveTextContent("Broad rule");                                  // no flow recorded: no address chip
    expect(links[3].querySelectorAll(".chip")).toHaveLength(0);
    expect(links[4]).toHaveTextContent("VLAN missing");
    // the device's role, from the run's own topology, under its name; none shown when the topology has none
    await waitFor(() => expect(links[0].querySelector(".home-finding-role")).toHaveTextContent("Router"));
    expect(links[4].querySelector(".home-finding-role")).toHaveTextContent("Switch");
    expect(links[1].querySelector(".home-finding-role")).toBeNull();
    expect(links[3].querySelector(".home-finding-role")).toBeNull();
    // hover: the raised surface only — no lilac edge or other colour
    expect(homeCss).toMatch(/\.home-finding:hover, \.home-page \.home-finding:focus-visible \{ background: var\(--surface-raised\); \}/);
    expect(homeCss).not.toMatch(/\.home-finding:hover[^{]*\{[^}]*(box-shadow|accent|border)/);
    expect(within(list).queryByText(/harbour-r40[38]/)).toBeNull();                    // closed findings are left out
    expect(calls.some((c) => c.path === "/findings/402" || c.path === "/findings/401")).toBe(false);   // only the five shown
    const panel = list.closest("section")!;
    expect(within(panel).getByRole("link", { name: "View all findings" })).toHaveAttribute("href", "/alerts");
    expect(panel.parentElement).toHaveClass("home-row");
    expect(panel.previousElementSibling).toHaveClass("home-map");                     // the map first, the findings beside it
    expect(within(panel.previousElementSibling as HTMLElement).queryByText(/Analysis replay|Run #/)).toBeNull();
    // chips wrap inside the row, never scroll sideways
    expect(homeCss).toMatch(/\.home-finding-chips \{[^}]*flex-wrap: wrap;/);
    expect(homeCss).toMatch(/\.home-finding-list \{[^}]*overflow-x: hidden;/);
    expect(homeCss).not.toMatch(/\.home-finding \{[^}]*margin: 0 -6px/);
    expect(homeCss).toMatch(/\.home-row \{[^}]*grid-template-columns: minmax\(0, 2fr\) minmax\(0, 1fr\)/);
    expect(homeCss).toMatch(/@media \(max-width: 1000px\) \{ \.home-page \.home-row \{ grid-template-columns: minmax\(0, 1fr\); \} \}/);
    // side by side the map sets the height (at least 520px); a longer list scrolls inside its own panel
    expect(homeCss).toMatch(/@media \(min-width: 761px\) \{ \.home-page \.home-map \{ min-height: 520px; \} \}/);
    expect(homeCss).toMatch(/@media \(min-width: 1001px\) \{\s*\.home-page \.home-findings \{ contain: size; \}\s*\.home-page \.home-finding-list \{[^}]*overflow-y: auto;/);
  });

  it("no open findings: no request, a plain sentence, View all findings still there", async () => {
    const calls = backend(overview({ findings: { total: 2, open: 0, by_type: {}, latest: [] } }));
    renderHome();
    expect(await screen.findByText("No open findings in this run.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "View all findings" })).toHaveAttribute("href", "/alerts");
    expect(calls.some((c) => c.path === "/runs/31/findings")).toBe(false);
  });
});

/* ------------------------------------------------------------------ header */
describe("the header fits down to 1024px", () => {
  const rules = topbarCss.replace(/\/\*[\s\S]*?\*\//g, "");
  it("the snapshot selector is the only part that shrinks (ellipsis); the other controls keep their size", () => {
    const wide = rules.match(/@media \(min-width: 761px\) \{([\s\S]*)\}\s*$/)?.[1] ?? "";
    expect(wide).toMatch(/\.topbar > \* \{ flex-shrink: 0; \}/);
    expect(wide).toMatch(/\.topbar > \.snapshot-select \{[^}]*flex: 0 1 auto;[^}]*min-width: 0;[^}]*text-overflow: ellipsis;/);
    expect(wide).toMatch(/\.topbar > \.snapshot-select \{[^}]*white-space: nowrap;/);
  });

  it("the full snapshot name stays available in the selector's tooltip", async () => {
    const long = { ...snapshot, name: "Harbour campus r2 with a very long name that a 1024px header cuts short", company_label: "Port Authority" };
    fakeBackend({ "GET /auth/me": { body: USER }, "GET /snapshots": { body: [long] },
      "GET /snapshots/3/overview": { body: overview({ latest_run: null, results_run: null, requirements: null, findings: null }) },
      "GET /snapshots/3": { body: detail } });
    renderHome();
    const select = await screen.findByRole("combobox", { name: "Snapshot" });
    expect(select).toHaveAttribute("title", `Port Authority · ${long.name}`);
    expect(screen.getByRole("button", { name: "Upload a network package" })).toBeInTheDocument();
  });
});
