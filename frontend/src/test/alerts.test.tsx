/** Alerts and Finding detail: real data from the named run, consistent categories, neutral facts,
 * Pass/Fail/Unknown, read-only status, no Simulation Lab button, and explanations from the finding endpoint. */
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { DETAILS, FINDINGS, REQUIREMENTS } from "./alertsFixture";
import { fakeBackend } from "./fakeBackend";
import { FORBIDDEN_ON_SCREEN, visibleText } from "./plainLanguage";

const USER = { id: 1, email: "maria@example.com", role: "admin" };
const item = (id: number) => ({ id, name: `Snapshot ${id}`, synthetic: true, status: "ready", uploaded_at: "2026-10-20T08:00:00" });
const runInfo = (id: number, status: string) => ({ id, status, started_at: "2026-10-20T08:00:00",
  finished_at: status === "done" ? "2026-10-20T08:01:00" : null, error: null, parse_gate: null });
const overview = (snapshot: number, results: object | null, latest: object | null = results) => ({
  snapshot: { id: snapshot, name: "x", company_label: null, synthetic: true, status: "ready" },
  package_check: { result: "ready", summary: {}, errors: 0, warnings: 0 }, runs_total: 1,
  latest_run: latest, results_run: results, requirements: null, findings: null, note: null });
const RUNS = [{ id: 9, snapshot_id: 1, kind: "original", status: "done", started_at: "2026-10-20T08:00:00",
                finished_at: "2026-10-20T08:01:00", parse_gate: null, error: null }];

function backend(extra: Record<string, unknown> = {}) {
  return fakeBackend({
    "GET /auth/me": { body: USER }, "GET /snapshots": { body: [item(1)] },
    "GET /snapshots/1/overview": { body: overview(1, runInfo(9, "done")) },
    "GET /runs/9/findings": { body: FINDINGS }, "GET /runs/9/requirements": { body: REQUIREMENTS },
    "GET /snapshots/1/runs": { body: RUNS },
    "GET /findings/50": { body: DETAILS[50] }, "GET /findings/51": { body: DETAILS[51] },
    "GET /findings/52": { body: DETAILS[52] }, "GET /findings/53": { body: DETAILS[53] },
    ...(extra as Record<string, never>),
  });
}
const renderAt = (path: string) => render(<MemoryRouter initialEntries={[path]}><AuthProvider><App /></AuthProvider></MemoryRouter>);

describe("Alerts page", () => {
  it("labels an older run and keeps the latest run's status visible", async () => {
    backend({ "GET /snapshots/1/overview": { body: overview(1, runInfo(9, "done"), runInfo(10, "failed")) } });
    renderAt("/alerts");
    expect((await screen.findByText(/older run \(#9\)/)).closest("p")).toHaveTextContent("The latest run (#10) is failed");
  });
  it("requirements tab: Pass/Fail/Unknown (no Coverage column), the reason for unknown, and filters", async () => {
    backend();
    renderAt("/alerts");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("tab", { name: "Requirements (5)" }));
    const table = screen.getByRole("table");
    expect(within(table).getByText("No matching source locations", { exact: false })).toBeInTheDocument();
    expect(within(table).queryByRole("columnheader", { name: "Coverage" })).not.toBeInTheDocument();   // coverage stays in the data only
    expect(within(table).queryByText("recorded")).not.toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: "Status" }), "unknown");
    expect(within(screen.getByRole("table")).getAllByRole("row")).toHaveLength(2); // header + REQ-15
    expect(within(screen.getByRole("table")).getByText("Unknown")).toBeInTheDocument();
  });
  it("shows the analysis history with the run whose results are shown", async () => {
    backend();
    renderAt("/alerts");
    expect(screen.queryByRole("region", { name: "Analysis history" })).not.toBeInTheDocument();
    await userEvent.setup().click(await screen.findByRole("tab", { name: "Analysis history" }));
    const history = await screen.findByRole("region", { name: "Analysis history" });
    expect(await within(history).findByText("Results shown")).toBeInTheDocument();
  });
  it("before any completed analysis, says so", async () => {
    backend({ "GET /snapshots/1/overview": { body: overview(1, null, null) }, "GET /snapshots/1/runs": { body: [] } });
    renderAt("/alerts");
    expect(await screen.findByText(/no completed analysis yet/)).toBeInTheDocument();
  });
});

describe("Finding detail page", () => {
  const RUN = RUNS[0];
  const EXPLANATION = { explanation_id: 7, finding_id: 50, text: "**WHAT HAPPENED:** REQ-05 is blocked by policy 40 on I-FW.\n**SUGGESTED NEXT STEP:** Review policy 40.",
    passed: true, problems: [], attempts: 1, model: "qwen/qwen3.8-27b", created_at: "2026-10-20T08:05:00", retry_error: null, note: "" };

  function detailBackend(extra: Record<string, unknown> = {}) {
    return backend({ "GET /runs/9": { body: RUN }, "GET /findings/50/explanations": { body: [] }, ...extra });
  }

  it("shows the evidence, the requirement it concerns, and the raw JSON", async () => {
    detailBackend();
    renderAt("/alerts/50");
    expect(await screen.findByRole("heading", { name: "Required access blocked by a firewall policy" })).toBeInTheDocument();
    const evidence = screen.getByRole("region", { name: "Evidence" });
    expect(within(evidence).getByText("Policy action: DENY")).toBeInTheDocument();
    expect(await within(evidence).findByText("REQ-05 description")).toBeInTheDocument();
    expect(within(evidence).getByText("Raw evidence (for engineers)")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Review fix in Simulation Lab" })).toHaveAttribute("href", "/simulation?finding=50");
  });

  it("explains on demand through the finding endpoint, never the chat", async () => {
    let explained = false;
    const calls = detailBackend({
      "POST /findings/50/explain": () => { explained = true; return { body: EXPLANATION }; },
      "GET /findings/50/explanations": () => ({ body: explained
        ? [{ id: 7, attempt: 1, model: "qwen/qwen3.8-27b", created_at: "2026-10-20T08:05:00", text: EXPLANATION.text, passed: true, problems: [] }] : [] }),
    });
    renderAt("/alerts/50");
    await userEvent.setup().click(await screen.findByRole("button", { name: "Generate explanation" }));
    expect((await screen.findAllByText((_, el) => !!el && el.tagName === "DD" && el.textContent === "REQ-05 is blocked by policy 40 on I-FW.")).length).toBeGreaterThan(0);
    expect(screen.getAllByText("What happened").length).toBeGreaterThan(0);
    expect(screen.getByText(/Automated checks passed/)).toBeInTheDocument();
    expect(await screen.findByText("Generation history (1)")).toBeInTheDocument();
    expect(calls.some((c) => c.path.includes("/chat"))).toBe(false);
    expect(calls.some((c) => c.method === "POST" && c.path === "/findings/50/explain")).toBe(true);
    expect(visibleText()).not.toMatch(FORBIDDEN_ON_SCREEN);              // plain language: no engine/model/fixture words
  });

  it("shows checker warnings and the backend's message when the AI is unavailable", async () => {
    let first = true;
    detailBackend({ "POST /findings/50/explain": () => {
      if (first) { first = false; return { body: { ...EXPLANATION, passed: false, problems: ["It does not name policy 40, which the facts identify."] } }; }
      return { status: 503, body: { detail: "The AI service is busy (rate limit). Please try again in a minute." } };
    } });
    renderAt("/alerts/50");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Generate explanation" }));
    expect(await screen.findByText("1 checker warning", { exact: false })).toBeInTheDocument();
    expect(screen.getByText("It does not name policy 40, which the facts identify.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Regenerate explanation" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("busy");
  });

  it("warns when the finding belongs to another snapshot", async () => {
    detailBackend({ "GET /runs/9": { body: { ...RUN, snapshot_id: 2 } } });
    renderAt("/alerts/50");
    expect(await screen.findByText(/belongs to a different snapshot/)).toBeInTheDocument();
  });
});
