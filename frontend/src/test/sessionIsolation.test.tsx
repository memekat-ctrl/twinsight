/** Remembered page state belongs to ONE sign-in session (BUG-05). Two fake accounts share a browser tab and may both
 * open snapshot 1 (an administrator and the snapshot's owner). Whatever the first account's Network page remembered —
 * path inputs, the path result, the AI answer — must not be on screen for the next account, after a sign-out and
 * after a session expiry, and a request the first account started must not fill the next session when it finishes
 * late, also when the same account signs back in. Every response is mocked; no real backend or database is used. */
import { act, configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent, { type UserEvent } from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { fakeBackend, type Route } from "./fakeBackend";
import { baselineTopology, hop } from "./topologyFixture";

vi.mock("../pages/network/NetworkMap", () => ({
  NetworkMap: (props: { path: { tone: string } | null }) => <div data-testid="map" data-path-tone={props.path?.tone ?? ""} />,
}));

configure({ asyncUtilTimeout: 5000 });
HTMLDialogElement.prototype.showModal = function () { this.setAttribute("open", ""); };
HTMLDialogElement.prototype.close = function () { this.removeAttribute("open"); };

type Account = { id: number; email: string; role: string };
const ADMIN_A: Account = { id: 1, email: "admin-a@example.com", role: "admin" };
const ANALYST_B: Account = { id: 2, email: "analyst-b@example.com", role: "analyst" };   // owns snapshot 1

const RUN = { id: 9, status: "done", finished_at: "2026-10-20T08:01:00" };
const TOPOLOGY = baselineTopology({ snapshot_id: 1, markers_run: RUN, note: null, requirement_counts: { pass: 25, fail: 1, unknown: 0 }, markers: [] });
const OVERVIEW = { snapshot: { id: 1, name: "x", company_label: null, synthetic: true, status: "ready" },
  package_check: { result: "ready", summary: {}, errors: 0, warnings: 0 }, runs_total: 1,
  latest_run: { id: 9, status: "done", started_at: "2026-10-20T08:00:00", finished_at: null, error: null, parse_gate: null },
  results_run: null, requirements: null, findings: null, note: null };
const FAILED = {
  run_id: 9, flow: { source: { id: "app-s", name: "APP-S", ip: "10.10.30.10" }, destination: { id: "db-s", name: "DB-S", ip: "10.10.40.10" },
                     protocol: "TCP", port: 1433, start: "app-s" },
  outcome: "failed", dispositions: ["DENIED_OUT"], hops: [hop("app-s"), hop("i-fw", "DENIED")], trace_text: null, traces_found: 1,
  decision: { device: "i-fw", input_interface: "vlan30", output_interface: "vlan40", policy_id: "40", policy_name: "allow-app-db",
              action: "DENY", routes: [] },
  reason: null, note: "Modelled forward flow in this run's snapshot. Not a live test; return traffic is not checked." };
const EXPLANATION = "1. Result: Traffic from APP-S to DB-S on TCP/1433 was denied. 2. Deciding evidence: policy 40 on i-fw. 3. Limits: rule not provided.";
const ANSWER = { id: 1, kind: "explanation", run_id: 9, text: EXPLANATION, passed: true, problems: [], attempts: 1, model: "test-model",
  created_at: "2026-10-20T08:02:00", retry_error: null, intended_access: [], evidence: FAILED, note: "" };
const aiAnswer = (_: string, el: Element | null) => !!el && el.classList.contains("ai-answer") && /policy 40/.test(el.textContent ?? "");

/** One browser tab, two accounts: the fake backend keeps the current session like the real one does. */
function twoAccountBackend(paths: Route | (() => Route | Promise<Route>) = { body: FAILED }) {
  const state: { current: Account | null; expired: boolean } = { current: ADMIN_A, expired: false };
  const calls = fakeBackend({
    "GET /auth/me": () => (state.current ? { body: state.current } : { status: 401 }),
    "POST /auth/login": (init) => {
      const { email } = JSON.parse(String(init.body)) as { email: string };
      state.current = email === ADMIN_A.email ? ADMIN_A : ANALYST_B;
      state.expired = false;
      return { body: state.current };
    },
    "POST /auth/logout": () => { state.current = null; return { status: 204 }; },
    // the account menu asks for this when it opens: an expired session answers 401 to it, as to everything else
    "GET /auth/google/link": () => (state.expired ? { status: 401, body: { detail: "Not signed in." } } : { body: { enabled: false } }),
    "GET /snapshots": { body: [{ id: 1, name: "Snapshot 1", synthetic: true, status: "ready", uploaded_at: "2026-10-20T08:00:00" }] },
    "GET /snapshots/1/overview": { body: OVERVIEW },
    "GET /snapshots/1/topology": { body: TOPOLOGY },
    "POST /runs/9/paths": paths,
    "POST /runs/9/paths/explain": { body: ANSWER },
  });
  return { state, calls };
}

function renderNetwork() {
  return render(<MemoryRouter initialEntries={["/network"]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
}

async function choosePath(user: UserEvent) {
  await user.selectOptions(await screen.findByLabelText("Source"), "app-s");
  await user.selectOptions(screen.getByLabelText("Destination"), "db-s");
  await user.type(screen.getByLabelText("Port"), "1433");
  await user.click(screen.getByRole("button", { name: "Test path" }));
}

/** Account A tests a path and asks for the AI explanation: both are on screen and remembered. */
async function accountATestsAPathAndAsksTheAI(user: UserEvent) {
  await choosePath(user);
  await user.click(await screen.findByRole("button", { name: "Generate explanation" }));
  expect(await screen.findByText(aiAnswer)).toBeInTheDocument();
  expect(screen.getByTestId("map")).toHaveAttribute("data-path-tone", "failed");
}

/** Label and text queries only on the sign-in page: a role query rescans its large illustration on every retry (see
 * app.test.tsx), and each field is filled in one step instead of one keystroke (and one re-render) at a time. */
async function signIn(user: UserEvent, account: Account) {
  fireEvent.change(await screen.findByLabelText("Email"), { target: { value: account.email } });
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: "a-long-test-password" } });
  await user.click(screen.getByText("Sign in", { selector: "button" }));
  await screen.findByRole("button", { name: `Account menu for ${account.email}` });
  await screen.findByTestId("map");                       // back on the Network page, topology loaded
}

async function signOut(user: UserEvent) {
  await user.click(screen.getByRole("button", { name: /Account menu/ }));
  await user.click(await screen.findByRole("menuitem", { name: "Sign out" }));
  await screen.findByText("Sign in to TwinSight");
}

/** Nothing of an earlier session's path test is on the Network page. */
function expectACleanNetworkPage() {
  expect(screen.getByLabelText("Source")).toHaveValue("");
  expect(screen.getByLabelText("Destination")).toHaveValue("");
  expect(screen.getByTestId("map")).toHaveAttribute("data-path-tone", "");
  expect(screen.queryByRole("button", { name: "View analysis" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Generate explanation" })).toBeNull();
  expect(screen.queryByText(aiAnswer)).toBeNull();
}

/** Leaving the page and coming back reads the session's store again: what is in it would show now. */
async function leaveAndReturnToNetwork(user: UserEvent) {
  await user.click(screen.getByRole("link", { name: "Overview" }));
  await screen.findByRole("heading", { name: "Overview" });
  const group = screen.getByRole("button", { name: "Network" });
  if (group.getAttribute("aria-expanded") === "false") await user.click(group);
  await user.click(screen.getByRole("link", { name: "Network map" }));
  await screen.findByTestId("map");
}

describe("page memory belongs to one sign-in session", () => {
  it("after a sign-out, the next account does not get the previous account's path result or AI answer", async () => {
    twoAccountBackend();
    renderNetwork();
    const user = userEvent.setup({ delay: null });   // no artificial pause between simulated actions
    await accountATestsAPathAndAsksTheAI(user);
    await signOut(user);
    await signIn(user, ANALYST_B);
    expectACleanNetworkPage();
    await leaveAndReturnToNetwork(user);
    expectACleanNetworkPage();
  });

  it("after a session expiry, the next account does not get them either", async () => {
    const { state } = twoAccountBackend();
    renderNetwork();
    const user = userEvent.setup({ delay: null });   // no artificial pause between simulated actions
    await accountATestsAPathAndAsksTheAI(user);
    state.expired = true; state.current = null;                              // the server ends A's session
    await user.click(screen.getByRole("button", { name: /Account menu/ }));  // the next request is answered 401
    await screen.findByText("Sign in to TwinSight");
    await signIn(user, ANALYST_B);
    expectACleanNetworkPage();
    await leaveAndReturnToNetwork(user);
    expectACleanNetworkPage();
  });

  it("the same account signing back in starts clean as well: the state belonged to the session, not to the user", async () => {
    twoAccountBackend();
    renderNetwork();
    const user = userEvent.setup({ delay: null });   // no artificial pause between simulated actions
    await accountATestsAPathAndAsksTheAI(user);
    await signOut(user);
    await signIn(user, ADMIN_A);
    expectACleanNetworkPage();
  });

  for (const next of [ANALYST_B, ADMIN_A]) {
    it(`a path request that finishes after ${next === ADMIN_A ? "the same account signs back in" : "the next account signs in"} never reaches the new session`, async () => {
      let release!: (route: Route) => void;
      const pending = new Promise<Route>((resolve) => { release = resolve; });
      const { calls } = twoAccountBackend(() => pending);
      renderNetwork();
      const user = userEvent.setup({ delay: null });   // no artificial pause between simulated actions
      await choosePath(user);                                                 // A's request is out and unanswered
      await waitFor(() => expect(calls.some((c) => c.path === "/runs/9/paths")).toBe(true));
      await signOut(user);
      await signIn(user, next);
      expectACleanNetworkPage();
      await act(async () => { release({ body: FAILED }); await pending; await new Promise((r) => setTimeout(r, 0)); });
      expectACleanNetworkPage();                                              // the late answer is not shown…
      await leaveAndReturnToNetwork(user);
      expectACleanNetworkPage();                                              // …and is not waiting in this session's store
    });
  }
});

describe("the remembered snapshot belongs to one account", () => {
  it("B does not start on the snapshot A selected; A gets it back after signing in again", async () => {
    window.localStorage.setItem("twinsight.selectedSnapshot", "5");          // left behind by the old, shared key
    const state: { current: Account | null } = { current: ADMIN_A };
    const snapshot = (id: number) => ({ id, name: `Snapshot ${id}`, synthetic: true, status: "ready", uploaded_at: "2026-10-20T08:00:00" });
    fakeBackend({
      "GET /auth/me": () => (state.current ? { body: state.current } : { status: 401 }),
      "POST /auth/login": (init) => {
        const { email } = JSON.parse(String(init.body)) as { email: string };
        state.current = email === ADMIN_A.email ? ADMIN_A : ANALYST_B;
        return { body: state.current };
      },
      "POST /auth/logout": () => { state.current = null; return { status: 204 }; },
      "GET /auth/google/link": { body: { enabled: false } },
      "GET /snapshots": { body: [snapshot(1), snapshot(5)] },                  // both accounts may open both
      "GET /snapshots/1/overview": { body: OVERVIEW },
      "GET /snapshots/5/overview": { body: { ...OVERVIEW, snapshot: { ...OVERVIEW.snapshot, id: 5 } } },
    });
    render(<MemoryRouter initialEntries={["/"]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
    const user = userEvent.setup({ delay: null });
    const selector = async () => screen.findByRole("combobox", { name: "Snapshot" });
    const signInAs = async (account: Account) => {
      fireEvent.change(await screen.findByLabelText("Email"), { target: { value: account.email } });
      fireEvent.change(screen.getByLabelText("Password"), { target: { value: "a-long-test-password" } });
      await user.click(screen.getByText("Sign in", { selector: "button" }));
      await screen.findByRole("button", { name: `Account menu for ${account.email}` });
    };

    await waitFor(async () => expect(await selector()).toHaveValue("1"));     // the shared key is not used…
    expect(window.localStorage.getItem("twinsight.selectedSnapshot")).toBeNull(); // …and is removed
    await user.selectOptions(await selector(), "5");                          // A selects snapshot 5
    await waitFor(() => expect(window.localStorage.getItem(`twinsight.selectedSnapshot:${ADMIN_A.id}`)).toBe("5"));
    await signOut(user);

    await signInAs(ANALYST_B);
    await waitFor(async () => expect(await selector()).toHaveValue("1"));     // B starts on the first snapshot, not 5
    await signOut(user);

    await signInAs(ADMIN_A);
    await waitFor(async () => expect(await selector()).toHaveValue("5"));     // A is back on 5
  });
});
