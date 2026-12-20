/** TwinSight AI: a simple chat grounded in one named run, with server-checked links, visible warnings,
 * conversations that never mix runs, the finding chip, and visible errors. */
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { App } from "../App";
import chatCss from "../pages/analyst/chatContinuity.css?raw";
import { AuthProvider } from "../auth/AuthContext";
import { DETAILS } from "./alertsFixture";
import { fakeBackend, type Route } from "./fakeBackend";
import { FORBIDDEN_ON_SCREEN, visibleText } from "./plainLanguage";

const USER = { id: 1, email: "maria@example.com", role: "admin" };
const runInfo = (id: number, status = "done") => ({ id, status, started_at: "2026-10-20T08:00:00", finished_at: "2026-10-20T08:01:00", error: null, parse_gate: null });
const overview = (results: object | null, latest: object | null = results) => ({
  snapshot: { id: 1, name: "x", company_label: null, synthetic: true, status: "ready" },
  package_check: { result: "ready", summary: {}, errors: 0, warnings: 0 }, runs_total: 1,
  latest_run: latest, results_run: results, requirements: null, findings: null, note: null });
const answer = (reply: string, extra: object = {}) => ({ conversation_id: "11111111-1111-1111-1111-111111111111", run_id: 9, reply,
  problems: [], references: { requirements: ["REQ-05"], findings: [{ id: 50, title: "Blocked", requirement_codes: ["REQ-05"] }] },
  usage: { prompt_tokens: 2400, completion_tokens: 180, total_tokens: 2580 }, model: "qwen/qwen3.8-27b", sent_at: "2026-10-20T08:05:00",
  finding_id: null, ...extra });
const S2 = "APP-S needs to reach DB-S on TCP/1433, but policy 40 on I-FW has its action set to **deny**. This fails REQ-05.";

function backend(extra: Record<string, unknown> = {}) {
  return fakeBackend({
    "GET /auth/me": { body: USER }, "GET /snapshots": { body: [{ id: 1, name: "S1", synthetic: true, status: "ready", uploaded_at: "x" }] },
    "GET /snapshots/1/overview": { body: overview(runInfo(9)) }, "GET /snapshots/1/chats": { body: [] },
    "GET /findings/50": { body: DETAILS[50] },
    ...(extra as Record<string, never>),
  });
}
/** A chat message by its whole text (requirement IDs are bold, so the text spans several elements). */
const chatText = (text: string) => (_: string, el: Element | null) => !!el && el.tagName === "P" && el.textContent === text;
const renderAt = (url = "/analyst") => render(<MemoryRouter initialEntries={[url]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
const sentBodies = (calls: { method: string; path: string; init: RequestInit }[]) =>
  calls.filter((c) => c.method === "POST" && c.path === "/snapshots/1/chat").map((c) => JSON.parse(String(c.init.body)));

describe("TwinSight AI", () => {
  it("starts with a short welcome and starter questions, pinned to the named run", async () => {
    let release!: (r: Route) => void;
    const calls = backend({ "POST /snapshots/1/chat": () => new Promise<Route>((r) => { release = r; }) });
    renderAt();
    expect(await screen.findByRole("heading", { name: "TwinSight AI" })).toBeInTheDocument();
    expect(screen.getByText("Using run #9")).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole("button", { name: "What's wrong with this network?" }));
    expect(screen.getByRole("status")).toHaveTextContent("Thinking…");
    expect(sentBodies(calls)[0]).toEqual({ message: "What's wrong with this network?", run_id: 9 });
    await act(async () => { release({ body: answer(S2) }); });
    expect(await screen.findByText(/has its action set to/)).toBeInTheDocument();
    expect(screen.getByText("deny").tagName).toBe("STRONG");
  });

  it("answers carry server-checked links, 'Automated checks passed', and details without engine information", async () => {
    backend({ "POST /snapshots/1/chat": { body: answer(S2) } });
    renderAt();
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Message"), "Why is APP-S being blocked from DB-S?");
    await user.click(screen.getByRole("button", { name: "Send" }));
    expect(await screen.findByRole("link", { name: "View evidence" })).toHaveAttribute("href", "/alerts/50");
    expect(screen.getByRole("link", { name: "Open Simulation Lab" })).toHaveAttribute("href", "/simulation?finding=50");
    expect(screen.getByText("Automated checks passed")).toBeInTheDocument();
    const details = screen.getByText("Details").closest("details")!;
    expect(details).toHaveTextContent("they cannot guarantee an answer is correct");
    expect(details).not.toHaveTextContent(/tokens|qwen|model/i);                 // no engine or usage details on screen
    expect(visibleText()).not.toMatch(FORBIDDEN_ON_SCREEN);              // plain language: no engine/model/fixture words
  });

  it("warnings stay visible, with their explanation under Details", async () => {
    backend({ "POST /snapshots/1/chat": { body: answer("Policy 41 blocks it.", { problems: ["It mentions policy 41, which is not in the facts."] }) } });
    renderAt();
    await userEvent.setup().click(await screen.findByRole("button", { name: "Which requirements fail, and why?" }));
    expect(await screen.findByText("1 warning from the automated checks")).toBeInTheDocument();
    expect(screen.getByText("Details").closest("details")).toHaveTextContent("It mentions policy 41, which is not in the facts.");
  });

  it("evidence the server left out of the request is shown to the user, not hidden", async () => {
    backend({ "POST /snapshots/1/chat": { body: answer("REQ-05 fails because policy 40 blocks it.", {
      omitted: ["the interface list (addresses, VLANs and cabling of each device)", "12 tested flows beyond the first listed for each requirement (only counted)"] }) } });
    renderAt();
    await userEvent.setup().click(await screen.findByRole("button", { name: "Which requirements fail, and why?" }));
    const note = (await screen.findByText(/Some evidence was left out/)).closest("p")!;
    expect(note).toHaveTextContent("Some evidence was left out to fit the AI service's request size limit");
    expect(note).toHaveTextContent("the interface list (addresses, VLANs and cabling of each device); 12 tested flows beyond the first");
    expect(note).toHaveTextContent("Asking about one finding sends less evidence, but what was left out is always listed here.");
    expect(note).not.toHaveTextContent("complete answer");                        // focused requests can still omit evidence
    expect(note.textContent).toMatch(/left out to fit/);                          // a space after the bold label
    expect(screen.getByText("Automated checks passed")).toBeInTheDocument();      // the checks still ran on what was sent
  });

  it("a cut-off answer is marked incomplete instead of shown as finished", async () => {
    backend({ "POST /snapshots/1/chat": { body: answer("The primary active concern is the **recorded down state of", { cut_off: true }) } });
    renderAt();
    await userEvent.setup().click(await screen.findByRole("button", { name: "Which requirements fail, and why?" }));
    const note = (await screen.findByText("Incomplete answer.")).closest("p")!;
    expect(note).toHaveTextContent("Incomplete answer. The AI service stopped at its output limit");
    expect(screen.getByText(/recorded down state of/)).toBeInTheDocument();        // the text that did arrive is kept
    expect(screen.queryByText(/\*\*/)).not.toBeInTheDocument();                      // the unmatched ** is not shown
  });

  it("markdown-style headings, bullets, bold and code render as headings, bullets, bold and code — never as HTML or raw markers", async () => {
    const text = ["### Current traffic failures", "* **REQ-05** fails at `SW2`: the next device could not be reached.", "- REQ-17 passes",
                  "## Recorded observations", "1. IF-05 recorded down on 14 Oct", "Plain **bold** text and a stray ** marker <b>not html</b>"].join("\n");
    backend({ "POST /snapshots/1/chat": { body: answer(text) } });
    renderAt();
    await userEvent.setup().click(await screen.findByRole("button", { name: "Which requirements fail, and why?" }));
    await screen.findByText("Current traffic failures");
    const body = screen.getByText("Current traffic failures").closest(".chat-text")!;
    expect(body.querySelectorAll("p.chat-heading strong")).toHaveLength(2);
    expect(body.querySelectorAll("ul")).toHaveLength(2);                            // bullets straight after a heading still group
    expect(body.querySelectorAll("li")).toHaveLength(3);
    expect(body.querySelector("li strong")).toHaveTextContent("REQ-05");
    expect(body.querySelector("li code")).toHaveTextContent("SW2");
    expect(body.textContent).not.toMatch(/[#`]|\*\*/);                             // no raw markers anywhere
    expect(body.textContent).toContain("Plain bold text and a stray  marker <b>not html</b>");   // text, not HTML
    expect(body.querySelector("b")).toBeNull();
  });

  it("an answer that needed nothing left out shows no such notice", async () => {
    backend({ "POST /snapshots/1/chat": { body: answer("Fine.", { omitted: [] }) } });
    renderAt();
    await userEvent.setup().click(await screen.findByRole("button", { name: "Which requirements fail, and why?" }));
    await screen.findByText("Fine.");
    expect(screen.queryByText(/Some evidence was left out/)).not.toBeInTheDocument();
  });

  it("follow-ups stay in the conversation (no run switch)", async () => {
    const calls = backend({ "POST /snapshots/1/chat": { body: answer("First.") } });
    renderAt();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "What does DENIED_OUT mean?" }));
    await screen.findByText("First.");
    await user.type(screen.getByLabelText("Message"), "Explain that more simply{Enter}");
    await screen.findAllByText("First.");
    expect(sentBodies(calls)[1]).toEqual({ message: "Explain that more simply", conversation_id: "11111111-1111-1111-1111-111111111111" });
  });

  it("an older conversation keeps its run, and offers a new conversation on the newer one", async () => {
    backend({ "GET /snapshots/1/chats": { body: [{ conversation_id: "22222222-2222-2222-2222-222222222222", run_id: 8, title: "Why is it blocked?",
                                                   started_at: "2026-10-19T08:00:00", last_at: "2026-10-19T08:01:00", messages: 2 }] },
              "GET /snapshots/1/chat/22222222-2222-2222-2222-222222222222": { body: [
                { sender: "user", content: "Why is it blocked?", sent_at: "x", model: null, run_id: 8, problems: [], references: null, usage: null, finding_id: null },
                { sender: "assistant", content: "Old answer.", sent_at: "x", model: "m", run_id: 8, problems: [], references: null, usage: null, finding_id: null }] } });
    renderAt();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Conversations" }));
    await user.click(await screen.findByRole("button", { name: /Why is it blocked\?/ }));
    expect(await screen.findByText("Old answer.")).toBeInTheDocument();
    expect(screen.getByText("Using run #8")).toBeInTheDocument();
    expect(screen.getByRole("note")).toHaveTextContent("This conversation uses run #8. A newer analysis (run #9) exists.");
    await user.click(screen.getByRole("button", { name: "New conversation using run #9" }));
    expect(screen.getByText("Using run #9")).toBeInTheDocument();
    expect(screen.queryByText("Old answer.")).not.toBeInTheDocument();
  });

  it("opened from a finding: a removable 'Discussing REQ-05' chip that focuses the questions", async () => {
    const calls = backend({ "POST /snapshots/1/chat": { body: answer("About REQ-05.") } });
    renderAt("/analyst?finding=50");
    const user = userEvent.setup();
    expect(await screen.findByText(/Discussing REQ-05/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Explain this finding" }));
    await screen.findByText(chatText("About REQ-05."));
    expect(sentBodies(calls)[0].finding_id).toBe(50);
    await user.click(screen.getByRole("button", { name: "Stop discussing REQ-05" }));
    expect(screen.queryByText(/Discussing REQ-05/)).not.toBeInTheDocument();
    await user.type(screen.getByLabelText("Message"), "And now?{Enter}");
    await screen.findAllByText(chatText("About REQ-05."));
    expect(sentBodies(calls)[1].finding_id).toBeUndefined();
  });

  it("errors are visible, the question is kept, and Try again resends it", async () => {
    let attempts = 0;
    backend({ "POST /snapshots/1/chat": () => (++attempts === 1 ? { status: 503, body: { detail: "The AI service is busy (rate limit). Please try again in a minute." } }
                                                                 : { body: answer("Now it works.") }) });
    renderAt();
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Message"), "Why?{Enter}");
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("busy");
    expect(screen.getByText("Not sent")).toBeInTheDocument();
    expect(screen.getByLabelText("Message")).toHaveValue("Why?");
    await user.click(within(alert).getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Now it works.")).toBeInTheDocument();
    expect(screen.queryByText("Not sent")).not.toBeInTheDocument();
  });

  it("never renders answer text as HTML", async () => {
    backend({ "POST /snapshots/1/chat": { body: answer('<img src=x onerror="alert(1)"> plain') } });
    const { container } = renderAt();
    await userEvent.setup().click(await screen.findByRole("button", { name: "What's wrong with this network?" }));
    expect(await screen.findByText(/onerror/)).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull();
  });

  it("before any analysis, asks for one instead of showing the chat", async () => {
    backend({ "GET /snapshots/1/overview": { body: overview(null, null) } });
    renderAt();
    expect(await screen.findByText(/Analyse this snapshot first/)).toBeInTheDocument();
    expect(screen.queryByLabelText("Message")).not.toBeInTheDocument();
  });

  it("a failed conversation list shows an error with Retry", async () => {
    let attempts = 0;
    backend({ "GET /snapshots/1/chats": () => (++attempts === 1 ? { status: 500, body: {} } : { body: [] }) });
    renderAt();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Conversations" }));
    const error = await screen.findByText(/Could not load conversations/);
    await user.click(within(error).getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("No conversations yet.")).toBeInTheDocument();
  });
});

describe("TwinSight AI: switching while something is still loading", () => {
  it("New conversation while waiting: the old answer arrives later and is ignored", async () => {
    let release!: (r: Route) => void;
    const calls = backend({ "POST /snapshots/1/chat": () => new Promise<Route>((r) => { release = r; }) });
    renderAt();
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Message"), "Old question{Enter}");
    expect(screen.getByRole("status")).toHaveTextContent("Thinking…");
    await user.click(screen.getByRole("button", { name: "New conversation" }));
    expect(screen.queryByText("Thinking…")).not.toBeInTheDocument();
    await act(async () => { release({ body: answer("ANSWER TO THE ABANDONED CHAT", { run_id: 9 }) }); });
    expect(screen.queryByText("ANSWER TO THE ABANDONED CHAT")).not.toBeInTheDocument();
    expect(screen.queryByText("Old question")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "What's wrong with this network?" })).toBeInTheDocument(); // still a fresh chat
    // and the next message really starts a new conversation (no old conversation id)
    let fresh!: (r: Route) => void;
    calls.length = 0;
    await user.type(screen.getByLabelText("Message"), "New question{Enter}");
    expect(sentBodies(calls)[0]).toEqual({ message: "New question", run_id: 9 });
    fresh = release;
    await act(async () => { fresh({ body: answer("Fresh answer.", { conversation_id: "33333333-3333-3333-3333-333333333333" }) }); });
    expect(await screen.findByText("Fresh answer.")).toBeInTheDocument();
  });

  it("opening A then B quickly: B is shown even if A's history arrives last", async () => {
    const conv = (id: string, title: string) => ({ conversation_id: id, run_id: 9, title, started_at: "x", last_at: "2026-10-20T08:00:00", messages: 2 });
    const history = (text: string) => [
      { sender: "user", content: `Q ${text}`, sent_at: "x", model: null, run_id: 9, problems: [], references: null, usage: null, finding_id: null },
      { sender: "assistant", content: text, sent_at: "x", model: "m", run_id: 9, problems: [], references: null, usage: null, finding_id: null }];
    let releaseA!: (r: Route) => void;
    backend({
      "GET /snapshots/1/chats": { body: [conv("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "Conversation A"), conv("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", "Conversation B")] },
      "GET /snapshots/1/chat/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa": () => new Promise<Route>((r) => { releaseA = r; }),
      "GET /snapshots/1/chat/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb": { body: history("ANSWER B") },
    });
    renderAt();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Conversations" }));
    await user.click(await screen.findByRole("button", { name: /Conversation A/ }));   // slow
    await user.click(screen.getByRole("button", { name: /Conversation B/ }));          // fast
    expect(await screen.findByText("ANSWER B")).toBeInTheDocument();
    await act(async () => { releaseA({ body: history("ANSWER A") }); });               // A arrives last
    expect(screen.queryByText("ANSWER A")).not.toBeInTheDocument();
    expect(screen.getByText("ANSWER B")).toBeInTheDocument();
  });
});

// Conversation continuity and scroll-aware chat header.
const savedId = "11111111-1111-1111-1111-111111111111";
const savedHistory = (runId = 9) => [
  { sender: "user", content: "Why blocked?", sent_at: "x", model: null, run_id: runId, problems: [] },
  { sender: "assistant", content: "Saved answer.", sent_at: "x", model: "m", run_id: runId, problems: [], references: null, usage: null },
];

it("reopens the selected conversation after visiting Home and returning", async () => {
  const calls = backend({ "POST /snapshots/1/chat": { body: answer("Saved answer.") },
    [`GET /snapshots/1/chat/${savedId}`]: { body: savedHistory() } });
  renderAt();
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText("Message"), "Why blocked?{Enter}");
  await screen.findByText("Saved answer.");
  await user.click(within(screen.getByRole("navigation", { name: "Main" })).getByRole("link", { name: "Overview" }));
  await screen.findByRole("heading", { name: "Overview" });
  await user.click(within(screen.getByRole("navigation", { name: "Main" })).getByRole("link", { name: "TwinSight AI" }));
  expect(await screen.findByText("Saved answer.")).toBeInTheDocument();
  expect(calls.some(c => c.method === "GET" && c.path === `/snapshots/1/chat/${savedId}`)).toBe(true);
  await user.type(screen.getByLabelText("Message"), "Follow up{Enter}");
  expect(sentBodies(calls)[1].conversation_id).toBe(savedId);
});

it("restores an older conversation on its own run after a remount", async () => {
  sessionStorage.setItem("twinsight-chat:1:1", JSON.stringify({ conversation_id: savedId, run_id: 8 }));
  const calls = backend({ [`GET /snapshots/1/chat/${savedId}`]: { body: savedHistory(8) },
    "POST /snapshots/1/chat": { body: answer("Follow-up on eight.", { run_id: 8 }) } });
  renderAt();
  expect(await screen.findByText("Saved answer.")).toBeInTheDocument();
  expect(screen.getByText("Using run #8")).toBeInTheDocument();
  expect(screen.getByRole("note")).toHaveTextContent("A newer analysis (run #9) exists");
  await userEvent.setup().type(screen.getByLabelText("Message"), "More please{Enter}");
  await screen.findByText("Follow-up on eight.");
  expect(sentBodies(calls)[0]).toEqual({ message: "More please", conversation_id: savedId });
});

it("New conversation clears the remembered pointer", async () => {
  sessionStorage.setItem("twinsight-chat:1:1", JSON.stringify({ conversation_id: savedId, run_id: 9 }));
  backend({ [`GET /snapshots/1/chat/${savedId}`]: { body: savedHistory() } });
  const view = renderAt();
  await screen.findByText("Saved answer.");
  await userEvent.setup().click(screen.getByRole("button", { name: "New conversation" }));
  expect(sessionStorage.getItem("twinsight-chat:1:1")).toBeNull();
  view.unmount(); renderAt();
  await screen.findByLabelText("Message");
  expect(screen.queryByText("Saved answer.")).not.toBeInTheDocument();
});

it("a remembered conversation load failure has Retry and keeps the pointer", async () => {
  sessionStorage.setItem("twinsight-chat:1:1", JSON.stringify({ conversation_id: savedId, run_id: 9 }));
  let attempts = 0;
  backend({ [`GET /snapshots/1/chat/${savedId}`]: () => ++attempts === 1 ? { status: 503, body: { detail: "Try again later" } } : { body: savedHistory() } });
  renderAt();
  expect(await screen.findByRole("alert")).toHaveTextContent("Try again later");
  expect(sessionStorage.getItem("twinsight-chat:1:1")).not.toBeNull();
  await userEvent.setup().click(within(screen.getByRole("alert")).getByRole("button", { name: "Retry" }));
  expect(await screen.findByText("Saved answer.")).toBeInTheDocument();
});

it("another user's saved pointer is not restored", async () => {
  sessionStorage.setItem("twinsight-chat:99:1", JSON.stringify({ conversation_id: savedId, run_id: 9 }));
  const calls = backend();renderAt();
  await screen.findByLabelText("Message");
  expect(calls.some(c => c.path.includes(`/chat/${savedId}`))).toBe(false);
});


it("hides the chat header downwards, reveals it upwards, and restores its top appearance", async () => {
  const position = vi.spyOn(window, "scrollY", "get").mockReturnValue(0);
  const listen = vi.spyOn(window, "addEventListener");
  backend();renderAt();
  const header = (await screen.findByRole("heading", { name: "TwinSight AI" })).closest(".chat-head")!;
  // The heading can be on screen before the page's scroll listener is attached (a passive effect runs after the
  // commit; under load the gap is measurable). Wait for the listener, not for time, before scrolling.
  await waitFor(() => expect(listen).toHaveBeenCalledWith("scroll", expect.any(Function), { passive: true }));
  position.mockReturnValue(200);fireEvent.scroll(window);
  expect(header).toHaveClass("chat-head-hidden", "chat-head-scrolled");
  position.mockReturnValue(160);fireEvent.scroll(window);
  expect(header).not.toHaveClass("chat-head-hidden");
  expect(header).toHaveClass("chat-head-scrolled");
  position.mockReturnValue(0);fireEvent.scroll(window);
  expect(header).not.toHaveClass("chat-head-scrolled", "chat-head-hidden");
  await userEvent.setup().click(screen.getByRole("button", { name: "Conversations" }));
  position.mockReturnValue(200);fireEvent.scroll(window);
  expect(header).not.toHaveClass("chat-head-hidden");
});

it("layout: a full-width header strip, then ONE centred column holding the notice, the conversation and the input", async () => {
  sessionStorage.setItem("twinsight-chat:1:1", JSON.stringify({ conversation_id: savedId, run_id: 8 }));
  backend({ [`GET /snapshots/1/chat/${savedId}`]: { body: savedHistory(8) } });
  renderAt();
  expect(await screen.findByText("Saved answer.")).toBeInTheDocument();
  const chat = document.querySelector(".chat")!;
  const children = [...chat.children];
  expect(children[0]).toHaveClass("chat-head");                                          // the strip comes first
  const note = screen.getByRole("note");
  expect(note).toHaveTextContent("A newer analysis (run #9) exists");
  expect(note.parentElement).toBe(chat);                                                  // the notice is in the column
  expect(chat.querySelector(":scope > .chat-thread")).not.toBeNull();
  expect(chat.querySelector(":scope > form.chat-input")).not.toBeNull();
  const thread = chat.querySelector(".chat-thread")!;
  expect(thread.querySelector(".chat-msg.chat-user")).not.toBeNull();                    // both sides inside the column
  expect(thread.querySelector(".chat-msg.chat-ai")).not.toBeNull();
  // the strip spans the main area: cancels the page gutter on both sides, flush under the top bar
  expect(chatCss).toMatch(/\.shell \.main main \.chat-page \.chat > \.chat-head \{\s*margin: 0 calc\(-1 \* var\(--page-gutter\)\);\s*padding: 10px var\(--page-gutter\);/);
  // every other child shares one centred column of at most 860px; the input stays pinned to the bottom
  expect(chatCss).toMatch(/\.chat-page \.chat > :not\(\.chat-head\) \{ width: 100%; max-width: 860px; align-self: center; \}/);
  expect(chatCss).toMatch(/\.chat-page \.chat > \.chat-input \{ bottom: 0; padding-bottom: 16px; \}/);
  expect(chatCss).toMatch(/\.shell \.main main \.chat-page \.chat \{ min-height: calc\(100vh - var\(--topbar-height, 64px\)\); \}/);
  expect(chatCss).toMatch(/\.shell \.main main \.chat-page \{ padding-bottom: 0; \}/);
});
