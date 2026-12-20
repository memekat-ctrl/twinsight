import { plainText } from "../../plain";
import "./chatContinuity.css";
import { Fragment, useEffect, useRef, useState, type FormEvent, type KeyboardEvent, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, ApiError } from "../../api/client";
import type { ChatAnswer, ChatReferences, ConversationSummary, FindingDetail, StoredChatMessage, TokenUsage } from "../../api/types";
import { useAuth } from "../../auth/AuthContext";
import { readConversation, rememberConversation, type ConversationPointer } from "./chatSession";
import { useSnapshots } from "../../auth/SnapshotContext";
import { useLoad } from "../alerts/hooks";
import { LoadError } from "../alerts/parts";
import { Emphasis } from "../../components/Emphasis";
import { formatTime, RUN_STATUS_TEXT } from "../home/format";

const LIMIT = 2000;
const STARTERS = ["What's wrong with this network?", "Which requirements fail, and why?", "What does DENIED_OUT mean?",
                  "Did any simulated fix work?"];

interface Msg {
  key: string; sender: "user" | "assistant"; content: string; sentAt?: string; model?: string | null; runId?: number;
  problems?: string[]; references?: ChatReferences | null; usage?: TokenUsage | null; failed?: boolean;
  /** Evidence the server left out of this request to fit the AI service's size limit. */
  omitted?: string[];
  /** The AI service stopped at its output limit: the answer is incomplete. */
  cutOff?: boolean;
}

const BULLET = /^\s*(?:[-*•]|\d+[.)])\s+/;
const HEADING = /^\s*#{1,6}\s+(.*?)\s*#*\s*$/;

/** Inline text: **bold** and `code` become elements; an unmatched ** or stray backtick is a formatting artefact and is
 * dropped, never shown; everything else goes through Emphasis as text (never HTML). */
function inline(line: string): ReactNode[] {
  const out: ReactNode[] = [];
  const parts = line.split(/(\*\*[^*]+?\*\*|`[^`]+?`)/g);
  parts.forEach((part, i) => {
    if (!part) return;
    if (part.startsWith("**") && part.endsWith("**") && part.length > 4) out.push(<strong key={i}>{part.slice(2, -2)}</strong>);
    else if (part.startsWith("`") && part.endsWith("`") && part.length > 2) out.push(<code key={i}>{part.slice(1, -1)}</code>);
    else out.push(<Fragment key={i}><Emphasis text={part.replace(/\*\*/g, "").replace(/`/g, "")} /></Fragment>);
  });
  return out;
}

/** Readable text: markdown-style headings become bold headings, "- " / "* " / "1." lines become proper bullets (even
 * when they follow a heading or each other without blank lines), **bold** and `code` render as such. All as React
 * text, never as HTML. */
function Rich({ text }: { text: string }) {
  const blocks: ReactNode[] = [];
  let bullets: string[] = [];
  let para: string[] = [];
  const flush = () => {
    if (bullets.length) { blocks.push(<ul key={blocks.length}>{bullets.map((l, i) => <li key={i}>{inline(l)}</li>)}</ul>); bullets = []; }
    if (para.length) { blocks.push(<p key={blocks.length}>{para.map((l, i) => <Fragment key={i}>{i > 0 && <br />}{inline(l)}</Fragment>)}</p>); para = []; }
  };
  for (const raw of text.replace(/\r\n/g, "\n").split("\n")) {
    const line = raw.trimEnd();
    const heading = HEADING.exec(line);
    if (!line.trim()) { flush(); continue; }
    if (heading) { flush(); blocks.push(<p key={blocks.length} className="chat-heading"><strong>{inline(heading[1].replace(/^\*\*|\*\*$/g, ""))}</strong></p>); continue; }
    if (BULLET.test(line)) { if (para.length) flush(); bullets.push(line.replace(BULLET, "")); continue; }
    if (bullets.length) flush();
    para.push(line.trim());
  }
  flush();
  return <>{blocks}</>;
}

function Answer({ m }: { m: Msg }) {
  const problems = m.problems ?? [];
  const findings = m.references?.findings ?? [];
  return (
    <div className="chat-msg chat-ai">
      <div className="chat-text"><Rich text={m.content} /></div>
      {findings.length > 0 && (
        <div className="chat-links">{findings.map((f) => {
          const label = findings.length > 1 && f.requirement_codes[0] ? ` (${f.requirement_codes[0]})` : "";
          return (<span key={f.id}><Link to={`/alerts/${f.id}`}>View evidence{label}</Link>
            <Link to={`/simulation?finding=${f.id}`}>Open Simulation Lab{label}</Link></span>);
        })}</div>)}
      {m.cutOff && (
        <p className="chat-omitted notice notice-warn" role="note">
          <strong>Incomplete answer.</strong>{" "}The AI service stopped at its output limit before the answer finished; the last part is missing.
          Ask a narrower question (one finding or requirement) for a complete answer.
        </p>)}
      {(m.omitted ?? []).length > 0 && (
        <p className="chat-omitted notice notice-warn" role="note">
          <strong>Some evidence was left out</strong>{" "}to fit the AI service's request size limit, so this answer does not cover:{" "}
          {m.omitted!.join("; ")}. Asking about one finding sends less evidence, but what was left out is always listed here.
        </p>)}
      <p className={`chat-check ${problems.length ? "has-warnings" : ""}`}>
        {problems.length ? `${problems.length} warning${problems.length === 1 ? "" : "s"} from the automated checks` : "Automated checks passed"}
      </p>
      <details className="chat-details">
        <summary>Details</summary>
        {problems.length > 0 && <ul>{problems.map((p, i) => <li key={i}>{plainText(p)}</li>)}</ul>}
        <p>The automated checks catch certain mistakes; they cannot guarantee an answer is correct.</p>
        <p>{m.sentAt ? formatTime(m.sentAt) : ""}{m.runId ? ` · run #${m.runId}` : ""}</p>
      </details>
    </div>
  );
}

function fromStored(rows: StoredChatMessage[]): Msg[] {
  return rows.map((r, i) => ({ key: `s${i}`, sender: r.sender, content: r.content, sentAt: r.sent_at, model: r.model,
    runId: r.run_id, problems: r.problems, references: r.references, usage: r.usage, omitted: r.omitted ?? [], cutOff: !!r.cut_off }));
}

/* ------------------------------------------------------------------ one snapshot */
function Chat({ snapshotId, resultsRunId, latestNote }: { snapshotId: number; resultsRunId: number; latestNote: ReactNode }) {
  const [params, setParams] = useSearchParams();
  const { user } = useAuth();
  const storageKey = `twinsight-chat:${user!.id}:${snapshotId}`;
  const initialResume = useRef(params.has("finding") ? null : readConversation(storageKey));
  const [conversation, setConversation] = useState<{ id: string; runId: number } | null>(null);
  const [messages, setMessages] = useState<Msg[]>([]);
  const [draft, setDraft] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<{ message: string; text: string } | null>(null);
  const [showList, setShowList] = useState(false);
  const [loadingConv, setLoadingConv] = useState<string | null>(initialResume.current?.conversation_id ?? null);
  const [retryConversation, setRetryConversation] = useState<ConversationPointer | null>(null);
  const [headerHidden, setHeaderHidden] = useState(false);
  const [headerScrolled, setHeaderScrolled] = useState(false);
  const list = useLoad<ConversationSummary[]>(showList ? `/snapshots/${snapshotId}/chats` : null);
  const runId = conversation?.runId ?? resultsRunId;
  const findingId = Number(params.get("finding")) || null;
  const finding = useLoad<FindingDetail>(findingId ? `/findings/${findingId}` : null);
  const focus = finding.state.status === "ready" && finding.state.data.run_id === runId ? finding.state.data : null;
  const focusElsewhere = finding.state.status === "ready" && finding.state.data.run_id !== runId ? finding.state.data : null;
  const end = useRef<HTMLDivElement>(null);
  // Every switch (new conversation, opening another) starts a new epoch. A reply or history that arrives for an
  // older epoch belongs to a conversation the user has left, so it is discarded and can never reopen it.
  const epoch = useRef(0);
  const opening = useRef<AbortController | null>(null);
  useEffect(() => { end.current?.scrollIntoView?.({ block: "end" }); }, [messages, pending]);
  useEffect(() => {
    const saved = initialResume.current;
    if (saved) void openConversation(saved);
    return () => { epoch.current += 1; opening.current?.abort(); };
  }, [storageKey]);
  useEffect(() => {
    let anchor = window.scrollY;
    function onScroll() {
      const y = Math.max(0, window.scrollY);
      setHeaderScrolled(y > 24);
      if (y < 80) { setHeaderHidden(false); anchor = y; return; }
      if (Math.abs(y - anchor) < 10) return;
      setHeaderHidden(y > anchor);
      anchor = y;
    }
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  function removeFocus() {
    const next = new URLSearchParams(params);
    next.delete("finding");
    setParams(next, { replace: true });
  }
  function leave() {
    epoch.current += 1;              // abandon any answer still on its way
    opening.current?.abort();        // and any history still loading
    opening.current = null;
    setPending(false); setError(null); setRetryConversation(null);
  }
  function newConversation() {
    leave();
    rememberConversation(storageKey, null);
    setConversation(null); setMessages([]); setShowList(false); setLoadingConv(null);
  }
  async function openConversation(c: ConversationPointer) {
    leave();
    const mine = epoch.current;
    const controller = new AbortController();
    opening.current = controller;
    setLoadingConv(c.conversation_id);
    try {
      const rows = await api<StoredChatMessage[]>(`/snapshots/${snapshotId}/chat/${c.conversation_id}`, { signal: controller.signal });
      if (mine !== epoch.current) return; // the user opened something else meanwhile
      if (!rows.length) {
        rememberConversation(storageKey, null);
        throw new ApiError(404, "This conversation is no longer available. Start a new conversation.");
      }
      rememberConversation(storageKey, { conversation_id: c.conversation_id, run_id: rows[0].run_id });
      setConversation({ id: c.conversation_id, runId: rows[0].run_id }); setMessages(fromStored(rows)); setShowList(false);
    } catch (err) {
      if (mine !== epoch.current) return;
      setRetryConversation(c);
      setError({ message: err instanceof ApiError ? err.message : "The conversation could not be opened.", text: "" });
    } finally {
      if (mine === epoch.current) { setLoadingConv(null); opening.current = null; }
    }
  }

  async function send(text: string) {
    const message = text.trim();
    if (!message || pending || loadingConv !== null || message.length > LIMIT) return;
    const mine = epoch.current;
    setPending(true); setError(null); setDraft("");
    setMessages((prev) => [...prev.filter((m) => !m.failed), { key: `u${Date.now()}`, sender: "user", content: message }]);
    try {
      const answer = await api<ChatAnswer>(`/snapshots/${snapshotId}/chat`, { method: "POST", json: {
        message, ...(conversation ? { conversation_id: conversation.id } : { run_id: resultsRunId }),
        ...(focus ? { finding_id: focus.id } : {}) } });
      if (mine !== epoch.current) return; // the user left this conversation while waiting
      rememberConversation(storageKey, { conversation_id: answer.conversation_id, run_id: answer.run_id });
      setConversation({ id: answer.conversation_id, runId: answer.run_id });
      setMessages((prev) => [...prev, { key: `a${Date.now()}`, sender: "assistant", content: answer.reply, sentAt: answer.sent_at,
        model: answer.model, runId: answer.run_id, problems: answer.problems, references: answer.references, usage: answer.usage,
        omitted: answer.omitted ?? [], cutOff: !!answer.cut_off }]);
    } catch (err) {
      if (mine !== epoch.current) return;
      setMessages((prev) => prev.map((m, i) => (i === prev.length - 1 ? { ...m, failed: true } : m)));
      setError({ message: err instanceof ApiError ? err.message : "TwinSight AI could not answer.", text: message });
      setDraft(message);
    } finally { if (mine === epoch.current) setPending(false); }
  }
  function submit(event: FormEvent) { event.preventDefault(); send(draft); }
  function onKey(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === "Enter" && !event.shiftKey) { event.preventDefault(); send(draft); }
  }

  const stale = conversation && conversation.runId !== resultsRunId;
  return (
    <div className="chat">
      <div className={`chat-head${headerHidden && !showList ? " chat-head-hidden" : ""}${headerScrolled ? " chat-head-scrolled" : ""}`} onFocusCapture={() => setHeaderHidden(false)}>
        <h1>TwinSight AI</h1>
        <span className="run-badge">Using run #{runId}</span>
        <span className="chat-head-spacer" />
        <div className="chat-conv">
          <button className="btn btn-small" aria-expanded={showList} onClick={() => setShowList((v) => !v)}>Conversations</button>
          {showList && (
            <div className="menu chat-conv-list" role="dialog" aria-label="Conversations">
              {list.state.status === "loading" && <p className="muted small" role="status">Loading conversations…</p>}
              {list.state.status === "error" && <LoadError what="conversations" message={list.state.message} onRetry={list.reload} />}
              {list.state.status === "ready" && (list.state.data.length === 0 ? <p className="muted small">No conversations yet.</p> : (
                list.state.data.map((c) => (
                  <button key={c.conversation_id} onClick={() => openConversation(c)} aria-current={conversation?.id === c.conversation_id}>
                    <span>{c.title ?? "Conversation"}</span><small>run #{c.run_id} · {formatTime(c.last_at)}{loadingConv === c.conversation_id ? " · opening…" : ""}</small>
                  </button>))))}
            </div>)}
        </div>
        <button className="btn btn-small" onClick={newConversation}>New conversation</button>
      </div>
      {latestNote}
      {stale && (
        <p className="notice notice-info" role="note">This conversation uses run #{conversation!.runId}. A newer analysis (run #{resultsRunId}) exists.{" "}
          <button className="link-button" onClick={newConversation}>New conversation using run #{resultsRunId}</button></p>)}
      {focusElsewhere && (
        <p className="notice notice-info" role="note">That finding belongs to run #{focusElsewhere.run_id}; this conversation uses run #{runId}.{" "}
          <button className="link-button" onClick={removeFocus}>Stop discussing it</button></p>)}
      {finding.state.status === "error" && <LoadError what="the finding" message={finding.state.message} onRetry={finding.reload} />}

      <div className="chat-thread" aria-live="polite">
        {loadingConv !== null && <p className="muted small" role="status">Loading conversation…</p>}
        {messages.length === 0 && !pending && loadingConv === null && (
          <div className="chat-welcome">
            <p>Ask anything about this snapshot: why something is blocked, what a result means, or what to try next.</p>
            <div className="chat-starters">
              {(focus ? ["Explain this finding", ...STARTERS.slice(0, 3)] : STARTERS).map((q) => (
                <button key={q} className="filter-chip" onClick={() => send(q)}>{q}</button>))}
            </div>
          </div>)}
        {messages.map((m) => m.sender === "user"
          ? <div key={m.key} className={`chat-msg chat-user${m.failed ? " is-failed" : ""}`}><Rich text={m.content} />{m.failed && <small>Not sent</small>}</div>
          : <Answer key={m.key} m={m} />)}
        {pending && <div className="chat-msg chat-ai chat-thinking" role="status">Thinking…</div>}
        <div ref={end} />
      </div>

      {error && (
        <p className="inline-error" role="alert">{error.message}
          {retryConversation && <button className="btn btn-small" onClick={() => openConversation(retryConversation)}>Retry</button>}
          {error.text && <button className="btn btn-small" onClick={() => send(error.text)} disabled={pending}>Try again</button>}</p>)}
      <form className="chat-input" onSubmit={submit} aria-label="Ask TwinSight AI">
        {focus && (
          <span className="chat-chip">Discussing {focus.requirement_codes[0] ?? `finding #${focus.id}`}
            <button type="button" aria-label={`Stop discussing ${focus.requirement_codes[0] ?? "this finding"}`} onClick={removeFocus}>×</button></span>)}
        <div className="chat-input-row">
          <label className="visually-hidden" htmlFor="chat-message">Message</label>
          <textarea id="chat-message" rows={2} maxLength={LIMIT} value={draft} placeholder="Ask about this snapshot…"
            onChange={(e) => setDraft(e.target.value)} onKeyDown={onKey} disabled={pending || loadingConv !== null} />
          <button className="btn btn-primary" type="submit" disabled={pending || loadingConv !== null || !draft.trim()}>{pending ? "Thinking…" : "Send"}</button>
        </div>
        {draft.length > LIMIT - 200 && <small className="muted">{draft.length}/{LIMIT}</small>}
      </form>
    </div>
  );
}

export function AnalystPage() {
  const { list, snapshots, selectedId, overview, reloadOverview } = useSnapshots();
  const data = overview.status === "ready" ? overview.data : null;
  const results = data?.results_run ?? null;
  const latest = data?.latest_run ?? null;
  return (
    <div className="page chat-page">
      {list.status === "ready" && snapshots.length === 0 && (
        <><h1>TwinSight AI</h1><p className="panel muted">No snapshot uploaded yet. Upload one on <Link to="/">the Home page</Link>.</p></>)}
      {selectedId !== null && overview.status === "loading" && <p className="muted" role="status">Loading this snapshot…</p>}
      {overview.status === "error" && <LoadError what="this snapshot" message={overview.message} onRetry={reloadOverview} />}
      {data && !results && (
        <><h1>TwinSight AI</h1><p className="panel muted">Analyse this snapshot first on <Link to="/">the Home page</Link>: TwinSight AI answers from a completed analysis.</p></>)}
      {data && results && (
        <Chat key={`${selectedId}-${results.id}`} snapshotId={selectedId!} resultsRunId={results.id}
          latestNote={latest && latest.id !== results.id
            ? <p className="notice notice-info" role="note">Answers use run #{results.id}. The latest run (#{latest.id}) is {RUN_STATUS_TEXT[latest.status]}.</p> : null} />)}
    </div>
  );
}
