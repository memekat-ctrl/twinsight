import { plainText } from "../../plain";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import type { FindingDetail, Issue, IssueReport, IssueRow, IssueStatus } from "../../api/types";
import { Emphasis } from "../../components/Emphasis";
import { useRemembered } from "../../state/pageMemory";
import { FINDING_TYPE } from "../home/format";
import { categoryOf, CATEGORY_ORDER } from "./evidence";
import { useLoad } from "./hooks";
import { CategoryPill, Chips, LoadError } from "./parts";
import { InfoButton } from "../../components/InfoButton";
import type { Loadable } from "../home/hooks";

/** One unified alerts table (Qualys-style) powered by the tracked-issue data of the active twin version, with a
 * Status filter in the column header and an on-demand slide-over drawer for details. */
export type StatusFilter = "all" | "open" | "closed" | "not_confirmed" | "projected";
export const STATUS_FILTERS: { id: StatusFilter; title: string; definition: string }[] = [
  { id: "all", title: "All", definition: "Every tracked alert of the active twin version, whatever its status." },
  { id: "open", title: "Open", definition: "Still present in this version, newly revealed by a repair, or reopened after being closed." },
  { id: "closed", title: "Closed", definition: "Confirmed resolved by a version's own analysis. Never closed just because a finding disappeared." },
  { id: "not_confirmed", title: "Not confirmed", definition: "No longer reported, but not proven resolved: hidden behind another fault, untested or unknown. Kept until confirmed." },
  { id: "projected", title: "Projected", definition: "A service assumed running after an applied restart. Pending fresh evidence; never a confirmed fix." },
];
export const matchesFilter = (i: Issue, f: StatusFilter) =>
  f === "all" || (f === "open" ? i.status === "open" || i.status === "reopened" : i.status === f);
export const filterLabel = (f: StatusFilter) => STATUS_FILTERS.find((x) => x.id === f)!.title;

export function statusText(s: IssueStatus): string {
  return { open: "Open", reopened: "Open", closed: "Closed", not_confirmed: "Not confirmed", projected: "Projected" }[s] ?? s;
}
export function provenance(i: Issue): string {
  if (i.status === "closed" && i.closed_in?.version !== undefined && i.closed_in?.version !== null)
    return `Closed in v${i.closed_in.version}${i.closed_in.candidate_id ? ` by candidate #${i.closed_in.candidate_id}` : ""}.`;
  if (i.status === "reopened") return `Reopened in v${i.status_since ?? "?"} after being closed.`;
  if (i.status === "not_confirmed") return `No longer reported since v${i.status_since ?? "?"}; not confirmed resolved.`;
  if (i.status === "projected") return `Projected since v${i.status_since ?? i.first_seen}; the recorded observation is unchanged.`;
  if (i.revealed_in !== null && i.revealed_in !== undefined) return `Revealed after applying v${i.revealed_in}.`;
  return `Open since v${i.first_seen}.`;
}
const tone = (s: IssueStatus) => (s === "closed" ? "pass" : s === "projected" ? "warn" : s === "not_confirmed" ? "unknown" : "fail");
export const encodeKey = (key: string) => encodeURIComponent(key);

function StatusInfo() {
  return (
    <InfoButton label="What the statuses mean" title="Status definitions">
      <dl>{STATUS_FILTERS.filter((f) => f.id !== "all").map((f) => <div key={f.id}><dt>{f.title}</dt><dd>{f.definition}</dd></div>)}
        <div><dt>Reopened</dt><dd>An Open alert that had been closed in an earlier version and is reported again.</dd></div></dl>
    </InfoButton>
  );
}

/** The slide-over drawer: fixed, over the table, no space reserved; closes with X, Escape or the scrim; focus is
 * trapped while open and restored to the alert name afterwards. */
/** Where the overlay may appear: the table area only — from the bottom of the Alerts/Requirements/History tabs (measured,
 * never a fixed pixel offset) to the bottom of the viewport, between the table section's left and right edges. */
type Anchor = { top: number; left: number; right: number; width: number };
const DRAWER_MAX = 520;
function useAnchor(section: React.RefObject<HTMLElement | null>, active: boolean): Anchor {
  const [anchor, setAnchor] = useState<Anchor>({ top: 0, left: 0, right: 0, width: DRAWER_MAX });
  useEffect(() => {
    if (!active) return;
    const measure = () => {
      const sec = section.current;
      if (!sec) return;
      const rect = sec.getBoundingClientRect();
      // The table CARD's own outer top edge (not the tabs' border, not an inset content edge).
      const cardTop = rect.top;
      // Never under the sticky app header: when the card scrolls above it, the drawer starts at the header's bottom.
      const header = document.querySelector<HTMLElement>(".topbar");
      const headerBottom = header ? header.getBoundingClientRect().bottom : 0;
      const left = Math.max(0, rect.left), right = Math.max(0, window.innerWidth - rect.right);
      setAnchor({ top: Math.max(0, cardTop, headerBottom), left, right,
                  width: Math.max(0, Math.min(DRAWER_MAX, window.innerWidth - left - right)) });   // never wider than the table area
    };
    measure();
    window.addEventListener("scroll", measure, true);
    window.addEventListener("resize", measure);
    const ro = typeof ResizeObserver !== "undefined" && section.current ? new ResizeObserver(measure) : null;
    ro?.observe(section.current!);
    return () => { window.removeEventListener("scroll", measure, true); window.removeEventListener("resize", measure); ro?.disconnect(); };
  }, [section, active]);
  return anchor;
}

function IssueDetail({ issue, runId, names, heading }: { issue: Issue; runId: number; names: string[]; heading?: boolean }) {
  const currentFinding = issue.last_seen?.run_id === runId ? issue.last_seen?.finding_ids?.[0] ?? null : null;
  const historicalFinding = issue.last_seen?.run_id !== runId ? issue.last_seen?.finding_ids?.[0] ?? null : null;
  const detail = useLoad<FindingDetail>(currentFinding ? `/findings/${currentFinding}` : null);
  const canSimulate = detail.state.status === "ready" && (detail.state.data.supported_changes?.length ?? 0) > 0;
  return (
    <div className="issue-component" aria-label={plainText(issue.title)}>
      {heading && (
        <div className="component-head">
          <span className={`mark mark-${tone(issue.status)}`}>{statusText(issue.status)}</span>
          {issue.status === "reopened" && <span className="chip chip-reopened">Reopened</span>}
          <strong><Emphasis text={issue.title} names={names} /></strong>
          <span className="muted small">{FINDING_TYPE[issue.type] ?? issue.type}</span>
        </div>)}
      <section aria-label="Current result"><h3>Current result</h3>
        <p className="small"><strong>Status:</strong> {statusText(issue.status)}{issue.status === "reopened" ? " (reopened)" : ""} · {provenance(issue)}</p>
        {(issue.status === "open" || issue.status === "reopened") && <p><Emphasis text={issue.summary} names={names} /></p>}
        {issue.status === "closed" && (issue.evidence.length > 0
          ? <><p><strong>Resolved.</strong> Confirmed by this version's own analysis:</p>
              <ul className="small">{issue.evidence.map((e, k) => <li key={k}><Emphasis text={e} names={names} /></li>)}</ul></>
          : <p className="small notice notice-warn">Marked closed, but no confirmation evidence is recorded for this version. Treat the resolution as unverified.</p>)}
        {issue.status === "not_confirmed" && (
          <><p><strong>Not confirmed.</strong> The fault is no longer reported, but this version's analysis could not prove it resolved. It stays tracked until confirmed.</p>
            {issue.evidence.length > 0 && <ul className="small">{issue.evidence.map((e, k) => <li key={k}><Emphasis text={e} names={names} /></li>)}</ul>}</>)}
        {issue.status === "projected" && (
          <><p><strong>Projected, pending fresh evidence.</strong> The service is only assumed running (a restart applied to the twin); the recorded observation is unchanged. Collect fresh evidence; this is never a confirmed fix.</p>
            {issue.evidence.length > 0 && <ul className="small">{issue.evidence.map((e, k) => <li key={k}><Emphasis text={e} names={names} /></li>)}</ul>}</>)}
      </section>
      {issue.status !== "open" && issue.status !== "reopened" && (
        <section aria-label="Original fault (historical)"><h3>Original fault (historical)</h3>
          <p className="small"><Emphasis text={issue.summary} names={names} /></p>
          <p className="muted small">As first reported in v{issue.first_seen}{issue.last_seen ? ` (last reported by run #${issue.last_seen.run_id})` : ""}. Not the current state.</p>
        </section>)}
      <section aria-label="Version history"><h3>Version history</h3>
        <ol className="issue-history small">{(issue.history ?? []).map((h) => (
          <li key={h.version}><strong>v{h.version}</strong> · run #{h.run_id}{h.candidate_id ? ` · candidate #${h.candidate_id}` : ""} · {statusText(h.status)}{h.status === "reopened" ? " (reopened)" : ""}
            {h.finding_ids.length > 0 && <> · {h.finding_ids.map((id) => <Link key={id} to={`/alerts/${id}`}>finding #{id}{h.run_id !== runId ? " (historical)" : ""}</Link>)}</>}
          </li>))}</ol>
      </section>
      <section aria-label="Actions"><h3>Actions</h3>
        <div className="drawer-actions">
          {currentFinding && <Link className="btn btn-small btn-primary" to={`/alerts/${currentFinding}`}>Open full alert details</Link>}
          {currentFinding && canSimulate && <Link className="btn btn-small btn-outline" to={`/simulation?finding=${currentFinding}`}>Simulate a fix</Link>}
          {historicalFinding && <Link className="btn btn-small" to={`/alerts/${historicalFinding}`}>Historical finding #{historicalFinding} (run #{issue.last_seen?.run_id})</Link>}
          {issue.closed_in?.candidate_id && <Link className="btn btn-small" to={`/simulation?candidate=${issue.closed_in.candidate_id}`}>
            Historical candidate #{issue.closed_in.candidate_id} (applied in v{issue.closed_in.version})</Link>}
          <Link className="btn btn-small" to="/versions">Versions</Link>
        </div>
        {!currentFinding && !historicalFinding && <p className="muted small">No finding reported this alert in a completed analysis.</p>}
      </section>
    </div>
  );
}

function Drawer({ row, issues, runId, names, onClose, anchor }: { row: IssueRow; issues: Issue[]; runId: number; names: string[]; onClose: () => void; anchor: Anchor }) {
  const box = useRef<HTMLDivElement>(null);
  const members = row.components.map((c) => issues.find((i) => i.key === c.key)).filter((i): i is Issue => !!i);
  useEffect(() => {
    const el = box.current!;
    const focusable = () => [...el.querySelectorAll<HTMLElement>("a[href], button:not([disabled]), [tabindex]:not([tabindex='-1'])")];
    focusable()[0]?.focus({ preventScroll: true });   // focusing the drawer never moves or interrupts the page scroll
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") { e.preventDefault(); onClose(); return; }
      if (e.key !== "Tab") return;
      const items = focusable(); if (items.length === 0) return;
      const first = items[0], last = items[items.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [onClose]);
  const categories = [...new Set(row.components.map((c) => categoryOf(c.type)))];
  return (
    <>
      <div className="drawer-scrim" onClick={onClose} aria-hidden="true" style={{ top: anchor.top, left: anchor.left, right: anchor.right }} />
      <div className="alert-drawer" role="dialog" aria-modal="true" aria-labelledby="drawer-title" ref={box} style={{ top: anchor.top, right: anchor.right, width: anchor.width }}>
        <div className="drawer-head">
          <span className={`mark mark-${tone(row.status)}`}>{statusText(row.status)}</span>
          {row.components.some((c) => c.status === "reopened") && <span className="chip chip-reopened">Reopened</span>}
          {row.mixed && <span className="chip">Mixed statuses</span>}
          <button type="button" className="btn btn-small drawer-close" aria-label="Close details" onClick={onClose}>×</button>
          <h2 id="drawer-title"><Emphasis text={row.title} names={names} /></h2>
        </div>
        <div className="drawer-body">
          {row.kind === "policy" && (
            <p className="small">{categories.map((c) => <CategoryPill key={c} category={c} />)} This firewall policy is reported by {row.components.length} checks.
              {row.mixed ? " Their statuses differ; each is explained below." : " Both are shown below."}</p>)}
          {members.map((m) => <IssueDetail key={m.key} issue={m} runId={runId} names={names} heading={row.kind === "policy"} />)}
        </div>
      </div>
    </>
  );
}

/** A deep link, consumed ONCE per navigation by the parent (which survives tab switches): status filter and/or alert. */
export interface DeepLink { key: string; status: string | null; alert: string | null }

export function AlertsTable({ report, runId, memKey, names, deepLink, onConsumed }: {
  report: { state: Loadable<IssueReport>; reload: () => void }; runId: number; memKey: string; names: string[];
  deepLink: DeepLink | null; onConsumed: (key: string) => void;
}) {
  const [filter, setFilter] = useRemembered<StatusFilter>(`${memKey}:statusFilter`, "open");
  const [selected, setSelected] = useRemembered<string | null>(`${memKey}:selectedAlert`, null);
  const [openKey, setOpenKey] = useState<string | null>(null);
  const openers = useRef(new Map<string, HTMLButtonElement>());
  const restoreTo = useRef<string | null>(null);
  const issues = report.state.status === "ready" ? report.state.data.issues : null;
  const allRows: IssueRow[] | null = useMemo(() => {
    if (!issues) return null;
    const rows = report.state.status === "ready" ? report.state.data.rows : undefined;
    return rows ?? issues.map((i) => ({ key: i.key, kind: "issue" as const, status: i.status, mixed: false, title: i.title, device: i.device,
      components: [{ key: i.key, type: i.type, status: i.status, title: i.title }], requirement_codes: i.requirement_codes }));
  }, [issues, report.state]);
  // Deep links select the filter / open the drawer once per navigation; they never lock later navigation. A linked
  // alert is applied once the alerts are loaded, and its row is REVEALED: without an explicit status the filter
  // becomes the alert's own status, so an opener exists in the table for focus restoration.
  const [pending, setPending] = useState<DeepLink | null>(null);
  useEffect(() => { if (deepLink) { setPending(deepLink); onConsumed(deepLink.key); } }, [deepLink?.key]);  // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (!pending || !issues) return;
    const s = pending.status as StatusFilter | null;
    const explicit = s && STATUS_FILTERS.some((f) => f.id === s) ? s : null;
    const target = pending.alert && allRows ? allRows.find((r) => r.key === pending.alert || r.components.some((c) => c.key === pending.alert)) ?? null : null;
    if (explicit) setFilter(explicit);
    if (target) {
      if (!explicit || !matchesFilter(target as unknown as Issue, explicit)) setFilter(target.status === "reopened" ? "open" : (target.status as StatusFilter));
      setSelected(target.key); setOpenKey(target.key);
    }
    setPending(null);
  }, [pending, issues, allRows]);  // eslint-disable-line react-hooks/exhaustive-deps
  const rows = useMemo(() => (allRows ?? []).filter((r) => matchesFilter(r as unknown as Issue, filter))
    .sort((a, b) => CATEGORY_ORDER.indexOf(categoryOf(a.components[0].type)) - CATEGORY_ORDER.indexOf(categoryOf(b.components[0].type)) || a.title.localeCompare(b.title)), [allRows, filter]);
  const open = allRows?.find((r) => r.key === openKey) ?? null;
  const filterRef = useRef<HTMLSelectElement>(null);
  const sectionRef = useRef<HTMLElement>(null);
  const anchor = useAnchor(sectionRef, openKey !== null);
  // Room for the drawer: with only a few rows the table card can sit near the bottom of the viewport, so the drawer
  // (anchored to the card's top) would get almost no height. While an alert is open, the card is given enough minimum
  // height to fill the viewport below the sticky header and the page is scrolled so the card's top sits just under
  // the header. On close the minimum height goes away, so there is no permanent blank area.
  const GAP = 8;
  const headerBottom = () => { const header = document.querySelector<HTMLElement>(".topbar"); return header ? header.getBoundingClientRect().bottom : 0; };
  const [room, setRoom] = useState<number | null>(null);
  useEffect(() => {
    // The card must be able to reach the header: viewport height below the sticky header (re-measured on resize).
    if (openKey === null) { setRoom(null); return; }
    const measure = () => setRoom(Math.max(0, window.innerHeight - headerBottom() - GAP));
    measure();
    window.addEventListener("resize", measure);
    return () => window.removeEventListener("resize", measure);
  }, [openKey]);
  // Bring the card's top just under the header once the extra height is in the DOM. The scroll is instant (a smooth
  // scroll can be cancelled by focus moving into the drawer or by the user's wheel, which left the drawer low), and
  // checked again on the next frames in case layout was still settling. Runs for every alert opened, not only the first.
  useLayoutEffect(() => {
    if (room === null || openKey === null) return;
    let frames = 0, raf = 0;
    const settle = () => {
      const sec = sectionRef.current;
      if (!sec) return;
      const off = sec.getBoundingClientRect().top - headerBottom() - GAP;
      if (off > 1) window.scrollTo({ top: window.scrollY + off, behavior: "instant" as ScrollBehavior });
      if (++frames < 3) raf = requestAnimationFrame(settle);
    };
    settle();
    return () => cancelAnimationFrame(raf);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [room, openKey]);
  const close = () => {
    const key = restoreTo.current ?? openKey;
    setOpenKey(null);
    // Restore focus to the alert's own opener; if no opener is visible, to the Status filter (never document.body).
    requestAnimationFrame(() => {
      const opener = key ? openers.current.get(key) : undefined;
      if (opener && opener.isConnected) opener.focus(); else filterRef.current?.focus();
    });
  };
  if (report.state.status === "loading") return <p className="muted" role="status">Loading alerts…</p>;
  if (report.state.status === "error") return <LoadError what="the alerts" message={report.state.message} onRetry={report.reload} />;
  const data = report.state.data;
  if (data.state !== "ready" || !issues) return <p className="notice notice-warn" role="status">{data.note ?? "No alert statuses for this version yet."}</p>;
  return (
    <section className="panel alerts-section" aria-label="Alerts" ref={sectionRef} style={room !== null ? { minHeight: room } : undefined}>
      <div className="alert-filters">
        <span className="muted small">Showing {rows.length} of {(allRows ?? []).length} · {filter === "all" ? "all statuses" : filterLabel(filter)}</span>
        <span className="muted small">Select an alert to view evidence and history</span>
      </div>
      <div className="table-wrap">
        <table className="data-table alerts-table">
          <caption className="visually-hidden">Alerts of the active twin version</caption>
          <thead><tr>
            <th scope="col">Type</th><th scope="col">Alert name</th><th scope="col">Device</th><th scope="col">Requirement IDs</th>
            <th scope="col"><span className="status-col">
              <label htmlFor="status-filter" className="visually-hidden">Filter by status</label>
              <select id="status-filter" ref={filterRef} className="select select-small" value={filter} onChange={(e) => setFilter(e.target.value as StatusFilter)} aria-label="Status filter">
                {STATUS_FILTERS.map((f) => <option key={f.id} value={f.id}>{f.title}{f.id !== "all" ? ` (${(allRows ?? []).filter((r) => matchesFilter(r as unknown as Issue, f.id)).length})` : ` (${(allRows ?? []).length})`}</option>)}
              </select>
              <StatusInfo />
            </span></th>
          </tr></thead>
          <tbody>
            {rows.length === 0 && <tr><td colSpan={5} className="muted">No alerts with this status.</td></tr>}
            {rows.map((r) => (
              <tr key={r.key} aria-selected={selected === r.key} className={selected === r.key ? "is-selected" : undefined}>
                <td>{[...new Set(r.components.map((c) => categoryOf(c.type)))].map((c) => <CategoryPill key={c} category={c} />)}</td>
                <td><button type="button" className="link-btn alert-name" ref={(el) => { if (el) openers.current.set(r.key, el); }}
                  onClick={() => { setSelected(r.key); restoreTo.current = r.key; setOpenKey(r.key); }}>
                  <Emphasis text={r.title} names={names} /></button></td>
                <td>{r.device ? <strong>{r.device}</strong> : <span className="muted">—</span>}</td>
                <td><Chips codes={r.requirement_codes} /></td>
                <td><span className={`mark mark-${tone(r.status)}`}>{statusText(r.status)}</span>
                  {r.components.some((c) => c.status === "reopened") && <span className="chip chip-reopened">Reopened</span>}
                  {r.mixed && <span className="chip" title="The checks on this policy have different statuses; see the details">Mixed</span>}</td>
              </tr>))}
          </tbody>
        </table>
      </div>
      {open && issues && <Drawer row={open} issues={issues} runId={runId} names={names} onClose={close} anchor={anchor} />}
    </section>
  );
}
