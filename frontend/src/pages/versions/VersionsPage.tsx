import { useState } from "react";
import { Link } from "react-router-dom";
import { api, ApiError } from "../../api/client";
import type { TwinVersion, VersionComparison, VersionCounts, VersionState } from "../../api/types";
import { useSnapshots } from "../../auth/SnapshotContext";
import { useLoad } from "../alerts/hooks";
import { LoadError, StatusMark } from "../alerts/parts";
import { formatTime, RUN_STATUS_TEXT } from "../home/format";

export const STATE_TEXT: Record<VersionState, string> = {
  ready: "Analysed", updating: "Updating…", verification_unavailable: "Verification unavailable", not_analysed: "Not analysed",
};

/** "22 passed · 2 projected passes · 1 failed · 0 unknown": confirmed and projected passes are never merged. */
export function countsText(c: VersionCounts | null): string {
  if (!c) return "No results";
  return [`${c.passed} passed`, `${c.projected_passes} projected pass${c.projected_passes === 1 ? "" : "es"}`,
          `${c.failed} failed`, `${c.unknown} unknown`].join(" · ");
}

function stateOf(v: TwinVersion): VersionState {
  if (!v.latest_run) return "not_analysed";
  if (v.latest_run.status === "queued" || v.latest_run.status === "running") return "updating";
  return v.latest_run.status === "done" ? "ready" : "verification_unavailable";
}

function Comparison({ snapshotId, versions }: { snapshotId: number; versions: TwinVersion[] }) {
  const [from, setFrom] = useState<number | null>(null);
  const [to, setTo] = useState<number | null>(null);
  const url = from !== null && to !== null && from !== to ? `/snapshots/${snapshotId}/versions/compare?from=${from}&to=${to}` : null;
  const cmp = useLoad<VersionComparison>(url);
  const side = (s: VersionComparison["from"]) => (
    <div className="version-side">
      <strong>v{s.version.number}</strong> · {s.run ? `run #${s.run.id} (${RUN_STATUS_TEXT[s.run.status]})` : "no analysis"} · {STATE_TEXT[s.state]}
      <div className="muted small">{countsText(s.counts)}</div>
    </div>);
  return (
    <section className="panel" aria-label="Compare versions">
      <h2 className="panel-title">Compare versions</h2>
      <div className="sim-pickers">
        <div className="field"><label htmlFor="cmp-from">From</label>
          <select id="cmp-from" className="select" value={from ?? ""} onChange={(e) => setFrom(Number(e.target.value) || null)}>
            <option value="">Choose…</option>{versions.map((v) => <option key={v.id} value={v.id}>v{v.number}</option>)}</select></div>
        <div className="field"><label htmlFor="cmp-to">To</label>
          <select id="cmp-to" className="select" value={to ?? ""} onChange={(e) => setTo(Number(e.target.value) || null)}>
            <option value="">Choose…</option>{versions.map((v) => <option key={v.id} value={v.id}>v{v.number}</option>)}</select></div>
      </div>
      {url && cmp.state.status === "loading" && <p className="muted" role="status">Comparing…</p>}
      {cmp.state.status === "error" && <LoadError what="the comparison" message={cmp.state.message} onRetry={cmp.reload} />}
      {url && cmp.state.status === "ready" && (() => {
        const c = cmp.state.data;
        return (
          <div className="version-comparison">
            <div className="version-sides">{side(c.from)}<span aria-hidden="true">→</span>{side(c.to)}</div>
            {c.note && <p className="notice notice-warn" role="note">{c.note}</p>}
            {c.requirements && (
              <table className="table"><caption className="visually-hidden">Requirement comparison</caption>
                <thead><tr><th>Requirement</th><th>v{c.from.version.number}</th><th>v{c.to.version.number}</th><th>Change</th></tr></thead>
                <tbody>{c.requirements.map((r) => (
                  <tr key={r.code}><td><strong>{r.code}</strong></td>
                    <td>{r.before ? <StatusMark status={r.before as "pass"} projected={!!r.before_projected} /> : "—"}</td>
                    <td>{r.after ? <StatusMark status={r.after as "pass"} projected={!!r.after_projected} /> : "—"}</td>
                    <td>{r.change.replace(/_/g, " ")}</td></tr>))}</tbody></table>)}
            <h3>Configuration changes ({c.files.length} file{c.files.length === 1 ? "" : "s"})</h3>
            {c.files.length === 0 ? <p className="muted">No configuration differences.</p> : c.files.map((f) => (
              <details key={f.file} className="diff-file"><summary>{f.file} · {f.change}</summary><pre className="diff">{f.diff}</pre></details>))}
          </div>);
      })()}
    </section>
  );
}

export function VersionsPage() {
  const { selectedId, overview, reloadOverview } = useSnapshots();
  const data = overview.status === "ready" ? overview.data : null;
  const list = useLoad<TwinVersion[]>(selectedId !== null ? `/snapshots/${selectedId}/versions` : null);
  const versions = list.state.status === "ready" ? list.state.data : null;
  const [busy, setBusy] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [confirming, setConfirming] = useState<number | null>(null);
  const twin = data?.active_version ?? null;
  async function activate(v: TwinVersion) {
    setBusy(v.id); setError(null); setConfirming(null);
    try { await api(`/versions/${v.id}/activate`, { method: "POST" }); list.reload(); reloadOverview(); }
    catch (err) { setError(err instanceof ApiError ? err.message : "The request failed."); }
    finally { setBusy(null); }
  }
  return (
    <div className="page">
      <div className="page-head"><div className="page-location"><Link to="/network" className="page-parent">Network</Link><span className="page-separator" aria-hidden="true">/</span><h1>Versions</h1></div>
        </div>
      {selectedId === null && <p className="panel muted">No snapshot selected. Upload one on <Link to="/">the Home page</Link>.</p>}
      {twin && (
        <p className="panel" role="status">Active: <strong>Twin v{twin.number}</strong> · {STATE_TEXT[twin.state]}
          {twin.counts && <> · {countsText(twin.counts)}</>}</p>)}
      {list.state.status === "error" && <LoadError what="the versions" message={list.state.message} onRetry={list.reload} />}
      {versions && (
        <section className="panel" aria-label="Version history">
          <h2 className="panel-title">History</h2>
          <table className="table">
            <thead><tr><th>Version</th><th>From</th><th>Applied candidate</th><th>Created</th><th>Analysis</th><th>Actions</th></tr></thead>
            <tbody>{versions.map((v) => {
              const state = stateOf(v);
              return (
                <tr key={v.id} aria-current={v.active ? "true" : undefined}>
                  <td><strong>v{v.number}</strong>{v.active && <span className="chip">Active</span>}</td>
                  <td>{v.parent_id === null ? "Upload" : `v${versions.find((p) => p.id === v.parent_id)?.number ?? "?"}`}</td>
                  <td>{v.candidate_id ? <Link to={`/simulation?candidate=${v.candidate_id}`}>#{v.candidate_id}</Link> : "—"}</td>
                  <td>{formatTime(v.created_at)}</td>
                  <td>{v.latest_run ? `run #${v.latest_run.id} · ${STATE_TEXT[state]}` : STATE_TEXT[state]}</td>
                  <td className="actions-cell">
                    <a className="btn btn-small" href={`/api/versions/${v.id}/package`} download>Download</a>
                    {!v.active && (confirming === v.id
                      ? <><button className="btn btn-small btn-primary" onClick={() => activate(v)} disabled={busy !== null}>Confirm rollback to v{v.number}</button>
                          <button className="btn btn-small" onClick={() => setConfirming(null)}>Cancel</button></>
                      : <button className="btn btn-small" onClick={() => setConfirming(v.id)} disabled={busy !== null || twin?.state === "updating"}>
                          {v.number < (twin?.number ?? 0) ? "Roll back" : "Activate"}</button>)}
                  </td>
                </tr>);
            })}</tbody>
          </table>
          {error && <p className="form-error" role="alert">{error}</p>}
          <p className="muted small">Branches are kept: applying a repair on top of an older version starts a new branch, and later versions stay in this history.</p>
        </section>)}
      {versions && selectedId !== null && <Comparison snapshotId={selectedId} versions={versions} />}
    </div>
  );
}
