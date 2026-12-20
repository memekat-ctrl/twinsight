import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useLocation, useSearchParams } from "react-router-dom";
import { AlertsTable, type DeepLink } from "./AlertsTable";
import type { Finding, IssueReport, RequirementResult, Run } from "../../api/types";
import { AlertsSummary } from "./AlertsSummary";
import { useSnapshots } from "../../auth/SnapshotContext";
import { formatTime, RUN_STATUS_TEXT } from "../home/format";
import { useRemembered } from "../../state/pageMemory";
import { useLoad } from "./hooks";
import { LoadError, StatusMark } from "./parts";

/* ------------------------------------------------------------------ the diagnostic strip */
function RequirementsTab({ requirements }: { requirements: RequirementResult[] }) {
  const [status, setStatus] = useState("");
  const [kind, setKind] = useState("");
  const kinds = [...new Set(requirements.map((r) => r.kind))];
  const shown = requirements.filter((r) => (!status || r.status === status) && (!kind || r.kind === kind));
  return (
    <section className="panel" aria-label="Requirement results">
      <div className="alert-filters">
        <select className="select" aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">All results</option><option value="pass">Pass</option><option value="fail">Fail</option><option value="unknown">Unknown</option>
        </select>
        <select className="select" aria-label="Kind" value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="">All kinds</option>{kinds.map((k) => <option key={k}>{k}</option>)}
        </select>
        <span className="muted small">Showing {shown.length} of {requirements.length}</span>
      </div>
      <div className="table-wrap">
        <table className="data-table">
          <thead><tr><th scope="col">Requirement</th><th scope="col">Kind</th><th scope="col">Description</th>
            <th scope="col">Expected</th><th scope="col">Result</th></tr></thead>
          <tbody>
            {shown.map((r) => (
              <tr key={r.code}>
                <th scope="row"><span className="chip">{r.code}</span></th>
                <td>{r.kind}</td>
                <td>{r.description}{r.status === "unknown" && r.notes.length > 0 && (
                  <ul className="req-notes">{r.notes.map((n, i) => <li key={i}>{n}</li>)}</ul>)}</td>
                <td>{r.expected}</td>
                <td><StatusMark status={r.status} projected={r.status === "pass" && r.coverage === "projected"} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ analysis history */
function History({ snapshotId, resultsRunId }: { snapshotId: number; resultsRunId: number | null }) {
  const { state, reload } = useLoad<Run[]>(`/snapshots/${snapshotId}/runs`);
  return (
    <section className="panel" aria-labelledby="history-title">
      <h2 id="history-title" className="panel-title">Analysis history</h2>
      {state.status === "loading" && <p className="muted" role="status">Loading the history…</p>}
      {state.status === "error" && <LoadError what="the history" message={state.message} onRetry={reload} />}
      {state.status === "ready" && (state.data.length === 0 ? <p className="muted">No analysis has been run yet.</p> : (
        <ol className="history">
          {[...state.data].sort((a, b) => b.id - a.id).map((r) => (
            <li key={r.id} className={r.id === resultsRunId ? "history-current" : undefined}>
              <span className="history-dot" aria-hidden="true" />
              <span><strong>Run #{r.id}</strong>{r.kind === "candidate" ? " · candidate (Simulation Lab)" : ""} — {RUN_STATUS_TEXT[r.status]}</span>
              <span className="muted small">{formatTime(r.finished_at ?? r.started_at)}</span>
              {r.id === resultsRunId && <span className="chip">Results shown</span>}
            </li>
          ))}
        </ol>
      ))}
    </section>
  );
}

/* ------------------------------------------------------------------ page */
function RunAlerts({ runId, snapshotId, version, issueCounts }: { runId: number; snapshotId: number; version: number;
  issueCounts: { open: number; projected: number; not_confirmed: number; closed: number } | null }) {
  const findings = useLoad<Finding[]>(`/runs/${runId}/findings`);
  const requirements = useLoad<RequirementResult[]>(`/runs/${runId}/requirements`);
  const [params] = useSearchParams();
  const location = useLocation();
  const memKey = `alerts:${snapshotId}:v${version}:${runId}`;
  const [tab, setTab] = useRemembered<"alerts" | "requirements" | "history">(`${memKey}:tab`, "alerts");
  // An explicit ?view= link SELECTS a tab once per navigation (location.key changes even for the same link); it never
  // locks the tabs afterwards.
  const linked = params.get("view");
  useEffect(() => {
    if (linked === "alerts" || linked === "requirements" || linked === "history") setTab(linked);
    else if (params.has("status") || params.has("alert")) setTab("alerts");
  }, [location.key, linked, setTab]);  // eslint-disable-line react-hooks/exhaustive-deps
  // The table's deep link (status / alert) is handed over once per navigation and marked consumed here, so a later
  // tab switch (which remounts the table) does not re-apply it.
  const consumed = useRef<string | null>(null);
  const deepLink: DeepLink | null = consumed.current !== location.key && (params.has("status") || params.has("alert"))
    ? { key: location.key, status: params.get("status"), alert: params.get("alert") } : null;
  const report = useLoad<IssueReport>(`/snapshots/${snapshotId}/issues`);
  const list = findings.state.status === "ready" ? findings.state.data : null;
  const reqs = requirements.state.status === "ready" ? requirements.state.data : null;
  const issues = report.state.status === "ready" && report.state.data.state === "ready" ? report.state.data.issues : null;
  const names = useMemo(() => [...new Set((list ?? []).map((f) => f.device).filter((d): d is string => !!d))], [list]);
  return (
    <>
      {findings.state.status === "error" && <LoadError what="the findings" message={findings.state.message} onRetry={findings.reload} />}
      {requirements.state.status === "error" && <LoadError what="the requirement results" message={requirements.state.message} onRetry={requirements.reload} />}
      <AlertsSummary requirements={reqs} issues={issues} />
      <div className="tabs" role="tablist" aria-label="Alerts">
        <button role="tab" aria-selected={tab === "alerts"} onClick={() => setTab("alerts")}>Alerts{issueCounts ? ` (${issueCounts.open} open)` : ""}</button>
        <button role="tab" aria-selected={tab === "requirements"} onClick={() => setTab("requirements")}>Requirements ({reqs?.length ?? "…"})</button>
        <button role="tab" aria-selected={tab === "history"} onClick={() => setTab("history")}>Analysis history</button>
      </div>
      {tab === "alerts" && <AlertsTable report={report} runId={runId} memKey={memKey} names={names}
        deepLink={deepLink} onConsumed={(k) => { consumed.current = k; }} />}
      {tab === "history" && <History snapshotId={snapshotId} resultsRunId={runId} />}
      {tab === "requirements" && (reqs
        ? <RequirementsTab requirements={reqs} />
        : requirements.state.status === "loading" && <p className="muted" role="status">Loading requirement results…</p>)}
    </>
  );
}

export function AlertsPage() {
  const { list, snapshots, selectedId, overview, reloadOverview } = useSnapshots();
  const data = overview.status === "ready" ? overview.data : null;
  const results = data?.results_run ?? null;
  const latest = data?.latest_run ?? null;
  const twin = data?.active_version ?? null;
  return (
    <div className="page alerts-page">
      <div className="page-head">
        <h1>Alerts</h1>

      </div>
      {list.status === "ready" && snapshots.length === 0 && (
        <p className="panel muted">No snapshot uploaded yet. Upload a network package on <Link to="/">the Home page</Link>.</p>
      )}
      {selectedId !== null && overview.status === "loading" && <p className="muted" role="status">Loading this snapshot…</p>}
      {overview.status === "error" && <LoadError what="this snapshot" message={overview.message} onRetry={reloadOverview} />}
      {data && (results ? (
        <>
          <p className="run-source muted small" role="note">
            Results of <strong>run #{results.id}</strong>, finished {formatTime(results.finished_at)}.
          </p>
          {latest && latest.id !== results.id && (
            <p className="notice notice-info" role="note">
              These results are from an <strong>older run (#{results.id})</strong>. The latest run (#{latest.id}) is{" "}
              {RUN_STATUS_TEXT[latest.status]}.
            </p>
          )}
          <RunAlerts key={`${results.id}-v${twin?.number ?? 0}`} runId={results.id} snapshotId={data.snapshot.id}
            version={twin?.number ?? 0} issueCounts={twin?.issues ?? null} />
        </>
      ) : twin?.state === "updating" ? (
        <p className="panel notice notice-info" role="status"><span className="spinner" aria-hidden="true" /> <strong>Twin v{twin.number} is updating:</strong> its
          analysis has not finished. Findings and issue statuses from earlier versions are not shown.</p>
      ) : twin?.state === "verification_unavailable" ? (
        <p className="panel notice notice-warn" role="alert"><strong>Verification unavailable for twin v{twin.number}:</strong> its latest analysis
          {latest ? ` (run #${latest.id}) ${RUN_STATUS_TEXT[latest.status]}` : " did not complete"}. Findings and issue statuses from earlier versions are not shown.</p>
      ) : (
        <p className="panel muted">This snapshot has no completed analysis yet. Run it on <Link to="/">the Home page</Link> to see findings.</p>
      ))}
      {data && !results && selectedId !== null && <History snapshotId={selectedId} resultsRunId={null} />}
    </div>
  );
}
