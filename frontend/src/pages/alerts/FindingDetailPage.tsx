import { plainText } from "../../plain";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, ApiError } from "../../api/client";
import type { FindingDetail, FindingExplanation, RequirementResult, Run } from "../../api/types";
import { useSnapshots } from "../../auth/SnapshotContext";
import { Emphasis } from "../../components/Emphasis";
import { formatTime } from "../home/format";
import { categoryOf, checklist, explanationParts } from "./evidence";
import { useLoad } from "./hooks";
import { CategoryPill, Checklist, Chips, LoadError, ReadOnlyStatus, StatusMark } from "./parts";

function ExplanationText({ text, names = [] }: { text: string; names?: string[] }) {
  const parts = explanationParts(text);
  if (!parts) return <p className="ai-answer"><Emphasis text={text} names={names} /></p>;
  return (
    <dl className="ai-parts">
      <dt><strong>What happened</strong></dt><dd><Emphasis text={parts.happened} names={names} /></dd>
      <dt><strong>Suggested next step</strong></dt><dd><Emphasis text={parts.next} names={names} /></dd>
    </dl>
  );
}

function CheckLine({ e }: { e: FindingExplanation }) {
  return <p className="muted small">{e.problems.length
    ? `${e.problems.length} checker warning${e.problems.length === 1 ? "" : "s"}`
    : "Automated checks passed · not a guarantee of accuracy"} · {formatTime(e.created_at)}</p>;
}

/** On-demand explanation from the dedicated finding endpoint (never the chat). */
function AIExplanation({ findingId, names = [] }: { findingId: number; names?: string[] }) {
  const history = useLoad<FindingExplanation[]>(`/findings/${findingId}/explanations`);
  const [latest, setLatest] = useState<FindingExplanation | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const attempts = history.state.status === "ready" ? history.state.data : [];
  const shown = latest ?? attempts[0] ?? null;

  async function generate() {
    setBusy(true);
    setError(null);
    try {
      setLatest(await api<FindingExplanation>(`/findings/${findingId}/explain`, { method: "POST" }));
      history.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "The explanation could not be generated.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel ai-section" aria-label="Analysis">
      <div className="results-head"><h2 className="panel-title">Analysis</h2></div>
      {!shown && <p className="muted small">Generated on demand from this finding's stored evidence only. The finding itself stays the authority.</p>}
      {error && <p className="form-error" role="alert">{error}</p>}
      {shown && (
        <>
          <ExplanationText text={shown.text} names={names} />
          <CheckLine e={shown} />
          {shown.problems.map((p, i) => <p key={i} className="form-error small">{plainText(p)}</p>)}
          {shown.retry_error && <p className="muted small">The automatic retry could not run: {shown.retry_error}</p>}
        </>
      )}
      <button className="btn btn-primary" onClick={generate} disabled={busy}>
        {busy ? "Generating…" : shown ? "Regenerate explanation" : "Generate explanation"}
      </button>
      {history.state.status === "loading" && <p className="muted small" role="status">Loading generation history…</p>}
      {history.state.status === "error" && <LoadError what="generation history" message={history.state.message} onRetry={history.reload} />}
      {attempts.length > 0 && (
        <details className="attempts">
          <summary>Generation history ({attempts.length})</summary>
          <ol>{attempts.map((a, i) => (
            <li key={a.id ?? i}><p className="muted small">Attempt {a.attempt} · {a.passed ? "checks passed" : `${a.problems.length} warning(s)`} · {formatTime(a.created_at)}</p>
              <ExplanationText text={a.text} names={names} /></li>
          ))}</ol>
        </details>
      )}
    </section>
  );
}

export function FindingDetailPage() {
  const id = Number(useParams().findingId);
  const { selectedId } = useSnapshots();
  const finding = useLoad<FindingDetail>(Number.isFinite(id) ? `/findings/${id}` : null);
  const f = finding.state.status === "ready" ? finding.state.data : null;
  const run = useLoad<Run>(f ? `/runs/${f.run_id}` : null);
  const requirements = useLoad<RequirementResult[]>(f ? `/runs/${f.run_id}/requirements` : null);
  const r = run.state.status === "ready" ? run.state.data : null;
  const broken = requirements.state.status === "ready" && f
    ? requirements.state.data.filter((q) => f.requirement_codes.includes(q.code)) : [];

  return (
    <div className="page finding-detail-page">
      {!f && <Link to="/alerts" className="back-link">← All findings</Link>}
      {finding.state.status === "loading" && <p className="muted" role="status">Loading the finding…</p>}
      {finding.state.status === "error" && <LoadError what="the finding" message={finding.state.message} onRetry={finding.reload} />}
      {f && (
        <>
          <div className="page-head">
            <div className="results-head">
              <Link to="/alerts" className="back-link">← All findings</Link>
            </div>
            <h1>{plainText(f.title)}</h1>
            <div className="detail-badges"><CategoryPill category={categoryOf(f.type)} />{f.review_status !== "open" && <ReadOnlyStatus status={f.review_status} />}<Chips codes={f.requirement_codes} /></div>
          </div>
          {r && selectedId !== null && r.snapshot_id !== selectedId && (
            <p className="notice notice-info" role="note">This finding belongs to a different snapshot than the one selected
              at the top. <Link to="/alerts">Back to the selected snapshot's alerts</Link></p>
          )}
          <div className="detail-grid">
            <section className="panel" aria-label="Evidence">
              <div className="results-head">
                <div className="finding-evidence-heading">
                  <h2 className="panel-title">Evidence</h2>
                  {r && <p className="muted finding-run-meta">Run #{r.id} &middot; finished {formatTime(r.finished_at)}</p>}
                </div>
                <Link to={`/simulation?finding=${f.id}`} className="btn btn-primary btn-small finding-simulation-link">Review fix in Simulation Lab</Link>
              </div>
              <p>{plainText(f.summary)}</p>
              <Checklist lines={checklist(f)} />
              <h3 className="eyebrow">Requirements this finding concerns</h3>
              {requirements.state.status === "error" && <LoadError what="the requirement results" message={requirements.state.message} onRetry={requirements.reload} />}
              {broken.length > 0 && (
                <ul className="req-list">{broken.map((q) => (
                  <li key={q.code}><span className="chip">{q.code}</span><span>{q.description}</span>
                    <span className="muted small">expected {q.expected}</span><StatusMark status={q.status} /></li>
                ))}</ul>
              )}
              <details className="raw" data-technical="true">
                <summary>Raw evidence (for engineers)</summary>
                <pre>{JSON.stringify(f.evidence, null, 2)}</pre>
              </details>
            </section>
            <AIExplanation findingId={f.id} names={f.device ? [f.device] : []} />
          </div>
        </>
      )}
    </div>
  );
}
