import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import type { Candidate, FindingDetail, Issue, IssueReport, RequirementResult, Topology } from "../../api/types";
import { api } from "../../api/client";
import { Busy } from "../../components/Busy";
import { Emphasis } from "../../components/Emphasis";
import { InfoButton } from "../../components/InfoButton";
import { StatusMark } from "../alerts/parts";
import { RUN_STATUS_TEXT } from "../home/format";
import { drawable, GROUP_LABEL, recordText, STATE_TEXT, VERDICT, type PathQuery } from "./logic";
import { CLASS_TEXT, concernTransition, splitConcerns, DIAGNOSIS_TYPES, explainFailure, FAULT_TEXT, issueClass, overallCounts, REGRESSION_GROUPS, targetFault, withHostnames } from "./results";

export interface Shown { code: string | null; query: PathQuery; label: string }

/** Table order: regressions first, then repairs, then what is unchanged or still wrong. Every transition keeps its own
 * label, so unknown -> pass is never counted as a repaired failure and no regression is hidden. */
const TABLE_ORDER = ["newly_failing", "now_failing_was_unknown", "newly_unknown", "now_unknown_was_failing",
                     "fixed", "now_passing_was_unknown", "still_failing", "unchanged"] as const;
const REQ_TEXT = {
  pass: { label: "Met", tone: "pass" as const }, projected: { label: "Projected pass", tone: "warn" as const },
  fail: { label: "Not met", tone: "fail" as const }, unknown: { label: "Unknown", tone: "unknown" as const },
};

function Chip({ tone, children }: { tone: string; children: React.ReactNode }) {
  return <span className={`result-chip result-${tone}`}>{children}</span>;
}

function Fold({ title, count, children, open = false, tone = "", info }: { title: string; count: number; children: React.ReactNode; open?: boolean; tone?: string; info?: React.ReactNode }) {
  const [isOpen, setOpen] = useState(open);
  useEffect(() => setOpen(open), [open]);   // e.g. opens once a revealed issue arrives; the user can still fold it
  if (count === 0) return null;    // empty sections are omitted
  return (
    <details className={`result-fold ${tone}`} open={isOpen} onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open)}>
      <summary><h3>{title} <span className="result-count">({count})</span></h3>{info && <span className="result-fold-info" onClick={(e) => e.preventDefault()}>{info}</span>}</summary>
      <div className="result-fold-body">{children}</div>
    </details>
  );
}

/** Recorded evidence (service / interface checks), shown once when the underlying record is the same before and
 * after: same state, timestamp and source. Different records are shown as before → after. The timestamp and source
 * stay available under a detail either way. */
function RecordChange({ b, a, baseLoaded, afterLoaded }: { b: RequirementResult; a: RequirementResult | undefined; baseLoaded: boolean; afterLoaded: boolean }) {
  if (!baseLoaded || !afterLoaded) return <div className="record-change small">{baseLoaded ? recordText(b.record) : "loading…"} <span aria-hidden="true">→</span> {afterLoaded ? recordText(a?.record) : "loading…"}</div>;
  const same = (x?: RequirementResult["record"], y?: RequirementResult["record"]) => !!x && !!y
    && x.observed_at === y.observed_at && (x.source ?? null) === (y.source ?? null) && recordText(x) === recordText(y);
  if (same(b.record, a?.record)) {
    const r = b.record!;
    return (
      <details className="record-change small"><summary>Observation unchanged</summary>
        <span>{recordText(r)}{r.observed_at ? ` · observed ${r.observed_at}` : ""}{r.source ? ` · source ${r.source}` : ""}</span></details>);
  }
  return <div className="record-change small">{recordText(b.record)} <span aria-hidden="true">→</span> {recordText(a?.record)}</div>;
}

function FindingLinks({ issue, currentRun }: { issue: Issue; currentRun: number | null }) {
  const current = issue.finding_ids ?? issue.last_seen?.finding_ids ?? [];
  const historical = (issue.history ?? []).filter((h) => h.run_id !== currentRun && h.finding_ids.length);
  return (
    <span className="result-links small">
      {current.map((id) => <Link key={id} to={`/alerts/${id}`}>Finding #{id}</Link>)}
      {historical.slice(0, 3).map((h) => <Link key={`${h.run_id}-${h.finding_ids[0]}`} to={`/alerts/${h.finding_ids[0]}`}>Finding #{h.finding_ids[0]} (v{h.version}, historical)</Link>)}
    </span>
  );
}

function IssueRow({ i, names, topology, currentRun, showClass = true }: { i: Issue; names: string[]; topology: Topology; currentRun: number | null; showClass?: boolean }) {
  const kind = issueClass(i);
  const tone = i.status === "closed" ? "pass" : i.status === "projected" ? "warn" : i.status === "not_confirmed" ? "unknown" : "fail";
  const statusLabel = i.status === "closed" ? (i.closed_in?.simulated ? "Repaired here"
      : `Repaired earlier (v${i.closed_in?.version ?? "?"}${i.closed_in?.candidate_id ? `, candidate #${i.closed_in.candidate_id}` : ""})`)
    : i.status === "projected" ? "Projected" : i.status === "not_confirmed" ? "Not confirmed" : i.revealed_by_simulation ? "Revealed" : i.status === "reopened" ? "Reopened" : "Open";
  return (
    <li className="result-row">
      <Chip tone={tone}>{statusLabel}</Chip>
      <div className="result-row-main">
        <div><strong><Emphasis text={withHostnames(i.title, topology)} names={names} /></strong>{i.device && <> · <Emphasis text={i.device} names={names} /></>}
          {i.requirement_codes.length > 0 && <> · <Emphasis text={i.requirement_codes.join(", ")} /></>}</div>
        <div className="small muted"><Emphasis text={withHostnames(i.summary, topology)} names={names} /></div>
        {showClass && kind !== "fault" && <div className="small muted">{CLASS_TEXT[kind]}</div>}
        {i.evidence.length > 0 && (
          <details className="result-evidence"><summary>{i.status === "closed" ? "Deciding evidence" : "Evidence and limits"} ({i.evidence.length})</summary>
            <ul className="small">{i.evidence.map((e, k) => <li key={k}><Emphasis text={withHostnames(e, topology)} names={names} /></li>)}</ul></details>)}
        <FindingLinks issue={i} currentRun={currentRun} />
      </div>
    </li>
  );
}

/** Loads the candidate run's own finding details needed to establish a cause (bounded: only current findings of
 * open, diagnosed-type issues that name a target requirement). A failed load counts as "not established". */
function useCauseEvidence(issues: IssueReport | null, targetCodes: string[], candidateRunId: number | null) {
  const ids = useMemo(() => {
    const list = issues?.issues ?? [];
    const wanted = list.filter((i) => (i.status === "open" || i.status === "reopened") && DIAGNOSIS_TYPES.has(i.type)
      && issueClass(i) === "fault" && i.requirement_codes.some((c) => targetCodes.includes(c)));
    return [...new Set(wanted.flatMap((i) => i.finding_ids ?? []))].sort((a, b) => a - b);
  }, [issues, targetCodes]);
  const [details, setDetails] = useState<Map<number, FindingDetail | null>>(new Map());
  const key = `${candidateRunId}:${ids.join(",")}`;
  useEffect(() => {
    let current = true;
    setDetails(new Map());
    if (ids.length === 0) return;
    Promise.all(ids.map((id) => api<FindingDetail>(`/findings/${id}`).catch(() => null)))
      .then((loaded) => { if (current) setDetails(new Map(ids.map((id, k) => [id, loaded[k]]))); });
    return () => { current = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  return details;
}

export function ResultsPanel({ candidate, baseReqs, afterReqs, topology, issues, issuesLoading, onShow, panelRef }: {
  candidate: Candidate; baseReqs: RequirementResult[] | null; afterReqs: RequirementResult[] | null; topology: Topology;
  issues: IssueReport | null; issuesLoading: boolean; onShow: (s: Shown) => void; panelRef: React.RefObject<HTMLElement | null>;
}) {
  const c = candidate.comparison;
  const run = candidate.candidate_run;
  const state = STATE_TEXT[candidate.result_state] ?? STATE_TEXT.not_run;
  const names = topology.devices.map((d) => d.name);
  const targetCodes = useMemo(() => c?.target_requirements ?? [], [c]);
  const causeEvidence = useCauseEvidence(issues, targetCodes, c?.candidate_run_id ?? null);
  if (!c) {
    return (
      <section className="panel sim-results" aria-label="Simulation results" ref={panelRef}>
        <h2 className="panel-title">Simulation results</h2>
        {run && ["queued", "running"].includes(run.status)
          ? <Busy text={`Candidate run #${run.id} is ${RUN_STATUS_TEXT[run.status]}`} />
          : run && run.status !== "done" ? <p className="form-error" role="alert">Candidate run #{run.id} {RUN_STATUS_TEXT[run.status]}{run.error ? `: ${run.error}` : ""}</p>
          : <p className="muted">{state.line}</p>}
      </section>
    );
  }
  const verdict = VERDICT[c.verdict] ?? VERDICT.fix_incomplete;
  const counts = overallCounts(c);
  const groups = c.groups as Record<string, string[]>;
  const base = new Map((baseReqs ?? []).map((r) => [r.code, r]));
  const after = new Map((afterReqs ?? []).map((r) => [r.code, r]));
  const elsewhere = new Map((c.elsewhere ?? []).map((e) => [e.code, e]));
  const fault = issues ? targetFault(issues, candidate.finding_id) : null;
  const statusOf = (code: string) => c.target_statuses?.[code] ?? c.requirements.find((r) => r.code === code)?.after ?? null;
  const reqState = (code: string): keyof typeof REQ_TEXT => {
    const st = statusOf(code);
    if (st === "pass") return (c.target_projected ?? []).includes(code) || c.requirements.find((r) => r.code === code)?.after_projected ? "projected" : "pass";
    return st === "fail" ? "fail" : "unknown";
  };
  const list = issues?.issues ?? [];
  const repaired = list.filter((i) => i.status === "closed" && i.closed_in?.simulated && i.key !== fault?.issue.key);
  const others = list.filter((i) => i.key !== fault?.issue.key && !(i.status === "closed" && i.closed_in?.simulated) && !["concern", "static_gap"].includes(issueClass(i)));
  const { current: concerns, resolved: resolvedConcerns } = splitConcerns(list);
  const regressions = REGRESSION_GROUPS.flatMap((g) => (groups[g] ?? []).map((code) => ({ code, group: g })));
  const newFaults = c.new_faults ?? (c.new_concerns ? [] : c.new_findings);
  const newConcerns = c.new_concerns ?? [];
  const originals = fault ? (fault.issue.history ?? []).filter((h) => h.run_id !== c.candidate_run_id) : [];

  return (
    <section className="panel sim-results" aria-label="Simulation results" ref={panelRef}>
      <div className="results-head"><h2 className="panel-title">Simulation results</h2>
        <span className="state-badge" title={state.line}>{state.label}</span></div>

      {/* 1. the selected fault, first */}
      <div className="result-block" role="group" aria-label="Selected fault">
        <h3 className="result-label">Selected fault</h3>
        {fault ? (
          <div className="result-row result-row-lead">
            <Chip tone={FAULT_TEXT[fault.state].tone}>{FAULT_TEXT[fault.state].label}</Chip>
            <div className="result-row-main">
              <div><strong><Emphasis text={withHostnames(fault.issue.title, topology)} names={names} /></strong>{fault.issue.device && <> · <Emphasis text={fault.issue.device} names={names} /></>}
                <InfoButton label={`About "${FAULT_TEXT[fault.state].label}"`} title={FAULT_TEXT[fault.state].label}>{FAULT_TEXT[fault.state].detail}</InfoButton></div>
              {fault.state !== "open" && fault.issue.evidence.length > 0 && (
                <details className="result-evidence" open={fault.state === "repaired"}><summary>{fault.state === "repaired" ? "Deciding evidence" : "Evidence and limits"} ({fault.issue.evidence.length})</summary>
                  <ul className="small">{fault.issue.evidence.map((e, k) => <li key={k}><Emphasis text={withHostnames(e, topology)} names={names} /></li>)}</ul></details>)}
              {fault.state === "open" && <div className="small muted"><Emphasis text={withHostnames(fault.issue.summary, topology)} names={names} /></div>}
            </div>
          </div>
        ) : issuesLoading ? <Busy text="Evaluating the selected fault" />
          : <p className="muted small">The selected fault's status could not be matched in this simulation's evaluation.</p>}
      </div>

      {/* 2. its requirements, separately */}
      <div className="result-block" role="group" aria-label="Requirements of the selected fault">
        <h3 className="result-label">Its requirement{c.target_requirements.length === 1 ? "" : "s"}</h3>
        {c.target_requirements.length === 0 && <p className="muted small">No requirement is attached to the selected fault.</p>}
        <ul className="result-list">{c.target_requirements.map((code) => {
          const st = reqState(code);
          const why = st === "pass" || st === "projected" ? null
            : explainFailure(issues, code, fault?.issue.key ?? null, c.candidate_run_id, causeEvidence, after.get(code)?.flows ?? []);
          return (
            <li key={code} className="result-row">
              <Chip tone={REQ_TEXT[st].tone}>{REQ_TEXT[st].label}</Chip>
              <div className="result-row-main">
                <div><Emphasis text={code} /> <span className="muted small">{base.get(code)?.description ?? ""}</span>
                  {st === "projected" && <InfoButton label="About projected passes" title="Projected pass">Passes only under an assumption, such as a service restart. Pending fresh evidence; never merged with confirmed passes.</InfoButton>}</div>
                {why && why.pending && why.causes.length === 0 && <div className="small muted">Evaluating…</div>}
                {why && why.causes.length > 0 && <div className="small"><strong>Cause:</strong> {why.causes.map((i, k) => <span key={i.key}>{k ? "; " : ""}<Emphasis text={withHostnames(i.summary || i.title, topology)} names={names} /></span>)}</div>}
                {why && !why.pending && why.causes.length === 0 && why.related.length > 0 && <div className="small"><strong>Related open issues:</strong> {why.related.map((i, k) => <span key={i.key}>{k ? "; " : ""}<Emphasis text={withHostnames(i.title, topology)} names={names} />{i.device ? ` (${i.device})` : ""}</span>)}</div>}
                {why && !why.pending && why.causes.length === 0 && why.related.length === 0 && <div className="small muted">{issuesLoading ? "Evaluating…" : "The simulation reports no open issue naming this requirement, so the cause is not established here."}</div>}
              </div>
            </li>);
        })}</ul>
      </div>

      {/* 3. overall, with regressions and warnings always visible */}
      <div className={`result-block verdict verdict-${verdict.tone}`} aria-label="Overall requirement results" role="status">
        <h3 className="result-label">Overall requirement results
          <InfoButton label="About these counts" title="Overall requirement results">Restored: failed before, confirmed passing now. Newly determined passing: unknown before, confirmed passing now.
            Worsened: passing before and now failing or unknown, or unknown before and now failing. Projected passes rest on an assumption and are counted apart, never as restored.</InfoButton></h3>
        <div className="result-overall">
          <strong>{verdict.text}</strong>
          <span className="count-grid small">
            <b>{counts.fixed}</b> Requirements restored <b>{counts.nowPassingWasUnknown}</b> Newly determined passing <b>{counts.regressions}</b> Worsened
            <b>{counts.stillFailing}</b> Still failing <b>{counts.nowUnknownWasFailing + (groups.unchanged ?? []).filter((code) => statusOf(code) === "unknown").length}</b> Unknown
            {counts.projected.length > 0 && <><b>{counts.projected.length}</b> Projected passes</>}
          </span>
        </div>
        {regressions.length > 0 && (
          <ul className="result-inline small"><li><strong>Worsened:</strong> {regressions.map((r, k) => <span key={r.code}>{k ? "; " : ""}<Emphasis text={r.code} /> {GROUP_LABEL[r.group].toLowerCase()}</span>)}</li></ul>)}
        {newFaults.length > 0 && (
          <ul className="result-inline small"><li><strong>New faults established by the simulated analysis:</strong> {newFaults.map((f, k) => <span key={f.id}>{k ? "; " : ""}<Emphasis text={withHostnames(f.summary, topology)} names={names} /></span>)}</li></ul>)}
        {newConcerns.length > 0 && (
          <ul className="result-inline small"><li><strong>New configuration concerns:</strong> {newConcerns.map((f, k) => <span key={f.id}>{k ? "; " : ""}<Emphasis text={withHostnames(f.summary, topology)} names={names} /></span>)}
            <InfoButton label="About configuration concerns" title="Configuration concern">A reading of the configuration (policy order or trunk VLANs), not a proven traffic outcome. It needs review and is not counted as a side effect.</InfoButton></li></ul>)}
        {counts.projected.length > 0 && <p className="small muted">Projected passes: {counts.projected.join(", ")}<InfoButton label="About projected passes" title="Projected pass">Passes only under an assumption, such as a service restart. Pending fresh evidence; never counted as restored.</InfoButton></p>}
      </div>

      {/* 4. details, folded, with counts; empty sections are omitted */}
      <Fold title="Requirement comparison" count={c.requirements.length}>
        <div className="table-wrap"><table className="data-table result-table" aria-label="Requirement comparison">
          <thead><tr><th scope="col">Requirement</th><th scope="col">Before</th><th scope="col">After</th><th scope="col">Change</th><th scope="col"><span className="visually-hidden">Map</span></th></tr></thead>
          {TABLE_ORDER.filter((g) => (groups[g] ?? []).length > 0).map((group) => (
            <tbody key={group} className={`change-group group-${group}`}>
              <tr className="group-row"><th scope="rowgroup" colSpan={5}><h4>{GROUP_LABEL[group]} ({groups[group].length})</h4></th></tr>
              {groups[group].map((code) => {
                const row = c.requirements.find((r) => r.code === code)!;
                const b = base.get(code); const a = after.get(code);
                const flow = (b?.flows ?? []).map((f) => drawable(f, topology)).find(Boolean) ?? null;
                const other = elsewhere.get(code);
                return (
                  <tr key={code} data-code={code}>
                    <td><Emphasis text={code} />{row.target && <span className="chip chip-target">selected fault</span>}
                      {b && b.kind !== "access" && <RecordChange b={b} a={a} baseLoaded={baseReqs !== null} afterLoaded={afterReqs !== null} />}</td>
                    <td>{row.before ? <StatusMark status={row.before as "pass"} projected={!!row.before_projected} /> : "—"}</td>
                    <td>{row.after ? <StatusMark status={row.after as "pass"} projected={!!row.after_projected} /> : "—"}</td>
                    <td>{GROUP_LABEL[row.change] ?? row.change}
                      {other && <span className={`chip chip-elsewhere${other.projected ? " chip-elsewhere-projected" : ""}`}
                        title={`Candidate #${other.candidate_id} on the same base run (run #${c.base_run_id}). Not part of this candidate's verdict.`}>{other.label}</span>}</td>
                    <td>{b?.kind === "access" && (flow
                      ? <button className="btn btn-small" onClick={() => onShow({ code, query: flow, label: `${code}: ${flow.source.toUpperCase()} → ${flow.destination.toUpperCase()} ${flow.protocol}${flow.port ? `/${flow.port}` : ""}` })}>Show on map</button>
                      : <span className="muted small">Tested from sample addresses: cannot be drawn</span>)}</td>
                  </tr>);
              })}
            </tbody>))}
        </table></div>
      </Fold>

      <Fold title="Repair evidence" count={repaired.length} tone="fold-pass"
            info={<InfoButton label="About repair evidence" title="Repair evidence">Other issues this candidate repaired, confirmed by the simulated analysis of the copy.</InfoButton>}>
        <ul className="result-list">{repaired.map((i) => <IssueRow key={i.key} i={i} names={names} topology={topology} currentRun={c.candidate_run_id} />)}</ul>
      </Fold>

      <Fold title="Other issues" count={others.length} open={others.some((i) => i.revealed_by_simulation)}
            info={<InfoButton label="About issue statuses" title="Issue statuses">Open: still reported. Revealed: new, uncovered by the repair. Not confirmed: no longer reported but not proven resolved. Projected: assumed only, pending fresh evidence. Repaired earlier: closed in an applied version before this candidate.</InfoButton>}>
        <ul className="result-list">{others.map((i) => <IssueRow key={i.key} i={i} names={names} topology={topology} currentRun={c.candidate_run_id} />)}</ul>
      </Fold>

      <Fold title="Configuration concerns" count={concerns.length} tone="fold-warn" open={concerns.some((i) => i.revealed_by_simulation || i.concern_state === "effective_contradicts")}
            info={<InfoButton label="About configuration concerns" title="Configuration concerns">Policy-order concerns and static VLAN gaps are readings of the configuration, not traffic outcomes. A concern that becomes the effective rule is not resolved while it still contradicts the requirement; whether traffic reaches it is shown by the analysis.</InfoButton>}>
        <ul className="result-list">{concerns.map((i) => {
          const t = concernTransition(i);
          return (
            <li key={i.key} className="result-row">
              <Chip tone={t.tone}>{t.label}</Chip>
              <div className="result-row-main">
                <div><strong><Emphasis text={withHostnames(i.title, topology)} names={names} /></strong>{i.device && <> · <Emphasis text={i.device} names={names} /></>}
                  {i.requirement_codes.length > 0 && <> · <Emphasis text={i.requirement_codes.join(", ")} /></>}</div>
                <div className="small muted">{CLASS_TEXT[issueClass(i)]}</div>
                {i.note && <div className="small muted">{i.note}</div>}
                {i.evidence.length > 0 && (
                  <details className="result-evidence"><summary>Evidence and limits ({i.evidence.length})</summary>
                    <ul className="small">{i.evidence.map((e, k) => <li key={k}><Emphasis text={withHostnames(e, topology)} names={names} /></li>)}</ul></details>)}
                <FindingLinks issue={i} currentRun={c.candidate_run_id} />
              </div>
            </li>);
        })}</ul>
      </Fold>

      <Fold title="Resolved configuration concerns (history)" count={resolvedConcerns.length} tone="fold-pass"
            info={<InfoButton label="About resolved configuration concerns" title="Resolved configuration concerns">Closed by a supported static re-check of this version's configuration: the contradiction is gone for every recorded flow. Kept here with their evidence and links; they are no longer current concerns.</InfoButton>}>
        <ul className="result-list">{resolvedConcerns.map((i) => {
          const t = concernTransition(i);
          return (
            <li key={i.key} className="result-row">
              <Chip tone={t.tone}>{t.label}</Chip>
              <div className="result-row-main">
                <div><strong><Emphasis text={withHostnames(i.title, topology)} names={names} /></strong>{i.device && <> · <Emphasis text={i.device} names={names} /></>}
                  {i.requirement_codes.length > 0 && <> · <Emphasis text={i.requirement_codes.join(", ")} /></>}</div>
                <div className="small muted">{CLASS_TEXT[issueClass(i)]}</div>
                {i.note && <div className="small muted">{i.note}</div>}
                {i.evidence.length > 0 && (
                  <details className="result-evidence"><summary>Evidence and limits ({i.evidence.length})</summary>
                    <ul className="small">{i.evidence.map((e, k) => <li key={k}><Emphasis text={withHostnames(e, topology)} names={names} /></li>)}</ul></details>)}
                <FindingLinks issue={i} currentRun={c.candidate_run_id} />
              </div>
            </li>);
        })}</ul>
      </Fold>

      <Fold title="History" count={originals.length + (fault ? 1 : 0)}>
        {fault && (
          <p className="small"><strong>Original fault (historical):</strong> <Emphasis text={withHostnames(fault.issue.summary, topology)} names={names} />
            {" "}<span className="muted">As first reported in v{fault.issue.first_seen}. Not the current state.</span></p>)}
        {originals.length > 0 && (
          <ul className="small result-history">{originals.map((h) => (
            <li key={`${h.version}-${h.run_id}`}>v{h.version} · run #{h.run_id}{h.candidate_id ? ` · candidate #${h.candidate_id}` : ""} · {h.status.replace("_", " ")}
              {h.finding_ids.map((id) => <span key={id}> · <Link to={`/alerts/${id}`}>Finding #{id} (historical)</Link></span>)}</li>))}</ul>)}
      </Fold>

      <p className="muted small result-foot">Candidate run #{c.candidate_run_id} compared with base run #{c.base_run_id}. {state.line}</p>
      {issues?.history_notes && issues.history_notes.length > 0 && <p className="muted small">{issues.history_notes.join(" ")}</p>}
    </section>
  );
}
