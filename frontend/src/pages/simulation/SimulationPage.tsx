import { plainText } from "../../plain";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useRemembered } from "../../state/pageMemory";
import { ResultsPanel, type Shown } from "./ResultsPanel";
import { Busy } from "../../components/Busy";
import { Emphasis } from "../../components/Emphasis";
import { api, ApiError } from "../../api/client";
import type { Loadable } from "../home/hooks";
import type { Candidate, CandidateSummary, Finding, FindingDetail, IssueReport, PathResult, RequirementResult, Topology, TwinVersion } from "../../api/types";
import { useSnapshots } from "../../auth/SnapshotContext";
import { prefersReducedMotion } from "../alerts/motion";
import { useLoad } from "../alerts/hooks";
import { LoadError, StatusMark } from "../alerts/parts";
import { formatTime, RUN_STATUS_TEXT } from "../home/format";
import { cablingLayout, hopDeviceIds, pathSegments } from "../network/graph";
import { NetworkMap, type MapPath } from "../network/NetworkMap";
import { ChangeForm, Diff } from "./ChangePanel";
import { useCandidate, usePath } from "./hooks";
import { changeText, drawable, findingFlow, unsupportedReason, requirementBadge } from "./logic";
import { alertRows, rowOfFinding } from "./picker";
import { faultDeviceId } from "../network/FlowEvidence";
import { CategoryPill } from "../alerts/parts";
import { categoryOf } from "../alerts/evidence";

type View = "before" | "after";

function faults(topology: Topology | null): Set<string> {
  return new Set((topology?.markers ?? []).flatMap((m) => [m.device, ...m.interfaces.map((i) => i.device)]).filter((x): x is string => !!x));
}

/* ------------------------------------------------------------------ the map: the main workspace */
type Markers = { state: Loadable<Topology> | null; reload: () => void };

function MapWorkspace({ topology, positions, shown, baseRunId, candidateRunId, expected, view, setView, beforeMarkers, afterMarkers, sectionRef }: {
  topology: Topology; positions: ReturnType<typeof cablingLayout>; shown: Shown | null; baseRunId: number;
  candidateRunId: number | null; expected: string | undefined; view: View; setView: (v: View) => void;
  beforeMarkers: Markers; afterMarkers: Markers; sectionRef: React.RefObject<HTMLElement | null>;
}) {
  const markers = view === "after" ? afterMarkers : beforeMarkers;
  const markerRun = view === "after" ? candidateRunId : baseRunId;
  const markerData = markers.state?.status === "ready" ? markers.state.data : null;
  const runId = view === "after" ? candidateRunId : baseRunId;
  const { state: path, retry } = usePath(runId, shown?.query ?? null);
  const result: PathResult | null = path?.status === "ready" ? path.data : null;
  const mapPath: MapPath | null = useMemo(() => {
    if (!result) return null;
    const devices = hopDeviceIds(topology, result.hops);
    return { tone: result.outcome, devices, segments: pathSegments(topology, result.hops),
             stoppedAt: result.outcome === "failed" ? devices[devices.length - 1] ?? null : null };
  }, [result, topology]);
  const badge = result ? requirementBadge(expected, result.outcome) : null;
  // Focus: the shown flow's endpoints, its traced hops and the device the run's evidence blames (even when that device
  // is not among the reported hops). Fault markers outside that set are muted, never hidden; traffic colours are untouched.
  const allFaults = useMemo(() => faults(markerData), [markerData]);
  const focus = useMemo(() => {
    if (!shown || !result) return null;
    const blamed = faultDeviceId(result, topology);
    return [...new Set([shown.query.source, shown.query.destination, ...(mapPath?.devices ?? []), ...(blamed ? [blamed] : [])])];
  }, [shown, result, topology, mapPath]);
  const relevantFaults = useMemo(() => (focus ? new Set([...allFaults].filter((id) => focus.includes(id))) : allFaults), [allFaults, focus]);
  const mutedFaults = useMemo(() => (focus ? new Set([...allFaults].filter((id) => !focus.includes(id))) : new Set<string>()), [allFaults, focus]);
  const traffic = result ? { accepted: ["pass", "Traffic accepted"], failed: ["fail", "Traffic blocked"], unknown: ["unknown", "Outcome unknown"] }[result.outcome] : null;

  return (
    <section className="panel sim-map" aria-label="Before and after" ref={sectionRef}>
      <div className="sim-map-head">
        <div className="segmented" role="group" aria-label="Show">
          <button aria-pressed={view === "before"} onClick={() => setView("before")}>Before · run #{baseRunId}</button>
          <button aria-pressed={view === "after"} disabled={candidateRunId === null} onClick={() => setView("after")}
            title={candidateRunId === null ? "Run the simulation to see the after state" : undefined}>
            After{candidateRunId !== null ? ` · candidate run #${candidateRunId}` : ""}</button>
        </div>
        {shown && <p className="muted small sim-showing">Showing {shown.label}</p>}
      </div>
      {candidateRunId === null && <p className="muted small">Run the simulation to see the after state.</p>}
      <div className="sim-badges" aria-live="polite">
        {path?.status === "loading" && <span className="muted small" role="status">Tracing the path on run #{runId}…</span>}
        {path?.status === "error" && <span className="inline-error" role="alert">Could not trace the path: {path.message}
          <button className="btn btn-small" onClick={retry}>Retry</button></span>}
        {traffic && <span className={`badge badge-${traffic[0]}`}>{traffic[1]}</span>}
        {badge && <span className={`req-badge req-badge-${badge.tone}`}>{badge.text}</span>}
        {!shown && <span className="muted small">This finding has no single flow to trace; see the comparison below.</span>}
      </div>
      {markers.state?.status === "loading" && <p className="muted small" role="status">Loading finding markers for run #{markerRun}…</p>}
      {markers.state?.status === "error" && (
        <p className="inline-error" role="alert">Finding markers for run #{markerRun} could not be loaded, so none are shown: {markers.state.message}
          <button className="btn btn-small" onClick={markers.reload}>Retry</button></p>)}
      <div className="sim-canvas-frame">
        <NetworkMap topology={topology} positions={positions} faultDevices={relevantFaults} mutedFaults={mutedFaults} focus={focus}
          path={mapPath} selected={null} onSelect={() => {}} markFaults />
      </div>
      <p className="map-legend small muted">
        <span><i className="legend-line pass" /> accepted</span><span><i className="legend-line fail" /> blocked</span>
        <span><i className="legend-line unknown" /> unknown</span>
        <span><i className="legend-dot fault" /> {markerData ? "finding in that run" : "finding markers unavailable"}</span>
        {focus && mutedFaults.size > 0 && <span><i className="legend-dot fault muted-dot" /> finding outside the shown flow (muted)</span>}
        {focus && <span>· framed on the shown flow; <strong>Fit map</strong> shows everything</span>}
      </p>
    </section>
  );
}

/* ------------------------------------------------------------------ Suggested fix: propose, review, run */
function ChangePanel({ candidate, findingId, topology, onCreated, onNew, manualOpen, setManualOpen, panelRef, supported, unsupported,
                       busy, error, onPropose, onRun, components, onComponent }: {
  candidate: Candidate | null; findingId: number; topology: Topology;
  onCreated: (c: Candidate) => void; onNew: () => void;
  manualOpen: boolean; setManualOpen: (open: boolean) => void; panelRef: React.RefObject<HTMLElement | null>;
  supported: string[] | null; unsupported: string | null;
  busy: "ai" | "run" | "apply" | null; error: string | null; onPropose: () => void; onRun: () => void;
  /** The row's component findings when it groups several (one verified policy); the proposal is made for ONE of them. */
  components: Finding[]; onComponent: (id: number) => void;
}) {
  const run = candidate?.candidate_run ?? null;
  const running = !!run && ["queued", "running"].includes(run.status);
  const valid = candidate?.validation === "valid";
  const simulated = !!candidate?.comparison;
  const names = topology.devices.map((d) => d.name);
  const manual = supported !== null && supported.length === 0 ? null : (
    <details className="manual-change" open={manualOpen} onToggle={(e) => setManualOpen((e.target as HTMLDetailsElement).open)}>
      <summary>Write a change manually</summary>
      <ChangeForm topology={topology} findingId={findingId} onCreated={onCreated} supported={supported} />
    </details>
  );
  return (
    <section className="panel sim-change" aria-label="Proposed change" ref={panelRef}>
      <div className="results-head"><h2 className="panel-title">Suggested fix{candidate ? ` · candidate #${candidate.id}` : ""}</h2>
        {candidate && <button className="btn btn-small" onClick={onNew}>New candidate</button>}</div>
      {components.length > 1 && (
        <div className="field sim-component"><label htmlFor="sim-component">Fix through</label>
          <select id="sim-component" className="select" value={findingId} onChange={(e) => onComponent(Number(e.target.value))}>
            {components.map((c) => <option key={c.id} value={c.id}>{plainText(c.title)} (finding #{c.id})</option>)}</select>
          <small className="muted">This alert groups {components.length} findings about one policy. The proposal, its candidates and the results
            belong to the chosen finding.</small></div>)}
      {unsupported && !candidate
        ? <p role="note"><strong>No change can be proposed for this finding.</strong> {unsupported}</p>
        : <div className="sim-action-row">
            <button className={`btn ${!candidate ? "btn-primary" : ""}`} onClick={onPropose} disabled={busy !== null}>
              {busy === "ai" ? "Asking TwinSight AI…" : candidate ? "Propose another with TwinSight AI" : "Propose with TwinSight AI"}</button>
            {busy === "ai" ? <Busy text="Asking TwinSight AI for a proposal" />
              : null}
          </div>}
      {!candidate && !unsupported && <p className="muted small">No candidate yet. Use the proposal above, or write one manually below.</p>}
      {candidate && (
        <>
          {candidate.ai?.rationale && <p><Emphasis text={candidate.ai.rationale} names={names} /></p>}
          {candidate.ai?.rationale_rejected && (
            <p className="muted small" role="note"><strong>TwinSight AI's sentence about this change was withheld</strong> by the automatic check
              ({candidate.ai.rationale_rejected.problems.join(" ")}). The change itself is shown below exactly as proposed.</p>)}

          <p><strong>Candidate change:</strong> <Emphasis text={changeText(candidate.change, topology)} names={names} /></p>
          {candidate.validation === "valid"
            ? <p><strong>Verification:</strong> <StatusMark status="pass" /> matches the uploaded configuration</p>
            : <div className="issues"><p><strong>Verification:</strong> <StatusMark status="fail" /> rejected — nothing was written and it cannot be simulated</p>
                <ul>{candidate.validation_notes.map((n, i) => <li key={i}>{n}</li>)}</ul></div>}
          {candidate.changed_files.map((f) => <Diff key={f.file} text={f.diff} />)}
          <details className="sim-technical"><summary>Technical details</summary>
            <p className="muted small">Proposed by {candidate.proposed_by === "ai" ? "TwinSight AI" : "an analyst"} · {formatTime(candidate.created_at)}</p>
            <code className="change-json">{JSON.stringify(candidate.change)}</code></details>
          <div className="sim-action-row sim-run-row">
            {simulated && !running
              ? <button className="btn" onClick={onRun} disabled={busy !== null}>Run simulation again</button>
              : <button className={`btn ${valid ? "btn-primary" : ""}`} onClick={onRun} disabled={!valid || running || busy !== null}>
                  {busy === "run" ? "Starting…" : running ? `Simulating (run #${run!.id})…` : "Run simulation"}</button>}
            {running && <Busy text="Checking every requirement on the copy" />}
          </div>
        </>
      )}
      {error && <p className="form-error" role="alert">{error}</p>}
      {manual}
    </section>
  );
}

/* ------------------------------------------------------------------ Apply to twin, and the exports */
function ApplyPanel({ candidate, busy, apply, panelRef, applied }: {
  candidate: Candidate | null; busy: "ai" | "run" | "apply" | null; panelRef: React.RefObject<HTMLElement | null>;
  apply: { allowed: boolean; reason: string | null; version: number; onApply: () => void };
  /** The twin version this candidate created, when it has been applied (from the version list). */
  applied: TwinVersion | null;
}) {
  return (
    <section className="panel sim-apply" aria-label="Apply to twin" ref={panelRef}>
      <h2 className="panel-title">Apply to twin</h2>
      {applied ? (
        <div className="sim-applied-block">
          <p className="sim-applied-line"><strong>Applied to twin as v{applied.number}.</strong></p>
          <p className="muted small sim-applied-context">
            {applied.active ? "This is the active twin." : `The active twin is now v${apply.version}.`} It cannot be applied again.</p>
          <div className="sim-action-row">
            <Link className="btn btn-primary" to="/alerts?view=alerts">View updated alerts</Link>
            <Link className="btn" to="/versions">Versions</Link>
          </div>
        </div>
      ) : (
      <div className="sim-action-row">
        <button className={`btn ${apply.allowed ? "btn-primary" : ""}`} onClick={apply.onApply} disabled={!apply.allowed || busy !== null}>
          {busy === "apply" ? "Applying…" : `Apply to twin (v${apply.version + 1})`}</button>
        {busy === "apply" ? <Busy text="Creating the new version" />
          : <small className="muted">{apply.reason ?? `Creates v${apply.version + 1} from this reviewed simulation and re-analyses it. Nothing is deployed.`}</small>}
      </div>)}
      {candidate && (
        <div className="actions sim-export">
          <a className="btn" href={`/api/candidates/${candidate.id}/export?format=diff`} download>Export configuration diff</a>
          <a className="btn" href={`/api/candidates/${candidate.id}/export?format=report`} download>Export validation report</a>
        </div>
      )}
      {candidate && !applied && <p className="muted small sim-footnote">Human review required. Nothing here changes a real device.</p>}
      {applied && <p className="muted small sim-footnote">Applied to the twin copy only; nothing is deployed to any device.</p>}
    </section>
  );
}

/* ------------------------------------------------------------------ one results run */
function Workspace({ snapshotId, runId, version, onApplied, onSwitchSnapshot }: {
  snapshotId: number; runId: number; version: number; onApplied: () => void; onSwitchSnapshot: (id: number) => void;
}) {
  const [params, setParams] = useSearchParams();
  const findings = useLoad<Finding[]>(`/runs/${runId}/findings`);
  const list = findings.state.status === "ready" ? findings.state.data : null;
  // Remembered selections are scoped to this snapshot, twin version and run; an explicit link overrides them.
  const memKey = `simulation:${snapshotId}:v${version}:${runId}`;
  const [memFinding, setMemFinding] = useRemembered<string | null>(`${memKey}:finding`, null);
  const [memCandidate, setMemCandidate] = useRemembered<string | null>(`${memKey}:candidate`, null);
  const [view, setView] = useRemembered<View>(`${memKey}:view`, "before");
  const [picked, setPicked] = useRemembered<{ key: string; shown: Shown } | null>(`${memKey}:flow`, null);
  // A candidate-only link (from the Versions page) is resolved FIRST: its finding and base run decide what is shown,
  // never the remembered or first finding (review fix 4).
  const probeId = !params.has("finding") && params.get("candidate") && params.get("candidate") !== "new" ? Number(params.get("candidate")) || null : null;
  const probe = useCandidate(probeId);
  const probed = probeId !== null && probe.state.status === "ready" && probe.state.data.id === probeId ? probe.state.data : null;
  // A candidate of ANOTHER snapshot is never shown with this snapshot's topology or results (review fix: cross-snapshot).
  const foreign = probed !== null && probed.snapshot_id !== undefined && probed.snapshot_id !== snapshotId ? probed : null;
  const probeCand = foreign ? null : probed;
  // Authoritative application data: every twin version names the candidate that created it. A candidate that
  // created a version is APPLIED (whatever the active run is now); only an unapplied candidate whose base is not the
  // active run is historical.
  const versionsLoad = useLoad<TwinVersion[]>(`/snapshots/${snapshotId}/versions`);
  const versions = versionsLoad.state.status === "ready" ? versionsLoad.state.data : null;
  const appliedAs = (id: number | null): TwinVersion | null => (id === null || !versions ? null : versions.find((v) => v.candidate_id === id) ?? null);
  const historical = probeCand !== null && probeCand.base_run_id !== runId && !appliedAs(probeCand.id) ? probeCand : null;
  // The URL is only a wish: a finding must belong to THIS run, and a candidate to THAT finding.
  const askedFinding = Number(params.get("finding") ?? memFinding) || null;
  const findingId = foreign ? null : probeId !== null ? (probeCand ? probeCand.finding_id : null)
    : list === null ? null : askedFinding && list.some((x) => x.id === askedFinding) ? askedFinding : list[0]?.id ?? null;
  const finding = useLoad<FindingDetail>(findingId ? `/findings/${findingId}` : null);
  const candidates = useLoad<CandidateSummary[]>(findingId ? `/findings/${findingId}/candidates` : null);
  const candList = candidates.state.status === "ready" ? candidates.state.data : null;
  const [created, setCreated] = useState<{ id: number; finding: number } | null>(null);
  const askedCandidate = params.get("candidate") ?? (params.has("finding") && !params.has("candidate") ? null : memCandidate);
  const candidateId = probeCand ? probeCand.id
    : findingId === null || candList === null || askedCandidate === "new" ? null
    : askedCandidate && (candList.some((x) => x.id === Number(askedCandidate)) || (created?.id === Number(askedCandidate) && created.finding === findingId))
      ? Number(askedCandidate) : candList[0]?.id ?? null;
  const { state: candState, reload: reloadCandidate } = useCandidate(candidateId);
  const candidate = candState.status === "ready" && candidateId !== null && candState.data.id === candidateId
    && candState.data.finding_id === findingId ? candState.data : null;

  // Remove anything in the address bar that does not belong to this snapshot's run.
  useEffect(() => {
    if (probeId !== null) return;                         // a candidate link is kept until the candidate has been resolved
    const next = new URLSearchParams(params);
    if (list !== null && askedFinding !== null && askedFinding !== findingId) { next.delete("finding"); next.delete("candidate"); }
    else if (candList !== null && askedCandidate && askedCandidate !== "new" && Number(askedCandidate) !== candidateId) next.delete("candidate");
    if (next.toString() !== params.toString()) setParams(next, { replace: true });
  }, [list, candList, askedFinding, askedCandidate, findingId, candidateId, params, setParams, probeId]);

  const topology = useLoad<Topology>(`/snapshots/${snapshotId}/topology`);
  const map = topology.state.status === "ready" ? topology.state.data : null;
  const positions = useMemo(() => (map ? cablingLayout(map) : new Map()), [map]);
  const baseRunId = candidate?.base_run_id ?? runId;
  const candRun = candidate?.candidate_run?.status === "done" ? candidate.candidate_run.id : null;
  const beforeMarkers = useLoad<Topology>(`/snapshots/${snapshotId}/topology?run_id=${baseRunId}`);
  const afterMarkers = useLoad<Topology>(candRun ? `/snapshots/${snapshotId}/topology?run_id=${candRun}` : null);
  const baseReqs = useLoad<RequirementResult[]>(`/runs/${baseRunId}/requirements`);
  const afterReqs = useLoad<RequirementResult[]>(candRun ? `/runs/${candRun}/requirements` : null);
  const issuesReport = useLoad<IssueReport>(candRun ? `/candidates/${candidate!.id}/issues` : null);
  const [busy, setBusy] = useState<"ai" | "run" | "apply" | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [manualOpen, setManualOpen] = useState(false);
  const mapRef = useRef<HTMLElement | null>(null);
  const changeRef = useRef<HTMLElement | null>(null);
  const comparisonRef = useRef<HTMLElement | null>(null);
  const applyRef = useRef<HTMLElement | null>(null);
  const pickerRef = useRef<HTMLElement | null>(null);
  const scrollTo = (ref: React.RefObject<HTMLElement | null>) =>
    ref.current?.scrollIntoView?.({ behavior: prefersReducedMotion() ? "auto" : "smooth", block: "start" });
  // Remember what is shown (the URL stays the explicit source of truth while it names a selection).
  useEffect(() => { if (findingId !== null) setMemFinding(String(findingId)); }, [findingId, setMemFinding]);
  useEffect(() => { if (candList !== null) setMemCandidate(candidateId === null ? "new" : String(candidateId)); }, [candidateId, candList, setMemCandidate]);
  async function act(kind: "ai" | "run" | "apply", action: () => Promise<void>) {
    setBusy(kind); setActionError(null);
    try { await action(); } catch (err) { setActionError(err instanceof ApiError ? err.message : "The request failed."); } finally { setBusy(null); }
  }
  const created_ = (c: Candidate) => { setCreated({ id: c.id, finding: c.finding_id }); candidates.reload(); choose({ candidate: String(c.id) }); };

  const f = finding.state.status === "ready" && finding.state.data.id === findingId ? finding.state.data : null;
  const findingShown: Shown | null = useMemo(() => {
    const flow = f && map ? findingFlow(f) : null;
    const q = flow && map ? drawable(flow, map) : null;
    return q ? { code: f!.requirement_codes[0] ?? null, query: q,
                 label: `${f!.requirement_codes[0] ?? "the finding"}: ${q.source.toUpperCase()} → ${q.destination.toUpperCase()} ${q.protocol}${q.port ? `/${q.port}` : ""}` } : null;
  }, [f, map]);
  const scope = `${findingId}|${candidateId}`;
  const shown = picked?.key === scope ? picked.shown : findingShown;
  const expected = shown?.code ? (baseReqs.state.status === "ready" ? baseReqs.state.data.find((r) => r.code === shown.code)?.expected : undefined) : undefined;

  const choose = (patch: Record<string, string | null>) => {
    const next = new URLSearchParams(params);
    Object.entries(patch).forEach(([k, v]) => (v === null ? next.delete(k) : next.set(k, v)));
    setParams(next);
    setView("before");
  };
  const applied = candidate ? appliedAs(candidate.id) : null;
  const applyState = (() => {
    if (!candidate) return { allowed: false, reason: "After a reviewed simulation" };
    if (applied) return { allowed: false, reason: `Already applied to the twin as v${applied.number}.` };
    if (historical) return { allowed: false, reason: `Historical: built on run #${historical.base_run_id}, not the active twin v${version} (run #${runId}). Propose and simulate it again against v${version}.` };
    if (candidate.validation !== "valid") return { allowed: false, reason: "This candidate was rejected by validation." };
    if (candidate.base_run_id !== runId) return { allowed: false, reason: `This candidate was built on an older version. Propose and simulate it again against v${version}.` };
    if (!candRun) return { allowed: false, reason: "Run the simulation and review its results first." };
    return { allowed: true, reason: null };
  })();
  const onApply = () => act("apply", async () => {
    await api(`/candidates/${candidate!.id}/apply`, { method: "POST" });
    onApplied();   // the overview reloads: the twin is now updating, and every page follows the new version
  });

  // One option per Alerts row (findings about one verified policy share a row); the proposal always belongs to ONE
  // component finding (findingId), chosen under Suggested fix when the row has several.
  const rows = useMemo(() => alertRows(list ?? []), [list]);
  const row = rowOfFinding(rows, findingId);
  const errors: [string, { state: Loadable<unknown>; reload: () => void }][] = [
    ["the findings", findings], ["the finding", finding], ["its candidates", candidates], ["the requirement results", baseReqs],
  ];

  const unsupported = f && (f.supported_changes ?? null) !== null && f.supported_changes!.length === 0 ? unsupportedReason(f.type) : null;
  // A generic connectivity finding is a symptom. An engineer can still test a trunk hypothesis manually.
  const manualChanges = f?.type === "connectivity_failure" && f.supported_changes?.length
    ? [...f.supported_changes, "trunk_vlan"] : f?.supported_changes ?? null;
  return (
    <>
      {errors.map(([what, load]) => load.state.status === "error" && (
        <LoadError key={what} what={what} message={load.state.message} onRetry={load.reload} />))}
      {candState.status === "error" && candidateId !== null && <LoadError what={`candidate #${candidateId}`} message={candState.message} onRetry={reloadCandidate} />}
      {findings.state.status === "loading" && <p className="muted" role="status">Loading findings…</p>}
      {probeId !== null && probe.state.status === "loading" && <p className="muted" role="status">Loading candidate #{probeId}…</p>}
      {probeId !== null && probe.state.status === "error" && <LoadError what={`candidate #${probeId}`} message={probe.state.message} onRetry={probe.reload} />}
      {foreign && (
        <section className="panel notice notice-warn" role="alert" aria-label="Candidate from another snapshot">
          <p><strong>Candidate #{foreign.id} belongs to another snapshot</strong> (snapshot #{foreign.snapshot_id}), not the selected one. Its data is not
            shown here, so nothing from the two snapshots is mixed.</p>
          <button className="btn" onClick={() => onSwitchSnapshot(foreign.snapshot_id!)}>Switch to snapshot #{foreign.snapshot_id} and open it</button>
        </section>)}
      {historical && (
        <p className="notice notice-warn sim-historical" role="note"><strong>Historical view:</strong> candidate #{historical.id} was built on run #{historical.base_run_id},
          an earlier version, not the active twin v{version} (run #{runId}). Its results are shown for reference and it cannot be applied.</p>)}
      {applied && (
        <p className="sim-applied sim-applied-compact" role="note"
          title={`${applied.number === version ? "This is the active twin." : `The active twin is now v${version}; this candidate created v${applied.number}.`} Simulation retained: base run #${candidate!.base_run_id}, simulation run ${candRun ? `#${candRun}` : "pending"}.`}>
          <strong>Applied to twin · Version {applied.number}</strong>
          {applied.number !== version && <span className="muted"> · Historical · active Version {version}</span>}
        </p>)}
      {list !== null && list.length === 0 && <p className="panel muted">This run has no findings to fix.</p>}
      {list !== null && list.length > 0 && (
        <section className="panel sim-pickers" aria-label="Finding and candidate" ref={pickerRef}>
          <div className="field"><label htmlFor="sim-finding">Finding</label>
            <select id="sim-finding" className="select" value={row ? String(row.components[0].id) : findingId ?? ""} onChange={(e) => choose({ finding: e.target.value, candidate: null })}>
              {findingId !== null && !row && <option value={findingId}>Historical finding #{findingId} (run #{historical?.base_run_id ?? "?"})</option>}
              {rows.map((r) => <option key={r.key} value={r.components[0].id}>{plainText(r.title)}{r.requirementCodes.length ? ` (${r.requirementCodes.join(", ")})` : ""}</option>)}</select>
            {row && row.components.length > 1 && (
              <span className="sim-row-badges">{[...new Set(row.components.map((c) => categoryOf(c.type)))].map((cat) => <CategoryPill key={cat} category={cat} />)}
                <span className="chip">{row.components.length} findings · one alert</span></span>)}</div>
          <div className="field"><label htmlFor="sim-candidate">Candidate</label>
            <select id="sim-candidate" className="select" value={candidateId ?? "new"} onChange={(e) => choose({ candidate: e.target.value })}>
              <option value="new">New candidate…</option>
              {historical && <option value={historical.id}>#{historical.id} · historical (run #{historical.base_run_id})</option>}
              {probeCand && !historical && appliedAs(probeCand.id) && !(candList ?? []).some((x) => x.id === probeCand.id) && (
                <option value={probeCand.id}>#{probeCand.id} · applied as v{appliedAs(probeCand.id)!.number} (run #{probeCand.base_run_id})</option>)}
              {(candList ?? []).map((x) => (
                <option key={x.id} value={x.id}>#{x.id} · {x.proposed_by} · {x.type ?? "change"} · {x.validation}{x.result_state !== "not_run" ? ` · ${x.result_state}` : ""}{appliedAs(x.id) ? ` · applied as v${appliedAs(x.id)!.number}` : ""}</option>))}</select></div>
        </section>
      )}
      {topology.state.status === "error" && <LoadError what="the topology" message={topology.state.message} onRetry={topology.reload} />}
      {candidate && (
        <p className="sim-provenance" role="note">
          <strong>Candidate #{candidate.id}</strong> · base {candidate.base_version ? `v${candidate.base_version.number} / ` : ""}run #{candidate.base_run_id}
          {" · "}simulation run {candRun ? `#${candRun}` : "not started"} · {applied ? `applied to twin as v${applied.number}.` : "not applied."}
        </p>
      )}
      {map && findingId && candList !== null && (
        <div className="sim-columns">
          <ChangePanel candidate={candidate} findingId={findingId} topology={map} onCreated={created_}
            onNew={() => choose({ candidate: "new" })} manualOpen={manualOpen} setManualOpen={setManualOpen} panelRef={changeRef}
            supported={manualChanges} unsupported={unsupported} busy={busy} error={actionError}
            onPropose={() => act("ai", async () => created_(await api<Candidate>(`/findings/${findingId}/candidates/ai`, { method: "POST" })))}
            onRun={() => act("run", async () => { await api(`/candidates/${candidate!.id}/simulate`, { method: "POST" }); reloadCandidate(); })}
          components={row?.components ?? []} onComponent={(id) => choose({ finding: String(id), candidate: null })} />
          {candidate
            ? <ResultsPanel candidate={candidate} topology={map}
                baseReqs={baseReqs.state.status === "ready" ? baseReqs.state.data : null}
                afterReqs={afterReqs.state.status === "ready" ? afterReqs.state.data : null}
                issues={candRun && issuesReport.state.status === "ready" ? issuesReport.state.data : null}
                issuesLoading={!!candRun && issuesReport.state.status === "loading"}
                panelRef={comparisonRef}
                onShow={(s) => { setPicked({ key: scope, shown: s }); setView("before"); scrollTo(mapRef); }} />
            : <section className="panel sim-results" aria-label="Simulation results" ref={comparisonRef}><h2 className="panel-title">Simulation results</h2>
                <p className="muted">Create a candidate to compare it with run #{runId}.</p></section>}
        </div>
      )}
      {map && findingId && (
        <MapWorkspace sectionRef={mapRef} topology={map} positions={positions} shown={shown} baseRunId={baseRunId} candidateRunId={candRun}
          expected={expected} view={view} setView={setView}
          beforeMarkers={{ state: beforeMarkers.state, reload: beforeMarkers.reload }}
          afterMarkers={{ state: candRun ? afterMarkers.state : null, reload: afterMarkers.reload }} />
      )}
      {afterReqs.state.status === "error" && candRun && <LoadError what={`the requirement results of run #${candRun}`} message={afterReqs.state.message} onRetry={afterReqs.reload} />}
      {candRun && issuesReport.state.status === "error" && <LoadError what="the issue statuses of this simulation" message={issuesReport.state.message} onRetry={issuesReport.reload} />}
      {map && findingId && candList !== null && <ApplyPanel candidate={candidate} busy={busy} panelRef={applyRef} apply={{ ...applyState, version, onApply }} applied={applied} />}
    </>
  );
}

export function SimulationPage() {
  const { list, snapshots, selectedId, overview, reloadOverview, select } = useSnapshots();
  const data = overview.status === "ready" ? overview.data : null;
  const results = data?.results_run ?? null;
  const latest = data?.latest_run ?? null;
  const twin = data?.active_version ?? null;
  return (
    <div className="page">
      <div className="page-head sim-head">
        <div className="page-location"><Link to="/network" className="page-parent">Network</Link><span className="page-separator" aria-hidden="true">/</span><h1>Simulation Lab</h1></div>
      </div>
      {list.status === "ready" && snapshots.length === 0 && <p className="panel muted">No snapshot uploaded yet. Upload one on <Link to="/">the Home page</Link>.</p>}
      {selectedId !== null && overview.status === "loading" && <Busy text="Loading this snapshot" />}
      {overview.status === "error" && <LoadError what="this snapshot" message={overview.message} onRetry={reloadOverview} />}
      {data && twin?.state === "updating" && (
        <p className="panel notice notice-info" role="status"><span className="spinner" aria-hidden="true" /> <strong>Twin v{twin.number} is updating:</strong> its
          analysis has not finished. Results from earlier versions are not shown.</p>)}
      {data && twin?.state === "verification_unavailable" && (
        <p className="panel notice notice-warn" role="alert"><strong>Verification unavailable for twin v{twin.number}:</strong> its latest analysis
          {latest ? ` (run #${latest.id}) ${RUN_STATUS_TEXT[latest.status]}` : " did not complete"}. Results from earlier versions are not shown.
          Run the analysis again from <Link to="/">the Home page</Link>.</p>)}
      {data && !results && (!twin || twin.state === "ready" || twin.state === "not_analysed") && <p className="panel muted">This snapshot has no completed analysis yet. Run it on <Link to="/">the Home page</Link> first.</p>}
      {data && results && (
        <>
          {latest && latest.id !== results.id && (
            <p className="notice notice-info" role="note">Findings come from an <strong>older run (#{results.id})</strong>. The latest run (#{latest.id}) is {RUN_STATUS_TEXT[latest.status]}.</p>
          )}
          <Workspace key={`${selectedId}-v${twin?.number ?? 0}-${results.id}`} snapshotId={selectedId!} runId={results.id}
            version={twin?.number ?? 0} onApplied={reloadOverview} onSwitchSnapshot={select} />
        </>
      )}
    </div>
  );
}
