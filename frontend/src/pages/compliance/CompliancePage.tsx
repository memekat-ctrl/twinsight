import "./compliance.css";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, ApiError } from "../../api/client";
import type { ComplianceAssessment, ComplianceDevice, ComplianceProfile, ComplianceVersionRef, ComplianceView, TwinVersion, VersionState } from "../../api/types";
import { useSnapshots } from "../../auth/SnapshotContext";
import { useAuth } from "../../auth/AuthContext";
import { InfoButton } from "../../components/InfoButton";
import { useRemembered } from "../../state/pageMemory";
import { useLoad } from "../alerts/hooks";
import { LoadError } from "../alerts/parts";
import { formatTime } from "../home/format";
import { roleText } from "../network/graph";
import { ComplianceDrawer } from "./ComplianceDrawer";
import { appliesText, countVerdicts, filterRows, levelCounts, notAssessedGroups, rows as toRows, VERDICT_HELP, VERDICT_LABEL, VERDICTS,
  type ResultFilter, type Row } from "./logic";
import { VerdictMark } from "./parts";

/** A stored error without its leading exception class ("AnalysisError: Package file is missing" → "Package file is missing"). */
function plainError(text: string | null | undefined): string {
  if (!text) return "no error text was recorded";
  return text.replace(/^[A-Za-z]+(?:Error|Exception):\s*/, "");
}

const TWIN_TEXT: Record<VersionState, string> = { ready: "analysed", updating: "updating", verification_unavailable: "verification unavailable", not_analysed: "not analysed" };

/* ------------------------------------------------------------------ page */
export function CompliancePage() {
  const { list, snapshots, selectedId, overview, reloadOverview } = useSnapshots();
  const { user } = useAuth();
  const [params, setParams] = useSearchParams();
  const data = overview.status === "ready" ? overview.data : null;
  const twin = data?.active_version ?? null;
  const profiles = useLoad<ComplianceProfile[]>("/compliance/profiles");
  const profileList = profiles.state.status === "ready" ? profiles.state.data : null;
  // Persist the profile ID only, never assessment data. Scope it to this account and snapshot.
  const profileStorageKey = user && selectedId !== null ? `twinsight.compliance.profile:${user.id}:${selectedId}` : null;
  let savedProfile: string | null = null;
  try { if (profileStorageKey) savedProfile = window.localStorage.getItem(profileStorageKey); } catch { /* storage unavailable */ }
  const [chosen, setChosen] = useRemembered<string | null>(profileStorageKey ?? "compliance:no-selection:profile", savedProfile);
  const linkedProfile = params.get("profile");
  const requestedProfile = linkedProfile ?? chosen;
  const profileId = requestedProfile && profileList?.some((p) => p.id === requestedProfile) ? requestedProfile : profileList?.[0]?.id ?? null;
  useEffect(() => { if (linkedProfile) setChosen(linkedProfile); }, [linkedProfile, setChosen]);
  useEffect(() => {
    // Don't replace a saved choice with the first catalogue entry while profiles are loading.
    if (!profileStorageKey || !requestedProfile || !profileList?.some((p) => p.id === requestedProfile)) return;
    try { window.localStorage.setItem(profileStorageKey, requestedProfile); } catch { /* storage unavailable */ }
  }, [profileStorageKey, requestedProfile, profileList]);
  // A deep link (?device=…) from Inventory is consumed ONCE: it is kept until the results table has applied it, while the
  // address is cleaned straight away so that later navigation is never locked to that device.
  const linked = params.get("device");
  const [deepDevice, setDeepDevice] = useState<string | null>(linked);
  useEffect(() => { if (linked) { setDeepDevice(linked); setParams({}, { replace: true }); } }, [linked, setParams]);
  const profilePicker = data && selectedId !== null ? (
          <div className="compliance-controls">
            <label className="small muted" htmlFor="compliance-profile">Assessment profile</label>
            <select id="compliance-profile" className="select select-small" value={profileId ?? ""} disabled={!profileList || profileList.length === 0}
              onChange={(e) => setChosen(e.target.value)} aria-label="Assessment profile">
              {!profileList && <option value="">{profiles.state.status === "error" ? "Profiles unavailable" : "Loading profiles…"}</option>}
              {profileList?.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          </div>) : null;
  return (
    <div className="page compliance-page">
      <div className="page-head compliance-head">
        <h1>Compliance</h1>

      </div>
      {list.status === "ready" && snapshots.length === 0 && <p className="panel muted">No snapshot uploaded yet. Upload one on <Link to="/">the Home page</Link>.</p>}
      {selectedId !== null && overview.status === "loading" && <p className="muted" role="status">Loading this snapshot…</p>}
      {overview.status === "error" && <LoadError what="this snapshot" message={overview.message} onRetry={reloadOverview} />}
      {profiles.state.status === "error" && <LoadError what="the assessment profiles" message={profiles.state.message} onRetry={profiles.reload} />}
      {data && selectedId !== null && (profileList !== null || profiles.state.status === "error") && (
        <Compliance key={`${selectedId}-${twin?.id ?? "snap"}-${profileId ?? "none"}`} snapshotId={selectedId}
          versionId={twin?.id ?? null} versionNumber={twin?.number ?? null} twinState={twin?.state ?? null}
          profile={profileList?.find((p) => p.id === profileId) ?? null} profileId={profileId} profilePicker={profilePicker}
          deepDevice={deepDevice} onDeepConsumed={() => setDeepDevice(null)} />)}
    </div>
  );
}

/* ------------------------------------------------------------------ one snapshot + version + profile */
function Compliance({ snapshotId, versionId, versionNumber, twinState, profile, profileId, profilePicker, deepDevice, onDeepConsumed }: {
  snapshotId: number; versionId: number | null; versionNumber: number | null; twinState: VersionState | null;
  profile: ComplianceProfile | null; profileId: string | null; profilePicker: ReactNode; deepDevice: string | null; onDeepConsumed: () => void;
}) {
  const query = profileId ? `?profile_id=${encodeURIComponent(profileId)}` : "";
  const base = versionId !== null ? `/versions/${versionId}/compliance` : `/snapshots/${snapshotId}/compliance`;
  const view = useLoad<ComplianceView>(`${base}${query}`);
  const [fresh, setFresh] = useState<ComplianceView | null>(null);          // the answer of the assessment we just ran
  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [historicalId, setHistoricalId] = useState<number | null>(null);
  const historical = useLoad<ComplianceView>(historicalId !== null ? `/compliance/assessments/${historicalId}` : null);
  // A late POST answer never reaches a view that was switched away. The flag is set on EVERY mount (StrictMode mounts,
  // unmounts and mounts again in development: a cleanup-only effect would leave it false and freeze "Assessing…").
  const alive = useRef(false);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);

  const current: ComplianceView | null = fresh ?? (view.state.status === "ready" ? view.state.data : null);
  const shown: ComplianceView | null = historicalId !== null ? (historical.state.status === "ready" ? historical.state.data : null) : current;

  async function assess() {
    setRunning(true); setRunError(null); setHistoricalId(null);
    try {
      let target = versionId;
      if (target === null) {   // no active version in the overview: ask for the version list and take the active one
        const versions = await api<TwinVersion[]>(`/snapshots/${snapshotId}/versions`);
        target = versions.find((v) => v.active)?.id ?? null;
        if (target === null) throw new Error("No active twin version to assess.");
      }
      const result = await api<ComplianceView>(`/versions/${target}/compliance${query}`, { method: "POST" });
      if (alive.current) { setFresh(result); }
    } catch (err) {
      if (!alive.current) return;
      // 422 = the backend recorded a failed attempt; the reload below shows it as the latest. Anything else is reported here.
      if (!(err instanceof ApiError && err.status === 422)) setRunError((err as Error).message);
      setFresh(null); view.reload();
    } finally {
      if (alive.current) setRunning(false);
    }
  }

  const twinNote = twinState && twinState !== "ready" ? (
    <p className="muted small compliance-twin-note">Network analysis for twin v{versionNumber} is {TWIN_TEXT[twinState]}. Compliance is a separate
      assessment of the uploaded configuration text and can complete even when the network analysis is blocked or has not run.</p>) : null;
  const assessButton = (
    <button className="btn btn-primary" onClick={assess} disabled={running || !profileId}>
      {running && <span className="spinner" aria-hidden="true" />}{running ? "Assessing…" : (current?.status === "assessed" ? "Assess again" : "Assess now")}
    </button>);

  if (view.state.status === "error" && !fresh) return <><ScopePanel profile={profile} applied={false} versionNumber={versionNumber ?? 0} note="" profilePicker={profilePicker} /><LoadError what="the compliance results" message={view.state.message} onRetry={view.reload} />{twinNote}</>;
  if (!shown) return <><ScopePanel profile={profile} applied={false} versionNumber={versionNumber ?? 0} note="" profilePicker={profilePicker} />{twinNote}<p className="muted" role="status">{historicalId !== null ? "Loading the historical assessment…" : "Loading the compliance results…"}</p>
    {historical.state.status === "error" && <LoadError what="the historical assessment" message={historical.state.message} onRetry={historical.reload} />}</>;

  const appliedProfile: ComplianceProfile | null = shown.status === "assessed" ? shown.assessment.profile : profile;
  const scopePanel = (<ScopePanel profile={appliedProfile} applied={shown.status === "assessed"} versionNumber={shown.version.number} note={shown.note} profilePicker={profilePicker} devices={shown.status === "assessed" ? shown.devices : undefined}
        action={shown.status === "assessed" && historicalId === null ? assessButton : null}
        assessmentMeta={shown.status === "assessed" ? `Assessed ${formatTime(shown.assessment.created_at)} · assessment #${shown.assessment.id} · profile ${shown.assessment.profile_id} v${shown.assessment.profile_version}` : null} />);
  return (
    <>
      {twinNote}
      {runError && <p className="notice notice-warn" role="alert">The assessment could not be run: {runError}</p>}
      {historicalId !== null && shown.status === "assessed" && (
        <div className="notice notice-warn historical-banner" role="note" aria-label="Historical assessment">
          <div><strong>Historical assessment</strong> #{shown.assessment.id} from {formatTime(shown.assessment.created_at)}. This is not the current state of twin v{shown.version.number}:
            the latest attempt failed. Details below come from the profile as it was applied then.</div>
          <button className="btn btn-small" onClick={() => setHistoricalId(null)}>Back to current</button>
        </div>)}
      {shown.status === "not_assessed" && (
        <div className="notice notice-info compliance-band" role="status">
          <div><strong>Not assessed.</strong> {shown.reason}</div>
          {assessButton}
        </div>)}
      {shown.status === "failed" && (
        <div className="notice notice-warn compliance-band" role="alert">
          <div><strong>The latest assessment attempt failed</strong> ({formatTime(shown.assessment.created_at)}): {plainError(shown.assessment.error)}.
            {shown.latest_success
              ? <> An earlier assessment from {formatTime(shown.latest_success.created_at)} exists. It is historical, not current. <button className="link-button" onClick={() => setHistoricalId(shown.latest_success!.id)}>View historical result</button></>
              : <> No earlier assessment of this version exists.</>}
          </div>
          {assessButton}
        </div>)}
      {shown.status === "assessed" && historicalId === null && running && (
        <p className="small muted" role="status">Previous assessment shown while the new attempt runs</p>)}
      {shown.status === "assessed" && shown.assessment.profile_note && <p className="notice notice-info" role="note">{shown.assessment.profile_note}</p>}

      {shown.status !== "assessed" && scopePanel}

      {shown.status === "assessed" && (
        <Results scopePanel={scopePanel} key={shown.assessment.id} devices={shown.devices} assessment={shown.assessment} version={shown.version}
          profile={appliedProfile} memKey={`compliance:${snapshotId}:${shown.version.id}:${profileId ?? "none"}`} deepDevice={deepDevice}
          onDeepConsumed={onDeepConsumed} busy={running && historicalId === null} />)}
    </>
  );
}

/* ------------------------------------------------------------------ scope */
function ScopePanel({ profile, applied, versionNumber, note, action, assessmentMeta, profilePicker, devices }: {
  profile: ComplianceProfile | null; applied: boolean; versionNumber: number; note: string;
  action?: ReactNode; assessmentMeta?: string | null; profilePicker?: ReactNode; devices?: ComplianceDevice[];
}) {
  const levels = levelCounts(profile);
  const total = profile?.recommendations.length ?? null;
  const ref = profile?.reference;
  const skipped = devices ? notAssessedGroups(devices) : null;
  return (
    <section className="panel compliance-scope" aria-label="Assessment scope">
      <div className="compliance-scope-actions">{profilePicker}{action}</div>
      <div className="compliance-scope-header">
      <h2 className="panel-title">Assessment scope
        <InfoButton label="About compliance assessments" title="About compliance assessments">
          <p>Compliance reads the uploaded configuration files of the selected twin version directly and applies deterministic checks for the
            recommendations in the chosen profile. It is independent of the network analysis: it can complete when the analysis is blocked or has
            not run, and the two are separate assessments.</p>
          <p>Assessments are run manually. Each twin version has its own; a newly applied version starts as Not assessed, and results are never
            carried over from another version.</p>
        </InfoButton>
      </h2>

      </div>
      {profile ? (
        <dl className="facts-dl">
          <dt>Reference</dt><dd>{ref?.title ?? ref?.id ?? "—"}{ref?.version ? ` ${ref.version}` : ""}</dd>
          <dt>Profile{applied ? " applied" : " selected"}</dt><dd>{profile.name} <span className="muted">(v{profile.version})</span></dd>
          <dt>Recommendations</dt><dd>{total} selected{levels.length ? ` — ${levels.map((l) => `${l.level}: ${l.count}`).join(" · ")}` : ""}</dd>
          <dt>Applies to</dt><dd>{appliesText(profile) ?? "—"}</dd>
        </dl>)
        : <p className="muted small">The profile applied to this assessment was not recorded; its benchmark details cannot be shown.</p>}
      {skipped && (
      <p className="compliance-skipped small">
        <strong>Not assessed:</strong> {skipped.total} device{skipped.total === 1 ? "" : "s"}
        {skipped.groups.length > 0 && <> — {skipped.groups.map((g) => `${g.count} ${g.label}`).join(", ")}</>}.
        {" "}Not assessed devices are listed separately and never counted with the verdicts above.
      </p>
      )}
      {profile?.firmware_verification && Object.keys(profile.firmware_verification.not_assessed ?? {}).length > 0 && (
        <p className="small" role="note">Not assessed on {profile.firmware_verification.firmware}: {Object.entries(profile.firmware_verification.not_assessed)
          .map(([id, why]) => `${id} (${why})`).join("; ")}.</p>)}
      <details className="compliance-method"><summary>Assessment method and source</summary>
        {assessmentMeta && <p className="small muted">{assessmentMeta}</p>}
      {profile?.applies_to.basis && <p className="small compliance-coverage" role="note">{profile.applies_to.basis}</p>}
      <p className="small compliance-scope-note">This is a selected subset{total !== null ? ` of ${total} recommendations` : ""} from this benchmark, assessed on
        the uploaded configuration text of twin v{versionNumber}. It is not a full benchmark compliance assessment and does not describe the devices' live settings.</p>

        {profile?.firmware_verification && <p className="small">{profile.firmware_verification.method}</p>}
        {ref?.source && <p className="small"><a href={ref.source} target="_blank" rel="noreferrer">Open reference source</a></p>}
        <p className="muted small">{note}</p>
      </details>
    </section>
  );
}

/* ------------------------------------------------------------------ results */
function Results({ devices, assessment, version, profile, memKey, deepDevice, onDeepConsumed, busy, scopePanel }: {
  devices: ComplianceDevice[]; assessment: ComplianceAssessment; version: ComplianceVersionRef; profile: ComplianceProfile | null;
  memKey: string; deepDevice: string | null; onDeepConsumed: () => void; busy: boolean; scopePanel: ReactNode;
}) {
  const all = useMemo(() => toRows(devices), [devices]);
  const counts = useMemo(() => countVerdicts(all), [all]);
  const skipped = useMemo(() => notAssessedGroups(devices), [devices]);
  const [filter, setFilter] = useRemembered<ResultFilter>(`${memKey}:result`, "all");
  const [device, setDevice] = useRemembered<string>(`${memKey}:device`, "");
  const [level, setLevel] = useRemembered<string>(`${memKey}:level`, "");
  const [open, setOpen] = useState<Row | null>(null);
  // the verdict under the pointer (or keyboard focus): its donut segment and legend row are brightened together
  const [hovered, setHovered] = useState<(typeof VERDICTS)[number] | null>(null);
  const consumed = useRef(false);
  useEffect(() => {   // the Inventory deep link filters to that device once; the user can change the filter afterwards
    if (deepDevice && !consumed.current) { consumed.current = true; setDevice(deepDevice); setFilter("all"); setLevel(""); onDeepConsumed(); }
  }, [deepDevice, setDevice, setFilter, setLevel, onDeepConsumed]);
  const assessed = devices.filter((d) => d.status === "assessed");
  const levels = levelCounts(profile).map((l) => l.level.replace("Level ", ""));
  const shown = filterRows(all, filter, device, level);
  const summaryMismatch = assessment.summary && VERDICTS.some((v) => (assessment.summary!.verdicts?.[v] ?? 0) !== counts[v]);
  return (
    <div className="compliance-results" aria-busy={busy || undefined}>
      <div className="compliance-summary-grid">
        {scopePanel}
        <section className="panel compliance-chart-panel" aria-labelledby="compliance-chart-title">
          <h2 id="compliance-chart-title" className="panel-title">Assessment results</h2>
          <div className="compliance-chart-content">
            {all.length > 0 ? <div className="compliance-donut">
              <svg viewBox="0 0 140 140" role="img" aria-label={`${all.length} checks: ${VERDICTS.map((v) => `${counts[v]} ${VERDICT_LABEL[v]}`).join(", ")}`}>
                <circle cx="70" cy="70" r="53" fill="none" stroke="var(--line)" strokeWidth="14" />
                {VERDICTS.map((v, index) => {
                  const circumference = 2 * Math.PI * 53;
                  const offset = VERDICTS.slice(0, index).reduce((sum, key) => sum + counts[key], 0);
                  const length = counts[v] / all.length * circumference;
                  return counts[v] > 0 ? <circle key={v} cx="70" cy="70" r="53" fill="none"
                    className={`compliance-seg seg-${v}${hovered === v ? " is-hovered" : ""}`} data-verdict={v}
                    strokeWidth="14"
                    strokeDasharray={`${length} ${circumference - length}`} strokeDashoffset={-offset / all.length * circumference}
                    transform="rotate(-90 70 70)"
                    onMouseEnter={() => setHovered(v)} onMouseLeave={() => setHovered(null)}>
                    <title>{`${counts[v]} ${VERDICT_LABEL[v]}`}</title>
                  </circle> : null;
                })}
              </svg>
              <div className="compliance-donut-centre" aria-hidden="true"><strong>{all.length}</strong><span>checks</span></div>
            </div> : <p className="muted compliance-chart-empty">No assessed checks</p>}
            <ul className="compliance-counts compliance-chart-legend" aria-label="Results by verdict">
              {VERDICTS.map((v) => <li key={v}>
                <button type="button" className={`counter counter-${v}${counts[v] === 0 ? " is-zero" : ""}${hovered === v ? " is-hovered" : ""}`}
                  aria-pressed={filter === v} title={VERDICT_HELP[v]} onClick={() => setFilter(filter === v ? "all" : v)}
                  onMouseEnter={() => setHovered(v)} onMouseLeave={() => setHovered(null)}
                  onFocus={() => setHovered(v)} onBlur={() => setHovered(null)}>
                  <span className="stat-num">{counts[v]}</span><strong>{VERDICT_LABEL[v]}</strong>
                </button>
              </li>)}
            </ul>
          </div>
        </section>
      </div>
      {summaryMismatch && <p className="notice notice-warn small" role="note">The stored summary and the result rows disagree; the counts above come from the rows.</p>}

      <section className="panel compliance-table-card" aria-labelledby="compliance-results-title">
        <h2 id="compliance-results-title" className="panel-title">Results</h2>
        <div className="alert-filters">
          <select className="select" aria-label="Result" value={filter} onChange={(e) => setFilter(e.target.value as ResultFilter)}>
            <option value="all">All results</option>{VERDICTS.map((v) => <option key={v} value={v}>{VERDICT_LABEL[v]}</option>)}</select>
          <select className="select" aria-label="Device" value={device} onChange={(e) => setDevice(e.target.value)}>
            <option value="">All assessed devices</option>
            {assessed.map((d) => <option key={d.asset_id ?? d.name ?? ""} value={d.asset_id ?? ""}>{d.name ?? d.asset_id}</option>)}</select>
          <select className="select" aria-label="Level" value={level} onChange={(e) => setLevel(e.target.value)}>
            <option value="">All levels</option>{levels.map((l) => <option key={l} value={l}>{l === "not stated" ? "Level not stated" : `Level ${l}`}</option>)}</select>
        </div>
        {all.length === 0 ? <p className="muted">No device in this twin version was assessed with this profile.</p>
          : shown.length === 0 ? <p className="muted">No results match these filters.</p> : (
          <div className="table-wrap"><table className="data-table compliance-table" aria-label="Compliance results">
            <thead><tr><th scope="col">Device</th><th scope="col">Recommendation</th><th scope="col">Level</th><th scope="col">Result</th><th scope="col">Reason</th></tr></thead>
            <tbody>{shown.map((r) => {
              const key = `${r.device.asset_id}:${r.result.recommendation.id}`;
              const selected = open !== null && open.device.asset_id === r.device.asset_id && open.result.recommendation.id === r.result.recommendation.id;
              return (
                <tr key={key} aria-selected={selected} onClick={() => setOpen(r)} className="compliance-row">
                  <th scope="row" data-label="Device"><button className="link-button" aria-pressed={selected} onClick={(e) => { e.stopPropagation(); setOpen(r); }}>{r.device.name ?? r.device.asset_id}</button></th>
                  <td data-label="Recommendation"><strong>{r.result.recommendation.id}</strong>{r.result.recommendation.title ? <> <span>{r.result.recommendation.title}</span></> : null}</td>
                  <td data-label="Level">{r.result.recommendation.level ?? <span className="muted">—</span>}</td>
                  <td data-label="Result"><VerdictMark verdict={r.result.verdict} /></td>
                  <td className="reason-cell" data-label="Reason"><span className="reason-clamp">{r.result.reason}</span>
                    <button className="link-button small" onClick={(e) => { e.stopPropagation(); setOpen(r); }} aria-label={`Details for ${r.device.name ?? r.device.asset_id} ${r.result.recommendation.id}`}>Details</button></td>
                </tr>);
            })}</tbody>
          </table></div>)}
        <p className="muted small">Showing {shown.length} of {all.length} results across {assessed.length} assessed device{assessed.length === 1 ? "" : "s"}.</p>
      </section>

      <details className="panel compliance-skipped-card">
        <summary>Not assessed devices <span className="chip">{skipped.total}</span></summary>
        {skipped.total === 0 ? <p className="muted small">Every device in the package was assessed.</p> : (
          <div className="table-wrap"><table className="data-table" aria-label="Not assessed devices">
            <thead><tr><th scope="col">Device</th><th scope="col">Type</th><th scope="col">Software</th><th scope="col">Reason</th></tr></thead>
            <tbody>{devices.filter((d) => d.status !== "assessed").map((d) => (
              <tr key={d.asset_id ?? d.name ?? ""}>
                <th scope="row">{d.name ?? d.asset_id}</th>
                <td>{roleText(d.role ?? null)}</td>
                <td>{softwareText(d)}</td>
                <td>{d.reason ?? "—"}</td>
              </tr>))}</tbody>
          </table></div>)}
      </details>

      {open && <ComplianceDrawer row={open} profile={profile} assessment={assessment} version={version} onClose={() => setOpen(null)} />}
    </div>
  );
}

function softwareText(d: ComplianceDevice): string {
  const s = d.software;
  if (!s) return "—";
  if (s.status === "conflict") return "contradictory";
  const version = s.version ?? s.observed?.version ?? s.declared?.version;
  const product = s.declared?.product ?? (s.vendor === "fortios" ? "FortiOS" : s.declared?.vendor ?? null);
  if (!version && !product) return "—";
  const how = s.status === "observed" || s.status === "agree" ? "from the configuration" : s.status === "declared" ? "declared" : null;
  return [product, version].filter(Boolean).join(" ") + (how ? ` (${how})` : "");
}
