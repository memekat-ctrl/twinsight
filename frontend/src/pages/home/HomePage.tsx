import { plainText } from "../../plain";
import { lazy, Suspense, useState, type DragEvent, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, ApiError } from "../../api/client";
import { ACTIVE_RUN, type Overview, type Run, type RunInfo } from "../../api/types";
import "./home.css";
import { useSnapshots } from "../../auth/SnapshotContext";
import { FileIcon } from "../../components/Icons";
import { isHygieneConcern } from "../alerts/evidence";
import { findingBadge, formatSize, formatTime, RUN_STATUS_TEXT } from "./format";
import { useLatestFindings, useRun, useSnapshotDetail } from "./hooks";
import { resultsSummary, type ResultsSummary } from "./results";
import { useUpload, type UploadForm, type UploadMessageState } from "../../state/upload";
import { useMediaQuery } from "../../state/sidebar";
import { roleText } from "../network/graph";
import { useRunMap, type RunMapData } from "../network/hooks";
import type { Loadable } from "./hooks";

// Loaded on demand, only when an analysed run exists: the map library stays out of the Overview's first load.
const MiniNetworkMap = lazy(() => import("../network/MiniNetworkMap"));

/* ------------------------------------------------------------------ status marks */
type Tone = "pass" | "fail" | "warn" | "unknown" | "busy";
function Mark({ tone, children }: { tone: Tone; children: ReactNode }) {
  const symbol = { pass: "✓", fail: "✕", warn: "!", unknown: "?", busy: "…" }[tone];
  return <span className={`mark mark-${tone}`}><span aria-hidden="true">{symbol}</span>{children}</span>;
}

/* ------------------------------------------------------------------ progress: one compact stepper */
type StepState = "done" | "current" | "problem" | "todo";
interface Step { label: string; state: StepState; note: string; running?: boolean }

/** Upload, Check, Analyse, Review in one row joined by a line (the same steps and states as before; the current step
 *  in the accent colour). Simulation Lab keeps its own step cards (.guide in app.css). */
function Guide({ steps }: { steps: Step[] }) {
  const word: Record<StepState, string> = { done: "Done", current: "Next", problem: "Needs attention", todo: "Later" };
  return (
    <ol className="home-stepper" aria-label="Progress">
      {steps.map((s, i) => (
        <li key={s.label} className={`stepper-step step-${s.state}${s.running ? " step-running" : ""}`} aria-current={s.state === "current" ? "step" : undefined}>
          <span className="stepper-num" aria-hidden="true">{s.state === "done" ? "✓" : s.state === "problem" ? "!" : i + 1}</span>
          <span className="stepper-text">
            <strong>{s.label}</strong> <span className="visually-hidden">({word[s.state]})</span>
            <small>{s.note}{s.running && <span className="home-ellipsis" aria-hidden="true">…</span>}</small>
          </span>
        </li>
      ))}
    </ol>
  );
}

function guideSteps(snapshot: { status: string } | null, latest: RunInfo | null, liveStatus: string | null,
                    overview: Overview | null, uploading = false): Step[] {
  if (uploading) {
    return [
      { label: "Uploading", state: "current", note: "Uploading and checking the package", running: true },
      { label: "Check", state: "todo", note: "TwinSight checks the package" },
      { label: "Analyse", state: "todo", note: "TwinSight analyses the network" },
      { label: "Review", state: "todo", note: "Read the findings" },
    ];
  }
  if (!snapshot) {
    return [
      { label: "Upload", state: "current", note: "Choose a network package (.zip)" },
      { label: "Check", state: "todo", note: "TwinSight checks the package" },
      { label: "Analyse", state: "todo", note: "TwinSight analyses the network" },
      { label: "Review", state: "todo", note: "Read the findings" },
    ];
  }
  const blockedPackage = snapshot.status === "blocked";
  const status = liveStatus ?? latest?.status ?? null;
  const results = overview?.results_run ?? null;
  const open = overview?.findings?.open ?? 0;
  const analyse: Step = blockedPackage
    ? { label: "Analyse", state: "todo", note: "Not possible until the package is fixed" }
    : status === null ? { label: "Analyse", state: "current", note: "Run the analysis" }
    : ACTIVE_RUN.includes(status as never) ? { label: "Analysing", state: "current", note: "Analysis in progress", running: true }
    : status === "blocked" ? { label: "Analyse", state: "problem", note: "The configurations could not be read" }
    : status === "failed" ? { label: "Analyse", state: "problem", note: "The latest analysis failed" }
    : { label: "Analyse", state: "done", note: "Analysis finished" };
  const active = status !== null && ACTIVE_RUN.includes(status as never);
  const review: Step = !results ? { label: "Review", state: "todo", note: "Available after an analysis finishes" }
    : active ? { label: "Review", state: "todo",
                 note: open > 0 ? `${open} open finding${open === 1 ? "" : "s"} from run #${results.id}; waiting for the new analysis` : "Waiting for the new analysis" }
    : open > 0 ? { label: "Review", state: "current", note: `${open} open finding${open === 1 ? "" : "s"} to review` }
    : { label: "Review", state: "done", note: "No open findings" };
  return [
    { label: "Upload", state: "done", note: "Package uploaded" },
    blockedPackage ? { label: "Check", state: "problem", note: "Critical issues: fix and upload again" }
                   : { label: "Check", state: "done", note: "Package check passed" },
    analyse,
    review,
  ];
}

/* ------------------------------------------------------------------ upload */
/** The upload card, now shown only when the snapshot list could not be loaded (the top bar's Upload control needs a
 *  snapshot list to appear). The hidden file input is the single picker (in the tab order inside the label, so
 *  Tab + Enter/Space opens the dialog). */
function UploadCard({ form }: { form: UploadForm }) {
  const { input, file, busy, message, choose, upload } = form;
  const [dragging, setDragging] = useState(false);

  function onDrop(event: DragEvent) {
    event.preventDefault();
    setDragging(false);
    choose(event.dataTransfer.files?.[0]);
  }

  return (
    <section className="panel home-upload" aria-labelledby="upload-title" aria-busy={busy}>
      <h2 id="upload-title" className="panel-title">Network package</h2>
      <label className={`dropzone${dragging ? " is-dragging" : ""}`} onDrop={onDrop}
        onDragEnter={(e) => { e.preventDefault(); setDragging(true); }}
        onDragOver={(e) => { e.preventDefault(); if (!dragging) setDragging(true); }}
        onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setDragging(false); }}>
        <FileIcon />
        {file ? (
          <span><strong>{file.name}</strong><small>{formatSize(file.size)}</small></span>
        ) : (
          <span><strong>Drop a .zip here or click to choose</strong><small>Configs, cabling, requirements and evidence</small></span>
        )}
        <input ref={input} type="file" accept=".zip,application/zip" className="visually-hidden"
          aria-label="Choose network package" onChange={(e) => choose(e.target.files?.[0])} />
      </label>
      <button className="btn btn-primary btn-block" onClick={() => upload()} disabled={!file || busy}>
        {busy ? "Uploading and checking…" : "Upload & validate"}
      </button>
      <UploadMessage message={message} />
    </section>
  );
}

function UploadMessage({ message }: { message: UploadMessageState }) {
  if (!message) return null;
  return (
    <p className={message.tone === "error" ? "form-error" : "form-ok"} role={message.tone === "error" ? "alert" : "status"}>
      {message.text}
    </p>
  );
}

/** The empty Overview: a centred welcome with nothing around it. One lilac button opens the same picker; once a file
 *  is chosen its name and Upload & validate appear in the same place. The same form state as the card, so .zip
 *  validation, the upload call, the messages and keyboard access (the hidden input sits inside the button-styled
 *  label and is in the tab order; Enter/Space opens the dialog) are identical. */
function WelcomeScreen({ form }: { form: UploadForm }) {
  const { input, file, busy, message, choose, upload } = form;
  return (
    <section className="home-welcome" aria-labelledby="welcome-title" aria-busy={busy}>
      <h2 id="welcome-title">Welcome to TwinSight</h2>
      <p className="home-welcome-lead">Upload a network package to get started.</p>
      {file && (
        <p className="home-welcome-file"><FileIcon /><span><strong>{file.name}</strong> <small>{formatSize(file.size)}</small></span></p>
      )}
      <div className="home-welcome-actions">
        {file && (
          <button className="btn btn-primary" onClick={() => upload()} disabled={busy}>
            {busy ? "Uploading and checking…" : "Upload & validate"}
          </button>
        )}
        <label className={`btn ${file ? "" : "btn-primary"} home-welcome-choose`}>
          {file ? "Choose a different file" : "Choose a ZIP file"}
          <input ref={input} type="file" accept=".zip,application/zip" className="visually-hidden"
            aria-label="Choose network package" onChange={(e) => choose(e.target.files?.[0])} />
        </label>
        {/* before a file is chosen both actions look the same (lilac); after, only Upload & validate is lilac */}
        <Link to="/guide" className={`btn ${file ? "" : "btn-primary"}`}>Read the guide</Link>
      </div>
      <UploadMessage message={message} />
    </section>
  );
}

/* ------------------------------------------------------------------ package check (before Batfish) */
const SUMMARY_ROWS: [string, string][] = [
  ["devices", "devices listed"], ["configs", "configuration files"], ["cables", "cables"],
  ["access_requirements", "access requirements"], ["service_requirements", "service requirements"],
  ["interface_requirements", "interface requirements"], ["service_records", "service records"],
  ["interface_records", "interface records"],
];

function PackageCheckCard({ snapshotId }: { snapshotId: number }) {
  const { state, reload } = useSnapshotDetail(snapshotId);
  return (
    <section className="panel" aria-labelledby="check-title">
      <h2 id="check-title" className="panel-title">Package check</h2>
      {state.status === "loading" && <p className="muted" role="status">Loading the package check…</p>}
      {state.status === "error" && (
        <p className="inline-error" role="alert">Could not load the package check: {state.message}
          <button className="btn btn-small" onClick={reload}>Retry</button></p>
      )}
      {state.status === "ready" && (() => {
        const check = state.data.package_check;
        if (!check) return <p className="muted">No package check was recorded for this snapshot.</p>;
        const errors = check.issues.filter((i) => i.severity === "error");
        const warnings = check.issues.filter((i) => i.severity === "warning");
        return (
          <>
            {check.result === "blocked"
              ? <Mark tone="fail">Blocked: {errors.length} critical issue{errors.length === 1 ? "" : "s"}</Mark>
              : <Mark tone="pass">Ready for analysis</Mark>}
            <ul className="facts">
              {SUMMARY_ROWS.filter(([key]) => key in check.summary).map(([key, label]) => (
                <li key={key}><strong>{check.summary[key]}</strong> {label}</li>
              ))}
            </ul>
            {errors.length > 0 && (
              <div className="issues">
                <h3>Critical issues</h3>
                <ul>{errors.map((i, n) => <li key={n}><Mark tone="fail">{i.message}</Mark>{i.file && <code>{i.file}</code>}</li>)}</ul>
                <p>Fix these in the package and upload it again. Analysis is not possible until then.</p>
              </div>
            )}
            {warnings.length > 0 && (
              <div className="issues">
                <h3>Warnings</h3>
                <ul>{warnings.map((i, n) => <li key={n}><Mark tone="warn">{i.message}</Mark>{i.file && <code>{i.file}</code>}</li>)}</ul>
              </div>
            )}
          </>
        );
      })()}
    </section>
  );
}

/* ------------------------------------------------------------------ analysis (Batfish) */
function AnalysisCard({ snapshotStatus, latest, run, runError, onStart, starting, startError, onRetryRun }: {
  snapshotStatus: string; latest: RunInfo | null; run: Run | null; runError: string | null;
  onStart: () => void; starting: boolean; startError: string | null; onRetryRun: () => void;
}) {
  const status = run?.status ?? latest?.status ?? null;
  const gate = run?.parse_gate ?? null;
  const counts = gate ?? latest?.parse_gate ?? null;
  const runId = run?.id ?? latest?.id;
  const active = status !== null && ACTIVE_RUN.includes(status);

  let action: ReactNode = null;
  if (snapshotStatus === "blocked") {
    action = <p className="muted">Analysis is not possible: the package check found critical issues. Fix the package and upload it again.</p>;
  } else if (active) {
    action = null;
  } else if (status === "blocked") {
    action = <p>Correct the configuration files listed above and <strong>upload the package again</strong>. Running the same package again would give the same result.</p>;
  } else {
    const label = status === null ? "Run analysis" : "Run analysis again";
    action = (
      <button className={`btn ${status === null || status === "failed" ? "btn-primary" : ""}`} onClick={onStart} disabled={starting}>
        {starting ? "Starting…" : label}
      </button>
    );
  }

  return (
    <section className="panel" aria-labelledby="analysis-title">
      <h2 id="analysis-title" className="panel-title">Analysis</h2>
      {status === null ? (
        <p className="muted">Not analysed yet. The analysis reads the configurations, checks every requirement and explains what fails.</p>
      ) : (
        <p className="run-line" role="status" aria-live="polite">
          {active ? <span>Run #{runId} is {RUN_STATUS_TEXT[status]}</span>
            : status === "done" ? <Mark tone="pass">Run #{runId} {RUN_STATUS_TEXT.done}</Mark>
            : <Mark tone="fail">Run #{runId} {RUN_STATUS_TEXT[status]}</Mark>}
          <span className="muted small"> Started {formatTime(run?.started_at ?? latest?.started_at)}
            {(run?.finished_at ?? latest?.finished_at) ? `, ended ${formatTime(run?.finished_at ?? latest?.finished_at)}` : ""}</span>
        </p>
      )}
      {(starting || active) && (
        <div className="analysis-loading" role="progressbar" aria-label="Analysis in progress" />
      )}
      {status === "failed" && (run?.error ?? latest?.error) && (
        <p className="form-error" role="alert">Reason: {plainText(run?.error ?? latest?.error ?? "")}</p>
      )}
      {runError && (
        <p className="inline-error" role="alert">Could not check the run: {runError}
          <button className="btn btn-small" onClick={onRetryRun}>Retry</button></p>
      )}
      {counts && (
        <div className="parse">
          <h3>Reading the configurations</h3>
          <ul className="facts">
            <li><strong>{counts.files_read}</strong> configuration files read</li>
            <li><strong>{counts.cables_read}</strong> cables read</li>
            <li><strong>{counts.known_warnings}</strong> known harmless warning{counts.known_warnings === 1 ? "" : "s"}</li>
          </ul>
          {counts.known_warnings > 0 && (
            <details className="home-warning-details">
              <summary>Read more about parsing warnings</summary>
              <p>The analysis does not interpret some FortiGate lines, such as <code>set schedule "always"</code>.
                TwinSight recognises these as known, harmless warnings and counts them here; they do not stop the analysis.
                Any other problem is listed under "Why the analysis stopped".</p>
            </details>
          )}
          {gate && gate.problems.length > 0 && (
            <div className="issues">
              <h3>Why the analysis stopped</h3>
              <ul>{gate.problems.map((p, n) => <li key={n}><Mark tone="fail">{p.message}</Mark></li>)}</ul>
            </div>
          )}
        </div>
      )}
      {startError && <p className="form-error" role="alert">{startError}</p>}
      {action}
    </section>
  );
}

/* ------------------------------------------------------------------ results strip (from the latest COMPLETED run) */
const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** One slim bar: confirmed passes, projected passes (only if any), failures, unknowns (only if any). No visible label of
 *  its own (the percentage beside it says what it is); the group and every segment carry accessible labels. */
function RequirementsBar({ summary }: { summary: ResultsSummary }) {
  const parts = [
    { tone: "pass", n: summary.passed, label: plural(summary.passed, "passed", "passed") },
    { tone: "projected", n: summary.projected, label: plural(summary.projected, "projected pass", "projected passes") },
    { tone: "fail", n: summary.failed, label: plural(summary.failed, "failed", "failed") },
    { tone: "unknown", n: summary.unknown, label: plural(summary.unknown, "unknown or not tested", "unknown or not tested") },
  ].filter((p) => p.n > 0);
  let x = 0;
  return (
    <svg className="results-bar" viewBox="0 0 100 8" preserveAspectRatio="none" role="group" aria-label="Requirements passed">
      {parts.map((p) => {
        const width = (p.n * 100) / summary.total;
        const rect = <rect key={p.tone} className={`bar-${p.tone}`} x={x} y={0} width={width} height={8} role="img" aria-label={p.label} />;
        x += width;
        return rect;
      })}
    </svg>
  );
}

/** The results in one row: the percentage, the bar, and the counts as small chips. The run and its time are the header. */
/** One count of the results strip: the number large and coloured by meaning, its word underneath. */
function Count({ tone, n, word }: { tone: "pass" | "projected" | "fail" | "unknown" | "open"; n: number; word: string }) {
  return <li className={`results-count count-${tone}`}><strong className="count-num">{n}</strong> <span className="count-word">{word}</span></li>;
}

function ResultsStrip({ overview, latest }: { overview: Overview; latest: RunInfo | null }) {
  const results = overview.results_run;
  if (!results) {
    return latest && ACTIVE_RUN.includes(latest.status)
      ? <p className="muted results-pending">Results appear here when the analysis finishes.</p> : null;
  }
  const older = latest && latest.id !== results.id;
  const summary = resultsSummary(overview);
  return (
    <section aria-labelledby="results-title" className="panel results results-strip">
      <div className="results-strip-head">
        <h2 id="results-title">Results of run #{results.id}</h2>
      </div>
      {older && latest && (
        <p className="notice notice-info" role="note">
          These results are from an <strong>older run (#{results.id})</strong>. The latest run (#{latest.id}) is{" "}
          {RUN_STATUS_TEXT[latest.status]}; its status is shown under Analysis.
        </p>
      )}
      {!summary ? <p className="muted">No requirement results were recorded for this run.</p> : (
        <div className="results-row">
          {summary.percent === null
            ? <p className="results-line muted">No requirements were checked in this run.</p>
            : <p className="results-line"><strong className="results-percent">{summary.percent}</strong> <span className="results-label">requirements passed</span></p>}
          {summary.total > 0 && <RequirementsBar summary={summary} />}
          <ul className="results-counts" aria-label="Counts">
            <Count tone="pass" n={summary.passed} word="passed" />
            {summary.projected > 0 && <Count tone="projected" n={summary.projected} word={`projected pass${summary.projected === 1 ? "" : "es"}`} />}
            <Count tone="fail" n={summary.failed} word="failed" />
            {summary.unknown > 0 && <Count tone="unknown" n={summary.unknown} word="unknown" />}
            <Count tone="open" n={summary.open} word={`open finding${summary.open === 1 ? "" : "s"}`} />
          </ul>
        </div>
      )}
    </section>
  );
}

/* ------------------------------------------------------------------ latest findings (the run's open findings) */
function LatestFindings({ runId, findings, roles }: { runId: number; findings: Overview["findings"]; roles: Map<string, string> }) {
  const open = findings?.open ?? 0;
  const { state, reload } = useLatestFindings(open > 0 ? runId : null);
  return (
    <section className="panel home-findings" aria-labelledby="home-findings-title">
      <div className="results-head">
        <h2 id="home-findings-title" className="panel-title">Latest findings</h2>
        {open > 0 && <span className="muted small">{open} open</span>}
      </div>
      {!findings || findings.total === 0 ? (
        <p className="muted">No findings were generated for this run. See the requirement counts above for what passed, failed or could not be determined.</p>
      ) : open === 0 ? (
        <p className="muted">No open findings in this run.</p>
      ) : state.status === "loading" ? (
        <p className="muted" role="status">Loading the latest findings…</p>
      ) : state.status === "error" ? (
        <p className="inline-error" role="alert">Could not load the latest findings: {state.message}
          <button className="btn btn-small" onClick={reload}>Retry</button></p>
      ) : (
        <ul className="home-finding-list" aria-label="Open findings, newest first">
          {state.data.map(({ finding: f, addresses }) => (
            <li key={f.id}>
              <Link to={`/alerts/${f.id}`} className="home-finding">
                {/* the map's colours: amber for a hygiene concern, red for everything else a finding reports */}
                <span className={`badge home-finding-type tone-${isHygieneConcern(f.type) ? "warn" : "fail"}`}>{findingBadge(f.type)}</span>
                <span className="home-finding-name">
                  <strong className="home-finding-device">{f.device ?? plainText(f.title)}</strong>
                  {f.device && roles.has(f.device) && <small className="home-finding-role">{roles.get(f.device)}</small>}
                </span>
                <span className="home-finding-chips">
                  {addresses && <span className="chip">{addresses.src} → {addresses.dst}</span>}
                  {f.requirement_codes.map((c) => <span key={c} className="chip">{c}</span>)}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
      <Link to="/alerts" className="home-findings-all">View all findings</Link>
    </section>
  );
}

/* ------------------------------------------------------------------ mini network map (the analysed run) */
const LEGEND: [string, string][] = [
  ["fail", "Failing / diagnosed"], ["concern", "Concern (hygiene)"], ["pass", "Verified (requirement passes)"], ["neutral", "Not tested"],
];

/** The run's network at a glance: failing paths and diagnosed devices in red, verified paths in green, the rest muted.
 *  Read-only; the full map (path tests, details) is on the Network page. */
function OverviewMap({ runId, state, reload }: { runId: number; state: Loadable<RunMapData>; reload: () => void }) {
  const navigate = useNavigate();
  const reduced = useMediaQuery("(prefers-reduced-motion: reduce)");
  // motion only when the browser can say it is welcome; colours and the legend carry the meaning either way
  const motion = typeof window.matchMedia === "function" && !reduced;
  const loading = <p className="muted home-map-status" role="status">Loading the map…</p>;
  return (
    <section className="panel home-map" aria-labelledby="home-map-title">
      <div className="results-head">
        <h2 id="home-map-title" className="panel-title">Network map</h2>
        <Link to="/network" className="home-map-open">Open full map</Link>
      </div>
      <div className="home-map-stage">
        {state.status === "loading" && loading}
        {state.status === "error" && (
          <p className="inline-error home-map-status" role="alert">Could not load the map: {state.message}
            <button className="btn btn-small" onClick={reload}>Retry</button></p>
        )}
        {state.status === "ready" && (
          <Suspense fallback={loading}>
            <MiniNetworkMap data={state.data} runId={runId} motion={motion} onOpenFinding={(id) => navigate(`/alerts/${id}`)} />
          </Suspense>
        )}
      </div>
      <ul className="home-map-legend" aria-label="Map legend">
        {LEGEND.map(([tone, text]) => <li key={tone}><span className={`home-map-swatch swatch-${tone}`} aria-hidden="true" />{text}</li>)}
      </ul>
    </section>
  );
}

/** The map and Latest findings share one load of the run's map data: the findings read each device's role from it. */
function OverviewRow({ snapshotId, runId, findings }: { snapshotId: number; runId: number; findings: Overview["findings"] }) {
  const { state, reload, topology } = useRunMap(snapshotId, runId);
  const roles = new Map<string, string>();
  for (const d of topology?.devices ?? []) if (d.role) roles.set(d.name, roleText(d.role));
  return (
    <div className="home-row">
      <OverviewMap runId={runId} state={state} reload={reload} />
      <LatestFindings runId={runId} findings={findings} roles={roles} />
    </div>
  );
}

/* ------------------------------------------------------------------ one snapshot (remounted on every switch) */
function SnapshotHome({ snapshotId, overview, uploading, onRunStarted }: {
  snapshotId: number; overview: Overview; uploading: boolean; onRunStarted: (snapshotId: number) => void;
}) {
  const { reloadOverview } = useSnapshots();
  const [started, setStarted] = useState<Run | null>(null);
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);

  const fromOverview = overview.latest_run ?? null;
  const latest: RunInfo | null = started && (!fromOverview || started.id > fromOverview.id)
    ? { id: started.id, status: started.status, started_at: started.started_at, finished_at: started.finished_at,
        error: started.error, parse_gate: null }
    : fromOverview;
  // Watch the run only when there is something to learn: it is still going, or it stopped with reasons.
  const watch = latest && latest.status !== "done" ? latest.id : null;
  const believedActive = !!latest && ACTIVE_RUN.includes(latest.status);
  const { state: runState, reload: reloadRun } = useRun(watch, believedActive, reloadOverview);
  const run = runState.status === "ready" ? runState.data : null;
  const liveStatus = run?.status ?? null;

  async function start() {
    setStarting(true);
    setStartError(null);
    try {
      setStarted(await api<Run>(`/snapshots/${snapshotId}/analyse`, { method: "POST" }));
      onRunStarted(snapshotId);                 // a run exists from this moment, before the overview reloads
      reloadOverview();
    } catch (err) {
      setStartError(err instanceof ApiError ? err.message : "The analysis could not be started.");
    } finally {
      setStarting(false);
    }
  }

  return (
    <>
      <Guide steps={guideSteps(overview.snapshot, latest, liveStatus, overview, uploading)} />
      <ResultsStrip overview={overview} latest={liveStatus && latest ? { ...latest, status: liveStatus } : latest} />
      {overview.results_run && <OverviewRow snapshotId={snapshotId} runId={overview.results_run.id} findings={overview.findings} />}
      <div className="home-grid">
        <PackageCheckCard snapshotId={snapshotId} />
        <AnalysisCard snapshotStatus={overview.snapshot.status} latest={latest} run={run}
          runError={runState.status === "error" ? runState.message : null} onRetryRun={reloadRun}
          onStart={start} starting={starting} startError={startError} />
      </div>
    </>
  );
}

/* ------------------------------------------------------------------ page */
export function HomePage() {
  const { list, snapshots, selectedId, overview, reloadOverview } = useSnapshots();
  const empty = list.status === "ready" && snapshots.length === 0;
  const showSnapshot = overview.status === "ready";
  const welcome = empty;                        // first arrival (and the first upload, until a snapshot exists)
  const form = useUpload();                     // shared with the top bar's Upload control
  const uploading = form.busy;
  // "…you can now run the analysis." is true for one stage only: the uploaded snapshot, selected, with no run yet.
  // It is shown on positive knowledge of that stage (this snapshot's overview loaded and reporting no run, and no
  // run started from this page); once a run exists the progress strip and the Analysis card say what is happening.
  const [runStartedFor, setRunStartedFor] = useState<number | null>(null);
  const forSnapshot = form.message?.beforeFirstRun;
  const stillBeforeFirstRun = forSnapshot === undefined
    || (overview.status === "ready" && overview.snapshotId === forSnapshot && runStartedFor !== forSnapshot
        && !overview.data.latest_run && !(overview.data.runs_total > 0));
  const uploadResult = stillBeforeFirstRun ? form.message : null;

  return (
    <div className={`page home-page${welcome ? " is-welcome" : ""}`}>
      <div className="page-head">
        <h1>Overview</h1>
      </div>

      <div className="home-workspace">
      {/* The progress strip appears the moment Upload & validate is pressed and stays at the top from then on (with
          a snapshot it is rendered by SnapshotHome, ordered first by CSS). The first-arrival screen has no strip. */}
      {uploading && !showSnapshot && <Guide steps={guideSteps(null, null, null, null, true)} />}
      {welcome && <WelcomeScreen form={form} />}

      {/* Until the list has answered there is nothing to decide: no card flashes before the welcome. */}
      {list.status === "loading" && <p className="muted" role="status">Loading snapshots…</p>}
      {/* With a snapshot, uploads start from the top bar; their result is shown here, where the card used to be. If the
          list itself could not be loaded there is no top-bar control, so the card stays as the way to upload. */}
      {list.status === "error" && <div className="home-upload-row">
        <UploadCard form={form} />
        <p className="panel muted">The snapshot list could not be loaded. Use <strong>Retry</strong> at the top of the page.
          You can still upload a package.</p>
      </div>}
      {list.status === "ready" && !welcome && uploadResult && <div className="home-upload-row home-upload-result">
        <UploadMessage message={uploadResult} />
      </div>}

      {selectedId !== null && overview.status === "loading" && <p className="muted" role="status">Loading this snapshot…</p>}
      {overview.status === "error" && (
        <p className="inline-error" role="alert">Could not load this snapshot: {overview.message}
          <button className="btn btn-small" onClick={reloadOverview}>Retry</button></p>
      )}
      {showSnapshot && (
        <SnapshotHome key={overview.snapshotId} snapshotId={overview.snapshotId} overview={overview.data} uploading={uploading}
          onRunStarted={setRunStartedFor} />
      )}
      </div>
    </div>
  );
}
