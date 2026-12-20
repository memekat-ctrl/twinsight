import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { api, ApiError } from "../../api/client";
import { useRemembered } from "../../state/pageMemory";
import { Emphasis } from "../../components/Emphasis";
import { outcomeWord, plainDispositions, plainText } from "../../plain";
import { causeSummary, causesOf, faultDeviceId, FlowEvidence, rootCauseHeading, ServiceObservations, VerdictList } from "./FlowEvidence";
import type { PathAIAnswer, PathAIKind, PathResult, Topology, TraceHop } from "../../api/types";
import { useSnapshots } from "../../auth/SnapshotContext";
import { formatTime, RUN_STATUS_TEXT } from "../home/format";
import { cablingLayout, hopDeviceIds, pathSegments, roleText } from "./graph";
import { useTopology } from "./hooks";
import { NetworkMap, type MapPath } from "./NetworkMap";

type Tone = "pass" | "fail" | "unknown";
function Mark({ tone, children }: { tone: Tone; children: ReactNode }) {
  const symbol = { pass: "✓", fail: "✕", unknown: "?" }[tone];
  return <span className={`mark mark-${tone}`}><span aria-hidden="true">{symbol}</span>{children}</span>;
}

const OUTCOME = {
  accepted: { tone: "pass" as Tone, word: "Accepted", badge: "badge-pass" },
  failed: { tone: "fail" as Tone, word: "Failed", badge: "badge-fail" },
  unknown: { tone: "unknown" as Tone, word: "Unknown", badge: "badge-unknown" },
};

/* ------------------------------------------------------------------ path form */
interface PathInputs { source: string; destination: string; protocol: "TCP" | "UDP" | "ICMP"; port: string }

function PathForm({ topology, inputs, onChange, onTest, testing, disabledReason }: {
  topology: Topology; inputs: PathInputs; onChange: (next: PathInputs) => void; onTest: () => void;
  testing: boolean; disabledReason: string | null;
}) {
  const hosts = topology.devices.filter((d) => d.ip); // the backend tests flows between hosts only
  const portNeeded = inputs.protocol !== "ICMP";
  const portValue = Number(inputs.port);
  const problem = !inputs.source || !inputs.destination ? "Choose a source and a destination."
    : inputs.source === inputs.destination ? "Source and destination must be different."
    : portNeeded && !(Number.isInteger(portValue) && portValue >= 1 && portValue <= 65535) ? "Enter a port from 1 to 65535."
    : null;
  const set = (patch: Partial<PathInputs>) => onChange({ ...inputs, ...patch });
  function submit(event: FormEvent) { event.preventDefault(); if (!problem && !disabledReason) onTest(); }
  const option = (id: string) => {
    const d = topology.devices.find((x) => x.id === id)!;
    return <option key={id} value={id}>{d.name} ({d.ip})</option>;
  };
  return (
    <form className="panel path-form" onSubmit={submit} aria-label="Test a path">
      <div className="field"><label htmlFor="path-source">Source</label>
        <select id="path-source" className="select" value={inputs.source} onChange={(e) => set({ source: e.target.value })}>
          <option value="">Choose…</option>{hosts.map((d) => option(d.id))}</select></div>
      <div className="field"><label htmlFor="path-destination">Destination</label>
        <select id="path-destination" className="select" value={inputs.destination} onChange={(e) => set({ destination: e.target.value })}>
          <option value="">Choose…</option>{hosts.map((d) => option(d.id))}</select></div>
      <div className="field"><label htmlFor="path-protocol">Protocol</label>
        <select id="path-protocol" className="select" value={inputs.protocol}
          onChange={(e) => set({ protocol: e.target.value as PathInputs["protocol"], port: e.target.value === "ICMP" ? "" : inputs.port })}>
          <option>TCP</option><option>UDP</option><option>ICMP</option></select></div>
      {portNeeded && (
        <div className="field"><label htmlFor="path-port">Port</label>
          <input id="path-port" className="select" inputMode="numeric" value={inputs.port}
            onChange={(e) => set({ port: e.target.value.replace(/[^0-9]/g, "") })} placeholder="e.g. 1433" /></div>
      )}
      <button className="btn btn-primary" type="submit" disabled={testing || !!problem || !!disabledReason}>
        {testing ? "Testing…" : "Test path"}
      </button>
      {(disabledReason || (problem && (inputs.source || inputs.destination))) && (
        <p className="muted small path-hint">{disabledReason ?? problem}</p>
      )}
    </form>
  );
}

/* ------------------------------------------------------------------ path result */
function hopLine(hop: TraceHop): string {
  const input = hop.steps.find((s) => s.input_interface)?.input_interface;
  const output = [...hop.steps].reverse().find((s) => s.output_interface)?.output_interface;
  const denied = hop.steps.find((s) => s.action.startsWith("DENIED"));
  const parts = [input && `in ${input}`, output && `out ${output}`].filter(Boolean);
  if (denied) parts.push(`denied${denied.filter ? ` by ${denied.filter}` : ""}`);
  return parts.join(" · ") || hop.steps.map((s) => plainText(s.action.toUpperCase()).toLowerCase()).join(", ");
}

function PathResultPanel({ result, topology, note = true }: { result: PathResult; topology: Topology; note?: boolean }) {
  const look = OUTCOME[result.outcome];
  const ids = hopDeviceIds(topology, result.hops);
  const fault = faultDeviceId(result, topology);
  const decidedAt = result.outcome === "failed" && result.decision?.device
    ? topology.devices.find((x) => x.batfish_name.toLowerCase() === result.decision!.device.toLowerCase())?.id ?? null : null;
  const name = (id: string) => topology.devices.find((d) => d.id === id)?.name ?? id;
  const destinationReached = ids.includes(result.flow.destination.id);
  const port = result.flow.port === null ? "" : `/${result.flow.port}`;
  const d = result.decision;
  return (
    <section className="panel path-result" aria-labelledby="path-result-title" aria-live="polite">
      <div className="results-head">
        <h2 id="path-result-title" className="panel-title">{result.flow.source.name} → {result.flow.destination.name}</h2>
        <span className={`badge ${look.badge}`}><Mark tone={look.tone}>{outcomeWord(result.outcome, result.dispositions)}</Mark></span>
      </div>
      <p className="muted small">{result.flow.protocol}{port} · {result.flow.source.ip} → {result.flow.destination.ip}
        {result.dispositions.length > 0 && <> · <span>{plainDispositions(result.dispositions)}</span></>}</p>
      {result.outcome === "unknown" && <p className="notice notice-neutral">{plainText(result.reason ?? "The analysis could not test this flow.")}</p>}
      {d && (
        <p>Decided at <strong>{name(topology.devices.find((x) => x.batfish_name === d.device.toLowerCase())?.id ?? d.device)}</strong>
          {d.policy_id ? <>: policy <strong>{d.policy_id}</strong>{d.policy_name ? ` (${d.policy_name})` : ""}</>
            : (d.effect ?? (result.outcome === "accepted" ? "permitted" : "denied")) === "permitted" ? ": policy not identified" : ": no policy matched"}
          {d.action ? ` · ${d.action}` : ""}</p>
      )}
      {result.hops.length > 0 && (
        <ol className="hops">
          {result.hops.map((hop, i) => {
            const id = ids[i];
            const last = i === result.hops.length - 1;
            // A hop is only marked as the problem when the evidence says so; the last reported hop is not, by itself, the cause.
            const label = result.outcome === "unknown" ? { tone: "unknown" as Tone, text: "Unknown" }
              : id !== undefined && id === fault && id !== decidedAt ? { tone: "fail" as Tone, text: "Diagnosed fault" }
              : id !== undefined && id === decidedAt ? { tone: "fail" as Tone, text: "Blocked here" }
              : result.outcome === "failed" && last ? { tone: "unknown" as Tone, text: "Last reported hop" }
              : { tone: "pass" as Tone, text: "Passed" };
            return (
              <li key={`${hop.node}-${i}`}>
                <span className="hop-name">{id ? name(id) : hop.node}</span>
                <span className="muted small">{hopLine(hop)}</span>
                <Mark tone={label.tone}>{label.text}</Mark>
              </li>
            );
          })}
          {result.outcome === "failed" && !destinationReached && (
            <li><span className="hop-name">{result.flow.destination.name}</span><span className="muted small">—</span>
              <span className="muted">Not reached</span></li>
          )}
        </ol>
      )}
      {fault && !ids.includes(fault) && (
        <p className="diagnosed-fault" aria-label="Diagnosed fault"><Mark tone="fail">Diagnosed fault</Mark>{" "}
          <strong>{name(fault)}</strong> <span className="muted small">(not one of the reported hops)</span></p>
      )}
      {note && <p className="muted small">{result.note}</p>}
    </section>
  );
}

function cause(result: PathResult): string {
 const d = result.decision;
 if (result.outcome === "accepted") return "The analysis of the uploaded configuration allows this traffic. This does not check a live service or the return traffic.";
 if (result.outcome === "unknown") return plainText(result.reason ?? "The available evidence cannot determine this path's outcome.");
 if (d) return `${result.flow.source.name} → ${result.flow.destination.name} was blocked at ${d.device.toUpperCase()}${d.policy_id ? ` by policy ${d.policy_id}${d.policy_name ? ` (${d.policy_name})` : ""}` : ""}${d.action ? ` · ${d.action}` : ""}.`;
 return `The traffic was not delivered${result.dispositions.length ? ` (${plainDispositions(result.dispositions)})` : ""}. The hops show how far it got.`;
}

/** JSON with object keys sorted at every level, so key order never makes equal evidence look different. */
function stableJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${stableJson((value as Record<string, unknown>)[k])}`).join(",")}}`;
  }
  return JSON.stringify(value ?? null);
}

/** Everything a path result SAYS: which run and flow, the outcome, Batfish's dispositions, the decision,
 * the reason for an unknown result, and every hop with every step (interfaces, filters, actions).
 * Only the fixed explanatory note is left out. */
export function evidenceKey(r: PathResult): string {
  return stableJson({ run_id: r.run_id, flow: r.flow, outcome: r.outcome, dispositions: r.dispositions,
                      decision: r.decision, reason: r.reason, hops: r.hops,
                      trace_text: r.trace_text, traces_found: r.traces_found });
}

export function sameEvidence(a: PathResult, b: PathResult): boolean {
  return evidenceKey(a) === evidenceKey(b);
}

/** One AI row. The answer itself lives in the page, so it survives the analysis popup opening and closing. */
function AISection({ kind, result, testId, answer, onAnswer, names = [] }: {
  kind: PathAIKind; result: PathResult; answer: PathAIAnswer | undefined; names?: string[];
  testId: number; // the path test that produced the result on screen
  /** "ok", or "stale" when the evidence on screen changed after this request was sent. */
  onAnswer: (answer: PathAIAnswer, askedAbout: string, askedDuringTest: number) => "ok" | "stale";
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const title = kind === "explanation" ? "Analysis" : "Suggested fix";
  const issued = useRef(0);
  async function generate() {
    setBusy(true); setError(null);
    const mine = ++issued.current;
    const askedAbout = evidenceKey(result); // exactly what was on screen when the button was pressed
    const askedDuringTest = testId;          // ...and which path test it came from (captured NOW, not on arrival)
    try {
      const flow = result.flow;
      const reply = await api<PathAIAnswer>(`/runs/${result.run_id}/paths/explain`, { method: "POST", json: {
        source: flow.source.id, destination: flow.destination.id, protocol: flow.protocol, port: flow.port, kind } });
      if (mine === issued.current && onAnswer(reply, askedAbout, askedDuringTest) === "stale") {
        setError("The path result changed while this answer was being generated, so it was not shown. Generate it again for the current result.");
      }
    } catch (e) {
      if (mine === issued.current) setError(e instanceof Error ? e.message : "The AI request failed.");
    } finally {
      if (mine === issued.current) setBusy(false);
    }
  }
  return <section className="panel ai-section" aria-label={title}>
    <div className="results-head"><h2 className="panel-title">{title}</h2></div>
    {!answer && <p className="muted small">{kind === "explanation" ? "Generate a short explanation of this path result." : "Generate evidence-based next steps for human review."}</p>}
    {error && <p role="alert" className="form-error">{error}</p>}
    {answer && <>
      {answer.problems.length > 0 && (answer.computed_diagnosis ?? []).length > 0 && (
        <div className="computed-diagnosis" role="note">
          <h4>TwinSight's computed diagnosis <span className="muted small">(from the analysis, not written by TwinSight AI)</span></h4>
          {answer.computed_diagnosis!.map((d) => (
            <div key={d.id}><p>{plainText(d.summary)}</p>{d.details.length > 0 && <ul className="small">{d.details.map((x, i) => <li key={i}>{plainText(x)}</li>)}</ul>}</div>))}
          <h4>TwinSight AI's answer <span className="muted small">(did not pass every check)</span></h4>
        </div>)}
      <p className="ai-answer"><Emphasis text={answer.text} names={names} /></p>
      <p className="muted small">{answer.problems.length
        ? `${answer.problems.length} checker warning${answer.problems.length === 1 ? "" : "s"}`
        : "Automated checks passed · not a guarantee of accuracy"}</p>
      {answer.problems.map((p, i) => <p className="form-error small" key={i}>{plainText(p)}</p>)}
    </>}
    <button className="btn btn-primary" disabled={busy} onClick={generate}>{busy ? "Generating…" : `${answer ? "Regenerate" : "Generate"} ${kind}`}</button>
  </section>;
}

function DetailedAnalysis({ result, topology, open, onClose }: { result: PathResult; topology: Topology; open: boolean; onClose: () => void }) {
 const dialog = useRef<HTMLDialogElement>(null);
 useEffect(() => {
  if (open && !dialog.current?.open) dialog.current?.showModal();
  if (!open && dialog.current?.open) dialog.current?.close();
 }, [open]);
 const name = (id: string) => topology.devices.find((d) => d.id === id)?.name ?? id;
 return <dialog ref={dialog} className="analysis-dialog" aria-labelledby="analysis-title" onCancel={onClose} onClose={onClose}>
  <div className="analysis-dialog-header">
   <div><h2 id="analysis-title">Path analysis</h2>
    <p className="muted small">Run #{result.run_id} · {result.flow.source.name} → {result.flow.destination.name} · Modelled forward path for this run; not a live test. Return traffic is not checked.</p></div>
   <button className="btn btn-small" onClick={onClose} aria-label="Close analysis">✕</button>
  </div>
  <div className="analysis-dialog-body">
   <div className="analysis-cards">
    <section className="panel"><h2 className="panel-title">Hop-by-hop analysis</h2><PathResultPanel result={result} topology={topology} note={false} /></section>
    <section className="panel cause-card" aria-label="Root cause">
     <span className="eyebrow">ROOT CAUSE</span><h2>{rootCauseHeading(result)}</h2>
     {causesOf(result).length === 0 && <p>{cause(result)}</p>}
     <FlowEvidence result={result} deviceName={name} layout="full" />
     <details className="fe-fold" aria-label="Detailed analysis results">
      <summary><h3 className="eyebrow">Detailed analysis results</h3><span className="muted small">outcome and decision point of run #{result.run_id}</span></summary>
      <p className="muted small">Outcome: {result.dispositions.length ? plainDispositions(result.dispositions) : "No outcome reported"}</p>
      {result.decision && <p className="muted small">Decision point: {result.decision.device}{result.decision.policy_id ? ` · policy ${result.decision.policy_id}` : ""} · {result.decision.action}</p>}
      {result.reason && <p className="muted small">{plainText(result.reason)}</p>}
      {result.hops.length > 0 && <ul className="related-list small">{result.hops.map((h, i) => <li key={i}>{h.node}<span className="muted">{hopLine(h)}</span></li>)}</ul>}
     </details>
    </section>
   </div>
  </div>
 </dialog>;
}

/* ------------------------------------------------------------------ device details and list */
function DevicePanel({ topology, id }: { topology: Topology; id: string | null }) {
  const device = topology.devices.find((d) => d.id === id);
  if (!device) {
    return <section className="panel"><h2 className="panel-title">Selected device</h2>
      <p className="muted">Select a device on the map or in the list below.</p></section>;
  }
  const faults = topology.markers.filter((m) => m.device === device.id || m.interfaces.some((i) => i.device === device.id));
  return (
    <section className="panel" aria-labelledby="device-title">
      <h2 id="device-title" className="panel-title">Selected device: {device.name}</h2>
      <dl className="facts-dl">
        <dt>Type</dt><dd>{roleText(device.role)}</dd>
        <dt>Zone</dt><dd>{device.zone ?? <span className="muted">No zone in the package</span>}</dd>
        <dt>IP address</dt><dd>{device.ip ?? <span className="muted">—</span>}</dd>
        <dt>Interfaces</dt><dd>{device.interfaces.length ? device.interfaces.join(", ") : <span className="muted">—</span>}</dd>
      </dl>
      <h3>Connections</h3>
      <ul className="device-connections">
        {topology.links.filter((l) => l.a.device === device.id || l.b.device === device.id).map((l, i) => {
          const own = l.a.device === device.id ? l.a : l.b;
          const peer = l.a.device === device.id ? l.b : l.a;
          return <li key={i}><span>{own.interface}</span><span className="muted">↔ {topology.devices.find((d) => d.id === peer.device)?.name ?? peer.device} · {peer.interface}</span></li>;
        })}
        {!topology.links.some((l) => l.a.device === device.id || l.b.device === device.id) && <li className="muted">No cables in the package.</li>}
      </ul>
      {faults.length > 0 && (
        <div className="issues">
          <h3>Findings at this device (run #{topology.markers_run?.id})</h3>
          <ul>{faults.map((m) => (
            <li key={m.finding_id}><Mark tone="fail">{plainText(m.title)}</Mark>
              {m.interfaces.filter((i) => i.device === device.id && i.interface).map((i) => <code key={i.interface}>{i.interface}</code>)}</li>
          ))}</ul>
          <Link to="/alerts">Open Alerts</Link>
        </div>
      )}
    </section>
  );
}

function NetworkDrawer({ mode, onClose, children }: {
  mode: "device" | "path"; onClose: () => void; children: ReactNode;
}) {
  const panel = useRef<HTMLElement>(null);
  useEffect(() => {
    const previous = document.activeElement;
    panel.current?.focus();
    return () => { if (previous instanceof HTMLElement && previous.isConnected) previous.focus(); };
  }, [mode]);
  return (
    <aside ref={panel} tabIndex={-1} className="network-drawer" aria-label="Network details"
      onKeyDown={(event) => { if (event.key === "Escape") { event.stopPropagation(); onClose(); } }}>
      <div className="drawer-heading"><span>{mode === "device" ? "DEVICE DETAILS" : "Overall cause"}</span>
        <button className="btn btn-small" onClick={onClose} aria-label="Close details">✕</button></div>
      {children}
    </aside>
  );
}

/* ------------------------------------------------------------------ one snapshot (remounted on every switch) */
const EMPTY: PathInputs = { source: "", destination: "", protocol: "TCP", port: "" };

export function SnapshotNetwork({ topology }: { topology: Topology }) {
  const { overview } = useSnapshots();
  // ONE run per page: the run this topology (map, markers and path tests) was loaded for.
  const memKey = `network:${topology.snapshot_id}:${topology.markers_run?.id ?? "none"}`;
  const [analysisOpen, setAnalysisOpen] = useRemembered(`${memKey}:analysis`, false);
  const [selected, setSelected] = useRemembered<string | null>(`${memKey}:selected`, null);
  const [inputs, setInputs] = useRemembered<PathInputs>(`${memKey}:inputs`, EMPTY);
  const [result, setResult] = useRemembered<PathResult | null>(`${memKey}:result`, null);
  const [error, setError] = useState<string | null>(null);
  const [testing, setTesting] = useState(false);
  const request = useRef(0);
  const testedAt = useRef(0); // the request number of the result on screen
  const shownEvidence = useRef(result ? evidenceKey(result) : ""); // evidenceKey of the result on screen ("" when none)
  // The key changed while mounted (another run, or the run finished loading): requests started under the old key
  // are no longer current, and the result now on screen is the one remembered for THIS key.
  // Transient state (a test in progress, an error, an evidence notice) belongs to the old key and is cleared.
  const [evidenceNotice, setEvidenceNotice] = useState<string | null>(null);
  const shownKey = useRef(memKey);
  if (shownKey.current !== memKey) {
    shownKey.current = memKey;
    request.current += 1;
    testedAt.current = request.current;
    shownEvidence.current = result ? evidenceKey(result) : "";
    setTesting(false);
    setError(null);
    setEvidenceNotice(null);
  }
  function show(next: PathResult | null) {
    shownEvidence.current = next ? evidenceKey(next) : "";
    setResult(next);
  }
  const [drawer, setDrawer] = useRemembered<"device" | "path" | null>(`${memKey}:drawer`, null);
  const [answers, setAnswers] = useRemembered<Partial<Record<PathAIKind, PathAIAnswer>>>(`${memKey}:answers`, {});

  const positions = useMemo(() => cablingLayout(topology), [topology]);
  const deviceNames = useMemo(() => topology.devices.map((d) => d.name), [topology]);
  const faultDevices = useMemo(() => new Set(topology.markers.flatMap((m) =>
    [m.device, ...m.interfaces.map((i) => i.device)].filter((x): x is string => !!x))), [topology]);
  const run = topology.markers_run;
  const latest = overview.status === "ready" ? overview.data.latest_run : null;

  function change(next: PathInputs) {
    request.current += 1; // any answer still on its way is for the old inputs: ignore it
    setInputs(next);
    show(null);
    setAnswers({});
    setEvidenceNotice(null);
    setAnalysisOpen(false);
    if (drawer === "path") setDrawer(null);
    setError(null);
    setTesting(false);
  }

  async function test() {
    if (!run) return;
    const mine = ++request.current;
    setTesting(true);
    setError(null);
    show(null);
    setAnswers({});
    setEvidenceNotice(null);
    try {
      const answer = await api<PathResult>(`/runs/${run.id}/paths`, { method: "POST", json: {
        source: inputs.source, destination: inputs.destination, protocol: inputs.protocol,
        port: inputs.protocol === "ICMP" ? null : Number(inputs.port) } });
      if (mine === request.current) { testedAt.current = mine; show(answer); setDrawer("path"); }
    } catch (err) {
      if (mine === request.current) setError(err instanceof ApiError ? err.message : "The path test failed.");
    } finally {
      if (mine === request.current) setTesting(false);
    }
  }

  /** The server re-tests the path for every AI request.
   * - An answer to a request about evidence that is NO LONGER on screen is stale: refused, so a late answer
   *   can never bring back older evidence or an outdated explanation.
   * - If the server's new evidence differs in ANY detail from what is on screen, the screen switches to it
   *   and every answer about the previous evidence is dropped. */
  function receiveAnswer(kind: PathAIKind, answer: PathAIAnswer, askedAbout: string, askedDuringTest: number): "ok" | "stale" {
    // Stale if the path was tested again since the request (even with identical evidence), or if the
    // evidence on screen changed since the request.
    if (askedDuringTest !== testedAt.current || askedDuringTest !== request.current
        || askedAbout !== shownEvidence.current) return "stale";
    if (evidenceKey(answer.evidence) !== shownEvidence.current) {
      show(answer.evidence);
      setAnswers({ [kind]: answer });
      setEvidenceNotice("The path was re-tested for this answer and the result has changed since it was displayed. "
        + "The map and analysis now show the new result; any other AI answer about the old result was removed.");
    } else {
      setAnswers((prev) => ({ ...prev, [kind]: answer }));
    }
    return "ok";
  }

  const mapPath: MapPath | null = useMemo(() => {
    if (!result) return null;
    const devices = hopDeviceIds(topology, result.hops);
    return { tone: result.outcome, devices, segments: pathSegments(topology, result.hops),
             stoppedAt: result.outcome === "failed" ? faultDeviceId(result, topology) : null };
  }, [result, topology]);
  const multiple = mapPath?.segments.filter((s) => s.kind === "multiple-routes") ?? [];
  const missing = mapPath?.segments.filter((s) => s.kind === "no-route") ?? [];
  const viaSwitch = mapPath?.segments.some((s) => s.kind === "via-switch");
  const name = (id: string) => topology.devices.find((d) => d.id === id)?.name ?? id;

  return (
    <>
      {run && latest && latest.id !== run.id && (
        <p className="notice notice-info" role="note">
          These markers and path tests use an <strong>older run (#{run.id})</strong>. The latest run (#{latest.id}) is{" "}
          {RUN_STATUS_TEXT[latest.status]}.
        </p>
      )}
      <PathForm topology={topology} inputs={inputs} onChange={change} onTest={test} testing={testing}
        disabledReason={run ? null : "Path testing needs a completed analysis."} />
      {error && <p className="form-error" role="alert">{error}</p>}
      {result && <div className="selected-path-strip"><div><span className="eyebrow">SELECTED PATH</span><strong>{result.flow.source.name} → {result.flow.destination.name} · {result.flow.protocol}{result.flow.port == null ? "" : `/${result.flow.port}`}</strong></div><Mark tone={OUTCOME[result.outcome].tone}>{outcomeWord(result.outcome, result.dispositions)}</Mark><div className="strip-actions"><button className="btn btn-small" onClick={() => setDrawer("path")}>Overall cause</button><button className="btn btn-small" onClick={() => setAnalysisOpen(true)}>View analysis</button></div></div>}
      <section className="network-workspace" aria-label="Network topology">
        <div className="network-map-toolbar">
          <p className="run-source muted small" role="note">
            {run ? <>Path tests: <strong>run #{run.id}</strong> · {formatTime(run.finished_at)}</>
                 : <>This snapshot has not been analysed yet. Analyse on Home to test paths.</>}
          </p>
          <div className="network-tools">
            <label className="visually-hidden" htmlFor="find-device">Find device</label>
            <select id="find-device" className="select device-finder" value={selected ?? ""}
              onChange={(e) => { setSelected(e.target.value || null); setDrawer(e.target.value ? "device" : null); }}>
              <option value="">Find device…</option>
              {topology.devices.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}
            </select>
            <span className="muted small network-count">{topology.devices.length} devices · {topology.links.length} cables</span>
          </div>
        </div>
        <div className="network-map-stage">
          <NetworkMap topology={topology} positions={positions} faultDevices={faultDevices} path={mapPath}
            selected={selected} onSelect={(id) => { setSelected(id); setDrawer(id ? "device" : null); }} />
          {drawer && <NetworkDrawer mode={drawer} onClose={() => setDrawer(null)}>
            {drawer === "path" && result && (() => {
              const summary = causeSummary(result, cause(result));
              return (
                <div className="overall-cause" aria-label="Overall cause">
                  <span className={`badge ${OUTCOME[result.outcome].badge}`}>{outcomeWord(result.outcome, result.dispositions)}</span>
                  <h2>{result.flow.source.name} → {result.flow.destination.name}</h2>
                  <ServiceObservations result={result} deviceName={name} />
                  <h3>{summary.heading}</h3>
                  <p>{summary.text}</p>
                  <VerdictList result={result} />
                  <button className="btn btn-small" onClick={() => { setDrawer(null); setAnalysisOpen(true); }}>View full analysis</button>
                </div>);
            })()}
            {drawer === "device" && <DevicePanel topology={topology} id={selected} />}
          </NetworkDrawer>}
        </div>
          <p className="map-legend small muted">
            <span><i className="legend-line pass" /> accepted</span>
            <span><i className="legend-line fail" /> failed</span>
            <span><i className="legend-line unknown" /> unknown</span>
            <span><i className="legend-line dashed" /> via switch (from cabling)</span>
          </p>
          {viaSwitch && <p className="small muted">Dashed parts pass through switches: the analysis reports routing hops, so the
            switch route is taken from the cabling.</p>}
          {multiple.map((s) => (
            <p key={`m-${s.from}-${s.to}`} className="small muted">The cabling allows more than one switch route between{" "}
              {name(s.from)} and {name(s.to)}, and the trace does not say which was used, so that part is not drawn.</p>
          ))}
          {missing.map((s) => (
            <p key={`n-${s.from}-${s.to}`} className="small muted">No cable or switch route in the package connects{" "}
              {name(s.from)} and {name(s.to)}, so that part of the trace is not drawn.</p>
          ))}
      </section>
      {result && <DetailedAnalysis key={JSON.stringify(result)} result={result} topology={topology} open={analysisOpen} onClose={() => setAnalysisOpen(false)} />}
      {result && evidenceNotice && <p className="notice notice-info" role="status">{evidenceNotice}</p>}
      {result && <section className="network-ai-rows" aria-label="AI assistance">
        {(["explanation", "remediation"] as const).map((kind) => (
          <AISection key={kind} kind={kind} result={result} testId={testedAt.current} answer={answers[kind]} names={deviceNames}
            onAnswer={(answer, askedAbout, askedDuringTest) => receiveAnswer(kind, answer, askedAbout, askedDuringTest)} />
        ))}
      </section>}
    </>
  );
}

/* ------------------------------------------------------------------ page */
export function NetworkPage() {
  const { list, snapshots, selectedId, overview } = useSnapshots();
  const listed = list.status === "ready" && snapshots.some((s) => s.id === selectedId) ? selectedId : null;
  // The run comes from the snapshot's overview; the topology is loaded for exactly that run.
  const runId = overview.status === "ready" && overview.data.snapshot.id === listed ? overview.data.results_run?.id ?? null : undefined;
  const { state, reload } = useTopology(listed, runId);
  return (
    <div className="page network-page">
      <div className="page-head">
        <div className="page-location"><Link to="/network" className="page-parent">Network</Link><span className="page-separator" aria-hidden="true">/</span><h1>Network map</h1></div>
      </div>
      {list.status === "ready" && snapshots.length === 0 && (
        <p className="panel muted">No snapshot uploaded yet. Upload a network package on <Link to="/">Home</Link>.</p>
      )}
      {listed !== null && state.status === "loading" && <p className="muted" role="status">Loading the topology…</p>}
      {listed !== null && state.status === "error" && (
        <p className="inline-error" role="alert">Could not load the topology: {state.message}
          <button className="btn btn-small" onClick={reload}>Retry</button></p>
      )}
      {listed !== null && state.status === "ready" && <SnapshotNetwork key={`${listed}-${state.data.markers_run?.id ?? "none"}`} topology={state.data} />}
    </div>
  );
}
