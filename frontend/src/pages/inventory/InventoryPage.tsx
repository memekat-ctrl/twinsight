import { plainText } from "../../plain";
import { useEffect, useMemo, useRef } from "react";
import { Link } from "react-router-dom";
import type { ComplianceView, Finding, RecordedObservation, RequirementResult, SnapshotEvidence, Topology, TopologyDevice } from "../../api/types";
import { useSnapshots } from "../../auth/SnapshotContext";
import { useRemembered } from "../../state/pageMemory";
import { useLoad } from "../alerts/hooks";
import { LoadError, StatusMark } from "../alerts/parts";
import { formatTime, RUN_STATUS_TEXT } from "../home/format";
import { roleText } from "../network/graph";
import { deviceSummary } from "../compliance/logic";

type Tab = "devices" | "evidence" | "connections";
/** What a section knows: nothing to load (no run), still loading, failed (with Retry), or the data. */
type Res<T> = { kind: "none" } | { kind: "loading" } | { kind: "error"; message: string; retry: () => void } | { kind: "ready"; data: T };
const dataOf = <T,>(r: Res<T>): T | null => (r.kind === "ready" ? r.data : null);

/** Renders the not-ready situations of a section in plain words; returns null once the data is ready. */
function NotReady({ res, what, none }: { res: Res<unknown>; what: string; none: string }) {
  if (res.kind === "none") return <p className="muted small">{none}</p>;
  if (res.kind === "loading") return <p className="muted small" role="status">Loading {what}…</p>;
  if (res.kind === "error") return <LoadError what={what} message={res.message} onRetry={res.retry} />;
  return null;
}
type Load<T> = { state: { status: "loading" } | { status: "ready"; data: T } | { status: "error"; message: string }; reload: () => void };
const NO_ZONE = "__none__";

/** One device's compliance line for the ACTIVE twin version: the verdict counts, why it was not assessed, or the state of
 * the version's latest attempt. Never a score; never another version's result. */
function complianceText(deviceId: string, res: Res<ComplianceView>): { text: string; tone: "muted" | "normal" } {
  if (res.kind === "none") return { text: "—", tone: "muted" };
  if (res.kind === "loading") return { text: "…", tone: "muted" };
  if (res.kind === "error") return { text: "Compliance unavailable", tone: "muted" };
  const view = res.data;
  if (view.status === "not_assessed") return { text: `Twin v${view.version.number} not assessed yet`, tone: "muted" };
  if (view.status === "failed") return { text: "Latest assessment failed", tone: "normal" };
  return { text: deviceSummary(view.devices.find((d) => d.asset_id === deviceId)), tone: "normal" };
}

/** "srv-1 / web, TCP/443: state running, listening": an observation in words. */
function observed(r: RecordedObservation): string {
  const parts = [r.state && `state ${r.state}`, r.listening !== undefined && r.listening !== null && (r.listening ? "listening" : "not listening"),
                 r.admin_state && `admin ${r.admin_state}`, r.oper_state && `oper ${r.oper_state}`].filter(Boolean);
  return parts.join(", ") || "no state recorded";
}

function RecordedAt({ r }: { r: RecordedObservation }) {
  return <span className="muted small">Recorded {r.observed_at ? formatTime(String(r.observed_at)) : "at an unknown time"}
 · not a live status</span>;
}

/** The requirement results the backend matched to ONE record (by its file position). */
function checkedBy(index: number, kind: "service" | "interface", reqs: RequirementResult[] | null) {
  return (reqs ?? []).filter((q) => q.kind === kind && (q.record_index === index || (q.matching_records ?? []).includes(index)));
}

/** Runs analysed before the match was recorded cannot link records to requirements: say so, never guess. */
function matchUnknown(reqs: RequirementResult[] | null): boolean {
  return (reqs ?? []).some((q) => q.kind !== "access" && q.record_match_known === false);
}

function Checks({ index, kind, res }: { index: number; kind: "service" | "interface"; res: Res<RequirementResult[]> }) {
  if (res.kind === "none") return <span className="muted small">Analyse first</span>;
  if (res.kind === "loading") return <span className="muted small">Loading requirement results…</span>;
  if (res.kind === "error") return <span className="muted small">Requirement results unavailable</span>;
  const reqs = res.data;
  if (matchUnknown(reqs)) return <span className="muted small" title="Evidence links were not stored in this older run. Re-run analysis on Home to create them." aria-label="Evidence link not recorded">—</span>;
  const checks = checkedBy(index, kind, reqs);
  if (!checks.length) return <span className="muted small">No linked check</span>;
  // The record shown is the UPLOADED observation; a projected result in the analysed version rests on an assumption
  // stored beside it (never a new observation), so it says so.
  return <>{checks.map((q) => (
    <span key={q.code} className="check-ref" title={q.coverage === "projected" ? "Projected in the analysed twin version: an assumption pending fresh evidence; the recorded observation is unchanged." : undefined}>
      <span className="chip">{q.code}</span>
      {q.record_index === index ? <StatusMark status={q.status} projected={q.coverage === "projected"} />
        : <><StatusMark status="unknown" /><span className="muted small"> {(q.matching_records ?? []).length} matches</span></>}
    </span>))}</>;
}

/** Device information opens over the full-width table. Native dialog handles focus and Escape. */
function DeviceDrawer({ onClose, children, name }: { onClose: () => void; children: React.ReactNode; name: string }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    const previous = document.activeElement as HTMLElement | null;
    if (dialog && !dialog.open) {
      if (typeof dialog.showModal === "function") dialog.showModal();
      else dialog.setAttribute("open", "");
    }
    return () => { if (dialog?.open && typeof dialog.close === "function") dialog.close(); previous?.focus(); };
  }, []);
  return <dialog ref={ref} className="inv-drawer" aria-label={`${name} details`} onCancel={onClose}
    onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
    <div className="inv-drawer-head"><span>Device details</span><button className="btn btn-small" onClick={onClose} aria-label="Close device details">Close ×</button></div>
    {children}
  </dialog>;
}

/* ------------------------------------------------------------------ device details */
function DeviceDetail({ device, topology, evidence, reqs, findings, compliance }: {
  device: TopologyDevice; topology: Topology; evidence: Res<SnapshotEvidence>; reqs: Res<RequirementResult[]>; findings: Res<Finding[]>;
  compliance: Res<ComplianceView>;
}) {
  const comp = complianceText(device.id, compliance);
  const cable = (iface: string) => topology.links.flatMap(({ a, b }) =>
    a.device === device.id && a.interface === iface ? [b] : b.device === device.id && b.interface === iface ? [a] : []);
  const name = (id: string) => topology.devices.find((d) => d.id === id)?.name ?? id;
  const ev = dataOf(evidence);
  const services = (ev?.services?.records ?? []).filter((r) => r.asset_id === device.id);
  const interfaces = (ev?.interfaces?.records ?? []).filter((r) => r.asset_id === device.id);
  const req = dataOf(reqs) ?? [];
  const traffic = device.ip ? req.filter((q) => q.kind === "access" && (q.flows ?? []).some((f) => f.src === device.ip || f.dst === device.ip)) : [];
  const checks = req.filter((q) => q.kind !== "access" && q.target_asset === device.id);
  const enforces = req.filter((q) => (q.enforced_by ?? []).includes(device.id));
  const atDevice = (dataOf(findings) ?? []).filter((f) => f.device === device.name);
  const reqList = (list: RequirementResult[]) => list.length === 0 ? null : (
    <ul className="req-list">{list.map((q) => <li key={q.code}><span className="chip">{q.code}</span><span>{q.description}</span>
      <StatusMark status={q.status} /></li>)}</ul>);
  const recordedFor = (iface: string) => {
    if (evidence.kind === "loading") return <span className="muted">Loading recorded evidence…</span>;
    if (evidence.kind !== "ready") return <span className="muted">Recorded status unavailable</span>;
    const recorded = interfaces.filter((r) => r.interface === iface);
    return recorded.length ? recorded.map((r) => <span key={r.index} className="rec-inline">{observed(r)} <details className="inv-source-details"><summary>Observation details</summary><RecordedAt r={r} /></details></span>) : null;
  };
  return (
    <aside className="panel inv-detail" aria-label={`Device ${device.name}`}>
      <h2 className="panel-title">{device.name}</h2>
      <dl className="facts-dl">
        <dt>Type</dt><dd>{roleText(device.role)}</dd>
        <dt>Zone</dt><dd>{device.zone ?? <span className="muted">No zone in the package</span>}</dd>
        <dt>IP address</dt><dd>{device.ip ?? <span className="muted">—</span>}</dd>
        <dt>Configuration hostname</dt><dd><code>{device.batfish_name}</code></dd>
        <dt>Compliance</dt><dd className={comp.tone === "muted" ? "muted" : undefined}>{comp.text}
          {compliance.kind === "ready" && <> · <Link to={`/compliance?device=${encodeURIComponent(device.id)}${compliance.kind === "ready" && compliance.data.status === "assessed" ? `&profile=${encodeURIComponent(compliance.data.assessment.profile_id)}` : ""}`}>View compliance</Link></>}</dd>
      </dl>
      {evidence.kind === "error" && <LoadError what="recorded evidence" message={evidence.message} onRetry={evidence.retry} />}
      <details className="inv-disclosure"><summary>Interfaces <span>{device.interfaces.length}</span></summary>
        <ul className="iface-list">{device.interfaces.map((iface) => {
          const peers = cable(iface);
          return <li key={iface}><code>{iface}</code>
            <span>{peers.length ? peers.map((p) => `${name(p.device)} · ${p.interface}`).join(", ")
              : <span className="muted">No cable listed</span>}</span>
            <span className="small">{recordedFor(iface)}</span>
          </li>;
        })}</ul>
      </details>
      <details className="inv-disclosure"><summary>Recorded services <span>{evidence.kind === "ready" ? services.length : "…"}</span></summary>
        {evidence.kind === "ready" ? <ul className="rec-list">{services.map((r) => <li key={r.index}>
          <strong className="inv-primary">{String(r.service)}</strong> <span className="muted small">{r.protocol}/{r.port}</span>
          <div>{observed(r)}</div>
          <details className="inv-source-details"><summary>Observation details</summary><RecordedAt r={r} />
            {reqs.kind === "ready" && matchUnknown(reqs.data) ? null : <div><Checks index={r.index} kind="service" res={reqs} /></div>}
          </details>
        </li>)}</ul> : evidence.kind === "error" ? null : <NotReady res={evidence} what="recorded evidence" none="" />}
      </details>
      <details className="inv-disclosure"><summary>Requirements <span>{reqs.kind === "ready" ? new Set([...traffic,...checks,...enforces].map(q=>q.code)).size : "…"}</span></summary>
        {reqs.kind === "ready" ? <>
          {traffic.length > 0 && <details className="inv-subdisclosure"><summary>Traffic checks <span>{traffic.length}</span></summary>{reqList(traffic)}</details>}
          {checks.length > 0 && <details className="inv-subdisclosure"><summary>Service &amp; interface checks <span>{checks.length}</span></summary>{reqList(checks)}</details>}
          {enforces.length > 0 && <details className="inv-subdisclosure"><summary>Declared enforcement <span>{enforces.length}</span></summary>{reqList(enforces)}</details>}
        </> : <NotReady res={reqs} what="requirement results" none="Available after an analysis." />}
      </details>
      <details className="inv-disclosure"><summary>Findings <span>{findings.kind === "ready" ? atDevice.length : "…"}</span></summary>
        {findings.kind === "ready" ? <ul className="req-list">{atDevice.map((f) => <li key={f.id}><Link to={`/alerts/${f.id}`}>{plainText(f.title)}</Link></li>)}</ul>
          : <NotReady res={findings} what="findings" none="Available after an analysis." />}
      </details>
    </aside>
  );
}

/* ------------------------------------------------------------------ tabs */
function DevicesTab({ topology, evidence, reqs, findings, compliance, memKey }: {
  topology: Topology; evidence: Res<SnapshotEvidence>; reqs: Res<RequirementResult[]>; findings: Res<Finding[]>; compliance: Res<ComplianceView>; memKey: string;
}) {
  const findingList = dataOf(findings);
  const [query, setQuery] = useRemembered(`${memKey}:query`, "");
  const [role, setRole] = useRemembered(`${memKey}:role`, "");
  const [zone, setZone] = useRemembered(`${memKey}:zone`, "");
  const [selected, setSelected] = useRemembered<string | null>(`${memKey}:selected`, null);
  const roles = [...new Set(topology.devices.map((d) => d.role ?? ""))].filter(Boolean).sort();
  const zones = [...new Set(topology.devices.map((d) => d.zone).filter((z): z is string => !!z))].sort();
  const q = query.trim().toLowerCase();
  const shown = topology.devices.filter((d) => (!q || d.name.toLowerCase().includes(q) || (d.ip ?? "").includes(q))
    && (!role || d.role === role) && (!zone || (zone === NO_ZONE ? !d.zone : d.zone === zone)));
  const device = topology.devices.find((d) => d.id === selected) ?? null;
  return (
    <div className="inv-grid">
      <section className="panel" aria-label="Devices">
        <div className="alert-filters">
          <input className="select" type="search" placeholder="Search name or IP" aria-label="Search devices" value={query} onChange={(e) => setQuery(e.target.value)} />
          <select className="select" aria-label="Role" value={role} onChange={(e) => setRole(e.target.value)}>
            <option value="">All types</option>{roles.map((r) => <option key={r} value={r}>{roleText(r)}</option>)}</select>
          <select className="select" aria-label="Zone" value={zone} onChange={(e) => setZone(e.target.value)}>
            <option value="">All zones</option>{zones.map((z) => <option key={z}>{z}</option>)}<option value={NO_ZONE}>No zone in the package</option></select>
        </div>
        {shown.length === 0 ? <p className="muted">{topology.devices.length === 0 ? "The package lists no devices." : "No devices match these filters."}</p> : (
          <div className="table-wrap"><table className="data-table">
            <thead><tr><th scope="col">Device</th><th scope="col">Type</th><th scope="col">Zone</th><th scope="col">IP</th>
              <th scope="col">Interfaces</th><th scope="col">Findings</th></tr></thead>
            <tbody>{shown.map((d) => (
              <tr key={d.id} aria-selected={d.id === selected}>
                <th scope="row"><button className="link-button" aria-pressed={d.id === selected} onClick={() => setSelected(d.id)}>{d.name}</button></th>
                <td>{roleText(d.role)}</td><td>{d.zone ?? <span className="muted">—</span>}</td><td>{d.ip ?? <span className="muted">—</span>}</td>
                <td>{d.interfaces.length}</td>
                <td>{findings.kind === "loading" ? <span className="muted">…</span> : findingList === null ? <span className="muted">—</span>
                  : findingList.filter((f) => f.device === d.name).length}</td>
              </tr>))}</tbody>
          </table></div>)}
        <p className="muted small">Showing {shown.length} of {topology.devices.length} devices.</p>
      </section>
      {device && <DeviceDrawer name={device.name} onClose={() => setSelected(null)}><DeviceDetail device={device} topology={topology} evidence={evidence} reqs={reqs} findings={findings} compliance={compliance} /></DeviceDrawer>}
    </div>
  );
}

function EvidenceTab({ evidence, res }: { evidence: SnapshotEvidence; res: Res<RequirementResult[]> }) {
  const reqs = dataOf(res);
  const unmatched = matchUnknown(reqs) ? [] : (reqs ?? []).filter((q) => q.kind !== "access" && (q.matching_records ?? []).length === 0);
  const table = (kind: "service" | "interface") => {
    const file = kind === "service" ? evidence.services : evidence.interfaces;
    if (!file) return <p className="muted">No {kind} evidence file.</p>;
    if (file.error) return <p className="form-error" role="alert">{file.error}</p>;
    if (file.records.length === 0) return <p className="muted">No records.</p>;
    return <div className="table-wrap"><table className="data-table inv-evidence-table">
      <thead><tr><th scope="col">{kind === "service" ? "Service" : "Interface"}</th><th scope="col">Device</th>
        <th scope="col">Recorded state</th><th scope="col">Observed</th><th scope="col">Checks</th><th scope="col"><span className="visually-hidden">Record details</span></th></tr></thead>
      <tbody>{file.records.map((r) => <tr key={r.index}>
        <th scope="row"><span className="inv-primary">{String(kind === "service" ? r.service ?? "—" : r.interface ?? "—")}</span>
          {kind === "service" && <span className="inv-subline">{r.protocol ?? "—"}{r.port != null ? `/${r.port}` : ""}</span>}</th>
        <td className="inv-device-name">{String(r.asset_id ?? "—")}</td>
        <td>{observed(r)}</td>
        <td className="inv-observed">{r.observed_at ? formatTime(String(r.observed_at)) : "Unknown time"}</td>
        <td><Checks index={r.index} kind={kind} res={res} /></td>
        <td><details className="inv-record-details"><summary>Details</summary>
          <RecordedAt r={r} /><p className="muted small">File: {file.file}</p>
          {res.kind === "ready" && matchUnknown(res.data) && <p className="muted small">This run predates evidence linking. Run analysis again on Home to link these records.</p>}
        </details></td>
      </tr>)}</tbody></table></div>;
  };
  return <section className="panel inv-evidence-sections inv-evidence-combined" aria-label="Recorded evidence">
    <section aria-label="Services"><div className="inv-section-head"><h2>Services</h2><span className="chip">Recorded observations</span></div>{table("service")}</section>
    <section aria-label="Interfaces"><div className="inv-section-head"><h2>Interfaces</h2><span className="chip">Recorded observations</span></div>{table("interface")}</section>
    {reqs !== null && unmatched.length > 0 && <section className="panel"><h2 className="panel-title">Requirements without a record</h2>
      <ul className="req-list">{unmatched.map((q) => <li key={q.code}><span className="chip">{q.code}</span><span>{q.description}</span>
        <StatusMark status={q.status} /><span className="muted small">No matching observation</span></li>)}</ul></section>}
  </section>;
}

function ConnectionsTab({ topology }: { topology: Topology }) {
  const name = (id: string) => topology.devices.find((d) => d.id === id)?.name ?? id;
  const cabled = new Set(topology.links.flatMap(({ a, b }) => [`${a.device}|${a.interface}`, `${b.device}|${b.interface}`]));
  const loose = topology.devices.flatMap((d) => d.interfaces.filter((i) => !cabled.has(`${d.id}|${i}`)).map((i) => ({ d, i })));
  return (
    <section className="panel" aria-label="Connections">
      <h2 className="panel-title">Cables ({topology.links.length})</h2>
      {topology.links.length === 0 ? <p className="muted">The package has no cabling file entries.</p> : (
        <div className="table-wrap"><table className="data-table">
          <thead><tr><th scope="col">Device</th><th scope="col">Interface</th><th scope="col"><span className="visually-hidden">to</span></th>
            <th scope="col">Device</th><th scope="col">Interface</th></tr></thead>
          <tbody>{topology.links.map(({ a, b }, i) => (
            <tr key={i}><td>{name(a.device)}</td><td><code className="inv-primary">{a.interface}</code></td><td aria-hidden="true">↔</td>
              <td>{name(b.device)}</td><td><code className="inv-primary">{b.interface}</code></td></tr>))}</tbody>
        </table></div>)}
      <h3 className="inv-section-title">Interfaces with no cable in the package ({loose.length})</h3>
      <p className="muted small">The package simply does not describe a cable for these. That does not mean they are disconnected.</p>
      {loose.length > 0 && <ul className="req-list">{loose.map(({ d, i }) => <li key={`${d.id}|${i}`}>{d.name} <code>{i}</code></li>)}</ul>}
    </section>
  );
}

/* ------------------------------------------------------------------ page */
function Inventory({ snapshotId, runId, versionId }: { snapshotId: number; runId: number | null; versionId: number | null }) {
  const memKey = `inventory:${snapshotId}:${runId ?? "none"}`;
  const [tab, setTab] = useRemembered<Tab>(`${memKey}:tab`, "devices");
  const topology = useLoad<Topology>(`/snapshots/${snapshotId}/topology`);
  const evidence = useLoad<SnapshotEvidence>(`/snapshots/${snapshotId}/evidence`);
  const reqs = useLoad<RequirementResult[]>(runId ? `/runs/${runId}/requirements` : null);
  const findings = useLoad<Finding[]>(runId ? `/runs/${runId}/findings` : null);
  // Compliance follows the ACTIVE twin version, not the results run: the path carries the version id, so an in-place
  // version change (Apply, rollback, the overview poll) reloads it even when no analysis run exists for either version.
  const compliance = useLoad<ComplianceView>(versionId !== null ? `/versions/${versionId}/compliance` : `/snapshots/${snapshotId}/compliance`);
  const ready = <T,>(l: Load<T>) => (l.state.status === "ready" ? l.state.data : null);
  const res = <T,>(l: Load<T>, enabled = true): Res<T> => !enabled ? { kind: "none" }
    : l.state.status === "ready" ? { kind: "ready", data: l.state.data }
    : l.state.status === "error" ? { kind: "error", message: l.state.message, retry: l.reload } : { kind: "loading" };
  const evRes = res(evidence);
  const reqRes = res(reqs, !!runId);
  const findRes = res(findings, !!runId);
  const compRes = res(compliance);
  const loads: [string, Load<unknown>][] = [["the devices", topology], ["the recorded evidence", evidence],
    ...(runId ? [["the requirement results", reqs], ["the findings", findings]] as [string, Load<unknown>][] : [])];
  const topo = ready(topology);
  const ev = ready(evidence);
  const counts = useMemo(() => ({
    devices: topo?.devices.length, links: topo?.links.length,
    records: ev ? (ev.services?.records.length ?? 0) + (ev.interfaces?.records.length ?? 0) : undefined }), [topo, ev]);
  return (
    <>
      {loads.map(([what, l]) => l.state.status === "error" && <LoadError key={what} what={what} message={l.state.message} onRetry={l.reload} />)}
      <div className="tabs" role="tablist" aria-label="Inventory">
        <button role="tab" aria-selected={tab === "devices"} onClick={() => setTab("devices")}>Devices{counts.devices !== undefined ? ` (${counts.devices})` : ""}</button>
        <button role="tab" aria-selected={tab === "evidence"} onClick={() => setTab("evidence")}>Recorded evidence{counts.records !== undefined ? ` (${counts.records})` : ""}</button>
        <button role="tab" aria-selected={tab === "connections"} onClick={() => setTab("connections")}>Connections{counts.links !== undefined ? ` (${counts.links})` : ""}</button>
      </div>
      {tab !== "evidence" && topology.state.status === "loading" && <p className="muted" role="status">Loading the devices…</p>}
      {tab === "devices" && topo && <DevicesTab topology={topo} evidence={evRes} reqs={reqRes} findings={findRes} compliance={compRes} memKey={memKey} />}
      {tab === "evidence" && evidence.state.status === "loading" && <p className="muted" role="status">Loading the recorded evidence…</p>}
      {tab === "evidence" && ev && <EvidenceTab evidence={ev} res={reqRes} />}
      {tab === "connections" && topo && <ConnectionsTab topology={topo} />}
    </>
  );
}

export function InventoryPage() {
  const { list, snapshots, selectedId, overview, reloadOverview } = useSnapshots();
  const data = overview.status === "ready" ? overview.data : null;
  const results = data?.results_run ?? null;
  const latest = data?.latest_run ?? null;
  return (
    <div className="page inventory-page">
      <div className="page-head inv-page-head"><h1>Inventory</h1>{results && <span className="chip" title={`Results finished ${formatTime(results.finished_at)}`}>Run #{results.id}</span>}</div>
      {list.status === "ready" && snapshots.length === 0 && <p className="panel muted">No snapshot uploaded yet. Upload one on <Link to="/">the Home page</Link>.</p>}
      {selectedId !== null && overview.status === "loading" && <p className="muted" role="status">Loading this snapshot…</p>}
      {overview.status === "error" && <LoadError what="this snapshot" message={overview.message} onRetry={reloadOverview} />}
      {data && (
        <>
          {results && latest && latest.id !== results.id && (
            <p className="notice notice-info" role="note">These results are from an <strong>older run (#{results.id})</strong>. The latest run (#{latest.id}) is {RUN_STATUS_TEXT[latest.status]}.</p>)}
          <Inventory key={`${selectedId}-${results?.id ?? "none"}`} snapshotId={selectedId!} runId={results?.id ?? null}
            versionId={data.active_version?.id ?? null} />
        </>
      )}
    </div>
  );
}
