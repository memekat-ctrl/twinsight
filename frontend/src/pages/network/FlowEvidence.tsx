import { Link } from "react-router-dom";
import { StatusMark } from "../alerts/parts";
import { outcomeWord, plainText } from "../../plain";
import type { PathResult } from "../../api/types";
import { formatTime } from "../home/format";

type Related = NonNullable<PathResult["related_findings"]>[number];
const NON_POLICY_FIRST = ["missing_route", "port_shutdown", "missing_vlan", "policy_order_blocks_access", "policy_deny", "no_policy_permits", "excess_access"];

/** The findings diagnosed for THIS EXACT flow (backend relation "same flow"), the most specific cause first. */
export function causesOf(result: PathResult): Related[] {
  return (result.related_findings ?? []).filter((f) => f.relation === "same flow")
    .sort((a, b) => (NON_POLICY_FIRST.indexOf(a.type) + 99) % 99 - (NON_POLICY_FIRST.indexOf(b.type) + 99) % 99);
}

/** The device the run's evidence says is at fault for THIS flow: the diagnosed device of the most specific exact-flow
 * finding, else the device where a policy decided the outcome. Null when the evidence names neither, so nothing is
 * blamed by default (the last reported hop is not, by itself, the cause). Returns a topology device id. */
export function faultDeviceId(result: PathResult, topology: { devices: { id: string; name: string; batfish_name: string }[] }): string | null {
  const cause = causesOf(result)[0];
  if (cause?.device) {
    const byName = topology.devices.find((d) => d.name === cause.device);
    if (byName) return byName.id;
  }
  const d = result.decision;
  if (result.outcome === "failed" && d?.device) {
    return topology.devices.find((x) => x.batfish_name.toLowerCase() === d.device.toLowerCase())?.id ?? null;
  }
  return null;
}

/** One short summary of the cause, shared by the Overall cause drawer and the full analysis. */
export function causeSummary(result: PathResult, fallback: string): { heading: string; text: string } {
  const f = causesOf(result)[0];
  return { heading: rootCauseHeading(result), text: f ? plainText(f.summary) : fallback };
}

/** A root-cause heading built only from the run's evidence: the finding's type and its device's name. */
export function rootCauseHeading(result: PathResult): string {
  const f = causesOf(result)[0];
  if (!f) return outcomeWord(result.outcome, result.dispositions);
  const on = f.device ? ` on ${f.device}` : "";
  return ({ missing_route: `Missing route${on}`, port_shutdown: `Interface shut down${on}`, missing_vlan: `VLAN missing${on}`,
            policy_deny: `Denied by a firewall policy${on}`, policy_order_blocks_access: `Denied by policy order${on}`, no_policy_permits: `No policy permits this flow${on}`,
            excess_access: `Permitted by a firewall policy${on}` } as Record<string, string>)[f.type] ?? plainText(f.title);
}

/** The requirement verdict for this flow, shared by the full analysis and the Overall cause drawer. */
export function VerdictList({ result }: { result: PathResult }) {
  const reqs = result.requirements ?? [];
  if (reqs.length === 0) return <p className="muted small">No requirement in this run tests exactly this flow.</p>;
  return (
    <ul className="req-list">{reqs.map((r) => (
      <li key={r.code}><span className="chip">{r.code}</span>
        <span>expects <strong>{r.expected}</strong></span>
        {r.met === true ? <StatusMark status="pass" /> : r.met === false ? <StatusMark status="fail" /> : <StatusMark status="unknown" />}
      </li>))}</ul>);
}

type Rec = NonNullable<PathResult["records"]>[number];
/** Service observations at this flow's endpoints that are NOT "running" (from the run's recorded evidence). */
export function stoppedServices(result: PathResult): Rec[] {
  return (result.records ?? []).filter((r) => r.kind === "service" && typeof r.state === "string" && r.state !== "running");
}

/** A dated service observation shown beside the traffic outcome, with a direct recommendation. Recorded evidence
 * only: never presented as live status. */
export function ServiceObservations({ result, deviceName = (id) => id }: { result: PathResult; deviceName?: (id: string) => string }) {
  const stopped = stoppedServices(result);
  if (stopped.length === 0) return null;
  return (
    <section className="service-observation" aria-label="Service observation">
      {stopped.map((r, i) => (
        <p key={i}><strong>Service recorded as {String(r.state)}</strong>{" · "}
          <strong>{deviceName(String(r.asset_id ?? ""))}</strong> {String(r.service ?? "")}
          {r.listening === false ? " (not listening)" : ""}
          <span className="muted small"> · recorded {r.observed_at ? formatTime(String(r.observed_at)) : "at an unknown time"} (not a live status)</span></p>))}
      <p className="small">{result.outcome === "accepted" ? "The network allows this traffic, but the service may not answer. " : ""}
        Check the current state of the service, investigate and restore it if needed, and collect fresh evidence.</p>
    </section>
  );
}

function RecordLine({ r }: { r: Rec }) {
  const what = String(r.service ?? r.interface ?? "");
  const state = ["state", "admin_state", "oper_state"].filter((k) => r[k] !== undefined).map((k) => `${k.replace("_state", "")} ${String(r[k])}`).join(", ");
  return <>{String(r.asset_id ?? "")} {what}: {state || "recorded"}
    <span className="muted small"> · recorded {r.observed_at ? formatTime(String(r.observed_at)) : "at an unknown time"}</span></>;
}

/** The right-hand side of path analysis: the cause, the requirement verdict ONCE, then context and records.
 *
 * `layout="full"` (the Path analysis modal) folds the related findings and the recorded observations into labelled
 * expandable sections, each kept apart from the established cause; the drawer keeps its compact form. Both read the
 * SAME result for the SAME run: nothing here looks at any other run. */
export function FlowEvidence({ result, deviceName, layout = "drawer" }: { result: PathResult; deviceName?: (id: string) => string; layout?: "drawer" | "full" }) {
  const causes = causesOf(result);
  const context = (result.related_findings ?? []).filter((f) => f.relation !== "same flow");
  const stopped = stoppedServices(result);
  const records = (result.records ?? []).filter((r) => !stopped.includes(r));   // stopped services are shown above
  const full = layout === "full";
  return (
    <div className="flow-evidence">
      <ServiceObservations result={result} deviceName={deviceName} />
      {causes.length > 0 && (
        <section className="fe-section" aria-label="Diagnosed cause">
          {causes.map((f, i) => (
            <div key={f.id}>
              {i > 0 && <h3 className="eyebrow">Also diagnosed for this flow</h3>}
              <p>{plainText(f.summary)} <Link to={`/alerts/${f.id}`}>Open finding</Link></p>
              {f.details.length > 0 && <ul className="small fe-details">{f.details.map((d, k) => <li key={k}>{plainText(d)}</li>)}</ul>}
            </div>))}
        </section>)}
      <section className="fe-section" aria-label="Requirement verdict">
        <h3 className="eyebrow">Requirement verdict</h3>
        <VerdictList result={result} />
        {causes.length === 0 && <p className="muted small">No finding in this run diagnoses this exact flow.</p>}
      </section>
      {context.length > 0 && (full ? (
        <details className="fe-fold" aria-label="Related findings">
          <summary><h3 className="eyebrow">Related findings ({context.length})</h3><span className="muted small">not this flow's established cause</span></summary>
          <ul className="related-list">{context.map((f) => (
            <li key={f.id}><Link to={`/alerts/${f.id}`}>{plainText(f.title)}</Link><span className="muted small">{f.relation}</span></li>))}</ul>
        </details>
      ) : (
        <section className="fe-section" aria-label="Related context">
          <h3 className="eyebrow">Related context (not this flow's established cause)</h3>
          <ul className="related-list">{context.map((f) => (
            <li key={f.id}><Link to={`/alerts/${f.id}`}>{plainText(f.title)}</Link><span className="muted small">{f.relation}</span></li>))}</ul>
        </section>))}
      {records.length > 0 && (full ? (
        <details className="fe-fold" aria-label="Recorded observations">
          <summary><h3 className="eyebrow">Recorded observations ({records.length})</h3><span className="muted small">dated records, not live status</span></summary>
          <ul className="related-list">{records.map((r, i) => <li key={i}><span><RecordLine r={r} /></span></li>)}</ul>
        </details>
      ) : (
        <section className="fe-section" aria-label="Recorded evidence">
          <h3 className="eyebrow">Recorded evidence (not live status)</h3>
          <ul className="req-list">{records.map((r, i) => <li key={i}><RecordLine r={r} /></li>)}</ul>
        </section>))}
    </div>
  );
}
