import { useEffect, useId, useRef } from "react";
import { Link } from "react-router-dom";
import type { ComplianceAssessment, ComplianceProfile, ComplianceVersionRef } from "../../api/types";
import { formatTime } from "../home/format";
import { criteriaSentences, type Row } from "./logic";
import { VerdictMark } from "./parts";

/** A result's details, most important first: the verdict and device, the FULL reason (never hover-only), the
 * configuration evidence with line numbers, the suggested correction, the benchmark reference from the profile AS
 * APPLIED, and (folded) the criteria the check used, in words with the raw values one more fold down. A native modal
 * dialog (focus trap and Escape come with it), like the Inventory device drawer. */
export function ComplianceDrawer({ row, profile, assessment, version, onClose }: {
  row: Row; profile: ComplianceProfile | null; assessment: ComplianceAssessment; version: ComplianceVersionRef; onClose: () => void;
}) {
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
  const { device, result } = row;
  const rec = result.recommendation;
  const ref_ = profile?.reference;
  const criteria = result.criteria ?? profile?.criteria?.[rec.id] ?? null;
  const fwCheck = profile?.firmware_verification?.controls?.[rec.id] ?? null;
  const criteriaRows = criteria ? Object.entries(criteria).filter(([k]) => k !== "basis") : [];
  const basis = criteria && typeof criteria.basis === "string" ? criteria.basis : null;
  const sentences = criteriaSentences(criteria);
  const title = `${rec.id}${rec.title ? ` — ${rec.title}` : ""}`;
  const name = device.name ?? device.asset_id;
  const scope = result.scope ? (result.scope === "global" ? "global settings" : result.scope === "device" ? "device settings" : `VDOM ${result.scope}`) : null;
  const id = useId();
  const h = (part: string) => `${id}-${part}`;
  return (
    <dialog ref={ref} className="inv-drawer compliance-drawer" aria-label={`${name} · ${title}`} onCancel={onClose}
      onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="inv-drawer-head"><span>Compliance result</span>
        <button className="btn btn-small" onClick={onClose} aria-label="Close compliance result">Close ×</button></div>
      <div className="compliance-drawer-body">
        {/* what matters first: the verdict and the device, then which recommendation, its level and scope */}
        <header className="cd-head">
          <p className="cd-verdict-line"><VerdictMark verdict={result.verdict} /><strong className="cd-device">{name}</strong></p>
          <p className="cd-rec"><span className="cd-rec-id">{rec.id}</span>{rec.title ? ` ${rec.title}` : ""}</p>
          {(rec.level != null || scope) && <p className="cd-chips">
            {rec.level != null && <span className="chip cd-chip">Level {rec.level}</span>}
            {scope && <span className="chip cd-chip cd-chip-muted">Scope: {scope}</span>}</p>}
        </header>

        <section className="cd-section" aria-labelledby={h("why")}><h3 id={h("why")}>{WHY[result.verdict]}</h3>
          <p>{result.reason}</p>
        </section>

        <section className="cd-section" aria-labelledby={h("evidence")}><h3 id={h("evidence")}>Evidence</h3>
          {device.config_file && <p className="cd-file"><code>{device.config_file}</code></p>}
          {result.evidence.length === 0 ? <p className="muted">No matching configuration line found</p> : (
            <table className="data-table evidence-lines"><thead><tr><th scope="col">Line</th><th scope="col">Configuration text</th></tr></thead>
              <tbody>{result.evidence.map((e, i) => (
                <tr key={`${e.line}-${i}`}><td className="line-no">{e.line}</td>
                  <td>{e.text !== null && e.text !== undefined ? <code>{e.text}</code> : <span className="muted">text withheld</span>}</td></tr>))}</tbody>
            </table>)}
          {result.evidence_note && <p className="small notice notice-warn">{result.evidence_note}</p>}
        </section>

        <section className="cd-section" aria-labelledby={h("fix")}><h3 id={h("fix")}>Suggested correction</h3>
          {result.correction ? <p>{result.correction}</p> : <p className="muted">No correction recorded for this check</p>}
        </section>

        <section className="cd-section" aria-labelledby={h("ref")}><h3 id={h("ref")}>Reference</h3>
          {profile ? (
            <dl className="facts-dl cd-ref">
              <dt>Benchmark</dt><dd>{ref_?.title ?? ref_?.id ?? "—"}{ref_?.version ? ` ${ref_.version}` : ""}{ref_?.publisher ? ` (${ref_.publisher})` : ""}</dd>
              <dt>Recommendation</dt><dd>{title}</dd>
              <dt>Level</dt><dd>{rec.level ?? "—"}</dd>
              <dt>Assessment type</dt><dd>{rec.assessment ?? "—"}</dd>
              <dt>Source</dt><dd>{ref_?.source ? <a href={ref_.source} target="_blank" rel="noreferrer">{ref_.source}</a> : "—"}</dd>
              {fwCheck && <><dt>Firmware compatibility</dt><dd>
                {fwCheck.status === "verified" ? `Verified for ${profile.firmware_verification!.firmware}` : fwCheck.status}: {fwCheck.finding}
                {fwCheck.documents.map((url) => <span key={url}> <a href={url} target="_blank" rel="noreferrer">vendor documentation</a></span>)}</dd></>}
            </dl>)
            : <p className="muted small">The profile applied to this assessment was not recorded, so the reference cannot be shown.</p>}
        </section>

        <details className="cd-criteria"><summary>Criteria applied</summary>
          {sentences.length > 0 ? sentences.map((line) => <p key={line} className="cd-criteria-text"><Ticked text={line} /></p>)
            : <p className="muted small">No criteria recorded for this recommendation.</p>}
          {basis && <p className="muted small">{basis}</p>}
          <p className="muted small">Criteria recorded with this assessment: the benchmark's published criteria, no organisational tailoring.</p>
          {criteriaRows.length > 0 && (
            <details className="cd-raw"><summary>Show raw criteria</summary>
              <dl className="facts-dl">{criteriaRows.map(([k, v]) => <Pair key={k} k={k} v={v} />)}</dl>
            </details>)}
        </details>

        <footer className="cd-footer">
          <p className="muted small provenance">Twin v{version.number} · profile {assessment.profile_id} v{assessment.profile_version} · assessed {formatTime(assessment.created_at)} · assessment #{assessment.id}</p>
          <div className="drawer-actions">
            {device.asset_id && <Link className="btn btn-small" to="/inventory">View device in Inventory</Link>}
            <button className="btn btn-small btn-outline" onClick={onClose}>Close</button>
          </div>
          {ref_?.note && <p className="muted small cd-disclaimer">{ref_.note}</p>}
        </footer>
      </div>
    </dialog>
  );
}

/** The heading over the reason, by verdict. */
const WHY: Record<Row["result"]["verdict"], string> = {
  fail: "Why it failed", unknown: "Why it couldn't be decided", pass: "Why it passed", not_applicable: "Why it doesn't apply",
};

/** Text with `backticked` parts shown as code. */
function Ticked({ text }: { text: string }) {
  return <>{text.split("`").map((part, i) => i % 2 === 1 ? <code key={i}>{part}</code> : part)}</>;
}

const COMPARISON: Record<string, string> = { exact: "exactly", at_least: "at least", includes_all: "includes", at_most_exact: "exactly (longer is weaker)" };

/** One criterion. Per-setting rules (an object of {value, comparison}) are listed one per line in plain words. */
function Pair({ k, v }: { k: string; v: unknown }) {
  const isRule = (x: unknown): x is { value: unknown; comparison: string } => typeof x === "object" && x !== null && "comparison" in x && "value" in x;
  const show = (x: unknown) => Array.isArray(x) ? x.join(" ") : String(x);
  if (typeof v === "object" && v !== null && !Array.isArray(v) && Object.values(v).length > 0 && Object.values(v).every(isRule)) {
    return <><dt>{k.replace(/_/g, " ")}</dt><dd><ul className="criteria-rules">{Object.entries(v as Record<string, { value: unknown; comparison: string }>).map(([name, rule]) => (
      <li key={name}><code>{name}</code> {COMPARISON[rule.comparison] ?? rule.comparison} {show(rule.value)}</li>))}</ul></dd></>;
  }
  const text = Array.isArray(v) ? v.join(", ") : typeof v === "object" && v !== null ? JSON.stringify(v) : String(v);
  return <><dt>{k.replace(/_/g, " ")}</dt><dd>{text}</dd></>;
}
