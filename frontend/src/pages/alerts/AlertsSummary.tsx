import { useState } from "react";
import type { Issue, RequirementResult } from "../../api/types";
import { CATEGORY, CATEGORY_ORDER, categoryOf, type Category } from "./evidence";
import { useCountUp } from "./motion";
import { StatusMark } from "./parts";
import { InfoButton } from "../../components/InfoButton";

/* ------------------------------------------------------------------ the original half-pie chart (restored) */
type ArcStatus = "pass" | "projected" | "fail" | "unknown";
const ARC = { cx: 110, cy: 104, outer: 96, inner: 70 };
function polar(r: number, angle: number) {
  return [ARC.cx + r * Math.cos(angle), ARC.cy - r * Math.sin(angle)];
}
/** One tick of the semi-circle, as a thin wedge between the inner and outer radius. */
function tickPath(i: number, n: number) {
  const step = Math.PI / n;
  const gap = Math.min(step * 0.28, 0.035);
  const a1 = Math.PI - i * step - gap / 2;
  const a2 = Math.PI - (i + 1) * step + gap / 2;
  const [x1, y1] = polar(ARC.outer, a1), [x2, y2] = polar(ARC.outer, a2);
  const [x3, y3] = polar(ARC.inner, a2), [x4, y4] = polar(ARC.inner, a1);
  return `M${x1} ${y1} A${ARC.outer} ${ARC.outer} 0 0 1 ${x2} ${y2} L${x3} ${y3} A${ARC.inner} ${ARC.inner} 0 0 0 ${x4} ${y4}Z`;
}
/** One tick per requirement (sampled above `max`), in the order pass · projected pass · fail · unknown. */
export function arcTicks(totals: Record<ArcStatus, number>, max = 40): ArcStatus[] {
  const order: ArcStatus[] = ["pass", "projected", "fail", "unknown"];
  const all = order.reduce((n, s) => n + totals[s], 0);
  if (all === 0) return [];
  if (all <= max) return order.flatMap((s) => Array<ArcStatus>(totals[s]).fill(s));
  const nonZero = order.filter((s) => totals[s] > 0);
  const counts = Object.fromEntries(order.map((s) => [s, totals[s] > 0 ? 1 : 0])) as Record<ArcStatus, number>;
  let left = max - nonZero.length;
  const exact = nonZero.map((s) => ({ s, share: (totals[s] / all) * left }));
  exact.forEach(({ s, share }) => { counts[s] += Math.floor(share); left -= Math.floor(share); });
  exact.sort((a, b) => (b.share % 1) - (a.share % 1)).slice(0, left).forEach(({ s }) => { counts[s] += 1; });
  return order.flatMap((s) => Array<ArcStatus>(counts[s]).fill(s));
}
function CountText({ value }: { value: number }) {
  return <>{useCountUp(value)}</>;
}

/** Requirement results of the active version's run; a pass that only assumes a service restart is PROJECTED, apart
 * from confirmed passes. */
export function RequirementsArc({ requirements }: { requirements: RequirementResult[] | null }) {
  const [hover, setHover] = useState<ArcStatus | null>(null);
  const totals: Record<ArcStatus, number> = { pass: 0, projected: 0, fail: 0, unknown: 0 };
  requirements?.forEach((r) => { totals[r.status === "pass" && r.coverage === "projected" ? "projected" : r.status] += 1; });
  const all = totals.pass + totals.projected + totals.fail + totals.unknown;
  const ticks = arcTicks(totals);
  const byKind = new Map<string, number>();
  requirements?.forEach((r) => byKind.set(r.kind, (byKind.get(r.kind) ?? 0) + 1));
  const label = (s: ArcStatus) => (s === "projected" ? "projected pass" : s);
  return (
    <section className="panel requirements-summary" aria-label="Requirement results">
      <h2 className="panel-title">Requirements <span className="muted small">this run</span></h2>
      {requirements === null ? <p className="muted">Results unavailable while loading or retrying.</p> : (
        <div className={`requirements-arc${hover ? " is-hovering" : ""}`}>
          <svg viewBox="0 0 220 112" className="arc" role="img"
            aria-label={`${totals.pass} pass, ${totals.projected} projected pass, ${totals.fail} fail, ${totals.unknown} unknown`}>
            {ticks.length === 0 && <path d={tickPath(0, 1)} className="tick tick-empty" />}
            {ticks.map((status, i) => (
              <path key={i} d={tickPath(i, ticks.length)} className={`tick tick-${status}${hover === status ? " is-lit" : ""}`}
                style={{ animationDelay: `${i * 12}ms` }}
                onMouseEnter={() => setHover(status)} onMouseLeave={() => setHover(null)} />
            ))}
            <text x={ARC.cx} y={ARC.cy - 14} className="arc-total" textAnchor="middle" aria-hidden="true"><CountText value={all} /></text>
            <text x={ARC.cx} y={ARC.cy + 2} className="arc-label" textAnchor="middle" aria-hidden="true">requirements</text>
          </svg>
          <div className="arc-legend">
            <div className="arc-legend-items">
              {(["pass", "projected", "fail", "unknown"] as const).map((status) => (
                <span key={status} className={`arc-legend-item${hover === status ? " is-lit" : ""}`} aria-label={`${totals[status]} ${label(status)}`}
                  onMouseEnter={() => setHover(status)} onMouseLeave={() => setHover(null)}>
                  <StatusMark status={status === "projected" ? "pass" : status} projected={status === "projected"} /><strong className="num">{totals[status]}</strong>
                  {status === "projected" && (
                    <InfoButton label="What a projected pass means" title="Projected pass">
                      <p>Passes under an assumption, such as a service restart. Pending fresh evidence.</p>
                    </InfoButton>)}
                </span>
              ))}
            </div>
            <p className="muted small">{[...byKind].map(([k, n]) => `${n} ${k}`).join(" · ")}</p>
          </div>
        </div>
      )}
    </section>
  );
}

/* ------------------------------------------------------------------ the original four cards (restored), on tracked alerts */
function Count({ value }: { value: number }) {
  const shown = useCountUp(value);
  return <><span aria-hidden="true">{shown}</span><span className="visually-hidden">{value}</span></>;
}
/** What is behind a category: "REQ-05 · at I-FW", or "None open". */
export function cardDetail(items: { requirement_codes: string[]; device: string | null }[]): string {
  if (items.length === 0) return "None open";
  const codes = [...new Set(items.flatMap((f) => f.requirement_codes))];
  const devices = [...new Set(items.map((f) => f.device).filter((d): d is string => !!d))];
  const more = (list: string[], keep: number) => list.slice(0, keep).join(", ") + (list.length > keep ? ` +${list.length - keep} more` : "");
  return [codes.length ? more(codes, 3) : null, devices.length ? `at ${more(devices, 2)}` : null].filter(Boolean).join(" · ");
}
export const isOpen = (i: Issue) => i.status === "open" || i.status === "reopened";

/** Open tracked alerts (incl. Reopened) by category — ALL statuses considered, independent of the table's filter; Closed
 * alerts are never counted as current problems. */
export function CategoryCards({ issues }: { issues: Issue[] | null }) {
  const open = (issues ?? []).filter(isOpen);
  const of = (c: Category) => open.filter((i) => categoryOf(i.type) === c);
  return (
    <div className="alert-counters" role="group" aria-label="Open tracked alerts by category">
      {CATEGORY_ORDER.map((c) => (
        <div key={c} className={`panel counter${of(c).length === 0 ? " is-zero" : ""}`}>
          <span className="stat-num num"><Count value={of(c).length} /></span>
          <strong>{CATEGORY[c].label}</strong>
          <span className="card-detail">{issues === null ? "Loading…" : cardDetail(of(c))}</span>
        </div>
      ))}
      <span className="cards-info">
        <InfoButton label="About these counts" title="About these counts">
          <p>Open tracked alerts (including Reopened) of the active twin version, by category. Closed, Not confirmed and
            Projected alerts are not counted. These counts do not change with the table's status filter.</p>
        </InfoButton>
      </span>
    </div>
  );
}

export function AlertsSummary({ requirements, issues }: { requirements: RequirementResult[] | null; issues: Issue[] | null }) {
  return (
    <div className="alert-overview">
      <RequirementsArc requirements={requirements} />
      <CategoryCards issues={issues} />
    </div>
  );
}
