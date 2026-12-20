import type { Verdict } from "../../api/types";
import { VERDICT_LABEL } from "./logic";

const LOOK: Record<Verdict, string> = { pass: "✓", fail: "✕", unknown: "?", not_applicable: "–" };

/** A verdict is always a symbol AND a word; Not applicable has its own neutral look, Not assessed never uses this. */
export function VerdictMark({ verdict }: { verdict: Verdict }) {
  const cls = verdict === "not_applicable" ? "mark-na" : `mark-${verdict}`;
  return <span className={`mark ${cls}`}><span aria-hidden="true">{LOOK[verdict]}</span>{VERDICT_LABEL[verdict]}</span>;
}
