/** The Overview's results strip and Latest findings panel: pure selection and counting, kept apart for tests. */
import type { Finding, Overview } from "../../api/types";

export interface ResultsSummary {
  total: number; passed: number; projected: number; failed: number; unknown: number; open: number;
  /** "X%" of requirements with a CONFIRMED pass (projected passes are not counted); null when nothing was checked. */
  percent: string | null;
}

/** Counts of the shown run. The active version's counts keep confirmed and projected passes apart; without them the
 *  overview's requirement totals are used, with its projected passes taken out of "passed" (never merged). */
export function resultsSummary(overview: Overview): ResultsSummary | null {
  const req = overview.requirements;
  if (!req) return null;
  const counts = overview.active_version?.counts ?? null;
  const projected = counts ? counts.projected_passes : req.projected_pass ?? 0;
  const passed = counts ? counts.passed : req.total.pass - projected;
  const failed = counts ? counts.failed : req.total.fail;
  const unknown = counts ? counts.unknown : req.total.unknown;
  const total = passed + projected + failed + unknown;
  return { total, passed, projected, failed, unknown, open: overview.findings?.open ?? 0, percent: percentText(passed, total) };
}

/** Rounded DOWN, so a run with one failure never reads 100%; a few passes out of many read "<1%", not 0%. */
export function percentText(part: number, total: number): string | null {
  if (total <= 0) return null;
  const value = Math.floor((part * 100) / total);
  return value === 0 && part > 0 ? "<1%" : `${value}%`;
}

export const LATEST_LIMIT = 5;

/** The run's OPEN findings, newest first (a run's findings are numbered as they are stored), at most five. */
export function latestOpen(findings: Finding[], limit = LATEST_LIMIT): Finding[] {
  return findings.filter((f) => f.review_status === "open").sort((a, b) => b.id - a.id).slice(0, limit);
}

/** The tested flow's addresses, only when the finding's evidence recorded both; never inferred. */
export function flowAddresses(evidence: Record<string, unknown> | null | undefined): { src: string; dst: string } | null {
  const flow = evidence?.flow;
  if (!flow || typeof flow !== "object" || Array.isArray(flow)) return null;
  const { src, dst } = flow as Record<string, unknown>;
  return typeof src === "string" && src && typeof dst === "string" && dst ? { src, dst } : null;
}
