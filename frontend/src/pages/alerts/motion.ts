import { useEffect, useState } from "react";

/** True when the user asked for less motion, or when the browser cannot tell (then: no animation). */
export function prefersReducedMotion(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return true;
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

/** Counts from 0 to target with an ease-out curve (fast start, settles exactly on the target).
 * With reduced motion it shows the target immediately. Only for DISPLAY: the real value is always
 * available to screen readers separately. */
export function useCountUp(target: number, durationMs = 400): number {
  const [value, setValue] = useState(() => (prefersReducedMotion() ? target : 0));
  useEffect(() => {
    if (prefersReducedMotion() || target === 0) { setValue(target); return; }
    let frame = 0;
    const start = performance.now();
    const tick = (now: number) => {
      const t = Math.min(1, (now - start) / durationMs);
      const eased = 1 - Math.pow(1 - t, 3); // ease-out cubic
      setValue(Math.round(target * eased));
      if (t < 1) frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [target, durationMs]);
  return value;
}

export type ResultStatus = "pass" | "fail" | "unknown";

/** The arc's ticks: one per requirement while there are at most `max`; beyond that, proportional,
 * with every non-zero status keeping at least one tick. Order: pass, fail, unknown. */
export function arcTicks(totals: Record<ResultStatus, number>, max = 40): ResultStatus[] {
  const order: ResultStatus[] = ["pass", "fail", "unknown"];
  const all = totals.pass + totals.fail + totals.unknown;
  if (all === 0) return [];
  if (all <= max) return order.flatMap((s) => Array<ResultStatus>(totals[s]).fill(s));
  const nonZero = order.filter((s) => totals[s] > 0);
  const counts = Object.fromEntries(order.map((s) => [s, totals[s] > 0 ? 1 : 0])) as Record<ResultStatus, number>;
  let left = max - nonZero.length;
  const exact = nonZero.map((s) => ({ s, share: (totals[s] / all) * left }));
  for (const e of exact) { const whole = Math.floor(e.share); counts[e.s] += whole; }
  left = max - order.reduce((n, s) => n + counts[s], 0);
  exact.sort((a, b) => (b.share % 1) - (a.share % 1));
  for (let i = 0; i < left; i++) counts[exact[i % exact.length].s] += 1;
  return order.flatMap((s) => Array<ResultStatus>(counts[s]).fill(s));
}
