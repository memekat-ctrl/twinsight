/** Plain-language wording for normal screens. Exact codes stay in the stored evidence, the run history and the
 * configuration downloads; users see what happened in everyday words. Generic: no package, device or scenario names. */

/** What an analysis outcome code means, in plain words (a noun phrase that reads after "was" or in parentheses).
 * Unknown codes are NOT guessed: they get the neutral label below while the original value stays stored. */
export const DISPOSITION_TEXT: Record<string, string> = {
  ACCEPTED: "delivered",
  DELIVERED_TO_SUBNET: "delivered to the destination subnet",
  EXITS_NETWORK: "left the analysed network",
  DENIED_IN: "blocked by a firewall policy",
  DENIED_OUT: "blocked by a firewall policy",
  NO_ROUTE: "not delivered: no route to the destination",
  NULL_ROUTED: "dropped by a discard route",
  NEIGHBOR_UNREACHABLE: "not delivered: the next device could not be reached",
  INSUFFICIENT_INFO: "not decided: not enough information",
  LOOP: "caught in a routing loop",
  FORWARDED: "forwarded",
  ORIGINATED: "started here",
  TRANSMITTED: "transmitted",
  RECEIVED: "received",
  PERMITTED: "permitted",
  DENIED: "denied",
  DELIVERED: "delivered",
};
export const UNRECOGNISED_OUTCOME = "Outcome not recognised";

export function plainDisposition(code: string): string {
  return DISPOSITION_TEXT[code.toUpperCase()] ?? UNRECOGNISED_OUTCOME;
}

export function plainDispositions(codes: string[]): string {
  return [...new Set(codes.map(plainDisposition))].join("; ");
}

const CODE = new RegExp(`\\b(${Object.keys(DISPOSITION_TEXT).join("|")})\\b`, "g");
/** The analysis engine's name, which never appears on a user's screen; stored text that names it is reworded here. */
const ENGINE = /\bBatfish(?:'s)?\b/gi;

/** Rewords stored or generated text for a normal screen, at presentation time only (nothing stored is changed):
 * - the engine name becomes "the traffic analysis";
 * - the sentence templates the analysis writes are rebuilt as whole sentences ("fails with NEIGHBOR_UNREACHABLE at
 *   SW2." → "fails at SW2: the next device could not be reached.");
 * - a remaining known outcome code becomes its plain phrase, in parentheses or inline;
 * - anything else, including codes this map does not know, is left exactly as written. */
export function plainText(text: string): string {
  if (!text) return text;
  // "a BATFISH DISPOSITION of DENIED_OUT" / "the disposition DENIED_OUT" → "the outcome 'blocked by a firewall policy'"
  let out = text.replace(/\b(?:(?:an?|the)\s+)?(?:BATFISH\s+)?(?:disposition|outcome)s?\s+(?:of\s+|is\s+|was\s+|:\s*)?([A-Z][A-Z_]{3,})\b/gi,
    (m, code: string) => (DISPOSITION_TEXT[code] ? `the outcome '${DISPOSITION_TEXT[code]}'` : m));
  // "a DENIED_OUT disposition" → "the outcome 'blocked by a firewall policy'"
  out = out.replace(/\b(?:(?:an?|the)\s+)?([A-Z][A-Z_]{3,})\s+(?:disposition|outcome)s?\b/g,
    (m, code: string) => (DISPOSITION_TEXT[code] ? `the outcome '${DISPOSITION_TEXT[code]}'` : m));
  out = out.replace(/\bBatfish(?:Query)?Error\b/g, "Analysis engine problem");   // an older failed run's stored reason
  out = out.replace(ENGINE, (m) => (m.toLowerCase().endsWith("'s") ? "the traffic analysis'" : "the traffic analysis"));
  out = out.replace(/\bfails with ([A-Z][A-Z_]{3,}) at ([^.;:]+?)([.;]|$)/g, (m, code: string, where: string, end: string) =>
    DISPOSITION_TEXT[code] ? `fails at ${where.trim()}: ${DISPOSITION_TEXT[code].replace(/^not (delivered|decided): /, "")}${end}` : m);
  out = out.replace(/\(([A-Z][A-Z_]{3,}(?:,\s*[A-Z][A-Z_]{3,})*)\)/g, (m, codes: string) => {
    const parts = codes.split(/,\s*/);
    return parts.every((c) => DISPOSITION_TEXT[c]) ? `(${[...new Set(parts.map((c) => DISPOSITION_TEXT[c]))].join("; ")})` : m;
  });
  out = out.replace(CODE, (c) => DISPOSITION_TEXT[c] ?? c);
  return out.replace(/(^|[.!?]\s+)the traffic analysis/g, "$1The traffic analysis");   // sentence starts stay capitalised
}

/** The headline for a tested flow. "Blocked" only when a firewall policy actually denied it; other failures (no route,
 * unreachable neighbour, shutdown) are "not delivered", never presented as a firewall denial. */
export function outcomeWord(outcome: "accepted" | "failed" | "unknown", dispositions: string[] = []): string {
  if (outcome === "accepted") return "Traffic allowed";
  if (outcome === "unknown") return "Outcome unknown";
  return dispositions.some((d) => /^DENIED/i.test(d)) ? "Traffic blocked" : "Traffic not delivered";
}
