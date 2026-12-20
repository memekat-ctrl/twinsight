import type { ComplianceDevice, ComplianceProfile, ComplianceResult, Verdict } from "../../api/types";

export const VERDICTS: Verdict[] = ["pass", "fail", "unknown", "not_applicable"];
export const VERDICT_LABEL: Record<Verdict, string> = { pass: "Pass", fail: "Fail", unknown: "Unknown", not_applicable: "Not applicable" };
export const VERDICT_HELP: Record<Verdict, string> = {
  pass: "The uploaded text states the setting and it meets the recommendation.",
  fail: "The uploaded text states the setting and it does not meet the recommendation.",
  unknown: "The uploaded text does not state it, or states it in a way the check cannot judge.",
  not_applicable: "The recommendation's subject does not exist on this device.",
};

/** Short, plain reasons for a device that was not assessed, by the backend's reason code. Unknown codes are shown as words. */
const NOT_ASSESSED_SHORT: Record<string, string> = {
  endpoint_standin: "endpoint stand-in", no_vendor_information: "no software information", vendor_not_covered: "software not covered",
  vendor_conflict: "contradictory software information", version_conflict: "contradictory version information",
  version_unknown: "no version information", version_not_covered: "version not covered", version_unreadable: "version could not be read",
  product_not_covered: "product not covered", config_unreadable: "configuration file unreadable",
};
export function notAssessedShort(code: string | undefined): string {
  if (!code) return "reason not recorded";
  return NOT_ASSESSED_SHORT[code] ?? code.replace(/_/g, " ");
}

export interface Row { device: ComplianceDevice; result: ComplianceResult }

/** One row per assessed device and recommendation, in device order then recommendation id order (as the profile lists them). */
export function rows(devices: ComplianceDevice[]): Row[] {
  return devices.filter((d) => d.status === "assessed").flatMap((device) => device.results.map((result) => ({ device, result })));
}

/** Counts derived from the rows themselves, so the cards always reconcile with the table. */
export function countVerdicts(list: Row[]): Record<Verdict, number> {
  const counts: Record<Verdict, number> = { pass: 0, fail: 0, unknown: 0, not_applicable: 0 };
  for (const r of list) if (r.result.verdict in counts) counts[r.result.verdict] += 1;
  return counts;
}

/** Not-assessed devices grouped by reason, largest group first; the groups add up to the total by construction. */
export function notAssessedGroups(devices: ComplianceDevice[]): { total: number; groups: { code: string; label: string; count: number }[] } {
  const skipped = devices.filter((d) => d.status !== "assessed");
  const by = new Map<string, number>();
  for (const d of skipped) by.set(d.reason_code ?? "", (by.get(d.reason_code ?? "") ?? 0) + 1);
  const groups = [...by.entries()].map(([code, count]) => ({ code, label: notAssessedShort(code || undefined), count }))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
  return { total: skipped.length, groups };
}

/** "Level 1: 4 · Level 2: 2" from the recommendations of the profile AS APPLIED (never a fixed number). */
export function levelCounts(profile: ComplianceProfile | null | undefined): { level: string; count: number }[] {
  const by = new Map<string, number>();
  for (const r of profile?.recommendations ?? []) {
    const key = r.level === undefined || r.level === null ? "Level not stated" : `Level ${r.level}`;
    by.set(key, (by.get(key) ?? 0) + 1);
  }
  return [...by.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([level, count]) => ({ level, count }));
}

export function appliesText(profile: ComplianceProfile | null | undefined): string | null {
  const a = profile?.applies_to;
  if (!a) return null;
  const vendor = a.vendor?.toLowerCase() === "fortios" ? "FortiOS" : a.vendor?.toLowerCase() === "asa" ? "Cisco ASA" : a.vendor;
  return `${vendor} ${a.min_version} up to, but not including, ${a.max_version_exclusive}`;
}

export type ResultFilter = "all" | Verdict;
export function filterRows(list: Row[], filter: ResultFilter, device: string, level: string): Row[] {
  return list.filter((r) => (filter === "all" || r.result.verdict === filter)
    && (!device || r.device.asset_id === device)
    && (!level || String(r.result.recommendation.level ?? "") === level));
}

/** The short summary Inventory shows for one device. */
export function deviceSummary(device: ComplianceDevice | undefined): string {
  if (!device) return "Not in this assessment";
  if (device.status !== "assessed") return `Not assessed — ${notAssessedShort(device.reason_code)}`;
  const c = countVerdicts(device.results.map((result) => ({ device, result })));
  return VERDICTS.filter((v) => c[v] > 0).map((v) => `${VERDICT_LABEL[v]} ${c[v]}`).join(" · ") || "No recommendations assessed";
}

/* ------------------------------------------------------------------ criteria in words (the drawer) */
const SAYS: Record<string, string> = { exact: "is exactly", at_least: "is at least", includes_all: "includes", at_most_exact: "is exactly (longer is weaker)" };
const words = (key: string) => key.replace(/[_-]+/g, " ");
const shown = (value: unknown) => Array.isArray(value) ? value.join(" ") : typeof value === "object" && value !== null ? JSON.stringify(value) : String(value);
/** A value or setting name as code: the drawer renders text between backticks in a mono font. */
const tick = (value: unknown) => `\`${shown(value)}\``;
const listOf = (values: unknown[], joiner: "and" | "or") => values.length <= 1 ? values.map(tick).join("")
  : `${values.slice(0, -1).map(tick).join(", ")} ${joiner} ${tick(values[values.length - 1])}`;
const isRule = (x: unknown): x is { value: unknown; comparison: string } =>
  typeof x === "object" && x !== null && "comparison" in x && "value" in x;
const num = (x: unknown): x is number => typeof x === "number" && Number.isFinite(x);

/** The criteria a check used, as sentences in plain words (kind/negative/comparison turned into words); the raw values
 * stay available separately. Only the recorded criteria are described; nothing is inferred beyond them. `basis` and
 * `description` are not criteria and are left out (the drawer shows the basis on its own). */
export function criteriaSentences(criteria: Record<string, unknown> | null | undefined): string[] {
  if (!criteria) return [];
  const c = criteria;
  const command = typeof c.command === "string" ? c.command : null;
  if (command && c.kind === "toggle") return [`Checks that ${tick(command)} is ${c.negative ? "absent" : "present"} (toggle).`];
  if (command && c.kind === "number" && num(c.min) && num(c.max)) {
    const range = c.min === c.max ? tick(c.min) : `between ${tick(c.min)} and ${tick(c.max)}`;
    const accepted = num(c.valid_min) && num(c.valid_max) ? ` (the command accepts ${c.valid_min}–${c.valid_max})` : "";
    return [`Checks that ${tick(command)} is set to ${range}${accepted}.`];
  }
  if (command) return [`Checks ${tick(command)}${typeof c.kind === "string" ? ` (${words(c.kind)})` : ""}.`];
  if (typeof c.setting === "string" && "required_value" in c) return [`Checks that ${tick(c.setting)} is set to ${tick(c.required_value)}.`];
  if (Array.isArray(c.settings) && "required_value" in c) {
    return [`Checks that ${listOf(c.settings, "and")} ${c.settings.length === 1 ? "is" : "are"} set to ${tick(c.required_value)}.`];
  }
  if (typeof c.settings === "object" && c.settings !== null && !Array.isArray(c.settings)) {
    const rules = Object.entries(c.settings as Record<string, unknown>).filter(([, r]) => isRule(r)) as [string, { value: unknown; comparison: string }][];
    if (rules.length) return [`Checks that ${rules.map(([name, r]) => `${tick(name)} ${SAYS[r.comparison] ?? `is (${words(r.comparison)})`} ${tick(r.value)}`).join("; ")}.`];
  }
  if (Array.isArray(c.forbidden_access)) return [`Checks that no interface allows ${listOf(c.forbidden_access, "or")} access.`];
  if (typeof c.service_name === "string") {
    const actions = Array.isArray(c.permitting_actions) && c.permitting_actions.length ? ` with action ${listOf(c.permitting_actions, "or")}` : "";
    return [`Checks that no policy${actions} uses the service ${tick(c.service_name)}.`];
  }
  const rest = Object.entries(c).filter(([k]) => k !== "basis" && k !== "description");
  return rest.length ? [`Checks ${rest.map(([k, v]) => `${words(k)} ${Array.isArray(v) ? listOf(v, "and") : tick(v)}`).join(", ")}.`] : [];
}
