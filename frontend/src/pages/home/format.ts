import type { RunStatus } from "../../api/types";

/** Backend times are UTC without a zone marker; show them in the user's local time. */
export function formatTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const withZone = /[zZ]|[+-]\d\d:\d\d$/.test(iso) ? iso : `${iso}Z`;
  const date = new Date(withZone);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export const RUN_STATUS_TEXT: Record<RunStatus, string> = {
  queued: "waiting to start",
  running: "running",
  done: "finished",
  blocked: "stopped: the configurations could not be read",
  failed: "failed",
};

/** Plain-language names for the backend's finding types. */
export const FINDING_TYPE: Record<string, string> = {
  policy_deny: "Blocked by a firewall policy",
  policy_order_blocks_access: "Blocked by policy order",
  no_policy_permits: "No firewall policy allows it",
  missing_route: "Missing route",
  port_shutdown: "Port shut down",
  missing_vlan: "VLAN missing from trunk",
  connectivity_failure: "Connection fails",
  excess_access: "Forbidden access allowed",
  broad_rule: "Rule allows everything",
  service_stopped: "Service not running",
  interface_recorded_down: "Interface recorded down",
  policy_order_concern: "Policy order concern",
};

/** Short badge words for the same finding types (the Overview's Latest findings panel). One entry per FINDING_TYPE
 *  key and no others: a shorter name for an existing type, never a new type. Unknown types fall back to FINDING_TYPE,
 *  then to the type itself. */
export const FINDING_BADGE: Record<string, string> = {
  policy_deny: "Policy block",
  policy_order_blocks_access: "Policy order block",
  no_policy_permits: "No policy permits",
  missing_route: "Missing route",
  port_shutdown: "Port shut down",
  missing_vlan: "VLAN missing",
  connectivity_failure: "Connection fails",
  excess_access: "Forbidden access",
  broad_rule: "Broad rule",
  service_stopped: "Service stopped",
  interface_recorded_down: "Interface down",
  policy_order_concern: "Order concern",
};
export function findingBadge(type: string): string {
  return FINDING_BADGE[type] ?? FINDING_TYPE[type] ?? type;
}

/** Recorded-evidence findings are observations, so they get the amber (warning) icon. */
export function isRecorded(type: string): boolean {
  return type === "service_stopped" || type === "interface_recorded_down";
}
