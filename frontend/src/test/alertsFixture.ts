import type { Finding, FindingDetail, RequirementResult } from "../api/types";

export const S2_EVIDENCE = {
  requirement_codes: ["REQ-05"],
  flow: { src: "10.10.30.10", dst: "10.10.40.10", protocol: "TCP", port: 1433, start: "app-s" },
  trace: { disposition: "DENIED_OUT", text: "", hops: [{ node: "app-s", steps: [] }, { node: "i-fw", steps: [] }] },
  decision_point: { node: "i-fw", input_interface: "vlan30", output_interface: "vlan40", routes: [] },
  policy: { policy_id: "40", policy_name: "allow-app-db", action: "DENY", evidence: [] },
};
const f = (id: number, type: string, title: string, codes: string[], device: string | null, summary = `${title} summary`): Finding =>
  ({ id, run_id: 9, type, title, summary, device, grouping_key: null, review_status: "open", requirement_codes: codes });

export const FINDINGS: Finding[] = [
  f(50, "policy_deny", "Required access blocked by a firewall policy", ["REQ-05"], "I-FW",
    "REQ-05: APP-S → DB-S TCP/1433 is blocked at I-FW by policy 40 (allow-app-db)."),
  f(51, "excess_access", "Forbidden access gets through", ["REQ-07", "REQ-08"], "I-FW"),
  f(52, "broad_rule", "Firewall rule accepts everything", ["REQ-07", "REQ-08"], "I-FW"),
  f(53, "service_stopped", "Service recorded as not running", ["SVC-01"], "WEB-S"),
];

export const DETAILS: Record<number, FindingDetail> = {
  50: { ...FINDINGS[0], evidence: S2_EVIDENCE },
  51: { ...FINDINGS[1], evidence: { requirement_codes: ["REQ-07", "REQ-08"], violations: [
    { code: "REQ-07", node: "i-fw", policy: { policy_id: "5", policy_name: "allow-all-test" },
      flows: [{ src: "10.10.20.10", dst: "10.10.30.10", protocol: "TCP", port: 22 }] }] } },
  52: { ...FINDINGS[2], evidence: { requirement_codes: ["REQ-07", "REQ-08"],
    policy: { policy_id: "5", name: "allow-all-test", srcintf: ["vlan10", "vlan20"], dstintf: ["vlan30", "vlan40"] } } },
  53: { ...FINDINGS[3], evidence: { requirement_codes: ["SVC-01"],
    record: { state: "stopped", listening: false, observed_at: "2026-10-14T09:00:00+03:00", source: "fixture" },
    problems: ["recorded as stopped", "not listening"], related_access: { pass: ["REQ-01", "REQ-02"], fail: [], unknown: [] } } },
};

const r = (code: string, kind: string, status: "pass" | "fail" | "unknown", coverage: string, notes: string[] = []): RequirementResult =>
  ({ code, kind, description: `${code} description`, expected: kind === "access" ? "allow" : "running_listening", status, coverage,
     disposition: null, flows_tested: 1, failed_flows: status === "fail" ? 1 : 0, blocked_by_policy: null, notes });
export const REQUIREMENTS: RequirementResult[] = [
  r("REQ-01", "access", "pass", "sample"), r("REQ-05", "access", "fail", "sample"),
  r("REQ-15", "access", "unknown", "sample", ["The analysis could not test DB-S → EXT-PC TCP/443 (start db-s): No matching source locations"]),
  r("SVC-01", "service", "fail", "recorded"), r("IF-01", "interface", "pass", "recorded"),
];
