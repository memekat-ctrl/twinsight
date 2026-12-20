/** Compliance API answers shaped like the backend's (C1 r2 contract) with renamed devices, ids and lines — never the
 * demo package's names. Tests build variations from these. */
import type { ComplianceAssessment, ComplianceDevice, ComplianceProfile, ComplianceView } from "../api/types";

export const PROFILE: ComplianceProfile = {
  id: "bench-x-subset", version: 1, name: "Bench X 9.1 — selected items",
  applies_to: { vendor: "fortios", min_version: "7.2.0", max_version_exclusive: "7.3.0", basis: "supported range" },
  reference: { id: "bench-x-9.1", publisher: "Example Publisher", title: "Example Firewall Benchmark 9.x", version: "v9.1",
    source: "https://example.org/benchmark", target_technology: "tested against 7.2.6", note: "Reference entries only." },
  recommendations: [
    { id: "4.1.2", title: "Encrypted management only", level: 1, assessment: "Automated", pages: "61-62" },
    { id: "4.3.9", title: "Lockout after failed logins", level: 1, assessment: "Automated", pages: "70-71" },
    { id: "7.2.1", title: "No any-service rules", level: 2, assessment: "Automated", pages: "130-131" },
  ],
  criteria: { "4.1.2": { forbidden_access: ["http", "telnet"] }, "4.3.9": { admin_lockout_threshold: 3, admin_lockout_duration: 900, basis: "set at" },
              "7.2.1": { service_name: "ALL" } },
  tailoring: {},
};

const NOTE = "This describes the uploaded configuration text of the selected twin version. It is not the device's live (effective) settings, and no command was run on any device.";

export function devices(): ComplianceDevice[] {
  return [
    { asset_id: "edge-a", name: "EDGE-A", role: "firewall", status: "assessed", status_label: "Assessed", reason_code: "assessed",
      reason: "Assessed as FortiOS 7.2.4 (read from the configuration header).",
      software: { status: "observed", version: "7.2.4", vendor: "fortios", observed: { version: "7.2.4", model: "FG40F", build: "1", line: 1 }, declared: null },
      config_file: "network/configs/edge-a.cfg", config_sha256: "a".repeat(64), evidence_available: true, parse_problems: 0,
      results: [
        { recommendation: PROFILE.recommendations[0], verdict: "fail", verdict_label: "Fail", reason_code: "insecure_access_enabled",
          reason: "Unencrypted administrative access is enabled: mgmt9 allows telnet.", params: {}, scope: null,
          evidence: [{ file: "network/configs/edge-a.cfg", line: 41, text: "set allowaccess ping https telnet" }], evidence_note: null,
          correction: "Remove http and telnet from the interface's administrative access list, keeping only encrypted access (https, ssh).",
          criteria: { forbidden_access: ["http", "telnet"] } },
        { recommendation: PROFILE.recommendations[1], verdict: "unknown", verdict_label: "Unknown", reason_code: "setting_absent",
          reason: "admin-lockout-duration is not stated in 'config system global'. The uploaded text is not known to be a complete export, so the effective value is unknown.",
          params: {}, scope: null, evidence: [{ file: "network/configs/edge-a.cfg", line: 4, text: "set admin-lockout-threshold 3" }], evidence_note: null,
          correction: "Make the value explicit and readable in the uploaded configuration.", criteria: { admin_lockout_threshold: 3, admin_lockout_duration: 900 } },
        { recommendation: PROFILE.recommendations[2], verdict: "pass", verdict_label: "Pass", reason_code: "no_policy_uses_all",
          reason: "None of the 5 policies uses the service ALL.", params: { total_policies: 5 }, scope: "root",
          evidence: [{ file: "network/configs/edge-a.cfg", line: 88, text: "config firewall policy" }], evidence_note: null, correction: null,
          criteria: { service_name: "ALL" } },
      ] },
    { asset_id: "edge-b", name: "EDGE-B", role: "firewall", status: "assessed", status_label: "Assessed", reason_code: "assessed",
      reason: "Assessed as FortiOS 7.2.6 (declared in the package's asset entry).",
      software: { status: "declared", version: "7.2.6", vendor: "fortios", observed: null, declared: { vendor: "Fortinet", product: "FortiOS", version: "7.2.6" } },
      config_file: "network/configs/edge-b.cfg", config_sha256: "b".repeat(64), evidence_available: true, parse_problems: 0,
      results: [
        { recommendation: PROFILE.recommendations[0], verdict: "pass", verdict_label: "Pass", reason_code: "no_insecure_access",
          reason: "Every interface states its administrative access and none enables http, telnet.", params: {}, scope: null,
          evidence: [{ file: "network/configs/edge-b.cfg", line: 12, text: "set allowaccess https ssh" }], evidence_note: null, correction: null, criteria: null },
        { recommendation: PROFILE.recommendations[1], verdict: "pass", verdict_label: "Pass", reason_code: "lockout_as_required",
          reason: "Lockout threshold 3 and duration 900 seconds match the recommended values.", params: {}, scope: null,
          evidence: [{ file: "network/configs/edge-b.cfg", line: 4, text: "set admin-lockout-threshold 3" }, { file: "network/configs/edge-b.cfg", line: 5, text: "set admin-lockout-duration 900" }],
          evidence_note: null, correction: null, criteria: null },
        { recommendation: PROFILE.recommendations[2], verdict: "not_applicable", verdict_label: "Not applicable", reason_code: "no_policy_section",
          reason: "The uploaded configuration has no firewall policy section.", params: {}, scope: null, evidence: [], evidence_note: null, correction: null, criteria: null },
      ] },
    { asset_id: "host-1", name: "HOST-1", role: "user_pc", status: "not_assessed", status_label: "Not assessed", reason_code: "endpoint_standin",
      reason: "This asset is an endpoint stand-in, not a managed network device. It is outside the scope of this profile.", software: null, results: [] },
    { asset_id: "host-2", name: "HOST-2", role: "web_server", status: "not_assessed", status_label: "Not assessed", reason_code: "endpoint_standin",
      reason: "This asset is an endpoint stand-in, not a managed network device. It is outside the scope of this profile.", software: null, results: [] },
    { asset_id: "core-sw", name: "CORE-SW", role: "switch", status: "not_assessed", status_label: "Not assessed", reason_code: "no_vendor_information",
      reason: "Neither the configuration text nor the asset entry says what software this device runs, so no assessment profile applies.", software: null, results: [] },
    { asset_id: "old-fw", name: "OLD-FW", role: "firewall", status: "not_assessed", status_label: "Not assessed", reason_code: "version_not_covered",
      reason: "FortiOS 7.0.12 is outside the versions this profile covers (7.2.0 up to, but not including, 7.3.0).",
      software: { status: "declared", version: "7.0.12", vendor: "fortios", observed: null, declared: { vendor: "Fortinet", product: "FortiOS", version: "7.0.12" } }, results: [] },
  ];
}

export function assessment(id = 31, extra: Partial<ComplianceAssessment> = {}): ComplianceAssessment {
  return { id, created_at: "2026-11-22T09:30:00", created_by: 1, status: "done", error: null, profile: PROFILE, profile_id: PROFILE.id,
    profile_version: 1, reference_id: PROFILE.reference.id, app_version: "0.9", profile_note: null,
    summary: { verdicts: { pass: 3, fail: 1, unknown: 1, not_applicable: 1 }, devices_assessed: 2, devices_not_assessed: 4, recommendations: ["4.1.2", "4.3.9", "7.2.1"] },
    ...extra };
}

export const VERSION0 = { id: 10, number: 0, snapshot_id: 1, active: true };

export function assessed(id = 31, extra: Partial<ComplianceAssessment> = {}, version = VERSION0): ComplianceView {
  return { status: "assessed", version, assessment: assessment(id, extra), devices: devices(), note: NOTE };
}
export function notAssessed(version = VERSION0): ComplianceView {
  return { status: "not_assessed", version, assessment: null, profiles: [PROFILE], note: NOTE,
    reason: `Twin v${version.number} has not been assessed with profile ${PROFILE.id}. Assessments are run manually and never carried over from another version.` };
}
export function failed(id = 32, latest: number | null = 31, version = VERSION0): ComplianceView {
  return { status: "failed", version, note: NOTE,
    assessment: { id, created_at: "2026-11-22T10:00:00", created_by: 1, status: "failed", error: "AnalysisError: Package file is missing: assets.json",
      profile_id: PROFILE.id, profile_version: 1, reference_id: PROFILE.reference.id },
    reason: `The latest assessment attempt of twin v${version.number} failed: AnalysisError: Package file is missing: assets.json`,
    latest_success: latest === null ? null : { id: latest, created_at: "2026-11-22T09:30:00", profile_id: PROFILE.id, profile_version: 1, historical: true,
      summary: { verdicts: { pass: 3, fail: 1, unknown: 1, not_applicable: 1 }, devices_assessed: 2, devices_not_assessed: 4, recommendations: null },
      note: "An earlier completed assessment of this version. It is NOT current: the latest attempt failed." } };
}
