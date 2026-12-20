/** Shapes of backend responses, exactly as the API returns them. */

export interface User { id: number; email: string; role: "admin" | "analyst" | string }

/** GET /snapshots (list). Note: the list does NOT include company_label. */
export interface SnapshotSummary {
  id: number;
  name: string;
  company_label?: string | null;
  synthetic: boolean;
  status: string; // "ready" | "blocked"
  uploaded_at: string;
}

export interface PackageIssue { severity: "error" | "warning"; code: string; message: string; file: string }

/** POST /snapshots and GET /snapshots/{id}. */
export interface SnapshotDetail extends SnapshotSummary {
  company_label: string | null;
  captured_at: string | null;
  package_hash: string;
  package_check: {
    result: "ready" | "blocked";
    summary: Record<string, number>;
    issues: PackageIssue[];
    note?: string;
  } | null;
}

export type RunStatus = "queued" | "running" | "done" | "blocked" | "failed";
export const ACTIVE_RUN: RunStatus[] = ["queued", "running"];

export interface ParseGate {
  gate: "passed" | "blocked";
  files_read: number;
  cables_read: number;
  known_warnings: number;
  problems: { code: string; message: string }[];
}

/** POST /snapshots/{id}/analyse and GET /runs/{id}. */
export interface Run {
  id: number;
  snapshot_id: number;
  kind: string;
  status: RunStatus;
  started_at: string;
  finished_at: string | null;
  parse_gate: ParseGate | null;
  error: string | null;
}

/** Run as summarised inside the overview (problem COUNT only; details via GET /runs/{id}). */
export interface RunInfo {
  id: number;
  status: RunStatus;
  started_at: string;
  finished_at: string | null;
  error: string | null;
  parse_gate: (Omit<ParseGate, "problems"> & { problems: number }) | null;
}

export type Counts = { pass: number; fail: number; unknown: number };

export interface LatestFinding {
  id: number;
  type: string;
  title: string;
  summary: string;
  device: string | null;
  requirement_codes: string[];
  review_status: string;
}

/** GET /snapshots/{id}/overview. Counts and findings always come from results_run. */
export interface Overview {
  snapshot: { id: number; name: string; company_label: string | null; synthetic: boolean; status: string };
  package_check: { result: "ready" | "blocked" | null; summary: Record<string, number>; errors: number; warnings: number };
  runs_total: number;
  latest_run: RunInfo | null;
  results_run: RunInfo | null;
  requirements: { total: Counts; by_kind: Record<string, Counts>; coverage: Record<string, number>;
                  /** Passes resting on a projected (assumed) recovery; included in total.pass. */
                  projected_pass?: number } | null;
  findings: { total: number; open: number; by_type: Record<string, number>; latest: LatestFinding[] } | null;
  note: string | null;
  /** The working twin's active version. Its state comes from its LATEST analysis attempt only. */
  active_version?: ActiveVersion;
}

/** One requirement on both sides of a comparison; a pass that only assumes a service restart is marked projected. */
export interface ComparisonRow {
  code: string; before: string | null; after: string | null; change: ChangeGroup; target: boolean;
  before_coverage?: string | null; after_coverage?: string | null; before_projected?: boolean; after_projected?: boolean;
}
export type VersionState = "ready" | "updating" | "verification_unavailable" | "not_analysed";
export interface VersionCounts { passed: number; projected_passes: number; failed: number; unknown: number }
export interface ActiveVersion {
  id: number; number: number; parent_id: number | null; candidate_id: number | null; created_at: string;
  state: VersionState; counts: VersionCounts | null;
  /** Tracked issue counts across this version's history (W2) — not the per-run finding counts. */
  issues?: { open: number; not_confirmed: number; projected: number; closed: number } | null;
}
export interface TwinVersion {
  id: number; number: number; parent_id: number | null; candidate_id: number | null; created_at: string; active: boolean;
  latest_run: { id: number; status: RunStatus } | null;
}
export type IssueStatus = "open" | "reopened" | "closed" | "not_confirmed" | "projected";
export interface Issue {
  key: string; type: string; title: string; summary: string; device: string | null; status: IssueStatus; label: string;
  requirement_codes: string[]; evidence: string[]; first_seen: number; revealed_in: number | null;
  revealed_by_simulation?: boolean; closed_in: { version: number | null; candidate_id: number | null; simulated?: boolean } | null;
  status_since?: number; simulated?: boolean; policy?: { device: string; policy_id: string };
  /** Where the finding came from (e.g. "traffic diagnosis", "static VLAN-path check"); a server note about it. */
  sources?: string[]; note?: string; finding_ids?: number[];
  /** Policy-order concerns: their state in this version, from the server's static re-evaluation (never from text). */
  concern_state?: "later_contradicts" | "effective_contradicts" | "resolved" | "not_determined";
  last_seen?: { version: number; run_id: number; finding_ids?: number[] };
  history?: { version: number; run_id: number; candidate_id: number | null; status: IssueStatus; finding_ids: number[]; evidence: string[] }[];
}
/** One Alerts row: a single issue, or every issue about the SAME verified firewall policy (device + policy id). */
export interface IssueRow {
  key: string; kind: "issue" | "policy"; status: IssueStatus; mixed: boolean; title: string; device?: string | null; policy_id?: string;
  components: { key: string; type: string; status: IssueStatus; title: string }[]; requirement_codes: string[];
}
export interface IssueReport {
  state: VersionState; note: string | null; issues: Issue[] | null; rows?: IssueRow[];
  counts: { open: number; not_confirmed: number; projected: number; closed: number } | null;
  history_gaps: number[]; history_notes?: string[]; run: { id: number; status: RunStatus } | null;
  simulated?: boolean; applied?: boolean; base_version?: { id: number; number: number } | null;
}
export interface VersionComparison {
  from: { version: TwinVersion; run: { id: number; status: RunStatus } | null; state: VersionState; counts: VersionCounts | null };
  to: { version: TwinVersion; run: { id: number; status: RunStatus } | null; state: VersionState; counts: VersionCounts | null };
  files: { file: string; change: "added" | "removed" | "changed"; diff: string }[];
  requirements: ComparisonRow[] | null;
  groups: Record<ChangeGroup, string[]> | null; note: string | null;
}

/* ------------------------------------------------------------------ Network page */

/** GET /snapshots/{id}/topology. Devices and cables come from the package; markers from ONE named run. */
export interface TopologyDevice {
  id: string;
  name: string;
  batfish_name: string;
  kind: "endpoint" | "network_device";
  role: string | null;
  zone: string | null;
  ip: string | null;
  interfaces: string[];
}
/** GET /findings/{id}/devices/{device}/acls — a firewall's named access-lists as the candidate would edit them. */
export interface AclEntry { index: number; line_no: number; text: string; body: string; action: string | null;
  fields: { action: string; protocol: string; source: string; destination: string; destination_port: string | null } | null }
export interface DeviceAcls {
  device: string; config_file: string; platform: "asa" | "ios" | "fortigate" | "other";
  acls: { name: string; bindings: { direction: string; nameif: string; interface: string | null }[]; entries: AclEntry[];
          remarks: { line_no: number; text: string }[] }[];
  objects: string[]; object_groups: string[]; nameifs: Record<string, string>; protocols: string[]; port_names: string[];
  /** The finding's deciding entry when it is on this device: verified (index + body) or not (reason). */
  deciding: { acl: string | null; verified: boolean; index: number | null; body?: string; reason?: string; status?: string; platform?: string } | null;
  /** The finding's rule-order reading on this device, when a later permit was verified to match the flow. */
  order?: { acl: string; verified: boolean; deciding?: { index: number; body: string }; later_permit?: { index: number; body: string } } | null;
}
export interface TopologyEnd { device: string; interface: string }
export interface Topology {
  snapshot_id: number;
  devices: TopologyDevice[];
  links: { a: TopologyEnd; b: TopologyEnd }[];
  zones: { name: string; devices: string[] }[];
  markers_run: { id: number; status: string; finished_at: string | null } | null;
  requirement_counts: Counts | null;
  markers: { finding_id: number; type: string; title: string; device: string | null; interfaces: TopologyEnd[] }[];
  note: string | null;
}

export interface TraceStep {
  action: string;
  input_interface: string | null;
  output_interface: string | null;
  filter: string | null;
  filter_type?: string | null;
  routes?: string[];
}
export interface TraceHop { node: string; steps: TraceStep[] }

/** POST /runs/{run_id}/paths. */
export interface PathResult {
  run_id: number;
  flow: { source: { id: string; name: string; ip: string }; destination: { id: string; name: string; ip: string };
          protocol: string; port: number | null; start: string };
  outcome: "accepted" | "failed" | "unknown";
  dispositions: string[];
  hops: TraceHop[];
  trace_text: string | null;
  traces_found: number;
  decision: { device: string; input_interface: string | null; output_interface: string | null;
              policy_id: string | null; policy_name: string | null; action: string | null; routes: string[];
              /** The deciding filter step: the permit of an accepted flow or the deny of a failed one (same run, exact flow). */
              effect?: "permitted" | "denied" } | null;
  reason: string | null;
  note: string;
  /** Shared evidence for this flow (backend flow_evidence): verdicts, related findings, dated records. */
  requirements?: { code: string; expected: string; status: string; description: string; met: boolean | null }[];
  related_findings?: { id: number; type: string; title: string; summary: string; relation: string; requirement_codes: string[]; details: string[]; device?: string | null }[];
  records?: ({ kind: "service" | "interface"; asset_id?: string; observed_at?: string; source?: string } & Record<string, unknown>)[];
}

/** POST /runs/{run_id}/paths/explain: the server re-tests the path and explains THAT evidence. */
export type PathAIKind = "explanation" | "remediation";
export interface PathAIAnswer {
  id: number;
  kind: PathAIKind;
  run_id: number;
  text: string;
  passed: boolean;
  problems: string[];
  attempts: number;
  model: string;
  created_at: string;
  retry_error: string | null;
  intended_access: { code: string; expected: string; status: string; description: string }[];
  evidence: PathResult;
  note: string;
  /** TwinSight's own diagnosis for this exact flow (computed, not AI-generated). */
  computed_diagnosis?: { id: number; type: string; title: string; summary: string; device: string | null; details: string[] }[];
}

/* ------------------------------------------------------------------ Alerts and finding detail */

/** GET /runs/{id}/findings. */
export interface Finding {
  id: number;
  run_id: number;
  type: string;
  title: string;
  summary: string;
  device: string | null;
  grouping_key: string | null;
  review_status: string;
  requirement_codes: string[];
}
/** GET /findings/{id}: the finding plus the evidence its rule recorded (shape depends on the type). */
export interface FindingDetail extends Finding {
  evidence: Record<string, unknown>;
  /** Change types a candidate may use for this finding; empty = no proposal can help. */
  supported_changes?: string[];
}

/** GET /runs/{id}/requirements. */
export interface RequirementResult {
  code: string;
  kind: string;
  description: string;
  expected: string;
  status: "pass" | "fail" | "unknown";
  coverage: string;
  disposition: string | null;
  flows_tested: number;
  failed_flows: number;
  blocked_by_policy: boolean | null;
  notes: string[];
  /** Access requirements: the exact flows Batfish tested (no traces). */
  flows?: TestedFlow[];
  /** Service / interface checks: the record that was compared, and what did not match. */
  record?: EvidenceRecord | null;
  problems?: string[];
  /** Service / interface checks: their target, and the evidence record(s) the backend matched (file positions). */
  target_asset?: string | null;
  target_interface?: string | null;
  record_index?: number | null;
  matching_records?: number[];
  /** False for runs analysed before the backend recorded which record each check used. */
  record_match_known?: boolean;
  /** Access requirements: devices the package DECLARES enforce them. */
  enforced_by?: string[];
}
export interface TestedFlow {
  src: string; dst: string; src_label?: string | null; dst_label?: string | null;
  protocol: string; port: number | null; start: string; dispositions: string[]; query_error?: string | null;
  /** The devices each stored trace passed through, in order, with its outcome (paths only; no steps). [] for runs
   *  stored without traces; absent from older servers. */
  traces?: { disposition: string; nodes: string[] }[];
}
export interface EvidenceRecord {
  state?: string | null; listening?: boolean | null; protocol?: string | null; port?: number | null;
  admin_state?: string | null; oper_state?: string | null; observed_at?: string | null; source?: string | null;
}

/** POST /findings/{id}/explain and GET /findings/{id}/explanations. */
export interface FindingExplanation {
  explanation_id?: number;
  id?: number;
  text: string;
  passed: boolean;
  problems: string[];
  attempts?: number;
  attempt?: number;
  model: string;
  created_at: string;
  retry_error?: string | null;
}


/* ------------------------------------------------------------------ Simulation Lab */
export type ChangeGroup = "fixed" | "now_passing_was_unknown" | "still_failing" | "newly_failing" | "now_failing_was_unknown"
  | "newly_unknown" | "now_unknown_was_failing" | "unchanged";
export interface Comparison {
  candidate_run_id: number;
  base_run_id: number;
  verdict: "fix_works" | "fix_needs_review" | "fix_has_side_effects" | "fix_incomplete";
  result_state: "verified" | "projected" | "not_run";
  target_requirements: string[];
  /** Slice A: the selected alert's own result apart from the overall verdict, and the split of new findings. */
  target_result?: "pass" | "projected" | "fail" | "unknown" | "none";
  target_projected?: string[];
  target_statuses?: Record<string, string | null>;
  new_faults?: { id: number; type: string; title: string; summary: string; requirement_codes: string[]; class?: string }[];
  new_concerns?: { id: number; type: string; title: string; summary: string; requirement_codes: string[]; class?: string }[];
  /** Another candidate on the SAME base run improved this requirement: a label only, never part of this verdict. */
  elsewhere?: { code: string; candidate_id: number; run_id: number; change: string; projected: boolean; finding_id: number; label: string }[];
  groups: Record<ChangeGroup, string[]>;
  requirements: ComparisonRow[];
  new_findings: { id: number; type: string; title: string; summary: string; requirement_codes: string[] }[];
  note: string;
}
/** GET /candidates/{id} (also returned by the create endpoints). */
export interface Candidate {
  id: number;
  finding_id: number;
  base_run_id: number;
  /** The snapshot this candidate belongs to, and the twin version / run it was built on (from the server). */
  snapshot_id?: number;
  base_version?: { id: number; number: number } | null;
  proposed_by: "ai" | "analyst" | string;
  change: Record<string, unknown>;
  validation: "valid" | "rejected" | string;
  validation_notes: string[];
  changed_files: { file: string; diff: string }[];
  result_state: "not_run" | "verified" | "projected" | string;
  created_at: string;
  exported_at: string | null;
  candidate_run: Run | null;
  comparison: Comparison | null;
  ai: { model: string; rationale: string | null; attempts: number;
        /** Present when the AI's sentence about a valid change was withheld by the automatic check: the text and why. */
        rationale_rejected?: { text: string | null; problems: string[] } | null } | null;
  note: string;
}
/** GET /findings/{id}/candidates. */
export interface CandidateSummary {
  id: number; proposed_by: string; type: string | null; validation: string; result_state: string; created_at: string;
}


/* ------------------------------------------------------------------ Inventory */
/** GET /snapshots/{id}/evidence: every recorded observation, exactly as recorded, with its file position. */
export interface RecordedObservation extends EvidenceRecord {
  index: number; asset_id?: string; service?: string; interface?: string; [key: string]: unknown;
}
export interface EvidenceFile { file: string; records: RecordedObservation[]; error?: string }
export interface SnapshotEvidence { snapshot_id: number; services: EvidenceFile | null; interfaces: EvidenceFile | null; note: string }

/* ------------------------------------------------------------------ TwinSight AI */
export interface ChatReferences { requirements: string[]; findings: { id: number; title: string; requirement_codes: string[] }[] }
export interface TokenUsage { prompt_tokens: number | null; completion_tokens: number | null; total_tokens: number | null }
/** POST /snapshots/{id}/chat. */
export interface ChatAnswer {
  conversation_id: string; run_id: number; reply: string; problems: string[]; references: ChatReferences;
  usage: TokenUsage | null; model: string; sent_at: string; finding_id: number | null;
  /** Evidence left out of the request to fit the AI service's size limit (empty when nothing was). */
  omitted?: string[];
  /** True when the AI service stopped at its output limit: the answer is incomplete. */
  cut_off?: boolean;
}
/** GET /snapshots/{id}/chat/{conversation_id} (one entry per message). */
export interface StoredChatMessage {
  sender: "user" | "assistant"; content: string; sent_at: string; model: string | null; run_id: number;
  problems: string[]; references: ChatReferences | null; usage: TokenUsage | null; finding_id: number | null;
  /** Evidence left out of the request to fit the AI service's size limit (empty when nothing was). */
  omitted?: string[];
  /** True when the AI service stopped at its output limit: the answer is incomplete. */
  cut_off?: boolean;
}
/** GET /snapshots/{id}/chats. */
export interface ConversationSummary { conversation_id: string; run_id: number; title: string | null; started_at: string; last_at: string; messages: number }

/* ------------------------------------------------------------------ Compliance analysis (C3) */
export type Verdict = "pass" | "fail" | "unknown" | "not_applicable";
export interface ComplianceRecommendation { id: string; title?: string; level?: number | null; assessment?: string; pages?: string }
export interface ComplianceReference {
  id: string; publisher?: string; title?: string; version?: string; source?: string; target_technology?: string; note?: string;
}
/** GET /compliance/profiles, and the snapshot stored with each assessment (the profile AS APPLIED). */
export interface ComplianceProfile {
  id: string; version: number; name: string;
  applies_to: { vendor: string; min_version: string; max_version_exclusive: string; basis?: string };
  reference: ComplianceReference; recommendations: ComplianceRecommendation[];
  criteria: Record<string, Record<string, unknown>>; tailoring: Record<string, unknown>;
  /** Present when a benchmark is applied to firmware it does not target: per-control compatibility records. */
  firmware_verification?: ComplianceFirmwareVerification | null;
}
export interface ComplianceFirmwareVerification {
  firmware: string; method: string;
  controls: Record<string, { status: string; documents: string[]; finding: string }>;
  not_assessed: Record<string, string>;
}
export interface ComplianceEvidenceLine { file: string | null; line: number; text: string | null }
export interface ComplianceResult {
  recommendation: ComplianceRecommendation; verdict: Verdict; verdict_label: string; reason_code: string; reason: string;
  params: Record<string, unknown>; scope: string | null; evidence: ComplianceEvidenceLine[]; evidence_note: string | null;
  correction: string | null; criteria: Record<string, unknown> | null;
}
export interface ComplianceSoftware {
  status: string; version: string | null; vendor: string | null;
  observed: { version: string; model: string; build: string; line: number } | null;
  declared: { vendor: string | null; product: string | null; version: string | null; provenance?: string | null } | null;
}
export interface ComplianceDevice {
  asset_id: string | null; name: string | null; role?: string | null; status: "assessed" | "not_assessed";
  status_label?: string; reason_code?: string; reason?: string; software?: ComplianceSoftware | null;
  config_file?: string | null; config_sha256?: string | null; evidence_available?: boolean | null; parse_problems?: number | null;
  results: ComplianceResult[];
}
export interface ComplianceSummary {
  verdicts: Record<Verdict, number>; devices_assessed: number; devices_not_assessed: number; recommendations: string[] | null;
}
export interface ComplianceAssessment {
  id: number; created_at: string; created_by: number; status: string; error: string | null;
  profile: ComplianceProfile | null; profile_id: string; profile_version: number; reference_id: string;
  summary: ComplianceSummary | null; app_version: string | null; profile_note: string | null;
}
export interface ComplianceVersionRef { id: number; number: number; snapshot_id: number; active: boolean }
export interface ComplianceHistorical {
  id: number; created_at: string; profile_id: string; profile_version: number; summary: ComplianceSummary | null; historical: true; note: string;
}
/** GET /versions/{id}/compliance, GET /snapshots/{id}/compliance, GET /compliance/assessments/{id}, POST …/compliance. */
export type ComplianceView =
  | { status: "assessed"; version: ComplianceVersionRef; assessment: ComplianceAssessment; devices: ComplianceDevice[]; note: string }
  | { status: "failed"; version: ComplianceVersionRef; assessment: Pick<ComplianceAssessment, "id" | "created_at" | "created_by" | "status" | "error" | "profile_id" | "profile_version" | "reference_id">;
      reason: string; latest_success: ComplianceHistorical | null; note: string }
  | { status: "not_assessed"; version: ComplianceVersionRef; assessment: null; reason: string; profiles: ComplianceProfile[]; note: string };
