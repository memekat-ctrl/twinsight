from typing import Any

from pydantic import BaseModel


class RequirementResultOut(BaseModel):
    code: str
    kind: str
    description: str
    expected: str
    status: str
    coverage: str
    disposition: str | None
    flows_tested: int
    failed_flows: int
    blocked_by_policy: bool | None
    notes: list[str]
    # The exact flows Batfish tested for an access requirement (each with `traces`: the devices every stored trace
    # passed through and its outcome, never the steps or packets), and, for service and interface
    # checks, the record that was compared and what did not match. Additive: older clients ignore them.
    flows: list[dict] = []
    record: dict | None = None
    original_record: dict | None = None
    problems: list[str] = []
    # Service / interface checks: the device and interface they target, and the evidence record(s) the backend
    # matched (positions in the package's evidence file). record_index is set only when exactly ONE matched.
    target_asset: str | None = None
    target_interface: str | None = None
    record_index: int | None = None
    matching_records: list[int] = []
    # False for runs analysed before the match was recorded: then record_index/matching_records say nothing.
    record_match_known: bool = False
    # Device-terminated traffic (services/management.py): the destination is a network device itself. Delivery is
    # modelled; management-service acceptance is not. None for ordinary transit traffic.
    limitation: dict | None = None
    # Access requirements: the devices the package DECLARES enforce it (intent, not proven by Batfish).
    enforced_by: list[str] = []


class FindingOut(BaseModel):
    id: int
    run_id: int
    type: str
    title: str
    summary: str
    device: str | None
    grouping_key: str | None
    review_status: str
    requirement_codes: list[str]


class FindingDetail(FindingOut):
    evidence: dict[str, Any]
    # The change types a candidate may use for this finding. Empty = no proposal can help (for example a dated
    # observation: changing the configuration does not change what was recorded).
    supported_changes: list[str] = []
