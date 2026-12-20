from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator


class PathRequest(BaseModel):
    source: str = Field(max_length=100, description="Asset id from assets.json, e.g. app-s")
    destination: str = Field(max_length=100)
    protocol: Literal["TCP", "UDP", "ICMP"]
    port: int | None = Field(default=None, ge=1, le=65535)

    @model_validator(mode="after")
    def port_matches_protocol(self):
        if self.protocol in ("TCP", "UDP") and self.port is None:
            raise ValueError("TCP and UDP need a destination port.")
        if self.protocol == "ICMP" and self.port is not None:
            raise ValueError("ICMP has no port.")
        return self


class PathResult(BaseModel):
    run_id: int
    flow: dict[str, Any]
    outcome: Literal["accepted", "failed", "unknown"]
    dispositions: list[str]
    hops: list[dict[str, Any]]
    trace_text: str | None = None
    traces_found: int = 0
    decision: dict[str, Any] | None
    reason: str | None
    note: str
    # Device-terminated traffic (services/management.py): None for ordinary transit flows.
    limitation: dict[str, Any] | None = None
    # The shared evidence for this flow (flow_evidence): requirement verdicts, related findings, dated records.
    requirements: list[dict[str, Any]] = []
    related_findings: list[dict[str, Any]] = []
    records: list[dict[str, Any]] = []


class PathExplainRequest(PathRequest):
    kind: Literal["explanation", "remediation"]
