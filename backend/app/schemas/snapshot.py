from datetime import datetime
from typing import Any

from pydantic import BaseModel


class SnapshotSummary(BaseModel):
    id: int
    name: str
    status: str
    synthetic: bool
    uploaded_at: datetime


class SnapshotOut(SnapshotSummary):
    """Never exposes the server storage path."""

    owner_id: int
    company_label: str | None
    format_version: str
    captured_at: datetime | None
    package_hash: str
    package_check: dict[str, Any] | None
