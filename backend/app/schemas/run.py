from datetime import datetime
from typing import Any

from pydantic import BaseModel


class RunOut(BaseModel):
    id: int
    snapshot_id: int
    kind: str
    status: str
    started_at: datetime
    finished_at: datetime | None
    input_hash: str | None
    batfish_network: str
    parse_gate: dict[str, Any] | None
    engine_versions: dict[str, Any] | None
    error: str | None
    # Phase 3 static-check diagnostics: evaluated / not determined (with reasons) / skipped. None on runs made before.
    static_checks: dict[str, Any] | None = None
    # Cable endpoint resolution and binding (services/cabling.py): translations made for the analysis copy, unresolved
    # endpoints, bound / inactive / unbound cables, the snapshot the run uses. None on runs made before.
    cabling: dict[str, Any] | None = None
    # Prepared forwarding-analysis copy (services/preparation.py): whether one was made, which lines were blanked and
    # why, engine-ignored sections present, hashes and the snapshot the run uses. None on runs made before.
    preparation: dict[str, Any] | None = None
