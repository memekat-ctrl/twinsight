from typing import Literal

from pydantic import BaseModel


class BatfishStatus(BaseModel):
    host: str
    port: int
    port_reachable: bool
    # A reachable port shows the service is listening; it does not prove analysis works.
    note: str


class HealthResponse(BaseModel):
    """Public and unauthenticated (GET /health, used by the Docker health check): only whether the backend is healthy.
    "degraded" means the backend runs but the analysis engine's port does not answer."""

    status: Literal["ok", "degraded"]


class HealthDetails(BaseModel):
    """Administrators only (GET /health/details): the same status with the version, settings and engine address."""

    status: Literal["ok", "degraded"]
    app: str
    version: str
    environment: str
    batfish: BatfishStatus
