from fastapi import APIRouter, Depends

from app import __version__
from app.api.deps import require_role
from app.core.config import Settings, get_settings
from app.schemas.health import BatfishStatus, HealthDetails, HealthResponse
from app.services.batfish_probe import port_is_reachable

router = APIRouter(tags=["health"])


def _reachable(settings: Settings) -> bool:
    return port_is_reachable(settings.batfish_host, settings.batfish_port, settings.batfish_timeout_seconds)


@router.get("/health", response_model=HealthResponse)
def health(settings: Settings = Depends(get_settings)) -> HealthResponse:
    """Public: HTTP 200 while the backend runs, "ok" or "degraded" (the Docker health check relies on the 200).
    Nothing else is returned to an unauthenticated caller."""
    return HealthResponse(status="ok" if _reachable(settings) else "degraded")


@router.get("/health/details", response_model=HealthDetails, dependencies=[Depends(require_role("admin"))])
def health_details(settings: Settings = Depends(get_settings)) -> HealthDetails:
    reachable = _reachable(settings)
    return HealthDetails(
        status="ok" if reachable else "degraded",
        app="TwinSight",
        version=__version__,
        environment=settings.environment,
        batfish=BatfishStatus(
            host=settings.batfish_host,
            port=settings.batfish_port,
            port_reachable=reachable,
            note="Port check only; analysis is not tested by /health.",
        ),
    )
