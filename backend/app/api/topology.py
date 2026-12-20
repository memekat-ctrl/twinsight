from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_csrf
from app.api.ai import get_llm_factory
from app.api.runs import get_gateway_factory
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.models import AnalysisRun, Snapshot, User
from app.schemas.topology import PathExplainRequest, PathRequest, PathResult
from app.services import audit
from app.services.analysis import Package
from app.services.ai_path import explain_path
from app.services.llm_client import LLMError
from app.services.flow_evidence import flow_evidence
from app.services.path_test import PathTestError, run_path_test
from app.services.snapshots import get_snapshot_for_user
from app.services.topology import build_topology, pick_run

router = APIRouter(tags=["network"])

NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Not found.")


@router.get("/snapshots/{snapshot_id}/topology")
def topology(snapshot_id: int, run_id: int | None = None, db: Session = Depends(get_db),
             settings: Settings = Depends(get_settings), user: User = Depends(get_current_user)) -> dict:
    snapshot = get_snapshot_for_user(db, snapshot_id, user)
    if snapshot is None:
        raise NOT_FOUND
    run = pick_run(db, snapshot, run_id)
    if run_id is not None and run is None:
        raise NOT_FOUND  # a run of another snapshot, or of another user
    return build_topology(db, settings, snapshot, run)


@router.post("/runs/{run_id}/paths", response_model=PathResult, dependencies=[Depends(require_csrf)])
def test_path(run_id: int, body: PathRequest, request: Request, db: Session = Depends(get_db),
              settings: Settings = Depends(get_settings), user: User = Depends(get_current_user),
              gateway_factory=Depends(get_gateway_factory)) -> PathResult:
    run = db.get(AnalysisRun, run_id)
    snapshot = get_snapshot_for_user(db, run.snapshot_id, user) if run is not None else None
    if snapshot is None:
        raise NOT_FOUND
    if run.status != "done":
        raise HTTPException(status.HTTP_409_CONFLICT, "Paths can only be tested on a completed analysis run.")
    assets = Package(settings, snapshot).json("assets_file", "assets.json")["assets"]
    try:
        gateway = gateway_factory(settings)
        gateway.use_snapshot(run.batfish_network, run.batfish_snapshot)
    except Exception as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                            "The analysis engine no longer has this run's snapshot (it may have restarted). "
                            "Run the analysis again.") from exc
    try:
        result = run_path_test(gateway, assets, body.source, body.destination, body.protocol, body.port)
    except PathTestError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "The analysis engine could not be reached.") from exc
    audit.record(db, "path_test", user_id=user.id, client_ip=request.client.host if request.client else None,
                 target_type="run", target_id=run.id,
                 details={"source": body.source, "destination": body.destination, "protocol": body.protocol,
                          "port": body.port, "outcome": result["outcome"]})
    return PathResult(run_id=run.id, **result, **flow_evidence(db, settings, run, result))


def _retest(db: Session, settings: Settings, run_id: int, user: User, body: PathRequest, gateway_factory):
    """Ownership, a completed run, then the path test itself, on the server. Shared by both endpoints."""
    run = db.get(AnalysisRun, run_id)
    snapshot = get_snapshot_for_user(db, run.snapshot_id, user) if run is not None else None
    if snapshot is None:
        raise NOT_FOUND
    if run.status != "done":
        raise HTTPException(status.HTTP_409_CONFLICT, "Paths can only be tested on a completed analysis run.")
    assets = Package(settings, snapshot).json("assets_file", "assets.json")["assets"]
    try:
        gateway = gateway_factory(settings)
        gateway.use_snapshot(run.batfish_network, run.batfish_snapshot)
    except Exception as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                            "The analysis engine no longer has this run's snapshot (it may have restarted). "
                            "Run the analysis again.") from exc
    try:
        result = run_path_test(gateway, assets, body.source, body.destination, body.protocol, body.port)
    except PathTestError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "The analysis engine could not be reached.") from exc
    return run, result


@router.post("/runs/{run_id}/paths/explain", dependencies=[Depends(require_csrf)])
def explain_tested_path(run_id: int, body: PathExplainRequest, request: Request, db: Session = Depends(get_db),
                        settings: Settings = Depends(get_settings), user: User = Depends(get_current_user),
                        gateway_factory=Depends(get_gateway_factory), llm_factory=Depends(get_llm_factory)) -> dict:
    """Re-tests the path on the server, then asks the AI to explain it or suggest next steps from THAT evidence.
    Stored in path_explanations: never in chat history."""
    run, result = _retest(db, settings, run_id, user, body, gateway_factory)
    evidence = PathResult(run_id=run.id, **result).model_dump()
    try:
        answer = explain_path(db, settings, run, user, body.kind, evidence, llm_factory(settings))
    except LLMError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    audit.record(db, "path_explain", user_id=user.id, client_ip=request.client.host if request.client else None,
                 target_type="run", target_id=run.id,
                 details={"kind": body.kind, "source": body.source, "destination": body.destination,
                          "outcome": evidence["outcome"], "passed": answer["passed"]})
    return answer
