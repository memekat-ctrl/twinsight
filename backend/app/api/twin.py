"""The working twin: versions, Apply to twin, rollback (activate) and package download."""
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.api.deps import get_current_user, require_csrf
from app.api.runs import _out as run_out
from app.api.runs import get_gateway_factory
from app.api.simulation import _candidate_for_user, _ip
from app.core.config import Settings, get_settings
from app.core.database import get_db, get_session_factory
from app.models import Snapshot, TwinVersion, User
from app.services import audit
from app.services.analysis import AnalysisError, execute_run
from app.services.snapshots import get_snapshot_for_user
from app.services.issues import issues_for_candidate, issues_for_version
from app.services.twin import TwinError, activate, apply_candidate, compare_versions, describe, ensure_versions, list_versions, package_zip

router = APIRouter(tags=["twin"])
NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Not found.")


def _version_for_user(db: Session, version_id: int, user: User) -> tuple[Snapshot, TwinVersion]:
    version = db.get(TwinVersion, version_id)
    snapshot = get_snapshot_for_user(db, version.snapshot_id, user) if version else None
    if version is None or snapshot is None:
        raise NOT_FOUND
    return snapshot, version


@router.get("/snapshots/{snapshot_id}/versions")
def versions(snapshot_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict]:
    snapshot = get_snapshot_for_user(db, snapshot_id, user)
    if snapshot is None:
        raise NOT_FOUND
    return list_versions(db, snapshot)


@router.post("/candidates/{candidate_id}/apply", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(require_csrf)])
def apply(candidate_id: int, request: Request, background: BackgroundTasks, db: Session = Depends(get_db),
          user: User = Depends(get_current_user), settings: Settings = Depends(get_settings),
          session_factory: sessionmaker = Depends(get_session_factory), gateway_factory=Depends(get_gateway_factory)) -> dict:
    candidate = _candidate_for_user(db, candidate_id, user)
    try:
        version, run = apply_candidate(db, settings, candidate, user)
    except (TwinError, AnalysisError) as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    audit.record(db, "apply_to_twin", user_id=user.id, client_ip=_ip(request), target_type="candidate", target_id=candidate.id,
                 details={"version_id": version.id, "number": version.number, "run_id": run.id})
    background.add_task(execute_run, run.id, settings, session_factory, gateway_factory)   # fresh analysis of the version
    snapshot = db.get(Snapshot, version.snapshot_id)
    return {"version": describe(db, snapshot, version), "run": run_out(run)}


@router.post("/versions/{version_id}/activate", dependencies=[Depends(require_csrf)])
def activate_version(version_id: int, request: Request, db: Session = Depends(get_db),
                     user: User = Depends(get_current_user)) -> dict:
    snapshot, version = _version_for_user(db, version_id, user)
    try:
        activate(db, snapshot, version)
    except TwinError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    audit.record(db, "activate_version", user_id=user.id, client_ip=_ip(request), target_type="snapshot",
                 target_id=snapshot.id, details={"version_id": version.id, "number": version.number})
    return describe(db, snapshot, version)


@router.get("/versions/{version_id}/package")
def download(version_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user),
             settings: Settings = Depends(get_settings)) -> Response:
    snapshot, version = _version_for_user(db, version_id, user)
    return Response(package_zip(settings, version), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="snapshot-{snapshot.id}-v{version.number}.zip"'})


@router.get("/snapshots/{snapshot_id}/issues")
def issues(snapshot_id: int, version: int | None = Query(default=None, ge=0), db: Session = Depends(get_db),
           user: User = Depends(get_current_user), settings: Settings = Depends(get_settings)) -> dict:
    """Issue statuses (Open / Closed / Not confirmed / Projected) for the active version, or ?version=<number>."""
    snapshot = get_snapshot_for_user(db, snapshot_id, user)
    if snapshot is None:
        raise NOT_FOUND
    selected = ensure_versions(db, snapshot)
    if version is not None:
        selected = db.scalar(select(TwinVersion).where(TwinVersion.snapshot_id == snapshot.id, TwinVersion.number == version))
        if selected is None:
            raise NOT_FOUND
    return issues_for_version(db, settings, snapshot, selected)


@router.get("/snapshots/{snapshot_id}/versions/compare")
def compare(snapshot_id: int, from_id: int = Query(alias="from"), to_id: int = Query(alias="to"),
            db: Session = Depends(get_db), user: User = Depends(get_current_user),
            settings: Settings = Depends(get_settings)) -> dict:
    snapshot = get_snapshot_for_user(db, snapshot_id, user)
    if snapshot is None:
        raise NOT_FOUND
    a, b = db.get(TwinVersion, from_id), db.get(TwinVersion, to_id)
    if a is None or b is None or a.snapshot_id != snapshot.id or b.snapshot_id != snapshot.id:
        raise NOT_FOUND
    return compare_versions(db, settings, snapshot, a, b)


@router.get("/candidates/{candidate_id}/issues")
def candidate_issues(candidate_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user),
                     settings: Settings = Depends(get_settings)) -> dict:
    candidate = _candidate_for_user(db, candidate_id, user)
    snapshot = get_snapshot_for_user(db, candidate.snapshot_id, user)
    return issues_for_candidate(db, settings, snapshot, candidate)
