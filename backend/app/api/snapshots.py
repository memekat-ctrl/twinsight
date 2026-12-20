from pathlib import Path
from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_csrf
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.models import Snapshot, User
from app.schemas.snapshot import SnapshotOut, SnapshotSummary
from app.services import audit
from app.services.safe_zip import UnsafeZipError
from app.services.overview import build_overview
from app.services.snapshots import get_snapshot_for_user, list_snapshots_for_user, store_upload

router = APIRouter(prefix="/snapshots", tags=["snapshots"])

NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Snapshot not found.")


def _out(s: Snapshot) -> SnapshotOut:
    return SnapshotOut(id=s.id, name=s.name, status=s.status, synthetic=s.synthetic,
                       uploaded_at=s.uploaded_at, owner_id=s.owner_id, company_label=s.company_label,
                       format_version=s.format_version, captured_at=s.captured_at,
                       package_hash=s.package_hash, package_check=s.package_check)


@router.post("", response_model=SnapshotOut, status_code=status.HTTP_201_CREATED,
             dependencies=[Depends(require_csrf)])
def upload_snapshot(request: Request, file: UploadFile = File(...),
                    db: Session = Depends(get_db), settings: Settings = Depends(get_settings),
                    user: User = Depends(get_current_user)) -> SnapshotOut:
    client_ip = request.client.host if request.client else None
    try:
        # FLOW: Upload entry point (signed-in users, CSRF-protected). A ZIP that fails a safety check is refused and the
        # refusal is written to the audit log; an accepted upload is audited together with its package-check result.
        snapshot = store_upload(db, settings, user, file.file, file.filename)
    except UnsafeZipError as exc:
        audit.record(db, "upload_rejected", user_id=user.id, client_ip=client_ip, details={"reason": str(exc)})
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    audit.record(db, "upload", user_id=user.id, client_ip=client_ip, target_type="snapshot",
                 target_id=snapshot.id, details={"status": snapshot.status})
    return _out(snapshot)


@router.get("", response_model=list[SnapshotSummary])
def list_snapshots(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return [SnapshotSummary(id=s.id, name=s.name, status=s.status, synthetic=s.synthetic,
                            uploaded_at=s.uploaded_at) for s in list_snapshots_for_user(db, user)]


@router.get("/{snapshot_id}", response_model=SnapshotOut)
def get_snapshot(snapshot_id: int, db: Session = Depends(get_db),
                 user: User = Depends(get_current_user)) -> SnapshotOut:
    snapshot = get_snapshot_for_user(db, snapshot_id, user)
    if snapshot is None:
        raise NOT_FOUND  # same answer whether it doesn't exist or belongs to someone else
    return _out(snapshot)


@router.get("/{snapshot_id}/overview")
def snapshot_overview(snapshot_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user),
                      settings: Settings = Depends(get_settings)) -> dict:
    """Everything the Home page and the Alerts header need, in one call."""
    snapshot = get_snapshot_for_user(db, snapshot_id, user)
    if snapshot is None:
        raise NOT_FOUND
    return build_overview(db, snapshot, settings)


@router.get("/{snapshot_id}/evidence")
def snapshot_evidence(snapshot_id: int, db: Session = Depends(get_db), settings: Settings = Depends(get_settings),
                      user: User = Depends(get_current_user)) -> dict:
    """Every recorded service and interface observation in the uploaded package, exactly as recorded (time and
    source included), each with its position in the file. Available before any analysis. Read-only."""
    from app.services.analysis import Package  # local import: avoids a cycle at startup

    snapshot = get_snapshot_for_user(db, snapshot_id, user)
    if snapshot is None:
        raise NOT_FOUND
    package = Package(settings, snapshot)
    out: dict = {"snapshot_id": snapshot.id, "services": None, "interfaces": None,
                 "note": "Recorded observations from the uploaded package. They are not live status."}
    for rel in package.manifest.get("evidence_files") or []:
        kind = Path(str(rel)).stem
        if kind not in ("services", "interfaces"):
            continue
        try:
            records = package.json_file(str(rel)).get("records") or []
        except (OSError, ValueError) as exc:
            out[kind] = {"file": str(rel), "records": [], "error": f"Could not read {rel}: {exc}"}
            continue
        out[kind] = {"file": str(rel), "records": [{"index": i, **r} for i, r in enumerate(records) if isinstance(r, dict)]}
    return out
