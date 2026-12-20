"""Storing uploaded snapshot packages and controlling who can see them."""
import hashlib
import shutil
import uuid
from datetime import UTC, datetime
from pathlib import Path, PurePath
from typing import BinaryIO

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models import Snapshot, User
from app.services.package_check import check_package, find_package_root
from app.services.safe_zip import UnsafeZipError, ZipLimits, extract_zip

MB = 1024 * 1024


def _parse_time(value) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return parsed.astimezone(UTC).replace(tzinfo=None) if parsed.tzinfo else parsed


def _save_upload(stream: BinaryIO, dest: Path, max_bytes: int) -> str:
    """Copy the upload to disk, counting real bytes, and return its SHA-256."""
    digest = hashlib.sha256()
    size = 0
    with open(dest, "wb") as out:
        while chunk := stream.read(64 * 1024):
            size += len(chunk)
            if size > max_bytes:
                raise UnsafeZipError(f"The upload is larger than {max_bytes // MB} MB.")
            digest.update(chunk)
            out.write(chunk)
    return digest.hexdigest()


# FLOW: One upload from start to finish: save the stream to a temporary file while hashing it, extract it safely,
# find the package root, run the static package check and store the snapshot. The check's result becomes the
# snapshot status; a blocked snapshot is kept so the user can read why, but it can never be analysed.
def store_upload(db: Session, settings: Settings, user: User, stream: BinaryIO,
                 original_filename: str | None) -> Snapshot:
    data_dir = Path(settings.data_dir).resolve()
    incoming = data_dir / "incoming"
    incoming.mkdir(parents=True, exist_ok=True)
    folder = uuid.uuid4().hex  # random name: never derived from user input
    zip_path = incoming / f"{folder}.zip"
    target = data_dir / "snapshots" / folder
    limits = ZipLimits(max_entries=settings.max_zip_entries,
                       max_unzipped_bytes=settings.max_unzipped_mb * MB)
    try:
        package_hash = _save_upload(stream, zip_path, settings.max_upload_mb * MB)
        extract_zip(zip_path, target, limits)
    except UnsafeZipError:
        shutil.rmtree(target, ignore_errors=True)
        raise
    finally:
        zip_path.unlink(missing_ok=True)

    root = find_package_root(target)
    if root is None:
        check = {"result": "blocked", "summary": {}, "manifest": {}, "batfish_checked": False,
                 "issues": [{"severity": "error", "code": "no_manifest", "file": "",
                             "message": "The ZIP must contain exactly one manifest.json."}],
                 "note": "Static package check only. The configurations are read when the analysis runs."}
        root = target
    else:
        check = check_package(root)

    manifest = check.get("manifest") or {}
    fallback_name = PurePath(original_filename or "upload.zip").name[:200] or "upload.zip"
    snapshot = Snapshot(
        owner_id=user.id,
        uploaded_by=user.id,
        name=str(manifest.get("name") or fallback_name)[:200],
        company_label=(str(manifest["network_id"])[:200] if manifest.get("network_id") else None),
        synthetic=bool(manifest.get("synthetic")),
        format_version=str(manifest.get("schema_version") or "unknown"),
        captured_at=_parse_time(manifest.get("snapshot_at")),
        package_hash=package_hash,
        storage_path=root.relative_to(data_dir).as_posix(),
        status=check["result"],
        package_check=check,
    )
    db.add(snapshot)
    db.commit()
    return snapshot


# SECURITY: object-level access control. Someone who guesses another user's snapshot id gets the same answer as
# for an id that does not exist, so ids cannot be probed to find or read other people's networks.
def get_snapshot_for_user(db: Session, snapshot_id: int, user: User) -> Snapshot | None:
    """The ownership check used by every snapshot endpoint: owner or admin, nobody else."""
    snapshot = db.get(Snapshot, snapshot_id)
    if snapshot is None or (snapshot.owner_id != user.id and user.role != "admin"):
        return None
    return snapshot


def list_snapshots_for_user(db: Session, user: User) -> list[Snapshot]:
    query = select(Snapshot).order_by(Snapshot.uploaded_at.desc(), Snapshot.id.desc())
    if user.role != "admin":
        query = query.where(Snapshot.owner_id == user.id)
    return list(db.scalars(query))
