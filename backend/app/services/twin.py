"""The working twin: versions of one snapshot's package, applied repairs, rollback and downloads.

Version 0 is the uploaded package. "Apply to twin" turns a validated, simulated candidate (built on the ACTIVE
version) into a new read-only version and starts a fresh analysis of it. Every page then uses the active version's
analysis; while that analysis runs (or if it fails) there are no current results, so an older version's results are
never shown as current. Nothing is deleted: rollback moves the active pointer, and branches are kept.
"""
import io
import shutil
import uuid
import zipfile
from pathlib import Path
from typing import Any

from sqlalchemy import and_, or_, select, update
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models import AnalysisRun, Candidate, Snapshot, TwinVersion, User


class TwinError(Exception):
    pass


def lock_snapshot(db: Session, snapshot: Snapshot) -> None:
    """Take a database write lock before checking state, including across worker processes.

    SQLite serializes writers; row-locking databases lock this snapshot's row.
    The no-op update also works when the caller already opened a read transaction.
    """
    db.execute(update(Snapshot).where(Snapshot.id == snapshot.id)
               .values(active_version_id=Snapshot.active_version_id)
               .execution_options(synchronize_session=False))
    db.refresh(snapshot)


def ensure_versions(db: Session, snapshot: Snapshot, *, commit: bool = True) -> TwinVersion:
    """The snapshot's active version, creating version 0 (the upload) the first time."""
    if snapshot.active_version_id:
        version = db.get(TwinVersion, snapshot.active_version_id)
        if version is not None:
            return version
    v0 = db.scalar(select(TwinVersion).where(TwinVersion.snapshot_id == snapshot.id, TwinVersion.number == 0))
    if v0 is None:
        v0 = TwinVersion(snapshot_id=snapshot.id, number=0, storage_path=snapshot.storage_path, created_by=snapshot.uploaded_by)
        db.add(v0)
        db.flush()
    snapshot.active_version_id = v0.id
    db.flush()
    if commit:
        db.commit()
    return v0


def in_version(version: TwinVersion):
    """SQL condition: runs of this version (runs made before versions existed belong to version 0)."""
    if version.number == 0:
        return or_(AnalysisRun.version_id == version.id, AnalysisRun.version_id.is_(None))
    return AnalysisRun.version_id == version.id


def version_of_run(db: Session, run: AnalysisRun) -> TwinVersion | None:
    if run.version_id:
        return db.get(TwinVersion, run.version_id)
    return db.scalar(select(TwinVersion).where(TwinVersion.snapshot_id == run.snapshot_id, TwinVersion.number == 0))


def run_storage_path(db: Session, run: AnalysisRun) -> str | None:
    """The package a run analyses: a candidate run its candidate copy; an original run its version's package."""
    if run.candidate_id:
        candidate = db.get(Candidate, run.candidate_id)
        return candidate.storage_path if candidate else None
    version = db.get(TwinVersion, run.version_id) if run.version_id else None
    return version.storage_path if version else None


def apply_candidate(db: Session, settings: Settings, candidate: Candidate, user: User) -> tuple[TwinVersion, AnalysisRun]:
    from app.services.analysis import create_run  # local import: avoids a cycle at startup

    target = None
    try:
        snapshot = db.get(Snapshot, candidate.snapshot_id)
        lock_snapshot(db, snapshot)
        active = ensure_versions(db, snapshot, commit=False)
        busy = db.scalar(select(AnalysisRun).where(AnalysisRun.snapshot_id == snapshot.id,
                                                   AnalysisRun.status.in_(("queued", "running"))))
        if busy is not None:
            raise TwinError("An analysis is running; wait for it to finish before applying a candidate.")
        # FLOW: Apply is a deliberate user action with three conditions: the candidate passed validation, it has a
        # finished simulation, and it was built on the version that is still active. The comparison verdict informs
        # the user but does not block Apply.
        if candidate.validation != "valid":
            raise TwinError("This candidate was rejected by validation, so it cannot be applied.")
        sim = db.scalar(select(AnalysisRun).where(AnalysisRun.candidate_id == candidate.id, AnalysisRun.status == "done")
                        .order_by(AnalysisRun.id.desc()))
        if sim is None:
            raise TwinError("Simulate this candidate and review the results before applying it to the twin.")
        base = db.get(AnalysisRun, candidate.base_run_id)
        base_version = version_of_run(db, base)
        if base_version is None or base_version.id != active.id:
            raise TwinError(f"This candidate was built on v{base_version.number if base_version else 0}; the twin is now at "
                            f"v{active.number}. Propose and simulate it again against v{active.number}.")
        data_dir = Path(settings.data_dir).resolve()
        target = data_dir / "versions" / uuid.uuid4().hex / "package"
        shutil.copytree(data_dir / candidate.storage_path, target)   # the version's own read-only copy
        number = (max(v.number for v in db.scalars(select(TwinVersion).where(TwinVersion.snapshot_id == snapshot.id))) + 1)
        version = TwinVersion(snapshot_id=snapshot.id, number=number, parent_id=active.id, candidate_id=candidate.id,
                              storage_path=target.relative_to(data_dir).as_posix(), created_by=user.id)
        db.add(version)
        db.flush()
        snapshot.active_version_id = version.id
        db.flush()
        run = create_run(db, snapshot, user, commit=False)                          # a FRESH analysis of the new version
        db.commit()
        return version, run
    except Exception:
        db.rollback()
        if target is not None and target.exists():
            shutil.rmtree(target)  # only this operation's new UUID staging copy
        raise



# FLOW: Rollback changes one pointer. No package is copied, restored or deleted, so the version that was rolled
# back from stays stored and can be made active again.
def activate(db: Session, snapshot: Snapshot, version: TwinVersion) -> TwinVersion:
    """Rollback (or forward): only the active pointer moves; every version stays."""
    if version.snapshot_id != snapshot.id:
        raise TwinError("That version belongs to another snapshot.")
    lock_snapshot(db, snapshot)
    busy = db.scalar(select(AnalysisRun).where(AnalysisRun.snapshot_id == snapshot.id,
                                               AnalysisRun.status.in_(("queued", "running"))))
    if busy is not None:
        raise TwinError("An analysis is running; wait for it to finish before switching versions.")
    snapshot.active_version_id = version.id
    db.commit()
    return version


def describe(db: Session, snapshot: Snapshot, version: TwinVersion) -> dict[str, Any]:
    latest = db.scalar(select(AnalysisRun).where(AnalysisRun.snapshot_id == snapshot.id, AnalysisRun.kind == "original",
                                                 in_version(version)).order_by(AnalysisRun.id.desc()))
    return {"id": version.id, "number": version.number, "parent_id": version.parent_id, "candidate_id": version.candidate_id,
            "created_at": version.created_at, "active": snapshot.active_version_id == version.id,
            "latest_run": {"id": latest.id, "status": latest.status} if latest else None}


def list_versions(db: Session, snapshot: Snapshot) -> list[dict[str, Any]]:
    ensure_versions(db, snapshot)
    versions = db.scalars(select(TwinVersion).where(TwinVersion.snapshot_id == snapshot.id).order_by(TwinVersion.number))
    return [describe(db, snapshot, v) for v in versions]


def package_zip(settings: Settings, version: TwinVersion) -> bytes:
    """The version's package as a zip, exactly as stored."""
    root = (Path(settings.data_dir).resolve() / version.storage_path).resolve()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        for path in sorted(root.rglob("*")):
            if path.is_file():
                z.write(path, path.relative_to(root).as_posix())
    return buffer.getvalue()


TEXT_SUFFIXES = (".cfg", ".conf", ".txt", ".json", ".csv", ".md", ".yaml", ".yml")


def analysis_state(run: AnalysisRun | None) -> str:
    """ready | updating | verification_unavailable | not_analysed, from the LATEST attempt only."""
    if run is None:
        return "not_analysed"
    if run.status in ("queued", "running"):
        return "updating"
    return "ready" if run.status == "done" else "verification_unavailable"


def pass_counts(db: Session, run_id: int) -> dict[str, int]:
    """Confirmed passes and PROJECTED passes are counted separately (never merged)."""
    from app.models import RequirementResult
    rows = db.scalars(select(RequirementResult).where(RequirementResult.run_id == run_id)).all()
    return {"passed": sum(1 for r in rows if r.status == "pass" and r.coverage != "projected"),
            "projected_passes": sum(1 for r in rows if r.status == "pass" and r.coverage == "projected"),
            "failed": sum(1 for r in rows if r.status == "fail"),
            "unknown": sum(1 for r in rows if r.status == "unknown")}


def _package_files(settings: Settings, version: TwinVersion) -> dict[str, str]:
    root = (Path(settings.data_dir).resolve() / version.storage_path).resolve()
    out = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.suffix.lower() in TEXT_SUFFIXES:
            try:
                out[path.relative_to(root).as_posix()] = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
    return out


def compare_versions(db: Session, settings: Settings, snapshot: Snapshot, a: TwinVersion, b: TwinVersion) -> dict[str, Any]:
    """Two versions side by side: the configuration diff (always available) and, only when BOTH versions' latest
    analysis attempts completed, the requirement comparison. A version that is updating / failed / blocked shows its
    verification state; older results are never substituted."""
    from app.services.simulation import _coverages, _diff, _results, categorize, with_provenance
    sides = {}
    for label, v in (("from", a), ("to", b)):
        run = db.scalar(select(AnalysisRun).where(AnalysisRun.snapshot_id == snapshot.id, AnalysisRun.kind == "original",
                                                  in_version(v)).order_by(AnalysisRun.id.desc()))
        state = analysis_state(run)
        sides[label] = {"version": describe(db, snapshot, v), "run": {"id": run.id, "status": run.status} if run else None,
                        "state": state, "counts": pass_counts(db, run.id) if state == "ready" else None}
    fa, fb = _package_files(settings, a), _package_files(settings, b)
    files = []
    for rel in sorted(set(fa) | set(fb)):
        if fa.get(rel) != fb.get(rel):
            files.append({"file": rel, "change": "added" if rel not in fa else "removed" if rel not in fb else "changed",
                          "diff": _diff(rel, fa.get(rel, ""), fb.get(rel, ""))})
    out: dict[str, Any] = {"snapshot_id": snapshot.id, **sides, "files": files, "requirements": None, "groups": None, "note": None}
    if sides["from"]["state"] == "ready" and sides["to"]["state"] == "ready":
        a_id, b_id = sides["from"]["run"]["id"], sides["to"]["run"]["id"]
        rows, groups = categorize(_results(db, a_id), _results(db, b_id), [])
        out.update(requirements=with_provenance(rows, _coverages(db, a_id), _coverages(db, b_id)), groups=groups)
    else:
        waiting = [f"v{sides[k]['version']['number']} ({sides[k]['state'].replace('_', ' ')})" for k in ("from", "to") if sides[k]["state"] != "ready"]
        out["note"] = ("Requirement comparison unavailable: " + " and ".join(waiting) +
                       ". Older results are not used instead. The configuration diff is still shown.")
    return out
