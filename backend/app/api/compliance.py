"""Compliance analysis: profiles, manual assessment of a twin version, and stored results.

Every endpoint needs a signed-in user who owns the snapshot (or an admin). Assessments are manual: a
version is "Not assessed" until someone runs one, and a newly applied version starts "Not assessed"
whatever its parent showed. Evidence text is read on request from the version's immutable package and
is only shown when the file still has the hash recorded at assessment time.
"""
from __future__ import annotations

import hashlib
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_csrf
from app.api.simulation import _ip
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.models import Asset, ComplianceAssessment, ComplianceResult, Snapshot, TwinVersion, User
from app.services import audit, package_provenance
from app.services.analysis import AnalysisError, Package
from app.services.compliance import catalog
from app.services.compliance.catalog import CatalogError, describe_profile, get_profile
from app.services.compliance.runner import assess_version, latest_assessment
from app.services.compliance.wording import SCOPE_NOTE, VERDICT_LABELS, correction_text, reason_text
from app.services.snapshots import get_snapshot_for_user
from app.services.twin import ensure_versions

router = APIRouter(tags=["compliance"])
NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Not found.")


def _version_for_user(db: Session, version_id: int, user: User) -> tuple[Snapshot, TwinVersion]:
    version = db.get(TwinVersion, version_id)
    snapshot = get_snapshot_for_user(db, version.snapshot_id, user) if version else None
    if version is None or snapshot is None:
        raise NOT_FOUND
    return snapshot, version


def _version_out(snapshot: Snapshot, version: TwinVersion) -> dict[str, Any]:
    return {"id": version.id, "number": version.number, "snapshot_id": snapshot.id,
            "active": snapshot.active_version_id == version.id}


def _historical(a: ComplianceAssessment | None) -> dict[str, Any] | None:
    if a is None:
        return None
    return {"id": a.id, "created_at": a.created_at, "profile_id": a.profile_id, "profile_version": a.profile_version,
            "summary": a.summary, "historical": True,
            "note": "An earlier completed assessment of this version. It is NOT current: the latest attempt failed."}


def _failed(db: Session, snapshot: Snapshot, version: TwinVersion, assessment: ComplianceAssessment,
            profile_id: str | None) -> dict[str, Any]:
    previous = latest_assessment(db, version.id, profile_id or assessment.profile_id, status="done")
    return {"status": "failed", "assessment": {"id": assessment.id, "created_at": assessment.created_at,
                                               "created_by": assessment.created_by, "status": assessment.status,
                                               "error": assessment.error, "profile_id": assessment.profile_id,
                                               "profile_version": assessment.profile_version,
                                               "reference_id": assessment.reference_id},
            "version": _version_out(snapshot, version),
            "reason": f"The latest assessment attempt of twin v{version.number} failed: {assessment.error}",
            "latest_success": _historical(previous), "note": SCOPE_NOTE}


def _for_version(db: Session, settings: Settings, snapshot: Snapshot, version: TwinVersion, profile_id: str | None) -> dict[str, Any]:
    """Newest attempt wins: done → results; failed → the failure (older successes only as history); none → Not assessed."""
    assessment = latest_assessment(db, version.id, profile_id)
    if assessment is None:
        return _not_assessed(snapshot, version, profile_id)
    if assessment.status != "done":
        return _failed(db, snapshot, version, assessment, profile_id)
    return present(db, settings, snapshot, version, assessment)


def _not_assessed(snapshot: Snapshot, version: TwinVersion, profile_id: str | None) -> dict[str, Any]:
    return {"status": "not_assessed", "assessment": None, "version": _version_out(snapshot, version),
            "reason": f"Twin v{version.number} has not been assessed" + (f" with profile {profile_id}" if profile_id else "")
                      + ". Assessments are run manually and never carried over from another version.",
            "profiles": [describe_profile(p) for p in catalog.profiles().values()], "note": SCOPE_NOTE}


def _evidence_reader(settings: Settings, snapshot: Snapshot, version: TwinVersion):
    package = Package(settings, snapshot, version.storage_path)
    cache: dict[str, tuple[str | None, list[str]]] = {}

    def read(config_file: str) -> tuple[str | None, list[str]]:
        if config_file not in cache:
            try:
                raw = package.path(config_file).read_bytes()
                cache[config_file] = (hashlib.sha256(raw).hexdigest(), raw.decode("utf-8", errors="replace").splitlines())
            except (AnalysisError, OSError):
                cache[config_file] = (None, [])
        return cache[config_file]
    return read


def _applied_profile(assessment: ComplianceAssessment) -> dict[str, Any] | None:
    """The profile AS APPLIED: the snapshot stored with the assessment, never the catalogue of today."""
    return assessment.profile_snapshot or None


def present(db: Session, settings: Settings, snapshot: Snapshot, version: TwinVersion,
            assessment: ComplianceAssessment) -> dict[str, Any]:
    profile_out = _applied_profile(assessment)
    applied_recs = {r["id"]: r for r in (profile_out or {}).get("recommendations", [])}
    applied_criteria = (profile_out or {}).get("criteria", {})
    current = catalog.profiles().get(assessment.profile_id)
    profile_note = None
    if profile_out is None:
        profile_note = "The profile applied to this assessment was not recorded; recommendation details are unavailable."
    elif current is None:
        profile_note = "The applied profile is no longer in the catalogue; details shown are the ones recorded at assessment time."
    elif int(current.get("version", 0)) != int(assessment.profile_version):
        profile_note = (f"Historical: assessed with profile version {assessment.profile_version}; the catalogue now holds "
                        f"version {current.get('version')}. Details shown are the ones recorded at assessment time.")
    rows = db.scalars(select(ComplianceResult).where(ComplianceResult.assessment_id == assessment.id)
                      .order_by(ComplianceResult.asset_id, ComplianceResult.id)).all()
    assets = {a.id: a for a in db.scalars(select(Asset).where(Asset.snapshot_id == snapshot.id))}
    read = _evidence_reader(settings, snapshot, version)
    package_root = Package(settings, snapshot, version.storage_path).root
    scopes = package_provenance.load(package_root)
    devices: dict[int, dict[str, Any]] = {}
    for row in rows:
        asset = assets.get(row.asset_id)
        if row.recommendation_id is None:
            params = dict(row.params or {})
            software = params.pop("software", None)
            devices[row.asset_id] = {
                "asset_id": asset.asset_key if asset else None, "name": asset.name if asset else None,
                "role": asset.role if asset else None, "status": row.verdict, "status_label": VERDICT_LABELS.get(row.verdict, row.verdict),
                "reason_code": row.reason_code, "reason": reason_text(row.reason_code, params), "software": software,
                "config_file": row.config_file, "config_sha256": row.config_sha256, "evidence_available": None,
                "parse_problems": params.get("parse_problems"), "results": [],
                # The package's own account of a reconstructed configuration (transformations.json schema 2), read from the
                # version's immutable package. Display is deferred to the next UI slice; the data travels with the response now.
                "config_scope": package_provenance.config_scope(package_root, row.config_file, scopes) if scopes else None}
            continue
        device = devices.setdefault(row.asset_id, {"asset_id": asset.asset_key if asset else None, "name": asset.name if asset else None,
                                                   "status": "assessed", "results": [], "config_file": None, "config_sha256": None})
        current_hash, lines = read(device["config_file"]) if device.get("config_file") else (None, [])
        available = bool(current_hash) and current_hash == device.get("config_sha256")
        device["evidence_available"] = available
        evidence = []
        for n in row.lines or []:
            text = lines[n - 1].strip() if available and 0 < n <= len(lines) else None
            evidence.append({"file": device["config_file"], "line": n, "text": text})
        rec = applied_recs.get(row.recommendation_id) or {"id": row.recommendation_id}
        device["results"].append({
            "recommendation": rec, "verdict": row.verdict, "verdict_label": VERDICT_LABELS.get(row.verdict, row.verdict),
            "reason_code": row.reason_code, "reason": reason_text(row.reason_code, row.params or {}), "params": row.params or {},
            "scope": row.scope, "evidence": evidence,
            "evidence_note": None if available else "The configuration file no longer matches the assessed copy; evidence text withheld.",
            "correction": correction_text(row.recommendation_id, row.verdict),
            "criteria": applied_criteria.get(row.recommendation_id)})
    return {"status": "assessed", "version": _version_out(snapshot, version),
            "assessment": {"id": assessment.id, "created_at": assessment.created_at, "created_by": assessment.created_by,
                           "status": assessment.status, "error": assessment.error, "profile": profile_out,
                           "profile_id": assessment.profile_id, "profile_version": assessment.profile_version,
                           "reference_id": assessment.reference_id, "summary": assessment.summary,
                           "app_version": assessment.app_version, "profile_note": profile_note},
            "devices": list(devices.values()), "note": SCOPE_NOTE}


@router.get("/compliance/profiles")
def list_profiles(user: User = Depends(get_current_user)) -> list[dict]:
    return [describe_profile(p) for p in catalog.profiles().values()]


@router.get("/versions/{version_id}/compliance")
def version_compliance(version_id: int, profile_id: str | None = Query(default=None), db: Session = Depends(get_db),
                       user: User = Depends(get_current_user), settings: Settings = Depends(get_settings)) -> dict:
    """The latest assessment ATTEMPT of THIS version (optionally for one profile): its results, its failure, or Not assessed."""
    snapshot, version = _version_for_user(db, version_id, user)
    return _for_version(db, settings, snapshot, version, profile_id)


@router.get("/snapshots/{snapshot_id}/compliance")
def active_version_compliance(snapshot_id: int, profile_id: str | None = Query(default=None), db: Session = Depends(get_db),
                              user: User = Depends(get_current_user), settings: Settings = Depends(get_settings)) -> dict:
    """Same, for the snapshot's ACTIVE twin version."""
    snapshot = get_snapshot_for_user(db, snapshot_id, user)
    if snapshot is None:
        raise NOT_FOUND
    version = ensure_versions(db, snapshot)
    return _for_version(db, settings, snapshot, version, profile_id)


@router.post("/versions/{version_id}/compliance", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_csrf)])
def run_assessment(version_id: int, request: Request, profile_id: str | None = Query(default=None),
                   db: Session = Depends(get_db), user: User = Depends(get_current_user),
                   settings: Settings = Depends(get_settings)) -> dict:
    """Assess this version's uploaded configuration text now (synchronous; pure Python, no engine)."""
    snapshot, version = _version_for_user(db, version_id, user)
    try:
        profile = get_profile(profile_id)
    except CatalogError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    assessment = assess_version(db, settings, snapshot, version, profile, user)
    audit.record(db, "compliance_assess", user_id=user.id, client_ip=_ip(request), target_type="twin_version",
                 target_id=version.id, details={"assessment_id": assessment.id, "profile_id": profile["id"],
                                                "status": assessment.status})
    if assessment.status != "done":
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT,
                            f"The assessment could not be completed: {assessment.error}")
    return present(db, settings, snapshot, version, assessment)


@router.get("/compliance/assessments/{assessment_id}")
def assessment_detail(assessment_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user),
                      settings: Settings = Depends(get_settings)) -> dict:
    assessment = db.get(ComplianceAssessment, assessment_id)
    if assessment is None:
        raise NOT_FOUND
    snapshot, version = _version_for_user(db, assessment.version_id, user)
    if assessment.status != "done":
        return _failed(db, snapshot, version, assessment, None)
    return present(db, settings, snapshot, version, assessment)


@router.get("/versions/{version_id}/compliance/history")
def history(version_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict]:
    """Every assessment attempt of this version, newest first (append-only)."""
    _snapshot, version = _version_for_user(db, version_id, user)
    rows = db.scalars(select(ComplianceAssessment).where(ComplianceAssessment.version_id == version.id)
                      .order_by(ComplianceAssessment.id.desc()))
    return [{"id": a.id, "created_at": a.created_at, "created_by": a.created_by, "status": a.status, "error": a.error,
             "profile_id": a.profile_id, "profile_version": a.profile_version, "reference_id": a.reference_id,
             "summary": a.summary} for a in rows]
