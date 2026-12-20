"""Assess one twin version against one profile and store the outcome.

Reads the version's own package (the upload for version 0, the applied copy for later versions) through
`Package`, exactly like the analysis does — never a staged or edited copy. Pure Python; no engine. Every
device gets a scope row first (assessed / not assessed, with the software source and the reason) and
only assessed devices get one result per recommendation in the profile.
"""
from __future__ import annotations

import hashlib
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import __version__
from app.core.config import Settings
from app.models import Asset, ComplianceAssessment, ComplianceResult, Snapshot, TwinVersion, User
from app.services.analysis import AnalysisError, Package, ensure_inventory
from app.services.compliance import version as software
from app.services.compliance.catalog import describe_profile, reference_for
from app.services.compliance.checks import run_check
from app.services.compliance.fortios import parse

VERDICTS = ("pass", "fail", "unknown", "not_applicable")


def is_endpoint_standin(asset: dict) -> bool:
    """Endpoint stand-ins are hosts described by placeholder configurations (the app already treats an asset
    with an `ip` as an endpoint); a `model_type` naming a stand-in is honoured too. Never assessed as devices."""
    model_type = str(asset.get("model_type") or "").lower().replace("-", "_")
    return bool(asset.get("ip")) or "standin" in model_type or "stand_in" in model_type


def device_scope(asset: dict, text: str, profile: dict) -> dict[str, Any]:
    """Decide whether the profile applies to this device. Returns {"status": assessed|not_assessed,
    "reason_code", "params", "software"}; the software dict keeps both sources and their provenance."""
    if is_endpoint_standin(asset):
        return {"status": "not_assessed", "reason_code": "endpoint_standin", "params": {}, "software": None}
    info = software.resolve(text, asset)
    params: dict[str, Any] = {"version_status": info["status"], "version": info["version"], "software_label": "Cisco ASA" if info["vendor"] == "asa" else "FortiOS", "profile_vendor": profile["applies_to"]["vendor"]}
    if info["status"] == "unsupported_product":
        return {"status": "not_assessed", "reason_code": "product_not_covered",
                "params": {**params, "product": (info.get("declared") or {}).get("product")}, "software": info}
    if info["status"] == "conflict":
        code = "vendor_conflict" if "vendor" in str(info.get("reason", "")) or "export" in str(info.get("reason", "")) else "version_conflict"
        return {"status": "not_assessed", "reason_code": code, "params": {**params, "detail": info.get("reason")}, "software": info}
    if info["vendor"] is None:
        declared = info.get("declared") or {}
        code = "vendor_not_covered" if (declared.get("vendor") or declared.get("product")) else "no_vendor_information"
        return {"status": "not_assessed", "reason_code": code, "params": params, "software": info}
    if info["vendor"] != str(profile["applies_to"]["vendor"]).lower():
        return {"status": "not_assessed", "reason_code": "vendor_not_covered", "params": params, "software": info}
    if not info["version"]:
        return {"status": "not_assessed", "reason_code": "version_unknown", "params": params, "software": info}
    covered = software.in_range(info["version"], profile["applies_to"])
    if covered is None:
        return {"status": "not_assessed", "reason_code": "version_unreadable", "params": params, "software": info}
    if not covered:
        return {"status": "not_assessed", "reason_code": "version_not_covered",
                "params": {**params, "min_version": profile["applies_to"]["min_version"],
                           "max_version_exclusive": profile["applies_to"]["max_version_exclusive"]}, "software": info}
    return {"status": "assessed", "reason_code": "assessed", "params": params, "software": info}


def assess_device(asset: dict, text: str, profile: dict) -> dict[str, Any]:
    """Pure function used by the runner and by tests: scope decision plus per-recommendation results."""
    scope = device_scope(asset, text, profile)
    results: list[dict] = []
    if scope["status"] == "assessed":
        if profile["applies_to"]["vendor"] == "asa":
            from app.services.compliance.asa import run_check as asa_check
            for rec_id in profile["recommendations"]:
                results.append({"recommendation_id": rec_id, **asa_check(rec_id, text, profile["criteria"][rec_id]).as_dict()})
        else:
            config = parse(text)
            for rec_id in profile["recommendations"]:
                results.append({"recommendation_id": rec_id, **run_check(rec_id, config, profile["criteria"][rec_id]).as_dict()})
            scope["params"] = {**scope["params"], "parse_problems": len(config.problems),
                               "structural_problems": len(config.structural_problems)}
    return {"scope": scope, "results": results}


def summarise(devices: list[dict]) -> dict[str, Any]:
    counts = {v: 0 for v in VERDICTS}
    assessed = not_assessed = 0
    for d in devices:
        if d["scope"]["status"] == "assessed":
            assessed += 1
            for r in d["results"]:
                counts[r["verdict"]] += 1
        else:
            not_assessed += 1
    return {"verdicts": counts, "devices_assessed": assessed, "devices_not_assessed": not_assessed,
            "recommendations": None}


def assess_version(db: Session, settings: Settings, snapshot: Snapshot, version: TwinVersion, profile: dict,
                   user: User) -> ComplianceAssessment:
    reference = reference_for(profile)
    assessment = ComplianceAssessment(snapshot_id=snapshot.id, version_id=version.id, profile_id=profile["id"],
                                      profile_version=int(profile["version"]), reference_id=reference["id"],
                                      created_by=user.id, status="running", app_version=__version__,
                                      profile_snapshot=describe_profile(profile))
    db.add(assessment)
    db.flush()
    try:
        package = Package(settings, snapshot, version.storage_path)
        assets = package.json("assets_file", "assets.json")["assets"]
        requirements = package.json("requirements_file", "requirements.json")
        assets_by_node, _ = ensure_inventory(db, snapshot, assets, requirements.get("access") or [],
                                             requirements.get("services") or [], requirements.get("interfaces") or [])
        devices: list[dict] = []
        for asset in assets:
            row: Asset | None = assets_by_node.get(str(asset["batfish_node"]).lower())
            if row is None:
                continue
            try:
                raw = package.path(asset["config_file"]).read_bytes()
                text = raw.decode("utf-8", errors="replace")
            except (AnalysisError, OSError) as exc:
                outcome = {"scope": {"status": "not_assessed", "reason_code": "config_unreadable",
                                     "params": {"detail": exc.__class__.__name__}, "software": None}, "results": []}
                digest = None
            else:
                outcome = assess_device(asset, text, profile)
                digest = hashlib.sha256(raw).hexdigest()
            devices.append(outcome)
            scope = outcome["scope"]
            db.add(ComplianceResult(assessment_id=assessment.id, asset_id=row.id, recommendation_id=None,
                                    verdict=scope["status"], reason_code=scope["reason_code"],
                                    params={**scope["params"], "software": scope["software"]}, lines=None, scope=None,
                                    config_file=asset["config_file"], config_sha256=digest))
            for r in outcome["results"]:
                db.add(ComplianceResult(assessment_id=assessment.id, asset_id=row.id, recommendation_id=r["recommendation_id"],
                                        verdict=r["verdict"], reason_code=r["reason_code"], params=r["params"],
                                        lines=r["lines"], scope=r["scope"]))
        summary = summarise(devices)
        summary["recommendations"] = list(profile["recommendations"])
        assessment.summary = summary
        assessment.status = "done"
    except Exception as exc:  # nothing partial is kept; a failed row records that the attempt happened
        db.rollback()
        assessment = ComplianceAssessment(snapshot_id=snapshot.id, version_id=version.id, profile_id=profile["id"],
                                          profile_version=int(profile["version"]), reference_id=reference["id"],
                                          created_by=user.id, status="failed", app_version=__version__,
                                          profile_snapshot=describe_profile(profile),
                                          error=f"{exc.__class__.__name__}: {exc}"[:500])
        db.add(assessment)
    db.commit()
    return assessment


def latest_assessment(db: Session, version_id: int, profile_id: str | None = None,
                      status: str | None = None) -> ComplianceAssessment | None:
    """The newest attempt for this version (any status unless `status` is given). A failed newest attempt is
    returned as such; callers must never present an older success as current."""
    stmt = select(ComplianceAssessment).where(ComplianceAssessment.version_id == version_id)
    if profile_id:
        stmt = stmt.where(ComplianceAssessment.profile_id == profile_id)
    if status:
        stmt = stmt.where(ComplianceAssessment.status == status)
    return db.scalar(stmt.order_by(ComplianceAssessment.id.desc()))
