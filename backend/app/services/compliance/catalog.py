"""Benchmark references and assessment profiles, shipped as versioned JSON files outside any package.

A reference holds identifiers only (benchmark, version, recommendation id, short title, level, pages).
A profile selects recommendations from one reference, states the literal criteria the checks apply, and
has a `tailoring` object for organisation choices. Tailoring is not implemented in this phase: a profile
with any tailoring entry is refused, so no result can quietly differ from the literal benchmark reading.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

DATA_DIR = Path(__file__).resolve().parent / "data"
SUPPORTED_CHECKS = ("2.1.7", "2.1.9", "2.2.1", "2.2.2", "2.4.4", "2.4.5", "3.2")


class CatalogError(ValueError):
    pass


def _load_dir(folder: Path) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for path in sorted(folder.glob("*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or not doc.get("id"):
            raise CatalogError(f"{path.name}: needs an object with an 'id'.")
        if doc["id"] in out:
            raise CatalogError(f"{path.name}: duplicate id {doc['id']!r}.")
        out[doc["id"]] = doc
    return out


@lru_cache
def references() -> dict[str, dict]:
    return _load_dir(DATA_DIR / "references")


@lru_cache
def profiles() -> dict[str, dict]:
    found = _load_dir(DATA_DIR / "profiles")
    for profile in found.values():
        validate_profile(profile)
    return found


def validate_profile(profile: dict) -> None:
    ref = references().get(str(profile.get("reference")))
    if ref is None:
        raise CatalogError(f"Profile {profile.get('id')}: unknown reference {profile.get('reference')!r}.")
    if not isinstance(profile.get("version"), int):
        raise CatalogError(f"Profile {profile.get('id')}: needs an integer 'version'.")
    applies = profile.get("applies_to") or {}
    for key in ("vendor", "min_version", "max_version_exclusive"):
        if not applies.get(key):
            raise CatalogError(f"Profile {profile.get('id')}: applies_to.{key} is missing.")
    for rec in profile.get("recommendations") or []:
        if rec not in ref["recommendations"]:
            raise CatalogError(f"Profile {profile.get('id')}: {rec} is not in reference {ref['id']}.")
        from app.services.compliance.asa import SUPPORTED_CHECKS as ASA_CHECKS
        supported = ASA_CHECKS if applies["vendor"] == "asa" else SUPPORTED_CHECKS
        if rec not in supported:
            raise CatalogError(f"Profile {profile.get('id')}: no check is implemented for {rec}.")
        if rec not in (profile.get("criteria") or {}):
            raise CatalogError(f"Profile {profile.get('id')}: criteria for {rec} are missing.")
    if profile.get("tailoring"):
        raise CatalogError(f"Profile {profile.get('id')}: tailoring is not supported in this phase "
                           "(results would no longer be the literal benchmark reading).")
    _validate_firmware_verification(profile)


def _validate_firmware_verification(profile: dict) -> None:
    """A profile that applies a benchmark to firmware the benchmark does not target must carry, per recommendation, a
    verification record with status "verified" and at least one source document. Anything unverified may not be
    assessed: it belongs under not_assessed (with a reason), never in recommendations."""
    fv = profile.get("firmware_verification")
    if fv is None:
        return
    pid = profile.get("id")
    controls, skipped = fv.get("controls") or {}, fv.get("not_assessed") or {}
    if not fv.get("firmware") or not fv.get("method"):
        raise CatalogError(f"Profile {pid}: firmware_verification needs 'firmware' and 'method'.")
    for rec in profile.get("recommendations") or []:
        entry = controls.get(rec) or {}
        if entry.get("status") != "verified" or not entry.get("documents") or not entry.get("finding"):
            raise CatalogError(f"Profile {pid}: {rec} has no verified firmware compatibility record; it must not be assessed.")
        if rec in skipped:
            raise CatalogError(f"Profile {pid}: {rec} is both assessed and listed as not assessed.")
    for rec, reason in skipped.items():
        if not reason:
            raise CatalogError(f"Profile {pid}: not-assessed recommendation {rec} needs a reason.")


def get_profile(profile_id: str | None) -> dict:
    found = profiles()
    if profile_id is None:
        if len(found) == 1:
            return next(iter(found.values()))
        # Preserve the original API default for existing clients and stored workflows.
        if "cis-fgt-7.0.x-v1.4.1-subset" in found:
            return found["cis-fgt-7.0.x-v1.4.1-subset"]
        raise CatalogError("Choose an assessment profile.")
    if profile_id not in found:
        raise CatalogError(f"Unknown assessment profile {profile_id!r}.")
    return found[profile_id]


def reference_for(profile: dict) -> dict:
    return references()[profile["reference"]]


def recommendation(profile: dict, rec_id: str) -> dict[str, Any]:
    entry = reference_for(profile)["recommendations"][rec_id]
    return {"id": rec_id, **entry}


def describe_profile(profile: dict) -> dict[str, Any]:
    ref = reference_for(profile)
    return {"id": profile["id"], "version": profile["version"], "name": profile["name"],
            "applies_to": profile["applies_to"],
            "reference": {k: ref[k] for k in ("id", "publisher", "title", "version", "source", "target_technology", "note")},
            "recommendations": [recommendation(profile, r) for r in profile["recommendations"]],
            "criteria": profile["criteria"], "tailoring": profile.get("tailoring") or {},
            "firmware_verification": profile.get("firmware_verification")}
