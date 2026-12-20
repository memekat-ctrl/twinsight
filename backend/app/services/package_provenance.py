"""Read a package's own account of how its configuration files were produced (transformations.json, schema 2).

A package may carry, next to its manifest, a `transformations.json` written by the package builder. Schema 2 describes
every configuration file that is NOT a complete device export: which recorded sources it was reconstructed from (file,
hash, kind), which source ranges were omitted and why, which values were redacted (secrets replaced by a marker) and a
line map from every retained line back to its source line. Nothing here changes any verdict or analysis: the file is
reported as it is, so a reader of the Compliance response or the package check can see that a configuration is a scoped
reconstruction and where its evidence comes from. A package without the file, or with schema 1 (the older omitted-ranges
format of the first physical-lab packages), gets no scope entry.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

FILE_NAME = "transformations.json"
SCHEMA_VERSION = 2
PROJECTION_MODEL_TYPES = frozenset({"scoped_ethernet_analysis_projection"})
SCOPED_MODEL_TYPE = "scoped_lab_configuration"
REDACTION_MARKER = "REDACTED_SECRET"
REDACTION_NOTE = ("a redacted value says only that the original held a secret here; it is never evidence that the "
                  "secret is absent, present, weak or strong")


def load(root: Path) -> dict[str, Any] | None:
    """The schema-2 document, or None when the package has none (or an older schema)."""
    path = Path(root) / FILE_NAME
    if not path.is_file():
        return None
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or doc.get("schema_version") != SCHEMA_VERSION or not isinstance(doc.get("files"), list):
        return None
    return doc


def config_scope(root: Path, config_file: str | None, doc: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """A compact, display-ready account of one configuration file's reconstruction, or None."""
    if not config_file:
        return None
    doc = load(root) if doc is None else doc
    if doc is None:
        return None
    entry = next((f for f in doc["files"] if isinstance(f, dict) and f.get("file") == config_file), None)
    if entry is None:
        return None
    omitted = [o for o in entry.get("omitted") or [] if isinstance(o, dict)]
    redactions = [r for r in entry.get("redactions") or [] if isinstance(r, dict)]
    reasons: dict[str, int] = {}
    for o in omitted:
        code = str(o.get("reason_code") or "unstated")
        reasons[code] = reasons.get(code, 0) + 1
    return {
        "label": str(doc.get("label") or entry.get("label") or ""),
        "sources": [{"id": s.get("id"), "file": s.get("file"), "sha256": s.get("sha256"), "kind": s.get("kind"), "collected": s.get("collected")}
                    for s in entry.get("sources") or [] if isinstance(s, dict)],
        "source_relationship": entry.get("source_relationship"),
        "retained_sections": [s.get("section") for s in entry.get("retained_sections") or [] if isinstance(s, dict)],
        "omitted_ranges": len(omitted),
        "omitted_by_reason": reasons,
        "redactions": [{"line": r.get("line"), "section": r.get("section"), "edit": r.get("edit"), "key": r.get("key")}
                       for r in redactions],
        "redaction_note": REDACTION_NOTE if redactions else None,
        "line_map": bool(entry.get("line_map")),
        "engine_copy_delta": entry.get("engine_copy_delta"),
        "provenance_file": doc.get("provenance_file"),
    }


def is_projection(asset: dict) -> bool:
    """An asset whose configuration file is declared to be an analysis projection (hardening lines removed on purpose)."""
    return str(asset.get("model_type") or "").strip().lower() in PROJECTION_MODEL_TYPES
