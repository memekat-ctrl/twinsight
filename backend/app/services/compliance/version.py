"""Which software a device runs, as far as the package says so.

Two sources, each kept with its provenance:
- observed: the `#config-version=<model>-<version>-FW-build…` header line in the configuration text;
- declared: the asset's `software` object in assets.json ({vendor, product, version, provenance}).
Nothing else is used. Role names, file names and hostnames never imply a vendor or a version.
"""
from __future__ import annotations

import re
from typing import Any

from app.services.compliance.fortios import is_fortios, parse_header

VERSION = re.compile(r"^\d+(\.\d+){0,3}$")
FORTINET = {"fortinet", "fortigate", "fortios"}
SUPPORTED_PRODUCTS = {"fortios", "fortigate"}        # the only product the FortiOS checks apply to


def version_tuple(version: str) -> tuple[int, ...] | None:
    if isinstance(version, str):
        asa = re.fullmatch(r"(\d+)\.(\d+)\((\d+)\)(\d*)", version.strip())
        if asa:
            return tuple(int(p or 0) for p in asa.groups())
    if not isinstance(version, str) or not VERSION.match(version.strip()):
        return None
    return tuple(int(p) for p in version.strip().split("."))


def declared_software(asset: dict) -> dict | None:
    software = asset.get("software")
    if not isinstance(software, dict):
        return None
    return {"vendor": str(software.get("vendor") or "") or None, "product": str(software.get("product") or "") or None,
            "version": str(software.get("version") or "") or None, "provenance": software.get("provenance")}


def is_fortinet(software: dict | None) -> bool | None:
    """True/False when the declaration names a vendor or product; None when it names neither."""
    if not software:
        return None
    names = {str(software.get(k) or "").lower() for k in ("vendor", "product")} - {""}
    if not names:
        return None
    return any(n in FORTINET or n.startswith("forti") for n in names)


def product_supported(software: dict | None) -> bool | None:
    """True when the declared product is FortiOS/FortiGate, False for any other named product (FortiManager,
    FortiAnalyzer, FortiSwitch … share a similar syntax but are not covered), None when no product is named."""
    if not software or not software.get("product"):
        return None
    return str(software["product"]).lower().replace(" ", "") in SUPPORTED_PRODUCTS


def resolve(text: str, asset: dict) -> dict[str, Any]:
    """Combine the header and the declaration.

    status: observed | declared | agree | conflict | unsupported_product | none
    vendor: "fortios" when either source says so and nothing contradicts it, else None
    """
    asa_headers = re.findall(r"^ASA Version ([^\s]+)\s*$", text, re.M)
    declared = declared_software(asset)
    declared_asa = bool(declared and str(declared.get("product") or "").lower() in {"asa", "cisco asa"})
    if asa_headers or declared_asa:
        observed = asa_headers[0] if len(asa_headers) == 1 else None
        out = {"status": "observed" if observed else "none", "vendor": "asa", "version": observed,
               "observed": {"version": observed, "line": next((i for i,l in enumerate(text.splitlines(),1) if l.startswith("ASA Version ")), None)} if observed else None,
               "declared": declared, "config_text_is_fortios": False}
        if len(asa_headers) != 1 or is_fortios(text):
            out.update(status="conflict", version=None, reason="ASA export header is missing, repeated, or mixed with FortiOS syntax")
        elif declared and ((declared.get("vendor") and str(declared["vendor"]).lower() not in {"cisco", "asa"}) or
                           (declared.get("product") and not declared_asa)):
            out.update(status="conflict", version=None, reason="declared vendor or product contradicts ASA export")
        elif declared and declared.get("version"):
            if version_tuple(observed) != version_tuple(declared["version"]):
                out.update(status="conflict", version=None, reason="ASA header and declared version differ")
            else:
                out["status"] = "agree"
        return out
    header = parse_header(text)
    text_is_fortios = is_fortios(text)
    declared_fortinet = is_fortinet(declared)
    out: dict[str, Any] = {"status": "none", "version": None, "vendor": None,
                           "observed": {"version": header["version"], "model": header["model"], "build": header["build"],
                                        "line": header["line"]} if header else None,
                           "declared": declared, "config_text_is_fortios": text_is_fortios}
    if declared_fortinet is not False and product_supported(declared) is False:   # Fortinet, but not FortiOS: similar syntax proves nothing
        out.update(status="unsupported_product", reason=f"declared product {declared['product']!r} is not FortiOS")
        return out
    # vendor consistency: the text shape and the declaration must not disagree
    if declared_fortinet is False and (text_is_fortios or header):
        out.update(status="conflict", reason="declared vendor is not Fortinet but the configuration text is FortiOS")
        return out
    if declared_fortinet and not text_is_fortios:
        out.update(status="conflict", reason="declared FortiOS but the configuration text is not a FortiOS export")
        return out
    if text_is_fortios or declared_fortinet:
        out["vendor"] = "fortios"
    observed_v = header["version"] if header else None
    declared_v = declared["version"] if declared and declared_fortinet else None
    if observed_v and declared_v:
        if version_tuple(observed_v) == version_tuple(declared_v):
            out.update(status="agree", version=observed_v)
        else:
            out.update(status="conflict", version=None,
                       reason=f"configuration header says {observed_v}, assets.json declares {declared_v}")
    elif observed_v:
        out.update(status="observed", version=observed_v)
    elif declared_v:
        out.update(status="declared", version=declared_v)
    return out


def in_range(version: str | None, applies_to: dict) -> bool | None:
    """None when the version cannot be compared."""
    v = version_tuple(version or "")
    low = version_tuple(str(applies_to.get("min_version") or ""))
    high = version_tuple(str(applies_to.get("max_version_exclusive") or ""))
    if v is None or low is None or high is None:
        return None
    return low <= v < high
