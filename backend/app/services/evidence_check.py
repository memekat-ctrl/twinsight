"""Recorded evidence checks: service and interface records against their requirements.

Rules (from the handover):
- a missing record, or more than one record for the same thing, means UNKNOWN; never
  "stopped" or "down";
- a recorded state is reported as recorded at its time and source. It is not a live test,
  and no cause is guessed (a port recorded down could be a cable, hardware, or anything else).
"""
import ipaddress
from typing import Any


def _match(records: list[dict], **keys: Any) -> list[dict]:
    return [records[i] for i in _match_indexes(records, **keys)]


def _match_indexes(records: list[dict], **keys: Any) -> list[int]:
    """Positions (0-based, in the evidence file) of every record matching the keys."""
    return [i for i, r in enumerate(records)
            if all(str(r.get(k, "")).lower() == str(v).lower() for k, v in keys.items())]


def _recorded(rec: dict) -> dict:
    return {k: rec.get(k) for k in ("state", "listening", "protocol", "port", "admin_state", "oper_state",
                                    "observed_at", "source")}


def check_services(requirements: list[dict], records: list[dict]) -> dict[str, dict]:
    results = {}
    for q in requirements:
        indexes = _match_indexes(records, asset_id=q["asset_id"], service=q["service"])
        found = [records[i] for i in indexes]
        if len(found) != 1:
            why = "No record" if not found else f"{len(found)} records"
            results[q["id"]] = {"status": "unknown", "coverage": "recorded", "record": None, "record_index": None,
                                "matching_records": indexes,
                                "notes": [f"{why} for {q['asset_id']} {q['service']}: status unknown."]}
            continue
        original = found[0]
        projection = original.get("projection")
        rec = {**original, **projection, "observed_at": None} if projection else original
        problems = []
        if str(rec.get("state", "")).lower() != str(q["expected_state"]).lower():
            problems.append(f"recorded as {rec.get('state')}")
        if bool(rec.get("listening")) != bool(q["expected_listening"]):
            problems.append("not listening" if q["expected_listening"] else "listening unexpectedly")
        if (str(rec.get("protocol", "")).upper(), rec.get("port")) != (str(q["protocol"]).upper(), q["port"]):
            problems.append(f"recorded on {rec.get('protocol')}/{rec.get('port')}")
        results[q["id"]] = {"status": "fail" if problems else "pass", "coverage": "projected" if projection else "recorded",
                            "record": _recorded(rec), "record_index": indexes[0], "matching_records": indexes,
                            "original_record": _recorded(original),
                            "problems": problems,
                            "notes": ["Projected service recovery; pending fresh evidence. The recorded observation is unchanged."] if projection else []}
    return results


def check_interfaces(requirements: list[dict], records: list[dict]) -> dict[str, dict]:
    results = {}
    for q in requirements:
        indexes = _match_indexes(records, asset_id=q["asset_id"], interface=q["interface"])
        found = [records[i] for i in indexes]
        if len(found) != 1:
            why = "No record" if not found else f"{len(found)} records"
            results[q["id"]] = {"status": "unknown", "coverage": "recorded", "record": None, "record_index": None,
                                "matching_records": indexes,
                                "notes": [f"{why} for {q['asset_id']} {q['interface']}: status unknown."]}
            continue
        original = found[0]
        projection = original.get("projection")
        rec = {**original, **{k: v for k, v in projection.items() if k in ("admin_state", "oper_state", "source")},
               "observed_at": None} if projection else original
        problems = [f"{field.removeprefix('expected_')} recorded {rec.get(field.removeprefix('expected_'))}"
                    for field in ("expected_admin_state", "expected_oper_state")
                    if field in q and str(rec.get(field.removeprefix("expected_"), "")).lower() != str(q[field]).lower()]
        results[q["id"]] = {"status": "fail" if problems else "pass", "coverage": "projected" if projection else "recorded",
                            "record": _recorded(rec), "record_index": indexes[0], "matching_records": indexes,
                            "original_record": _recorded(original), "problems": problems,
                            "notes": ["Projected interface restoration; pending fresh evidence. The recorded observation is unchanged."]
                            if projection else []}
    return results


def _scope_covers(scope: dict, asset_id: str, asset: dict) -> bool:
    """A destination scope reaches the asset if it names it, or its network contains the asset's IP."""
    if scope.get("asset_id") == asset_id:
        return True
    try:
        return bool(asset.get("ip")) and ipaddress.ip_address(asset["ip"]) in ipaddress.ip_network(scope["prefix"], strict=False)
    except (KeyError, ValueError):
        return False


def _related_access(svc: dict, access: list[dict], scopes: dict, access_results: dict[str, dict],
                    assets_by_id: dict[str, dict]) -> dict[str, list[str]]:
    """Allowed access requirements that reach this service's asset on its protocol/port."""
    related: dict[str, list[str]] = {"pass": [], "fail": [], "unknown": []}
    asset = assets_by_id.get(svc["asset_id"], {})
    for q in access:
        if q["expected"] != "allow" or q["id"] not in access_results:
            continue
        to_asset = any(_scope_covers(scopes.get(d, {}), svc["asset_id"], asset) for d in q["destinations"])
        protocol_ok = q["ip_protocols"] == "any" or str(svc["protocol"]).upper() in q["ip_protocols"]
        port_ok = q["destination_ports"] == "any" or svc["port"] in q["destination_ports"]
        if to_asset and protocol_ok and port_ok:
            related[access_results[q["id"]]["status"]].append(q["id"])
    return related


def _when(rec: dict) -> str:
    return f"at {rec.get('observed_at')} (source: {rec.get('source')})"


def evidence_findings(service_reqs: list[dict], service_results: dict[str, dict],
                      interface_reqs: list[dict], interface_results: dict[str, dict],
                      access: list[dict], access_results: dict[str, dict], scopes: dict,
                      assets_by_id: dict[str, dict]) -> list[dict]:
    findings = []
    for q in service_reqs:
        result = service_results[q["id"]]
        if result["status"] != "fail":
            continue
        rec, asset = result["record"], assets_by_id.get(q["asset_id"], {})
        name = asset.get("display_name", q["asset_id"])
        related = _related_access(q, access, scopes, access_results, assets_by_id)
        if related["fail"]:
            network = (f" The network path also fails ({', '.join(related['fail'])}): these are separate problems, "
                       "and fixing one will not restore access on its own.")
        elif related["pass"]:
            network = (f" Network paths to {name} on {q['protocol']}/{q['port']} pass ({', '.join(related['pass'])}), "
                       "so this is a service problem, not a network problem.")
        else:
            network = ""
        findings.append({"type": "service_stopped", "node": asset.get("batfish_node"), "grouping_key": None,
                         "title": "Service recorded as not running",
                         "summary": (f"{q['id']}: {name} {q['service']} service ({q['protocol']}/{q['port']}) was "
                                     f"{' and '.join(result['problems'])} {_when(rec)}.{network}"),
                         "evidence": {"requirement_codes": [q["id"]], "record": rec, "problems": result["problems"],
                                      "related_access": related}})
    for q in interface_reqs:
        result = interface_results[q["id"]]
        if result["status"] != "fail":
            continue
        rec, asset = result["record"], assets_by_id.get(q["asset_id"], {})
        name = asset.get("display_name", q["asset_id"])
        findings.append({"type": "interface_recorded_down", "node": asset.get("batfish_node"), "grouping_key": None,
                         "title": "Interface recorded down",
                         "summary": (f"{q['id']}: {name} {q['interface']} was {' and '.join(result['problems'])} "
                                     f"{_when(rec)}. This is a recorded observation; its cause is not inferred."),
                         "evidence": {"requirement_codes": [q["id"]], "record": rec, "problems": result["problems"]}})
    return findings
