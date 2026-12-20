"""Interactive path test on an analysed snapshot: one modelled forward flow, with hop evidence.

Results never claim more than Batfish showed: "accepted", "failed" (with the dispositions and,
for a firewall deny, the deciding policy), or "unknown" when Batfish could not test the flow.
"""
from typing import Any

from app.services import management
from app.services.plain import plain_text
from app.services.batfish_gateway import BatfishQueryError
from app.services.diagnosis import _decision_hop, lookup_policy

NOTE = "Modelled forward flow in this run's snapshot. Not a live test; return traffic is not checked."


class PathTestError(ValueError):
    pass


def resolve_endpoint(assets: list[dict], key: str) -> dict:
    asset = next((a for a in assets if a["id"] == key), None)
    if asset is None:
        raise PathTestError(f"Unknown device: {key}")
    if not asset.get("ip"):
        raise PathTestError(f"{asset['display_name']} has no host address to send traffic from or to.")
    return asset


def _device_ips(gateway, assets: list[dict]) -> dict[str, str]:
    """Addresses of the network devices themselves, from the run's interface table (empty when unavailable)."""
    try:
        rows = gateway.question("interfaceProperties", excludeShutInterfaces=False)
    except Exception:
        return {}
    return management.device_addresses(rows or [], assets)


def run_path_test(gateway, assets: list[dict], source: str, destination: str, protocol: str,
                  port: int | None) -> dict[str, Any]:
    src, dst = resolve_endpoint(assets, source), resolve_endpoint(assets, destination)
    if src["id"] == dst["id"]:
        raise PathTestError("Source and destination must be different devices.")
    start = str(src["batfish_node"]).lower()
    flow = {"source": {"id": src["id"], "name": src["display_name"], "ip": src["ip"]},
            "destination": {"id": dst["id"], "name": dst["display_name"], "ip": dst["ip"]},
            "protocol": protocol, "port": port, "start": start}
    try:
        traces = gateway.reachability(src["ip"], dst["ip"], start, protocol, port)
    except BatfishQueryError as exc:
        return {"flow": flow, "outcome": "unknown", "dispositions": [], "hops": [], "decision": None,
                "reason": plain_text(f"The analysis could not test this flow: {exc.message}"), "note": NOTE}
    dispositions = sorted({t["disposition"] for t in traces})
    if not traces:
        return {"flow": flow, "outcome": "unknown", "dispositions": [], "hops": [], "decision": None,
                "reason": "The analysis returned no result for this flow.", "note": NOTE}
    accepted = dispositions == ["ACCEPTED"]
    shown = next((t for t in traces if t["disposition"] != "ACCEPTED"), traces[0])
    decision = None
    # The deciding filter step of THIS trace: the deny for a failed flow, the permit for an accepted one. Its policy is
    # looked up for exactly this flow at exactly that point (same run); when it cannot be identified, policy_id stays
    # None and the decision says so — it is never borrowed from a related finding.
    effect = "permitted" if accepted else "denied"
    point = _decision_hop(shown, {"PERMITTED"} if accepted else {"DENIED"})
    if point:
        policy = lookup_policy(gateway, point, {"src": src["ip"], "dst": dst["ip"], "protocol": protocol, "port": port})
        decision = {"device": point["node"], "input_interface": point["input_interface"],
                    "output_interface": point["output_interface"], "policy_id": policy["policy_id"],
                    "policy_name": policy["policy_name"], "action": policy["action"],
                    "routes": point["routes"], "effect": effect,
                    "verified_for": {"src": src["ip"], "dst": dst["ip"], "protocol": protocol, "port": port, "start": start},
                    # Additive (evidence-preservation 1): the exact filter step and how its rule was looked up.
                    # `effect` comes from the trace; the lookup can only name or fail to name the rule.
                    "filter": point["filter"], "filter_type": point["filter_type"] or None,
                    "line": (policy.get("lookup") or {}).get("line"),
                    "packet_checked": (policy.get("lookup") or {}).get("packet_checked"),
                    "lookup": policy.get("lookup")}
    result = {"flow": flow, "outcome": "accepted" if accepted else "failed", "dispositions": dispositions,
              "hops": shown["hops"], "trace_text": shown["text"], "traces_found": len(traces),
              "decision": decision, "reason": None, "note": NOTE, "limitation": None}
    # The destination is a network device itself: delivery is modelled, management-service acceptance is not, so a
    # delivered management-service flow is reported as not decided (never "accepted") with the reason spelled out.
    limitation = management.path_limitation(dst["ip"], protocol, port, _device_ips(gateway, assets))
    if limitation:
        result["limitation"] = limitation
        result["note"] = NOTE + " " + limitation["text"]
        if limitation["kind"] == "management_service" and accepted:
            result["outcome"], result["reason"] = "unknown", limitation["text"]
    return result
