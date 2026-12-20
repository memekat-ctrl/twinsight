"""Traffic that ends at a network device itself (services/management.py): identified only by explicit evidence (the
device's own interface addresses in the run + the requirement's protocol/port), never presented as verified management
access, ping and routing protocols untouched, intent decides what delivery can settle."""
import pytest

from app.services import management
from app.services.path_test import run_path_test
from app.services.package_check import check_package
from app.services.requirements_check import build_scope_hosts, check_requirement
from tests.fakes import ScriptedBatfish, firewall_trace
from tests.package_factory import package_files, write_tree

ASSETS = [
    {"id": "ops-pc", "display_name": "OPS-PC", "batfish_node": "ops-pc", "config_file": "c/ops.cfg", "interfaces": ["Gi0/0"], "ip": "10.7.7.10", "prefix_length": 24},
    {"id": "core-fgt", "display_name": "CORE-FGT", "batfish_node": "core-fgt", "config_file": "c/fw.cfg", "interfaces": ["port1", "port2"], "role": "firewall"},
    {"id": "wan-rtr", "display_name": "WAN-RTR", "batfish_node": "wan-rtr", "config_file": "c/r.cfg", "interfaces": ["Gi0/1"], "role": "router"},
]
ROWS = [
    {"Interface": "ops-pc[Gi0/0]", "Primary_Address": "10.7.7.10/24", "All_Prefixes": ["10.7.7.10/24"]},
    {"Interface": "core-fgt[port1]", "Primary_Address": "203.0.113.9/24", "All_Prefixes": ["203.0.113.9/24"]},
    {"Interface": "core-fgt[port2]", "Primary_Address": "10.7.7.1/24", "All_Prefixes": ["10.7.7.1/24", "10.7.7.2/24"]},
    {"Interface": "wan-rtr[Gi0/1]", "Primary_Address": "203.0.113.1/24", "All_Prefixes": None},
]
SCOPES = {"ops": {"asset_id": "ops-pc", "prefix": "10.7.7.10/32"},
          "fw-inside": {"asset_id": "core-fgt", "address": "10.7.7.1"},
          "fw-wrong": {"asset_id": "core-fgt", "address": "10.9.9.9"},
          "fw-noaddr": {"asset_id": "core-fgt"},
          "rtr": {"asset_id": "wan-rtr", "address": "203.0.113.1"}}


def req(code, dst, expected, protocol="TCP", port=443, intent=None, src="ops"):
    q = {"id": code, "sources": [src], "destinations": [dst], "ip_protocols": [protocol],
         "destination_ports": "any" if port is None else [port], "expected": expected, "enforced_by": []}
    if intent:
        q["intent"] = intent
    return q


def engine(disposition="ACCEPTED"):
    return ScriptedBatfish(lambda src, dst, start, protocol, port: [firewall_trace(disposition, action="PERMITTED" if disposition == "ACCEPTED" else "DENIED")])


def test_device_addresses_come_from_network_devices_only():
    addresses = management.device_addresses(ROWS, ASSETS)
    assert addresses == {"203.0.113.9": "core-fgt", "10.7.7.1": "core-fgt", "10.7.7.2": "core-fgt", "203.0.113.1": "wan-rtr"}
    assert "10.7.7.10" not in addresses                      # an endpoint's address is host traffic


@pytest.mark.parametrize("dst,protocol,port,expected", [
    ("10.7.7.10", "TCP", 443, None),                        # host: ordinary transit traffic
    ("10.7.7.1", "ICMP", None, None),                        # ping to a device: untouched
    ("10.7.7.1", "TCP", 443, ("management_service", "HTTPS")),
    ("10.7.7.1", "TCP", 22, ("management_service", "SSH")),
    ("10.7.7.1", "UDP", 161, ("management_service", "SNMP")),
    ("203.0.113.1", "TCP", 179, ("device_terminated", None)),   # BGP to a router: no relabelling, note only
    ("203.0.113.1", "UDP", 500, ("device_terminated", None)),
])
def test_classification_uses_the_catalogue_and_leaves_ping_and_routing_alone(dst, protocol, port, expected):
    c = management.classify(dst, protocol, port, management.device_addresses(ROWS, ASSETS))
    assert (None if c is None else (c["kind"], c["service"])) == expected


def test_scope_hosts_accept_an_explicit_device_target_and_refuse_a_wrong_or_missing_address():
    hosts = build_scope_hosts(SCOPES, ASSETS, ROWS)
    [fw] = hosts["fw-inside"]["hosts"]
    assert (fw.ip, fw.device, fw.start, fw.label) == ("10.7.7.1", "core-fgt", "", "CORE-FGT (10.7.7.1)")
    assert hosts["fw-wrong"]["hosts"] == [] and "not an address of CORE-FGT" in hosts["fw-wrong"]["note"]
    assert hosts["fw-noaddr"]["hosts"] == [] and "give the address" in hosts["fw-noaddr"]["note"]
    assert hosts["ops"]["hosts"][0].device is None


def _run(q, disposition="ACCEPTED"):
    hosts = build_scope_hosts(SCOPES, ASSETS, ROWS)
    return check_requirement(engine(disposition), q, hosts, management.device_addresses(ROWS, ASSETS))


def test_allow_https_to_the_firewall_without_intent_is_unknown_not_pass():
    r = _run(req("MG-01", "fw-inside", "allow"))
    assert (r["status"], r["coverage"]) == ("unknown", "not_modelled")
    assert r["limitation"] == {"kinds": ["management_service"], "devices": ["core-fgt"], "services": ["HTTPS"], "intent": None, "undetermined_flows": 1}
    assert any("whether its HTTPS management service accepts the connection is not modelled" in n and "State the requirement's intent" in n for n in r["notes"])
    assert r["flows"][0]["device_terminated"]["service"] == "HTTPS" and r["flows"][0]["undetermined"] is True


def test_intent_reach_lets_delivery_decide_with_the_note():
    r = _run(req("MG-02", "fw-inside", "allow", intent="reach"))
    assert (r["status"], r["coverage"]) == ("pass", "complete") and r["limitation"]["undetermined_flows"] == 0
    assert any("asks about reaching the device, so delivery decides" in n for n in r["notes"])
    r = _run(req("MG-03", "fw-inside", "deny", intent="reach"))
    assert r["status"] == "fail" and r["failed_flows"] == 1       # it reaches the device; reaching was forbidden


def test_intent_service_delivered_is_unknown_blocked_still_decides():
    r = _run(req("MG-04", "fw-inside", "allow", intent="service"))
    assert (r["status"], r["coverage"]) == ("unknown", "not_modelled")
    assert any("delivery alone cannot settle" in n for n in r["notes"])
    r = _run(req("MG-05", "fw-inside", "allow", intent="service"), disposition="DENIED_OUT")
    assert r["status"] == "fail" and r["coverage"] == "complete"      # never delivered: the allow fails regardless of the service
    r = _run(req("MG-06", "fw-inside", "deny", intent="service"), disposition="DENIED_OUT")
    assert r["status"] == "pass" and r["blocked_by_policy"] is True   # blocked before the device: the deny holds
    r = _run(req("MG-07", "fw-inside", "deny", intent="service"))
    assert (r["status"], r["coverage"]) == ("unknown", "not_modelled")  # delivered: reaching ≠ service access


def test_deny_without_intent_and_delivered_is_unknown_with_the_question_spelled_out():
    r = _run(req("MG-08", "fw-inside", "deny", protocol="TCP", port=22))
    assert r["status"] == "unknown" and r["limitation"]["services"] == ["SSH"] and r["limitation"]["intent"] is None


def test_ping_and_routing_traffic_to_a_device_are_not_relabelled():
    r = _run(req("MG-09", "fw-inside", "allow", protocol="ICMP", port=None))
    assert (r["status"], r["coverage"]) == ("pass", "sample") and "limitation" not in r   # ICMP probes are a sample, as before
    r = _run(req("MG-10", "rtr", "allow", protocol="TCP", port=179))
    assert (r["status"], r["coverage"]) == ("pass", "complete")
    assert r["limitation"] == {"kinds": ["device_terminated"], "devices": ["wan-rtr"], "services": [], "intent": None, "undetermined_flows": 0}
    assert any("models delivery to the device, not what the device does with the traffic" in n for n in r["notes"])


def test_ordinary_host_traffic_is_untouched_and_a_device_cannot_be_a_source():
    r = _run(req("MG-11", "ops", "allow", src="fw-inside"))
    assert r["status"] == "unknown" and r["coverage"] == "not_tested" and any("cannot be a traffic source" in n for n in r["notes"])
    hosts = build_scope_hosts({"a": {"asset_id": "ops-pc", "prefix": "10.7.7.10/32"}, "b": {"prefix": "10.7.8.0/24"}}, ASSETS, ROWS)
    bf = ScriptedBatfish(lambda *a: [firewall_trace("ACCEPTED", action="PERMITTED")])
    r = check_requirement(bf, {"id": "T-01", "sources": ["a"], "destinations": ["b"], "ip_protocols": ["TCP"], "destination_ports": [443], "expected": "allow"},
                          hosts, management.device_addresses(ROWS, ASSETS))
    assert "limitation" not in r and all("device_terminated" not in f for f in r["flows"])


def test_a_host_asset_whose_address_is_also_a_device_address_is_caught_by_the_generic_check():
    """Packages that mis-describe a firewall as a host still cannot show verified management access."""
    assets = ASSETS + [{"id": "fw-as-host", "display_name": "FW-AS-HOST", "batfish_node": "fw-as-host", "config_file": "c/x.cfg",
                        "interfaces": ["Gi0/0"], "ip": "10.7.7.2", "prefix_length": 24}]
    scopes = {"ops": SCOPES["ops"], "fwhost": {"asset_id": "fw-as-host", "prefix": "10.7.7.2/32"}}
    hosts = build_scope_hosts(scopes, assets, ROWS)
    r = check_requirement(engine(), req("MG-12", "fwhost", "allow"), hosts, management.device_addresses(ROWS, assets))
    assert r["status"] == "unknown" and r["limitation"]["devices"] == ["core-fgt"]


class PathEngine(ScriptedBatfish):
    def question(self, name, **kwargs):
        assert name == "interfaceProperties"
        return ROWS


def test_path_test_to_a_device_management_service_is_not_decided_but_ping_is():
    assets = ASSETS + [{"id": "fw-as-host", "display_name": "FW-AS-HOST", "batfish_node": "fw-as-host", "config_file": "c/x.cfg",
                        "interfaces": ["Gi0/0"], "ip": "10.7.7.1", "prefix_length": 24}]
    bf = PathEngine(lambda *a: [firewall_trace("ACCEPTED", action="PERMITTED")])
    out = run_path_test(bf, assets, "ops-pc", "fw-as-host", "TCP", 443)
    assert out["outcome"] == "unknown" and out["dispositions"] == ["ACCEPTED"] and out["limitation"]["service"] == "HTTPS"
    assert "A path test shows delivery only" in out["reason"] and out["hops"]
    out = run_path_test(bf, assets, "ops-pc", "fw-as-host", "ICMP", None)
    assert out["outcome"] == "accepted" and out["limitation"] is None
    out = run_path_test(bf, assets, "ops-pc", "fw-as-host", "TCP", 179)
    assert out["outcome"] == "accepted" and out["limitation"]["kind"] == "device_terminated"
    # an engine without an interface table (older fakes): no device addresses, nothing relabelled
    plain = run_path_test(ScriptedBatfish(lambda *a: [firewall_trace("ACCEPTED", action="PERMITTED")]), assets, "ops-pc", "fw-as-host", "TCP", 443)
    assert plain["outcome"] == "accepted" and plain["limitation"] is None


def test_package_checker_validates_intent_and_device_target_scopes_and_warns_on_a_fortios_host(tmp_path):
    files = package_files(prefix="")
    files["requirements.json"]["scopes"]["fw"] = {"asset_id": "sw1", "address": "10.0.10.254"}
    files["requirements.json"]["scopes"]["bad"] = {"asset_id": "pc-a", "address": "10.0.10.10"}     # a host, not a device
    files["requirements.json"]["scopes"]["worse"] = {"asset_id": "sw1", "address": "nope"}
    files["requirements.json"]["access"].append({"id": "REQ-02", "sources": ["users"], "destinations": ["fw"], "ip_protocols": ["TCP"],
                                                 "destination_ports": [443], "expected": "allow", "intent": "service"})
    files["requirements.json"]["access"].append({"id": "REQ-03", "sources": ["users"], "destinations": ["fw"], "ip_protocols": ["TCP"],
                                                 "destination_ports": [22], "expected": "deny", "intent": "sometimes"})
    files["network/configs/pc-a.cfg"] = 'config system global\n    set hostname "PC-A"\nend\n'
    write_tree(tmp_path, files)
    report = check_package(tmp_path)
    codes = {(i["code"], i["severity"]) for i in report["issues"]}
    assert ("scope_field", "error") in codes and ("requirement_field", "error") in codes and ("endpoint_with_device_config", "warning") in codes
    messages = " ".join(i["message"] for i in report["issues"])
    assert "Scope bad" in messages and "Scope worse" in messages and "REQ-03: intent must be 'reach' or 'service'" in messages
    assert "REQ-02" not in messages                              # a valid intent is accepted


def test_ai_checker_rejects_verified_management_access_claims_only_when_the_facts_carry_the_limitation():
    facts = "REQ-07: unknown. The destination is CORE-FGT itself and the service is HTTPS. The analysis models delivery to the device; whether its HTTPS management service accepts the connection is not modelled."
    bad = management.management_claim_problems("Management access to CORE-FGT is verified and the admin session was allowed.", facts)
    assert len(bad) == 2 and "only models delivery" in bad[0]
    assert management.management_claim_problems("The traffic is delivered to CORE-FGT; service acceptance is not modelled.", facts) == []
    assert management.management_claim_problems("Management access is verified.", "REQ-01: pass, ordinary transit traffic.") == []
