"""Evidence preservation 1 against a REAL Batfish (skipped when none is running on localhost:9996).

Two small packages are written here, shaped like the 17 Nov attack-path probe fixtures (documentation addresses,
invented names): an ASA with an inbound ACL (permit TCP/443, explicit deny TCP/22) and an IOS router with a static
destination NAT whose inbound ACL matches the public address. The application code never knows them."""
import json
import socket
import uuid

import pytest

from app.services.batfish_gateway import PybatfishGateway
from app.services.diagnosis import _decision_hop, lookup_policy


def batfish_up() -> bool:
    try:
        with socket.create_connection(("localhost", 9996), timeout=1):
            return True
    except OSError:
        return False


pytestmark = pytest.mark.skipif(not batfish_up(), reason="needs a running Batfish on localhost:9996")

HOST = "hostname {name}\n!\ninterface GigabitEthernet0/0\n ip address {ip} 255.255.255.0\n no shutdown\n!\nip route 0.0.0.0 0.0.0.0 {gw}\n!\nend\n"
ASA = """ASA Version 9.8(4)
!
hostname lab-asa
!
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 198.51.100.1 255.255.255.0
 no shutdown
!
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.10.10.1 255.255.255.0
 no shutdown
!
access-list OUTSIDE-IN extended deny tcp host 198.51.100.10 host 10.10.10.10 eq 22
access-list OUTSIDE-IN extended permit tcp host 198.51.100.10 host 10.10.10.10 eq 443
access-group OUTSIDE-IN in interface outside
!
end
"""
IOS_NAT = """hostname lab-rtr
!
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.0
 ip access-group OUTSIDE-IN in
 ip nat outside
 no shutdown
!
interface GigabitEthernet0/1
 ip address 10.10.10.1 255.255.255.0
 ip nat inside
 no shutdown
!
ip nat inside source static 10.10.10.10 203.0.113.80
!
ip access-list extended OUTSIDE-IN
 permit tcp host 198.51.100.10 host 203.0.113.80 eq 443
!
end
"""


def package(tmp_path, fw_name, fw_text, ports):
    configs = tmp_path / "configs"
    configs.mkdir(parents=True)
    (configs / "lab-client.cfg").write_text(HOST.format(name="lab-client", ip="198.51.100.10", gw="198.51.100.1"))
    (configs / "lab-web.cfg").write_text(HOST.format(name="lab-web", ip="10.10.10.10", gw="10.10.10.1"))
    (configs / f"{fw_name}.cfg").write_text(fw_text)
    (tmp_path / "batfish").mkdir()
    end = lambda h, i: {"hostname": h, "interfaceName": i}
    (tmp_path / "batfish" / "layer1_topology.json").write_text(json.dumps({"edges": [
        {"node1": end("lab-client", "GigabitEthernet0/0"), "node2": end(fw_name, ports[0])},
        {"node1": end(fw_name, ports[1]), "node2": end("lab-web", "GigabitEthernet0/0")}]}))
    gw = PybatfishGateway("localhost")
    gw.load_snapshot(f"twinsight_test_{uuid.uuid4().hex[:10]}", "original", tmp_path)
    return gw


def decide(gw, dst, port, accepted):
    [trace] = gw.reachability("198.51.100.10", dst, "lab-client", "TCP", port)[:1]
    point = _decision_hop(trace, {"PERMITTED"} if accepted else {"DENIED"})
    return trace, point, lookup_policy(gw, point, {"src": "198.51.100.10", "dst": dst, "protocol": "TCP", "port": port})


def test_live_asa_rule_is_identified_by_the_exact_filter_and_packet(tmp_path):
    gw = package(tmp_path, "lab-asa", ASA, ("outside", "inside"))
    trace, point, result = decide(gw, "10.10.10.10", 443, accepted=True)
    assert trace["disposition"] == "ACCEPTED" and point["packet"]["dstIp"] == "10.10.10.10"
    assert result["lookup"]["status"] == "verified" and result["action"] == "PERMIT"
    assert "permit tcp" in (result["lookup"]["line"] or "")
    trace, point, result = decide(gw, "10.10.10.10", 22, accepted=False)
    assert trace["disposition"].startswith("DENIED")
    assert result["lookup"]["status"] == "verified" and result["action"] == "DENY"
    assert "deny tcp" in (result["lookup"]["line"] or "")


def test_live_ios_nat_lookup_uses_the_packet_the_filter_saw(tmp_path):
    gw = package(tmp_path, "lab-rtr", IOS_NAT, ("GigabitEthernet0/0", "GigabitEthernet0/1"))
    trace, point, result = decide(gw, "203.0.113.80", 443, accepted=True)
    assert trace["disposition"] == "ACCEPTED"
    steps = [s for h in trace["hops"] for s in h["steps"]]
    assert any((s.get("transformation") or {}).get("type") for s in steps)
    assert point["packet"]["dstIp"] == "203.0.113.80"                  # IOS checks its inbound ACL before NAT
    assert result["lookup"]["status"] == "verified" and result["action"] == "PERMIT"
