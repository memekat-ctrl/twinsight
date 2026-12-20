"""Issue 8 (2 Dec): an ICMP requirement read 'client → server (ICMP / ): allow'. The description is built by the backend
when the snapshot's requirements are stored (services/analysis._describe) and only displayed by the frontend. ICMP has no
port, so the port and its separator are omitted; TCP/UDP keep theirs; rows stored before the fix are rebuilt from their
own fields when served (describe_requirement), so existing snapshots read correctly without any data change."""
from types import SimpleNamespace

from app.services.analysis import _describe, describe_requirement
from tests.test_analysis_api import fake  # noqa: F401


def q(protocols, ports, expected="allow"):
    return {"sources": ["client"], "destinations": ["server"], "ip_protocols": protocols, "destination_ports": ports, "expected": expected}


def test_icmp_shows_no_port_and_no_separator_while_tcp_and_udp_keep_theirs():
    assert _describe(q(["ICMP"], [])) == "client → server (ICMP): allow"
    assert _describe(q(["ICMP"], "any")) == "client → server (ICMP): allow"
    assert _describe(q(["TCP"], [8000])) == "client → server (TCP / 8000): allow"
    assert _describe(q(["UDP"], [161, 162], "deny")) == "client → server (UDP / 161,162): deny"
    assert _describe(q(["TCP", "UDP"], [53])) == "client → server (TCP,UDP / 53): allow"
    assert _describe(q(["TCP", "ICMP"], [8000])) == "client → server (TCP,ICMP / 8000): allow"   # mixed: the ports still apply to TCP
    assert _describe(q("any", "any")) == "client → server (any / any): allow"


def test_stored_rows_are_described_from_their_fields_including_old_ones():
    old = SimpleNamespace(kind="access", code="LAB-PING-01", description="client → server (ICMP / ): allow", source=["client"],
                          destination=["server"], protocol="ICMP", ports=[], expected="allow")
    assert describe_requirement(old) == "client → server (ICMP): allow"
    tcp = SimpleNamespace(kind="access", code="LAB-HTTP-01", description="x", source=["client"], destination=["server"],
                          protocol="TCP", ports=[8000], expected="allow")
    assert describe_requirement(tcp) == "client → server (TCP / 8000): allow"
    service = SimpleNamespace(kind="service", code="LAB-SVC-01", description="lab-http on LAB-SERVER: running", source=None,
                              destination=None, protocol="TCP", ports=[8000], expected="running")
    assert describe_requirement(service) == "lab-http on LAB-SERVER: running"       # only access rows are rebuilt


def test_the_requirements_endpoint_serves_the_icmp_wording(client, make_user, fake):
    from tests.package_factory import package_files
    from tests.test_analysis_api import sign_in_and_upload
    files = package_files()
    files["package/requirements.json"]["access"].append(
        {"id": "REQ-PING", "sources": ["users"], "destinations": ["srv-1"], "ip_protocols": ["ICMP"], "destination_ports": [],
         "expected": "allow", "enforced_by": []})
    headers, snapshot = sign_in_and_upload(client, make_user, files=files)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    rows = {r["code"]: r["description"] for r in client.get(f"/runs/{run_id}/requirements").json()}
    assert rows["REQ-PING"] == "users → srv-1 (ICMP): allow"
    assert rows["REQ-01"] == "users → srv-1 (TCP / 443): allow"
