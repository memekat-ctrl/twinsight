"""AI fix proposals: the AI proposes, Part A's validation decides, a human starts the simulation."""
import json

import pytest

from app.api.ai import get_llm_factory
from app.main import app
from app.services.ai_propose import parse_reply
from app.services.llm_client import LLMError
from tests.conftest import PASSWORD
from tests.test_ai import FakeLLM
from tests.test_analysis_api import fake, sign_in_and_upload  # noqa: F401
from tests.package_factory import package_files
from tests.test_simulation_api import FileAwareBatfish
from app.core.security import CSRF_COOKIE, CSRF_HEADER

GOOD = json.dumps({"rationale": "Assume the web service is restarted.",
                   "change": {"type": "assume_service", "asset_id": "srv-1", "service": "web"}})


@pytest.fixture
def llm():
    holder = {"llm": FakeLLM(GOOD)}
    app.dependency_overrides[get_llm_factory] = lambda: (lambda settings: holder["llm"])
    yield holder


def stopped_service_finding(client, make_user, fake, email="analyst@example.com"):
    files = package_files()
    files["package/evidence/services.json"]["records"][0].update(state="stopped", listening=False)
    fake["bf"] = FileAwareBatfish()
    headers, snapshot = sign_in_and_upload(client, make_user, email, files=files)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    [finding] = client.get(f"/runs/{run_id}/findings").json()
    assert finding["type"] == "service_stopped"
    return headers, finding


def test_good_proposal_becomes_a_valid_candidate_but_is_not_simulated(client, make_user, fake, llm, settings):
    settings.llm_request_token_limit = 0   # the default: this test must not pick up a limit from a developer's local .env
    headers, finding = stopped_service_finding(client, make_user, fake)
    candidate = client.post(f"/findings/{finding['id']}/candidates/ai", headers=headers).json()
    assert candidate["proposed_by"] == "ai" and candidate["validation"] == "valid"
    assert candidate["ai"] == {"model": "fake-model", "rationale": "Assume the web service is restarted.", "attempts": 1,
                               "vocabulary_devices": ["sw1"], "request_tokens_estimate": candidate["ai"]["request_tokens_estimate"]}
    assert 0 < candidate["ai"]["request_tokens_estimate"] < 3000          # the request size is recorded on every AI candidate
    assert candidate["candidate_run"] is None  # a human starts the simulation
    call = llm["llm"].calls[0]
    assert call["max_tokens"] == 900 and call["temperature"] == 0.0
    # then the human-started simulation works exactly as in Part A
    client.post(f"/candidates/{candidate['id']}/simulate", headers=headers)
    view = client.get(f"/candidates/{candidate['id']}").json()
    assert view["result_state"] == "projected" and view["comparison"]["groups"]["fixed"] == ["SVC-01"]


def test_prompt_has_real_names_but_no_raw_config(client, make_user, fake, llm):
    headers, finding = stopped_service_finding(client, make_user, fake)
    client.post(f"/findings/{finding['id']}/candidates/ai", headers=headers)
    prompt = llm["llm"].calls[0]["messages"][1]["content"]
    assert '"GigabitEthernet0/2"' in prompt and '"srv-1"' in prompt  # vocabulary from the real files
    assert "hostname SW1" not in prompt and "switchport mode access\n" not in prompt  # no raw config text
    assert "ALLOWED CHANGE TYPES for this finding: assume_service" in prompt


def test_broken_json_is_retried_with_the_error(client, make_user, fake, llm):
    llm["llm"] = FakeLLM("Sure! Here is my idea: restart it.", GOOD)
    headers, finding = stopped_service_finding(client, make_user, fake)
    candidate = client.post(f"/findings/{finding['id']}/candidates/ai", headers=headers).json()
    assert candidate["validation"] == "valid" and candidate["ai"]["attempts"] == 2
    assert "not valid JSON" in llm["llm"].calls[1]["messages"][1]["content"]
    log = client.get(f"/candidates/{candidate['id']}/proposal-log").json()
    assert log["attempts"][0]["problems"] and log["attempts"][1]["problems"] == []


def test_disallowed_change_type_is_rejected_not_repaired(client, make_user, fake, llm):
    wrong = json.dumps({"rationale": "x", "change": {"type": "no_shutdown", "device": "sw1", "interface": "GigabitEthernet0/2"}})
    llm["llm"] = FakeLLM(wrong, wrong)
    headers, finding = stopped_service_finding(client, make_user, fake)
    candidate = client.post(f"/findings/{finding['id']}/candidates/ai", headers=headers).json()
    assert candidate["validation"] == "rejected" and "not allowed for this finding" in candidate["validation_notes"][0]
    assert candidate["changed_files"] == []
    assert client.post(f"/candidates/{candidate['id']}/simulate", headers=headers).status_code == 409


def test_invented_names_are_caught_by_real_config_validation(client, make_user, fake, llm):
    ghost = json.dumps({"rationale": "x", "change": {"type": "assume_service", "asset_id": "ghost-s", "service": "web"}})
    llm["llm"] = FakeLLM(ghost)
    headers, finding = stopped_service_finding(client, make_user, fake)
    candidate = client.post(f"/findings/{finding['id']}/candidates/ai", headers=headers).json()
    assert candidate["validation"] == "rejected" and "found 0" in candidate["validation_notes"][0]


def test_model_unavailable_is_a_503(client, make_user, fake, llm):
    llm["llm"] = FakeLLM(LLMError("The AI service could not be reached."))
    headers, finding = stopped_service_finding(client, make_user, fake)
    response = client.post(f"/findings/{finding['id']}/candidates/ai", headers=headers)
    assert response.status_code == 503


def test_ai_proposals_need_csrf_and_ownership(client, make_user, fake, llm):
    headers, finding = stopped_service_finding(client, make_user, fake, "alice@example.com")
    assert client.post(f"/findings/{finding['id']}/candidates/ai").status_code == 403
    client.cookies.clear()
    make_user("bob@example.com")
    client.post("/auth/login", json={"email": "bob@example.com", "password": PASSWORD})
    bob = {CSRF_HEADER: client.cookies.get(CSRF_COOKIE)}
    assert client.post(f"/findings/{finding['id']}/candidates/ai", headers=bob).status_code == 404


@pytest.mark.parametrize("reply,problem", [
    ("```json\n" + GOOD + "\n```", None),                                         # fenced JSON is fine
    ('{"change": {"type": "assume_service"}}', "asset_id"),                       # missing field, not filled in
    ('{"rationale": "x"}', '"change" object'),
    ('{"change": {"type": "static_route", "device": "x", "network": "1.2.3.0/24", "gateway": "bad"}}', "not allowed"),
])
def test_parse_reply_is_strict(reply, problem):
    change, _, problems = parse_reply(reply, ["assume_service"])
    if problem is None:
        assert problems == [] and change["asset_id"] == "srv-1"
    else:
        assert change is None and any(problem in p for p in problems)


# ---- request size for routing findings (GulfTech Version 3, GT-REQ-01 / GT-REQ-06: 7,247 tokens against a 7,000 cap)
ROUTER = """version 15.2
hostname {name}
!
interface Ethernet0/0
 ip address {wan}.1 255.255.255.252
 no shutdown
!
interface Ethernet0/2
 ip address {lan}.1 255.255.255.0
 no shutdown
!
router ospf 1
 network {lan}.0 0.0.0.255 area 0
!
ip route 10.200.0.0 255.255.255.0 {wan}.2
ip route 10.200.1.0 255.255.255.0 {wan}.2
ip route 10.200.2.0 255.255.255.0 {wan}.2
end
"""


def routed_package():
    """Five branch routers (each with interfaces, OSPF and static routes — the names a full vocabulary would carry) and
    two hosts; the fake engine is the stock one, the missing-route finding is written the way the diagnosis writes it."""
    files = package_files()
    assets = [{"id": "r-pc", "display_name": "R-PC", "batfish_node": "r-pc", "config_file": "network/configs/r-pc.cfg", "interfaces": ["GigabitEthernet0/0"],
               "ip": "192.168.80.3", "prefix_length": 24, "zone": "Riyadh", "role": "host"},
              {"id": "d-pc", "display_name": "D-PC", "batfish_node": "d-pc", "config_file": "network/configs/d-pc.cfg", "interfaces": ["GigabitEthernet0/0"],
               "ip": "192.168.90.3", "prefix_length": 24, "zone": "Doha", "role": "host"}]
    routers = {"riyadh": ("192.168.80", "192.168.120"), "doha": ("192.168.90", "192.168.121"), "dubai": ("192.168.100", "192.168.122"),
               "manamahq": ("192.168.10", "192.168.123"), "ips": ("10.0.0", "192.168.124")}
    for name, (lan, wan) in routers.items():
        assets.append({"id": name, "display_name": name.title(), "batfish_node": name, "config_file": f"network/configs/{name}.cfg",
                       "interfaces": ["Ethernet0/0", "Ethernet0/2"], "zone": name.title(), "role": "router"})
        files[f"package/network/configs/{name}.cfg"] = ROUTER.format(name=name, lan=lan, wan=wan)
    files["package/assets.json"]["assets"] = assets
    files["package/requirements.json"] = {"schema_version": 1, "scopes": {"r-pc": {"prefix": "192.168.80.3/32"}, "d-pc": {"prefix": "192.168.90.3/32"}},
        "access": [{"id": "GT-REQ-01", "sources": ["r-pc"], "destinations": ["d-pc"], "ip_protocols": ["ICMP"], "destination_ports": [], "expected": "allow", "enforced_by": []}],
        "services": [], "interfaces": []}
    files["package/network/batfish/layer1_topology.json"] = {"edges": [
        {"node1": {"hostname": "riyadh", "interfaceName": "Ethernet0/2"}, "node2": {"hostname": "r-pc", "interfaceName": "GigabitEthernet0/0"}},
        {"node1": {"hostname": "doha", "interfaceName": "Ethernet0/2"}, "node2": {"hostname": "d-pc", "interfaceName": "GigabitEthernet0/0"}},
        {"node1": {"hostname": "riyadh", "interfaceName": "Ethernet0/0"}, "node2": {"hostname": "doha", "interfaceName": "Ethernet0/0"}}]}
    files["package/evidence/services.json"] = {"schema_version": 1, "records": []}
    files["package/evidence/interfaces.json"] = {"schema_version": 1, "records": []}
    for old in ("pc-a", "srv-1", "sw1"):
        files.pop(f"package/network/configs/{old}.cfg")
    files["package/network/configs/r-pc.cfg"] = "hostname r-pc\n!\ninterface GigabitEthernet0/0\n ip address 192.168.80.3 255.255.255.0\n!\nend\n"
    files["package/network/configs/d-pc.cfg"] = "hostname d-pc\n!\ninterface GigabitEthernet0/0\n ip address 192.168.90.3 255.255.255.0\n!\nend\n"
    return files


def missing_route_finding(client, make_user, fake, db_factory, node="riyadh", neighbour="doha", next_hop="192.168.120.2"):
    from app.models import Asset, Finding
    from tests.test_analysis_api import FakeBatfish
    fake["bf"] = FakeBatfish()
    headers, snapshot = sign_in_and_upload(client, make_user, "analyst@example.com", files=routed_package())
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    db = db_factory()
    asset = db.query(Asset).filter_by(asset_key=node).first()
    evidence = {"requirement_codes": ["GT-REQ-01"], "flow": {"src": "192.168.80.3", "dst": "192.168.90.3", "protocol": "ICMP", "port": None, "src_label": "R-PC", "dst_label": "D-PC"},
                "exit_point": {"node": node, "output_interface": None, "next_hop": None},
                "missing_route": {"node": node, "network": "192.168.90.0/24", "destination": "192.168.90.3", "basis": "no_route", "used_interface": None,
                                  "expected_interface": "Ethernet0/2", "next_hop": next_hop, "neighbour": neighbour, "owner": {"node": neighbour, "interface": "Ethernet0/2"},
                                  "owners": [], "owner_has_connected_route": True, "upstream_state": "owner_without_route"}}
    f = Finding(run_id=run_id, grouping_key=f"{node}:route:192.168.90.0/24", review_status="open", asset_id=asset.id if asset else None,
                type="missing_route", title="Required access fails: missing route",
                summary=f"GT-REQ-01: R-PC → D-PC ICMP fails because {node.upper()} has no route to 192.168.90.0/24 (confirmed from its route table).",
                evidence=evidence)
    db.add(f); db.commit()
    return headers, f.id


@pytest.mark.parametrize("node, neighbour, next_hop", [("riyadh", "doha", "192.168.120.2"), ("dubai", "doha", "192.168.122.2")])
def test_missing_route_proposals_are_scoped_to_the_router_named_by_the_routing_evidence(client, make_user, fake, llm, db_factory, node, neighbour, next_hop):
    headers, finding_id = missing_route_finding(client, make_user, fake, db_factory, node, neighbour, next_hop)
    llm["llm"] = FakeLLM(json.dumps({"rationale": "Tests whether a static route on the router changes the result.",
                                     "change": {"type": "static_route", "device": node, "network": "192.168.90.0/24", "gateway": next_hop}}))
    candidate = client.post(f"/findings/{finding_id}/candidates/ai", headers=headers).json()
    assert candidate["validation"] == "valid", candidate["validation_notes"]
    prompt = llm["llm"].calls[0]["messages"][-1]["content"]
    vocab = json.loads(prompt.split("VOCABULARY (the only names you may use):\n")[1].split("\nALLOWED CHANGE TYPES")[0])
    assert sorted(vocab["devices"]) == sorted({node, neighbour})           # the router without the route and its neighbour; not the other three
    assert "manamahq" not in prompt and "ips" not in vocab["devices"]
    assert f"MISSING ROUTE: {node} has no route to 192.168.90.0/24" in prompt and f"next hop {next_hop}" in prompt
    assert candidate["ai"]["vocabulary_devices"] == sorted({node, neighbour}) and candidate["ai"]["request_tokens_estimate"] < 3000
    [changed] = candidate["changed_files"]
    assert changed["file"] == f"network/configs/{node}.cfg" and f"+ip route 192.168.90.0 255.255.255.0 {next_hop}" in changed["diff"]


def test_missing_route_scoping_falls_back_to_the_exit_point_node(client, make_user, fake, llm, db_factory):
    from app.models import Finding
    headers, finding_id = missing_route_finding(client, make_user, fake, db_factory)
    db = db_factory(); row = db.get(Finding, finding_id)
    ev = dict(row.evidence); ev["missing_route"] = {k: v for k, v in ev["missing_route"].items() if k not in ("node", "neighbour", "owner")}
    ev["exit_point"] = {"node": "riyadh", "output_interface": None, "next_hop": None}; row.evidence = ev; db.commit()
    llm["llm"] = FakeLLM(json.dumps({"rationale": "Tests whether a static route on Riyadh changes the result.",
                                     "change": {"type": "static_route", "device": "riyadh", "network": "192.168.90.0/24", "gateway": "192.168.120.2"}}))
    candidate = client.post(f"/findings/{finding_id}/candidates/ai", headers=headers).json()
    assert candidate["validation"] == "valid" and candidate["ai"]["vocabulary_devices"] == ["riyadh"]
