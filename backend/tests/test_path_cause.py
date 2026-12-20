"""Path analysis causes, derived from the selected package and run only (renamed devices and different addressing,
not the demo values), plus the explanation's required diagnosis, the causal wording and the computed diagnosis."""
import json
from pathlib import Path

import pytest

from app.api.ai import get_llm_factory
from app.main import app
from app.models import Asset, Finding
from app.services.ai_chat import finding_details
from app.services.ai_path import check_causal_wording
from app.services.interface_facts import interface_owners
from tests.test_ai import FakeLLM
from tests.test_analysis_api import DenyingBatfish, fake  # noqa: F401
from tests.test_topology_api import PATH, analysed

EDGE = 'config system interface\n    edit "port7"\n        set ip 172.16.5.1 255.255.255.252\n    next\nend\n'
CORE = 'config system interface\n    edit "port9"\n        set ip 172.16.5.2 255.255.255.252\n    next\n    edit "lan"\n    next\nend\n'


def package(tmp_path: Path):
    root = tmp_path / "pkg"
    (root / "configs").mkdir(parents=True)
    (root / "configs" / "edge.cfg").write_text(EDGE)
    (root / "configs" / "core.cfg").write_text(CORE)

    class Package:
        def path(self, rel): return root / rel
    assets = [{"id": "edge-a", "display_name": "EDGE-A", "config_file": "configs/edge.cfg"},
              {"id": "core-b", "display_name": "CORE-B", "config_file": "configs/core.cfg"}]
    return Package(), assets


def test_owners_come_from_the_uploaded_configuration_with_any_names(tmp_path):
    owners = interface_owners(*package(tmp_path))
    assert owners == {"172.16.5.1": "EDGE-A port7", "172.16.5.2": "CORE-B port9"}   # "lan" has no address: not invented


def test_a_next_hop_is_named_only_when_its_owner_is_known(tmp_path):
    owners = interface_owners(*package(tmp_path))
    ev = {"missing_route": {"node": "edge-a", "network": "192.168.77.0/24", "used_interface": "port1",
                            "neighbour": "core-b", "expected_interface": "port7", "next_hop": "172.16.5.2"}}
    assert "next hop CORE-B port9 (172.16.5.2)" in finding_details(ev, owners)[0]
    ev["missing_route"]["next_hop"] = "10.99.99.99"                                      # nobody owns it
    assert finding_details(ev, owners)[0].endswith("next hop 10.99.99.99")


@pytest.mark.parametrize("reply,flagged", [
    ("The cause is a missing route, not a policy denial.", True),
    ("This is not a firewall policy issue; the route is missing.", True),
    ("The missing specific route sent the traffic out the default route, where it was then denied.", False),
])
def test_causal_wording_when_batfish_reports_a_denial(reply, flagged):
    assert bool(check_causal_wording(reply, {"dispositions": ["DENIED_OUT"]})) is flagged
    assert check_causal_wording(reply, {"dispositions": ["ACCEPTED"]}) == []          # no denial: nothing to contradict


def test_the_explanation_must_state_the_cause_and_the_computed_diagnosis_comes_back_separately(client, make_user, fake, db_factory):
    headers, _, run_id = analysed(client, make_user, fake, DenyingBatfish())
    session = db_factory()
    asset = session.query(Asset).filter_by(asset_key="sw1").one()
    session.add(Finding(run_id=run_id, type="missing_route", title="Route missing", summary="SW1 has no route to SRV-1's subnet.",
                        grouping_key=None, review_status="open", asset_id=asset.id,
                        evidence={"flow": {"src": "10.0.10.10", "dst": "10.0.10.20", "protocol": "TCP", "port": 443, "start": "pc-a"}}))
    session.commit()
    ignores = "1. Result: blocked.\n2. Deciding evidence: DENIED_OUT at fw1 by policy 7.\n3. Limits: none."
    llm = FakeLLM(ignores, ignores)                                                       # it ignores the cause twice
    app.dependency_overrides[get_llm_factory] = lambda: (lambda settings: llm)
    answer = client.post(f"/runs/{run_id}/paths/explain", headers=headers, json={**PATH, "kind": "explanation"}).json()
    first_prompt = llm.calls[0]["messages"][1]["content"]
    assert "REQUIRED: point 2 must state, in your own words, the cause diagnosed for this flow: SW1 has no route" in first_prompt
    assert answer["attempts"] == 2                                                        # one bounded corrective retry
    assert not answer["passed"] and any("does not mention the cause" in p for p in answer["problems"])
    [diag] = [d for d in answer["computed_diagnosis"] if d["type"] == "missing_route"]  # shown apart from the AI text
    assert {d["type"] for d in answer["computed_diagnosis"]} == {"missing_route", "policy_deny"}  # every exact-flow cause
    assert (diag["type"], diag["device"], diag["summary"]) == ("missing_route", "SW1", "SW1 has no route to SRV-1's subnet.")
