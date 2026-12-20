"""W3 review: TwinSight AI facts follow the selected run's OWN twin version (not the upload), include the applied-repair
history and W2 issue statuses, keep projections projected, and the checkers accept evidence-backed 'applied to the
twin' claims while still rejecting any claim of real-device deployment. Devices here are the non-demo test package."""
import json

import pytest

from app.api.ai import get_llm_factory
from app.main import app
from app.services.ai_chat import facts_block
from app.services.ai_explain import applied_claim_problems
from app.models import AnalysisRun, Snapshot
from tests.package_factory import package_files
from tests.test_ai import FakeLLM
from tests.test_analysis_api import fake, sign_in_and_upload  # noqa: F401
from tests.test_issues_api import TWO_SHUT, finding, no_shut, start
from tests.test_simulation_api import FileAwareBatfish
from tests.test_twin import simulated


def facts(db_factory, settings_obj, snapshot_id, run_id):
    with db_factory() as db:
        return facts_block(db, settings_obj, db.get(Snapshot, snapshot_id), db.get(AnalysisRun, run_id))


@pytest.fixture
def settings_obj(settings):
    return settings


def test_after_apply_the_ai_facts_describe_the_new_version_and_its_history(client, make_user, fake, db_factory, settings_obj):
    headers, snapshot, run0 = start(client, make_user, fake, sw1=TWO_SHUT)
    f0 = facts(db_factory, settings_obj, snapshot["id"], run0)
    assert "twin version v0" in f0 and "APPLIED REPAIRS" in f0 and "- none (version 0 = the upload)" in f0
    assert f0.count("SHUT DOWN in the configuration") == 2
    cid = simulated(client, headers, finding(client, run0, "port_shutdown")["id"], no_shut("GigabitEthernet0/2"))
    run1 = client.post(f"/candidates/{cid}/apply", headers=headers).json()["run"]["id"]
    f1 = facts(db_factory, settings_obj, snapshot["id"], run1)
    assert "original analysis of twin version v1" in f1 and "version v1 configuration" in f1
    assert f1.count("SHUT DOWN in the configuration") == 1 and "GigabitEthernet0/1" in f1   # Gi0/2 is no longer shut
    assert f"- v1 (applied" in f1 and f"candidate #{cid} on v0" in f1 and "configuration change" in f1
    assert "ISSUE STATUS (from the working twin's history" in f1
    assert "CLOSED (resolution confirmed by this version's analysis)" in f1 and f"closed in v1 by candidate #{cid}" in f1
    assert "OPEN" in f1                                                            # Gi0/1 is still shut (revealed/open)
    assert "nothing is deployed to any real device" in f1
    # the historical run's facts still describe v0 as it was (only its saved-simulation list grew)
    f0_again = facts(db_factory, settings_obj, snapshot["id"], run0)
    assert f0_again.count("SHUT DOWN in the configuration") == 2 and "- none (version 0 = the upload)" in f0_again
    assert "twin version v0" in f0_again and "closed in v1" not in f0_again


def test_projected_service_repairs_stay_projected_in_the_ai_facts(client, make_user, fake, db_factory, settings_obj):
    fake["bf"] = FileAwareBatfish()
    files = package_files()
    files["package/evidence/services.json"]["records"][0].update(state="stopped", listening=False)
    headers, snapshot = sign_in_and_upload(client, make_user, files=files)
    run0 = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    cid = simulated(client, headers, finding(client, run0, "service_stopped")["id"],
                    {"type": "assume_service", "asset_id": "srv-1", "service": "web"})
    run1 = client.post(f"/candidates/{cid}/apply", headers=headers).json()["run"]["id"]
    f1 = facts(db_factory, settings_obj, snapshot["id"], run1)
    assert "assumed service restart (PROJECTED: not a configuration change; the recorded observation is unchanged)" in f1
    assert "PROJECTED (assumed service restart; pending fresh evidence — not resolved)" in f1
    # the actual fact lines: the assumption under PROJECTED, the unchanged observation under RECORDED (v5 review)
    projected = [l for l in f1.splitlines() if l.strip().startswith("PROJECTED (assumption applied to the twin")]
    recorded = [l for l in f1.splitlines() if l.strip().startswith("RECORDED (the unchanged observation)")]
    assert len(projected) == 1 and "state=running" in projected[0] and "ASSUMED in Simulation Lab" in projected[0]
    assert len(recorded) == 1 and "state=stopped" in recorded[0] and "observed_at=2026-10-14T09:00:00+03:00" in recorded[0] \
        and "source=test" in recorded[0]
    assert not any(l.strip().startswith("RECORDED: ") and "state=running" in l for l in f1.splitlines())   # never promoted
    assert "projected:" in f1 and "SVC-01" in f1


@pytest.mark.parametrize("sentence,with_history,ok", [
    ("The shutdown on EDGE-SW-4 was fixed in v1 by candidate #15.", True, True),      # evidence-backed, about the twin
    ("The change has been applied to the twin copy.", True, True),
    ("The shutdown on EDGE-SW-4 was fixed in v1 by candidate #15.", False, False),    # no applied repair in the facts
    ("The interface was fixed.", True, False),                                        # no twin/version/candidate context
    ("The change was deployed to the switch.", True, False),                           # real device: always rejected
    ("The fix has been applied to the twin and confirmed on the network.", True, False),
    ("Enabling Gi0/7 is a candidate change for human review.", False, True),
])
def test_applied_claims_need_twin_evidence_and_deployment_is_always_rejected(sentence, with_history, ok):
    history = ("APPLIED REPAIRS (working-twin history; ...):\n- v1 (applied 2026-11-05 09:00): candidate #15 on v0: {...} — "
               "configuration change; target device=EDGE-SW-4 (edge-sw-4), interface=Gi0/7") if with_history \
        else "APPLIED REPAIRS (working-twin history; ...):\n- none (version 0 = the upload)"
    assert (applied_claim_problems(sentence, history) == []) is ok


def test_ai_proposals_read_the_findings_own_version(client, make_user, fake, settings_obj):
    """After v1 applied Gi0/2's repair, a proposal for v1's finding is built from v1's configuration: the FakeLLM is
    asked to repair Gi0/2 again, which v1 no longer has shut down, so the candidate is rejected by validation."""
    headers, snapshot, run0 = start(client, make_user, fake, sw1=TWO_SHUT)
    cid = simulated(client, headers, finding(client, run0, "port_shutdown")["id"], no_shut("GigabitEthernet0/2"))
    run1 = client.post(f"/candidates/{cid}/apply", headers=headers).json()["run"]["id"]
    v1_finding = client.get(f"/runs/{run1}/findings").json()[0]
    answer = json.dumps({"change": no_shut("GigabitEthernet0/2"), "rationale": "Enable the port again."})
    llm = FakeLLM(answer, answer)                                                       # the proposal flow retries once
    app.dependency_overrides[get_llm_factory] = lambda: (lambda s: llm)
    try:
        candidate = client.post(f"/findings/{v1_finding['id']}/candidates/ai", headers=headers).json()
    finally:
        app.dependency_overrides.pop(get_llm_factory, None)
    assert candidate["validation"] == "rejected", candidate
    prompt = llm.calls[0]["messages"][1]["content"]
    vocab = json.loads(prompt[prompt.index("{"): prompt.index("ALLOWED CHAN")].strip()) if "ALLOWED CHAN" in prompt else None
    sw1 = {i["name"]: i for i in vocab["devices"]["sw1"]["interfaces"]}
    assert sw1["GigabitEthernet0/2"]["shutdown"] is False and sw1["GigabitEthernet0/1"]["shutdown"] is True   # v1, not the upload



# ---------------------------------------------------------------- v5 review: claims are validated against the SPECIFIC repair
HISTORY = ("APPLIED REPAIRS (working-twin history; each version is a read-only copy ...):\n"
           "- v1 (applied 2026-11-05 09:00): candidate #15 on v0: {'type': 'no_shutdown', 'device': 'edge-sw', "
           "'interface': 'GigabitEthernet0/2'} — configuration change; target device=EDGE-SW (edge-sw), interface=GigabitEthernet0/2")
HISTORY_GI024 = HISTORY.replace("GigabitEthernet0/2'", "GigabitEthernet0/24'").replace("interface=GigabitEthernet0/2", "interface=GigabitEthernet0/24")


@pytest.mark.parametrize("sentence,ok", [
    ("EDGE-SW Gi0/2 was fixed in v1 by candidate #15.", True),                         # the applied repair, exactly
    ("EDGE-SW GigabitEthernet0/2 has been applied to the twin in v1.", True),
    ("OTHER-SW Gi0/9 was fixed in v9 by candidate #99.", False),                        # unrelated version/candidate/target
    ("Gi0/2 was fixed in v1 by candidate #16.", False),                                 # wrong candidate
    ("Gi0/9 was fixed in v1 by candidate #15.", False),                                 # wrong interface
    ("Gi0/2 was fixed in v2 by candidate #15.", False),                                 # wrong version
    ("The fix was applied to the real switch in v1.", False),                           # real device, despite "v1"
    ("The port was fixed in v1 on the physical switch.", False),
    ("The change was applied on the device itself.", False),
    ("The router configuration was changed on the actual firewall.", False),
    ("Nothing was deployed to any device; the repair was applied to the twin in v1 by candidate #15.", True),  # accurate negation
    ("No change was pushed to the real network.", True),
    ("edge-sw Gi0/2 and Gi0/9 was fixed in v1 by candidate #15.", False),               # v6: every named target must match
    ("OTHER-SW Gi0/2 was fixed in v1 by candidate #15.", False),                        # v6: the device is checked
    ("edge-sw Gi0/2 was fixed in v1 by candidate #15.", True),                          # lowercase id is the same device
])
def test_applied_claims_are_validated_against_the_specific_repair(sentence, ok):
    assert (applied_claim_problems(sentence, HISTORY) == []) is ok, applied_claim_problems(sentence, HISTORY)


def test_the_wrong_credit_message_names_the_mismatch():
    [problem] = applied_claim_problems("OTHER-SW Gi0/9 was fixed in v9 by candidate #99.", HISTORY)
    assert "does not match the applied repairs" in problem



def test_interfaces_are_compared_exactly_not_as_substrings():
    # the recorded repair targets Gi0/24: a Gi0/2 claim must not pass, and the Gi0/24 claim must
    assert applied_claim_problems("EDGE-SW Gi0/2 was fixed in v1 by candidate #15.", HISTORY_GI024) != []
    assert applied_claim_problems("EDGE-SW Gi0/24 was fixed in v1 by candidate #15.", HISTORY_GI024) == []


def test_applied_history_lines_carry_a_structured_target(client, make_user, fake, db_factory, settings_obj):
    headers, snapshot, run0 = start(client, make_user, fake, sw1=TWO_SHUT)
    cid = simulated(client, headers, finding(client, run0, "port_shutdown")["id"], no_shut("GigabitEthernet0/2"))
    run1 = client.post(f"/candidates/{cid}/apply", headers=headers).json()["run"]["id"]
    line = next(l for l in facts(db_factory, settings_obj, snapshot["id"], run1).splitlines() if l.startswith("- v1 (applied"))
    assert line.endswith("; target device=SW1 (sw1), interface=GigabitEthernet0/2")


# ---------------------------------------------------------------- acceptance fix: a summary that credits several repairs
MANY_REPAIRS = ("APPLIED REPAIRS (working-twin history; each version is a read-only copy ...):\n"
                "- v1 (applied 2026-11-05 09:00): candidate #12 on v0: {'type': 'no_shutdown'} — configuration change; "
                "target device=SW2 (sw2), interface=GigabitEthernet0/2\n"
                "- v2 (applied 2026-11-05 09:10): candidate #15 on v1: {'type': 'trunk_vlan'} — configuration change; "
                "target device=SW2 (sw2), interface=GigabitEthernet0/24\n"
                "- v3 (applied 2026-11-05 09:20): candidate #16 on v2: {'type': 'static_route'} — configuration change; "
                "target device=P-FW (p-fw)\n"
                "DEVICES (from the package):\n- SW2: switch, zone Internal\n- P-FW: firewall, zone Perimeter\n- I-FW: firewall, zone Internal\n")


@pytest.mark.parametrize("sentence,ok", [
    # one sentence, several correct attributions: each clause matches its own repair
    ("The shutdown on SW2 GigabitEthernet0/2 was fixed in v1 by candidate #12, and the missing VLAN on SW2 GigabitEthernet0/24 was fixed in v2 by candidate #15.", True),
    ("The port was fixed in v1 by candidate #12; the route on P-FW was fixed in v3 by candidate #16.", True),
    # context before the attribution ("In v8, …") is not an attribution
    ("In v8, the shutdown on SW2 GigabitEthernet0/2 remains fixed since v1 by candidate #12.", True),
    # a wrong pairing anywhere still fails
    ("The shutdown on SW2 GigabitEthernet0/2 was fixed in v1 by candidate #12, and the missing VLAN was fixed in v2 by candidate #16.", False),
    ("The route on I-FW was fixed in v3 by candidate #16.", False),                       # wrong device
    ("The port was fixed in v2 by candidate #12 and the VLAN in v2 by candidate #15.", False),   # wrong version for #12
    ("Both faults were fixed in v8 by candidate #12 and candidate #15.", False),         # v8 applied nothing
])
def test_a_summary_crediting_several_repairs_is_judged_clause_by_clause(sentence, ok):
    problems = applied_claim_problems(sentence, MANY_REPAIRS)
    assert (problems == []) == ok, (sentence, problems)


def test_issue_closure_wording_is_not_an_applied_repair_claim():
    """'CLOSED in v1 by candidate #12' restates the ISSUE STATUS fact; it is accepted when it matches the repair, and
    saying the requirement still fails beside it is fine — closure and requirement results are separate facts."""
    text = ("The port shutdown issue on SW2 GigabitEthernet0/2 was fixed in v1 by candidate #12 (closed), "
            "but REQ-05 still fails because VLAN 40 is missing.")
    assert applied_claim_problems(text, MANY_REPAIRS) == []


@pytest.mark.parametrize("sentence,ok", [
    # coordinated targets sharing one verb: the extra interface is NOT in the repair, so this must be flagged
    ("edge-sw Gi0/9 and Gi0/2 was fixed in v1 by candidate #15.", False),
    ("Gi0/2 and Gi0/9 on edge-sw were fixed in v1 by candidate #15.", False),
    ("edge-sw Gi0/2 was fixed in v1 by candidate #15 on Gi0/2 and Gi0/9.", False),              # trailing extra target
    # comma-separated subjects
    ("edge-sw Gi0/2, Gi0/9 and Gi0/24 were fixed in v1 by candidate #15.", False),
    ("The port on edge-sw, Gi0/2, was fixed in v1 by candidate #15.", True),                     # an appositive, correct
    ("OTHER-SW, edge-sw Gi0/2 was fixed in v1 by candidate #15.", False),                        # a second device
    # the extra target before a shared verb, with the attribution in its own fragment
    ("Gi0/9 and Gi0/2 on edge-sw have been fixed, candidate #15 in v1.", False),
])
def test_shared_verbs_and_coordinated_targets_are_judged_together(sentence, ok):
    problems = applied_claim_problems(sentence, HISTORY)
    assert (problems == []) == ok, (sentence, problems)


@pytest.mark.parametrize("sentence,ok", [
    # valid multi-repair summaries stay accepted
    ("SW2 GigabitEthernet0/2 was fixed in v1 by candidate #12, and SW2 GigabitEthernet0/24 was fixed in v2 by candidate #15.", True),
    ("On SW2, GigabitEthernet0/2 was fixed in v1 by candidate #12 and GigabitEthernet0/24 in v2 by candidate #15.", True),
    ("In v8, SW2 GigabitEthernet0/2 was fixed in v1 by candidate #12; P-FW was fixed in v3 by candidate #16.", True),
    # the same shapes with one wrong target or pairing
    ("On SW2, GigabitEthernet0/2 and GigabitEthernet0/9 were fixed in v1 by candidate #12 and GigabitEthernet0/24 in v2 by candidate #15.", False),
    ("SW2 GigabitEthernet0/2 was fixed in v1 by candidate #12, and I-FW was fixed in v3 by candidate #16.", False),
])
def test_multi_repair_summaries_with_shared_subjects(sentence, ok):
    problems = applied_claim_problems(sentence, MANY_REPAIRS)
    assert (problems == []) == ok, (sentence, problems)
