"""Plain-language wording the server writes for users: failure reasons and the candidate report. The engine's name
and raw outcome codes never appear; the stored evidence keeps its exact values."""
import pytest

from app.services.batfish_gateway import BatfishQueryError
from app.services.plain import failure_text, plain_change, plain_outcome, plain_text, UNRECOGNISED


@pytest.mark.parametrize("text,expected", [
    ("REQ-05: APP-S → DB-S TCP/1433 fails with NEIGHBOR_UNREACHABLE at SW2. No finding.",
     "REQ-05: APP-S → DB-S TCP/1433 fails at SW2: the next device could not be reached. No finding."),
    ("ACC-77: 192.168.5.21 → 172.31.70.4 TCP/8443 fails with DENIED_OUT at core-fw-2.",
     "ACC-77: 192.168.5.21 → 172.31.70.4 TCP/8443 fails at core-fw-2: blocked by a firewall policy."),
    ("REQ-12 is still not accepted (DENIED_OUT).", "REQ-12 is still not accepted (blocked by a firewall policy)."),
    ("Batfish could not test the flow; Batfish's message was: no matching start location",
     "The traffic analysis could not test the flow; the traffic analysis' message was: no matching start location"),
    ("fails with SOME_NEW_CODE at R1.", "fails with SOME_NEW_CODE at R1."),            # unknown: left exactly as written
    ("", ""),
])
def test_plain_text_rebuilds_whole_sentences(text, expected):
    assert plain_text(text) == expected


def test_unknown_outcomes_get_the_neutral_label_only_where_a_label_is_shown():
    assert plain_outcome("DENIED_OUT") == "blocked by a firewall policy"
    assert plain_outcome("SOMETHING_ELSE") == UNRECOGNISED
    assert plain_outcome(None) == UNRECOGNISED


def test_failure_text_keeps_the_reason_but_not_the_engine_name():
    exc = BatfishQueryError("reachability", "No matching source locations for start=host-9", {"startLocation": "host-9"})
    text = failure_text(exc)
    assert "Batfish" not in text
    assert text.startswith("Analysis engine problem: ")
    assert "No matching source locations for start=host-9" in text              # the useful reason survives
    assert failure_text(ValueError("bad package")) == "ValueError: bad package"


def test_plain_change_never_invents_a_field():
    assert plain_change({"type": "firewall_policy", "device": "edge-gw-9", "operation": "set_source", "policy_id": "913", "srcaddr": ["OPS-NET"]}) == \
        "Set the source of policy 913 on edge-gw-9 to OPS-NET"
    assert plain_change({"type": "no_shutdown", "device": "sw1", "interface": "GigabitEthernet0/2"}) == "Re-enable interface GigabitEthernet0/2 on sw1 (no shutdown)"
    assert plain_change({"type": "firewall_policy", "device": "i-fw"}) == "Change the policy on i-fw"
    assert plain_change({"type": "mystery"}) == "Configuration change"
