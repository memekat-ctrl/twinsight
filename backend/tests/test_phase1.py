"""Phase 1: every requirement transition has its own, correct label; finding detail says which changes are
supported, so the page can explain a limitation before offering a proposal."""
import pytest

from app.services.simulation import GROUPS, categorize
from tests.test_analysis_api import DenyingBatfish, fake, sign_in_and_upload  # noqa: F401


@pytest.mark.parametrize("before,after,group", [
    ("fail", "pass", "fixed"),
    ("unknown", "pass", "now_passing_was_unknown"),      # was counted as "fixed"
    ("fail", "fail", "still_failing"),
    ("pass", "fail", "newly_failing"),
    ("unknown", "fail", "now_failing_was_unknown"),      # was "newly failing", though it never passed
    ("pass", "unknown", "newly_unknown"),
    ("fail", "unknown", "now_unknown_was_failing"),      # was hidden as "unchanged"
    ("pass", "pass", "unchanged"),
    ("unknown", "unknown", "unchanged"),
])
def test_every_transition_has_its_own_group(before, after, group):
    rows, groups = categorize({"R": before}, {"R": after}, ["R"])
    assert rows[0]["change"] == group and groups[group] == ["R"]
    assert set(groups) == set(GROUPS)


def test_finding_detail_says_which_changes_are_supported(client, make_user, fake):
    fake["bf"] = DenyingBatfish()
    headers, snapshot = sign_in_and_upload(client, make_user)
    run_id = client.post(f"/snapshots/{snapshot['id']}/analyse", headers=headers).json()["id"]
    findings = client.get(f"/runs/{run_id}/findings").json()
    blocked = next(f for f in findings if f["type"] == "policy_deny")
    assert client.get(f"/findings/{blocked['id']}").json()["supported_changes"] == ["firewall_policy"]


def test_a_recorded_observation_supports_no_change():
    from app.services.ai_propose import ALLOWED
    # a dated observation cannot be changed by editing the configuration: only an explicit, projected assumption
    assert ALLOWED.get("interface_recorded_down") == ["assume_interface"] and ALLOWED.get("service_stopped") == ["assume_service"]
