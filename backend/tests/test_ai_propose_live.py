"""Real AI proposal + real Batfish simulation for S2. Opt-in (uses Groq tokens and Batfish time):
$env:TWINSIGHT_LLM_LIVE_TEST="1"; python -m pytest tests/test_ai_propose_live.py -s"""
import os

import pytest

from app.core.config import Settings
from tests.test_batfish_live import CHECKS, CSRF_COOKIE, CSRF_HEADER, analyse, batfish_up, package_zip

pytestmark = pytest.mark.skipif(
    os.environ.get("TWINSIGHT_LLM_LIVE_TEST") != "1" or Settings().groq_api_key is None
    or not batfish_up() or not (CHECKS / "s2_required_access").is_dir(),
    reason="opt-in: needs TWINSIGHT_LLM_LIVE_TEST=1, a Groq key, Batfish and the S2 fixture")


def test_live_ai_proposal_for_s2_is_validated_and_simulated(client, make_user, tmp_path):
    from app.api.ai import get_llm_factory
    from app.main import app
    app.dependency_overrides.pop(get_llm_factory, None)  # the real Groq client
    run, _, findings = analyse(client, make_user, package_zip(tmp_path, "s2_required_access"))
    headers = {CSRF_HEADER: client.cookies.get(CSRF_COOKIE)}
    finding = next(f for f in findings if f["type"] == "policy_deny")
    candidate = client.post(f"/findings/{finding['id']}/candidates/ai", headers=headers).json()
    print("\nAI proposed:", candidate["change"], "\nrationale:", candidate["ai"]["rationale"],
          "\nvalidation:", candidate["validation"], candidate["validation_notes"])
    assert candidate["validation"] == "valid", candidate
    client.post(f"/candidates/{candidate['id']}/simulate", headers=headers)  # the human step
    view = client.get(f"/candidates/{candidate['id']}").json()
    print("verdict:", view["comparison"]["verdict"], view["comparison"]["groups"])
    assert view["result_state"] == "verified"
    assert view["comparison"]["verdict"] == "fix_works", view["comparison"]
