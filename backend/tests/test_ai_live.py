"""One real Groq call, only when you opt in: set TWINSIGHT_LLM_LIVE_TEST=1 and have the key in .env.
It costs a few hundred tokens. Skipped everywhere else."""
import os

import pytest

from app.core.config import Settings
from app.services.ai_explain import Facts, check_explanation, render_prompt, tidy, SYSTEM
from app.services.llm_client import GroqClient

settings = Settings()
pytestmark = pytest.mark.skipif(
    os.environ.get("TWINSIGHT_LLM_LIVE_TEST") != "1" or settings.groq_api_key is None,
    reason="opt-in: set TWINSIGHT_LLM_LIVE_TEST=1 and TWINSIGHT_GROQ_API_KEY in .env")


def test_live_explanation_of_an_s2_style_finding():
    facts = Facts(lines=["FINDING TYPE: policy_deny", "FINDING: Required access blocked by a firewall policy",
                         "TWINSIGHT SUMMARY: REQ-05: APP-S → DB-S TCP/1433 is blocked at I-FW by policy 40 (allow-app-db).",
                         "DEVICE: I-FW", "REQUIREMENT REQ-05 (access): app-s → db-s (TCP / 1433): allow (expected: allow)",
                         "TESTED FLOW: 10.10.30.10 -> 10.10.40.10 TCP/1433", "BATFISH RESULT: DENIED_OUT",
                         "DECIDING POLICY: 40 (allow-app-db), action DENY", "DECISION POINT: i-fw in vlan30 out vlan40"],
                  outcome="blocked", codes=["REQ-05"], must_mention=["policy 40"], policy_name="allow-app-db")
    client = GroqClient(settings)
    reply = tidy(client.complete([{"role": "system", "content": SYSTEM}, {"role": "user", "content": render_prompt(facts)}],
                                 settings.llm_explain_max_tokens, settings.llm_temperature))
    print("\n" + reply)
    print("checker:", check_explanation(reply, facts) or "passed")
    assert "**WHAT HAPPENED:**" in reply
