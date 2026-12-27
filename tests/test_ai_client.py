"""Tests for AI output validation (guards against invented or malformed replies)."""
import os
import sys
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import ai_client  # noqa: E402
from ai_client import validate_ai_output  # noqa: E402

GOOD = """Risk Score: 42
Summary: The PR adds a new endpoint without tests. No secrets were found in the diff.
Main Risks:
- No tests for the new endpoint
- Large change in auth module
Recommendation: Needs careful review"""


def test_valid_reply_is_accepted():
    assert validate_ai_output(GOOD) == GOOD


def test_missing_score_is_rejected():
    assert validate_ai_output(GOOD.replace("Risk Score: 42", "Score: 42")) is None


def test_score_out_of_range_is_rejected():
    assert validate_ai_output(GOOD.replace("42", "420")) is None


def test_unknown_recommendation_is_rejected():
    bad = GOOD.replace("Needs careful review", "Merge immediately")
    assert validate_ai_output(bad) is None


def test_empty_reply_is_rejected():
    assert validate_ai_output("") is None
    assert validate_ai_output(None) is None


def test_call_llm_uses_timeout_and_no_sdk_retries():
    # A hung provider must not stall the fallback chain: every call gets
    # an explicit timeout and SDK-level retries are disabled (the chain
    # itself retries via the next provider).
    captured = {}

    class FakeCompletions:
        def create(self, **kwargs):
            captured["create"] = kwargs
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content=" ok "))]
            )

    class FakeOpenAI:
        def __init__(self, **kwargs):
            captured["init"] = kwargs
            self.chat = SimpleNamespace(completions=FakeCompletions())

    with patch.object(ai_client, "OpenAI", FakeOpenAI):
        result = ai_client._call_llm("https://example.test", "key", "model", "prompt")

    assert result == "ok"
    assert captured["init"]["timeout"] == ai_client.AI_TIMEOUT_SECONDS
    assert captured["init"]["max_retries"] == 0
