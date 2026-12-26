"""Tests for AI output validation (guards against invented or malformed replies)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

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
