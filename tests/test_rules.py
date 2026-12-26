"""Unit tests for rule-based checks. Run: python tests/test_rules.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from analyzer import check_rules


def make_file(name, additions=10, deletions=5, patch=""):
    return {"filename": name, "additions": additions, "deletions": deletions, "patch": patch}


def test_small_safe_pr():
    files = [make_file("src/app.py", 10, 5)]
    score, findings = check_rules(files)
    assert score < 30, f"Small PR should be low risk, got {score}"
    print("✅ test_small_safe_pr passed")


def test_large_pr():
    files = [make_file("src/big.py", 800, 400)]
    score, findings = check_rules(files)
    assert score >= 30, f"Large PR should be risky, got {score}"
    print("✅ test_large_pr passed")


def test_secret_detection():
    patch = '+api_key = "1234567890abcdef1234567890"'
    files = [make_file("config.py", 5, 1, patch)]
    score, findings = check_rules(files)
    assert any("CRITICAL" in f for f in findings), "Secret should be flagged"
    print("✅ test_secret_detection passed")


def test_missing_tests():
    files = [make_file("src/feature.py", 50, 10)]
    score, findings = check_rules(files)
    assert any("test" in f.lower() for f in findings), "Missing tests should be flagged"
    print("✅ test_missing_tests passed")


def test_sensitive_file():
    files = [make_file(".env", 5, 1)]
    score, findings = check_rules(files)
    assert any("Sensitive" in f for f in findings), "Sensitive file should be flagged"
    print("✅ test_sensitive_file passed")


if __name__ == "__main__":
    test_small_safe_pr()
    test_large_pr()
    test_secret_detection()
    test_missing_tests()
    test_sensitive_file()
    print("\nAll tests passed 🎉")
