"""Unit tests for rule-based checks. Run: python tests/test_rules.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from analyzer import check_rules, is_test_file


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


def test_latest_py_is_not_a_test_file():
    # Regression: "latest"/"contest" contain the substring "test" but
    # are ordinary source files, not tests.
    assert not is_test_file("src/latest.py")
    assert not is_test_file("src/contest.py")
    assert not is_test_file("src/protest_testament.py")  # contains 'test' mid-word
    files = [make_file("src/latest.py", 50, 10)]
    _, findings = check_rules(files)
    assert any("No test files changed" in f for f in findings), \
        "latest.py must not suppress the missing-tests warning"
    print("✅ test_latest_py_is_not_a_test_file passed")


def test_real_test_files_are_detected():
    for name in (
        "tests/test_app.py",
        "src/test_app.py",
        "app_test.go",
        "src/foo.test.ts",
        "src/foo.spec.rb",
        "src/FooTest.java",
        "src/FooTests.java",
        "__tests__/app.js",
    ):
        assert is_test_file(name), f"{name} should be recognised as a test file"
    files = [make_file("src/app.py", 50, 10), make_file("tests/test_app.py", 30, 0)]
    _, findings = check_rules(files)
    assert not any("No test files changed" in f for f in findings)
    print("✅ test_real_test_files_are_detected passed")


def test_secret_score_capped_per_file():
    # One file matching three secret patterns: all three are reported,
    # but the +40 penalty must be applied only once for that file.
    # Random-looking fake values (fragmented in source): this file lives
    # in a test-file context, so sequential fixture values would be
    # suppressed as synthetic noise by design.
    random_key = "Xk9Qm2Lp" + "7Rt4Vw8Yz3Bc6Nh5Jd"
    patch = (
        f'+api_key = "{random_key}"\n'
        '+password = "hunter2"\n'
        "+AKIA" + "9KQ2LP7RT4VW8YZ3"
    )
    files = [make_file("tests/test_config.py", 5, 1, patch)]
    score, findings = check_rules(files)
    critical = [f for f in findings if f.startswith("CRITICAL")]
    assert len(critical) == 3, f"expected 3 distinct secret findings, got {critical}"
    assert score == 40, f"secret penalty should be capped at +40 per file, got {score}"
    print("✅ test_secret_score_capped_per_file passed")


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
    test_latest_py_is_not_a_test_file()
    test_real_test_files_are_detected()
    test_secret_score_capped_per_file()
    test_sensitive_file()
    print("\nAll tests passed 🎉")
