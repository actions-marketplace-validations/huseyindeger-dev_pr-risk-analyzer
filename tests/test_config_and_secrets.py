"""Tests for .pr-risk.yml config loading, expanded secret scanning,
and risk-prioritised AI diff building."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from analyzer import build_diff_summary, check_rules, load_config, resolve_config  # noqa: E402


def make_file(name, additions=10, deletions=5, patch=""):
    return {"filename": name, "additions": additions, "deletions": deletions, "patch": patch}


def write_config(tmpdir, text):
    path = os.path.join(tmpdir, ".pr-risk.yml")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


# Random-looking (non-sequential) fake credential: detection tests that
# run in a test-file context must use values that do not look like
# synthetic fixtures, or the fixture-noise suppression will (correctly)
# treat them as test data. Split into fragments so this source line
# itself contains no complete credential-shaped literal.
RANDOM_API_KEY = "Xk9Qm2Lp" + "7Rt4Vw8Yz3Bc6Nh5Jd"


# ---------- Config loading ----------

def test_missing_config_uses_defaults():
    with tempfile.TemporaryDirectory() as tmp:
        cfg = load_config(os.path.join(tmp, "does-not-exist.yml"))
    assert cfg["thresholds"]["medium_pr_lines"] == 200
    assert cfg["penalties"]["secret"] == 40
    assert cfg["checks"]["secrets"] is True


def test_config_merges_over_defaults_and_sorts_thresholds():
    with tempfile.TemporaryDirectory() as tmp:
        path = write_config(tmp, """
thresholds:
  medium_pr_lines: 600
  large_pr_lines: 500
penalties:
  secret: 5
checks:
  todos: false
sensitive_files:
  - "custom/"
""")
        cfg = load_config(path)
    # Thresholds are re-ordered ascending (600/500 -> 500/600), unset keys keep defaults.
    assert cfg["thresholds"]["medium_pr_lines"] == 500
    assert cfg["thresholds"]["large_pr_lines"] == 600
    assert cfg["thresholds"]["very_large_pr_lines"] == 1000
    assert cfg["penalties"]["secret"] == 5
    assert cfg["penalties"]["sensitive_file"] == 15
    assert cfg["checks"]["todos"] is False
    assert cfg["checks"]["secrets"] is True
    assert cfg["sensitive_files"] == ["custom/"]


def test_invalid_config_values_fall_back_to_defaults():
    with tempfile.TemporaryDirectory() as tmp:
        path = write_config(tmp, """
thresholds:
  medium_pr_lines: soon
penalties:
  secret: 999
checks:
  secrets: "yes please"
unknown_key: 123
""")
        cfg = load_config(path)
    assert cfg["thresholds"]["medium_pr_lines"] == 200
    assert cfg["penalties"]["secret"] == 40
    assert cfg["checks"]["secrets"] is True


def test_malformed_yaml_falls_back_to_defaults():
    with tempfile.TemporaryDirectory() as tmp:
        path = write_config(tmp, "thresholds: [1,\n")
        cfg = load_config(path)
    assert cfg["thresholds"]["medium_pr_lines"] == 200


def test_non_mapping_config_falls_back_to_defaults():
    with tempfile.TemporaryDirectory() as tmp:
        path = write_config(tmp, "- just\n- a\n- list\n")
        cfg = load_config(path)
    assert cfg == resolve_config(None)


# ---------- check_rules honours config ----------

def test_check_rules_custom_thresholds_and_penalties():
    files = [make_file("src/app.py", 40, 20)]  # 60 lines, no tests
    cfg = {
        "thresholds": {"medium_pr_lines": 50, "large_pr_lines": 500, "very_large_pr_lines": 1000},
        "penalties": {"medium_pr": 7, "missing_tests": 3},
    }
    score, findings = check_rules(files, cfg)
    assert score == 10, f"expected 7 (medium) + 3 (missing tests), got {score}"
    assert any("Medium PR: 60 lines" in f for f in findings)


def test_check_rules_can_disable_all_checks():
    patch = '+api_key = "1234567890abcdef1234567890"\n+# TODO: fix later'
    files = [make_file(".env", 5, 1, patch), make_file("src/app.py", 5, 1, patch)]
    cfg = {"checks": {"secrets": False, "sensitive_files": False, "missing_tests": False,
                       "large_pr": False, "todos": False}}
    score, findings = check_rules(files, cfg)
    assert score == 0
    assert findings == []


def test_custom_sensitive_files_replace_defaults():
    files = [make_file("custom/secret.txt", 1, 0), make_file(".env", 1, 0)]
    cfg = {"sensitive_files": ["custom/"]}
    _, findings = check_rules(files, cfg)
    assert any("custom/secret.txt" in f for f in findings)
    assert not any("`.env`" in f for f in findings)


# ---------- Expanded secret scanning ----------

def test_secret_only_on_added_lines_is_flagged():
    patch = f'-api_key = "{RANDOM_API_KEY}"\n+api_key = "{RANDOM_API_KEY}"'
    _, findings = check_rules([make_file("tests/test_x.py", 1, 1, patch)])
    assert any("CRITICAL" in f for f in findings)


def test_secret_only_on_removed_lines_is_not_flagged():
    patch = '-api_key = "1234567890abcdef1234567890"'
    score, findings = check_rules([make_file("tests/test_x.py", 0, 1, patch)])
    assert not any("CRITICAL" in f for f in findings)
    assert score == 0


def test_placeholder_secret_is_ignored_but_real_one_is_flagged():
    patch = (
        '+api_key = "your-api-key-here-example"\n'
        f'+api_key = "{RANDOM_API_KEY}"'
    )
    _, findings = check_rules([make_file("tests/test_x.py", 2, 0, patch)])
    critical = [f for f in findings if f.startswith("CRITICAL")]
    assert len(critical) == 1, f"placeholder must be skipped, real secret flagged once: {critical}"


def test_new_token_types_are_detected():
    cases = [
        ("github_pat_" + "11Xk9Qm2Lp7" + "Rt4Vw8Yz3Bc6Nh5Jd", "GitHub fine-grained token"),
        ("AIza" + "A" * 35, "Google API key"),
        ("xoxb-" + "9Kq2Lp7Rt4" + "Vw8Yz3Bc6N", "Slack token"),
        ("eyJ" + "Xk9Qm2Lp7R" + "." + "t4Vw8Yz3Bc" + "." + "6Nh5Jd2Kq9", "JWT"),
        ("postgres://user:hunter22@db.example.com/app", "connection URL"),
    ]
    for token, label in cases:
        patch = f"+value = '{token}'"
        _, findings = check_rules([make_file("tests/test_x.py", 1, 0, patch)])
        assert any(label in f for f in findings), f"{label} not detected in {patch!r}: {findings}"


# ---------- AI diff prioritisation ----------

def test_build_diff_summary_prioritises_risky_files():
    files = [
        make_file("README.md", 4000, 0, "+" + "docs " * 1000),
        make_file("src/app.py", 10, 0, "+print('hello')"),
        make_file(".env", 2, 0, "+DEBUG=True"),
    ]
    cfg = {"ai": {"max_files": 2, "max_chars_per_file": 100, "max_total_chars": 500}}
    summary = build_diff_summary(files, cfg)
    assert ".env" in summary
    assert "src/app.py" in summary
    assert "README.md" not in summary  # pushed out by max_files priority selection
    assert "truncated" in summary
    assert len(summary) <= 500


def test_build_diff_summary_includes_secret_files_first():
    files = [
        make_file("docs/guide.md", 10, 0, "+lots of documentation text"),
        make_file("src/config.py", 10, 0, '+api_key = "1234567890abcdef1234567890"'),
    ]
    cfg = {"ai": {"max_files": 1, "max_chars_per_file": 1500, "max_total_chars": 12000}}
    summary = build_diff_summary(files, cfg)
    assert "src/config.py" in summary
    assert "docs/guide.md" not in summary


def test_build_diff_summary_empty():
    assert build_diff_summary([]) == ""


if __name__ == "__main__":
    test_missing_config_uses_defaults()
    test_config_merges_over_defaults_and_sorts_thresholds()
    test_invalid_config_values_fall_back_to_defaults()
    test_malformed_yaml_falls_back_to_defaults()
    test_non_mapping_config_falls_back_to_defaults()
    test_check_rules_custom_thresholds_and_penalties()
    test_check_rules_can_disable_all_checks()
    test_custom_sensitive_files_replace_defaults()
    test_secret_only_on_added_lines_is_flagged()
    test_secret_only_on_removed_lines_is_not_flagged()
    test_placeholder_secret_is_ignored_but_real_one_is_flagged()
    test_new_token_types_are_detected()
    test_build_diff_summary_prioritises_risky_files()
    test_build_diff_summary_includes_secret_files_first()
    test_build_diff_summary_empty()
    print("\nAll config/secret/diff tests passed 🎉")
