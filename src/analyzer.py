"""
PR Risk Analyzer - Main entrypoint
Runs as a GitHub Action (Linux/Windows/macOS - Python is cross-platform).
Reads PR files via GitHub API, applies rule-based checks,
optionally adds AI analysis with hybrid fallback,
and posts a comment on the PR.

Local demo (no GitHub event needed):
    python src/analyzer.py --demo
"""
import copy
import json
import os
import re
import sys

import requests

try:
    import yaml
except ImportError:  # PyYAML is a declared dependency; degrade gracefully without it.
    yaml = None

sys.path.insert(0, os.path.dirname(__file__))
from ai_client import analyze_with_ai

# ---------- Rule-based checks (free, no API key, works everywhere) ----------

SECRET_PATTERNS = [
    (r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]", "Possible API key in code"),
    (r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{6,}['\"]", "Possible hardcoded password"),
    (r"(?i)(secret|access[_-]?token|auth[_-]?token|private[_-]?key)\s*[:=]\s*['\"][^'\"]{8,}['\"]", "Possible hardcoded secret"),
    (r"AKIA[0-9A-Z]{16}", "Possible AWS access key"),
    (r"ASIA[0-9A-Z]{16}", "Possible AWS temporary access key"),
    (r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?", "Possible AWS secret access key"),
    (r"ghp_[A-Za-z0-9]{36,}", "Possible GitHub personal token"),
    (r"github_pat_[A-Za-z0-9_]{20,}", "Possible GitHub fine-grained token"),
    (r"gh[pousr]_[A-Za-z0-9]{36,}", "Possible GitHub token"),
    (r"AIza[0-9A-Za-z\-_]{35}", "Possible Google API key"),
    (r"sk-[A-Za-z0-9\-_]{20,}", "Possible OpenAI-style secret key"),
    (r"xox[baprs]-[A-Za-z0-9-]{10,}", "Possible Slack token"),
    (r"https://hooks\.slack\.com/services/T[A-Za-z0-9]{8,}/B[A-Za-z0-9]{8,}/[A-Za-z0-9]{20,}", "Possible Slack webhook URL"),
    (r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "Possible JWT"),
    (r"(?i)bearer\s+[A-Za-z0-9._\-]{20,}", "Possible bearer token"),
    (r"(?i)(postgres(ql)?|mysql|mongodb(\+srv)?)://[^\s/:@'\"]+:[^\s/@'\"]{3,}@", "Possible credential in connection URL"),
    (r"(?i)-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private key block"),
]

# Matches containing these markers are placeholders/documentation values,
# not real secrets, and are ignored by the generic assignment patterns.
_SECRET_PLACEHOLDERS = (
    "example", "placeholder", "change-me", "changeme", "your-", "your_",
    "yourkey", "your-key", "xxxx", "dummy", "sample", "redacted", "<", "todo",
)

SENSITIVE_FILES = (".env", "docker-compose", "Dockerfile", "package-lock.json", "requirements.txt", ".github/workflows/", "terraform", ".tfvars")


def _added_lines(patch: str) -> str:
    """Return only the *added* lines of a unified diff patch.

    Secrets that appear solely on removed/context lines are not reported
    as new risks in this PR.
    """
    return "\n".join(
        line[1:] for line in patch.splitlines()
        if line.startswith("+") and not line.startswith("+++")
    )


def _has_real_secret_match(pattern: str, patch: str) -> bool:
    """True if *pattern* matches an added line with a non-placeholder value."""
    added = _added_lines(patch)
    if not added:
        return False
    for match in re.finditer(pattern, added):
        lowered = match.group(0).lower()
        if not any(token in lowered for token in _SECRET_PLACEHOLDERS):
            return True
    return False


# ---------- Configuration (.pr-risk.yml) ----------

DEFAULT_CONFIG = {
    "thresholds": {
        "medium_pr_lines": 200,
        "large_pr_lines": 500,
        "very_large_pr_lines": 1000,
        "many_files": 20,
    },
    "penalties": {
        "secret": 40,
        "sensitive_file": 15,
        "missing_tests": 20,
        "medium_pr": 10,
        "large_pr": 20,
        "very_large_pr": 30,
        "many_files": 10,
    },
    "checks": {
        "secrets": True,
        "sensitive_files": True,
        "missing_tests": True,
        "large_pr": True,
        "todos": True,
    },
    "sensitive_files": list(SENSITIVE_FILES),
    "ai": {
        "max_files": 20,
        "max_chars_per_file": 1500,
        "max_total_chars": 12000,
    },
}


def _merge_config(defaults: dict, user: dict, section: str = "") -> tuple[dict, list[str]]:
    """Deep-merge *user* onto *defaults*, type/range-checking every leaf.

    Invalid values are ignored (with warnings) so a broken config file
    can never break or silently weaken the analysis unexpectedly.
    """
    merged = copy.deepcopy(defaults)
    warnings: list[str] = []
    if not isinstance(user, dict):
        return merged, [f"{section or 'config'}: expected a mapping, ignoring supplied value"]
    for key, value in user.items():
        where = f"{section}.{key}" if section else key
        if key not in defaults:
            warnings.append(f"unknown config key '{where}' ignored")
            continue
        default = defaults[key]
        if isinstance(default, dict):
            sub, sub_warnings = _merge_config(default, value, where)
            merged[key] = sub
            warnings.extend(sub_warnings)
        elif isinstance(default, bool):
            if isinstance(value, bool):
                merged[key] = value
            else:
                warnings.append(f"'{where}' must be true/false, ignoring {value!r}")
        elif isinstance(default, int):
            if isinstance(value, bool) or not isinstance(value, int):
                warnings.append(f"'{where}' must be an integer, ignoring {value!r}")
            elif section == "penalties" and not 0 <= value <= 100:
                warnings.append(f"'{where}' must be between 0 and 100, ignoring {value}")
            elif section != "penalties" and value < 1:
                warnings.append(f"'{where}' must be at least 1, ignoring {value}")
            else:
                merged[key] = value
        elif isinstance(default, list):
            if isinstance(value, list) and all(isinstance(v, str) for v in value):
                merged[key] = list(value)
            else:
                warnings.append(f"'{where}' must be a list of strings, ignoring supplied value")
    return merged, warnings


def resolve_config(user_config: dict | None = None) -> dict:
    """Return a complete, validated config (defaults filled in)."""
    merged, warnings = _merge_config(DEFAULT_CONFIG, user_config or {})
    for warning in warnings:
        print(f"[Config] Warning: {warning}")
    # Keep size thresholds in ascending order regardless of input order.
    thresholds = merged["thresholds"]
    ordered = sorted([
        thresholds["medium_pr_lines"],
        thresholds["large_pr_lines"],
        thresholds["very_large_pr_lines"],
    ])
    thresholds["medium_pr_lines"], thresholds["large_pr_lines"], thresholds["very_large_pr_lines"] = ordered
    return merged


def load_config(path: str | None = None) -> dict:
    """Load `.pr-risk.yml` (or *path* / `$PR_RISK_CONFIG`) over the defaults.

    A missing file simply means "use defaults". An unreadable or invalid
    file also falls back to defaults with a warning — the analysis must
    never crash because of a config typo.
    """
    path = path or os.getenv("PR_RISK_CONFIG", "").strip() or ".pr-risk.yml"
    if not path or not os.path.exists(path):
        return resolve_config(None)
    if yaml is None:
        print("[Config] Warning: PyYAML is not installed; using default config.")
        return resolve_config(None)
    try:
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except Exception as exc:  # malformed YAML, permission errors, ...
        print(f"[Config] Warning: could not parse '{path}' ({exc}); using default config.")
        return resolve_config(None)
    if not isinstance(data, dict):
        print(f"[Config] Warning: '{path}' must contain a YAML mapping; using default config.")
        return resolve_config(None)
    print(f"[Config] Loaded '{path}'.")
    return resolve_config(data)


def _config_path_from_args(argv: list[str] | None = None) -> str | None:
    """Extract `--config <path>` / `--config=<path>` from CLI arguments."""
    args = list(sys.argv[1:] if argv is None else argv)
    for index, arg in enumerate(args):
        if arg.startswith("--config="):
            return arg.split("=", 1)[1] or None
        if arg == "--config" and index + 1 < len(args):
            return args[index + 1]
    return None

_TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs"}


def is_test_file(filename: str) -> bool:
    """Return True if *filename* looks like a test file.

    Deliberately stricter than a substring check: ``latest.py`` or
    ``contest.py`` merely *contain* the letters "test" and must not count
    as tests. Recognised shapes include ``tests/`` directories,
    ``test_*.py``, ``*_test.go``, ``*.test.ts``, ``*.spec.rb`` and
    CamelCase suffixes such as ``FooTest.java``.
    """
    path = filename.replace("\\", "/")
    parts = path.split("/")

    if any(part.lower() in _TEST_DIRS for part in parts[:-1]):
        return True

    basename = parts[-1]
    lower = basename.lower()
    if ".test." in lower or ".spec." in lower:
        return True

    stem = lower.rsplit(".", 1)[0] if "." in lower else lower
    if stem in {"test", "tests", "conftest"}:
        return True
    if stem.startswith(("test_", "test-")):
        return True
    if stem.endswith(("_test", "-test", "_tests", "_spec", "-spec", "_specs")):
        return True

    # CamelCase suffixes (Java/C# style): require a capital 'T' so that
    # e.g. "Latest" / "Contest" (lowercase 't') do not match.
    original_stem = basename.rsplit(".", 1)[0] if "." in basename else basename
    return bool(re.search(r"(?<=[a-z0-9])(Test|Tests|TestCase)$", original_stem))


def check_rules(files: list[dict], config: dict | None = None) -> tuple[int, list[str]]:
    """Returns (risk_score 0-100, findings list).

    *config* may be a full config from :func:`load_config`, a partial
    user dict, or None (defaults). Thresholds, penalties and which
    checks run are all configurable via `.pr-risk.yml`.
    """
    cfg = resolve_config(config)
    thresholds = cfg["thresholds"]
    penalties = cfg["penalties"]
    checks = cfg["checks"]

    findings = []
    score = 0

    total_additions = sum(f.get("additions", 0) for f in files)
    total_deletions = sum(f.get("deletions", 0) for f in files)
    total_lines = total_additions + total_deletions
    filenames = [f["filename"] for f in files]

    # Large PR
    if checks["large_pr"]:
        if total_lines > thresholds["very_large_pr_lines"]:
            score += penalties["very_large_pr"]
            findings.append(f"Very large PR: {total_lines} lines changed. Hard to review safely.")
        elif total_lines > thresholds["large_pr_lines"]:
            score += penalties["large_pr"]
            findings.append(f"Large PR: {total_lines} lines changed.")
        elif total_lines > thresholds["medium_pr_lines"]:
            score += penalties["medium_pr"]
            findings.append(f"Medium PR: {total_lines} lines changed.")

        # Many files
        if len(files) > thresholds["many_files"]:
            score += penalties["many_files"]
            findings.append(f"Many files changed: {len(files)} files.")

    # No tests
    if checks["missing_tests"]:
        has_test = any(is_test_file(name) for name in filenames)
        has_code = any(f.endswith((".py", ".js", ".ts", ".go", ".java", ".rb", ".php", ".rs")) for f in filenames)
        if has_code and not has_test:
            score += penalties["missing_tests"]
            findings.append("No test files changed. Consider adding/updating tests.")

    # Sensitive files
    if checks["sensitive_files"]:
        sensitive = cfg["sensitive_files"]
        for name in filenames:
            if any(s in name for s in sensitive):
                score += penalties["sensitive_file"]
                findings.append(f"Sensitive file changed: `{name}`")

    # Secrets in added lines only: every distinct label is reported, but
    # the secret penalty is applied at most once per file. A single file
    # matching several patterns is already critical; stacking the
    # penalty per pattern would inflate the score without new information.
    if checks["secrets"]:
        for f in files:
            patch = f.get("patch", "") or ""
            matched_labels = []
            for pattern, label in SECRET_PATTERNS:
                if label not in matched_labels and _has_real_secret_match(pattern, patch):
                    matched_labels.append(label)
            if matched_labels:
                score += penalties["secret"]
                for label in matched_labels:
                    findings.append(f"CRITICAL: {label} in `{f['filename']}`")

    # TODO/FIXME added
    if checks["todos"]:
        for f in files:
            patch = f.get("patch", "") or ""
            if re.search(r"^\+\s*(#|//).*(TODO|FIXME|HACK)", patch, re.MULTILINE):
                findings.append(f"TODO/FIXME added in `{f['filename']}`")

    return min(score, 100), findings


def risk_label(score: int) -> str:
    if score >= 60:
        return "🔴 High"
    if score >= 30:
        return "🟡 Medium"
    return "🟢 Low"


_CODE_EXTENSIONS = (".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".java", ".rb", ".php", ".rs", ".c", ".cpp", ".cs")


def _ai_priority(file: dict, sensitive_files: list[str]) -> int:
    """Rank a file for inclusion in the (size-limited) AI diff.

    In a huge PR we cannot send everything, so the files most likely to
    matter for a risk review go first: suspected secrets, sensitive
    files, CI/config and source code — ahead of lockfiles and docs.
    """
    filename = file.get("filename", "")
    lower = filename.lower()
    patch = file.get("patch", "") or ""
    priority = 0

    if any(s in filename for s in sensitive_files):
        priority += 50
    if ".github/workflows/" in filename:
        priority += 40
    if patch and any(_has_real_secret_match(pattern, patch) for pattern, _ in SECRET_PATTERNS):
        priority += 80

    changed = min(file.get("additions", 0) + file.get("deletions", 0), 1000)
    priority += changed // 100

    if is_test_file(filename):
        priority += 5
    elif lower.endswith(_CODE_EXTENSIONS):
        priority += 20

    basename = lower.rsplit("/", 1)[-1]
    if lower.endswith((".yml", ".yaml", ".toml", ".ini", ".cfg", ".env")) or basename in {"dockerfile", "docker-compose.yml", "docker-compose.yaml"}:
        priority += 25

    if basename in {"package-lock.json", "yarn.lock", "poetry.lock", "cargo.lock", "pnpm-lock.yaml"}:
        priority -= 40  # huge, low-signal diffs for an AI risk review
    elif lower.endswith((".md", ".rst", ".txt")):
        priority += 1

    if not patch:
        priority -= 50  # binary / rename without a textual diff

    return priority


def build_diff_summary(files: list[dict], config: dict | None = None) -> str:
    """Build the diff text sent to the AI, within a character budget.

    Files are ranked by :func:`_ai_priority` (not merely truncated in
    API order), at most ``ai.max_files`` are included, each patch is
    capped at ``ai.max_chars_per_file``, and the total stays within
    ``ai.max_total_chars``. A footer notes when anything was omitted.
    """
    if not files:
        return ""
    cfg = resolve_config(config)
    ai = cfg["ai"]

    ranked = sorted(
        range(len(files)),
        key=lambda i: (-_ai_priority(files[i], cfg["sensitive_files"]), i),
    )
    selected = ranked[: ai["max_files"]]
    was_truncated = len(selected) < len(files)

    # Reserve room for the truncation footer so the total stays in budget.
    reserve = 180 if len(files) > 1 else 0
    budget = ai["max_total_chars"] - reserve
    if budget <= 0:
        budget = ai["max_total_chars"]

    parts: list[str] = []
    used = 0
    for index in selected:
        file = files[index]
        header = f"--- {file.get('filename', '')} ---"
        separator_len = 2 if parts else 0  # the blank line between sections
        remaining = budget - used - separator_len
        if remaining <= len(header) + 1:
            was_truncated = True
            break
        patch = file.get("patch", "") or ""
        patch_budget = min(ai["max_chars_per_file"], remaining - len(header) - 1)
        segment = patch[:patch_budget]
        if len(segment) < len(patch):
            was_truncated = True
        section = f"{header}\n{segment}" if segment else header
        parts.append(section)
        used += separator_len + len(section)

    summary = "\n\n".join(parts)
    if was_truncated:
        summary += (
            f"\n\n[... diff truncated for AI review: "
            f"showing {len(parts)} of {len(files)} file(s) ...]"
        )
    return summary


# ---------- GitHub API ----------

# Hidden marker embedded in every comment we post. On later events
# (e.g. a new push to the PR) we search for it and *update* our previous
# comment instead of spamming the PR with a fresh one each time.
COMMENT_MARKER = "<!-- pr-risk-analyzer -->"


def _github_headers(token: str) -> dict:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def _fetch_paginated(url: str, token: str, per_page: int = 100) -> list:
    """GET *url* page by page until a short page signals the end.

    GitHub defaults to 30 items per page, so a single request silently
    truncates PRs with many changed files (or issues with many comments).
    """
    items: list = []
    page = 1
    while True:
        resp = requests.get(
            url,
            headers=_github_headers(token),
            params={"per_page": per_page, "page": page},
            timeout=30,
        )
        resp.raise_for_status()
        batch = resp.json()
        if not isinstance(batch, list):
            raise ValueError(f"Unexpected GitHub API response for {url}: {batch!r}")
        items.extend(batch)
        if len(batch) < per_page:
            return items
        page += 1


def get_pr_files(owner: str, repo: str, pr_number: int, token: str) -> list[dict]:
    url = f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_number}/files"
    return _fetch_paginated(url, token)


def post_comment(owner: str, repo: str, pr_number: int, token: str, body: str):
    url = f"https://api.github.com/repos/{owner}/{repo}/issues/{pr_number}/comments"
    resp = requests.post(url, headers=_github_headers(token), json={"body": body}, timeout=30)
    resp.raise_for_status()
    print(f"[GitHub] Comment posted on PR #{pr_number}")


def find_existing_risk_comment(owner: str, repo: str, pr_number: int, token: str) -> dict | None:
    """Return our previously posted risk comment, or None if there is none."""
    url = f"https://api.github.com/repos/{owner}/{repo}/issues/{pr_number}/comments"
    for comment in _fetch_paginated(url, token):
        if COMMENT_MARKER in (comment.get("body") or ""):
            return comment
    return None


def upsert_comment(owner: str, repo: str, pr_number: int, token: str, body: str) -> int | None:
    """Update our previous comment if one exists, otherwise post a new one.

    Returns the id of the updated comment, or None when a new comment
    was created.
    """
    existing = find_existing_risk_comment(owner, repo, pr_number, token)
    if existing is None:
        post_comment(owner, repo, pr_number, token, body)
        return None

    url = f"https://api.github.com/repos/{owner}/{repo}/issues/comments/{existing['id']}"
    resp = requests.patch(url, headers=_github_headers(token), json={"body": body}, timeout=30)
    resp.raise_for_status()
    print(f"[GitHub] Updated existing risk comment on PR #{pr_number}")
    return existing["id"]


def build_comment(score: int, findings: list[str], ai_text: str | None, files_count: int) -> str:
    lines = [
        COMMENT_MARKER,
        "## 🛡️ PR Risk Analysis",
        "",
        f"**Risk Score: {score}/100 ({risk_label(score)})** · {files_count} file(s) changed",
        "",
    ]
    if findings:
        lines.append("### Rule-based findings")
        for f in findings:
            lines.append(f"- {f}")
        lines.append("")
    else:
        lines.append("✅ No rule-based risks found.")
        lines.append("")

    if ai_text:
        lines.append("### AI Review")
        lines.append(ai_text)
        lines.append("")
    else:
        lines.append("> *AI review unavailable (no key or all providers rate-limited). Rule-based analysis above still applies.*")
        lines.append("")

    lines.append("---")
    lines.append("*Powered by [PR Risk Analyzer](https://github.com/huseyindeger-dev/pr-risk-analyzer) · Rule checks are free, AI part uses your own free key (Groq/Gemini).*")
    return "\n".join(lines)


# ---------- Demo mode (local, no GitHub needed) ----------

def run_demo(config: dict | None = None):
    print("=== PR Risk Analyzer - Demo Mode ===\n")
    config = resolve_config(config)
    demo_files = [
        {"filename": "src/app.py", "additions": 600, "deletions": 200,
         "patch": '+api_key = "1234567890abcdef1234567890"\n+def new_feature():\n+    pass'},
        {"filename": ".env", "additions": 5, "deletions": 1, "patch": "+DEBUG=True"},
        {"filename": "README.md", "additions": 20, "deletions": 5, "patch": "+## New docs"},
    ]
    score, findings = check_rules(demo_files, config)
    diff_summary = build_diff_summary(demo_files, config)
    ai_text = analyze_with_ai(
        diff_summary,
        [f["filename"] for f in demo_files],
        max_diff_chars=config["ai"]["max_total_chars"],
    )
    print(build_comment(score, findings, ai_text, len(demo_files)))


# ---------- Main ----------

def main():
    config = load_config(_config_path_from_args())

    if "--demo" in sys.argv:
        run_demo(config)
        return

    token = os.getenv("GITHUB_TOKEN", "").strip()
    event_path = os.getenv("GITHUB_EVENT_PATH", "")

    if not token or not event_path or not os.path.exists(event_path):
        print("GITHUB_TOKEN / GITHUB_EVENT_PATH not set.")
        print("This script runs as a GitHub Action, or use: python src/analyzer.py --demo")
        sys.exit(1)

    with open(event_path) as fh:
        event = json.load(fh)

    pr = event.get("pull_request", {})
    pr_number = pr.get("number")
    repo_full = event.get("repository", {}).get("full_name", "")
    if not pr_number or "/" not in repo_full:
        print("Not a pull_request event, exiting.")
        return

    owner, repo = repo_full.split("/", 1)
    print(f"[Analyzer] Analyzing {owner}/{repo} PR #{pr_number}...")

    files = get_pr_files(owner, repo, pr_number, token)
    score, findings = check_rules(files, config)

    # Risk-prioritised, budget-capped diff for the AI (see build_diff_summary).
    diff_summary = build_diff_summary(files, config)

    ai_text = analyze_with_ai(
        diff_summary,
        [f["filename"] for f in files],
        max_diff_chars=config["ai"]["max_total_chars"],
    )

    comment = build_comment(score, findings, ai_text, len(files))
    try:
        upsert_comment(owner, repo, pr_number, token, comment)
    except requests.HTTPError as e:
        # Fork PRs get a read-only token, so commenting is refused.
        # Don't fail the job for that; print the report to the log instead.
        print(f"[Analyzer] Could not post comment ({e}). Likely a fork PR with a read-only token.")
        print(comment)
    print(f"[Analyzer] Done. Risk score: {score}/100")


if __name__ == "__main__":
    main()
