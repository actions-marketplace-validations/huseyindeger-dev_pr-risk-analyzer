"""
PR Risk Analyzer - Main entrypoint
Runs as a GitHub Action (Linux/Windows/macOS - Python is cross-platform).
Reads PR files via GitHub API, applies rule-based checks,
optionally adds AI analysis with hybrid fallback,
and posts a comment on the PR.

Local demo (no GitHub event needed):
    python src/analyzer.py --demo
"""
import os
import re
import json
import sys

import requests

sys.path.insert(0, os.path.dirname(__file__))
from ai_client import analyze_with_ai

# ---------- Rule-based checks (free, no API key, works everywhere) ----------

SECRET_PATTERNS = [
    (r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]", "Possible API key in code"),
    (r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{4,}['\"]", "Possible hardcoded password"),
    (r"AKIA[0-9A-Z]{16}", "Possible AWS access key"),
    (r"ghp_[A-Za-z0-9]{36}", "Possible GitHub personal token"),
    (r"sk-[A-Za-z0-9\-_]{20,}", "Possible OpenAI-style secret key"),
    (r"(?i)-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private key block"),
]

SENSITIVE_FILES = (".env", "docker-compose", "Dockerfile", "package-lock.json", "requirements.txt", ".github/workflows/", "terraform", ".tfvars")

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


def check_rules(files: list[dict]) -> tuple[int, list[str]]:
    """Returns (risk_score 0-100, findings list)."""
    findings = []
    score = 0

    total_additions = sum(f.get("additions", 0) for f in files)
    total_deletions = sum(f.get("deletions", 0) for f in files)
    total_lines = total_additions + total_deletions
    filenames = [f["filename"] for f in files]

    # Large PR
    if total_lines > 1000:
        score += 30
        findings.append(f"Very large PR: {total_lines} lines changed. Hard to review safely.")
    elif total_lines > 500:
        score += 20
        findings.append(f"Large PR: {total_lines} lines changed.")
    elif total_lines > 200:
        score += 10
        findings.append(f"Medium PR: {total_lines} lines changed.")

    # Many files
    if len(files) > 20:
        score += 10
        findings.append(f"Many files changed: {len(files)} files.")

    # No tests
    has_test = any(is_test_file(name) for name in filenames)
    has_code = any(f.endswith((".py", ".js", ".ts", ".go", ".java", ".rb", ".php", ".rs")) for f in filenames)
    if has_code and not has_test:
        score += 20
        findings.append("No test files changed. Consider adding/updating tests.")

    # Sensitive files
    for name in filenames:
        if any(s in name for s in SENSITIVE_FILES):
            score += 15
            findings.append(f"Sensitive file changed: `{name}`")

    # Secrets in diff: every distinct label is reported, but the +40
    # penalty is applied at most once per file. A single file matching
    # several patterns is already critical; stacking +40 per pattern
    # would inflate the score without adding information.
    for f in files:
        patch = f.get("patch", "") or ""
        matched_labels = []
        for pattern, label in SECRET_PATTERNS:
            if label not in matched_labels and re.search(pattern, patch):
                matched_labels.append(label)
        if matched_labels:
            score += 40
            for label in matched_labels:
                findings.append(f"CRITICAL: {label} in `{f['filename']}`")

    # TODO/FIXME added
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

def run_demo():
    print("=== PR Risk Analyzer - Demo Mode ===\n")
    demo_files = [
        {"filename": "src/app.py", "additions": 600, "deletions": 200,
         "patch": '+api_key = "1234567890abcdef1234567890"\n+def new_feature():\n+    pass'},
        {"filename": ".env", "additions": 5, "deletions": 1, "patch": "+DEBUG=True"},
        {"filename": "README.md", "additions": 20, "deletions": 5, "patch": "+## New docs"},
    ]
    score, findings = check_rules(demo_files)
    diff_summary = "\n\n".join(f"--- {f['filename']} ---\n{f['patch']}" for f in demo_files)
    ai_text = analyze_with_ai(diff_summary, [f["filename"] for f in demo_files])
    print(build_comment(score, findings, ai_text, len(demo_files)))


# ---------- Main ----------

def main():
    if "--demo" in sys.argv:
        run_demo()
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
    score, findings = check_rules(files)

    diff_parts = []
    for f in files[:15]:
        patch = (f.get("patch") or "")[:1500]
        diff_parts.append(f"--- {f['filename']} ---\n{patch}")
    diff_summary = "\n\n".join(diff_parts)

    ai_text = analyze_with_ai(diff_summary, [f["filename"] for f in files])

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
