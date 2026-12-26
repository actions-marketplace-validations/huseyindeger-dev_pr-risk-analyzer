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
    has_test = any("test" in f.lower() or "spec" in f.lower() for f in filenames)
    has_code = any(f.endswith((".py", ".js", ".ts", ".go", ".java", ".rb", ".php", ".rs")) for f in filenames)
    if has_code and not has_test:
        score += 20
        findings.append("No test files changed. Consider adding/updating tests.")

    # Sensitive files
    for name in filenames:
        if any(s in name for s in SENSITIVE_FILES):
            score += 15
            findings.append(f"Sensitive file changed: `{name}`")

    # Secrets in diff
    for f in files:
        patch = f.get("patch", "") or ""
        for pattern, label in SECRET_PATTERNS:
            if re.search(pattern, patch):
                score += 40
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

def get_pr_files(owner: str, repo: str, pr_number: int, token: str) -> list[dict]:
    url = f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_number}/files"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    resp = requests.get(url, headers=headers, timeout=30)
    resp.raise_for_status()
    return resp.json()


def post_comment(owner: str, repo: str, pr_number: int, token: str, body: str):
    url = f"https://api.github.com/repos/{owner}/{repo}/issues/{pr_number}/comments"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    resp = requests.post(url, headers=headers, json={"body": body}, timeout=30)
    resp.raise_for_status()
    print(f"[GitHub] Comment posted on PR #{pr_number}")


def build_comment(score: int, findings: list[str], ai_text: str | None, files_count: int) -> str:
    lines = [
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
        post_comment(owner, repo, pr_number, token, comment)
    except requests.HTTPError as e:
        # Fork PRs get a read-only token, so commenting is refused.
        # Don't fail the job for that; print the report to the log instead.
        print(f"[Analyzer] Could not post comment ({e}). Likely a fork PR with a read-only token.")
        print(comment)
    print(f"[Analyzer] Done. Risk score: {score}/100")


if __name__ == "__main__":
    main()
