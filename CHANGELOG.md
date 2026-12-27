# Changelog

## [Unreleased]

## [v1.2.0] - 2026-12-27
### Added
- Config file: optional `.pr-risk.yml` (new `config-path` action input) tunes size thresholds, penalties, which checks run, sensitive-file patterns, and the AI diff budget — invalid values fall back to defaults with a warning
- Expanded secret scanning: GitHub fine-grained/OAuth tokens, AWS temporary keys, Google API keys, Slack tokens/webhooks, JWTs, bearer tokens, and credentials in connection URLs
- Risk-prioritised AI diff: files most likely to matter (suspected secrets, sensitive files, CI/config, source) are sent to the AI first within a configurable budget, instead of simply truncating the first files
- CI quality gates: Ruff lint (`pyproject.toml`) and coverage reporting with a 70% minimum

### Changed
- Secret checks now scan only *added* diff lines, and placeholder values (`your-api-key-here`, `example`, ...) are ignored to reduce false positives
- Default AI diff budget raised from 6,000 to 12,000 characters (configurable, hard-capped in the AI client)

## [v1.1.0] - 2026-12-27
### Added
- Documentation and log messages are now fully in English; the Turkish getting-started guide was replaced by `GETTING_STARTED.md`
- Single-comment upsert: re-runs on new PR pushes update the existing risk comment (found via a hidden `<!-- pr-risk-analyzer -->` marker) instead of posting a new one each time
- GitHub API pagination for PR files and issue comments, so PRs with more than 30 changed files are fully analysed
- AI reply validation: malformed or invented answers are rejected and the next provider is tried
- Stricter AI prompt: only facts from the diff, diff treated as untrusted (prompt-injection guard)
- Fork-PR safe: if the token can't comment, the report is printed to the job log instead of failing
- CI workflow: tests on Python 3.10 and 3.12, plus a demo smoke test
- Architecture diagram and how-it-works section in README

### Changed
- AI temperature lowered from 0.2 to 0.1 for more consistent answers

### Fixed
- Missing-tests check no longer treats files like `latest.py`/`contest.py` (which merely contain the substring "test") as test files
- Secret findings: the +40 risk penalty is now applied at most once per file, while every distinct secret type in that file is still reported
- AI provider calls now have an explicit 30s timeout and disabled SDK retries, so a hung provider cannot stall the fallback chain

## [v1.0.0] - 2026-12-27
### Added
- Hybrid AI fallback chain: Groq -> Gemini -> OpenRouter -> Cloudflare
- Rule-based risk checks: large PR, missing tests, secrets, sensitive files
- GitHub Action (composite) with Python 3.12
- Graceful degradation: AI down -> rule-only comment still posted
- Tests, docs, issue templates, MIT license
