# Changelog

## [Unreleased]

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
