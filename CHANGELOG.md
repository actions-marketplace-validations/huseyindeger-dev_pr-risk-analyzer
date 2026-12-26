# Changelog

## [Unreleased] - v1.1.0
### Added
- AI reply validation: malformed or invented answers are rejected and the next provider is tried
- Stricter AI prompt: only facts from the diff, diff treated as untrusted (prompt-injection guard)
- Fork-PR safe: if the token can't comment, the report is printed to the job log instead of failing
- CI workflow: tests on Python 3.10 and 3.12, plus a demo smoke test
- Architecture diagram and how-it-works section in README

### Changed
- AI temperature lowered from 0.2 to 0.1 for more consistent answers

## [v1.0.0] - 2026-12-27
### Added
- Hybrid AI fallback chain: Groq -> Gemini -> OpenRouter -> Cloudflare
- Rule-based risk checks: large PR, missing tests, secrets, sensitive files
- GitHub Action (composite) with Python 3.12
- Graceful degradation: AI down -> rule-only comment still posted
- Tests, docs, issue templates, MIT license
