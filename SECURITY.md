# Security Policy

## Reporting a vulnerability

Please **do not** open a public issue for security problems — especially
never paste a real secret/key into an issue, PR, or log.

Use GitHub's private vulnerability reporting instead:
**Security → Report a vulnerability** on this repository
(https://github.com/huseyindeger-dev/pr-risk-analyzer/security/advisories/new),
or open a draft advisory with the details.

Please include:
- what you found and where,
- the impact you expect,
- a reproduction case **with fake/redacted values only**.

We aim to acknowledge reports within a few days and to ship a fix before
any public disclosure.

## What this tool does with your code

- Rule-based checks run entirely inside your GitHub Actions runner;
  your code never leaves the runner for those checks.
- The optional AI review sends a **truncated diff** to *your chosen*
  provider using *your own* API key. Since v1.3.0, suspected secrets
  are replaced with `[REDACTED: ...]` markers before anything is sent,
  so secret values themselves never leave the runner.
- We never log secret values; findings name the file and pattern only.

## Supported versions

Only the latest release (`v1.x`) receives security fixes.
