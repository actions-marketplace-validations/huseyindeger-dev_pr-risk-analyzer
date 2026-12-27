# Contributing to PR Risk Analyzer

Thanks for your interest! Contributions of all kinds are welcome.

## Ways to contribute
- Report bugs via Issues
- Suggest features via Issues
- Improve docs / README
- Add new rule checks
- Add new AI provider fallbacks
- Write tests

## Development setup

```bash
git clone https://github.com/huseyindeger-dev/pr-risk-analyzer.git
cd pr-risk-analyzer
pip install -r requirements.txt
```

## Running tests

```bash
pip install pytest pytest-cov ruff
python -m ruff check src tests
python -m pytest -q --cov=src --cov-report=term-missing tests/
# or without pytest, just the rule-based tests:
python tests/test_rules.py
```

## Pull Request guidelines
- Keep PRs small and focused
- Add tests for new rules
- Update README if you change behavior
- Use clear commit messages

## Code style
- Python 3.10+, type hints where helpful
- Keep functions small and documented
- No secrets in code or logs, ever

## Reporting a bug
Include: what you expected, what happened, relevant logs, and your setup (OS, provider keys used).
