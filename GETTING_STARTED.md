# Getting Started — Hybrid PR Risk Analyzer

## How the hybrid fallback works

1. Groq is rate-limited → it falls back to Gemini
2. Gemini is also unavailable → it falls back to OpenRouter
3. OpenRouter is unavailable too → it falls back to Cloudflare
4. Every AI provider fails → only the rule-based analysis runs, and a comment is still posted

So even if the AI never works, the tool is still useful: the free rule checks (secrets, PR size, missing tests, sensitive files) always run.

## 1. Get the code

```bash
git clone https://github.com/huseyindeger-dev/pr-risk-analyzer.git
cd pr-risk-analyzer
pip install -r requirements.txt
python src/analyzer.py --demo   # quick smoke test, no API key needed
```

## 2. Get free API keys (none of them require a credit card)

| Provider | Where to get a key | Notes |
|----------|--------------------|-------|
| Groq | [console.groq.com](https://console.groq.com) → API Keys | Primary provider |
| Gemini | [aistudio.google.com](https://aistudio.google.com) → Get API key | Fallback 1 |
| OpenRouter | [openrouter.ai](https://openrouter.ai) → Keys | Fallback 2 (free models available) |
| Cloudflare | [dash.cloudflare.com](https://dash.cloudflare.com) → Workers AI | Fallback 3 (optional, needs an account ID) |

You do not need all of them — **one key is enough**, the rest are backups.

## 3. Add the workflow to your repo

Create `.github/workflows/pr-risk.yml`:

```yaml
name: PR Risk Analyzer
on: [pull_request]

jobs:
  analyze:
    runs-on: ubuntu-latest
    permissions:
      pull-requests: write
    steps:
      - uses: huseyindeger-dev/pr-risk-analyzer@v1
        with:
          groq-api-key: ${{ secrets.GROQ_API_KEY }}
          gemini-api-key: ${{ secrets.GEMINI_API_KEY }}
          # openrouter-api-key: ${{ secrets.OPENROUTER_API_KEY }}
          # cloudflare-api-token: ${{ secrets.CLOUDFLARE_API_TOKEN }}
          # cloudflare-account-id: ${{ secrets.CLOUDFLARE_ACCOUNT_ID }}
```

## 4. Add the secrets

Repo → **Settings → Secrets and variables → Actions → New repository secret**

- `GROQ_API_KEY`
- `GEMINI_API_KEY`

## 5. (Optional) Tune it with `.pr-risk.yml`

Copy [`.pr-risk.yml`](.pr-risk.yml) into your repo root to adjust size thresholds, penalties, which checks run, sensitive-file patterns, and the AI diff budget. If the file is missing, built-in defaults are used.

## 6. Test it on your own repo

Open a pull request and watch the bot comment. On subsequent pushes it updates the same comment instead of posting a new one every time.

## Next steps

- Publish releases (`v1.1.0`, `v1.2`, ...) and keep the floating `v1` tag in sync
- Reply to issues and pull requests — active maintenance is visible proof of quality
- Gather users: every repo running the Action is a reference
