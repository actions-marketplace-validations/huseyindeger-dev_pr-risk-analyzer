<!-- pr-risk-analyzer -->
## 🛡️ PR Risk Analysis

**Risk Score: 65/100 (🔴 High)** · 4 file(s) changed

### Rule-based findings
- Very large PR: 1240 lines changed. Hard to review safely.
- No test files changed. Consider adding/updating tests.
- CRITICAL: Possible API key in `config.py`
- Sensitive file changed: `.env.example`

### AI Review
Risk Score: 70
Summary: This PR touches configuration and core logic without tests. The hardcoded key pattern is the highest risk.
Main Risks:
- Secret may be committed to git history
- No tests to verify behavior after large refactor
Recommendation: Needs careful review

---
*Powered by PR Risk Analyzer · Rule checks are free, AI part uses your own free key (Groq/Gemini).*
