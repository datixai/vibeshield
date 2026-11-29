# Changelog

## 0.1.0 (2026-11-29)
- First release: the `vibe-audit` skill and a dependency-light static scanner for vibe-coded apps.
- Checks: exposed secrets and provider keys, weak and default credentials, weak JWT signing secrets, Supabase service_role exposure and RLS gaps, open Firebase rules, client-trusted prices and unverified Stripe webhooks, committed `.env`, wildcard CORS, debug mode, shipped source maps, and LLM keys used from the browser.
- Verdict (SECURE / HARDENING ADVISED / AT RISK / CRITICAL) with file:line, why it matters, the fix, and OWASP/CWE tags. Markdown, `--json` and `--sarif` output. Optional `gitleaks` git-history pass.
- 17-class benchmark against deliberately-vulnerable and hardened fixtures (17/17 caught, 0 false alarms), unit tests, and install files for Claude Code, Codex, Cursor, Windsurf, Cline, Copilot and Gemini.
