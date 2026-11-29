# Changelog

## 0.2.0 (2026-11-29)
- Added a live probe (`scripts/probe.py`) that confirms static findings against a running app you are authorised to test: Supabase anon-key table access (the hero check), served sensitive files, missing security headers, wildcard CORS with credentials, and unauthenticated endpoints.
- Safety first: off without `--i-am-authorized`, read-only (GET/HEAD), an SSRF guard that refuses private, loopback-imitating, link-local and cloud-metadata addresses (only localhost allowed), a request cap and per-request timeout.
- New live benchmark against deliberately-vulnerable and hardened localhost servers (5/5 live checks fire, 0 false alarms), plus gate and SSRF unit tests. All runs stay on 127.0.0.1; no external host is contacted.

## 0.1.0 (2026-11-29)
- First release: the `vibe-audit` skill and a dependency-light static scanner for vibe-coded apps.
- Checks: exposed secrets and provider keys, weak and default credentials, weak JWT signing secrets, Supabase service_role exposure and RLS gaps, open Firebase rules, client-trusted prices and unverified Stripe webhooks, committed `.env`, wildcard CORS, debug mode, shipped source maps, and LLM keys used from the browser.
- Verdict (SECURE / HARDENING ADVISED / AT RISK / CRITICAL) with file:line, why it matters, the fix, and OWASP/CWE tags. Markdown, `--json` and `--sarif` output. Optional `gitleaks` git-history pass.
- 17-class benchmark against deliberately-vulnerable and hardened fixtures (17/17 caught, 0 false alarms), unit tests, and install files for Claude Code, Codex, Cursor, Windsurf, Cline, Copilot and Gemini.
