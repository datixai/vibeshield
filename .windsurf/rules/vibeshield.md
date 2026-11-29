---
trigger: model_decision
description: Security audit for vibe-coded (AI-generated) apps.
---

<!-- generated from AGENTS.md by liftoff; edit AGENTS.md and run --scaffold --resync -->

# vibeshield

Compact version of `skills/vibe-audit/SKILL.md`. Apply it when asked to audit, harden or security-check an app, especially a vibe-coded (AI-generated) one, or before a launch.

AI-generated apps fail in a narrow, predictable way: exposed secrets, open Supabase/Firebase rules, weak or hardcoded credentials, client-trusted prices, unverified webhooks, committed `.env`, wildcard CORS, and LLM keys in the browser. Check that short list, point at the exact line, give the smallest fix.

Run only on apps the user owns or is authorised to test. Read-only; fix only after the user agrees.

1. Run: `python skills/vibe-audit/scripts/audit.py <app>` (also `--json`, `--sarif`, `--gitleaks`). It reads files, makes no network calls. Exit 0 SECURE, 1 HARDENING ADVISED, 2 AT RISK, 3 CRITICAL. If Python is absent, do not install it unasked; read the code against `skills/vibe-audit/references/checks.md` and say the scanner did not run.
2. Lead with CRITICAL and HIGH (service_role key in code, weak JWT secret, open database rules each expose everything). Findings marked "(verify by hand)" are heuristics: confirm in the code first. The Supabase anon key note is informational.
3. Deeper fixes: `references/supabase-rls.md`, `references/firebase-rules.md`, `references/payments.md`, `references/checks.md`.
4. Fix only on request, smallest change per finding; tell the user to rotate any exposed secret (deletion alone does not undo exposure); re-run to confirm.
5. Confirm a finding live ONLY with the user's explicit authorisation for the exact host, every time: `python skills/vibe-audit/scripts/probe.py --i-am-authorized --supabase-url <url> --anon-key <key>`, or `--target <url> --routes /api/x`. It is read-only (GET/HEAD), refuses private, loopback-imitating, link-local and cloud-metadata addresses (only localhost allowed), is request-capped, and sends nothing without `--i-am-authorized`. Never widen it, write, or remove the guard. See references/live-testing.md.
6. The probe does not yet do IDOR or authenticated-session tests; the audit does not do dependency/container/SAST scanning. A clean result means these checks passed, not that the app is fully secure. Never print a real secret value or real user data back in full.
