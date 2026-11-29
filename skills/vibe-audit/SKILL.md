---
name: vibe-audit
description: >
  Security audit for vibe-coded (AI-generated) apps. Finds the mistakes AI-built
  apps ship most: exposed secrets and API keys, weak JWT signing secrets, open
  Supabase (service_role key, RLS off) and Firebase rules, client-trusted prices
  and unverified Stripe webhooks, committed .env files, wildcard CORS, debug mode,
  and LLM keys used from the browser. Gives a verdict (SECURE, HARDENING ADVISED,
  AT RISK, CRITICAL), the exact file and line, why it matters, and the minimal fix.
  Use when the user says "vibeshield", "is my app secure", "security audit", "check
  my app before launch", "did I leak a key", "harden this", "scan my Supabase/
  Firebase", "is this safe to deploy", or after building an app with Lovable,
  Bolt, v0, Cursor, Replit or similar. Read-only and offline. Only for apps the
  user owns or is authorised to test.
license: MIT
compatibility: Requires Python 3.9+. Uses gitleaks for git-history scanning if installed; works without it.
allowed-tools: Bash(python:*) Bash(python3:*) Read Grep Glob
---

# Vibe-coded app security audit

AI-generated apps fail in a narrow, predictable way. Independent scans of thousands of them keep finding the same short list: exposed secrets, open Supabase and Firebase rules, hardcoded or weak credentials, and logic that trusts the browser. They rarely fail on exotic injection. This skill checks that short list fast, points at the exact line, and gives the smallest fix.

Run it only on an app the user owns or is clearly authorised to test. It reads files and changes nothing.

## 1. Run the audit

The scanner needs only Python (3.9+), reads files, and makes no network calls. `<skill>` is the folder this file is in.

```bash
python <skill>/scripts/audit.py <path-to-app>          # readable report (default)
python <skill>/scripts/audit.py <path-to-app> --json   # machine-readable
python <skill>/scripts/audit.py <path-to-app> --sarif  # SARIF 2.1.0 for CI / code scanning
python <skill>/scripts/audit.py <path-to-app> --gitleaks  # also scan git history (needs gitleaks installed)
```

It prints a verdict, then findings worst-first, each with the file and line, why it matters, and the fix, and ends with what was and was not checked. Exit code: 0 SECURE, 1 HARDENING ADVISED, 2 AT RISK, 3 CRITICAL, so `python ... || echo fix it` gates a release.

If Python is missing, do not install it without asking. Fall back to reading the code with your own tools against the checklist in `references/checks.md`, and say the scanner did not run.

## 2. Read the result with the user

- **Lead with the CRITICAL and HIGH findings.** A service_role key in the code, a weak JWT secret, or an open Firebase rule each means the whole database or every account is exposed. These are not style issues.
- **Findings marked "(verify by hand)" are heuristics** (client-trusted price, missing webhook check, CORS, client-side auth). Confirm them in the code before telling the user they are real. The others are firm.
- **The anon-key note is informational.** The Supabase anon key is public by design; it is only a problem if Row Level Security is off, which is checked separately.
- Explain each issue in terms of what an attacker could do (read the whole database, forge an admin token, pay one cent), not jargon.

## 3. Go deeper where it matters

The highest-yield categories have their own reference, with the real fix:

- `references/supabase-rls.md` - the common Supabase RLS mistakes and the SQL that fixes each.
- `references/firebase-rules.md` - default-deny Firestore, Storage and Realtime Database rules.
- `references/payments.md` - server-side price lookup and Stripe webhook signature verification.
- `references/checks.md` - every check, what it means, and its OWASP/CWE tag, for a manual pass.

## 4. Fix (only after the user agrees)

Offer the fixes, do not apply them unasked. When the user says go, make the smallest change per finding: move secrets to server-side environment variables and tell them to rotate (a committed secret is compromised even after deletion), enable RLS with owner-scoped policies, close the Firebase rules, look prices up on the server, verify webhooks, and move model calls behind a server route. Then re-run the audit to confirm the finding is gone.

## What this version does not cover

v0.1 is static analysis of the codebase. It does not probe a running site (live anon-key access, IDOR by id, auth bypass), which needs a target URL and explicit authorisation, and it does not do dependency, container or full SAST scanning. The report lists these under "Not checked" so nobody mistakes a clean result for a full penetration test.

## Rules

- Only run on apps the user owns or is authorised to test. Never point it at someone else's site.
- Read-only by default. Fix only after the user agrees.
- Never print a real secret value back in full; refer to it by file and line.
- A clean result means these checks passed, not that the app is fully secure. Say so.
