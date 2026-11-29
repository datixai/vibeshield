# VibeShield (Datix AI)

Context file for Claude on any PC. Read this first. Update "Status", "Next steps" and the "Progress log" at the end of every work session.

## What the project is
An open-source security skill by Datix AI for Claude Code, Codex, Cursor, Gemini and other coding agents. It audits vibe-coded (AI-generated) apps for the mistakes they ship most: exposed secrets, open Supabase/Firebase rules, weak JWT secrets, unsafe payments, wildcard CORS and LLM keys in the browser. Gives a verdict, the exact file:line, why it matters, and the fix. Public repo `datixai/vibeshield`. The hero plugin of a planned broader "god-level" AppSec arsenal (see the design report in D:\AppSec Skills\reports). Goal: show Datix AI security engineering and bring visitors to datixai.com.

## Status (2026-11-29)
- v0.1 built and tested locally. Scanner engine (8 check modules), SKILL.md + 4 references, 17-class benchmark against deliberately-vulnerable and hardened fixtures (17/17 caught, 0 false alarms), 29 unit tests, SARIF/JSON/text output, branded README with Datix AI logo and datixai.com. Liftoff score 100/100 offline. Live agent test run on an unseen app.
- In progress: first push to GitHub (not yet done).
- Waiting on: none.

## Key decisions
1. v0.1 is static analysis only (reads code, no network, nothing attacks anyone). Live probing of a running site is v0.2, behind an explicit authorization gate.
2. Defensive and authorized testing only. The SKILL.md and README say so; only run on apps the user owns or is authorised to test.
3. Dependency-light: the scanner is Python standard library only. `gitleaks` is an optional external process with a built-in fallback (demonstrates the wrap-with-fallback pattern). matplotlib is dev-only (hero image).
4. The engine lives inside the skill at `skills/vibe-audit/scripts/vibeshield/` so the skill folder is self-contained and portable.
5. Supabase anon vs service_role is told apart by decoding the key's JWT payload (accurate, not a guess).
6. All benchmark fixtures are synthetic; the vulnerable app uses vendors' documented example keys and fake JWTs. Never real secrets.

## Folder structure
```
skills/vibe-audit/ SKILL.md, references/ (checks, supabase-rls, firebase-rules, payments),
                   scripts/ audit.py + vibeshield/ (core, report, sarif, checks/<module>.py)
benchmark/ make_fixtures.py, run_eval.py, fixtures/vulnerable-app + hardened-app, RESULTS.md
tests/ test_audit.py (unittest)
scripts/make_images.py (hero from eval results)
assets/ hero.png, Datix AI logo (light + dark)
.claude-plugin/ plugin.json, marketplace.json
AGENTS.md + .cursor, .windsurf, .clinerules, .github/copilot-instructions.md, gemini-extension.json
.github/workflows/test.yml, llms.txt, CONTRIBUTING.md, CHANGELOG.md
```

## How to set up and run
- Tests: `python -m unittest discover -s tests`
- Benchmark: `python benchmark/make_fixtures.py` then `python benchmark/run_eval.py`
- Scan an app: `python skills/vibe-audit/scripts/audit.py <path>` (`--json`, `--sarif`, `--gitleaks`)
- Hero image: `python scripts/make_images.py` (set `VIBESHIELD_FONTS` to a folder of Inter fonts)
- Launch check: `python ../Liftoff/skills/liftoff/scripts/liftoff_audit.py . --github datixai/vibeshield`

## Known problems / risks
- Heuristic checks (CORS, client-trusted price, missing webhook, client-side auth) can miss or over-flag; they are marked "verify by hand".
- Claude Code plugin install was not tested with the `claude` CLI on this PC (not installed here).
- gitleaks/semgrep not installed here, so only the built-in fallback path was exercised locally.

## Next steps
1. Push to GitHub, then set topics, description and datixai.com homepage (needs approval).
2. Social preview image in GitHub settings (use assets/hero.png).
3. v0.2: live-target checks behind an authorization gate; then the next plugins (secrets-scanning, code-sast, deps-supplychain) from the design report.

## Rules for this project
- No em or en dashes anywhere.
- Defensive and authorized testing only; synthetic fixture data only, never real secrets.
- Keep this project's files only in this folder.
- Git: commit as the local identity, no Claude attribution, ask before every push.

## Progress log
- 2026-11-29: Built and tested v0.1 from the AppSec Skills design report. 29 tests, benchmark 17/17 caught with 0 false alarms, Liftoff 100/100. Datix AI branding and datixai.com links. Improved Liftoff to skip fixture/test paths in its secret check (so security repos are not false-flagged).
