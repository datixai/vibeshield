<p align="center">
  <a href="https://datixai.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/datix-ai-logo-dark.png">
      <img src="assets/datix-ai-logo.png" width="260" alt="Datix AI">
    </picture>
  </a>
</p>

<h1 align="center">VibeShield</h1>

<p align="center">
  <strong>Your AI built the app. It also left the keys in the door.</strong><br>
  A security skill for Claude Code, Codex, Cursor and other agents that audits vibe-coded apps for the mistakes AI-generated code ships most, before anyone else finds them.<br>
  <sub>Open source by <a href="https://datixai.com">Datix AI</a></sub>
</p>

<p align="center">
  <a href="https://github.com/datixai/vibeshield/actions/workflows/test.yml"><img src="https://img.shields.io/github/actions/workflow/status/datixai/vibeshield/test.yml?style=flat-square&label=tests&color=111111" alt="Tests"></a>
  <img src="https://img.shields.io/badge/benchmark-17%2F17%20caught%2C%200%20false%20alarms-111111?style=flat-square" alt="17 of 17 caught, 0 false alarms">
  <img src="https://img.shields.io/badge/dependencies-none-111111?style=flat-square" alt="No dependencies">
  <img src="https://img.shields.io/badge/output-text%20%C2%B7%20JSON%20%C2%B7%20SARIF-111111?style=flat-square" alt="Text, JSON, SARIF">
  <img src="https://img.shields.io/github/license/datixai/vibeshield?style=flat-square&color=111111" alt="MIT license">
</p>

<p align="center">
  <img src="assets/hero.png" width="880" alt="VibeShield catches 17 of 17 planted vulnerabilities in the benchmark with 0 false alarms on the hardened app. Verdict CRITICAL on the vulnerable app: Supabase service_role key in the code, JWT secret supersecretjwt forgeable to admin, open Firebase rule, Stripe live key committed, .env committed, checkout trusts the client price.">
</p>

---

You described an app and an AI wrote it. It works. But independent scans of thousands of AI-generated apps keep finding the same handful of holes: secrets committed to the repo, Supabase and Firebase databases left open to the world, guessable JWT secrets that let anyone forge an admin login, and checkout code that trusts the price from the browser. Not exotic hacks, the basics.

VibeShield checks that short list in seconds, points at the exact file and line, says what an attacker could do, and gives the smallest fix. It reads your code and changes nothing.

## What it catches

| Class | Examples | Worst case |
|---|---|---|
| **Exposed secrets** | provider keys (AWS, Stripe, OpenAI, GitHub), private keys, committed `.env`, high-entropy literals | anyone with your code has your keys |
| **Weak credentials** | guessable JWT signing secret, hardcoded or default admin password | forge a token, log in as admin |
| **Broken authorization** | Supabase `service_role` key in the code, RLS disabled or `using (true)`, Firebase `allow ...: if true`, access decided in the browser | read and write the whole database |
| **Unsafe payments** | price taken from the request, Stripe webhook with no signature check | pay one cent, or get goods free |
| **Exposure** | wildcard CORS, debug mode on, source maps in production | data leaks, remote debug |
| **Unsafe AI features** | LLM API key called straight from the browser | your key, everyone's bill |

Every finding carries its OWASP and CWE tag. Full list: [check catalog](skills/vibe-audit/references/checks.md).

## Numbers

The repo ships a deliberately-vulnerable demo app with one of each mistake planted, and a hardened version of the same app. `python benchmark/run_eval.py` scans both.

**17/17 planted vulnerability classes caught (100%). 0 false alarms on the hardened app.** Vulnerable app verdict: CRITICAL. Hardened app verdict: SECURE. Every value in the fixtures is synthetic. Full table: [benchmark/RESULTS.md](benchmark/RESULTS.md).

## Install

**Claude Code**, as two separate prompts:

```
/plugin marketplace add datixai/vibeshield
```
```
/plugin install vibeshield@vibeshield
```

Or from a terminal: `claude plugin marketplace add datixai/vibeshield` then `claude plugin install vibeshield@vibeshield`. Start a new session afterwards.

**Codex, Antigravity, Gemini CLI and other agents that read skill folders:**

```bash
git clone https://github.com/datixai/vibeshield
mkdir -p ~/.agents/skills && cp -r vibeshield/skills/vibe-audit ~/.agents/skills/
```

**Cursor, Windsurf, Cline, GitHub Copilot:** copy the matching rules file into your project: [`.cursor/rules/vibeshield.mdc`](.cursor/rules/vibeshield.mdc), [`.windsurf/rules/vibeshield.md`](.windsurf/rules/vibeshield.md), [`.clinerules/vibeshield.md`](.clinerules/vibeshield.md), [`.github/copilot-instructions.md`](.github/copilot-instructions.md). Any other agent: [`AGENTS.md`](AGENTS.md).

The scanner is pure Python (3.9+), no dependencies. `gitleaks` is optional, for scanning git history.

## Use

Ask in your own words, or type `/vibeshield` in Claude Code:

```
/vibeshield is my app safe to launch?
/vibeshield audit this repo, I built it with Lovable and Supabase
/vibeshield did I leak any keys?
```

Or run the scanner yourself, including in CI:

```bash
python skills/vibe-audit/scripts/audit.py path/to/app            # readable report
python skills/vibe-audit/scripts/audit.py path/to/app --json     # machine-readable
python skills/vibe-audit/scripts/audit.py path/to/app --sarif    # SARIF for code scanning
python skills/vibe-audit/scripts/audit.py path/to/app --gitleaks # also scan git history
```

Exit code 0 is SECURE, 1 HARDENING ADVISED, 2 AT RISK, 3 CRITICAL, so `python ... || exit 1` fails a build on findings.

## How it works

| Step | What happens |
|---|---|
| 1. Scan | The engine reads the repo once and runs every check: secrets, credentials, Supabase, Firebase, payments, exposure, AI features, authorization. No network, no changes. |
| 2. Verdict | SECURE / HARDENING ADVISED / AT RISK / CRITICAL, then findings worst-first, each with file:line, why it matters, and the fix. |
| 3. Deeper | The highest-yield categories have a reference with real SQL and code fixes: [Supabase RLS](skills/vibe-audit/references/supabase-rls.md), [Firebase rules](skills/vibe-audit/references/firebase-rules.md), [payments](skills/vibe-audit/references/payments.md). |
| 4. Fix | With your OK, the agent applies the smallest fix per finding and re-runs to confirm. Secrets get rotated, not just deleted. |

It tells Supabase's `anon` key (public by design) from the `service_role` key (must stay on the server) by decoding the key's JWT, so that finding is accurate, not a guess. Heuristic checks (CORS, client-trusted price, missing webhook check, client-side auth) are marked "verify by hand".

## Scope and limits

VibeShield v0.1 is **static analysis of code you own**. It does not probe a running website, and it does not replace a full penetration test or dependency and container scanning; the report lists those under "Not checked". Live checks against a running app (anon-key access, IDOR, auth bypass), behind an authorization gate, are planned for the next version.

**Run it only on applications you own or are clearly authorised to test.** It is a defensive tool: it finds and fixes, it does not attack.

## FAQ

**Does my code leave my machine?** No. The scan is local and makes no network calls. The optional `--gitleaks` pass runs the gitleaks binary locally too.

**Will it change my app?** Not unless you ask. By default it only reads and reports.

**It says SECURE. Am I safe?** It means these checks passed. It is not a full audit. Keep good habits: secrets in the environment, authorization on the server, databases closed by default.

**Does it work without the cloud tools?** Yes. The scanner is self-contained; gitleaks only adds git-history scanning if you have it.

**Why "VibeShield"?** It shields the apps people vibe-code from the mistakes that ship with them.

## Built by Datix AI

<a href="https://datixai.com">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/datix-ai-logo-dark.png">
    <img src="assets/datix-ai-logo.png" width="200" alt="Datix AI" align="right">
  </picture>
</a>

VibeShield is made by [Datix AI](https://datixai.com), an AI and data science company that builds machine learning systems, AI agents and secure data products.

Shipping an AI-built app and want it checked or hardened properly? Visit **[datixai.com](https://datixai.com)**.

More open-source agent skills from us: [Overfit](https://github.com/datixai/overfit) catches data leakage in ML projects, and [Liftoff](https://github.com/datixai/liftoff) makes a skill repo launch-ready. All of them: [github.com/datixai](https://github.com/datixai).

## Contributing

Found a mistake VibeShield misses? That is the best kind of issue. Add a planted case to the fixtures and a check to catch it: [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE). All benchmark fixtures are synthetic and deliberately vulnerable; do not deploy them.
