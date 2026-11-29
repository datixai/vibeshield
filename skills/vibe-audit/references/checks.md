# VibeShield check catalog

Every check the v0.1 audit runs, grouped by the vibe-coded failure class it belongs to, with its severity and standards tag. Use this for a manual pass when the scanner cannot run, or to understand a finding.

Severity drives the verdict: any CRITICAL makes the verdict CRITICAL, any HIGH makes it AT RISK, MEDIUM or LOW makes it HARDENING ADVISED, nothing makes it SECURE.

## Exposed secrets (A07:2025, CWE-798)
- `secret_provider` (CRITICAL/HIGH): a real provider key in the code: AWS (`AKIA...`), GitHub (`ghp_`), Stripe (`sk_live_`/`sk_test_`), OpenAI (`sk-`), Anthropic (`sk-ant-`), Google (`AIza`), Slack, SendGrid, Twilio, npm, a private-key block, or a database URL with a password. Fix: environment variable, then rotate.
- `secret_hardcoded` (HIGH/CRITICAL): a high-entropy value assigned to a secret-named variable (`apiKey`, `*_SECRET`, `*_TOKEN`, `private_key`). Fix: environment variable, then rotate.
- `committed_env` (HIGH): a `.env` file with real values is in the repo. Fix: remove from git, gitignore it, rotate the secrets, keep only `.env.example`.
- git history (`secret_history`, HIGH): with `--gitleaks`, secrets in past commits. Fix: rotate, then purge history.

## Weak credentials (A07:2025, CWE-798)
- `weak_jwt_secret` (CRITICAL): the JWT signing secret is guessable (`supersecretjwt`, `secret`, short, or low entropy). Anyone who guesses it forges an admin token. Fix: 32+ random bytes from the environment, then rotate.
- `default_credentials` (HIGH): a hardcoded admin or database password, especially a common default. Fix: require it from the environment, force a strong value.

## Broken authorization (A01:2025, CWE-284 / CWE-602)
- `supabase_service_role_exposed` (CRITICAL): the Supabase service_role key (detected by decoding the key's JWT) is in the code. It bypasses RLS entirely. Fix: remove, rotate, server-only.
- `supabase_anon_key` (INFO): the anon key is present. Public by design; only safe if RLS is on. See supabase-rls.md.
- `supabase_rls_disabled` (CRITICAL): `disable row level security` in a migration. Fix: enable RLS, add owner policies.
- `supabase_rls_permissive` (HIGH): a policy with `using (true)`. Fix: scope to the owner, `using (auth.uid() = user_id)`.
- `firebase_open_rule` (CRITICAL/HIGH): `allow read, write: if true` (Firestore/Storage) or `".read"/".write": true` (Realtime DB). Fix: default-deny, require auth and ownership. See firebase-rules.md.
- `client_side_authz` (MEDIUM, verify): an access decision from `localStorage`/`sessionStorage`. Fix: enforce on the server.

## Unsafe payments (A04:2025)
- `payment_client_price` (HIGH, verify, CWE-602): the charge amount comes from the request. Fix: look up the price on the server by product id.
- `payment_webhook_unverified` (HIGH, verify, CWE-345): a Stripe webhook handler with no `constructEvent` signature check. Fix: verify every webhook. See payments.md.

## Exposure (A02:2025)
- `cors_wildcard` (HIGH/MEDIUM, verify, CWE-942): `Access-Control-Allow-Origin: *`, worse with credentials. Fix: explicit allow-list.
- `debug_enabled` (MEDIUM, CWE-489): `DEBUG = True` style flag on. Fix: off in production, from the environment.
- `shipped_sourcemaps` (LOW, CWE-540): `.map` files in `dist/`/`build/`. Fix: no source maps in the public production build.

## Unsafe AI feature (LLM02:2025, CWE-200)
- `ai_key_in_browser` (CRITICAL): the model is called from client code (`dangerouslyAllowBrowser: true`, or a key in a browser fetch to the model API). Fix: call the model from a server route; the key stays on the server.

## Not covered in v0.1
Live checks against a running site (anon-key REST access, IDOR by id, auth bypass), dependency and container vulnerabilities, and full SAST. These need a running target or a dedicated scanner and are planned for later waves.
