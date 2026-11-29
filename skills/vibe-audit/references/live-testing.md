# Live testing: what the probe does, and its limits

The live probe (`scripts/probe.py`) confirms a static finding against a running app. It is the difference between "this looks open" and "I read it." Use it only on an app you own or are authorised to test, and get that authorisation in the conversation first.

## What it checks

- **Supabase anon-key access (the hero check).** With the project URL and the public anon key, it asks the PostgREST API for a row from a few tables. If a row comes back, Row Level Security is off or wrong and anyone can read that table. It reports the table and column names and that a row returned; it does not dump the data.
- **Served sensitive files.** It requests a short fixed list (`/.env`, `/.git/config`, `/.git/HEAD`, `/config.json`, `/app.js.map`) and reports any the server actually serves.
- **Security headers.** It reads the response headers and reports missing Content-Security-Policy, X-Frame-Options and X-Content-Type-Options.
- **Wildcard CORS with credentials.** It reports `Access-Control-Allow-Origin: *` combined with credentials, which lets any site act as your logged-in users.
- **Unauthenticated endpoints.** For routes you pass with `--routes`, it does an unauthenticated GET and reports any that return data instead of 401/403.

## The safety limits (by design, do not remove)

- **Off by default.** Nothing is sent without `--i-am-authorized`.
- **Read-only.** GET and HEAD only. It never writes, updates or deletes, so it cannot damage data.
- **No internal targets.** An SSRF guard resolves the host and decides by the address it actually points to, not by its name. Anything resolving to loopback (your own machine, such as `localhost`) is allowed; a public address is allowed with authorization; a private, link-local, reserved, cloud-metadata or mixed result is refused. This stops the probe being pointed at an internal service or a cloud metadata endpoint, even via a name that resolves to an internal IP.
- **Bounded.** A hard cap on the number of requests and a per-request timeout, so it can never flood a site.
- **No data exfiltration.** It reports counts, names and status codes, not the contents of rows or files.

## What it does not do (yet)

IDOR by id and any test that needs a logged-in session are planned but not in this version. It never attempts authentication bypass by force, never brute-forces, and never does anything destructive. A clean live result means these specific checks passed, not that the app is fully secure.

## How to read a live finding

A live finding is proven, not a guess, so act on it. "Table 'profiles' is readable with only the public anon key" means a stranger can read that table right now. Fix it (see supabase-rls.md or firebase-rules.md), then run the probe again: it should return nothing.
