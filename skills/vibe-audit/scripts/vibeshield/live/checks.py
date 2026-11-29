"""The live checks. Each one uses a gated Client (read-only, bounded) and returns
Finding objects in the same shape as the static audit, so the report and SARIF
output are shared. Everything here is a GET or HEAD; nothing changes the target.

A live finding is proven, not inferred, so most carry confidence "firm" and the
evidence says what actually came back (a row, a served file, an open endpoint).
The one exception is missing security headers, which is informational and marked
"review".
"""

from __future__ import annotations

import json

from ..core import Finding
from .client import BlockedTarget, BudgetExhausted, Client, Response

SENSITIVE_FILES = {
    "/.env": "environment file with secrets",
    "/.git/config": "git repository config",
    "/.git/HEAD": "git repository internals",
    "/config.json": "app configuration",
    "/app.js.map": "source map (your original source)",
}
SECURITY_HEADERS = {
    "content-security-policy": "Content-Security-Policy (limits script/content sources, blunts XSS)",
    "x-frame-options": "X-Frame-Options or CSP frame-ancestors (blocks clickjacking)",
    "x-content-type-options": "X-Content-Type-Options: nosniff (stops MIME sniffing)",
}


def _json_rows(resp: Response):
    try:
        data = json.loads(resp.text)
    except ValueError:
        return None
    if isinstance(data, list):
        return data
    return None


def supabase_live(url: str, anon_key: str, make_client) -> list:
    """Try to read tables with only the public anon key. Rows coming back prove RLS is off or wrong."""
    findings = []
    try:
        client = make_client(url)
    except BlockedTarget as e:
        return [Finding("supabase_live_blocked", "INFO", "Supabase live check not run", str(e),
                        "Pass a Supabase URL you own with --i-am-authorized.", confidence="review")]
    hdr = {"apikey": anon_key, "Authorization": f"Bearer {anon_key}"}
    root = client.get("/rest/v1/", headers=hdr)
    tables = _postgrest_tables(root)
    if not tables:
        # fall back to a few common table names if the schema is not exposed
        tables = ["users", "profiles", "notes", "posts", "messages", "orders"]
    try:
        for table in tables[:8]:
            r = client.get(f"/rest/v1/{table}?select=*&limit=1", headers=hdr)
            rows = _json_rows(r)
            if r.status == 200 and rows:
                cols = ", ".join(list(rows[0].keys())[:8]) if isinstance(rows[0], dict) else ""
                findings.append(Finding(
                    check="supabase_live", severity="CRITICAL",
                    title=f"Table '{table}' is readable with only the public anon key",
                    evidence=f"A request with the anon key returned a row from '{table}'"
                             + (f" (columns: {cols})" if cols else "") + ". Row Level Security is off or wrong, so "
                             "anyone on the internet can read this table. The anon key is public by design.",
                    fix="Enable RLS on the table and add owner-scoped policies. See references/supabase-rls.md, then "
                        "re-run this check: it should return nothing.",
                    where=f"{url}/rest/v1/{table}", owasp="A01:2025", cwe="CWE-284",
                    category="Broken authorization (confirmed live)"))
    except BudgetExhausted:
        pass
    return findings


def _postgrest_tables(resp: Response) -> list:
    if resp.status != 200:
        return []
    try:
        spec = json.loads(resp.text)
    except ValueError:
        return []
    names = list((spec.get("definitions") or {}).keys())
    if not names:
        names = [p.strip("/").split("/")[0] for p in (spec.get("paths") or {}) if p not in ("/", "")]
    return [n for n in dict.fromkeys(names) if n]


def exposed_files_live(client: Client) -> list:
    findings = []
    try:
        for path, what in SENSITIVE_FILES.items():
            r = client.get(path)
            if r.status == 200 and r.text.strip() and "<!doctype html" not in r.text[:200].lower():
                findings.append(Finding(
                    check="exposed_file_live", severity="HIGH",
                    title=f"{path} is served to the public",
                    evidence=f"The server returns {what} at {path}. Anyone can download it.",
                    fix=f"Stop serving {path}: remove it from the deploy, block dotfiles at the web server, and "
                        "rotate anything it exposed.",
                    where=client.base + path, owasp="A02:2025", cwe="CWE-200",
                    category="Exposure (confirmed live)"))
    except BudgetExhausted:
        pass
    return findings


def security_headers_live(client: Client) -> list:
    r = client.get("/")
    if r.status == 0:
        return []
    missing = [desc for h, desc in SECURITY_HEADERS.items() if h not in r.headers]
    findings = []
    if missing:
        findings.append(Finding(
            check="security_headers_live", severity="LOW",
            title=f"{len(missing)} security response header(s) missing",
            evidence="The site responds without: " + "; ".join(missing) + ".",
            fix="Add the missing headers at the server or framework level.",
            where=client.base + "/", owasp="A02:2025", cwe="CWE-693", category="Exposure (confirmed live)",
            confidence="review"))
    acao = r.headers.get("access-control-allow-origin", "")
    if acao == "*" and r.headers.get("access-control-allow-credentials", "").lower() == "true":
        findings.append(Finding(
            check="cors_live", severity="HIGH",
            title="CORS allows any origin together with credentials",
            evidence="The response sets Access-Control-Allow-Origin: * with Allow-Credentials: true, which lets any "
                     "website make authenticated requests as your logged-in users.",
            fix="Use an explicit allow-list of origins and never pair a wildcard with credentials.",
            where=client.base + "/", owasp="A02:2025", cwe="CWE-942", category="Exposure (confirmed live)"))
    return findings


def open_endpoints_live(client: Client, routes: list) -> list:
    findings = []
    try:
        for route in routes[:20]:
            path = route if route.startswith("/") else "/" + route
            r = client.get(path)
            rows = _json_rows(r)
            looks_like_data = r.status == 200 and (rows or (r.text.strip().startswith("{") and len(r.text) > 2))
            if looks_like_data:
                findings.append(Finding(
                    check="open_endpoint_live", severity="HIGH",
                    title=f"{path} returns data with no authentication",
                    evidence=f"A request with no token got {r.status} and a data response from {path}. The endpoint "
                             "does not require sign-in.",
                    fix="Require and check authentication and authorization on the server for this route.",
                    where=client.base + path, owasp="A01:2025", cwe="CWE-284",
                    category="Broken authorization (confirmed live)"))
    except BudgetExhausted:
        pass
    return findings
