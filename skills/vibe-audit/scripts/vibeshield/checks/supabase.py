"""Supabase exposure: a service_role key in the code, and Row Level Security gaps.

The anon key is public by design and safe in the client, as long as RLS is on
and correct. The service_role key bypasses RLS entirely and must never leave the
server. We tell them apart by decoding the key's JWT payload, so this is accurate
rather than a guess. Full detail and SQL fixes are in references/supabase-rls.md.
"""

from __future__ import annotations

import re

from ..core import Finding, decode_jwt_payload

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
SUPABASE_URL = re.compile(r"https://[a-z0-9]{10,}\.supabase\.(?:co|in)")


def supabase_keys(project) -> list:
    findings = []
    uses_supabase = any(
        SUPABASE_URL.search(f.text) or "supabase" in f.text.lower() for f in project.files)
    for f, lineno, _line, m in project.grep(JWT_RE, 0):
        payload = decode_jwt_payload(m.group(0))
        if not payload:
            continue
        role = str(payload.get("role", "")).lower()
        if role == "service_role":
            findings.append(Finding(
                check="supabase_service_role_exposed", severity="CRITICAL",
                title="Supabase service_role key found in the codebase",
                evidence="The service_role key bypasses Row Level Security and gives full read and write access to "
                         "the whole database. It must only ever live in a server environment variable. A copy in "
                         "the repo, or worse in a shipped frontend bundle, hands over the entire database.",
                fix="Remove the key, rotate it in the Supabase dashboard, and use it only on the server from an "
                    "environment variable. The browser should only ever see the anon key.",
                where=f"{f.path}:{lineno}", owasp="A07:2025", cwe="CWE-798", category="Broken authorization"))
        elif role == "anon" and uses_supabase:
            findings.append(Finding(
                check="supabase_anon_key", severity="INFO",
                title="Supabase anon key present (public by design)",
                evidence="The anon key is meant to be public, so this is not a leak by itself. It is only safe if "
                         "Row Level Security is enabled with correct policies on every table.",
                fix="Confirm RLS is on for every table and policies restrict rows to their owner. See "
                    "references/supabase-rls.md.",
                where=f"{f.path}:{lineno}", owasp="A01:2025", cwe="CWE-284", category="Broken authorization",
                confidence="review"))
    return findings


def supabase_rls_sql(project) -> list:
    findings = []
    for f in project.by_suffix(".sql"):
        low = f.text.lower()
        if "disable row level security" in low:
            idx = low.index("disable row level security")
            findings.append(Finding(
                check="supabase_rls_disabled", severity="CRITICAL",
                title="Row Level Security disabled on a table",
                evidence="With RLS disabled, the public anon key can read and write every row in the table.",
                fix="Enable RLS (alter table ... enable row level security) and add policies that limit each row to "
                    "its owner. See references/supabase-rls.md.",
                where=f"{f.path}:{f.line_of(idx)}", owasp="A01:2025", cwe="CWE-284",
                category="Broken authorization"))
        has_policy_or_table = re.search(r"create\s+(policy|table)", low)
        if has_policy_or_table and "enable row level security" not in low and "disable row level security" not in low:
            findings.append(Finding(
                check="supabase_rls_not_enabled", severity="MEDIUM",
                title="Row Level Security is never enabled in this migration",
                evidence="This migration defines tables or policies but never runs 'enable row level security'. If "
                         "RLS was not turned on elsewhere (for example in the dashboard), the public anon key can "
                         "read and write every row. Policies do nothing until RLS is enabled.",
                fix="Add 'alter table <name> enable row level security;' for every table, and confirm it is on in "
                    "the Supabase dashboard. See references/supabase-rls.md.",
                where=f"{f.path}:1", owasp="A01:2025", cwe="CWE-284", category="Broken authorization",
                confidence="review"))
        for m in re.finditer(r"create\s+policy[^;]*?using\s*\(\s*true\s*\)", f.text, re.I | re.S):
            findings.append(Finding(
                check="supabase_rls_permissive", severity="HIGH",
                title="Supabase policy allows every row (using true)",
                evidence="A policy with 'using (true)' matches every row, so the restriction does nothing. Anyone "
                         "with the anon key sees and changes all data the policy covers.",
                fix="Replace 'using (true)' with an owner check, for example 'using (auth.uid() = user_id)'.",
                where=f"{f.path}:{f.line_of(m.start())}", owasp="A01:2025", cwe="CWE-284",
                category="Broken authorization"))
    return findings


CHECKS = [supabase_keys, supabase_rls_sql]
