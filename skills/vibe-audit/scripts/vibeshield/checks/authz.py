"""Client-trusting authorization: access decisions made in the browser from values
the user controls. These are heuristics, so findings are marked for review.
"""

from __future__ import annotations

import re

from ..core import Finding

CLIENT_EXT = (".jsx", ".tsx", ".vue", ".svelte", ".astro", ".js", ".ts")
CLIENT_DIR = ("/src/", "/components/", "/pages/", "/app/", "/public/", "/client/")
# role / isAdmin / auth read from browser storage and used to decide access
STORAGE_ROLE = re.compile(
    r"(localStorage|sessionStorage)\.getItem\(\s*['\"](role|isadmin|is_admin|admin|isloggedin|"
    r"is_logged_in|auth|authenticated|user|permissions?)['\"]", re.I)


def _is_client(path: str) -> bool:
    p = "/" + path.lower()
    return path.lower().endswith(CLIENT_EXT) and any(d in p for d in CLIENT_DIR)


def client_side_authz(project) -> list:
    findings = []
    seen = set()
    for f, lineno, _line, m in project.grep(STORAGE_ROLE):
        if not _is_client(f.path) or f.path in seen:
            continue
        seen.add(f.path)
        findings.append(Finding(
            check="client_side_authz", severity="MEDIUM",
            title=f"Access decision from browser storage ('{m.group(2)}')",
            evidence="A role or auth flag is read from localStorage, which the user can edit in dev tools. If this "
                     "decides what they can see or do, anyone can set themselves to admin. The browser can hide a "
                     "button, but only the server can enforce access.",
            fix="Enforce every permission on the server on each request. Treat client-side checks as cosmetic only.",
            where=f"{f.path}:{lineno}", owasp="A01:2025", cwe="CWE-602", category="Broken authorization",
            confidence="review"))
    return findings


CHECKS = [client_side_authz]
