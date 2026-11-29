"""Exposure: committed .env files, permissive CORS, debug left on, and source maps
shipped to production.
"""

from __future__ import annotations

import re

from ..core import Finding, looks_like_placeholder

ENV_ASSIGN = re.compile(r"^\s*(?P<key>[A-Z][A-Z0-9_]{2,})\s*=\s*(?P<val>\S.*)$", re.M)
SECRETISH_KEY = re.compile(r"secret|token|password|passwd|api[_-]?key|access[_-]?key|private|auth|"
                           r"credential|session|database[_-]?url|db[_-]?pass", re.I)
CORS_STAR = re.compile(r"""access-control-allow-origin['"\s:=,]+\*|
                           origin\s*:\s*['"]\*['"]|
                           cors\(\s*\)|
                           cors\(\s*\{[^}]*origin\s*:\s*['"]\*['"]""", re.I | re.X)
CREDENTIALS_TRUE = re.compile(r"credentials\s*:\s*true|allow-credentials['\"\s:=]+true", re.I)
DEBUG_ON = re.compile(r"\b(DEBUG|FLASK_DEBUG|APP_DEBUG)\s*[:=]\s*(True|true|1|['\"]true['\"])", re.I)


def committed_env(project) -> list:
    findings = []
    for f in project.files:
        n = f.name
        if not (n == ".env" or n.startswith(".env.")):
            continue
        if n.endswith((".example", ".sample", ".template")) or "example" in n:
            continue
        real = [m for m in ENV_ASSIGN.finditer(f.text) if not looks_like_placeholder(m.group("val"))]
        if not real:
            continue
        secret_keys = [m.group("key") for m in real if SECRETISH_KEY.search(m.group("key"))]
        named = (", including " + ", ".join(secret_keys[:4]) + ("..." if len(secret_keys) > 4 else "")) if secret_keys else ""
        findings.append(Finding(
            check="committed_env", severity="HIGH",
            title=f"{f.path} holds {len(real)} real value(s){' (' + ', '.join(secret_keys[:3]) + ')' if secret_keys else ''}",
            evidence=f"A .env file in the repo exposes every value inside it{named}, to anyone who can read the code "
                     "or a shipped bundle. If the repo is in git, deleting the file later does not remove it from "
                     "history.",
            fix="Remove it from the repo, add .env to .gitignore, rotate every secret it held, and commit a "
                ".env.example with blank placeholders instead.",
            where=f.path, owasp="A02:2025", cwe="CWE-200", category="Exposure"))
    return findings


def permissive_cors(project) -> list:
    findings = []
    for f, lineno, _line, m in project.grep(CORS_STAR):
        window = f.text[max(0, m.start() - 200): m.end() + 200]
        with_creds = bool(CREDENTIALS_TRUE.search(window)) or bool(CREDENTIALS_TRUE.search(f.text))
        findings.append(Finding(
            check="cors_wildcard", severity="HIGH" if with_creds else "MEDIUM",
            title="CORS allows any origin (*)" + (" with credentials" if with_creds else ""),
            evidence=("Allowing any origin together with credentials lets any website make authenticated requests "
                      "as your logged-in users and read the responses." if with_creds else
                      "Allowing any origin lets any website call this API from a victim's browser."),
            fix="Set an explicit allow-list of trusted origins. Never combine a wildcard origin with credentials.",
            where=f"{f.path}:{lineno}", owasp="A02:2025", cwe="CWE-942", category="Exposure",
            confidence="review"))
    return findings


def debug_enabled(project) -> list:
    findings = []
    for f, lineno, _line, m in project.grep(DEBUG_ON):
        if "example" in f.name or f.name.endswith((".sample", ".template")):
            continue
        findings.append(Finding(
            check="debug_enabled", severity="MEDIUM",
            title=f"Debug mode enabled ({m.group(1)})",
            evidence="Debug mode shows stack traces and internals to users and, in some frameworks, allows remote "
                     "code execution through the debugger.",
            fix="Turn debug off in production and drive it from an environment variable that defaults to off.",
            where=f"{f.path}:{lineno}", owasp="A02:2025", cwe="CWE-489", category="Exposure"))
    return findings


def shipped_sourcemaps(project) -> list:
    maps = [f for f in project.files if f.path.endswith(".map") and ("/dist/" in "/" + f.path or "/build/" in "/" + f.path)]
    if not maps:
        return []
    return [Finding(
        check="shipped_sourcemaps", severity="LOW",
        title=f"{len(maps)} source map(s) in the production build",
        evidence="Source maps ship your original source, including comments and sometimes secrets, to anyone who "
                 "opens the browser dev tools.",
        fix="Disable source map output for production builds, or keep the .map files off the public server.",
        where=maps[0].path, owasp="A02:2025", cwe="CWE-540", category="Exposure")]


CHECKS = [committed_env, permissive_cors, debug_enabled, shipped_sourcemaps]
