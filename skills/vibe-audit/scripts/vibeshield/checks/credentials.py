"""Weak or default credentials and weak JWT signing secrets.

A guessable JWT secret is the highest-impact vibe-coded mistake after exposed
keys: anyone who guesses it can forge a token for any user, including an admin.
"""

from __future__ import annotations

import re

from ..core import Finding, shannon_entropy

# Secrets seen again and again in AI-generated apps, plus trivially guessable ones.
WEAK_SECRETS = {
    "supersecretjwt", "supersecretkey", "supersecret", "secret", "secretkey", "jwtsecret",
    "jwt_secret", "mysecret", "mysecretkey", "changeme", "change_me", "password", "passw0rd",
    "123456", "12345678", "qwerty", "admin", "adminadmin", "test", "testsecret", "keyboardcat",
    "your-256-bit-secret", "your_jwt_secret", "shhhh", "topsecret", "letmein", "default",
}

JWT_SECRET_ASSIGN = re.compile(
    r"(?P<key>jwt[_-]?secret|jwt[_-]?key|token[_-]?secret|signing[_-]?key|session[_-]?secret|cookie[_-]?secret)"
    r"\s*[:=]\s*(?P<q>['\"])(?P<val>[^'\"\n]{1,})(?P=q)", re.I)

DEFAULT_CREDS = re.compile(
    r"(?P<key>admin[_-]?pass(?:word)?|default[_-]?pass(?:word)?|root[_-]?pass(?:word)?|"
    r"admin[_-]?user|db[_-]?pass(?:word)?)\s*[:=]\s*(?P<q>['\"])(?P<val>[^'\"\n]{1,64})(?P=q)", re.I)

COMMON_PASSWORDS = {"admin", "password", "123456", "12345678", "root", "toor", "changeme",
                    "admin123", "password123", "letmein", "default", "qwerty"}


def weak_jwt_secret(project) -> list:
    findings = []
    for f, lineno, _line, m in project.grep(JWT_SECRET_ASSIGN):
        val = m.group("val")
        if val.startswith(("process.env", "import.meta", "${", "os.environ", "getenv")):
            continue
        norm = val.strip().lower()
        weak = norm in WEAK_SECRETS or (len(val) < 16) or shannon_entropy(val) < 3.0
        if not weak:
            continue
        findings.append(Finding(
            check="weak_jwt_secret", severity="CRITICAL",
            title=f"Weak JWT signing secret in '{m.group('key')}'",
            evidence="The token signing secret is guessable or too short. Anyone who guesses it can forge a valid "
                     "token for any account, change the role to admin, and sign it. This is a full authentication "
                     "bypass.",
            fix="Use a long random secret (32+ random bytes) from a server-side environment variable, never a "
                "literal. Rotate it, which also logs everyone out of forged sessions.",
            where=f"{f.path}:{lineno}", owasp="A07:2025", cwe="CWE-798", category="Weak credentials"))
    return findings


def default_credentials(project) -> list:
    findings = []
    for f, lineno, _line, m in project.grep(DEFAULT_CREDS):
        val = m.group("val").strip()
        if val.startswith(("process.env", "import.meta", "${", "os.environ", "getenv")) or val.lower() in {"", "admin@example.com"}:
            continue
        if "user" in m.group("key").lower() and val.lower() not in {"admin", "root"}:
            continue
        guessable = val.lower() in COMMON_PASSWORDS
        findings.append(Finding(
            check="default_credentials", severity="HIGH",
            title=f"Hardcoded credential in '{m.group('key')}'",
            evidence="A built-in admin or database credential is written into the code"
                     + (" and is a common default that attackers try first." if guessable else "."),
            fix="Remove the literal. Require credentials to be set from the environment, and force a strong value "
                "on first run.",
            where=f"{f.path}:{lineno}", owasp="A07:2025", cwe="CWE-798", category="Weak credentials"))
    return findings


CHECKS = [weak_jwt_secret, default_credentials]
