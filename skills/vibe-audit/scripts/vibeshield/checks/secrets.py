"""Hardcoded secrets and keys: provider patterns, private keys, and high-entropy
literals assigned to secret-named variables. Also an optional gitleaks wrapper.

Scope: static. This reads the working tree. Git history scanning is offered
through the optional gitleaks wrapper in run_gitleaks(); the built-in path never
shells out.
"""

from __future__ import annotations

import re
import shutil
import subprocess

from ..core import Finding, looks_like_placeholder, shannon_entropy

# (name, regex, severity). A live provider key is CRITICAL; the rest are HIGH.
PROVIDER_PATTERNS = [
    ("AWS access key id", r"\bAKIA[0-9A-Z]{16}\b", "CRITICAL"),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", "CRITICAL"),
    ("Stripe live secret key", r"\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b", "CRITICAL"),
    ("Stripe test secret key", r"\b(?:sk|rk)_test_[0-9a-zA-Z]{20,}\b", "HIGH"),
    ("OpenAI API key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b", "HIGH"),
    ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{20,}\b", "CRITICAL"),
    ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b", "HIGH"),
    ("Slack token", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b", "CRITICAL"),
    ("SendGrid API key", r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b", "HIGH"),
    ("Twilio account SID", r"\bAC[0-9a-fA-F]{32}\b", "HIGH"),
    ("npm access token", r"\bnpm_[A-Za-z0-9]{36}\b", "HIGH"),
    ("Private key block", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----", "CRITICAL"),
    ("Database URL with credentials",
     r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:'\"]+:[^\s@'\"]+@[^\s'\"/]+", "HIGH"),
]

SECRET_KEY_NAME = re.compile(
    r"""(?P<key>[A-Za-z0-9_\-]*
        (?:secret|token|passwd|password|api[_-]?key|access[_-]?key|
           private[_-]?key|client[_-]?secret|auth[_-]?token|service[_-]?role)
        [A-Za-z0-9_\-]*)
        \s*[:=]\s*
        (?P<q>['"])(?P<val>[^'"\n]{8,})(?P=q)""",
    re.I | re.X,
)


def hardcoded_secrets(project) -> list:
    findings = []
    seen = set()
    for name, pattern, severity in PROVIDER_PATTERNS:
        for f, lineno, _line, m in project.grep(pattern, re.I if "PRIVATE KEY" not in pattern else 0):
            key = (f.path, lineno, m.group(0)[:12])
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                check="secret_provider", severity=severity,
                title=f"{name} hardcoded in source",
                evidence="A real provider credential committed to the repo can be used by anyone who reads the "
                         "code or a shipped bundle.",
                fix="Move it to a server-side environment variable, and rotate the key now: once committed it is "
                    "compromised, even after you delete it.",
                where=f"{f.path}:{lineno}", owasp="A07:2025", cwe="CWE-798", category="Exposed secrets"))

    for f, lineno, _line, m in project.grep(SECRET_KEY_NAME):
        val = m.group("val")
        if looks_like_placeholder(val):
            continue
        if shannon_entropy(val) < 3.2 and len(val) < 20:
            continue
        key = (f.path, lineno)
        if key in seen:
            continue
        seen.add(key)
        critical = "private" in m.group("key").lower() or "service_role" in m.group("key").lower()
        findings.append(Finding(
            check="secret_hardcoded", severity="CRITICAL" if critical else "HIGH",
            title=f"Hardcoded secret in '{m.group('key')}'",
            evidence="A secret value is written directly in the code instead of read from the environment. Anyone "
                     "with the source, including a shipped frontend bundle, has it.",
            fix="Read it from an environment variable on the server, keep it out of client code, and rotate it.",
            where=f"{f.path}:{lineno}", owasp="A07:2025", cwe="CWE-798", category="Exposed secrets"))
    return findings


def run_gitleaks(root: str) -> list:
    """Optional enhancement: if gitleaks is installed, scan full git history too.

    Returns extra findings, or [] when gitleaks is absent or errors. The built-in
    check above already covers the working tree, so this only adds history.
    """
    if not shutil.which("gitleaks"):
        return []
    try:
        proc = subprocess.run(
            ["gitleaks", "detect", "--source", root, "--report-format", "json", "--report-path", "-", "--no-banner"],
            capture_output=True, text=True, timeout=120, cwd=root)
    except (OSError, subprocess.TimeoutExpired):
        return []
    import json
    try:
        rows = json.loads(proc.stdout or "[]")
    except ValueError:
        return []
    out = []
    for r in rows[:200]:
        out.append(Finding(
            check="secret_history", severity="HIGH",
            title=f"gitleaks: {r.get('RuleID', 'secret')} in git history",
            evidence="A secret appears in a past commit. Deleting it from the latest code does not remove it from "
                     "history, so it stays exposed to anyone who clones the repo.",
            fix="Rotate the secret, then purge it from history (git filter-repo or BFG).",
            where=f"{r.get('File', '')}:{r.get('StartLine', '')}", owasp="A07:2025", cwe="CWE-798",
            category="Exposed secrets"))
    return out


CHECKS = [hardcoded_secrets]
