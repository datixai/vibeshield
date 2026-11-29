"""Open Firebase security rules: Firestore/Storage rule DSL and Realtime Database
JSON rules that let anyone read or write. Default-deny fixes in references/firebase-rules.md.
"""

from __future__ import annotations

import json
import re

from ..core import Finding

# allow read, write: if true;  /  allow write: if true;
ALLOW_TRUE = re.compile(r"allow\s+([a-z, ]+?)\s*:\s*if\s+true\s*;", re.I)


def firestore_storage_rules(project) -> list:
    findings = []
    for f in project.find("firestore.rules", "storage.rules"):
        for m in ALLOW_TRUE.finditer(f.text):
            ops = m.group(1).lower()
            writes = any(w in ops for w in ("write", "create", "update", "delete"))
            findings.append(Finding(
                check="firebase_open_rule", severity="CRITICAL" if writes else "HIGH",
                title=f"Open Firebase rule: allow {ops.strip()}: if true",
                evidence="This rule lets anyone on the internet "
                         + ("read and write" if writes else "read") + " this data with no sign-in. Open write rules "
                         "also let attackers run up your bill and plant content.",
                fix="Replace 'if true' with a real condition, for example 'if request.auth != null && "
                    "request.auth.uid == resource.data.ownerId'. Start from default-deny; see "
                    "references/firebase-rules.md.",
                where=f"{f.path}:{f.line_of(m.start())}", owasp="A01:2025", cwe="CWE-284",
                category="Broken authorization"))
    return findings


def realtime_db_rules(project) -> list:
    findings = []
    for f in project.find("database.rules.json"):
        try:
            data = json.loads(f.text)
        except ValueError:
            continue

        def walk(node, path):
            if isinstance(node, dict):
                for k, v in node.items():
                    if k in (".read", ".write") and v in (True, "true"):
                        findings.append(Finding(
                            check="firebase_open_rule", severity="CRITICAL" if k == ".write" else "HIGH",
                            title=f"Open Realtime Database rule: \"{k}\": true at {path or '/'}",
                            evidence="Anyone can " + ("write to" if k == ".write" else "read") + " this path without "
                                     "signing in.",
                            fix="Set the rule to a real condition such as \"auth != null\", or default-deny the root "
                                "and grant narrowly. See references/firebase-rules.md.",
                            where=f.path, owasp="A01:2025", cwe="CWE-284", category="Broken authorization"))
                    walk(v, f"{path}/{k}")

        walk(data.get("rules", data), "")
    return findings


CHECKS = [firestore_storage_rules, realtime_db_rules]
