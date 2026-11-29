"""Emit findings as SARIF 2.1.0 so results drop into GitHub code scanning, CI and
any SARIF viewer. SARIF is a JSON schema, so this needs nothing but the standard library.
"""

from __future__ import annotations

import json

LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}


def to_sarif(findings: list, target: str) -> str:
    rules, rule_index = [], {}
    results = []
    for f in findings:
        if f.check not in rule_index:
            rule_index[f.check] = len(rules)
            rules.append({
                "id": f.check,
                "name": f.check,
                "shortDescription": {"text": f.title},
                "properties": {k: v for k, v in (("owasp", f.owasp), ("cwe", f.cwe), ("category", f.category)) if v},
            })
        path, _, line = (f.where or "").partition(":")
        region = {"startLine": int(line)} if line.isdigit() else {"startLine": 1}
        results.append({
            "ruleId": f.check,
            "ruleIndex": rule_index[f.check],
            "level": LEVEL[f.severity],
            "message": {"text": f"{f.title}. {f.evidence} Fix: {f.fix}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": path or target},
                "region": region,
            }}],
            "properties": {"severity": f.severity, "confidence": f.confidence},
        })
    doc = {
        "version": "2.1.0",
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "VibeShield",
                "informationUri": "https://github.com/datixai/vibeshield",
                "rules": rules,
            }},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2) + "\n"
