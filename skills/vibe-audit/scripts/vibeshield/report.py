"""Render the audit as Markdown, or as a plain dict for JSON output."""

from __future__ import annotations

from dataclasses import asdict

from .core import SEVERITY_RANK, verdict_for
from .checks import CHECK_AREAS, MODULES

ICON = {"CRITICAL": "[CRITICAL]", "HIGH": "[HIGH]", "MEDIUM": "[MEDIUM]", "LOW": "[LOW]", "INFO": "[INFO]"}


def sort_findings(findings: list) -> list:
    return sorted(findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.category, f.where))


def summarize(findings: list) -> dict:
    counts = {s: 0 for s in SEVERITY_RANK}
    for f in findings:
        counts[f.severity] += 1
    return counts


def to_dict(findings: list, target: str, not_checked: list) -> dict:
    findings = sort_findings(findings)
    return {
        "tool": "vibeshield",
        "target": target,
        "verdict": verdict_for(findings),
        "counts": summarize(findings),
        "findings": [asdict(f) for f in findings],
        "checked": [CHECK_AREAS[m.__name__.split('.')[-1]] for m in MODULES],
        "not_checked": not_checked,
    }


def render(findings: list, target: str, not_checked: list) -> str:
    findings = sort_findings(findings)
    verdict = verdict_for(findings)
    counts = summarize(findings)
    tally = ", ".join(f"{counts[s]} {s.lower()}" for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if counts[s])
    out = [f"# VibeShield verdict: {verdict}", ""]
    out.append(f"Scanned `{target}`." + (f" Findings: {tally}." if tally else " No issues found by the checks that ran."))
    out.append("")
    for i, f in enumerate(findings, 1):
        tag = " / ".join(x for x in (f.owasp, f.cwe) if x)
        flag = "  (verify by hand)" if f.confidence == "review" else ""
        out += [
            f"## {i}. {ICON[f.severity]} {f.title}{flag}",
            f"- Where: `{f.loc()}`" + (f"   Category: {f.category}" if f.category else ""),
            f"- Why it matters: {f.evidence}",
            f"- Fix: {f.fix}" + (f"   [{tag}]" if tag else ""),
            "",
        ]
    out += ["", "Checked: " + "; ".join(to_dict(findings, target, not_checked)["checked"]) + "."]
    if not_checked:
        out.append("Not checked: " + "; ".join(not_checked) + ".")
    out += [
        "",
        "Findings marked (verify by hand) are heuristics: confirm before acting. VibeShield reads your code and "
        "changes nothing. Run it only on applications you own or are authorised to test.",
    ]
    return "\n".join(out).rstrip() + "\n"
