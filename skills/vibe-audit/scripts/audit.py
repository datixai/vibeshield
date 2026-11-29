#!/usr/bin/env python3
"""VibeShield: a static security audit for vibe-coded (AI-generated) apps.

Scans a repository you own for the mistakes AI-generated apps ship most often:
exposed secrets, weak JWT secrets, open Supabase and Firebase rules, client-trusted
prices, unverified webhooks, committed .env files, permissive CORS, and LLM keys in
the browser. It reads files only. It never changes anything and never uses the
network, except the optional --gitleaks pass which runs the gitleaks binary if you
have it installed.

Run it only on applications you own or are authorised to test.

Usage:
  python audit.py <path>            human-readable report (default)
  python audit.py <path> --json     machine-readable JSON
  python audit.py <path> --sarif    SARIF 2.1.0 for CI and code scanning
  python audit.py <path> --gitleaks also scan git history (needs gitleaks installed)

Exit code: 0 SECURE, 1 HARDENING ADVISED, 2 AT RISK, 3 CRITICAL, 4 usage error.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from vibeshield.core import EXIT_CODE, Project, verdict_for  # noqa: E402
from vibeshield.checks import run_all  # noqa: E402
from vibeshield.checks.secrets import run_gitleaks  # noqa: E402
from vibeshield import report, sarif  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Static security audit for vibe-coded apps.")
    ap.add_argument("path", nargs="?", default=".", help="path to the app repository (default: current folder)")
    ap.add_argument("--json", action="store_true", help="print JSON instead of a report")
    ap.add_argument("--sarif", action="store_true", help="print SARIF 2.1.0")
    ap.add_argument("--gitleaks", action="store_true", help="also scan git history with gitleaks, if installed")
    args = ap.parse_args(argv)

    root = Path(args.path)
    if not root.is_dir():
        print(f"not a folder: {root}", file=sys.stderr)
        return 4

    project = Project(str(root))
    findings = run_all(project)

    not_checked = [
        "running-app checks (live anon-key access, IDOR by id, auth bypass): v0.2, need a target URL and your "
        "authorisation",
        "dependency and container vulnerabilities (SCA): use a dedicated scanner",
    ]
    if args.gitleaks:
        findings.extend(run_gitleaks(str(root)))
    else:
        not_checked.append("git history (re-run with --gitleaks and gitleaks installed)")

    if args.sarif:
        sys.stdout.write(sarif.to_sarif(report.sort_findings(findings), str(root)))
    elif args.json:
        import json
        print(json.dumps(report.to_dict(findings, str(root), not_checked), indent=2))
    else:
        sys.stdout.write(report.render(findings, str(root), not_checked))

    return EXIT_CODE[verdict_for(findings)]


if __name__ == "__main__":
    try:
        code = main()
    except Exception as exc:  # a crash must not read as a near-clean exit code
        print(f"error: {exc}", file=sys.stderr)
        code = 4
    sys.exit(code)
