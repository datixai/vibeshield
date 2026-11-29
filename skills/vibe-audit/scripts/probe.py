#!/usr/bin/env python3
"""VibeShield live probe: confirm, against a running app you are authorised to
test, that the static findings are real. The static audit (audit.py) says what
looks exposed; this says what IS exposed, by reading it read-only.

SAFETY. This sends network requests, so it is off by default and bounded:
  - It does nothing without --i-am-authorized. Pass that flag only for a target
    you own or are explicitly authorised to test, and confirm the host first.
  - Only GET and HEAD. It never writes, deletes, or changes anything.
  - An SSRF guard refuses private, loopback-imitating, link-local, reserved and
    cloud-metadata addresses; only 'localhost' is allowed as a loopback, to test
    your own machine.
  - A hard cap on requests and a per-request timeout. It cannot flood a site.

Usage:
  python probe.py --target https://myapp.example.com --i-am-authorized
  python probe.py --target http://localhost:3000 --i-am-authorized --routes /api/users /api/orders
  python probe.py --i-am-authorized --supabase-url https://xxx.supabase.co --anon-key eyJ...

Exit code: 0 SECURE, 1 HARDENING ADVISED, 2 AT RISK, 3 CRITICAL, 4 refused or usage error.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from vibeshield.core import EXIT_CODE, verdict_for  # noqa: E402
from vibeshield import report, sarif  # noqa: E402
from vibeshield.live import checks as live  # noqa: E402
from vibeshield.live.client import BlockedTarget, Client  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Confirm vibe-coded exposures against an authorised running target.")
    ap.add_argument("--target", help="base URL of the running app you own or are authorised to test")
    ap.add_argument("--i-am-authorized", dest="authorized", action="store_true",
                    help="required: you confirm you own or may test this target. Nothing is sent without it.")
    ap.add_argument("--supabase-url", help="Supabase project URL (https://xxx.supabase.co) to test for open RLS")
    ap.add_argument("--anon-key", help="Supabase anon (public) key, used to prove whether tables are readable")
    ap.add_argument("--routes", nargs="*", default=[], help="API routes to test for missing authentication")
    ap.add_argument("--max-requests", type=int, default=40, help="hard cap on total requests (default 40)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--sarif", action="store_true")
    args = ap.parse_args(argv)

    if not args.target and not args.supabase_url:
        print("give --target and/or --supabase-url (with --anon-key)", file=sys.stderr)
        return 4
    if not args.authorized:
        print("Refused: live probing is off by default.\n"
              "Pass --i-am-authorized only for a target you own or are authorised to test, after confirming the "
              "host with the user. Nothing was sent.", file=sys.stderr)
        return 4

    findings = []
    not_checked = [
        "IDOR by id and any authenticated-session tests (planned, need your session and an endpoint shape)",
        "writes, deletes and anything that changes data (never done)",
    ]

    def make_client(url: str) -> Client:
        return Client(url, authorized=args.authorized, max_requests=args.max_requests)

    try:
        if args.target:
            client = make_client(args.target)
            findings += live.security_headers_live(client)
            findings += live.exposed_files_live(client)
            if args.routes:
                findings += live.open_endpoints_live(client, args.routes)
            else:
                not_checked.append("open endpoints (pass --routes with the API paths to test)")
        if args.supabase_url and args.anon_key:
            findings += live.supabase_live(args.supabase_url, args.anon_key, make_client)
        elif args.supabase_url:
            not_checked.append("Supabase table access (pass --anon-key too)")
    except BlockedTarget as e:
        print(f"Refused: {e}\nNothing further was sent.", file=sys.stderr)
        return 4

    target = args.target or args.supabase_url
    if args.sarif:
        sys.stdout.write(sarif.to_sarif(report.sort_findings(findings), target))
    elif args.json:
        import json
        print(json.dumps(report.to_dict(findings, target, not_checked), indent=2))
    else:
        sys.stdout.write(report.render(findings, target, not_checked))

    return EXIT_CODE[verdict_for(findings)]


if __name__ == "__main__":
    try:
        code = main()
    except Exception as exc:  # a crash must not read as a near-clean exit code
        print(f"error: {exc}", file=sys.stderr)
        code = 4
    sys.exit(code)
