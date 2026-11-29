"""The check registry. Each module exposes CHECKS (a list of functions taking a
Project and returning a list of Finding). ALL_CHECKS is their concatenation, in a
stable order. Adding a check class = adding a module and listing it here.
"""

from . import ai_features, authz, credentials, exposure, firebase, payments, secrets, supabase

MODULES = [secrets, credentials, supabase, firebase, payments, exposure, ai_features, authz]

# Human-readable name of what each module checks, for the "Checked" footer.
CHECK_AREAS = {
    "secrets": "hardcoded secrets and API keys",
    "credentials": "weak and default credentials, JWT signing secrets",
    "supabase": "Supabase service_role exposure and RLS gaps",
    "firebase": "open Firebase security rules",
    "payments": "client-trusted prices and unverified webhooks",
    "exposure": "committed .env, CORS, debug mode, source maps",
    "ai_features": "LLM keys used from the browser",
    "authz": "client-side authorization",
}

ALL_CHECKS = [fn for mod in MODULES for fn in mod.CHECKS]

from ..core import SEVERITY_RANK  # noqa: E402


def _dedupe(findings: list) -> list:
    """Collapse findings that point at the same location, keeping the most severe
    and, on a tie, the more specific one (not the generic secret_hardcoded). Two
    checks firing on one line is one thing for the user to fix.
    """
    best = {}
    for f in findings:
        key = f.where or id(f)
        cur = best.get(key)
        if cur is None:
            best[key] = f
            continue
        score = (SEVERITY_RANK[f.severity], f.check != "secret_hardcoded")
        cur_score = (SEVERITY_RANK[cur.severity], cur.check != "secret_hardcoded")
        if score > cur_score:
            best[key] = f
    return list(best.values())


def run_all(project) -> list:
    findings = []
    for fn in ALL_CHECKS:
        findings.extend(fn(project))
    return _dedupe(findings)
