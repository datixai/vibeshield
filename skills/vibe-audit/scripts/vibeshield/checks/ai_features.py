"""Insecure use of AI features: calling a model directly from the browser with a
key the user can steal.
"""

from __future__ import annotations

import re

from ..core import Finding

CLIENT_EXT = (".jsx", ".tsx", ".vue", ".svelte", ".astro")
CLIENT_DIR = ("/src/", "/components/", "/pages/", "/app/", "/public/", "/client/", "/dist/", "/build/")
BROWSER_FLAG = re.compile(r"dangerouslyAllowBrowser\s*:\s*true", re.I)
MODEL_ENDPOINT = re.compile(r"https://api\.(openai|anthropic)\.com", re.I)
APIKEY_IN_CALL = re.compile(r"(apiKey|authorization|bearer)\s*[:=]\s*['\"]?(sk-|sk-ant-)", re.I)


def _is_client(path: str) -> bool:
    p = "/" + path.lower()
    return path.lower().endswith(CLIENT_EXT) or any(d in p for d in CLIENT_DIR)


def model_called_from_browser(project) -> list:
    findings = []
    for f in project.files:
        if not _is_client(f.path):
            continue
        flag = BROWSER_FLAG.search(f.text)
        direct = MODEL_ENDPOINT.search(f.text) and APIKEY_IN_CALL.search(f.text)
        if not (flag or direct):
            continue
        m = flag or MODEL_ENDPOINT.search(f.text)
        findings.append(Finding(
            check="ai_key_in_browser", severity="CRITICAL",
            title="LLM API key used directly from the browser",
            evidence="The model is called from client-side code, so the API key ships to every visitor and can be "
                     "read in dev tools and used to run up your bill or exfiltrate data.",
            fix="Call the model from a server route that holds the key in an environment variable, and have the "
                "browser call your own endpoint instead.",
            where=f"{f.path}:{f.line_of(m.start())}", owasp="LLM02:2025", cwe="CWE-200",
            category="Unsafe AI feature"))
    return findings


CHECKS = [model_called_from_browser]
