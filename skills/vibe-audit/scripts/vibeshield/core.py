"""Core types and the project loader for the VibeShield audit engine.

Standard library only. Nothing here touches the network or changes files. The
engine reads a target repository's text files once into a Project, and each
check reads from that Project, so the whole audit is a read-only static pass.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path

# Severity, worst first. The verdict is derived from the worst finding present.
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__", ".next", ".nuxt",
    ".svelte-kit", ".cache", ".parcel-cache", ".turbo", "coverage", ".pytest_cache",
    ".gradle", ".idea", ".vscode", "vendor", "Pods", ".terraform",
}
# Built output is NOT skipped: shipped bundles are exactly where leaked keys hide.
TEXT_EXT = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro",
    ".py", ".rb", ".php", ".go", ".java", ".kt", ".cs", ".rs", ".swift", ".dart",
    ".html", ".htm", ".css", ".scss", ".json", ".jsonc", ".yaml", ".yml", ".toml",
    ".ini", ".cfg", ".conf", ".env", ".sh", ".bash", ".zsh", ".sql", ".graphql",
    ".tf", ".tfvars", ".rules", ".txt", ".md", ".xml", ".plist", ".properties",
    ".gradle", ".dockerfile", ".example", ".sample", ".local", ".development",
    ".production", ".map", ".pem", ".key", ".crt", ".cer", ".pub", ".tpl",
}
TEXT_NAMES = {
    ".env", ".env.local", ".env.production", ".env.development", ".npmrc", ".git-credentials",
    "dockerfile", "docker-compose.yml", "docker-compose.yaml", "firestore.rules",
    "storage.rules", "database.rules.json", "firebase.json", ".firebaserc", "procfile",
    "makefile", "config.js", "settings.py", "wrangler.toml", "app.json", "credentials",
}
MAX_BYTES = 2_000_000  # skip files larger than 2 MB; leaked keys live in small files


@dataclass
class Finding:
    check: str            # stable id, e.g. "secret_hardcoded"
    severity: str         # CRITICAL | HIGH | MEDIUM | LOW | INFO
    title: str            # one line, what was found
    evidence: str         # why it matters, in plain words
    fix: str              # the minimal fix
    where: str = ""       # file path, optionally :line
    owasp: str = ""       # e.g. "A07:2025"
    cwe: str = ""         # e.g. "CWE-798"
    category: str = ""    # vibe-coded category, e.g. "Exposed secrets"
    confidence: str = "firm"  # firm | review (review = heuristic, verify by hand)

    def loc(self) -> str:
        return self.where or "(repo)"


@dataclass
class SourceFile:
    path: str             # posix relative path from the repo root
    name: str             # lowercase basename
    text: str
    lines: list = field(default_factory=list)

    def line_of(self, index: int) -> int:
        """1-based line number for a character offset into text."""
        return self.text.count("\n", 0, index) + 1


class Project:
    """A target repository loaded once into memory for read-only analysis."""

    def __init__(self, root: str):
        self.root = Path(root)
        self.files: list[SourceFile] = []
        self._load()

    def _load(self) -> None:
        for p in sorted(self.root.rglob("*")):
            if not p.is_file():
                continue
            if any(part in SKIP_DIRS for part in p.relative_to(self.root).parts[:-1]):
                continue
            name = p.name.lower()
            if p.suffix.lower() not in TEXT_EXT and name not in TEXT_NAMES and not name.startswith(".env"):
                continue
            try:
                if p.stat().st_size > MAX_BYTES:
                    continue
                raw = p.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw[:4096]:  # binary
                continue
            text = raw.decode("utf-8", "replace")
            rel = p.relative_to(self.root).as_posix()
            self.files.append(SourceFile(rel, name, text, text.splitlines()))

    def grep(self, pattern, flags=re.I):
        """Yield (SourceFile, lineno, line_text, match) for every match in every file."""
        rx = re.compile(pattern, flags) if isinstance(pattern, str) else pattern
        for f in self.files:
            for m in rx.finditer(f.text):
                yield f, f.line_of(m.start()), f.lines[f.line_of(m.start()) - 1] if f.lines else "", m

    def find(self, *basenames: str) -> list:
        wanted = {b.lower() for b in basenames}
        return [f for f in self.files if f.name in wanted]

    def by_suffix(self, *suffixes: str) -> list:
        s = tuple(suffixes)
        return [f for f in self.files if f.path.lower().endswith(s)]


# ------------------------------------------------------------------ helpers

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def looks_like_placeholder(value: str) -> bool:
    """True for obvious non-secrets: env refs, templates, example text."""
    v = value.strip().strip("'\"")
    low = v.lower()
    if not v or len(v) < 6:
        return True
    if v.startswith(("process.env", "import.meta.env", "${", "os.environ", "<%", "{{")):
        return True
    for token in ("your_", "your-", "example", "changeme", "placeholder", "xxxx", "...",
                  "replace", "dummy", "sample", "test_key_here", "insert", "todo", "redacted",
                  "env.", "getenv", "config.", "settings."):
        if token in low:
            return True
    if re.fullmatch(r"[\*xX]+", v) or re.fullmatch(r"(.)\1{5,}", v):
        return True
    return False


def decode_jwt_payload(token: str) -> dict | None:
    """Return the decoded payload dict of a JWT, or None. Signature is not verified."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        seg = parts[1] + "=" * (-len(parts[1]) % 4)
        return json.loads(base64.urlsafe_b64decode(seg))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


def verdict_for(findings: list) -> str:
    top = max((SEVERITY_RANK[f.severity] for f in findings), default=0)
    return {4: "CRITICAL", 3: "AT RISK", 2: "HARDENING ADVISED", 1: "HARDENING ADVISED", 0: "SECURE"}[top]


EXIT_CODE = {"SECURE": 0, "HARDENING ADVISED": 1, "AT RISK": 2, "CRITICAL": 3}
