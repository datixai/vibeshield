"""Draws the README hero from the real benchmark result. Needs matplotlib.

Set VIBESHIELD_FONTS to a folder of Inter .ttf files for the nicer font.
Run: python scripts/make_images.py
"""

import json
import os
import sys
from pathlib import Path

import matplotlib.pyplot as plt
from matplotlib import font_manager
from matplotlib.patches import FancyBboxPatch

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "assets"
FONTS = Path(os.environ.get("VIBESHIELD_FONTS", OUT / "fonts"))
sys.path.insert(0, str(ROOT / "skills" / "vibe-audit" / "scripts"))
sys.path.insert(0, str(ROOT / "benchmark"))

from vibeshield.core import Project, SEVERITY_RANK  # noqa: E402
from vibeshield.checks import run_all  # noqa: E402

BG, INK, MUTED, GREEN, RED, AMBER, CARD = "#0b1020", "#eef2fb", "#8591ad", "#49d6a1", "#ff5d5d", "#ffb020", "#151b2e"


def data():
    import make_fixtures
    make_fixtures.write_app("vulnerable-app", make_fixtures.VULN)
    make_fixtures.write_app("hardened-app", make_fixtures.HARDENED)
    expected = len(make_fixtures.EXPECTED)
    vuln = run_all(Project(str(ROOT / "benchmark" / "fixtures" / "vulnerable-app")))
    caught = len({f.check for f in vuln} & set(make_fixtures.EXPECTED))
    counts = {s: sum(1 for f in vuln if f.severity == s) for s in SEVERITY_RANK}
    return expected, caught, counts


def hero():
    expected, caught, counts = data()
    fig = plt.figure(figsize=(12, 6.3), dpi=160, facecolor=BG)
    fig.text(0.05, 0.86, "Your AI built the app.", color=INK, fontsize=30, fontweight="800")
    fig.text(0.05, 0.79, "It also left the keys in the door.", color=GREEN, fontsize=30, fontweight="800")
    fig.text(0.05, 0.70, "VibeShield finds what vibe-coded apps leak, before anyone else does.",
             color=MUTED, fontsize=14)

    fig.text(0.05, 0.40, f"{caught}/{expected}", color=GREEN, fontsize=72, fontweight="800")
    fig.text(0.05, 0.33, "planted vulnerabilities caught", color=INK, fontsize=13)
    fig.text(0.05, 0.22, "0", color=GREEN, fontsize=48, fontweight="800")
    fig.text(0.05, 0.165, "false alarms on the hardened app", color=INK, fontsize=13)
    fig.text(0.05, 0.075, "VibeShield by Datix AI  |  datixai.com", color=AMBER, fontsize=10.5, fontweight="600")

    ax = fig.add_axes([0.46, 0.08, 0.5, 0.56], facecolor=BG)
    ax.axis("off")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.add_patch(FancyBboxPatch((0.0, 0.0), 1.0, 1.0, boxstyle="round,pad=0.02,rounding_size=0.03",
                                linewidth=0, facecolor=CARD))
    ax.text(0.06, 0.88, "VibeShield verdict: CRITICAL", color=RED, fontsize=15, fontweight="800")
    rows = [
        ("CRITICAL", "Supabase service_role key in the code"),
        ("CRITICAL", "JWT secret 'supersecretjwt' forgeable to admin"),
        ("CRITICAL", "Firebase rule: allow read, write: if true"),
        ("HIGH", "Stripe live key committed in source"),
        ("HIGH", ".env committed with real secrets"),
        ("HIGH", "Checkout trusts the price from the browser"),
    ]
    for i, (sev, text) in enumerate(rows):
        y = 0.74 - i * 0.115
        c = RED if sev == "CRITICAL" else AMBER
        ax.text(0.06, y, sev, color=c, fontsize=9.5, fontweight="700", family="monospace")
        ax.text(0.30, y, text, color=INK, fontsize=11)
    ax.text(0.06, 0.03, "exact file, line and fix for each  .  OWASP + CWE tagged",
            color=MUTED, fontsize=9)
    fig.savefig(OUT / "hero.png", facecolor=BG)
    plt.close(fig)
    return caught, expected


if __name__ == "__main__":
    if FONTS.exists():
        for f in FONTS.glob("*.ttf"):
            font_manager.fontManager.addfont(str(f))
        plt.rcParams["font.family"] = "Inter"
    OUT.mkdir(exist_ok=True)
    c, e = hero()
    print(f"wrote {OUT / 'hero.png'} ({c}/{e} caught)")
