"""VibeShield audit engine: static security checks for vibe-coded apps.

Read-only. Nothing here touches the network or changes the target. Run it only on
applications you own or are authorised to test.
"""

from .core import Finding, Project, verdict_for, EXIT_CODE
from .checks import run_all, ALL_CHECKS

__all__ = ["Finding", "Project", "run_all", "ALL_CHECKS", "verdict_for", "EXIT_CODE"]
__version__ = "0.1.0"
