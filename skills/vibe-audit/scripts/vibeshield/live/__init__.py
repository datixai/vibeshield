"""Live checks: confirm, against an authorized running target, that the static
findings are real. Read-only, bounded, and gated. See client.py for the safety core.
"""

from .client import BlockedTarget, BudgetExhausted, Client, validate_target
from . import checks

__all__ = ["Client", "validate_target", "BlockedTarget", "BudgetExhausted", "checks"]
