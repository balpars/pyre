"""PYRE — two-axis verdict for exploit PoCs (Works × Threat).

Two independent axes (Works · Threat) in a single detonation → four-corner verdict.
Full design: docs/DESIGN.md
"""

from .models import ExploitOutcome, ThreatOutcome, Verdict, VerdictReport, combine

__version__ = "0.1.0"
__all__ = ["ExploitOutcome", "ThreatOutcome", "Verdict", "VerdictReport", "__version__", "combine"]
