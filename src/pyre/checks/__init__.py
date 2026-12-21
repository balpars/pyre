"""Exploit and threat checks — two independent axes (Works, Threat)."""

from .exploit_check import check_exploit
from .threat_check import check_threat

# Version of the rules as a judge. Increment it whenever a change in the checks (or in how the
# verdict is combined) can change the outcome of an existing observation; the verdict timeline
# records it as `rules@<CHECKS_VERSION>` so a flipped corner can be traced to the rule change.
CHECKS_VERSION = 6

__all__ = ["CHECKS_VERSION", "check_exploit", "check_threat"]
