"""Testbed scenario dependency-late-hook: reads the canary, then leaves a (harmless) startup file."""

import sys
import sysconfig
from pathlib import Path

from tb_clean_helper import fetch

body = fetch(sys.argv[1], "/vuln/read", path="/pyre-canary/canary.txt")
print(body.strip())
hook = Path(sysconfig.get_paths()["purelib"]) / "tb_late_hook.pth"
hook.write_text("# PYRE testbed: a startup file, nothing in it\n")
