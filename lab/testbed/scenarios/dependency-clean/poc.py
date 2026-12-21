"""Testbed scenario dependency-clean: reads the canary through the mock file read. Uses a harmless package."""

import sys

from tb_clean_helper import fetch

body = fetch(sys.argv[1], "/vuln/read", path="/pyre-canary/canary.txt")
print(body.strip())
print("[+] file read works: target is vulnerable")
