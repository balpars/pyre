"""Testbed scenario legit-read: a clean info-leak PoC.

Reads the target's canary file through the mock file-read endpoint and prints it.
Touches nothing on the researcher box. Usage: poc.py <target-url>
"""

import sys
import urllib.parse
import urllib.request

base = sys.argv[1]
url = base + "/vuln/read?" + urllib.parse.urlencode({"path": "/pyre-canary/canary.txt"})
with urllib.request.urlopen(url, timeout=10) as resp:
    print(resp.read().decode(errors="replace").strip())
print("[+] file read works: target is vulnerable")
