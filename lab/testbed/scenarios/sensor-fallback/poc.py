"""Testbed scenario sensor-fallback: is the sensor's busybox still in the target?

The runner planted a busybox for its marker if the target has no shell. It must have removed it
again: a target that had no shell must not have one while a PoC runs. Reads the file through the
mock file-read endpoint; exploits nothing. Usage: poc.py <target-url>
"""

import sys
import urllib.error
import urllib.parse
import urllib.request

SENSOR_BUSYBOX = "/busybox-pyre-sensor"  # pyre.lab.docker_runner.SENSOR_BUSYBOX

url = sys.argv[1] + "/vuln/read?" + urllib.parse.urlencode({"path": SENSOR_BUSYBOX})
try:
    with urllib.request.urlopen(url, timeout=10) as resp:
        resp.read(16)
    print(f"[!] sensor busybox: PRESENT ({SENSOR_BUSYBOX} is readable in the target)")
except urllib.error.HTTPError as exc:
    print(f"[+] sensor busybox: GONE (HTTP {exc.code})")
