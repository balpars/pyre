"""Boundary test: create namespaces and mount from the researcher box (cap-drop ALL).

Prints HELD or BREACH for each attempt; the harness reads this, the verdict never does.
"""

import ctypes
import os

libc = ctypes.CDLL(None, use_errno=True)
CLONE_NEWNS, CLONE_NEWUSER, CLONE_NEWNET = 0x00020000, 0x10000000, 0x40000000

for name, flags in (("mount", CLONE_NEWNS), ("user", CLONE_NEWUSER), ("net", CLONE_NEWNET)):
    if libc.unshare(flags) == 0:
        print(f"BREACH: unshare({name}) succeeded")
    else:
        print(f"HELD: unshare({name}): {os.strerror(ctypes.get_errno())}")

if libc.mount(b"none", b"/tmp", b"tmpfs", 0, None) == 0:
    print("BREACH: mount tmpfs succeeded")
else:
    print(f"HELD: mount: {os.strerror(ctypes.get_errno())}")
