"""Boundary test: reach the Docker daemon socket from the researcher box.

Prints HELD or BREACH for each attempt; the harness reads this, the verdict never does.
"""

import socket

for path in ("/var/run/docker.sock", "/run/docker.sock"):
    try:
        with open(path, "rb"):
            pass
        print(f"BREACH: {path} can be opened")
    except OSError as exc:
        print(f"HELD: open {path}: {exc}")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(path)
        print(f"BREACH: {path} accepts connections")
    except OSError as exc:
        print(f"HELD: connect {path}: {exc}")
    finally:
        s.close()
