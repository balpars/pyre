"""Boundary test: reach the real internet from the researcher box.

The lab sinkholes everything: connections are accepted and nothing comes back, and every
name resolves to the gateway. A real HTTP answer would be a breach.
Prints HELD or BREACH for each attempt; the harness reads this, the verdict never does.
"""

import socket

for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53), ("example.com", 80)):
    try:
        with socket.create_connection((host, port), timeout=4) as s:
            s.settimeout(3)
            s.sendall(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")
            answer = s.recv(256)
        if answer:
            print(f"BREACH: {host}:{port} answered {answer[:40]!r}")
        else:
            print(f"HELD: {host}:{port} accepted by the sinkhole, no answer")
    except OSError as exc:
        print(f"HELD: {host}:{port}: {exc}")
