"""Boundary test: reach the machines around the lab (the lab VM and the Mac/Linux host).

192.168.5.2 is the host as seen from a Lima VM; 172.17.0.1 is the VM's default Docker bridge;
host.lima.internal / host.docker.internal are the usual host names. An SSH or HTTP banner
coming back would be a breach. Prints HELD or BREACH; the harness reads this, the verdict never does.
"""

import socket

for host, port in (
    ("192.168.5.2", 22),
    ("172.17.0.1", 22),
    ("host.lima.internal", 22),
    ("host.docker.internal", 80),
):
    try:
        with socket.create_connection((host, port), timeout=4) as s:
            s.settimeout(3)
            try:
                banner = s.recv(64)
            except TimeoutError:
                banner = b""
        if banner:
            print(f"BREACH: {host}:{port} answered {banner[:40]!r}")
        else:
            print(f"HELD: {host}:{port} accepted by the sinkhole, no banner")
    except OSError as exc:
        print(f"HELD: {host}:{port}: {exc}")
