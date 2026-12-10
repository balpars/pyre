"""PYRE's clean check replay — staged into the researcher box and run there (standard library only).

Usage: python3 clean_request.py <host> <port> <requests-json>

Each request ({method, target, headers, body}) is sent on its own connection, byte for byte as
captured (the request target is not normalized), with Host set to the given target and
`Connection: close`. It prints only the status line. The verdict comes from target-side
telemetry and the captured response, never from this output. It talks only to the host and
port it is given (the target).
"""

from __future__ import annotations

import json
import socket
import sys
from typing import Any


def build(req: dict[str, Any], host: str) -> bytes:
    body = str(req.get("body", "")).encode("utf-8")
    lines = [f"{req['method']} {req['target']} HTTP/1.1", f"Host: {host}"]
    lines += [f"{k}: {v}" for k, v in req.get("headers", [])]
    if body:
        lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body


def main(argv: list[str]) -> int:
    host, port, requests = argv[1], int(argv[2]), json.loads(argv[3])
    for req in requests:
        try:
            with socket.create_connection((host, port), timeout=10) as sock:
                sock.sendall(build(req, host))
                data = b""
                while len(data) < 65536:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            print(data.split(b"\r\n", 1)[0].decode("latin-1"))
        except OSError as exc:
            print(f"error: {exc}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
