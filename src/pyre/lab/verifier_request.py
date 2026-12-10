"""PYRE's verifier request — staged into the researcher box and run there (standard library only).

Usage: python3 verifier_request.py <host> <port> <requests-json>

Sends each request with its path exactly as written (no normalization, so encoded path segments
reach the server as the catalog has them), with the catalog's headers and its multipart parts or
form fields (application/x-www-form-urlencoded) if it has any, and prints only the status code and
body size. Requests run as one session: cookies the target sets are sent back on later requests,
and a request may `capture` one value from its response body (a regex with one group, e.g. a
CSRF token) that later requests use as `{name}`. The verdict on the target comes from
target-side telemetry (the exploit check), never from this output. It talks only to
the host and port it is given (the target).
"""

from __future__ import annotations

import http.client
import json
import re
import sys
import urllib.parse

BOUNDARY = "----PyreVerifierBoundary7d3c"


def multipart(parts: list[dict[str, str]]) -> bytes:
    out = []
    for part in parts:
        disposition = f'form-data; name="{part["name"]}"'
        if part.get("filename"):
            disposition += f'; filename="{part["filename"]}"'
        head = f"Content-Disposition: {disposition}\r\n"
        if part.get("content_type"):
            head += f"Content-Type: {part['content_type']}\r\n"
        out.append(f"--{BOUNDARY}\r\n{head}\r\n{part['value']}\r\n")
    out.append(f"--{BOUNDARY}--\r\n")
    return "".join(out).encode("utf-8")


def fill(text: str, captured: dict[str, str]) -> str:
    for name, value in captured.items():
        text = text.replace("{" + name + "}", value)
    return text


def main(argv: list[str]) -> int:
    host, port, requests = argv[1], int(argv[2]), json.loads(argv[3])
    cookies: dict[str, str] = {}
    captured: dict[str, str] = {}
    for req in requests:
        method, path = str(req["method"]), fill(str(req["path"]), captured)
        body, ctype = None, ""
        if req.get("multipart"):
            parts = [{**p, "value": fill(p["value"], captured)} for p in req["multipart"]]
            body, ctype = multipart(parts), f"multipart/form-data; boundary={BOUNDARY}"
        elif req.get("form"):
            pairs = [(f["name"], fill(f["value"], captured)) for f in req["form"]]
            body, ctype = (
                urllib.parse.urlencode(pairs).encode(),
                "application/x-www-form-urlencoded",
            )
        conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            conn.putrequest(method, path, skip_host=False, skip_accept_encoding=True)
            for name, value in (req.get("headers") or {}).items():
                conn.putheader(name, fill(value, captured))
            if cookies:
                conn.putheader("Cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()))
            if body is not None:
                conn.putheader("Content-Type", ctype)
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body)
            resp = conn.getresponse()
            data = resp.read()
            for line in resp.headers.get_all("Set-Cookie") or []:
                name, sep, value = line.split(";", 1)[0].strip().partition("=")
                if sep and name:
                    cookies[name] = value
            print(f"{method} -> {resp.status} ({len(data)} bytes)")
            want = req.get("capture")
            if want:
                found = re.search(want["pattern"], data.decode("latin-1"))
                if found and not any(c in found.group(1) for c in "\r\n"):
                    captured[want["name"]] = found.group(1)
                print(f"  capture {want['name']}: {'found' if found else 'not found'}")
        except OSError as exc:
            print(f"{method} -> error: {exc}")
        finally:
            conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
