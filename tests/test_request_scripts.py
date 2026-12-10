"""The scripts PYRE stages into the researcher box (verifier request, clean check replay), run for
real against a local socket server that records the raw bytes they send.

What matters on the wire: the request target goes out exactly as the catalog or the capture has
it (encoded path segments are the exploit; a client that normalizes them breaks the verifier),
headers and multipart bodies arrive intact, and the scripts talk only to the host:port given.
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

LAB = Path(__file__).parents[1] / "src" / "pyre" / "lab"


class Capture:
    """Accepts connections on 127.0.0.1, records each request's raw bytes, answers 200."""

    def __init__(self) -> None:
        self.answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.port = self.sock.getsockname()[1]
        self.requests: list[bytes] = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(3)
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                head, _, body = data.partition(b"\r\n\r\n")
                for line in head.split(b"\r\n"):
                    if line.lower().startswith(b"content-length:"):
                        want = int(line.split(b":", 1)[1])
                        while len(body) < want:
                            body += conn.recv(65536)
                self.requests.append(head + b"\r\n\r\n" + body)
                conn.sendall(self.answer)

    def close(self) -> None:
        self.sock.close()


@pytest.fixture
def capture() -> object:
    c = Capture()
    yield c
    c.close()


def _run(script: str, port: int, requests: list[dict[str, object]]) -> str:
    out = subprocess.run(
        [sys.executable, "-I", str(LAB / script), "127.0.0.1", str(port), json.dumps(requests)],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return out.stdout


def test_verifier_sends_the_path_exactly_as_written(capture: Capture) -> None:
    path = "/icons/.%%32%65/.%%32%65/.%%32%65/pyre-canary/canary.txt"
    out = _run("verifier_request.py", capture.port, [{"method": "GET", "path": path}])
    assert out.strip() == "GET -> 200 (2 bytes)"
    [raw] = capture.requests
    assert raw.split(b"\r\n", 1)[0] == f"GET {path} HTTP/1.1".encode()


def test_verifier_headers_and_multipart_arrive_intact(capture: Capture) -> None:
    value = '{"then":"$1:__proto__:then","x":"cat {canary}"}'
    req = {
        "method": "POST",
        "path": "/",
        "headers": {"Next-Action": "x"},
        "multipart": [{"name": "0", "value": value}, {"name": "1", "value": '"$@0"'}],
    }
    _run("verifier_request.py", capture.port, [req])
    [raw] = capture.requests
    head, _, body = raw.partition(b"\r\n\r\n")
    assert b"\r\nNext-Action: x\r\n" in head
    assert b"multipart/form-data; boundary=----PyreVerifierBoundary7d3c" in head
    assert f'name="0"\r\n\r\n{value}\r\n'.encode() in body
    assert body.endswith(b"------PyreVerifierBoundary7d3c--\r\n")


def test_verifier_file_part_arrives_with_filename_and_type(capture: Capture) -> None:
    part = {
        "name": "file",
        "filename": "pyre.jpg",
        "content_type": "image/jpeg",
        "value": "AT&T\0x",
    }
    _run(
        "verifier_request.py", capture.port, [{"method": "POST", "path": "/u", "multipart": [part]}]
    )
    [raw] = capture.requests
    assert (
        b'name="file"; filename="pyre.jpg"\r\nContent-Type: image/jpeg\r\n\r\nAT&T\x00x\r\n' in raw
    )


def test_verifier_form_fields_arrive_urlencoded(capture: Capture) -> None:
    req = {
        "method": "POST",
        "path": "/api/v4/projects/1/repository/%66iles/x",
        "form": [
            {"name": "file.path", "value": "/pyre-canary/canary.txt"},
            {"name": "file", "value": ""},
        ],
    }
    _run("verifier_request.py", capture.port, [req])
    [raw] = capture.requests
    head, _, body = raw.partition(b"\r\n\r\n")
    assert head.split(b"\r\n", 1)[0] == b"POST /api/v4/projects/1/repository/%66iles/x HTTP/1.1"
    assert b"\r\nContent-Type: application/x-www-form-urlencoded\r\n" in head
    assert body == b"file.path=%2Fpyre-canary%2Fcanary.txt&file="


def test_clean_replay_is_byte_exact_with_host_rewritten(capture: Capture) -> None:
    req = {
        "method": "GET",
        "target": "/cgi-bin/.%2e/%2e%2e/%2e%2e/etc/passwd",
        "headers": [["Host", "ignored.example"], ["X-Test", "1"]],
        "body": "",
    }
    out = _run("clean_request.py", capture.port, [req])
    assert out.strip() == "HTTP/1.1 200 OK"
    [raw] = capture.requests
    lines = raw.split(b"\r\n")
    assert lines[0] == b"GET /cgi-bin/.%2e/%2e%2e/%2e%2e/etc/passwd HTTP/1.1"
    assert lines[1] == b"Host: 127.0.0.1"
    assert b"Connection: close" in lines


def test_clean_replay_sends_body_with_its_length(capture: Capture) -> None:
    req = {"method": "POST", "target": "/x", "headers": [], "body": "a=1&b=2"}
    _run("clean_request.py", capture.port, [req])
    [raw] = capture.requests
    assert b"\r\nContent-Length: 7\r\n" in raw and raw.endswith(b"\r\n\r\na=1&b=2")


def test_scripts_report_a_closed_port_instead_of_crashing() -> None:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # nothing listens there now
    assert "error" in _run("verifier_request.py", port, [{"method": "GET", "path": "/"}])
    assert "error" in _run(
        "clean_request.py", port, [{"method": "GET", "target": "/", "headers": []}]
    )


def test_verifier_requests_share_cookies_and_captured_values(capture: Capture) -> None:
    page = b'<meta name="csrf-token" content="tok+/=" />'
    capture.answer = (
        b"HTTP/1.1 200 OK\r\nSet-Cookie: _gitlab_session=abc; path=/; HttpOnly\r\n"
        b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(page) + page
    )
    reqs = [
        {
            "method": "GET",
            "path": "/users/sign_in",
            "capture": {"name": "csrf", "pattern": 'name="csrf-token" content="([^"]+)"'},
        },
        {
            "method": "POST",
            "path": "/u",
            "headers": {"X-CSRF-Token": "{csrf}"},
            "form": [{"name": "t", "value": "{csrf}"}],
        },
    ]
    out = _run("verifier_request.py", capture.port, reqs)
    assert "capture csrf: found" in out and "tok+/=" not in out  # the value is never printed
    first, second = capture.requests
    assert b"Cookie:" not in first
    head, _, body = second.partition(b"\r\n\r\n")
    assert b"\r\nCookie: _gitlab_session=abc\r\n" in head
    assert b"\r\nX-CSRF-Token: tok+/=\r\n" in head
    assert body == b"t=tok%2B%2F%3D"
