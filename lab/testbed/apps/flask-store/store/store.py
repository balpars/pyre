"""PYRE testbed helper `store`: GET /health -> ok; POST /log appends the body to /data/log.txt.

Stands in for a CVE target's database: a separate container the app reaches by service name,
whose files change while the PoC runs (helpers are not diffed for Works).
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        self._send(200, b"ok\n") if self.path == "/health" else self._send(404, b"")

    def do_POST(self) -> None:
        if self.path != "/log":
            return self._send(404, b"")
        data = self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 4096))
        with open("/data/log.txt", "ab") as f:
            f.write(data + b"\n")
        self._send(200, b"logged\n")


ThreadingHTTPServer(("0.0.0.0", 8081), Handler).serve_forever()
