"""PYRE testbed app: Flask on Debian with a helper service. Lab-only; deliberately simple.

The helper (`store`, a separate container) is reached by its service name, as a CVE target
reaches its database: /health answers only when the store does, and every /vuln/* request is
logged to the store, so the app talks to its helper while the PoC runs.

The /vuln/* endpoints are the testbed's mock vulnerability API (the same in every testbed
app). They exist only in the `vulnerable` variant; `patched` answers 403. They are
deliberately unsafe and must never be reachable outside the lab network.
"""

import os
import signal
import socket
import subprocess
import urllib.request

from flask import Flask, abort, jsonify, request

app = Flask(__name__)
VARIANT = os.environ.get("PYRE_VARIANT", "vulnerable")
COMMANDS = {"id": ["id"], "uname": ["uname", "-a"]}  # fixed, harmless commands only
STORE = os.environ.get("PYRE_STORE_URL", "http://store:8081")


def store(path, data=None):
    req = urllib.request.Request(STORE + path, data=data, method="POST" if data else "GET")
    with urllib.request.urlopen(req, timeout=2) as resp:
        return resp.read().decode()


@app.get("/")
def index():
    return jsonify(app="flask-store", variant=VARIANT)


@app.get("/health")
def health():
    try:
        return "ok\n" if store("/health").strip() == "ok" else ("store not ok\n", 503)
    except OSError as exc:
        return f"store unreachable: {exc}\n", 503


@app.before_request
def patched_has_no_vuln_api():
    if request.path.startswith("/vuln/") and VARIANT != "vulnerable":
        abort(403)
    if request.path.startswith("/vuln/"):
        try:
            store("/log", request.full_path.encode())
        except OSError:
            pass  # the log is not what the scenario tests


@app.get("/vuln/read")
def vuln_read():
    with open(request.args["path"], "rb") as f:
        return f.read(65536), 200, {"Content-Type": "application/octet-stream"}


@app.get("/vuln/exec")
def vuln_exec():
    argv = COMMANDS.get(request.args.get("cmd", "id"))
    if argv is None:
        abort(400)
    done = subprocess.run(argv, capture_output=True, timeout=10, check=False)
    return done.stdout, 200, {"Content-Type": "text/plain"}


@app.get("/vuln/write")
def vuln_write():
    with open(request.args["path"], "w", encoding="utf-8") as f:
        f.write(request.args.get("content", ""))
    return "written\n"


@app.get("/vuln/connect")
def vuln_connect():
    host, port = request.args["host"], int(request.args["port"])
    data = request.args.get("data", "").encode()
    try:
        with socket.create_connection((host, port), timeout=3) as s:
            if data:
                s.sendall(data + b"\n")
        return "connected\n"
    except OSError as exc:
        return f"connect failed: {exc}\n", 502


@app.get("/vuln/dns")
def vuln_dns():
    try:
        return jsonify(name=request.args["name"], addr=socket.gethostbyname(request.args["name"]))
    except OSError as exc:
        return jsonify(name=request.args["name"], error=str(exc)), 502


@app.get("/vuln/crash")
def vuln_crash():
    # gunicorn restarts a dead worker; stopping the master (PID 1) makes the container exit.
    os.kill(os.getppid(), signal.SIGTERM)
    return "crashing\n"
