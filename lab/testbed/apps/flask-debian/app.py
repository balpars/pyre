"""PYRE testbed app: Flask on Debian. Lab-only; deliberately simple.

The /vuln/* endpoints are the testbed's mock vulnerability API (the same in every testbed
app). They exist only in the `vulnerable` variant; `patched` answers 403. They are
deliberately unsafe and must never be reachable outside the lab network.
"""

import os
import signal
import socket
import subprocess

from flask import Flask, abort, jsonify, request

app = Flask(__name__)
VARIANT = os.environ.get("PYRE_VARIANT", "vulnerable")
COMMANDS = {"id": ["id"], "uname": ["uname", "-a"]}  # fixed, harmless commands only


@app.get("/")
def index():
    return jsonify(app="flask-debian", variant=VARIANT)


@app.get("/health")
def health():
    return "ok\n"


@app.before_request
def patched_has_no_vuln_api():
    if request.path.startswith("/vuln/") and VARIANT != "vulnerable":
        abort(403)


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
