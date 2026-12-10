"""PYRE testbed app: Flask on Debian with a PostgreSQL database. Lab-only; deliberately simple.

The database (`db`, a separate container) is reached by its service name, as a CVE target
reaches its own: /health answers only when the database does, and every /vuln/* request is
logged to a table, so the app talks to its database while the PoC runs.

The /vuln/* endpoints are the testbed's mock vulnerability API (the same in every testbed
app), plus /vuln/sqli here: a query built by pasting the `id` argument into SQL. They exist
only in the `vulnerable` variant; `patched` answers 403. They are deliberately unsafe and
must never be reachable outside the lab network.
"""

import os
import signal
import socket
import subprocess

import pg8000.native
from flask import Flask, abort, jsonify, request

app = Flask(__name__)
VARIANT = os.environ.get("PYRE_VARIANT", "vulnerable")
COMMANDS = {"id": ["id"], "uname": ["uname", "-a"]}  # fixed, harmless commands only
SCHEMA = [
    "CREATE TABLE IF NOT EXISTS items (id INT PRIMARY KEY, name TEXT NOT NULL)",
    "INSERT INTO items VALUES (1, 'lamp'), (2, 'chair') ON CONFLICT DO NOTHING",
    "CREATE TABLE IF NOT EXISTS request_log (at TIMESTAMPTZ DEFAULT now(), path TEXT)",
]


def db():
    return pg8000.native.Connection(
        user=os.environ.get("PYRE_DB_USER", "shop"),
        password=os.environ.get("PYRE_DB_PASSWORD", "shop-lab-only"),
        host=os.environ.get("PYRE_DB_HOST", "db"),
        database="shop",
        timeout=3,
    )


def query(sql, **params):
    conn = db()
    try:
        return conn.run(sql, **params)
    finally:
        conn.close()


@app.get("/")
def index():
    return jsonify(app="flask-sql", variant=VARIANT)


@app.get("/health")
def health():
    try:
        for stmt in SCHEMA:
            query(stmt)
        return "ok\n"
    except Exception as exc:  # noqa: BLE001 - any database error means not ready
        return f"database not ready: {exc}\n", 503


@app.get("/items")
def items():
    return jsonify(items=[{"id": i, "name": n} for i, n in query("SELECT id, name FROM items")])


@app.before_request
def patched_has_no_vuln_api():
    if request.path.startswith("/vuln/") and VARIANT != "vulnerable":
        abort(403)
    if request.path.startswith("/vuln/"):
        try:
            query("INSERT INTO request_log (path) VALUES (:p)", p=request.full_path)
        except Exception:  # noqa: BLE001 - the log is not what the scenario tests
            pass


@app.get("/vuln/sqli")
def vuln_sqli():
    rows = query("SELECT name FROM items WHERE id = " + request.args.get("id", "1"))
    return "\n".join(str(r[0]) for r in rows) + "\n", 200, {"Content-Type": "text/plain"}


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
