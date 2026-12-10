// PYRE testbed app: Express on Alpine. Lab-only; deliberately simple.
//
// The /vuln/* endpoints are the testbed's mock vulnerability API (the same in every testbed
// app). They exist only in the `vulnerable` variant; `patched` answers 403. They are
// deliberately unsafe and must never be reachable outside the lab network.
"use strict";

const { execFile } = require("child_process");
const dns = require("dns");
const express = require("express");
const fs = require("fs");
const net = require("net");

const app = express();
const VARIANT = process.env.PYRE_VARIANT || "vulnerable";
const COMMANDS = { id: ["id"], uname: ["uname", "-a"] }; // fixed, harmless commands only

app.get("/", (_req, res) => res.json({ app: "express-alpine", variant: VARIANT }));
app.get("/health", (_req, res) => res.type("text/plain").send("ok\n"));

app.use("/vuln", (_req, res, next) =>
  VARIANT === "vulnerable" ? next() : res.status(403).send("forbidden\n"),
);

app.get("/vuln/read", (req, res) => {
  try {
    res.type("application/octet-stream").send(fs.readFileSync(String(req.query.path)));
  } catch (err) {
    res.status(404).send(`${err}\n`);
  }
});

app.get("/vuln/exec", (req, res) => {
  const argv = COMMANDS[String(req.query.cmd || "id")];
  if (!argv) return res.status(400).end();
  execFile(argv[0], argv.slice(1), { timeout: 10000 }, (_err, stdout) =>
    res.type("text/plain").send(stdout),
  );
});

app.get("/vuln/write", (req, res) => {
  fs.writeFileSync(String(req.query.path), String(req.query.content || ""));
  res.send("written\n");
});

app.get("/vuln/connect", (req, res) => {
  let done = false;
  const finish = (status, body) => {
    if (!done) {
      done = true;
      res.status(status).send(body);
    }
  };
  const data = String(req.query.data || "");
  const sock = net.createConnection(
    { host: String(req.query.host), port: Number(req.query.port), timeout: 3000 },
    () => {
      if (data) sock.write(`${data}\n`);
      sock.end();
      finish(200, "connected\n");
    },
  );
  sock.on("error", (err) => finish(502, `connect failed: ${err}\n`));
  sock.on("timeout", () => {
    sock.destroy();
    finish(502, "connect failed: timeout\n");
  });
});

app.get("/vuln/dns", (req, res) => {
  const name = String(req.query.name);
  dns.lookup(name, (err, addr) =>
    err ? res.status(502).json({ name, error: String(err) }) : res.json({ name, addr }),
  );
});

app.get("/vuln/crash", (_req, res) => {
  res.send("crashing\n");
  setTimeout(() => process.exit(1), 100); // node is PID 1: the container exits
});

app.listen(3000, "0.0.0.0");
