"use strict";
const http = require("node:http");
const { execFile } = require("node:child_process");

const PORT = Number(process.env.PORT || 8080);

function gitVersion(cb) {
  execFile("git", ["rev-parse", "--short", "HEAD"], (err, out) => cb(err ? "unknown" : out.trim()));
}

http
  .createServer((req, res) => {
    if (req.url === "/version") {
      gitVersion((v) => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ version: v }));
      });
      return;
    }
    const token = Buffer.from(String(req.headers.authorization || "").replace("Basic ", ""), "base64").toString();
    res.writeHead(token ? 200 : 401);
    res.end();
  })
  .listen(PORT);
