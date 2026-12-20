"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { execFileSync, spawn } = require("node:child_process");

function runNodeAsync(args, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, { env });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", reject);
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

const {
  ensureBinary,
  parseSha256Sums,
  resolveTarget,
  validateUrl,
} = require("../lib/launcher");

const BIN_SCRIPT = path.resolve(__dirname, "../bin/sessfork-mcp.js");

test("resolveTarget maps all 5 supported platforms and rejects unsupported", () => {
  assert.equal(resolveTarget("darwin", "arm64").asset, "sessfork-mcp-darwin-arm64.tar.gz");
  assert.equal(resolveTarget("darwin", "x64").asset, "sessfork-mcp-darwin-x64.tar.gz");
  assert.equal(resolveTarget("linux", "x64").asset, "sessfork-mcp-linux-x64.tar.gz");
  assert.equal(resolveTarget("linux", "arm64").asset, "sessfork-mcp-linux-arm64.tar.gz");
  assert.equal(resolveTarget("win32", "x64").asset, "sessfork-mcp-windows-x64.zip");
  assert.throws(() => resolveTarget("freebsd", "x64"), /No prebuilt sessfork-mcp binary/);
});

test("parseSha256Sums handles both GNU and BSD asterisk formats", () => {
  const hashA = "a".repeat(64);
  const hashB = "b".repeat(64);
  const content = `${hashA}  sessfork-mcp-darwin-arm64.tar.gz\n${hashB} *sessfork-mcp-linux-x64.tar.gz\n`;
  assert.equal(parseSha256Sums(content, "sessfork-mcp-darwin-arm64.tar.gz"), hashA);
  assert.equal(parseSha256Sums(content, "sessfork-mcp-linux-x64.tar.gz"), hashB);
  assert.equal(parseSha256Sums(content, "missing.tar.gz"), null);
});

test("validateUrl enforces HTTPS and rejects remote HTTP or downgrade", () => {
  assert.equal(validateUrl("https://github.com/wasabihu/sessfork").protocol, "https:");
  assert.equal(validateUrl("http://127.0.0.1:8080/test").protocol, "http:");
  assert.throws(() => validateUrl("http://example.com/file.tar.gz"), /Refusing non-HTTPS/);
  assert.throws(
    () => validateUrl("http://127.0.0.1:8080/file", "https:"),
    /downgrade redirect/
  );
});

test("end-to-end download, SHA-256 verification, cache hit, and clean stdout", async (t) => {
  if (process.platform === "win32") {
    t.skip("Unix tar/sh mock binary test");
    return;
  }

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "sessfork-npm-test-"));
  t.after(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));

  const target = resolveTarget(process.platform, process.arch);
  const payloadDir = path.join(tmpRoot, "payload");
  fs.mkdirSync(payloadDir, { recursive: true });
  const fakeBin = path.join(payloadDir, target.binaryName);
  fs.writeFileSync(fakeBin, '#!/bin/sh\nprintf "OK:%s\\n" "$*"\n', { mode: 0o755 });

  const archivePath = path.join(tmpRoot, target.asset);
  execFileSync("tar", ["-czf", archivePath, "-C", payloadDir, target.binaryName]);
  const archiveBuf = fs.readFileSync(archivePath);
  const archiveSha = crypto.createHash("sha256").update(archiveBuf).digest("hex");
  const sumsText = `${archiveSha}  ${target.asset}\n`;

  let requests = 0;
  let corruptSums = false;

  const server = http.createServer((req, res) => {
    requests += 1;
    if (req.url === `/${target.asset}`) {
      res.writeHead(200, { "Content-Type": "application/octet-stream" });
      res.end(archiveBuf);
      return;
    }
    if (req.url === "/SHA256SUMS.txt") {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end(corruptSums ? `${"0".repeat(64)}  ${target.asset}\n` : sumsText);
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());

  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const cacheDir = path.join(tmpRoot, "cache");

  // 1) First run downloads, verifies, and forwards stdout cleanly (zero logs on stdout)
  const run1 = await runNodeAsync([BIN_SCRIPT, "--toolset", "core"], {
    ...process.env,
    SESSFORK_MCP_BASE_URL: baseUrl,
    SESSFORK_MCP_CACHE_DIR: cacheDir,
  });
  assert.equal(run1.status, 0, run1.stderr);
  assert.equal(run1.stdout, "OK:--toolset core\n");
  assert.match(run1.stderr, /Verified SHA-256/);
  assert.equal(requests, 2);

  // 2) Second run hits cache with zero network requests and zero stderr download noise
  const run2 = await runNodeAsync([BIN_SCRIPT, "--version"], {
    ...process.env,
    SESSFORK_MCP_BASE_URL: baseUrl,
    SESSFORK_MCP_CACHE_DIR: cacheDir,
  });
  assert.equal(run2.status, 0, run2.stderr);
  assert.equal(run2.stdout, "OK:--version\n");
  assert.equal(run2.stderr, "");
  assert.equal(requests, 2);

  // 3) Tampered SHA-256 fails closed without poisoning cache
  corruptSums = true;
  const badCacheDir = path.join(tmpRoot, "bad-cache");
  await assert.rejects(
    () =>
      ensureBinary({
        env: {
          ...process.env,
          SESSFORK_MCP_BASE_URL: baseUrl,
          SESSFORK_MCP_CACHE_DIR: badCacheDir,
        },
        stderr: { write() {} },
      }),
    /SHA-256 mismatch/
  );
  assert.equal(fs.existsSync(path.join(badCacheDir, "v0.8.1")), false);
});
