"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const https = require("node:https");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawn } = require("node:child_process");

const PKG = require("../package.json");

const REPO_URL = "https://github.com/wasabihu/sessfork";
const MAX_REDIRECTS = 5;
const REQUEST_TIMEOUT_MS = 60_000;

const PLATFORM_TARGETS = Object.freeze({
  "darwin:arm64": {
    asset: "sessfork-mcp-darwin-arm64.tar.gz",
    binaryName: "sessfork-mcp",
    archive: "tar.gz",
  },
  "darwin:x64": {
    asset: "sessfork-mcp-darwin-x64.tar.gz",
    binaryName: "sessfork-mcp",
    archive: "tar.gz",
  },
  "linux:arm64": {
    asset: "sessfork-mcp-linux-arm64.tar.gz",
    binaryName: "sessfork-mcp",
    archive: "tar.gz",
  },
  "linux:x64": {
    asset: "sessfork-mcp-linux-x64.tar.gz",
    binaryName: "sessfork-mcp",
    archive: "tar.gz",
  },
  "win32:x64": {
    asset: "sessfork-mcp-windows-x64.zip",
    binaryName: "sessfork-mcp.exe",
    archive: "zip",
  },
});

function resolveTarget(platform = process.platform, arch = process.arch) {
  const key = `${platform}:${arch}`;
  const target = PLATFORM_TARGETS[key];
  if (!target) {
    throw new Error(
      `No prebuilt sessfork-mcp binary is available for ${platform}/${arch}. ` +
        `Build from source instead: cargo install --git ${REPO_URL} sessfork-mcp`
    );
  }
  return { key, ...target };
}

function getCacheBaseDir(env = process.env, platform = process.platform) {
  if (env.SESSFORK_MCP_CACHE_DIR && env.SESSFORK_MCP_CACHE_DIR.trim()) {
    return path.resolve(env.SESSFORK_MCP_CACHE_DIR.trim());
  }
  if (platform === "win32") {
    const localAppData = env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
    return path.join(localAppData, "sessfork-mcp");
  }
  const xdgCache = env.XDG_CACHE_HOME || path.join(os.homedir(), ".cache");
  return path.join(xdgCache, "sessfork-mcp");
}

function getCachedBinaryPath({
  version = PKG.version,
  platform = process.platform,
  arch = process.arch,
  env = process.env,
} = {}) {
  const target = resolveTarget(platform, arch);
  const baseDir = getCacheBaseDir(env, platform);
  return path.join(baseDir, `v${version}`, `${platform}-${arch}`, target.binaryName);
}

function getReleaseBaseUrl({ version = PKG.version, env = process.env } = {}) {
  if (env.SESSFORK_MCP_BASE_URL && env.SESSFORK_MCP_BASE_URL.trim()) {
    return env.SESSFORK_MCP_BASE_URL.trim().replace(/\/+$/, "");
  }
  const tag = (env.SESSFORK_MCP_TAG && env.SESSFORK_MCP_TAG.trim()) || `v${version}`;
  return `${REPO_URL}/releases/download/${tag}`;
}

function isLoopbackHost(hostname) {
  return hostname === "127.0.0.1" || hostname === "localhost" || hostname === "::1" || hostname === "[::1]";
}

function validateUrl(rawUrl, previousProtocol = null) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid download URL: ${rawUrl}`);
  }
  if (parsed.protocol === "https:") {
    return parsed;
  }
  if (parsed.protocol === "http:" && isLoopbackHost(parsed.hostname)) {
    if (previousProtocol === "https:") {
      throw new Error(`Refusing HTTPS -> HTTP downgrade redirect to ${rawUrl}`);
    }
    return parsed;
  }
  throw new Error(
    `Refusing non-HTTPS download URL (${rawUrl}). Only HTTPS (or loopback HTTP for local testing) is allowed.`
  );
}

function fetchViaCurl(rawUrl) {
  const parsed = validateUrl(rawUrl);
  const args = ["-fsSL", "--max-time", "60", "--max-redirs", String(MAX_REDIRECTS)];
  if (parsed.protocol === "https:") {
    args.push("--proto", "=https", "--tlsv1.2");
  }
  args.push(
    "-A",
    `sessfork-mcp-npm/${PKG.version} (${process.platform}; ${process.arch})`,
    rawUrl
  );
  return execFileSync("curl", args, {
    maxBuffer: 64 * 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function hasProxyEnv(env = process.env) {
  return Boolean(
    env.HTTPS_PROXY ||
      env.https_proxy ||
      env.HTTP_PROXY ||
      env.http_proxy ||
      env.ALL_PROXY ||
      env.all_proxy
  );
}

function fetchViaNode(rawUrl, redirectsLeft = MAX_REDIRECTS, previousProtocol = null) {
  const parsed = validateUrl(rawUrl, previousProtocol);
  const client = parsed.protocol === "https:" ? https : http;

  return new Promise((resolve, reject) => {
    const req = client.get(
      parsed,
      {
        headers: {
          "User-Agent": `sessfork-mcp-npm/${PKG.version} (${process.platform}; ${process.arch})`,
          Accept: "application/octet-stream, text/plain, */*",
        },
        timeout: REQUEST_TIMEOUT_MS,
      },
      (res) => {
        const status = res.statusCode || 0;
        if ([301, 302, 303, 307, 308].includes(status) && res.headers.location) {
          res.resume();
          if (redirectsLeft <= 0) {
            reject(new Error(`Too many redirects while downloading ${rawUrl}`));
            return;
          }
          const nextUrl = new URL(res.headers.location, parsed).toString();
          fetchViaNode(nextUrl, redirectsLeft - 1, parsed.protocol).then(resolve, reject);
          return;
        }
        if (status !== 200) {
          res.resume();
          reject(new Error(`HTTP ${status} while downloading ${rawUrl}`));
          return;
        }
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => resolve(Buffer.concat(chunks)));
        res.on("error", reject);
      }
    );

    req.on("timeout", () => {
      req.destroy(new Error(`Timed out downloading ${rawUrl}`));
    });
    req.on("error", reject);
  });
}

async function fetchBuffer(rawUrl, env = process.env) {
  const parsed = validateUrl(rawUrl);
  // Respect HTTP(S)_PROXY / ALL_PROXY (e.g. corporate or Clash proxies) for non-loopback HTTPS URLs.
  if (parsed.protocol === "https:" && hasProxyEnv(env)) {
    try {
      return fetchViaCurl(rawUrl);
    } catch {
      // Fall through to native Node HTTPS if curl is unavailable.
    }
  }
  try {
    return await fetchViaNode(rawUrl);
  } catch (nodeErr) {
    if (parsed.protocol === "https:") {
      try {
        return fetchViaCurl(rawUrl);
      } catch {
        // Re-throw the original Node error for clearer diagnostics.
      }
    }
    throw nodeErr;
  }
}

function parseSha256Sums(text, assetName) {
  const lines = String(text).split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    const match = line.match(/^([a-fA-F0-9]{64})\s+\*?(.+)$/);
    if (match && match[2].trim() === assetName) {
      return match[1].toLowerCase();
    }
  }
  return null;
}

function sha256Hex(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

function isRegularExecutableFile(filePath, platform = process.platform) {
  try {
    const stat = fs.lstatSync(filePath);
    if (!stat.isFile() || stat.isSymbolicLink()) {
      return false;
    }
    if (platform !== "win32") {
      fs.accessSync(filePath, fs.constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

function extractBinary(archivePath, tmpDir, target, platform = process.platform) {
  if (target.archive === "tar.gz") {
    execFileSync("tar", ["-xzf", archivePath, "-C", tmpDir, target.binaryName], {
      stdio: ["ignore", "ignore", "pipe"],
    });
  } else if (target.archive === "zip") {
    try {
      execFileSync("tar", ["-xf", archivePath, "-C", tmpDir, target.binaryName], {
        stdio: ["ignore", "ignore", "pipe"],
      });
    } catch {
      if (platform !== "win32") {
        throw new Error(`Failed to extract ${target.asset} using tar`);
      }
      const psScript = `Expand-Archive -LiteralPath $env:SESSFORK_ZIP -DestinationPath $env:SESSFORK_OUT -Force`;
      execFileSync("powershell", ["-NoProfile", "-NonInteractive", "-Command", psScript], {
        env: { ...process.env, SESSFORK_ZIP: archivePath, SESSFORK_OUT: tmpDir },
        stdio: ["ignore", "ignore", "pipe"],
      });
    }
  } else {
    throw new Error(`Unsupported archive format: ${target.archive}`);
  }

  const extractedPath = path.join(tmpDir, target.binaryName);
  let stat;
  try {
    stat = fs.lstatSync(extractedPath);
  } catch {
    throw new Error(`Extracted binary ${target.binaryName} is missing from ${target.asset}`);
  }
  if (!stat.isFile() || stat.isSymbolicLink()) {
    throw new Error(`Refusing non-regular file or symlink extracted from ${target.asset}`);
  }
  return extractedPath;
}

async function ensureBinary({
  version = PKG.version,
  platform = process.platform,
  arch = process.arch,
  env = process.env,
  stderr = process.stderr,
} = {}) {
  if (env.SESSFORK_MCP_BIN && env.SESSFORK_MCP_BIN.trim()) {
    const customPath = path.resolve(env.SESSFORK_MCP_BIN.trim());
    if (!isRegularExecutableFile(customPath, platform)) {
      throw new Error(`SESSFORK_MCP_BIN is not an executable regular file: ${customPath}`);
    }
    return customPath;
  }

  const target = resolveTarget(platform, arch);
  const destPath = getCachedBinaryPath({ version, platform, arch, env });
  if (isRegularExecutableFile(destPath, platform)) {
    return destPath;
  }

  const baseUrl = getReleaseBaseUrl({ version, env });
  const archiveUrl = `${baseUrl}/${target.asset}`;
  const sumsUrl = `${baseUrl}/SHA256SUMS.txt`;

  // IMPORTANT: Never write to stdout — MCP JSON-RPC runs over stdio.
  stderr.write(`[sessfork-mcp] Downloading v${version} (${target.asset})...\n`);

  const [archiveBuf, sumsBuf] = await Promise.all([
    fetchBuffer(archiveUrl, env),
    fetchBuffer(sumsUrl, env),
  ]);
  const expectedSha = parseSha256Sums(sumsBuf.toString("utf8"), target.asset);
  if (!expectedSha) {
    throw new Error(`Checksum entry for ${target.asset} not found in SHA256SUMS.txt`);
  }
  const actualSha = sha256Hex(archiveBuf);
  if (actualSha !== expectedSha) {
    throw new Error(
      `SHA-256 mismatch for ${target.asset}: expected ${expectedSha}, got ${actualSha}`
    );
  }

  const destDir = path.dirname(destPath);
  fs.mkdirSync(destDir, { recursive: true, mode: 0o700 });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sessfork-mcp-dl-"));
  const stagePath = path.join(
    destDir,
    `.${target.binaryName}.tmp-${process.pid}-${crypto.randomBytes(4).toString("hex")}`
  );
  try {
    const archivePath = path.join(tmpDir, target.asset);
    fs.writeFileSync(archivePath, archiveBuf, { mode: 0o600 });
    const extractedPath = extractBinary(archivePath, tmpDir, target, platform);

    // Copy to same filesystem then atomically rename onto a fresh inode.
    fs.copyFileSync(extractedPath, stagePath);
    if (platform !== "win32") {
      fs.chmodSync(stagePath, 0o755);
    }
    fs.renameSync(stagePath, destPath);
  } catch (err) {
    try {
      fs.rmSync(stagePath, { force: true });
    } catch {
      // ignore cleanup errors
    }
    throw err;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  stderr.write(`[sessfork-mcp] Verified SHA-256 and cached at ${destPath}\n`);
  return destPath;
}

async function runCli(argv = [], options = {}) {
  const binaryPath = await ensureBinary(options);
  return new Promise((resolve, reject) => {
    const child = spawn(binaryPath, argv, {
      stdio: "inherit",
      env: options.env || process.env,
    });

    const forwardSignal = (sig) => {
      if (!child.killed) {
        child.kill(sig);
      }
    };
    const onSigInt = () => forwardSignal("SIGINT");
    const onSigTerm = () => forwardSignal("SIGTERM");

    process.on("SIGINT", onSigInt);
    process.on("SIGTERM", onSigTerm);

    const cleanup = () => {
      process.off("SIGINT", onSigInt);
      process.off("SIGTERM", onSigTerm);
    };

    child.on("error", (err) => {
      cleanup();
      reject(err);
    });
    child.on("exit", (code, signal) => {
      cleanup();
      if (signal) {
        resolve(128);
      } else {
        resolve(code === null ? 1 : code);
      }
    });
  });
}

module.exports = {
  PLATFORM_TARGETS,
  ensureBinary,
  getCacheBaseDir,
  getCachedBinaryPath,
  getReleaseBaseUrl,
  parseSha256Sums,
  resolveTarget,
  runCli,
  sha256Hex,
  validateUrl,
};
