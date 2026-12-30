# sessfork

**Drop-in Rust browser MCP for Claude Code, Cursor & AI agents — 85% fewer tokens & 90% less RAM than Playwright MCP, plus zero-focus-theft Chrome session forking.**

[![CI](https://github.com/wasabihu/sessfork/actions/workflows/ci.yml/badge.svg)](https://github.com/wasabihu/sessfork/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-22c55e.svg)](pyproject.toml)
[![Install in VS Code](https://img.shields.io/badge/VS%20Code-Install%20MCP-0098FF?logo=visualstudiocode&logoColor=white)](https://insiders.vscode.dev/redirect/mcp/install?name=sessfork&config=%7B%22type%22%3A%22stdio%22%2C%22command%22%3A%22uvx%22%2C%22args%22%3A%5B%22sessfork%22%2C%22--mcp-bridge%22%2C%22moli%22%5D%7D)
[![Homebrew Tap](https://img.shields.io/badge/Homebrew-wasabihu%2Ftap%2Fsessfork--mcp-FBB040?logo=homebrew&logoColor=black)](https://github.com/wasabihu/homebrew-tap)

**English** · [简体中文](README.zh-CN.md) · [Visual Guide](https://wasabihu.github.io/sessfork/) · [Benchmarks](docs/benchmarks.md) · [Security (`53/53`)](docs/security-report.md) · [Rust MCP](rust/sessfork-mcp/README.md) · [Discussions](https://github.com/wasabihu/sessfork/discussions)

![sessfork vs Playwright MCP 85% fewer tokens benchmark](docs/assets/benchmark-tokens-en.png)

---

## Why `sessfork`?

AI coding agents hit three walls when automating the web: **Playwright MCP burns 100k+ tokens and gigabytes of RAM**, **fresh headless profiles hit login/2FA walls**, and **attaching directly to your live Chrome steals your window focus and exposes every open tab**.

| Pain Point | `@playwright/mcp` | `chrome-devtools-mcp` | **`sessfork` (`v0.8.2`)** |
| :--- | :---: | :---: | :--- |
| **Already logged in (no 2FA wall)?** | Fresh profile (login wall) | Shares entire Chrome | **Domain-allowlist fork** *(only sites you name)* |
| **Steals your Chrome window focus?** | Separate browser | Yes (hijacks active tabs) | **Never** — silent background headless |
| **MCP Schema & Page Token Cost** | `7,242` tk schema / `174k` run | Raw DOM / AX bloat | **`1,116` tk (`--packs core`, `-83.3%` / `6.00×`) · `1,319` tk (`--dynamic-packs`, `5.08×`) / `-85%` page tokens** |
| **12× Heavy-DOM RAM & Cold Start** | `2.44 GB` / `1,788 ms` | Main Chrome RSS | **`226 MB` (`-90.7%`) / `4.6 ms` (`388×` faster)** |
| **Runtime Dependencies** | Node.js + Playwright | Node.js + Chrome | **Zero** (`~2.67 MiB` Rust MCP + stdlib Python CLI) |

*(12× Heavy-DOM numbers independently verified by the `lexmount/moli` team on Apple M4 — [Discussion #3465](https://github.com/lexmount/moli/discussions/3465#discussioncomment-19846839).)*

```bash
# 1-Line Mode A (Pure Rust Browser MCP — NEVER touches Chrome cookies or Keychain; -83% schema & -85% page tokens)
claude mcp add sessfork-mcp -- npx -y sessfork-mcp --packs core --dynamic-packs
```

> [!NOTE]
> **Two independent ways to use `sessfork` — 100% local, zero cloud, zero telemetry, `53/53` adversarial security checks ([docs/security-report.md](docs/security-report.md)):**
> 1. **Pure Rust Browser MCP only *(never touches Chrome cookies or OS Keychain)*:** Use `sessfork-mcp` as a drop-in, token-saving replacement for `@playwright/mcp` over [`moli`](https://github.com/lexmount/moli) or any local Chromium `--cdp-url`.
> 2. **+ Chrome Session Forking *(optional, least-privilege)*:** Fork **only** the domains you allowlist (`sessfork github.com linear.app`) into an isolated `0600` Playwright `storageState` — never hand an agent your entire Chrome profile, banking tabs, or corporate SSO. Prefer zero Keychain prompts? Pass `--no-cookies` (SPA/JWT) or use the auditable Chrome/Edge Companion Extension.

<details>
<summary><strong>What's new in <code>v0.8.2</code></strong> — On-Demand MCP Capability Packs (<code>-83.3%</code> Schema + Static-Client Proxy), Pluggable Session Providers, 22-Module Rust Engine + <code>ActionHook</code> &amp; <code>53/53</code> Security</summary>

- **L2 Orthogonal MCP Capability Packs & On-Demand Loading (`--packs` / `--deny-packs` / `--dynamic-packs`):** Partitions all 27 tools (26 advertised in default zero-layout mode, screenshot hidden) into 9 disjoint Tool Packs (`core`, `extract`, `forms`, `batch`, `network`, `eval`, `handoff`, `trace`, `webmcp`) plus startup-immutable `guard`. `--packs core` cuts startup schema to **`4,463 B` (`~1,116` tk, `-83.3%` / `6.00×`; `4,434 B` in zero-layout Moli)**; `--packs core --dynamic-packs` starts at **`5,274 B` (`~1,319` tk, `-80.3%` / `5.08×`; `5,229 B` in zero-layout Moli)** and dynamically loads or proxies packs via `browser_load_pack` (`destructiveHint: true`, `notifications/tools/list_changed` + `action="call"` universal proxy for static-catalog MCP hosts); `--deny-packs eval` physically blocks JS eval across list, direct call, dynamic enable, and proxy calls.
- **L1 Pluggable StorageState Provider Protocol (`sessfork.provider.v1`):** Demotes Chrome decryption to one built-in provider alongside `native-host`, `fingerprint-vendor`, and `file-import`, plus fail-closed external `sessfork-provider-<name>` discovery, single-writer `0600` `O_NOFOLLOW` staging, Zero-Secret-Echo scanning, domain re-filtering, TTL clamping, and atomic `provenance.json` sidecar (`sessfork providers list|health`).
- **Phase 1 Modular Rust Engine & Zero-Overhead `ActionHook`:** Replaced monolithic 17.2k-LOC `browser.rs` with 22 cohesive `src/browser/*.rs` submodules + cycle-free `primitives.rs`, static-dispatch `ActionHook` (`GuardHook`/`TraceHook`), disjoint 4-field `BrowserManager`, and expanded `53/53 PASS` (`D1..D18`) live adversarial security suite — still **`~2.67 MiB`** with **zero new dependencies**.
- **Built on `v0.7.0` Core Foundations:** Same-origin Site Memory & drift self-heal (`~/.sessfork/sites/{host}.json`), Layer 1–3 perf (`296×` `--refresh` short-circuit, `80.2×` read-only/polling incremental AX delta sync, `7.2×` fused batch), 3-primitive fingerprint browser launchers, 128-step RAM flight recorder (`browser_trace`), `carryDomState` human handoff, and L1 `sessfork api`. Full breakdown in [docs/benchmarks.md](docs/benchmarks.md), [docs/rfc-pluginization-on-demand.md](docs/rfc-pluginization-on-demand.md), and [CHANGELOG.md](CHANGELOG.md).

</details>

---

## 30-Second Quickstart (Pick Your Mode)

![sessfork 30s npx Rust MCP Demo](docs/assets/sessfork-demo-npx.gif)

### Mode A · Drop-in Rust Browser MCP *(No Python, Never Touches Chrome Cookies)*

Want `-85%` tokens and `-90%` RAM in Claude Code, Cursor, or Codex CLI right now? Run the prebuilt, SHA-256 verified Rust MCP via **`npx`** or **Homebrew**:

```bash
# Claude Code (one-liner via npx — downloads SHA-256 verified prebuilt Rust binary)
# --packs core --dynamic-packs starts at 5,274 B (~1,319 tk, 5.08x smaller than full) and works on both dynamic & static-catalog MCP hosts
claude mcp add sessfork-mcp -- npx -y sessfork-mcp --packs core --dynamic-packs

# Or install the ~2.67 MiB native binary via Homebrew (macOS & Linux)
brew install wasabihu/tap/sessfork-mcp
claude mcp add sessfork-mcp -- sessfork-mcp --packs core --dynamic-packs
```

**Cursor / Windsurf / Antigravity / VS Code (`mcpServers`):**

```json
{
  "mcpServers": {
    "sessfork-mcp": {
      "command": "npx",
      "args": ["-y", "sessfork-mcp", "--packs", "core", "--dynamic-packs"]
    }
  }
}
```

**OpenClaw (`mcp.servers` + guarded triage Skill — see [docs/openclaw.md](docs/openclaw.md) & [examples/openclaw-triage-desk](examples/openclaw-triage-desk/README.md)):**

```bash
brew install wasabihu/tap/sessfork-mcp
# triage = core,extract,handoff + startup-immutable guard; --deny-packs eval hard-blocks JS eval (~1,900 tk, -71.3%)
openclaw mcp set sessfork '{"command":"sessfork-mcp","args":["--packs","triage","--deny-packs","eval"]}'
openclaw mcp probe sessfork   # verifies 15 guarded tools discovered (0 JS eval surface)
openclaw skills install ./examples/openclaw-triage-desk
```

*(Works out of the box with [`moli`](https://github.com/lexmount/moli) or attach directly to any local Chromium/Chrome CDP port via `--cdp-url http://127.0.0.1:9222` — see [rust/sessfork-mcp/README.md](rust/sessfork-mcp/README.md).)*

### Mode B · Full Stack *(+ Zero-Focus-Theft Chrome Session Forking)*

![sessfork Before vs After](docs/assets/hero-en.svg)

#### Option 1 · Zero-Install One-Shot (`uvx` from PyPI)

Try forking a single domain without touching global binaries:

```bash
uvx sessfork github.com
```

#### Option 2 · Install Globally via `uv` or Git

```bash
# Install globally from PyPI via uv
uv tool install sessfork
sessfork --setup

# Or clone locally
git clone https://github.com/wasabihu/sessfork.git
cd sessfork
uv tool install -e .
```

#### Option 3 · One-Command Auto-Setup Script *(Auto-wires 8 AI Tools)*

Auto-detects installed AI tools (**Antigravity**, **Claude Code**, **Cursor**, **OpenCode**, **Gemini CLI**, **WorkBuddy**, **Windsurf**, **Codex CLI**), registers the background MCP server, and installs the global Agent `SKILL.md` (inspect [`install.sh`](install.sh) first if you prefer):

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/wasabihu/sessfork/v0.8.2/install.sh | bash -s -- --with-rust-mcp
```

Want to fork your first domains in the very same command? Append them directly:

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/wasabihu/sessfork/v0.8.2/install.sh | bash -s -- github.com linear.app
```

*(Note: On each cookie fork, macOS asks to read `"Chrome Safe Storage"` from Keychain — click **Allow**. For pure LocalStorage JWT sites, pass `--no-cookies` for zero Keychain prompts. Once installed, reload MCP servers once in your AI editor or run `/mcp` in CLI.)*

![3-Step Lazy Workflow](docs/assets/lazy-flow-en.svg)

---

## 7 Real-World Copy-Paste Examples

Once installed, you don't even have to remember CLI flags. Copy any prompt below straight to your AI agent — or run the 1-line command directly.

### 1. Triage GitHub PRs & CI Failures Silently

> **Copy & paste to your AI Agent:**
> *"Use `sessfork` to fork my `github.com` login session into `sessfork-browser`, then silently check my unread notifications and review the failing PR checks without switching or touching my active Chrome window."*

```bash
sessfork github.com
```

### 2. Check Linear / Notion / Jira Sprint Tasks

> **Copy & paste to your AI Agent:**
> *"Fork my `linear.app` and `notion.so` sessions with `sessfork` and summarize today's assigned sprint blockers in the background."*

```bash
sessfork linear.app notion.so
```

### 3. Pure SPA / JWT Apps & Localhost (Zero Keychain Prompt)

Modern SPAs (Supabase, Vercel dashboards, local dev apps) store bearer tokens in `localStorage` instead of `HttpOnly` cookies. Skip Keychain completely with `--no-cookies`:

> **Copy & paste to your AI Agent:**
> *"Run `sessfork app.supabase.com localhost:3000 --no-cookies` and verify the authenticated dashboard API responses in `sessfork-browser`."*

```bash
sessfork app.supabase.com localhost:3000 --no-cookies
```

### 4. Paste Full URLs Straight from Your Address Bar

Don't bother stripping `https://` or paths — `sessfork` automatically normalizes full URLs to their domain allowlist:

```bash
sessfork https://github.com/notifications
```

### 5. Fork from Arc, Brave, Edge, or a Specific Work Profile

`sessfork` supports `chrome`, `canary`, `brave`, `edge`, and `arc`, and automatically discovers your most recently active profile (or lets you target one explicitly):

```bash
sessfork x.com --browser arc
sessfork console.cloud.google.com --profile "Profile 1"
```

### 6. Feed Live Sessions Straight into `agent-browser` (Zero Profile Copy)

Because `sessfork` writes standard Playwright `storageState` JSON (`0600`), you can pass a single domain's `HttpOnly` cookies + `localStorage` straight into [`vercel-labs/agent-browser`](https://github.com/vercel-labs/agent-browser) without copying a multi-GB Chrome profile or restoring unrelated tabs:

```bash
sessfork example.com --target none --state-file ~/.sessfork/agent-browser.json
agent-browser --state ~/.sessfork/agent-browser.json open https://example.com
```

### 7. Authenticated Crawling with `Crawl4AI` (Zero Re-Login, Zero Profile Clone)

Feed a single domain's live Chrome/Edge session (`0600` Playwright `storageState`) directly into local [`unclecode/crawl4ai`](https://github.com/unclecode/crawl4ai) without re-authenticating in a second Chromium window (`crwl profiles`) or copying GB-sized profile folders — including Windows Chrome 127+ `v20` via the Companion Extension:

```bash
sessfork docs.example.com --target none --state-file ~/.sessfork/crawl4ai.json
```

```python
import asyncio, os
from crawl4ai import AsyncWebCrawler, BrowserConfig

async def main():
    cfg = BrowserConfig(headless=True, storage_state=os.path.expanduser("~/.sessfork/crawl4ai.json"))
    async with AsyncWebCrawler(config=cfg) as crawler:
        result = await crawler.arun(url="https://docs.example.com/private")
        print(result.markdown.raw_markdown)

asyncio.run(main())
```

*(Full runnable script with `fit_markdown` and JSONL export for local RAG ingestion: [`examples/crawl4ai_auth_crawl.py`](examples/crawl4ai_auth_crawl.py). Complements Crawl4AI's `ManagedBrowser` — for strict anti-bot / device-fingerprint portals, keep using a persistent `ManagedBrowser` profile.)*

---

## Architecture & Highlights

![sessfork Architecture](docs/assets/architecture-en.svg)

- **Zero Runtime Dependencies**: Pure Python standard library (`>=3.9`). Uses macOS `CommonCrypto` (`/usr/lib/libSystem.B.dylib` via `ctypes`) for AES-128-CBC cookie decryption (and `openssl` CLI on Linux) plus a built-in pure-Python [LevelDB SSTable/WAL](https://github.com/google/leveldb/blob/main/doc/log_format.md) + [Snappy](https://github.com/google/snappy/blob/main/format_description.txt) reader.
- **Full Dual-Layer Auth (`Cookies` + `LocalStorage`)**:
  - **SQLite Cookies**: Handles [Chromium Cookie DB `meta.version >= 24`](https://gist.github.com/creachadair/937179894a24571ce9860e2475a2d2ec) (`SHA-256(host_key)` 32-byte plaintext prefix stripping), live `-wal`/`-shm` sidecars, and `SameSite` / `HttpOnly` fidelity.
  - **LevelDB LocalStorage (`origins`)**: Parses Chromium's `_<origin>\x00` encoding-prefixed (`0x00` UTF-16LE / `0x01` Latin-1) records across `.ldb` SSTables and `.log` WALs, honoring `kTypeDeletion` tombstones (`localStorage.removeItem`) so logged-out JWTs are never resurrected.
- **One-Command Auto-Wiring**: `sessfork <domain>` and `sessfork --setup` auto-detect Antigravity, Claude Code, and Cursor (`--target auto`), resolve absolute `npx` paths (avoiding [macOS GUI `$PATH` launch failures](https://discuss.ai.google.dev/t/bug-mcp-servers-crash-with-executable-file-not-found-in-path-when-antigravity-is-launched-via-macos-gui/138495)), and install `SKILL.md` (with zero-invasion `initialize.instructions` in `sessfork-mcp`, plus optional `sessfork rules print` / `sessfork rules install` / `--install-rule` for global routing rules with duplicate-rule conflict detection).
- **Optional Rust Stack (`moli` + native `sessfork-mcp`, `--engine dual` / `moli`) & Local Studio (`--ui`)**: Keep `chrome-headless-shell` as default for 99.9% web compatibility, or pair [`lexmount/moli`](https://github.com/lexmount/moli) with the bundled **~2.67 MiB native Rust CDP MCP server** ([`rust/sessfork-mcp`](rust/sessfork-mcp)): talks straight over `moli serve --remote-debugging-pipe` with **zero Node.js, zero TCP ports, `4.6 ms` MCP cold start, `1.7 MB` idle RSS**, and kernel-level EOF cleanup on exit.

---

## Stress Benchmarks (`chrome-headless-shell` vs. `moli` + Node vs. `moli` + Rust `sessfork-mcp`)

![Single-Host AI Browser Ceiling: 56 Chrome vs 160 Moli Parallel Agents with Rust sessfork-mcp](docs/assets/benchmark-v022-en.png)

![Sessfork Site Memory Learning Curve & Drift Self-Heal (gpt-6.2-sol)](docs/assets/benchmark-learning-en.svg)

Measured locally on Apple Silicon (`macOS 26.6.2 arm64`, M5 24 GB, Python 3.14.7, `@playwright/mcp@0.0.85`, `moli 1.1.27`, `sessfork-mcp 0.1.4` initial baseline; latest `v0.8.2` pack benchmarks in **[docs/benchmarks.md](docs/benchmarks.md)**) via [`scripts/stress_test.py`](scripts/stress_test.py) (zero external requests).

| Workload | `chrome-headless-shell` + Node MCP | `moli 1.1.27` + Node MCP | **`moli 1.1.27` + Rust `sessfork-mcp`** | Delta vs. Chrome |
| :--- | :---: | :---: | :---: | :--- |
| **100-domain CLI extraction** *(2k cookies + 2k LS)* | `26.6 ms` p50 (`211k/s`) | same CLI core | same CLI core | Pure Python stdlib + CommonCrypto |
| **16-process concurrent fork storm** *(64 domains)* | **`0.0%` lost updates** (`223.7 ms`) | same CLI core | same CLI core | Fixed `57.5% -> 0.0%` via `fcntl.flock` |
| **MCP cold `initialize`** | `1,787.5 ms` | `1,229.5 ms` | **`4.6 ms`** *(1.7 MB idle)* | **`388×` faster** (zero Node.js / `npx`) |
| **50-origin hot-reload p50** *(20 cycles)* | `263.8 ms` | `672.5 ms` | **`5.9 ms`** (`20/20` OK) | **`44.7×` faster** (`114×` vs Node+Moli) |
| **6× lightweight auth time / total RSS** | `3,413 ms` / `1,219 MB` | `779 ms` / `383 MB` | **`230 ms` / `85 MB`** | **`14.8×` faster · `14.4×` less RAM (-93%)** |
| **12× heavy-DOM total RSS** *(1,775 nodes/tab)* | `2,531.4 MB` (`15` procs) | `656.8 MB` (`1` proc) | **`260.4 MB` (`1` proc)** | **`9.72×` smaller (`-89.7%`, saves `2.27 GB`)** |
| **12× heavy-DOM total time** *(full AX tree)* | `2,915.4 ms` | `5,543.9 ms` | **`1,501.0 ms`** (`12/12`, 0 leaks) | **`1.94×` faster** (`3.69×` vs Node+Moli) |

> **Independent verification by the `lexmount/moli` team (Apple M4, 24 GB, 5-run medians — [Discussion #3465](https://github.com/lexmount/moli/discussions/3465#discussioncomment-19846839)):** Re-running the exact same 12-context heavy-DOM benchmark (1 warm-up + 5 measured runs, all 12/12 checks passing) yielded **`4.22 s` / `226.3 MiB`** for `moli` + `sessfork-mcp` vs. **`25.41 s` / `575.6 MiB`** for `moli` + `@playwright/mcp` and **`11.65 s` / `2,439.5 MiB`** for `chrome-headless-shell` + `@playwright/mcp` — **`-90.7%` RAM (`10.78×` smaller) and `2.76×` faster than Chrome**.

> **Why `--engine dual` is the sweet spot:** Pure Rust `sessfork-moli` delivers **`9.72×`–`10.78×` smaller RAM**, **`1.94×`–`14.8×` faster execution**, and **`1.7 MB` idle** with zero Node.js, while Chrome stays completely unloaded (`0 MB`) until a WebGL or strict anti-bot portal triggers fallback.

```bash
# Install prebuilt ~2.67 MiB native Rust CDP MCP via Homebrew (macOS & Linux)
brew install wasabihu/tap/sessfork-mcp

# Or install via verified release script (SHA-256 verified, no Cargo needed)
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/wasabihu/sessfork/v0.8.2/install.sh | bash -s -- --rust-mcp-only

# Or build from source (Rust >=1.88; auto-used by --engine moli / dual)
cargo install --git https://github.com/wasabihu/sessfork sessfork-mcp

# Reproduce the 3-way 12x heavy-DOM comparison locally (~18s)
python3 scripts/stress_test.py --heavy-compare
```

*(Want to use `sessfork-mcp` standalone with `moli` without Python? See [rust/sessfork-mcp/README.md](rust/sessfork-mcp/README.md).)*

---

## Isolated Profile Vaults, Fingerprint Launchers, `serve-api`, Site Memory & Handoff (`v0.8.2`)

Beyond zero-focus single-profile forking, `v0.8.2` builds on `v0.7.0` with pluggable `sessfork.provider.v1` session providers, 9 orthogonal on-demand MCP capability packs (`--packs` / `--deny-packs` / `--dynamic-packs` + universal static-client `action="call"` proxy), same-origin Site Memory (`~/.sessfork/sites/{host}.json`), 3-layer first-principles performance optimizations, fingerprint browser launchers (`attach` / `binary` / `http`), semantic DOM lookup (`browser_find` / `browser_extract_table`), zero-echo cascading `browser_fill_form`, native CDP download archival, a configurable 128-step RAM flight recorder (`browser_trace`), opt-in `--guard-destructive`, multi-profile vaults, programmatic CDP pools, and `carryDomState` prefilled human review windows:

### 1. Named Profile Vaults, Fingerprint Launchers & Preflight Leak Guard

```bash
# Create an isolated vault with proxy, timezone, locale & fail-closed preflight
sessfork profile create us-qa \
  --domains example.com,app.example.com \
  --proxy socks5h://127.0.0.1:1080 \
  --timezone America/New_York --locale en-US

# Create a Moltskin Chromium 159 (MIT) or fingerprint-chromium launcher vault, or import desktop vendors
sessfork profile create qa-ms --preset moltskin-chromium
sessfork profile create fp-work --preset fingerprint-chromium
sessfork profile import
sessfork --setup --vault qa-ms --packs core

# Create a scratch memory-only vault (never writes state.json to disk)
sessfork profile create scratch-jp --timezone Asia/Tokyo --locale ja-JP --ephemeral

# Fork Chrome login state directly into a named vault (keeping -p for source Chrome profile)
sessfork github.com linear.app --vault work -p "Profile 4"
sessfork profile list
```

*(See [`docs/moltskin.md`](docs/moltskin.md) for the MIT Moltskin Chromium 159 setup & M5 benchmark, and [`docs/fingerprint-browsers.md`](docs/fingerprint-browsers.md) for the full open-source license/ARM64 selection matrix, macOS pitfalls, `passthrough` cookie behavior, and multi-engine benchmark comparisons.)*

Inside MCP, switch tabs cleanly across isolated contexts via `browser_tabs(action="new", profile="us-qa")` (MCP parameters never accept raw proxy URLs directly, preventing prompt-injection proxy exfiltration), or pin a vault at launch with `sessfork-mcp --profile us-qa --block-private-networks`.

### 2. Local CDP Lifecycle REST API (`serve-api` + Zero-Dep Python Client)

Launch isolated Moli or headless Chromium processes on demand from Playwright, Puppeteer, or Crawl4AI (`127.0.0.1`, `0600` 256-bit Bearer token, strict `Host`/`Origin` anti-DNS-rebinding guards, single-owner `409` lease lock, and zero credential-export routes):

```bash
sessfork-mcp serve-api --max-sessions 16 --idle-timeout-secs 300
```

```python
from sessfork.api_client import open_profile_session

with open_profile_session("us-qa") as sess:
    browser = playwright.chromium.connect_over_cdp(sess.cdp_ws_url)
    # Exits cleanly via POST /v1/sessions/{id}/stop (optional save_state=True)
```

### 3. 2-Phase Non-Blocking Human Takeover (`browser_handoff`)

When a headless tab hits 2FA, SSO approval, or a human check:
1. Call `browser_handoff(action="start", reason="Complete 2FA", carryDomState=true)` — returns `< 2s` after opening an isolated `0700` `--user-data-dir` desktop window on the exact page URL with non-secret dirty DOM inputs & origin-bound staged uploads prefilled (your main Chrome profile is never touched).
2. Let the user complete verification, then call `browser_handoff(action="complete", handoffId="ho_...", persist=true)` — merges **only** cookies & `localStorage` belonging to `{start_host, end_host} ∪ allowDomains` back into headless Moli with zero secret echo, closes the temporary window, and wipes the temp directory. Pass `--no-handoff` on headless CI servers to disable cleanly.

### 4. Flight Recorder (`browser_trace`), Same-Origin Memory & `--guard-destructive`

```bash
# Keep 128 steps in RAM (customizable 1..=1024) + gate destructive actions unless confirmed
sessfork-mcp --trace-steps 128 --guard-destructive --compact --diff
```

- **`browser_trace`**: Buffers structured step telemetry in RAM with zero default disk writes; call `action="summary"` for recent redacted steps, incremental network alerts, and same-origin `~/.sessfork/sites/{host}.json` hints, or `action="save"` / `"start"` / `"stop"` for on-demand `0600` `.jsonl` files (`--ephemeral` profiles stay RAM-only and purge on close/idle).
- **`--guard-destructive`**: Blocks destructive clicks (regular and `trusted=true`), `submit=true` form submissions, Enter submits, and isolated-world `browser_evaluate` mutations fail-closed (`BLOCKED: GUARDED_DESTRUCTIVE`), preserving dirty DOM state and routing them to `browser_handoff` for human review (`browser_webmcp_call` writes require explicit `confirm=true`).

### 5. L1 Direct HTTP JSON Replay (`sessfork api`) — 0-Browser Tier

For recurring read-only dashboard/SaaS queries discovered via `browser_network` (which surfaces redacted auth header names, matching vault key names, auto-inferred `--root`/`--pick`, and a copy-ready `CLI Replay Hint`), bypass spawning any browser entirely via `sessfork api` (`L1 -> L2 -> L3` escalation):

```bash
# Probe JSON schema without echoing raw strings (--shape), then project minimal TSV columns
sessfork api get "https://api.example.com/v1/items" --shape
sessfork api get "https://api.example.com/v1/items" \
  --header-from-ls authorization=Bearer:auth.token \
  --root data.items --pick id,title,status --limit 10 --format tsv

# Save a parameterized recipe (0600 api-recipes.json; also supports POST query --json-body) and replay
sessfork api save items.list "https://api.example.com/v1/items?page={page}" --pick id,title --format tsv
sessfork api run items.list --param page=1

# Read-only ActionProof verification (repeatable --expect + optional 0600 --proof-out receipt)
sessfork api get "https://api.example.com/v1/items" \
  --expect status=200 --expect json:ok=true --expect 'json:data.items.length>=1' \
  --proof-out ./proof.json
```

- **Fail-closed by default**: Read-only (`GET`/`HEAD`) unless `--allow-write`, SSRF blocks loopback/private targets unless `--allow-private` (runtime-only, never persisted in recipes; local TUN Fake-IP `198.18.0.0/15` is narrowly exempted only for public multi-label FQDNs — see [`docs/security-report.md`](docs/security-report.md)), stops cross-host/login redirects without forwarding cookies (exit `2`), flags WAF/TLS challenges for `sessfork-mcp` L2/L3 fallback (exit `3`), verifies read-only `--expect` assertions fail-closed (exit `4` on mismatch; `--proof-out` writes a redacted `sessfork.action-proof.v1` JSON receipt at `0600` rejecting symlinks), and never prints raw cookies or tokens.

### 6. Capability Packs (`--packs` / `--dynamic-packs`), Pluggable Providers (`sessfork.provider.v1`) & Module Boundaries

- **Orthogonal MCP Capability Packs (`rust/sessfork-mcp`, zero external deps, `~2.67 MiB` single binary)**: All `27` tools remain compiled in one static binary and partition cleanly into **9 disjoint Tool Packs** (`core`, `extract`, `forms`, `batch`, `network`, `eval`, `handoff`, `trace`, `webmcp`) plus **1 startup-immutable Policy Pack (`guard`)**:
  - **Track A (static presets — recommended default for static-catalog MCP clients & focused workflows)**: `--packs core` advertises `9` tools in **`4,463 B` / `~1,116 tk`** (**`-83.3%` / `6.00×`** smaller than default `26,773 B` `full`; presets: `minimal`, `research` `~1,608 tk`, `triage` `~1,909 tk` `-71.5%`, `automation` `~2,081 tk` `-68.9%`, `all` compact `13,591 B`). On static-catalog hosts (e.g. Codex CLI), pinning `--packs automation` eliminates proxy hops and cuts both tool calls (`-15.8%`) and end-to-end input tokens (`-9.5%` total / `-16.3%` uncached) vs `full` at `100%` pass (`4/4`, see [docs/benchmarks.md](docs/benchmarks.md)). Legacy `--toolset full` (`26,773 B`) and `--toolset core` (`5,106 B`, 9-base) remain 100% backward-compatible.
  - **Track B (dynamic on-demand — best for multi-MCP context budgets & ad-hoc exploration)**: `--packs core --dynamic-packs` starts at **`5,274 B` / `~1,319 tk`** (**`-80.3%` / `5.08×`** smaller than `full`, `9` core tools + `810 B` `browser_load_pack` with built-in pack→tool map & `destructiveHint: true`), emits `notifications/tools/list_changed`, returns 1-line inline param cards, AND provides `browser_load_pack(action="call", tool="<name>", arguments={...})` so static-catalog MCP hosts that ignore `list_changed` can invoke optional packs mid-session without restarting.
  - **Fail-closed `--deny-packs` & immutable `guard`**: `--deny-packs eval` removes `browser_evaluate` / `browser_frames` from `tools/list`, blocks direct `tools/call`, and rejects `browser_load_pack` (`enable`/`disable`/`call`) before any state mutation; `guard` can only be set at startup (never disabled by LLM; `action="call"` reuses the full `GuardHook` pipeline; `--packs triage --no-guard-destructive` exits code `2`).
- **Pluggable StorageState Providers (`sessfork.provider.v1`)**:
  ```bash
  # Inspect built-in (chrome-local, native-host, fingerprint-vendor, file-import) & external sessfork-provider-* plugins
  sessfork providers list
  # Sync via Companion Extension (Windows v20 ABE / zero Keychain) or any external sessfork-provider-<name>
  sessfork github.com linear.app --provider native-host
  sessfork github.com --provider okta-sso --ttl 3600 --provider-opt profile=corp
  ```
  External providers live in `~/.sessfork/providers/` (`0700`) or absolute `PATH` directories, write strictly to a pre-created `0600` `O_NOFOLLOW` staging file (`<= 16 MiB`), and pass through coordinator zero-secret-echo scanning, defense-in-depth domain re-filtering (`POLICY_BLOCKED` on 100%-foreign output), TTL clamping (`<= 7d`), and sibling `0600` `provenance.json` recording while keeping `state.json` pure Playwright `{cookies, origins}`.
- **Frozen Peripheral Modules (Maintenance Boundary)**: To keep the core kernel lean and prevent feature sprawl, four peripheral modules are explicitly **FROZEN** (security and crash fixes only; no new UI features, vendor SDKs, or legacy bridge flags): `src/sessfork/ui_server.py`, `src/sessfork/vendors.py`, `src/sessfork/moli_bridge.py`, and `extension/idor_engine.js`.

---

## Cheat Sheet

| Goal | Command |
| :--- | :--- |
| One-time setup (MCP + Skill for all detected agents) | `sessfork --setup` *(add `--packs core --dynamic-packs` or `--packs triage --deny-packs eval`)* |
| List built-in & external `sessfork.provider.v1` providers | `sessfork providers list` *(or `sessfork providers health <name>`)* |
| Fork via a specific provider (e.g. Companion Extension / external) | `sessfork github.com --provider native-host` *(or `--provider <name> --ttl 3600`)* |
| Direct 0-browser JSON query / replay saved API recipe | `sessfork api get "<url>" --pick id,title --format tsv` / `sessfork api run <name>` |
| Fork Cookies + LocalStorage for domains | `sessfork github.com linear.app` |
| Create/list/fork into a named isolated Profile Vault | `sessfork profile create us-qa --timezone America/New_York` / `sessfork github.com --vault us-qa` |
| Start local loopback CDP REST server (`serve-api`) | `sessfork-mcp serve-api --max-sessions 16` |
| Fork LocalStorage JWT only (zero Keychain prompt) | `sessfork app.spa.io --no-cookies` |
| Fork SQLite Cookies only | `sessfork github.com --no-local-storage` |
| Choose source browser (`chrome`, `arc`, `brave`, `edge`, `canary`) | `sessfork x.com --browser arc` |
| Target specific profile folder | `sessfork github.com --profile "Profile 1"` |
| Wire OpenCode (`~/.config/opencode/opencode.json`) explicitly | `sessfork --setup --target opencode` |
| Wire WorkBuddy / Gemini CLI / Windsurf / Codex CLI explicitly | `sessfork --setup --target codex` *(or `workbuddy` / `gemini` / `windsurf`)* |
| Wire all 8 supported harnesses explicitly | `sessfork --setup --target all` |
| Open the local visual control panel (`127.0.0.1`, zero deps) | `sessfork --ui` |
| Switch headless engine (`chrome` default / `moli` Rust / `dual` fallback) | `sessfork --engine dual` *(or `chrome` / `moli`)* |
| Attach MCP to an existing external CDP server (`moli serve`) | `sessfork --setup --cdp-endpoint http://127.0.0.1:9222` |
| Switch back from external CDP to local `chrome-headless-shell` | `sessfork --setup --cdp-endpoint local` |
| Inspect cached domains & origins (redacted, safe) | `sessfork --status` |
| Re-fork all domains currently saved in `state.json` | `sessfork --refresh` |
| Opt-in: cache the derived key to skip future Keychain prompts (see FAQ) | `sessfork github.com --cache-key` |
| Force re-read the key from Keychain (e.g. after Chrome rotated it) | `sessfork github.com --refresh-key` |
| Delete any cached derived keys | `sessfork --purge-keys` |
| Remove cached state for specific domain (or all) | `sessfork --clear linear.app` / `sessfork --clear` |

---

## FAQ

<details>
<summary><strong>How is sessfork different from dedicated AI browsers (such as ego-lite)?</strong></summary>

Dedicated AI browsers (such as `citrolabs/ego-lite`, which pairs an MIT Node.js/TypeScript driver with a separate closed-source Chromium desktop app) give agents built-in visual Spaces inside a second browser and offer full Chrome profile migration so you and the agent can co-browse side by side. `sessfork` takes a deliberately lighter, 100% open-source, least-privilege approach:

- **Keep your existing browser (100% MIT, zero telemetry)**: No second desktop browser to install, update, or migrate to — keep using Chrome, Arc, Brave, or Edge as usual. Both the Python CLI and the `~2.67 MiB` pure-Rust `sessfork-mcp` server are fully open-source MIT with zero cloud services and zero telemetry, and already ship across **macOS, Linux, and Windows**.
- **Domain-scoped least privilege (no shared profile blast radius)**: Instead of migrating your entire Chrome profile into a shared cookie jar (where `ego-lite`'s own `clearing-state.md` notes a single default-profile TaskSpace can share thousands of cookies across 1,000+ domains alongside raw `page.cdp()` access), `sessfork` forks **only the exact domains you allowlist** (e.g. `sessfork github.com linear.app`) into one-way `0600` snapshots or named Profile Vaults, omits raw credential-export tools from MCP, and backs those boundaries with `53/53` reproducible adversarial security probes.
- **Standard CDP & Playwright ecosystem + 3-tier execution**: Emits standard Playwright `storageState` JSON, runs headless over standard CDP (`moli` or Chromium) with zero-LLM same-origin Site Memory (`~/.sessfork/sites/{host}.json`), and bypasses the browser altogether for recurring read-only queries via **L1 `sessfork api`**.
- **Ergonomics without sacrificing tool count or security**: Inspired cleanly by ideas from `ego-lite`'s MIT driver (implemented clean-room in Rust with zero added MCP tools — strictly **27 full / 9 `--toolset core`**), `sessfork-mcp` also provides:
  - **Native JS dialog fail-fast**: Tracks `alert` / `confirm` / `prompt` / `beforeunload` via CDP, fails blocked renderer commands in milliseconds with a sanitized `PAGE_DIALOG_OPENED` error, and dismisses/accepts through existing `browser_press_key` (`Escape` / `Enter`, gated by `--guard-destructive`).
  - **Compact tab & popup status hints**: Surfaces real page-initiated popups (`target="_blank"` / `window.open`) without false `NO_OP`s and reminds agents to reuse or close tabs once `>= 5` tabs are open — adding strictly `0` bytes during normal 1–4 tab runs.
  - **Subtree snapshots & same-origin iframe refs**: `browser_snapshot` supports optional `ref` scoping (accepting interactive `[ref=eN]` and structural container / same-origin iframe `[ref=cN]` handles) to inspect a single element subtree — failing closed on blank, unknown, stale, detached, or isolated refs — and assigns interactive refs inside verified same-origin `<iframe>`s (0 extra CDP calls on pages without iframes) while strictly preserving `allowCrossOrigin` fail-closed cross-origin and sandboxed iframe isolation.

Choose a dedicated AI browser like `ego-lite` if you want zero-config visual co-browsing, routine headed takeover on heavy anti-bot portals, or engine-patched rendering for deeply nested cross-origin iframes; choose `sessfork` if you want a fully open-source, zero-telemetry, low-RAM headless stack that leaves your daily browser untouched and enforces domain-level least privilege.

</details>

<details>
<summary><strong>What about sites that rotate single-use refresh tokens?</strong></summary>

`sessfork` creates a point-in-time snapshot (`storageState`), which works best for standard sliding-session cookies, read-mostly dashboards/research, and short-lived agent runs.

If a target site rotates **single-use refresh tokens** on every refresh (common on some OAuth SPAs and financial apps), your live Chrome tab and the forked headless context can invalidate each other's session whenever either side refreshes first. For those sites, signing into a dedicated isolated Chrome profile owned by the agent is the safer pattern; for everything else, `sessfork` avoids maintaining a second browser profile while keeping your active window untouched.

</details>

<details>
<summary><strong>Why does macOS ask for Keychain access when forking cookies?</strong></summary>

Chromium encrypts cookie values using a master passphrase stored under `"Chrome Safe Storage"` in your macOS Keychain. Click **Allow** so macOS authorizes `security` to read that entry. If a site uses `localStorage` tokens (many modern SPAs), pass `--no-cookies` to bypass Keychain completely.

By default `sessfork` does **not** store the derived decryption key anywhere, so macOS stays in charge of every authorization. If you prefer convenience, `--cache-key` saves the derived key to `~/.sessfork/keys.json` (`0600`). Trade-off: any process running under your user account could then read that file and decrypt your Chrome cookies without a Keychain prompt. Run `sessfork --purge-keys` to remove it at any time.

</details>

<details>
<summary><strong>Which platforms are supported?</strong></summary>

- **macOS (`arm64` / `x64`)**: fully supported and tested on real Chrome profiles, with prebuilt `sessfork-mcp` binaries.
- **Linux (`x64` / `arm64`)**: supported (in-memory OpenSSL `libcrypto` AES-128-CBC + Secret Service / `peanuts`, verified on Ubuntu CI, with prebuilt `sessfork-mcp` binaries for `x64` & `arm64`).
- **Windows (`x64`, zero Python / zero Node.js)**: natively supported via the standalone Rust `sessfork-mcp.exe` (`v0.8.2`, `~1.48 MiB` release zip, loopback RFC 6455 WebSocket CDP on kernel-assigned `--port 0` + Win32 Job Object zero-orphan reaping + `CREATE_NO_WINDOW`) paired with Windows [`moli.exe`](https://github.com/lexmount/moli) and the auditable bilingual [Companion Chrome/Edge Extension](extension/README.md). Instead of process injection or privilege escalation against Chrome 127+ App-Bound Encryption (`v20`), Chrome decrypts cookies itself upon explicit user click ("Fork This Site") and syncs over Native Messaging (`com.wasabihu.sessfork`). Pinned `v0.8.2`, SHA-256-verified install (downloads and verifies `install.ps1` before running; registers the fixed extension ID, wires detected AI clients, and copies the extension path to your clipboard):
  ```powershell
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  $f = Join-Path $env:TEMP "sessfork-install-v0.8.2.ps1"
  Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/wasabihu/sessfork/v0.8.2/install.ps1" -OutFile $f
  if ((Get-FileHash $f -Algorithm SHA256).Hash -ne "196AF38D5493DF193F322F7BE27DC6E02821E497A85502F7CD5A1908F9B84E3A") { Remove-Item $f -Force; throw "SHA-256 mismatch" } else { powershell -NoProfile -ExecutionPolicy Bypass -File $f }
  ```
  - **Manual OpenCode config** (`%USERPROFILE%\.config\opencode\opencode.json` on Windows, `~/.config/opencode/opencode.json` on macOS/Linux — also auto-wired by `install.ps1` / `sessfork-mcp setup --mcp-file <path>`):
    ```json
    {
      "$schema": "https://opencode.ai/config.json",
      "mcp": {
        "sessfork-moli": {
          "type": "local",
          "command": ["sessfork-mcp"],
          "enabled": true
        }
      }
    }
    ```
  - **Hermes Agent (`~/.hermes/config.yaml`) & Codex CLI (`~/.codex/config.toml`)**:
    - **Codex CLI**: `codex mcp add sessfork-moli -- ~/.local/bin/sessfork-mcp`
    - **Hermes Agent**: add under `mcp_servers:` in `~/.hermes/config.yaml` and run `/reload-mcp` (or `hermes import-agent claude-code`):
      ```yaml
      mcp_servers:
        sessfork-moli:
          command: "sessfork-mcp"
      ```

</details>

<details>
<summary><strong>I just signed in 1 second ago and a LocalStorage token is missing — why?</strong></summary>

Chromium batches `localStorage` flushes from memory to LevelDB on disk roughly every 5 seconds. Wait ~5 seconds after signing in and re-run `sessfork <domain>`.

</details>

<details>
<summary><strong>How do I revoke or clean up forked session data?</strong></summary>

Run `sessfork --clear <domain>` to purge a single site, or `sessfork --clear` (or `rm -rf ~/.sessfork`) to wipe all cached session state.

</details>

<details>
<summary><strong>Do I need to restart my AI editor every time I fork a new domain or refresh cookies?</strong></summary>

No — only reload MCP once right after initial installation. Whenever you run `sessfork <domain>` or `sessfork --refresh`, `sessfork` updates an atomic `0600` mirror at `~/.sessfork/playwright-output/.sessfork-state.json` inside Playwright MCP's `--output-dir` sandbox, and your AI agent hot-reloads it straight into the running `sessfork-browser` via `browser_set_storage_state` with zero restarts.

</details>

<details>
<summary><strong>Why does <code>sessfork-browser</code> fail on macOS with <code>Target page, context or browser has been closed</code> / <code>Mach rendezvous failed</code>?</strong></summary>

`@playwright/mcp` defaults to system `/Applications/Google Chrome.app` in `--headless` mode. On macOS, system Chrome can crash mid-hydration with `Mach rendezvous failed` when `--isolated --storage-state=<state.json>` contains many LocalStorage origins, causing every MCP call to fail with `Target page, context or browser has been closed`.

`sessfork` automatically detects Playwright's `chrome-headless-shell` binary (highest `chromium_headless_shell-<rev>` for your CPU architecture) and pins `--executable-path=<chrome-headless-shell>` in your MCP config on macOS. If it is not installed yet (or your config was created by an older version), install it and re-wire MCP once, then reload `sessfork-browser`:

```bash
npx -y playwright-core install chromium-headless-shell
sessfork --setup
```

Check `sessfork --status` to confirm the detected binary and pinned config status. To opt out and use system Chrome (or pin a custom executable on any OS), set `SESSFORK_BROWSER_EXECUTABLE_PATH=system` (or `none`, or an executable path) before running `sessfork --setup`.

</details>

---

## Auth-to-XERJ Local Knowledge Ingest (`skills/xerj-auth-ingest`)

Need to silently capture authenticated Notion, Feishu, Confluence, or internal research pages into a local searchable knowledge base without touching your foreground Chrome window or leaking tokens?

- Read **[`skills/xerj-auth-ingest/SKILL.md`](skills/xerj-auth-ingest/SKILL.md)** and run the zero-dependency helper [`skills/xerj-auth-ingest/ingest_to_xerj.py`](skills/xerj-auth-ingest/ingest_to_xerj.py):
  - Converts captured HTML / Markdown / JSONL into clean UTF-8 Markdown with YAML frontmatter (`source_url`, `captured_at`, `title`, `domain`), stripping `<script>`/`<style>`/`<svg>`/boilerplate while preserving CJK text.
  - Scrubs accidental `Authorization: Bearer ...`, `ApiKey ...`, `Cookie: ...`, `hf_...`, `ghp_...`, `sk-...`, and JWT (`eyJ...`) secrets into `<REDACTED>` **before** writing Markdown.
  - Defaults to `--dry-run` and enforces loopback-only XERJ URLs (`127.0.0.1` / `::1` / `localhost`) plus path-traversal rejection; pass `--index` to run `xerj autoindex`.

### Verified XERJ Open Ecosystem

| Stage | Project / Model | Role in the Local-First AI Stack |
| :--- | :--- | :--- |
| **1. Capture** | **[`wasabihu/sessfork`](https://github.com/wasabihu/sessfork)** (`skills/xerj-auth-ingest/`, `examples/crawl4ai_auth_crawl.py`) | Zero-focus-theft Chrome auth fork (`sessfork-moli` / `sessfork-browser` / optional local [`Crawl4AI`](https://github.com/unclecode/crawl4ai) `fit_markdown` batch crawl) + secret-redacting HTML/Markdown/JSONL cleaner into local XERJ. |
| **2. Index & Neural Retrieval** | **[`xerj-org/xerj`](https://github.com/xerj-org/xerj)** + HF **[`wasabihu/xerj-bilingual-fin-law-384`](https://huggingface.co/wasabihu/xerj-bilingual-fin-law-384)** *(MIT)* & **[`wasabihu/VeriCorpus-Reranker-0.6B`](https://huggingface.co/wasabihu/VeriCorpus-Reranker-0.6B)** *(Apache-2.0)* | Single-binary Rust ES-compatible search engine (`~9.9 MB` idle RSS) paired with compact bilingual CJK/EN financial & legal embedding and reranker models. |
| **3. Read-Only Agent Firewall** | **[`wasabihu/kbwall`](https://github.com/wasabihu/kbwall)** | `~1 MB` air-gapped, loopback-only read-only Rust MCP firewall for XERJ with offline BMP CJK enhancement and `xerj://` evidence URIs. |
| **4. Citation & Corpus Verification** | **[`wasabihu/claimcite`](https://github.com/wasabihu/claimcite)** + **[`wasabihu/vericorpus`](https://github.com/wasabihu/vericorpus)** | Verifies verbatim quotes against DOIs/PMIDs and `xerj://` evidence URIs (`claimcite`), backed by audit-grade CJK/fin/law benchmarks (`vericorpus`). |

---

## Security & Responsible Use

- **Domain Allowlist by Default**: Only the domains/origins you explicitly name are extracted.
- **Strict File Permissions**: `~/.sessfork/` is `0700` and `~/.sessfork/state.json` is atomically created with `0600` permissions before a single byte is written.
- **Redacted Diagnostics**: `sessfork --status`, `--json`, and `SKILL.md` never print raw cookie or LocalStorage values to stdout or agent prompt context.
- **No Key Persistence by Default**: The derived cookie key lives only in memory for the duration of one command. Persisting it (`--cache-key`) is an explicit opt-in.
- **Isolated Headless Browser**: `sessfork-browser` runs `@playwright/mcp --headless --isolated`, so each MCP session starts from the forked `state.json` instead of a persistent profile. Page snapshots and screenshots go to `~/.sessfork/playwright-output/` (`--output-dir`), never into a `.playwright-mcp/` folder inside your projects.
- **Responsible Use**: `sessfork` operates strictly within your signed-in OS user account and relies on native OS keyring authorization (macOS Keychain / Linux Secret Service) — it never bypasses OS access controls or sandboxes. Use it only on devices and accounts you own or are explicitly authorized to test, and always comply with target websites' Terms of Service.
- **Reporting Vulnerabilities**: See [SECURITY.md](SECURITY.md).

## Development & Tests

```bash
# Unit & multi-process concurrency tests
PYTHONPATH=src python3 -m unittest discover -s tests -v

# Reproducible 53/53 adversarial security verification (`D1..D18`) & 5-scenario stress test
SESSFORK_RUST_MCP_PATH=rust/sessfork-mcp/target/release/sessfork-mcp python3 scripts/security_verify.py
python3 scripts/stress_test.py
```

See [docs/benchmarks.md](docs/benchmarks.md), [docs/performance-layer1-to-3.md](docs/performance-layer1-to-3.md), and [docs/security-report.md](docs/security-report.md) for measured macOS ARM64 results (`13.4×` LevelDB tail pruning, `296.0×` `--refresh` short-circuit, `80.2×` read-only/polling incremental AX sync, `7.2×` fused batch pipelines, `6.00×` `--packs core` / `5.08×` `--dynamic-packs` schema savings, `0%` lost updates under 16-process concurrency, `20/20` 50-origin hot reloads, 8 isolated `serve-api` Moli processes at `42.2 MiB`/session avg with `0` orphans, and `53/53 PASS` across `D1..D18`).

## Commercial Support & Async Engineering

Building an AI browser, local agent sandbox, or high-concurrency MCP runtime and want to eliminate Node.js bloat, cold-start latency, orphan processes, or cross-context security gaps? I take on focused, **100% async written engagements** across time zones (architecture specs, reproducible benchmarks, and merge-ready PRs via GitHub & email — no live calls required):

| Engagement | What You Get | Typical Cadence |
| :--- | :--- | :---: |
| **Rust MCP Slim-Down Sprint** | Replace a heavy Node.js / Python MCP wrapper with a `<3 MiB` pure-Rust binary (macOS/Linux/Windows CI + reproducible before/after token & RAM benchmarks) | **1 week** |
| **Browser / Sandbox CDP & Auth Integration** | Wire native Rust MCP (`moli` pipe, `--cdp-url`, `serve-api`, Win32 Job Objects) into your Chromium / CEF / stealth browser with isolated profile vaults, zero-secret-echo tool surfaces, and an adversarial verification suite | **1–2 weeks** |
| **[Async AppSec Guard & Security Audits](https://wasabihu.github.io/blog/audit/)** | Auth, multi-tenant IDOR/RLS, local daemon/sandbox & MCP/Agent boundary reviews (`$199` 48h First-Time Check credited to Month 1 · `$299` / `$599/mo` cancel-anytime guard · `$599` One-Off Deep Audit with merge-ready patches · Free OSS Clinic) | **48 hours** |

**Async inquiries:** [`wasabi.net@gmail.com`](mailto:wasabi.net@gmail.com) · [Work With Me](https://wasabihu.github.io/blog/work/) · [Async AppSec Guard Details](https://wasabihu.github.io/blog/audit/)

## Directories & Extensions

[![wasabihu/sessfork MCP server](https://glama.ai/mcp/servers/wasabihu/sessfork/badges/score.svg)](https://glama.ai/mcp/servers/wasabihu/sessfork)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/wasabihu/sessfork)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-wasabihu-sessfork-6e6bcca3/badge.svg)](https://www.tensorblock.co/mcp/servers/github-wasabihu-sessfork-6e6bcca3)
[![Microsoft Edge Add-ons](https://img.shields.io/badge/Edge%20Add--ons-Install%20Extension-0078D7?logo=microsoftedge&logoColor=white)](https://microsoftedge.microsoft.com/addons/detail/gfjpmefbcbenccjlmakaalgnmkpbageo)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)

Additional docs: [OpenClaw Integration](docs/openclaw.md) · [Obscura Stealth CDP](docs/obscura.md) · [AI Install (`llms-install.md`)](llms-install.md) · [Engineering Notes](https://wasabihu.github.io/blog/)

## License

[MIT](LICENSE)

<!-- mcp-name: io.github.wasabihu/sessfork -->
