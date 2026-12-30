# sessfork-mcp — Native Rust CDP MCP Server (Moli & External Chromium/CEF)

A **~2.67 MiB**, **zero-Node.js / zero-Tokio** native Rust CDP MCP server (plus `serve-api` loopback CDP lifecycle REST server and built-in Chrome/Edge Native Messaging host) for [`lexmount/moli`](https://github.com/lexmount/moli) **and any local Chromium / `chrome-headless-shell` / CEF / fingerprint CDP browser via `--cdp-url` or profile launchers** — works **completely standalone on macOS, Linux, and Windows** (no Python, no Chrome required) or paired with [`sessfork`](../../README.md) / the [Companion Extension](../../extension/README.md) to fork live Chrome Cookies & LocalStorage into your background agent browser.

On **macOS & Linux**, it talks directly to `moli serve --remote-debugging-pipe` over OS file descriptors 3 & 4 (NUL-framed JSON, zero TCP ports). On **Windows**, it launches `moli.exe serve --host 127.0.0.1 --port 0` (kernel-assigned port, zero TOCTOU) over a pure-std RFC 6455 loopback WebSocket (`34.2 ms` spawn, `0.086 ms/call` vs `23.2 ms` / `0.042 ms/call` on Unix pipe) guarded by a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) and `CREATE_NO_WINDOW`. With **`--cdp-url http://127.0.0.1:<port>`**, it also attaches directly to any running loopback Chromium / CEF / stealth-browser CDP endpoint (disposing only its own created isolated contexts on close/EOF without shutting down the host browser) — replacing the `~298 MB` Node.js `@playwright/mcp` wrapper everywhere.

![Single-Host AI Browser Ceiling: 56 Chrome vs 160 Moli Parallel Agents with Rust sessfork-mcp](../../docs/assets/benchmark-v022-en.png)

## Benchmarks (Full AX Tree Enabled, 12× Heavy-DOM & Isolation)

### Independent Verification by the `lexmount/moli` Team (Apple M4, 24 GB, 5-Run Medians)

In [lexmount/moli Discussion #3465](https://github.com/lexmount/moli/discussions/3465#discussioncomment-19846839), the Moli team independently reran `python3 scripts/stress_test.py --heavy-compare` (12 concurrent isolated contexts, 1,775 DOM nodes/tab, 1 warm-up + 5 measured runs, 12/12 isolation checks passing on every run):

| Stack (Apple M4 24 GB, 5-run median) | Total Elapsed Time | Total End RSS | Delta vs. Chrome |
| :--- | :---: | :---: | :--- |
| `chrome-headless-shell` + `@playwright/mcp` | `11.65 s` | `2,439.5 MiB` | baseline |
| `moli` + `@playwright/mcp` (Node) | `25.41 s` | `575.6 MiB` | `-76.4%` RAM, `0.46×` speed |
| **`moli` + `sessfork-mcp` (Rust Pipe)** | **`4.22 s`** | **`226.3 MiB`** | **`-90.7%` RAM (`10.78×` smaller), `2.76×` faster** (`6.02×` vs Node+Moli) |

### Author Apple Silicon Measurements (macOS arm64, 3-Round Medians — 4-Way Heavy-DOM)

Reproducible locally via `python3 scripts/bench_extended.py --rounds 3 --soak-cycles 100` (full 4-way, 100-cycle memory-soak, `SIGKILL` orphan, and Windows 10 data in [docs/benchmarks.md](../../docs/benchmarks.md); live adversarial verification in [docs/security-report.md](../../docs/security-report.md)):

| Metric (12× Heavy-DOM, 1,775 nodes/tab) | Chrome + Node MCP | **Chrome + `sessfork-mcp --cdp-url`** | Moli + Node MCP | **Moli + `sessfork-mcp` (Rust Pipe)** |
| :--- | :---: | :---: | :---: | :---: |
| **MCP Cold `initialize`** | `1,240.4 ms` | **`3.2 ms`** (`388×` faster) | `1,260.5 ms` | **`2.8 ms`** (`443×` faster) |
| **12× Heavy-DOM Time** *(full AX tree)* | `2,357.9 ms` | **`1,527.8 ms`** (`1.54×` faster) | `5,451.2 ms` | **`1,509.2 ms`** (`1.56×` vs Chrome, `3.61×` vs Node+Moli) |
| **12× Heavy-DOM Total RSS** | `2,715.1 MB` (`15` procs) | **`1,967.3 MB`** (**`-747.8 MB` / `-27.5%`** on identical Chrome!) | `652.4 MB` (`1` proc) | **`273.8 MB`** (`1` proc, **`9.92×` smaller / `-89.9%`**) |
| **48× Heavy-DOM Scaling** *(85.2K DOM)* | `8,752.2 MB` / `9.92 s` (`167.8 MB/ctx`) | **`6,769.0 MB` / `5.01 s`** (**`1.98×` faster**, saves `1.98 GB`) | `1,326.5 MB` / `17.99 s` | **`625.8 MB` / `4.90 s`** (**`13.99×` smaller / `-92.8%`**, `9.7 MB/ctx`) |
| **16 Parallel Agents Swarm** *(48 tasks)* | `10,634.7 MB` (`4.08 GB` Node!) / `10.53 /s` | **`4,619.9 MB` / `31.71 /s`** *(pooled Chrome, `-56.6%` RAM, `3.01×`)* | — | **`1,689.0 MB` / `38.55 /s`** *(16 dedicated procs, **`-84.1%` RAM, `3.66×`**)* |
| **~80% RAM Swarm Ceiling** *(24 GB host)* | `~22–23` agents *(est. at `665 MB/agent`)* | **`56` parallel agents** (`15.35 GB`, `168/168` OK, `43.6 /s`, `0` swap) | — | **`160` parallel agents** (`14.94 GB`, `480/480` OK, `49.5 /s`, `320` procs, `0` swap) |
| **500-Cycle Hot-Reload Soak** | — | **`500/500`** (`1.01 ms` p50, Rust flat `2.9 MB`) | — | **`500/500`** (`0.82 ms` p50, Rust flat `2.9 MB`) |

### Attach Directly to Any Local Chromium / CEF / Stealth Browser (`--cdp-url`, Zero Moli Required)

```bash
# Attach pure Rust sessfork-mcp to any loopback CDP port (strict loopback SSRF allowlist;
# creates isolated BrowserContexts and disposes only its own contexts on close/EOF):
sessfork-mcp --cdp-url http://127.0.0.1:9222
```

## 30-Second Standalone Setup (Moli Only — No Python, Node.js, or Chrome Required)

### 1. Install `moli` & `sessfork-mcp`

```bash
# Option A · Zero-install via npx (downloads SHA-256 verified prebuilt Rust binary on first run)
claude mcp add moli-browser -- npx -y sessfork-mcp --packs core --dynamic-packs

# Install Moli (if not already installed — or use --cdp-url with any local Chromium)
curl --proto '=https' --tlsv1.2 -fsSL \
  https://github.com/lexmount/moli/releases/latest/download/moli-installer.sh | sh

# Option B · Install prebuilt ~2.67 MiB sessfork-mcp via Homebrew (macOS & Linux)
brew install wasabihu/tap/sessfork-mcp

# Option C · Install via verified release script (macOS arm64/x64, Linux x64/arm64, SHA-256 verified)
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/wasabihu/sessfork/v0.8.2/install.sh | bash -s -- --rust-mcp-only
```

**Windows (PowerShell — pinned `v0.8.2`, SHA-256 verified, zero Python / zero Node.js; registers fixed extension ID, wires AI clients):**

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$f = Join-Path $env:TEMP "sessfork-install-v0.8.2.ps1"
Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/wasabihu/sessfork/v0.8.2/install.ps1" -OutFile $f
if ((Get-FileHash $f -Algorithm SHA256).Hash -ne "196AF38D5493DF193F322F7BE27DC6E02821E497A85502F7CD5A1908F9B84E3A") { Remove-Item $f -Force; throw "SHA-256 mismatch" } else { powershell -NoProfile -ExecutionPolicy Bypass -File $f }
```

Or build from source (Rust `>=1.88`, ~5 seconds) or grab archives + `SHA256SUMS.txt` from [GitHub Releases](https://github.com/wasabihu/sessfork/releases):

```bash
cargo install --git https://github.com/wasabihu/sessfork sessfork-mcp
```

### 2. Wire into Your AI Coding Agent

`sessfork-mcp` auto-detects `moli` (from `PATH`, `~/.local/bin/moli`, `/opt/homebrew/bin/moli`, or `SESSFORK_MOLI_PATH`) and defaults `--output-dir` to `~/.sessfork/playwright-output` — so it works with zero flags out of the box:

**Claude Code:**

```bash
claude mcp add moli-browser -- ~/.local/bin/sessfork-mcp
```

**Codex CLI:**

```bash
codex mcp add moli-browser -- ~/.local/bin/sessfork-mcp
```

**Cursor / Antigravity / Gemini CLI / WorkBuddy / Windsurf (Generic `mcpServers` JSON):**

```json
{
  "mcpServers": {
    "moli-browser": {
      "command": "/Users/you/.local/bin/sessfork-mcp"
    }
  }
}
```

**OpenCode (`~/.config/opencode/opencode.json` or `%USERPROFILE%\.config\opencode\opencode.json`):**

*(OpenCode uses `"mcp"` with `"type": "local"` and a `"command"` array instead of `"mcpServers"` — verified on `opencode 1.19.6`, or auto-wire via `sessfork-mcp setup --mcp-file ~/.config/opencode/opencode.json`.)*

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

**Hermes Agent (`~/.hermes/config.yaml`, then run `/reload-mcp` in session):**

*(Or import from Claude Code in one command via `hermes import-agent claude-code`.)*

```yaml
mcp_servers:
  sessfork-moli:
    command: "/Users/you/.local/bin/sessfork-mcp"
    args:
      - "--storage-state=/Users/you/.sessfork/state.json"
      - "--output-dir=/Users/you/.sessfork/playwright-output"
```

*(Pass `"--layout"` in `args` / `command` if you want `browser_take_screenshot` with Moli's on-demand layout engine, or `"--cdp-url", "http://127.0.0.1:9222"` to attach to an existing local Chromium instance.)*

### 3. Optional · Add Live Chrome Login Sessions (`sessfork`)

Want your Moli MCP agent to browse **authenticated** sites (GitHub, Linear, Notion, X, etc.) using your live Chrome Cookies & LocalStorage — with automatic fallback to Chrome for WebGL / strict anti-bot portals?

```bash
# Install full sessfork + sessfork-mcp together, then enable Dual mode (Rust Moli primary + lazy 0 MB Chrome fallback)
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/wasabihu/sessfork/v0.8.2/install.sh | bash -s -- --with-rust-mcp
sessfork --engine dual
sessfork github.com linear.app
```

See the main [sessfork README](../../README.md) for full session-forking docs.

## CLI Options & Subcommands

| Flag / Subcommand | Default | Description |
| :--- | :--- | :--- |
| `--moli <PATH>` | auto-detected | Explicit path to the `moli` / `moli.exe` binary (`SESSFORK_MOLI_PATH` also supported) |
| `--cdp-url <URL>` | none | Attach directly to any running loopback CDP browser (`http://127.0.0.1:<port>`, `http://localhost:<port>`, or `ws://127.0.0.1:<port>/<path>`) — no Moli binary required; strict fail-closed loopback SSRF allowlist; disposes only created contexts on close/EOF without killing the host browser |
| `--storage-state <PATH>` | none | Optional initial Playwright `storageState` JSON to hydrate on startup |
| `--profile <NAME>` | `default` | Launch the default MCP context using a named Profile Vault (`~/.sessfork/profiles/<name>/`) with per-context proxy & emulation |
| `--profiles-dir <PATH>` | `~/.sessfork/profiles` | Root directory for named Profile Vaults |
| `--block-private-networks` | off | Forward `--block-private-networks --block-host-file-access` to managed Moli instances |
| `--output-dir <PATH>` | `~/.sessfork/playwright-output` | Confined sandbox root for `browser_set_storage_state` hot-reload & screenshots |
| `--upload-root <PATH>` | disabled (empty) | Repeatable allowlisted root directory for `browser_file_upload`, `browser_fill_form` (`uploads` / `valueFromFile`), and `browser_handoff` (fail-closed by default; `.sessfork`, `--output-dir`, and `--storage-state` are always blocked; configure via `sessfork --setup --upload-root <DIR>`) |
| `--max-upload-mb <MB>` | `100` (`1..10240`) | Max single-file size in MiB permitted by `browser_file_upload` |
| `--idle-timeout-secs <N>` | `300` (`0` disables) | Auto-close managed Moli after `N` idle seconds (`SESSFORK_MOLI_IDLE_TIMEOUT_SECS` also supported) |
| `--headed-browser <PATH>` | auto-detected | Desktop Chrome/Chromium/Edge/Brave binary for `browser_handoff` |
| `--no-handoff` | off (enabled) | Disable `browser_handoff` fail-closed in headless-only CI/server environments |
| `--handoff-timeout-secs <N>` | `600` (`60..=3600`) | Handoff temporary window TTL in seconds |
| `--layout` | off (DOM-first) | Enable Moli's on-demand layout engine (required for screenshots) |
| `--compact` | off | Default snapshots to zero-layout distilled interactive+semantic view & active-modal scoping |
| `--diff` | off | Default `click`/`type`/`press_key` to Action Receipts (`OK` / `WARNING: NO_OP`) + shift-invariant `+/-` diffs (cuts 8-step cumulative input tokens by **85.4%**) |
| `--toolset <full\|core>` | `full` (`27` tools) | Legacy binary switch (`SESSFORK_MCP_TOOLSET`): `full` (`26,773 B` / `~6,693 tk`, 27 verbose tools) or `core` (`5,106 B` / `~1,277 tk`, 9-base compact tools; conflicts fail-closed with `--packs`, exit `2`) |
| `--packs <CSV\|preset>` | none (uses `--toolset`) | Orthogonal Capability Packs (`SESSFORK_MCP_PACKS`): 9 disjoint Tool Packs (`core`, `extract`, `forms`, `batch`, `network`, `eval`, `handoff`, `trace`, `webmcp`) + startup-immutable Policy Pack `guard`, or presets `minimal` (`core`, `4,463 B` / `~1,116 tk`, **`-83.3%` / `6.00×`**), `research` (`core,extract`, `~1,608 tk`), `triage` (`core,extract,handoff,guard`, `~1,909 tk`, `-71.5%`), `automation` (`core,forms,batch,handoff`, `~2,081 tk`), `all` (`27` compact tools, `13,591 B`) |
| `--deny-packs <CSV>` | none | Fail-closed pack deny-list (`SESSFORK_MCP_DENY_PACKS`, e.g. `--deny-packs eval`): removes tools from `tools/list`, rejects direct `tools/call`, and blocks dynamic `browser_load_pack` (`enable`/`disable`/`call`) (`core` and `guard` cannot be denied, exit `2`) |
| `--dynamic-packs` | off | Enable `browser_load_pack` (`810 B`, `destructiveHint: true`, compact pack→tool map) + `capabilities.tools.listChanged = true` (`SESSFORK_MCP_DYNAMIC_PACKS=1`). `--packs core --dynamic-packs` starts at **`5,274 B` / `~1,319 tk`** (`-80.3%` / `5.08×` vs `full`), emits `notifications/tools/list_changed`, returns inline param cards, and supports `action="call"` universal proxy for static-catalog hosts (`guard` remains startup-immutable and reuses the full `GuardHook` pipeline) |
| `--schema-style <auto\|compact\|full>` | `auto` | Schema verbosity (`SESSFORK_MCP_SCHEMA_STYLE`): `auto` uses `compact` for `--packs` and `full` for default `--toolset full` |
| `--trace-steps <N>` | `128` (`1..=1024`) | In-RAM per-context `browser_trace` ring buffer capacity (`SESSFORK_TRACE_STEPS` also supported; zero default disk writes; use `browser_trace(action="save"\|"start")` to persist redacted `0600` `.jsonl` files and same-origin `~/.sessfork/sites/{host}.json` memory) |
| `--guard-destructive` | off (`--no-guard-destructive` to disable) | Opt-in pre-execution fence (`SESSFORK_GUARD_DESTRUCTIVE`) blocking destructive clicks (incl. `trusted=true`), `submit=true` fills, Enter submits, and isolated-world `browser_evaluate` mutations fail-closed (`BLOCKED: GUARDED_DESTRUCTIVE`), routing human confirmation to `browser_handoff` (`browser_webmcp_call` writes require explicit `confirm=true`; conflicts fail-closed with `--packs` containing `guard`/`triage`, exit `2`) |
| `serve-api [OPTIONS]` | — | Run loopback (`127.0.0.1`) HTTP/1.1 CDP lifecycle REST API (`--port`, `--engine moli\|chrome`, `--max-sessions`, `--idle-timeout-secs`, `--token-file`) |
| `native-host` | auto-detected on Chrome launch | Run Chrome/Edge Native Messaging host (`com.wasabihu.sessfork`) for the [Companion Extension](../../extension/README.md); atomically records per-domain `0600` `O_NOFOLLOW` `provenance.json` (`provider: "native-host"`, zero secrets) alongside `state.json` |
| `register-host [--extension-id <ID>]` | fixed ID + `--browser all` | Register Native Messaging manifest in Chrome / Edge / Brave / Chromium (HKCU Registry on Windows, JSON manifest on macOS/Linux; defaults to official fixed extension ID `eipgnmlpcpmadpbignmifidnbjfmlphm`) |
| `setup --mcp-file <PATH>` | `--name sessfork-moli` · `--format auto` | Atomically wire `sessfork-mcp` into an MCP JSON config (`mcpServers` or auto-detected OpenCode `opencode.json` `mcp` format, zero Python needed; supports `--packs`, `--deny-packs`, `--dynamic-packs`, `--toolset`, `--guard-destructive`) |

## Capability Packs & On-Demand Loading (`--packs` / `--dynamic-packs`)

All **27 tools** (26 advertised in default zero-layout mode, where `browser_take_screenshot` is hidden) remain compiled inside the single `~2.67 MiB` (`2,804,128 B`) static binary (zero dynamic libraries, zero per-tool subprocesses) and partition cleanly into **9 disjoint Tool Packs** (`core`, `extract`, `forms`, `batch`, `network`, `eval`, `handoff`, `trace`, `webmcp`) plus **1 startup-immutable Policy Pack (`guard`)**:

| Mode | Tools | Measured `{"tools":[...]}` Bytes | ~Tokens / Turn | Savings vs. `full` |
| :--- | :---: | ---: | ---: | :---: |
| Default `--toolset full` (verbose) | `27` | `26,773 B` | `6,693 tk` | baseline (`1.00×`) |
| Legacy `--toolset core` (9-base, `--no-handoff`) | `9` | `5,106 B` | `1,277 tk` | `-80.9%` (`5.24×`) |
| **`--packs core`** *(Track A · static)* | `9` | **`4,463 B`** | **`1,116 tk`** | **`-83.3%` (`6.00×`)** |
| **`--packs core --dynamic-packs`** *(Track B · on-demand + proxy)* | `10` | **`5,274 B`** | **`1,319 tk`** | **`-80.3%` (`5.08×`)** |
| **`--packs research`** (`core,extract`) | `13` | `6,430 B` | `1,608 tk` | `-76.0%` (`4.16×`) |
| **`--packs triage --deny-packs eval`** (`core,extract,handoff,guard`) | `15` | `7,636 B` | `1,909 tk` | `-71.5%` (`3.51×`) |
| **`--packs automation`** (`core,forms,batch,handoff`) | `16` | `8,323 B` | `2,081 tk` | `-68.9%` (`3.22×`) |
| `--packs all` *(compact 27 tools; 26 in zero-layout)* | `27` | `13,591 B` | `3,398 tk` | `-49.2%` (`1.97×`) |

*(Measured with `--cdp-url` / `--layout` / launcher profile: 27 tools, `browser_click.trusted` exposed. Default zero-layout Moli advertises 26 tools (`browser_take_screenshot` hidden): full `26,253 B`, `--packs all` `13,207 B`, `--packs core` is `4,434 B` / `5.92×` and `--packs core --dynamic-packs` is `5,229 B` / `5.02×`.)*

## Small-Model Ergonomic Mode (`--compact --diff`, Zero Layout)

Running `sessfork-mcp --compact --diff` (or passing per-call `compact`, `diff`, `scopeModal` flags) keeps the exact same 27 tools and zero-layout Moli speed while slashing LLM context overhead:

- **Zero-layout observation distillation (`--compact`)**: Strips non-interactive boilerplate and deep YAML indentation straight from CDP `Accessibility.getFullAXTree` (never invokes `getBoundingClientRect` / layout), surfacing `[disabled]`/`[checked]`/`[selected]`/`[invalid]` states plus `heading`/`alert`/`status` callouts.
- **Active modal scoping (`scopeModal`)**: When an active `alertdialog` or `aria-modal="true"` `dialog` opens, scopes the snapshot strictly to the modal subtree and suppresses obscured background controls.
- **Action Receipts + shift-invariant `+/-` diffs + `NO_OP` guard (`--diff`)**: Uses a per-document persistent `RefRegistry` (`backendDOMNodeId -> eN`) so existing refs stay stable across same-page DOM updates, returns only `+/-` diffs on mutations, and emits `WARNING: NO_OP` with zero redundant snapshot payload when clicking disabled/inert controls.

## Native WebMCP & Structure-First Markdown (Zero Clicks, Zero Layout)

`sessfork-mcp` bridges Moli's native [`WebMCP`](https://github.com/lexmount/moli/blob/main/moli-playground/webmcp/README.md) CDP domain and DOM-first runtime directly into MCP:

- **Zero-click WebMCP discovery & execution** (`browser_webmcp_list` + `browser_webmcp_call`): Discover and call a page's native `document.modelContext` / `<form toolname="...">` tools with typed JSON arguments — inheriting the tab's forked Chrome auth session automatically, and failing closed unless `confirm: true` is passed for manual-confirm declarative forms.
- **Structure-first Markdown extraction** (`browser_extract_markdown`): Convert live SPA DOM (or a scoped CSS `selector` like `main` / `article`) straight into clean Markdown without triggering Moli's layout or paint engines.

```text
1. browser_navigate { "url": "https://googlechromelabs.github.io/webmcp-tools/demos/pizza-maker/", "snapshot": false }
2. browser_webmcp_list { "waitMs": 3000 }
3. browser_webmcp_call { "name": "set_pizza_size", "arguments": { "size": "Large" } }
4. browser_webmcp_call { "name": "add_topping", "arguments": { "topping": "🍍", "size": "Large", "count": 3 } }
5. browser_extract_markdown { "maxChars": 4000 }
```

## Exposed Tools & Security Guarantees

- **27 exposed tools** (`11` read-only closed-world including `browser_trace`, `7` navigation/local-state/lifecycle, `9` destructive/open-world — all carrying truthful MCP `annotations`): `browser_navigate` (with single-turn `waitForAnyText`/`waitForTextGone` + inline `extract` + `- Site Hint:` preset recall), `browser_scout` (zero-Tokio `std::thread::scope` parallel `1..8` tab scouting inside `Page.createIsolatedWorld` with RAII cleanup + `mailto:`/CAPTCHA triage), `browser_snapshot`, `browser_find` (semantic AX search with collapsed chrome), `browser_extract_markdown` (structure-first DOM-to-Markdown with `mainOnly` & `<40`-char `<body>` fallback), `browser_extract_table` (Markdown tables with inline `[Label ref=tN]` row actions), `browser_inspect_forms` (redacted control + option inspection + Direct Emails + CAPTCHA Hint), `browser_fill_form` (zero-echo `valueFromFile`, sanitized `richtext`, searchable `combobox` with inline option hints, auto-learned `comboboxAliases` & `Escape` dismissal, `waitAfterMs` + `750ms` conditional-mount polling, automatic `blur`/`focusout` validation dispatch, optional `--upload-root` guarded `uploads`, never auto-submits by default), `browser_network` (redacted network capture + `2 KB`-budgeted JSON shape & `LOGIN_WALL_HTML`/WAF diagnosis), `browser_trace` (128-step RAM ring buffer, `0600` redacted `.jsonl` save/stream, and same-origin site memory summary), `browser_webmcp_list`, `browser_webmcp_call` (imperative + declarative WebMCP with manual-confirm guard), `browser_tabs` (including named `isolatedContext` and `profile` vaults), `browser_set_storage_state`, `browser_click` (with optional `trusted=true` & native download capture), `browser_type` (React/Vue compatible), `browser_press_key`, `browser_file_upload` (opt-in via `--upload-root`), `browser_frames`, `browser_batch` (atomic step batching + fused DOM pipeline, runtime `{role, text, nth}` AX targeting, `savePlaybook`/`playbook` replay with drift self-heal, opt-in `allowNavigation`/`allowMidSubmit`, `[WRITE_STATE_UNKNOWN]` anti-replay guard & download capture), `browser_evaluate` (sync + async), `browser_navigate_back`, `browser_wait_for` (including `snapshot=true` & `download=true` native CDP archival), `browser_console_messages`, `browser_take_screenshot` (with `--layout`), `browser_handoff` (2-phase non-blocking human takeover via temporary `0700` desktop window with prefilled `fields`/`uploads`, `carryDomState`, up to 4 concurrent windows, same-tab/explicit-id `replaceExisting`, auto-reap & domain-scoped return), and `browser_close`.
- **Zero raw secret export tools**: Deliberately omits `browser_cookie_list`, `browser_cookie_get`, `browser_storage_state`, and `browser_localstorage_get` (and `serve-api` exposes zero `/cookies` or `/state` routes) so raw session tokens are never echoed into LLM context or HTTP bodies.
- **Strict `--output-dir` & `--upload-root` confinement**: Canonicalizes paths, rejects `..` traversal and escaping symlinks, disables `browser_file_upload` unless `--upload-root` is explicitly configured (with configurable `--max-upload-mb`, default `100` MiB), and unconditionally blocks uploading `--output-dir`, `--storage-state`, or any `.sessfork` directory.
- **Zero orphan child processes**: Uses OS pipe FD 3/4 (`--remote-debugging-pipe`), Unix `killpg` on process groups, and Win32 Job Objects on `serve-api` / `browser_handoff` children so parent exit (`browser_close` or `SIGKILL`/EOF) leaves `0` surviving processes.
