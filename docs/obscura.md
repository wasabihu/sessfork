# Using `sessfork-mcp` as a Companion Control Plane on Top of `obscura serve`

> **Scope & Positioning**: [`h4ckf0r0day/obscura`](https://github.com/h4ckf0r0day/obscura) (Apache-2.0) is a pure-Rust + V8 + BoringSSL `Chrome/145.0.0.0` stealth browser engine with private-network SSRF protection enabled by default. `sessfork-mcp` (MIT) attaches directly to `obscura serve --stealth` over loopback CDP with zero patches to either project — acting strictly as an **upper MCP policy & session control plane**, not a replacement for Obscura's engine.
>
> Neither project is affiliated with or endorsed by the other.

---

## 1. Why Pair `sessfork-mcp` with `obscura serve --stealth`?

If you are running trusted local tasks and want raw single-process speed with the lowest possible RAM, running `obscura mcp` directly is faster and lighter (`2.4 ms` warm navigation and `23.84 MB` active RSS in local loopback testing). Putting a second Rust process in front over loopback WebSocket adds roughly `3.7 ms` per navigation and `8–13 MB` of active RSS.

The pairing makes sense once an AI agent starts browsing untrusted third-party pages or authenticated apps, because engine work and policy/session control cleanly separate into two layers:

- **Engine layer (`obscura serve --stealth`)**: Boots a pure-Rust + V8 + BoringSSL `Chrome/145.0.0.0` CDP `1.3` browser in `53–73 ms` at `~17.2 MB` idle RSS (`~24–33 MB` active), blocks private-network SSRF targets by default, and enforces clean process lifecycle watchdogs.
- **Control-plane layer (`sessfork-mcp --cdp-url`)**:
  1. **Execution-layer tool deny + smaller always-on schema (`-62.6%`)**: `--packs core --deny-packs eval` shrinks `tools/list` from `11,918 B` (`36` tools, `~2,980` tok) in default `obscura mcp` down to `4,463 B` (`9` tools, `~1,116` tok) while physically rejecting blocked tools at `tools/call` (`browser_evaluate` fails in `0.1 ms` with `isError: true`). By contrast, `obscura mcp --slim` is explicitly discovery trimming rather than an access restriction — hidden tools such as `browser_get_cookies` remain callable directly via `tools/call`.
  2. **Domain-allowlisted session hydration with zero secret echo**: `browser_set_storage_state` (`0.9–2.3 ms`) injects scoped `HttpOnly` cookies and `localStorage` from a `0600` Playwright `storageState` (e.g., forked via `sessfork github.com`) without exposing your entire daily browser profile. `Auth Hint` reports counts only, and `browser_network` JSON Shape redacts both raw values and lengths on `$.cookie` / `$.token`.
  3. **Isolated 2-phase human handoff**: When headless stealth hits a Passkey prompt, 2FA gate, or an interactive `"Verify you are human"` interstitial (which sits outside headless stealth boundaries), `browser_handoff` opens a temporary isolated desktop window for the human to sign in and merges only allowlisted domain state back.

---

## 2. Quick Start (3 Commands)

### Step 1 — Verify SHA-256 & Start `obscura serve --stealth`

Download an official `obscura` release asset and verify its checksum against upstream [`SHA256SUMS`](https://github.com/h4ckf0r0day/obscura/releases/download/v0.3.0/SHA256SUMS) before extracting. Example for macOS `arm64` (`v0.3.0` `no-render-stealth`):

```bash
URL="https://github.com/h4ckf0r0day/obscura/releases/download/v0.3.0/obscura-aarch64-macos-no-render-stealth.tar.gz"
EXPECTED="d0fae1b3575c7a799d0d60aeb9fa02c242c756c162fbecc7b8cd8430f3aefbfb"

curl -fSL -o /tmp/obscura-v0.3.0.tar.gz "$URL"
echo "${EXPECTED}  /tmp/obscura-v0.3.0.tar.gz" | shasum -a 256 -c -

mkdir -p "$HOME/.local/bin"
tar -xzf /tmp/obscura-v0.3.0.tar.gz -C "$HOME/.local/bin"
rm -f /tmp/obscura-v0.3.0.tar.gz

# Start Obscura CDP server on loopback (public-web default keeps private-network SSRF guards ON)
obscura serve --host 127.0.0.1 --port 9222 --stealth
```

> **Local loopback testing**: Obscura blocks `127.0.0.1` / private network addresses by default. Only append `--allow-private-network` when intentionally testing local dev servers or loopback benchmarks; leave it off for public web browsing so SSRF guards remain active.  
> **Need screenshots?** Grab the standard `render,stealth` archive (`obscura-aarch64-macos-stealth.tar.gz` on macOS `arm64`, verified against `SHA256SUMS`) instead of `no-render-stealth`.

### Step 2 — Install & Attach `sessfork-mcp` with Hard `eval` Deny

```bash
# Install the prebuilt ~2.67 MiB Rust binary via Homebrew (or run directly via `npx -y sessfork-mcp`)
brew install wasabihu/tap/sessfork-mcp

# Attach to Obscura's loopback CDP WebSocket with 9 core tools and JS eval physically denied
sessfork-mcp \
  --cdp-url ws://127.0.0.1:9222/devtools/browser \
  --packs core \
  --deny-packs eval
```

Example MCP client config (`mcpServers`):

```json
{
  "mcpServers": {
    "sessfork-obscura": {
      "command": "sessfork-mcp",
      "args": [
        "--cdp-url", "ws://127.0.0.1:9222/devtools/browser",
        "--packs", "core",
        "--deny-packs", "eval"
      ]
    }
  }
}
```

### Step 3 — Add Optional Packs as Needed

- **Markdown / table / link extraction (`extract` pack)**:
  ```bash
  # 13 tools, 6,430 B (~1,608 tok) — eval remains physically blocked
  sessfork-mcp \
    --cdp-url ws://127.0.0.1:9222/devtools/browser \
    --packs core,extract \
    --deny-packs eval
  ```
- **Human sign-in / 2FA handoff + destructive action guard (`triage` preset)**:
  ```bash
  # Expands to core,extract,handoff + startup-immutable guard with eval blocked
  sessfork-mcp \
    --cdp-url ws://127.0.0.1:9222/devtools/browser \
    --packs triage \
    --deny-packs eval
  ```
- **Scoped authenticated sessions (optional)**: Run `sessfork example.com` to fork an allowlisted domain into `0600` `~/.sessfork/state.json`, then hydrate it into the attached Obscura context via `browser_set_storage_state`.

---

## 3. Verified Apple Silicon Interop & Benchmark Table

Measured on `2026-12-30` (Apple Silicon, macOS `arm64`) pairing `sessfork-mcp 0.8.2` with official `h4ckf0r0day/obscura 0.3.0` (`obscura-aarch64-macos-no-render-stealth.tar.gz`, SHA-256 `d0fae1b3575c7a799d0d60aeb9fa02c242c756c162fbecc7b8cd8430f3aefbfb`) against a local `127.0.0.1` dynamic test page (live JS DOM rendering, interactive form submit, and an `/echo` header & cookie endpoint). Both stacks ran with `--stealth --allow-private-network`, an isolated empty `HOME`, and `useSiteHints=false`. All numbers are **3-round medians**.

| Metric (Apple Silicon · 3-Round Median, Loopback) | `obscura mcp` (default) | `obscura mcp --slim` | `obscura serve` + `sessfork-mcp --packs core --deny-packs eval` |
| :--- | :---: | :---: | :---: |
| **Exposed tools / `tools/list` schema** | `36` tools / `11,918 B` (`~2,980` tok) *(no-render, `web_search` off)* | `8` tools / `2,690 B` (`~672` tok) *(discovery only)* | **`9` tools / `4,463 B` (`~1,116` tok, `-62.6%` vs default)**<br>*(+ `extract`: `13` tools / `6,430 B` / `~1,608` tok)* |
| **MCP cold start** | `3.7 ms` | `3.5 ms` | `5.5 ms` MCP *(`~59–79 ms` incl. first `obscura serve` boot `53.1–73.1 ms`)* |
| **Cold attach + first `browser_navigate`** | — | — | **`15.0 ms`** |
| **Warm navigate** | `2.4 ms` | `2.5 ms` | `6.1 ms` *(`3.2 ms` with inline snapshot)* |
| **Accessibility snapshot** | `0.2 ms` | `0.2 ms` | `0.4 ms` *(`compact=true`: `0.2 ms`)* |
| **Idle / Active RSS** | `6.16 MB` / `23.84 MB` | — / `23.77 MB` | Dual-process `19.44 MB` (`2.25 + 17.19 MB`) / `32.14–37.31 MB` (`3.66–4.62 + 28.48–32.69 MB`) |
| **Blocked / hidden tool call** | Not blocked | Direct `tools/call` on hidden `browser_get_cookies` runs in `0.0 ms` (plaintext cookie); `browser_tab_list` also runs | **Physical execution deny**: `browser_evaluate` rejected in **`0.1 ms`** (`isError: true`, `Tool 'browser_evaluate' is blocked by --deny-packs (pack 'eval')`) |

### Additional Verified CDP Interop Checks (All Passing Out of the Box)

- **Endpoint handshake**: `obscura serve` exposes `/json/version` as `Browser: Chrome/145.0.0.0`, `Protocol-Version: 1.3`, and Windows `Chrome/145.0.0.0` UA, ready in `53.1–73.1 ms` at `17.2–17.3 MB` idle RSS.
- **Trusted clicks & form automation**: `browser_click(trusted=true)` emits `ev.isTrusted === true` even on the `no-render` build; `browser_type` (`3.4 ms`), `browser_fill_form` (`58.0 ms`, `1/1 verified`), `browser_extract_markdown` (`6.9 ms` with `extract` pack), `browser_tabs` (`0.1–0.6 ms`), and `browser_network` (`0.2 ms`) all pass cleanly.
- **`HttpOnly` isolation & zero-value redaction**: `browser_set_storage_state` (`0.9–2.3 ms`) hydrated synthetic `HttpOnly` cookies + `localStorage`; `/echo` received the cookie over HTTP while `document.cookie` remained empty, `localStorage` restored cleanly, `Auth Hint` printed counts only, and `browser_network` JSON Shape emitted zero raw values and zero lengths for `$.cookie` and `$.token`.

*(Note: Loopback timings measure engine and MCP transport overhead on `127.0.0.1`, not real-world WAN latency.)*

---

## 4. Reproducing Benchmarks Cleanly

Local browser MCP benchmarks are easy to skew if cached state leaks across runs. Use these three controls when measuring locally:

1. **Isolate `HOME`**: Point `HOME` at a fresh `mktemp -d` directory for every benchmark run so stale `~/.sessfork/sites/*.json` files or existing vaults never shift warm timings or touch real local profiles.
2. **Pass `useSiteHints=false`**: `sessfork-mcp` stores same-origin site hints (including for `127.0.0.1` / `localhost` if previously visited). Explicitly passing `useSiteHints=false` prevents reusing historical localhost hints and keeps repeated rounds strictly comparable against `obscura mcp`.
3. **Keep `--allow-private-network` scoped to local test servers**: Start `obscura serve --host 127.0.0.1 --port 9222 --stealth --allow-private-network` only while hitting your local `127.0.0.1` fixture, and omit `--allow-private-network` during normal web sessions.

---

## 5. Known Boundaries & Transparent Notes

1. **Harmless `WARN: Unknown domain: WebMCP` on attach**: When `sessfork-mcp` attaches to a CDP endpoint, it probes `WebMCP.enable` once to detect WebMCP support. `obscura` logs a single non-fatal `WARN: Unknown domain: WebMCP` line; `sessfork-mcp` ignores the unsupported domain automatically with zero functional impact.
2. **`no-render` builds do not support `Page.captureScreenshot`**: Calling `browser_take_screenshot` against an Obscura `no-render` build returns `requires a build with the render feature` as expected. Switch to Obscura's standard `render,stealth` build when screenshots are needed.
3. **Loopback TCP WebSocket transport & macOS `--worker-max-rss-mb`**: `obscura serve` currently exposes CDP over loopback TCP WebSocket (`ws://127.0.0.1:<port>/devtools/browser`) and does not support `--remote-debugging-pipe` (unlike `moli`). In addition, Obscura's `--worker-max-rss-mb` flag is not available on macOS.
4. **No bundled CJK fonts by default**: Obscura does not ship built-in CJK fonts. When rendering screenshots of Chinese, Japanese, or Korean pages on a `render,stealth` build, pass `--font-dir <path>` pointing to a local directory containing the required CJK fonts.
5. **No CAPTCHA / anti-bot bypass**: `sessfork-mcp` never attempts automated bypass of CAPTCHA or `"Verify you are human"` challenges; route interactive verification through `browser_handoff` for human completion.
