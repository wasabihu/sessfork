# Using `sessfork` with `yushui2022/Moltskin-Browser` (MIT Standalone Chromium 159 Kernel)

> **Scope & Compliance**: This guide covers two strictly complementary, MIT-to-MIT workflows between `sessfork` and [`yushui2022/Moltskin-Browser`](https://github.com/yushui2022/Moltskin-Browser) for legitimate QA, multi-region testing, and isolated developer automation:
> 1. Driving Moltskin's standalone **Chromium `159.0.8154.113`** kernel directly from `sessfork-mcp --packs core` (`4,426 B` / `~1,107` tokens) via the pure-Rust `spawn` 3-primitive — zero Node.js, zero Python runtime dependencies, zero bundled binaries.
> 2. Forking **domain-allowlisted** Chrome sessions into standard Playwright `storageState` JSON (`0600`, atomic write) to feed Moltskin or Playwright CDP sessions without copying multi-GB Chrome profiles.
>
> Neither project is affiliated with or endorsed by the other; see [Trademark & Security Boundaries](#3-security--trademark-boundaries) below.

---

## 1. Driving Moltskin Chromium 159 Standalone Kernel via `sessfork-mcp` (`~1,107` tk)

Moltskin's Layer 1 standalone kernel ships **10 orthogonal Chromium C++ patches + V8 `Runtime.enable` stealth** (`40` native capability probes on macOS `arm64`), signed with Apple Developer ID and Apple-notarized, under the MIT License. Unlike commercial antidetect bridges, `sessfork` launches it purely with the generic `spawn` 3-primitive in `profile.json` (no vendor HTTP daemon, no API keys).

### Step 1 — Download & Fail-Closed SHA-256 Verification (macOS `arm64`)

Always verify the official upstream `SHA-256` checksum **before** extracting:

```bash
URL="https://github.com/yushui2022/Moltskin-Browser/releases/download/chromium-kernels/moltskin-kernel-159.0.8154.113-macos-arm64-v120.tar.gz"
EXPECTED="c32a324c186e2a45b2d44003f85758a59a424e1dad3a0f2258c2a342a2fde420"

curl -fSL -o /tmp/moltskin-kernel-159.tar.gz "$URL"
echo "${EXPECTED}  /tmp/moltskin-kernel-159.tar.gz" | shasum -a 256 -c -

DEST="$HOME/Library/Application Support/Moltskin/kernels/159.0.8154.113"
mkdir -p "$DEST"
tar -xzf /tmp/moltskin-kernel-159.tar.gz -C "$DEST"
rm -f /tmp/moltskin-kernel-159.tar.gz

# Verify version & all 40 native capabilities
"$DEST/Moltskin Browser.app/Contents/MacOS/Chromium" --version --moltskin-capabilities
```

> **Windows (`x64`)**: Official release asset `moltskin-kernel-159.0.8154.113-windows-x64-v120.zip` (`SHA-256`: `18ca60b624756e1455c66652b6c91a06a709815c010d42b8b8d24e5cba412014`) extracted under `%LOCALAPPDATA%\Moltskin\kernels\159.0.8154.113\` (flat or one wrapper folder down, including `Browser\chrome.exe`) is also auto-discovered.  
> **Linux (`x86_64`) & custom data directories**: Official release asset `moltskin-kernel-159.0.8154.113-linux-x64-v120.tar.gz` (`SHA-256`: `6bf70bbc2387ac37ef25eae34334bde5d04e3f04b9f8fe8a5a156fa006abaf23`). Discovery follows `SESSFORK_MOLTSKIN_CHROMIUM_PATH` > `MOLTSKIN_CHROMIUM_BINARY` > `MOLTSKIN_DATA_DIR/kernels` > OS defaults (`~/Library/Application Support/Moltskin/kernels` on macOS, `%LOCALAPPDATA%\Moltskin\kernels` on Windows, `$XDG_DATA_HOME/Moltskin/kernels` falling back to `~/.local/share/Moltskin/kernels` on Linux), or pass `--executable <path-or-.app>` explicitly. Symlinks along any walked segment (including inside `.app` bundles) are rejected fail-closed.

### Step 2 — Create an Isolated Vault with `--preset moltskin-chromium`

```bash
# Auto-discovers the newest numeric kernel version under ~/Library/Application Support/Moltskin/kernels/
sessfork profile create qa-ms \
  --preset moltskin-chromium \
  --seed 11223344 \
  --timezone America/New_York \
  --locale en-US \
  --accept-language "en-US,en;q=0.9" \
  --no-require-proxy

# Wire into your MCP client with --packs core (9 tools, 4,426 B / ~1,107 tk)
sessfork --setup --vault qa-ms --packs core

# Or run sessfork-mcp directly
sessfork-mcp --profile qa-ms --packs core

# Rotate the 32-bit fingerprint seed (wipes user-data/ cleanly to avoid cross-identity correlation)
sessfork profile rotate-seed qa-ms --seed 55667788
```

### What `--preset moltskin-chromium` Writes into `profile.json`

- `"emulation": "passthrough"` so `sessfork-mcp` leaves Moltskin's native C++ fingerprint hooks untouched.
- Pure `spawn` arguments:
  - `--headless=new` (omitted when `--headed` is passed)
  - `--moltskin-hide-webdriver` (sets `navigator.webdriver = false` and strips the `Headless` UA prefix)
  - `--moltskin-port-scan-protection` (blocks external sites from scanning `127.0.0.1`/`localhost` while allowing local loopback dev servers)
  - `--moltskin-hardware-seed={seed}`, `--moltskin-canvas-noise={seed}`, `--moltskin-client-rects-noise={seed}`, `--moltskin-audio-noise={seed}`
  - `--moltskin-locale={locale}`, `--lang={locale}`, `--accept-lang={accept_language}`
  - `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, `--webrtc-ip-handling-policy=disable_non_proxied_udp`
  - `--no-first-run`, `--no-default-browser-check`, `--disable-background-networking`, `--use-mock-keychain`, `--password-store=basic`, `--user-data-dir={user_data_dir}`
- **Timezone**: `sessfork-mcp`'s Rust `launcher.rs` automatically exports `TZ=<timezone>` to the spawned process, which Moltskin's ICU patch honors on both POSIX and Windows.

> **Optional UA-CH / Memory tuning**: By default, `navigator.userAgentData.brands` reports standard `Chromium 159` and `navigator.deviceMemory` reports host capacity. If your QA matrix expects `"Google Chrome"` UA-CH brands or an `8 GB` cap, append `--moltskin-brand=chrome`, `--moltskin-brand-version=159.0.0.0`, `--moltskin-brand-full-version=159.0.8154.113`, and `--moltskin-device-memory=8` to `launcher.args` in `profile.json`.

### Real Apple Silicon (M5) Loopback Benchmark

Measured on macOS `arm64` (Apple M5), Python `3.14.7`, `sessfork-mcp 0.8.2` (`--packs core`), Moltskin Chromium `159.0.8154.113`, against a local `127.0.0.1` probe server (3 runs):

| Metric | Measured Result (`sessfork-mcp --packs core` + Moltskin 159) |
| :--- | :--- |
| **MCP `tools/list` schema** | **`9` tools · `4,426` B (`~1,107` tk)** (`-83.3%` vs `full`, `-84.7%` vs `@playwright/mcp`) |
| **Cold start + first nav (median)** | **`537.1 ms`** (runs: `1003.7 ms` fresh empty dir / `537.1 ms` / `362.5 ms`) |
| **Warm second nav (median)** | **`11.7 ms`** (runs: `11.7` / `11.5` / `23.5 ms`) |
| **Process tree RSS (median)** | **`1,243.5 MB`** across `10` processes (`ps -axo rss` sum; use `moli` at `56.5 MB` when full Chromium 159 graphics/stealth are unnecessary) |
| **`navigator.webdriver`** | **`false`** |
| **`navigator.userAgent`** | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) ... Chrome/159.0.0.0 Safari/537.36` (zero `HeadlessChrome`) |
| **WebGL / Platform coherence** | `MacIntel` + `Google Inc. (Apple)` / `ANGLE (Apple, ANGLE Metal Renderer: Apple M5, Unspecified Version)` |
| **Timezone & Locale** | `America/New_York` (`tzOffset: 300`), `en-US`, HTTP `Accept-Language: en-US,en;q=0.9` |
| **Canvas seed isolation** | `seed=11223344` → `4580e060`; after `rotate-seed --seed 55667788` → `66322170` |
| **Orphan processes after close / `SIGTERM`** | **`0`** (`browser_close` + `EOF` and `SIGTERM` both verified clean) |

---

## 2. Feeding Domain-Allowlisted Chrome Sessions (`storageState`) into Moltskin

If you already run Moltskin (or Playwright connected to a Moltskin profile over CDP) and want to bring in an authenticated session from your everyday Chrome without copying a multi-GB user-data folder or re-typing passwords:

```bash
# 1. Fork ONLY the explicitly allowlisted domain(s) into a 0600 Playwright storageState file
sessfork github.com linear.app \
  -p "Profile 4" \
  --target none \
  --state-file ~/.sessfork/moltskin-handoff.json
```

Then either:
- **Fork directly into your `moltskin-chromium` vault**:
  ```bash
  sessfork profile fork qa-ms github.com linear.app -p "Profile 4"
  ```
- **Or load the pure Playwright `storageState` file into Playwright connected to Moltskin's loopback CDP**:
  ```python
  from playwright.sync_api import sync_playwright

  with sync_playwright() as p:
      browser = p.chromium.connect_over_cdp("http://127.0.0.1:<moltskin_cdp_port>")
      context = browser.new_context(storage_state="/Users/<you>/.sessfork/moltskin-handoff.json")
      page = context.new_page()
      page.goto("https://github.com")
  ```

---

## 3. Security & Trademark Boundaries

- **Zero cross-app secret probing**: `sessfork` never reads Moltskin's encrypted credential vault, `ai_accounts` stores, or unrelated local app databases. Session extraction stays strictly scoped to explicit domain allowlists from Chrome or the MV3 Companion Extension (`--provider native-host`).
- **Fail-closed binary & archive integrity**: Verify upstream `SHA-256` digests before extracting kernels, block path traversal (`..`) and symlink escapes during extraction, and reject symlinked executables during auto-discovery.
- **No CAPTCHA / anti-bot bypass**: When a target page presents Cloudflare Turnstile, reCAPTCHA, or hCaptcha, `sessfork` surfaces `knownCaptcha` or delegates to `browser_handoff` for human completion; it never attempts automated bypass.
- **Trademark compliance (`TRADEMARK.md`)**: **Moltskin** and **Moltskin Browser** are trademarks of the [`yushui2022/Moltskin-Browser`](https://github.com/yushui2022/Moltskin-Browser) maintainers. `sessfork` does not redistribute Moltskin binaries, logos, or icons, does not claim official affiliation or endorsement, and links directly to upstream official releases in accordance with Moltskin's `TRADEMARK.md` Permitted Referential Use section.
