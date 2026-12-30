# sessfork Companion Extension (Manifest V3)

An auditable, zero-dependency, bilingual (English / 简体中文) Chrome / Edge / Brave extension that lets you fork your logged-in sites' **HttpOnly Cookies + LocalStorage** to local `sessfork-mcp` with a single click — including multi-tab batch fork and per-domain session management.

## Why Use the Companion Extension?

- **Native Windows Chrome / Edge / Brave `v20` App-Bound Encryption (ABE) Support**: Starting with Chrome 127 on Windows, cookies on disk are locked while Chrome is running and encrypted via the SYSTEM-level Elevation Service. Rather than using malware-like process injection or elevation tricks, this extension asks Chrome itself (`chrome.cookies.getAll`) **only when you click "Fork This Site"** — zero antivirus false positives, zero file lock conflicts, zero need to close Chrome.
- **Zero Python Required on Windows**: Talks directly to the standalone Rust `sessfork-mcp` binary over Chrome Native Messaging (`com.wasabihu.sessfork`), atomically updating `~/.sessfork/state.json` and hot-reload snapshots in ~15 ms.
- **Deterministic Fixed Extension ID (`eipgnmlpcpmadpbignmifidnbjfmlphm`)**: Ships with an embedded public key in `manifest.json`, so `install.ps1` pre-registers the Native Messaging Host before you even load the extension — zero manual ID copying.
- **Optional Zero-Keychain-Prompt Mode on macOS / Linux**: Works identically on macOS and Linux if you prefer explicit per-click browser authorization over OS Keychain access.

## 30-Second Setup

1. **Run the pinned, SHA-256-verified installer** (installs `sessfork-mcp`, adds PATH, pre-registers both official Native Messaging extension IDs, wires Antigravity / Cursor / Claude Code, and copies the extension folder path to your clipboard):
   - **Windows (PowerShell)**:
     ```powershell
     [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
     $f = Join-Path $env:TEMP "sessfork-install-v0.8.2.ps1"
     Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/wasabihu/sessfork/v0.8.2/install.ps1" -OutFile $f
     if ((Get-FileHash $f -Algorithm SHA256).Hash -ne "196AF38D5493DF193F322F7BE27DC6E02821E497A85502F7CD5A1908F9B84E3A") { Remove-Item $f -Force; throw "SHA-256 mismatch" } else { powershell -NoProfile -ExecutionPolicy Bypass -File $f }
     ```
   - **macOS / Linux (Homebrew or install script)**:
     ```bash
     brew install wasabihu/tap/sessfork-mcp
     sessfork-mcp register-host
     ```

2. **Install the Companion Extension**:
   - **Microsoft Edge (1-click official store — no Developer Mode needed):**
     Install directly from **[Microsoft Edge Add-ons Store](https://microsoftedge.microsoft.com/addons/detail/gfjpmefbcbenccjlmakaalgnmkpbageo)** (Store ID `0RDCKDW6WFH7`, CRX ID `gfjpmefbcbenccjlmakaalgnmkpbageo`).
   - **Chrome / Brave / Unpacked**:
     - Open `chrome://extensions` (or `brave://extensions`).
     - Enable **Developer mode** (top right).
     - Click **Load unpacked**, press **`Ctrl+V`** + **`Enter`** (Windows `install.ps1` already copied `%USERPROFILE%\.sessfork\extension` to your clipboard!).

3. **Fork any logged-in site (already Connected!)**:
   - Open any site you're already logged into (e.g., `https://github.com`), click the **sessfork** icon — the badge is already green (**Connected**).
   - Click **Fork This Site** (or expand **Other Open Tabs** to batch-fork multiple selected tabs at once, and manage/remove synced domains right inside the popup).
   - Your headless AI agent (`sessfork-moli`) can immediately browse authenticated pages in the background without stealing window focus!

*(If you loaded a custom fork with a different Extension ID, the popup automatically displays the exact `sessfork-mcp register-host --extension-id <id>` command with a 1-click Copy button.)*

## Security Guarantee

- **Session TTL Auto-Purge (`15m / 1h / 4h`)**: Clamp synced cookie expiration locally and automatically clear expired domains from `~/.sessfork/state.json`.
- **Zero-CLI Pure-Browser Read-Only IDOR Quick-Check**: Switch to the **IDOR Check** tab to capture same-origin read-only `GET` responses as Identity A (salted SHA-256 fingerprints in RAM only via `chrome.storage.session`, 15m TTL, zero raw PII stored), replay anonymously or as Identity B, and download a self-contained dark/light HTML report.
- **Least-Privilege Per-Site Authorization (`optional_host_permissions`)**: Zero upfront *"read and change all your data on all websites"* permission on install. Chrome / Edge prompts strictly per origin only when you explicitly click **Fork This Site**, **Fork Selected**, or **Capture Identity A**.
- **Zero background scripts or telemetry**: No `service_worker`, no timers, no outbound network requests. Code runs **only** while the popup is open and you click a button.
- **Strict domain scoping**: The Rust `native-host` validates the target domain (rejecting overly broad public suffixes like `com.cn`, `co.uk`, `github.io`, `vercel.app`) and drops any cookie or origin outside the requested domain before writing `~/.sessfork/state.json`.
- **Never echoes secrets**: Native host responses return only counts (`cookiesSynced`, `originsSynced`), never raw cookie or token values.

## Building Store Packages

- **Chrome Web Store ZIP & 24-bit RGB assets**: `python3 scripts/package_cws_store.py` (outputs to `dist/cws-store/`)
- **Microsoft Edge Add-ons ZIP & logo**: `python3 scripts/package_edge_store.py` (outputs to `dist/edge-store/`)
