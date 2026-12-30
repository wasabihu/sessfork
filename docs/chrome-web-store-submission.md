# Chrome Web Store (\$5 One-Time Registration) Submission Kit — `sessfork`

A copy-paste-ready checklist, permission justification bundle, and Data Usage guide for publishing the **sessfork Companion Extension** to the [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole) (supports Windows, macOS, and Linux Chrome users with zero Developer Mode needed).

---

## 1. Local Artifacts to Upload (`dist/cws-store/`)

Regenerate anytime from repository root (zero external Python dependencies; uses local Chrome headless for 24-bit RGB screenshots):

```bash
python3 scripts/package_cws_store.py
```

| CWS Developer Dashboard Field | File Path | Specification |
| :--- | :--- | :--- |
| **Package** (ZIP upload) | `dist/cws-store/sessfork-cws-0.4.1.zip` | Deterministic MV3 ZIP (`"key"` stripped, `optional_host_permissions` only, no `tabs`, no `background`) |
| **Store Icon** (Required) | `dist/cws-store/icon-128x128.png` | `128 × 128` PNG |
| **Small Promo Tile** | `dist/cws-store/tile-small-440x280.png` | `440 × 280` PNG (**24-bit RGB, zero alpha**) |
| **Marquee Promo Tile** | `dist/cws-store/tile-large-1400x560.png` | `1400 × 560` PNG (**24-bit RGB, zero alpha**, `v0.4.1`) |
| **Screenshot 1 (`en`)** | `dist/cws-store/screenshot-en-1280x800.png` | `1280 × 800` PNG (**24-bit RGB, zero alpha**, `v0.4.1`) |
| **Screenshot 2 (`zh-CN`)** | `dist/cws-store/screenshot-zh-1280x800.png` | `1280 × 800` PNG (**24-bit RGB, zero alpha**, `v0.4.1`) |

---

## 2. Store Listing Tab

- **Category**: `Developer Tools`
- **Official URL / Website**: `https://wasabihu.github.io/sessfork/`
- **Support URL**: `https://github.com/wasabihu/sessfork/issues`
- **Privacy Policy URL**: `https://wasabihu.github.io/sessfork/privacy.html` *(make sure the latest `docs/privacy.html` commit is pushed to GitHub Pages before clicking Submit!)*

### English (`en-US` / Primary)

- **Title** *(comes from `manifest.json`)*: `sessfork — Local Session Bridge`
- **Summary** *(≤132 chars)*:
  ```text
  One-click local sync of logged-in Cookies & LocalStorage to sessfork-mcp so headless AI agents browse without focus theft.
  ```
- **Description**:
  ```text
  sessfork Companion lets you fork the login session (HttpOnly Cookies + LocalStorage) of any site you explicitly choose directly into your local `sessfork-mcp` headless AI agent browser — without stealing your active browser window focus, without cloud uploads, and without closing Chrome.

  Why Least-Privilege `optional_host_permissions`?
  Installing this extension requests ZERO upfront "read and change all your data on all websites" access. Chrome asks for permission strictly per-site only when you open the popup and click "Fork This Site" (or "Fork Selected").

  Key Features:
  • Zero-focus-theft AI browsing: Keep working in your main Chrome window while your local AI coding agent (Antigravity, Claude Code, Cursor, Codex, or any MCP client) browses authenticated pages in an isolated background sandbox.
  • Auto-expiring Session TTL (`15m / 1h / 4h`): Clamp synced session lifetimes locally so credentials automatically expire and clear instead of lingering on disk.
  • Zero-CLI Read-Only IDOR Quick-Check: Built-in second tab lets founders test their own web apps immediately without installing any CLI — capture same-origin read-only GET endpoints as Identity A (salted SHA-256 fingerprints in RAM via `chrome.storage.session`, 15m TTL, zero raw PII saved), replay anonymously or as Identity B, and export a self-contained HTML report.
  • Windows Chrome v20 App-Bound Encryption ready: Reads cookies safely via Chrome's own APIs on Windows, macOS, and Linux — zero antivirus false positives and zero file lock conflicts.
  • Per-click explicit consent: Zero background service workers, zero timers, zero telemetry, zero remote servers.
  • Built-in session manager: Inspect per-domain cookie/key counts, include parent domain cookies when needed, remove individual domains in one click, or clear all cached local sessions safely.
  • Bilingual UI: Instant English / 简体中文 switcher with adaptive Light & Dark themes.

  Prerequisites:
  Install the free MIT open-source local binary (`sessfork-mcp`):
  • macOS / Linux: `brew install wasabihu/tap/sessfork-mcp && sessfork-mcp register-host`
  • Windows (PowerShell, pinned v0.8.2 + SHA-256 verified): `[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $f=Join-Path $env:TEMP "sessfork-install-v0.8.2.ps1"; Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/wasabihu/sessfork/v0.8.2/install.ps1" -OutFile $f; if ((Get-FileHash $f -Algorithm SHA256).Hash -ne "196AF38D5493DF193F322F7BE27DC6E02821E497A85502F7CD5A1908F9B84E3A") { Remove-Item $f -Force; throw "SHA-256 mismatch" } else { powershell -NoProfile -ExecutionPolicy Bypass -File $f }`
  Source & docs: https://github.com/wasabihu/sessfork
  ```

### Simplified Chinese (`zh-CN` / Optional Localization)

- **名称**：`sessfork — 本地登录态分叉桥接`
- **简短说明**：
  ```text
  按站点一键纯本地同步已登录 Cookie 与 LocalStorage 给 sessfork-mcp，让后台 AI 无头浏览器免抢焦点访问页面。
  ```
- **详细说明**：
  ```text
  sessfork 伴生扩展可将您手动选中的已登录网站会话（含 HttpOnly Cookie 与 LocalStorage）按站点最小权限一键同步至本机 `sessfork-mcp` 无头浏览器，让 AI 编程助手（Antigravity、Claude Code、Cursor、Codex 等 MCP 客户端）在后台静默访问已登录页面，完全不打断、不抢占您的前台 Chrome 窗口焦点。

  最小权限设计（安装零全局拦截）：
  安装本扩展时不会向您索取“读取和更改您在所有网站上的数据”全局权限；仅在您点开弹窗并明确点击「同步当前站点」或勾选批量同步时，才会针对当前选中站点弹出一次性浏览器授权确认。

  核心特性：
  • 零抢焦点后台浏览：前台照常写代码看网页，AI Agent 在后台独立沙箱复用您授权的站点登录态。
  • 原生支持 Windows Chrome v20 应用绑定加密及 macOS / Linux：通过浏览器官方接口按需导出，零杀软误报、无需关闭 Chrome。
  • 100% 纯本地开源可审计：无后台常驻脚本（无 service_worker）、无定时任务、零遥测，仅通过 Native Messaging 与您本机安装的开源 Rust `sessfork-mcp` 通信。
  • 内置已同步站点管理：支持中英双语、深浅色自适应、父域名 Cookie 开关、单站移除与二次确认全清。

  使用前提：
  需在本机安装开源 MIT 组件 `sessfork-mcp`（支持 macOS / Windows / Linux），详见 https://github.com/wasabihu/sessfork
  ```

---

## 3. Privacy Practices Tab (Exact Answers to Avoid Rejection)

### Single Purpose Description
```text
Export cookies and localStorage strictly for the user-selected tab(s) upon explicit click in the popup, and transmit them locally via Native Messaging to the user's local `sessfork-mcp` developer CLI/MCP server so local headless AI agents can reuse authenticated sessions without hijacking the user's browser window.
```

### Permission Justifications

- **`activeTab`**:
  ```text
  Required to inspect the current active tab's URL/hostname when the user opens the extension popup so the popup can display the target domain and prepare an optional per-origin permission request if the user chooses to fork it.
  ```
- **`cookies`**:
  ```text
  Required to read cookies (including HttpOnly session cookies) strictly for the domain of the active or user-selected tab(s) after the user clicks "Fork This Site" or "Fork Selected" and grants site permission. No cookies are ever read in the background or transmitted to any remote server.
  ```
- **`scripting`**:
  ```text
  Required to run inline, local-only functions (zero remote code) inside the user-selected tab solely on explicit click, either to read `window.localStorage` for Session Bridge sync or to execute same-origin read-only GET requests during the user-triggered IDOR Check.
  ```
- **`storage`**:
  ```text
  Required solely for `chrome.storage.session` (in-memory only, wiped on browser close or 15m TTL) to temporarily hold salted SHA-256 response fingerprints during the dual-identity IDOR Check without saving raw PII or tokens to disk. Note: `storage` triggers zero install-time permission warnings.
  ```
- **`nativeMessaging`**:
  ```text
  Required to pass the user-selected domain's cookies and localStorage locally on-device to the user's installed open-source Rust host (`com.wasabihu.sessfork` / `sessfork-mcp`). This enables Windows Chrome v20 App-Bound Encryption compatibility without insecure disk hooks or closing Chrome.
  ```
- **Host permissions (`optional_host_permissions`: `http://*/*`, `https://*/*`)**:
  ```text
  All host permissions are declared strictly as `optional_host_permissions` rather than upfront `host_permissions`. Developers use `sessfork` with arbitrary self-hosted portals, SaaS dashboards, documentation sites, and local dev servers (`http://localhost`), which cannot be enumerated in advance. Access is requested dynamically per origin (`chrome.permissions.request`) only on explicit user click inside the popup and never runs in the background.
  ```

### Remote Code Question
- **Are you using remote code?** → Select **`No, I am not using Remote code`**
  *(All HTML/CSS/JS runs inside the bundled extension package; `chrome.scripting.executeScript` runs only an inline static function.)*

### Data Usage Declaration (IMPORTANT per Google Chrome Web Store FAQ)
Under Google's User Data FAQ, *"handling" user data includes reading, processing, or storing it strictly locally on the user's device* — never check *"I do not collect or handle any user data"* when reading cookies/localStorage, as automated reviewers flag the mismatch with `"cookies"` + `"nativeMessaging"`.

- **Check ONLY**: **`Authentication information`**
  *(Explanation if asked: strictly scoped to the user-selected site's cookies and `localStorage` auth keys, read only upon explicit click, passed exclusively via local Native Messaging to `~/.sessfork/state.json` on the user's machine; zero remote server collection.)*
- **Leave ALL other checkboxes UNCHECKED** (no personally identifiable financial/payment, health, location, web history tracking, or personal communications).
- **Check ALL THREE Limited Use Certifications**:
  1. I do not sell or transfer user data to third parties, outside of the approved use cases.
  2. I do not use or transfer user data for purposes that are unrelated to my item's single purpose.
  3. I do not use or transfer user data to determine creditworthiness or for lending purposes.

---

## 4. Distribution / Reviewer Notes

Paste into **Notes for reviewers** (Test Instructions):
```text
This extension is a 100% local, MIT open-source developer companion for `sessfork-mcp` (https://github.com/wasabihu/sessfork). No user account, login, API key, or paid subscription is required to test this extension.

How reviewers can verify behavior cleanly:
1. Pure-Browser Zero-CLI Flow (no terminal or native binary needed):
   - Open any http/https page (e.g., https://example.com) and click the extension icon.
   - Notice zero broad host permissions are granted at install time (`optional_host_permissions` only). The "Session Bridge" tab calmly shows "Setup needed", a one-time registration command, and a "Try Pure-Browser IDOR Check (No CLI)" button.
   - Switch to the "IDOR Check" tab and click "1. Capture Identity A". Chrome prompts strictly for that single active site's origin permission.
   - After allowing, the extension discovers/captures same-origin read-only GET endpoints and saves only salted SHA-256 fingerprints in RAM (`chrome.storage.session`, 15m TTL).
   - Click "2a. Test Anonymous" to compare anonymous vs. baseline responses, then click "Download HTML Report" (offline self-contained HTML) or "Wipe RAM Snapshot" to clear immediately. Zero outbound traffic goes to any external/author server.
2. Optional full Session Bridge end-to-end test with the open-source local native host:
   - Install `sessfork-mcp` from https://github.com/wasabihu/sessfork/releases (or `brew install wasabihu/tap/sessfork-mcp` on macOS/Linux).
   - Run: `sessfork-mcp register-host --extension-id <installed-chrome-extension-id>`
   - Re-open the popup on any http/https tab: the status badge turns green ("Connected").
   - Click "Fork This Site": Chrome prompts for per-site permission strictly for that active site. After clicking Allow, only that site's cookies and localStorage are sent over Chrome Native Messaging (`com.wasabihu.sessfork`) to `~/.sessfork/state.json` (mode `0600` on Unix) on the local disk. Zero outbound network requests are made.
```

---

## 5. Post-Approval Sync Checklist (Right After CWS Assigns Extension ID)

Once the Chrome Web Store review passes and assigns the permanent 32-character Extension ID (`CWS_STORE_EXTENSION_ID`):

1. Add `CWS_STORE_EXTENSION_ID` alongside `DEFAULT_EXTENSION_ID` (`eipgnmlpcpmadpbignmifidnbjfmlphm`) and `EDGE_STORE_EXTENSION_ID` (`gfjpmefbcbenccjlmakaalgnmkpbageo`) in:
   - `rust/sessfork-mcp/src/native_host.rs` (`allowed_origins`)
   - `extension/popup.js` (`OFFICIAL_EXT_IDS`)
2. Publish the Chrome Web Store 1-click install badge/link in `README.md`, `README.zh-CN.md`, `extension/README.md`, `install.ps1`, and `install.sh`.
3. Pair with **`v0.4.0`** roadmap (see `docs/v0.4.0-architecture-plan.md` & security audit funnel to `https://wasabihu.github.io/blog/audit/`):
   - Pure-browser Layer 1 **Dual-Identity Read-Only IDOR Quick-Check** tab (zero CLI required on first install, naturally boosting CWS organic installs and reviewer verifiability).
   - Per-domain **TTL Auto-Purge** (`15m / 1h / 4h`) + **Named Profile Vault / `browser_handoff`** over the registered Native Messaging bridge.
