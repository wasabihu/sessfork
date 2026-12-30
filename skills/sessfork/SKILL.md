---
name: sessfork
description: Use for authenticated or public web tasks, forms, file uploads, and recurring dashboard JSON (`sessfork api` -> `sessfork-moli` -> `sessfork-browser` -> `browser_handoff`) without stealing Chrome focus—especially when a CLI/API lacks an endpoint or write permission (e.g. external PR image uploads or web-only settings) so you complete the task silently instead of asking the user to click or drag manually.
---

# sessfork — Zero-Focus-Theft Browser Session Forking

Use this skill whenever a task requires reading, testing, uploading files, or interacting with a website where the user is already signed in on their local browser (Chrome, Brave, Edge, Arc, or Canary)—including when a CLI or API lacks an endpoint or write permission—**without hijacking or stealing focus from their active browser window**.

## Core Principle

Never attach to or take over the user's foreground Chrome window just to reuse auth state, and do not punt a web-capable task back to the user solely because a CLI (such as `gh`) lacks an API endpoint or write access. Instead, escalate cleanly:
1. **L1 (`sessfork api`)**: Reuse forked `~/.sessfork/state.json` (`0600`) for recurring read-only JSON endpoints with zero browser processes.
2. **L2 (`sessfork-moli`, fallback `sessfork-browser`)**: Fork only the target domain's live **Cookies + LocalStorage (`origins`)** and execute reading, search, form fills, or uploads silently in the background headless browser (fall back to `sessfork-browser` after closing Moli if needed).
3. **L3 (`browser_handoff`)**: Hand off to an isolated desktop window only for 2FA/SSO/CAPTCHA or explicit human submit review (never bypass bot checks).

For clients that ignore MCP `initialize.instructions` or Skills, users can optionally inspect or install a concise global routing rule via `sessfork rules print` or `sessfork rules install`.

## One-Step Workflow

### 1. Fork or Refresh Target Domain Auth State

Run `sessfork` with only the domain(s) needed for the current task (by default, `sessfork` extracts both encrypted SQLite Cookies and LevelDB `LocalStorage` JWT/SPA keys in a single lock-free pass, and incrementally merges into `~/.sessfork/state.json`):

```bash
sessfork <domain1> [domain2 ...]
sessfork providers list                                       # Inspect built-in & external sessfork-provider-* plugins
sessfork <domain1> --provider native-host                     # Push sync via Chrome/Edge MV3 extension (Windows v20 / 0 Keychain)
sessfork <domain1> --provider <name> --ttl 3600               # Sync via external sessfork-provider-<name> with 1h TTL cap
sessfork --refresh                                            # Provenance-aware refresh grouped by recorded provider
sessfork profile create <name> --proxy <url> --timezone <IANA> --locale <BCP47>
sessfork <domain1> --vault <name> -p "Profile 4"
sessfork profile create <name> --preset fingerprint-chromium  # Isolated fingerprint-chromium launcher
sessfork profile import                                       # Auto-discover BitBrowser / AdsPower / ShardBrowser (frozen)
sessfork --setup --vault <name>                               # Pin a named/fingerprint profile into MCP
sessfork --setup --packs core --dynamic-packs                 # 10 tools at 5,274 B (~1,319 tk, 5.08x smaller) + on-demand packs & action=call proxy
sessfork --setup --packs triage --deny-packs eval             # 15 tools (~1,909 tk, -71.5%) + guard + JS eval hard-blocked
```

Examples:
```bash
sessfork github.com linear.app
sessfork app.supabase.com --no-cookies                        # Pure JWT/SPA LocalStorage only (skips Keychain)
sessfork x.com --browser brave
sessfork github.com --provider native-host                    # Companion Extension sync (records provider in provenance.json)
sessfork github.com --provider okta-sso --provider-opt profile=corp --ttl 3600
sessfork github.com --vault work -p "Profile 4"
sessfork --refresh                                            # Refresh all saved domains via their recorded providers
```

If `sessfork` is not yet on global `$PATH`, run via `uvx` or from a local source checkout:
```bash
uvx --from git+https://github.com/wasabihu/sessfork.git@v0.8.2 sessfork <domain>
# Or from a local repo root: PYTHONPATH=src python3 -m sessfork <domain>
```

### 2. Zero-Restart Hot Reload & Auto-Sync

After running `sessfork <domain>` or `sessfork --refresh` inside an already-running session:
- On `sessfork-moli`, the next `browser_navigate` automatically detects `state.json` `mtime` changes and hot-reloads credentials without an extra tool call (reporting status and host cookie counts in `- Auth Hint:`).
- On `sessfork-browser` (or when refreshing in-place on the current tab), call `browser_set_storage_state` with `filename` set to the `Hot-reload path` reported by `sessfork --status` (`<real_home>/.sessfork/playwright-output/.sessfork-state.json`), or switch to a named vault in `sessfork-moli` via `browser_tabs(action="new", profile="<name>")`.
- Only ask the user to reload/toggle the MCP server once if it was just added to `mcp_config.json` for the first time (or if an older process started before `--output-dir` returns `outside allowed roots`).

### 3. Operate Silently in Background Headless Browser (Fast Semantic & Form Tools)

Use `sessfork-moli` first for zero-layout reading, targeted lookup, forms, tables, redacted API shape inspection, in-RAM flight recording, and multi-URL scouting (`browser_navigate`, `browser_scout`, `browser_find`, `browser_extract_markdown`, `browser_inspect_forms`, `browser_fill_form`, `browser_extract_table`, `browser_network`, `browser_batch`, `browser_wait_for`, `browser_handoff`, `browser_trace`):
- **Single-turn SPA navigation & extraction**: Pass `waitForAnyText=[...]` / `waitForTextGone="..."` (always include bilingual Chinese/English anchors + sign-in keywords when applicable), `waitUntil="domcontentloaded"` (for ad/image-heavy sites), `timeoutMs=8000`, and `extract="markdown" | "forms" | "table"` directly to `browser_navigate` to collapse `navigate -> wait_for -> extract` into **1 single turn** (`browser_extract_markdown` also auto-falls back from `<main>` to `<body>` when `<main>` has `<40` visible chars).
- **Scout 2..8 URLs concurrently in 1 turn**: Call `browser_scout(urls=[...], timeoutMs=7000, waitUntil="domcontentloaded", extract="forms" | "markdown")` to inspect multiple outreach/directory/dashboard URLs in parallel across temporary tabs (`max(T_load)` instead of `sum(T_load)`), automatically surfacing `- Direct Emails:` (`mailto:`) and `- CAPTCHA Hint:`.
- **Locate buttons/links without reading full snapshots**: Prefer `browser_find(text=..., anyOf=[...], role=...)` — always pass `role` (`"button"`, `"link"`, `"combobox"`, `"tab"`) on text-heavy pages so paragraph matches don't crowd out top results.
- **Inspect & fill multi-field forms & file uploads in 1 turn**: Call `browser_inspect_forms` to get `[ref=fN]` handles, `<select>` options, `[required]`, `- Direct Emails:`, `- CAPTCHA Hint:`, hidden `<input type="file">`, and redacted password fields; then call `browser_fill_form` (supports `text`, `select`, `checkbox`/`radio` with `<label>` fallback, `richtext` CodeMirror/contenteditable, async `combobox` with self-healing `available options: [...]` hint + automatic `Escape` dismissal on mismatch, `--upload-root`-guarded `valueFromFile` with `jsonPointer` / `markdownSection`, `waitAfterMs` for cascading fields, automatic `blur`/`focusout` validation event dispatch, and optional `uploads: [{ ref?, selector?, paths: [...] }]` to attach files atomically in the same call). Keeps `submit=false` by default unless explicitly requested. To register upload directories persistently via CLI without overwriting existing roots, run `sessfork --setup --upload-root <DIR>`.
- **Query tables**: Call `browser_extract_table(filterText=..., maxRows=...)` to get Markdown tables with inline `[Label ref=tN]` row action handles and pagination refs.
- **Inspect SPA APIs & login walls safely (`browser_network`)**: Call `browser_network(filter="api")` to list redacted network calls (static images/CSS/fonts hidden by default; userinfo, auth headers, query tokens, JWTs, and OAuth fragments stripped; HTTP 401/403/429 and HTML-returned-for-XHR tagged with `LOGIN_WALL_HTML`). Pass `requestId="rN"` to inspect a JSON response's 2KB-budgeted structural shape (`$.data.items: array(20)`), redacted auth header names (`authorization (Bearer)`, `x-csrf-token`), matching vault key names (zero secret values), and a copy-ready `CLI Replay Hint` with auto-inferred `--root` & `--pick` (`sessfork api get ...`); pass `clear=true` before an action for a clean capture window.
- **L1 Direct HTTP API (`sessfork api`) — zero-browser replay for recurring read-only dashboards**: For repeated JSON queries on dashboards/SaaS endpoints discovered via `browser_network`, escalate cleanly across `L1 -> L2 -> L3`:
  - **L1 (`sessfork api get/save/run`)**: Runs directly from forked `~/.sessfork/state.json` (or `--vault <name>`) with zero browser processes and zero secret echo into LLM context. Pass `--shape` for a zero-raw-value structural skeleton + suggested `--root`/`--pick`, then use `--header-from-cookie`, `--header-from-ls`, `--root`, `--pick`, `--limit`, and `--format tsv|compact|table|json`. Save parameterized read-only recipes (`sessfork api save <name> "<url_template>" ...`, or POST query payloads with `--allow-write --json-body '{"kw":"{kw}","page":"{page:int}"}'`) into `0600` `api-recipes.json` and replay via `sessfork api run <name> --param ...`. Non-read-only methods (`POST`/`PUT`/`PATCH`/`DELETE`) are blocked unless `--allow-write` is passed explicitly.
  - **Automatic Fallback (`L2 -> L3`)**: If `sessfork api` exits with code `2` (session expired / cross-host login redirect), re-fork (`sessfork <domain>`) or refresh in browser; if it exits with code `3` (WAF / TLS challenge), immediately fall back to L2 (`sessfork-moli` + same-origin `SitePlaybook`) or L3 (`browser_handoff` / fingerprint launcher).
- **Dynamic multi-step macros & file downloads**: Use `browser_wait_for(..., snapshot=true)` to get fresh `[ref=eN]` handles in the same turn, or `browser_batch` with runtime `{ "role": "menuitem", "text": "删除", "nth": 0 }` target resolution (clicks dynamically spawned menus/modals without round-tripping for `ref`), opt-in `"allowNavigation": true` (safely clears stale refs across page transitions), opt-in `"allowMidSubmit": true`, and `wait_for(download=true, time=15)`. If `browser_batch` fails after dispatching a mutating step, it flags `[WRITE_STATE_UNKNOWN]` — inspect state via `browser_snapshot` before retrying and **never** blindly replay write steps. Both HTTP attachment downloads and frontend `blob:`/`data:` CSV exports save automatically into `--output-dir/downloads/` with `- Download Saved: <path> (<bytes> bytes)` receipts.

- **Inspect step history & same-origin hints (`browser_trace` + Site Memory V2)**: `sessfork-moli` buffers the last 128 steps in RAM (`--trace-steps` / `SESSFORK_TRACE_STEPS`) with zero default disk writes, and persists non-secret same-origin site hints in `~/.sessfork/sites/{host}.json` (disabled in `--ephemeral`). Always read the `- Site Hint (local host preset):` header emitted by `browser_navigate` / `browser_tabs`:
  - Replay active `playbooks=[...]` immediately via `browser_batch(playbook="<id>")` instead of repeating exploratory clicks. Repeating non-sensitive, non-destructive multi-step sequences on the same `(host, route)` (`>=2` visits) are also promoted automatically to `auto_<hash>` playbooks (`0-LLM`, zero credential echo).
  - Honor `preferTrustedClick` (`browser_click(..., trusted=true)`), `waitUntil=domcontentloaded`, `preferredProfile=<name>`, `preferMainOnly` (learned automatically from `browser_extract_markdown`), learned `wait` presets (recorded automatically from `browser_navigate` / `browser_wait_for` conditions), and `knownCaptcha` (stop/handoff immediately; never bypass). Notice `browser_navigate` automatically pre-routes `default` context hits to a validated `preferredProfile` when `authWallOnDefault=true` to avoid wasted 401 redirects.
  - When completing a recurring non-credential, non-destructive multi-step flow manually, you can still name it explicitly with `browser_batch(steps=[...], savePlaybook={"id": "...", "name": "..."})` so future clean sessions replay it in 1–2 turns.
  - Call `browser_trace(action="summary")` to review recent redacted steps, network alerts, and full site hints; pass `action="save"` (or `"start"`/`"stop"`) only when you need a `0600` `.jsonl` trace file. When `--guard-destructive` is enabled, destructive clicks/submits and mutating `browser_evaluate` calls fail closed (`BLOCKED: GUARDED_DESTRUCTIVE`) and route to `browser_handoff` for human review (`browser_webmcp_call` mutations require explicit `confirm=true`).
- **Capability Packs & on-demand loading (`--packs` / `--deny-packs` / `--dynamic-packs`)**:
  - **Static Track A (100% client compatible)**: Pass `--packs core` (`4,463 B` / `~1,116 tk`, **`-83.3%` / `6.00×`** smaller than `26,773 B` `full`; `4,434 B` in zero-layout Moli), or presets `minimal` (`core`, 9 tools), `research` (`core,extract`, 13 tools / `~1,608 tk`), `triage` (`core,extract,handoff,guard`, 15 tools / `~1,909 tk`, `-71.5%`), `automation` (`core,forms,batch,handoff`, 16 tools / `~2,081 tk`), or `all` (27 compact tools / `13,591 B`).
  - **Dynamic Track B (`--packs core --dynamic-packs`)**: Starts at **`5,274 B` / `~1,319 tk`** (`-80.3%` / `5.08×` smaller than `full`, 9 core tools + `browser_load_pack`), advertises `capabilities.tools.listChanged = true`, emits `notifications/tools/list_changed` when packs (`extract`, `forms`, `batch`, `network`, `eval`, `handoff`, `trace`, `webmcp`) are enabled/disabled, returns compact 1-line inline parameter cards, AND supports `browser_load_pack(action="call", tool="<name>", arguments={...})` universal proxy so static-catalog MCP hosts that ignore `list_changed` can invoke optional packs without restarting.
  - **Fail-closed `--deny-packs` & startup-immutable `guard`**: `--deny-packs eval` removes `browser_evaluate` / `browser_frames` from `tools/list` AND rejects direct `tools/call` + dynamic `browser_load_pack` (`enable`/`disable`/`call`) attempts fail-closed. The `guard` Policy Pack (`--guard-destructive` / `--packs triage`) is startup-immutable and can never be enabled or disabled by the LLM via `browser_load_pack` (`--packs triage --no-guard-destructive` exits code `2`), and `action="call"` reuses the full `GuardHook` pipeline. Legacy `--toolset core` (`5,106 B`, 9-base) and default `--toolset full` (`26,773 B`, 27 tools with `--layout`/`--cdp-url`/launcher; 26 tools / `26,253 B` in default zero-layout mode, screenshot hidden) remain 100% backward-compatible (cannot be mixed with `--packs`).
- **Pluggable StorageState Providers (`sessfork.provider.v1`)**: `sessfork providers list [--json]` lists built-in (`chrome-local`, `native-host`, `fingerprint-vendor`, `file-import`) and discovered external `sessfork-provider-<name>` binaries (`~/.sessfork/providers/` `0700` or absolute `PATH`, non-symlink, non-group/world-writable). Providers write only to a pre-created `0600` `O_NOFOLLOW` staging file (`<= 16 MiB`); the coordinator enforces zero-secret-echo scanning, defense-in-depth domain re-filtering (`POLICY_BLOCKED` on 100%-foreign output), TTL clamping (`<= 7d`), and sibling `0600` `provenance.json` recording while keeping `state.json` pure Playwright `{cookies, origins}`.
- **2-phase non-blocking human takeover & prefilled review (`browser_handoff`)**: Use `browser_handoff` when an authenticated flow hits 2FA/SSO/CAPTCHA **or** when you want the user to visually verify a prefilled form and manually click Submit:
  1. Call `browser_handoff(action="start", reason="...", fields=[...], uploads=[...], carryDomState=true, replaceExisting=true)` — opens a temporary isolated `0700` `--user-data-dir` desktop window on the exact URL without touching the user's primary Chrome profile (automatically reaps closed handoff windows; up to 4 concurrent handoff windows are supported so concurrent conversations never close each other's popups — `replaceExisting=true` only replaces a handoff bound to the same tab, or the one explicit `handoffId` you pass; never cancel or replace a `handoffId` you did not start). If `fields`/`uploads` or `carryDomState=true` are supplied (including `--upload-root`-validated `valueFromFile` pointers, `waitAfterMs`, dirty non-secret DOM inputs, and `eN`/`fN` refs), they are prefilled, attached, and scrolled to Submit automatically (**never** clicks Submit automatically).
  2. Stop and ask the user to complete manual verification or review and click Submit in that isolated window (**never** attempt to solve or bypass CAPTCHAs/bot checks; if login redirected first, call `browser_handoff(action="fill", handoffId="ho_...", fields=..., uploads=...)` after sign-in).
  3. After the user confirms completion, call `browser_handoff(action="complete", handoffId="ho_...", persist=true)` to return domain-scoped Cookies + `localStorage` back into headless Moli with zero secret echo and immediately inspect the resulting page. Use `action="cancel"` to discard and close cleanly.

- **Dual-engine smart routing (`sessfork --engine dual`)**: If both `sessfork-moli` (managed Rust Moli headless browser) and `sessfork-browser` (`chrome-headless-shell`) are configured, prefer `sessfork-moli` first for fast DOM-first reading, research, and multi-context workloads (4.4x faster, 68.6% less RAM, 12.7 MB idle). If a site fails due to anti-bot checks or unsupported browser features on Moli, call `sessfork-moli`'s `browser_close` immediately so Moli frees its tab memory right away (with `sessfork-mcp`'s 5-minute idle auto-reaper acting as automatic safety net), then fall back to `sessfork-browser` (Chrome stays unloaded at 0 MB until called). Also call `sessfork-moli`'s `browser_close` after finishing a heavy SPA session.
- Note: Chromium batches `LocalStorage` flushes to disk every ~5 seconds; if the user *just* signed in a second ago and a token is missing, wait 5 seconds and re-run `sessfork <domain>` + `browser_set_storage_state`.
- macOS headless crash recovery: `sessfork --setup` automatically pins Playwright's `chrome-headless-shell` via `--executable-path` on macOS so multi-origin `storageState` files do not hit system Chrome's `Mach rendezvous failed` crash. If `sessfork-browser` fails with `Target page, context or browser has been closed`, run `npx -y playwright-core install chromium-headless-shell && sessfork --setup`, verify with `sessfork --status`, and ask the user to reload `sessfork-browser` once.

## Security Guardrails

1. **Least Privilege**: Always pass explicit `<domain>` names (never pass `--all-domains` unless the user explicitly asks for it).
2. **Zero Secret Leakage**: NEVER run `cat`, `head`, or `view_file` on `~/.sessfork/state.json`, `~/.sessfork/playwright-output/.sessfork-state.json`, `~/.sessfork/.staging/*`, or `~/.sessfork/keys.json`, and NEVER call `browser_storage_state`, `browser_cookie_list`, `browser_cookie_get`, `browser_localstorage_list`, `browser_localstorage_get`, `browser_sessionstorage_list`, or `browser_sessionstorage_get` or echo raw cookie/token values into chat or logs (`browser_set_storage_state` is safe because it only loads from disk and never echoes secrets). Use `sessfork --status` or `sessfork providers list` to inspect active counts and provider provenance safely.
3. **No Silent Key Caching**: Never pass `--cache-key` unless the user explicitly asks for it; it persists the derived cookie key on disk and weakens Keychain protection. If the user wants it removed, run `sessfork --purge-keys`.
