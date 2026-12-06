---
name: sessfork
description: Fork live Chrome login sessions (both SQLite HttpOnly Cookies and LevelDB LocalStorage JWT/SPA state) into a background headless Playwright MCP browser (`sessfork-browser`) so you can browse authenticated sites without stealing or interrupting the user's foreground Chrome window focus.
---

# sessfork — Zero-Focus-Theft Browser Session Forking

Use this skill whenever a task requires reading, testing, or interacting with a website where the user is already signed in on their local browser (Chrome, Brave, Edge, Arc, or Canary), **without hijacking or stealing focus from their active browser window**.

## Core Principle

Never attach to or take over the user's foreground Chrome window just to reuse auth state. Instead:
1. Fork the target domain's live **Cookies + LocalStorage (`origins`)** into `~/.sessfork/state.json` (`0600`).
2. Drive the background headless `sessfork-browser` MCP server (`@playwright/mcp --headless`).

## One-Step Workflow

### 1. Fork or Refresh Target Domain Auth State

Run `sessfork` with only the domain(s) needed for the current task (by default, `sessfork` extracts both encrypted SQLite Cookies and LevelDB `LocalStorage` JWT/SPA keys in a single lock-free pass, and incrementally merges into `~/.sessfork/state.json`):

```bash
sessfork <domain1> [domain2 ...]
sessfork --refresh                        # Re-fork all domains currently saved in state.json
sessfork profile create <name> --proxy <url> --timezone <IANA> --locale <BCP47>
sessfork <domain1> --vault <name> -p "Profile 4"
```

Examples:
```bash
sessfork github.com linear.app
sessfork app.supabase.com --no-cookies    # Pure JWT/SPA LocalStorage only (skips Keychain)
sessfork x.com --browser brave
sessfork github.com --vault work -p "Profile 4"
sessfork --refresh                        # Refresh all existing saved domains in one pass
```

If `sessfork` is not yet on global `$PATH`, run via `uvx` or from a local source checkout:
```bash
uvx --from git+https://github.com/wasabihu/sessfork.git@v0.4.0 sessfork <domain>
# Or from a local repo root: PYTHONPATH=src python3 -m sessfork <domain>
```

### 2. Zero-Restart Hot Reload into Running `sessfork-browser`

After running `sessfork <domain>` or `sessfork --refresh` inside an already-running session, hot-reload the updated auth state straight into `sessfork-browser`'s live memory (~5ms) without asking the user to restart MCP:

1. Call `sessfork-browser`'s `browser_set_storage_state` tool with `filename` set to the `Hot-reload path` reported by `sessfork --status` (i.e. `<real_home>/.sessfork/playwright-output/.sessfork-state.json`), or switch to a named vault in `sessfork-moli` via `browser_tabs(action="new", profile="<name>")`.
2. Only ask the user to reload/toggle `sessfork-browser` once if `sessfork-browser` was just added to `mcp_config.json` for the first time (or if an older `sessfork-browser` process started before `--output-dir` was configured returns `outside allowed roots`).

### 3. Operate Silently in Background Headless Browser (and Human Handoff for 2FA)

Use the `sessfork-browser` / `sessfork-moli` MCP tools (`browser_navigate`, `browser_snapshot`, `browser_click`, `browser_type`, `browser_take_screenshot`, `browser_tabs`, `browser_handoff`) to execute the web workflow in the background.

- **2-phase non-blocking human takeover (`browser_handoff`)**: When an authenticated flow hits 2FA, SSO approval, or a human verification check that requires manual user input:
  1. Call `browser_handoff(action="start", reason="...")` — opens a temporary isolated `0700` `--user-data-dir` desktop window on the exact URL without touching the user's primary Chrome profile.
  2. Stop and ask the user to complete verification/login manually in that isolated window (**never** attempt to solve or bypass CAPTCHAs/bot checks).
  3. After the user confirms completion, call `browser_handoff(action="complete", handoffId="ho_...", persist=true)` to return domain-scoped Cookies + `localStorage` back into headless Moli with zero secret echo. Use `action="cancel"` to discard and close cleanly.

- **Dual-engine smart routing (`sessfork --engine dual`)**: If both `sessfork-moli` (managed Rust Moli headless browser) and `sessfork-browser` (`chrome-headless-shell`) are configured, prefer `sessfork-moli` first for fast DOM-first reading, research, and multi-context workloads (4.4x faster, 68.6% less RAM, 12.7 MB idle). If a site fails due to anti-bot checks or unsupported browser features on Moli, call `sessfork-moli`'s `browser_close` immediately so Moli frees its tab memory right away (with `sessfork-mcp`'s 5-minute idle auto-reaper acting as automatic safety net), then fall back to `sessfork-browser` (Chrome stays unloaded at 0 MB until called). Also call `sessfork-moli`'s `browser_close` after finishing a heavy SPA session.
- Note: Chromium batches `LocalStorage` flushes to disk every ~5 seconds; if the user *just* signed in a second ago and a token is missing, wait 5 seconds and re-run `sessfork <domain>` + `browser_set_storage_state`.
- macOS headless crash recovery: `sessfork --setup` automatically pins Playwright's `chrome-headless-shell` via `--executable-path` on macOS so multi-origin `storageState` files do not hit system Chrome's `Mach rendezvous failed` crash. If `sessfork-browser` fails with `Target page, context or browser has been closed`, run `npx -y playwright-core install chromium-headless-shell && sessfork --setup`, verify with `sessfork --status`, and ask the user to reload `sessfork-browser` once.

## Security Guardrails

1. **Least Privilege**: Always pass explicit `<domain>` names (never pass `--all-domains` unless the user explicitly asks for it).
2. **Zero Secret Leakage**: NEVER run `cat`, `head`, or `view_file` on `~/.sessfork/state.json`, `~/.sessfork/playwright-output/.sessfork-state.json`, or `~/.sessfork/keys.json`, and NEVER call `browser_storage_state`, `browser_cookie_list`, `browser_cookie_get`, `browser_localstorage_list`, `browser_localstorage_get`, `browser_sessionstorage_list`, or `browser_sessionstorage_get` or echo raw cookie/token values into chat or logs (`browser_set_storage_state` is safe because it only loads from disk and never echoes secrets). Use `sessfork --status` to inspect active counts safely.
3. **No Silent Key Caching**: Never pass `--cache-key` unless the user explicitly asks for it; it persists the derived cookie key on disk and weakens Keychain protection. If the user wants it removed, run `sessfork --purge-keys`.
