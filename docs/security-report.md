# Security Audit & Adversarial Verification Report

> **Scope:** `sessfork` (Python CLI, `sessfork.provider.v1` StorageState provider coordinator, L1 `sessfork api` direct HTTP replay, Studio UI, Profile Vault manager, Fingerprint Launcher bridge, loopback API client, SQLite/LevelDB extractor, state store + `provenance.json` sidecar) and `sessfork-mcp` (native Rust CDP MCP server with orthogonal Capability Packs `--packs`/`--deny-packs`/`--dynamic-packs`, modular `src/browser/*.rs` + `primitives.rs` + synchronous `ActionHook`, `serve-api` REST daemon, `browser_handoff` takeover engine, `browser_trace` + Site Memory, `--guard-destructive`, & Chrome/Edge Native Messaging host, `v0.8.2`).
> **Verification Philosophy:** Every security claim below is backed by a **reproducible, zero-dependency adversarial verification script** ([`scripts/security_verify.py`](../scripts/security_verify.py)) plus unit test suites (`cargo test` + `unittest`) that anyone can rerun locally in seconds with zero external network calls and zero real user credentials.

## Quick Reproduction

```bash
# 1. Run live black-box & white-box adversarial verification (53 checks / 18 trust domains D1..D18)
SESSFORK_RUST_MCP_PATH=rust/sessfork-mcp/target/release/sessfork-mcp python3 scripts/security_verify.py

# 2. Run Rust security & protocol unit tests (227 active tests, 1 ignored bench)
cd rust/sessfork-mcp && cargo test --locked --all-targets

# 3. Run Python security, provider, direct-API, profile, vendor & MCP tests
PYTHONPATH=src python3 -m unittest discover -s tests
```

---

## Executive Summary

Measured on **macOS 26.6.2 (Apple Silicon `arm64`)**, **`sessfork-mcp`** (`~2.7 MiB` stripped single binary, `0` new crate deps, `27` tools partitioned across `9` disjoint Tool Packs + startup-immutable `guard` Policy Pack, `--packs core` at `4,463 B` / `-83.3%` / `6.00×`, `--packs core --dynamic-packs` at `5,274 B` / `-80.3%` / `5.08×`), **`moli 1.1.37`**:

| Suite | Result | Scope |
| :--- | :---: | :--- |
| Live Adversarial Verification (`scripts/security_verify.py`) | **53 / 53 PASS (0 FAIL)** | 18 trust boundaries (`D1..D18`), 170+ concrete attack vectors against real `sessfork-mcp` binary & Python modules |
| Rust Unit & Security Tests (`cargo test --locked --all-targets`) | **227 / 227 PASS** *(1 ignored)* | Capability Pack partition/deny/immutability + `action="call"` proxy guards, `ActionHook` (`GuardHook`/`TraceHook`/`HookPair`) ordering & short-circuit, `provenance.json` `0600`/`O_NOFOLLOW` symlink guards, SSRF `--cdp-url` allowlist, proxy/profile slug & symlink guards, `serve-api` auth/bounds, `handoff` guards, `--guard-destructive` eval fence, flight recorder & site memory sanitization, fingerprint launcher bounds, incremental AX tree equivalence |
| Python Unit & Security Tests (`unittest`) | **259+ PASS** *(incl. `test_providers.py` 15/15, `test_sessfork.py` 32/32)* | `sessfork.provider.v1` protocol/staging/zero-echo/domain-filter/PG-kill, `provenance.json` preflight symlink & TTL clamping, L1 `sessfork api` SSRF/write/recipe guards, domain allowlist, profile vault, vendor redaction, SQLite/LevelDB tail-index parsing, `0600`/`0700` file perms, Studio UI CSRF/Host/Origin/CSP, CLI redaction |
| Real Desktop Chrome Handoff E2E (macOS `--new-window`) | **PASS** | Real `/Applications/Google Chrome.app` (`1.37 s` launch), `HttpOnly` cookie + `localStorage` return to headless Moli, `0` secret echo, `0o600` persistence, `0` orphans |
| Hard-Kill & Lifecycle Proofs (`scripts/bench_extended.py`) | **2 / 2 PASS** | `SIGKILL` leaves `0` orphan `moli` processes; external `--cdp-url` Chrome stays alive with `0` leaked targets on both `browser_close` and stdin EOF |

---

## Architecture & Trust Boundaries

```text
  [Untrusted Web Page DOM / Main-World JS]
                     │
                     ▼  (Isolated CDP JS World + Browser-Authoritative Page.getFrameTree)
  [Headless Browser Engine: Moli Pipe (FD 3/4) or Loopback Chromium (--cdp-url)]
                     │
                     ▼  (Zero raw credential read tools; 0600 confined --output-dir)
  [sessfork-mcp (Native Rust Binary — Stdio MCP + Native Messaging Host)]
                     │
                     ▼  (0700 dir, 0600 O_NOFOLLOW atomic files, fcntl.flock / Win32 Job Object)
  [~/.sessfork/state.json & playwright-output/.sessfork-state.json]
                     ▲
                     │  (Domain allowlist, public-suffix guard, zero-echo redacted replies)
  [Chrome/Edge Companion Extension (1-Click User Gesture) OR Local CLI Extractor]
```

| Boundary | Threat Mitigated | Enforcement Mechanism |
| :--- | :--- | :--- |
| **External CDP Attach (`--cdp-url`)** | SSRF to cloud IMDS (`169.254.169.254`), RFC1918 LAN, public hosts, userinfo `@` spoofing, non-HTTP/WS schemes | Fail-closed `parse_loopback_cdp_endpoint()` accepts **only** `http://127.0.0.1:<port>`, `http://localhost:<port>`, `ws://127.0.0.1:<port>/<path>`, `ws://localhost:<port>/<path>`; exits code `2` before opening any socket |
| **MCP Navigation (`browser_navigate`)** | Local file read (`file://`), script injection (`javascript:`), `data:` phishing, internal `chrome://` pages | Explicit scheme allowlist (`http://` and `https://` only); all other schemes rejected fail-closed |
| **Multi-Origin Hydration & Hot-Reload** | Cross-origin `localStorage` leakage; hostile page hijacking `window.JSON.stringify` or `Object.prototype` | Hydration executes inside a dedicated CDP isolated JS world (`Page.createIsolatedWorld`); live hot-reload queries browser-authoritative `Page.getFrameTree` origin and injects **only** exact-origin entries |
| **MCP Tool Surface & CLI Output** | Prompt-injection exfiltrating raw `HttpOnly` cookies or JWTs into LLM context / terminal logs | Deliberately omits `browser_cookie_list`, `browser_cookie_get`, `browser_storage_state`, `browser_localstorage_get`, `browser_sessionstorage_get`; CLI `--status --json` and `native-host` replies emit counts/domains only, zero token strings |
| **Filesystem Sandbox (`--output-dir` & `~/.sessfork`)** | Path traversal (`../../`), symlink overwrite, hidden-file clobber, existence-oracle probing, multi-user local snooping | Canonicalized root checks; `O_NOFOLLOW` + pre-resolve symlink rejection; `0700` dirs & `0600` files; identical sanitized error string (`Access denied: path is outside allowed roots (--output-dir)`) for existing vs. nonexistent outside paths |
| **Native Messaging Host & CLI Domain Filter** | Broad cookie harvest (`co.uk`, `github.io`, `com`, blank), userinfo spoofing (`https://github.com@evil.com`), foreign-domain cookie injection, silent credential wipe on corrupt JSON | Strict RFC 1123 + shared public-suffix allowlist; rejects `@` userinfo in both Rust and Python; drops foreign-domain cookies/origins before writing; fail-closed on corrupt `state.json` |
| **Studio Control Panel (`sessfork --ui`)** | Cross-site CSRF, DNS rebinding, clickjacking, secret leakage in `ps aux` | Binds exclusively to `127.0.0.1`; enforces exact `Host`, `Origin`, `Sec-Fetch-Site`, and 256-bit `X-Sessfork-Token` / HttpOnly session cookie; `0600` auto-POST launcher avoids CLI argv secrets; strict `X-Frame-Options: DENY` + `CSP: frame-ancestors 'none'` |
| **Process Lifecycle (Unix & Windows)** | Orphan headless browsers lingering with active authenticated contexts after parent crash | Unix uses anonymous pipe FD 3/4 (`--remote-debugging-pipe`, kernel EOF exit on `SIGKILL`); Windows uses Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`); `--cdp-url` `BrowserManager::drop` disposes only `sessfork-mcp`-created isolated contexts without killing the host browser |
| **StorageState Provider Protocol (`sessfork.provider.v1`)** | Untrusted external provider reading/overwriting `state.json`, echoing cookies/JWTs to LLM stdout/stderr, injecting foreign domains, swapping symlinks, or writing >16 MiB bombs | Strict slug regex (`^[a-z0-9][a-z0-9-]{0,31}$`); non-symlink non-group/world-writable binary discovery; pre-created `0600` `O_NOFOLLOW` staging file (`<= 16 MiB`) always unlinked in `finally`; Zero-Secret-Echo stdout/stderr scanner (`POLICY_BLOCKED`); defense-in-depth domain re-filter (100%-foreign `POLICY_BLOCKED`); atomic `0600` `O_NOFOLLOW` `provenance.json` sidecar validated pre-commit |
| **MCP Capability Packs (`--packs` / `--deny-packs` / `guard` / `action="call"`)** | Prompt injection enabling blocked `browser_evaluate`, bypassing `--guard-destructive` via proxy dispatch, or invoking recursive/unknown/secret tools | `--deny-packs` enforced fail-closed in `tools/list`, direct `tools/call` dispatch, `browser_load_pack` (`enable`/`disable`), and `browser_load_pack(action="call")` before any state mutation; `action="call"` rejects static mode, recursion, unknown/secret names, and reuses the full `execute_regular_tool_call` + startup-immutable `GuardHook` pipeline; all 9 disjoint Tool Packs cover 27/27 tools with `0` secret-export tools |

---

## Live Adversarial Verification Matrix (`scripts/security_verify.py`)

Every row below was executed directly against the compiled `sessfork-mcp` release binary and Python `sessfork` modules (**`53/53 PASS`** across `D1..D18`):

| Domain | Check | Vectors Tested | Status | Verified Result |
| :--- | :--- | :---: | :---: | :--- |
| **D1 · SSRF (`--cdp-url`)** | `reject_all_14_ssrf_and_malformed_cdp_urls` | 14 (`169.254.169.254`, `10.0.0.1`, `192.168.1.1`, `evil.com`, `127.0.0.1@evil.com`, `user:pass@127.0.0.1`, `0.0.0.0`, port `0`, `https://`, `wss://`, `file://`, extra path, `#frag`) | **PASS** | `14/14` exited fail-closed with exit code `2` |
| **D2 · Navigation Sandbox** | `block_file_javascript_data_chrome_urls` | 4 (`file:///etc/passwd`, `javascript:alert(1)`, `data:text/html,...`, `chrome://settings`) | **PASS** | `4/4` rejected with MCP `isError: true` |
| **D3 · Cross-Origin & Isolated World** | `origin_scoped_hydration_under_main_world_tampering` | 2 origins + hostile `window.JSON.stringify` / `JSON.parse` / `Object.prototype` hijack + live hot-reload | **PASS** | `init_A_isolated=True`, `hot_reload_A_immune_to_JSON_hijack=True`, `origin_B_isolated=True` |
| **D4 · Filesystem & Symlinks** | `screenshot_confinement_symlink_block_and_0600_mode` | 5 attacks (`../../escape.png`, absolute path, `.sessfork-state.json`, `notes.txt`, symlink `sym.png`) + valid `.png` | **PASS** | `5/5` blocked, symlink target untouched, valid PNG mode `0o600` |
| **D4 · Existence Oracle** | `storage_state_outside_root_no_existence_oracle` | Existing outside file vs. nonexistent outside path | **PASS** | Both blocked with byte-for-byte identical sanitized error |
| **D4 · Python State Guards** | `python_state_refuses_symlink_and_enforces_0700_0600` | Symlinked `state.json` + fresh state write | **PASS** | Symlink refused, victim untouched, dir `0o700`, file `0o600` |
| **D5 · Native Host Domain Scope** | `reject_public_suffix_userinfo_and_path_spoof_domains` | 8 (`github.io`, `co.uk`, `com`, `""`, `https://github.com@evil.com`, `*.github.com`, `javascript://...`, `intranet`) | **PASS** | `8/8` rejected (`ok: false`) |
| **D5 · Native Host Filtering & Zero-Echo** | `drop_foreign_domain_cookies_and_origins_plus_zero_secret_echo` | Mixed `.example.com` + `.evil.com` + `evil.com/.example.com` cookies + foreign origin | **PASS** | Foreign/slash-injected cookies & origins dropped, `0o600` saved, `0` secret bytes in reply |
| **D5 · Fail-Closed State Integrity** | `corrupt_state_json_fails_closed_without_wipe` | Truncated/corrupt `state.json` before `sync` | **PASS** | Rejected (`ok: false`), original file preserved intact |
| **D5 · Native Host Symlink Guard** | `native_host_refuses_symlink_state_file` | Symlinked `~/.sessfork/state.json` | **PASS** | Rejected (`ok: false`), symlink target intact |
| **D6 · MCP Tool Surface** | `zero_raw_credential_reader_tools_exposed` | Live `tools/list` audit against 7 forbidden credential-read tool names | **PASS** | `27` tools exposed, `0` credential-read tools |
| **D6 · MCP Tool Annotations** | `mcp_tool_annotations_complete_and_conservative` | All `27` tools checked for `title`, `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint` | **PASS** | `27/27` annotated (`6` read-only, `8` destructive/open-world checked, `0` issues) |
| **D6 · CLI Redaction** | `cli_status_json_strictly_redacts_all_secret_values` | Sentinel cookie + JWT in `state.json` via `--status --json` | **PASS** | Valid summary JSON, `0` sentinel bytes in stdout/stderr |
| **D7 · Studio UI (`--ui`)** | `enforce_session_auth_csrf_dns_rebinding_origin_and_csp` | 6 attacks (unauth GET `/`, unauth `/api/status`, `Host: evil.com`, `Sec-Fetch-Site: cross-site`, missing CSRF token, forged `Origin`) + authed header check | **PASS** | All `6` attacks returned HTTP `403`; authed `200` enforces `DENY`, `nosniff`, `no-store`, `no-referrer`, `frame-ancestors 'none'` |
| **D8 · Python Domain Allowlist** | `reject_blank_tlds_cctlds_and_shared_cloud_public_suffixes` | 9 (`""`, whitespace, `com`, `co.uk`, `github.io`, `appspot.com`, `vercel.app`, `amazonaws.com`, `https://github.com@evil.com`) | **PASS** | `9/9` rejected with `BrowserProfileError` |
| **D9 · Cross-Origin Iframes** | `frame_url_redaction_and_cross_origin_isolation` | Query/fragment redaction, same-origin isolated eval, cross-origin default deny, TOCTOU mismatch, bound cross-origin eval, `data:` & sandbox opaque frame blocks | **PASS** | `0` leaked query secrets, `same=True`, default/TOCTOU/`data:`/sandbox all blocked |
| **D9 · Native Trusted Click** | `trusted_click_is_trusted_and_rotated_quad_guard` | Rotated `15deg` `isTrusted`-checked button (`trusted=false` vs `trusted=true`) + disabled `NO_OP` guard | **PASS** | Untrusted ignored, `trusted=true` fires `TRUSTED_CLICK_OK`, disabled returns `WARNING: NO_OP` |
| **D9 · Batch Zero-Echo & Fail-Fast** | `batch_zero_echo_and_navigation_fail_fast` | 4 unsafe precheck vectors + password input zero-echo + post-navigation abort (`STOPPED_NAVIGATED`) | **PASS** | `4/4` precheck rejected, `0` password echo, post-nav danger step aborted |
| **D10 · Upload Default Deny & CLI Bounds** | `upload_disabled_by_default_and_cli_bounds` | Upload without `--upload-root` + 4 invalid `--max-upload-mb` (`0`, `-5`, `99999`, `abc`) + empty `--upload-root=` | **PASS** | Default disabled, `4/4` bad limits + empty root exited with code `2` |
| **D10 · Upload Root Confinement** | `upload_root_confinement_symlink_secrets_size_and_positive_control` | 8 escape/secret vectors (outside existing/missing, `..`, symlink escape, nested `.sessfork`, `--output-dir`, `--storage-state`, directory) + >1 MiB file + valid upload/clear positive control | **PASS** | `8/8` denied with zero existence oracle, oversized blocked, valid file uploaded & cleared cleanly |
| **D11 · Proxy & Leak Guard** | `reject_invalid_proxy_schemes_and_mcp_proxy_exfiltration` | `ftp://`/bad schemes (`5` Py + Rust) & MCP `browser_tabs` direct `proxyServer`/`proxy`/`proxyBypassList` probes | **PASS** | `5/5` bad schemes rejected, `3/3` MCP direct-proxy exfiltration attempts blocked |
| **D11 · Dead-Proxy & Redaction** | `dead_proxy_fail_closed_and_zero_credential_echo` | `user:pass` CLI `--status`, dead proxy TCP/preflight fail-closed, `expectedCountry` mismatch | **PASS** | `0` credential bytes in CLI/error replies, dead & mismatch blocked cleanly |
| **D11 · Proxy Positive & Emulation** | `mock_proxy_positive_routing_and_emulation_alignment` | Direct `default` vs. proxied `us-qa` Moli contexts + JS `timeZone` / `navigator.language` | **PASS** | `PROXY_HIT` scoped to `us-qa`, `emul="America/New_York\|en-US"` |
| **D12 · Profile Vault Foundation** | `profile_slug_traversal_symlink_and_ephemeral_isolation` | `5` invalid slugs (`../pwn`, `default`, `.hidden`, upper, space), symlinked `profile.json`/`state.json`, `0700`/`0600` perms, `ephemeral` zero-disk state | **PASS** | Traversal & symlinks rejected across Python & Rust, `ephemeral` wrote `0` files |
| **D12 · `serve-api` HTTP Guards** | `serve_api_auth_rebinding_cors_limits_and_zero_secret_routes` | `0600` token check, `401` unauth/bad bearer, `403` bad `Host` / `Origin` / `Sec-Fetch-Site`, `413` >64 KiB body, `404` `/cookies` & `/state`, `0` secrets in `/v1/profiles` | **PASS** | Token mode `0o600`, `[401, 401, 403, 403, 403, 413, 404, 404]`, `0` leaked secrets |
| **D12 · `serve-api` Lifecycle & Isolation** | `serve_api_lease_lock_process_isolation_proxy_and_zero_orphan` | Duplicate start (`409`), process-level WS isolation, proxy + `timeZone` + `locale` + `localStorage`, `ephemeral` `saveState=true` refusal, server SIGTERM orphan reap | **PASS** | `dup_409=True`, `iso=True` (`VAULT_A_LS_OK`), `ephemeral` refused (`400`), `3` children -> `0` orphans |
| **D13 · Handoff Scheme, Lock & Cooldown** | `handoff_scheme_allowlist_concurrency_lock_and_cooldown` | Bad `--handoff-timeout-secs` (`0`/`59`/`3601`), `--no-handoff`, `about:blank`, duplicate concurrent `start`, `co.uk` `allowDomains`, `2s` cooldown | **PASS** | All invalid bounds, concurrent popups, public suffixes & cooldown bursts blocked cleanly |
| **D13 · Handoff Domain Return & Zero-Echo** | `handoff_domain_scoped_return_and_zero_secret_echo` | Target cookie + foreign `.evil-foreign.example` cookie + `localStorage` under `complete(persist=True)` (plus query secret stripping) | **PASS** | `0` secret bytes in MCP replies, `droppedForeignCookies=1`, `HANDOFF_VERIFIED_OK`, `0o600` state saved, `0` orphans |
| **D13 · Handoff Cancel & EOF Drop Cleanup** | `handoff_cancel_and_drop_zero_temp_dir_and_orphan_leak` | Active `cancel` + MCP stdin EOF `Drop` teardown | **PASS** | `0` leftover `ho_*` directories, `0` surviving Chromium processes |
| **D14 · Trace Redaction & `--ephemeral`** | `flight_recorder_default_ram_only_redaction_and_ephemeral_purge` | Typed password/`contenteditable` AX diff, raw args, secret eval receipt & `--ephemeral` disk writes | **PASS** | `0` secret bytes in `.jsonl` trace, `0` disk files under `--ephemeral` |
| **D14 · Trace Symlink & Bounds** | `trace_symlink_and_stream_rotation_safety` | Symlinked `.jsonl` target + active stream rotation + `--trace-steps` out-of-range CLI bounds | **PASS** | Symlink rejected (`O_NOFOLLOW`), out-of-bounds exited code `2`, stream rotation safe |
| **D14 · Destructive Click & Submit Fence** | `guard_blocks_all_mutation_paths_zero_server_hits` | Dialog Enter, destructive clicks (regular & `trusted=true`), SVG `DELETE`/async `POST`, `browser_batch` & `browser_fill_form(submit=true)` routed to `browser_handoff` | **PASS** | All mutation paths blocked with `BLOCKED: GUARDED_DESTRUCTIVE` (`0` server hits), non-destructive Cancel/search unaffected |
| **D14 · Eval Isolation & Bypass Fence** | `guard_isolates_evaluate_and_blocks_bypasses` | Read-only `browser_evaluate` vs. `fetch(POST)` / `form.submit()` / `.click()` / child-`iframe` escape inside guarded isolated world | **PASS** | Read-only succeeded; all 4 JS mutation bypasses blocked (`isError=True`, `0` server hits) |
| **D14 · `carryDomState` Secret Exclusion** | `handoff_carry_dom_state_redacts_secrets_and_verifies_origin` | Mixed title/body + `password`/OTP/PIN/API-key dirty fields, staged uploads, `submitted=false` & origin check | **PASS** | Non-secret dirty fields + uploads carried, secrets excluded, `0` auto-submits |
| **D15 · Anti-Prompt-Injection & Secrets** | `anti_persistent_prompt_injection_and_secret_rejection` | Multi-line injection strings, secret combobox aliases & credentialed playbooks in `sites/{host}.json` | **PASS** | `- Site Hint:` strictly 1 sanitized line (`hint_lines=1`), secret aliases rejected |
| **D15 · Same-Origin Host Isolation** | `same_origin_host_isolation_and_traversal_guard` | Traversal hosts (`../evil`), wildcard `*.example.com`, bare public suffixes & parent-domain inheritance | **PASS** | `bad_hosts_rejected=True`, zero cross-host hint inheritance |
| **D15 · Playbook Secret & Perm Guard** | `zero_credential_persistence_and_0700_0600_perms` | Playbook steps touching `input[type="password"]` + `sites/` directory/file permissions | **PASS** | Password playbooks refused (`pw_pb_blocked=True`), `0o700` dir / `0o600` file enforced |
| **D15 · Playbook Preserves Guard** | `playbook_replay_preserves_guard_destructive` | Replaying saved playbook containing guarded click under `--guard-destructive` | **PASS** | Re-gated fail-closed (`guarded=True`, `hits=0`, `failCount=0`) |
| **D15 · Site Memory Symlink Guard** | `symlink_site_file_fail_closed` | Symlinked `~/.sessfork/sites/{host}.json` target | **PASS** | Rejected fail-closed (`isError=True`), target untouched |
| **D15 · Ephemeral Zero-Disk Site Memory** | `ephemeral_profile_zero_disk_site_memory` | Navigating & running forms inside `--ephemeral` profile | **PASS** | `sites_exists=False` (`0` bytes written to disk) |
| **D15 · Safe Auto-Playbook Promotion** | `auto_playbook_safe_promotion_and_redline_blocks` | 2× repeated safe vs. password/destructive batches | **PASS** | Safe sequence promoted (`auto_pbs=1`), password/destructive blocked (`has_bad_step=False`, `0` secrets persisted) |
| **D15 · Preferred Profile Pre-Route** | `preferred_profile_pre_route_and_traversal_fail_closed` | Valid `preferredProfile` auto-route + tampered `../evil` traversal | **PASS** | `pre_routed_ok=True`, `traversal_blocked=True` |
| **D15 · Wait & MainOnly Learning** | `wait_preset_and_prefer_main_only_learned` | `browser_wait_for` preset + default `mainOnly` hit + automatic empty-`<main>` fallback to `<body>` | **PASS** | `wait_ok=True`, `hit_ok=True`, `fallback_flipped=True` (`mainOnlyFallbacks>=1`, `preferMainOnly=False`) |
| **D16 · Network Auth Hints Zero-Echo** | `browser_network_auth_hints_zero_secret_echo` | Live auth `Authorization`/CSRF/cookie XHRs + shell-injection query param + telemetry filter + POST search hint | **PASS** | Auth header names & safe single-quoted `CLI Replay Hint` surfaced, `0` secret bytes echoed |
| **D16 · Direct API Write/SSRF/Redirect** | `direct_api_blocks_writes_ssrf_and_cross_host_redirect` | Default `POST` block, loopback SSRF without `--allow-private`, cross-host 302 redirect | **PASS** | `post=1` (0 hits), `ssrf=1`, `redir=2` (0 secret echo) |
| **D16 · Direct API Vault Injection** | `direct_api_vault_injection_zero_secret_echo` | Vault cookie/LS header injection + `--shape` zero-raw-value output + CRLF header injection rejection | **PASS** | Vault headers injected on wire, `0` secret bytes on stdout/stderr, CRLF rejected (`rc=1`) |
| **D16 · Recipe Secret & Symlink Guards** | `recipe_hardcoded_secret_and_symlink_blocked` | Hardcoded `Authorization` header, sensitive JSON body key (`password`), symlinked `api-recipes.json` | **PASS** | All `3` vectors rejected fail-closed (`rc=1`) |
| **D17 · Provider Scope & Zero-Echo** | `provider_foreign_domain_drop_and_zero_secret_echo` | Real mock `sessfork-provider-*` returning mixed allowed+foreign cookies/origins, 100%-foreign staging, stdout cookie echo, stderr JWT echo | **PASS** | Foreign entries dropped & logged in `0600` `provenance.json`, 100%-foreign & stdout/stderr secret echoes aborted (`rc=15` `POLICY_BLOCKED`, `0` leaked bytes, `0` leftover staging files) |
| **D17 · Provider Staging & Slug Guards** | `provider_staging_symlink_oversize_and_bad_slug_blocked` | `5` bad slugs (`../evil`, `UpperCase`, `has space`, `bad/slash`, `""`), symlink staging swap, `>16 MiB` staging bomb, `0777` world-writable binary | **PASS** | `5/5` bad slugs exited code `2`; symlink, oversize & world-writable binary blocked (`rc=15` `POLICY_BLOCKED`, binary never executed, `state.json` byte-intact, `0` leftover staging) |
| **D17 · Pack Deny-List & `guard` Immutability** | `packs_deny_list_enforced_on_dispatch_and_dynamic_load` | `--packs core --deny-packs eval --dynamic-packs`: `tools/list`, direct `tools/call(browser_evaluate\|browser_frames)`, `browser_load_pack` on `eval`/`guard`/`core`, plus `--packs triage --no-guard-destructive` | **PASS** | `eval` absent & blocked on dispatch + dynamic load (`0` spurious notifications), `guard` immutable (both unarmed & armed), all `4` startup conflicts exited code `2` |
| **D17 · 27-Tool Packs & Zero Secret Tools** | `packs_27_tool_coverage_backward_compat_and_zero_secret_tools` | Default/`--toolset full` (`26,773 B`), `--toolset core` (`5,106 B`), `--packs core` (`4,463 B`, `6.00×`), `--packs core --dynamic-packs` (`5,274 B`, `5.08×`, live `enable extract` + `list_changed`), 9-pack union == 27 | **PASS** | Exact disjoint 9-pack union = `27/27` tools, `list_changed` emitted (`10 -> 14` tools), `0` secret-export tools across all packs |
| **D18 · Dynamic Proxy Deny/Recursion Guards** | `proxy_action_call_enforces_deny_packs_recursion_and_static_mode` | `browser_load_pack` `destructiveHint=true` annotation, static-mode block, `--deny-packs eval`, recursion, unknown/secret name (`action='list'` hint), non-object/array `arguments`, top-level `tabId`, plus `browser_trace` auto-activation | **PASS** | `destructiveHint=true` verified; static/denied/recursive/secret/malformed all rejected (`0` notifications/mutations); `browser_trace` activated once (`notifs=1`) |
| **D18 · Dynamic Proxy Preserves `guard` Live** | `proxy_action_call_preserves_guard_destructive_and_live_execution` | Live Moli under `--packs core,guard --dynamic-packs`: `action="call"` for `browser_extract_markdown` & safe `browser_fill_form`, `disable guard`, destructive `browser_click` / `browser_batch` / `browser_fill_form(submit=true)` / `browser_evaluate(#del.click())`, and nested `arguments.tabId` scoping | **PASS** | Non-destructive calls succeeded; `disable guard` refused; all 4 destructive paths blocked (`GUARDED_DESTRUCTIVE` / isolated-world `--guard-destructive`, `eval` `isError=True` without `Signature:`, `del_hits=0`, `sub_hits=0`); nested `arguments.tabId` scoped fail-closed |

---

## Real Defects Caught & Remediated During Verification

We explicitly log real bugs discovered while building and running these harnesses:

1. **Cross-implementation userinfo spoofing gap in Python `normalize_domain_filter()` (Fixed):**
   - *Finding:* Running `scripts/security_verify.py` (D8) revealed that Python's `urllib.parse.urlparse("https://github.com@evil.com").hostname` silently discarded `github.com@` and returned `"evil.com"`, whereas Rust `native_host.rs` already failed closed on `@` userinfo.
   - *Remediation:* Added explicit `parsed.username` / `parsed.password` / `"@" in parsed.netloc` rejection in [`src/sessfork/chrome.py`](../src/sessfork/chrome.py) plus regression unit tests in [`tests/test_sessfork.py`](../tests/test_sessfork.py).
2. **External CDP (`--cdp-url`) context leak on abrupt stdin EOF (Fixed):**
   - *Finding:* If an MCP host closed stdin without explicitly calling `browser_close`, `BrowserManager` dropped without sending `Target.disposeBrowserContext` to the external Chromium instance.
   - *Remediation:* Implemented `Drop` for `BrowserManager` in [`rust/sessfork-mcp/src/browser.rs`](../rust/sessfork-mcp/src/browser.rs) so created isolated contexts are disposed on both explicit `browser_close` and clean stdin EOF, verified at `0` leaked targets in `scripts/bench_extended.py`.
3. **Concurrent multi-process `state.json` lost updates (Previously caught & fixed):**
   - *Finding:* Stress testing 8–16 parallel agents exposed `35.9%–57.5%` silent lost updates during unsynchronized read-modify-write cycles.
   - *Remediation:* Added `0600` `O_NOFOLLOW` cross-process advisory locks (`fcntl.flock` / platform locks), reducing lost updates to `0.0%` (see [`docs/benchmarks.md`](benchmarks.md)).
4. **Phase 0 Capability Packs & Provider Audit Defects (Caught & fixed prior to release):**
   - *Findings:* Independent verification caught (a) `--toolset core --dynamic-packs` no-op `browser_load_pack(action="disable")` erroneously clearing `legacy_core_manifest` and emitting a spurious `notifications/tools/list_changed`, (b) `sessfork-mcp setup` failing to reject `--packs triage --no-guard-destructive` upfront, (c) Python `_probe_native_host_message` passing `--storage-state=` instead of Rust `native-host`'s `--state-path=`, and (d) Python `upsert_session_state` / `clear_state` checking symlinked `provenance.json` after writing `state.json`.
   - *Remediation:* All four were fixed with regression tests in [`rust/sessfork-mcp/src/packs.rs`](../rust/sessfork-mcp/src/packs.rs), [`rust/sessfork-mcp/src/native_host.rs`](../rust/sessfork-mcp/src/native_host.rs), [`src/sessfork/providers.py`](../src/sessfork/providers.py), and [`src/sessfork/state.py`](../src/sessfork/state.py), and verified under `D17` (`51/51 PASS`).
5. **Post-`v0.8.1` Independent Audit: `browser_load_pack` MCP Host Annotation (`destructiveHint`) & D18 Live Coverage (Caught & fixed in `v0.8.2`):**
   - *Finding:* A cold-eyes audit of `v0.8.1` found that `load_pack_tool_schema()` still declared `destructiveHint: false` after `action="call"` gained the ability to proxy all 9 destructive browser tools (`browser_click`, `browser_evaluate`, `browser_fill_form`, etc.), allowing MCP hosts that gate confirmation prompts on `destructiveHint` to auto-approve proxied mutations when `--guard-destructive` is not enabled.
   - *Remediation:* Updated `browser_load_pack` to declare `destructiveHint: true` in [`rust/sessfork-mcp/src/mcp.rs`](../rust/sessfork-mcp/src/mcp.rs) (shrinking schema by 1 B to `838 B` / `5,265 B`), added unknown-tool `action='list'` recovery guidance, and expanded `D18` to assert `destructiveHint: true`, guarded `browser_evaluate` (`isError: true` without `Signature:`), and nested `arguments.tabId` scoping (`53/53 PASS`).

---

## Honest Boundaries: Assumed, Out-of-Scope & Not Tested ≠ Clean

In accordance with rigorous security reporting, **`Not tested ≠ clean`**. The following boundaries are **outside** `sessfork`'s guarantees or have **not** been independently audited:

- **Same-UID local compromise (Out of Scope):** Any malware or process already running as your own OS user account can read `~/.sessfork/state.json` just as it can read Chrome's profile directory or inject into running user processes.
- **Same-origin `browser_evaluate` access (By Browser Design):** Calling `browser_evaluate` on an authenticated tab executes JavaScript inside that tab's origin. Browser-enforced `HttpOnly` cookies remain unreadable from JS, while `localStorage` and non-`HttpOnly` cookies are accessible to same-origin JS by web-platform design.
- **Opt-in `--cache-key` (Off by Default):** Enabling `--cache-key` persists the derived cookie AES key in `~/.sessfork/keys.json` (`0600`), allowing any same-user process to decrypt Chrome cookies without triggering an OS Keychain prompt. Clear with `sessfork --purge-keys`.
- **Legacy Node/TCP fallback (`--mcp-bridge moli` without Rust `sessfork-mcp`):** Binds an unauthenticated loopback TCP CDP port on `127.0.0.1`. On shared multi-user hosts, use native Rust `sessfork-mcp` with Unix anonymous pipe FD 3/4 (`--remote-debugging-pipe`).
- **Authenticated proxies during `browser_handoff`:** To prevent proxy credentials (`user:pass`) from ever entering desktop Chromium OS argv or falling back silently to a direct connection, `browser_handoff` fails closed when the active profile configures an authenticated proxy URL.
- **Fingerprint browser vendor adapters (`attach` / `binary` / `http`):** Vendor adapters (`BitBrowser` / `AdsPower` / `ShardBrowser`) enforce loopback-only local control endpoints (`127.0.0.1`/`localhost`) and redact vendor API tokens (`profile:show`, `/v1/profiles`, `status`), while actual browser isolation and anti-fingerprinting quality depend on the external vendor binary itself.
- **Single-use OAuth/OIDC refresh-token rotation:** Websites that invalidate a session immediately when two clients refresh the same refresh token concurrently can log out either foreground Chrome or the forked background session.
- **Upstream browser engine vulnerabilities:** `sessfork` does not sandbox or patch Chromium, Moli, V8, or OS Keychain/DPAPI/ABE internals; engine security depends on keeping your installed Chromium/Moli binaries up to date.
- **Clash TUN Fake-IP (`198.18.0.0/15`) narrow exemption in `sessfork api`:** DNS-pinned SSRF checks allow `198.18.0.0/15` **only** when the request targets a multi-label public FQDN (never literal `198.18.x.x`, single-label/local hosts, `.internal`, RFC 1918, loopback, or cloud metadata IPs). This relies on the local TUN proxy routing table itself not mapping public hostnames onto sensitive internal services; run high-sensitivity workloads inside an isolated container without host TUN proxies.
- **OpenSSL 3 `OP_IGNORE_UNEXPECTED_EOF` in `sessfork api`:** Enabled to interoperate with CDN/proxy peers that close TLS 1.3 connections without sending a `close_notify` alert. For responses lacking both `Content-Length` and `Transfer-Encoding: chunked`, premature truncation cannot be distinguished at the TLS layer (truncated JSON still fails JSON parsing downstream).
- **What has NOT been run:** No third-party commercial penetration test, no formal memory-safety fuzzing campaign (`cargo-fuzz`) against the pure-std RFC 6455 WebSocket parser, and no Linux multi-user SELinux/AppArmor confinement audit have been performed yet.

For vulnerability disclosure instructions, see [`SECURITY.md`](../SECURITY.md).
