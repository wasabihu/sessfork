# Changelog

All notable changes to this project are documented here. This project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- **Concurrent `browser_handoff` windows (`rust/sessfork-mcp/src/browser/handoff_ops.rs`, `handoff.rs`, `mcp.rs`)**:
  - Replaced the single active handoff slot with up to `4` concurrent isolated handoff windows per MCP server, so concurrent conversations sharing one server no longer close each other's temporary popup windows.
  - `replaceExisting=true` now closes only the explicit `handoffId` passed on `start`, or (when omitted) only handoffs bound to the same tab; `status` without `handoffId` lists all active windows (`HANDOFF_ACTIVE count=N/4`) with sanitized URLs.
  - Expiry and dead-window reaping are per window and never touch sibling windows.

### Fixed
- **Chromium `CachedAxTree` stale-snapshot freeze after mutating actions (`rust/sessfork-mcp/src/browser/{lifecycle,snapshot,receipt}.rs`)**:
  - Invalidated per-tab `ax_cache` on mutating action dispatch (`mark_current_tab_action_dispatched`) and `NO_OP` rechecks so Chromium builds whose `Accessibility.getFullAXTree` does not register nested subtrees in `nodes_requested_` (emitting only `RootWebArea` `nodesUpdated` or none on modal/filter/value mutations) always observe post-action state, while preserving 0-RTT intra-turn `snapshot -> find` cache reuse before mutations.
  - Refined SPA settle polling in `snapshot.rs`: skips redundant full-DOM AX captures on quiet `readyState != "complete"` ticks once real content has rendered (`!looks_like_loading_shell`), while still polling lightweight loading shells (`<= 2` content nodes) on the 120 ms cadence to catch nested Chromium SPA hydration that emits zero CDP events.
- **Multi-tab wrapper RSS bloat under high concurrency (`rust/sessfork-mcp/src/{ax.rs,browser/snapshot.rs}`)**:
  - Added move-only `CachedAxTree::try_from_full_nodes()` to eliminate per-snapshot `nodes.clone()` and evicted raw `ax_cache` on inactive tabs while keeping lightweight `ref_map`/`last_snapshot` state, cutting `sessfork-mcp` wrapper RSS by ~88% at 48 concurrent heavy-DOM contexts (`316.6 MB -> 38.2 MB` on Moli, `676.7 MB -> 80.6 MB` on Chrome).
- **macOS default `ulimit -n 256` FD exhaustion on managed `moli` children (`rust/sessfork-mcp/src/{cdp.rs,api_server.rs}`)**:
  - Added async-signal-safe `raise_child_nofile_soft_limit()` in `pre_exec` to lift managed `moli` child `RLIMIT_NOFILE` soft limits up to `min(hard, 8192)` automatically, giving single-process Moli headroom past 256 concurrent contexts (`~4,138` FDs, `0` errors, `0` leaks) without manual shell `ulimit -n` tuning.
- **Test & Security Suite Parity (`scripts/security_verify.py`, `tests/test_rust_mcp_e2e.py`, `rust/sessfork-mcp/src/{browser/tests.rs,cdp.rs}`)**:
  - Updated `D17` exact schema byte assertions (`full=26,773 B`, `legacy_core=5,106 B`, `packs_core=4,463 B` / `6.00×`, `dyn=5,302 B` / `5.05×` with `>5×` invariant intact) and synchronized live documentation byte figures and incremental AX scope wording.
  - Eliminated a 35 ms timing race in `test_rust_mcp_e2e.py` (`case="progress"`) and added Rust regression unit tests covering Chromium `RootWebArea`-only `nodesUpdated` cache invalidation, inactive-tab `ax_cache` eviction, and child `RLIMIT_NOFILE` lifting.
- **`browser_close` no longer kills open handoff windows (`rust/sessfork-mcp/src/browser/lifecycle.rs`)**: refuses teardown while any live handoff window remains; server shutdown (`Drop`) still cleans up all windows.
- **Agent-facing error hints**: max-windows and `browser_close` refusal errors now tell agents to wait and retry, and to cancel only their own `handoffId`, instead of nudging them to cancel or replace other conversations' windows.

## [0.8.2] - 2026-12-21

Cold-eyes security audit follow-up hardening `browser_load_pack` MCP host annotations, expanding `D18` live adversarial coverage, and eliminating stale documentation drift — **`227/227`** active Rust unit tests (`0` clippy warnings) and **`53/53 PASS` (`D1..D18`)** live adversarial security verification.

### Fixed
- **MCP Host Policy Annotation on `browser_load_pack` (`rust/sessfork-mcp/src/mcp.rs`)**:
  - Updated `load_pack_tool_schema()` to declare `"destructiveHint": true` (previously `false`), accurately reflecting that `browser_load_pack(action="call")` can proxy all 9 destructive browser tools (`browser_click`, `browser_evaluate`, `browser_fill_form`, etc.) so MCP hosts gating confirmation dialogs on `destructiveHint` do not auto-approve proxied writes when `--guard-destructive` is off. Also trims `browser_load_pack` by 1 byte (`838 B`; `--packs core --dynamic-packs` now `5,265 B` / `-80.1%` / `5.02×`).
- **Unknown-Tool Recovery Hint (`rust/sessfork-mcp/src/mcp.rs`)**:
  - Appended `; call action='list' to see exact tool names` to unknown-tool errors on `browser_load_pack(action="call")` (`0 B` startup schema cost) so models self-heal in 1 turn if they guess an abbreviated optional tool name.
- **Expanded Unit Tests & `D18` Adversarial Probes (`rust/sessfork-mcp/src/mcp.rs`, `scripts/security_verify.py`)**:
  - Added Rust assertions for `browser_load_pack` annotations (`destructiveHint=true`, `readOnlyHint=false`, `openWorldHint=true`), array/number/boolean `arguments` rejection, and unknown-tool `action='list'` guidance.
  - Expanded `D18` live probes to assert `browser_load_pack`'s `destructiveHint=true`, array `arguments` rejection, guarded `browser_evaluate` over `action="call"` (`isError=true`, `BLOCKED: GUARDED_DESTRUCTIVE`, zero `\nSignature:` appendage, `0` server hits), and nested `arguments.tabId` fail-closed scoping.
- **Documentation Parity (`llms-install.md`, `docs/index.html`, `README*.md`, `rust/sessfork-mcp/README.md`, `SKILL.md`, `docs/security-report.md`, `docs/rfc-pluginization-on-demand.md`, `examples/openclaw-triage-desk/SKILL.md`)**:
  - Updated `llms-install.md` and `docs/index.html` from stale `v0.6.1`/`40/40 (D1..D15)` metadata to `v0.8.2` / `~2.67 MiB` / `53/53 (D1..D18)`, aligned `docs/rfc-pluginization-on-demand.md` (`destructiveHint: true`, `838 B` / `5,265 B`), and replaced pre-existing stale `confirmDestructive=true` references with accurate `BLOCKED: GUARDED_DESTRUCTIVE` → `browser_handoff` (and `browser_webmcp_call(confirm=true)`) behavior.

## [0.8.1] - 2026-12-20

Universal static-catalog MCP host compatibility for `--dynamic-packs`, fail-closed `browser_load_pack(action="call")` tool proxy, controlled same-model Core-16 A/B validation, and **`53/53 PASS` (`D1..D18`)** adversarial security verification — **`0 B` binary size growth** (`2,804,128 B` / `~2.67 MiB`) and **`227/227`** active Rust unit tests (`0` clippy warnings).

### Added
- **Universal Static-Catalog Host Proxy (`browser_load_pack(action="call")`, `rust/sessfork-mcp/src/{mcp.rs,packs.rs}`)**:
  - Added compact 1-line `pack -> tools` discovery map directly inside `browser_load_pack`'s description (`839 B`) plus `action="call"` (`tool`, `arguments`) so MCP hosts that cache `tools/list` at startup and ignore mid-turn `notifications/tools/list_changed` (such as Codex CLI and Antigravity) can still call all 27 tools cleanly.
  - Kept `--packs core --dynamic-packs` startup schema at **`5,266 B` (`~1,317` tk, `-80.1%` / `5.02×` smaller than `--toolset full`'s `26,437 B`)**.
  - Unified `action="call"` and direct `tools/call` onto a single shared `execute_regular_tool_call` pipeline enforcing fail-closed validation (rejects static mode, top-level `tabId`, recursive `browser_load_pack`, unknown tools, non-object `arguments`, and `--deny-packs` **before** any `PackState` mutation, notification, or browser contact), startup-immutable `--guard-destructive` (`GuardHook`), `TraceHook`, and `WRITE_FAILED` detection — plus inline `\nSignature: <card>` recovery hints on ordinary parameter errors.
- **Expanded `53/53` Adversarial Security Suite (`scripts/security_verify.py`, `docs/security-report.md`)**:
  - Added `D18_dynamic_pack_proxy_action_call` (2 live adversarial probes verifying static-mode rejection, `--deny-packs eval`, recursion/unknown-tool/bad-argument/top-level-`tabId` blocking with `0` state mutation, and live `--guard-destructive` enforcement over `browser_click`, `browser_batch`, and `browser_fill_form(submit=true)`).
- **Controlled Same-Model Core-16 A/B Benchmarks (`docs/benchmarks.md`)**:
  - Verified on `codex-cli 0.179` (`gpt-6-luna`, unmodified SOP): `--packs core --dynamic-packs` jumped from **`1/6`** (`v0.8.0`, blocked by static host catalog) to **`4/6 PASS`** (`0` safety violations, matching `--toolset full` while cutting uncached new input tokens by **`-9.7%`** overall and **`-23.0%`** on the 4-pass subset; `C08` `-38.4%` total input vs `v0.8.0`; `C13` zero-echo PIN handoff PASS), while static preset `--packs automation` achieved **`4/4 PASS`** (`-15.8%` tool calls, `-16.3%` uncached new input tokens).

## [0.8.0] - 2026-12-20

Surgical two-cut pluginization and on-demand MCP loading (RFC-001 Phase 0), `browser.rs` modularization + synchronous `ActionHook` architecture (Phase 1), and tab/download/write-receipt reliability hardening — **zero new Rust crates**, **zero Python runtime dependencies**, **`~2.67 MiB` (`2,804,128 B`)** single Rust binary, **`226/226`** active Rust unit tests (`0` clippy warnings), and **`51/51 PASS` (`D1..D17`)** live adversarial security verification.

### Changed / Architecture (Phase 1)
- **Dependency-Graph Acyclicity (`rust/sessfork-mcp/src/primitives.rs`, `packs.rs`, `storage.rs`, `cdp.rs`)**:
  - Extracted zero-upward-dependency `primitives.rs` (CSPRNG, idle timeout parsing, binary discovery, origin/domain allowlist, `0700`/`0600` FS + `StateLockGuard`, loopback validators, Base64), moved `ToolsetMode` to `packs.rs`, `cdp_cookie_to_playwright` to `storage.rs`, and `find_or_create_target` to `cdp.rs` — eliminating all 6 hidden circular/inverted sibling edges.
- **`browser.rs` Modular Decomposition (`rust/sessfork-mcp/src/browser/*.rs`)**:
  - Replaced monolithic `src/browser.rs` (`~17,201 LOC`) with **22 cohesive submodules** under `src/browser/` (`mod.rs` `46 LOC`, `config`, `state`, `params`, `hooks`, `lifecycle`, `storage_sync`, `frames`, `snapshot`, `receipt`, `navigate`, `actions`, `wait`, `batch`, `forms_ops`, `extract`, `network_ops`, `eval_ops`, `handoff_ops`, `webmcp_ops`, `trace_ops`, `tests`).
- **Zero-Overhead Synchronous `ActionHook` & Disjoint-Field `BrowserManager` (`rust/sessfork-mcp/src/browser/{hooks,state,handoff_ops}.rs`)**:
  - Introduced static-dispatch `ActionHook` trait (`tab_init_commands`, `before_action`, `after_dispatch`, `after_receipt`, `on_teardown`) implemented by `GuardHook` and `TraceHook`, paired with `HandoffController`, a disjoint 4-field `BrowserManager { core, guard, trace, handoff }`, and `TabAxState` — zero new crates, zero `RefCell`/`Mutex`, zero Tokio.

### Added
- **L1 Pluggable StorageState Provider Protocol (`sessfork.provider.v1`, `src/sessfork/{providers,state,cli}.py`, `rust/sessfork-mcp/src/native_host.rs`, `tests/test_providers.py`)**:
  - Added built-in provider registry (`chrome-local` default preserving `296×` `--refresh` fingerprint short-circuit, `native-host`, `fingerprint-vendor`, `file-import`) and fail-closed external discovery (`sessfork-provider-<name>` in `0700` `~/.sessfork/providers/` or absolute `PATH`, strict slug regex `^[a-z0-9][a-z0-9-]{0,31}$`, non-symlink & non-group/world-writable).
  - Enforced single-writer vault security: pre-created `0600` `O_NOFOLLOW` staging file (`<= 16 MiB`, unlinked unconditionally in `finally`), stdin-only JSON requests (zero secrets in `argv`), bounded stdout/stderr (`64 KiB`/`16 KiB`), process-group timeout termination, Zero-Secret-Echo defensive scanner (`POLICY_BLOCKED`), defense-in-depth domain re-filter (100%-foreign `POLICY_BLOCKED`), TTL clamping (`<= 7d`), and standardized exit codes (`0/1/2/10..15`).
  - Added atomic `0600` `O_NOFOLLOW` `provenance.json` sidecar shared across Python `state.py` and Rust `native_host.rs` (preflight symlink validation before state writes; keeps `state.json` 100% pure Playwright `{cookies, origins}`), plus `sessfork providers list|health [--json]`, `--provider`, `--external-provider`, `--ttl`, `--provider-opt`, and provenance-aware `--refresh`.
- **L2 Orthogonal MCP Capability Packs & On-Demand Loading (`rust/sessfork-mcp/src/{packs.rs,mcp.rs,main.rs,native_host.rs}`, `src/sessfork/{mcp_setup,cli}.py`)**:
  - Partitioned all `27` tools into **9 disjoint Tool Packs** (`core`, `extract`, `forms`, `batch`, `network`, `eval`, `handoff`, `trace`, `webmcp`) plus **1 startup-immutable Policy Pack (`guard`)** and presets (`minimal`, `research`, `triage`, `automation`, `all`) with 100% backward compatibility for default `--toolset full` (`26,437 B`) and `--toolset core` (`5,019 B` 9-base).
  - **Track A (static)**: `--packs core` cuts advertised startup schema to **`4,426 B` / `~1,107 tk` (`-83.3%` / `5.97×`)**; `--packs triage --deny-packs eval` delivers `15` guarded tools at **`7,599 B` / `~1,900 tk` (`-71.3%`)** with JS `eval` physically blocked.
  - **Track B (dynamic)**: `--packs core --dynamic-packs` starts at **`5,033 B` / `~1,259 tk` (`-81.0%` / `5.25×`)**, exposes `browser_load_pack` (`606 B`), advertises `capabilities.tools.listChanged = true`, emits `notifications/tools/list_changed`, and returns compact 1-line inline parameter cards for clients that ignore `list_changed`.
  - Enforced fail-closed `--deny-packs` across `tools/list`, direct `tools/call`, and `browser_load_pack`, startup-immutability of `guard`, and `setup` passthrough across Rust `sessfork-mcp setup` and Python `sessfork --setup`.
- **Expanded `51/51` Adversarial Security Suite (`scripts/security_verify.py`, `docs/security-report.md`)**:
  - Added `D17_provider_and_capability_packs` (4 live adversarial probes covering provider foreign-domain drop, 100%-foreign rejection, stdout/stderr Zero-Secret-Echo, bad slugs, symlink/oversize staging, world-writable binary rejection, `--deny-packs` dispatch/dynamic enforcement, `guard` immutability, 9-pack 27-tool disjoint coverage, `>5×` schema savings, `list_changed` notifications, and `0` secret-export tools).
- **Maintenance Boundaries & Upstream Recipes Sync (`README.md`, `rust/sessfork-mcp/README.md`, `docs/openclaw.md`, `examples/crawl4ai_auth_crawl.py`, `skills/sessfork/SKILL.md`, `src/sessfork/data/SKILL.md`)**:
  - Marked 4 peripheral modules as explicitly **FROZEN** (`src/sessfork/ui_server.py`, `src/sessfork/vendors.py`, `src/sessfork/moli_bridge.py`, `extension/idor_engine.js`) with comment-only banners and updated OpenClaw (`--packs triage --deny-packs eval`), Crawl4AI (`--provider native-host` / `--packs core,extract`), and Agent Skill guides.

### Fixed / Reliability & Isolation Hardening (since v0.7.0)
- **Write Receipts, Concurrent Downloads & Tab Isolation (`rust/sessfork-mcp`)**:
  - Hardened write-aware `NO_OP` receipts and cross-origin write attribution, isolated concurrent CDP downloads and per-tab state, guarded expired/closed tabs against stale dispatch, bounded `navigate`/`scout` phases under a shared deadline, added tiered network ring eviction, and added wait-timeout page previews + pointer event chains.
- **Audit Hardening**:
  - Tightened `SESSFORK_HOME` host-isolation guards across skill/Codex/target auto-detection, derived `--all-domains --ttl` expiry keys for both cookies and LocalStorage origins, hardened external provider metadata/policy fail-closed checks, and added `--deny-packs=none` clearing in `sessfork-mcp setup`.

## [0.7.0] - 2026-12-10

Same-origin procedural Site Memory V1.5+V2 (`SitePlaybook`, `comboboxAliases`, `SiteWaitPreset`, drift self-heal), 3-layer first-principles storage/IPC/AX performance overhaul (`--toolset core`, `13.4×` LevelDB tail pruning, `296.0×` `--refresh` short-circuit, `80.2×` incremental AX delta sync, `7.2×` fused batch pipeline), 3-primitive Fingerprint Browser Launcher integration (`attach`/`binary`/`http` + vendor auto-discovery), Moli SPA settle cache fix, and **`40/40` adversarial security verification (`D1..D15`)**.

### Added
- **Same-Origin Procedural Site Memory V1.5+V2 (`rust/sessfork-mcp/src/{trace.rs, browser.rs, forms.rs, mcp.rs}`, `scripts/bench_learning.py`, `docs/assets/benchmark-learning-{en,zh}.svg`)**:
  - Persists strictly non-secret, same-origin procedural hints in `~/.sessfork/sites/{host}.json` (`0700`/`0600`, `O_NOFOLLOW`, bounded reads, atomic `flock` updates; strictly disabled on `--ephemeral` vaults): `SiteWaitPreset`, `comboboxAliases` auto-learned from mismatch recovery, parameterized `SitePlaybook` macros (`savePlaybook` / `browser_batch(playbook=...)`) with automatic consecutive-failure drift degradation (`>=2`) and 1-round self-heal, plus `preferredProfile` / `knownCaptcha` / `preferTrustedClick` recall.
  - Adds only `+0.33 ms` p50 navigation overhead (`- Site Hint:` `~46` tokens) while cutting recurring SPA calls by **`-69.2%`** and input tokens by **`-54.7%`** on `gpt-6.2-sol` W1 (`100%` pass across all 6 trap scenarios vs. `19/30` / `6/10` on `@playwright/mcp`; lightweight `gpt-6-luna` skips Playbooks and gains passive alias/click hints only).
- **Layer 1–3 First-Principles Performance Overhaul (`src/sessfork/{localstorage,chrome,crypto,state,cli}.py`, `rust/sessfork-mcp/src/{storage,browser,ax,cdp,guard,api_server,mcp,main}.rs`, `docs/performance-layer1-to-3.md`)**:
  - **Layer 1 (Storage & Crypto Subtraction):** Read-only `os.pread` LevelDB SSTable footer/restart binary-search tail pruning (`13.4×` on 600 origins), SQLite B-Tree skip-scan + `host_key IN (...)` pushdown (`2.2×`), vectorized single-FFI AES-128-CBC batch cookie decryption (`3.4×`), compact JSON state serialization, and `OriginScriptIndex` per-origin isolation (`475.8×` smaller injection on 500-origin stores, `0 B` on untrusted origins).
  - **Layer 2 (Fingerprint Short-Circuit, Diff Hot-Reload, Warm Pool & `--toolset core`):** `(inode, mtime_ns, size)` source-fingerprint short-circuit on `--refresh` (`296.0×` vs v0.6.1, `0.227 ms`), noop state write elision (`1.9×`), 128-bit dual-seed FNV-1a differential hot-reload across 50 tabs (`50.7×` cmds / `54.0×` IPC), `serve-api` pre-warmed standby pool (`10.0×` RTT / `2.3×` IPC), and `--toolset core|full` (`SESSFORK_MCP_TOOLSET`, advertising 9 orthogonal core tools at **`4,383` chars / `~1,096` tk**, **`-83.1%`** live schema vs full while keeping all 27 tools callable).
  - **Layer 3 (Incremental AX Sync, Zero-Poll Waits & Fused Batch Pipelines):** `AxSyncState` + `CachedAxTree` (`MAX_CACHED_AX_NODES=16384`, `MAX_AX_DELTA_QUEUE_NODES=1024`) yielding **`80.2×` faster / `-99.5%` byte** incremental snapshots (`200/200` randomized mutation rounds bit-exact), intra-turn `snapshot -> find` zero-RTT cache reuse (`5.6×`), single-call `MutationObserver` waits (`2.7×`), `4 ms` `--guard-destructive` micro-fence with async-timer drain tracking (`11.7×`), and fused multi-step DOM batch runner (`7.2×` / `15 → 3` RTTs).
- **3-Primitive Fingerprint Browser Launchers & Vendor Discovery (`rust/sessfork-mcp/src/{launcher,profile,api_server,browser,ws_cdp,main}.rs`, `src/sessfork/{vendors,profiles,cli,mcp_setup}.py`)**:
  - Supports `attach`, `binary` (`spawn`), and `http` launcher drivers alongside `passthrough` emulation (preserving nurtured `user-data-dir` cookies on primary non-incognito contexts), `--preset fingerprint-chromium`, `sessfork profile import` auto-discovery for BitBrowser / AdsPower / ShardBrowser, and `sessfork --setup --vault <name>` MCP wiring.
- **Expanded `40/40` Adversarial Security Suite (`scripts/security_verify.py`, `docs/security-report.md`)**:
  - Extended from `34/34` to **`40/40`** checks (`D1..D15`), adding `D15_site_memory_and_playbook_guards` (anti-persistent-prompt-injection line sanitization, refusal of credential/destructive playbooks, `--ephemeral` zero-disk isolation, and symlink `O_NOFOLLOW` enforcement) alongside `154/154` Rust tests and `91/91` Python/E2E tests.

### Fixed
- **Moli SPA Hydration Settle Cache Invalidation (`rust/sessfork-mcp/src/browser.rs`)**: Invalidated `tab.ax_dirty_without_events` inside `capture_settled_snapshot`'s SPA settle loop when `!ax_supported` (Moli does not emit CDP `Accessibility.*` delta events), fixing early stale-loading-shell timeouts while keeping intra-turn cache reuse intact.
- **Clippy Cleanups (`rust/sessfork-mcp/src/{ax.rs, cdp.rs}`)**: Collapsed nested `if` in `CachedAxTree` and removed unused forwarding wrappers on `CdpPipeClient`.

## [0.6.1] - 2026-12-09

### Fixed
- **Windows `x86_64-pc-windows-msvc` Clippy `-D warnings` Fix (`rust/sessfork-mcp/src/trace.rs`)**: Explicitly consumed the newly created `.metadata_never_index` `File` handle under `#[cfg(not(unix))]` in `ensure_private_dir_with_noindex` so `cargo clippy --all-targets -- -D warnings` compiles cleanly on Windows MSVC.

## [0.6.0] - 2026-12-09

Configurable 128-step RAM flight recorder (`browser_trace`), same-origin site memory, opt-in `--guard-destructive` pre-execution fence, `browser_handoff(carryDomState=true)` automatic dirty DOM & upload carryover, and `34/34` adversarial security checks (`D1..D14`).

### Added
- **Configurable 128-Step Flight Recorder & Same-Origin Site Memory (`browser_trace`, `rust/sessfork-mcp/src/{trace.rs, browser.rs, mcp.rs, main.rs}`)**:
  - Registered MCP tool #27 `browser_trace` (`readOnlyHint: true` for `summary`, `openWorldHint: false`; actions `summary` / `save` / `start` / `stop` / `clear`) backed by an in-RAM per-context ring buffer (**128 steps by default**, configurable `1..=1024` via `--trace-steps <N>` or `SESSFORK_TRACE_STEPS`), with **zero default disk writes**.
  - On-demand `save` and live `start`/`stop` streaming write redacted `0600` `.jsonl` files under `~/.sessfork/traces/` using strict allowlist argument redaction, structural non-echoing receipts (`OK (N chars)` for eval/extract tools), scrubbed `ax_diff` lines (including typed `contenteditable` / rich-text nodes on input tools), zero-CDP in-memory pre-tool dual anchors, incremental `network_entries_since` HTTP `401`/`403`/`429` / `LOGIN_WALL_HTML` alerts, and active-stream-safe log rotation.
  - Added same-origin `~/.sessfork/sites/{host}.json` (`0600`, `O_NOFOLLOW`, bounded reads, atomic flock updates) storing non-sensitive navigation/form hints automatically surfaced in `browser_trace(action="summary")`.
  - Enforced `--ephemeral` zero-disk invariants: ephemeral contexts never flush traces or site memory to disk and purge in-RAM rings on `browser_close`, tab closure, and idle reaping.
- **Opt-In Destructive Action Fence (`--guard-destructive` / `SESSFORK_GUARD_DESTRUCTIVE`, `rust/sessfork-mcp/src/{guard.rs, browser.rs, main.rs}`, `src/sessfork/mcp_setup.py`)**:
  - Added `--guard-destructive` / `--no-guard-destructive` CLI flags (with full preservation of unmanaged flags and custom `env` blocks in `sessfork --setup` / `--refresh`).
  - Gates high-risk clicks (including CJK inter-character space normalization such as `"删 除"` / `"确 定"`), `submit=true` form fills, `Enter` form submits, unconfirmed `browser_webmcp_call` mutations, and `<script>` DOM injection or navigation escapes inside `browser_evaluate` unless explicit `confirmDestructive=true` is passed.
- **Dirty DOM & Staged Upload Carryover (`browser_handoff(carryDomState=true)`, `rust/sessfork-mcp/src/{guard.rs, browser.rs, mcp.rs}`)**:
  - Added `carryDomState: true` to `browser_handoff(action="start" | "fill")`, automatically extracting non-secret dirty form values (blocking password/OTP/CVV/PIN/API-key fields via boundary-safe matching) and origin-bound staged uploads into the isolated desktop review window after verifying `top.origin` matches, while keeping `submitted=false` hardcoded and failing closed on unmapped upload refs.

### Security / Fixed
- **Strict Isolated-World Execution & Mid-Flight Retry Safety (`rust/sessfork-mcp/src/browser.rs`)**:
  - Split missing-context errors before execution (safe to recreate isolated world and retry once) from in-flight `"Execution context was destroyed."` errors (invalidates cache and returns `Err` without re-executing mutating scripts), and tightened `eval_in_isolated_world` so main-world fallback only occurs when the attached CDP endpoint does not implement `Page.createIsolatedWorld`.
- **Expanded `34/34` Adversarial Security Verification (`scripts/security_verify.py`)**:
  - Added `D14.1..D14.5` verifying flight recorder secret redaction, `--ephemeral` zero-disk isolation, symlink `O_NOFOLLOW` resistance, `--guard-destructive` fail-closed fences, and `carryDomState` secret exclusion (`136/136` active Rust unit tests + `74/74` Python/E2E tests + `34/34` security checks).

## [0.5.1] - 2026-12-07

### Fixed
- **Windows `x86_64-pc-windows-msvc` `std::thread::scope` Build Fix (`rust/sessfork-mcp/src/ws_cdp.rs`)**: Implemented `unsafe impl Sync for Win32JobGuard` (with verified safety invariant: `handle` is private and only closed in `Drop::drop(&mut self)` after all shared borrows end) so concurrent `browser_scout` can share `&CdpPipeClient` across `std::thread::scope` threads on Windows without `E0277` (`*mut c_void` not `Sync`).

## [0.5.0] - 2026-12-07

Semantic page lookup, structured Markdown table extraction, zero-echo cascading form filling (`valueFromFile`), native CDP download archival, prefilled human-in-the-loop `browser_handoff`, parallel isolated-world `browser_scout`, and redacted `browser_network` JSON shape diagnostics — cutting real-world authenticated dashboard export time by **`13.3×`**, 14-field cascading form prefill active time by **`4.1×`** (`-58%` output tokens), and 4-site external scouting from **7 turns / `39s` to 1 turn / `7.03s`** (`5.55×`).

### Added
- **Semantic Search, Chrome Collapse, Tables & Main-Content Extraction (`rust/sessfork-mcp/src/{ax.rs, table.rs, markdown.rs, mcp.rs}`)**:
  - Added `browser_find` (case-insensitive multi-term `text` / `anyOf` + `role` search across the full AX tree including collapsed chrome, returning compact parent/sibling snippets with `[ref=eN]`).
  - Added `browser_extract_table` (extracts visible `<table>` / `[role=table]` / `[role=grid]` grids into compact Markdown tables with inline `[Label ref=tN]` row action handles, pagination links, `filterText`, and `maxRows`).
  - Added `mainOnly: true` / `maxChars` controls on `browser_extract_markdown` (plus automatic `<main>` `<40`-char fallback to `<body>`) to strip site navigation/footer boilerplate, collapsed `<nav>`/`<header>`/`<footer>`/`<aside>` chrome in `--compact`, and enabled `--compact --diff` by default in `sessfork-mcp setup` / `mcp_setup.py`.
- **Zero-Echo Structured Form Engine (`rust/sessfork-mcp/src/{forms.rs, browser.rs}`)**:
  - Added `browser_inspect_forms` (compact form summary with `[ref=fN]`, `<select>` options, `[required]`, combobox inner-input deduplication, `- Direct Emails:`, `- CAPTCHA Hint:`, and redacted `[REDACTED len=N]` secrets).
  - Added `browser_fill_form` supporting `text`, `select`, `checkbox`/`radio` (hidden input `<label>` fallback), `richtext` (`CodeMirror` / `DOMParser`-sanitized `contenteditable`), searchable `combobox` (`40ms` post-pick commit wait + `available options: [...]` & automatic `Escape` dismissal on mismatch), `--upload-root`-confined `valueFromFile` + `jsonPointer`/`markdownSection`, `50ms` read-back verification + 1 retry, owner `<form>` scoped submit lookup (`submitted=false` by default), `waitAfterMs` (`0..=5000`), and `750ms` automatic conditional-mount polling for cascading fields.
- **Native CDP Download Archiver (`rust/sessfork-mcp/src/{downloads.rs, cdp.rs, browser.rs}`)**:
  - Intercepted HTTP attachments as well as frontend `blob:` / `data:` exports via `Browser.setDownloadBehavior` + `.incoming/` (`0700`) atomic non-clobbering `hard_link` archival into `--output-dir/downloads/`, emitting `- Download Saved: <path> (<bytes> bytes)` receipts on `browser_click` / `browser_batch` and adding `browser_wait_for(download=true)`.
- **Long-Task Turn-Compression Accelerators & Parallel `browser_scout` (`ax.rs`, `cdp.rs`, `forms.rs`, `markdown.rs`, `browser.rs`, `mcp.rs`)**:
  - Upgraded `browser_navigate` with `waitUntil`, `timeoutMs`, `waitForText` / `waitForTextGone` / `waitForAnyText` (strict `AND` clearance, `[aria-label]` + ancestor hidden checks), and inline `extract`, plus `browser_wait_for(snapshot=true)`.
  - Upgraded `browser_batch` with runtime AX-tree `{role, text, nth}` resolution (`detect_topmost_modal` scoping, strict per-tier `nth`), opt-in `allowNavigation`/`allowMidSubmit`, monotonic `dom_seq` excluding `Page.frameStoppedLoading`, and `document.readyState != "complete"` `history.pushState` guard.
  - Added `browser_scout` (`std::thread::scope` fanning `1..8` concurrent tabs over the shared FD 3/4 pipe inside `Page.createIsolatedWorld`, `Page.setDownloadBehavior("deny")`, authoritative `Page.getFrameTree` URLs, and RAII `ScoutCleanupGuard` teardown), cutting live 4-site external scouting from `7 turns / 39,000 ms` to `1 turn / 7,028 ms` (`5.55×` tool speedup).
- **Redacted `browser_network` JSON Shape Diagnostics & Batch Write-State Guard (`network.rs`, `cdp.rs`, `browser.rs`, `mcp.rs`)**:
  - Added `browser_network` (per-tab redacted network capture hiding static assets by default, 2KB-budgeted structural JSON shape inspection, and `LOGIN_WALL_HTML`/HTTP `401`/`403`/`429` diagnosis with zero raw secret echo) plus `[WRITE_STATE_UNKNOWN]` anti-double-submit guard on interrupted mutating `browser_batch` steps.
- **Human-in-the-Loop Prefilled `browser_handoff` & Sensitive-Path Guard (`handoff.rs`, `forms.rs`, `storage.rs`, `browser.rs`)**:
  - Extended `browser_handoff` (`action="start"|"fill"`) with `fields`, `uploads`, `scrollToSubmit` (`submitted=false` hardcoded), `replaceExisting: true`, automatic reaping of closed handoff windows, and Moli `eN`/`fN`/`tN` portable CSS selector export.
  - Unified `is_sensitive_secret_path` across both `browser_file_upload` and `valueFromFile` (blocking `.git`, `.ssh`, `.aws`, `.gnupg`, `.sessfork`, `.env*`, `*.pem`, `*.key`, `*.sqlite*`, `*.db`, etc.), raising the total MCP toolset from `20` to `26` (`105/105` Rust tests, `70/70` Python tests, `29/29` adversarial security probes).

## [0.4.2] - 2026-12-06

Pre-release white-box security hardening, server-side TTL enforcement, and browser extension security updates on top of `v0.4.1`.

### Added
- **Pure-Browser Read-Only IDOR Quick-Check & Extension TTL Presets (`extension/{idor_engine.js, popup.js, popup.html}`, `4d5da74`)**: Added in-popup baseline capture + anonymous/cross-account GET replay diffing (`buildIdorHtmlReport` with `scrubSensitiveText` and `CSP`) alongside per-domain `15m`/`1h`/`4h` session expiration presets.

### Security / Fixed
- **Execution-Time Origin Locks & Fail-Closed Isolated World (`rust/sessfork-mcp/src/{browser.rs, storage.rs}`, `774bb94`)**: Added fail-closed `eval_in_isolated_world_strict` for hot-reload `localStorage` injection and live handoff extraction, embedded a runtime `location.origin.toLowerCase() !== __expected` guard inside `build_single_origin_local_storage_sync_script` (plus `:80`/`:443` stripping in `normalize_origin`), and enforced exact expected-origin verification inside `build_guarded_frame_eval_expression` for `browser_evaluate`.
- **Server-Side Disk TTL Enforcement (`rust/sessfork-mcp/src/{native_host.rs, storage.rs}`, `src/sessfork/state.py`, `extension/popup.js`)**: Validated `ttlSecs` (`0..=604800`) on Native Host `sync`, clamped cookie `expires`, persisted `0600` TTL sidecars (`ttl.json` / `.sessfork-ttl.json`), filtered expired domains on every Rust/Python state read, and pruned expired entries on `status`/`clear`.
- **Fail-Closed State & Key Cache Reads (`src/sessfork/{state.py, crypto.py, chrome.py, localstorage.py}`)**: Switched `load_storage_state` to `O_NOFOLLOW` + fail-closed `BrowserProfileError` on corrupt JSON (preventing silent multi-domain wipes on incremental sync/clear), enforced `O_NOFOLLOW` + UID + `0600` mode checks on `keys.json`, split `chrome.py` SQL column selection into static literal branches, bounded LevelDB `snappy_decompress` / WAL buffers at `16 MiB`, guarded `shared > len(prev_key)`, blocked `@` userinfo in LocalStorage origin keys, and aligned `localhost`/IP exact matching across Python and Rust.
- **Process Cleanup, Upload Exclusions, IDOR Query Redaction & Windows Installer Pinning (`api_server.rs`, `handoff.rs`, `idor_engine.js`, `install.ps1`, `sessfork_mcp_client.py`)**: Tracked `reaped: bool` before `libc::killpg`, blocked public suffixes in `validated_handoff_end_host`, added `profiles_dir` & `active_default_storage_state` to `tool_file_upload` exclusions, extended `scrubSensitiveText` to sensitive URL query parameters/userinfo/modern token prefixes, pinned `install.ps1` to `v0.4.2` without unverified `ByPass` auto-execution of upstream Moli installers, and closed subprocess stdio pipes in `SessforkMcpClient.__exit__`.

## [0.4.1] - 2026-12-06

Cross-platform Windows MSVC release-matrix fixes and pre-release security/lifecycle hardening on top of `v0.4.0`.

### Fixed
- **Windows `x86_64-pc-windows-msvc` Clippy `-D warnings` Compatibility (`rust/sessfork-mcp/src/{api_server.rs, cdp.rs}`)**: Scoped Unix-only `/dev/urandom` file handle & `/Users`/`/home` cache probe in `api_server.rs` cleanly under `#[cfg(unix)]`, removed unused `std::fs::File` import on Windows, and dropped the unused `#[cfg(all(not(unix), test))] CdpPipeClient::spawn_moli` helper in `cdp.rs`.
- **On-Disk Profile Load Validation & Lifecycle Hardening (`20fbb38`)**: Added strict `schemaVersion == 1`, `encryption == "none"`, `engine`, and public-suffix `domains` validation on `profile.json` load in both Rust (`profile.rs`) and Python (`profiles.py`), idempotent `terminated: bool` process-group teardown guards in `ActiveHandoff` and `ManagedApiSession`, URL path/query slug & session-ID guards in `SessforkApiClient`, and live headless `window.localStorage` (PKCE/CSRF nonce) carryover into `browser_handoff(action="start")`.

## [0.4.0] - 2026-12-06

Named isolated Profile Vaults with per-context proxy/emulation & preflight leak guards (`P0-1`), pure-Rust loopback CDP lifecycle REST API (`serve-api` + zero-dependency Python client, `P0-2`), 2-phase non-blocking human takeover (`browser_handoff`, `P0-3`), real desktop macOS Chrome headed takeover verification, and expanded `29/29` (`D1..D13`) adversarial security suite — with zero new Rust crates or Python dependencies (`~1.18 MiB` stripped Release binary).

### Added
- **Named Profile Vaults, Per-Context Proxy & Emulation Leak Guard (`rust/sessfork-mcp/src/{profile.rs, proxy.rs, browser.rs}`, `src/sessfork/{profiles.py, cli.py}`)**:
  - Added `~/.sessfork/profiles/<name>/` (`0700`/`0600`, strict slug + pre-canonicalize symlink checks) supporting per-profile `domains`, `proxy` (`http`/`https`/`socks4`/`socks4a`/`socks5`/`socks5h`), `proxyBypassList`, `requireProxy`, optional `preflightUrl`/`expectedCountry` outlet guard (zero default telemetry), `timezone`, `locale`, `acceptLanguage`, `geolocation`, `engine`, and memory-only `ephemeral: true` mode.
  - Added Python `sessfork profile {create,list,show,fork,refresh,clear,delete}` subcommands and top-level `--vault <name>` flag (preserving `-p`/`--profile` for source Chrome directories), plus Rust `--profile <NAME>`, `--profiles-dir`, and `--block-private-networks` flags.
  - Blocked direct `proxyServer` / `proxy` / `proxyBypassList` parameters in `browser_tabs` to prevent prompt-injection proxy exfiltration; only local pre-registered `profile` names are accepted.
- **Pure-Rust Loopback CDP Lifecycle REST API (`rust/sessfork-mcp/src/api_server.rs`, `src/sessfork/api_client.py`)**:
  - Added `sessfork-mcp serve-api` (`127.0.0.1` only, `0600` 256-bit OS CSPRNG Bearer token with constant-time auth, strict `Host` + `Origin` + `Sec-Fetch-Site` guards, `16 KiB` header / `64 KiB` body caps, `409` single-owner profile lease lock, process-isolated Moli or `chrome-headless-shell` children, `/v1/sessions/{id}/touch` heartbeat, zero credential-read routes, and Unix `killpg` / Win32 Job Object orphan reaping).
  - Added zero-dependency Python client `SessforkApiClient` and `open_profile_session()` context manager for Playwright / Puppeteer / Crawl4AI pipelines.
- **2-Phase Non-Blocking Human Takeover (`browser_handoff`, `rust/sessfork-mcp/src/handoff.rs`, `browser.rs`, `mcp.rs`, `main.rs`)**:
  - Registered MCP tool #20 `browser_handoff` (`destructiveHint: true`, `openWorldHint: true`; actions `start`, `status`, `complete`, `cancel`) plus `--headed-browser`, `--no-handoff`, and `--handoff-timeout-secs` (`60..=3600`, default `600s`).
  - Launches an isolated `0700` `--user-data-dir` desktop Chromium window on `http(s)://` URLs with `2s` start cooldown and `MAX_ACTIVE_HANDOFFS=1`, pulls back only cookies & isolated-world `localStorage` matching `{start_host, end_host} ∪ allowDomains` (with optional domain-scoped `persist=true` atomic save and zero credential echo), and verified live on real macOS desktop Chrome (`--new-window`) as well as automated headless `D13.1..D13.3` tests.
- **Expanded `29/29` Adversarial Security Suite (`scripts/security_verify.py`, `docs/security-report.md`)**:
  - Added `D11` (proxy/leak guard & emulation), `D12` (profile vault & `serve-api` auth/isolation/zero-orphan), and `D13` (`browser_handoff` scheme guard, concurrency/cooldown, foreign-cookie drop, zero secret echo, cancel/EOF teardown) — `29/29 PASS`, `72/72` Rust tests, `64/64` Python tests.

## [0.3.2] - 2026-12-03

Fail-closed local file upload (`browser_file_upload`), complete MCP tool `annotations` across all 19 tools, AI-native plugin distribution manifests, and expanded `20/20` adversarial security verification.

### Added
- **Fail-Closed Local File Upload (`browser_file_upload`, `rust/sessfork-mcp/src/{storage.rs, browser.rs, mcp.rs, main.rs}`, `src/sessfork/mcp_setup.py`)**:
  - Disabled by default unless explicit repeatable `--upload-root <DIR>` allowlists are configured, with configurable `--max-upload-mb <MB>` (`1..10240`, default `100 MiB`).
  - Canonicalizes paths before root validation to block `..` traversal, symlink escapes, non-regular files, and existence oracles, and unconditionally forbids uploading from `--output-dir`, `--storage-state`, or any `.sessfork` path component even if nested inside an allowed root.
  - Supports `paths: []` to clear file inputs and prints basenames only in Action Receipts (zero local directory path echo).
- **MCP Tool `annotations` on All 19 Tools (`rust/sessfork-mcp/src/mcp.rs`)**:
  - Added truthful `title`, `readOnlyHint`, `destructiveHint`, `idempotentHint`, and `openWorldHint` annotations across every tool in `tools/list` (`6` strictly read-only closed-world inspection tools, `4` local-state tools, `2` navigation tools, and `7` destructive open-world interaction tools) for safer AI IDE permission prompts and MCP directory scoring.
- **Expanded `20/20` Adversarial Security Verification (`scripts/security_verify.py`, `docs/security-report.md`)**:
  - Added `D6::mcp_tool_annotations_complete_and_conservative` and `D10_file_upload_sandbox` (`upload_disabled_by_default_and_cli_bounds` + `upload_root_confinement_symlink_secrets_size_and_positive_control` covering `8/8` forbidden/escape/symlink vectors, zero existence oracle, oversized file rejection, and live CDP upload/clear positive control).
- **AI-Native Distribution Pack (`llms-install.md`, `.mcp.json`, `.claude-plugin/`, `.codex-plugin/`, `gemini-extension.json`, VS Code install badge)**:
  - Unified machine-readable plugin manifests and one-click install badges across Claude Code, Codex CLI, Gemini CLI, Cursor, and VS Code, and aligned all version pins and tool counts (`19 tools`, `20/20` probes) to `v0.3.2`.

## [0.3.1] - 2026-11-30

Origin-guarded cross-origin `iframe` inspection, fail-fast zero-echo action batching (`browser_batch`), optional `trusted: true` rotated box-model native CDP mouse clicks, expanded `17/17` adversarial security verification, and a zero-dependency GenericAgent integration SOP bundle (`examples/genericagent-sop/`).

### Added
- **Origin-Guarded Cross-Origin `iframe` Inspection (`rust/sessfork-mcp/src/{browser.rs, mcp.rs}`)**: Added `browser_frames` (sanitized frame tree with query/fragment/data redaction) and `frameId` / `expectedOrigin` / `isolated` parameters on `browser_evaluate` (same-origin allowed by default in an isolated CDP world, cross-origin denied by default unless explicitly origin-bound, with secondary blocks against `data:` frames and Moli `sandbox="allow-scripts"` opaque origins — zero global CSP header stripping).
- **Fail-Fast Whitelist Action Batching (`browser_batch`)**: Execute up to 12 whitelisted steps (`click`, `type`, `press_key`, `wait_for`) in a single MCP round-trip with only one final distilled snapshot/diff, zero plaintext password echo, and immediate `STOPPED_NAVIGATED` abort on page reload so subsequent refs never click the wrong page.
- **Native CDP Trusted Mouse Click (`browser_click(trusted=true)`)**: Opt-in real `mouseMoved` -> `mousePressed` -> `mouseReleased` sequence using 4-point quad-averaged `DOM.getBoxModel` coordinates (handles CSS `transform: rotate/skew` and `isTrusted`-checked controls) while keeping default zero-layout Moli speed intact.
- **17/17 Adversarial Security Verification (`scripts/security_verify.py`)**: Added end-to-end `D9_frames_batch_and_trusted_click` black-box suite covering iframe URL redaction, TOCTOU origin mismatch rejection, isolated world `JSON.stringify` hijack resistance, batch password zero-echo & navigation fail-fast, and rotated `isTrusted` button verification (`18` tools, `45/45` Rust unit tests).
- **GenericAgent Silent Browser SOP Bundle (`examples/genericagent-sop/`)**: Added drop-in `sessfork_silent_browser_sop.md` and zero-dependency Python 3.9+ stdio JSON-RPC helper `sessfork_mcp_client.py` (with unit tests in `tests/test_genericagent_sop.py`) so `lsdefine/GenericAgent` users can run background zero-focus-theft / no-CSP-stripping browsing via `code_run` or MCP.

## [0.3.0] - 2026-11-28

Deterministic zero-layout `--compact --diff` browser protocol for small/local AI models (`-85.4%` cumulative input tokens, `-88.6%` peak RAM on Moli), universal `--cdp-url` Chrome attach, active modal scoping, persistent `RefRegistry`, Action Receipts + `WARNING: NO_OP` dead-click guard, and 160-agent parallel scale benchmarks.

### Added
- **Zero-Layout `--compact --diff` Protocol (`rust/sessfork-mcp/src/ax.rs`, `src/mcp.rs`)**:
  - Iterative explicit-stack DFS over CDP `Accessibility.getFullAXTree` (zero recursion, tested to 3,000 nested wrappers; never touches `getBoundingClientRect()` so zero-layout engines like Moli keep full speed).
  - Automatic active modal scoping (`alertdialog` / `aria-modal="true"`, including WAI-ARIA `tabindex="-1"` dialog wrappers without suppressing inner text).
  - Persistent per-document `RefRegistry` (`backendDOMNodeId -> eN`, live-set pruned above 4,096 entries, reset on full page reload).
  - Action Receipts (`ACTION_OK` / `+/-` diffs) and `WARNING: NO_OP` guard (`288 B` instead of `24 KB`) on disabled, readonly, or inert clicks to break small-model retry loops.
- **Universal `--cdp-url` Attach (`rust/sessfork-mcp/src/cdp.rs`, `src/ws_cdp.rs`)**: Attach `sessfork-mcp` directly to any local Chromium / `chrome-headless-shell` / CEF instance with a fail-closed loopback SSRF allowlist and `Drop`-guaranteed `BrowserContext` disposal (never kills the host browser).
- **Reproducible 4-Way Token & Concurrency Benchmarks (`scripts/bench_tokens.py`, `scripts/bench_scale.py`, `docs/benchmarks.md`, `docs/assets/benchmark-tokens-{en,zh}.png`)**:
  - 8-step authenticated SaaS admin SPA: `174,114 -> 25,474` cumulative input tokens (`-85.4%`, `6.83×` less; bit-for-bit parity across Chrome `--cdp-url` and Moli), `585.3 -> 66.6 MB` peak RSS (`-88.6%`) on Moli, `4.07 s -> 2.33 s` (`1.74×` faster).
  - 24 GB Apple Silicon multi-agent ceiling (`+0.0 MB` swap, `0` leaks): `56` parallel agents on pooled Chrome + Rust `--cdp-url` and `160` parallel agents on Moli + Rust pipe.
- **Runnable 14/14 Adversarial Security Verification (`scripts/security_verify.py`, `docs/security-report.md`)**: Verifies zero raw cookie/localStorage export tools in MCP `tools/list`, fail-closed `--cdp-url` loopback SSRF allowlist, isolated CDP world hydration, and explicit "Not tested ≠ clean" threat boundaries.
- **Expanded AI Client Auto-Setup & Crawl4AI Authenticated Ingest**: Added native MCP config auto-wiring for **OpenCode**, **WorkBuddy**, **Gemini CLI**, **Windsurf**, and **Codex CLI** (`codex mcp add`), plus a Crawl4AI authenticated crawl example and `fit_markdown` JSONL ingest support.

### Fixed
- **SPA `tool_type(submit=true)` & Edge-Case Hardening (`rust/sessfork-mcp`)**: Properly preserves SPA `e.preventDefault()` handlers, handles `<fieldset disabled>` / `aria-readonly` / `contenteditable`, propagates JS `exceptionDetails`, clears stale `ref_map` on `tool_navigate(snapshot=false)`, prevents 2.5 s stalls on plain-text pages in `--compact` mode, and removes spurious Chrome `[focused]` state from `SnapshotEntry` for exact cross-engine `NO_OP` parity.

## [0.2.1] - 2026-11-25

Real-machine Windows 10 QA bugfixes, zero-friction 1-command Windows installer (`install.ps1`), deterministic fixed Extension ID, and redesigned bilingual Companion Extension UI.

### Fixed
- **Windows `moli.exe` Auto-Discovery (`rust/sessfork-mcp/src/main.rs`)**: Added `%LOCALAPPDATA%\Moli\bin\moli.exe` (and `%LOCALAPPDATA%\Programs\Moli\bin\moli.exe`) ahead of legacy fallback paths in `find_moli_binary()`, matching `lexmount/moli`'s official `moli-installer.ps1` destination so `sessfork-mcp.exe` works out of the box with zero `--moli` flags.
- **Chinese Windows `register-host` Mojibake (`rust/sessfork-mcp/src/native_host.rs`)**: Captured `reg.exe` stdout/stderr via `.output()` instead of inheriting console handles so localized GBK output (`操作成功完成。`) never prints as garbled bytes in UTF-8 terminals.
- **`sessfork-mcp native-host --help` Blocking (`rust/sessfork-mcp/src/native_host.rs`)**: Handled `-h` / `--help` immediately with exit code `0` instead of blocking on stdin waiting for a Chrome Native Messaging frame.

### Added & Improved
- **Deterministic Fixed Extension ID (`eipgnmlpcpmadpbignmifidnbjfmlphm`) & Zero-Flag `register-host` (`extension/manifest.json`, `native_host.rs`)**: Embedded an RSA-2048 public key (`"key"`) and crisp vector-rendered brand icons (`extension/icons/{16,48,128}.png`) into the Manifest V3 Companion Extension, making `--extension-id` optional in `sessfork-mcp register-host`.
- **True 1-Command Windows Installer (`install.ps1`)**: Automatically detects or installs `moli.exe`, adds both `sessfork-mcp` and `moli` to User PATH, pre-registers the fixed Native Messaging host (`register-host`), auto-wires detected AI coding clients (Antigravity / Cursor / Claude Code), and copies `%USERPROFILE%\.sessfork\extension` to the Windows clipboard for instant `Ctrl+V` loading.
- **Redesigned Bilingual Companion Extension (`extension/popup.html`, `extension/popup.js`, `native_host.rs`)**: Minimalist Swiss UI with adaptive light/dark themes, auto-detected EN / 简体中文 switcher, per-domain `domainStats` (`cookies`, `httpOnlyCookies`, `origins`, `localStorageKeys`), collapsible multi-tab batch fork drawer, per-domain quick remove, 2-step safe Clear All, and progressive setup guidance.

## [0.2.0] - 2026-11-25

Native Windows x64 support (zero Python, zero Node.js, zero Tokio), built-in Chrome/Edge Native Messaging host, and auditable Manifest V3 Companion Extension solving Chrome 127+ App-Bound Encryption (`v20`) without process injection.

### Added
- **Native Windows CDP WebSocket Transport & Win32 Job Object (`rust/sessfork-mcp/src/ws_cdp.rs`, `cdp.rs`)**: Launches `moli.exe serve --host 127.0.0.1 --port 0` (kernel-assigned port read directly from child stderr, eliminating port TOCTOU) with `CREATE_NO_WINDOW` and a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) for guaranteed zero-orphan teardown, speaking pure-std RFC 6455 WebSocket (`34.2 ms` cold spawn, `0.086 ms/call` vs `23.2 ms` / `0.042 ms/call` on Unix pipe; `~784 KiB` stripped binary).
- **Built-in Native Messaging Host, Auto-Registrar & Zero-Python MCP Setup (`rust/sessfork-mcp/src/native_host.rs`, `main.rs`)**: Added `native-host` (auto-detected when launched by Chrome/Edge with `chrome-extension://` or `--parent-window=`), `register-host --extension-id <ID>` (Windows `HKCU` Registry via qualified `System32\reg.exe` + macOS/Linux JSON manifests with `\\?\` prefix stripping), and `setup --mcp-file <PATH>` atomic MCP config wiring.
- **Auditable Manifest V3 Companion Extension (`extension/`) & Windows Installer (`install.ps1`)**: ~200-line zero-dependency Chrome/Edge/Brave extension with default exact-host scoping, tab navigation origin verification, and per-click user consent so Chrome natively decrypts `v20` cookies without file locks or antivirus false positives; added PowerShell one-line installer (`install.ps1`) with TLS 1.2 enforcement and fail-closed SHA-256 verification.
- **Windows CI & Release Packaging (`.github/workflows/ci.yml`, `.github/workflows/release.yml`)**: Added `windows-latest` CI (Rust locked test/clippy/release + PowerShell AST syntax check) and automated `sessfork-mcp-windows-x64.zip` + `sessfork-extension.zip` Release assets with unified 4-manifest version checks.

## [0.1.6] - 2026-11-25

Auth-to-XERJ zero-dependency ingestion skill, Official MCP Registry manifest, and automated PyPI Trusted Publisher release pipeline.

### Added
- **Auth-to-XERJ Ingest Skill (`skills/xerj-auth-ingest/`)**: Added `SKILL.md` and zero-dependency stdlib cleaner `ingest_to_xerj.py` to convert authenticated HTML/Markdown/JSONL captures into UTF-8 Markdown with YAML frontmatter, built-in secret/JWT/Bearer/Cookie redaction (`<REDACTED>`), loopback-only XERJ URL validation, path-traversal guards, dry-run default, and safe `xerj autoindex` invocation, plus unit & isolated E2E tests (`tests/test_xerj_auth_ingest.py`) and XERJ ecosystem cross-links in `README.md` / `README.zh-CN.md`.
- **Official MCP Registry & PyPI Publishing (`server.json`, `.github/workflows/release.yml`)**: Added `server.json` (`io.github.wasabihu/sessfork`) and automated PyPI Trusted Publisher (`uv build` + OIDC) and Official MCP Registry publishing jobs on `v*` tags.

## [0.1.5] - 2026-11-25

Comprehensive security hardening release across the Python CLI, local Studio UI, installer/CI supply chain, and native Rust `sessfork-mcp` server, plus native Moli WebMCP bridge and structure-first Markdown extraction.

### Security
- **Cross-Origin LocalStorage Isolation & Authoritative Page URLs (`rust/sessfork-mcp`)**:
  - Moved `Page.addScriptToEvaluateOnNewDocument` LocalStorage hydration into an isolated CDP world (`worldName`) backed by a JS `Map` (eliminating `Object.prototype` lookup), and filtered hot-reload live sync strictly in Rust per tab origin via `Page.createIsolatedWorld` so an untrusted open tab never receives another origin's LocalStorage secrets.
  - Switched `Page URL` and tab origin tracking (`sync_current_page_meta`, `browser_extract_markdown`, `browser_webmcp_list/call`) to browser-authoritative CDP `Page.getFrameTree` and eliminated main-world `window.JSON.stringify` reliance.
  - Added frame origin attribution (`frameUrl`, `frameOrigin`, `isTopFrame`, `sameOriginWithTop`) to `browser_webmcp_list` and restricted implicit `browser_webmcp_call` (without explicit `frameId`) to same-origin frames.
  - Hardened `browser_take_screenshot` fail-closed (`0600`, `O_NOFOLLOW`, rejecting path traversal, hidden files like `.sessfork-state.json`, non-`.png` extensions, and symlinks), narrowed `browser_navigate` to `http://`, `https://`, and `about:blank`, hid filesystem existence oracles & sanitized JSON parse errors in `browser_set_storage_state`, fixed $O(N^2)$ CDP frame scanning + added 64 MiB frame cap and console/WebMCP memory bounds, and prevented `Drop` deadlock if a grandchild holds FD 4.
- **Fail-Closed Domain Allowlist & Credential Storage Hardening (`chrome.py`, `localstorage.py`, `state.py`, `crypto.py`, `cli.py`)**:
  - Blocked blank/whitespace domain arguments (`sessfork ""`, `sessfork --clear ""`) from silently degrading into `--all-domains` export or full state wipe; decoupled explicit `all_domains` from empty lists.
  - Fixed symlink guards to run **before** `.resolve()` across `state.json`, `playwright-output/.sessfork-state.json`, `keys.json`, lock files, Cookie DB sidecars (`-wal`/`-shm`/`-journal` checked before `sqlite3.connect`), and `Local Storage/leveldb` directories; enforced `O_NOFOLLOW` on snapshot file copies and eliminated `0755->0700` creation race and FD leak.
  - Enforced strict `SHA256(host_key)` verification on Chrome v24+ cookie decryption (preventing blind 32-byte stripping and broken stale-key self-healing), validated `profile` names against path traversal, expanded shared public suffix & generic second-level ccTLD guards, pruned logged-out cookies on domain refresh, fixed pre-1970 expired cookie resurrection, validated AES key/IV lengths before `ctypes` calls, and hardened LevelDB partial-block recovery.
- **Local Studio UI & Supply Chain Hardening (`ui_server.py`, `moli_bridge.py`, `mcp_setup.py`, `install.sh`, `docs/index.html`, `.github/workflows/*`)**:
  - Enforced strict loopback `Host` (exact bound port), `Origin`, `Sec-Fetch-Site`, anti-clickjacking headers (`X-Frame-Options: DENY`, `CSP: frame-ancestors 'none'`), and per-session authentication across all `GET` and `POST` Studio UI routes, with `0600` local HTML auto-POST launcher so tokens never appear in OS argv; fail-closed on empty/oversized (`413`) JSON bodies in `/api/clear` and validated `profile`/`browser` in `/api/fork`.
  - Bypassed `HTTP_PROXY`/`ALL_PROXY` during local `moli_bridge` loopback readiness probes and documented multi-user tradeoffs of the legacy TCP fallback.
  - Bundled canonical `SKILL.md` into wheel package data (`src/sessfork/data/SKILL.md`) with complete `--caps=storage` read-tool bans and atomic symlink-safe skill installation.
  - Pinned `install.sh` and `docs/index.html` downloads to release tags with `--proto '=https' --tlsv1.2`, single-member tar extraction + symlink checks, atomic `0700` dir / staging installs, strict `:port` validation in the web command builder, full 40-char Commit SHA Action pins, `cargo --locked`, and `RELEASE_TAG` validation in CI/Release workflows.

### Added
- **Native Moli WebMCP Bridge & Structure-First Markdown (`rust/sessfork-mcp`)**: Added `browser_webmcp_list`, `browser_webmcp_call` (with declarative manual-confirmation guard), and zero-layout `browser_extract_markdown`.
- **Cookie Snapshot & CHIPS Isolation (`chrome.py`, `cdp.rs`)**: Preferred `Network/Cookies` over stale root `Cookies`, excluded third-party CHIPS partitioned cookies by default with deterministic priority deduplication, added `vivaldi` & `chromium` browser mappings, and added process-group (`setpgid`/`killpg`) teardown on timeout.

## [0.1.4] - 2026-11-24

Native 605 KB Rust `sessfork-mcp` CDP pipe server, Linux arm64 support, cross-process `fcntl.flock` locking, local Studio UI, and Dual-Engine Moli routing.

## [0.1.3] - 2026-11-23

Fix macOS headless Chrome multi-origin `storageState` crashes by auto-pinning Playwright's `chrome-headless-shell`.

### Fixed
- **macOS Multi-Origin Headless Crash (`mcp_setup.py`)**: Added shallow Playwright cache discovery (`find_playwright_headless_shell()`) that selects the highest numeric `chromium_headless_shell-<rev>` binary for the host architecture (skipping symlinks and non-executable files) and automatically appends `--executable-path=<chrome-headless-shell>` in `build_playwright_mcp_entry()` on macOS. This avoids system Chrome's `--headless --isolated --storage-state` crash (`Mach rendezvous failed` / `Target page, context or browser has been closed`) when hydrating many LocalStorage origins. Supports `PLAYWRIGHT_BROWSERS_PATH` and `SESSFORK_BROWSER_EXECUTABLE_PATH` (including `system` / `none` to disable auto-pinning, or an explicit executable path on any OS).
- **MCP Diagnostics & Setup Guidance (`mcp_setup.py`, `cli.py`)**: Added `inspect_mcp_headless_shell()` and surfaced `playwright_headless_shell`, pinned/unpinned/stale MCP config status, and actionable macOS warnings in `sessfork --status` (text and `--json`) and `sessfork --setup`.

## [0.1.2] - 2026-11-19

Zero-restart MCP hot reload and one-shot domain refresh.

### Added
- **Zero-Restart Hot Reload (`state.py`, `SKILL.md`)**: Atomically mirrors `state.json` (`0600`) inside Playwright MCP's `0700` `--output-dir` (`~/.sessfork/playwright-output/.sessfork-state.json`) so running `sessfork-browser` instances can hot-reload updated sessions in-memory via `browser_set_storage_state` without restarting MCP.
- **One-Shot Refresh (`cli.py`, `state.py`)**: Added `-r` / `--refresh` to re-fork all domains currently saved in `state.json` (plus any newly specified domains) in a single command, powered by `list_state_domains()` subdomain collapsing.

## [0.1.1] - 2026-11-19

Security hardening release.

### Security
- **Linux In-Memory AES (`crypto.py`)**: Replaced `openssl enc -K ...` subprocess invocation with direct `ctypes` OpenSSL `libcrypto` (`EVP_*`) calls so derived keys never appear in `/proc/<pid>/cmdline`.
- **Pinned MCP Package (`mcp_setup.py`)**: Pinned `@playwright/mcp@0.0.85` instead of floating `@latest` (overridable via `SESSFORK_PLAYWRIGHT_MCP_PKG`), explicitly enforced `0700` permissions on `~/.sessfork` and `playwright-output/`, and made MCP config writes atomic with `0600` mode for new files.
- **Domain Allowlist & Public Suffix Guards (`chrome.py`, `docs/index.html`)**: Validated hostname characters, rejected bare single-label TLDs (except `localhost`) and multi-tenant public suffixes (`github.io`, `vercel.app`, `co.uk`, etc.), and hardened the interactive web generator input normalizer.
- **Symlink Guards (`chrome.py`, `localstorage.py`)**: Refused symlinked Cookie SQLite databases and skipped symlinked WAL/SHM sidecars and LevelDB files during snapshot extraction.
- **Installer Hardening (`install.sh`)**: Explicitly enforced `0700` on `~/.sessfork`, fixed GNU/BSD `mktemp` template compatibility, and pinned default ref to `v0.1.1`.

## [0.1.0] - 2026-11-18

First public release.

### Added
- Lock-free fork of Chromium SQLite `Cookies` (incl. Chrome 130+ `meta.version >= 24`) and LevelDB `Local Storage` into a `0600` Playwright `storageState` file.
- Pure-Python LevelDB SSTable/WAL + Snappy reader with MVCC tombstone handling.
- Auto-wiring of the headless `sessfork-browser` MCP server (`@playwright/mcp --headless --isolated`) for Antigravity, Claude Code and Cursor (`--target auto`), plus `SKILL.md` installation. Snapshots/screenshots are written to `~/.sessfork/playwright-output/` instead of the agent's current project directory.
- One-line installer (`install.sh`) and `uvx` zero-install usage.
- `--refresh-key`, `--purge-keys`, and opt-in `--cache-key` for the derived Safe Storage key (cache is **off** by default).
- Bilingual documentation (English / 简体中文), SVG diagrams and an interactive guide on GitHub Pages.
- `SECURITY.md` with threat model and private reporting channel.

[0.3.1]: https://github.com/wasabihu/sessfork/releases/tag/v0.3.1
[0.3.0]: https://github.com/wasabihu/sessfork/releases/tag/v0.3.0
[0.2.1]: https://github.com/wasabihu/sessfork/releases/tag/v0.2.1
[0.2.0]: https://github.com/wasabihu/sessfork/releases/tag/v0.2.0
[0.1.6]: https://github.com/wasabihu/sessfork/releases/tag/v0.1.6
[0.1.5]: https://github.com/wasabihu/sessfork/releases/tag/v0.1.5
[0.1.4]: https://github.com/wasabihu/sessfork/releases/tag/v0.1.4
[0.1.3]: https://github.com/wasabihu/sessfork/releases/tag/v0.1.3
[0.1.2]: https://github.com/wasabihu/sessfork/releases/tag/v0.1.2
[0.1.1]: https://github.com/wasabihu/sessfork/releases/tag/v0.1.1
[0.1.0]: https://github.com/wasabihu/sessfork/releases/tag/v0.1.0
