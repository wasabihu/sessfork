"""One-command CLI entry point for sessfork (Cookies + LevelDB LocalStorage)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from sessfork import __version__
from sessfork.chrome import (
    BrowserProfileError,
    compute_browser_source_fingerprint,
    extract_browser_session,
    normalize_domain_filter,
)
from sessfork.direct_api import (
    DEFAULT_MAX_CHARS,
    DEFAULT_TIMEOUT_SECS,
    EXIT_AUTH_EXPIRED,
    EXIT_ERROR,
    EXIT_EXPECTATION_FAILED,
    EXIT_OK,
    EXIT_WAF_FALLBACK,
    READ_ONLY_METHODS,
    VALID_FORMATS,
    DirectApiError,
    ExpectSpec,
    _format_skipped_cookies_tag,
    delete_recipe,
    evaluate_action_proof,
    execute_direct_request,
    format_shape_output,
    infer_json_shape_py,
    list_recipes,
    load_recipe,
    parse_expect_expressions,
    parse_param_assignments,
    render_recipe_json_body,
    render_recipe_url,
    save_recipe,
    shape_output_text,
    suggest_projection_py,
    validate_output_options,
    validate_proof_out_path,
    write_action_proof_0600,
)
from sessfork.crypto import (
    BROWSER_KEYRING_MAP,
    CryptoError,
    clear_cached_aes_keys,
    list_cached_key_browsers,
)
from sessfork.localstorage import LevelDBFormatError
from sessfork.mcp_setup import (
    MCP_SERVER_NAME,
    VALID_ENGINES,
    ensure_mcp_configured,
    inspect_mcp_headless_shell,
    install_agent_skills,
    normalize_deny_packs_spec,
    normalize_packs_spec,
    packs_enables_guard,
    target_mcp_config_paths,
)
from sessfork.moli_bridge import run_managed_moli_mcp
from sessfork.providers import (
    DEFAULT_PROVIDER_TIMEOUT_SECS,
    EXIT_INVALID_REQUEST,
    PROVIDER_PROTOCOL,
    ProviderError,
    ProviderSyncResult,
    check_provider_health,
    group_domains_by_provenance,
    list_providers,
    parse_provider_options,
    sync_with_provider,
    validate_provider_name,
    validate_timeout_secs,
    validate_ttl_secs,
)
from sessfork.rules import (
    VALID_RULE_TARGETS,
    inspect_global_rules,
    install_global_rules,
    remove_global_rules,
    render_rule_block,
)
from sessfork.seed import SeedError, seed_chrome_user_data_dir, validate_seed_target_dir
from sessfork.profiles import (
    VALID_EMULATION_MODES,
    VALID_PROFILE_ENGINES,
    create_or_update_profile,
    default_profiles_dir,
    delete_profile,
    list_profiles,
    load_profile,
    profile_hot_reload_mirror_path,
    profile_state_path,
    redact_profile_record,
)
from sessfork.vendors import (
    SUPPORTED_CREATE_PRESETS,
    SUPPORTED_IMPORT_VENDORS,
    build_attach_launcher,
    build_fingerprint_chromium_launcher,
    build_moltskin_chromium_launcher,
    discover_and_import_vendors,
    rotate_profile_seed,
)
from sessfork.state import (
    DEFAULT_STATE_PATH,
    build_fork_scope_key,
    clear_state,
    hot_reload_state_path,
    list_state_domains,
    prune_state,
    record_source_fingerprint_cache,
    summarize_state,
    try_short_circuit_unchanged_fork,
    upsert_session_state,
)
from sessfork.ui_server import serve_ui

_DEFAULT_EXTRACT_BROWSER_SESSION = extract_browser_session


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sessfork",
        description=(
            "Fork live Chrome auth state (SQLite Cookies + LevelDB LocalStorage) into a "
            "background headless MCP browser (Antigravity, Claude Code, Cursor, OpenCode, Gemini CLI, WorkBuddy, Windsurf, Codex CLI) with zero window focus theft."
        ),
        epilog=(
            "Examples:\n"
            "  sessfork github.com linear.app  # Fork Cookies + LocalStorage & auto-wire MCP\n"
            "  sessfork app.spa.io --no-cookies # Fork pure JWT/SPA LocalStorage without Keychain prompt\n"
            "  sessfork seed x.com dev.to --user-data-dir ~/.cache/chrome-ai-headless\n"
            "  sessfork api get https://api.example.com/v1/items --pick id,title --format tsv\n"
            "  sessfork --refresh              # Re-fork all domains already saved in state.json\n"
            "  sessfork --setup                # One-click wire MCP config + install Agent SKILL.md\n"
            "  sessfork rules print            # Print concise global routing rule snippet\n"
            "  sessfork rules install          # Opt-in install global routing rule (with conflict check)\n"
            "  sessfork --status               # Show forked Cookie domains & LocalStorage origins\n"
            "  sessfork --clear linear.app     # Remove forked Cookies & LocalStorage for linear.app"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "domains",
        nargs="*",
        help="Domain(s) or URL(s) to fork from your live browser (e.g. github.com linear.app)",
    )
    parser.add_argument(
        "-b",
        "--browser",
        choices=sorted(BROWSER_KEYRING_MAP.keys()),
        default="chrome",
        help="Source Chromium browser (default: chrome)",
    )
    parser.add_argument(
        "-p",
        "--profile",
        default=None,
        help="Browser profile folder name (e.g. 'Default', 'Profile 4'; falls back to SESSFORK_DEFAULT_PROFILE, or auto-detected by mtime)",
    )
    parser.add_argument(
        "--db-path",
        type=Path,
        default=None,
        help="Explicit path to a Chromium Cookies SQLite file",
    )
    parser.add_argument(
        "--leveldb-path",
        type=Path,
        default=None,
        help="Explicit path to a Chromium Local Storage/leveldb directory",
    )
    parser.add_argument(
        "--no-cookies",
        action="store_true",
        help="Skip SQLite Cookies extraction (extract LevelDB LocalStorage only, zero Keychain prompt)",
    )
    parser.add_argument(
        "--no-local-storage",
        action="store_true",
        help="Skip LevelDB LocalStorage extraction (extract SQLite Cookies only)",
    )
    parser.add_argument(
        "-s",
        "--state-file",
        type=Path,
        default=DEFAULT_STATE_PATH,
        help=f"Playwright storageState output path (default: {DEFAULT_STATE_PATH})",
    )
    parser.add_argument(
        "--vault",
        default=None,
        help=(
            "Target named sessfork profile vault under ~/.sessfork/profiles/<name>/ "
            "(create with `sessfork profile create <name>`; distinct from source Chrome -p/--profile)"
        ),
    )
    parser.add_argument(
        "-t",
        "--target",
        choices=("auto", "antigravity", "claude", "cursor", "opencode", "gemini", "workbuddy", "windsurf", "codex", "all", "none"),
        default="auto",
        help="Agent MCP config to auto-wire (default: auto-detect installed harnesses; use 'none' to skip)",
    )
    parser.add_argument(
        "--engine",
        choices=VALID_ENGINES,
        default=None,
        help=(
            "Browser engine mode for MCP wiring: 'chrome' (default chrome-headless-shell), "
            "'moli' (auto-managed Rust Moli, zero manual `moli serve`), or "
            "'dual' (fast `sessfork-moli` + lazy 0 MB `sessfork-browser` Chrome fallback)"
        ),
    )
    parser.add_argument(
        "--with-moli",
        action="store_true",
        help="Shorthand for `--engine dual` (wires both managed `sessfork-moli` and lazy Chrome fallback)",
    )
    parser.add_argument(
        "--cdp-endpoint",
        default=None,
        help=(
            "Attach Playwright MCP to an external CDP server such as `moli serve` "
            "(e.g. 'http://127.0.0.1:9222'); pass 'local' or 'none' to switch back to local headless Chromium"
        ),
    )
    parser.add_argument(
        "--ui",
        action="store_true",
        help="Launch the local 127.0.0.1 web control panel to switch engines and manage forked domains",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Optional loopback port for `--ui` (default: random free port)",
    )
    parser.add_argument(
        "--no-open",
        action="store_true",
        help="Do not automatically open the system browser when running `--ui`",
    )
    parser.add_argument(
        "--mcp-bridge",
        choices=("moli",),
        default=None,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--replace",
        action="store_true",
        help="Replace existing state.json instead of incrementally merging domains",
    )
    parser.add_argument(
        "-r",
        "--refresh",
        action="store_true",
        help="Re-fork all domains currently saved in state.json (can be combined with new domains)",
    )
    parser.add_argument(
        "--all-domains",
        action="store_true",
        help="Fork all active cookies and LocalStorage origins from the browser profile (use with caution)",
    )
    parser.add_argument(
        "--setup",
        action="store_true",
        help="Install headless MCP config and global SKILL.md for one-sentence agent usage",
    )
    rule_group = parser.add_mutually_exclusive_group()
    rule_group.add_argument(
        "--install-rule",
        action="store_true",
        help="Opt-in: install concise global routing rule for --target (skips existing custom rules unless --force-rule)",
    )
    rule_group.add_argument(
        "--remove-rule",
        action="store_true",
        help="Remove sessfork-managed global routing rule for --target (preserves surrounding user content)",
    )
    parser.add_argument(
        "--force-rule",
        action="store_true",
        help="Bypass custom-rule conflict skip when used with --install-rule",
    )
    parser.add_argument(
        "--upload-root",
        action="append",
        dest="upload_roots",
        metavar="DIR",
        help="Repeatable allowlisted directory for sessfork-moli file uploads/valueFromFile (merged with existing roots by default)",
    )
    parser.add_argument(
        "--replace-upload-roots",
        action="store_true",
        help="Replace existing --upload-root entries in MCP configs instead of merging them",
    )
    parser.add_argument(
        "--max-upload-mb",
        type=int,
        default=None,
        metavar="MB",
        help="Max single-file size in MiB (1..10240) configured on sessfork-moli",
    )
    guard_group = parser.add_mutually_exclusive_group()
    guard_group.add_argument(
        "--guard-destructive",
        action="store_true",
        dest="guard_destructive",
        default=None,
        help="Enable --guard-destructive on sessfork-moli to intercept high-risk clicks/submits/mutations",
    )
    guard_group.add_argument(
        "--no-guard-destructive",
        action="store_false",
        dest="guard_destructive",
        help="Disable --guard-destructive on sessfork-moli during setup/refresh",
    )
    parser.add_argument(
        "--provider",
        default=None,
        help=(
            "StorageState provider to sync from (built-in: chrome-local, native-host, "
            "fingerprint-vendor, file-import; or external sessfork-provider-<name>)"
        ),
    )
    parser.add_argument(
        "--external-provider",
        action="store_true",
        help="Resolve --provider from external ~/.sessfork/providers/ or PATH instead of built-in registry",
    )
    parser.add_argument(
        "--ttl",
        type=int,
        default=None,
        metavar="SECS",
        help="Optional session TTL in seconds (0..604800 / 7d); clamps cookie expires and writes ttl.json",
    )
    parser.add_argument(
        "--provider-opt",
        action="append",
        dest="provider_opts",
        default=[],
        metavar="KEY=VAL",
        help="Repeatable key=val option passed via stdin JSON to the selected provider",
    )
    parser.add_argument(
        "--provider-timeout",
        type=int,
        default=DEFAULT_PROVIDER_TIMEOUT_SECS,
        metavar="SECS",
        help=f"External provider execution timeout in seconds (1..120, default {DEFAULT_PROVIDER_TIMEOUT_SECS})",
    )
    parser.add_argument(
        "--toolset",
        choices=("core", "full"),
        default=None,
        help="MCP advertised toolset for sessfork-moli ('full' default; 'core' advertises 9 core tools for -83.1%% schema tokens)",
    )
    parser.add_argument(
        "--packs",
        default=None,
        metavar="CSV",
        help=(
            "Comma-separated MCP capability packs or preset for sessfork-moli "
            "(e.g. core,extract,handoff or minimal|research|triage|automation|all; conflicts with --toolset)"
        ),
    )
    parser.add_argument(
        "--deny-packs",
        default=None,
        metavar="CSV",
        help="Comma-separated MCP capability packs to hard-deny on sessfork-moli (e.g. eval; 'none' clears)",
    )
    dynamic_group = parser.add_mutually_exclusive_group()
    dynamic_group.add_argument(
        "--dynamic-packs",
        action="store_true",
        dest="dynamic_packs",
        default=None,
        help="Enable dynamic on-demand MCP pack loading (`browser_load_pack`) on sessfork-moli",
    )
    dynamic_group.add_argument(
        "--no-dynamic-packs",
        action="store_false",
        dest="dynamic_packs",
        help="Disable --dynamic-packs on sessfork-moli during setup/refresh",
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="Inspect currently forked domains, LocalStorage origins, and MCP status",
    )
    parser.add_argument(
        "--clear",
        action="store_true",
        help="Clear saved cookies and LocalStorage origins (for specified domains, or all if omitted)",
    )
    parser.add_argument(
        "--prune",
        action="store_true",
        help="Prune expired cookies and oversized non-auth LocalStorage cache blobs from state file",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview --prune byte savings without modifying disk",
    )
    parser.add_argument(
        "--max-ls-kb",
        type=int,
        default=32,
        metavar="KB",
        help="Max LocalStorage value size in KiB retained by --prune (1..4096, default 32)",
    )
    parser.add_argument(
        "--cache-key",
        action="store_true",
        help=(
            "Opt-in: cache the derived Safe Storage key in ~/.sessfork/keys.json (0600) to skip "
            "future Keychain prompts. Trade-off: any process running as your user could read it."
        ),
    )
    parser.add_argument(
        "--refresh-key",
        action="store_true",
        help="Force re-reading Safe Storage key from OS Keychain (updates the cache if --cache-key is set)",
    )
    parser.add_argument(
        "--purge-keys",
        action="store_true",
        help="Remove cached derived Safe Storage keys (~/.sessfork/keys.json)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON summary (never includes secret cookie/token values)",
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"sessfork {__version__}",
    )
    return parser


def _run_profile_cli(profile_argv: List[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="sessfork profile",
        description="Manage named sessfork profile vaults (isolated state, proxy, timezone, locale, ephemeral).",
    )
    sub = parser.add_subparsers(dest="profile_action")

    def _add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "-s",
            "--state-file",
            type=Path,
            default=DEFAULT_STATE_PATH,
            help=f"Root state path used to locate profiles/ (default: {DEFAULT_STATE_PATH})",
        )
        p.add_argument(
            "--json",
            action="store_true",
            dest="as_json",
            help="Emit machine-readable redacted JSON (never includes proxy passwords or cookies)",
        )

    p_create = sub.add_parser("create", help="Create or update a named profile vault")
    p_create.add_argument("name", help="Profile slug (lowercase letters, digits, '-' and '_')")
    p_create.add_argument("--domains", nargs="*", default=[], help="Default domain allowlist (comma or space separated)")
    p_create.add_argument("--proxy", default=None, help="Per-context proxy URL (http/https/socks5/socks5h/socks4/socks4a)")
    p_create.add_argument("--proxy-bypass", default=None, help="Comma-separated proxy bypass hosts/CIDRs")
    p_create.add_argument(
        "--no-require-proxy",
        action="store_true",
        help="Disable fail-closed TCP reachability check before context creation",
    )
    p_create.add_argument("--preflight-url", default=None, help="Optional preflight verification URL")
    p_create.add_argument("--expected-country", default=None, help="Expected 2-letter ISO-3166 exit country (requires --preflight-url)")
    p_create.add_argument("--timezone", default=None, help="IANA timezone override (e.g. America/New_York)")
    p_create.add_argument("--locale", default=None, help="Browser locale override (e.g. en-US)")
    p_create.add_argument("--accept-language", default=None, help="HTTP Accept-Language header override")
    p_create.add_argument("--engine", choices=sorted(VALID_PROFILE_ENGINES), default=None, help="Preferred engine (moli, chrome, attach, spawn, or http)")
    p_create.add_argument("--emulation", choices=sorted(VALID_EMULATION_MODES), default=None, help="Emulation strategy ('standard' or 'passthrough')")
    p_create.add_argument("--preset", choices=SUPPORTED_CREATE_PRESETS, default=None, help="Fingerprint browser preset (fingerprint-chromium or moltskin-chromium)")
    p_create.add_argument("--executable", default=None, help="Explicit fingerprint browser binary path for --preset")
    p_create.add_argument("--seed", type=int, default=None, help="32-bit positive fingerprint seed (1..=2147483647)")
    p_create.add_argument("--headed", action="store_true", help="Launch preset browser in headed mode (omit --headless=new)")
    p_create.add_argument("--attach-cdp", default=None, help="Configure 'attach' primitive targeting a 127.0.0.1 loopback CDP endpoint")
    p_create.add_argument("--ephemeral", action="store_true", help="Memory-only profile (never persists state.json to disk)")
    _add_common(p_create)

    p_import = sub.add_parser("import", help="Auto-discover BitBrowser / AdsPower / ShardBrowser profiles and import 3-primitive configs")
    p_import.add_argument("--vendor", choices=SUPPORTED_IMPORT_VENDORS, default="auto", help="Vendor to discover (default: auto)")
    p_import.add_argument("--port", type=int, default=None, help="Explicit 127.0.0.1 API port for the selected vendor")
    p_import.add_argument("--token", default=None, help="Optional vendor API key / Bearer token (or set SESSFORK_VENDOR_TOKEN)")
    p_import.add_argument("--prefix", default=None, help="Custom slug prefix for imported profiles")
    p_import.add_argument("--no-close-on-exit", action="store_true", help="Leave vendor browser running when MCP session closes")
    _add_common(p_import)

    p_rotate = sub.add_parser("rotate-seed", help="Rotate a spawn profile's 32-bit fingerprint seed and wipe user-data/")
    p_rotate.add_argument("name", help="Target profile slug")
    p_rotate.add_argument("--seed", type=int, default=None, help="Explicit replacement 32-bit seed (random if omitted)")
    p_rotate.add_argument("--keep-user-data", action="store_true", help="Do not wipe user-data/ directory during seed rotation")
    _add_common(p_rotate)

    p_list = sub.add_parser("list", help="List named profile vaults (redacted)")
    _add_common(p_list)

    p_show = sub.add_parser("show", help="Show redacted metadata for a single profile vault")
    p_show.add_argument("name", help="Profile slug")
    _add_common(p_show)

    p_delete = sub.add_parser("delete", help="Delete a named profile vault and its hot-reload mirror")
    p_delete.add_argument("name", help="Profile slug")
    _add_common(p_delete)

    p_fork = sub.add_parser("fork", help="Fork browser cookies & LocalStorage into a named profile vault")
    p_fork.add_argument("name", help="Target profile slug")
    p_fork.add_argument("domains", nargs="*", help="Domains to fork (defaults to profile's configured domains)")
    p_fork.add_argument("-b", "--browser", choices=sorted(BROWSER_KEYRING_MAP.keys()), default="chrome")
    p_fork.add_argument("-p", "--profile", default=None, help="Source Chrome profile folder name")
    p_fork.add_argument("--db-path", type=Path, default=None)
    p_fork.add_argument("--leveldb-path", type=Path, default=None)
    p_fork.add_argument("--no-cookies", action="store_true")
    p_fork.add_argument("--no-local-storage", action="store_true")
    p_fork.add_argument("--replace", action="store_true")
    p_fork.add_argument("--cache-key", action="store_true")
    p_fork.add_argument("--refresh-key", action="store_true")
    _add_common(p_fork)

    p_refresh = sub.add_parser("refresh", help="Re-fork saved domains for a named profile vault")
    p_refresh.add_argument("name", help="Target profile slug")
    p_refresh.add_argument("domains", nargs="*", help="Optional extra domains to include")
    p_refresh.add_argument("-b", "--browser", choices=sorted(BROWSER_KEYRING_MAP.keys()), default="chrome")
    p_refresh.add_argument("-p", "--profile", default=None, help="Source Chrome profile folder name")
    p_refresh.add_argument("--db-path", type=Path, default=None)
    p_refresh.add_argument("--leveldb-path", type=Path, default=None)
    p_refresh.add_argument("--no-cookies", action="store_true")
    p_refresh.add_argument("--no-local-storage", action="store_true")
    p_refresh.add_argument("--cache-key", action="store_true")
    p_refresh.add_argument("--refresh-key", action="store_true")
    _add_common(p_refresh)

    p_clear = sub.add_parser("clear", help="Clear cached cookies & origins for a named profile vault")
    p_clear.add_argument("name", help="Target profile slug")
    p_clear.add_argument("domains", nargs="*", help="Optional domains to clear (omit to clear all)")
    _add_common(p_clear)

    p_prune = sub.add_parser("prune", help="Prune expired cookies & oversized LocalStorage blobs in a vault")
    p_prune.add_argument("name", help="Target profile slug")
    p_prune.add_argument("--max-ls-kb", type=int, default=32, help="Max retained LocalStorage value size in KiB (1..4096)")
    p_prune.add_argument("--dry-run", action="store_true", help="Preview savings without modifying disk")
    p_prune.add_argument("domains", nargs="*", help="Optional domains to prune (omit for all)")
    _add_common(p_prune)

    extra_tail: List[str] = []
    if "--" in profile_argv:
        dd_idx = profile_argv.index("--")
        extra_tail = profile_argv[dd_idx + 1 :]
        profile_argv = profile_argv[:dd_idx]

    args = parser.parse_args(profile_argv)
    if not args.profile_action:
        if extra_tail:
            parser.error(f"unrecognized arguments: {' '.join(extra_tail)}")
        parser.print_help()
        return 0
    if extra_tail:
        if args.profile_action in ("fork", "refresh", "clear", "prune"):
            args.domains = list(args.domains) + extra_tail
        else:
            parser.error(f"unrecognized arguments: {' '.join(extra_tail)}")

    as_json = bool(getattr(args, "as_json", False))
    profiles_dir = default_profiles_dir(args.state_file.expanduser())

    try:
        if args.profile_action == "create":
            if args.preset and args.attach_cdp:
                raise BrowserProfileError("Cannot combine --preset with --attach-cdp")
            launcher_cfg: Optional[Dict[str, Any]] = None
            vendor_slug: Optional[str] = None
            eff_emulation = args.emulation
            if args.preset == "fingerprint-chromium":
                launcher_cfg = build_fingerprint_chromium_launcher(
                    executable=args.executable,
                    seed=args.seed,
                    headless=not args.headed,
                )
                vendor_slug = "fingerprint-chromium"
                if eff_emulation is None:
                    eff_emulation = "passthrough"
            elif args.preset == "moltskin-chromium":
                launcher_cfg = build_moltskin_chromium_launcher(
                    executable=args.executable,
                    seed=args.seed,
                    headless=not args.headed,
                )
                vendor_slug = "moltskin-chromium"
                if eff_emulation is None:
                    eff_emulation = "passthrough"
            elif args.attach_cdp:
                launcher_cfg = build_attach_launcher(args.attach_cdp)
                if eff_emulation is None:
                    eff_emulation = "passthrough"
            elif args.executable or args.seed is not None or args.headed:
                raise BrowserProfileError(
                    f"--executable, --seed, and --headed require --preset ({' or '.join(SUPPORTED_CREATE_PRESETS)})"
                )

            saved_cfg, summary = create_or_update_profile(
                args.name,
                profiles_dir=profiles_dir,
                domains=args.domains,
                proxy=args.proxy,
                proxy_bypass_list=args.proxy_bypass,
                require_proxy=not args.no_require_proxy,
                preflight_url=args.preflight_url,
                expected_country=args.expected_country,
                timezone_id=args.timezone,
                locale=args.locale,
                accept_language=args.accept_language,
                engine=args.engine,
                emulation=eff_emulation,
                launcher=launcher_cfg,
                vendor=vendor_slug,
                ephemeral=args.ephemeral,
            )
            payload = {"ok": True, "action": "profile_create", "config_file": str(saved_cfg), "profile": summary}
            details = []
            if summary.get("launcher_driver"):
                details.append(f"driver={summary['launcher_driver']}")
            if summary.get("vendor"):
                details.append(f"vendor={summary['vendor']}")
            if summary.get("launcher_seed") is not None:
                details.append(f"seed={summary['launcher_seed']}")
            if summary.get("emulation") == "passthrough":
                details.append("passthrough")
            if summary["proxy_redacted"]:
                details.append(f"proxy={summary['proxy_redacted']}")
            if summary["timezone"]:
                details.append(f"tz={summary['timezone']}")
            if summary["locale"]:
                details.append(f"locale={summary['locale']}")
            if summary["ephemeral"]:
                details.append("ephemeral")
            suffix = f" ({', '.join(details)})" if details else ""
            _emit(payload, as_json, f"Saved profile '{summary['name']}' -> {saved_cfg}{suffix}")
            return 0

        if args.profile_action == "import":
            eff_token = args.token if args.token is not None else os.environ.get("SESSFORK_VENDOR_TOKEN")
            report = discover_and_import_vendors(
                vendor=args.vendor,
                profiles_dir=profiles_dir,
                port=args.port,
                token=eff_token,
                prefix=args.prefix,
                close_on_exit=not args.no_close_on_exit,
            )
            if as_json:
                print(json.dumps(report, indent=2, ensure_ascii=False))
            else:
                if not report["detected_vendors"]:
                    print("No running BitBrowser / AdsPower / ShardBrowser local API detected on 127.0.0.1.")
                else:
                    print(
                        f"Imported {report['imported_count']} profile(s) from "
                        f"{', '.join(report['detected_vendors'])} into {profiles_dir}:"
                    )
                    for it in report["profiles"]:
                        auth_note = ", auth=redacted" if it.get("has_launcher_auth") else ""
                        print(
                            f"  - {it['name']} (vendor={it['vendor']}, "
                            f"id={it['external_id']}, driver={it['launcher_driver']}{auth_note})"
                        )
                for warn in report.get("warnings") or []:
                    print(f"Warning: {warn}", file=sys.stderr)
            return 0

        if args.profile_action == "rotate-seed":
            rot = rotate_profile_seed(
                args.name,
                profiles_dir=profiles_dir,
                new_seed=args.seed,
                wipe_user_data=not args.keep_user_data,
            )
            payload = {"ok": True, "action": "profile_rotate_seed", **rot}
            wipe_note = " (wiped user-data/)" if rot["wiped_user_data"] else ""
            _emit(
                payload,
                as_json,
                f"Rotated seed for '{args.name}': {rot['old_seed']} -> {rot['new_seed']}{wipe_note}",
            )
            return 0

        if args.profile_action == "list":
            items = list_profiles(profiles_dir)
            payload = {"ok": True, "action": "profile_list", "profiles_dir": str(profiles_dir), "profiles": items}
            if as_json:
                print(json.dumps(payload, indent=2, ensure_ascii=False))
            elif not items:
                print(f"No named profiles found in {profiles_dir} (run `sessfork profile create <name>`).")
            else:
                print(f"Named profiles ({len(items)}) in {profiles_dir}:")
                for it in items:
                    tags = []
                    if it.get("launcher_driver"):
                        tags.append(f"driver={it['launcher_driver']}")
                    if it.get("vendor"):
                        tags.append(f"vendor={it['vendor']}")
                    if it.get("emulation") == "passthrough":
                        tags.append("passthrough")
                    if it["proxy_redacted"]:
                        tags.append(f"proxy={it['proxy_redacted']}")
                    if it["timezone"]:
                        tags.append(f"tz={it['timezone']}")
                    if it["locale"]:
                        tags.append(f"locale={it['locale']}")
                    if it["ephemeral"]:
                        tags.append("ephemeral")
                    else:
                        tags.append(f"{it['cookie_count']} cookies, {it['origin_count']} origins")
                    print(f"  - {it['name']}: {', '.join(tags)}")
            return 0

        if args.profile_action == "show":
            cfg = load_profile(args.name, profiles_dir)
            summary = redact_profile_record(cfg, profiles_dir)
            payload = {"ok": True, "action": "profile_show", "profile": summary}
            if as_json:
                print(json.dumps(payload, indent=2, ensure_ascii=False))
            else:
                print(f"Profile: {summary['name']}")
                if summary["domains"]:
                    print(f"  Domains: {', '.join(summary['domains'])}")
                if summary.get("launcher_driver"):
                    auth_tag = " (auth configured, redacted)" if summary.get("has_launcher_auth") else ""
                    vendor_tag = f" [{summary['vendor']}]" if summary.get("vendor") else ""
                    print(f"  Launcher: {summary['launcher_driver']}{vendor_tag}{auth_tag} (emulation={summary['emulation']})")
                if summary.get("launcher_seed") is not None:
                    print(f"  Seed: {summary['launcher_seed']}")
                if summary["proxy_redacted"]:
                    auth_tag = " (auth configured, redacted)" if summary["has_proxy_auth"] else ""
                    print(f"  Proxy: {summary['proxy_redacted']}{auth_tag} (require_proxy={summary['require_proxy']})")
                if summary["timezone"]:
                    print(f"  Timezone: {summary['timezone']}")
                if summary["locale"]:
                    print(f"  Locale: {summary['locale']}")
                print(f"  Ephemeral: {summary['ephemeral']}")
                if not summary["ephemeral"]:
                    print(f"  State: {summary['cookie_count']} cookies, {summary['origin_count']} origins ({summary['state_file']})")
            return 0

        if args.profile_action == "delete":
            existed = delete_profile(args.name, profiles_dir)
            if not existed:
                raise BrowserProfileError(f"Profile '{args.name}' not found")
            payload = {"ok": True, "action": "profile_delete", "name": args.name}
            _emit(payload, as_json, f"Deleted profile '{args.name}'.")
            return 0

        if args.profile_action in ("fork", "refresh", "clear", "prune"):
            forwarded: List[str] = [
                "--vault",
                args.name,
                "--state-file",
                str(args.state_file),
                "--target",
                "none",
            ]
            if as_json:
                forwarded.append("--json")
            if args.profile_action == "clear":
                forwarded.append("--clear")
                forwarded.extend(args.domains)
                return main(forwarded)
            if args.profile_action == "prune":
                forwarded.extend(["--prune", "--max-ls-kb", str(args.max_ls_kb)])
                if args.dry_run:
                    forwarded.append("--dry-run")
                if args.domains:
                    forwarded.append("--")
                    forwarded.extend(args.domains)
                return main(forwarded)

            forwarded.extend(["--browser", args.browser])
            if args.profile is not None:
                forwarded.extend(["--profile", args.profile])
            if args.db_path is not None:
                forwarded.extend(["--db-path", str(args.db_path)])
            if args.leveldb_path is not None:
                forwarded.extend(["--leveldb-path", str(args.leveldb_path)])
            if args.no_cookies:
                forwarded.append("--no-cookies")
            if args.no_local_storage:
                forwarded.append("--no-local-storage")
            if args.cache_key:
                forwarded.append("--cache-key")
            if args.refresh_key:
                forwarded.append("--refresh-key")
            if args.profile_action == "refresh":
                forwarded.append("--refresh")
                forwarded.extend(args.domains)
            else:
                if args.replace:
                    forwarded.append("--replace")
                target_domains = list(args.domains)
                if not target_domains:
                    cfg = load_profile(args.name, profiles_dir)
                    target_domains = list(cfg.get("domains") or [])
                if not target_domains:
                    raise BrowserProfileError(
                        f"No domains specified and profile '{args.name}' has no default domains configured"
                    )
                forwarded.extend(target_domains)
            return main(forwarded)
    except (CryptoError, BrowserProfileError, LevelDBFormatError, ValueError, OSError) as exc:
        if as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        else:
            print(f"sessfork error: {exc}", file=sys.stderr)
        return 1

    return 0


def _parse_pick_fields(raw_pick: Optional[str]) -> List[str]:
    if not raw_pick:
        return []
    return [item.strip() for item in raw_pick.split(",") if item.strip()]


def _skipped_cookie_error_note(result: Dict[str, Any]) -> str:
    """Redacted stderr suffix for skipped vault cookies (count + reasons only, never names/values)."""
    tag = _format_skipped_cookies_tag(result)
    if not tag:
        return ""
    return f"{tag}; a skipped session cookie may explain auth failures"


def _emit_api_execution_result(
    result: Dict[str, Any],
    *,
    as_json: bool,
    root: Optional[str],
    pick: Sequence[str],
    limit: Optional[int],
    fmt: str,
    max_chars: int,
    include_meta: bool,
    shape_only: bool = False,
    expect_specs: Sequence[ExpectSpec] = (),
    proof_out: Optional[Path] = None,
) -> int:
    has_proof = bool(expect_specs) or proof_out is not None
    proof: Optional[Dict[str, Any]] = None
    saved_proof_path: Optional[Path] = None

    if has_proof:
        proof, exit_code = evaluate_action_proof(result, expect_specs)
        if proof_out is not None:
            saved_proof_path = write_action_proof_0600(proof, proof_out)
        if not proof["passed"]:
            if as_json:
                safe_err = {
                    k: v
                    for k, v in result.items()
                    if k not in ("data", "raw_text") and not k.startswith("_")
                }
                safe_err["ok"] = False
                safe_err["exit_code"] = exit_code
                if exit_code == EXIT_EXPECTATION_FAILED and safe_err.get("diagnosis") == "ok":
                    safe_err["diagnosis"] = "expectation_failed"
                safe_err["action_proof"] = proof
                if saved_proof_path is not None:
                    safe_err["proof_out"] = str(saved_proof_path)
                print(json.dumps(safe_err, indent=2, ensure_ascii=False))
            elif exit_code in (EXIT_AUTH_EXPIRED, EXIT_WAF_FALLBACK):
                diag = result.get("diagnosis") or "request_failed"
                next_act = result.get("next_action") or f"HTTP {result.get('status')}"
                print(f"sessfork api error [{diag}]: {next_act}{_skipped_cookie_error_note(result)}", file=sys.stderr)
            else:
                failed_checks = [c for c in proof["checks"] if not c["passed"]]
                if failed_checks:
                    print(
                        f"sessfork api expect failed ({len(failed_checks)}/{len(proof['checks'])} checks failed):",
                        file=sys.stderr,
                    )
                    for chk in failed_checks:
                        print(f"  - FAIL {chk['expr']} ({chk['detail']})", file=sys.stderr)
                else:
                    diag = result.get("diagnosis") or "request_failed"
                    next_act = result.get("next_action") or f"HTTP {result.get('status')}"
                    print(f"sessfork api expect failed [{diag}]: {next_act}", file=sys.stderr)
            return exit_code
    else:
        exit_code = int(result.get("exit_code", EXIT_ERROR))
        if not result.get("ok"):
            if as_json:
                safe_err = {
                    k: v
                    for k, v in result.items()
                    if k not in ("data", "raw_text") and not k.startswith("_")
                }
                print(json.dumps(safe_err, indent=2, ensure_ascii=False))
            else:
                diag = result.get("diagnosis") or "request_failed"
                next_act = result.get("next_action") or f"HTTP {result.get('status')}"
                print(f"sessfork api error [{diag}]: {next_act}{_skipped_cookie_error_note(result)}", file=sys.stderr)
            return exit_code

    if shape_only:
        if as_json:
            data = result.get("data")
            if data is not None:
                shape_entries, truncated = infer_json_shape_py(data)
                s_root, s_pick = suggest_projection_py(data)
                shape_payload: Dict[str, Any] = {
                    "ok": True,
                    "exit_code": EXIT_OK,
                    "status": result.get("status"),
                    "elapsed_ms": result.get("elapsed_ms"),
                    "matched_cookies": result.get("matched_cookies"),
                    "body_bytes": result.get("body_bytes"),
                    "url": result.get("url"),
                    "suggested_root": s_root,
                    "suggested_pick": s_pick,
                    "truncated": truncated,
                    "shape": [{"path": p, "type": d} for p, d in shape_entries],
                }
            else:
                shape_payload = {
                    "ok": True,
                    "exit_code": EXIT_OK,
                    "status": result.get("status"),
                    "elapsed_ms": result.get("elapsed_ms"),
                    "matched_cookies": result.get("matched_cookies"),
                    "body_bytes": result.get("body_bytes"),
                    "url": result.get("url"),
                    "non_json": True,
                }
            if result.get("skipped_invalid_cookies"):
                shape_payload["skipped_invalid_cookies"] = result.get("skipped_invalid_cookies")
                shape_payload["skipped_cookie_reasons"] = result.get("skipped_cookie_reasons")
            if proof is not None:
                shape_payload["action_proof"] = proof
            if saved_proof_path is not None:
                shape_payload["proof_out"] = str(saved_proof_path)
            print(json.dumps(shape_payload, indent=2, ensure_ascii=False))
        else:
            print(format_shape_output(result))
        return EXIT_OK

    if as_json:
        data = result.get("data")
        if data is not None:
            shaped_data = data
            if root:
                from sessfork.direct_api import extract_dot_path

                shaped_data = extract_dot_path(shaped_data, root)
            if limit is not None and isinstance(shaped_data, list):
                shaped_data = shaped_data[:limit]
            if pick:
                from sessfork.direct_api import project_fields

                shaped_data = project_fields(shaped_data, pick)
            payload: Dict[str, Any] = {
                "ok": True,
                "exit_code": EXIT_OK,
                "status": result.get("status"),
                "elapsed_ms": result.get("elapsed_ms"),
                "matched_cookies": result.get("matched_cookies"),
                "body_bytes": result.get("body_bytes"),
                "url": result.get("url"),
                "data": shaped_data,
            }
        else:
            payload = {
                "ok": True,
                "exit_code": EXIT_OK,
                "status": result.get("status"),
                "elapsed_ms": result.get("elapsed_ms"),
                "matched_cookies": result.get("matched_cookies"),
                "body_bytes": result.get("body_bytes"),
                "url": result.get("url"),
                "raw_text": (result.get("raw_text") or "")[:max_chars],
            }
        if result.get("skipped_invalid_cookies"):
            payload["skipped_invalid_cookies"] = result.get("skipped_invalid_cookies")
            payload["skipped_cookie_reasons"] = result.get("skipped_cookie_reasons")
        if proof is not None:
            payload["action_proof"] = proof
        if saved_proof_path is not None:
            payload["proof_out"] = str(saved_proof_path)
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return EXIT_OK

    rendered = shape_output_text(
        result,
        root=root,
        pick=pick,
        limit=limit,
        fmt=fmt,
        max_chars=max_chars,
        include_meta=include_meta,
    )
    print(rendered)
    return EXIT_OK


def _run_api_cli(api_argv: List[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="sessfork api",
        description="Execute zero-browser direct HTTP JSON calls & read-only API recipes using forked vault auth.",
    )
    sub = parser.add_subparsers(dest="api_action")

    def _add_exec_flags(p: argparse.ArgumentParser, *, include_allow_private: bool = True) -> None:
        p.add_argument("--vault", default=None, help="Named sessfork profile vault (defaults to root state.json)")
        p.add_argument(
            "-s",
            "--state-file",
            type=Path,
            default=DEFAULT_STATE_PATH,
            help=f"Playwright storageState path (default: {DEFAULT_STATE_PATH})",
        )
        p.add_argument("-H", "--header", action="append", default=[], help="Extra header ('Name: value')")
        p.add_argument(
            "--header-from-cookie",
            action="append",
            default=[],
            help="Inject header from matched vault cookie ('Header=cookie_name' or 'Header=Prefix:cookie_name')",
        )
        p.add_argument(
            "--header-from-ls",
            action="append",
            default=[],
            help="Inject header from matched LocalStorage key ('Header=ls_key[.path]' or 'Header=Prefix:ls_key[.path]')",
        )
        p.add_argument("--root", default=None, help="Dot path to unwrap nested JSON list/object (e.g. data.items)")
        p.add_argument("--pick", default=None, help="Comma-separated fields to project (e.g. id,title,status)")
        p.add_argument("--limit", type=int, default=None, help="Keep at most N items from list output")
        p.add_argument(
            "--format",
            dest="fmt",
            choices=sorted(VALID_FORMATS),
            default="compact",
            help="Output format (default: compact)",
        )
        p.add_argument(
            "--max-chars",
            type=int,
            default=DEFAULT_MAX_CHARS,
            help=f"Maximum stdout character budget (default: {DEFAULT_MAX_CHARS})",
        )
        p.add_argument(
            "--timeout",
            type=float,
            default=DEFAULT_TIMEOUT_SECS,
            help=f"Request timeout in seconds (default: {DEFAULT_TIMEOUT_SECS})",
        )
        if include_allow_private:
            p.add_argument(
                "--allow-private",
                action="store_true",
                help="Allow loopback/private network targets (for trusted local tests only)",
            )
        p.add_argument("--meta", action="store_true", help="Prepend a redacted status/timing header line")
        p.add_argument("--shape", action="store_true", help="Emit zero-raw-value JSON schema + suggested --root/--pick")
        p.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output")

    p_get = sub.add_parser("get", help="Execute a zero-browser read-only GET JSON request")
    p_get.add_argument("url", help="Target http(s) endpoint URL")
    p_get.add_argument(
        "--expect",
        action="append",
        default=[],
        metavar="EXPR",
        help="Repeatable ActionProof assertion (e.g. status=200, status=2xx, json:ok=true, 'json:items.length>=1', contains:text, not-contains:text)",
    )
    p_get.add_argument(
        "--proof-out",
        type=Path,
        default=None,
        metavar="PATH",
        help="Write redacted sessfork.action-proof.v1 JSON receipt to PATH (0600, rejects symlinks)",
    )
    _add_exec_flags(p_get)

    p_req = sub.add_parser("request", help="Execute a direct HTTP request (read-only by default)")
    p_req.add_argument("url", help="Target http(s) endpoint URL")
    p_req.add_argument("-X", "--method", default="GET", help="HTTP method (default: GET)")
    p_req.add_argument("--allow-write", action="store_true", help="Explicitly allow POST/PUT/PATCH/DELETE")
    p_req.add_argument("--json-body", default=None, help="JSON request body string (requires --allow-write)")
    _add_exec_flags(p_req)

    p_save = sub.add_parser("save", help="Save a parameterized read-only API recipe into api-recipes.json")
    p_save.add_argument("name", help="Recipe name (e.g. rust.latest)")
    p_save.add_argument("url_template", help="Endpoint URL or template (e.g. https://api.example.com/items?page={page})")
    p_save.add_argument("-X", "--method", default="GET", help="HTTP method (default: GET)")
    p_save.add_argument("--allow-write", action="store_true", help="Allow non-GET/HEAD recipe")
    p_save.add_argument("--json-body", default=None, help="Optional non-secret JSON query payload for POST recipes")
    _add_exec_flags(p_save, include_allow_private=False)

    p_run = sub.add_parser("run", help="Execute a saved API recipe by name")
    p_run.add_argument("name", help="Saved recipe name")
    p_run.add_argument("--param", action="append", default=[], help="Template parameter assignment (k=v)")
    p_run.add_argument("--allow-write", action="store_true", help="Confirm non-read-only recipe execution")
    p_run.add_argument("--json-body", default=None, help="Optional JSON body for write recipes")
    _add_exec_flags(p_run)
    p_run.set_defaults(fmt=None, max_chars=None)

    p_list = sub.add_parser("list", help="List saved API recipes")
    p_list.add_argument("-s", "--state-file", type=Path, default=DEFAULT_STATE_PATH)
    p_list.add_argument("--json", action="store_true", dest="as_json")

    p_del = sub.add_parser("delete", help="Delete a saved API recipe")
    p_del.add_argument("name", help="Recipe name to delete")
    p_del.add_argument("-s", "--state-file", type=Path, default=DEFAULT_STATE_PATH)
    p_del.add_argument("--json", action="store_true", dest="as_json")

    args = parser.parse_args(api_argv)
    if not args.api_action:
        parser.print_help()
        return 0

    as_json = bool(getattr(args, "as_json", False))
    write_response_received = False
    try:
        if args.api_action == "list":
            res = list_recipes(args.state_file)
            if as_json:
                print(json.dumps(res, indent=2, ensure_ascii=False))
            else:
                if not res["recipes"]:
                    print(f"No API recipes saved yet ({res['path']}).")
                else:
                    for item in res["recipes"]:
                        vault_tag = f" [vault={item['vault']}]" if item.get("vault") else ""
                        print(f"- {item['name']}: {item.get('method', 'GET')} {item['url']}{vault_tag}")
            return EXIT_OK

        if args.api_action == "delete":
            res = delete_recipe(args.name, state_file=args.state_file)
            _emit(res, as_json, f"Deleted API recipe '{res['deleted']}' ({res['path']}).")
            return EXIT_OK

        if args.api_action == "save":
            pick = _parse_pick_fields(args.pick)
            res = save_recipe(
                name=args.name,
                url_template=args.url_template,
                method=args.method,
                allow_write=args.allow_write,
                json_body=args.json_body,
                vault=args.vault,
                extra_headers=args.header,
                header_from_cookie=args.header_from_cookie,
                header_from_ls=args.header_from_ls,
                root=args.root,
                pick=pick,
                limit=args.limit,
                fmt=args.fmt,
                max_chars=args.max_chars,
                state_file=args.state_file,
            )
            _emit(
                res,
                as_json,
                f"Saved API recipe '{res['recipe']['name']}' -> {res['recipe']['method']} {res['recipe']['url']} ({res['path']}).",
            )
            return EXIT_OK

        if args.api_action in ("get", "request"):
            validate_output_options(args.fmt, args.limit, args.max_chars)

        if args.api_action == "get":
            expect_specs = parse_expect_expressions(args.expect) if args.expect else []
            proof_out: Optional[Path] = (
                validate_proof_out_path(args.proof_out) if args.proof_out is not None else None
            )
            pick = _parse_pick_fields(args.pick)
            req_kwargs: Dict[str, Any] = {
                "url": args.url,
                "method": "GET",
                "vault": args.vault,
                "state_file": args.state_file,
                "extra_headers": args.header,
                "header_from_cookie": args.header_from_cookie,
                "header_from_ls": args.header_from_ls,
                "timeout_secs": args.timeout,
                "allow_private": args.allow_private,
            }
            if expect_specs or proof_out is not None:
                req_kwargs["capture_proof"] = True
            res = execute_direct_request(**req_kwargs)
            return _emit_api_execution_result(
                res,
                as_json=as_json,
                root=args.root,
                pick=pick,
                limit=args.limit,
                fmt=args.fmt,
                max_chars=args.max_chars,
                include_meta=args.meta,
                shape_only=args.shape,
                expect_specs=expect_specs,
                proof_out=proof_out,
            )

        if args.api_action == "request":
            pick = _parse_pick_fields(args.pick)
            res = execute_direct_request(
                url=args.url,
                method=args.method,
                allow_write=args.allow_write,
                json_body=args.json_body,
                vault=args.vault,
                state_file=args.state_file,
                extra_headers=args.header,
                header_from_cookie=args.header_from_cookie,
                header_from_ls=args.header_from_ls,
                timeout_secs=args.timeout,
                allow_private=args.allow_private,
            )
            write_response_received = args.method.strip().upper() not in READ_ONLY_METHODS
            return _emit_api_execution_result(
                res,
                as_json=as_json,
                root=args.root,
                pick=pick,
                limit=args.limit,
                fmt=args.fmt,
                max_chars=args.max_chars,
                include_meta=args.meta,
                shape_only=args.shape,
            )

        if args.api_action == "run":
            recipe = load_recipe(args.name, state_file=args.state_file)
            params = parse_param_assignments(args.param)
            url = render_recipe_url(str(recipe["url"]), params)
            method = str(recipe.get("method", "GET")).upper()
            recipe_allow_write = bool(recipe.get("allow_write"))
            effective_allow_write = bool(args.allow_write and recipe_allow_write) if method not in ("GET", "HEAD") else False
            effective_json_body = (
                args.json_body
                if args.json_body is not None
                else render_recipe_json_body(recipe.get("json_body"), params)
            )
            pick = _parse_pick_fields(args.pick) if args.pick is not None else list(recipe.get("pick") or [])
            root = args.root if args.root is not None else recipe.get("root")
            limit = args.limit if args.limit is not None else recipe.get("limit")
            fmt = args.fmt if args.fmt is not None else str(recipe.get("format") or "compact")
            max_chars = args.max_chars if args.max_chars is not None else recipe.get("max_chars", DEFAULT_MAX_CHARS)
            validate_output_options(fmt, limit, max_chars)
            res = execute_direct_request(
                url=url,
                method=method,
                allow_write=effective_allow_write,
                json_body=effective_json_body,
                vault=args.vault if args.vault is not None else recipe.get("vault"),
                state_file=args.state_file,
                extra_headers=list(recipe.get("headers") or []) + list(args.header),
                header_from_cookie=list(recipe.get("header_from_cookie") or []) + list(args.header_from_cookie),
                header_from_ls=list(recipe.get("header_from_ls") or []) + list(args.header_from_ls),
                timeout_secs=args.timeout,
                allow_private=bool(args.allow_private),
            )
            write_response_received = method.strip() not in READ_ONLY_METHODS
            return _emit_api_execution_result(
                res,
                as_json=as_json,
                root=root,
                pick=pick,
                limit=limit,
                fmt=fmt,
                max_chars=max_chars,
                include_meta=args.meta,
                shape_only=args.shape,
            )
    except (DirectApiError, CryptoError, BrowserProfileError, LevelDBFormatError, ValueError, OSError) as exc:
        if write_response_received:
            message = "write response received but output failed. Verify the result. Do not resubmit."
            if as_json and isinstance(exc, UnicodeEncodeError):
                # Encoding failed before stdout accepted the response. Never echo the payload.
                try:
                    payload = {"ok": False, "exit_code": EXIT_ERROR, "error": message}
                    print(json.dumps(payload, ensure_ascii=True), flush=True)
                    return EXIT_ERROR
                except (ValueError, OSError):
                    pass
            print(f"sessfork api: {message}", file=sys.stderr)
            return EXIT_ERROR
        if as_json:
            print(json.dumps({"ok": False, "exit_code": EXIT_ERROR, "error": str(exc)}, ensure_ascii=False))
        else:
            print(f"sessfork api error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    return EXIT_OK


def _run_providers_cli(prov_argv: List[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="sessfork providers",
        description="Inspect built-in and external StorageState providers (`sessfork.provider.v1`).",
    )
    sub = parser.add_subparsers(dest="providers_action")

    p_list = sub.add_parser("list", help="List built-in and discovered external providers")
    p_list.add_argument(
        "-s",
        "--state-file",
        type=Path,
        default=DEFAULT_STATE_PATH,
        help=f"State path for health context (default: {DEFAULT_STATE_PATH})",
    )
    p_list.add_argument(
        "--no-health",
        action="store_true",
        help="Skip optional provider health checks",
    )
    p_list.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_health = sub.add_parser("health", help="Run health check for a specific provider")
    p_health.add_argument("name", help="Provider slug (e.g. chrome-local, native-host, mock)")
    p_health.add_argument(
        "--external-provider",
        action="store_true",
        help="Force resolving an external sessfork-provider-<name> binary",
    )
    p_health.add_argument(
        "-s",
        "--state-file",
        type=Path,
        default=DEFAULT_STATE_PATH,
        help=f"State path for health context (default: {DEFAULT_STATE_PATH})",
    )
    p_health.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    args = parser.parse_args(prov_argv)
    if not args.providers_action:
        parser.print_help()
        return 0

    as_json = bool(getattr(args, "as_json", False))
    try:
        if args.providers_action == "list":
            rows = list_providers(
                include_health=not args.no_health,
                state_path=args.state_file.expanduser(),
            )
            payload = {
                "ok": True,
                "protocol": PROVIDER_PROTOCOL,
                "providers": rows,
            }
            if as_json:
                print(json.dumps(payload, indent=2, ensure_ascii=False))
            else:
                print(f"Available StorageState providers ({len(rows)}; protocol={PROVIDER_PROTOCOL}):")
                for row in rows:
                    kind = row.get("kind", "unknown")
                    ver = row.get("version", "0.0.0")
                    health = row.get("health")
                    status_tag = ""
                    if isinstance(health, dict):
                        status_tag = " [ready]" if health.get("ready") else " [not-ready]"
                    elif row.get("error"):
                        status_tag = " [error]"
                    print(f"  - {row['name']} ({kind}, v{ver}){status_tag}: {row.get('description', '')}")
            return 0

        if args.providers_action == "health":
            res = check_provider_health(
                args.name,
                external_only=args.external_provider,
                state_path=args.state_file.expanduser(),
            )
            if as_json:
                print(json.dumps(res, indent=2, ensure_ascii=False))
            else:
                state_lbl = "ready" if res.get("ready") else "not-ready"
                print(f"Provider '{args.name}': {state_lbl} — {res.get('detail', '')}")
            return 0 if res.get("ok") else 1
    except ProviderError as exc:
        if as_json:
            print(
                json.dumps(
                    {"ok": False, "provider": exc.provider, "error": exc.to_dict()},
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            print(f"sessfork error [{exc.code}]: {exc.message}", file=sys.stderr)
            if exc.hint:
                print(f"Hint: {exc.hint}", file=sys.stderr)
        return exc.exit_code
    except (BrowserProfileError, ValueError, OSError) as exc:
        if as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        else:
            print(f"sessfork error: {exc}", file=sys.stderr)
        return 1
    return 0


def _emit_rules_results(action: str, results: List[dict], as_json: bool) -> None:
    if as_json:
        print(json.dumps({"ok": True, "action": f"rules-{action}", "results": results}, indent=2, ensure_ascii=False))
        return
    if not results:
        print("No matching targets for global routing rules.")
        return
    for item in results:
        path_part = f" ({item['path']})" if item.get("path") else ""
        detail_part = f" — {item['detail']}" if item.get("detail") else ""
        print(f"[{item['target']}] {item['status']}{path_part}{detail_part}")


def _run_rules_cli(rules_argv: List[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="sessfork rules",
        description="Print, inspect, install, or remove concise opt-in global routing rules for AI IDEs.",
    )
    sub = parser.add_subparsers(dest="rules_action", required=True)

    p_print = sub.add_parser("print", help="Print the canonical global routing rule snippet (no files written)")
    p_print.add_argument("--with-markers", action="store_true", help="Include <!-- sessfork:start/end --> markers")
    p_print.add_argument("--json", action="store_true", dest="as_json", help="Print machine-readable JSON")

    p_install = sub.add_parser("install", help="Opt-in install/update managed global routing rule")
    p_install.add_argument("-t", "--target", choices=VALID_RULE_TARGETS, default="auto")
    p_install.add_argument("--force", action="store_true", help="Write managed rule even if a custom rule is detected")
    p_install.add_argument("--json", action="store_true", dest="as_json", help="Print machine-readable JSON")

    p_remove = sub.add_parser("remove", help="Remove only sessfork-managed rule files/blocks")
    p_remove.add_argument("-t", "--target", choices=VALID_RULE_TARGETS, default="auto")
    p_remove.add_argument("--json", action="store_true", dest="as_json", help="Print machine-readable JSON")

    p_status = sub.add_parser("status", help="Read-only check for managed and custom sessfork routing rules")
    p_status.add_argument("-t", "--target", choices=VALID_RULE_TARGETS, default="auto")
    p_status.add_argument("--json", action="store_true", dest="as_json", help="Print machine-readable JSON")

    args = parser.parse_args(rules_argv)
    as_json = bool(getattr(args, "as_json", False))
    try:
        if args.rules_action == "print":
            snippet = render_rule_block(include_markers=bool(args.with_markers))
            if as_json:
                print(json.dumps({"ok": True, "action": "rules-print", "rule": snippet}, indent=2, ensure_ascii=False))
            else:
                sys.stdout.write(snippet)
            return 0
        if args.rules_action == "install":
            results = install_global_rules(target=args.target, force=bool(args.force))
            _emit_rules_results("install", results, as_json)
            return 0
        if args.rules_action == "remove":
            results = remove_global_rules(target=args.target)
            _emit_rules_results("remove", results, as_json)
            return 0
        if args.rules_action == "status":
            results = inspect_global_rules(target=args.target)
            _emit_rules_results("status", results, as_json)
            return 0
    except (BrowserProfileError, ValueError, OSError) as exc:
        if as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        else:
            print(f"sessfork error: {exc}", file=sys.stderr)
        return 1
    return 0


def _run_seed_cli(seed_argv: List[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="sessfork seed",
        description=(
            "Seed domain-scoped Cookies + LocalStorage from sessfork state (or live Chrome via --refresh) "
            "into an isolated persistent Chrome --user-data-dir without manual re-login."
        ),
    )
    parser.add_argument(
        "domains",
        nargs="+",
        help="Explicit domain(s) to seed (e.g. x.com cloud.tencent.com dev.to)",
    )
    parser.add_argument(
        "--user-data-dir",
        type=Path,
        required=True,
        help="Isolated persistent Chrome --user-data-dir (e.g. ~/.cache/chrome-ai-headless)",
    )
    parser.add_argument(
        "-r",
        "--refresh",
        action="store_true",
        help="Re-fork the specified domains from your live Chrome profile into state.json before seeding",
    )
    parser.add_argument(
        "--no-auto-fork",
        action="store_true",
        help="Do not auto-fork from live Chrome if a requested domain is missing from state.json",
    )
    parser.add_argument(
        "-b",
        "--browser",
        choices=sorted(BROWSER_KEYRING_MAP.keys()),
        default="chrome",
        help="Source Chromium browser when refreshing/auto-forking (default: chrome)",
    )
    parser.add_argument(
        "-p",
        "--profile",
        default=None,
        help="Source browser profile (falls back to SESSFORK_DEFAULT_PROFILE)",
    )
    parser.add_argument(
        "-s",
        "--state-file",
        type=Path,
        default=DEFAULT_STATE_PATH,
        help=f"Source Playwright storageState path (default: {DEFAULT_STATE_PATH})",
    )
    parser.add_argument(
        "--chrome-path",
        type=Path,
        default=None,
        help="Optional explicit desktop Chrome/Chromium binary path",
    )
    parser.add_argument(
        "--no-local-storage",
        action="store_true",
        help="Seed Cookies only (skip offline LocalStorage injection)",
    )
    parser.add_argument(
        "--system-keychain",
        action="store_true",
        help="Encrypt seeded cookies with the OS keychain instead of --use-mock-keychain (for manually launched Chrome)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output machine-readable JSON receipt (zero credential values)",
    )
    args = parser.parse_args(seed_argv)
    state_path: Path = args.state_file.expanduser()
    as_json = bool(args.as_json)

    try:
        normalized_domains = [normalize_domain_filter(d) for d in args.domains]
        # Fail fast on primary browser dir, symlink, or live SingletonLock before touching Keychain/state.json.
        validate_seed_target_dir(args.user_data_dir)
        need_fork = bool(args.refresh)
        if not need_fork and not args.no_auto_fork:
            if not state_path.is_file():
                need_fork = True
            else:
                from sessfork.seed import filter_state_for_domains
                from sessfork.state import load_storage_state

                st = load_storage_state(state_path)
                for dom in normalized_domains:
                    c_hit, o_hit, _ = filter_state_for_domains(
                        st,
                        [dom],
                        include_local_storage=not args.no_local_storage,
                    )
                    if not c_hit and not o_hit:
                        need_fork = True
                        break

        if need_fork:
            sync_with_provider(
                "chrome-local",
                domains=normalized_domains,
                state_path=state_path,
                mirror_path=None,
                external_only=False,
                include_cookies=True,
                include_local_storage=not args.no_local_storage,
                ttl_secs=None,
                vault=None,
                timeout_secs=DEFAULT_PROVIDER_TIMEOUT_SECS,
                options={},
                replace_all=False,
                all_domains=False,
                browser=args.browser,
                profile=args.profile,
                db_path=None,
                leveldb_path=None,
                cache_key=False,
                refresh_key=False,
                extract_fn=extract_browser_session,
                can_probe_fp=False,
            )

        receipt = seed_chrome_user_data_dir(
            normalized_domains,
            args.user_data_dir,
            state_path=state_path,
            include_local_storage=not args.no_local_storage,
            chrome_path=args.chrome_path,
            use_mock_keychain=not args.system_keychain,
        )
        if as_json:
            print(json.dumps(receipt, indent=2, ensure_ascii=False))
        else:
            print(
                f"Seeded {receipt['seeded_cookies']} cookie(s) + "
                f"{receipt['seeded_local_storage_keys']} LocalStorage key(s) across "
                f"{receipt['seeded_origins']} origin(s) for {', '.join(receipt['domains'])} "
                f"-> {receipt['user_data_dir']} ({receipt['elapsed_ms']} ms)."
            )
        return 0
    except (SeedError, BrowserProfileError, CryptoError, LevelDBFormatError, ProviderError, ValueError, OSError) as exc:
        if as_json:
            print(json.dumps({"ok": False, "action": "seed", "error": str(exc)}, ensure_ascii=False))
        else:
            print(f"sessfork seed error: {exc}", file=sys.stderr)
        return 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "profile":
        return _run_profile_cli(raw_argv[1:])
    if raw_argv and raw_argv[0] == "api":
        return _run_api_cli(raw_argv[1:])
    if raw_argv and raw_argv[0] == "providers":
        return _run_providers_cli(raw_argv[1:])
    if raw_argv and raw_argv[0] == "rules":
        return _run_rules_cli(raw_argv[1:])
    if raw_argv and raw_argv[0] == "seed":
        return _run_seed_cli(raw_argv[1:])

    _action_subcommand_aliases = {
        "status": "--status",
        "refresh": "--refresh",
        "prune": "--prune",
    }
    if raw_argv and raw_argv[0] in _action_subcommand_aliases:
        flag = _action_subcommand_aliases[raw_argv[0]]
        rest = raw_argv[1:]
        raw_argv = rest if flag in rest else [flag, *rest]

    parser = build_parser()
    args = parser.parse_args(raw_argv)
    root_state_path: Path = args.state_file.expanduser()
    state_path: Path = root_state_path
    mirror_path: Optional[Path] = None
    vault_name: Optional[str] = None
    vault_cfg: Optional[dict] = None
    vault_profiles_dir: Optional[Path] = None

    if args.vault is not None:
        try:
            vault_profiles_dir = default_profiles_dir(root_state_path)
            vault_cfg = load_profile(args.vault, vault_profiles_dir)
            vault_name = str(vault_cfg["name"])
            state_path = profile_state_path(vault_name, vault_profiles_dir)
            mirror_path = profile_hot_reload_mirror_path(vault_name, vault_profiles_dir)
        except (BrowserProfileError, OSError) as exc:
            if args.as_json:
                print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
            else:
                print(f"sessfork error: {exc}", file=sys.stderr)
            return 1

    if args.mcp_bridge == "moli":
        try:
            return run_managed_moli_mcp(state_path=state_path)
        except (BrowserProfileError, OSError) as exc:
            print(f"sessfork error: {exc}", file=sys.stderr)
            return 1

    if args.ui:
        return serve_ui(
            state_path=state_path,
            target=args.target,
            port=args.port,
            open_browser=not args.no_open,
        )

    effective_engine = args.engine
    if args.with_moli:
        if effective_engine is not None and effective_engine != "dual":
            print("sessfork error: cannot combine --with-moli with a different --engine", file=sys.stderr)
            return 1
        effective_engine = "dual"

    if args.clear:
        try:
            if vault_cfg is not None and vault_cfg.get("ephemeral"):
                raise BrowserProfileError(
                    f"Profile '{vault_name}' is ephemeral and does not store persistent state on disk"
                )
            rem_c, left_c, rem_o, left_o = clear_state(
                args.domains if args.domains else None,
                state_path=state_path,
                mirror_path=mirror_path,
            )
            payload = {
                "action": "clear",
                "removed_cookies": rem_c,
                "remaining_cookies": left_c,
                "removed_origins": rem_o,
                "remaining_origins": left_o,
                "state_file": str(state_path),
            }
            if vault_name is not None:
                payload["vault"] = vault_name
            msg = (
                f"Cleared {rem_c} cookie(s) and {rem_o} LocalStorage origin(s); "
                f"{left_c} cookie(s) and {left_o} origin(s) remaining in {state_path}"
            )
            if args.purge_keys:
                purged = clear_cached_aes_keys()
                payload["purged_keys"] = purged
                msg += f"; purged {purged} cached Safe Storage key(s)"
            _emit(payload, args.as_json, msg)
            return 0
        except (CryptoError, BrowserProfileError, LevelDBFormatError, ValueError, OSError) as exc:
            if args.as_json:
                print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
            else:
                print(f"sessfork error: {exc}", file=sys.stderr)
            return 1

    if args.prune:
        try:
            if vault_cfg is not None and vault_cfg.get("ephemeral"):
                raise BrowserProfileError(
                    f"Profile '{vault_name}' is ephemeral and does not store persistent state on disk"
                )
            if args.max_ls_kb < 1 or args.max_ls_kb > 4096:
                raise ValueError("--max-ls-kb must be between 1 and 4096")
            report = prune_state(
                state_path=state_path,
                max_ls_value_bytes=args.max_ls_kb * 1024,
                domains=args.domains if args.domains else None,
                dry_run=args.dry_run,
                mirror_path=mirror_path,
            )
            payload = {"action": "prune", **report}
            if vault_name is not None:
                payload["vault"] = vault_name
            if not report["exists"]:
                msg = f"No state file at {report['path']}."
            else:
                mode_tag = "Dry-run preview" if report["dry_run"] else "Pruned"
                before_mb = report["before_bytes"] / 1048576.0
                after_mb = report["after_bytes"] / 1048576.0
                saved_kb = report["saved_bytes"] / 1024.0
                msg = (
                    f"{mode_tag} {report['path']}: {before_mb:.2f} MiB -> {after_mb:.2f} MiB "
                    f"(saved {saved_kb:.1f} KiB; dropped {report['removed_expired_cookies']} expired cookie(s), "
                    f"{report['removed_ls_keys']} oversized LocalStorage key(s) > {args.max_ls_kb} KiB, "
                    f"protected {report['protected_auth_keys']} auth-like key(s))"
                )
            _emit(payload, args.as_json, msg)
            return 0
        except (CryptoError, BrowserProfileError, LevelDBFormatError, ValueError, OSError) as exc:
            if args.as_json:
                print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
            else:
                print(f"sessfork error: {exc}", file=sys.stderr)
            return 1

    if args.purge_keys:
        try:
            purged = clear_cached_aes_keys()
            payload = {"action": "purge_keys", "purged_keys": purged}
            _emit(payload, args.as_json, f"Purged {purged} cached Safe Storage key(s).")
            return 0
        except (CryptoError, BrowserProfileError, OSError) as exc:
            if args.as_json:
                print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
            else:
                print(f"sessfork error: {exc}", file=sys.stderr)
            return 1

    if args.status:
        try:
            info = summarize_state(state_path)
            if mirror_path is not None:
                info["hot_reload_path"] = str(mirror_path)
            if vault_cfg is not None:
                info["vault"] = redact_profile_record(vault_cfg, vault_profiles_dir)
            config_paths = target_mcp_config_paths(args.target)
            wired = [str(p) for p in config_paths if p.is_file()]
            info["wired_mcp_configs"] = wired
            info["cached_key_browsers"] = list_cached_key_browsers()
            shell_info = inspect_mcp_headless_shell(config_paths=config_paths)
            info["playwright_headless_shell"] = shell_info["playwright_headless_shell"]
            info["auto_pin_disabled"] = shell_info["auto_pin_disabled"]
            info["pinned_mcp_configs"] = shell_info["pinned_mcp_configs"]
            info["unpinned_mcp_configs"] = shell_info["unpinned_mcp_configs"]
            info["stale_mcp_configs"] = shell_info["stale_mcp_configs"]
            info["cdp_mcp_configs"] = shell_info["cdp_mcp_configs"]
            info["engine_modes"] = shell_info["engine_modes"]
            info["moli_binary"] = shell_info["moli_binary"]
            info["moli_version"] = shell_info["moli_version"]
            info["rust_mcp_binary"] = shell_info["rust_mcp_binary"]
            info["rust_mcp_version"] = shell_info["rust_mcp_version"]
            info["warning"] = shell_info["warning"]
            _emit_status(info, args.as_json)
            return 0
        except (CryptoError, BrowserProfileError, OSError) as exc:
            if args.as_json:
                print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
            else:
                print(f"sessfork error: {exc}", file=sys.stderr)
            return 1

    if args.no_cookies and args.no_local_storage:
        print("sessfork error: cannot pass both --no-cookies and --no-local-storage", file=sys.stderr)
        return 1

    # Fail-closed validation for L1 provider flags and L2 MCP pack conflicts (exit code 2).
    if args.packs is not None and args.toolset is not None:
        msg = "Cannot combine --packs and --toolset; specify one or the other."
        if args.as_json:
            print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False))
        else:
            print(f"sessfork error: {msg}", file=sys.stderr)
        return EXIT_INVALID_REQUEST
    try:
        if args.packs is not None:
            norm_packs_cli = normalize_packs_spec(args.packs)
            if packs_enables_guard(norm_packs_cli) and args.guard_destructive is False:
                raise ValueError(
                    "Cannot combine --packs containing 'guard' (such as 'triage') with --no-guard-destructive."
                )
        if args.deny_packs is not None:
            normalize_deny_packs_spec(args.deny_packs)
    except ValueError as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        else:
            print(f"sessfork error: {exc}", file=sys.stderr)
        return EXIT_INVALID_REQUEST

    try:
        if args.external_provider and args.provider is None:
            raise ProviderError(
                "INVALID_REQUEST",
                "--external-provider requires --provider <name>.",
                exit_code=EXIT_INVALID_REQUEST,
            )
        if args.provider is not None:
            validate_provider_name(args.provider)
        eff_ttl = validate_ttl_secs(args.ttl)
        eff_provider_timeout = validate_timeout_secs(args.provider_timeout)
        provider_opts = parse_provider_options(args.provider_opts)
    except ProviderError as exc:
        if args.as_json:
            print(
                json.dumps(
                    {"ok": False, "provider": exc.provider, "error": exc.to_dict()},
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            print(f"sessfork error [{exc.code}]: {exc.message}", file=sys.stderr)
            if exc.hint:
                print(f"Hint: {exc.hint}", file=sys.stderr)
        return exc.exit_code

    has_fork_request = False
    domains: List[str] = []
    if args.all_domains:
        has_fork_request = True
        domains = []
    elif args.refresh:
        try:
            saved_domains = list_state_domains(state_path)
        except (BrowserProfileError, OSError) as exc:
            if args.as_json:
                print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
            else:
                print(f"sessfork error: {exc}", file=sys.stderr)
            return 1
        combined: List[str] = []
        for dom in saved_domains + list(args.domains):
            if dom not in combined:
                combined.append(dom)
        if not combined:
            msg = f"No saved domains found in {state_path} to refresh (run 'sessfork <domain>' first)."
            if args.as_json:
                print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False))
            else:
                print(f"sessfork error: {msg}", file=sys.stderr)
            return 1
        has_fork_request = True
        domains = combined
    elif args.domains:
        has_fork_request = True
        domains = list(args.domains)
    elif args.provider is not None and not args.setup:
        has_fork_request = True
        domains = []

    did_work = False
    updated_mcp: List[Path] = []
    installed_skills: List[Path] = []
    rule_results: Optional[List[dict]] = None
    sync_results: List[ProviderSyncResult] = []

    try:
        has_upload_setup_flag = bool(
            args.upload_roots
            or args.replace_upload_roots
            or args.max_upload_mb is not None
            or args.guard_destructive is not None
            or args.toolset is not None
            or args.packs is not None
            or args.deny_packs is not None
            or args.dynamic_packs is not None
        )
        req_upload_roots = [Path(p) for p in args.upload_roots] if args.upload_roots else None
        if args.setup or (
            (args.cdp_endpoint is not None or effective_engine is not None or has_upload_setup_flag)
            and not has_fork_request
        ):
            updated_mcp = ensure_mcp_configured(
                [args.target],
                state_path=root_state_path if vault_name is not None else state_path,
                cdp_endpoint=args.cdp_endpoint,
                engine=effective_engine,
                upload_roots=req_upload_roots,
                max_upload_mb=args.max_upload_mb,
                replace_upload_roots=args.replace_upload_roots,
                guard_destructive=args.guard_destructive,
                toolset=args.toolset,
                packs=args.packs,
                deny_packs=args.deny_packs,
                dynamic_packs=args.dynamic_packs,
                profile=vault_name,
                profiles_dir=vault_profiles_dir,
            )
            installed_skills = install_agent_skills()
            did_work = True

        if args.install_rule:
            rule_results = install_global_rules(target=args.target, force=bool(args.force_rule))
            if not did_work and not has_fork_request:
                _emit_rules_results("install", rule_results, args.as_json)
                return 0
        elif args.remove_rule:
            rule_results = remove_global_rules(target=args.target)
            if not did_work and not has_fork_request:
                _emit_rules_results("remove", rule_results, args.as_json)
                return 0

        if has_fork_request:
            if vault_cfg is not None and vault_cfg.get("ephemeral"):
                raise BrowserProfileError(
                    f"Profile '{vault_name}' is ephemeral and cannot persist forked state on disk"
                )
            include_cookies = not args.no_cookies
            include_ls = not args.no_local_storage
            can_probe_fp = extract_browser_session is _DEFAULT_EXTRACT_BROWSER_SESSION

            if args.provider is not None:
                provider_groups = [(args.provider, domains)]
            elif args.refresh and not args.all_domains:
                provider_groups = group_domains_by_provenance(
                    domains,
                    state_path=state_path,
                    default_provider="chrome-local",
                )
            else:
                provider_groups = [("chrome-local", domains)]

            for idx, (prov_name, group_domains) in enumerate(provider_groups):
                res = sync_with_provider(
                    prov_name,
                    domains=group_domains,
                    state_path=state_path,
                    mirror_path=mirror_path,
                    external_only=bool(args.external_provider and args.provider is not None),
                    include_cookies=include_cookies,
                    include_local_storage=include_ls,
                    ttl_secs=eff_ttl,
                    vault=vault_name,
                    timeout_secs=eff_provider_timeout,
                    options=provider_opts,
                    replace_all=bool(args.replace and idx == 0),
                    all_domains=args.all_domains,
                    browser=args.browser,
                    profile=args.profile,
                    db_path=args.db_path,
                    leveldb_path=args.leveldb_path,
                    cache_key=args.cache_key,
                    refresh_key=args.refresh_key,
                    extract_fn=extract_browser_session,
                    can_probe_fp=can_probe_fp,
                )
                sync_results.append(res)

            last_res = sync_results[-1]
            saved_path = last_res.state_file
            up_cookies = sum(r.upserted_cookies for r in sync_results)
            tot_cookies = last_res.total_cookies
            up_ls_keys = sum(r.upserted_ls_keys for r in sync_results)
            tot_origins = last_res.total_origins
            profile_label = str(last_res.extra.get("source_profile") or last_res.source_label)

            if args.target != "none" and vault_name is None:
                more_mcp = ensure_mcp_configured(
                    [args.target],
                    state_path=saved_path,
                    cdp_endpoint=args.cdp_endpoint,
                    engine=effective_engine,
                    upload_roots=req_upload_roots,
                    max_upload_mb=args.max_upload_mb,
                    replace_upload_roots=args.replace_upload_roots,
                    guard_destructive=args.guard_destructive,
                    toolset=args.toolset,
                    packs=args.packs,
                    deny_packs=args.deny_packs,
                    dynamic_packs=args.dynamic_packs,
                )
                for p in more_mcp:
                    if p not in updated_mcp:
                        updated_mcp.append(p)
                more_skills = install_agent_skills()
                for sk in more_skills:
                    if sk not in installed_skills:
                        installed_skills.append(sk)
        else:
            saved_path = state_path
            up_cookies = tot_cookies = up_ls_keys = tot_origins = 0
            profile_label = ""
    except ProviderError as exc:
        if args.as_json:
            print(
                json.dumps(
                    {"ok": False, "provider": exc.provider, "error": exc.to_dict()},
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            print(f"sessfork error [{exc.code}]: {exc.message}", file=sys.stderr)
            if exc.hint:
                print(f"Hint: {exc.hint}", file=sys.stderr)
        return exc.exit_code
    except (CryptoError, BrowserProfileError, LevelDBFormatError, ValueError, OSError) as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        else:
            print(f"sessfork error: {exc}", file=sys.stderr)
        return 1

    if has_fork_request:
        shell_info = (
            inspect_mcp_headless_shell(config_paths=target_mcp_config_paths(args.target))
            if args.target != "none"
            else None
        )
        dropped_cookies = sum(r.dropped_foreign_cookies for r in sync_results)
        dropped_origins = sum(r.dropped_foreign_origins for r in sync_results)
        primary_provider = sync_results[0].provider if sync_results else (args.provider or "chrome-local")
        provider_receipts = [
            {
                "provider": r.provider,
                "provider_version": r.provider_version,
                "method": r.method,
                "source_label": r.source_label,
                "domains": r.domains,
                "forked_cookies": r.upserted_cookies,
                "forked_local_storage_keys": r.upserted_ls_keys,
                "dropped_foreign_cookies": r.dropped_foreign_cookies,
                "dropped_foreign_origins": r.dropped_foreign_origins,
                "ttl_expires_at": r.ttl_expires_at,
                "push_mode": r.push_mode,
                "guidance": r.guidance,
                "warnings": r.warnings,
            }
            for r in sync_results
        ]
        result: Dict[str, Any] = {
            "ok": True,
            "provider": primary_provider,
            "providers": provider_receipts,
            "browser": args.browser,
            "source_profile": profile_label,
            "refreshed_domains": domains,
            "forked_cookies": up_cookies,
            "total_cached_cookies": tot_cookies,
            "forked_local_storage_keys": up_ls_keys,
            "total_cached_origins": tot_origins,
            "dropped_foreign_cookies": dropped_cookies,
            "dropped_foreign_origins": dropped_origins,
            "state_file": str(saved_path),
            "hot_reload_state_file": str(mirror_path or hot_reload_state_path(saved_path)),
            "mcp_server": MCP_SERVER_NAME,
            "updated_mcp_configs": [str(p) for p in updated_mcp],
            "installed_skills": [str(p) for p in installed_skills],
        }
        if eff_ttl > 0:
            result["ttl_secs"] = eff_ttl
            result["ttl_expires_at"] = sync_results[-1].ttl_expires_at if sync_results else None
        if vault_name is not None:
            result["vault"] = vault_name
        if shell_info is not None:
            result["playwright_headless_shell"] = shell_info["playwright_headless_shell"]
            result["cdp_mcp_configs"] = shell_info["cdp_mcp_configs"]
            result["engine_modes"] = shell_info["engine_modes"]
            result["moli_binary"] = shell_info["moli_binary"]
            result["rust_mcp_binary"] = shell_info["rust_mcp_binary"]
            result["rust_mcp_version"] = shell_info["rust_mcp_version"]
            result["warning"] = shell_info["warning"]
        if args.as_json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            if len(sync_results) == 1 and sync_results[0].provider == "chrome-local":
                print(
                    f"Forked {up_cookies} cookie(s) + {up_ls_keys} LocalStorage key(s) "
                    f"from {args.browser} ({profile_label}) -> {saved_path} "
                    f"({tot_cookies} cookies, {tot_origins} origins cached)."
                )
                if up_cookies == 0 and up_ls_keys == 0:
                    print(
                        "Note: 0 matching active cookies or LocalStorage keys found. "
                        f"Check that you are signed in to {', '.join(domains)} in {args.browser}.",
                        file=sys.stderr,
                    )
            else:
                for r in sync_results:
                    if r.push_mode:
                        print(f"[{r.provider}] {r.guidance or 'Push-based provider ready.'}")
                    else:
                        drop_note = ""
                        if r.dropped_foreign_cookies or r.dropped_foreign_origins:
                            drop_note = (
                                f" (dropped {r.dropped_foreign_cookies} foreign cookie(s), "
                                f"{r.dropped_foreign_origins} foreign origin(s))"
                            )
                        print(
                            f"Synced {r.upserted_cookies} cookie(s) + {r.upserted_ls_keys} LocalStorage key(s) "
                            f"via provider '{r.provider}' ({r.source_label}) -> {r.state_file}"
                            f"{drop_note} ({r.total_cookies} cookies, {r.total_origins} origins cached)."
                        )
            for r in sync_results:
                for warn in r.warnings:
                    print(f"Warning [{r.provider}]: {warn}", file=sys.stderr)
            for cfg in updated_mcp:
                print(f"Wired headless MCP '{MCP_SERVER_NAME}' in {cfg}")
            for sk in installed_skills:
                print(f"Installed Agent Skill in {sk}")
            if shell_info is not None and shell_info["warning"]:
                print(f"Warning: {shell_info['warning']}", file=sys.stderr)
        return 0

    if did_work:
        setup_state = root_state_path if vault_name is not None else state_path
        shell_info = inspect_mcp_headless_shell(config_paths=target_mcp_config_paths(args.target))
        payload = {
            "ok": True,
            "action": "setup",
            "state_file": str(setup_state.resolve()),
            "mcp_server": MCP_SERVER_NAME,
            "updated_mcp_configs": [str(p) for p in updated_mcp],
            "installed_skills": [str(p) for p in installed_skills],
            "playwright_headless_shell": shell_info["playwright_headless_shell"],
            "cdp_mcp_configs": shell_info["cdp_mcp_configs"],
            "engine_modes": shell_info["engine_modes"],
            "moli_binary": shell_info["moli_binary"],
            "rust_mcp_binary": shell_info["rust_mcp_binary"],
            "rust_mcp_version": shell_info["rust_mcp_version"],
            "warning": shell_info["warning"],
        }
        if args.toolset is not None:
            payload["toolset"] = args.toolset
        if args.packs is not None:
            payload["packs"] = normalize_packs_spec(args.packs)
        if args.deny_packs is not None:
            payload["deny_packs"] = normalize_deny_packs_spec(args.deny_packs)
        if args.dynamic_packs is not None:
            payload["dynamic_packs"] = args.dynamic_packs
        if rule_results is not None:
            payload["rules"] = rule_results
        if vault_name is not None:
            payload["profile"] = vault_name
            if vault_profiles_dir is not None:
                payload["profiles_dir"] = str(vault_profiles_dir.resolve())
        if args.as_json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(f"sessfork setup complete (state path: {setup_state.resolve()}).")
            if args.packs is not None:
                print(f"  + Packs: {payload['packs']}")
            if args.deny_packs is not None:
                print(f"  + Deny packs: {payload['deny_packs'] or '(cleared)'}")
            if args.dynamic_packs is not None:
                print(f"  + Dynamic packs: {'enabled' if args.dynamic_packs else 'disabled'}")
            if args.toolset is not None:
                print(f"  + Toolset: {args.toolset}")
            elif (
                args.setup
                and args.packs is None
                and shell_info.get("rust_mcp_binary")
                and any(m in ("moli", "dual") for m in shell_info["engine_modes"].values())
            ):
                print(
                    "  i Tip: Re-run `sessfork --setup --toolset core` to cut MCP schema tokens "
                    "by 83.1% (9 core tools advertised; all 27 callable)."
                )
            if vault_name is not None:
                print(f"  + Pinned profile: {vault_name} ({vault_profiles_dir})")
            for cfg in updated_mcp:
                print(f"  + Updated MCP config: {cfg}")
            for sk in installed_skills:
                print(f"  + Installed SKILL.md: {sk}")
            if rule_results is not None:
                for item in rule_results:
                    path_part = f" ({item['path']})" if item.get("path") else ""
                    detail_part = f" — {item['detail']}" if item.get("detail") else ""
                    print(f"  + Rule [{item['target']}]: {item['status']}{path_part}{detail_part}")
            if shell_info["engine_modes"]:
                modes_str = ", ".join(sorted(set(shell_info["engine_modes"].values())))
                print(f"  + Active engine mode(s): {modes_str}")
            if shell_info["cdp_mcp_configs"]:
                unique_eps = sorted(set(shell_info["cdp_mcp_configs"].values()))
                print(f"  + External CDP endpoint(s): {', '.join(unique_eps)}")
            elif shell_info["playwright_headless_shell"]:
                print(f"  + Playwright headless shell: {shell_info['playwright_headless_shell']}")
            if shell_info["moli_binary"]:
                ver = f" ({shell_info['moli_version']})" if shell_info.get("moli_version") else ""
                print(f"  + Moli binary: {shell_info['moli_binary']}{ver}")
            if shell_info.get("rust_mcp_binary"):
                rver = f" ({shell_info['rust_mcp_version']})" if shell_info.get("rust_mcp_version") else ""
                print(f"  + Native Rust MCP: {shell_info['rust_mcp_binary']}{rver}")
            if not updated_mcp and not installed_skills:
                print("  = MCP config and SKILL.md were already up to date.")
            if shell_info["warning"]:
                print(f"  ! Warning: {shell_info['warning']}")
        return 0

    print(
        "Quick Start:\n"
        "  sessfork github.com              # Fork Chrome login & auto-wire MCP + Skill\n"
        "  sessfork app.spa.io --no-cookies # Fork LocalStorage JWT only (no Keychain prompt)\n"
        "  sessfork api get <url> --pick .. # Direct zero-browser JSON fetch via vault auth\n"
        "  sessfork --refresh               # Re-fork all domains currently saved in state.json\n"
        "  sessfork --setup                 # One-click wire MCP config & Agent SKILL.md\n"
        "  sessfork --status                # Inspect cached domains & origins\n"
    )
    parser.print_help()
    return 0


def _emit(payload: dict, as_json: bool, text: str) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(text)


def _emit_mcp_shell_status(info: dict) -> None:
    if info.get("wired_mcp_configs"):
        print(f"Wired MCP config(s): {', '.join(info['wired_mcp_configs'])}")
    engine_modes = info.get("engine_modes") or {}
    if engine_modes:
        modes_str = ", ".join(sorted(set(engine_modes.values())))
        print(f"Active engine mode(s): {modes_str} (switch anytime via `sessfork --engine chrome|moli|dual` or `sessfork --ui`)")
    if info.get("moli_binary"):
        ver = f" ({info['moli_version']})" if info.get("moli_version") else ""
        print(f"Moli binary: {info['moli_binary']}{ver}")
    if info.get("rust_mcp_binary"):
        rver = f" ({info['rust_mcp_version']})" if info.get("rust_mcp_version") else ""
        print(f"Native Rust MCP: {info['rust_mcp_binary']}{rver}")
    cdp_configs = info.get("cdp_mcp_configs") or {}
    if cdp_configs:
        unique_eps = sorted(set(cdp_configs.values()))
        print(
            f"External CDP backend: {', '.join(unique_eps)} "
            f"(wired in {len(cdp_configs)} config(s); pass `--cdp-endpoint local` to reset)"
        )
    pinned = info.get("pinned_mcp_configs") or []
    unpinned = info.get("unpinned_mcp_configs") or []
    stale = info.get("stale_mcp_configs") or []
    total_wired = len(pinned) + len(unpinned) + len(stale)
    shell_path = info.get("playwright_headless_shell")
    if (cdp_configs or (engine_modes and all(m in ("cdp", "moli") for m in engine_modes.values()))) and total_wired == 0:
        pass
    elif info.get("auto_pin_disabled"):
        print("Playwright headless shell: auto-pinning disabled via SESSFORK_BROWSER_EXECUTABLE_PATH")
    elif shell_path:
        if total_wired > 0:
            print(
                f"Playwright headless shell: {shell_path} "
                f"(pinned in {len(pinned)}/{total_wired} wired MCP config(s))"
            )
        else:
            print(f"Playwright headless shell: {shell_path}")
    else:
        print("Playwright headless shell: not found")
    if info.get("warning"):
        print(f"Warning: {info['warning']}")


def _emit_status(info: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(info, indent=2, ensure_ascii=False))
        return
    if not info["exists"]:
        print(f"No state file yet at {info['path']} (run `sessfork <domain>` to create one).")
        if info.get("cached_key_browsers"):
            print(
                "Cached Safe Storage key(s): "
                f"{', '.join(info['cached_key_browsers'])} (used only with --cache-key; "
                "remove with `sessfork --purge-keys`)"
            )
        _emit_mcp_shell_status(info)
        return
    print(
        f"State file: {info['path']} "
        f"({info['total_cookies']} cookies, {info['total_local_storage_keys']} LocalStorage keys "
        f"across {info['total_origins']} origin(s))"
    )
    if "file_bytes" in info:
        print(
            f"State size: {info['file_bytes'] / 1048576:.2f} MiB / {info['max_bytes'] / 1048576:.1f} MiB "
            f"({info['utilization_pct']:.1f}% used; cookies={info['cookies_bytes'] / 1024:.1f} KiB, "
            f"origins={info['origins_bytes'] / 1048576:.2f} MiB)"
        )
    if info.get("size_warning"):
        print(f"Warning: {info['size_warning']}")
    if info.get("hot_reload_path"):
        print(f"Hot-reload path: {info['hot_reload_path']}")
    top_origins = info.get("top_origins") or []
    if top_origins and (info.get("file_bytes", 0) >= 1024 * 1024 or info.get("oversized_ls_keys", 0) > 0):
        print("Top LocalStorage origins by size:")
        for row in top_origins:
            print(
                f"  - {row['origin']}: {row['bytes'] / 1024:.1f} KiB "
                f"({row['keys']} key(s), {row['oversized_keys']} > 32 KiB)"
            )
    if info["domains"]:
        print("Cookies:")
        for dom, counts in info["domains"].items():
            prov_tag = f" [provider={counts['provider']}]" if counts.get("provider") else ""
            print(
                f"  - {dom}: {counts['active']} active, "
                f"{counts['http_only']} HttpOnly, {counts['expired']} expired{prov_tag}"
            )
    if info.get("origins"):
        print("LocalStorage origins:")
        for orig, count in info["origins"].items():
            print(f"  - {orig}: {count} key(s)")
    provenance_map = info.get("provenance") or {}
    if provenance_map:
        print("Provenance:")
        for dom, meta in provenance_map.items():
            src = f" ({meta['sourceLabel']})" if meta.get("sourceLabel") else ""
            ttl_note = f", ttlExpiresAt={meta['ttlExpiresAt']}" if meta.get("ttlExpiresAt") else ""
            print(f"  - {dom}: provider={meta['provider']}{src}{ttl_note}")
    if info.get("cached_key_browsers"):
        print(
            "Cached Safe Storage key(s): "
            f"{', '.join(info['cached_key_browsers'])} (used only with --cache-key; "
            "remove with `sessfork --purge-keys`)"
        )
    _emit_mcp_shell_status(info)


if __name__ == "__main__":
    sys.exit(main())
