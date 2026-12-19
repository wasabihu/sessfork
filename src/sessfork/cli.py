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
    EXIT_ERROR,
    EXIT_OK,
    READ_ONLY_METHODS,
    VALID_FORMATS,
    DirectApiError,
    delete_recipe,
    execute_direct_request,
    format_shape_output,
    infer_json_shape_py,
    list_recipes,
    load_recipe,
    parse_param_assignments,
    render_recipe_json_body,
    render_recipe_url,
    save_recipe,
    shape_output_text,
    suggest_projection_py,
    validate_output_options,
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
    target_mcp_config_paths,
)
from sessfork.moli_bridge import run_managed_moli_mcp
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
            "  sessfork api get https://api.example.com/v1/items --pick id,title --format tsv\n"
            "  sessfork --refresh              # Re-fork all domains already saved in state.json\n"
            "  sessfork --setup                # One-click wire MCP config + install Agent SKILL.md\n"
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
        help="Browser profile folder name (e.g. 'Default', 'Profile 1'; auto-detected if omitted)",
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
        "--toolset",
        choices=("core", "full"),
        default=None,
        help="MCP advertised toolset for sessfork-moli ('full' default; 'core' advertises 9 core tools for -83.1%% schema tokens)",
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
    p_create.add_argument("--preset", choices=SUPPORTED_CREATE_PRESETS, default=None, help="Fingerprint browser preset (e.g. fingerprint-chromium)")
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
            elif args.attach_cdp:
                launcher_cfg = build_attach_launcher(args.attach_cdp)
                if eff_emulation is None:
                    eff_emulation = "passthrough"
            elif args.executable or args.seed is not None or args.headed:
                raise BrowserProfileError(
                    "--executable, --seed, and --headed require --preset fingerprint-chromium"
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
) -> int:
    exit_code = int(result.get("exit_code", EXIT_ERROR))
    if not result.get("ok"):
        if as_json:
            safe_err = {
                k: v
                for k, v in result.items()
                if k not in ("data", "raw_text")
            }
            print(json.dumps(safe_err, indent=2, ensure_ascii=False))
        else:
            diag = result.get("diagnosis") or "request_failed"
            next_act = result.get("next_action") or f"HTTP {result.get('status')}"
            print(f"sessfork api error [{diag}]: {next_act}", file=sys.stderr)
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
            pick = _parse_pick_fields(args.pick)
            res = execute_direct_request(
                url=args.url,
                method="GET",
                vault=args.vault,
                state_file=args.state_file,
                extra_headers=args.header,
                header_from_cookie=args.header_from_cookie,
                header_from_ls=args.header_from_ls,
                timeout_secs=args.timeout,
                allow_private=args.allow_private,
            )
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


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "profile":
        return _run_profile_cli(raw_argv[1:])
    if raw_argv and raw_argv[0] == "api":
        return _run_api_cli(raw_argv[1:])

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

    did_work = False
    updated_mcp: List[Path] = []
    installed_skills: List[Path] = []

    try:
        has_upload_setup_flag = bool(
            args.upload_roots
            or args.replace_upload_roots
            or args.max_upload_mb is not None
            or args.guard_destructive is not None
            or args.toolset is not None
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
                profile=vault_name,
                profiles_dir=vault_profiles_dir,
            )
            installed_skills = install_agent_skills()
            did_work = True

        if has_fork_request:
            if vault_cfg is not None and vault_cfg.get("ephemeral"):
                raise BrowserProfileError(
                    f"Profile '{vault_name}' is ephemeral and cannot persist forked state on disk"
                )
            norm_req_domains = (
                [] if args.all_domains else [normalize_domain_filter(d) for d in domains]
            )
            include_cookies = not args.no_cookies
            include_ls = not args.no_local_storage
            can_probe_fp = extract_browser_session is _DEFAULT_EXTRACT_BROWSER_SESSION
            source_fp = ""
            scope_key = ""
            short_circuited: Optional[tuple[Path, int, int, int, int]] = None

            if can_probe_fp and not args.replace and not args.refresh_key:
                source_fp, profile_label = compute_browser_source_fingerprint(
                    browser=args.browser,
                    profile=args.profile,
                    db_path=args.db_path,
                    leveldb_path=args.leveldb_path,
                    include_cookies=include_cookies,
                    include_local_storage=include_ls,
                )
                scope_key = build_fork_scope_key(
                    all_domains=args.all_domains,
                    browser=args.browser,
                    profile_label=profile_label,
                    include_cookies=include_cookies,
                    include_local_storage=include_ls,
                    domains=norm_req_domains,
                )
                short_circuited = try_short_circuit_unchanged_fork(
                    scope_key=scope_key,
                    source_fp=source_fp,
                    state_path=state_path,
                    mirror_path=mirror_path,
                )

            if short_circuited is not None:
                saved_path, up_cookies, tot_cookies, up_ls_keys, tot_origins = short_circuited
            else:
                cookies, origins, profile_label = extract_browser_session(
                    domains=domains,
                    browser=args.browser,
                    profile=args.profile,
                    db_path=args.db_path,
                    leveldb_path=args.leveldb_path,
                    include_cookies=include_cookies,
                    include_local_storage=include_ls,
                    refresh_key=args.refresh_key,
                    cache_key=args.cache_key,
                    all_domains=args.all_domains,
                )
                saved_path, up_cookies, tot_cookies, up_ls_keys, tot_origins = upsert_session_state(
                    new_cookies=None if args.no_cookies else cookies,
                    new_origins=None if args.no_local_storage else origins,
                    refreshed_domains=domains,
                    state_path=state_path,
                    replace_all=args.replace,
                    mirror_path=mirror_path,
                )
                if can_probe_fp:
                    if not source_fp:
                        source_fp, _ = compute_browser_source_fingerprint(
                            browser=args.browser,
                            profile=args.profile,
                            db_path=args.db_path,
                            leveldb_path=args.leveldb_path,
                            include_cookies=include_cookies,
                            include_local_storage=include_ls,
                        )
                    scope_key = build_fork_scope_key(
                        all_domains=args.all_domains,
                        browser=args.browser,
                        profile_label=profile_label,
                        include_cookies=include_cookies,
                        include_local_storage=include_ls,
                        domains=norm_req_domains,
                    )
                    record_source_fingerprint_cache(
                        scope_key=scope_key,
                        source_fp=source_fp,
                        upserted_cookies=up_cookies,
                        upserted_ls_keys=up_ls_keys,
                        state_path=state_path,
                    )
                    if not args.all_domains and norm_req_domains:
                        saved_doms = list_state_domains(state_path)
                        if saved_doms and all(
                            any(sd == rd or sd.endswith("." + rd) for rd in norm_req_domains)
                            for sd in saved_doms
                        ):
                            refresh_scope = build_fork_scope_key(
                                all_domains=False,
                                browser=args.browser,
                                profile_label=profile_label,
                                include_cookies=include_cookies,
                                include_local_storage=include_ls,
                                domains=saved_doms,
                            )
                            if refresh_scope != scope_key:
                                record_source_fingerprint_cache(
                                    scope_key=refresh_scope,
                                    source_fp=source_fp,
                                    upserted_cookies=up_cookies,
                                    upserted_ls_keys=up_ls_keys,
                                    state_path=state_path,
                                )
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
        result = {
            "ok": True,
            "browser": args.browser,
            "source_profile": profile_label,
            "refreshed_domains": domains,
            "forked_cookies": up_cookies,
            "total_cached_cookies": tot_cookies,
            "forked_local_storage_keys": up_ls_keys,
            "total_cached_origins": tot_origins,
            "state_file": str(saved_path),
            "hot_reload_state_file": str(mirror_path or hot_reload_state_path(saved_path)),
            "mcp_server": MCP_SERVER_NAME,
            "updated_mcp_configs": [str(p) for p in updated_mcp],
            "installed_skills": [str(p) for p in installed_skills],
        }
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
        if vault_name is not None:
            payload["profile"] = vault_name
            if vault_profiles_dir is not None:
                payload["profiles_dir"] = str(vault_profiles_dir.resolve())
        if args.as_json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(f"sessfork setup complete (state path: {setup_state.resolve()}).")
            if args.toolset is not None:
                print(f"  + Toolset: {args.toolset}")
            elif (
                args.setup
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
            print(
                f"  - {dom}: {counts['active']} active, "
                f"{counts['http_only']} HttpOnly, {counts['expired']} expired"
            )
    if info.get("origins"):
        print("LocalStorage origins:")
        for orig, count in info["origins"].items():
            print(f"  - {orig}: {count} key(s)")
    if info.get("cached_key_browsers"):
        print(
            "Cached Safe Storage key(s): "
            f"{', '.join(info['cached_key_browsers'])} (used only with --cache-key; "
            "remove with `sessfork --purge-keys`)"
        )
    _emit_mcp_shell_status(info)


if __name__ == "__main__":
    sys.exit(main())
