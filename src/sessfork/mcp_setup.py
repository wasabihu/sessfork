"""Idempotent MCP server & Agent Skill installer for Antigravity, Claude Code, and Cursor."""

from __future__ import annotations

import contextlib
import fcntl
import importlib.resources
import json
import os
import platform as platform_mod
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlparse

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover - Python 3.9/3.10 fallback
    tomllib = None  # type: ignore[assignment]

from sessfork.chrome import BrowserProfileError, real_user_home
from sessfork.profiles import default_profiles_dir, load_profile, validate_profile_name
from sessfork.moli_bridge import (
    MOLI_INSTALL_CMD,
    find_moli_binary,
    find_rust_mcp_binary,
    get_moli_version,
    get_rust_mcp_version,
)
from sessfork.state import (
    DEFAULT_STATE_PATH,
    PLAYWRIGHT_OUTPUT_DIRNAME,
    load_storage_state,
    save_storage_state_atomic,
)

MCP_SERVER_NAME = "sessfork-browser"
MCP_MOLI_SERVER_NAME = "sessfork-moli"
DEFAULT_PLAYWRIGHT_MCP_PKG = "@playwright/mcp@0.0.85"
BROWSER_EXECUTABLE_ENV = "SESSFORK_BROWSER_EXECUTABLE_PATH"
CDP_ENDPOINT_ENV = "SESSFORK_CDP_ENDPOINT"
VALID_ENGINES = ("chrome", "moli", "dual")
VALID_TOOL_PACKS = (
    "core",
    "extract",
    "forms",
    "batch",
    "network",
    "eval",
    "handoff",
    "trace",
    "webmcp",
)
VALID_POLICY_PACKS = ("guard",)
VALID_PACK_PRESETS = ("minimal", "research", "triage", "automation", "all")
VALID_PACK_TOKENS = frozenset((*VALID_TOOL_PACKS, *VALID_POLICY_PACKS, *VALID_PACK_PRESETS))
VALID_DENIABLE_PACKS = frozenset(p for p in VALID_TOOL_PACKS if p != "core")
_DISABLE_PINNING_VALUES = frozenset({"system", "none"})
_DISABLE_CDP_VALUES = frozenset({"none", "local", "off"})
_HEADLESS_SHELL_DIR_RE = re.compile(r"^chromium_headless_shell-(\d+)$")


def normalize_packs_spec(raw: Optional[str]) -> Optional[str]:
    """Validate and normalize a `--packs` CSV/preset string fail-closed (RFC-001 §3.3)."""
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValueError(f"packs must be a string, got {type(raw).__name__}")
    text = raw.strip()
    if not text:
        raise ValueError("packs must be a non-empty comma-separated pack list or preset")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise ValueError(f"Invalid control characters in --packs: {raw!r}")
    normalized: List[str] = []
    seen: set[str] = set()
    for part in text.split(","):
        tok = part.strip().lower()
        if not tok:
            raise ValueError(f"Empty pack token in --packs: {raw!r}")
        if tok not in VALID_PACK_TOKENS:
            raise ValueError(
                f"Unknown pack or preset {tok!r} in --packs; valid packs: "
                f"{', '.join(VALID_TOOL_PACKS)}, {', '.join(VALID_POLICY_PACKS)}; "
                f"presets: {', '.join(VALID_PACK_PRESETS)}"
            )
        if tok not in seen:
            seen.add(tok)
            normalized.append(tok)
    return ",".join(normalized)


def packs_enables_guard(raw: Optional[str]) -> bool:
    """Return True when a `--packs` spec activates the `guard` policy pack (e.g. `guard` or `triage`)."""
    norm = normalize_packs_spec(raw)
    if not norm:
        return False
    tokens = {tok.strip().lower() for tok in norm.split(",") if tok.strip()}
    return bool(tokens & {"guard", "triage"})


def normalize_deny_packs_spec(raw: Optional[str]) -> Optional[str]:
    """Validate and normalize a `--deny-packs` CSV string fail-closed (`core`/`guard` cannot be denied)."""
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValueError(f"deny_packs must be a string, got {type(raw).__name__}")
    text = raw.strip()
    if not text:
        raise ValueError("deny_packs must be a non-empty comma-separated list of packs (or 'none' to clear)")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise ValueError(f"Invalid control characters in --deny-packs: {raw!r}")
    if text.lower() == "none":
        return ""
    normalized: List[str] = []
    seen: set[str] = set()
    for part in text.split(","):
        tok = part.strip().lower()
        if not tok:
            raise ValueError(f"Empty pack token in --deny-packs: {raw!r}")
        if tok == "core":
            raise ValueError("Cannot deny required pack 'core' in --deny-packs")
        if tok == "guard":
            raise ValueError("Cannot deny policy pack 'guard' in --deny-packs; use --no-guard-destructive")
        if tok not in VALID_DENIABLE_PACKS:
            raise ValueError(
                f"Unknown pack {tok!r} in --deny-packs; valid: {', '.join(sorted(VALID_DENIABLE_PACKS))}"
            )
        if tok not in seen:
            seen.add(tok)
            normalized.append(tok)
    return ",".join(normalized)


def normalize_cdp_endpoint(raw: str) -> Optional[str]:
    """Validate and normalize an external CDP endpoint URL (e.g. 'http://127.0.0.1:9222' for Moli).

    Returns `None` when given 'local', 'none', 'off', or an empty string.
    """
    text = raw.strip()
    if not text or text.lower() in _DISABLE_CDP_VALUES:
        return None
    if any(ch in text for ch in " \t\r\n;|&$`'\"\\<>"):
        raise BrowserProfileError(f"Invalid characters in --cdp-endpoint URL: {raw!r}")
    parsed = urlparse(text)
    if parsed.scheme not in ("http", "https", "ws", "wss") or not parsed.hostname:
        raise BrowserProfileError(
            f"Invalid --cdp-endpoint URL {raw!r}; expected http(s):// or ws(s):// with a host "
            "(e.g. 'http://127.0.0.1:9222' for `moli serve`, or 'local' to reset)."
        )
    return text.rstrip("/")


def _headless_shell_relative_candidates(plat: str, arch: str) -> Tuple[str, ...]:
    if plat == "darwin":
        if arch in ("arm64", "aarch64"):
            return ("chrome-headless-shell-mac-arm64/chrome-headless-shell",)
        if arch in ("x86_64", "amd64", "x64"):
            return ("chrome-headless-shell-mac-x64/chrome-headless-shell",)
        return ()
    if plat.startswith("linux"):
        if arch in ("x86_64", "amd64", "x64"):
            return (
                "chrome-headless-shell-linux64/chrome-headless-shell",
                "chrome-linux/headless_shell",
            )
        if arch in ("arm64", "aarch64"):
            return (
                "chrome-headless-shell-linux-arm64/chrome-headless-shell",
                "chrome-linux/headless_shell",
            )
        return ()
    return ()


def find_playwright_headless_shell(
    cache_dir: Optional[Path] = None,
    platform: Optional[str] = None,
    machine: Optional[str] = None,
) -> Optional[Path]:
    """Locate the highest-revision Playwright chrome-headless-shell executable for the host arch.

    Respects `SESSFORK_BROWSER_EXECUTABLE_PATH` (`"system"` / `"none"` disables auto-pinning; an
    explicit executable file path overrides discovery) and `PLAYWRIGHT_BROWSERS_PATH`.
    """
    override = os.environ.get(BROWSER_EXECUTABLE_ENV, "").strip()
    if override:
        if override.lower() in _DISABLE_PINNING_VALUES:
            return None
        cand = Path(override).expanduser()
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand.resolve()
        return None

    plat = (platform or sys.platform).lower()
    arch = (machine or platform_mod.machine()).lower()
    rel_candidates = _headless_shell_relative_candidates(plat, arch)
    if not rel_candidates:
        return None

    rel_cache = (
        Path("Library") / "Caches" / "ms-playwright"
        if plat == "darwin"
        else Path(".cache") / "ms-playwright"
    )
    if cache_dir is not None:
        root_dirs = [Path(cache_dir).expanduser()]
    else:
        env_browsers = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "").strip()
        if env_browsers and env_browsers != "0":
            root_dirs = [Path(env_browsers).expanduser()]
        else:
            real_home = real_user_home()
            root_dirs = [real_home / rel_cache]
            if not os.environ.get("SESSFORK_HOME"):
                env_home = Path.home().expanduser()
                if env_home.resolve() != real_home.resolve():
                    root_dirs.append(env_home / rel_cache)

    for root_dir in root_dirs:
        if not root_dir.is_dir():
            continue
        revisions: List[Tuple[int, Path]] = []
        try:
            entries = list(root_dir.iterdir())
        except OSError:
            continue

        for entry in entries:
            match = _HEADLESS_SHELL_DIR_RE.match(entry.name)
            if not match or entry.is_symlink() or not entry.is_dir():
                continue
            revisions.append((int(match.group(1)), entry))

        revisions.sort(key=lambda item: item[0], reverse=True)
        for _, rev_dir in revisions:
            for rel in rel_candidates:
                rel_path = Path(rel)
                sub_dir = rev_dir / rel_path.parent
                cand = rev_dir / rel_path
                if sub_dir.is_symlink() or cand.is_symlink():
                    continue
                if cand.is_file() and os.access(cand, os.X_OK):
                    return cand.resolve()
    return None


def resolve_npx_command() -> str:
    """Resolve an absolute npx path so macOS GUI-launched agents never hit minimal $PATH bugs."""
    found = shutil.which("npx")
    if found:
        return found
    for candidate in (
        "/opt/homebrew/bin/npx",
        "/usr/local/bin/npx",
        str(real_user_home() / ".volta" / "bin" / "npx"),
    ):
        if Path(candidate).is_file():
            return candidate
    return "npx"


def resolve_sessfork_command() -> str:
    """Resolve an absolute `sessfork` CLI path for GUI-launched managed MCP bridges."""
    found = shutil.which("sessfork")
    if found:
        return found
    for candidate in (
        str(real_user_home() / ".local" / "bin" / "sessfork"),
        str(Path.home().expanduser() / ".local" / "bin" / "sessfork"),
        str(Path(sys.executable).resolve().parent / "sessfork"),
        "/opt/homebrew/bin/sessfork",
        "/usr/local/bin/sessfork",
    ):
        cand_path = Path(candidate)
        if cand_path.is_file() and os.access(cand_path, os.X_OK):
            return str(cand_path)
    return "sessfork"


def _build_mcp_env(
    cmd: str,
    platform: Optional[str] = None,
    extra_bins: Iterable[Optional[str]] = (),
) -> Dict[str, str]:
    """Build a deterministic PATH (and macOS Playwright browser cache) for GUI-launched MCP servers."""
    candidates: List[str] = []
    for raw_bin in (cmd, *extra_bins):
        if not raw_bin:
            continue
        bin_path = Path(raw_bin)
        if bin_path.is_absolute():
            candidates.append(str(bin_path.parent))
            if bin_path.exists():
                candidates.append(str(bin_path.resolve().parent))
    candidates.extend(
        (
            str(real_user_home() / ".local" / "bin"),
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/usr/bin",
            "/bin",
            "/usr/sbin",
            "/sbin",
        )
    )
    path_entries: List[str] = []
    for entry in candidates:
        if entry and entry not in path_entries:
            path_entries.append(entry)

    env_map: Dict[str, str] = {"PATH": ":".join(path_entries)}
    plat = (platform or sys.platform).lower()
    if plat == "darwin":
        pw_env = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "").strip()
        pw_cache = (
            Path(pw_env).expanduser()
            if (pw_env and pw_env != "0")
            else (real_user_home() / "Library" / "Caches" / "ms-playwright")
        )
        if pw_cache.is_dir():
            env_map["PLAYWRIGHT_BROWSERS_PATH"] = str(pw_cache)
    return env_map


def _strip_profile_args(args: Sequence[str]) -> List[str]:
    """Remove any existing `--profile` / `--profiles-dir` flags from unmanaged extra_args."""
    cleaned: List[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("--profile", "--profiles-dir"):
            i += 2
            continue
        if a.startswith("--profile=") or a.startswith("--profiles-dir="):
            i += 1
            continue
        cleaned.append(a)
        i += 1
    return cleaned


def _strip_toolset_args(args: Sequence[str]) -> List[str]:
    """Remove any existing `--toolset` flags from unmanaged extra_args."""
    cleaned: List[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--toolset":
            i += 2
            continue
        if a.startswith("--toolset="):
            i += 1
            continue
        cleaned.append(a)
        i += 1
    return cleaned


def _strip_packs_args(args: Sequence[str]) -> List[str]:
    """Remove any existing `--packs` flags from unmanaged extra_args."""
    cleaned: List[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--packs":
            i += 2
            continue
        if a.startswith("--packs="):
            i += 1
            continue
        cleaned.append(a)
        i += 1
    return cleaned


def _strip_deny_packs_args(args: Sequence[str]) -> List[str]:
    """Remove any existing `--deny-packs` flags from unmanaged extra_args."""
    cleaned: List[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--deny-packs":
            i += 2
            continue
        if a.startswith("--deny-packs="):
            i += 1
            continue
        cleaned.append(a)
        i += 1
    return cleaned


def _strip_dynamic_packs_args(args: Sequence[str]) -> List[str]:
    """Remove any existing `--dynamic-packs` / `--no-dynamic-packs` flags from unmanaged extra_args."""
    cleaned: List[str] = []
    for a in args:
        if a in ("--dynamic-packs", "--no-dynamic-packs") or a.startswith("--dynamic-packs="):
            continue
        cleaned.append(a)
    return cleaned


def _inspect_profile_launcher(
    profile: Optional[str],
    profiles_dir: Optional[Path],
    resolved_state: Path,
    extra_args: Optional[Sequence[str]] = None,
) -> Tuple[Optional[str], Path, bool]:
    """Resolve normalized profile name, profiles_dir, and whether the profile configures a launcher."""
    eff_dir = (profiles_dir or default_profiles_dir(resolved_state)).expanduser().resolve()
    if profile is not None:
        norm = validate_profile_name(profile)
        cfg = load_profile(norm, eff_dir)
        return norm, eff_dir, isinstance(cfg.get("launcher"), dict)

    if extra_args:
        ext_prof = _extract_cli_arg(list(extra_args), "--profile")
        ext_dir_raw = _extract_cli_arg(list(extra_args), "--profiles-dir")
        if ext_prof:
            cand_dir = Path(ext_dir_raw).expanduser().resolve() if ext_dir_raw else eff_dir
            try:
                norm = validate_profile_name(ext_prof)
                cfg = load_profile(norm, cand_dir)
                return None, eff_dir, isinstance(cfg.get("launcher"), dict)
            except (BrowserProfileError, OSError):
                pass
    return None, eff_dir, False


def build_managed_moli_mcp_entry(
    state_path: Path = DEFAULT_STATE_PATH,
    sessfork_cmd: Optional[str] = None,
    npx_cmd: Optional[str] = None,
    moli_bin: Optional[Path] = None,
    rust_mcp_bin: Optional[Path] = None,
    home: Optional[Path] = None,
    platform: Optional[str] = None,
    upload_roots: Optional[Sequence[Path]] = None,
    max_upload_mb: Optional[int] = None,
    guard_destructive: bool = False,
    explicit_no_guard: bool = False,
    extra_args: Optional[Sequence[str]] = None,
    extra_env: Optional[Mapping[str, str]] = None,
    profile: Optional[str] = None,
    profiles_dir: Optional[Path] = None,
    toolset: Optional[str] = None,
    packs: Optional[str] = None,
    deny_packs: Optional[str] = None,
    dynamic_packs: Optional[bool] = None,
) -> Dict[str, Any]:
    """Build a zero-daemon managed Moli or named-profile launcher MCP entry.

    When the optional native Rust `sessfork-mcp` binary is installed, wires it directly
    (zero Node.js, zero TCP ports via `moli serve --remote-debugging-pipe`, ~3 ms init,
    ~1.7 MB idle RSS). If `profile` configures its own `attach`/`spawn`/`http` launcher,
    `moli` is optional. Otherwise falls back cleanly to `sessfork --mcp-bridge moli`
    (ephemeral `moli serve` + `@playwright/mcp`).
    """
    resolved_state = state_path.expanduser().resolve()
    output_dir = resolved_state.parent / PLAYWRIGHT_OUTPUT_DIRNAME
    plat = (platform or sys.platform).lower()

    if not isinstance(guard_destructive, bool):
        raise ValueError("guard_destructive must be a boolean")
    if toolset is not None and toolset not in ("core", "full"):
        raise ValueError(f"toolset must be 'core' or 'full', got {toolset!r}")
    if packs is not None and toolset is not None:
        raise ValueError("Cannot combine --packs and --toolset; specify one or the other.")
    norm_packs = normalize_packs_spec(packs)
    if norm_packs is not None and packs_enables_guard(norm_packs) and explicit_no_guard:
        raise ValueError(
            "Cannot combine --packs containing 'guard' (such as 'triage') with --no-guard-destructive."
        )
    norm_deny_packs = normalize_deny_packs_spec(deny_packs)
    if dynamic_packs is not None and not isinstance(dynamic_packs, bool):
        raise ValueError("dynamic_packs must be a boolean or None")

    norm_profile, resolved_profiles_dir, has_launcher = _inspect_profile_launcher(
        profile,
        profiles_dir,
        resolved_state,
        extra_args=extra_args,
    )
    resolved_rust_mcp = find_rust_mcp_binary(rust_mcp_bin, home=home)
    if norm_profile is not None and resolved_rust_mcp is None:
        raise BrowserProfileError(
            f"Pinning profile '{norm_profile}' in MCP requires the native Rust `sessfork-mcp` binary."
        )
    if resolved_rust_mcp is None and (
        norm_packs is not None
        or bool(norm_deny_packs)
        or dynamic_packs is True
        or guard_destructive is True
    ):
        raise BrowserProfileError(
            "Configuring --packs, --deny-packs, --dynamic-packs, or --guard-destructive requires the native Rust `sessfork-mcp` binary."
        )

    resolved_moli = find_moli_binary(moli_bin)
    if resolved_moli is None and not (resolved_rust_mcp is not None and has_launcher):
        raise BrowserProfileError(
            "Moli binary not found. Install it first with:\n"
            f"  {MOLI_INSTALL_CMD}\n"
            "Then re-run `sessfork --engine moli` or `sessfork --engine dual`."
        )

    if resolved_rust_mcp is not None:
        args: List[str] = []
        if resolved_moli is not None:
            args.append(f"--moli={resolved_moli}")
        args.extend(
            [
                f"--storage-state={resolved_state}",
                f"--output-dir={output_dir}",
                "--compact",
                "--diff",
            ]
        )
        if guard_destructive:
            args.append("--guard-destructive")
        elif explicit_no_guard:
            args.append("--no-guard-destructive")
        if upload_roots is not None:
            if isinstance(upload_roots, (str, bytes, os.PathLike)):
                raise ValueError("upload_roots must be a sequence of directory paths, not a single string/path")
            for root in upload_roots:
                raw_root = str(root).strip()
                if not raw_root or "\x00" in raw_root:
                    raise ValueError("upload_roots entries must be non-empty paths without NUL bytes")
                args.append(f"--upload-root={Path(raw_root).expanduser().resolve()}")
        if max_upload_mb is not None:
            if isinstance(max_upload_mb, bool) or not isinstance(max_upload_mb, int) or not (1 <= max_upload_mb <= 10240):
                raise ValueError("max_upload_mb must be an integer between 1 and 10240")
            args.append(f"--max-upload-mb={max_upload_mb}")
        eff_extra = list(extra_args) if extra_args else []
        if norm_profile is not None:
            eff_extra = _strip_profile_args(eff_extra)
        if toolset is not None:
            eff_extra = _strip_toolset_args(eff_extra)
            eff_extra = _strip_packs_args(eff_extra)
        if norm_packs is not None:
            eff_extra = _strip_packs_args(eff_extra)
            eff_extra = _strip_toolset_args(eff_extra)
        if norm_deny_packs is not None:
            eff_extra = _strip_deny_packs_args(eff_extra)
        if dynamic_packs is not None:
            eff_extra = _strip_dynamic_packs_args(eff_extra)
        inherited_packs = (
            _extract_cli_arg(eff_extra, "--packs")
            if (norm_packs is None and toolset is None)
            else None
        )
        effective_packs = norm_packs if norm_packs is not None else inherited_packs
        if effective_packs is not None and packs_enables_guard(effective_packs) and explicit_no_guard:
            raise ValueError(
                "Cannot combine --packs containing 'guard' (such as 'triage') with --no-guard-destructive."
            )
        args.extend(str(item) for item in eff_extra)
        if toolset == "core":
            args.append("--toolset=core")
        if norm_packs is not None:
            args.append(f"--packs={norm_packs}")
        if norm_deny_packs:
            args.append(f"--deny-packs={norm_deny_packs}")
        if dynamic_packs is True:
            args.append("--dynamic-packs")
        if norm_profile is not None:
            args.append(f"--profile={norm_profile}")
            args.append(f"--profiles-dir={resolved_profiles_dir}")

        merged_env: Dict[str, str] = {}
        if extra_env:
            for k, v in extra_env.items():
                ks = str(k)
                if ks in ("PATH", "SESSFORK_MOLI_PATH", "PLAYWRIGHT_BROWSERS_PATH"):
                    continue
                if (explicit_no_guard or (norm_packs is not None and packs_enables_guard(norm_packs))) and ks == "SESSFORK_GUARD_DESTRUCTIVE":
                    continue
                if toolset is not None and ks in ("SESSFORK_MCP_TOOLSET", "SESSFORK_MCP_PACKS"):
                    continue
                if norm_packs is not None and ks in ("SESSFORK_MCP_PACKS", "SESSFORK_MCP_TOOLSET"):
                    continue
                if norm_deny_packs is not None and ks == "SESSFORK_MCP_DENY_PACKS":
                    continue
                if dynamic_packs is not None and ks == "SESSFORK_MCP_DYNAMIC_PACKS":
                    continue
                merged_env[ks] = str(v)
        extra_bins = (str(resolved_moli),) if resolved_moli is not None else ()
        base_env = _build_mcp_env(str(resolved_rust_mcp), platform=plat, extra_bins=extra_bins)
        merged_env.update(base_env)
        if resolved_moli is not None:
            merged_env["SESSFORK_MOLI_PATH"] = str(resolved_moli)
        return {
            "command": str(resolved_rust_mcp),
            "args": args,
            "env": merged_env,
        }

    if resolved_moli is None:
        raise BrowserProfileError(
            "Moli binary not found. Install it first with:\n"
            f"  {MOLI_INSTALL_CMD}\n"
            "Then re-run `sessfork --engine moli` or `sessfork --engine dual`."
        )
    cmd = sessfork_cmd or resolve_sessfork_command()
    npx = npx_cmd or resolve_npx_command()
    args = [
        "--mcp-bridge",
        "moli",
        "--state-file",
        str(resolved_state),
    ]
    env_map = _build_mcp_env(cmd, platform=plat, extra_bins=(npx, str(resolved_moli)))
    env_map["SESSFORK_MOLI_PATH"] = str(resolved_moli)
    return {
        "command": cmd,
        "args": args,
        "env": env_map,
    }


def build_playwright_mcp_entry(
    state_path: Path = DEFAULT_STATE_PATH,
    npx_cmd: Optional[str] = None,
    platform: Optional[str] = None,
    cache_dir: Optional[Path] = None,
    machine: Optional[str] = None,
    cdp_endpoint: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a clean stdio MCP entry (omits 'type' key for Antigravity schema compatibility).

    `--output-dir` keeps Playwright MCP snapshots/screenshots under `~/.sessfork/playwright-output`
    instead of a `.playwright-mcp/` folder in whatever project the agent happens to run in.
    When `cdp_endpoint` (or `SESSFORK_CDP_ENDPOINT`) is provided, attaches to an external CDP
    server such as `moli serve` (`http://127.0.0.1:9222`) instead of launching local Chromium.
    Otherwise on macOS (or when `SESSFORK_BROWSER_EXECUTABLE_PATH` is explicitly set), pins
    Playwright's `chrome-headless-shell` via `--executable-path` to avoid system Chrome headless
    multi-origin `storageState` hydration crashes (`Mach rendezvous failed`).
    """
    resolved_state = state_path.expanduser().resolve()
    output_dir = resolved_state.parent / PLAYWRIGHT_OUTPUT_DIRNAME
    cmd = npx_cmd or resolve_npx_command()
    mcp_pkg = os.environ.get("SESSFORK_PLAYWRIGHT_MCP_PKG", DEFAULT_PLAYWRIGHT_MCP_PKG).strip() or DEFAULT_PLAYWRIGHT_MCP_PKG
    plat = (platform or sys.platform).lower()

    if cdp_endpoint is not None:
        normalized_cdp = normalize_cdp_endpoint(cdp_endpoint)
    else:
        env_cdp = os.environ.get(CDP_ENDPOINT_ENV, "").strip()
        normalized_cdp = normalize_cdp_endpoint(env_cdp) if env_cdp else None

    if normalized_cdp is not None:
        args = [
            "-y",
            mcp_pkg,
            f"--cdp-endpoint={normalized_cdp}",
            "--caps=storage",
            f"--output-dir={output_dir}",
        ]
        return {
            "command": cmd,
            "args": args,
            "env": _build_mcp_env(cmd, platform=plat),
        }

    args = [
        "-y",
        mcp_pkg,
        "--headless",
        "--isolated",
        "--caps=storage",
        f"--storage-state={resolved_state}",
        f"--output-dir={output_dir}",
    ]
    override = os.environ.get(BROWSER_EXECUTABLE_ENV, "").strip()
    has_explicit_override = bool(override and override.lower() not in _DISABLE_PINNING_VALUES)
    if plat == "darwin" or has_explicit_override:
        exec_path = find_playwright_headless_shell(
            cache_dir=cache_dir,
            platform=plat,
            machine=machine,
        )
        if exec_path is not None:
            args.append(f"--executable-path={exec_path}")
    return {
        "command": cmd,
        "args": args,
        "env": _build_mcp_env(cmd, platform=plat),
    }


def _extract_cli_arg(args: Any, flag: str) -> Optional[str]:
    if not isinstance(args, list):
        return None
    prefix = f"{flag}="
    for idx, item in enumerate(args):
        if not isinstance(item, str):
            continue
        if item.startswith(prefix):
            val = item.split("=", 1)[1].strip()
            return val or None
        if item == flag and idx + 1 < len(args) and isinstance(args[idx + 1], str):
            val = args[idx + 1].strip()
            return val or None
    return None


def _extract_executable_path_arg(args: Any) -> Optional[str]:
    return _extract_cli_arg(args, "--executable-path")


def _extract_cdp_endpoint_arg(args: Any) -> Optional[str]:
    return _extract_cli_arg(args, "--cdp-endpoint")


def _extract_mcp_bridge_arg(args: Any) -> Optional[str]:
    return _extract_cli_arg(args, "--mcp-bridge")


OPENCODE_SCHEMA_URL = "https://opencode.ai/config.json"


def _is_opencode_config_path(cfg_path: Path) -> bool:
    return cfg_path.name.lower() in ("opencode.json", "opencode.jsonc")


def _is_codex_config_path(cfg_path: Path) -> bool:
    return cfg_path.suffix.lower() == ".toml"


def find_codex_binary() -> Optional[str]:
    """Locate the official OpenAI `codex` CLI binary if installed."""
    found = shutil.which("codex")
    if found:
        return found
    mac_app = Path("/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex")
    if mac_app.is_file() and os.access(mac_app, os.X_OK):
        return str(mac_app)
    return None


def _load_mcp_doc(cfg_path: Path) -> Optional[Dict[str, Any]]:
    if not cfg_path.is_file():
        return None
    try:
        raw = cfg_path.read_text(encoding="utf-8").strip()
        if not raw:
            return {}
        if _is_codex_config_path(cfg_path):
            if tomllib is None:
                return None
            doc = tomllib.loads(raw)
        else:
            doc = json.loads(raw)
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def _get_servers_dict(doc: Dict[str, Any], cfg_path: Path) -> Optional[Dict[str, Any]]:
    if _is_opencode_config_path(cfg_path):
        key = "mcp"
    elif _is_codex_config_path(cfg_path):
        key = "mcp_servers"
    else:
        key = "mcpServers"
    servers = doc.get(key)
    return servers if isinstance(servers, dict) else None


def _extract_entry_command_and_args(entry: Dict[str, Any]) -> Tuple[str, List[str]]:
    raw_cmd = entry.get("command")
    if isinstance(raw_cmd, list):
        parts = [item for item in raw_cmd if isinstance(item, str)]
        if not parts:
            return "", []
        return parts[0].strip(), parts[1:]
    cmd = str(raw_cmd or "").strip()
    raw_args = entry.get("args")
    args = [item for item in raw_args if isinstance(item, str)] if isinstance(raw_args, list) else []
    return cmd, args


def _to_opencode_entry(std_entry: Dict[str, Any]) -> Dict[str, Any]:
    cmd, args = _extract_entry_command_and_args(std_entry)
    out: Dict[str, Any] = {
        "type": "local",
        "command": [cmd, *args] if cmd else list(args),
        "enabled": True,
    }
    env = std_entry.get("env")
    if isinstance(env, dict) and env:
        out["environment"] = env
    return out


def _is_native_rust_mcp_entry(entry: Dict[str, Any]) -> bool:
    cmd, _ = _extract_entry_command_and_args(entry)
    if not cmd:
        return False
    return Path(cmd).name in ("sessfork-mcp", "sessfork-mcp.exe")


def _extract_existing_moli_upload_opts(cfg_path: Path) -> Tuple[List[Path], Optional[int]]:
    """Read existing `--upload-root` dirs and `--max-upload-mb` from `sessfork-moli` (or native `sessfork-browser`)."""
    doc = _load_mcp_doc(cfg_path)
    if doc is None:
        return [], None
    servers = _get_servers_dict(doc, cfg_path)
    if servers is None:
        return [], None

    candidate: Optional[Dict[str, Any]] = None
    moli_entry = servers.get(MCP_MOLI_SERVER_NAME)
    if isinstance(moli_entry, dict):
        candidate = moli_entry
    else:
        primary_entry = servers.get(MCP_SERVER_NAME)
        if isinstance(primary_entry, dict) and _is_native_rust_mcp_entry(primary_entry):
            candidate = primary_entry

    if candidate is None:
        return [], None

    _, args = _extract_entry_command_and_args(candidate)
    roots: List[Path] = []
    seen: set[Path] = set()
    max_mb: Optional[int] = None
    i = 0
    while i < len(args):
        a = args[i]
        raw_root: Optional[str] = None
        if a.startswith("--upload-root="):
            raw_root = a.split("=", 1)[1].strip()
        elif a == "--upload-root" and i + 1 < len(args):
            raw_root = args[i + 1].strip()
            i += 1
        elif a.startswith("--max-upload-mb="):
            raw_mb = a.split("=", 1)[1].strip()
            if raw_mb.isdigit():
                val = int(raw_mb)
                if 1 <= val <= 10240:
                    max_mb = val
        elif a == "--max-upload-mb" and i + 1 < len(args):
            raw_mb = args[i + 1].strip()
            i += 1
            if raw_mb.isdigit():
                val = int(raw_mb)
                if 1 <= val <= 10240:
                    max_mb = val
        if raw_root and "\x00" not in raw_root:
            resolved = Path(raw_root).expanduser().resolve()
            if resolved not in seen:
                seen.add(resolved)
                roots.append(resolved)
        i += 1
    return roots, max_mb


_MANAGED_VALUE_FLAGS = frozenset({
    "--moli",
    "--storage-state",
    "--output-dir",
    "--upload-root",
    "--max-upload-mb",
})
_MANAGED_BOOL_FLAGS = frozenset({
    "--compact",
    "--diff",
    "--guard-destructive",
    "--no-guard-destructive",
})
_MANAGED_PREFIX_FLAGS = (
    "--moli=",
    "--storage-state=",
    "--output-dir=",
    "--upload-root=",
    "--max-upload-mb=",
)
_KNOWN_UNMANAGED_VALUE_FLAGS = frozenset({
    "--trace-steps",
    "--idle-timeout-secs",
    "--handoff-timeout-secs",
    "--headed-browser",
    "--profile",
    "--profiles-dir",
    "--cdp-url",
    "--toolset",
    "--packs",
    "--deny-packs",
    "--schema-style",
})


def _parse_guard_bool_str(raw: str, source: str) -> bool:
    low = raw.strip().lower()
    if low in ("1", "true", "on", "yes"):
        return True
    if low in ("0", "false", "off", "no"):
        return False
    raise BrowserProfileError(
        f"Invalid {source} boolean {raw!r} (expected 1/true/on/yes or 0/false/off/no)"
    )


def _extract_existing_moli_customizations(
    cfg_path: Path,
) -> Tuple[Optional[bool], bool, List[str], Dict[str, str]]:
    """Read existing guard state, explicit --no-guard, custom args, and custom env from `sessfork-moli`."""
    doc = _load_mcp_doc(cfg_path)
    if doc is None:
        return None, False, [], {}
    servers = _get_servers_dict(doc, cfg_path)
    if servers is None:
        return None, False, [], {}

    candidate: Optional[Dict[str, Any]] = None
    moli_entry = servers.get(MCP_MOLI_SERVER_NAME)
    if isinstance(moli_entry, dict):
        candidate = moli_entry
    else:
        primary_entry = servers.get(MCP_SERVER_NAME)
        if isinstance(primary_entry, dict) and _is_native_rust_mcp_entry(primary_entry):
            candidate = primary_entry

    if candidate is None:
        return None, False, [], {}

    raw_env_obj = (
        candidate.get("environment")
        if _is_opencode_config_path(cfg_path) and isinstance(candidate.get("environment"), dict)
        else candidate.get("env")
    )
    extra_env: Dict[str, str] = {}
    guard_state: Optional[bool] = None
    if isinstance(raw_env_obj, dict):
        for k, v in raw_env_obj.items():
            ks, vs = str(k), str(v)
            if ks == "SESSFORK_GUARD_DESTRUCTIVE":
                guard_state = _parse_guard_bool_str(vs, "SESSFORK_GUARD_DESTRUCTIVE")
            if ks not in ("PATH", "SESSFORK_MOLI_PATH", "PLAYWRIGHT_BROWSERS_PATH"):
                extra_env[ks] = vs

    _, args = _extract_entry_command_and_args(candidate)
    explicit_no_guard = False
    extra_args: List[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in _MANAGED_VALUE_FLAGS:
            i += 2
            continue
        if a.startswith(_MANAGED_PREFIX_FLAGS):
            i += 1
            continue
        if a == "--guard-destructive":
            guard_state = True
            explicit_no_guard = False
            i += 1
            continue
        if a == "--no-guard-destructive":
            guard_state = False
            explicit_no_guard = True
            i += 1
            continue
        if a.startswith("--guard-destructive="):
            raw_val = a.split("=", 1)[1]
            guard_state = _parse_guard_bool_str(raw_val, "--guard-destructive")
            explicit_no_guard = not guard_state
            i += 1
            continue
        if a in _MANAGED_BOOL_FLAGS:
            i += 1
            continue
        if a in _KNOWN_UNMANAGED_VALUE_FLAGS and i + 1 < len(args):
            extra_args.append(a)
            extra_args.append(args[i + 1])
            i += 2
            continue
        extra_args.append(a)
        i += 1

    return guard_state, explicit_no_guard, extra_args, extra_env


def _extract_existing_moli_guard_destructive(cfg_path: Path) -> bool:
    """Read existing `--guard-destructive` state from `sessfork-moli` (or native `sessfork-browser`)."""
    guard_state, _, _, _ = _extract_existing_moli_customizations(cfg_path)
    return bool(guard_state) if guard_state is not None else False


def _merge_upload_roots(
    existing: Sequence[Path],
    added: Optional[Sequence[Path]],
    replace: bool,
) -> List[Path]:
    """Validate and merge `--upload-root` directories without losing existing entries unless `replace=True`."""
    validated_added: List[Path] = []
    if added is not None:
        if isinstance(added, (str, bytes, os.PathLike)):
            raise ValueError("upload_roots must be a sequence of directory paths, not a single string/path")
        for root in added:
            raw_root = str(root).strip()
            if not raw_root or "\x00" in raw_root:
                raise ValueError("upload_roots entries must be non-empty paths without NUL bytes")
            validated_added.append(Path(raw_root).expanduser().resolve())

    merged: List[Path] = []
    seen: set[Path] = set()
    sources = validated_added if replace else [*existing, *validated_added]
    for p in sources:
        resolved = p.expanduser().resolve()
        if resolved not in seen:
            seen.add(resolved)
            merged.append(resolved)
    return merged


def _detect_existing_config_mode(cfg_path: Path) -> Tuple[Optional[str], Optional[str]]:
    """Return `(engine_mode, custom_cdp_endpoint)` from an existing MCP config file."""
    doc = _load_mcp_doc(cfg_path)
    if doc is None:
        return None, None
    servers = _get_servers_dict(doc, cfg_path)
    if servers is None:
        return None, None
    primary = servers.get(MCP_SERVER_NAME)
    moli_companion = servers.get(MCP_MOLI_SERVER_NAME)
    if isinstance(primary, dict) and isinstance(moli_companion, dict):
        return "dual", None
    if isinstance(primary, dict):
        if _is_native_rust_mcp_entry(primary):
            return "moli", None
        _, primary_args = _extract_entry_command_and_args(primary)
        bridge = _extract_mcp_bridge_arg(primary_args)
        if bridge == "moli":
            return "moli", None
        cdp_ep = _extract_cdp_endpoint_arg(primary_args)
        if cdp_ep:
            return "cdp", cdp_ep
        return "chrome", None
    return None, None


def inspect_mcp_headless_shell(
    config_paths: Optional[Iterable[Path]] = None,
    target: str = "auto",
    home: Optional[Path] = None,
    cache_dir: Optional[Path] = None,
    platform: Optional[str] = None,
    machine: Optional[str] = None,
) -> Dict[str, Any]:
    """Inspect chrome-headless-shell, Moli binary, engine modes, and `--cdp-endpoint` configs."""
    plat = (platform or sys.platform).lower()
    override = os.environ.get(BROWSER_EXECUTABLE_ENV, "").strip()
    auto_pin_disabled = override.lower() in _DISABLE_PINNING_VALUES
    has_explicit_override = bool(override and not auto_pin_disabled)
    detected = find_playwright_headless_shell(
        cache_dir=cache_dir,
        platform=plat,
        machine=machine,
    )
    moli_path = find_moli_binary()
    moli_ver = get_moli_version(moli_path) if moli_path is not None else None
    rust_mcp_path = find_rust_mcp_binary(home=home)
    rust_mcp_ver = get_rust_mcp_version(rust_mcp_path) if rust_mcp_path is not None else None
    paths = list(config_paths) if config_paths is not None else target_mcp_config_paths(target, home=home)

    pinned_configs: List[str] = []
    unpinned_configs: List[str] = []
    stale_configs: List[str] = []
    cdp_configs: Dict[str, str] = {}
    engine_modes: Dict[str, str] = {}
    seen: set[Path] = set()

    for cfg_path in paths:
        if cfg_path in seen or not cfg_path.is_file():
            continue
        seen.add(cfg_path)
        doc = _load_mcp_doc(cfg_path)
        if doc is None:
            continue
        servers = _get_servers_dict(doc, cfg_path)
        if servers is None:
            continue
        entry = servers.get(MCP_SERVER_NAME)
        if not isinstance(entry, dict):
            continue

        has_moli_companion = isinstance(servers.get(MCP_MOLI_SERVER_NAME), dict)
        _, entry_args = _extract_entry_command_and_args(entry)
        bridge = _extract_mcp_bridge_arg(entry_args)
        if bridge == "moli" or _is_native_rust_mcp_entry(entry):
            engine_modes[str(cfg_path)] = "moli"
            continue

        cdp_ep = _extract_cdp_endpoint_arg(entry_args)
        if cdp_ep:
            cdp_configs[str(cfg_path)] = cdp_ep
            engine_modes[str(cfg_path)] = "cdp"
            continue

        engine_modes[str(cfg_path)] = "dual" if has_moli_companion else "chrome"
        pinned_exec = _extract_executable_path_arg(entry_args)
        if not pinned_exec:
            unpinned_configs.append(str(cfg_path))
        else:
            exec_file = Path(pinned_exec).expanduser()
            if exec_file.is_file() and os.access(exec_file, os.X_OK):
                pinned_configs.append(str(cfg_path))
            else:
                stale_configs.append(str(cfg_path))

    all_wired_non_chrome = bool(engine_modes) and all(
        mode in ("cdp", "moli") for mode in engine_modes.values()
    )
    warning: Optional[str] = None
    if stale_configs:
        if auto_pin_disabled:
            warning = (
                f"Wired MCP config(s) reference a missing --executable-path ({', '.join(stale_configs)}). "
                "Run `sessfork --setup` to remove the stale flag, then reload MCP."
            )
        elif has_explicit_override and detected is None:
            warning = (
                f"Wired MCP config(s) reference a missing --executable-path ({', '.join(stale_configs)}), "
                f"and {BROWSER_EXECUTABLE_ENV}={override!r} does not point to an executable file. "
                f"Fix or unset {BROWSER_EXECUTABLE_ENV}, then run `sessfork --setup` and reload MCP."
            )
        elif detected is not None:
            warning = (
                f"Wired MCP config(s) reference a missing --executable-path ({', '.join(stale_configs)}). "
                f"Run `sessfork --setup` to update to {detected}, then reload MCP."
            )
        else:
            warning = (
                f"Wired MCP config(s) reference a missing --executable-path ({', '.join(stale_configs)}). "
                "Run `npx -y playwright-core install chromium-headless-shell` followed by `sessfork --setup`, then reload MCP."
            )
    elif has_explicit_override and detected is None and not all_wired_non_chrome:
        warning = (
            f"{BROWSER_EXECUTABLE_ENV}={override!r} does not point to an executable file; "
            "--executable-path will be omitted. Fix or unset "
            f"{BROWSER_EXECUTABLE_ENV} (or set it to 'system'/'none' to disable auto-pinning)."
        )
    elif plat == "darwin" and not auto_pin_disabled and not all_wired_non_chrome:
        if detected is None:
            warning = (
                "Playwright chrome-headless-shell not found. On macOS, system Chrome in headless mode "
                "can crash when loading multi-origin storageState ('Mach rendezvous failed'). "
                "Install it with `npx -y playwright-core install chromium-headless-shell` followed by `sessfork --setup`."
            )
        elif unpinned_configs:
            warning = (
                f"Wired MCP config(s) do not pin --executable-path ({', '.join(unpinned_configs)}). "
                "On macOS, run `sessfork --setup` to pin chrome-headless-shell and avoid headless Chrome "
                "multi-origin crashes, then reload MCP."
            )

    return {
        "playwright_headless_shell": str(detected) if detected is not None else None,
        "auto_pin_disabled": auto_pin_disabled,
        "pinned_mcp_configs": pinned_configs,
        "unpinned_mcp_configs": unpinned_configs,
        "stale_mcp_configs": stale_configs,
        "cdp_mcp_configs": cdp_configs,
        "engine_modes": engine_modes,
        "moli_binary": str(moli_path) if moli_path is not None else None,
        "moli_version": moli_ver,
        "rust_mcp_binary": str(rust_mcp_path) if rust_mcp_path is not None else None,
        "rust_mcp_version": rust_mcp_ver,
        "warning": warning,
    }


def detect_installed_targets(home: Optional[Path] = None) -> List[str]:
    """Auto-detect installed AI coding agents on the user's machine."""
    root = (home or real_user_home()).expanduser()
    # When home or SESSFORK_HOME explicitly isolates the root, do not probe host-wide binaries/apps.
    probe_host = home is None and not os.environ.get("SESSFORK_HOME")
    targets: List[str] = ["antigravity"]
    if (
        (root / ".claude.json").is_file()
        or (root / ".claude").is_dir()
        or (probe_host and shutil.which("claude") is not None)
    ):
        targets.append("claude")
    if (root / ".cursor").is_dir() or (probe_host and Path("/Applications/Cursor.app").exists()):
        targets.append("cursor")
    if (
        (root / ".config" / "opencode" / "opencode.json").is_file()
        or (root / ".config" / "opencode").is_dir()
        or (probe_host and shutil.which("opencode") is not None)
    ):
        targets.append("opencode")
    # Only wire Gemini CLI when its settings.json or `gemini` binary exists (avoid false-positive on pure Antigravity ~/.gemini).
    if (root / ".gemini" / "settings.json").is_file() or (
        probe_host and shutil.which("gemini") is not None
    ):
        targets.append("gemini")
    if (root / ".workbuddy" / "mcp.json").is_file() or (root / ".workbuddy").is_dir():
        targets.append("workbuddy")
    if (root / ".codeium" / "windsurf" / "mcp_config.json").is_file() or (
        root / ".codeium" / "windsurf"
    ).is_dir():
        targets.append("windsurf")
    if find_codex_binary() is not None and (
        (root / ".codex" / "config.toml").is_file()
        or (root / ".codex").is_dir()
        or probe_host
    ):
        targets.append("codex")
    return targets


def target_mcp_config_paths(target: str, home: Optional[Path] = None) -> List[Path]:
    """Return MCP config JSON/TOML file paths for the requested agent target."""
    root = (home or real_user_home()).expanduser()
    if target == "auto":
        auto_paths: List[Path] = []
        for sub_target in detect_installed_targets(home=home):
            for p in target_mcp_config_paths(sub_target, home=home):
                if p not in auto_paths:
                    auto_paths.append(p)
        return auto_paths
    if target == "antigravity":
        paths = [root / ".gemini" / "config" / "mcp_config.json"]
        legacy_cli = root / ".gemini" / "antigravity-cli" / "mcp_config.json"
        if legacy_cli.is_file():
            paths.append(legacy_cli)
        if home is None and not os.environ.get("SESSFORK_HOME"):
            env_home = Path.home().expanduser()
            if env_home.resolve() != root.resolve() and (env_home / ".gemini").is_dir():
                env_cfg = env_home / ".gemini" / "config" / "mcp_config.json"
                if env_cfg not in paths:
                    paths.append(env_cfg)
        return paths
    if target == "claude":
        return [root / ".claude.json"]
    if target == "cursor":
        return [root / ".cursor" / "mcp.json"]
    if target == "opencode":
        return [root / ".config" / "opencode" / "opencode.json"]
    if target == "gemini":
        return [root / ".gemini" / "settings.json"]
    if target == "workbuddy":
        return [root / ".workbuddy" / "mcp.json"]
    if target == "windsurf":
        return [root / ".codeium" / "windsurf" / "mcp_config.json"]
    if target == "codex":
        codex_env = os.environ.get("CODEX_HOME", "").strip()
        if home is None and codex_env and not os.environ.get("SESSFORK_HOME"):
            return [Path(codex_env).expanduser() / "config.toml"]
        return [root / ".codex" / "config.toml"]
    if target == "all":
        all_paths: List[Path] = []
        sub_targets = [
            "antigravity",
            "claude",
            "cursor",
            "opencode",
            "gemini",
            "workbuddy",
            "windsurf",
        ]
        if find_codex_binary() is not None:
            sub_targets.append("codex")
        for sub_target in sub_targets:
            for p in target_mcp_config_paths(sub_target, home=home):
                if p not in all_paths:
                    all_paths.append(p)
        return all_paths
    return []


def _select_profile_mode(
    existing_mode: Optional[str],
    has_moli: bool,
    has_launcher: bool,
) -> str:
    if existing_mode in ("moli", "dual"):
        return existing_mode if has_moli else ("moli" if has_launcher else existing_mode)
    return "dual" if has_moli else "moli"


def ensure_mcp_configured(
    targets: Iterable[str],
    state_path: Path = DEFAULT_STATE_PATH,
    home: Optional[Path] = None,
    npx_cmd: Optional[str] = None,
    cdp_endpoint: Optional[str] = None,
    engine: Optional[str] = None,
    sessfork_cmd: Optional[str] = None,
    moli_bin: Optional[Path] = None,
    preserve_existing_cdp: bool = True,
    upload_roots: Optional[Sequence[Path]] = None,
    max_upload_mb: Optional[int] = None,
    replace_upload_roots: bool = False,
    guard_destructive: Optional[bool] = None,
    profile: Optional[str] = None,
    profiles_dir: Optional[Path] = None,
    toolset: Optional[str] = None,
    packs: Optional[str] = None,
    deny_packs: Optional[str] = None,
    dynamic_packs: Optional[bool] = None,
) -> List[Path]:
    """Idempotently register `sessfork-browser` (and `sessfork-moli` in `dual` mode)."""
    if engine is not None and engine not in VALID_ENGINES:
        raise BrowserProfileError(
            f"Unsupported --engine {engine!r}; choose from: {', '.join(VALID_ENGINES)}."
        )
    if engine is not None and cdp_endpoint is not None:
        raise BrowserProfileError("Cannot combine --engine and --cdp-endpoint in the same command.")
    if toolset is not None and toolset not in ("core", "full"):
        raise ValueError(f"toolset must be 'core' or 'full', got {toolset!r}")
    if packs is not None and toolset is not None:
        raise ValueError("Cannot combine --packs and --toolset; specify one or the other.")
    norm_packs = normalize_packs_spec(packs)
    if norm_packs is not None and packs_enables_guard(norm_packs) and guard_destructive is False:
        raise ValueError(
            "Cannot combine --packs containing 'guard' (such as 'triage') with --no-guard-destructive."
        )
    norm_deny_packs = normalize_deny_packs_spec(deny_packs)
    if dynamic_packs is not None and not isinstance(dynamic_packs, bool):
        raise ValueError("dynamic_packs must be a boolean or None")
    if max_upload_mb is not None and (
        isinstance(max_upload_mb, bool) or not isinstance(max_upload_mb, int) or not (1 <= max_upload_mb <= 10240)
    ):
        raise ValueError("max_upload_mb must be an integer between 1 and 10240")
    if upload_roots is not None:
        _merge_upload_roots([], upload_roots, True)
    if guard_destructive is not None and not isinstance(guard_destructive, bool):
        raise ValueError("guard_destructive must be a boolean or None")

    # Validate explicit or env CDP endpoint before touching any files
    if cdp_endpoint is not None:
        normalize_cdp_endpoint(cdp_endpoint)
    else:
        env_cdp = os.environ.get(CDP_ENDPOINT_ENV, "").strip()
        if env_cdp and engine is None:
            normalize_cdp_endpoint(env_cdp)

    # Ensure the state file exists on disk so Playwright MCP never errors on startup.
    # Reject symlinks BEFORE `.resolve()` so symlinked state files/dirs cannot bypass state.py guards.
    raw_state = state_path.expanduser()
    if raw_state.is_symlink() or raw_state.parent.is_symlink():
        raise BrowserProfileError(f"Refusing to use symlinked state path: {raw_state}")
    if not raw_state.is_file():
        save_storage_state_atomic(load_storage_state(raw_state), raw_state)
    resolved_state = raw_state.parent.resolve() / raw_state.name
    output_dir = resolved_state.parent / PLAYWRIGHT_OUTPUT_DIRNAME
    if output_dir.is_symlink():
        raise BrowserProfileError(f"Refusing to use symlinked output directory: {output_dir}")
    output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    for secure_dir in (resolved_state.parent, output_dir):
        st = os.lstat(secure_dir)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise BrowserProfileError(f"Refusing non-directory state path: {secure_dir}")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise BrowserProfileError(f"State directory is not owned by current user: {secure_dir}")
        os.chmod(secure_dir, 0o700)

    req_profile, req_profiles_dir, req_profile_has_launcher = _inspect_profile_launcher(
        profile,
        profiles_dir,
        resolved_state,
    )
    if req_profile is not None and engine == "chrome":
        raise BrowserProfileError(
            f"Cannot combine --vault '{req_profile}' MCP pinning with --engine chrome; use --engine moli or --engine dual."
        )

    def _build_updates_for_mode(
        mode: str,
        custom_cdp: Optional[str] = None,
        eff_upload_roots: Optional[Sequence[Path]] = None,
        eff_max_upload_mb: Optional[int] = None,
        eff_guard_destructive: bool = False,
        eff_explicit_no_guard: bool = False,
        eff_extra_args: Optional[Sequence[str]] = None,
        eff_extra_env: Optional[Mapping[str, str]] = None,
    ) -> Dict[str, Optional[Dict[str, Any]]]:
        if mode == "moli":
            moli_entry = build_managed_moli_mcp_entry(
                state_path=resolved_state,
                sessfork_cmd=sessfork_cmd,
                npx_cmd=npx_cmd,
                moli_bin=moli_bin,
                home=home,
                upload_roots=eff_upload_roots,
                max_upload_mb=eff_max_upload_mb,
                guard_destructive=eff_guard_destructive,
                explicit_no_guard=eff_explicit_no_guard,
                extra_args=eff_extra_args,
                extra_env=eff_extra_env,
                profile=req_profile,
                profiles_dir=req_profiles_dir if req_profile is not None else None,
                toolset=toolset,
                packs=norm_packs,
                deny_packs=deny_packs if norm_deny_packs is not None else None,
                dynamic_packs=dynamic_packs,
            )
            return {MCP_SERVER_NAME: moli_entry, MCP_MOLI_SERVER_NAME: None}
        if mode == "dual":
            chrome_entry = build_playwright_mcp_entry(
                state_path=resolved_state,
                npx_cmd=npx_cmd,
                cdp_endpoint="local",
            )
            moli_entry = build_managed_moli_mcp_entry(
                state_path=resolved_state,
                sessfork_cmd=sessfork_cmd,
                npx_cmd=npx_cmd,
                moli_bin=moli_bin,
                home=home,
                upload_roots=eff_upload_roots,
                max_upload_mb=eff_max_upload_mb,
                guard_destructive=eff_guard_destructive,
                explicit_no_guard=eff_explicit_no_guard,
                extra_args=eff_extra_args,
                extra_env=eff_extra_env,
                profile=req_profile,
                profiles_dir=req_profiles_dir if req_profile is not None else None,
                toolset=toolset,
                packs=norm_packs,
                deny_packs=deny_packs if norm_deny_packs is not None else None,
                dynamic_packs=dynamic_packs,
            )
            return {MCP_SERVER_NAME: chrome_entry, MCP_MOLI_SERVER_NAME: moli_entry}
        if mode == "cdp" and custom_cdp:
            cdp_entry = build_playwright_mcp_entry(
                state_path=resolved_state,
                npx_cmd=npx_cmd,
                cdp_endpoint=custom_cdp,
            )
            return {MCP_SERVER_NAME: cdp_entry, MCP_MOLI_SERVER_NAME: None}
        chrome_entry = build_playwright_mcp_entry(
            state_path=resolved_state,
            npx_cmd=npx_cmd,
            cdp_endpoint="local",
        )
        return {MCP_SERVER_NAME: chrome_entry, MCP_MOLI_SERVER_NAME: None}

    has_env_cdp = bool(os.environ.get(CDP_ENDPOINT_ENV, "").strip())
    explicit_mode: Optional[Tuple[str, Optional[str]]] = None
    if engine is not None:
        explicit_mode = (engine, None)
    elif cdp_endpoint is not None:
        norm_ep = normalize_cdp_endpoint(cdp_endpoint)
        explicit_mode = ("cdp" if norm_ep else "chrome", norm_ep)
    elif has_env_cdp:
        norm_ep = normalize_cdp_endpoint(os.environ.get(CDP_ENDPOINT_ENV, ""))
        explicit_mode = ("cdp" if norm_ep else "chrome", norm_ep)

    updated_files: List[Path] = []
    seen: set[Path] = set()
    for target in targets:
        if target == "none":
            continue
        for cfg_path in target_mcp_config_paths(target, home=home):
            if cfg_path in seen:
                continue
            seen.add(cfg_path)
            existing_roots, existing_max_mb = _extract_existing_moli_upload_opts(cfg_path)
            eff_roots = _merge_upload_roots(existing_roots, upload_roots, replace_upload_roots)
            eff_max_mb = max_upload_mb if max_upload_mb is not None else existing_max_mb
            roots_arg = eff_roots if eff_roots else None
            existing_guard, existing_no_guard, extra_args, extra_env = (
                _extract_existing_moli_customizations(cfg_path)
            )
            if guard_destructive is not None:
                eff_guard = guard_destructive
                eff_no_guard = not guard_destructive
            else:
                eff_guard = bool(existing_guard) if existing_guard is not None else False
                eff_no_guard = (
                    False
                    if (norm_packs is not None and packs_enables_guard(norm_packs))
                    else existing_no_guard
                )

            if explicit_mode is not None:
                updates = _build_updates_for_mode(
                    explicit_mode[0],
                    explicit_mode[1],
                    eff_upload_roots=roots_arg,
                    eff_max_upload_mb=eff_max_mb,
                    eff_guard_destructive=eff_guard,
                    eff_explicit_no_guard=eff_no_guard,
                    eff_extra_args=extra_args,
                    eff_extra_env=extra_env,
                )
            elif req_profile is not None:
                has_rust = find_rust_mcp_binary(home=home) is not None
                if not has_rust:
                    raise BrowserProfileError(
                        f"Pinning profile '{req_profile}' in MCP requires the native Rust `sessfork-mcp` binary."
                    )
                has_moli = find_moli_binary(moli_bin) is not None
                existing_mode, _ = _detect_existing_config_mode(cfg_path)
                chosen_mode = _select_profile_mode(existing_mode, has_moli, req_profile_has_launcher)
                updates = _build_updates_for_mode(
                    chosen_mode,
                    eff_upload_roots=roots_arg,
                    eff_max_upload_mb=eff_max_mb,
                    eff_guard_destructive=eff_guard,
                    eff_explicit_no_guard=eff_no_guard,
                    eff_extra_args=extra_args,
                    eff_extra_env=extra_env,
                )
            elif preserve_existing_cdp:
                existing_mode, existing_cdp = _detect_existing_config_mode(cfg_path)
                _, _, existing_has_launcher = _inspect_profile_launcher(
                    None,
                    None,
                    resolved_state,
                    extra_args=extra_args,
                )
                if existing_mode in ("moli", "dual") and (
                    find_moli_binary(moli_bin) is not None
                    or (existing_mode == "moli" and existing_has_launcher)
                ):
                    updates = _build_updates_for_mode(
                        existing_mode,
                        eff_upload_roots=roots_arg,
                        eff_max_upload_mb=eff_max_mb,
                        eff_guard_destructive=eff_guard,
                        eff_explicit_no_guard=eff_no_guard,
                        eff_extra_args=extra_args,
                        eff_extra_env=extra_env,
                    )
                elif existing_mode == "cdp" and existing_cdp:
                    updates = _build_updates_for_mode("cdp", existing_cdp)
                elif (
                    existing_mode is None
                    and find_rust_mcp_binary(home=home) is not None
                    and find_moli_binary(moli_bin) is not None
                ):
                    # When native Rust `sessfork-mcp` + `moli` are both installed on a fresh
                    # client, default directly to Dual (Rust Moli primary + lazy 0 MB Chrome fallback).
                    updates = _build_updates_for_mode(
                        "dual",
                        eff_upload_roots=roots_arg,
                        eff_max_upload_mb=eff_max_mb,
                        eff_guard_destructive=eff_guard,
                        eff_explicit_no_guard=eff_no_guard,
                        eff_extra_args=extra_args,
                        eff_extra_env=extra_env,
                    )
                else:
                    updates = _build_updates_for_mode("chrome")
            else:
                updates = _build_updates_for_mode("chrome")

            if _is_codex_config_path(cfg_path):
                if _sync_codex_mcp_servers(cfg_path, updates, require_cli=(target == "codex")):
                    updated_files.append(cfg_path)
            elif _sync_mcp_servers(cfg_path, updates):
                updated_files.append(cfg_path)

    return updated_files


def _sync_codex_mcp_servers(
    cfg_path: Path,
    updates: Dict[str, Optional[Dict[str, Any]]],
    require_cli: bool = True,
) -> bool:
    """Wire Codex CLI MCP servers via official `codex mcp add/remove` (never hand-editing TOML)."""
    raw_cfg = cfg_path.expanduser()
    if raw_cfg.is_symlink() or raw_cfg.parent.is_symlink():
        raise BrowserProfileError(f"Refusing to modify symlinked Codex config path: {raw_cfg}")
    codex_bin = find_codex_binary()
    if codex_bin is None:
        if require_cli:
            raise BrowserProfileError(
                "Codex CLI ('codex') not found on PATH; install Codex CLI or run "
                "`codex mcp add sessfork-moli -- ~/.local/bin/sessfork-mcp` manually."
            )
        return False

    with _exclusive_mcp_cfg_lock(raw_cfg):
        existing_doc = _load_mcp_doc(raw_cfg) or {}
        existing_servers = _get_servers_dict(existing_doc, raw_cfg) or {}
        env = os.environ.copy()
        env["CODEX_HOME"] = str(raw_cfg.parent.resolve())
        changed = False

        for server_name, entry in updates.items():
            cur = existing_servers.get(server_name)
            if entry is None:
                if isinstance(cur, dict):
                    res = subprocess.run(
                        [codex_bin, "mcp", "remove", server_name],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=False,
                    )
                    if res.returncode != 0:
                        detail = (res.stderr or res.stdout or "").strip()
                        raise BrowserProfileError(
                            f"codex mcp remove {server_name!r} failed (exit {res.returncode}): {detail}"
                        )
                    changed = True
                continue

            cmd, args = _extract_entry_command_and_args(entry)
            if not cmd:
                continue
            entry_env = entry.get("env") if isinstance(entry.get("env"), dict) else {}
            clean_env: Dict[str, str] = {}
            for k, v in entry_env.items():
                ks, vs = str(k), str(v)
                if "\0" in ks or "\n" in ks or "\r" in ks or "=" in ks or "\0" in vs or "\n" in vs or "\r" in vs:
                    raise BrowserProfileError(f"Refusing unsafe env entry for Codex MCP: {ks!r}")
                clean_env[ks] = vs

            if isinstance(cur, dict):
                cur_cmd, cur_args = _extract_entry_command_and_args(cur)
                cur_env = cur.get("env") if isinstance(cur.get("env"), dict) else {}
                cur_env_str = {str(k): str(v) for k, v in cur_env.items()}
                if cur_cmd == cmd and cur_args == args and cur_env_str == clean_env:
                    continue

            cli_cmd = [codex_bin, "mcp", "add", server_name]
            for k in sorted(clean_env):
                cli_cmd.extend(["--env", f"{k}={clean_env[k]}"])
            cli_cmd.append("--")
            cli_cmd.append(cmd)
            cli_cmd.extend(args)

            res = subprocess.run(
                cli_cmd,
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if res.returncode != 0:
                detail = (res.stderr or res.stdout or "").strip()
                raise BrowserProfileError(
                    f"codex mcp add {server_name!r} failed (exit {res.returncode}): {detail}"
                )
            changed = True

        return changed


@contextlib.contextmanager
def _exclusive_mcp_cfg_lock(cfg_path: Path) -> Iterator[None]:
    """Serialize concurrent read-modify-write updates to an agent MCP config file."""
    raw = cfg_path.expanduser()
    if raw.is_symlink() or raw.parent.is_symlink():
        raise BrowserProfileError(f"Refusing to modify symlinked MCP config path: {raw}")
    raw.parent.mkdir(parents=True, exist_ok=True)
    resolved_parent = raw.parent.resolve()
    lock_path = resolved_parent / f".{raw.name}.sessfork.lock"
    if lock_path.is_symlink():
        raise OSError(f"Refusing to use symlinked MCP config lock file: {lock_path}")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(lock_path), flags, 0o600)
    try:
        lock_st = os.fstat(fd)
        if not stat.S_ISREG(lock_st.st_mode):
            raise OSError(f"Refusing non-regular MCP config lock file: {lock_path}")
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _sync_mcp_servers(cfg_path: Path, updates: Dict[str, Optional[Dict[str, Any]]]) -> bool:
    raw_cfg = cfg_path.expanduser()
    with _exclusive_mcp_cfg_lock(raw_cfg):
        raw_cfg.parent.mkdir(parents=True, exist_ok=True)
        doc: Dict[str, Any] = {}
        file_mode = 0o600
        if raw_cfg.is_file():
            file_mode = stat.S_IMODE(raw_cfg.stat().st_mode)
            raw = raw_cfg.read_text(encoding="utf-8").strip()
            if raw:
                doc = json.loads(raw)

        if not isinstance(doc, dict):
            raise BrowserProfileError(f"Expected JSON object in MCP config: {raw_cfg}")

        is_opencode = _is_opencode_config_path(raw_cfg)
        changed = False
        if is_opencode:
            if "$schema" not in doc:
                doc["$schema"] = OPENCODE_SCHEMA_URL
                changed = True
            existing_mcp = doc.get("mcp")
            if existing_mcp is None:
                servers: Dict[str, Any] = {}
                doc["mcp"] = servers
            elif isinstance(existing_mcp, dict):
                servers = existing_mcp
            else:
                raise BrowserProfileError(f"Expected 'mcp' JSON object in OpenCode config: {raw_cfg}")
        else:
            servers = doc.get("mcpServers")
            if not isinstance(servers, dict):
                servers = {}
                doc["mcpServers"] = servers

        for server_name, entry in updates.items():
            if entry is None:
                if server_name in servers:
                    del servers[server_name]
                    changed = True
            else:
                rendered_entry = _to_opencode_entry(entry) if is_opencode else entry
                if servers.get(server_name) != rendered_entry:
                    servers[server_name] = rendered_entry
                    changed = True

        if not changed:
            return False

        payload = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
        fd, tmp_name = tempfile.mkstemp(prefix=".mcp_", suffix=".tmp", dir=str(raw_cfg.parent))
        fd_owned = True
        try:
            os.fchmod(fd, file_mode)
            fd_owned = False
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
            os.replace(tmp_name, raw_cfg)
        except BaseException:
            if fd_owned:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if os.path.exists(tmp_name):
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
            raise
        return True


def _upsert_mcp_json(cfg_path: Path, server_name: str, entry: Dict[str, Any]) -> bool:
    return _sync_mcp_servers(cfg_path, {server_name: entry})


def bundled_skill_markdown() -> str:
    """Return the canonical SKILL.md content for sessfork."""
    try:
        pkg_skill = importlib.resources.files("sessfork").joinpath("data").joinpath("SKILL.md")
        if pkg_skill.is_file():
            return pkg_skill.read_text(encoding="utf-8")
    except (FileNotFoundError, ModuleNotFoundError, OSError):
        pass
    repo_skill = Path(__file__).resolve().parents[2] / "skills" / "sessfork" / "SKILL.md"
    if repo_skill.is_file() and not repo_skill.is_symlink():
        return repo_skill.read_text(encoding="utf-8")
    return _FALLBACK_SKILL_MD


def _write_text_atomic_no_symlink(dest: Path, content: str, mode: int = 0o644) -> None:
    if dest.is_symlink() or dest.parent.is_symlink():
        raise BrowserProfileError(f"Refusing to write skill file through symlink: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.parent.is_symlink():
        raise BrowserProfileError(f"Refusing to write skill file into symlinked directory: {dest.parent}")
    fd, tmp_name = tempfile.mkstemp(prefix=".skill_", suffix=".tmp", dir=str(dest.parent))
    fd_owned = True
    try:
        os.fchmod(fd, mode)
        fd_owned = False
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(tmp_name, dest)
    except BaseException:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise


def install_agent_skills(home: Optional[Path] = None) -> List[Path]:
    """Install SKILL.md into Antigravity, universal (~/.agents/skills), and detected harness skill dirs."""
    root = (home or real_user_home()).expanduser()
    content = bundled_skill_markdown()
    destinations = [
        root / ".gemini" / "skills" / "sessfork" / "SKILL.md",
        root / ".agents" / "skills" / "sessfork" / "SKILL.md",
    ]
    if (root / ".claude").is_dir():
        destinations.append(root / ".claude" / "skills" / "sessfork" / "SKILL.md")
    if (root / ".cursor").is_dir():
        destinations.append(root / ".cursor" / "skills" / "sessfork" / "SKILL.md")
    codex_env = os.environ.get("CODEX_HOME", "").strip()
    if home is None and codex_env and not os.environ.get("SESSFORK_HOME"):
        codex_dir = Path(codex_env).expanduser()
        if codex_dir.is_dir():
            destinations.append(codex_dir / "skills" / "sessfork" / "SKILL.md")
    elif (root / ".codex").is_dir():
        destinations.append(root / ".codex" / "skills" / "sessfork" / "SKILL.md")
    if home is None and not os.environ.get("SESSFORK_HOME"):
        env_home = Path.home().expanduser()
        if env_home.resolve() != root.resolve() and (env_home / ".gemini" / "config" / "skills").is_dir():
            destinations.append(env_home / ".gemini" / "config" / "skills" / "sessfork" / "SKILL.md")
    written: List[Path] = []
    seen: set[Path] = set()
    for dest in destinations:
        if dest in seen:
            continue
        seen.add(dest)
        if dest.is_symlink() or dest.parent.is_symlink():
            raise BrowserProfileError(f"Refusing to overwrite symlinked skill path: {dest}")
        if not dest.is_file() or dest.read_text(encoding="utf-8") != content:
            _write_text_atomic_no_symlink(dest, content)
            written.append(dest)
    return written


_FALLBACK_SKILL_MD = """---
name: sessfork
description: Use for authenticated or public web tasks, forms, file uploads, and recurring dashboard JSON (`sessfork api` -> `sessfork-moli` -> `sessfork-browser` -> `browser_handoff`) without stealing Chrome focus—especially when a CLI/API lacks an endpoint or write permission (e.g. external PR image uploads or web-only settings) so you complete the task silently instead of asking the user to click or drag manually.
---
# sessfork — Zero-Focus-Theft Authenticated Browser Skill

Use `sessfork` whenever a task requires reading, uploading files, or interacting with a website where the user is already signed in on their local browser—including when a CLI or API lacks an endpoint or write permission—WITHOUT hijacking their active Chrome window.

## Workflow
1. Fork or refresh only the needed domain(s) into `~/.sessfork/state.json`:
   ```bash
   sessfork <domain1> [domain2 ...]
   sessfork --refresh   # Re-fork all currently saved domains
   ```
2. Escalate cleanly:
   - **L1 (`sessfork api`)**: Recurring read-only JSON queries directly from `state.json` (zero browser).
   - **L2 (`sessfork-moli`, fallback `sessfork-browser`)**: Next `browser_navigate` auto-reloads on `sessfork-moli`; on `sessfork-browser`, call `browser_set_storage_state` with `filename` set to `~/.sessfork/playwright-output/.sessfork-state.json` (exact `Hot-reload path` printed by `sessfork --status`).
   - **L3 (`browser_handoff`)**: 2FA/SSO/CAPTCHA or explicit human submit review in an isolated window (never bypass bot checks).
3. On macOS, `sessfork --setup` automatically pins Playwright's `chrome-headless-shell` via `--executable-path` to avoid system Chrome headless multi-origin crashes (`Target page, context or browser has been closed` / `Mach rendezvous failed`). If that error occurs, run `npx -y playwright-core install chromium-headless-shell && sessfork --setup` and reload MCP once.
4. Optional global routing rule for clients that ignore MCP `instructions` or Skills: `sessfork rules print` / `sessfork rules install`.

## Security Guardrails
1. **Least Privilege**: Always pass explicit `<domain>` names (never pass `--all-domains` unless the user explicitly asks for it).
2. **Zero Secret Leakage**: NEVER run `cat`, `head`, or `view_file` on `~/.sessfork/state.json`, `~/.sessfork/playwright-output/.sessfork-state.json`, or `~/.sessfork/keys.json`, and NEVER call `browser_storage_state`, `browser_cookie_list`, `browser_cookie_get`, `browser_localstorage_list`, `browser_localstorage_get`, `browser_sessionstorage_list`, or `browser_sessionstorage_get` or echo raw cookie/token values into chat or logs.
3. **No Silent Key Caching**: Never pass `--cache-key` unless the user explicitly asks for it; remove cached keys with `sessfork --purge-keys`.
"""
