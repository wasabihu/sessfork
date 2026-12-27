# =============================================================================
# FROZEN MODULE — RFC-001 §4 (Freeze & Marginalize)
# Maintenance boundary: NO new commercial antidetect browser vendor hardcoding.
# Existing 3 commercial HTTP vendors (BitBrowser, AdsPower, ShardBrowser) remain
# under regression and P0/P1 security maintenance ONLY. Open-source standalone
# patched Chromium binaries (`adryfish/fingerprint-chromium`, `yushui2022/Moltskin-Browser`
# Layer 1 `moltskin-chromium`) use ONLY the pure `spawn` 3-primitive with zero
# runtime dependencies or bundled binaries. New commercial vendors MUST use
# generic `profile.json` 3-primitive templates or external `sessfork-provider-<vendor>`.
# =============================================================================

"""Configuration-time fingerprint browser discovery, 3-primitive preset builders,
and seed rotation for BitBrowser, AdsPower, ShardBrowser, adryfish/fingerprint-chromium,
and yushui2022/Moltskin-Browser (MIT standalone Chromium kernel).

Zero external dependencies (Python 3.9+ stdlib only). At runtime, `sessfork-mcp` executes
only the pure-Rust `attach`, `spawn`, and `http` primitives written into `profile.json`.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote, urlparse

from sessfork.chrome import BrowserProfileError, real_user_home
from sessfork.profiles import (
    MAX_FINGERPRINT_SEED,
    MAX_PROFILE_NAME_LEN,
    PROFILE_CONFIG_FILENAME,
    PROFILE_USER_DATA_DIRNAME,
    _ensure_private_dir,
    _reject_symlink,
    _utc_now_iso,
    assert_chromium_profile_not_running,
    assert_no_symlinks_recursive,
    create_or_update_profile,
    default_profiles_dir,
    load_profile,
    profile_dir,
    redact_profile_record,
    unlink_chromium_sentinel_symlinks,
    validate_external_id,
    validate_fingerprint_seed,
    validate_launcher_config,
    validate_profile_name,
)
from sessfork.state import _ensure_private_target, _write_json_0600

HTTP_SCHEME = "http"
WS_SCHEME = "ws"

BITBROWSER_DEFAULT_PORT = 54345
ADSPOWER_DEFAULT_PORT = 50325
SHARDBROWSER_DEFAULT_PORT = 40325

SUPPORTED_IMPORT_VENDORS = ("auto", "bitbrowser", "adspower", "shardbrowser")
SUPPORTED_CREATE_PRESETS = ("fingerprint-chromium", "moltskin-chromium")
MAX_VENDOR_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024

_NON_SLUG_RE = re.compile(r"[^a-z0-9_-]+")
_KERNEL_VERSION_RE = re.compile(r"^v?([0-9]+(?:\.[0-9]+){1,3})(?:[-+._](.*))?$")
_KERNEL_BUILD_SUFFIX_RE = re.compile(r"(?:^|[-+._])v([0-9]+)(?:$|[-+._])", re.IGNORECASE)


def _validate_loopback_port(port: int, label: str = "port") -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise BrowserProfileError(f"Invalid {label} {port!r}: expected integer in 1..=65535")
    return port


def _sanitize_header_token_value(raw: Optional[str], label: str = "token") -> Optional[str]:
    if raw is None:
        return None
    trimmed = raw.strip()
    if not trimmed:
        return None
    if len(trimmed.encode("utf-8")) > 4000 or any(
        ch in ("\r", "\n", "\x00") or (ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F
        for ch in trimmed
    ):
        raise BrowserProfileError(f"Invalid {label}: contains control/CRLF bytes or exceeds limit")
    return trimmed


def _loopback_json_request(
    port: int,
    method: str,
    path_and_query: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[Any] = None,
    timeout: float = 0.8,
) -> Tuple[int, Any]:
    """Send a pure-loopback HTTP/1.1 request to 127.0.0.1:<port>.

    Uses `http.client.HTTPConnection` directly so OS proxy environment variables
    (`HTTP_PROXY`, `ALL_PROXY`) are never consulted and 3xx redirects are never followed.
    """
    checked_port = _validate_loopback_port(port)
    if not path_and_query.startswith("/"):
        raise BrowserProfileError(f"Loopback request path must start with '/': {path_and_query!r}")
    if any(ch in path_and_query for ch in ("\r", "\n", "\x00", " ")):
        raise BrowserProfileError("Loopback request path contains control or whitespace bytes")

    req_headers: Dict[str, str] = {
        "Accept": "application/json",
        "Connection": "close",
    }
    if headers:
        for k, v in headers.items():
            req_headers[k] = v

    payload_bytes: Optional[bytes] = None
    if body is not None:
        payload_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
        req_headers["Content-Length"] = str(len(payload_bytes))

    conn = http.client.HTTPConnection("127.0.0.1", checked_port, timeout=timeout)
    try:
        conn.request(method.upper(), path_and_query, body=payload_bytes, headers=req_headers)
        resp = conn.getresponse()
        status = int(resp.status)
        raw = resp.read(MAX_VENDOR_HTTP_RESPONSE_BYTES + 1)
        if len(raw) > MAX_VENDOR_HTTP_RESPONSE_BYTES:
            raise BrowserProfileError(
                f"Vendor response on 127.0.0.1:{checked_port} exceeded {MAX_VENDOR_HTTP_RESPONSE_BYTES} bytes"
            )
    finally:
        conn.close()

    if not raw.strip():
        return status, {}
    try:
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise BrowserProfileError(
            f"Vendor endpoint 127.0.0.1:{checked_port}{path_and_query} returned non-JSON payload (HTTP {status})"
        ) from exc
    return status, parsed


def generate_fingerprint_seed() -> int:
    """Generate a CSPRNG 32-bit positive seed in `1..=2147483647`."""
    return secrets.randbelow(MAX_FINGERPRINT_SEED) + 1


def _candidate_user_homes() -> List[Path]:
    """Return candidate home directories, preferring `real_user_home()` over sandboxed `$HOME`."""
    real_home = real_user_home()
    homes: List[Path] = [real_home]
    if not os.environ.get("SESSFORK_HOME"):
        env_home = Path.home().expanduser()
        try:
            if env_home.resolve() != real_home.resolve():
                homes.append(env_home)
        except OSError:
            if env_home != real_home:
                homes.append(env_home)
    return homes


def detect_fingerprint_chromium_executable(explicit: Optional[str] = None) -> str:
    """Locate `adryfish/fingerprint-chromium` executable or validate an explicit path."""
    if explicit is not None and explicit.strip():
        cleaned = explicit.strip()
        if any(ch in cleaned for ch in ("\x00", "\r", "\n")):
            raise BrowserProfileError("Executable path must not contain NUL or CRLF bytes")
        expanded = str(Path(cleaned).expanduser())
        return expanded

    env_override = os.environ.get("SESSFORK_FINGERPRINT_CHROMIUM_PATH", "").strip()
    if env_override:
        if any(ch in env_override for ch in ("\x00", "\r", "\n")):
            raise BrowserProfileError("SESSFORK_FINGERPRINT_CHROMIUM_PATH contains NUL or CRLF bytes")
        p = Path(env_override).expanduser()
        if p.is_file() and not p.is_symlink():
            return str(p)

    candidates: List[Path] = []
    if sys.platform == "darwin":
        candidates.extend(
            [
                Path("/Applications/Fingerprint Chromium.app/Contents/MacOS/Chromium"),
                Path("/Applications/Ungoogled Chromium.app/Contents/MacOS/Chromium"),
                Path("/Applications/Chromium.app/Contents/MacOS/Chromium"),
            ]
        )
        for home in _candidate_user_homes():
            candidates.extend(
                [
                    home / "Applications/Fingerprint Chromium.app/Contents/MacOS/Chromium",
                    home / "Applications/Ungoogled Chromium.app/Contents/MacOS/Chromium",
                    home / "Applications/Chromium.app/Contents/MacOS/Chromium",
                ]
            )
    elif os.name == "nt":
        local_app = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData/Local")))
        prog_files = Path(os.environ.get("PROGRAMFILES", r"C:\Program Files"))
        candidates.extend(
            [
                local_app / "FingerprintChromium/Application/chrome.exe",
                prog_files / "FingerprintChromium/Application/chrome.exe",
                local_app / "Chromium/Application/chrome.exe",
            ]
        )
    else:
        candidates.extend(
            [
                Path("/opt/fingerprint-chromium/chrome"),
                Path("/opt/fingerprint-chromium/chromium"),
                Path("/usr/local/bin/fingerprint-chromium"),
                Path("/usr/bin/fingerprint-chromium"),
            ]
        )

    for cand in candidates:
        if cand.is_file() and not cand.is_symlink():
            return str(cand)

    for bin_name in ("fingerprint-chromium", "ungoogled-chromium"):
        found = shutil.which(bin_name)
        if found:
            return found

    raise BrowserProfileError(
        "Could not auto-detect fingerprint-chromium binary. Pass --executable <PATH> "
        "or set SESSFORK_FINGERPRINT_CHROMIUM_PATH."
    )


def build_fingerprint_chromium_launcher(
    *,
    executable: Optional[str] = None,
    seed: Optional[int] = None,
    headless: bool = True,
    user_data_dir: Optional[str] = None,
    extra_args: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Build a `spawn` 3-primitive launcher config for `adryfish/fingerprint-chromium`."""
    resolved_exe = detect_fingerprint_chromium_executable(executable)
    resolved_seed = (
        validate_fingerprint_seed(seed) if seed is not None else generate_fingerprint_seed()
    )

    args: List[str] = []
    if headless:
        args.append("--headless=new")
    args.extend(
        [
            "--fingerprint={seed}",
            "--fingerprint-brand=Chrome",
            "--timezone={timezone}",
            "--lang={locale}",
            "--accept-lang={accept_language}",
            "--disable-non-proxied-udp",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--use-mock-keychain",
            "--password-store=basic",
            "--user-data-dir={user_data_dir}",
        ]
    )
    for extra in extra_args or []:
        if extra and str(extra).strip():
            args.append(str(extra).strip())

    launcher: Dict[str, Any] = {
        "driver": "spawn",
        "executable": resolved_exe,
        "seed": resolved_seed,
        "args": args,
    }
    if user_data_dir is not None and user_data_dir.strip():
        launcher["userDataDir"] = user_data_dir.strip()
    return validate_launcher_config(launcher)


def _walk_safe_under(base: Path, parts: Sequence[str]) -> Optional[Path]:
    """Walk `base / parts...`, rejecting `base` or any walked segment that is a symlink."""
    if base.is_symlink():
        return None
    cur = base
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            return None
    return cur


def _is_safe_dir_under(base: Path, parts: Sequence[str]) -> Optional[Path]:
    """Walk `base / parts...`, rejecting symlinks and returning the path only if it is a directory."""
    cur = _walk_safe_under(base, parts)
    if cur is not None and cur.is_dir():
        return cur
    return None


def _is_safe_regular_under(base: Path, parts: Sequence[str]) -> Optional[Path]:
    """Walk `base / parts...`, rejecting symlinks and returning the path only if it is a regular file."""
    cur = _walk_safe_under(base, parts)
    if cur is not None and cur.is_file():
        return cur
    return None


def _kernel_version_sort_key(entry: Path) -> Tuple[int, Tuple[int, ...], int, int, str]:
    name = entry.name
    match = _KERNEL_VERSION_RE.match(name)
    if not match:
        return (0, (), 0, 0, name)
    ver_tuple = tuple(int(p) for p in match.group(1).split("."))
    suffix = match.group(2) or ""
    build_match = _KERNEL_BUILD_SUFFIX_RE.search(suffix) if suffix else None
    if build_match:
        return (1, ver_tuple, 1, int(build_match.group(1)), name)
    return (1, ver_tuple, 0, 0, name)


def _current_platform_family() -> str:
    if sys.platform == "darwin":
        return "darwin"
    if os.name == "nt":
        return "nt"
    return "linux"


def _system_moltskin_app_roots(platform_family: str) -> List[Tuple[Path, Tuple[str, ...]]]:
    """Return system-wide `(trusted_anchor, relative_parts)` fallbacks for Moltskin binaries."""
    if platform_family == "darwin":
        return [
            (
                Path("/Applications"),
                (
                    "Moltskin.app",
                    "Contents",
                    "Resources",
                    "Moltskin Browser.app",
                    "Contents",
                    "MacOS",
                    "Chromium",
                ),
            ),
            (
                Path("/Applications"),
                ("Moltskin Browser.app", "Contents", "MacOS", "Chromium"),
            ),
        ]
    if platform_family == "linux":
        return [
            (Path("/opt"), ("moltskin", "browser", "chrome")),
            (Path("/usr/local"), ("bin", "moltskin-chromium")),
        ]
    return []


def _iter_moltskin_kernel_candidates(
    kernels_root: Path,
    *,
    platform_family: str,
    anchor: Optional[Path] = None,
    rel_root: Sequence[str] = (),
) -> List[Path]:
    """Return discovered non-symlink Moltskin Chromium binaries sorted newest-version first."""
    base_anchor = anchor if anchor is not None else kernels_root
    prefix_parts = tuple(rel_root) if anchor is not None else ()
    checked_root = _is_safe_dir_under(base_anchor, prefix_parts)
    if checked_root is None:
        return []
    try:
        entries = list(checked_root.iterdir())
    except OSError:
        return []

    ver_dirs = [e for e in entries if not e.is_symlink() and e.is_dir()]
    ver_dirs.sort(key=_kernel_version_sort_key, reverse=True)

    found: List[Path] = []
    seen: set[Path] = set()

    def _probe(ver_name: str, rel_from_ver: Tuple[str, ...]) -> None:
        hit = _is_safe_regular_under(base_anchor, (*prefix_parts, ver_name, *rel_from_ver))
        if hit is not None and hit not in seen:
            seen.add(hit)
            found.append(hit)

    for ver_dir in ver_dirs:
        ver_name = ver_dir.name
        if platform_family == "darwin":
            for rel in (
                ("Moltskin Browser.app", "Contents", "MacOS", "Chromium"),
                ("Moltskin Browser.app", "Contents", "MacOS", "Moltskin Browser"),
                ("Chromium.app", "Contents", "MacOS", "Chromium"),
            ):
                _probe(ver_name, rel)
            try:
                sub_dirs = sorted(
                    (
                        c
                        for c in ver_dir.iterdir()
                        if not c.is_symlink() and c.is_dir() and not c.name.lower().endswith(".app")
                    ),
                    key=lambda p: p.name,
                )
            except OSError:
                sub_dirs = []
            for sub in sub_dirs:
                for rel in (
                    (sub.name, "Moltskin Browser.app", "Contents", "MacOS", "Chromium"),
                    (sub.name, "Moltskin Browser.app", "Contents", "MacOS", "Moltskin Browser"),
                    (sub.name, "Chromium.app", "Contents", "MacOS", "Chromium"),
                ):
                    _probe(ver_name, rel)
        elif platform_family == "nt":
            for rel in (
                ("Browser", "chrome.exe"),
                ("chrome.exe",),
            ):
                _probe(ver_name, rel)
            try:
                sub_dirs = sorted(
                    (c for c in ver_dir.iterdir() if not c.is_symlink() and c.is_dir()),
                    key=lambda p: p.name,
                )
            except OSError:
                sub_dirs = []
            for sub in sub_dirs:
                for rel in (
                    (sub.name, "chrome.exe"),
                    (sub.name, "Browser", "chrome.exe"),
                ):
                    _probe(ver_name, rel)
        else:
            for rel in (
                ("chrome",),
                ("chrome", "chrome"),
                ("browser", "chrome"),
            ):
                _probe(ver_name, rel)
            try:
                sub_dirs = sorted(
                    (c for c in ver_dir.iterdir() if not c.is_symlink() and c.is_dir()),
                    key=lambda p: p.name,
                )
            except OSError:
                sub_dirs = []
            for sub in sub_dirs:
                for rel in (
                    (sub.name, "chrome"),
                    (sub.name, "chrome", "chrome"),
                ):
                    _probe(ver_name, rel)
    return found


def _assert_no_app_bundle_symlinks(path: Path, *, label: str) -> None:
    """If `path` is or lies inside a `.app` bundle, reject any symlink from the outermost `.app` down."""
    parts = path.parts
    app_idx = next((idx for idx, part in enumerate(parts) if part.lower().endswith(".app")), None)
    if app_idx is None:
        return
    cur = Path(*parts[: app_idx + 1])
    if cur.is_symlink():
        raise BrowserProfileError(f"Refusing symlinked {label}: {cur}")
    for seg in parts[app_idx + 1 :]:
        cur = cur / seg
        if cur.is_symlink():
            raise BrowserProfileError(f"Refusing symlinked {label}: {cur}")


def _resolve_moltskin_bundle_or_binary(raw: str, *, label: str) -> Path:
    """Validate an explicit or env-configured Moltskin binary or `.app` bundle path fail-closed."""
    cleaned = raw.strip()
    if any(ch in cleaned for ch in ("\x00", "\r", "\n")):
        raise BrowserProfileError(f"{label} must not contain NUL or CRLF bytes")
    path = Path(cleaned).expanduser()
    if path.is_symlink():
        raise BrowserProfileError(f"Refusing symlinked {label}: {path}")
    _assert_no_app_bundle_symlinks(path, label=label)
    if path.suffix.lower() == ".app":
        rel_candidates: Tuple[Tuple[str, ...], ...] = (
            ("Contents", "MacOS", "Chromium"),
            ("Contents", "MacOS", "Moltskin Browser"),
            ("Contents", "Resources", "Moltskin Browser.app", "Contents", "MacOS", "Chromium"),
            ("Contents", "Resources", "Moltskin Browser.app", "Contents", "MacOS", "Moltskin Browser"),
        )
        for rel in rel_candidates:
            cur = path
            for seg in rel:
                cur = cur / seg
                if cur.is_symlink():
                    raise BrowserProfileError(f"Refusing symlinked {label}: {cur}")
            if cur.is_file():
                return cur
        if path.is_dir():
            nested = path / "Contents" / "Resources" / "Moltskin Browser.app"
            if nested.is_dir() and not nested.is_symlink():
                return nested / "Contents" / "MacOS" / "Chromium"
            return path / "Contents" / "MacOS" / "Chromium"
    return path


def detect_moltskin_chromium_executable(explicit: Optional[str] = None) -> str:
    """Locate standalone MIT `yushui2022/Moltskin-Browser` Chromium binary or validate an explicit path."""
    if explicit is not None and explicit.strip():
        resolved = _resolve_moltskin_bundle_or_binary(explicit, label="Executable path")
        return str(resolved)

    for env_name in ("SESSFORK_MOLTSKIN_CHROMIUM_PATH", "MOLTSKIN_CHROMIUM_BINARY"):
        env_override = os.environ.get(env_name, "").strip()
        if env_override:
            resolved = _resolve_moltskin_bundle_or_binary(env_override, label=env_name)
            if resolved.is_file() and not resolved.is_symlink():
                return str(resolved)

    platform_family = _current_platform_family()

    data_dir_raw = os.environ.get("MOLTSKIN_DATA_DIR", "").strip()
    if data_dir_raw:
        if any(ch in data_dir_raw for ch in ("\x00", "\r", "\n")):
            raise BrowserProfileError("MOLTSKIN_DATA_DIR must not contain NUL or CRLF bytes")
        data_dir = Path(data_dir_raw).expanduser()
        if data_dir.is_symlink():
            raise BrowserProfileError(f"Refusing symlinked MOLTSKIN_DATA_DIR: {data_dir}")
        data_kernels = data_dir / "kernels"
        if data_kernels.is_symlink():
            raise BrowserProfileError(f"Refusing symlinked MOLTSKIN_DATA_DIR kernels: {data_kernels}")
        hits = _iter_moltskin_kernel_candidates(
            data_kernels,
            platform_family=platform_family,
            anchor=data_dir,
            rel_root=("kernels",),
        )
        if hits:
            return str(hits[0])

    homes = _candidate_user_homes()
    if platform_family == "darwin":
        for home in homes:
            hits = _iter_moltskin_kernel_candidates(
                home / "Library" / "Application Support" / "Moltskin" / "kernels",
                platform_family="darwin",
                anchor=home,
                rel_root=("Library", "Application Support", "Moltskin", "kernels"),
            )
            if hits:
                return str(hits[0])

        bundle_checks: List[Tuple[Path, Tuple[str, ...]]] = list(
            _system_moltskin_app_roots("darwin")
        )
        for home in homes:
            bundle_checks.extend(
                [
                    (
                        home,
                        (
                            "Applications",
                            "Moltskin.app",
                            "Contents",
                            "Resources",
                            "Moltskin Browser.app",
                            "Contents",
                            "MacOS",
                            "Chromium",
                        ),
                    ),
                    (
                        home,
                        ("Applications", "Moltskin Browser.app", "Contents", "MacOS", "Chromium"),
                    ),
                ]
            )
        for anchor, rel_parts in bundle_checks:
            hit = _is_safe_regular_under(anchor, rel_parts)
            if hit is not None:
                return str(hit)
    elif platform_family == "nt":
        local_specs: List[Tuple[Path, Tuple[str, ...]]] = []
        seen_local: set[Path] = set()
        if not os.environ.get("SESSFORK_HOME"):
            env_local = os.environ.get("LOCALAPPDATA", "").strip()
            if env_local:
                if any(ch in env_local for ch in ("\x00", "\r", "\n")):
                    raise BrowserProfileError("LOCALAPPDATA must not contain NUL or CRLF bytes")
                local_anchor = Path(env_local).expanduser()
                local_specs.append((local_anchor, ()))
                seen_local.add(local_anchor)
        for home in homes:
            cand_local = home / "AppData" / "Local"
            if cand_local not in seen_local:
                local_specs.append((home, ("AppData", "Local")))
                seen_local.add(cand_local)
        for anchor, prefix in local_specs:
            hits = _iter_moltskin_kernel_candidates(
                anchor.joinpath(*prefix, "Moltskin", "kernels"),
                platform_family="nt",
                anchor=anchor,
                rel_root=(*prefix, "Moltskin", "kernels"),
            )
            if hits:
                return str(hits[0])
            for rel in (
                ("Moltskin", "browser", "chrome.exe"),
                ("Programs", "Moltskin", "browser", "chrome.exe"),
            ):
                hit = _is_safe_regular_under(anchor, (*prefix, *rel))
                if hit is not None:
                    return str(hit)
        if not os.environ.get("SESSFORK_HOME"):
            env_prog = os.environ.get("PROGRAMFILES", r"C:\Program Files").strip()
            if env_prog:
                if any(ch in env_prog for ch in ("\x00", "\r", "\n")):
                    raise BrowserProfileError("PROGRAMFILES must not contain NUL or CRLF bytes")
                hit = _is_safe_regular_under(Path(env_prog), ("Moltskin", "browser", "chrome.exe"))
                if hit is not None:
                    return str(hit)
    else:
        linux_kernel_specs: List[Tuple[Path, Tuple[str, ...]]] = []
        seen_linux_roots: set[Path] = set()
        if not os.environ.get("SESSFORK_HOME"):
            env_xdg = os.environ.get("XDG_DATA_HOME", "").strip()
            if env_xdg:
                if any(ch in env_xdg for ch in ("\x00", "\r", "\n")):
                    raise BrowserProfileError("XDG_DATA_HOME must not contain NUL or CRLF bytes")
                xdg_anchor = Path(env_xdg).expanduser()
                if xdg_anchor.is_absolute():
                    linux_kernel_specs.append((xdg_anchor, ("Moltskin", "kernels")))
                    seen_linux_roots.add(xdg_anchor / "Moltskin" / "kernels")
        for home in homes:
            cand_root = home / ".local" / "share" / "Moltskin" / "kernels"
            if cand_root not in seen_linux_roots:
                linux_kernel_specs.append((home, (".local", "share", "Moltskin", "kernels")))
                seen_linux_roots.add(cand_root)
        for anchor, rel_root in linux_kernel_specs:
            hits = _iter_moltskin_kernel_candidates(
                anchor.joinpath(*rel_root),
                platform_family="linux",
                anchor=anchor,
                rel_root=rel_root,
            )
            if hits:
                return str(hits[0])
        for anchor, rel_parts in _system_moltskin_app_roots("linux"):
            hit = _is_safe_regular_under(anchor, rel_parts)
            if hit is not None:
                return str(hit)

    found = shutil.which("moltskin-chromium")
    if found:
        found_path = Path(found)
        if found_path.is_file() and not found_path.is_symlink():
            return str(found_path)

    raise BrowserProfileError(
        "Could not auto-detect moltskin-chromium binary. Pass --executable <PATH> "
        "or set SESSFORK_MOLTSKIN_CHROMIUM_PATH, MOLTSKIN_CHROMIUM_BINARY, or MOLTSKIN_DATA_DIR."
    )


def build_moltskin_chromium_launcher(
    *,
    executable: Optional[str] = None,
    seed: Optional[int] = None,
    headless: bool = True,
    user_data_dir: Optional[str] = None,
    extra_args: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Build a pure `spawn` 3-primitive launcher config for MIT `yushui2022/Moltskin-Browser` Chromium.

    Timezone is propagated automatically via the `TZ` environment variable by `sessfork-mcp`
    (`launcher.rs`), which Moltskin's ICU patch honors on both POSIX and Windows.
    """
    resolved_exe = detect_moltskin_chromium_executable(executable)
    resolved_seed = (
        validate_fingerprint_seed(seed) if seed is not None else generate_fingerprint_seed()
    )

    args: List[str] = []
    if headless:
        args.append("--headless=new")
    args.extend(
        [
            "--moltskin-hide-webdriver",
            "--moltskin-port-scan-protection",
            "--moltskin-hardware-seed={seed}",
            "--moltskin-canvas-noise={seed}",
            "--moltskin-client-rects-noise={seed}",
            "--moltskin-audio-noise={seed}",
            "--moltskin-locale={locale}",
            "--lang={locale}",
            "--accept-lang={accept_language}",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--use-mock-keychain",
            "--password-store=basic",
            "--user-data-dir={user_data_dir}",
        ]
    )
    for extra in extra_args or []:
        if extra and str(extra).strip():
            args.append(str(extra).strip())

    launcher: Dict[str, Any] = {
        "driver": "spawn",
        "executable": resolved_exe,
        "seed": resolved_seed,
        "args": args,
    }
    if user_data_dir is not None and user_data_dir.strip():
        launcher["userDataDir"] = user_data_dir.strip()
    return validate_launcher_config(launcher)


def rotate_profile_seed(
    name: str,
    *,
    profiles_dir: Optional[Path] = None,
    new_seed: Optional[int] = None,
    wipe_user_data: bool = True,
) -> Dict[str, Any]:
    """Rotate a `spawn` profile's 32-bit fingerprint seed and optionally wipe `user-data/`."""
    slug = validate_profile_name(name)
    root = _ensure_private_dir(profiles_dir or default_profiles_dir(), "profiles directory")
    cfg = load_profile(slug, root)
    launcher = cfg.get("launcher")
    if not isinstance(launcher, dict) or launcher.get("driver") != "spawn":
        raise BrowserProfileError(
            f"Profile '{slug}' does not use a 'spawn' fingerprint launcher (cannot rotate seed)"
        )

    old_seed = launcher.get("seed")
    chosen_seed = (
        validate_fingerprint_seed(new_seed)
        if new_seed is not None
        else generate_fingerprint_seed()
    )
    if new_seed is None and old_seed == chosen_seed:
        chosen_seed = (chosen_seed % MAX_FINGERPRINT_SEED) + 1

    launcher["seed"] = chosen_seed
    cfg["launcher"] = validate_launcher_config(launcher)
    cfg["updatedAt"] = _utc_now_iso()

    pdir = profile_dir(slug, root)
    wiped_dir: Optional[str] = None
    if wipe_user_data:
        managed_udir = pdir / PROFILE_USER_DATA_DIRNAME
        target_udir = managed_udir
        custom_udir = launcher.get("userDataDir")
        if isinstance(custom_udir, str) and custom_udir.strip():
            expanded_udir = custom_udir.strip().replace("{profile_dir}", str(pdir))
            cand = Path(expanded_udir).expanduser()
            _reject_symlink(cand, f"profile '{slug}' userDataDir")
            probe_anc = cand
            while not probe_anc.exists() and probe_anc != probe_anc.parent:
                probe_anc = probe_anc.parent
            if probe_anc.is_symlink():
                raise BrowserProfileError(
                    f"Refusing symlinked userDataDir ancestor: {probe_anc}"
                )
            pdir_resolved = pdir.resolve()
            cand_resolved = cand.resolve(strict=False)
            try:
                cand_resolved.relative_to(pdir_resolved)
                is_inside = cand_resolved != pdir_resolved
            except ValueError:
                is_inside = False
            if not is_inside:
                raise BrowserProfileError(
                    f"Refusing to wipe custom userDataDir outside profile vault '{pdir}': "
                    "pass --keep-user-data or use the default vault user-data directory"
                )
            target_udir = cand_resolved
        if target_udir.is_symlink():
            raise BrowserProfileError(f"Refusing to wipe symlinked user-data directory: {target_udir}")
        if target_udir.exists():
            assert_chromium_profile_not_running(
                target_udir,
                label=f"profile '{slug}' user-data",
            )
            assert_no_symlinks_recursive(
                target_udir,
                f"profile '{slug}' user-data",
                allow_chromium_sentinels_dir=target_udir,
            )
            unlink_chromium_sentinel_symlinks(
                target_udir,
                label=f"profile '{slug}' user-data",
                _skip_running_check=True,
            )
            shutil.rmtree(target_udir)
            _ensure_private_dir(target_udir, f"profile '{slug}' user-data")
            wiped_dir = str(target_udir)

    cfg_path = pdir / PROFILE_CONFIG_FILENAME
    _ensure_private_target(cfg_path, label="profile")
    payload = json.dumps(cfg, indent=2, ensure_ascii=False) + "\n"
    saved_cfg = _write_json_0600(payload, cfg_path, label="profile")
    return {
        "config_file": str(saved_cfg),
        "old_seed": old_seed,
        "new_seed": chosen_seed,
        "wiped_user_data": wiped_dir is not None,
        "wiped_path": wiped_dir,
        "profile": redact_profile_record(cfg, root),
    }


@dataclass(frozen=True)
class _HttpVendorSpec:
    slug: str
    port_label: str
    token_label: str
    default_port: int
    default_prefix: str
    ws_pointer: str
    auth_header_name: str
    auth_header_prefix: str
    build_steps: Callable[[int, str], Tuple[Dict[str, Any], Dict[str, Any]]]
    id_keys: Tuple[str, ...]
    name_keys: Tuple[str, ...]


def _bitbrowser_steps(port: int, clean_id: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    return (
        {
            "method": "POST",
            "url": f"{HTTP_SCHEME}://127.0.0.1:{port}/browser/open",
            "body": {"id": clean_id, "args": [], "loadExtensions": True},
        },
        {
            "method": "POST",
            "url": f"{HTTP_SCHEME}://127.0.0.1:{port}/browser/close",
            "body": {"id": clean_id},
        },
    )


def _adspower_steps(port: int, clean_id: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    quoted_id = quote(clean_id, safe="")
    return (
        {
            "method": "GET",
            "url": f"{HTTP_SCHEME}://127.0.0.1:{port}/api/v1/browser/start?user_id={quoted_id}&open_tabs=1",
        },
        {
            "method": "GET",
            "url": f"{HTTP_SCHEME}://127.0.0.1:{port}/api/v1/browser/stop?user_id={quoted_id}",
        },
    )


def _shardbrowser_steps(port: int, clean_id: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    quoted_id = quote(clean_id, safe="")
    return (
        {
            "method": "POST",
            "url": f"{HTTP_SCHEME}://127.0.0.1:{port}/profiles/{quoted_id}/start",
            "body": {},
        },
        {
            "method": "POST",
            "url": f"{HTTP_SCHEME}://127.0.0.1:{port}/profiles/{quoted_id}/stop",
            "body": {},
        },
    )


_BITBROWSER_SPEC = _HttpVendorSpec(
    slug="bitbrowser",
    port_label="BitBrowser port",
    token_label="BitBrowser API token",
    default_port=BITBROWSER_DEFAULT_PORT,
    default_prefix="bit",
    ws_pointer="/data/ws",
    auth_header_name="x-api-key",
    auth_header_prefix="",
    build_steps=_bitbrowser_steps,
    id_keys=("id",),
    name_keys=("name", "remark"),
)

_ADSPOWER_SPEC = _HttpVendorSpec(
    slug="adspower",
    port_label="AdsPower port",
    token_label="AdsPower API key",
    default_port=ADSPOWER_DEFAULT_PORT,
    default_prefix="ads",
    ws_pointer="/data/ws/puppeteer",
    auth_header_name="Authorization",
    auth_header_prefix="Bearer ",
    build_steps=_adspower_steps,
    id_keys=("user_id", "id"),
    name_keys=("name", "remark"),
)

_SHARDBROWSER_SPEC = _HttpVendorSpec(
    slug="shardbrowser",
    port_label="ShardBrowser port",
    token_label="ShardBrowser Bearer token",
    default_port=SHARDBROWSER_DEFAULT_PORT,
    default_prefix="shard",
    ws_pointer="/cdp/web_socket_debugger_url",
    auth_header_name="Authorization",
    auth_header_prefix="Bearer ",
    build_steps=_shardbrowser_steps,
    id_keys=("id", "profile_id", "uuid"),
    name_keys=("name", "title"),
)


def _build_vendor_http_launcher(
    spec: _HttpVendorSpec,
    external_id: str,
    *,
    port: int,
    token: Optional[str],
    close_on_exit: bool,
) -> Dict[str, Any]:
    checked_port = _validate_loopback_port(port, spec.port_label)
    clean_id = validate_external_id(external_id)
    tok = _sanitize_header_token_value(token, spec.token_label)
    headers: Dict[str, str] = (
        {spec.auth_header_name: f"{spec.auth_header_prefix}{tok}"} if tok else {}
    )
    start_step, stop_step = spec.build_steps(checked_port, clean_id)
    if headers:
        start_step["headers"] = dict(headers)
        stop_step["headers"] = dict(headers)
    return validate_launcher_config(
        {
            "driver": "http",
            "start": start_step,
            "wsPointer": spec.ws_pointer,
            "stop": stop_step,
            "closeOnExit": bool(close_on_exit),
        }
    )


def build_bitbrowser_launcher(
    external_id: str,
    *,
    port: int = BITBROWSER_DEFAULT_PORT,
    api_token: Optional[str] = None,
    close_on_exit: bool = True,
) -> Dict[str, Any]:
    """Build an `http` 3-primitive launcher config for BitBrowser (`127.0.0.1:54345`)."""
    return _build_vendor_http_launcher(
        _BITBROWSER_SPEC, external_id, port=port, token=api_token, close_on_exit=close_on_exit
    )


def build_adspower_launcher(
    user_id: str,
    *,
    port: int = ADSPOWER_DEFAULT_PORT,
    api_key: Optional[str] = None,
    close_on_exit: bool = True,
) -> Dict[str, Any]:
    """Build an `http` 3-primitive launcher config for AdsPower (`127.0.0.1:50325` or dynamic port)."""
    return _build_vendor_http_launcher(
        _ADSPOWER_SPEC, user_id, port=port, token=api_key, close_on_exit=close_on_exit
    )


def build_shardbrowser_launcher(
    profile_id: str,
    *,
    port: int = SHARDBROWSER_DEFAULT_PORT,
    token: Optional[str] = None,
    close_on_exit: bool = True,
) -> Dict[str, Any]:
    """Build an `http` 3-primitive launcher config for ShardBrowser (`127.0.0.1:40325`)."""
    return _build_vendor_http_launcher(
        _SHARDBROWSER_SPEC, profile_id, port=port, token=token, close_on_exit=close_on_exit
    )


def build_attach_launcher(cdp_url: str) -> Dict[str, Any]:
    """Build an `attach` 3-primitive launcher config for an existing loopback CDP endpoint."""
    return validate_launcher_config({"driver": "attach", "cdpUrl": cdp_url})


def _adspower_local_api_candidates(
    appdata_roots: Optional[Sequence[Path]] = None,
) -> List[Path]:
    if appdata_roots is not None:
        out: List[Path] = []
        for root in appdata_roots:
            out.append(root / "adspower_global/cwd_global/source/local_api")
            out.append(root / "local_api")
        return out

    cands: List[Path] = []
    for home in _candidate_user_homes():
        cands.append(home / "Library/Application Support/adspower_global/cwd_global/source/local_api")
        cands.append(home / ".config/adspower_global/cwd_global/source/local_api")
    appdata = os.environ.get("APPDATA", "").strip()
    if appdata:
        cands.append(Path(appdata) / "adspower_global/cwd_global/source/local_api")
    local_appdata = os.environ.get("LOCALAPPDATA", "").strip()
    if local_appdata:
        cands.append(Path(local_appdata) / "adspower_global/cwd_global/source/local_api")
    return cands


def discover_adspower_endpoint(
    *,
    appdata_roots: Optional[Sequence[Path]] = None,
) -> Tuple[int, Optional[str]]:
    """Read AdsPower's dynamic `local_api` file and normalize `local.adspower.net` -> `127.0.0.1`."""
    for cand in _adspower_local_api_candidates(appdata_roots):
        try:
            if cand.is_symlink() or not cand.is_file():
                continue
            raw = cand.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        if not raw:
            continue

        lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
        if not lines:
            continue
        first = lines[0]
        api_key: Optional[str] = lines[1] if len(lines) >= 2 else None

        if "://" in first:
            parsed = urlparse(first)
            host = (parsed.hostname or "").lower()
            if host in ("local.adspower.net", "127.0.0.1", "localhost") and parsed.port:
                if 1 <= parsed.port <= 65535:
                    return parsed.port, _sanitize_header_token_value(api_key, "AdsPower API key")
        elif ":" in first:
            host_part, port_part = first.rsplit(":", 1)
            port_digits = port_part.split("/", 1)[0].strip()
            if host_part.strip().lower() in ("local.adspower.net", "127.0.0.1", "localhost") and port_digits.isdigit():
                port_num = int(port_digits)
                if 1 <= port_num <= 65535:
                    return port_num, _sanitize_header_token_value(api_key, "AdsPower API key")
        elif first.isdigit():
            port_num = int(first)
            if 1 <= port_num <= 65535:
                return port_num, _sanitize_header_token_value(api_key, "AdsPower API key")

    return ADSPOWER_DEFAULT_PORT, None


def probe_bitbrowser(
    *,
    port: int = BITBROWSER_DEFAULT_PORT,
    api_token: Optional[str] = None,
    timeout: float = 0.8,
    strict: bool = False,
) -> Optional[List[Dict[str, Any]]]:
    """Probe BitBrowser Local API (`POST /browser/list`) on `127.0.0.1:<port>`."""
    tok = _sanitize_header_token_value(api_token, "BitBrowser API token")
    headers = {"x-api-key": tok} if tok else None
    items: List[Dict[str, Any]] = []

    for page in range(10):
        try:
            status, payload = _loopback_json_request(
                port,
                "POST",
                "/browser/list",
                headers=headers,
                body={"page": page, "pageSize": 100},
                timeout=timeout,
            )
        except (OSError, socket.timeout, http.client.HTTPException) as exc:
            if page == 0 and not strict:
                return None
            raise BrowserProfileError(f"BitBrowser unreachable on 127.0.0.1:{port}: {exc}") from exc

        if status in (401, 403):
            raise BrowserProfileError(
                f"BitBrowser on 127.0.0.1:{port} requires authentication (pass --token <API_TOKEN>)"
            )
        if status != 200 or not isinstance(payload, dict):
            if page == 0 and not strict:
                return None
            raise BrowserProfileError(
                f"BitBrowser on 127.0.0.1:{port} returned unexpected HTTP {status}"
            )
        if payload.get("success") is False:
            msg = str(payload.get("msg") or payload.get("message") or "request rejected")
            raise BrowserProfileError(f"BitBrowser API error on 127.0.0.1:{port}: {msg}")

        data = payload.get("data")
        page_list = data.get("list") if isinstance(data, dict) else None
        if not isinstance(page_list, list):
            if page == 0 and not strict:
                return None
            break

        valid_entries = [row for row in page_list if isinstance(row, dict) and row.get("id")]
        items.extend(valid_entries)
        total = data.get("totalNum") if isinstance(data, dict) else None
        if len(page_list) < 100 or (isinstance(total, int) and len(items) >= total):
            break

    return items


def probe_adspower(
    *,
    port: Optional[int] = None,
    api_key: Optional[str] = None,
    timeout: float = 0.8,
    appdata_roots: Optional[Sequence[Path]] = None,
    strict: bool = False,
) -> Optional[Tuple[int, Optional[str], List[Dict[str, Any]]]]:
    """Probe AdsPower Local API (`GET /status` + `GET /api/v1/user/list`)."""
    discovered_port, discovered_key = discover_adspower_endpoint(appdata_roots=appdata_roots)
    target_port = _validate_loopback_port(port if port is not None else discovered_port, "AdsPower port")
    eff_key = _sanitize_header_token_value(api_key if api_key is not None else discovered_key, "AdsPower API key")
    headers = {"Authorization": f"Bearer {eff_key}"} if eff_key else None

    try:
        status, status_payload = _loopback_json_request(
            target_port,
            "GET",
            "/status",
            headers=headers,
            timeout=timeout,
        )
    except (OSError, socket.timeout, http.client.HTTPException) as exc:
        if not strict:
            return None
        raise BrowserProfileError(f"AdsPower unreachable on 127.0.0.1:{target_port}: {exc}") from exc

    if status in (401, 403):
        raise BrowserProfileError(
            f"AdsPower on 127.0.0.1:{target_port} requires an API key (pass --token <API_KEY>)"
        )
    if status != 200 or not isinstance(status_payload, dict) or status_payload.get("code") not in (0, "0"):
        if not strict:
            return None
        msg = status_payload.get("msg") if isinstance(status_payload, dict) else f"HTTP {status}"
        raise BrowserProfileError(f"AdsPower /status failed on 127.0.0.1:{target_port}: {msg}")

    items: List[Dict[str, Any]] = []
    for page in range(1, 11):
        u_status, u_payload = _loopback_json_request(
            target_port,
            "GET",
            f"/api/v1/user/list?page={page}&page_size=100",
            headers=headers,
            timeout=timeout,
        )
        if u_status in (401, 403):
            raise BrowserProfileError(
                f"AdsPower on 127.0.0.1:{target_port} requires an API key (pass --token <API_KEY>)"
            )
        if u_status != 200 or not isinstance(u_payload, dict):
            raise BrowserProfileError(
                f"AdsPower /api/v1/user/list failed on 127.0.0.1:{target_port} (HTTP {u_status})"
            )
        if u_payload.get("code") not in (0, "0"):
            msg = str(u_payload.get("msg") or "user/list error")
            raise BrowserProfileError(f"AdsPower API error on 127.0.0.1:{target_port}: {msg}")

        data = u_payload.get("data")
        page_list = data.get("list") if isinstance(data, dict) else None
        if not isinstance(page_list, list):
            break
        for row in page_list:
            if isinstance(row, dict) and (row.get("user_id") or row.get("id")):
                items.append(row)
        if len(page_list) < 100:
            break

    return target_port, eff_key, items


def probe_shardbrowser(
    *,
    port: int = SHARDBROWSER_DEFAULT_PORT,
    token: Optional[str] = None,
    timeout: float = 0.8,
    strict: bool = False,
) -> Optional[List[Dict[str, Any]]]:
    """Probe ShardBrowser Local API (`GET /health` + `GET /profiles`)."""
    checked_port = _validate_loopback_port(port, "ShardBrowser port")
    tok = _sanitize_header_token_value(token, "ShardBrowser Bearer token")
    headers = {"Authorization": f"Bearer {tok}"} if tok else None

    try:
        h_status, h_payload = _loopback_json_request(
            checked_port,
            "GET",
            "/health",
            headers=headers,
            timeout=timeout,
        )
    except (OSError, socket.timeout, http.client.HTTPException) as exc:
        if not strict:
            return None
        raise BrowserProfileError(f"ShardBrowser unreachable on 127.0.0.1:{checked_port}: {exc}") from exc

    if h_status != 200 or not isinstance(h_payload, dict):
        if not strict:
            return None
        raise BrowserProfileError(
            f"ShardBrowser /health failed on 127.0.0.1:{checked_port} (HTTP {h_status})"
        )

    p_status, p_payload = _loopback_json_request(
        checked_port,
        "GET",
        "/profiles",
        headers=headers,
        timeout=timeout,
    )
    if p_status in (401, 403):
        raise BrowserProfileError(
            f"ShardBrowser on 127.0.0.1:{checked_port} requires a Bearer JWT (pass --token <JWT>)"
        )
    if p_status != 200:
        raise BrowserProfileError(
            f"ShardBrowser /profiles failed on 127.0.0.1:{checked_port} (HTTP {p_status})"
        )

    raw_list: Optional[List[Any]] = None
    if isinstance(p_payload, list):
        raw_list = p_payload
    elif isinstance(p_payload, dict):
        for key in ("profiles", "data", "items", "list"):
            if isinstance(p_payload.get(key), list):
                raw_list = p_payload[key]
                break
    if raw_list is None:
        return []

    return [
        row
        for row in raw_list
        if isinstance(row, dict) and (row.get("id") or row.get("profile_id") or row.get("uuid"))
    ]


def slugify_vendor_profile_name(
    prefix: str,
    external_id: str,
    display_name: Optional[str] = None,
) -> str:
    """Build a deterministic, collision-safe profile vault slug (`1..=48` chars)."""
    clean_prefix = _NON_SLUG_RE.sub("-", prefix.strip().lower()).strip("-_") or "fp"
    if not clean_prefix[0].isalnum():
        clean_prefix = "fp-" + clean_prefix

    clean_ext = _NON_SLUG_RE.sub("", external_id.strip().lower())
    short_tag = clean_ext[:8] if len(clean_ext) >= 4 else hashlib.sha256(external_id.encode("utf-8")).hexdigest()[:6]

    label_slug = ""
    if display_name and display_name.strip():
        label_slug = _NON_SLUG_RE.sub("-", display_name.strip().lower()).strip("-_")

    max_body = MAX_PROFILE_NAME_LEN - len(clean_prefix) - len(short_tag) - 2
    if label_slug and max_body >= 3:
        trimmed_label = label_slug[:max_body].strip("-_")
        candidate = f"{clean_prefix}_{trimmed_label}_{short_tag}" if trimmed_label else f"{clean_prefix}_{short_tag}"
    else:
        ext_body = _NON_SLUG_RE.sub("-", external_id.strip().lower()).strip("-_")
        if ext_body and len(clean_prefix) + 1 + len(ext_body) <= MAX_PROFILE_NAME_LEN:
            candidate = f"{clean_prefix}_{ext_body}"
        else:
            candidate = f"{clean_prefix}_{short_tag}"

    candidate = candidate[:MAX_PROFILE_NAME_LEN].rstrip("-_")
    if candidate == "default" or not candidate:
        candidate = f"fp_{short_tag}"
    return validate_profile_name(candidate)


def _first_nonempty_str(row: Dict[str, Any], keys: Tuple[str, ...]) -> Optional[str]:
    for key in keys:
        val = row.get(key)
        if val is not None:
            s = str(val).strip()
            if s:
                return s
    return None


def _import_vendor_rows(
    spec: _HttpVendorSpec,
    rows: Sequence[Dict[str, Any]],
    *,
    root: Path,
    port: int,
    token: Optional[str],
    prefix: Optional[str],
    close_on_exit: bool,
    detected_vendors: List[str],
    imported_profiles: List[Dict[str, Any]],
) -> None:
    detected_vendors.append(spec.slug)
    slug_prefix = prefix or spec.default_prefix
    for row in rows:
        ext_id = _first_nonempty_str(row, spec.id_keys)
        if not ext_id:
            continue
        disp = _first_nonempty_str(row, spec.name_keys)
        slug = slugify_vendor_profile_name(slug_prefix, ext_id, disp)
        launcher = _build_vendor_http_launcher(
            spec,
            ext_id,
            port=port,
            token=token,
            close_on_exit=close_on_exit,
        )
        _, summary = create_or_update_profile(
            slug,
            profiles_dir=root,
            require_proxy=False,
            emulation="passthrough",
            launcher=launcher,
            vendor=spec.slug,
            external_id=ext_id,
        )
        imported_profiles.append(summary)


def discover_and_import_vendors(
    *,
    vendor: str = "auto",
    profiles_dir: Optional[Path] = None,
    port: Optional[int] = None,
    token: Optional[str] = None,
    prefix: Optional[str] = None,
    close_on_exit: bool = True,
    timeout: float = 0.8,
    appdata_roots: Optional[Sequence[Path]] = None,
) -> Dict[str, Any]:
    """Discover local fingerprint browsers and write pure 3-primitive `profile.json` vaults."""
    mode = vendor.strip().lower()
    if mode not in SUPPORTED_IMPORT_VENDORS:
        raise BrowserProfileError(
            f"Unsupported vendor {vendor!r}: expected one of {', '.join(SUPPORTED_IMPORT_VENDORS)}"
        )
    if mode == "auto" and port is not None:
        raise BrowserProfileError("--port requires an explicit --vendor (bitbrowser, adspower, or shardbrowser)")

    root = _ensure_private_dir(profiles_dir or default_profiles_dir(), "profiles directory")
    detected_vendors: List[str] = []
    imported_profiles: List[Dict[str, Any]] = []
    warnings: List[str] = []
    strict = mode != "auto"

    def _probe_bit() -> Optional[Tuple[int, Optional[str], List[Dict[str, Any]]]]:
        p = port if port is not None else BITBROWSER_DEFAULT_PORT
        rows = probe_bitbrowser(port=p, api_token=token, timeout=timeout, strict=strict)
        return (p, token, rows) if rows is not None else None

    def _probe_ads() -> Optional[Tuple[int, Optional[str], List[Dict[str, Any]]]]:
        return probe_adspower(
            port=port,
            api_key=token,
            timeout=timeout,
            appdata_roots=appdata_roots,
            strict=strict,
        )

    def _probe_shard() -> Optional[Tuple[int, Optional[str], List[Dict[str, Any]]]]:
        p = port if port is not None else SHARDBROWSER_DEFAULT_PORT
        rows = probe_shardbrowser(port=p, token=token, timeout=timeout, strict=strict)
        return (p, token, rows) if rows is not None else None

    for spec, probe_fn in (
        (_BITBROWSER_SPEC, _probe_bit),
        (_ADSPOWER_SPEC, _probe_ads),
        (_SHARDBROWSER_SPEC, _probe_shard),
    ):
        if mode not in ("auto", spec.slug):
            continue
        try:
            res = probe_fn()
        except BrowserProfileError as exc:
            if strict:
                raise
            warnings.append(str(exc))
            continue
        if res is None:
            continue
        eff_port, eff_token, rows = res
        _import_vendor_rows(
            spec,
            rows,
            root=root,
            port=eff_port,
            token=eff_token,
            prefix=prefix,
            close_on_exit=close_on_exit,
            detected_vendors=detected_vendors,
            imported_profiles=imported_profiles,
        )

    return {
        "ok": True,
        "action": "profile_import",
        "vendor_filter": mode,
        "detected_vendors": detected_vendors,
        "imported_count": len(imported_profiles),
        "profiles_dir": str(root),
        "profiles": imported_profiles,
        "warnings": warnings,
    }

