"""Named Profile Vault management (`~/.sessfork/profiles/<name>/`) with strict slug, proxy,
symlink, and 0700/0600 permission guards (zero external dependencies).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

from sessfork.chrome import BrowserProfileError, normalize_domain_filter
from sessfork.state import (
    DEFAULT_STATE_PATH,
    PLAYWRIGHT_OUTPUT_DIRNAME,
    _ensure_private_target,
    _write_json_0600,
    summarize_state,
)

PROFILE_SCHEMA_VERSION = 1
PROFILES_DIRNAME = "profiles"
PROFILE_CONFIG_FILENAME = "profile.json"
PROFILE_STATE_FILENAME = "state.json"
PROFILE_USER_DATA_DIRNAME = "user-data"
CHROMIUM_USER_DATA_SENTINEL_SYMLINKS = frozenset(
    {"RunningChromeVersion", "SingletonLock", "SingletonCookie", "SingletonSocket"}
)
MAX_PROFILE_NAME_LEN = 48
MAX_PROFILE_JSON_BYTES = 256 * 1024
MAX_FINGERPRINT_SEED = 2_147_483_647
ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h", "socks4", "socks4a"})
VALID_PROFILE_ENGINES = frozenset({"moli", "chrome", "attach", "spawn", "http"})
VALID_EMULATION_MODES = frozenset({"standard", "passthrough"})
VALID_LAUNCHER_DRIVERS = frozenset({"attach", "spawn", "http"})
VALID_HTTP_STEP_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH"})
ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
FORBIDDEN_OVERRIDE_HEADERS = frozenset({"host", "content-length", "transfer-encoding", "connection"})

_PROFILE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_VENDOR_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
_TIMEZONE_RE = re.compile(r"^[A-Za-z0-9/_+\-.]{1,64}$")
_LOCALE_RE = re.compile(r"^[A-Za-z0-9\-_]{2,32}$")
_ACCEPT_LANG_RE = re.compile(r"^[A-Za-z0-9\-_,;=.\s*]{2,128}$")
_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_BYPASS_ENTRY_RE = re.compile(r"^[A-Za-z0-9.\-_:/\*\[\]]+$")
_HTTP_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$")
_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


def _has_forbidden_ctl_or_space(raw: str) -> bool:
    return any(ord(ch) <= 0x20 or ord(ch) == 0x7F or ch in "<>\"'`" for ch in raw)


def validate_profile_name(raw: str) -> str:
    """Validate a profile vault slug (`^[a-z0-9][a-z0-9_-]{0,47}$`, excluding reserved 'default')."""
    name = raw.strip()
    if not name or len(name) > MAX_PROFILE_NAME_LEN:
        raise BrowserProfileError(
            f"Invalid profile name: must be 1..={MAX_PROFILE_NAME_LEN} chars matching ^[a-z0-9][a-z0-9_-]*$"
        )
    if name == "default":
        raise BrowserProfileError(
            "Invalid profile name 'default': reserved for the implicit root state.json"
        )
    if not _PROFILE_NAME_RE.match(name):
        raise BrowserProfileError(
            f"Invalid profile name {name!r}: only lowercase letters, digits, '-' and '_' are allowed"
        )
    return name


def _parse_proxy_parts(raw: str) -> Tuple[str, str, int, bool]:
    """Return `(scheme, host, port, has_auth)` or raise `BrowserProfileError` without echoing secrets."""
    trimmed = raw.strip()
    if not trimmed or len(trimmed) > 512:
        raise BrowserProfileError("Proxy URL must be 1..=512 characters")
    if _has_forbidden_ctl_or_space(trimmed):
        raise BrowserProfileError("Proxy URL contains whitespace or control characters")
    if "://" not in trimmed:
        raise BrowserProfileError(
            "Proxy URL must include a scheme (e.g. http://127.0.0.1:7890 or socks5h://127.0.0.1:1080)"
        )
    scheme_raw, rest = trimmed.split("://", 1)
    scheme = scheme_raw.lower()
    if scheme not in ALLOWED_PROXY_SCHEMES:
        raise BrowserProfileError(
            f"Unsupported proxy scheme {scheme_raw!r}: expected http, https, socks5, socks5h, socks4, or socks4a"
        )
    if any(ch in rest for ch in ("/", "?", "#")):
        raise BrowserProfileError("Proxy URL must not contain a path, query, or fragment")

    has_auth = False
    if "@" in rest:
        userinfo, host_port = rest.rsplit("@", 1)
        if not userinfo or "@" in userinfo:
            raise BrowserProfileError("Proxy URL contains malformed userinfo")
        user = userinfo.split(":", 1)[0]
        if not user:
            raise BrowserProfileError("Proxy URL username must not be empty")
        has_auth = True
    else:
        host_port = rest

    if host_port.startswith("["):
        end_idx = host_port.find("]")
        if end_idx < 0:
            raise BrowserProfileError("Malformed IPv6 proxy address: missing ']'")
        host_inner = host_port[1:end_idx]
        after = host_port[end_idx + 1 :]
        if not after.startswith(":"):
            raise BrowserProfileError("Proxy URL requires an explicit :port")
        port_raw = after[1:]
        try:
            ipaddress.ip_address(host_inner)
        except ValueError as exc:
            raise BrowserProfileError("Invalid IPv6 address in proxy host") from exc
        host = host_inner.lower()
    else:
        if ":" not in host_port:
            raise BrowserProfileError("Proxy URL requires an explicit :port")
        host_raw, port_raw = host_port.rsplit(":", 1)
        if ":" in host_raw:
            raise BrowserProfileError("IPv6 proxy host must be enclosed in brackets ([::1]:1080)")
        if not host_raw or len(host_raw) > 253:
            raise BrowserProfileError("Proxy host must be between 1 and 253 characters")
        try:
            ipaddress.ip_address(host_raw)
            host = host_raw.lower()
        except ValueError:
            if host_raw.startswith(".") or host_raw.endswith(".") or ".." in host_raw:
                raise BrowserProfileError("Invalid proxy hostname")
            for label in host_raw.split("."):
                if not _HOST_LABEL_RE.match(label):
                    raise BrowserProfileError("Invalid proxy hostname label")
            host = host_raw.lower()

    if not port_raw.isdigit():
        raise BrowserProfileError("Proxy URL port must be an integer in 1..=65535")
    port = int(port_raw)
    if not (1 <= port <= 65535):
        raise BrowserProfileError("Proxy URL port must be in 1..=65535")
    return scheme, host, port, has_auth


def validate_proxy_url(raw: str) -> str:
    """Validate a proxy URL fail-closed without echoing credentials on error."""
    _parse_proxy_parts(raw)
    return raw.strip()


def redact_proxy_url(raw: Optional[str]) -> Optional[str]:
    """Return `scheme://host:port` with any `user:pass@` stripped, or None if unset."""
    if not raw or not raw.strip():
        return None
    scheme, host, port, _ = _parse_proxy_parts(raw)
    if ":" in host:
        return f"{scheme}://[{host}]:{port}"
    return f"{scheme}://{host}:{port}"


def validate_proxy_bypass_list(raw: str) -> str:
    trimmed = raw.strip()
    if not trimmed or len(trimmed) > 1024:
        raise BrowserProfileError("proxyBypassList must be 1..=1024 characters")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch in "\r\n\"'`\\" for ch in trimmed):
        raise BrowserProfileError("proxyBypassList contains forbidden characters")
    parts: List[str] = []
    for item in trimmed.split(","):
        entry = item.strip()
        if not entry or not _BYPASS_ENTRY_RE.match(entry):
            raise BrowserProfileError("proxyBypassList contains an invalid or empty entry")
        parts.append(entry)
    return ",".join(parts)


def validate_preflight_url(raw: str) -> str:
    trimmed = raw.strip()
    if not trimmed or len(trimmed) > 512 or _has_forbidden_ctl_or_space(trimmed):
        raise BrowserProfileError("preflightUrl must be a valid http(s):// URL")
    parsed = urlparse(trimmed)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise BrowserProfileError("preflightUrl must start with http:// or https:// with a host")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise BrowserProfileError("preflightUrl must not contain userinfo")
    return trimmed


def validate_country_code(raw: str) -> str:
    trimmed = raw.strip()
    if len(trimmed) != 2 or not trimmed.isascii() or not trimmed.isalpha():
        raise BrowserProfileError(
            f"Invalid expectedCountry {trimmed!r}: expected 2-letter ISO-3166 country code (e.g. US, JP, DE)"
        )
    return trimmed.upper()


def validate_timezone(raw: str) -> str:
    trimmed = raw.strip()
    if not _TIMEZONE_RE.match(trimmed) or ".." in trimmed:
        raise BrowserProfileError(f"Invalid timezone {trimmed!r}")
    return trimmed


def validate_locale(raw: str) -> str:
    trimmed = raw.strip()
    if not _LOCALE_RE.match(trimmed):
        raise BrowserProfileError(f"Invalid locale {trimmed!r}")
    return trimmed


def validate_accept_language(raw: str) -> str:
    trimmed = raw.strip()
    if not _ACCEPT_LANG_RE.match(trimmed) or any(ch in trimmed for ch in ("\r", "\n")):
        raise BrowserProfileError(f"Invalid acceptLanguage {trimmed!r}")
    return trimmed


def validate_emulation_mode(raw: Optional[str]) -> str:
    if raw is None or not str(raw).strip():
        return "standard"
    mode = str(raw).strip().lower()
    if mode not in VALID_EMULATION_MODES:
        raise BrowserProfileError(
            f"Invalid emulation mode {raw!r}: expected 'standard' or 'passthrough'"
        )
    return mode


def validate_vendor_slug(raw: str) -> str:
    trimmed = raw.strip().lower()
    if not trimmed or len(trimmed) > 32 or ".." in trimmed or not _VENDOR_SLUG_RE.match(trimmed):
        raise BrowserProfileError(
            f"Invalid vendor identifier {raw!r}: expected 1..=32 lowercase alphanumeric/._- chars"
        )
    return trimmed


def validate_external_id(raw: str) -> str:
    trimmed = raw.strip()
    if not trimmed or len(trimmed) > 128 or any(ord(c) < 0x20 or ord(c) == 0x7F for c in trimmed):
        raise BrowserProfileError("Invalid externalId: expected 1..=128 printable characters")
    return trimmed


def validate_fingerprint_seed(seed: Any) -> int:
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise BrowserProfileError("Fingerprint seed must be a 32-bit positive integer")
    if seed < 1 or seed > MAX_FINGERPRINT_SEED:
        raise BrowserProfileError(
            f"Fingerprint seed {seed} out of bounds: expected 1..={MAX_FINGERPRINT_SEED}"
        )
    return seed


def _is_secret_header_name(name: str) -> bool:
    low = name.strip().lower()
    return any(tok in low for tok in ("auth", "token", "key", "secret", "cookie", "password"))


def _is_restricted_spawn_env_key(key: str) -> bool:
    up = key.upper()
    return (
        up.endswith("_PRELOAD")
        or "INSERT_LIBRARIES" in up
        or up.endswith("_LIBRARY_PATH")
        or up in ("NODE_OPTIONS", "PYTHONSTARTUP")
    )


def validate_loopback_endpoint_url(raw: str, *, allow_ws: bool, label: str = "URL") -> str:
    """Strictly enforce plain http/ws loopback endpoints on 127.0.0.1, localhost, or [::1]."""
    if not isinstance(raw, str):
        raise BrowserProfileError(f"{label} must be a string")
    trimmed = raw.strip()
    if not trimmed or len(trimmed) > 1024:
        raise BrowserProfileError(f"{label} must be 1..=1024 characters")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in trimmed):
        raise BrowserProfileError(f"{label} contains whitespace or control characters")
    if "#" in trimmed:
        raise BrowserProfileError(f"{label} must not contain a '#' fragment")
    if "://" not in trimmed:
        raise BrowserProfileError(f"{label} must include an explicit scheme")
    scheme, rest = trimmed.split("://", 1)
    allowed_schemes = ("http", "ws") if allow_ws else ("http",)
    if scheme not in allowed_schemes:
        expected = "http or ws" if allow_ws else "http"
        raise BrowserProfileError(f"{label} uses unsupported scheme {scheme!r} (expected {expected})")

    authority = rest.split("/", 1)[0].split("?", 1)[0]
    if not authority or "@" in authority:
        raise BrowserProfileError(f"{label} must not contain userinfo ('@') or empty authority")

    if authority.startswith("["):
        end_idx = authority.find("]")
        if end_idx < 0:
            raise BrowserProfileError(f"{label} has malformed IPv6 authority")
        host = authority[1:end_idx].lower()
        after = authority[end_idx + 1 :]
        if not after.startswith(":"):
            raise BrowserProfileError(f"{label} requires an explicit :port")
        port_raw = after[1:]
    else:
        if ":" not in authority:
            raise BrowserProfileError(f"{label} requires an explicit :port")
        host_raw, port_raw = authority.rsplit(":", 1)
        if ":" in host_raw:
            raise BrowserProfileError(f"{label} IPv6 host must be bracketed ([::1]:port)")
        host = host_raw.lower()

    if host not in ALLOWED_LOOPBACK_HOSTS:
        raise BrowserProfileError(
            f"{label} host {host!r} rejected: only 127.0.0.1, localhost, or [::1] loopback endpoints are permitted"
        )
    if not port_raw.isdigit():
        raise BrowserProfileError(f"{label} port must be an integer in 1..=65535")
    port = int(port_raw)
    if port < 1 or port > 65535:
        raise BrowserProfileError(f"{label} port {port} out of range (expected 1..=65535)")
    return trimmed


def validate_http_step(step: Any, label: str = "httpStep") -> Dict[str, Any]:
    if not isinstance(step, dict):
        raise BrowserProfileError(f"{label} must be a JSON object")
    raw_method = step.get("method", "GET")
    if not isinstance(raw_method, str) or not raw_method.strip():
        raise BrowserProfileError(f"{label}.method must be a non-empty HTTP method")
    method = raw_method.strip().upper()
    if method not in VALID_HTTP_STEP_METHODS:
        raise BrowserProfileError(
            f"Invalid HTTP method {raw_method!r} in {label}: expected GET, POST, PUT, DELETE, or PATCH"
        )
    url = validate_loopback_endpoint_url(step.get("url"), allow_ws=False, label=f"{label}.url")

    raw_headers = step.get("headers") or {}
    if not isinstance(raw_headers, dict):
        raise BrowserProfileError(f"{label}.headers must be a JSON object")
    if len(raw_headers) > 32:
        raise BrowserProfileError(f"Too many HTTP headers in {label} (max 32)")
    clean_headers: Dict[str, str] = {}
    for k, v in raw_headers.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise BrowserProfileError(f"{label}.headers keys and values must be strings")
        kt = k.strip()
        if not _HTTP_HEADER_NAME_RE.match(kt):
            raise BrowserProfileError(f"Invalid HTTP header name {k!r} in {label}")
        if kt.lower() in FORBIDDEN_OVERRIDE_HEADERS:
            raise BrowserProfileError(f"Refusing framing/host header override {kt!r} in {label}")
        if len(v.encode("utf-8")) > 4096 or any(
            ch in ("\r", "\n", "\x00") or (ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F
            for ch in v
        ):
            raise BrowserProfileError(
                f"HTTP header {kt!r} in {label} contains control/CRLF bytes or exceeds 4096 bytes"
            )
        clean_headers[kt] = v

    out: Dict[str, Any] = {"method": method, "url": url}
    if clean_headers:
        out["headers"] = clean_headers
    if "body" in step and step["body"] is not None:
        try:
            encoded_body = json.dumps(step["body"], ensure_ascii=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise BrowserProfileError(f"Failed to encode JSON body in {label}") from exc
        if len(encoded_body) > 64 * 1024:
            raise BrowserProfileError(f"HTTP body in {label} exceeds 64 KiB limit")
        out["body"] = step["body"]
    return out


def validate_launcher_config(raw: Any) -> Dict[str, Any]:
    """Validate and normalize a 3-primitive launcher config (`attach` | `spawn` | `http`)."""
    if not isinstance(raw, dict):
        raise BrowserProfileError("launcher must be a JSON object")
    raw_driver = raw.get("driver")
    if not isinstance(raw_driver, str) or raw_driver.strip().lower() not in VALID_LAUNCHER_DRIVERS:
        raise BrowserProfileError(
            f"Invalid launcher.driver {raw_driver!r}: expected 'attach', 'spawn', or 'http'"
        )
    driver = raw_driver.strip().lower()

    if driver == "attach":
        cdp_raw = raw.get("cdpUrl") if "cdpUrl" in raw else raw.get("cdp_url")
        cdp_url = validate_loopback_endpoint_url(cdp_raw, allow_ws=True, label="launcher.cdpUrl")
        return {"driver": "attach", "cdpUrl": cdp_url}

    if driver == "spawn":
        exe_raw = raw.get("executable")
        if not isinstance(exe_raw, str):
            raise BrowserProfileError("launcher.executable must be a non-empty string")
        exe = exe_raw.strip()
        if (
            not exe
            or len(exe.encode("utf-8")) > 1024
            or any(ch in exe for ch in ("\x00", "\r", "\n"))
        ):
            raise BrowserProfileError(
                "launcher.executable must be a non-empty path without NUL/CRLF (<= 1024 bytes)"
            )
        raw_args = raw.get("args") or []
        if not isinstance(raw_args, list) or not all(isinstance(a, str) for a in raw_args):
            raise BrowserProfileError("launcher.args must be a list of strings")
        if len(raw_args) > 128:
            raise BrowserProfileError("launcher.args exceeds 128 arguments limit")

        seed_val: Optional[int] = None
        if raw.get("seed") is not None:
            seed_val = validate_fingerprint_seed(raw["seed"])

        clean_args: List[str] = []
        for a in raw_args:
            if len(a.encode("utf-8")) > 2048 or any(ch in a for ch in ("\x00", "\r", "\n")):
                raise BrowserProfileError(
                    "launcher.args entry contains NUL/CRLF or exceeds 2048 bytes"
                )
            if "{seed}" in a and seed_val is None:
                raise BrowserProfileError(
                    "launcher.args references '{seed}' but launcher.seed is not set"
                )
            clean_args.append(a)

        raw_env = raw.get("env") or {}
        if not isinstance(raw_env, dict):
            raise BrowserProfileError("launcher.env must be a JSON object")
        if len(raw_env) > 64:
            raise BrowserProfileError("launcher.env exceeds 64 variables limit")
        clean_env: Dict[str, str] = {}
        for k, v in raw_env.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise BrowserProfileError("launcher.env keys and values must be strings")
            kt = k.strip()
            if not _ENV_VAR_NAME_RE.match(kt):
                raise BrowserProfileError(f"Invalid launcher.env variable name {k!r}")
            if _is_restricted_spawn_env_key(kt):
                raise BrowserProfileError(
                    f"Refusing restricted environment variable {kt!r} in launcher.env"
                )
            if len(v.encode("utf-8")) > 2048 or any(ch in v for ch in ("\x00", "\r", "\n")):
                raise BrowserProfileError(
                    f"launcher.env[{kt!r}] contains NUL/CRLF or exceeds 2048 bytes"
                )
            clean_env[kt] = v

        udir_raw = raw.get("userDataDir") if "userDataDir" in raw else raw.get("user_data_dir")
        clean_udir: Optional[str] = None
        if udir_raw is not None:
            if not isinstance(udir_raw, str):
                raise BrowserProfileError("launcher.userDataDir must be a string")
            trimmed_udir = udir_raw.strip()
            if (
                not trimmed_udir
                or len(trimmed_udir.encode("utf-8")) > 1024
                or any(ch in trimmed_udir for ch in ("\x00", "\r", "\n"))
            ):
                raise BrowserProfileError(
                    "launcher.userDataDir must be a non-empty path without NUL/CRLF"
                )
            clean_udir = trimmed_udir

        out_spawn: Dict[str, Any] = {"driver": "spawn", "executable": exe}
        if clean_args:
            out_spawn["args"] = clean_args
        if clean_env:
            out_spawn["env"] = clean_env
        if seed_val is not None:
            out_spawn["seed"] = seed_val
        if clean_udir is not None:
            out_spawn["userDataDir"] = clean_udir
        return out_spawn

    start_step = validate_http_step(raw.get("start"), "launcher.start")
    ws_ptr_raw = raw.get("wsPointer") if "wsPointer" in raw else raw.get("ws_pointer")
    if not isinstance(ws_ptr_raw, str):
        raise BrowserProfileError("launcher.wsPointer must be an RFC 6901 JSON Pointer string")
    ws_ptr = ws_ptr_raw.strip()
    if (
        not ws_ptr
        or len(ws_ptr) > 256
        or not ws_ptr.startswith("/")
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in ws_ptr)
    ):
        raise BrowserProfileError(
            "launcher.wsPointer must be a non-empty JSON Pointer starting with '/' (e.g. '/data/ws')"
        )
    stop_raw = raw.get("stop")
    stop_step = validate_http_step(stop_raw, "launcher.stop") if stop_raw is not None else None
    close_raw = raw.get("closeOnExit", raw.get("close_on_exit", True))
    if not isinstance(close_raw, bool):
        raise BrowserProfileError("launcher.closeOnExit must be a boolean")

    out_http: Dict[str, Any] = {
        "driver": "http",
        "start": start_step,
        "wsPointer": ws_ptr,
        "closeOnExit": close_raw,
    }
    if stop_step is not None:
        out_http["stop"] = stop_step
    return out_http


def launcher_has_secret_headers(launcher: Optional[Dict[str, Any]]) -> bool:
    if not isinstance(launcher, dict) or launcher.get("driver") != "http":
        return False
    for step_key in ("start", "stop"):
        step = launcher.get(step_key)
        if isinstance(step, dict):
            headers = step.get("headers")
            if isinstance(headers, dict) and any(_is_secret_header_name(str(k)) for k in headers):
                return True
    return False


def default_profiles_dir(state_path: Path = DEFAULT_STATE_PATH) -> Path:
    """Resolve `<sessfork_root>/profiles` from the active state path parent."""
    raw = state_path.expanduser()
    parent = raw.parent
    return parent / PROFILES_DIRNAME


def _reject_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise BrowserProfileError(f"Refusing symlinked {label}: {path}")


def _ensure_private_dir(path: Path, label: str) -> Path:
    raw = path.expanduser()
    _reject_symlink(raw, label)
    if raw.parent.is_symlink():
        raise BrowserProfileError(f"Refusing symlinked parent for {label}: {raw.parent}")
    raw.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = os.lstat(raw)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise BrowserProfileError(f"{label} is not a regular directory: {raw}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise BrowserProfileError(f"{label} is not owned by current user: {raw}")
    os.chmod(raw, 0o700)
    return raw.resolve()


def profile_dir(name: str, profiles_dir: Optional[Path] = None) -> Path:
    slug = validate_profile_name(name)
    root = (profiles_dir or default_profiles_dir()).expanduser()
    _reject_symlink(root, "profiles directory")
    pdir = root / slug
    _reject_symlink(pdir, f"profile '{slug}' directory")
    return pdir


def profile_config_path(name: str, profiles_dir: Optional[Path] = None) -> Path:
    pdir = profile_dir(name, profiles_dir)
    cfg = pdir / PROFILE_CONFIG_FILENAME
    _reject_symlink(cfg, f"profile '{name}' config")
    return cfg


def profile_state_path(name: str, profiles_dir: Optional[Path] = None) -> Path:
    pdir = profile_dir(name, profiles_dir)
    st = pdir / PROFILE_STATE_FILENAME
    _reject_symlink(st, f"profile '{name}' state.json")
    return st


def profile_hot_reload_mirror_path(name: str, profiles_dir: Optional[Path] = None) -> Path:
    slug = validate_profile_name(name)
    root = (profiles_dir or default_profiles_dir()).expanduser()
    parent = root.parent.resolve() if not root.parent.is_symlink() and root.parent.exists() else root.parent
    return parent / PLAYWRIGHT_OUTPUT_DIRNAME / f".sessfork-profile-{slug}.json"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_profile(name: str, profiles_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Load and validate `<profiles_dir>/<name>/profile.json` fail-closed."""
    slug = validate_profile_name(name)
    cfg_path = profile_config_path(slug, profiles_dir)
    if not cfg_path.exists():
        raise BrowserProfileError(f"Profile '{slug}' not found (create it with 'sessfork profile create {slug}')")
    st = os.lstat(cfg_path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise BrowserProfileError(f"Profile '{slug}' config is not a regular file: {cfg_path}")
    if st.st_size > MAX_PROFILE_JSON_BYTES:
        raise BrowserProfileError(f"Profile '{slug}' config exceeds {MAX_PROFILE_JSON_BYTES} bytes limit")
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BrowserProfileError(f"Profile '{slug}' contains invalid profile.json") from exc
    if not isinstance(data, dict) or data.get("name") != slug:
        raise BrowserProfileError(f"Profile '{slug}' metadata mismatch in profile.json")
    schema_ver = data.get("schemaVersion", PROFILE_SCHEMA_VERSION)
    if isinstance(schema_ver, bool) or schema_ver != PROFILE_SCHEMA_VERSION:
        raise BrowserProfileError(
            f"Profile '{slug}' uses unsupported schemaVersion {schema_ver!r} (expected {PROFILE_SCHEMA_VERSION})"
        )
    enc = data.get("encryption", "none")
    if enc != "none":
        raise BrowserProfileError(f"Profile '{slug}' uses unsupported encryption mode {enc!r}")
    if data.get("engine") is not None:
        raw_eng = data["engine"]
        if not isinstance(raw_eng, str):
            raise BrowserProfileError(f"Profile '{slug}' engine must be a string")
        norm_eng = raw_eng.strip().lower()
        if not norm_eng:
            data["engine"] = None
        elif norm_eng not in VALID_PROFILE_ENGINES:
            raise BrowserProfileError(
                f"Profile '{slug}' has invalid engine {raw_eng!r} (expected one of {', '.join(sorted(VALID_PROFILE_ENGINES))})"
            )
        else:
            data["engine"] = norm_eng
    data["emulation"] = validate_emulation_mode(data.get("emulation"))
    if data.get("launcher") is not None:
        data["launcher"] = validate_launcher_config(data["launcher"])
    elif data.get("engine") in VALID_LAUNCHER_DRIVERS:
        raise BrowserProfileError(
            f"Profile '{slug}' sets engine={data['engine']!r} without a matching launcher block"
        )
    if data.get("vendor") is not None:
        if not isinstance(data["vendor"], str):
            raise BrowserProfileError(f"Profile '{slug}' vendor must be a string")
        data["vendor"] = validate_vendor_slug(data["vendor"])
    if data.get("externalId") is not None:
        if not isinstance(data["externalId"], str):
            raise BrowserProfileError(f"Profile '{slug}' externalId must be a string")
        data["externalId"] = validate_external_id(data["externalId"])
    raw_domains = data.get("domains", [])
    if not isinstance(raw_domains, list) or not all(isinstance(d, str) for d in raw_domains):
        raise BrowserProfileError(f"Profile '{slug}' domains must be a list of strings")
    if len(raw_domains) > 64:
        raise BrowserProfileError(f"Profile '{slug}' defines too many domains (max 64)")
    clean_domains: List[str] = []
    for raw_dom in raw_domains:
        dom = normalize_domain_filter(raw_dom)
        if dom not in clean_domains:
            clean_domains.append(dom)
    data["domains"] = clean_domains
    if data.get("proxy"):
        validate_proxy_url(str(data["proxy"]))
    if data.get("proxyBypassList"):
        validate_proxy_bypass_list(str(data["proxyBypassList"]))
    if data.get("preflightUrl"):
        validate_preflight_url(str(data["preflightUrl"]))
    if data.get("expectedCountry"):
        validate_country_code(str(data["expectedCountry"]))
    if data.get("timezone"):
        validate_timezone(str(data["timezone"]))
    if data.get("locale"):
        validate_locale(str(data["locale"]))
    if data.get("acceptLanguage"):
        validate_accept_language(str(data["acceptLanguage"]))
    return data


def create_or_update_profile(
    name: str,
    *,
    profiles_dir: Optional[Path] = None,
    domains: Optional[Sequence[str]] = None,
    proxy: Optional[str] = None,
    proxy_bypass_list: Optional[str] = None,
    require_proxy: bool = True,
    preflight_url: Optional[str] = None,
    expected_country: Optional[str] = None,
    timezone_id: Optional[str] = None,
    locale: Optional[str] = None,
    accept_language: Optional[str] = None,
    engine: Optional[str] = None,
    emulation: Optional[str] = None,
    launcher: Optional[Dict[str, Any]] = None,
    vendor: Optional[str] = None,
    external_id: Optional[str] = None,
    ephemeral: bool = False,
) -> Tuple[Path, Dict[str, Any]]:
    """Create or update a named profile config atomically with 0700/0600 permissions."""
    slug = validate_profile_name(name)
    root = _ensure_private_dir(profiles_dir or default_profiles_dir(), "profiles directory")
    pdir = _ensure_private_dir(root / slug, f"profile '{slug}' directory")
    cfg_path = pdir / PROFILE_CONFIG_FILENAME
    _reject_symlink(cfg_path, f"profile '{slug}' config")

    existing_created: Optional[str] = None
    if cfg_path.exists():
        old = load_profile(slug, root)
        existing_created = old.get("createdAt")

    norm_domains: List[str] = []
    for raw_dom in domains or []:
        for piece in str(raw_dom).split(","):
            piece_clean = piece.strip()
            if not piece_clean:
                continue
            dom = normalize_domain_filter(piece_clean)
            if dom not in norm_domains:
                norm_domains.append(dom)

    clean_proxy = validate_proxy_url(proxy) if proxy is not None and proxy.strip() else None
    clean_bypass = (
        validate_proxy_bypass_list(proxy_bypass_list)
        if proxy_bypass_list is not None and proxy_bypass_list.strip()
        else None
    )
    clean_preflight = (
        validate_preflight_url(preflight_url)
        if preflight_url is not None and preflight_url.strip()
        else None
    )
    clean_country = (
        validate_country_code(expected_country)
        if expected_country is not None and expected_country.strip()
        else None
    )
    clean_tz = validate_timezone(timezone_id) if timezone_id is not None and timezone_id.strip() else None
    clean_locale = validate_locale(locale) if locale is not None and locale.strip() else None
    clean_lang = (
        validate_accept_language(accept_language)
        if accept_language is not None and accept_language.strip()
        else None
    )
    clean_launcher = validate_launcher_config(launcher) if launcher is not None else None
    clean_emulation = validate_emulation_mode(emulation)
    clean_vendor = validate_vendor_slug(vendor) if vendor is not None and vendor.strip() else None
    clean_ext_id = (
        validate_external_id(external_id)
        if external_id is not None and external_id.strip()
        else None
    )
    clean_engine: Optional[str] = None
    if engine is not None and engine.strip():
        eng = engine.strip().lower()
        if eng not in VALID_PROFILE_ENGINES:
            raise BrowserProfileError(
                f"Invalid profile engine {engine!r}: expected one of {', '.join(sorted(VALID_PROFILE_ENGINES))}"
            )
        if eng in VALID_LAUNCHER_DRIVERS and clean_launcher is None:
            raise BrowserProfileError(
                f"Engine {eng!r} requires a configured launcher block"
            )
        clean_engine = eng

    now_iso = _utc_now_iso()
    record: Dict[str, Any] = {
        "schemaVersion": PROFILE_SCHEMA_VERSION,
        "name": slug,
        "domains": norm_domains,
        "requireProxy": bool(require_proxy),
        "emulation": clean_emulation,
        "ephemeral": bool(ephemeral),
        "encryption": "none",
        "createdAt": existing_created or now_iso,
        "updatedAt": now_iso,
    }
    if clean_proxy is not None:
        record["proxy"] = clean_proxy
    if clean_bypass is not None:
        record["proxyBypassList"] = clean_bypass
    if clean_preflight is not None:
        record["preflightUrl"] = clean_preflight
    if clean_country is not None:
        record["expectedCountry"] = clean_country
    if clean_tz is not None:
        record["timezone"] = clean_tz
    if clean_locale is not None:
        record["locale"] = clean_locale
    if clean_lang is not None:
        record["acceptLanguage"] = clean_lang
    if clean_engine is not None:
        record["engine"] = clean_engine
    if clean_launcher is not None:
        record["launcher"] = clean_launcher
    if clean_vendor is not None:
        record["vendor"] = clean_vendor
    if clean_ext_id is not None:
        record["externalId"] = clean_ext_id

    # If profile is ephemeral, remove any stale disk state or mirror immediately.
    if ephemeral:
        st_path = pdir / PROFILE_STATE_FILENAME
        _reject_symlink(st_path, f"profile '{slug}' state.json")
        if st_path.exists():
            st_path.unlink()
        mirror = profile_hot_reload_mirror_path(slug, root)
        if not mirror.is_symlink() and mirror.exists():
            mirror.unlink()

    _ensure_private_target(cfg_path, label="profile")
    payload = json.dumps(record, indent=2, ensure_ascii=False) + "\n"
    saved = _write_json_0600(payload, cfg_path, label="profile")
    return saved, redact_profile_record(record, root)


def redact_profile_record(cfg: Dict[str, Any], profiles_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Return strictly redacted profile summary (never emits raw proxy credentials, API tokens, or cookies)."""
    slug = str(cfg.get("name", ""))
    raw_proxy = cfg.get("proxy")
    has_auth = False
    proxy_redacted: Optional[str] = None
    if isinstance(raw_proxy, str) and raw_proxy.strip():
        _, _, _, has_auth = _parse_proxy_parts(raw_proxy)
        proxy_redacted = redact_proxy_url(raw_proxy)

    raw_launcher = cfg.get("launcher")
    launcher_driver = raw_launcher.get("driver") if isinstance(raw_launcher, dict) else None
    has_launcher_auth = launcher_has_secret_headers(raw_launcher if isinstance(raw_launcher, dict) else None)
    launcher_seed = (
        raw_launcher.get("seed")
        if isinstance(raw_launcher, dict) and raw_launcher.get("driver") == "spawn"
        else None
    )

    ephemeral = bool(cfg.get("ephemeral", False))
    st_path = profile_state_path(slug, profiles_dir)
    if ephemeral or not st_path.exists():
        cookie_count = 0
        origin_count = 0
        cookie_domains: Dict[str, Any] = {}
        local_storage_origins: Dict[str, int] = {}
    else:
        st_summary = summarize_state(st_path)
        cookie_count = int(st_summary["total_cookies"])
        origin_count = int(st_summary["total_origins"])
        cookie_domains = dict(st_summary["domains"])
        local_storage_origins = dict(st_summary["origins"])

    return {
        "name": slug,
        "domains": list(cfg.get("domains") or []),
        "proxy_redacted": proxy_redacted,
        "has_proxy_auth": has_auth,
        "proxy_bypass_list": cfg.get("proxyBypassList"),
        "require_proxy": bool(cfg.get("requireProxy", True)),
        "preflight_url": cfg.get("preflightUrl"),
        "expected_country": cfg.get("expectedCountry"),
        "timezone": cfg.get("timezone"),
        "locale": cfg.get("locale"),
        "accept_language": cfg.get("acceptLanguage"),
        "engine": cfg.get("engine"),
        "emulation": cfg.get("emulation", "standard"),
        "vendor": cfg.get("vendor"),
        "external_id": cfg.get("externalId"),
        "launcher_driver": launcher_driver,
        "has_launcher_auth": has_launcher_auth,
        "launcher_seed": launcher_seed,
        "ephemeral": ephemeral,
        "encryption": cfg.get("encryption", "none"),
        "cookie_count": cookie_count,
        "origin_count": origin_count,
        "cookie_domains": cookie_domains,
        "local_storage_origins": local_storage_origins,
        "state_file": None if ephemeral else str(st_path),
        "hot_reload_state_file": None if ephemeral else str(profile_hot_reload_mirror_path(slug, profiles_dir)),
        "created_at": cfg.get("createdAt"),
        "updated_at": cfg.get("updatedAt"),
    }


def list_profiles(profiles_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    """List all valid named profiles under `profiles_dir` in sorted order (strictly redacted)."""
    root = (profiles_dir or default_profiles_dir()).expanduser()
    _reject_symlink(root, "profiles directory")
    if not root.exists():
        return []
    out: List[Dict[str, Any]] = []
    for child in sorted(root.iterdir(), key=lambda p: p.name):
        if child.is_symlink() or not child.is_dir():
            continue
        try:
            slug = validate_profile_name(child.name)
            cfg = load_profile(slug, root)
            out.append(redact_profile_record(cfg, root))
        except BrowserProfileError:
            continue
    return out


def _local_singleton_hostnames() -> set[str]:
    names: set[str] = set()
    try:
        raw = (socket.gethostname() or "").strip().lower()
    except OSError:
        raw = ""
    if raw:
        names.add(raw)
        short = raw.split(".", 1)[0]
        if short:
            names.add(short)
    return names


def _resolve_in_vault_user_data_dirs(pdir: Path) -> List[Path]:
    """Return candidate Chromium user-data dirs inside `pdir` (default plus custom in-vault userDataDir)."""
    udirs: List[Path] = [pdir / PROFILE_USER_DATA_DIRNAME]
    cfg_path = pdir / PROFILE_CONFIG_FILENAME
    if cfg_path.is_symlink() or not cfg_path.is_file():
        return udirs
    try:
        if cfg_path.stat().st_size > MAX_PROFILE_JSON_BYTES:
            return udirs
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return udirs
    if not isinstance(data, dict):
        return udirs
    launcher = data.get("launcher")
    if not isinstance(launcher, dict):
        return udirs
    raw_udir = launcher.get("userDataDir") if "userDataDir" in launcher else launcher.get("user_data_dir")
    if not isinstance(raw_udir, str) or not raw_udir.strip():
        return udirs
    expanded = raw_udir.strip().replace("{profile_dir}", str(pdir))
    cand = Path(expanded).expanduser()
    if cand.is_symlink():
        return udirs
    probe_anc = cand
    while not probe_anc.exists() and probe_anc != probe_anc.parent:
        probe_anc = probe_anc.parent
    if probe_anc.is_symlink():
        return udirs
    try:
        pdir_res = pdir.resolve()
        cand_res = cand.resolve(strict=False)
        rel = cand_res.relative_to(pdir_res)
    except (OSError, ValueError):
        return udirs
    if cand_res != pdir_res:
        resolved_inside = pdir / rel
        if resolved_inside not in udirs:
            udirs.append(resolved_inside)
    return udirs


def assert_chromium_profile_not_running(
    user_data_dir: Path,
    label: str = "profile user-data",
) -> None:
    """Refuse destructive wipe/delete if Chromium's `SingletonLock` points to a live local PID."""
    if user_data_dir.is_symlink() or not user_data_dir.is_dir():
        return
    lock_path = user_data_dir / "SingletonLock"
    if lock_path.is_symlink():
        try:
            raw_target = os.readlink(lock_path)
        except OSError:
            raw_target = ""
        if raw_target and "/" not in raw_target and "\\" not in raw_target:
            host_part, sep, pid_part = raw_target.rpartition("-")
            if sep == "-" and host_part.strip() and pid_part.isdigit():
                pid = int(pid_part)
                if pid > 0 and host_part.strip().lower() in _local_singleton_hostnames():
                    alive = False
                    try:
                        os.kill(pid, 0)
                        alive = True
                    except PermissionError:
                        # EPERM means a live process owned by another UID exists with this PID.
                        alive = True
                    except (ProcessLookupError, OSError):
                        alive = False
                    if alive:
                        raise BrowserProfileError(
                            f"Refusing to modify {label}: browser process (PID {pid}) is still running in '{user_data_dir}'. Close the browser first."
                        )
    if os.name == "nt":
        win_lock = user_data_dir / "lockfile"
        if not win_lock.is_symlink() and win_lock.is_file():
            try:
                import msvcrt

                fd = os.open(win_lock, os.O_RDWR)
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                except OSError as exc:
                    raise BrowserProfileError(
                        f"Refusing to modify {label}: browser process holds active lockfile in '{user_data_dir}'. Close the browser first."
                    ) from exc
                finally:
                    os.close(fd)
            except BrowserProfileError:
                raise
            except OSError:
                pass


def unlink_chromium_sentinel_symlinks(
    user_data_dir: Path,
    label: str = "profile user-data",
    *,
    _skip_running_check: bool = False,
) -> None:
    """Remove Chromium's own top-level lock/version symlinks inside `user-data/` before deletion."""
    if user_data_dir.is_symlink() or not user_data_dir.is_dir():
        return
    if not _skip_running_check:
        assert_chromium_profile_not_running(user_data_dir, label=label)
    for name in CHROMIUM_USER_DATA_SENTINEL_SYMLINKS:
        cand = user_data_dir / name
        if cand.is_symlink():
            cand.unlink()


def assert_no_symlinks_recursive(
    target_dir: Path,
    label: str,
    *,
    allow_chromium_sentinels_dir: Optional[Path] = None,
    allow_chromium_sentinels_dirs: Optional[Sequence[Path]] = None,
) -> None:
    """Recursively verify `target_dir` and all nested entries contain zero unexpected symlinks."""
    _reject_symlink(target_dir, label)
    if not target_dir.exists():
        return
    allowed_dirs: set[Path] = set()
    if allow_chromium_sentinels_dir is not None:
        allowed_dirs.add(allow_chromium_sentinels_dir.resolve(strict=False))
    if allow_chromium_sentinels_dirs:
        for d in allow_chromium_sentinels_dirs:
            allowed_dirs.add(d.resolve(strict=False))
    for cur_root, dirnames, filenames in os.walk(target_dir, followlinks=False):
        cur_path = Path(cur_root)
        in_sentinel_dir = bool(allowed_dirs) and cur_path.resolve(strict=False) in allowed_dirs
        for d in dirnames:
            _reject_symlink(cur_path / d, f"{label} subdirectory")
        for f in filenames:
            if (
                in_sentinel_dir
                and f in CHROMIUM_USER_DATA_SENTINEL_SYMLINKS
                and (cur_path / f).is_symlink()
            ):
                continue
            _reject_symlink(cur_path / f, f"{label} file")


def delete_profile(name: str, profiles_dir: Optional[Path] = None) -> bool:
    """Safely delete a named profile directory and its hot-reload mirror without following symlinks."""
    slug = validate_profile_name(name)
    root = (profiles_dir or default_profiles_dir()).expanduser()
    _reject_symlink(root, "profiles directory")
    pdir = root / slug
    _reject_symlink(pdir, f"profile '{slug}' directory")
    if not pdir.exists():
        return False
    udirs = _resolve_in_vault_user_data_dirs(pdir)
    for udir in udirs:
        assert_chromium_profile_not_running(udir, label=f"profile '{slug}' user-data")
    assert_no_symlinks_recursive(
        pdir,
        f"profile '{slug}'",
        allow_chromium_sentinels_dirs=udirs,
    )
    for udir in udirs:
        unlink_chromium_sentinel_symlinks(
            udir,
            label=f"profile '{slug}' user-data",
            _skip_running_check=True,
        )
    shutil.rmtree(pdir)
    mirror = profile_hot_reload_mirror_path(slug, root)
    if not mirror.is_symlink() and mirror.exists():
        mirror.unlink()
    return True
