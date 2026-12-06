"""Named Profile Vault management (`~/.sessfork/profiles/<name>/`) with strict slug, proxy,
symlink, and 0700/0600 permission guards (zero external dependencies).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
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
MAX_PROFILE_NAME_LEN = 48
MAX_PROFILE_JSON_BYTES = 256 * 1024
ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h", "socks4", "socks4a"})
VALID_PROFILE_ENGINES = frozenset({"moli", "chrome"})

_PROFILE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_TIMEZONE_RE = re.compile(r"^[A-Za-z0-9/_+\-.]{1,64}$")
_LOCALE_RE = re.compile(r"^[A-Za-z0-9\-_]{2,32}$")
_ACCEPT_LANG_RE = re.compile(r"^[A-Za-z0-9\-_,;=.\s*]{2,128}$")
_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_BYPASS_ENTRY_RE = re.compile(r"^[A-Za-z0-9.\-_:/\*\[\]]+$")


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
                f"Profile '{slug}' has invalid engine {raw_eng!r} (expected 'moli' or 'chrome')"
            )
        else:
            data["engine"] = norm_eng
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
    clean_engine: Optional[str] = None
    if engine is not None and engine.strip():
        eng = engine.strip().lower()
        if eng not in VALID_PROFILE_ENGINES:
            raise BrowserProfileError(
                f"Invalid profile engine {engine!r}: expected one of {', '.join(sorted(VALID_PROFILE_ENGINES))}"
            )
        clean_engine = eng

    now_iso = _utc_now_iso()
    record: Dict[str, Any] = {
        "schemaVersion": PROFILE_SCHEMA_VERSION,
        "name": slug,
        "domains": norm_domains,
        "requireProxy": bool(require_proxy),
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
    """Return strictly redacted profile summary (never emits raw proxy credentials or cookies)."""
    slug = str(cfg.get("name", ""))
    raw_proxy = cfg.get("proxy")
    has_auth = False
    proxy_redacted: Optional[str] = None
    if isinstance(raw_proxy, str) and raw_proxy.strip():
        _, _, _, has_auth = _parse_proxy_parts(raw_proxy)
        proxy_redacted = redact_proxy_url(raw_proxy)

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


def delete_profile(name: str, profiles_dir: Optional[Path] = None) -> bool:
    """Safely delete a named profile directory and its hot-reload mirror without following symlinks."""
    slug = validate_profile_name(name)
    root = (profiles_dir or default_profiles_dir()).expanduser()
    _reject_symlink(root, "profiles directory")
    pdir = root / slug
    _reject_symlink(pdir, f"profile '{slug}' directory")
    if not pdir.exists():
        return False
    for entry in pdir.iterdir():
        _reject_symlink(entry, f"profile '{slug}' entry")
    shutil.rmtree(pdir)
    mirror = profile_hot_reload_mirror_path(slug, root)
    if not mirror.is_symlink() and mirror.exists():
        mirror.unlink()
    return True
