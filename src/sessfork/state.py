"""Playwright storageState file management (Cookies + LocalStorage origins) with 0600 permissions."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import ipaddress
import json
import math
import os
import re
import stat
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlparse

from sessfork.chrome import (
    BrowserProfileError,
    CookieDict,
    normalize_domain_filter,
    real_user_home,
)
from sessfork.localstorage import OriginEntry

DEFAULT_STATE_PATH = real_user_home() / ".sessfork" / "state.json"
PLAYWRIGHT_OUTPUT_DIRNAME = "playwright-output"
HOT_RELOAD_STATE_FILENAME = ".sessfork-state.json"
PROVENANCE_FILENAME = "provenance.json"
PROVENANCE_SCHEMA_VERSION = 1
MAX_TTL_SECS = 7 * 24 * 3600
_MAX_SOURCE_FP_SCOPES = 16
STATE_MAX_BYTES = 16 * 1024 * 1024
STATE_WARN_BYTES = 8 * 1024 * 1024
DEFAULT_PRUNE_MAX_LS_VALUE_BYTES = 32 * 1024
MIN_PRUNE_MAX_LS_VALUE_BYTES = 1024
_AUTH_LS_KEY_KEYWORDS = (
    "token",
    "auth",
    "jwt",
    "session",
    "csrf",
    "xsrf",
    "oauth",
    "refresh",
    "credential",
    "secret",
    "sso",
    "bearer",
    "cookie",
    "login",
    "passport",
    "oidc",
    "saml",
    "apikey",
    "api_key",
    "api-key",
    "pkce",
    "code_verifier",
    "passkey",
)

_JWT_VALUE_RE = re.compile(
    r"(?:^|[\"' \t:=,])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}"
)
_AUTH_JSON_FIELD_RE = re.compile(
    r'\\?"(?:access_?token|refresh_?token|id_?token|auth_?token|session_?token|csrf_?token|client_?secret)\\?"\s*:',
    re.IGNORECASE,
)
_AUTH_PREFIX_RE = re.compile(
    r"^\s*(?:bearer|basic)\s+[A-Za-z0-9._~+/-]{8,}",
    re.IGNORECASE,
)


def _looks_like_auth_ls_key(name: str) -> bool:
    """Return True when a LocalStorage key name resembles auth/session state (case-insensitive)."""
    low = name.strip().lower()
    if not low:
        return False
    return any(kw in low for kw in _AUTH_LS_KEY_KEYWORDS)


def _looks_like_auth_ls_value(value: str) -> bool:
    """Return True when an oversized LocalStorage value directly carries JWT/Bearer/OAuth credentials."""
    if not value:
        return False
    if _AUTH_PREFIX_RE.match(value):
        return True
    if "eyJ" in value and _JWT_VALUE_RE.search(value):
        return True
    if (
        "oken" in value
        or "OKEN" in value
        or "ecret" in value
        or "ECRET" in value
    ) and _AUTH_JSON_FIELD_RE.search(value):
        return True
    return False


def hot_reload_state_path(state_path: Path = DEFAULT_STATE_PATH) -> Path:
    """Return mirror path inside Playwright MCP `--output-dir` for zero-restart hot reload."""
    raw = state_path.expanduser()
    parent = raw.parent.resolve() if not raw.parent.is_symlink() and raw.parent.exists() else raw.parent
    return parent / PLAYWRIGHT_OUTPUT_DIRNAME / HOT_RELOAD_STATE_FILENAME


def _cookie_identity(cookie: CookieDict) -> Tuple[str, str, str]:
    return (
        str(cookie.get("domain", "")),
        str(cookie.get("path", "/")),
        str(cookie.get("name", "")),
    )


def _is_ip_or_localhost(host: str) -> bool:
    clean = host.strip().lstrip(".").rstrip(".").lower()
    if clean == "localhost":
        return True
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _origin_matches_filters(origin_url: str, filters: Sequence[str]) -> bool:
    host = (urlparse(origin_url).hostname or origin_url).lstrip(".").lower()
    for f in filters:
        if _is_ip_or_localhost(f):
            if host == f:
                return True
        elif host == f or host.endswith("." + f):
            return True
    return False


def _ttl_sidecar_path(state_path: Path) -> Path:
    raw = state_path.expanduser()
    if raw.name == HOT_RELOAD_STATE_FILENAME:
        return raw.parent / ".sessfork-ttl.json"
    return raw.parent / "ttl.json"


def provenance_sidecar_path(state_path: Path = DEFAULT_STATE_PATH) -> Path:
    """Return path to the 0600 `provenance.json` sidecar adjacent to `state_path`."""
    raw = state_path.expanduser()
    return raw.parent / PROVENANCE_FILENAME


def _sanitize_provenance_entry(raw: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """Return a strictly redacted RFC-001 §2.2.5 provenance record (never holds secrets)."""
    if not isinstance(raw, Mapping):
        return None
    provider = str(raw.get("provider", "")).strip()
    if not provider:
        return None

    def _safe_str(key: str, default: str = "") -> str:
        val = raw.get(key)
        if isinstance(val, str):
            return val.strip()[:256]
        return default

    def _safe_nonneg_int(key: str) -> int:
        val = raw.get(key, 0)
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            return 0
        if not math.isfinite(val) or val < 0:
            return 0
        return int(val)

    ttl_raw = raw.get("ttlExpiresAt")
    ttl_expires_at: Optional[int] = None
    if (
        ttl_raw is not None
        and not isinstance(ttl_raw, bool)
        and isinstance(ttl_raw, (int, float))
        and math.isfinite(ttl_raw)
        and ttl_raw > 0
    ):
        ttl_expires_at = int(ttl_raw)

    return {
        "provider": provider[:64],
        "providerVersion": _safe_str("providerVersion", ""),
        "method": _safe_str("method", ""),
        "sourceLabel": _safe_str("sourceLabel", ""),
        "syncedAt": _safe_nonneg_int("syncedAt"),
        "ttlExpiresAt": ttl_expires_at,
        "cookies": _safe_nonneg_int("cookies"),
        "httpOnlyCookies": _safe_nonneg_int("httpOnlyCookies"),
        "origins": _safe_nonneg_int("origins"),
        "localStorageKeys": _safe_nonneg_int("localStorageKeys"),
        "droppedForeignCookies": _safe_nonneg_int("droppedForeignCookies"),
        "droppedForeignOrigins": _safe_nonneg_int("droppedForeignOrigins"),
    }


def _load_raw_provenance_domains(state_path: Path) -> Dict[str, Dict[str, Any]]:
    """Load raw `domains` mapping from `provenance.json` (preserving sibling unknown fields on RMW)."""
    prov_path = provenance_sidecar_path(state_path)
    raw_bytes = _read_regular_file_nofollow(
        prov_path, label="provenance sidecar", max_bytes=1024 * 1024
    )
    if raw_bytes is None:
        return {}
    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BrowserProfileError(f"Corrupt provenance sidecar JSON in {prov_path}: {exc}") from exc
    if not isinstance(doc, dict):
        raise BrowserProfileError(f"Invalid provenance sidecar structure in {prov_path}")
    domains_raw = doc.get("domains", {})
    if not isinstance(domains_raw, dict):
        raise BrowserProfileError(f"Invalid provenance domains mapping in {prov_path}")
    out: Dict[str, Dict[str, Any]] = {}
    for dom, entry in domains_raw.items():
        if not isinstance(dom, str) or not isinstance(entry, dict):
            continue
        clean_dom = dom.strip().lstrip(".").rstrip(".").lower()
        if clean_dom:
            out[clean_dom] = dict(entry)
    return out


def load_provenance(state_path: Path = DEFAULT_STATE_PATH) -> Dict[str, Any]:
    """Load `provenance.json` sidecar (fail-closed on symlinks or corrupt JSON)."""
    raw_domains = _load_raw_provenance_domains(state_path)
    cleaned: Dict[str, Dict[str, Any]] = {}
    for clean_dom, entry in raw_domains.items():
        sanitized = _sanitize_provenance_entry(entry)
        if sanitized is not None:
            cleaned[clean_dom] = sanitized
    return {
        "schemaVersion": PROVENANCE_SCHEMA_VERSION,
        "domains": dict(sorted(cleaned.items())),
    }


def _write_provenance_unlocked(
    domains_map: Mapping[str, Mapping[str, Any]],
    state_path: Path,
    *,
    preserve_unknown: bool = False,
) -> Optional[Path]:
    prov_path = provenance_sidecar_path(state_path)
    if prov_path.is_symlink() or prov_path.parent.is_symlink():
        raise BrowserProfileError(f"Refusing symlinked provenance sidecar: {prov_path}")
    cleaned: Dict[str, Dict[str, Any]] = {}
    for dom, entry in domains_map.items():
        clean_dom = str(dom).strip().lstrip(".").rstrip(".").lower()
        if not clean_dom or not isinstance(entry, Mapping):
            continue
        sanitized = _sanitize_provenance_entry(entry)
        if sanitized is not None:
            if preserve_unknown:
                merged_entry = dict(entry)
                merged_entry.update(sanitized)
                cleaned[clean_dom] = merged_entry
            else:
                cleaned[clean_dom] = sanitized
    if not cleaned:
        if prov_path.exists():
            try:
                prov_path.unlink()
            except FileNotFoundError:
                pass
        return None
    payload = (
        json.dumps(
            {
                "schemaVersion": PROVENANCE_SCHEMA_VERSION,
                "domains": dict(sorted(cleaned.items())),
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n"
    )
    return _write_json_0600(payload, prov_path, label="provenance sidecar")


def _preflight_provenance_unlocked(state_path: Path, *, require_readable: bool) -> None:
    """Fail closed on symlinked (and optionally unreadable/corrupt) `provenance.json` before mutating `state.json`."""
    prov_path = provenance_sidecar_path(state_path)
    if prov_path.is_symlink() or prov_path.parent.is_symlink():
        raise BrowserProfileError(f"Refusing symlinked provenance sidecar: {prov_path}")
    if require_readable and prov_path.exists():
        _load_raw_provenance_domains(state_path)


def _upsert_provenance_unlocked(
    entries: Mapping[str, Mapping[str, Any]],
    state_path: Path,
    *,
    replace_all: bool = False,
) -> Optional[Path]:
    merged: Dict[str, Dict[str, Any]] = {}
    if not replace_all:
        merged.update(_load_raw_provenance_domains(state_path))
    for dom, entry in entries.items():
        clean_dom = str(dom).strip().lstrip(".").rstrip(".").lower()
        if not clean_dom:
            continue
        sanitized = _sanitize_provenance_entry(entry)
        if sanitized is not None:
            merged[clean_dom] = sanitized
    return _write_provenance_unlocked(merged, state_path, preserve_unknown=True)


def upsert_provenance(
    entries: Mapping[str, Mapping[str, Any]],
    state_path: Path = DEFAULT_STATE_PATH,
    *,
    replace_all: bool = False,
) -> Optional[Path]:
    """Atomically upsert domain provenance records in `provenance.json` (0600) under state lock."""
    with _exclusive_state_lock(state_path):
        return _upsert_provenance_unlocked(entries, state_path, replace_all=replace_all)


def _remove_provenance_domains_unlocked(
    domains_to_clear: Optional[Sequence[str]],
    state_path: Path,
) -> None:
    prov_path = provenance_sidecar_path(state_path)
    if prov_path.is_symlink() or prov_path.parent.is_symlink():
        raise BrowserProfileError(f"Refusing symlinked provenance sidecar: {prov_path}")
    if not prov_path.exists():
        return
    if not domains_to_clear:
        try:
            prov_path.unlink()
        except FileNotFoundError:
            pass
        return
    existing = _load_raw_provenance_domains(state_path)
    kept = {
        dom: entry
        for dom, entry in existing.items()
        if not _origin_matches_filters(dom, domains_to_clear)
    }
    if len(kept) != len(existing):
        _write_provenance_unlocked(kept, state_path, preserve_unknown=True)


def clear_provenance(
    domains: Optional[Iterable[str]] = None,
    state_path: Path = DEFAULT_STATE_PATH,
) -> None:
    """Remove matching domain entries (or all entries if `domains` is None/empty) from `provenance.json`."""
    raw_domains = None if domains is None else list(domains)
    filters = [] if raw_domains is None else [normalize_domain_filter(d) for d in raw_domains]
    with _exclusive_state_lock(state_path):
        _remove_provenance_domains_unlocked(filters or None, state_path)


def _match_provenance_entry(
    domain: str,
    prov_domains: Mapping[str, Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Find the most specific provenance entry matching `domain` (exact match, then longest parent)."""
    clean = domain.strip().lstrip(".").rstrip(".").lower()
    if not clean or not prov_domains:
        return None
    exact = prov_domains.get(clean)
    if exact is not None:
        return exact
    best_dom = ""
    best_entry: Optional[Dict[str, Any]] = None
    for pdom, entry in prov_domains.items():
        if _origin_matches_filters(clean, [pdom]) and len(pdom) > len(best_dom):
            best_dom = pdom
            best_entry = entry
    return best_entry


def _write_ttl_domains_unlocked(
    domains_exp: Mapping[str, int],
    state_path: Path,
    mirror_path: Optional[Path] = None,
) -> None:
    """Merge and atomically write TTL expirations to `ttl.json` and its hot-reload mirror."""
    targets = [state_path.expanduser()]
    mirror = (
        mirror_path.expanduser()
        if mirror_path is not None
        else targets[0].parent / PLAYWRIGHT_OUTPUT_DIRNAME / HOT_RELOAD_STATE_FILENAME
    )
    if mirror != targets[0]:
        targets.append(mirror)

    now = time.time()
    for st_p in targets:
        ttl_p = _ttl_sidecar_path(st_p)
        if ttl_p.is_symlink() or ttl_p.parent.is_symlink():
            raise BrowserProfileError(f"Refusing symlinked TTL sidecar: {ttl_p}")
        merged: Dict[str, int] = {}
        if ttl_p.exists():
            for dom, exp in _load_ttl_domains(st_p).items():
                if exp > now:
                    merged[dom] = int(exp)
        for dom, exp in domains_exp.items():
            clean = str(dom).strip().lstrip(".").rstrip(".").lower()
            if clean and int(exp) > 0:
                merged[clean] = int(exp)
        if not merged:
            if ttl_p.exists():
                ttl_p.unlink()
        else:
            _write_json_0600(
                json.dumps({"domains": dict(sorted(merged.items()))}, indent=2) + "\n",
                ttl_p,
                label="TTL sidecar",
            )


def _prune_provenance_unlocked(
    remaining_state: Dict[str, Any],
    state_path: Path,
    expired_ttl_domains: Optional[Sequence[str]] = None,
) -> None:
    """Remove provenance entries whose domains expired or have 0 cookies and 0 origins left."""
    prov_path = provenance_sidecar_path(state_path)
    if prov_path.is_symlink() or prov_path.parent.is_symlink():
        raise BrowserProfileError(f"Refusing symlinked provenance sidecar: {prov_path}")
    if not prov_path.exists():
        return
    existing = _load_raw_provenance_domains(state_path)
    if not existing:
        return
    expired_set = set(expired_ttl_domains or ())
    cookies = remaining_state.get("cookies", [])
    origins = remaining_state.get("origins", [])
    kept: Dict[str, Dict[str, Any]] = {}
    changed = False
    for dom, entry in existing.items():
        if dom in expired_set or (expired_set and _origin_matches_filters(dom, list(expired_set))):
            changed = True
            continue
        matched_cookies = [
            c for c in cookies if _origin_matches_filters(str(c.get("domain", "")), [dom])
        ]
        matched_origins = [
            o for o in origins if _origin_matches_filters(str(o.get("origin", "")), [dom])
        ]
        if not matched_cookies and not matched_origins:
            changed = True
            continue
        updated = dict(entry)
        updated["cookies"] = len(matched_cookies)
        updated["httpOnlyCookies"] = sum(1 for c in matched_cookies if c.get("httpOnly"))
        updated["origins"] = len(matched_origins)
        updated["localStorageKeys"] = sum(
            len(o.get("localStorage", []))
            for o in matched_origins
            if isinstance(o.get("localStorage"), list)
        )
        if updated != entry:
            changed = True
        kept[dom] = updated
    if changed:
        _write_provenance_unlocked(kept, state_path, preserve_unknown=True)


def _read_regular_file_nofollow(
    path: Path,
    *,
    label: str = "state",
    max_bytes: int = 16 * 1024 * 1024,
) -> Optional[bytes]:
    raw = path.expanduser()
    if raw.parent.is_symlink() or raw.is_symlink():
        raise BrowserProfileError(f"Refusing to read symlinked {label} file: {raw}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(raw), flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == getattr(errno, "ELOOP", -1):
            raise BrowserProfileError(f"Refusing to read symlinked {label} file: {raw}") from exc
        raise BrowserProfileError(f"Failed to read {label} file {raw}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BrowserProfileError(f"Refusing non-regular {label} file: {raw}")
        if st.st_size > max_bytes:
            raise BrowserProfileError(f"{label.capitalize()} file exceeds {max_bytes} byte limit: {raw}")
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise BrowserProfileError(f"{label.capitalize()} file exceeds {max_bytes} byte limit: {raw}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _load_ttl_domains(state_path: Path) -> Dict[str, float]:
    ttl_path = _ttl_sidecar_path(state_path)
    raw_bytes = _read_regular_file_nofollow(ttl_path, label="TTL sidecar", max_bytes=256 * 1024)
    if raw_bytes is None:
        return {}
    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BrowserProfileError(f"Corrupt TTL sidecar JSON in {ttl_path}: {exc}") from exc
    if not isinstance(doc, dict):
        raise BrowserProfileError(f"Invalid TTL sidecar structure in {ttl_path}")
    domains_raw = doc.get("domains", {})
    if not isinstance(domains_raw, dict):
        raise BrowserProfileError(f"Invalid TTL domains mapping in {ttl_path}")
    out: Dict[str, float] = {}
    for k, v in domains_raw.items():
        if isinstance(k, str) and isinstance(v, (int, float)) and v > 0:
            clean = k.strip().lstrip(".").lower()
            if clean:
                out[clean] = float(v)
    return out


def _remove_ttl_domains_unlocked(
    domains_to_clear: Optional[Sequence[str]],
    state_path: Path,
    mirror_path: Optional[Path] = None,
) -> None:
    targets = [state_path.expanduser()]
    mirror = (
        mirror_path.expanduser()
        if mirror_path is not None
        else targets[0].parent / PLAYWRIGHT_OUTPUT_DIRNAME / HOT_RELOAD_STATE_FILENAME
    )
    if mirror != targets[0]:
        targets.append(mirror)

    for st_p in targets:
        ttl_p = _ttl_sidecar_path(st_p)
        if ttl_p.is_symlink() or ttl_p.parent.is_symlink():
            raise BrowserProfileError(f"Refusing symlinked TTL sidecar: {ttl_p}")
        if not ttl_p.exists():
            continue
        if not domains_to_clear:
            ttl_p.unlink()
            continue
        existing = _load_ttl_domains(st_p)
        kept = {
            dom: exp
            for dom, exp in existing.items()
            if not _origin_matches_filters(dom, domains_to_clear)
        }
        if not kept:
            ttl_p.unlink()
        elif len(kept) != len(existing):
            _write_json_0600(
                json.dumps({"domains": dict(sorted(kept.items()))}, indent=2) + "\n",
                ttl_p,
                label="TTL sidecar",
            )


def _ensure_private_target(raw_path: Path, label: str = "state") -> Path:
    """Reject symlinks BEFORE `.resolve()`, enforce user ownership and strict 0700 parent dir."""
    raw = raw_path.expanduser()
    if raw.is_symlink():
        raise BrowserProfileError(f"Refusing to use symlinked {label} file: {raw}")
    if raw.parent.is_symlink():
        raise BrowserProfileError(f"Refusing to use symlinked {label} directory: {raw.parent}")
    raw.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    dir_st = os.lstat(raw.parent)
    if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
        raise BrowserProfileError(f"{label.capitalize()} parent is not a regular directory: {raw.parent}")
    if hasattr(os, "getuid") and dir_st.st_uid != os.getuid():
        raise BrowserProfileError(f"{label.capitalize()} directory is not owned by current user: {raw.parent}")
    if stat.S_IMODE(dir_st.st_mode) != 0o700:
        os.chmod(raw.parent, 0o700)
        dir_st = os.lstat(raw.parent)
    if stat.S_IMODE(dir_st.st_mode) & 0o077:
        raise BrowserProfileError(f"{label.capitalize()} directory has unsafe group/other permissions: {raw.parent}")
    return raw.parent.resolve() / raw.name


def load_storage_state(
    state_path: Path = DEFAULT_STATE_PATH,
    *,
    max_bytes: int = STATE_MAX_BYTES,
) -> Dict[str, Any]:
    """Load an existing Playwright storageState JSON (fail-closed on corruption or symlinks)."""
    path = state_path.expanduser()
    raw_bytes = _read_regular_file_nofollow(path, label="state", max_bytes=max_bytes)
    if raw_bytes is None:
        return {"cookies": [], "origins": []}
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise BrowserProfileError(f"Invalid UTF-8 in state file {path} at byte {exc.start}") from exc
    except json.JSONDecodeError as exc:
        raise BrowserProfileError(
            f"Corrupt storage state JSON in {path} (line {exc.lineno}, column {exc.colno})"
        ) from exc
    if not isinstance(data, dict):
        raise BrowserProfileError(f"Invalid storage state structure in {path}: expected JSON object")
    cookies = data.get("cookies", [])
    origins = data.get("origins", [])
    if not isinstance(cookies, list) or not isinstance(origins, list):
        raise BrowserProfileError(
            f"Invalid storage state structure in {path}: 'cookies' and 'origins' must be arrays"
        )

    ttls = _load_ttl_domains(path)
    if ttls:
        now = time.time()
        expired = [dom for dom, exp in ttls.items() if exp <= now]
        if expired:
            cookies = [
                c
                for c in cookies
                if not _origin_matches_filters(str(c.get("domain", "")), expired)
            ]
            origins = [
                o
                for o in origins
                if not _origin_matches_filters(str(o.get("origin", "")), expired)
            ]

    return {"cookies": cookies, "origins": origins}


def _write_bytes_0600(payload_bytes: bytes, target: Path, label: str = "state") -> Path:
    safe_target = _ensure_private_target(target, label=label)

    # Content-identical 0600 write elision: if `safe_target` already exists as a regular
    # user-owned 0600 file with byte-for-byte identical content, skip `mkstemp` + `os.replace`
    # so mtime/inode stay stable and downstream MCP watchers avoid spurious hot-reloads.
    try:
        st = os.lstat(safe_target)
    except FileNotFoundError:
        st = None
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise BrowserProfileError(f"Refusing to use symlinked {label} file: {safe_target}")
        if (
            stat.S_ISREG(st.st_mode)
            and (not hasattr(os, "getuid") or st.st_uid == os.getuid())
            and stat.S_IMODE(st.st_mode) == 0o600
            and st.st_size == len(payload_bytes)
        ):
            existing_bytes = _read_regular_file_nofollow(
                safe_target,
                label=label,
                max_bytes=max(16 * 1024 * 1024, len(payload_bytes)),
            )
            if existing_bytes == payload_bytes:
                return safe_target

    fd, tmp_name = tempfile.mkstemp(prefix=".state_", suffix=".tmp", dir=str(safe_target.parent))
    fd_owned = True
    try:
        os.fchmod(fd, 0o600)
        fd_owned = False
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload_bytes)
        os.replace(tmp_name, safe_target)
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
    return safe_target


def _write_json_0600(payload: str, target: Path, label: str = "state") -> Path:
    return _write_bytes_0600(payload.encode("utf-8"), target, label=label)


def _source_fp_sidecar_path(state_path: Path) -> Path:
    raw = state_path.expanduser()
    return raw.parent / f".{raw.name}.src-fp.json"


def _remove_source_fp_sidecar_unlocked(state_path: Path) -> None:
    fp_path = _source_fp_sidecar_path(state_path)
    if fp_path.is_symlink() or fp_path.parent.is_symlink():
        raise BrowserProfileError(f"Refusing symlinked source fingerprint sidecar: {fp_path}")
    if fp_path.exists():
        try:
            fp_path.unlink()
        except FileNotFoundError:
            pass


def build_fork_scope_key(
    *,
    all_domains: bool,
    browser: str,
    profile_label: str,
    include_cookies: bool,
    include_local_storage: bool,
    domains: Sequence[str],
) -> str:
    return json.dumps(
        {
            "all": bool(all_domains),
            "b": str(browser),
            "c": bool(include_cookies),
            "d": [] if all_domains else sorted(set(domains)),
            "ls": bool(include_local_storage),
            "p": str(profile_label),
        },
        separators=(",", ":"),
        sort_keys=True,
    )


def _is_strict_0600_regular_file(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    return (
        stat.S_ISREG(st.st_mode)
        and (not hasattr(os, "getuid") or st.st_uid == os.getuid())
        and stat.S_IMODE(st.st_mode) == 0o600
    )


def try_short_circuit_unchanged_fork(
    *,
    scope_key: str,
    source_fp: str,
    state_path: Path = DEFAULT_STATE_PATH,
    mirror_path: Optional[Path] = None,
) -> Optional[tuple[Path, int, int, int, int]]:
    """Return cached fork result when browser source files and 0600 state/mirror digests match."""
    if not scope_key or not source_fp:
        return None

    with _exclusive_state_lock(state_path):
        safe_state = _ensure_private_target(state_path, label="state")
        effective_mirror = (
            mirror_path.expanduser()
            if mirror_path is not None
            else safe_state.parent / PLAYWRIGHT_OUTPUT_DIRNAME / HOT_RELOAD_STATE_FILENAME
        )
        safe_mirror = (
            _ensure_private_target(effective_mirror, label="hot-reload mirror")
            if effective_mirror != safe_state
            else safe_state
        )

        if not _is_strict_0600_regular_file(safe_state) or not _is_strict_0600_regular_file(
            safe_mirror
        ):
            return None

        fp_path = _source_fp_sidecar_path(state_path)
        raw_fp = _read_regular_file_nofollow(
            fp_path, label="source fingerprint sidecar", max_bytes=256 * 1024
        )
        if raw_fp is None:
            return None
        try:
            fp_doc = json.loads(raw_fp.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        if not isinstance(fp_doc, dict):
            return None
        scopes = fp_doc.get("scopes")
        if not isinstance(scopes, dict):
            return None
        entry = scopes.get(scope_key)
        if not isinstance(entry, dict) or entry.get("source_fp") != source_fp:
            return None
        expected_sha = entry.get("state_sha256")
        if not isinstance(expected_sha, str) or len(expected_sha) != 64:
            return None

        state_bytes = _read_regular_file_nofollow(
            safe_state, label="state", max_bytes=16 * 1024 * 1024
        )
        if state_bytes is None:
            return None
        if safe_mirror != safe_state:
            mirror_bytes = _read_regular_file_nofollow(
                safe_mirror, label="hot-reload mirror", max_bytes=16 * 1024 * 1024
            )
            if mirror_bytes != state_bytes:
                return None

        if hashlib.sha256(state_bytes).hexdigest() != expected_sha:
            return None

        now = time.time()
        ttls = _load_ttl_domains(state_path)
        if any(exp <= now for exp in ttls.values()):
            return None

        try:
            state_doc = json.loads(state_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        if not isinstance(state_doc, dict):
            return None
        cookies = state_doc.get("cookies")
        origins = state_doc.get("origins")
        if not isinstance(cookies, list) or not isinstance(origins, list):
            return None
        for ck in cookies:
            if not isinstance(ck, dict):
                return None
            exp = ck.get("expires", -1)
            if isinstance(exp, (int, float)) and exp != -1 and exp <= now:
                return None

        up_c = entry.get("upserted_cookies")
        up_ls = entry.get("upserted_ls_keys")
        if not isinstance(up_c, int) or not isinstance(up_ls, int):
            return None
        return safe_state, up_c, len(cookies), up_ls, len(origins)


def record_source_fingerprint_cache(
    *,
    scope_key: str,
    source_fp: str,
    upserted_cookies: int,
    upserted_ls_keys: int,
    state_path: Path = DEFAULT_STATE_PATH,
) -> None:
    """Persist 0600 source-fingerprint sidecar bound to the current `state.json` SHA-256."""
    if not scope_key or not source_fp:
        return
    with _exclusive_state_lock(state_path):
        safe_state = _ensure_private_target(state_path, label="state")
        state_bytes = _read_regular_file_nofollow(
            safe_state, label="state", max_bytes=16 * 1024 * 1024
        )
        if state_bytes is None:
            return
        state_sha = hashlib.sha256(state_bytes).hexdigest()
        fp_path = _source_fp_sidecar_path(state_path)

        kept_scopes: Dict[str, Any] = {}
        raw_existing = _read_regular_file_nofollow(
            fp_path, label="source fingerprint sidecar", max_bytes=256 * 1024
        )
        if raw_existing is not None:
            try:
                prev_doc = json.loads(raw_existing.decode("utf-8"))
                prev_scopes = prev_doc.get("scopes", {}) if isinstance(prev_doc, dict) else {}
                if isinstance(prev_scopes, dict):
                    for k, v in prev_scopes.items():
                        if (
                            isinstance(k, str)
                            and isinstance(v, dict)
                            and v.get("state_sha256") == state_sha
                            and k != scope_key
                        ):
                            kept_scopes[k] = v
            except (UnicodeDecodeError, json.JSONDecodeError):
                kept_scopes = {}

        while len(kept_scopes) >= _MAX_SOURCE_FP_SCOPES:
            oldest_key = next(iter(kept_scopes))
            kept_scopes.pop(oldest_key, None)

        kept_scopes[scope_key] = {
            "source_fp": source_fp,
            "state_sha256": state_sha,
            "upserted_cookies": int(upserted_cookies),
            "upserted_ls_keys": int(upserted_ls_keys),
        }
        payload = (
            json.dumps({"v": 1, "scopes": kept_scopes}, separators=(",", ":"), sort_keys=True)
            + "\n"
        ).encode("utf-8")
        _write_bytes_0600(payload, fp_path, label="source fingerprint sidecar")


def _state_lock_path(target: Path) -> Path:
    return target.parent / f".{target.name}.lock"


@contextlib.contextmanager
def _exclusive_state_lock(state_path: Path) -> Iterator[None]:
    """Serialize read-modify-write cycles across concurrent processes and threads."""
    target = _ensure_private_target(state_path, label="state")
    lock_path = _state_lock_path(target)
    if lock_path.is_symlink():
        raise BrowserProfileError(f"Refusing to use symlinked state lock file: {lock_path}")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(lock_path), flags, 0o600)
    try:
        lock_st = os.fstat(fd)
        if not stat.S_ISREG(lock_st.st_mode):
            raise BrowserProfileError(f"Refusing non-regular state lock file: {lock_path}")
        if hasattr(os, "getuid") and lock_st.st_uid != os.getuid():
            raise BrowserProfileError(f"State lock file is not owned by current user: {lock_path}")
        if stat.S_IMODE(lock_st.st_mode) != 0o600:
            os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _serialize_state_bytes(state: Dict[str, Any]) -> bytes:
    return (json.dumps(state, ensure_ascii=False, separators=(",", ":")) + "\n").encode(
        "utf-8"
    )


def _save_storage_state_unlocked(
    state: Dict[str, Any],
    state_path: Path = DEFAULT_STATE_PATH,
    mirror_path: Optional[Path] = None,
) -> Path:
    payload_bytes = _serialize_state_bytes(state)
    saved = _write_bytes_0600(payload_bytes, state_path, label="state")
    mirror = (
        mirror_path.expanduser()
        if mirror_path is not None
        else saved.parent / PLAYWRIGHT_OUTPUT_DIRNAME / HOT_RELOAD_STATE_FILENAME
    )
    if mirror != saved:
        _write_bytes_0600(payload_bytes, mirror, label="hot-reload mirror")
    return saved


def save_storage_state_atomic(
    state: Dict[str, Any],
    state_path: Path = DEFAULT_STATE_PATH,
    mirror_path: Optional[Path] = None,
) -> Path:
    """Atomically write storageState JSON (and its Playwright --output-dir mirror) with 0600 mode."""
    with _exclusive_state_lock(state_path):
        return _save_storage_state_unlocked(state, state_path, mirror_path=mirror_path)


def upsert_session_state(
    new_cookies: Optional[Iterable[CookieDict]],
    new_origins: Optional[Iterable[OriginEntry]] = None,
    refreshed_domains: Optional[Iterable[str]] = None,
    state_path: Path = DEFAULT_STATE_PATH,
    replace_all: bool = False,
    mirror_path: Optional[Path] = None,
    ttl_secs: Optional[int] = None,
    provenance: Optional[Mapping[str, Mapping[str, Any]]] = None,
) -> tuple[Path, int, int, int, int]:
    """Merge cookies and LocalStorage origins into Playwright storageState.

    For `refreshed_domains`, any previously saved cookie or LocalStorage origin matching those
    domains is replaced with the fresh snapshot so logged-out sessions never linger.

    When `ttl_secs > 0` (<= MAX_TTL_SECS), incoming cookies have their `expires` clamped to
    `min(existing_expires, now + ttl_secs)` and matching domains are recorded in `ttl.json`.
    When `provenance` is provided, domain provenance metadata is atomically updated in sibling
    `provenance.json` (0600) without ever polluting `state.json`.

    Returns `(saved_path, upserted_cookies, total_cookies, upserted_ls_keys, total_origins)`.
    """
    if ttl_secs is not None:
        if isinstance(ttl_secs, bool) or not isinstance(ttl_secs, int) or not (0 <= ttl_secs <= MAX_TTL_SECS):
            raise ValueError(f"ttl_secs must be an integer between 0 and {MAX_TTL_SECS}")

    new_cookies_list = None if new_cookies is None else list(new_cookies)
    new_origins_list = None if new_origins is None else list(new_origins)
    norm_refreshed = [normalize_domain_filter(d) for d in (refreshed_domains or [])]

    with _exclusive_state_lock(state_path):
        now = time.time()
        ttl_deadline: Optional[int] = int(now) + ttl_secs if (ttl_secs is not None and ttl_secs > 0) else None
        existing = {"cookies": [], "origins": []} if replace_all else load_storage_state(state_path)

        # 1. Merge & prune expired or logged-out cookies for refreshed domains
        merged_cookies: Dict[Tuple[str, str, str], CookieDict] = {}
        for item in existing["cookies"]:
            exp = item.get("expires", -1)
            if isinstance(exp, (int, float)) and exp != -1 and exp <= now:
                continue
            if (
                new_cookies_list is not None
                and norm_refreshed
                and _origin_matches_filters(str(item.get("domain", "")), norm_refreshed)
            ):
                continue
            merged_cookies[_cookie_identity(item)] = item

        upserted_cookies = 0
        if new_cookies_list is not None:
            for item in new_cookies_list:
                cookie_item = dict(item)
                if ttl_deadline is not None:
                    raw_exp = cookie_item.get("expires", -1)
                    if (
                        isinstance(raw_exp, (int, float))
                        and not isinstance(raw_exp, bool)
                        and math.isfinite(raw_exp)
                        and raw_exp > 0
                        and raw_exp < ttl_deadline
                    ):
                        cookie_item["expires"] = raw_exp
                    else:
                        cookie_item["expires"] = float(ttl_deadline)
                merged_cookies[_cookie_identity(cookie_item)] = cookie_item
                upserted_cookies += 1

        sorted_cookies = sorted(
            merged_cookies.values(),
            key=lambda c: (str(c.get("domain", "")), str(c.get("name", ""))),
        )

        # 2. Merge LocalStorage origins
        merged_origins: Dict[str, List[Dict[str, str]]] = {}

        for entry in existing.get("origins", []):
            if not isinstance(entry, dict):
                continue
            origin_url = str(entry.get("origin", "")).strip()
            ls_items = entry.get("localStorage")
            if not origin_url or not isinstance(ls_items, list):
                continue
            # If we are refreshing this domain's LocalStorage, drop old snapshot first
            # so keys removed via localStorage.removeItem() in Chrome are also removed here.
            if new_origins_list is not None and norm_refreshed and _origin_matches_filters(origin_url, norm_refreshed):
                continue
            merged_origins[origin_url] = ls_items

        upserted_ls_keys = 0
        if new_origins_list is not None:
            for entry in new_origins_list:
                origin_url = str(entry.get("origin", "")).strip()
                ls_items = entry.get("localStorage", [])
                if not origin_url or not isinstance(ls_items, list):
                    continue
                if ls_items:
                    merged_origins[origin_url] = ls_items
                    upserted_ls_keys += len(ls_items)
                else:
                    merged_origins.pop(origin_url, None)

        sorted_origins: List[OriginEntry] = [
            {"origin": orig, "localStorage": merged_origins[orig]}
            for orig in sorted(merged_origins.keys())
            if merged_origins[orig]
        ]

        out_state = {
            "cookies": sorted_cookies,
            "origins": sorted_origins,
        }
        if provenance is not None:
            _preflight_provenance_unlocked(state_path, require_readable=not replace_all)
        elif replace_all:
            _preflight_provenance_unlocked(state_path, require_readable=False)
        saved = _save_storage_state_unlocked(out_state, state_path, mirror_path=mirror_path)
        if replace_all:
            _remove_ttl_domains_unlocked(None, state_path, mirror_path=mirror_path)
            _remove_source_fp_sidecar_unlocked(state_path)
        elif norm_refreshed:
            _remove_ttl_domains_unlocked(norm_refreshed, state_path, mirror_path=mirror_path)

        if ttl_deadline is not None:
            ttl_target_domains = list(norm_refreshed)
            if not ttl_target_domains and (new_cookies_list or new_origins_list):
                derived_ttl_domains: set[str] = set()
                for item in new_cookies_list or []:
                    raw_dom = str(item.get("domain", "")).strip().lstrip(".").lower()
                    if raw_dom:
                        try:
                            derived_ttl_domains.add(normalize_domain_filter(raw_dom))
                        except ValueError:
                            pass
                for entry in new_origins_list or []:
                    if not isinstance(entry, dict):
                        continue
                    host = (urlparse(str(entry.get("origin", "")).strip()).hostname or "").lstrip(".").lower()
                    if host:
                        try:
                            derived_ttl_domains.add(normalize_domain_filter(host))
                        except ValueError:
                            pass
                ttl_target_domains = sorted(derived_ttl_domains)
            if ttl_target_domains:
                _write_ttl_domains_unlocked(
                    {dom: ttl_deadline for dom in ttl_target_domains},
                    state_path,
                    mirror_path=mirror_path,
                )

        if provenance is not None:
            _upsert_provenance_unlocked(provenance, state_path, replace_all=replace_all)
        elif replace_all:
            _remove_provenance_domains_unlocked(None, state_path)

        return saved, upserted_cookies, len(sorted_cookies), upserted_ls_keys, len(sorted_origins)


def upsert_cookies(
    new_cookies: Iterable[CookieDict],
    state_path: Path = DEFAULT_STATE_PATH,
    replace_all: bool = False,
) -> tuple[Path, int, int]:
    """Backward-compatible helper merging cookies while preserving existing origins."""
    saved, up_c, tot_c, _, _ = upsert_session_state(
        new_cookies=new_cookies,
        new_origins=None,
        state_path=state_path,
        replace_all=replace_all,
    )
    return saved, up_c, tot_c


def clear_state(
    domains: Optional[Iterable[str]] = None,
    state_path: Path = DEFAULT_STATE_PATH,
    mirror_path: Optional[Path] = None,
) -> tuple[int, int, int, int]:
    """Remove cookies AND LocalStorage origins matching `domains` (or all if `domains` is None/empty).

    Rejects empty/whitespace strings inside `domains` so `sessfork --clear ""` never wipes all state.
    Returns `(removed_cookies, remaining_cookies, removed_origins, remaining_origins)`.
    """
    raw_domains = None if domains is None else list(domains)
    filters = [] if raw_domains is None else [normalize_domain_filter(d) for d in raw_domains]
    with _exclusive_state_lock(state_path):
        if not filters:
            # Explicit full wipe (`--clear` without domains) resets even a corrupt non-symlink state.
            path_obj = state_path.expanduser()
            if path_obj.is_symlink() or path_obj.parent.is_symlink():
                raise BrowserProfileError(f"Refusing to clear symlinked state file: {path_obj}")
            _preflight_provenance_unlocked(state_path, require_readable=False)
            before_cookies = 0
            before_origins = 0
            if path_obj.is_file():
                try:
                    prev = load_storage_state(state_path)
                    before_cookies = len(prev["cookies"])
                    before_origins = len(prev["origins"])
                except BrowserProfileError:
                    pass
            state = {"cookies": [], "origins": []}
            _save_storage_state_unlocked(state, state_path, mirror_path=mirror_path)
            _remove_ttl_domains_unlocked(None, state_path, mirror_path=mirror_path)
            _remove_provenance_domains_unlocked(None, state_path)
            _remove_source_fp_sidecar_unlocked(state_path)
            return (before_cookies, 0, before_origins, 0)

        _preflight_provenance_unlocked(state_path, require_readable=True)
        state = load_storage_state(state_path)
        before_cookies = len(state["cookies"])
        before_origins = len(state["origins"])
        state["cookies"] = [
            item
            for item in state["cookies"]
            if not _origin_matches_filters(str(item.get("domain", "")), filters)
        ]
        state["origins"] = [
            entry
            for entry in state["origins"]
            if not _origin_matches_filters(str(entry.get("origin", "")), filters)
        ]

        _save_storage_state_unlocked(state, state_path, mirror_path=mirror_path)
        _remove_ttl_domains_unlocked(filters, state_path, mirror_path=mirror_path)
        _remove_provenance_domains_unlocked(filters, state_path)
        _remove_source_fp_sidecar_unlocked(state_path)
        rem_cookies = len(state["cookies"])
        rem_origins = len(state["origins"])
        return (
            before_cookies - rem_cookies,
            rem_cookies,
            before_origins - rem_origins,
            rem_origins,
        )


def clear_cookies(
    domains: Optional[Iterable[str]] = None,
    state_path: Path = DEFAULT_STATE_PATH,
) -> tuple[int, int]:
    """Backward-compatible wrapper returning `(removed_cookies, remaining_cookies)`."""
    rem_c, left_c, _, _ = clear_state(domains=domains, state_path=state_path)
    return rem_c, left_c


def list_state_domains(state_path: Path = DEFAULT_STATE_PATH) -> List[str]:
    """Return deduplicated top-level domains currently stored in `state.json`."""
    state = load_storage_state(state_path)
    candidates: set[str] = set()

    for item in state.get("cookies", []):
        if not isinstance(item, dict):
            continue
        raw_dom = str(item.get("domain", "")).strip()
        if not raw_dom:
            continue
        try:
            norm = normalize_domain_filter(raw_dom)
        except BrowserProfileError:
            continue
        if norm:
            candidates.add(norm)

    for entry in state.get("origins", []):
        if not isinstance(entry, dict):
            continue
        raw_orig = str(entry.get("origin", "")).strip()
        if not raw_orig:
            continue
        try:
            norm = normalize_domain_filter(raw_orig)
        except BrowserProfileError:
            continue
        if norm:
            candidates.add(norm)

    collapsed: List[str] = []
    for dom in sorted(candidates, key=lambda d: (d.count("."), len(d), d)):
        if any(dom == parent or dom.endswith("." + parent) for parent in collapsed):
            continue
        collapsed.append(dom)
    return sorted(collapsed)


def prune_state(
    state_path: Path = DEFAULT_STATE_PATH,
    *,
    max_ls_value_bytes: int = DEFAULT_PRUNE_MAX_LS_VALUE_BYTES,
    domains: Optional[Iterable[str]] = None,
    dry_run: bool = False,
    include_auth_keys: bool = False,
    mirror_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Prune expired cookies and oversized non-auth LocalStorage cache blobs safely.

    By default, oversized keys whose names match common auth/token/session keywords are preserved
    so pruning large frontend bundle caches never invalidates logins. Fails closed on symlinks or
    corrupt JSON.
    """
    if (
        isinstance(max_ls_value_bytes, bool)
        or not isinstance(max_ls_value_bytes, int)
        or max_ls_value_bytes < MIN_PRUNE_MAX_LS_VALUE_BYTES
    ):
        raise ValueError(
            f"max_ls_value_bytes must be an integer >= {MIN_PRUNE_MAX_LS_VALUE_BYTES}"
        )

    raw_domains = None if domains is None else list(domains)
    filters = [normalize_domain_filter(d) for d in raw_domains] if raw_domains else None

    raw_path = state_path.expanduser()
    if raw_path.is_symlink() or raw_path.parent.is_symlink():
        raise BrowserProfileError(f"Refusing to prune symlinked state file: {raw_path}")

    with _exclusive_state_lock(state_path):
        if not raw_path.is_file():
            return {
                "exists": False,
                "path": str(raw_path),
                "dry_run": bool(dry_run),
                "max_ls_value_bytes": max_ls_value_bytes,
                "before_bytes": 0,
                "after_bytes": 0,
                "saved_bytes": 0,
                "removed_expired_cookies": 0,
                "removed_ls_keys": 0,
                "removed_ls_bytes": 0,
                "protected_auth_keys": 0,
                "removed_empty_origins": 0,
                "remaining_cookies": 0,
                "remaining_origins": 0,
            }

        before_bytes = raw_path.stat().st_size
        now = time.time()
        ttls = _load_ttl_domains(raw_path)
        expired_ttl_domains = [
            dom
            for dom, exp in ttls.items()
            if exp <= now and (filters is None or _origin_matches_filters(dom, filters))
        ]
        state = load_storage_state(raw_path, max_bytes=STATE_MAX_BYTES * 4)

        kept_cookies: List[CookieDict] = []
        removed_expired_cookies = 0
        for item in state["cookies"]:
            dom = str(item.get("domain", ""))
            in_scope = filters is None or _origin_matches_filters(dom, filters)
            exp = item.get("expires", -1)
            if in_scope and isinstance(exp, (int, float)) and exp != -1 and exp <= now:
                removed_expired_cookies += 1
                continue
            kept_cookies.append(item)

        kept_origins: List[OriginEntry] = []
        removed_ls_keys = 0
        removed_ls_bytes = 0
        protected_auth_keys = 0
        removed_empty_origins = 0

        for entry in state.get("origins", []):
            if not isinstance(entry, dict):
                continue
            orig_url = str(entry.get("origin", "")).strip()
            ls_items = entry.get("localStorage", [])
            if not orig_url or not isinstance(ls_items, list):
                continue
            in_scope = filters is None or _origin_matches_filters(orig_url, filters)
            if not in_scope:
                if ls_items:
                    kept_origins.append({"origin": orig_url, "localStorage": ls_items})
                continue

            kept_ls: List[Dict[str, str]] = []
            for item in ls_items:
                if not isinstance(item, dict):
                    continue
                raw_val = str(item.get("value", ""))
                val_bytes = len(raw_val.encode("utf-8"))
                key_name = str(item.get("name", ""))
                if val_bytes > max_ls_value_bytes:
                    if not include_auth_keys and (
                        _looks_like_auth_ls_key(key_name) or _looks_like_auth_ls_value(raw_val)
                    ):
                        protected_auth_keys += 1
                        kept_ls.append(item)
                    else:
                        removed_ls_keys += 1
                        removed_ls_bytes += val_bytes
                else:
                    kept_ls.append(item)

            if kept_ls:
                kept_origins.append({"origin": orig_url, "localStorage": kept_ls})
            elif ls_items:
                removed_empty_origins += 1

        out_state = {"cookies": kept_cookies, "origins": kept_origins}
        changed = (
            removed_expired_cookies > 0
            or removed_ls_keys > 0
            or removed_empty_origins > 0
            or bool(expired_ttl_domains)
        )
        if not dry_run:
            _preflight_provenance_unlocked(raw_path, require_readable=True)
        if not dry_run and changed:
            saved = _save_storage_state_unlocked(out_state, raw_path, mirror_path=mirror_path)
            if expired_ttl_domains:
                _remove_ttl_domains_unlocked(
                    expired_ttl_domains, raw_path, mirror_path=mirror_path
                )
            after_bytes = saved.stat().st_size
            resolved_path = str(saved.resolve())
        else:
            after_bytes = (
                len(_serialize_state_bytes(out_state)) if changed else before_bytes
            )
            resolved_path = str(raw_path.resolve())
        if not dry_run:
            _prune_provenance_unlocked(
                out_state,
                raw_path,
                expired_ttl_domains=expired_ttl_domains,
            )

        return {
            "exists": True,
            "path": resolved_path,
            "dry_run": bool(dry_run),
            "max_ls_value_bytes": max_ls_value_bytes,
            "before_bytes": before_bytes,
            "after_bytes": after_bytes,
            "saved_bytes": max(0, before_bytes - after_bytes),
            "removed_expired_cookies": removed_expired_cookies,
            "removed_ls_keys": removed_ls_keys,
            "removed_ls_bytes": removed_ls_bytes,
            "protected_auth_keys": protected_auth_keys,
            "removed_empty_origins": removed_empty_origins,
            "remaining_cookies": len(kept_cookies),
            "remaining_origins": len(kept_origins),
        }


def summarize_state(state_path: Path = DEFAULT_STATE_PATH) -> Dict[str, Any]:
    """Return safe metadata summary (never exposes raw cookie or LocalStorage values)."""
    path = state_path.expanduser()
    hot_path = str(hot_reload_state_path(path))
    if not path.is_file():
        return {
            "exists": False,
            "path": str(path),
            "hot_reload_path": hot_path,
            "file_bytes": 0,
            "max_bytes": STATE_MAX_BYTES,
            "utilization_pct": 0.0,
            "cookies_bytes": 0,
            "origins_bytes": 0,
            "oversized_ls_keys": 0,
            "oversized_ls_bytes": 0,
            "top_origins": [],
            "size_warning": None,
            "total_cookies": 0,
            "total_origins": 0,
            "total_local_storage_keys": 0,
            "domains": {},
            "origins": {},
            "provenance": {},
        }

    now = time.time()
    file_bytes = path.stat().st_size
    utilization_pct = round(file_bytes * 100.0 / STATE_MAX_BYTES, 1)
    state = load_storage_state(path, max_bytes=STATE_MAX_BYTES * 4)
    prov_domains = load_provenance(path)["domains"]
    cookies_bytes = len(
        json.dumps(state["cookies"], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    )
    origins_bytes = len(
        json.dumps(state.get("origins", []), ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
    )
    domain_stats: Dict[str, Dict[str, Any]] = {}

    for item in state["cookies"]:
        dom = str(item.get("domain", "")).lstrip(".") or "unknown"
        bucket = domain_stats.setdefault(dom, {"active": 0, "expired": 0, "http_only": 0})
        exp = item.get("expires", -1)
        if isinstance(exp, (int, float)) and exp != -1 and exp <= now:
            bucket["expired"] += 1
        else:
            bucket["active"] += 1
        if item.get("httpOnly"):
            bucket["http_only"] += 1

    for dom, bucket in domain_stats.items():
        matched_prov = _match_provenance_entry(dom, prov_domains)
        if matched_prov is not None:
            bucket["provider"] = matched_prov["provider"]

    origin_stats: Dict[str, int] = {}
    origin_ranks: List[Dict[str, Any]] = []
    total_ls_keys = 0
    oversized_ls_keys = 0
    oversized_ls_bytes = 0
    for entry in state.get("origins", []):
        if not isinstance(entry, dict):
            continue
        orig = str(entry.get("origin", "")).strip()
        items = entry.get("localStorage", [])
        if orig and isinstance(items, list):
            origin_stats[orig] = len(items)
            total_ls_keys += len(items)
            entry_bytes = len(
                json.dumps(entry, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            )
            over_cnt = 0
            for it in items:
                if not isinstance(it, dict):
                    continue
                vbytes = len(str(it.get("value", "")).encode("utf-8"))
                if vbytes > DEFAULT_PRUNE_MAX_LS_VALUE_BYTES:
                    over_cnt += 1
                    oversized_ls_keys += 1
                    oversized_ls_bytes += vbytes
            origin_ranks.append(
                {
                    "origin": orig,
                    "bytes": entry_bytes,
                    "keys": len(items),
                    "oversized_keys": over_cnt,
                }
            )

    origin_ranks.sort(key=lambda r: (-r["bytes"], r["origin"]))
    top_origins = origin_ranks[:5]
    size_warning = None
    if file_bytes >= STATE_WARN_BYTES:
        size_warning = (
            f"State file is {file_bytes / 1048576:.2f} MiB ({utilization_pct:.1f}% of "
            f"{STATE_MAX_BYTES // 1048576} MiB limit); {oversized_ls_keys} LocalStorage key(s) > "
            f"{DEFAULT_PRUNE_MAX_LS_VALUE_BYTES // 1024} KiB account for "
            f"{oversized_ls_bytes / 1048576:.2f} MiB. Run 'sessfork --prune' to reclaim space."
        )

    return {
        "exists": True,
        "path": str(path.resolve()),
        "hot_reload_path": hot_path,
        "file_bytes": file_bytes,
        "max_bytes": STATE_MAX_BYTES,
        "utilization_pct": utilization_pct,
        "cookies_bytes": cookies_bytes,
        "origins_bytes": origins_bytes,
        "oversized_ls_keys": oversized_ls_keys,
        "oversized_ls_bytes": oversized_ls_bytes,
        "top_origins": top_origins,
        "size_warning": size_warning,
        "total_cookies": len(state["cookies"]),
        "total_origins": len(origin_stats),
        "total_local_storage_keys": total_ls_keys,
        "domains": dict(sorted(domain_stats.items())),
        "origins": dict(sorted(origin_stats.items())),
        "provenance": prov_domains,
    }
