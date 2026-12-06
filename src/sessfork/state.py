"""Playwright storageState file management (Cookies + LocalStorage origins) with 0600 permissions."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import ipaddress
import json
import os
import stat
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple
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
    os.chmod(raw.parent, 0o700)
    dir_st = os.lstat(raw.parent)
    if stat.S_IMODE(dir_st.st_mode) & 0o077:
        raise BrowserProfileError(f"{label.capitalize()} directory has unsafe group/other permissions: {raw.parent}")
    return raw.parent.resolve() / raw.name


def load_storage_state(state_path: Path = DEFAULT_STATE_PATH) -> Dict[str, Any]:
    """Load an existing Playwright storageState JSON (fail-closed on corruption or symlinks)."""
    path = state_path.expanduser()
    raw_bytes = _read_regular_file_nofollow(path, label="state", max_bytes=16 * 1024 * 1024)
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


def _write_json_0600(payload: str, target: Path, label: str = "state") -> Path:
    safe_target = _ensure_private_target(target, label=label)

    fd, tmp_name = tempfile.mkstemp(prefix=".state_", suffix=".tmp", dir=str(safe_target.parent))
    fd_owned = True
    try:
        os.fchmod(fd, 0o600)
        fd_owned = False
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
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
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _save_storage_state_unlocked(
    state: Dict[str, Any],
    state_path: Path = DEFAULT_STATE_PATH,
    mirror_path: Optional[Path] = None,
) -> Path:
    payload = json.dumps(state, indent=2, ensure_ascii=False) + "\n"
    saved = _write_json_0600(payload, state_path, label="state")
    mirror = (
        mirror_path.expanduser()
        if mirror_path is not None
        else saved.parent / PLAYWRIGHT_OUTPUT_DIRNAME / HOT_RELOAD_STATE_FILENAME
    )
    if mirror != saved:
        _write_json_0600(payload, mirror, label="hot-reload mirror")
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
) -> tuple[Path, int, int, int, int]:
    """Merge cookies and LocalStorage origins into Playwright storageState.

    For `refreshed_domains`, any previously saved cookie or LocalStorage origin matching those
    domains is replaced with the fresh snapshot so logged-out sessions never linger.

    Returns `(saved_path, upserted_cookies, total_cookies, upserted_ls_keys, total_origins)`.
    """
    new_cookies_list = None if new_cookies is None else list(new_cookies)
    new_origins_list = None if new_origins is None else list(new_origins)
    norm_refreshed = [normalize_domain_filter(d) for d in (refreshed_domains or [])]

    with _exclusive_state_lock(state_path):
        now = time.time()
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
                merged_cookies[_cookie_identity(item)] = item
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
        saved = _save_storage_state_unlocked(out_state, state_path, mirror_path=mirror_path)
        if replace_all:
            _remove_ttl_domains_unlocked(None, state_path, mirror_path=mirror_path)
        elif norm_refreshed:
            _remove_ttl_domains_unlocked(norm_refreshed, state_path, mirror_path=mirror_path)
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
            return (before_cookies, 0, before_origins, 0)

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


def summarize_state(state_path: Path = DEFAULT_STATE_PATH) -> Dict[str, Any]:
    """Return safe metadata summary (never exposes raw cookie or LocalStorage values)."""
    path = state_path.expanduser()
    hot_path = str(hot_reload_state_path(path))
    if not path.is_file():
        return {
            "exists": False,
            "path": str(path),
            "hot_reload_path": hot_path,
            "total_cookies": 0,
            "total_origins": 0,
            "total_local_storage_keys": 0,
            "domains": {},
            "origins": {},
        }

    now = time.time()
    state = load_storage_state(path)
    domain_stats: Dict[str, Dict[str, int]] = {}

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

    origin_stats: Dict[str, int] = {}
    total_ls_keys = 0
    for entry in state.get("origins", []):
        if not isinstance(entry, dict):
            continue
        orig = str(entry.get("origin", "")).strip()
        items = entry.get("localStorage", [])
        if orig and isinstance(items, list):
            origin_stats[orig] = len(items)
            total_ls_keys += len(items)

    return {
        "exists": True,
        "path": str(path.resolve()),
        "hot_reload_path": hot_path,
        "total_cookies": len(state["cookies"]),
        "total_origins": len(origin_stats),
        "total_local_storage_keys": total_ls_keys,
        "domains": dict(sorted(domain_stats.items())),
        "origins": dict(sorted(origin_stats.items())),
    }
