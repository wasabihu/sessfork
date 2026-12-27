"""Lock-free Chromium SQLite cookie & LevelDB LocalStorage extraction."""

from __future__ import annotations

import errno
import hashlib
import ipaddress
import os
import pwd
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence
from urllib.parse import urlparse

from sessfork.crypto import (
    LINUX_ITERATIONS,
    CryptoError,
    decrypt_chromium_cookie,
    decrypt_chromium_cookies_batch,
    derive_aes_key,
    get_safe_storage_key,
)
from sessfork.localstorage import OriginEntry, extract_local_storage

# Microseconds between 1601-01-01 UTC (Windows FILETIME) and 1970-01-01 UTC (Unix epoch)
CHROMIUM_EPOCH_DELTA_SECONDS = 11644473600

CookieDict = Dict[str, Any]


def real_user_home() -> Path:
    """Resolve the real OS user home directory even inside sandboxed AI agent shells."""
    override = os.environ.get("SESSFORK_HOME")
    if override:
        return Path(override).expanduser()
    try:
        pw_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
        if pw_home.is_dir():
            return pw_home
    except KeyError:
        pass
    return Path.home()


class BrowserProfileError(RuntimeError):
    """Raised when a browser profile database cannot be located or read."""


def _browser_base_dirs(browser: str) -> List[Path]:
    home = real_user_home()
    if sys.platform == "darwin":
        app_support = home / "Library" / "Application Support"
        mapping = {
            "chrome": [app_support / "Google" / "Chrome"],
            "canary": [app_support / "Google" / "Chrome Canary"],
            "brave": [app_support / "BraveSoftware" / "Brave-Browser"],
            "edge": [app_support / "Microsoft Edge"],
            "arc": [app_support / "Arc" / "User Data"],
            "vivaldi": [app_support / "Vivaldi"],
            "chromium": [app_support / "Chromium"],
        }
    else:
        cfg = Path(os.environ.get("XDG_CONFIG_HOME", home / ".config"))
        mapping = {
            "chrome": [cfg / "google-chrome", cfg / "chromium"],
            "canary": [cfg / "google-chrome-unstable"],
            "brave": [cfg / "BraveSoftware" / "Brave-Browser"],
            "edge": [cfg / "microsoft-edge"],
            "arc": [],
            "vivaldi": [cfg / "vivaldi"],
            "chromium": [cfg / "chromium"],
        }
    return mapping.get(browser, [])


def validate_profile_name(profile: str) -> str:
    """Validate that a Chromium profile name is a single safe directory component."""
    cleaned = profile.strip()
    if (
        not cleaned
        or cleaned in (".", "..")
        or "/" in cleaned
        or "\\" in cleaned
        or "\x00" in cleaned
        or Path(cleaned).is_absolute()
        or len(Path(cleaned).parts) != 1
    ):
        raise BrowserProfileError(f"Invalid browser profile name: {profile!r}")
    return cleaned


def _reject_symlink_chain(base: Path, *parts: str) -> Path:
    """Join `parts` under `base` while rejecting any symlink component or escape outside `base`."""
    cur = base
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            raise BrowserProfileError(f"Refusing to traverse symlinked browser path: {cur}")
    try:
        resolved_base = base.resolve()
        resolved_cur = cur.resolve()
        if not resolved_cur.is_relative_to(resolved_base):
            raise BrowserProfileError(f"Browser path escapes user data directory: {cur}")
    except OSError as exc:
        raise BrowserProfileError(f"Cannot resolve browser path {cur}: {exc}") from exc
    return cur


def _candidate_cookie_files(profile_dir: Path) -> List[Path]:
    # Modern Chromium (96+) stores active cookies under Network/Cookies; check it first
    # so stale pre-upgrade root Cookies files never shadow live sessions.
    return [
        profile_dir / "Network" / "Cookies",
        profile_dir / "Cookies",
    ]


def _is_safe_cookie_candidate(profile_dir: Path, cand: Path) -> bool:
    if profile_dir.is_symlink():
        return False
    if cand.parent != profile_dir and cand.parent.is_symlink():
        return False
    return not cand.is_symlink() and cand.is_file()


def profile_dir_from_cookie_db(cookie_db: Path) -> Path:
    """Infer the Chromium profile root directory from a `Cookies` or `Network/Cookies` path."""
    resolved = cookie_db.expanduser().resolve()
    if resolved.parent.name == "Network":
        return resolved.parent.parent
    return resolved.parent


def resolve_effective_profile(profile: Optional[str] = None) -> Optional[str]:
    """Resolve the browser profile name: explicit argument wins over SESSFORK_DEFAULT_PROFILE."""
    if profile is not None:
        return profile
    env_val = os.environ.get("SESSFORK_DEFAULT_PROFILE", "").strip()
    return env_val if env_val else None


def resolve_cookie_db(
    browser: str = "chrome",
    profile: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> Path:
    """Locate the active Chromium Cookies SQLite database without locking it."""
    if db_path is not None:
        raw_expanded = db_path.expanduser()
        if raw_expanded.is_symlink() or raw_expanded.parent.is_symlink():
            raise BrowserProfileError(f"Refusing to read symlinked Cookie DB: {raw_expanded}")
        expanded = raw_expanded.resolve()
        if not expanded.is_file():
            raise BrowserProfileError(f"Cookie DB file not found: {expanded}")
        return expanded

    base_dirs = [d for d in _browser_base_dirs(browser) if d.is_dir() and not d.is_symlink()]
    if not base_dirs:
        raise BrowserProfileError(
            f"Could not find user data directory for browser '{browser}'."
        )

    effective_profile = resolve_effective_profile(profile)
    if effective_profile is not None:
        safe_profile = validate_profile_name(effective_profile)
        for base in base_dirs:
            pdir = _reject_symlink_chain(base, safe_profile)
            for cand in _candidate_cookie_files(pdir):
                if cand.parent != pdir and cand.parent.is_symlink():
                    raise BrowserProfileError(f"Refusing to traverse symlinked Cookie directory: {cand.parent}")
                if cand.is_symlink():
                    raise BrowserProfileError(f"Refusing to read symlinked Cookie DB: {cand}")
                if cand.is_file():
                    return cand
        raise BrowserProfileError(
            f"Profile '{safe_profile}' Cookies database not found under {base_dirs[0]}"
        )

    found: List[Path] = []
    for base in base_dirs:
        profile_dirs = [base / "Default"] + sorted(base.glob("Profile *"))
        for pdir in profile_dirs:
            if pdir.is_symlink() or not pdir.is_dir():
                continue
            for cand in _candidate_cookie_files(pdir):
                if _is_safe_cookie_candidate(pdir, cand):
                    found.append(cand)
                    break

    if not found:
        raise BrowserProfileError(
            f"No Cookies SQLite database found under {base_dirs[0]}"
        )

    found.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return found[0]


def resolve_localstorage_dir(
    browser: str = "chrome",
    profile: Optional[str] = None,
    leveldb_path: Optional[Path] = None,
    cookie_db: Optional[Path] = None,
) -> Optional[Path]:
    """Locate `<Profile>/Local Storage/leveldb` matching the active or specified profile."""
    if leveldb_path is not None:
        raw_expanded = leveldb_path.expanduser()
        if raw_expanded.is_symlink() or raw_expanded.parent.is_symlink():
            raise BrowserProfileError(
                f"Refusing to read symlinked LocalStorage LevelDB directory: {raw_expanded}"
            )
        expanded = raw_expanded.resolve()
        if not expanded.is_dir():
            raise BrowserProfileError(f"LocalStorage LevelDB directory not found: {expanded}")
        return expanded

    if cookie_db is not None:
        prof_dir = profile_dir_from_cookie_db(cookie_db)
        ls_parent = prof_dir / "Local Storage"
        candidate = ls_parent / "leveldb"
        if ls_parent.is_symlink() or candidate.is_symlink():
            raise BrowserProfileError(
                f"Refusing to read symlinked LocalStorage LevelDB directory: {candidate}"
            )
        return candidate if candidate.is_dir() else None

    base_dirs = [d for d in _browser_base_dirs(browser) if d.is_dir() and not d.is_symlink()]
    if not base_dirs:
        return None

    effective_profile = resolve_effective_profile(profile)
    if effective_profile is not None:
        safe_profile = validate_profile_name(effective_profile)
        for base in base_dirs:
            candidate = _reject_symlink_chain(base, safe_profile, "Local Storage", "leveldb")
            if candidate.is_dir():
                return candidate
        return None

    candidates: List[Path] = []
    for base in base_dirs:
        for pdir in [base / "Default"] + sorted(base.glob("Profile *")):
            if pdir.is_symlink() or not pdir.is_dir():
                continue
            ls_parent = pdir / "Local Storage"
            candidate = ls_parent / "leveldb"
            if ls_parent.is_symlink() or candidate.is_symlink():
                continue
            if candidate.is_dir():
                candidates.append(candidate)

    if not candidates:
        return None
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates[0]


_VALID_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_GENERIC_SECOND_LEVEL_CCTLD_RE = re.compile(
    r"^(?:co|com|net|org|gov|edu|ac|go|or|ne|mil|sch|ltd|plc|me)\.[a-z]{2}$"
)
_UNSAFE_PUBLIC_SUFFIXES = frozenset(
    {
        # Multi-label country/registry eTLDs
        "co.uk", "org.uk", "ac.uk", "gov.uk",
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
        "co.kr", "com.br", "com.hk", "com.tw", "com.sg", "co.in",
        "co.nz", "co.za", "co.id", "co.il", "com.mx", "com.ar",
        "com.my", "com.tr", "com.vn",
        # Multi-tenant shared hosting & cloud public suffixes
        "github.io", "gitlab.io", "vercel.app", "netlify.app",
        "pages.dev", "workers.dev", "web.app", "firebaseapp.com",
        "herokuapp.com", "onrender.com", "fly.dev", "railway.app",
        "appspot.com", "run.app", "azurewebsites.net", "cloudfront.net",
        "amazonaws.com", "s3.amazonaws.com", "googleusercontent.com",
        "myshopify.com", "notion.site", "hf.space", "streamlit.app",
        "supabase.co", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
        "deno.dev", "replit.app", "replit.dev", "glitch.me",
        "surge.sh", "bitbucket.io", "azurestaticapps.net",
    }
)


def normalize_domain_filter(raw: str) -> str:
    """Normalize and validate a URL or domain input (e.g., 'https://gist.github.com/foo' -> 'gist.github.com')."""
    text = raw.strip()
    if not text:
        raise BrowserProfileError(
            "Domain filter cannot be empty; specify a concrete domain (e.g. 'github.com') "
            "or pass --all-domains explicitly."
        )
    if "://" in text:
        parsed = urlparse(text)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or "@" in parsed.netloc
        ):
            raise BrowserProfileError(f"Invalid URL or domain filter: {raw!r}")
        host = parsed.hostname.lstrip(".").lower()
    else:
        if any(ch in text for ch in " \t\r\n;|&$`'\"\\<>@"):
            raise BrowserProfileError(f"Invalid characters in domain filter: {raw!r}")
        host = text.split("/")[0].split(":")[0].lstrip(".").lower()

    if host == "localhost":
        return host
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass

    if (
        not _VALID_HOSTNAME_RE.match(host)
        or host in _UNSAFE_PUBLIC_SUFFIXES
        or _GENERIC_SECOND_LEVEL_CCTLD_RE.match(host)
    ):
        raise BrowserProfileError(
            f"Refusing unsafe or invalid domain filter {raw!r}; "
            "specify a concrete domain (e.g. 'github.com' or 'user.github.io')."
        )
    return host


def _is_ip_or_localhost(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _domain_matches(
    host_key: str,
    filters: Optional[Sequence[str]],
    *,
    all_domains: bool = False,
) -> bool:
    if all_domains or filters is None:
        return True
    if not filters:
        return False
    clean_host = host_key.lstrip(".").lower()
    for dom in filters:
        if _is_ip_or_localhost(dom):
            if clean_host == dom:
                return True
        elif clean_host == dom or clean_host.endswith("." + dom):
            return True
    return False


def _convert_expires(expires_utc: int, has_expires: int) -> float:
    if not has_expires or expires_utc <= 0:
        return -1
    unix_sec = (expires_utc / 1_000_000.0) - CHROMIUM_EPOCH_DELTA_SECONDS
    return round(unix_sec, 3) if unix_sec > 0 else 0.0


def _convert_samesite(raw_samesite: int, is_secure: bool) -> str:
    if raw_samesite == 2:
        return "Strict"
    if raw_samesite == 0:
        return "None" if is_secure else "Lax"
    return "Lax"


def _copy_file_0600(src: Path, dst: Path) -> None:
    read_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    src_fd = os.open(str(src), read_flags)
    src_owned = True
    try:
        src_st = os.fstat(src_fd)
        if not stat.S_ISREG(src_st.st_mode):
            raise BrowserProfileError(f"Refusing to copy non-regular browser file: {src}")
        write_flags = os.O_CREAT | os.O_TRUNC | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
        dst_fd = os.open(str(dst), write_flags, 0o600)
        dst_owned = True
        try:
            os.fchmod(dst_fd, 0o600)
            src_owned = False
            dst_owned = False
            with os.fdopen(src_fd, "rb") as rfh, os.fdopen(dst_fd, "wb") as wfh:
                shutil.copyfileobj(rfh, wfh)
        except BaseException:
            if dst_owned:
                try:
                    os.close(dst_fd)
                except OSError:
                    pass
            try:
                dst.unlink()
            except OSError:
                pass
            raise
    finally:
        if src_owned:
            try:
                os.close(src_fd)
            except OSError:
                pass


def _probe_cookie_db_safety(source_db: Path) -> None:
    """Validate `source_db` and WAL/SHM/journal sidecars with `O_NOFOLLOW` before SQLite opens them.

    Preserves macOS TCC `PermissionError` and rejects symlinked DBs, symlinked sidecars, and
    non-regular files (FIFOs/devices).
    """
    if source_db.is_symlink():
        raise BrowserProfileError(f"Refusing to read symlinked Cookie DB: {source_db}")
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(str(source_db) + suffix)
        if sidecar.is_symlink():
            raise BrowserProfileError(f"Refusing to read symlinked Cookie DB sidecar: {sidecar}")

    probe_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    probe_fd = os.open(str(source_db), probe_flags)
    try:
        if not stat.S_ISREG(os.fstat(probe_fd).st_mode):
            raise BrowserProfileError(f"Refusing non-regular Cookie DB file: {source_db}")
    finally:
        os.close(probe_fd)


def _snapshot_cookie_db(source_db: Path, tmp_db: Path, timeout_seconds: float = 2.0) -> None:
    """Create a consistent 0600 SQLite snapshot using sqlite3.backup(), with 0600 file fallback.

    Probes read permissions with `O_NOFOLLOW` first so macOS TCC PermissionError is preserved
    and symlinked DBs or WAL/SHM/journal sidecars are rejected before SQLite opens them.
    """
    _probe_cookie_db_safety(source_db)

    flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp_db), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)

    deadline = time.monotonic() + max(0.2, timeout_seconds)

    def _check_deadline(_status: int, _remaining: int, _total: int) -> None:
        if time.monotonic() > deadline:
            raise TimeoutError("SQLite snapshot backup exceeded deadline")

    reader: Optional[sqlite3.Connection] = None
    writer: Optional[sqlite3.Connection] = None
    try:
        reader = sqlite3.connect(f"{source_db.as_uri()}?mode=ro", uri=True, timeout=0)
        writer = sqlite3.connect(str(tmp_db))
        reader.backup(writer, pages=128, progress=_check_deadline, sleep=0.01)
        writer.commit()
        return
    except (sqlite3.Error, TimeoutError):
        # Fallback for read-only directories or exotic filesystems where WAL SHM cannot be opened.
        pass
    finally:
        if writer is not None:
            writer.close()
        if reader is not None:
            reader.close()

    _copy_file_0600(source_db, tmp_db)
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(str(source_db) + suffix)
        if sidecar.is_symlink():
            raise BrowserProfileError(f"Refusing to read symlinked Cookie DB sidecar: {sidecar}")
        if sidecar.is_file():
            _copy_file_0600(sidecar, Path(str(tmp_db) + suffix))


def _cookie_priority_key(
    is_partitioned: bool,
    is_secure: int,
    is_httponly: int,
    expires: float,
) -> tuple[int, int, int, float]:
    return (
        0 if is_partitioned else 1,
        1 if is_secure else 0,
        1 if is_httponly else 0,
        float("inf") if expires == -1 else expires,
    )


_COOKIES_QUERY_WITH_TOP_FRAME = """
    SELECT host_key, name, value, encrypted_value, path,
           expires_utc, is_secure, is_httponly, has_expires, samesite,
           top_frame_site_key
    FROM cookies
"""

_COOKIES_QUERY_LEGACY = """
    SELECT host_key, name, value, encrypted_value, path,
           expires_utc, is_secure, is_httponly, has_expires, samesite,
           ''
    FROM cookies
"""

_MAX_SQL_DOMAIN_PUSHDOWN = 200


def _escape_sql_like(literal: str) -> str:
    return literal.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


_MAX_SKIP_SCAN_DISTINCT_HOSTS = 2048

_SKIP_SCAN_HOSTS_CTE = (
    "WITH RECURSIVE dh(hk, step) AS ("
    "SELECT MIN(host_key), 1 FROM cookies "
    "UNION ALL "
    "SELECT (SELECT MIN(c.host_key) FROM cookies c WHERE c.host_key > dh.hk), dh.step + 1 "
    f"FROM dh WHERE dh.hk IS NOT NULL AND dh.step <= {_MAX_SKIP_SCAN_DISTINCT_HOSTS}"
    ") "
)


def _has_host_key_leading_index(cur: sqlite3.Cursor) -> bool:
    try:
        cur.execute("PRAGMA index_list(cookies)")
        for row in cur.fetchall():
            if len(row) <= 1:
                continue
            idx_name = str(row[1]).replace('"', '""')
            cur.execute(f'PRAGMA index_info("{idx_name}")')
            first_col = cur.fetchone()
            if first_col and len(first_col) > 2 and str(first_col[2]) == "host_key":
                return True
    except sqlite3.Error:
        pass
    return False


def _resolve_matching_host_keys(
    cur: sqlite3.Cursor,
    normalized_domains: Sequence[str],
) -> Optional[List[str]]:
    """Enumerate matching `host_key` values via `O(min(K log N, N))` B-Tree skip-scan."""
    if not _has_host_key_leading_index(cur):
        return None
    unique_domains = list(dict.fromkeys(normalized_domains))
    if len(unique_domains) > _MAX_SQL_DOMAIN_PUSHDOWN:
        cur.execute(_SKIP_SCAN_HOSTS_CTE + "SELECT hk, step FROM dh WHERE hk IS NOT NULL")
        rows = cur.fetchall()
        if any(int(r[1]) > _MAX_SKIP_SCAN_DISTINCT_HOSTS for r in rows):
            return None
        return [
            row[0]
            for row in rows
            if isinstance(row[0], str) and _domain_matches(row[0], normalized_domains, all_domains=False)
        ]
    dom_clauses: List[str] = []
    params: List[Any] = []
    for dom in unique_domains:
        escaped = _escape_sql_like(dom)
        if _is_ip_or_localhost(dom):
            dom_clauses.append("LTRIM(hk, '.') LIKE ? ESCAPE '\\'")
            params.append(escaped)
        else:
            dom_clauses.append("(hk LIKE ? ESCAPE '\\' OR hk LIKE ? ESCAPE '\\')")
            params.extend((escaped, f"%.{escaped}"))
    sql = (
        _SKIP_SCAN_HOSTS_CTE
        + "SELECT hk, step FROM dh WHERE hk IS NOT NULL AND ("
        + f"step > {_MAX_SKIP_SCAN_DISTINCT_HOSTS} OR "
        + " OR ".join(dom_clauses)
        + ")"
    )
    cur.execute(sql, params)
    rows = cur.fetchall()
    if any(int(r[1]) > _MAX_SKIP_SCAN_DISTINCT_HOSTS for r in rows):
        return None
    return [
        row[0]
        for row in rows
        if isinstance(row[0], str) and _domain_matches(row[0], normalized_domains, all_domains=False)
    ]


def _build_cookies_sql_query(
    *,
    has_top_frame_col: bool,
    normalized_domains: Optional[Sequence[str]],
    all_domains: bool,
    include_partitioned: bool,
    include_expired: bool,
    now_unix: float,
    matched_host_keys: Optional[Sequence[str]] = None,
) -> tuple[str, List[Any]]:
    base_sql = _COOKIES_QUERY_WITH_TOP_FRAME if has_top_frame_col else _COOKIES_QUERY_LEGACY
    clauses: List[str] = []
    params: List[Any] = []

    if (
        not all_domains
        and matched_host_keys is not None
        and len(matched_host_keys) <= _MAX_SQL_DOMAIN_PUSHDOWN
    ):
        placeholders = ", ".join("?" for _ in matched_host_keys)
        clauses.append(f"host_key IN ({placeholders})")
        params.extend(matched_host_keys)
    elif not all_domains and normalized_domains:
        unique_domains = list(dict.fromkeys(normalized_domains))
        if len(unique_domains) <= _MAX_SQL_DOMAIN_PUSHDOWN:
            dom_clauses: List[str] = []
            for dom in unique_domains:
                escaped = _escape_sql_like(dom)
                if _is_ip_or_localhost(dom):
                    dom_clauses.append("LTRIM(host_key, '.') LIKE ? ESCAPE '\\'")
                    params.append(escaped)
                else:
                    # Zero-allocation ASCII case-insensitive SQLite LIKE covers exact host (`dom`),
                    # dot-prefixed root (`.dom`, `..dom`), and all subdomains (`sub.dom`, `.sub.dom`).
                    dom_clauses.append(
                        "(host_key LIKE ? ESCAPE '\\' OR host_key LIKE ? ESCAPE '\\')"
                    )
                    params.extend((escaped, f"%.{escaped}"))
            clauses.append("(" + " OR ".join(dom_clauses) + ")")

    if not include_partitioned and has_top_frame_col:
        clauses.append(
            "(top_frame_site_key = '' OR top_frame_site_key IS NULL "
            "OR TRIM(top_frame_site_key, ?) = '')"
        )
        params.append(" \t\n\r\x0b\x0c")

    if not include_expired:
        # 1-second conservative margin avoids sub-millisecond boundary drift vs Python `round(..., 3)`.
        min_expires_utc = int((now_unix - 1.0 + CHROMIUM_EPOCH_DELTA_SECONDS) * 1_000_000)
        clauses.append(
            "(has_expires = 0 OR expires_utc <= 0 OR expires_utc > ? "
            "OR has_expires IS NULL OR expires_utc IS NULL)"
        )
        params.append(min_expires_utc)

    if not clauses:
        return base_sql, params
    return f"{base_sql} WHERE " + " AND ".join(clauses), params


def _execute_cookies_select(
    conn: sqlite3.Connection,
    *,
    normalized_domains: Optional[Sequence[str]],
    all_domains: bool,
    include_partitioned: bool,
    include_expired: bool,
    now_unix: float,
) -> tuple[Optional[int], List[Any]]:
    cur = conn.cursor()
    cur.execute("PRAGMA case_sensitive_like = OFF")
    db_version = _read_meta_version(cur)
    cur.execute("PRAGMA table_info(cookies)")
    columns = {str(row[1]) for row in cur.fetchall() if len(row) > 1}
    if not columns:
        raise sqlite3.OperationalError("no such table: cookies")

    matched_host_keys: Optional[List[str]] = None
    if not all_domains and normalized_domains:
        matched_host_keys = _resolve_matching_host_keys(cur, normalized_domains)
        if matched_host_keys is not None and not matched_host_keys:
            return db_version, []

    query_sql, query_params = _build_cookies_sql_query(
        has_top_frame_col=("top_frame_site_key" in columns),
        normalized_domains=normalized_domains,
        all_domains=all_domains,
        include_partitioned=include_partitioned,
        include_expired=include_expired,
        now_unix=now_unix,
        matched_host_keys=matched_host_keys,
    )
    cur.execute(query_sql, query_params)
    return db_version, cur.fetchall()


def extract_cookies(
    domains: Iterable[str],
    browser: str = "chrome",
    profile: Optional[str] = None,
    db_path: Optional[Path] = None,
    aes_key: Optional[bytes] = None,
    include_expired: bool = False,
    refresh_key: bool = False,
    cache_key: bool = False,
    include_partitioned: bool = False,
    all_domains: bool = False,
) -> tuple[List[CookieDict], Path]:
    """Read Chromium SQLite DB via lock-free RO query (with 0700 snapshot fallback) and extract Playwright cookies."""
    raw_domains = list(domains)
    if all_domains:
        normalized_domains: Optional[List[str]] = None
    else:
        if not raw_domains:
            raise BrowserProfileError(
                "At least one domain is required (or pass all_domains=True / --all-domains)."
            )
        normalized_domains = [normalize_domain_filter(d) for d in raw_domains]

    source_db = resolve_cookie_db(browser=browser, profile=profile, db_path=db_path)
    _probe_cookie_db_safety(source_db)
    now = time.time()

    db_version: Optional[int] = None
    raw_rows: Optional[List[Any]] = None

    # Fast path: direct read-only SQLite query without copying the entire Cookies DB (5–50 MB).
    # Falls back automatically to `_snapshot_cookie_db` on live WAL contention or RO-dir SHM errors.
    ro_conn: Optional[sqlite3.Connection] = None
    try:
        ro_conn = sqlite3.connect(f"{source_db.as_uri()}?mode=ro", uri=True, timeout=0.05)
        db_version, raw_rows = _execute_cookies_select(
            ro_conn,
            normalized_domains=normalized_domains,
            all_domains=all_domains,
            include_partitioned=include_partitioned,
            include_expired=include_expired,
            now_unix=now,
        )
    except sqlite3.Error:
        raw_rows = None
    finally:
        if ro_conn is not None:
            ro_conn.close()

    if raw_rows is None:
        with tempfile.TemporaryDirectory(prefix="sessfork_") as tmp_dir_str:
            tmp_dir = Path(tmp_dir_str)
            os.chmod(tmp_dir, 0o700)
            tmp_db = tmp_dir / "Cookies"
            _snapshot_cookie_db(source_db, tmp_db)

            try:
                conn = sqlite3.connect(str(tmp_db))
                try:
                    db_version, raw_rows = _execute_cookies_select(
                        conn,
                        normalized_domains=normalized_domains,
                        all_domains=all_domains,
                        include_partitioned=include_partitioned,
                        include_expired=include_expired,
                        now_unix=now,
                    )
                finally:
                    conn.close()
            except sqlite3.Error as exc:
                raise BrowserProfileError(
                    f"Failed to read Chromium Cookies SQLite database {source_db}: {exc}"
                ) from exc

    # Deduplicate by (host_key, path, name) with deterministic priority so third-party
    # CHIPS partitioned rows never overwrite primary unpartitioned session cookies.
    best_by_key: Dict[tuple[str, str, str], tuple[tuple[int, int, int, float], tuple[str, str, str, bytes, str, float, int, int, int]]] = {}
    for (
        host_key,
        name,
        plain_val,
        enc_val,
        path,
        expires_utc,
        is_secure,
        is_httponly,
        has_expires,
        samesite,
        top_frame_site_key,
    ) in raw_rows:
        if not _domain_matches(host_key, normalized_domains, all_domains=all_domains):
            continue

        # Chromium stores has_cross_site_ancestor=1 on unpartitioned cookies too; only
        # a non-empty top_frame_site_key indicates a CHIPS-partitioned cookie.
        is_partitioned = bool(str(top_frame_site_key or "").strip())
        if is_partitioned and not include_partitioned:
            continue

        expires = _convert_expires(int(expires_utc or 0), int(has_expires or 0))
        if not include_expired and expires != -1 and expires <= now:
            continue

        norm_path = path or "/"
        sec_int = int(is_secure or 0)
        http_int = int(is_httponly or 0)
        prio = _cookie_priority_key(is_partitioned, sec_int, http_int, expires)
        row_tuple = (
            host_key,
            name,
            plain_val or "",
            bytes(enc_val) if enc_val else b"",
            norm_path,
            expires,
            sec_int,
            http_int,
            int(samesite) if samesite is not None else -1,
        )
        ident = (host_key, norm_path, name)
        prev = best_by_key.get(ident)
        if prev is None or prio > prev[0]:
            best_by_key[ident] = (prio, row_tuple)

    matched_rows = [entry[1] for entry in best_by_key.values()]

    batch_inputs = [
        (enc_bytes, plain_val, host_key)
        for (host_key, _name, plain_val, enc_bytes, *_rest) in matched_rows
    ]
    aes_flags = [
        (not plain_val) and enc_bytes[:3] in (b"v10", b"v11")
        for (enc_bytes, plain_val, _host_key) in batch_inputs
    ]
    total_encrypted_seen = sum(1 for flag in aes_flags if flag)

    def _decrypt_rows(active_key: bytes) -> tuple[List[CookieDict], int, int]:
        decrypted_list = decrypt_chromium_cookies_batch(
            batch_inputs,
            aes_key=active_key,
            db_version=db_version,
        )
        # Linux Chromium always encrypts `v10` rows with the hardcoded "peanuts" key and
        # only `v11` rows with the keyring secret, so one profile can mix both envelopes.
        if _is_linux():
            v10_key = _linux_v10_key()
            retry_idx = [
                i
                for i, dec in enumerate(decrypted_list)
                if dec is None and aes_flags[i] and batch_inputs[i][0][:3] == b"v10"
            ]
            if retry_idx and v10_key != active_key:
                retried = decrypt_chromium_cookies_batch(
                    [batch_inputs[i] for i in retry_idx],
                    aes_key=v10_key,
                    db_version=db_version,
                )
                for i, dec in zip(retry_idx, retried):
                    decrypted_list[i] = dec
        cookies_out: List[CookieDict] = []
        encrypted_ok = 0
        for idx, decrypted in enumerate(decrypted_list):
            if decrypted is None:
                continue
            if aes_flags[idx]:
                encrypted_ok += 1
            (
                host_key,
                name,
                _plain_val,
                _enc_bytes,
                path,
                expires,
                is_secure,
                is_httponly,
                samesite,
            ) = matched_rows[idx]
            secure_bool = bool(is_secure)
            cookies_out.append(
                {
                    "name": name,
                    "value": decrypted,
                    "domain": host_key,
                    "path": path,
                    "expires": expires,
                    "httpOnly": bool(is_httponly),
                    "secure": secure_bool,
                    "sameSite": _convert_samesite(samesite, secure_bool),
                }
            )
        return cookies_out, total_encrypted_seen, encrypted_ok

    needs_aes = any(
        (not plain_val) and enc_bytes[:3] in (b"v10", b"v11")
        for (_, _, plain_val, enc_bytes, *_) in matched_rows
    )
    if not needs_aes:
        cookies, _, _ = _decrypt_rows(b"")
        return cookies, source_db

    key = (
        aes_key
        if aes_key is not None
        else get_safe_storage_key(browser=browser, use_cache=cache_key, refresh=refresh_key)
    )
    cookies, encrypted_seen, encrypted_ok = _decrypt_rows(key)
    # Self-heal a stale cached key (only meaningful when the opt-in cache was used)
    if aes_key is None and cache_key and not refresh_key and encrypted_seen > 0 and encrypted_ok == 0:
        key = get_safe_storage_key(browser=browser, use_cache=True, refresh=True)
        cookies, encrypted_seen, encrypted_ok = _decrypt_rows(key)

    # Returning a silently emptied list here would let the caller overwrite previously
    # saved, still-valid cookies for these domains with nothing.
    if encrypted_seen > 0 and encrypted_ok == 0:
        raise CryptoError(
            f"Could not decrypt any of {encrypted_seen} encrypted cookie(s) in {source_db}; "
            "the browser Safe Storage key does not match. Existing saved state was left "
            "unchanged. Re-run with --refresh-key, or on Linux install `secret-tool` "
            "(libsecret-tools) so the keyring secret can be read."
        )

    return cookies, source_db


def _is_linux() -> bool:
    return sys.platform.startswith("linux")


def _linux_v10_key() -> bytes:
    return derive_aes_key(b"peanuts", LINUX_ITERATIONS)


def _hash_regular_file_nofollow(
    hasher: "hashlib._Hash",
    path: Path,
    *,
    tag: str,
    head_bytes: int = 0,
    tail_bytes: int = 0,
) -> None:
    if path.is_symlink():
        raise BrowserProfileError(f"Refusing to read symlinked browser file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError:
        hasher.update(f"{tag}:MISSING\n".encode("utf-8"))
        return
    except OSError as exc:
        if exc.errno in (getattr(errno, "ELOOP", -1), getattr(errno, "EFTYPE", -1)):
            raise BrowserProfileError(f"Refusing to read symlinked browser file: {path}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BrowserProfileError(f"Refusing non-regular browser file: {path}")
        hasher.update(
            f"{tag}:{st.st_size}:{st.st_mtime_ns}:{st.st_ctime_ns}:{st.st_ino}\n".encode("utf-8")
        )
        if head_bytes > 0 and st.st_size > 0:
            hasher.update(os.pread(fd, min(head_bytes, st.st_size), 0))
        if tail_bytes > 0 and st.st_size > 0:
            take = min(tail_bytes, st.st_size)
            hasher.update(os.pread(fd, take, st.st_size - take))
    finally:
        os.close(fd)


def compute_browser_source_fingerprint(
    *,
    browser: str = "chrome",
    profile: Optional[str] = None,
    db_path: Optional[Path] = None,
    leveldb_path: Optional[Path] = None,
    include_cookies: bool = True,
    include_local_storage: bool = True,
) -> tuple[str, str]:
    """Compute a fast O(files) O_NOFOLLOW metadata+header/tail SHA-256 fingerprint of browser storage.

    Preserves symlink rejection and macOS TCC `PermissionError` semantics without running SQLite
    queries, Keychain PBKDF2/AES decryption, or LevelDB block decompression.
    Returns `(fingerprint_hex, profile_label)`.
    """
    hasher = hashlib.sha256()
    hasher.update(
        f"sf-src-fp-v1:{browser}:{include_cookies}:{include_local_storage}\n".encode("utf-8")
    )

    source_cookie_db: Optional[Path] = None
    effective_profile = resolve_effective_profile(profile)
    profile_label = effective_profile or "Default"

    if include_cookies:
        source_cookie_db = resolve_cookie_db(browser=browser, profile=effective_profile, db_path=db_path)
        _probe_cookie_db_safety(source_cookie_db)
        profile_label = profile_dir_from_cookie_db(source_cookie_db).name
        # SQLite 100-byte header includes the 4-byte file change counter (bytes 24..28);
        # WAL/journal tail 64 bytes capture latest committed frame salts & checksums even
        # within sub-tick filesystem mtime granularity (while ignoring volatile RO `-shm`).
        _hash_regular_file_nofollow(
            hasher, source_cookie_db, tag="cookies_db", head_bytes=100, tail_bytes=0
        )
        _hash_regular_file_nofollow(
            hasher,
            Path(str(source_cookie_db) + "-wal"),
            tag="cookies_wal",
            head_bytes=32,
            tail_bytes=64,
        )
        _hash_regular_file_nofollow(
            hasher,
            Path(str(source_cookie_db) + "-journal"),
            tag="cookies_journal",
            head_bytes=32,
            tail_bytes=32,
        )

    if include_local_storage:
        ls_dir = resolve_localstorage_dir(
            browser=browser,
            profile=effective_profile,
            leveldb_path=leveldb_path,
            cookie_db=source_cookie_db,
        )
        if ls_dir is None:
            hasher.update(b"ls_dir:NONE\n")
        else:
            if not include_cookies:
                profile_label = ls_dir.parent.parent.name
            dir_st = os.lstat(ls_dir)
            if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
                raise BrowserProfileError(
                    f"Refusing symlinked or non-directory LocalStorage LevelDB path: {ls_dir}"
                )
            entries: List[tuple[str, Path]] = []
            with os.scandir(ls_dir) as it:
                for entry in it:
                    if entry.is_symlink():
                        raise BrowserProfileError(
                            f"Refusing symlinked LevelDB entry: {Path(entry.path)}"
                        )
                    name = entry.name
                    if (
                        name == "CURRENT"
                        or name.startswith("MANIFEST-")
                        or name.endswith((".ldb", ".sst", ".log"))
                    ):
                        entries.append((name, Path(entry.path)))
            entries.sort(key=lambda item: item[0])
            hasher.update(f"ls_count:{len(entries)}\n".encode("utf-8"))
            for name, entry_path in entries:
                is_mutable_tail = (
                    name == "CURRENT" or name.endswith(".log") or name.startswith("MANIFEST-")
                )
                _hash_regular_file_nofollow(
                    hasher,
                    entry_path,
                    tag=f"ls:{name}",
                    head_bytes=32 if name == "CURRENT" else 0,
                    tail_bytes=128 if is_mutable_tail else 0,
                )

    return hasher.hexdigest(), profile_label


def extract_browser_session(
    domains: Iterable[str],
    browser: str = "chrome",
    profile: Optional[str] = None,
    db_path: Optional[Path] = None,
    leveldb_path: Optional[Path] = None,
    aes_key: Optional[bytes] = None,
    include_cookies: bool = True,
    include_local_storage: bool = True,
    refresh_key: bool = False,
    cache_key: bool = False,
    all_domains: bool = False,
) -> tuple[List[CookieDict], List[OriginEntry], str]:
    """Extract both SQLite Cookies and LevelDB LocalStorage for `domains` without locking the browser.

    Returns `(cookies, origins, profile_label)`.
    """
    domain_list = list(domains)
    if all_domains:
        normalized_domains: Optional[List[str]] = None
    else:
        if not domain_list:
            raise BrowserProfileError(
                "At least one domain is required (or pass all_domains=True / --all-domains)."
            )
        normalized_domains = [normalize_domain_filter(d) for d in domain_list]

    cookies: List[CookieDict] = []
    source_cookie_db: Optional[Path] = None
    effective_profile = resolve_effective_profile(profile)
    profile_label = effective_profile or "Default"

    if include_cookies:
        cookies, source_cookie_db = extract_cookies(
            domains=domain_list,
            browser=browser,
            profile=effective_profile,
            db_path=db_path,
            aes_key=aes_key,
            refresh_key=refresh_key,
            cache_key=cache_key,
            all_domains=all_domains,
        )
        profile_label = profile_dir_from_cookie_db(source_cookie_db).name

    origins: List[OriginEntry] = []
    if include_local_storage:
        ls_dir = resolve_localstorage_dir(
            browser=browser,
            profile=effective_profile,
            leveldb_path=leveldb_path,
            cookie_db=source_cookie_db,
        )
        if ls_dir is not None:
            origins = extract_local_storage(ls_dir, normalized_domains, all_domains=all_domains)
            if not include_cookies:
                profile_label = ls_dir.parent.parent.name

    return cookies, origins, profile_label


def _read_meta_version(cur: sqlite3.Cursor) -> Optional[int]:
    try:
        cur.execute("SELECT value FROM meta WHERE key = 'version'")
        row = cur.fetchone()
        if row and row[0] is not None:
            return int(str(row[0]))
    except (sqlite3.Error, ValueError):
        pass
    return None
