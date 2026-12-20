"""StorageState Provider protocol (`sessfork.provider.v1`), discovery, and built-in registry.

Security invariants (RFC-001 §2.2):
- External provider slugs match `^[a-z0-9][a-z0-9-]{0,31}$` (fail-closed).
- External executables are discovered only in `~/.sessfork/providers/` (0700, non-symlink,
  uid-owned, non-group/world-writable) and absolute `PATH` directories (skipping empty / relative
  entries like `.`, rejecting symlinks and group/world-writable binaries).
- Providers never write directly to `state.json`. The coordinator pre-creates a 0600 `O_NOFOLLOW`
  staging file inside `<state_dir>/.staging/` (0700), passes requests via stdin JSON (never secrets
  in argv), enforces bounded stdout (64 KiB) and stderr (16 KiB), kills the entire process group on
  timeout (SIGTERM -> 2s -> SIGKILL), verifies staging file integrity/size (<= 16 MiB), scans
  stdout/stderr for any echoed credential material (Zero-Secret-Echo), re-filters every cookie and
  origin against requested domains, clamps TTL <= 7d, commits atomically under the state lock, and
  unconditionally unlinks the staging file in `finally`.
"""

from __future__ import annotations

import errno
import ipaddress
import json
import math
import os
import re
import secrets
import signal
import stat
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

from sessfork import __version__
from sessfork.chrome import (
    BrowserProfileError,
    CookieDict,
    compute_browser_source_fingerprint,
    extract_browser_session,
    normalize_domain_filter,
    real_user_home,
)
from sessfork.crypto import BROWSER_KEYRING_MAP, CryptoError
from sessfork.localstorage import LevelDBFormatError, OriginEntry
from sessfork.moli_bridge import find_rust_mcp_binary, get_rust_mcp_version
from sessfork.profiles import default_profiles_dir, list_profiles, load_profile
from sessfork.state import (
    DEFAULT_STATE_PATH,
    MAX_TTL_SECS,
    _read_regular_file_nofollow,
    build_fork_scope_key,
    hot_reload_state_path,
    list_state_domains,
    load_provenance,
    record_source_fingerprint_cache,
    try_short_circuit_unchanged_fork,
    upsert_session_state,
)
from sessfork.vendors import SUPPORTED_IMPORT_VENDORS, discover_and_import_vendors

PROVIDER_PROTOCOL = "sessfork.provider.v1"
PROVIDER_NAME_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,31}\Z")
PROVIDER_EXE_PREFIX = "sessfork-provider-"
PROVIDERS_DIRNAME = "providers"
STAGING_DIRNAME = ".staging"

MAX_PROVIDER_STDOUT_BYTES = 64 * 1024
MAX_PROVIDER_STDERR_BYTES = 16 * 1024
MAX_STAGING_BYTES = 16 * 1024 * 1024
DEFAULT_PROVIDER_TIMEOUT_SECS = 30
MAX_PROVIDER_TIMEOUT_SECS = 120
DESCRIBE_TIMEOUT_SECS = 5
HEALTH_TIMEOUT_SECS = 5
MIN_SECRET_SCAN_LEN = 12

# Standardized exit codes (RFC-001 §2.2.6)
EXIT_OK = 0
EXIT_INTERNAL_ERROR = 1
EXIT_INVALID_REQUEST = 2
EXIT_AUTH_REQUIRED = 10
EXIT_PERMISSION_DENIED = 11
EXIT_SOURCE_UNAVAILABLE = 12
EXIT_CRYPTO_UNSUPPORTED = 13
EXIT_TIMEOUT = 14
EXIT_POLICY_BLOCKED = 15

EXIT_CODE_TO_ERROR_CODE: Dict[int, str] = {
    EXIT_OK: "OK",
    EXIT_INTERNAL_ERROR: "INTERNAL_ERROR",
    EXIT_INVALID_REQUEST: "INVALID_REQUEST",
    EXIT_AUTH_REQUIRED: "AUTH_REQUIRED",
    EXIT_PERMISSION_DENIED: "PERMISSION_DENIED",
    EXIT_SOURCE_UNAVAILABLE: "SOURCE_UNAVAILABLE",
    EXIT_CRYPTO_UNSUPPORTED: "CRYPTO_UNSUPPORTED",
    EXIT_TIMEOUT: "TIMEOUT",
    EXIT_POLICY_BLOCKED: "POLICY_BLOCKED",
}

ERROR_CODE_TO_EXIT_CODE: Dict[str, int] = {
    "OK": EXIT_OK,
    "INTERNAL_ERROR": EXIT_INTERNAL_ERROR,
    "INVALID_REQUEST": EXIT_INVALID_REQUEST,
    "INVALID_DOMAIN": EXIT_INVALID_REQUEST,
    "AUTH_REQUIRED": EXIT_AUTH_REQUIRED,
    "PERMISSION_DENIED": EXIT_PERMISSION_DENIED,
    "SOURCE_UNAVAILABLE": EXIT_SOURCE_UNAVAILABLE,
    "CRYPTO_UNSUPPORTED": EXIT_CRYPTO_UNSUPPORTED,
    "TIMEOUT": EXIT_TIMEOUT,
    "POLICY_BLOCKED": EXIT_POLICY_BLOCKED,
    "PROVIDER_SECRET_ECHO_VIOLATION": EXIT_POLICY_BLOCKED,
}

BUILTIN_PROVIDER_NAMES: Tuple[str, ...] = (
    "chrome-local",
    "native-host",
    "fingerprint-vendor",
    "file-import",
)

_PROVIDER_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.")
_RFC1123_LABEL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


class ProviderError(RuntimeError):
    """Structured fail-closed provider error mapped to RFC-001 §2.2.6 exit codes."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        exit_code: Optional[int] = None,
        hint: Optional[str] = None,
        retryable: bool = False,
        provider: Optional[str] = None,
        subcode: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = (
            int(exit_code)
            if exit_code is not None
            else ERROR_CODE_TO_EXIT_CODE.get(code, EXIT_INTERNAL_ERROR)
        )
        self.hint = hint
        self.retryable = bool(retryable)
        self.provider = provider
        self.subcode = subcode

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "code": self.code,
            "message": self.message,
            "retryable": self.retryable,
        }
        if self.subcode:
            out["subcode"] = self.subcode
        if self.hint:
            out["hint"] = self.hint
        return out


@dataclass
class ProviderSyncResult:
    """Redacted result returned after a provider sync commits to the managed Vault."""

    provider: str
    provider_version: str
    method: str
    source_label: str
    domains: List[str]
    state_file: Path
    hot_reload_state_file: Path
    upserted_cookies: int = 0
    total_cookies: int = 0
    upserted_ls_keys: int = 0
    total_origins: int = 0
    dropped_foreign_cookies: int = 0
    dropped_foreign_origins: int = 0
    ttl_secs: int = 0
    ttl_expires_at: Optional[int] = None
    source_fingerprint: Optional[str] = None
    short_circuited: bool = False
    warnings: List[str] = field(default_factory=list)
    push_mode: bool = False
    guidance: Optional[str] = None
    extra: Dict[str, Any] = field(default_factory=dict)


def validate_provider_name(name: str) -> str:
    """Validate an external/built-in provider slug against `^[a-z0-9][a-z0-9-]{0,31}$`."""
    if not isinstance(name, str) or not PROVIDER_NAME_RE.match(name):
        raise ProviderError(
            "INVALID_REQUEST",
            f"Invalid provider name {name!r}; must match ^[a-z0-9][a-z0-9-]{{0,31}}$",
            exit_code=EXIT_INVALID_REQUEST,
        )
    return name


def parse_provider_options(raw_opts: Optional[Sequence[str]]) -> Dict[str, str]:
    """Parse repeatable `--provider-opt key=val` CLI flags fail-closed."""
    parsed: Dict[str, str] = {}
    for item in raw_opts or ():
        if not isinstance(item, str) or "=" not in item:
            raise ProviderError(
                "INVALID_REQUEST",
                f"Invalid --provider-opt {item!r}; expected 'key=val'",
                exit_code=EXIT_INVALID_REQUEST,
            )
        key, val = item.split("=", 1)
        clean_key = key.strip()
        if (
            not clean_key
            or len(clean_key) > 64
            or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in clean_key)
        ):
            raise ProviderError(
                "INVALID_REQUEST",
                f"Invalid --provider-opt key {key!r}",
                exit_code=EXIT_INVALID_REQUEST,
            )
        if "\x00" in val:
            raise ProviderError(
                "INVALID_REQUEST",
                f"Refusing NUL byte in --provider-opt value for {clean_key!r}",
                exit_code=EXIT_INVALID_REQUEST,
            )
        parsed[clean_key] = val
    return parsed


def validate_ttl_secs(ttl_secs: Optional[int]) -> int:
    """Validate TTL seconds in `0..=MAX_TTL_SECS` (7 days)."""
    if ttl_secs is None:
        return 0
    if isinstance(ttl_secs, bool) or not isinstance(ttl_secs, int) or not (0 <= ttl_secs <= MAX_TTL_SECS):
        raise ProviderError(
            "INVALID_REQUEST",
            f"Invalid --ttl value {ttl_secs!r}; expected integer in 0..={MAX_TTL_SECS} (7 days)",
            exit_code=EXIT_INVALID_REQUEST,
        )
    return ttl_secs


def validate_timeout_secs(timeout_secs: Optional[int]) -> int:
    """Validate provider timeout seconds in `1..=MAX_PROVIDER_TIMEOUT_SECS` (120s)."""
    if timeout_secs is None:
        return DEFAULT_PROVIDER_TIMEOUT_SECS
    if (
        isinstance(timeout_secs, bool)
        or not isinstance(timeout_secs, int)
        or not (1 <= timeout_secs <= MAX_PROVIDER_TIMEOUT_SECS)
    ):
        raise ProviderError(
            "INVALID_REQUEST",
            f"Invalid provider timeout {timeout_secs!r}; expected integer in 1..={MAX_PROVIDER_TIMEOUT_SECS}",
            exit_code=EXIT_INVALID_REQUEST,
        )
    return timeout_secs


def validate_provider_domains(
    domains: Sequence[str],
    *,
    allow_empty: bool = False,
) -> List[str]:
    """Validate and deduplicate requested domains upfront (fail-closed, exit code 2)."""
    if not domains:
        if allow_empty:
            return []
        raise ProviderError(
            "INVALID_DOMAIN",
            "At least one concrete domain is required for provider sync.",
            exit_code=EXIT_INVALID_REQUEST,
        )
    out: List[str] = []
    seen: Set[str] = set()
    for raw in domains:
        if not isinstance(raw, str):
            raise ProviderError(
                "INVALID_DOMAIN",
                f"Invalid domain value: {raw!r}",
                exit_code=EXIT_INVALID_REQUEST,
            )
        stripped = raw.strip()
        if not stripped or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in stripped):
            raise ProviderError(
                "INVALID_DOMAIN",
                f"Domain must be non-empty without whitespace or control chars: {raw!r}",
                exit_code=EXIT_INVALID_REQUEST,
            )
        try:
            norm = normalize_domain_filter(stripped)
        except BrowserProfileError as exc:
            raise ProviderError(
                "INVALID_DOMAIN",
                str(exc),
                exit_code=EXIT_INVALID_REQUEST,
            ) from exc
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def _is_valid_rfc1123_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    if host == "localhost":
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if "." not in host:
        return False
    return all(_RFC1123_LABEL_RE.match(lbl) is not None for lbl in host.split("."))


def _is_ip_or_localhost(host: str) -> bool:
    clean = host.strip().lstrip(".").rstrip(".").lower()
    if clean == "localhost":
        return True
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def sanitize_cookie_domain(raw: Any) -> Optional[str]:
    """Validate and normalize a Playwright cookie domain (aligned with `native_host.rs`)."""
    if not isinstance(raw, str):
        return None
    trimmed = raw.strip()
    if (
        not trimmed
        or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in trimmed)
        or "/" in trimmed
        or "@" in trimmed
        or ".." in trimmed
        or trimmed.endswith(".")
    ):
        return None
    lower = trimmed.lower()
    leading_dot = lower.startswith(".")
    bare = lower[1:] if leading_dot else lower
    if not _is_valid_rfc1123_hostname(bare):
        return None
    if leading_dot and _is_ip_or_localhost(bare):
        return None
    return f".{bare}" if leading_dot else bare


def host_matches_domain(host: str, domain: str) -> bool:
    """Match a cookie/origin host against an allowed domain (exact-only for IP/localhost)."""
    h = host.strip().lstrip(".").rstrip(".").lower()
    d = domain.strip().lstrip(".").rstrip(".").lower()
    if not h or not d:
        return False
    if _is_ip_or_localhost(d):
        return h == d
    return h == d or h.endswith("." + d)


def extract_origin_host(raw_origin: Any) -> Optional[Tuple[str, str]]:
    """Validate an origin string and return `(normalized_origin, host_lower)`."""
    if not isinstance(raw_origin, str):
        return None
    trimmed = raw_origin.strip()
    if not trimmed or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in trimmed):
        return None
    parsed = urlparse(trimmed)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return None
    if not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None
    host_lower = parsed.hostname.lower()
    if not _is_valid_rfc1123_hostname(host_lower):
        return None
    is_ipv6 = ":" in host_lower
    host_render = f"[{host_lower}]" if is_ipv6 else host_lower
    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        norm_origin = f"{scheme}://{host_render}:{port}"
    else:
        norm_origin = f"{scheme}://{host_render}"
    return norm_origin, host_lower


def _normalize_same_site(raw: Any) -> str:
    if isinstance(raw, str):
        low = raw.strip().lower()
        if low == "strict":
            return "Strict"
        if low in ("none", "no_restriction"):
            return "None"
    return "Lax"


def filter_storage_state_for_domains(
    state_doc: Mapping[str, Any],
    allowed_domains: Sequence[str],
    *,
    include_cookies: bool = True,
    include_local_storage: bool = True,
    ttl_secs: int = 0,
    now: Optional[float] = None,
    provider_name: Optional[str] = None,
) -> Tuple[List[CookieDict], List[OriginEntry], int, int]:
    """Defense-in-depth domain re-filter and schema normalizer for provider staging output.

    Drops any cookie or origin outside `allowed_domains`, counts `dropped_foreign_cookies` and
    `dropped_foreign_origins`, clamps cookie `expires` when `ttl_secs > 0`, and aborts with
    `POLICY_BLOCKED` if the staging document had entries and 100% of them were foreign.
    """
    if not isinstance(state_doc, Mapping):
        raise ProviderError(
            "POLICY_BLOCKED",
            "Staging storageState must be a JSON object.",
            exit_code=EXIT_POLICY_BLOCKED,
            provider=provider_name,
        )

    raw_cookies = state_doc.get("cookies", [])
    raw_origins = state_doc.get("origins", [])
    if not isinstance(raw_cookies, list) or not isinstance(raw_origins, list):
        raise ProviderError(
            "POLICY_BLOCKED",
            "Staging storageState 'cookies' and 'origins' must be JSON arrays.",
            exit_code=EXIT_POLICY_BLOCKED,
            provider=provider_name,
        )

    eff_now = time.time() if now is None else float(now)
    ttl_deadline: Optional[float] = float(int(eff_now) + ttl_secs) if ttl_secs > 0 else None

    kept_cookies: List[CookieDict] = []
    dropped_foreign_cookies = 0
    raw_cookie_count = 0

    if include_cookies:
        for item in raw_cookies:
            if not isinstance(item, Mapping):
                continue
            raw_cookie_count += 1
            raw_name = item.get("name")
            raw_val = item.get("value")
            if not isinstance(raw_name, str) or not raw_name.strip() or not isinstance(raw_val, str):
                dropped_foreign_cookies += 1
                continue
            clean_dom = sanitize_cookie_domain(item.get("domain"))
            if clean_dom is None or not any(
                host_matches_domain(clean_dom, d) for d in allowed_domains
            ):
                dropped_foreign_cookies += 1
                continue

            raw_path = item.get("path")
            clean_path = (
                raw_path
                if isinstance(raw_path, str) and raw_path.startswith("/")
                else "/"
            )
            raw_exp = item.get("expires", item.get("expirationDate", -1))
            if (
                isinstance(raw_exp, (int, float))
                and not isinstance(raw_exp, bool)
                and math.isfinite(raw_exp)
                and raw_exp > 0
            ):
                expires_val: float = float(raw_exp)
            else:
                expires_val = -1
            if ttl_deadline is not None:
                if expires_val > 0 and expires_val < ttl_deadline:
                    pass
                else:
                    expires_val = ttl_deadline

            kept_cookies.append(
                {
                    "name": raw_name.strip(),
                    "value": raw_val,
                    "domain": clean_dom,
                    "path": clean_path,
                    "expires": expires_val,
                    "httpOnly": bool(item.get("httpOnly", False)),
                    "secure": bool(item.get("secure", False)),
                    "sameSite": _normalize_same_site(item.get("sameSite")),
                }
            )

    kept_origins: List[OriginEntry] = []
    dropped_foreign_origins = 0
    raw_origin_count = 0

    if include_local_storage:
        for entry in raw_origins:
            if not isinstance(entry, Mapping):
                continue
            raw_origin_count += 1
            parsed_orig = extract_origin_host(entry.get("origin"))
            if parsed_orig is None:
                dropped_foreign_origins += 1
                continue
            norm_origin, host_lower = parsed_orig
            if not any(host_matches_domain(host_lower, d) for d in allowed_domains):
                dropped_foreign_origins += 1
                continue
            raw_ls = entry.get("localStorage", [])
            if not isinstance(raw_ls, list):
                continue
            clean_ls: List[Dict[str, str]] = []
            for kv in raw_ls:
                if not isinstance(kv, Mapping):
                    continue
                k = kv.get("name")
                v = kv.get("value")
                if isinstance(k, str) and k and isinstance(v, str):
                    clean_ls.append({"name": k, "value": v})
            if clean_ls:
                kept_origins.append({"origin": norm_origin, "localStorage": clean_ls})

    raw_total = raw_cookie_count + raw_origin_count
    dropped_total = dropped_foreign_cookies + dropped_foreign_origins
    kept_total = len(kept_cookies) + len(kept_origins)
    if raw_total > 0 and kept_total == 0 and dropped_total > 0:
        raise ProviderError(
            "POLICY_BLOCKED",
            (
                f"All {dropped_total} staging entry/entries returned by provider were outside "
                f"the requested domain allowlist ({', '.join(allowed_domains)}); commit aborted."
            ),
            exit_code=EXIT_POLICY_BLOCKED,
            provider=provider_name,
        )

    return kept_cookies, kept_origins, dropped_foreign_cookies, dropped_foreign_origins


def extract_staging_secrets(staging_doc: Any) -> Set[str]:
    """Collect non-empty cookie/localStorage values (`len >= 12`) for Zero-Secret-Echo scanning."""
    secrets_set: Set[str] = set()
    if not isinstance(staging_doc, Mapping):
        return secrets_set
    raw_cookies = staging_doc.get("cookies")
    if isinstance(raw_cookies, list):
        for item in raw_cookies:
            if isinstance(item, Mapping):
                val = item.get("value")
                if isinstance(val, str) and len(val) >= MIN_SECRET_SCAN_LEN:
                    secrets_set.add(val)
    raw_origins = staging_doc.get("origins")
    if isinstance(raw_origins, list):
        for entry in raw_origins:
            if not isinstance(entry, Mapping):
                continue
            ls_items = entry.get("localStorage")
            if isinstance(ls_items, list):
                for kv in ls_items:
                    if isinstance(kv, Mapping):
                        val = kv.get("value")
                        if isinstance(val, str) and len(val) >= MIN_SECRET_SCAN_LEN:
                            secrets_set.add(val)
    return secrets_set


def detect_secret_echo(
    outputs: Sequence[str],
    staging_secrets: Iterable[str] = (),
) -> bool:
    """Return True if any provider stdout/stderr text echoes a secret value or JWT."""
    non_empty = [text for text in outputs if text]
    if not non_empty:
        return False
    for text in non_empty:
        if "eyJ" in text and _PROVIDER_JWT_RE.search(text):
            return True
    secret_list = list(staging_secrets)
    if not secret_list:
        return False
    for val in secret_list:
        escaped = json.dumps(val, ensure_ascii=False)[1:-1]
        for text in non_empty:
            if val in text:
                return True
            if escaped != val and escaped in text:
                return True
    return False


def _raise_secret_echo_violation(provider_name: str) -> None:
    raise ProviderError(
        "POLICY_BLOCKED",
        (
            "POLICY_BLOCKED (PROVIDER_SECRET_ECHO_VIOLATION): "
            f"provider '{provider_name}' echoed credential material on stdout/stderr; "
            "raw output discarded and commit aborted."
        ),
        exit_code=EXIT_POLICY_BLOCKED,
        hint="Providers must write credentials ONLY to --staging-file and emit redacted counts on stdout.",
        provider=provider_name,
        subcode="PROVIDER_SECRET_ECHO_VIOLATION",
    )


def _provider_exe_name(name: str) -> str:
    suffix = ".exe" if sys.platform == "win32" else ""
    return f"{PROVIDER_EXE_PREFIX}{name}{suffix}"


def _providers_dir(base_dir: Optional[Path] = None) -> Path:
    root = (base_dir or (real_user_home() / ".sessfork")).expanduser()
    return root / PROVIDERS_DIRNAME


def _check_local_providers_dir(pdir: Path) -> Tuple[bool, Optional[str]]:
    """Verify `~/.sessfork/providers/` is a non-symlink, uid-owned, 0700 directory."""
    try:
        st = os.lstat(pdir)
    except FileNotFoundError:
        return False, None
    except OSError as exc:
        return False, f"Cannot inspect providers directory {pdir}: {exc}"
    if stat.S_ISLNK(st.st_mode):
        return False, f"Refusing symlinked providers directory: {pdir}"
    if not stat.S_ISDIR(st.st_mode):
        return False, f"Providers path is not a directory: {pdir}"
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        return False, f"Providers directory is not owned by current user: {pdir}"
    if stat.S_IMODE(st.st_mode) != 0o700:
        return False, f"Providers directory must have 0700 permissions: {pdir}"
    return True, None


def _check_provider_binary(
    path: Path,
    *,
    require_uid_owner: bool,
) -> Tuple[bool, Optional[str]]:
    """Verify a provider executable is a regular non-symlink non-group/world-writable file."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False, None
    except OSError as exc:
        return False, f"Cannot inspect provider binary {path}: {exc}"
    if stat.S_ISLNK(st.st_mode):
        return False, f"Refusing symlinked provider executable: {path}"
    if not stat.S_ISREG(st.st_mode):
        return False, f"Refusing non-regular provider executable: {path}"
    if require_uid_owner and hasattr(os, "getuid") and st.st_uid != os.getuid():
        return False, f"Refusing provider executable not owned by current user: {path}"
    if st.st_mode & 0o022:
        return False, f"Refusing group/world-writable provider executable: {path}"
    if not os.access(path, os.X_OK) or (sys.platform != "win32" and (st.st_mode & 0o111) == 0):
        return False, f"Provider binary is not executable: {path}"
    return True, None


def discover_external_provider_binary(
    name: str,
    *,
    base_dir: Optional[Path] = None,
    path_env: Optional[str] = None,
) -> Path:
    """Resolve `sessfork-provider-<name>` from `~/.sessfork/providers/` then absolute `PATH` dirs."""
    clean_name = validate_provider_name(name)
    exe_name = _provider_exe_name(clean_name)
    policy_violation: Optional[str] = None

    pdir = _providers_dir(base_dir)
    dir_ok, dir_err = _check_local_providers_dir(pdir)
    if dir_ok:
        cand = pdir / exe_name
        bin_ok, bin_err = _check_provider_binary(cand, require_uid_owner=True)
        if bin_ok:
            return cand
        if bin_err is not None:
            # Fail closed immediately on a tampered/insecure local provider binary rather
            # than silently falling through to a different executable on PATH.
            raise ProviderError(
                "POLICY_BLOCKED",
                bin_err,
                exit_code=EXIT_POLICY_BLOCKED,
                provider=clean_name,
            )
    elif dir_err is not None:
        # Turn an insecure ~/.sessfork/providers dir into an immediate hard policy block
        # if the directory itself is a symlink trap or hosts the requested binary.
        if pdir.is_symlink() or (pdir.is_dir() and (pdir / exe_name).exists()):
            raise ProviderError(
                "POLICY_BLOCKED",
                dir_err,
                exit_code=EXIT_POLICY_BLOCKED,
                provider=clean_name,
            )

    raw_path = os.environ.get("PATH", "") if path_env is None else path_env
    for raw_entry in raw_path.split(os.pathsep):
        entry = raw_entry.strip()
        if not entry or not os.path.isabs(entry):
            # Strictly skip empty entries and relative directories like `.` or `./bin`.
            continue
        dir_path = Path(entry)
        cand = dir_path / exe_name
        bin_ok, bin_err = _check_provider_binary(cand, require_uid_owner=False)
        if bin_ok:
            return cand
        if bin_err is not None and policy_violation is None:
            policy_violation = bin_err

    if policy_violation is not None:
        raise ProviderError(
            "POLICY_BLOCKED",
            policy_violation,
            exit_code=EXIT_POLICY_BLOCKED,
            provider=clean_name,
        )

    raise ProviderError(
        "SOURCE_UNAVAILABLE",
        f"External provider '{clean_name}' not found (expected '{exe_name}' in {pdir} or PATH).",
        exit_code=EXIT_SOURCE_UNAVAILABLE,
        hint=f"Install '{exe_name}' into {pdir} (dir 0700, binary 0700) or an absolute directory on PATH.",
        provider=clean_name,
    )


def discover_all_external_providers(
    *,
    base_dir: Optional[Path] = None,
    path_env: Optional[str] = None,
) -> Dict[str, Path]:
    """Scan `~/.sessfork/providers/` and absolute `PATH` dirs for valid external providers."""
    found: Dict[str, Path] = {}
    suffix = ".exe" if sys.platform == "win32" else ""

    def _scan_dir(directory: Path, *, require_uid: bool) -> None:
        try:
            entries = sorted(directory.iterdir(), key=lambda p: p.name)
        except OSError:
            return
        for cand in entries:
            fname = cand.name
            if not fname.startswith(PROVIDER_EXE_PREFIX):
                continue
            if suffix and not fname.endswith(suffix):
                continue
            slug = fname[len(PROVIDER_EXE_PREFIX) : len(fname) - len(suffix) if suffix else None]
            if not PROVIDER_NAME_RE.match(slug):
                continue
            if slug in found:
                continue
            ok, _ = _check_provider_binary(cand, require_uid_owner=require_uid)
            if ok:
                found[slug] = cand

    pdir = _providers_dir(base_dir)
    dir_ok, _ = _check_local_providers_dir(pdir)
    if dir_ok:
        _scan_dir(pdir, require_uid=True)

    raw_path = os.environ.get("PATH", "") if path_env is None else path_env
    seen_dirs: Set[str] = set()
    for raw_entry in raw_path.split(os.pathsep):
        entry = raw_entry.strip()
        if not entry or not os.path.isabs(entry) or entry in seen_dirs:
            continue
        seen_dirs.add(entry)
        dir_path = Path(entry)
        if dir_path.is_dir():
            _scan_dir(dir_path, require_uid=False)

    return found


def _ensure_staging_dir(state_path: Path) -> Path:
    raw_state = state_path.expanduser()
    if raw_state.parent.is_symlink():
        raise ProviderError(
            "POLICY_BLOCKED",
            f"Refusing symlinked state directory: {raw_state.parent}",
            exit_code=EXIT_POLICY_BLOCKED,
        )
    raw_state.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent_st = os.lstat(raw_state.parent)
    if stat.S_ISLNK(parent_st.st_mode) or not stat.S_ISDIR(parent_st.st_mode):
        raise ProviderError(
            "POLICY_BLOCKED",
            f"State parent is not a regular directory: {raw_state.parent}",
            exit_code=EXIT_POLICY_BLOCKED,
        )
    if hasattr(os, "getuid") and parent_st.st_uid != os.getuid():
        raise ProviderError(
            "POLICY_BLOCKED",
            f"State parent directory is not owned by current user: {raw_state.parent}",
            exit_code=EXIT_POLICY_BLOCKED,
        )
    if stat.S_IMODE(parent_st.st_mode) != 0o700:
        os.chmod(raw_state.parent, 0o700)

    staging_dir = raw_state.parent / STAGING_DIRNAME
    if staging_dir.is_symlink():
        raise ProviderError(
            "POLICY_BLOCKED",
            f"Refusing symlinked staging directory: {staging_dir}",
            exit_code=EXIT_POLICY_BLOCKED,
        )
    staging_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = os.lstat(staging_dir)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ProviderError(
            "POLICY_BLOCKED",
            f"Staging path is not a regular directory: {staging_dir}",
            exit_code=EXIT_POLICY_BLOCKED,
        )
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise ProviderError(
            "POLICY_BLOCKED",
            f"Staging directory is not owned by current user: {staging_dir}",
            exit_code=EXIT_POLICY_BLOCKED,
        )
    if stat.S_IMODE(st.st_mode) != 0o700:
        os.chmod(staging_dir, 0o700)
        st = os.lstat(staging_dir)
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise ProviderError(
            "POLICY_BLOCKED",
            f"Staging directory has unsafe permissions: {staging_dir}",
            exit_code=EXIT_POLICY_BLOCKED,
        )
    return staging_dir


def _create_staging_file(staging_dir: Path) -> Path:
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    for _ in range(8):
        cand = staging_dir / f"prov_{os.getpid()}_{secrets.token_hex(8)}.json"
        try:
            fd = os.open(str(cand), flags, 0o600)
        except FileExistsError:
            continue
        try:
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
        return cand
    raise ProviderError(
        "INTERNAL_ERROR",
        f"Failed to allocate unique staging file in {staging_dir}",
        exit_code=EXIT_INTERNAL_ERROR,
    )


def _read_verified_staging_file(
    staging_path: Path,
    *,
    provider_name: str,
) -> bytes:
    """Re-verify staging file via lstat + O_NOFOLLOW + fstat (regular, uid-owned, 0600, <= 16 MiB)."""
    try:
        lst = os.lstat(staging_path)
    except FileNotFoundError as exc:
        raise ProviderError(
            "POLICY_BLOCKED",
            f"Provider '{provider_name}' removed or failed to populate staging file.",
            exit_code=EXIT_POLICY_BLOCKED,
            provider=provider_name,
        ) from exc
    except OSError as exc:
        raise ProviderError(
            "POLICY_BLOCKED",
            f"Cannot inspect staging file after provider '{provider_name}': {exc}",
            exit_code=EXIT_POLICY_BLOCKED,
            provider=provider_name,
        ) from exc

    if stat.S_ISLNK(lst.st_mode):
        raise ProviderError(
            "POLICY_BLOCKED",
            f"Refusing symlinked staging file written by provider '{provider_name}'.",
            exit_code=EXIT_POLICY_BLOCKED,
            provider=provider_name,
        )
    if not stat.S_ISREG(lst.st_mode):
        raise ProviderError(
            "POLICY_BLOCKED",
            f"Refusing non-regular staging file written by provider '{provider_name}'.",
            exit_code=EXIT_POLICY_BLOCKED,
            provider=provider_name,
        )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(staging_path), flags)
    except OSError as exc:
        if exc.errno == getattr(errno, "ELOOP", -1):
            raise ProviderError(
                "POLICY_BLOCKED",
                f"Refusing symlinked staging file written by provider '{provider_name}'.",
                exit_code=EXIT_POLICY_BLOCKED,
                provider=provider_name,
            ) from exc
        raise ProviderError(
            "POLICY_BLOCKED",
            f"Failed to open staging file from provider '{provider_name}': {exc}",
            exit_code=EXIT_POLICY_BLOCKED,
            provider=provider_name,
        ) from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ProviderError(
                "POLICY_BLOCKED",
                f"Refusing non-regular staging file from provider '{provider_name}'.",
                exit_code=EXIT_POLICY_BLOCKED,
                provider=provider_name,
            )
        if hasattr(os, "getuid") and fst.st_uid != os.getuid():
            raise ProviderError(
                "POLICY_BLOCKED",
                f"Staging file is not owned by current user after provider '{provider_name}'.",
                exit_code=EXIT_POLICY_BLOCKED,
                provider=provider_name,
            )
        if stat.S_IMODE(fst.st_mode) != 0o600:
            raise ProviderError(
                "POLICY_BLOCKED",
                (
                    f"Staging file permissions changed to {oct(stat.S_IMODE(fst.st_mode))} "
                    f"(must remain 0o600) by provider '{provider_name}'."
                ),
                exit_code=EXIT_POLICY_BLOCKED,
                provider=provider_name,
            )
        if fst.st_size > MAX_STAGING_BYTES:
            raise ProviderError(
                "POLICY_BLOCKED",
                f"Staging file from provider '{provider_name}' exceeds {MAX_STAGING_BYTES} byte limit.",
                exit_code=EXIT_POLICY_BLOCKED,
                provider=provider_name,
            )
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_STAGING_BYTES:
                raise ProviderError(
                    "POLICY_BLOCKED",
                    f"Staging file from provider '{provider_name}' exceeds {MAX_STAGING_BYTES} byte limit.",
                    exit_code=EXIT_POLICY_BLOCKED,
                    provider=provider_name,
                )
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _try_extract_secrets_from_staging_best_effort(staging_path: Path) -> Set[str]:
    """Safely peek at staging JSON on failure paths ONLY to feed Zero-Secret-Echo scanning."""
    try:
        raw = _read_verified_staging_file(staging_path, provider_name="peek")
    except ProviderError:
        return set()
    if not raw.strip():
        return set()
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return set()
    return extract_staging_secrets(doc)


def _terminate_process_group(proc: subprocess.Popen[bytes], grace_secs: float = 2.0) -> None:
    """Kill the entire subprocess session/process group (SIGTERM -> 2s -> SIGKILL)."""
    if proc.poll() is not None:
        return
    if hasattr(os, "killpg"):
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        except OSError:
            try:
                proc.terminate()
            except OSError:
                pass
    else:
        try:
            proc.terminate()
        except OSError:
            pass

    try:
        proc.wait(timeout=grace_secs)
        return
    except subprocess.TimeoutExpired:
        pass

    if hasattr(os, "killpg"):
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
    else:
        try:
            proc.kill()
        except OSError:
            pass

    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass


def _run_provider_subprocess(
    cmd: Sequence[str],
    *,
    stdin_bytes: bytes,
    timeout_secs: int,
    provider_name: str,
    max_stdout: int = MAX_PROVIDER_STDOUT_BYTES,
    max_stderr: int = MAX_PROVIDER_STDERR_BYTES,
) -> Tuple[int, bytes, bytes, bool, bool]:
    """Execute an external provider with bounded pipes and process-group timeout cleanup."""
    try:
        proc = subprocess.Popen(
            list(cmd),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
        )
    except FileNotFoundError as exc:
        raise ProviderError(
            "SOURCE_UNAVAILABLE",
            f"Provider executable not found: {cmd[0]}",
            exit_code=EXIT_SOURCE_UNAVAILABLE,
            provider=provider_name,
        ) from exc
    except PermissionError as exc:
        raise ProviderError(
            "PERMISSION_DENIED",
            f"Permission denied executing provider '{provider_name}': {exc}",
            exit_code=EXIT_PERMISSION_DENIED,
            provider=provider_name,
        ) from exc
    except OSError as exc:
        raise ProviderError(
            "INTERNAL_ERROR",
            f"Failed to launch provider '{provider_name}': {exc}",
            exit_code=EXIT_INTERNAL_ERROR,
            provider=provider_name,
        ) from exc

    stdout_buf = bytearray()
    stderr_buf = bytearray()
    overflow_flags = {"stdout": False, "stderr": False}

    def _drain(stream: Any, buf: bytearray, limit: int, key: str) -> None:
        if stream is None:
            return
        try:
            while True:
                chunk = stream.read(4096)
                if not chunk:
                    break
                remaining = limit - len(buf)
                if remaining > 0:
                    buf.extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        overflow_flags[key] = True
                else:
                    overflow_flags[key] = True
        except OSError:
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass

    def _feed_stdin() -> None:
        if proc.stdin is None:
            return
        try:
            if stdin_bytes:
                proc.stdin.write(stdin_bytes)
                proc.stdin.flush()
        except OSError:
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    t_out = threading.Thread(
        target=_drain,
        args=(proc.stdout, stdout_buf, max_stdout, "stdout"),
        daemon=True,
    )
    t_err = threading.Thread(
        target=_drain,
        args=(proc.stderr, stderr_buf, max_stderr, "stderr"),
        daemon=True,
    )
    t_in = threading.Thread(target=_feed_stdin, daemon=True)
    t_out.start()
    t_err.start()
    t_in.start()

    try:
        try:
            rc = proc.wait(timeout=timeout_secs)
        except subprocess.TimeoutExpired as exc:
            _terminate_process_group(proc, grace_secs=2.0)
            t_out.join(timeout=1.0)
            t_err.join(timeout=1.0)
            t_in.join(timeout=0.5)
            raise ProviderError(
                "TIMEOUT",
                f"Provider '{provider_name}' timed out after {timeout_secs}s; process group terminated.",
                exit_code=EXIT_TIMEOUT,
                retryable=True,
                provider=provider_name,
            ) from exc
    finally:
        if proc.poll() is None:
            _terminate_process_group(proc, grace_secs=2.0)

    # Bound thread joins so a misbehaving detached grandchild cannot block indefinitely.
    t_in.join(timeout=1.0)
    t_out.join(timeout=2.0)
    t_err.join(timeout=2.0)
    return (
        int(rc),
        bytes(stdout_buf),
        bytes(stderr_buf),
        overflow_flags["stdout"],
        overflow_flags["stderr"],
    )


def _build_domain_provenance(
    *,
    domains: Sequence[str],
    cookies: Sequence[CookieDict],
    origins: Sequence[OriginEntry],
    provider: str,
    provider_version: str,
    method: str,
    source_label: str,
    synced_at: int,
    ttl_expires_at: Optional[int],
    dropped_foreign_cookies: int = 0,
    dropped_foreign_origins: int = 0,
) -> Dict[str, Dict[str, Any]]:
    """Build exact RFC-001 §2.2.5 per-domain provenance entries."""
    out: Dict[str, Dict[str, Any]] = {}
    for dom in domains:
        clean_dom = dom.strip().lstrip(".").rstrip(".").lower()
        if not clean_dom:
            continue
        matched_cookies = [
            c for c in cookies if host_matches_domain(str(c.get("domain", "")), clean_dom)
        ]
        matched_origins: List[OriginEntry] = []
        for entry in origins:
            parsed = extract_origin_host(entry.get("origin"))
            if parsed is not None and host_matches_domain(parsed[1], clean_dom):
                matched_origins.append(entry)
        out[clean_dom] = {
            "provider": provider,
            "providerVersion": provider_version,
            "method": method,
            "sourceLabel": source_label,
            "syncedAt": int(synced_at),
            "ttlExpiresAt": int(ttl_expires_at) if ttl_expires_at else None,
            "cookies": len(matched_cookies),
            "httpOnlyCookies": sum(1 for c in matched_cookies if c.get("httpOnly")),
            "origins": len(matched_origins),
            "localStorageKeys": sum(
                len(o.get("localStorage", []))
                for o in matched_origins
                if isinstance(o.get("localStorage"), list)
            ),
            "droppedForeignCookies": int(dropped_foreign_cookies),
            "droppedForeignOrigins": int(dropped_foreign_origins),
        }
    return out


def _derive_domains_from_state_items(
    cookies: Sequence[CookieDict],
    origins: Sequence[OriginEntry],
) -> List[str]:
    candidates: Set[str] = set()
    for c in cookies:
        raw_dom = str(c.get("domain", "")).strip()
        if not raw_dom:
            continue
        try:
            candidates.add(normalize_domain_filter(raw_dom))
        except BrowserProfileError:
            continue
    for o in origins:
        raw_orig = str(o.get("origin", "")).strip()
        if not raw_orig:
            continue
        try:
            candidates.add(normalize_domain_filter(raw_orig))
        except BrowserProfileError:
            continue
    collapsed: List[str] = []
    for dom in sorted(candidates, key=lambda d: (d.count("."), len(d), d)):
        if any(dom == p or dom.endswith("." + p) for p in collapsed):
            continue
        collapsed.append(dom)
    return sorted(collapsed)


def describe_external_provider(name: str, exe_path: Path) -> Dict[str, Any]:
    """Invoke `sessfork-provider-<name> describe --protocol sessfork.provider.v1`."""
    rc, raw_out, raw_err, out_over, _ = _run_provider_subprocess(
        [str(exe_path), "describe", "--protocol", PROVIDER_PROTOCOL],
        stdin_bytes=b"",
        timeout_secs=DESCRIBE_TIMEOUT_SECS,
        provider_name=name,
    )
    out_text = raw_out.decode("utf-8", errors="replace")
    err_text = raw_err.decode("utf-8", errors="replace")
    if detect_secret_echo((out_text, err_text)):
        _raise_secret_echo_violation(name)
    if out_over:
        raise ProviderError(
            "POLICY_BLOCKED",
            f"Provider '{name}' describe stdout exceeded {MAX_PROVIDER_STDOUT_BYTES} bytes.",
            exit_code=EXIT_POLICY_BLOCKED,
            provider=name,
        )
    if rc != 0:
        err_code = EXIT_CODE_TO_ERROR_CODE.get(rc, "INTERNAL_ERROR")
        detail = err_text.strip()[:300] or f"exited with status {rc}"
        raise ProviderError(
            err_code,
            f"Provider '{name}' describe failed: {detail}",
            exit_code=rc if rc in EXIT_CODE_TO_ERROR_CODE else EXIT_INTERNAL_ERROR,
            provider=name,
        )
    try:
        doc = json.loads(out_text)
    except json.JSONDecodeError as exc:
        raise ProviderError(
            "INTERNAL_ERROR",
            f"Provider '{name}' describe emitted invalid JSON: {exc}",
            exit_code=EXIT_INTERNAL_ERROR,
            provider=name,
        ) from exc
    if not isinstance(doc, dict):
        raise ProviderError(
            "INVALID_REQUEST",
            f"Provider '{name}' describe must return a JSON object (got {type(doc).__name__}).",
            exit_code=EXIT_INVALID_REQUEST,
            provider=name,
        )
    if doc.get("protocol") != PROVIDER_PROTOCOL:
        raise ProviderError(
            "INVALID_REQUEST",
            f"Provider '{name}' returned unsupported protocol {doc.get('protocol')!r} (expected {PROVIDER_PROTOCOL!r}).",
            exit_code=EXIT_INVALID_REQUEST,
            provider=name,
        )
    raw_platforms = doc.get("platforms")
    raw_capabilities = doc.get("capabilities")
    return {
        "protocol": PROVIDER_PROTOCOL,
        "name": str(doc.get("name") or name),
        "version": str(doc.get("version") or "0.0.0"),
        "description": str(doc.get("description") or ""),
        "platforms": [str(item) for item in raw_platforms] if isinstance(raw_platforms, list) else [],
        "capabilities": [str(item) for item in raw_capabilities] if isinstance(raw_capabilities, list) else [],
        "requiresUserGesture": bool(doc.get("requiresUserGesture", False)),
        "options": dict(doc.get("options") or {}) if isinstance(doc.get("options"), dict) else {},
        "kind": "external",
        "executable": str(exe_path),
    }


def health_external_provider(name: str, exe_path: Path) -> Dict[str, Any]:
    """Invoke optional `sessfork-provider-<name> health --protocol sessfork.provider.v1`."""
    try:
        rc, raw_out, raw_err, out_over, _ = _run_provider_subprocess(
            [str(exe_path), "health", "--protocol", PROVIDER_PROTOCOL],
            stdin_bytes=b"",
            timeout_secs=HEALTH_TIMEOUT_SECS,
            provider_name=name,
        )
    except ProviderError as exc:
        return {
            "protocol": PROVIDER_PROTOCOL,
            "ok": False,
            "ready": False,
            "detail": exc.message,
        }
    out_text = raw_out.decode("utf-8", errors="replace")
    err_text = raw_err.decode("utf-8", errors="replace")
    if detect_secret_echo((out_text, err_text)):
        _raise_secret_echo_violation(name)
    if out_over or rc != 0:
        return {
            "protocol": PROVIDER_PROTOCOL,
            "ok": False,
            "ready": False,
            "detail": (err_text.strip()[:200] or f"health exited with status {rc}"),
        }
    try:
        doc = json.loads(out_text)
    except json.JSONDecodeError:
        return {
            "protocol": PROVIDER_PROTOCOL,
            "ok": False,
            "ready": False,
            "detail": "health returned non-JSON output",
        }
    if not isinstance(doc, dict):
        return {
            "protocol": PROVIDER_PROTOCOL,
            "ok": False,
            "ready": False,
            "detail": "health returned invalid structure",
        }
    return {
        "protocol": PROVIDER_PROTOCOL,
        "ok": bool(doc.get("ok", False)),
        "ready": bool(doc.get("ready", doc.get("ok", False))),
        "detail": str(doc.get("detail") or "")[:300],
    }


def _sync_external_provider(
    name: str,
    exe_path: Path,
    *,
    domains: Sequence[str],
    state_path: Path = DEFAULT_STATE_PATH,
    mirror_path: Optional[Path] = None,
    include_cookies: bool = True,
    include_local_storage: bool = True,
    ttl_secs: int = 0,
    vault: Optional[str] = None,
    timeout_secs: int = DEFAULT_PROVIDER_TIMEOUT_SECS,
    options: Optional[Mapping[str, Any]] = None,
    replace_all: bool = False,
    all_domains: bool = False,
) -> ProviderSyncResult:
    """Coordinate an external `sessfork-provider-<name> sync` safely end-to-end."""
    clean_name = validate_provider_name(name)
    if all_domains:
        raise ProviderError(
            "INVALID_REQUEST",
            "External providers do not support --all-domains; specify an explicit domain allowlist.",
            exit_code=EXIT_INVALID_REQUEST,
            provider=clean_name,
        )
    norm_domains = validate_provider_domains(domains)
    eff_ttl = validate_ttl_secs(ttl_secs)
    eff_timeout = validate_timeout_secs(timeout_secs)

    staging_dir = _ensure_staging_dir(state_path)
    staging_path = _create_staging_file(staging_dir)
    request_id = f"req_{secrets.token_hex(8)}"
    req_payload = {
        "protocol": PROVIDER_PROTOCOL,
        "requestId": request_id,
        "action": "sync",
        "domains": norm_domains,
        "includeCookies": bool(include_cookies),
        "includeLocalStorage": bool(include_local_storage),
        "ttlSecs": eff_ttl,
        "vault": vault or "default",
        "timeoutSecs": eff_timeout,
        "options": dict(options or {}),
    }
    stdin_bytes = (json.dumps(req_payload, ensure_ascii=False) + "\n").encode("utf-8")

    try:
        rc, raw_out, raw_err, out_over, _ = _run_provider_subprocess(
            [
                str(exe_path),
                "sync",
                "--protocol",
                PROVIDER_PROTOCOL,
                "--staging-file",
                str(staging_path),
            ],
            stdin_bytes=stdin_bytes,
            timeout_secs=eff_timeout,
            provider_name=clean_name,
        )
        out_text = raw_out.decode("utf-8", errors="replace")
        err_text = raw_err.decode("utf-8", errors="replace")

        if rc != 0:
            peek_secrets = _try_extract_secrets_from_staging_best_effort(staging_path)
            if detect_secret_echo((out_text, err_text), peek_secrets):
                _raise_secret_echo_violation(clean_name)

            # Parse standardized failure receipt if present (never echo raw secrets)
            parsed_err: Optional[Dict[str, Any]] = None
            try:
                receipt_doc = json.loads(out_text)
                if isinstance(receipt_doc, dict) and isinstance(receipt_doc.get("error"), dict):
                    parsed_err = receipt_doc["error"]
            except json.JSONDecodeError:
                parsed_err = None

            mapped_exit = rc if rc in EXIT_CODE_TO_ERROR_CODE else EXIT_INTERNAL_ERROR
            default_code = EXIT_CODE_TO_ERROR_CODE.get(mapped_exit, "INTERNAL_ERROR")
            if parsed_err is not None:
                err_code = str(parsed_err.get("code") or default_code)
                if err_code in ERROR_CODE_TO_EXIT_CODE and rc not in EXIT_CODE_TO_ERROR_CODE:
                    mapped_exit = ERROR_CODE_TO_EXIT_CODE[err_code]
                err_msg = str(parsed_err.get("message") or "").strip()[:500] or (
                    f"Provider '{clean_name}' failed with exit code {rc}."
                )
                err_hint = (
                    str(parsed_err.get("hint")).strip()[:300]
                    if parsed_err.get("hint")
                    else None
                )
                retryable = bool(parsed_err.get("retryable", False))
            else:
                err_code = default_code
                sanitized_stderr = err_text.strip()[:300]
                err_msg = (
                    f"Provider '{clean_name}' failed (exit {rc}): {sanitized_stderr}"
                    if sanitized_stderr
                    else f"Provider '{clean_name}' failed with exit code {rc}."
                )
                err_hint = None
                retryable = mapped_exit == EXIT_TIMEOUT
            raise ProviderError(
                err_code,
                err_msg,
                exit_code=mapped_exit,
                hint=err_hint,
                retryable=retryable,
                provider=clean_name,
            )

        if out_over:
            peek_secrets = _try_extract_secrets_from_staging_best_effort(staging_path)
            if detect_secret_echo((out_text, err_text), peek_secrets):
                _raise_secret_echo_violation(clean_name)
            raise ProviderError(
                "POLICY_BLOCKED",
                f"Provider '{clean_name}' stdout exceeded {MAX_PROVIDER_STDOUT_BYTES} byte limit.",
                exit_code=EXIT_POLICY_BLOCKED,
                provider=clean_name,
            )

        # Verify staging file strictly BEFORE reading/parsing
        raw_staging = _read_verified_staging_file(staging_path, provider_name=clean_name)
        try:
            staging_doc = json.loads(raw_staging.decode("utf-8")) if raw_staging.strip() else {}
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            if detect_secret_echo((out_text, err_text)):
                _raise_secret_echo_violation(clean_name)
            raise ProviderError(
                "POLICY_BLOCKED",
                f"Provider '{clean_name}' wrote invalid UTF-8/JSON to staging file: {exc}",
                exit_code=EXIT_POLICY_BLOCKED,
                provider=clean_name,
            ) from exc

        # Zero-Secret-Echo defensive scanner runs BEFORE trusting/logging any stdout or stderr!
        staging_secrets = extract_staging_secrets(staging_doc)
        if detect_secret_echo((out_text, err_text), staging_secrets):
            _raise_secret_echo_violation(clean_name)

        # Parse and validate redacted stdout receipt
        try:
            receipt = json.loads(out_text)
        except json.JSONDecodeError as exc:
            raise ProviderError(
                "INTERNAL_ERROR",
                f"Provider '{clean_name}' emitted non-JSON receipt on stdout: {exc}",
                exit_code=EXIT_INTERNAL_ERROR,
                provider=clean_name,
            ) from exc

        if not isinstance(receipt, dict) or receipt.get("protocol") != PROVIDER_PROTOCOL:
            raise ProviderError(
                "INVALID_REQUEST",
                f"Provider '{clean_name}' receipt missing protocol '{PROVIDER_PROTOCOL}'.",
                exit_code=EXIT_INVALID_REQUEST,
                provider=clean_name,
            )
        receipt_req_id = receipt.get("requestId")
        if receipt_req_id is not None and receipt_req_id != request_id:
            raise ProviderError(
                "POLICY_BLOCKED",
                f"Provider '{clean_name}' returned mismatched requestId.",
                exit_code=EXIT_POLICY_BLOCKED,
                provider=clean_name,
            )
        if not receipt.get("ok"):
            err_obj = receipt.get("error") if isinstance(receipt.get("error"), dict) else {}
            err_code = str(err_obj.get("code") or "INTERNAL_ERROR")
            err_msg = str(err_obj.get("message") or f"Provider '{clean_name}' reported ok=false.")[:500]
            err_hint = str(err_obj.get("hint"))[:300] if err_obj.get("hint") else None
            raise ProviderError(
                err_code,
                err_msg,
                exit_code=ERROR_CODE_TO_EXIT_CODE.get(err_code, EXIT_INTERNAL_ERROR),
                hint=err_hint,
                retryable=bool(err_obj.get("retryable", False)),
                provider=clean_name,
            )

        # Defense-in-depth domain re-filtering & TTL clamping
        now_ts = time.time()
        kept_cookies, kept_origins, dropped_cookies, dropped_origins = filter_storage_state_for_domains(
            staging_doc,
            norm_domains,
            include_cookies=include_cookies,
            include_local_storage=include_local_storage,
            ttl_secs=eff_ttl,
            now=now_ts,
            provider_name=clean_name,
        )

        prov_version = str(receipt.get("providerVersion") or "0.0.0")[:64]
        method = str(receipt.get("method") or "external-provider")[:128]
        source_label = str(receipt.get("sourceLabel") or clean_name)[:128]
        ttl_expires_at = (int(now_ts) + eff_ttl) if eff_ttl > 0 else None
        prov_map = _build_domain_provenance(
            domains=norm_domains,
            cookies=kept_cookies,
            origins=kept_origins,
            provider=clean_name,
            provider_version=prov_version,
            method=method,
            source_label=source_label,
            synced_at=int(now_ts),
            ttl_expires_at=ttl_expires_at,
            dropped_foreign_cookies=dropped_cookies,
            dropped_foreign_origins=dropped_origins,
        )

        saved_path, up_cookies, tot_cookies, up_ls_keys, tot_origins = upsert_session_state(
            new_cookies=kept_cookies if include_cookies else None,
            new_origins=kept_origins if include_local_storage else None,
            refreshed_domains=norm_domains,
            state_path=state_path,
            replace_all=replace_all,
            mirror_path=mirror_path,
            ttl_secs=eff_ttl if eff_ttl > 0 else None,
            provenance=prov_map,
        )

        raw_warnings = receipt.get("warnings")
        warnings = [str(w)[:300] for w in raw_warnings] if isinstance(raw_warnings, list) else []
        if dropped_cookies or dropped_origins:
            warnings.append(
                f"Dropped {dropped_cookies} foreign cookie(s) and {dropped_origins} foreign origin(s) "
                "outside requested domain allowlist."
            )
        src_fp = receipt.get("sourceFingerprint")
        return ProviderSyncResult(
            provider=clean_name,
            provider_version=prov_version,
            method=method,
            source_label=source_label,
            domains=norm_domains,
            state_file=saved_path,
            hot_reload_state_file=mirror_path or hot_reload_state_path(saved_path),
            upserted_cookies=up_cookies,
            total_cookies=tot_cookies,
            upserted_ls_keys=up_ls_keys,
            total_origins=tot_origins,
            dropped_foreign_cookies=dropped_cookies,
            dropped_foreign_origins=dropped_origins,
            ttl_secs=eff_ttl,
            ttl_expires_at=ttl_expires_at,
            source_fingerprint=str(src_fp)[:128] if isinstance(src_fp, str) and src_fp else None,
            warnings=warnings,
        )
    finally:
        # Unconditionally unlink staging file (even if replaced by a symlink, unlink removes the link itself).
        try:
            os.unlink(staging_path)
        except FileNotFoundError:
            pass
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Built-in Providers (`chrome-local`, `native-host`, `fingerprint-vendor`, `file-import`)
# ---------------------------------------------------------------------------


def _parse_bool_opt(raw: Any, default: bool = False) -> bool:
    if isinstance(raw, bool):
        return raw
    if raw is None:
        return default
    low = str(raw).strip().lower()
    if low in ("1", "true", "yes", "on"):
        return True
    if low in ("0", "false", "no", "off"):
        return False
    raise ProviderError(
        "INVALID_REQUEST",
        f"Invalid boolean provider option value: {raw!r}",
        exit_code=EXIT_INVALID_REQUEST,
    )


def _describe_chrome_local() -> Dict[str, Any]:
    return {
        "protocol": PROVIDER_PROTOCOL,
        "name": "chrome-local",
        "version": __version__,
        "description": "Built-in Chromium SQLite Cookies + LevelDB LocalStorage local extractor",
        "platforms": ["darwin", "linux"],
        "capabilities": ["cookies", "localStorage", "ttl", "allDomains", "sourceFingerprint"],
        "requiresUserGesture": False,
        "kind": "builtin",
        "options": {
            "browser": {
                "type": "string",
                "description": f"Source Chromium browser ({', '.join(sorted(BROWSER_KEYRING_MAP.keys()))})",
            },
            "profile": {"type": "string", "description": "Browser profile folder name (e.g. 'Default', 'Profile 1')"},
            "db_path": {"type": "string", "description": "Explicit path to Chromium Cookies SQLite file"},
            "leveldb_path": {"type": "string", "description": "Explicit path to Local Storage/leveldb directory"},
            "cache_key": {"type": "boolean", "description": "Cache derived Safe Storage key in ~/.sessfork/keys.json"},
            "refresh_key": {"type": "boolean", "description": "Force re-reading Safe Storage key from OS Keychain"},
        },
    }


def _health_chrome_local() -> Dict[str, Any]:
    if sys.platform == "win32":
        return {
            "protocol": PROVIDER_PROTOCOL,
            "ok": True,
            "ready": False,
            "detail": (
                "Windows Chrome 127+ v20 App-Bound Encryption cannot be decrypted offline; "
                "use --provider native-host."
            ),
        }
    return {
        "protocol": PROVIDER_PROTOCOL,
        "ok": True,
        "ready": True,
        "detail": f"Ready on {sys.platform} (supports {', '.join(sorted(BROWSER_KEYRING_MAP.keys()))}).",
    }


def _sync_chrome_local(
    *,
    domains: Sequence[str],
    state_path: Path = DEFAULT_STATE_PATH,
    mirror_path: Optional[Path] = None,
    include_cookies: bool = True,
    include_local_storage: bool = True,
    ttl_secs: int = 0,
    replace_all: bool = False,
    all_domains: bool = False,
    browser: str = "chrome",
    profile: Optional[str] = None,
    db_path: Optional[Path] = None,
    leveldb_path: Optional[Path] = None,
    cache_key: bool = False,
    refresh_key: bool = False,
    options: Optional[Mapping[str, Any]] = None,
    extract_fn: Callable[..., Tuple[List[CookieDict], List[OriginEntry], str]] = extract_browser_session,
    can_probe_fp: bool = True,
) -> ProviderSyncResult:
    """Built-in `chrome-local` provider preserving 100% legacy behavior & 296x --refresh shortcut."""
    opts = dict(options or {})
    eff_browser = str(opts.get("browser", browser)).strip().lower()
    if eff_browser not in BROWSER_KEYRING_MAP:
        raise ProviderError(
            "INVALID_REQUEST",
            f"Unsupported browser '{eff_browser}' for chrome-local provider.",
            exit_code=EXIT_INVALID_REQUEST,
            provider="chrome-local",
        )
    eff_profile = str(opts["profile"]) if opts.get("profile") else profile
    eff_db_path = Path(str(opts["db_path"])) if opts.get("db_path") else db_path
    eff_leveldb_path = Path(str(opts["leveldb_path"])) if opts.get("leveldb_path") else leveldb_path
    eff_cache_key = _parse_bool_opt(opts.get("cache_key"), cache_key)
    eff_refresh_key = _parse_bool_opt(opts.get("refresh_key"), refresh_key)
    eff_ttl = validate_ttl_secs(ttl_secs)

    norm_req_domains = [] if all_domains else validate_provider_domains(domains)

    source_fp = ""
    scope_key = ""
    profile_label = eff_profile or "Default"
    short_circuited: Optional[Tuple[Path, int, int, int, int]] = None

    # Preserve the 296x source-fingerprint short-circuit when no replace/refresh-key/ttl override is active.
    if can_probe_fp and not replace_all and not eff_refresh_key and eff_ttl == 0:
        source_fp, profile_label = compute_browser_source_fingerprint(
            browser=eff_browser,
            profile=eff_profile,
            db_path=eff_db_path,
            leveldb_path=eff_leveldb_path,
            include_cookies=include_cookies,
            include_local_storage=include_local_storage,
        )
        scope_key = build_fork_scope_key(
            all_domains=all_domains,
            browser=eff_browser,
            profile_label=profile_label,
            include_cookies=include_cookies,
            include_local_storage=include_local_storage,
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
        return ProviderSyncResult(
            provider="chrome-local",
            provider_version=__version__,
            method="chromium-sqlite-leveldb",
            source_label=f"{eff_browser}/{profile_label}",
            domains=norm_req_domains,
            state_file=saved_path,
            hot_reload_state_file=mirror_path or hot_reload_state_path(saved_path),
            upserted_cookies=up_cookies,
            total_cookies=tot_cookies,
            upserted_ls_keys=up_ls_keys,
            total_origins=tot_origins,
            ttl_secs=0,
            ttl_expires_at=None,
            source_fingerprint=f"sha256:{source_fp}" if source_fp else None,
            short_circuited=True,
            extra={"browser": eff_browser, "source_profile": profile_label},
        )

    cookies, origins, profile_label = extract_fn(
        domains=list(domains),
        browser=eff_browser,
        profile=eff_profile,
        db_path=eff_db_path,
        leveldb_path=eff_leveldb_path,
        include_cookies=include_cookies,
        include_local_storage=include_local_storage,
        refresh_key=eff_refresh_key,
        cache_key=eff_cache_key,
        all_domains=all_domains,
    )

    now_ts = time.time()
    ttl_expires_at = (int(now_ts) + eff_ttl) if eff_ttl > 0 else None
    prov_domains = (
        _derive_domains_from_state_items(cookies, origins)
        if all_domains
        else norm_req_domains
    )
    prov_map = _build_domain_provenance(
        domains=prov_domains,
        cookies=cookies if include_cookies else [],
        origins=origins if include_local_storage else [],
        provider="chrome-local",
        provider_version=__version__,
        method="chromium-sqlite-leveldb",
        source_label=f"{eff_browser}/{profile_label}",
        synced_at=int(now_ts),
        ttl_expires_at=ttl_expires_at,
        dropped_foreign_cookies=0,
        dropped_foreign_origins=0,
    )

    saved_path, up_cookies, tot_cookies, up_ls_keys, tot_origins = upsert_session_state(
        new_cookies=None if not include_cookies else cookies,
        new_origins=None if not include_local_storage else origins,
        refreshed_domains=list(domains),
        state_path=state_path,
        replace_all=replace_all,
        mirror_path=mirror_path,
        ttl_secs=eff_ttl if eff_ttl > 0 else None,
        provenance=prov_map if prov_map else None,
    )

    if can_probe_fp:
        if not source_fp:
            source_fp, _ = compute_browser_source_fingerprint(
                browser=eff_browser,
                profile=eff_profile,
                db_path=eff_db_path,
                leveldb_path=eff_leveldb_path,
                include_cookies=include_cookies,
                include_local_storage=include_local_storage,
            )
        scope_key = build_fork_scope_key(
            all_domains=all_domains,
            browser=eff_browser,
            profile_label=profile_label,
            include_cookies=include_cookies,
            include_local_storage=include_local_storage,
            domains=norm_req_domains,
        )
        record_source_fingerprint_cache(
            scope_key=scope_key,
            source_fp=source_fp,
            upserted_cookies=up_cookies,
            upserted_ls_keys=up_ls_keys,
            state_path=state_path,
        )
        if not all_domains and norm_req_domains:
            saved_doms = list_state_domains(state_path)
            if saved_doms and all(
                any(sd == rd or sd.endswith("." + rd) for rd in norm_req_domains)
                for sd in saved_doms
            ):
                refresh_scope = build_fork_scope_key(
                    all_domains=False,
                    browser=eff_browser,
                    profile_label=profile_label,
                    include_cookies=include_cookies,
                    include_local_storage=include_local_storage,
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

    return ProviderSyncResult(
        provider="chrome-local",
        provider_version=__version__,
        method="chromium-sqlite-leveldb",
        source_label=f"{eff_browser}/{profile_label}",
        domains=prov_domains,
        state_file=saved_path,
        hot_reload_state_file=mirror_path or hot_reload_state_path(saved_path),
        upserted_cookies=up_cookies,
        total_cookies=tot_cookies,
        upserted_ls_keys=up_ls_keys,
        total_origins=tot_origins,
        ttl_secs=eff_ttl,
        ttl_expires_at=ttl_expires_at,
        source_fingerprint=f"sha256:{source_fp}" if source_fp else None,
        extra={"browser": eff_browser, "source_profile": profile_label},
    )


def _probe_native_host_message(
    rust_mcp_bin: Path,
    payload: Mapping[str, Any],
    *,
    state_path: Optional[Path] = None,
    mirror_path: Optional[Path] = None,
    timeout_secs: int = HEALTH_TIMEOUT_SECS,
) -> Optional[Dict[str, Any]]:
    """Send a single 4-byte length-prefixed JSON request to `sessfork-mcp native-host`."""
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    framed = struct.pack("=I", len(raw)) + raw
    cmd = [str(rust_mcp_bin), "native-host"]
    if state_path is not None:
        eff_state = state_path.expanduser()
        eff_output_dir = (
            mirror_path.expanduser().parent
            if mirror_path is not None
            else hot_reload_state_path(eff_state).parent
        )
        cmd.append(f"--state-path={eff_state}")
        cmd.append(f"--output-dir={eff_output_dir}")
    try:
        proc = subprocess.run(
            cmd,
            input=framed,
            capture_output=True,
            timeout=timeout_secs,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    out = proc.stdout
    if len(out) < 4:
        return None
    (msg_len,) = struct.unpack("=I", out[:4])
    if msg_len == 0 or msg_len > 512 * 1024 or len(out) < 4 + msg_len:
        return None
    body = out[4 : 4 + msg_len].decode("utf-8", errors="replace")
    if detect_secret_echo((body,)):
        return None
    try:
        doc = json.loads(body)
    except json.JSONDecodeError:
        return None
    return doc if isinstance(doc, dict) else None


def _describe_native_host() -> Dict[str, Any]:
    rust_bin = find_rust_mcp_binary()
    rust_ver = get_rust_mcp_version(rust_bin) if rust_bin is not None else None
    return {
        "protocol": PROVIDER_PROTOCOL,
        "name": "native-host",
        "version": rust_ver or __version__,
        "description": (
            "Built-in Chrome/Edge MV3 Companion Extension + Rust native-host push bridge "
            "(zero Keychain prompt & Windows Chrome v20 ABE compatible)"
        ),
        "platforms": ["darwin", "linux", "windows"],
        "capabilities": ["cookies", "localStorage", "ttl", "push"],
        "requiresUserGesture": True,
        "kind": "builtin",
        "options": {},
    }


def _health_native_host(state_path: Path = DEFAULT_STATE_PATH) -> Dict[str, Any]:
    rust_bin = find_rust_mcp_binary()
    if rust_bin is None:
        return {
            "protocol": PROVIDER_PROTOCOL,
            "ok": False,
            "ready": False,
            "detail": "Native Rust `sessfork-mcp` binary not found; install it and run `sessfork-mcp register-host`.",
        }
    pong = _probe_native_host_message(rust_bin, {"action": "ping"}, state_path=state_path)
    if pong and pong.get("ok"):
        return {
            "protocol": PROVIDER_PROTOCOL,
            "ok": True,
            "ready": True,
            "detail": f"native-host reachable ({pong.get('host', 'com.wasabihu.sessfork')} {pong.get('version', '')}).".strip(),
        }
    return {
        "protocol": PROVIDER_PROTOCOL,
        "ok": True,
        "ready": False,
        "detail": f"Found {rust_bin}, but native-host ping failed; run `sessfork-mcp register-host`.",
    }


def _sync_native_host(
    *,
    domains: Sequence[str],
    state_path: Path = DEFAULT_STATE_PATH,
    mirror_path: Optional[Path] = None,
    ttl_secs: int = 0,
) -> ProviderSyncResult:
    """Built-in push-based `native-host` provider: runs ping/status probe + browser sync guidance."""
    norm_domains = validate_provider_domains(domains, allow_empty=True)
    eff_ttl = validate_ttl_secs(ttl_secs)
    rust_bin = find_rust_mcp_binary()
    if rust_bin is None:
        raise ProviderError(
            "SOURCE_UNAVAILABLE",
            "Native Rust `sessfork-mcp` binary not found for native-host provider.",
            exit_code=EXIT_SOURCE_UNAVAILABLE,
            hint="Install `sessfork-mcp` and run `sessfork-mcp register-host`, then click Sync in the browser extension.",
            provider="native-host",
        )
    pong = _probe_native_host_message(
        rust_bin,
        {"action": "ping"},
        state_path=state_path,
        mirror_path=mirror_path,
    )
    if not pong or not pong.get("ok"):
        raise ProviderError(
            "SOURCE_UNAVAILABLE",
            "Native messaging host did not respond to ping.",
            exit_code=EXIT_SOURCE_UNAVAILABLE,
            hint="Run `sessfork-mcp register-host` to register the Chrome/Edge Native Messaging manifest.",
            provider="native-host",
        )
    status_doc = (
        _probe_native_host_message(
            rust_bin,
            {"action": "status"},
            state_path=state_path,
            mirror_path=mirror_path,
        )
        or {}
    )
    dom_list = ", ".join(norm_domains) if norm_domains else "your active tab"
    ttl_note = f" (select TTL {eff_ttl}s)" if eff_ttl > 0 else ""
    guidance = (
        f"native-host is push-based (requires browser click): open {dom_list} in Chrome/Edge "
        f"and click 'Sync Current Site' in the sessfork Companion Extension{ttl_note}."
    )
    resolved_state = state_path.expanduser()
    return ProviderSyncResult(
        provider="native-host",
        provider_version=str(pong.get("version") or __version__),
        method="chrome-mv3-extension",
        source_label=str(pong.get("host") or "com.wasabihu.sessfork"),
        domains=norm_domains,
        state_file=resolved_state,
        hot_reload_state_file=mirror_path or hot_reload_state_path(resolved_state),
        upserted_cookies=0,
        total_cookies=int(status_doc.get("cookieCount", 0) or 0),
        upserted_ls_keys=0,
        total_origins=int(status_doc.get("originCount", 0) or 0),
        ttl_secs=eff_ttl,
        push_mode=True,
        guidance=guidance,
        extra={
            "native_host_ping": pong,
            "native_host_status": {
                "cookieCount": int(status_doc.get("cookieCount", 0) or 0),
                "originCount": int(status_doc.get("originCount", 0) or 0),
                "domains": list(status_doc.get("domains") or []),
            },
        },
    )


def _describe_fingerprint_vendor() -> Dict[str, Any]:
    return {
        "protocol": PROVIDER_PROTOCOL,
        "name": "fingerprint-vendor",
        "version": __version__,
        "description": (
            "Built-in frozen compatibility bridge to BitBrowser / AdsPower / ShardBrowser "
            "and fingerprint-chromium local vaults (RFC-001 §4)"
        ),
        "platforms": ["darwin", "linux", "windows"],
        "capabilities": ["profiles", "launcher"],
        "requiresUserGesture": False,
        "kind": "builtin",
        "frozen": True,
        "options": {
            "vendor": {
                "type": "string",
                "description": f"Vendor to probe ({', '.join(SUPPORTED_IMPORT_VENDORS)})",
            },
            "port": {"type": "integer", "description": "Explicit 127.0.0.1 API port"},
            "token": {"type": "string", "description": "Optional API token (or SESSFORK_VENDOR_TOKEN)"},
            "prefix": {"type": "string", "description": "Optional profile slug prefix"},
        },
    }


def _health_fingerprint_vendor(state_path: Path = DEFAULT_STATE_PATH) -> Dict[str, Any]:
    profiles_dir = default_profiles_dir(state_path.expanduser())
    try:
        items = list_profiles(profiles_dir)
        vendor_profiles = [it["name"] for it in items if it.get("vendor")]
    except (BrowserProfileError, OSError):
        vendor_profiles = []
    if vendor_profiles:
        return {
            "protocol": PROVIDER_PROTOCOL,
            "ok": True,
            "ready": True,
            "detail": f"Configured vendor profile vault(s): {', '.join(vendor_profiles)}.",
        }
    return {
        "protocol": PROVIDER_PROTOCOL,
        "ok": True,
        "ready": True,
        "detail": "Frozen compatibility bridge ready (run `sessfork profile import` or pass --provider-opt vendor=...).",
    }


def _sync_fingerprint_vendor(
    *,
    domains: Sequence[str],
    state_path: Path = DEFAULT_STATE_PATH,
    mirror_path: Optional[Path] = None,
    vault: Optional[str] = None,
    options: Optional[Mapping[str, Any]] = None,
) -> ProviderSyncResult:
    """Bridge frozen `vendors.py` local fingerprint browser discovery/vaults."""
    opts = dict(options or {})
    norm_domains = validate_provider_domains(domains, allow_empty=True)
    vendor = str(opts.get("vendor", "auto")).strip().lower()
    if vendor not in SUPPORTED_IMPORT_VENDORS:
        raise ProviderError(
            "INVALID_REQUEST",
            f"Unsupported vendor {vendor!r}; choose from: {', '.join(SUPPORTED_IMPORT_VENDORS)}.",
            exit_code=EXIT_INVALID_REQUEST,
            provider="fingerprint-vendor",
        )
    port: Optional[int] = None
    if opts.get("port") is not None and str(opts.get("port")).strip():
        try:
            port = int(str(opts["port"]).strip())
        except ValueError as exc:
            raise ProviderError(
                "INVALID_REQUEST",
                f"Invalid vendor port {opts['port']!r}",
                exit_code=EXIT_INVALID_REQUEST,
                provider="fingerprint-vendor",
            ) from exc

    profiles_dir = default_profiles_dir(state_path.expanduser())
    if vault:
        try:
            cfg = load_profile(vault, profiles_dir)
        except BrowserProfileError as exc:
            raise ProviderError(
                "SOURCE_UNAVAILABLE",
                str(exc),
                exit_code=EXIT_SOURCE_UNAVAILABLE,
                provider="fingerprint-vendor",
            ) from exc
        if isinstance(cfg.get("launcher"), dict):
            return ProviderSyncResult(
                provider="fingerprint-vendor",
                provider_version=__version__,
                method="fingerprint-vendor-launcher",
                source_label=str(cfg.get("vendor") or vault),
                domains=norm_domains,
                state_file=state_path.expanduser(),
                hot_reload_state_file=mirror_path or hot_reload_state_path(state_path.expanduser()),
                push_mode=True,
                guidance=(
                    f"Vault '{vault}' uses vendor launcher '{cfg.get('vendor') or 'custom'}'; "
                    f"connect via `sessfork --setup --vault {vault}` or use an external `sessfork-provider-<vendor>`."
                ),
                extra={"vault": vault, "vendor": cfg.get("vendor")},
            )

    eff_token = opts.get("token") if "token" in opts else os.environ.get("SESSFORK_VENDOR_TOKEN")
    report = discover_and_import_vendors(
        vendor=vendor,
        profiles_dir=profiles_dir,
        port=port,
        token=str(eff_token) if eff_token is not None else None,
        prefix=str(opts["prefix"]) if opts.get("prefix") else None,
    )
    if not report.get("detected_vendors"):
        raise ProviderError(
            "SOURCE_UNAVAILABLE",
            "No running BitBrowser / AdsPower / ShardBrowser local API detected on 127.0.0.1.",
            exit_code=EXIT_SOURCE_UNAVAILABLE,
            hint="Start your fingerprint browser local API or install an external `sessfork-provider-<vendor>` plugin.",
            provider="fingerprint-vendor",
        )
    return ProviderSyncResult(
        provider="fingerprint-vendor",
        provider_version=__version__,
        method="fingerprint-vendor-import",
        source_label=",".join(report["detected_vendors"]),
        domains=norm_domains,
        state_file=state_path.expanduser(),
        hot_reload_state_file=mirror_path or hot_reload_state_path(state_path.expanduser()),
        push_mode=True,
        guidance=(
            f"Imported {report['imported_count']} profile(s) from {', '.join(report['detected_vendors'])}. "
            "Pin a vault with `sessfork --setup --vault <name>`."
        ),
        warnings=list(report.get("warnings") or []),
        extra={
            "detected_vendors": list(report["detected_vendors"]),
            "imported_count": int(report["imported_count"]),
        },
    )


def _describe_file_import() -> Dict[str, Any]:
    return {
        "protocol": PROVIDER_PROTOCOL,
        "name": "file-import",
        "version": __version__,
        "description": "Built-in allowlist-filtered importer from an explicit Playwright storageState JSON file",
        "platforms": ["darwin", "linux", "windows"],
        "capabilities": ["cookies", "localStorage", "ttl"],
        "requiresUserGesture": False,
        "kind": "builtin",
        "options": {
            "file": {
                "type": "string",
                "description": "Path to source Playwright storageState JSON file (alias: path)",
            }
        },
    }


def _health_file_import() -> Dict[str, Any]:
    return {
        "protocol": PROVIDER_PROTOCOL,
        "ok": True,
        "ready": True,
        "detail": "Ready to import explicit Playwright storageState JSON files.",
    }


def _sync_file_import(
    *,
    domains: Sequence[str],
    state_path: Path = DEFAULT_STATE_PATH,
    mirror_path: Optional[Path] = None,
    include_cookies: bool = True,
    include_local_storage: bool = True,
    ttl_secs: int = 0,
    replace_all: bool = False,
    all_domains: bool = False,
    options: Optional[Mapping[str, Any]] = None,
) -> ProviderSyncResult:
    """Import cookies/LocalStorage from an explicit Playwright storageState file with allowlist filtering."""
    if all_domains:
        raise ProviderError(
            "INVALID_REQUEST",
            "file-import provider does not allow --all-domains; specify explicit domains to import.",
            exit_code=EXIT_INVALID_REQUEST,
            provider="file-import",
        )
    norm_domains = validate_provider_domains(domains)
    eff_ttl = validate_ttl_secs(ttl_secs)

    opts = dict(options or {})
    raw_file = opts.get("file") or opts.get("path")
    if not isinstance(raw_file, str) or not raw_file.strip():
        raise ProviderError(
            "INVALID_REQUEST",
            "file-import requires `--provider-opt file=/path/to/storageState.json`.",
            exit_code=EXIT_INVALID_REQUEST,
            provider="file-import",
        )
    src_path = Path(raw_file.strip()).expanduser()
    try:
        raw_bytes = _read_regular_file_nofollow(
            src_path, label="import storageState", max_bytes=MAX_STAGING_BYTES
        )
    except BrowserProfileError as exc:
        raise ProviderError(
            "POLICY_BLOCKED",
            str(exc),
            exit_code=EXIT_POLICY_BLOCKED,
            provider="file-import",
        ) from exc

    if raw_bytes is None:
        raise ProviderError(
            "SOURCE_UNAVAILABLE",
            f"Import storageState file not found: {src_path}",
            exit_code=EXIT_SOURCE_UNAVAILABLE,
            provider="file-import",
        )

    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProviderError(
            "INVALID_REQUEST",
            f"Invalid UTF-8/JSON in import file {src_path}: {exc}",
            exit_code=EXIT_INVALID_REQUEST,
            provider="file-import",
        ) from exc

    now_ts = time.time()
    kept_cookies, kept_origins, dropped_cookies, dropped_origins = filter_storage_state_for_domains(
        doc,
        norm_domains,
        include_cookies=include_cookies,
        include_local_storage=include_local_storage,
        ttl_secs=eff_ttl,
        now=now_ts,
        provider_name="file-import",
    )
    ttl_expires_at = (int(now_ts) + eff_ttl) if eff_ttl > 0 else None
    prov_map = _build_domain_provenance(
        domains=norm_domains,
        cookies=kept_cookies,
        origins=kept_origins,
        provider="file-import",
        provider_version=__version__,
        method="playwright-storage-state-import",
        source_label=src_path.name,
        synced_at=int(now_ts),
        ttl_expires_at=ttl_expires_at,
        dropped_foreign_cookies=dropped_cookies,
        dropped_foreign_origins=dropped_origins,
    )
    saved_path, up_cookies, tot_cookies, up_ls_keys, tot_origins = upsert_session_state(
        new_cookies=kept_cookies if include_cookies else None,
        new_origins=kept_origins if include_local_storage else None,
        refreshed_domains=norm_domains,
        state_path=state_path,
        replace_all=replace_all,
        mirror_path=mirror_path,
        ttl_secs=eff_ttl if eff_ttl > 0 else None,
        provenance=prov_map,
    )
    warnings: List[str] = []
    if dropped_cookies or dropped_origins:
        warnings.append(
            f"Filtered out {dropped_cookies} foreign cookie(s) and {dropped_origins} foreign origin(s)."
        )
    return ProviderSyncResult(
        provider="file-import",
        provider_version=__version__,
        method="playwright-storage-state-import",
        source_label=src_path.name,
        domains=norm_domains,
        state_file=saved_path,
        hot_reload_state_file=mirror_path or hot_reload_state_path(saved_path),
        upserted_cookies=up_cookies,
        total_cookies=tot_cookies,
        upserted_ls_keys=up_ls_keys,
        total_origins=tot_origins,
        dropped_foreign_cookies=dropped_cookies,
        dropped_foreign_origins=dropped_origins,
        ttl_secs=eff_ttl,
        ttl_expires_at=ttl_expires_at,
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# Public Registry & Dispatcher
# ---------------------------------------------------------------------------


def list_providers(
    *,
    base_dir: Optional[Path] = None,
    path_env: Optional[str] = None,
    include_health: bool = True,
    state_path: Path = DEFAULT_STATE_PATH,
) -> List[Dict[str, Any]]:
    """Return metadata (and optional health) for all built-in and discovered external providers."""
    builtins_spec: List[Tuple[str, Callable[[], Dict[str, Any]], Callable[[], Dict[str, Any]]]] = [
        ("chrome-local", _describe_chrome_local, _health_chrome_local),
        ("native-host", _describe_native_host, lambda: _health_native_host(state_path)),
        ("fingerprint-vendor", _describe_fingerprint_vendor, lambda: _health_fingerprint_vendor(state_path)),
        ("file-import", _describe_file_import, _health_file_import),
    ]
    rows: List[Dict[str, Any]] = []
    for _, desc_fn, health_fn in builtins_spec:
        item = desc_fn()
        if include_health:
            item["health"] = health_fn()
        rows.append(item)

    external = discover_all_external_providers(base_dir=base_dir, path_env=path_env)
    for slug, exe_path in sorted(external.items()):
        try:
            item = describe_external_provider(slug, exe_path)
            if slug in BUILTIN_PROVIDER_NAMES:
                item["shadowedByBuiltin"] = True
            if include_health:
                item["health"] = health_external_provider(slug, exe_path)
            rows.append(item)
        except ProviderError as exc:
            rows.append(
                {
                    "protocol": PROVIDER_PROTOCOL,
                    "name": slug,
                    "version": "unknown",
                    "description": f"Unavailable external provider: {exc.message}",
                    "platforms": [],
                    "capabilities": [],
                    "requiresUserGesture": False,
                    "kind": "external",
                    "executable": str(exe_path),
                    "error": exc.to_dict(),
                }
            )
    return rows


def check_provider_health(
    name: str,
    *,
    external_only: bool = False,
    base_dir: Optional[Path] = None,
    path_env: Optional[str] = None,
    state_path: Path = DEFAULT_STATE_PATH,
) -> Dict[str, Any]:
    """Run health probe for a single named provider (built-in or external)."""
    clean_name = validate_provider_name(name)
    if not external_only and clean_name in BUILTIN_PROVIDER_NAMES:
        if clean_name == "chrome-local":
            return _health_chrome_local()
        if clean_name == "native-host":
            return _health_native_host(state_path)
        if clean_name == "fingerprint-vendor":
            return _health_fingerprint_vendor(state_path)
        if clean_name == "file-import":
            return _health_file_import()
    exe_path = discover_external_provider_binary(
        clean_name,
        base_dir=base_dir,
        path_env=path_env,
    )
    return health_external_provider(clean_name, exe_path)


def sync_with_provider(
    provider_name: str,
    *,
    domains: Sequence[str],
    state_path: Path = DEFAULT_STATE_PATH,
    mirror_path: Optional[Path] = None,
    external_only: bool = False,
    include_cookies: bool = True,
    include_local_storage: bool = True,
    ttl_secs: int = 0,
    vault: Optional[str] = None,
    timeout_secs: int = DEFAULT_PROVIDER_TIMEOUT_SECS,
    options: Optional[Mapping[str, Any]] = None,
    replace_all: bool = False,
    all_domains: bool = False,
    browser: str = "chrome",
    profile: Optional[str] = None,
    db_path: Optional[Path] = None,
    leveldb_path: Optional[Path] = None,
    cache_key: bool = False,
    refresh_key: bool = False,
    extract_fn: Callable[..., Tuple[List[CookieDict], List[OriginEntry], str]] = extract_browser_session,
    can_probe_fp: bool = True,
    base_dir: Optional[Path] = None,
    path_env: Optional[str] = None,
) -> ProviderSyncResult:
    """Resolve `provider_name` (built-in or external) and execute a coordinated Vault sync."""
    clean_name = validate_provider_name(provider_name)
    eff_base = base_dir  # None resolves ~/.sessfork/providers/ via real_user_home()

    if not external_only and clean_name in BUILTIN_PROVIDER_NAMES:
        if clean_name == "chrome-local":
            return _sync_chrome_local(
                domains=domains,
                state_path=state_path,
                mirror_path=mirror_path,
                include_cookies=include_cookies,
                include_local_storage=include_local_storage,
                ttl_secs=ttl_secs,
                replace_all=replace_all,
                all_domains=all_domains,
                browser=browser,
                profile=profile,
                db_path=db_path,
                leveldb_path=leveldb_path,
                cache_key=cache_key,
                refresh_key=refresh_key,
                options=options,
                extract_fn=extract_fn,
                can_probe_fp=can_probe_fp,
            )
        if clean_name == "native-host":
            return _sync_native_host(
                domains=domains,
                state_path=state_path,
                mirror_path=mirror_path,
                ttl_secs=ttl_secs,
            )
        if clean_name == "fingerprint-vendor":
            return _sync_fingerprint_vendor(
                domains=domains,
                state_path=state_path,
                mirror_path=mirror_path,
                vault=vault,
                options=options,
            )
        if clean_name == "file-import":
            return _sync_file_import(
                domains=domains,
                state_path=state_path,
                mirror_path=mirror_path,
                include_cookies=include_cookies,
                include_local_storage=include_local_storage,
                ttl_secs=ttl_secs,
                replace_all=replace_all,
                all_domains=all_domains,
                options=options,
            )

    exe_path = discover_external_provider_binary(
        clean_name,
        base_dir=eff_base,
        path_env=path_env,
    )
    return _sync_external_provider(
        clean_name,
        exe_path,
        domains=domains,
        state_path=state_path,
        mirror_path=mirror_path,
        include_cookies=include_cookies,
        include_local_storage=include_local_storage,
        ttl_secs=ttl_secs,
        vault=vault,
        timeout_secs=timeout_secs,
        options=options,
        replace_all=replace_all,
        all_domains=all_domains,
    )


def group_domains_by_provenance(
    domains: Sequence[str],
    state_path: Path = DEFAULT_STATE_PATH,
    *,
    default_provider: str = "chrome-local",
) -> List[Tuple[str, List[str]]]:
    """Group domains by their recorded `provenance.json` provider (defaulting to `chrome-local`)."""
    prov_domains = load_provenance(state_path)["domains"]
    groups: Dict[str, List[str]] = {}
    order: List[str] = []

    for raw_dom in domains:
        try:
            norm = normalize_domain_filter(raw_dom)
        except BrowserProfileError:
            norm = raw_dom.strip().lstrip(".").rstrip(".").lower()

        chosen = default_provider
        if norm in prov_domains:
            cand = str(prov_domains[norm].get("provider", "")).strip()
            if PROVIDER_NAME_RE.match(cand):
                chosen = cand
        else:
            best_len = -1
            for pdom, entry in prov_domains.items():
                if host_matches_domain(norm, pdom) and len(pdom) > best_len:
                    cand = str(entry.get("provider", "")).strip()
                    if PROVIDER_NAME_RE.match(cand):
                        best_len = len(pdom)
                        chosen = cand

        if chosen not in groups:
            groups[chosen] = []
            order.append(chosen)
        if raw_dom not in groups[chosen]:
            groups[chosen].append(raw_dom)

    return [(prov, groups[prov]) for prov in order]
