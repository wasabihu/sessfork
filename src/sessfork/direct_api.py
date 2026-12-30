"""Zero-browser direct HTTP JSON executor and declarative read-only recipe store (`sessfork api`)."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import http.client
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import stat
import sys
import time
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from email.message import Message
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import ParseResult, parse_qsl, urlencode, urljoin, urlparse, urlunparse

from sessfork.chrome import BrowserProfileError
from sessfork.profiles import default_profiles_dir, load_profile, profile_state_path
from sessfork.state import (
    DEFAULT_STATE_PATH,
    _ensure_private_target,
    _read_regular_file_nofollow,
    _write_json_0600,
    load_storage_state,
)

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_AUTH_EXPIRED = 2
EXIT_WAF_FALLBACK = 3
EXIT_EXPECTATION_FAILED = 4

ACTION_PROOF_SCHEMA = "sessfork.action-proof.v1"
MAX_EXPECT_COUNT = 32
MAX_EXPECT_EXPR_LEN = 512
MAX_EXPECT_PATH_DEPTH = 32
MAX_PROOF_DETAIL_LEN = 160

DEFAULT_TIMEOUT_SECS = 15.0
MAX_TIMEOUT_SECS = 120.0
DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_ALLOWED_BODY_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_CHARS = 16_000
MAX_REDIRECTS = 3
RECIPES_FILENAME = "api-recipes.json"
RECIPES_SCHEMA_VERSION = 1

READ_ONLY_METHODS = frozenset({"GET", "HEAD"})
ALLOWED_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"})
VALID_FORMATS = frozenset({"compact", "json", "tsv", "table"})
_WRITE_UNCONFIRMED = (
    "WRITE_STATE_UNKNOWN: the original write request was sent. "
    "Verify its outcome before any further action. Do not resubmit."
)

_RECIPE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
_TEMPLATE_PARAM_RE = re.compile(r"\{([A-Za-z0-9_.-]+)\}")
_BODY_PARAM_FULL_RE = re.compile(r"^\{([A-Za-z0-9_.-]+)(?::(int|float|bool|str))?\}$")
_BODY_PARAM_INLINE_RE = re.compile(r"\{([A-Za-z0-9_.-]+)(?::(int|float|bool|str))?\}")
_EXPECT_STATUS_RE = re.compile(r"^status\s*(!=|>=|<=|==|=|>|<)\s*([1-5][0-9]{2}|[1-5][xX]{2})$")
_EXPECT_PATH_SEG_RE = re.compile(r"^[A-Za-z0-9_$-]+$")
_EXPECT_NUMBER_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$")

_SENSITIVE_HEADER_SUBSTRINGS = (
    "cookie",
    "authorization",
    "proxy-authorization",
    "token",
    "secret",
    "api-key",
    "apikey",
    "api_key",
    "csrf",
    "xsrf",
    "session",
    "signature",
)

_SENSITIVE_QUERY_EXACT = frozenset(
    {
        "key",
        "sig",
        "sign",
        "sid",
        "skey",
        "code",
        "nonce",
        "pin",
        "pass_ticket",
        "awsaccesskeyid",
    }
)

_SENSITIVE_QUERY_SUBSTRINGS = (
    "code_verifier",
    "verifier",
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "auth",
    "cookie",
    "session",
    "signature",
    "credential",
    "apikey",
    "api_key",
    "api-key",
)

_LOGIN_PATH_MARKERS = (
    "/login",
    "/signin",
    "/sign-in",
    "/sso",
    "/oauth",
    "/auth/login",
    "/accounts/login",
)

_WAF_BODY_MARKERS = (
    "just a moment",
    "attention required",
    "cf-browser-verification",
    "datadome",
    "perimeterx",
    "captcha",
    "verify you are human",
    "akamai",
)

_LOGIN_HTML_MARKERS = (
    'type="password"',
    "type='password'",
    "/login",
    "sign in",
    "log in",
)

_DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class DirectApiError(Exception):
    """Fail-closed validation or transport error for direct HTTP calls."""


def _is_sensitive_query_key(key: str) -> bool:
    clean = key.strip().lower()
    if not clean:
        return False
    if clean in _SENSITIVE_QUERY_EXACT:
        return True
    if len(clean) > 4 and (clean.endswith("_key") or clean.endswith("-key")):
        return True
    return any(sub in clean for sub in _SENSITIVE_QUERY_SUBSTRINGS)


def redact_url_for_display(raw_url: str) -> str:
    """Strip credentials and redact sensitive query parameters for safe output."""
    parsed = urlparse(raw_url)
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parsed.port}" if parsed.port else host
    query = parsed.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted_pairs: List[Tuple[str, str]] = []
        for k, v in pairs:
            if _is_sensitive_query_key(k):
                redacted_pairs.append((k, "[REDACTED]"))
            else:
                redacted_pairs.append((k, v))
        query = urlencode(redacted_pairs)
    return urlunparse((parsed.scheme, netloc, parsed.path or "/", parsed.params, query, ""))


def validate_header_name(name: str, *, label: str = "header") -> str:
    clean = name.strip()
    if not clean or len(clean) > 64 or not _HEADER_NAME_RE.match(clean):
        raise DirectApiError(f"Invalid {label} name: {name!r}")
    return clean


def header_name_is_sensitive(name: str) -> bool:
    low = name.strip().lower()
    return any(sub in low for sub in _SENSITIVE_HEADER_SUBSTRINGS)


def _has_ctl_chars(raw: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)


def parse_static_header(spec: str, *, allow_sensitive: bool = True) -> Tuple[str, str]:
    if ":" not in spec and "=" not in spec:
        raise DirectApiError(f"Invalid header specification {spec!r}: expected 'Name: value'")
    if ":" in spec and ("=" not in spec or spec.index(":") < spec.index("=")):
        raw_name, raw_val = spec.split(":", 1)
    else:
        raw_name, raw_val = spec.split("=", 1)
    name = validate_header_name(raw_name)
    if _has_ctl_chars(raw_val):
        raise DirectApiError(f"Header value for '{name}' contains forbidden control characters (value redacted)")
    if not allow_sensitive and header_name_is_sensitive(name):
        raise DirectApiError(
            f"Refusing hardcoded sensitive header '{name}' in recipe; use --header-from-cookie or --header-from-ls"
        )
    return name, raw_val.strip()


def parse_header_mapping(spec: str) -> Tuple[str, str, Optional[str]]:
    """Parse `Header=key_name` or `Header=Prefix:key_name` into `(header_name, key_path, prefix)`."""
    if "=" not in spec:
        raise DirectApiError(
            f"Invalid header mapping {spec!r}: expected 'Header=key_name' or 'Header=Prefix:key_name'"
        )
    raw_header, raw_rhs = spec.split("=", 1)
    header_name = validate_header_name(raw_header, label="mapped header")
    rhs = raw_rhs.strip()
    if not rhs or any(ch in rhs for ch in ("\r", "\n", "\x00")):
        raise DirectApiError(f"Invalid vault key mapping for '{header_name}'")
    prefix: Optional[str] = None
    key_path = rhs
    if ":" in rhs:
        raw_prefix, raw_key = rhs.split(":", 1)
        if not raw_prefix.strip() or not raw_key.strip():
            raise DirectApiError(f"Invalid prefix mapping for '{header_name}': {spec!r}")
        if any(ch in raw_prefix for ch in (" ", "\t", "\r", "\n")):
            raise DirectApiError(f"Invalid auth prefix in {spec!r}")
        prefix = raw_prefix.strip()
        key_path = raw_key.strip()
    return header_name, key_path, prefix


def resolve_state_file(
    *,
    vault: Optional[str],
    state_file: Path = DEFAULT_STATE_PATH,
) -> Tuple[Path, Optional[str]]:
    root_state = state_file.expanduser()
    if vault is None or not vault.strip():
        return root_state, None
    profiles_dir = default_profiles_dir(root_state)
    cfg = load_profile(vault.strip(), profiles_dir)
    if cfg.get("ephemeral"):
        raise DirectApiError(
            f"Profile '{cfg['name']}' is ephemeral and does not store state.json on disk"
        )
    resolved_name = str(cfg["name"])
    return profile_state_path(resolved_name, profiles_dir), resolved_name


def _cookie_domain_matches(request_host: str, cookie_domain: str) -> bool:
    req = request_host.strip().rstrip(".").lower()
    dom = cookie_domain.strip().rstrip(".").lower()
    if not req or not dom:
        return False
    if dom.startswith("."):
        base = dom[1:]
        if not base:
            return False
        try:
            ipaddress.ip_address(base)
            return req == base
        except ValueError:
            pass
        if base == "localhost":
            return req == "localhost"
        return req == base or req.endswith("." + base)
    return req == dom


def _cookie_path_matches(request_path: str, cookie_path: str) -> bool:
    req_path = request_path or "/"
    cpath = cookie_path or "/"
    if not cpath.startswith("/"):
        cpath = "/" + cpath
    if req_path == cpath:
        return True
    if not req_path.startswith(cpath):
        return False
    return cpath.endswith("/") or (len(req_path) > len(cpath) and req_path[len(cpath)] == "/")


def match_cookies_for_url(
    cookies: Sequence[Dict[str, Any]],
    url: str,
    *,
    now: Optional[float] = None,
) -> List[Dict[str, Any]]:
    """Return RFC-6265-filtered cookies for `url`, most-specific path first."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        return []
    scheme = parsed.scheme.lower()
    path = parsed.path or "/"
    cur_now = time.time() if now is None else now
    matched: List[Dict[str, Any]] = []
    for cookie in cookies:
        if not isinstance(cookie, dict):
            continue
        name = str(cookie.get("name", ""))
        if not name:
            continue
        domain = str(cookie.get("domain", ""))
        if not _cookie_domain_matches(host, domain):
            continue
        cpath = str(cookie.get("path", "/") or "/")
        if not _cookie_path_matches(path, cpath):
            continue
        if cookie.get("secure") and scheme != "https":
            continue
        exp = cookie.get("expires")
        if isinstance(exp, (int, float)) and exp > 0 and exp <= cur_now:
            continue
        matched.append(cookie)

    matched.sort(
        key=lambda c: (
            -len(str(c.get("path", "/") or "/")),
            -len(str(c.get("domain", "")).lstrip(".")),
            str(c.get("name", "")),
        )
    )
    return matched


def _default_port_for_scheme(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _normalized_origin_tuple(url_or_origin: str) -> Optional[Tuple[str, str, int]]:
    parsed = urlparse(url_or_origin)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").rstrip(".").lower()
    if scheme not in ("http", "https") or not host:
        return None
    port = parsed.port or _default_port_for_scheme(scheme)
    return scheme, host, port


def extract_ls_value(origins: Sequence[Dict[str, Any]], url: str, key_path: str) -> Optional[str]:
    """Read a LocalStorage entry (exact key or `rootKey.nested.path`) matching `url` origin."""
    target_origin = _normalized_origin_tuple(url)
    if target_origin is None:
        return None

    items_map: Dict[str, str] = {}
    for entry in origins:
        if not isinstance(entry, dict):
            continue
        orig_tuple = _normalized_origin_tuple(str(entry.get("origin", "")))
        if orig_tuple != target_origin:
            continue
        raw_items = entry.get("localStorage", [])
        if not isinstance(raw_items, list):
            continue
        for item in raw_items:
            if isinstance(item, dict):
                k = item.get("name")
                v = item.get("value")
                if isinstance(k, str) and isinstance(v, str):
                    items_map[k] = v

    if not items_map:
        return None
    if key_path in items_map:
        return items_map[key_path]
    if "." not in key_path:
        return None

    # Support `ls_root.nested.field` as well as root keys that themselves contain dots.
    parts = key_path.split(".")
    for split_idx in range(1, len(parts)):
        candidate_root = ".".join(parts[:split_idx])
        if candidate_root not in items_map:
            continue
        raw_json = items_map[candidate_root]
        try:
            cur: Any = json.loads(raw_json)
        except json.JSONDecodeError:
            continue
        ok = True
        for seg in parts[split_idx:]:
            if isinstance(cur, dict) and seg in cur:
                cur = cur[seg]
            else:
                ok = False
                break
        if ok and cur is not None and not isinstance(cur, (dict, list)):
            return str(cur)
    return None


_TUN_FAKE_IP_NET = ipaddress.IPv4Network("198.18.0.0/15")
_NAT64_NETS = (
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
)
_NON_PUBLIC_HOST_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".lan",
    ".home.arpa",
    ".localdomain",
)


def _is_public_fqdn(host: str) -> bool:
    clean = host.strip().rstrip(".").lower()
    if not clean or clean == "localhost" or "." not in clean:
        return False
    try:
        ipaddress.ip_address(clean)
        return False
    except ValueError:
        pass
    tld = clean.rsplit(".", 1)[-1]
    if not tld or tld.isdigit() or not any(c.isascii() and c.isalpha() for c in tld):
        return False
    return not any(clean.endswith(suf) for suf in _NON_PUBLIC_HOST_SUFFIXES)


def _ip_is_non_public(ip_str: str, *, host: str = "") -> bool:
    clean = ip_str.split("%", 1)[0]
    addr = ipaddress.ip_address(clean)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if isinstance(addr, ipaddress.IPv6Address):
        if any(addr in net for net in _NAT64_NETS):
            return True
        if addr.sixtofour is not None:
            addr = addr.sixtofour
    if isinstance(addr, ipaddress.IPv4Address) and addr in _TUN_FAKE_IP_NET and _is_public_fqdn(host):
        return False
    return bool(
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_url_and_resolve(
    url: str,
    *,
    allow_private: bool = False,
) -> Tuple[ParseResult, List[Tuple[int, str, int]]]:
    """Validate URL scheme/authority and resolve DNS once before connecting (SSRF fail-closed)."""
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise DirectApiError(f"Unsupported URL scheme {parsed.scheme!r}: expected http or https")
    if parsed.username is not None or parsed.password is not None:
        raise DirectApiError("Refusing embedded credentials in URL")
    host = (parsed.hostname or "").strip()
    if not host:
        raise DirectApiError(f"Missing hostname in URL: {redact_url_for_display(url)}")
    try:
        port = parsed.port or _default_port_for_scheme(scheme)
    except ValueError as exc:
        raise DirectApiError(f"Invalid port in URL: {redact_url_for_display(url)}") from exc

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise DirectApiError(f"DNS resolution failed for {host}: {exc}") from exc

    resolved: List[Tuple[int, str, int]] = []
    seen: set[Tuple[int, str, int]] = set()
    for family, _socktype, _proto, _canonname, sockaddr in infos:
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        if not allow_private and _ip_is_non_public(ip_str, host=host):
            raise DirectApiError(
                f"Blocked non-public target address for '{host}' ({ip_str}); pass --allow-private only for trusted local tests"
            )
        target = (int(family), ip_str, port)
        if target not in seen:
            seen.add(target)
            resolved.append(target)

    if not resolved:
        raise DirectApiError(f"No reachable TCP endpoints resolved for {host}")
    return parsed, resolved


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Connect directly to a pre-validated resolved IP while preserving the original Host header."""

    def __init__(
        self,
        original_host: str,
        port: int,
        pinned_ip: str,
        *,
        timeout: float,
    ) -> None:
        super().__init__(original_host, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect directly to a pre-validated resolved IP while preserving TLS SNI and certificate validation."""

    def __init__(
        self,
        original_host: str,
        port: int,
        pinned_ip: str,
        *,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(original_host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._sni_host = original_host

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._sni_host)
        except Exception:
            raw_sock.close()
            raise


def _create_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ignore_eof = getattr(ssl, "OP_IGNORE_UNEXPECTED_EOF", 0)
    if ignore_eof:
        ctx.options |= ignore_eof
    return ctx


def _is_transient_disconnect(exc: Exception) -> bool:
    if isinstance(exc, (ssl.SSLEOFError, ConnectionResetError, http.client.RemoteDisconnected, BrokenPipeError)):
        return True
    if isinstance(exc, ssl.SSLError) and "UNEXPECTED_EOF" in str(exc).upper():
        return True
    return False


def _decompress_bounded(raw: bytes, wbits: int, max_bytes: int) -> bytes:
    if not raw:
        raise DirectApiError("Incomplete compressed response body")
    is_gzip = wbits == 16 + zlib.MAX_WBITS
    parts: List[bytes] = []
    total = 0
    pending = raw
    while True:
        dec = zlib.decompressobj(wbits)
        remaining = max_bytes - total
        out = dec.decompress(pending, remaining + 1)
        if len(out) > remaining or dec.unconsumed_tail:
            raise DirectApiError(f"Decompressed response body exceeded {max_bytes} byte limit")
        tail = dec.flush()
        if len(out) + len(tail) > remaining:
            raise DirectApiError(f"Decompressed response body exceeded {max_bytes} byte limit")
        if not dec.eof:
            raise DirectApiError("Incomplete compressed response body")
        if out:
            parts.append(out)
        if tail:
            parts.append(tail)
        total += len(out) + len(tail)
        if not dec.unused_data:
            break
        # RFC 1952 permits concatenated gzip members; deflate has no multi-member framing.
        if not is_gzip or len(dec.unused_data) >= len(pending):
            raise DirectApiError("Incomplete compressed response body")
        pending = dec.unused_data
    return b"".join(parts)


def _read_bounded_body(resp: http.client.HTTPResponse, max_bytes: int) -> bytes:
    # HTTPResponse normalizes no-body statuses and chunked framing before reading.
    # Its bounded read(size) may return EOF without raising IncompleteRead.
    expected = getattr(resp, "length", None)
    chunks: List[bytes] = []
    total = 0
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise DirectApiError(f"Response body exceeded {max_bytes} byte limit")
        chunks.append(chunk)
    if isinstance(expected, int) and total < expected:
        raise DirectApiError(f"Incomplete response body: received {total} of {expected} bytes")
    if not total and (100 <= resp.status < 200 or resp.status in (204, 205, 304)):
        return b""
    raw = b"".join(chunks)
    enc = (resp.getheader("Content-Encoding") or "").strip().lower()
    if enc == "gzip":
        return _decompress_bounded(raw, 16 + zlib.MAX_WBITS, max_bytes)
    if enc == "deflate":
        try:
            return _decompress_bounded(raw, zlib.MAX_WBITS, max_bytes)
        except zlib.error:
            return _decompress_bounded(raw, -zlib.MAX_WBITS, max_bytes)
    return raw


def _is_login_redirect(url: str) -> bool:
    parsed = urlparse(url)
    path_low = (parsed.path or "/").lower()
    return any(marker in path_low for marker in _LOGIN_PATH_MARKERS)


def _classify_response(
    status: int,
    resp_headers: Dict[str, str],
    body_text: Optional[str],
    *,
    vault: Optional[str],
    url: str,
) -> Optional[Tuple[int, str, str]]:
    host = urlparse(url).hostname or "<domain>"
    vault_hint = f" --vault {vault}" if vault else ""
    cf_mitigated = resp_headers.get("cf-mitigated", "").lower()
    server_hdr = resp_headers.get("server", "").lower()
    ctype = resp_headers.get("content-type", "").lower()
    sample = (body_text or "")[:8192].lower()

    if "challenge" in cf_mitigated or (
        status in (403, 429, 503) and any(m in sample for m in _WAF_BODY_MARKERS)
    ):
        return (
            EXIT_WAF_FALLBACK,
            "waf_or_tls_challenge",
            f"Target enforced WAF/TLS challenge (status {status}). Fall back to L2/L3 `sessfork-mcp` browser (`browser_navigate` / `browser_handoff`).",
        )

    if status == 429 or ("cloudflare" in server_hdr and status == 503):
        return (
            EXIT_WAF_FALLBACK,
            "rate_limited_or_edge_challenge",
            f"Target returned HTTP {status}. Retry later or fall back to L2 `sessfork-mcp` browser.",
        )

    if status in (401, 403):
        return (
            EXIT_AUTH_EXPIRED,
            f"http_{status}_unauthorized",
            f"Session rejected or missing required auth header (HTTP {status}). Run `sessfork {host}{vault_hint}` or inspect `browser_network(requestId=...)` hints.",
        )

    if status in (200, 203) and "text/html" in ctype:
        if any(m in sample for m in _LOGIN_HTML_MARKERS):
            return (
                EXIT_AUTH_EXPIRED,
                "login_wall_html",
                f"Endpoint returned an HTML login page instead of API data. Run `sessfork {host}{vault_hint}` to refresh session.",
            )

    return None


def _is_valid_latin1_header_value(val: str) -> bool:
    try:
        raw = val.encode("latin-1")
    except UnicodeEncodeError:
        return False
    checker = getattr(http.client, "_is_illegal_header_value", None)
    if callable(checker) and checker(raw):
        return False
    return True


def _validate_http_request_parts(
    req_target: str,
    req_headers: Dict[str, str],
    host: str,
) -> None:
    """Pre-validate request target and headers to classify errors into target/cookie_header/custom_header without leaking values."""
    try:
        req_target.encode("ascii")
        target_bad = _has_ctl_chars(req_target) or any(ch in req_target for ch in (" ", "\t"))
    except UnicodeEncodeError:
        target_bad = True
    if target_bad:
        raise DirectApiError(
            f"HTTP client rejected malformed request target (category=target: non-ASCII or illegal characters in path/query) for '{host}' (value redacted)"
        )

    legal_name_checker = getattr(http.client, "_is_legal_header_name", None)
    for hdr_name, hdr_val in req_headers.items():
        if hdr_name.lower() == "cookie":
            if not _is_valid_latin1_header_value(hdr_val):
                raise DirectApiError(
                    f"HTTP client rejected malformed Cookie header (category=cookie_header: non-latin-1 or illegal header syntax) for '{host}' (value redacted)"
                )
            continue
        try:
            name_bytes = hdr_name.encode("ascii")
            name_bad = (
                not hdr_name
                or _has_ctl_chars(hdr_name)
                or any(ch in hdr_name for ch in (" ", "\t", ":"))
                or (callable(legal_name_checker) and not bool(legal_name_checker(name_bytes)))
            )
        except UnicodeEncodeError:
            name_bad = True
        if name_bad or not _is_valid_latin1_header_value(hdr_val):
            raise DirectApiError(
                f"HTTP client rejected malformed header '{hdr_name}' (category=custom_header: non-latin-1 or illegal header syntax) for '{host}' (value redacted)"
            )


def _build_vault_headers_and_cookies(
    *,
    state_data: Dict[str, Any],
    url: str,
    header_from_cookie: Sequence[str],
    header_from_ls: Sequence[str],
    extra_headers: Sequence[Tuple[str, str]],
) -> Tuple[Dict[str, str], int, List[str], Dict[str, int]]:
    """Build in-memory request headers from `state_data`; returns `(headers, cookie_count, missing_keys, skipped_cookie_reasons)`."""
    cookies = state_data.get("cookies", [])
    origins = state_data.get("origins", [])
    matched_cookies = match_cookies_for_url(cookies, url)
    cookie_map: Dict[str, str] = {}
    cookie_pairs: List[str] = []
    seen_cookie_names: set[str] = set()
    skipped_cookie_reasons: Dict[str, int] = {}
    skipped_cookie_by_name: Dict[str, str] = {}

    def _record_skipped(name: str, reason: str) -> None:
        skipped_cookie_reasons[reason] = skipped_cookie_reasons.get(reason, 0) + 1
        if name and name not in skipped_cookie_by_name:
            skipped_cookie_by_name[name] = reason

    for ck in matched_cookies:
        cname = str(ck.get("name", ""))
        cval = str(ck.get("value", ""))
        if cname:
            # Control characters (e.g. CRLF injection) in vault cookies ALWAYS fail closed.
            if _has_ctl_chars(cname):
                raise DirectApiError("Refusing malformed cookie name in storage state")
            if _has_ctl_chars(cval):
                raise DirectApiError(
                    f"Refusing vault cookie '{cname}' containing control characters (value redacted)"
                )
            if cname in seen_cookie_names:
                continue
            seen_cookie_names.add(cname)
            if any(ch in cname for ch in (" ", "\t", ";", "=")) or not cname.isascii():
                _record_skipped(cname, "invalid_cookie_name")
                continue
            try:
                pair_bytes = f"{cname}={cval}".encode("latin-1")
            except UnicodeEncodeError:
                _record_skipped(cname, "non_latin1_value")
                continue
            val_checker = getattr(http.client, "_is_illegal_header_value", None)
            if callable(val_checker) and val_checker(pair_bytes):
                _record_skipped(cname, "illegal_cookie_value")
                continue
            cookie_map[cname] = cval
            cookie_pairs.append(f"{cname}={cval}")

    req_headers: Dict[str, str] = {
        "Accept": "application/json, text/plain;q=0.9, */*;q=0.8",
        "Accept-Encoding": "gzip, deflate",
        "User-Agent": _DEFAULT_USER_AGENT,
    }
    if cookie_pairs:
        req_headers["Cookie"] = "; ".join(cookie_pairs)

    missing_keys: List[str] = []

    for spec in header_from_cookie:
        hdr_name, ck_name, prefix = parse_header_mapping(spec)
        val = cookie_map.get(ck_name)
        if val is None:
            if ck_name in skipped_cookie_by_name:
                reason = skipped_cookie_by_name[ck_name]
                raise DirectApiError(
                    f"Refusing mapped cookie '{ck_name}' for header '{hdr_name}': {reason} (value redacted)"
                )
            missing_keys.append(f"cookie:{ck_name}")
        else:
            if _has_ctl_chars(val):
                raise DirectApiError(
                    f"Refusing mapped cookie '{ck_name}' for header '{hdr_name}' containing control characters (value redacted)"
                )
            mapped_val = f"{prefix} {val}" if prefix else val
            if not _is_valid_latin1_header_value(mapped_val):
                raise DirectApiError(
                    f"Refusing mapped cookie '{ck_name}' for header '{hdr_name}' containing non-latin-1 characters (value redacted)"
                )
            req_headers[hdr_name] = mapped_val

    for spec in header_from_ls:
        hdr_name, ls_key, prefix = parse_header_mapping(spec)
        val = extract_ls_value(origins, url, ls_key)
        if val is None:
            missing_keys.append(f"localStorage:{ls_key}")
        else:
            if _has_ctl_chars(val):
                raise DirectApiError(
                    f"Refusing mapped localStorage key '{ls_key}' for header '{hdr_name}' containing control characters (value redacted)"
                )
            mapped_val = f"{prefix} {val}" if prefix else val
            if not _is_valid_latin1_header_value(mapped_val):
                raise DirectApiError(
                    f"Refusing mapped localStorage key '{ls_key}' for header '{hdr_name}' containing non-latin-1 characters (value redacted)"
                )
            req_headers[hdr_name] = mapped_val

    for hdr_name, hdr_val in extra_headers:
        req_headers[hdr_name] = hdr_val

    return req_headers, len(cookie_pairs), missing_keys, skipped_cookie_reasons


def _decode_proof_body(raw: bytes, content_type: str) -> Optional[str]:
    """A replacement character could make a negative text assertion pass."""
    charset = "utf-8"
    media_type, _, params = content_type.lower().partition(";")
    # Match the regular JSON response path even when a server adds a legacy charset.
    if "charset" in params and params.strip() != "charset=utf-8" and "json" not in media_type:
        # The regular path also recognizes JSON sent as plain text. Keep the
        # declared encoding for actual legacy text such as a GBK "[notice]".
        if raw.lstrip().startswith((b"{", b"[")):
            try:
                utf8 = raw.decode("utf-8")
                json.loads(utf8)
                return utf8
            except ValueError:
                pass
        headers = Message()
        headers["Content-Type"] = content_type
        if headers.get_param("charset") is not None:
            charset = headers.get_content_charset()
            if not charset:
                return None
    try:
        return raw.decode(charset)
    except (LookupError, ValueError):
        return None


def _reject_json_constant(_literal: str) -> None:
    raise ValueError("Non-finite JSON number")


def execute_direct_request(
    *,
    url: str,
    method: str = "GET",
    allow_write: bool = False,
    json_body: Optional[str] = None,
    vault: Optional[str] = None,
    state_file: Path = DEFAULT_STATE_PATH,
    extra_headers: Sequence[str] = (),
    header_from_cookie: Sequence[str] = (),
    header_from_ls: Sequence[str] = (),
    timeout_secs: float = DEFAULT_TIMEOUT_SECS,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    allow_private: bool = False,
    capture_proof: bool = False,
) -> Dict[str, Any]:
    """Execute one direct HTTP request using matched cookies/LocalStorage from `state_file`."""
    norm_method = method.strip().upper()
    if norm_method not in ALLOWED_METHODS:
        raise DirectApiError(
            f"Unsupported HTTP method {method!r}: expected one of {', '.join(sorted(ALLOWED_METHODS))}"
        )
    if norm_method not in READ_ONLY_METHODS and not allow_write:
        raise DirectApiError(
            f"Refusing non-read-only HTTP method '{norm_method}' without --allow-write"
        )
    if timeout_secs <= 0 or timeout_secs > MAX_TIMEOUT_SECS:
        raise DirectApiError(f"Timeout must be in (0, {MAX_TIMEOUT_SECS}] seconds")
    if max_body_bytes <= 0 or max_body_bytes > MAX_ALLOWED_BODY_BYTES:
        raise DirectApiError(f"max_body_bytes must be in 1..={MAX_ALLOWED_BODY_BYTES}")

    body_bytes: Optional[bytes] = None
    parsed_extra_headers = [parse_static_header(h, allow_sensitive=True) for h in extra_headers]
    if json_body is not None:
        if norm_method in READ_ONLY_METHODS:
            raise DirectApiError(f"Cannot attach --json-body to {norm_method} request")
        try:
            json.loads(json_body)
        except json.JSONDecodeError as exc:
            raise DirectApiError(f"Invalid --json-body JSON: {exc}") from exc
        body_bytes = json_body.encode("utf-8")
        if not any(k.lower() == "content-type" for k, _ in parsed_extra_headers):
            parsed_extra_headers.append(("Content-Type", "application/json"))

    resolved_state_path, resolved_vault = resolve_state_file(vault=vault, state_file=state_file)
    state_data = load_storage_state(resolved_state_path)

    started = time.monotonic()
    cur_url = url
    ssl_ctx: Optional[ssl.SSLContext] = None
    last_cookie_count = 0
    last_missing_keys: List[str] = []
    write_dispatched = False

    for hop in range(MAX_REDIRECTS + 1):
        reading_receipt = write_dispatched and norm_method == "GET"
        try:
            parsed, resolved_ips = validate_url_and_resolve(cur_url, allow_private=allow_private)
        except (DirectApiError, ValueError):
            if reading_receipt:
                raise DirectApiError(f"Could not resolve confirmation GET. {_WRITE_UNCONFIRMED}") from None
            raise
        req_headers, cookie_count, missing_keys, skipped_cookie_reasons = _build_vault_headers_and_cookies(
            state_data=state_data,
            url=cur_url,
            header_from_cookie=header_from_cookie,
            header_from_ls=header_from_ls,
            extra_headers=parsed_extra_headers,
        )
        skipped_cookie_count = sum(skipped_cookie_reasons.values())
        if reading_receipt:
            # Each hop rebuilds headers. The receipt has its own representation and validators.
            req_headers = {
                k: v for k, v in req_headers.items()
                if not k.lower().startswith("content-")
                and k.lower() not in (
                    "transfer-encoding", "trailer", "digest", "expect",
                    "if-match", "if-none-match", "if-modified-since", "if-unmodified-since", "if-range", "range",
                )
            }
        last_cookie_count = cookie_count
        last_missing_keys = missing_keys

        req_target = parsed.path or "/"
        if parsed.query:
            req_target = f"{req_target}?{parsed.query}"

        scheme = parsed.scheme.lower()
        host = parsed.hostname or ""
        port = parsed.port or _default_port_for_scheme(scheme)
        host_hdr = f"[{host}]" if ":" in host else host
        if not host_hdr.isascii():
            # Host must be ASCII on the wire: IDNA-encode (xn--) like ssl does for SNI.
            try:
                host_hdr = host_hdr.encode("idna").decode("ascii")
            except UnicodeError:
                raise DirectApiError(
                    "HTTP client rejected malformed request target (category=target: hostname cannot be IDNA-encoded) (value redacted)"
                ) from None
        req_headers.setdefault(
            "Host",
            f"{host_hdr}:{port}" if parsed.port else host_hdr,
        )
        try:
            _validate_http_request_parts(req_target, req_headers, host)
        except DirectApiError as exc:
            if write_dispatched:
                raise DirectApiError(f"{exc}. {_WRITE_UNCONFIRMED}") from exc
            raise

        last_exc: Optional[Exception] = None
        status = 0
        resp_headers_low: Dict[str, str] = {}
        raw_body = b""

        is_readonly = norm_method in READ_ONLY_METHODS
        max_attempts = 2 if is_readonly else 1
        abort_ip_failover = False
        for _family, ip_str, _port in resolved_ips:
            for attempt in range(max_attempts):
                conn: http.client.HTTPConnection
                if scheme == "https":
                    if ssl_ctx is None:
                        ssl_ctx = _create_ssl_context()
                    conn = _PinnedHTTPSConnection(
                        host,
                        port,
                        ip_str,
                        timeout=timeout_secs,
                        context=ssl_ctx,
                    )
                else:
                    conn = _PinnedHTTPConnection(host, port, ip_str, timeout=timeout_secs)
                request_dispatched = False
                try:
                    # Establish TCP/TLS before marking dispatched so mutating requests can still
                    # fail over on connect errors but never replay bytes after socket send starts.
                    connect_fn = getattr(conn, "connect", None)
                    if callable(connect_fn):
                        connect_fn()
                    request_dispatched = True
                    write_dispatched = write_dispatched or not is_readonly
                    conn.request(norm_method, req_target, body=body_bytes, headers=req_headers)
                    resp = conn.getresponse()
                    status = int(resp.status)
                    resp_headers_low = {k.lower(): v for k, v in resp.getheaders()}
                    if norm_method == "HEAD":
                        raw_body = b""
                    else:
                        raw_body = _read_bounded_body(resp, max_body_bytes)
                    last_exc = None
                    break
                except DirectApiError as exc:
                    if write_dispatched:
                        raise DirectApiError(f"{exc}. {_WRITE_UNCONFIRMED}") from exc
                    raise
                except ValueError:
                    _validate_http_request_parts(req_target, req_headers, host)
                    raise DirectApiError(
                        f"HTTP client rejected malformed request (category=unknown) for '{host}' (value redacted)"
                    ) from None
                except (OSError, ssl.SSLError, http.client.HTTPException, zlib.error) as exc:
                    last_exc = exc
                    if not is_readonly and request_dispatched:
                        abort_ip_failover = True
                        break
                    if attempt + 1 < max_attempts and _is_transient_disconnect(exc):
                        time.sleep(0.15)
                        continue
                    break
                finally:
                    with contextlib.suppress(OSError, http.client.HTTPException):
                        conn.close()
            if last_exc is None or abort_ip_failover:
                break

        if last_exc is not None:
            hint = ""
            if _is_transient_disconnect(last_exc):
                cause = (
                    "proxy or CDN closed TLS" if isinstance(last_exc, ssl.SSLError)
                    else "remote peer or proxy closed the connection"
                )
                hint = f" ({cause} unexpectedly)"
                if not write_dispatched:
                    hint += " (hint: retry or fall back to L2 `sessfork-mcp`)"
            if write_dispatched:
                hint += " (WRITE_STATE_UNKNOWN: verify the original write before any further action. Do not resubmit.)"
            raise DirectApiError(f"HTTP request to '{host}' failed: {last_exc}{hint}") from last_exc

        if status in (301, 302, 303, 307, 308):
            location = resp_headers_low.get("location", "").strip()
            write_hint = f". {_WRITE_UNCONFIRMED}" if write_dispatched else ""
            if not location:
                raise DirectApiError(f"HTTP {status} redirect without Location header{write_hint}")
            try:
                next_url = urljoin(cur_url, location)
                next_parsed = urlparse(next_url)
            except ValueError:
                if write_dispatched:
                    raise DirectApiError(f"Invalid HTTP {status} redirect{write_hint}") from None
                raise
            next_scheme = next_parsed.scheme.lower()
            if next_scheme not in ("http", "https"):
                raise DirectApiError(f"Blocked redirect to unsupported scheme: {next_scheme!r}{write_hint}")
            if scheme == "https" and next_scheme == "http":
                raise DirectApiError(f"Blocked insecure HTTPS->HTTP redirect downgrade{write_hint}")
            next_host = (next_parsed.hostname or "").lower()
            cur_host = host.lower()
            is_login = _is_login_redirect(next_url)
            to_get = (status == 303 and norm_method != "HEAD") or (status in (301, 302) and norm_method == "POST")
            # --allow-write authorizes one write, never a second write on redirect.
            would_replay = not is_readonly and not to_get
            if next_host != cur_host or is_login or would_replay:
                elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
                vault_hint = f" --vault {resolved_vault}" if resolved_vault else ""
                diagnosis = "write_redirect_blocked"
                if is_login:
                    diagnosis = "auth_redirect_blocked"
                elif next_host != cur_host:
                    diagnosis = "cross_host_redirect_blocked"
                if write_dispatched:
                    next_action = f"Stopped HTTP {status} redirect. Verify the original write before any further action. Do not resubmit."
                elif is_login:
                    next_action = (
                        f"Stopped login redirect to '{next_host}' without forwarding credentials. "
                        f"Run `sessfork {cur_host}{vault_hint}` to refresh session or inspect in L2 `sessfork-mcp`."
                    )
                else:
                    next_action = (
                        f"Stopped cross-host redirect to '{next_host}' without forwarding credentials. "
                        f"Retry directly against '{next_host}' if it is an API endpoint, or inspect in L2 `sessfork-mcp`."
                    )
                redirect_result: Dict[str, Any] = {
                    "ok": False,
                    "exit_code": EXIT_ERROR if diagnosis == "write_redirect_blocked" else EXIT_AUTH_EXPIRED,
                    "method": norm_method,
                    "url": redact_url_for_display(cur_url),
                    "redirect_target": redact_url_for_display(next_url),
                    "status": status,
                    "content_type": resp_headers_low.get("content-type", ""),
                    "elapsed_ms": elapsed_ms,
                    "matched_cookies": cookie_count,
                    "missing_vault_keys": missing_keys,
                    "diagnosis": diagnosis,
                    "next_action": next_action,
                    "data": None,
                    "raw_text": None,
                    "body_bytes": len(raw_body),
                }
                if skipped_cookie_count:
                    redirect_result["skipped_invalid_cookies"] = skipped_cookie_count
                    redirect_result["skipped_cookie_reasons"] = dict(skipped_cookie_reasons)
                if capture_proof:
                    redirect_result["_body_sha256"] = hashlib.sha256(raw_body).hexdigest()
                    redirect_result["_raw_body_text"] = _decode_proof_body(raw_body, redirect_result["content_type"]) or ""
                    redirect_result["_is_json"] = False
                return redirect_result
            if hop >= MAX_REDIRECTS:
                raise DirectApiError(f"Exceeded max same-host redirects ({MAX_REDIRECTS}){write_hint}")
            if to_get:
                norm_method = "GET"
                body_bytes = None
            cur_url = next_url
            continue

        elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
        ctype = resp_headers_low.get("content-type", "")
        proof_body = _decode_proof_body(raw_body, ctype) if capture_proof else None
        text_body = proof_body if proof_body is not None else raw_body.decode("utf-8", errors="replace")
        parsed_json: Any = None
        is_json = False
        if text_body.strip():
            stripped = text_body.lstrip()
            if "json" in ctype.lower() or stripped.startswith("{") or stripped.startswith("["):
                try:
                    if capture_proof:
                        parsed_json = json.loads(text_body, parse_constant=_reject_json_constant)
                    else:
                        parsed_json = json.loads(text_body)
                    is_json = True
                except ValueError:
                    is_json = False

        classified = _classify_response(
            status,
            resp_headers_low,
            text_body if not is_json else None,
            vault=resolved_vault,
            url=cur_url,
        )
        # A 304 for the confirmation resource contains no new receipt.
        ok = 200 <= status < 400 and not (reading_receipt and status == 304)
        receipt_warning = (
            f"Confirmation GET returned HTTP {status}. {_WRITE_UNCONFIRMED}"
            if reading_receipt and (classified is not None or not ok) else None
        )
        if classified is not None:
            exit_code, diag, next_act = classified
            if write_dispatched and exit_code == EXIT_WAF_FALLBACK:
                next_act = f"Received HTTP {status}. Verify the original write before any further action. Do not resubmit."
            classified_result: Dict[str, Any] = {
                "ok": False,
                "exit_code": exit_code,
                "method": norm_method,
                "url": redact_url_for_display(cur_url),
                "status": status,
                "content_type": ctype,
                "elapsed_ms": elapsed_ms,
                "matched_cookies": cookie_count,
                "missing_vault_keys": missing_keys,
                "diagnosis": diag,
                "next_action": receipt_warning or next_act,
                "data": parsed_json if is_json else None,
                "raw_text": None if is_json else text_body[:512],
                "body_bytes": len(raw_body),
            }
            if skipped_cookie_count:
                classified_result["skipped_invalid_cookies"] = skipped_cookie_count
                classified_result["skipped_cookie_reasons"] = dict(skipped_cookie_reasons)
            if capture_proof:
                classified_result["_body_sha256"] = hashlib.sha256(raw_body).hexdigest()
                classified_result["_raw_body_text"] = proof_body or ""
                classified_result["_is_json"] = is_json
            return classified_result

        final_result: Dict[str, Any] = {
            "ok": ok,
            "exit_code": EXIT_OK if ok else EXIT_ERROR,
            "method": norm_method,
            "url": redact_url_for_display(cur_url),
            "status": status,
            "content_type": ctype,
            "elapsed_ms": elapsed_ms,
            "matched_cookies": cookie_count,
            "missing_vault_keys": missing_keys,
            "diagnosis": "ok" if ok else f"http_{status}",
            "next_action": receipt_warning or (None if ok else f"Target returned HTTP {status}."),
            "data": parsed_json if is_json else None,
            "raw_text": None if is_json else text_body,
            "body_bytes": len(raw_body),
        }
        if skipped_cookie_count:
            final_result["skipped_invalid_cookies"] = skipped_cookie_count
            final_result["skipped_cookie_reasons"] = dict(skipped_cookie_reasons)
        if capture_proof:
            final_result["_body_sha256"] = hashlib.sha256(raw_body).hexdigest()
            final_result["_raw_body_text"] = proof_body or ""
            final_result["_is_json"] = is_json
        return final_result

    raise DirectApiError(
        f"Unexpected redirect termination (matched_cookies={last_cookie_count}, missing={last_missing_keys})"
    )


def extract_dot_path(obj: Any, path: str) -> Any:
    """Resolve dot-separated path (supports list integer indices) on parsed JSON."""
    cur = obj
    for raw_seg in path.split("."):
        seg = raw_seg.strip()
        if not seg:
            continue
        if isinstance(cur, dict):
            if seg not in cur:
                return None
            cur = cur[seg]
        elif isinstance(cur, list):
            if not seg.isdigit():
                return None
            idx = int(seg)
            if idx >= len(cur):
                return None
            cur = cur[idx]
        else:
            return None
    return cur


def project_fields(data: Any, pick_fields: Sequence[str]) -> Any:
    """Keep only requested fields (supports dot paths) on a dict or list of dicts."""
    fields = [f.strip() for f in pick_fields if f.strip()]
    if not fields:
        return data

    def _project_item(item: Any) -> Any:
        if not isinstance(item, dict):
            return item
        projected: Dict[str, Any] = {}
        for f in fields:
            val = extract_dot_path(item, f) if "." in f else item.get(f)
            projected[f] = val
        return projected

    if isinstance(data, list):
        return [_project_item(item) for item in data]
    if isinstance(data, dict):
        return _project_item(data)
    return data


def _sanitize_cell(val: Any, *, max_len: int = 120) -> str:
    if val is None:
        return ""
    if isinstance(val, (dict, list)):
        text = json.dumps(val, ensure_ascii=False, separators=(",", ":"))
    else:
        text = str(val)
    text = text.replace("\t", " ").replace("\r", " ").replace("\n", " ").strip()
    if len(text) > max_len:
        return text[: max_len - 3] + "..."
    return text


def _format_tsv_or_table(data: Any, *, pick_fields: Sequence[str], is_table: bool) -> str:
    if isinstance(data, dict):
        rows: List[Dict[str, Any]] = [data]
    elif isinstance(data, list):
        rows = [r if isinstance(r, dict) else {"value": r} for r in data]
    else:
        return str(data) if data is not None else ""

    if not rows:
        return "(empty list)"

    cols = [f.strip() for f in pick_fields if f.strip()]
    if not cols:
        seen_cols: List[str] = []
        for row in rows[:20]:
            for k in row.keys():
                if k not in seen_cols:
                    seen_cols.append(str(k))
        cols = seen_cols[:12]

    lines: List[str] = []
    if is_table:
        lines.append("| " + " | ".join(cols) + " |")
        lines.append("| " + " | ".join("---" for _ in cols) + " |")
        for row in rows:
            vals = [
                _sanitize_cell(row[c] if c in row else (extract_dot_path(row, c) if "." in c else None))
                for c in cols
            ]
            lines.append("| " + " | ".join(v.replace("|", "\\|") for v in vals) + " |")
    else:
        lines.append("\t".join(cols))
        for row in rows:
            lines.append(
                "\t".join(
                    _sanitize_cell(row[c] if c in row else (extract_dot_path(row, c) if "." in c else None))
                    for c in cols
                )
            )
    return "\n".join(lines)


def validate_output_options(fmt: str, limit: Optional[int], max_chars: int) -> str:
    """Check formatting options before a request can have side effects."""
    norm_fmt = fmt.strip().lower()
    if norm_fmt not in VALID_FORMATS:
        raise DirectApiError(f"Unsupported format {fmt!r}: expected one of {', '.join(sorted(VALID_FORMATS))}")
    if not isinstance(max_chars, int) or max_chars <= 0:
        raise DirectApiError("--max-chars must be positive")
    if limit is not None and (not isinstance(limit, int) or limit < 0):
        raise DirectApiError("--limit must be non-negative")
    return norm_fmt


def _format_skipped_cookies_tag(result: Dict[str, Any]) -> str:
    skipped_cnt = int(result.get("skipped_invalid_cookies") or 0)
    if skipped_cnt <= 0:
        return ""
    reasons_map = result.get("skipped_cookie_reasons") or {}
    reason_summary = (
        ",".join(sorted(reasons_map.keys()))
        if isinstance(reasons_map, dict) and reasons_map
        else "invalid"
    )
    return f" (skipped={skipped_cnt}:{reason_summary})"


def shape_output_text(
    result: Dict[str, Any],
    *,
    root: Optional[str] = None,
    pick: Sequence[str] = (),
    limit: Optional[int] = None,
    fmt: str = "compact",
    max_chars: int = DEFAULT_MAX_CHARS,
    include_meta: bool = False,
) -> str:
    """Apply `--root`, `--pick`, `--limit`, `--format`, and `--max-chars` without echoing credentials."""
    norm_fmt = validate_output_options(fmt, limit, max_chars)

    data = result.get("data")
    if data is not None:
        if root:
            data = extract_dot_path(data, root)
        if limit is not None and isinstance(data, list):
            data = data[:limit]
        if pick:
            data = project_fields(data, pick)

        if norm_fmt == "compact":
            rendered = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        elif norm_fmt == "json":
            rendered = json.dumps(data, ensure_ascii=False, indent=2)
        elif norm_fmt == "tsv":
            rendered = _format_tsv_or_table(data, pick_fields=pick, is_table=False)
        else:
            rendered = _format_tsv_or_table(data, pick_fields=pick, is_table=True)
    else:
        rendered = str(result.get("raw_text") or "")

    if include_meta:
        skipped_tag = _format_skipped_cookies_tag(result)
        meta_line = (
            f"# {result.get('method', 'GET')} {result.get('status')} "
            f"{result.get('elapsed_ms')}ms cookies={result.get('matched_cookies')}{skipped_tag} "
            f"raw={result.get('body_bytes')}B url={result.get('url')}"
        )
        rendered = f"{meta_line}\n{rendered}" if rendered else meta_line

    if len(rendered) > max_chars:
        rendered = rendered[: max_chars - 18] + "\n... [TRUNCATED]"
    return rendered


_PY_SECRET_KEY_NEEDLES = (
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "cookie",
    "jwt",
    "session",
    "email",
    "phone",
    "mobile",
    "address",
    "ssn",
    "card",
    "credential",
    "private",
    "signature",
    "apikey",
    "api_key",
    "api-key",
    "csrf",
    "xsrf",
    "salt",
    "hash",
)

_PY_COLLECTION_RANK = {
    "items": 0,
    "list": 0,
    "results": 0,
    "records": 0,
    "data": 1,
    "nodes": 1,
    "rows": 1,
    "topics": 2,
    "articles": 2,
    "entries": 2,
    "products": 2,
    "orders": 2,
    "events": 2,
}

_PY_FIELD_PRIORITY = {
    "id": 0,
    "name": 1,
    "title": 1,
    "status": 2,
    "state": 2,
    "slug": 3,
    "login": 3,
    "type": 4,
    "category": 4,
    "url": 5,
    "price": 6,
    "amount": 6,
    "currency": 6,
    "views": 7,
    "view_count": 7,
    "digg_count": 7,
    "count": 7,
    "stargazers_count": 7,
    "created_at": 8,
    "updated_at": 8,
    "ctime": 8,
    "mtime": 8,
}


def _has_sensitive_auth_segment_py(low: str) -> bool:
    for seg in re.split(r"[_-]+", low):
        if not seg:
            continue
        if (seg.startswith("auth") and seg not in ("author", "authors", "authored")) or seg in ("oauth", "reauth") or seg.endswith("auth"):
            return True
    return False


def _looks_like_secret_key_or_token_py(text: str) -> bool:
    if "@" in text:
        return True
    if text.startswith(("eyJ", "sk-", "ghp_", "AKIA", "AIza")):
        return True
    low = text.lower()
    if _has_sensitive_auth_segment_py(low):
        return True
    return any(n in low for n in _PY_SECRET_KEY_NEEDLES)


def _is_safe_pick_key_py(key: str) -> bool:
    if not key or len(key) > 48:
        return False
    if not all(ch.isalnum() or ch in ("_", "-") for ch in key):
        return False
    return not _looks_like_secret_key_or_token_py(key)


def _sanitize_shape_key_py(key: str) -> str:
    if "@" in key or key.startswith(("eyJ", "sk-", "ghp_", "AKIA", "AIza")):
        return "[REDACTED_KEY]"
    clean = "".join(" " if ord(c) < 32 else c for c in key)[:64]
    return clean


def _is_safe_js_ident_py(key: str) -> bool:
    if not key:
        return False
    first = key[0]
    if not (first.isalpha() or first in ("_", "$")):
        return False
    return all(ch.isalnum() or ch in ("_", "$") for ch in key[1:])


def infer_json_shape_py(
    value: Any,
    *,
    max_depth: int = 6,
    max_bytes: int = 2048,
    sample_string_len: int = 80,
) -> Tuple[List[Tuple[str, str]], bool]:
    """Infer a byte-budgeted zero-raw-string-value JSON structural shape tree."""
    cap = max(128, min(32_768, max_bytes))
    depth_cap = max(1, min(16, max_depth))
    soft_budget = max(0, cap - 48)
    entries: List[Tuple[str, str]] = []
    used_bytes = 0
    truncated = False

    def _add(path: str, desc: str) -> bool:
        nonlocal used_bytes, truncated
        if truncated:
            return False
        line_bytes = len(path) + len(desc) + 3
        if used_bytes + line_bytes > soft_budget:
            s_path = "(truncated)"
            s_desc = f"reached {cap}B budget"
            used_bytes += len(s_path) + len(s_desc) + 3
            entries.append((s_path, s_desc))
            truncated = True
            return False
        used_bytes += line_bytes
        entries.append((path, desc))
        return True

    def _walk(node: Any, path: str, depth: int) -> None:
        if truncated:
            return
        if node is None:
            _add(path, "null")
        elif isinstance(node, bool):
            _add(path, "boolean")
        elif isinstance(node, (int, float)):
            _add(path, "number")
        elif isinstance(node, str):
            nlen = len(node)
            _add(path, f"string(len={nlen})" if nlen > sample_string_len else "string")
        elif isinstance(node, list):
            if not node:
                _add(path, "array(0)")
                return
            desc = f"array({len(node)})"
            if depth >= depth_cap:
                _add(path, desc)
                return
            if not _add(path, desc):
                return
            _walk(node[0], f"{path}[0]", depth + 1)
        elif isinstance(node, dict):
            if not node:
                _add(path, "object(empty)")
                return
            if depth >= depth_cap:
                _add(path, f"object(keys={len(node)})")
                return
            if not _add(path, "object"):
                return
            seen_redacted = False
            for k in sorted(node.keys(), key=str):
                if truncated:
                    return
                safe_k = _sanitize_shape_key_py(str(k))
                if safe_k == "[REDACTED_KEY]":
                    if seen_redacted:
                        continue
                    seen_redacted = True
                if _is_safe_js_ident_py(safe_k):
                    child_path = f"{path}.{safe_k}"
                else:
                    child_path = f"{path}[{json.dumps(safe_k)}]"
                _walk(node[k], child_path, depth + 1)

    _walk(value, "$", 0)
    return entries, truncated


def suggest_projection_py(value: Any) -> Tuple[Optional[str], List[str]]:
    """Suggest non-sensitive `--root` and up to 5 `--pick` scalar field names."""
    from collections import deque

    root: Optional[str] = None
    target: Optional[Dict[str, Any]] = None

    if isinstance(value, list):
        if value and isinstance(value[0], dict):
            target = value[0]
    elif isinstance(value, dict):
        q: deque[Tuple[str, Dict[str, Any], int]] = deque([("", value, 0)])
        best_score: Optional[Tuple[int, int, int, str]] = None
        best_obj: Optional[Dict[str, Any]] = None
        while q:
            prefix, cur_obj, depth = q.popleft()
            for k, v in cur_obj.items():
                if not isinstance(k, str) or not _is_safe_pick_key_py(k):
                    continue
                dot_path = f"{prefix}.{k}" if prefix else k
                if isinstance(v, list) and v and isinstance(v[0], dict):
                    score = (_PY_COLLECTION_RANK.get(k.lower(), 10), depth + 1, -len(v), dot_path)
                    if best_score is None or score < best_score:
                        best_score = score
                        best_obj = v[0]
                elif isinstance(v, dict) and depth + 1 < 3:
                    q.append((dot_path, v, depth + 1))

        if best_score is not None and best_obj is not None:
            root = best_score[3]
            target = best_obj
        elif isinstance(value.get("data"), dict) and value["data"]:
            root = "data"
            target = value["data"]
        elif isinstance(value.get("result"), dict) and value["result"]:
            root = "result"
            target = value["result"]
        else:
            target = value

    if target is None:
        return root, []

    def _is_scalar(v: Any) -> bool:
        return isinstance(v, (str, int, float)) and not isinstance(v, bool) or isinstance(v, bool)

    candidates: List[str] = [
        str(k)
        for k, v in target.items()
        if isinstance(k, str) and _is_safe_pick_key_py(k) and _is_scalar(v)
    ]

    if len(candidates) < 3:
        nested = [
            (str(k), v)
            for k, v in target.items()
            if isinstance(k, str) and _is_safe_pick_key_py(k) and isinstance(v, dict)
        ]
        nested.sort(
            key=lambda kv: (
                0 if kv[0].lower() in ("article_info", "info", "item", "article") else 1 if kv[0].lower() in ("user", "owner", "author", "stats", "meta") else 5,
                kv[0],
            )
        )
        for pk, child in nested:
            for ck, cv in child.items():
                if isinstance(ck, str) and _is_safe_pick_key_py(ck) and _is_scalar(cv):
                    candidates.append(f"{pk}.{ck}")

    def _prio(field: str) -> Tuple[int, int, str]:
        if "." not in field:
            nesting_tier = 0
        else:
            parent = field.split(".", 1)[0].lower()
            if parent in ("article_info", "info", "item", "article"):
                nesting_tier = 0
            elif parent in ("user", "owner", "author", "stats", "meta"):
                nesting_tier = 1
            else:
                nesting_tier = 2
        leaf = field.rsplit(".", 1)[-1].lower()
        if leaf in _PY_FIELD_PRIORITY:
            return (nesting_tier, _PY_FIELD_PRIORITY[leaf], field)
        if leaf.endswith("_id") or leaf.endswith("id"):
            return (nesting_tier, 9, field)
        if leaf.endswith("_count") or leaf.endswith("count"):
            return (nesting_tier, 10, field)
        return (nesting_tier, 20, field)

    deduped = sorted(set(candidates), key=_prio)
    return root, deduped[:5]


def format_shape_output(result: Dict[str, Any], *, max_bytes: int = 2048) -> str:
    """Format `--shape` output with zero raw string values and optional suggested projection flags."""
    skipped_tag = _format_skipped_cookies_tag(result)
    lines = [
        f"- Method: {result.get('method', 'GET')}",
        f"- URL: {result.get('url')}",
        f"- Status: {result.get('status')}",
        f"- Elapsed: {result.get('elapsed_ms')} ms (cookies={result.get('matched_cookies')}{skipped_tag}, body={result.get('body_bytes')} B)",
    ]
    data = result.get("data")
    if data is not None:
        shape_entries, truncated = infer_json_shape_py(data, max_bytes=max_bytes)
        s_root, s_pick = suggest_projection_py(data)
        if s_root or s_pick:
            parts: List[str] = []
            if s_root:
                parts.append(f"--root {s_root}")
            if s_pick:
                parts.append(f"--pick {','.join(s_pick)}")
            parts.append("--format tsv")
            lines.append(f"- Suggested Projection: {' '.join(parts)}")
        trunc_tag = ", truncated" if truncated else ""
        lines.append(f"\n### JSON Shape ({result.get('body_bytes')}B body, zero raw values, budget <= {max_bytes}B{trunc_tag})")
        lines.append("```text")
        lines.extend(f"{p}: {d}" for p, d in shape_entries)
        lines.append("```")
    else:
        lines.append(
            f"- Body Shape: non-JSON payload ({result.get('body_bytes', 0)} bytes; raw text omitted)"
        )
    return "\n".join(lines)


def recipes_file_path(state_file: Path = DEFAULT_STATE_PATH) -> Path:
    return state_file.expanduser().parent / RECIPES_FILENAME


def _validate_recipe_name(name: str) -> str:
    clean = name.strip()
    if not _RECIPE_NAME_RE.match(clean):
        raise DirectApiError(
            f"Invalid recipe name {name!r}: must match ^[a-z0-9][a-z0-9._-]{{0,63}}$"
        )
    return clean


def _reject_sensitive_url_literals(url_template: str) -> None:
    parsed = urlparse(url_template)
    for k, v in parse_qsl(parsed.query, keep_blank_values=True):
        if _is_sensitive_query_key(k) and not _TEMPLATE_PARAM_RE.fullmatch(v.strip()):
            raise DirectApiError(
                f"Refusing literal sensitive query param '{k}' in recipe URL; parameterize with {{{k}}} or pass dynamically"
            )


def load_recipes(state_file: Path = DEFAULT_STATE_PATH) -> Dict[str, Any]:
    path = recipes_file_path(state_file)
    raw_bytes = _read_regular_file_nofollow(path, label="API recipes", max_bytes=2 * 1024 * 1024)
    if raw_bytes is None:
        return {"schemaVersion": RECIPES_SCHEMA_VERSION, "recipes": {}}
    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DirectApiError(f"Corrupt API recipes JSON in {path}: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("recipes", {}), dict):
        raise DirectApiError(f"Invalid API recipes structure in {path}")
    return {
        "schemaVersion": int(doc.get("schemaVersion", RECIPES_SCHEMA_VERSION)),
        "recipes": dict(doc.get("recipes", {})),
    }


def _save_recipes_doc(doc: Dict[str, Any], state_file: Path) -> Path:
    target = _ensure_private_target(recipes_file_path(state_file), label="API recipes")
    marker = target.parent / ".metadata_never_index"
    if not marker.is_symlink() and not marker.exists():
        try:
            fd = os.open(
                str(marker),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            os.close(fd)
        except OSError:
            pass
    payload = json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    return _write_json_0600(payload, target, label="API recipes")


def _reject_sensitive_recipe_json_body(raw_body: str) -> str:
    try:
        parsed = json.loads(raw_body)
    except json.JSONDecodeError as exc:
        raise DirectApiError(f"Invalid --json-body JSON for recipe: {exc}") from exc

    def _walk_check(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and _looks_like_secret_key_or_token_py(k):
                    raise DirectApiError(
                        f"Refusing sensitive key '{k}' inside persisted recipe --json-body"
                    )
                _walk_check(v)
        elif isinstance(node, list):
            for item in node:
                _walk_check(item)
        elif isinstance(node, str):
            stripped = node.strip()
            if stripped.startswith(("Bearer ", "eyJ", "sk-", "ghp_", "AKIA", "AIza")):
                raise DirectApiError(
                    "Refusing credential-like token string inside persisted recipe --json-body"
                )

    _walk_check(parsed)
    return json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))


def save_recipe(
    *,
    name: str,
    url_template: str,
    method: str = "GET",
    allow_write: bool = False,
    json_body: Optional[str] = None,
    vault: Optional[str] = None,
    extra_headers: Sequence[str] = (),
    header_from_cookie: Sequence[str] = (),
    header_from_ls: Sequence[str] = (),
    root: Optional[str] = None,
    pick: Sequence[str] = (),
    limit: Optional[int] = None,
    fmt: str = "compact",
    max_chars: int = DEFAULT_MAX_CHARS,
    state_file: Path = DEFAULT_STATE_PATH,
) -> Dict[str, Any]:
    clean_name = _validate_recipe_name(name)
    norm_method = method.strip().upper()
    if norm_method not in ALLOWED_METHODS:
        raise DirectApiError(f"Unsupported HTTP method {method!r} for recipe")
    if norm_method not in READ_ONLY_METHODS and not allow_write:
        raise DirectApiError(
            f"Refusing non-read-only recipe method '{norm_method}' without --allow-write"
        )
    norm_fmt = validate_output_options(fmt, limit, max_chars)

    canonical_json_body: Optional[str] = None
    if json_body is not None:
        if norm_method in READ_ONLY_METHODS:
            raise DirectApiError(f"Cannot attach --json-body to {norm_method} recipe")
        canonical_json_body = _reject_sensitive_recipe_json_body(json_body)

    parsed = urlparse(url_template)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise DirectApiError(f"Invalid recipe URL template {url_template!r}: expected http/https with host")
    if "{" in parsed.netloc or "}" in parsed.netloc or "{" in parsed.scheme or "}" in parsed.scheme:
        raise DirectApiError("Refusing template placeholders inside recipe URL scheme or authority")
    if parsed.username is not None or parsed.password is not None:
        raise DirectApiError("Refusing embedded credentials in recipe URL")
    _reject_sensitive_url_literals(url_template)

    resolved_vault: Optional[str] = None
    if vault:
        _, resolved_vault = resolve_state_file(vault=vault, state_file=state_file)

    static_headers: List[str] = []
    for h in extra_headers:
        hn, hv = parse_static_header(h, allow_sensitive=False)
        static_headers.append(f"{hn}: {hv}")

    cookie_maps = [parse_header_mapping(s) for s in header_from_cookie]
    ls_maps = [parse_header_mapping(s) for s in header_from_ls]

    recipe_obj: Dict[str, Any] = {
        "name": clean_name,
        "method": norm_method,
        "allow_write": bool(norm_method not in READ_ONLY_METHODS and allow_write),
        "url": url_template,
        "json_body": canonical_json_body,
        "vault": resolved_vault,
        "headers": static_headers,
        "header_from_cookie": [
            f"{h}={p}:{k}" if p else f"{h}={k}" for h, k, p in cookie_maps
        ],
        "header_from_ls": [
            f"{h}={p}:{k}" if p else f"{h}={k}" for h, k, p in ls_maps
        ],
        "root": root,
        "pick": [p.strip() for p in pick if p.strip()],
        "limit": limit,
        "format": norm_fmt,
        "max_chars": int(max_chars),
        "updated_at": int(time.time()),
    }
    doc = load_recipes(state_file)
    doc["recipes"][clean_name] = recipe_obj
    saved_path = _save_recipes_doc(doc, state_file)
    return {"ok": True, "action": "api_save", "path": str(saved_path), "recipe": recipe_obj}


def list_recipes(state_file: Path = DEFAULT_STATE_PATH) -> Dict[str, Any]:
    doc = load_recipes(state_file)
    recipes = [doc["recipes"][k] for k in sorted(doc["recipes"].keys())]
    return {
        "ok": True,
        "action": "api_list",
        "path": str(recipes_file_path(state_file)),
        "recipes": recipes,
    }


def delete_recipe(name: str, *, state_file: Path = DEFAULT_STATE_PATH) -> Dict[str, Any]:
    clean_name = _validate_recipe_name(name)
    doc = load_recipes(state_file)
    if clean_name not in doc["recipes"]:
        raise DirectApiError(f"API recipe '{clean_name}' not found")
    del doc["recipes"][clean_name]
    saved_path = _save_recipes_doc(doc, state_file)
    return {"ok": True, "action": "api_delete", "path": str(saved_path), "deleted": clean_name}


def render_recipe_url(url_template: str, params: Dict[str, str]) -> str:
    """Substitute `{param}` placeholders and verify scheme + netloc were not hijacked."""
    from urllib.parse import quote

    template_parsed = urlparse(url_template)
    if (
        "{" in template_parsed.netloc
        or "}" in template_parsed.netloc
        or "{" in template_parsed.scheme
        or "}" in template_parsed.scheme
    ):
        raise DirectApiError("Refusing template placeholders inside recipe URL scheme or authority")
    needed = _TEMPLATE_PARAM_RE.findall(url_template)
    missing = [k for k in needed if k not in params]
    if missing:
        raise DirectApiError(
            f"Missing required recipe parameter(s): {', '.join(sorted(set(missing)))}"
        )

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        return quote(str(params[key]), safe="")

    rendered = _TEMPLATE_PARAM_RE.sub(_replace, url_template)
    rendered_parsed = urlparse(rendered)
    if (
        rendered_parsed.scheme.lower() != template_parsed.scheme.lower()
        or rendered_parsed.netloc.lower() != template_parsed.netloc.lower()
    ):
        raise DirectApiError(
            "Recipe parameter attempted to alter URL scheme or authority (blocked fail-closed)"
        )
    return rendered


def _coerce_body_param(name: str, raw_val: str, ptype: Optional[str]) -> Any:
    if ptype == "int":
        cleaned = raw_val.strip()
        if not re.fullmatch(r"[+-]?[0-9]+", cleaned):
            raise DirectApiError(f"Invalid integer value for body parameter '{name}': expected integer")
        return int(cleaned)
    if ptype == "float":
        try:
            fval = float(raw_val.strip())
        except ValueError as exc:
            raise DirectApiError(f"Invalid float value for body parameter '{name}'") from exc
        if not math.isfinite(fval):
            raise DirectApiError(f"Non-finite float value for body parameter '{name}'")
        return fval
    if ptype == "bool":
        low = raw_val.strip().lower()
        if low in ("true", "1"):
            return True
        if low in ("false", "0"):
            return False
        raise DirectApiError(
            f"Invalid boolean value for body parameter '{name}': expected true/false/1/0"
        )
    return str(raw_val)


def render_recipe_json_body(raw_body: Optional[str], params: Dict[str, str]) -> Optional[str]:
    """Safely substitute typed `{param}` / `{param:int|float|bool|str}` placeholders in a recipe JSON body."""
    if raw_body is None:
        return None
    try:
        doc = json.loads(raw_body)
    except json.JSONDecodeError as exc:
        raise DirectApiError(f"Invalid persisted recipe json_body: {exc}") from exc

    def _render_node(node: Any) -> Any:
        if isinstance(node, dict):
            return {k: _render_node(v) for k, v in node.items()}
        if isinstance(node, list):
            return [_render_node(item) for item in node]
        if isinstance(node, str):
            m_full = _BODY_PARAM_FULL_RE.match(node)
            if m_full:
                pname, ptype = m_full.group(1), m_full.group(2)
                if pname not in params:
                    raise DirectApiError(f"Missing required recipe body parameter: '{pname}'")
                return _coerce_body_param(pname, params[pname], ptype)
            if _BODY_PARAM_INLINE_RE.search(node):
                def _sub_inline(m: re.Match[str]) -> str:
                    pname, ptype = m.group(1), m.group(2)
                    if pname not in params:
                        raise DirectApiError(f"Missing required recipe body parameter: '{pname}'")
                    val = _coerce_body_param(pname, params[pname], ptype)
                    if isinstance(val, bool):
                        return "true" if val else "false"
                    return str(val)

                return _BODY_PARAM_INLINE_RE.sub(_sub_inline, node)
        return node

    rendered = _render_node(doc)
    return json.dumps(rendered, ensure_ascii=False, separators=(",", ":"))


def load_recipe(name: str, *, state_file: Path = DEFAULT_STATE_PATH) -> Dict[str, Any]:
    clean_name = _validate_recipe_name(name)
    doc = load_recipes(state_file)
    recipe = doc["recipes"].get(clean_name)
    if not isinstance(recipe, dict):
        raise DirectApiError(f"API recipe '{clean_name}' not found")
    return recipe


def parse_param_assignments(raw_params: Sequence[str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for item in raw_params:
        if "=" not in item:
            raise DirectApiError(f"Invalid --param {item!r}: expected 'key=value'")
        k, v = item.split("=", 1)
        key = k.strip()
        if not key:
            raise DirectApiError(f"Empty key in --param {item!r}")
        out[key] = v
    return out


@dataclass(frozen=True)
class ExpectSpec:
    """Parsed deterministic read-only ActionProof assertion."""

    expr: str
    kind: str  # "status" | "json" | "contains" | "not-contains"
    op: str = ""
    path: Tuple[str, ...] = ()
    expected: Any = None
    status_class: Optional[int] = None


def _json_type_name(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "boolean"
    if isinstance(val, (int, float, Decimal)):
        return "number"
    if isinstance(val, str):
        return "string"
    if isinstance(val, list):
        return "array"
    if isinstance(val, dict):
        return "object"
    return type(val).__name__


def _bound_proof_detail(detail: str) -> str:
    clean = "".join(" " if ord(ch) < 32 or ord(ch) == 127 else ch for ch in detail).strip()
    if len(clean) > MAX_PROOF_DETAIL_LEN:
        return clean[: MAX_PROOF_DETAIL_LEN - 3] + "..."
    return clean


def _parse_json_expect_literal(raw_val: str, op: str, raw_expr: str) -> Any:
    val = raw_val.strip()
    if not val:
        raise DirectApiError(f"Invalid --expect expression {raw_expr!r}: missing expected value")
    if val.startswith("{") or val.startswith("["):
        raise DirectApiError(
            f"Invalid --expect expression {raw_expr!r}: object/array literals are not supported; compare scalar fields or .length"
        )
    if val.startswith('"'):
        try:
            parsed = json.loads(val)
        except json.JSONDecodeError as exc:
            raise DirectApiError(
                f"Invalid --expect expression {raw_expr!r}: malformed quoted string ({exc.msg})"
            ) from exc
        if not isinstance(parsed, str):
            raise DirectApiError(f"Invalid --expect expression {raw_expr!r}: expected JSON string literal")
        expected: Any = parsed
    elif val == "true":
        expected = True
    elif val == "false":
        expected = False
    elif val == "null":
        expected = None
    elif val in ("NaN", "Infinity", "-Infinity"):
        raise DirectApiError(f"Invalid --expect expression {raw_expr!r}: non-finite number (quote strings)")
    elif _EXPECT_NUMBER_RE.match(val):
        try:
            expected = Decimal(val)
        except InvalidOperation as exc:
            raise DirectApiError(f"Invalid --expect expression {raw_expr!r}: number out of range") from exc
    elif re.fullmatch(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]*)?", val):
        raise DirectApiError(f"Invalid --expect expression {raw_expr!r}: invalid JSON number (quote strings)")
    else:
        if val[0] in ("=", "!", ">", "<"):
            raise DirectApiError(
                f"Invalid --expect expression {raw_expr!r}: malformed operator (quote string literals starting with '=','!','>','<')"
            )
        expected = val

    if op in (">", ">=", "<", "<="):
        if isinstance(expected, bool) or not isinstance(expected, (int, float, Decimal)):
            raise DirectApiError(
                f"Invalid --expect expression {raw_expr!r}: operator '{op}' requires a numeric literal"
            )
    return expected


def parse_expect_expression(raw: str) -> ExpectSpec:
    """Parse one deterministic `--expect` assertion fail-closed (pure Python, linear time)."""
    if not isinstance(raw, str) or not raw or not raw.strip():
        raise DirectApiError("Invalid --expect expression: empty assertion")
    if len(raw) > MAX_EXPECT_EXPR_LEN:
        raise DirectApiError(
            f"Invalid --expect expression: exceeds {MAX_EXPECT_EXPR_LEN} character limit"
        )
    if _has_ctl_chars(raw):
        raise DirectApiError("Invalid --expect expression: control characters are not allowed")

    if raw.startswith("contains:"):
        needle = raw[len("contains:") :]
        if not needle:
            raise DirectApiError("Invalid --expect expression 'contains:': substring must not be empty")
        return ExpectSpec(expr=raw, kind="contains", expected=needle)

    if raw.startswith("not-contains:"):
        needle = raw[len("not-contains:") :]
        if not needle:
            raise DirectApiError("Invalid --expect expression 'not-contains:': substring must not be empty")
        return ExpectSpec(expr=raw, kind="not-contains", expected=needle)

    trimmed = raw.strip()
    if trimmed.startswith("json:"):
        body = trimmed[len("json:") :]
        if not body:
            raise DirectApiError(f"Invalid --expect expression {raw!r}: missing json path and comparison")
        op_idx = -1
        for i, ch in enumerate(body):
            if ch in ("!", "=", ">", "<"):
                op_idx = i
                break
        if op_idx <= 0:
            raise DirectApiError(
                f"Invalid --expect expression {raw!r}: expected json:<path><op><value>"
            )
        two = body[op_idx : op_idx + 2]
        if two in ("!=", ">=", "<=", "=="):
            raw_op = two
        elif body[op_idx] in ("=", ">", "<"):
            raw_op = body[op_idx]
        else:
            raise DirectApiError(
                f"Invalid --expect expression {raw!r}: unsupported operator near {body[op_idx : op_idx + 2]!r}"
            )
        op = "=" if raw_op == "==" else raw_op
        raw_path = body[:op_idx].strip()
        raw_val = body[op_idx + len(raw_op) :]
        if not raw_path or raw_path.startswith(".") or raw_path.endswith(".") or ".." in raw_path:
            raise DirectApiError(f"Invalid --expect expression {raw!r}: malformed JSON path {raw_path!r}")
        segs = tuple(raw_path.split("."))
        if len(segs) > MAX_EXPECT_PATH_DEPTH:
            raise DirectApiError(
                f"Invalid --expect expression {raw!r}: JSON path exceeds max depth {MAX_EXPECT_PATH_DEPTH}"
            )
        for seg in segs:
            if not _EXPECT_PATH_SEG_RE.match(seg):
                raise DirectApiError(
                    f"Invalid --expect expression {raw!r}: invalid JSON path segment {seg!r}"
                )
        expected = _parse_json_expect_literal(raw_val, op, raw)
        return ExpectSpec(expr=trimmed, kind="json", op=op, path=segs, expected=expected)

    if trimmed.startswith("status"):
        m_status = _EXPECT_STATUS_RE.match(trimmed)
        if not m_status:
            raise DirectApiError(
                f"Invalid --expect expression {raw!r}: expected status<op><100..599|1xx..5xx>"
            )
        raw_op, val_str = m_status.group(1), m_status.group(2)
        op = "=" if raw_op == "==" else raw_op
        if val_str.lower().endswith("xx"):
            if op not in ("=", "!="):
                raise DirectApiError(
                    f"Invalid --expect expression {raw!r}: status class '{val_str}' only supports '=' or '!='"
                )
            return ExpectSpec(expr=trimmed, kind="status", op=op, status_class=int(val_str[0]))
        return ExpectSpec(expr=trimmed, kind="status", op=op, expected=int(val_str))

    raise DirectApiError(
        f"Invalid --expect expression {raw!r}: expected status<op><code|Nxx>, json:<path><op><value>, contains:<text>, or not-contains:<text>"
    )


def parse_expect_expressions(exprs: Sequence[str]) -> List[ExpectSpec]:
    if len(exprs) > MAX_EXPECT_COUNT:
        raise DirectApiError(f"Too many --expect assertions ({len(exprs)} > {MAX_EXPECT_COUNT})")
    return [parse_expect_expression(expr) for expr in exprs]


def _resolve_expect_json_path(obj: Any, path: Tuple[str, ...]) -> Tuple[bool, Any, Optional[str]]:
    cur = obj
    last_idx = len(path) - 1
    for idx, seg in enumerate(path):
        is_last = idx == last_idx
        if isinstance(cur, dict):
            if seg in cur:
                cur = cur[seg]
            elif is_last and seg == "length":
                cur = len(cur)
            else:
                return False, None, "path not found"
        elif isinstance(cur, list):
            if is_last and seg == "length":
                cur = len(cur)
            elif seg.isascii() and seg.isdigit():
                pos = int(seg)
                if 0 <= pos < len(cur):
                    cur = cur[pos]
                else:
                    return False, None, "path not found"
            else:
                return False, None, "path not found"
        elif isinstance(cur, str):
            if is_last and seg == "length":
                cur = len(cur)
            else:
                return False, None, "path not found"
        else:
            if is_last and seg == "length":
                return False, None, f"cannot read .length on {_json_type_name(cur)}"
            return False, None, "path not found"
    return True, cur, None


def _compare_numeric(actual: Any, op: str, expected: Any) -> bool:
    if op == ">":
        return bool(actual > expected)
    if op == ">=":
        return bool(actual >= expected)
    if op == "<":
        return bool(actual < expected)
    if op == "<=":
        return bool(actual <= expected)
    if op == "=":
        return bool(actual == expected)
    if op == "!=":
        return bool(actual != expected)
    return False


def _json_scalar_equal(actual: Any, expected: Any) -> bool:
    if expected is None:
        return actual is None
    if isinstance(expected, bool):
        return isinstance(actual, bool) and actual is expected
    if isinstance(expected, (int, float, Decimal)):
        return isinstance(actual, (int, float, Decimal)) and not isinstance(actual, bool) and actual == expected
    if isinstance(expected, str):
        return isinstance(actual, str) and actual == expected
    return False


def _evaluate_expect_spec(
    spec: ExpectSpec,
    *,
    status: int,
    is_json: bool,
    json_data: Any,
    number_literals: Any,
    body_text: str,
) -> Dict[str, Any]:
    if spec.kind == "status":
        if spec.status_class is not None:
            in_class = (spec.status_class * 100) <= status <= (spec.status_class * 100 + 99)
            ok = in_class if spec.op == "=" else not in_class
            label = f"{spec.op}{spec.status_class}xx"
        else:
            ok = _compare_numeric(status, spec.op, spec.expected)
            label = f"{spec.op}{spec.expected}"
        detail = f"status {status} matched {label}" if ok else f"status {status} did not match {label}"
        return {"expr": spec.expr, "passed": ok, "detail": _bound_proof_detail(detail)}

    if not body_text or status in (204, 205, 304):
        return {"expr": spec.expr, "passed": False, "detail": "response body missing or undecodable"}

    if spec.kind == "contains":
        ok = str(spec.expected) in body_text
        detail = "matched in response body" if ok else "not found in response body"
        return {"expr": spec.expr, "passed": ok, "detail": _bound_proof_detail(detail)}

    if spec.kind == "not-contains":
        ok = str(spec.expected) not in body_text
        detail = "absent from response body" if ok else "unexpectedly found in response body"
        return {"expr": spec.expr, "passed": ok, "detail": _bound_proof_detail(detail)}

    # spec.kind == "json"
    if not is_json:
        return {
            "expr": spec.expr,
            "passed": False,
            "detail": _bound_proof_detail("response body is not valid JSON"),
        }
    found, actual, err_detail = _resolve_expect_json_path(json_data, spec.path)
    if not found:
        return {
            "expr": spec.expr,
            "passed": False,
            "detail": _bound_proof_detail(err_detail or "path not found"),
        }

    if isinstance(actual, float) and isinstance(spec.expected, Decimal):
        _, literal, _ = _resolve_expect_json_path(number_literals, spec.path)
        if not math.isfinite(actual) or not isinstance(literal, str):
            return {"expr": spec.expr, "passed": False, "detail": "number out of range"}
        try:
            actual = Decimal(literal)
        except InvalidOperation:
            return {"expr": spec.expr, "passed": False, "detail": "number out of range"}

    is_length_check = bool(spec.path and spec.path[-1] == "length" and isinstance(actual, int) and not isinstance(actual, bool))
    actual_type = _json_type_name(actual)
    expected_type = _json_type_name(spec.expected)

    if spec.op in (">", ">=", "<", "<="):
        if isinstance(actual, bool) or not isinstance(actual, (int, Decimal)):
            return {
                "expr": spec.expr,
                "passed": False,
                "detail": _bound_proof_detail(f"expected number, got {actual_type}"),
            }
        ok = _compare_numeric(actual, spec.op, spec.expected)
        if is_length_check:
            detail = (
                f"length {actual} matched {spec.op}{spec.expected}"
                if ok
                else f"length {actual} did not match {spec.op}{spec.expected}"
            )
        else:
            detail = f"matched ({actual_type})" if ok else f"comparison failed ({actual_type})"
        return {"expr": spec.expr, "passed": ok, "detail": _bound_proof_detail(detail)}

    if spec.op == "=":
        ok = _json_scalar_equal(actual, spec.expected)
        if ok:
            detail = f"matched (length={actual})" if is_length_check else f"matched ({actual_type})"
        elif is_length_check:
            detail = f"length {actual} did not match ={spec.expected}"
        elif actual_type != expected_type:
            detail = f"type mismatch: expected {expected_type}, got {actual_type}"
        else:
            detail = f"value mismatch ({actual_type})"
        return {"expr": spec.expr, "passed": ok, "detail": _bound_proof_detail(detail)}

    # spec.op == "!="
    ok = not _json_scalar_equal(actual, spec.expected)
    if ok:
        detail = f"matched (length={actual})" if is_length_check else f"matched ({actual_type})"
    elif is_length_check:
        detail = f"length {actual} did not match !={spec.expected}"
    else:
        detail = f"value matched forbidden expectation ({actual_type})"
    return {"expr": spec.expr, "passed": ok, "detail": _bound_proof_detail(detail)}


def evaluate_action_proof(
    result: Dict[str, Any],
    specs: Sequence[ExpectSpec],
    *,
    checked_at: Optional[str] = None,
) -> Tuple[Dict[str, Any], int]:
    """Evaluate read-only ActionProof assertions and build a zero-secret v1 receipt."""
    ts = checked_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    method = str(result.get("method", "GET")).upper()
    safe_url = redact_url_for_display(str(result.get("url") or ""))
    status = int(result.get("status", 0))
    body_bytes = int(result.get("body_bytes", 0))

    if isinstance(result.get("_body_sha256"), str):
        body_sha256 = str(result["_body_sha256"])
    else:
        fallback_text = str(result.get("raw_text") or "")
        if not fallback_text and result.get("data") is not None:
            fallback_text = json.dumps(result["data"], ensure_ascii=False, separators=(",", ":"))
        body_sha256 = hashlib.sha256(fallback_text.encode("utf-8")).hexdigest()

    if isinstance(result.get("_raw_body_text"), str):
        body_text = str(result["_raw_body_text"])
    elif result.get("raw_text") is not None:
        body_text = str(result["raw_text"])
    elif result.get("data") is not None:
        body_text = json.dumps(result["data"], ensure_ascii=False, separators=(",", ":"))
    else:
        body_text = ""

    is_json = bool(result["_is_json"]) if "_is_json" in result else (result.get("data") is not None)
    json_data = result.get("data")
    # Only a numeric assertion on a float needs its original literal. Parse once
    # across checks and convert just the selected fields to Decimal, not entire arrays.
    number_literals = None
    if is_json and any(
        s.kind == "json" and isinstance(s.expected, Decimal)
        and isinstance(_resolve_expect_json_path(json_data, s.path)[1], float)
        for s in specs
    ):
        try:
            number_literals = json.loads(body_text, parse_float=str, parse_constant=_reject_json_constant)
        except ValueError:
            is_json = False

    checks = [
        _evaluate_expect_spec(
            spec,
            status=status,
            is_json=is_json,
            json_data=json_data,
            number_literals=number_literals,
            body_text=body_text,
        )
        for spec in specs
    ]

    base_exit = int(result.get("exit_code", EXIT_ERROR))
    base_ok = bool(result.get("ok"))
    has_status_check = any(s.kind == "status" for s in specs)
    all_checks_passed = all(c["passed"] for c in checks)

    if base_exit in (EXIT_AUTH_EXPIRED, EXIT_WAF_FALLBACK):
        passed = False
        final_exit = base_exit
    elif specs:
        if not all_checks_passed:
            passed = False
            final_exit = EXIT_EXPECTATION_FAILED
        elif base_ok or has_status_check:
            passed = True
            final_exit = EXIT_OK
        else:
            passed = False
            final_exit = EXIT_EXPECTATION_FAILED
    else:
        passed = base_ok
        final_exit = EXIT_OK if base_ok else base_exit

    proof: Dict[str, Any] = {
        "schema": ACTION_PROOF_SCHEMA,
        "checked_at": ts,
        "method": method,
        "url": safe_url,
        "status": status,
        "body_sha256": body_sha256,
        "body_bytes": body_bytes,
        "passed": passed,
        "checks": checks,
    }
    if not passed and not base_ok and result.get("diagnosis"):
        proof["diagnosis"] = _bound_proof_detail(str(result["diagnosis"]))
    return proof, final_exit


def _is_macos_system_alias(path: Path) -> bool:
    if sys.platform != "darwin":
        return False
    raw_str = str(path)
    if raw_str not in ("/tmp", "/var", "/etc"):
        return False
    try:
        link_target = os.readlink(raw_str)
    except OSError:
        return False
    expected = f"private{raw_str}"
    return link_target in (expected, "/" + expected)


def _reject_symlinked_ancestors(parent: Path) -> None:
    cur = parent
    while True:
        if cur.is_symlink() and not _is_macos_system_alias(cur):
            raise DirectApiError(f"Refusing symlinked --proof-out directory: {cur}")
        if cur == cur.parent:
            break
        cur = cur.parent


def validate_proof_out_path(path: Path) -> Path:
    """Validate `--proof-out` target before request dispatch (fail-closed on symlinks/dirs)."""
    raw_str = str(path)
    if not raw_str.strip() or "\x00" in raw_str:
        raise DirectApiError("Invalid --proof-out path")
    raw = path.expanduser()
    if raw.is_symlink():
        raise DirectApiError(f"Refusing symlinked --proof-out path: {raw}")
    _reject_symlinked_ancestors(raw.parent)
    try:
        st = os.lstat(raw)
    except FileNotFoundError:
        st = None
    except OSError as exc:
        raise DirectApiError(f"Invalid --proof-out path {raw}: {exc}") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise DirectApiError(f"Refusing symlinked --proof-out path: {raw}")
        if not stat.S_ISREG(st.st_mode):
            raise DirectApiError(f"Refusing non-regular --proof-out path: {raw}")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise DirectApiError(f"--proof-out file is not owned by current user: {raw}")
    try:
        parent_st = os.lstat(raw.parent)
    except FileNotFoundError:
        parent_st = None
    except OSError as exc:
        raise DirectApiError(f"Invalid --proof-out directory {raw.parent}: {exc}") from exc
    if parent_st is not None:
        if stat.S_ISLNK(parent_st.st_mode) or not stat.S_ISDIR(parent_st.st_mode):
            raise DirectApiError(f"Refusing non-directory --proof-out parent: {raw.parent}")
    return raw


def write_action_proof_0600(proof: Dict[str, Any], path: Path) -> Path:
    """Write a redacted ActionProof JSON receipt with 0600 permissions and O_NOFOLLOW."""
    target = validate_proof_out_path(path)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    validate_proof_out_path(target)

    payload_bytes = (json.dumps(proof, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(target), flags, 0o600)
    except OSError as exc:
        if exc.errno == getattr(errno, "ELOOP", -1):
            raise DirectApiError(f"Refusing symlinked --proof-out path: {target}") from exc
        raise DirectApiError(f"Failed to open --proof-out path {target}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DirectApiError(f"Refusing non-regular --proof-out path: {target}")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise DirectApiError(f"--proof-out file is not owned by current user: {target}")
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        os.ftruncate(fd, 0)
        view = memoryview(payload_bytes)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise DirectApiError(f"Short write to --proof-out path: {target}")
            written += n
    finally:
        os.close(fd)
    return target
