"""Seed domain-scoped Cookies + LocalStorage into a persistent Chrome --user-data-dir.

Uses a short-lived local headless Chrome instance (`--headless=new`) over loopback CDP
(`127.0.0.1`) so Chromium writes natively encrypted SQLite Cookies and LevelDB
LocalStorage directly into the target persistent profile without touching the user's
primary browser profile, without sending any remote network traffic (LocalStorage uses
local `Fetch.fulfillRequest` interception), and without echoing secret values.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import math
import os
import platform
import re
import secrets
import socket
import struct
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

from sessfork.chrome import (
    _browser_base_dirs,
    _domain_matches,
    normalize_domain_filter,
)
from sessfork.crypto import BROWSER_KEYRING_MAP
from sessfork.state import DEFAULT_STATE_PATH, load_storage_state

_WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_SEED_HTML_B64 = base64.b64encode(b"<!doctype html><meta charset=utf-8><title>sessfork-seed</title>").decode("ascii")
_VALID_SAME_SITE = {"Strict", "Lax", "None"}
_RFC1123_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _is_valid_cookie_hostname(host: str) -> bool:
    """Validate an ASCII hostname or IPv4 literal suitable for CDP cookie fields."""
    if not host or len(host) > 253 or host.startswith(".") or host.endswith(".") or ".." in host:
        return False
    if host == "localhost":
        return True
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        pass
    labels = host.split(".")
    return all(bool(_RFC1123_LABEL_RE.match(lbl)) for lbl in labels)


def _parse_cookie_ipv6_host(raw: str) -> Optional[str]:
    """Validate a bare or bracketed IPv6 cookie host and return its canonical address."""
    inner = raw[1:-1] if (raw.startswith("[") and raw.endswith("]")) else raw
    try:
        return str(ipaddress.IPv6Address(inner))
    except ValueError:
        return None


def _normalize_origin_url(raw_origin: str) -> Optional[str]:
    """Normalize an HTTP(S) origin string, stripping default ports (:80 / :443)."""
    text = raw_origin.strip()
    if not text:
        return None
    try:
        parsed = urlparse(text)
    except ValueError:
        return None
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    host = parsed.hostname.lower()
    if ":" in host:
        host_part = f"[{host}]"
    else:
        host_part = host
    if port is None or (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return f"{scheme}://{host_part}"
    return f"{scheme}://{host_part}:{port}"


class SeedError(RuntimeError):
    """Raised when seeding a persistent Chrome --user-data-dir fails."""


def find_system_chrome_binary(explicit: Optional[Path] = None) -> Path:
    """Locate a full desktop Chrome/Chromium binary supporting `--headless=new`."""
    if explicit is not None:
        p = explicit.expanduser()
        if p.is_file():
            return p
        raise SeedError(f"Specified --chrome-path binary not found: {p}")

    env_override = os.environ.get("SESSFORK_HEADED_BROWSER_PATH", "").strip()
    if env_override and env_override.lower() not in ("none", "system"):
        p = Path(env_override).expanduser()
        if p.is_file():
            return p
        raise SeedError(f"SESSFORK_HEADED_BROWSER_PATH binary not found: {p}")

    sys_name = platform.system()
    if sys_name == "Darwin":
        candidates = [
            Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            Path("/Applications/Chromium.app/Contents/MacOS/Chromium"),
            Path("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
            Path("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
        ]
    elif sys_name == "Windows":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        candidates = [
            Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
            Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        ]
        if local_app:
            candidates.append(Path(local_app) / r"Google\Chrome\Application\chrome.exe")
    else:
        candidates = [
            Path("/usr/bin/google-chrome"),
            Path("/usr/bin/google-chrome-stable"),
            Path("/usr/bin/chromium"),
            Path("/usr/bin/chromium-browser"),
            Path("/usr/bin/microsoft-edge"),
            Path("/usr/bin/brave-browser"),
        ]

    for cand in candidates:
        if cand.is_file():
            return cand
    raise SeedError(
        "Could not locate a desktop Chrome/Chromium binary for `sessfork seed` "
        "(pass --chrome-path <PATH>)."
    )


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def check_singleton_lock(target_dir: Path) -> None:
    """Fail fast if a live Chromium process currently holds `SingletonLock` on `target_dir`."""
    lock = target_dir / "SingletonLock"
    if not lock.is_symlink():
        return
    try:
        link_target = os.readlink(lock)
    except OSError:
        return
    # Chromium format on Unix: "<hostname>-<pid>"
    if "-" not in link_target:
        return
    host_part, pid_part = link_target.rsplit("-", 1)
    try:
        pid = int(pid_part)
    except ValueError:
        return
    local_hosts = {socket.gethostname(), socket.getfqdn()}
    if (host_part in local_hosts or host_part.split(".")[0] == socket.gethostname().split(".")[0]) and _is_pid_alive(pid):
        raise SeedError(
            f"Target --user-data-dir is currently in use by Chrome (PID {pid}): {target_dir}. "
            "Close that AI browser window (or wait for its idle timeout) before seeding."
        )


def _reject_system_browser_dir(resolved_target: Path) -> None:
    """Refuse targeting the user's primary system browser user-data-dir."""
    for browser_name in BROWSER_KEYRING_MAP:
        for base in _browser_base_dirs(browser_name):
            try:
                base_resolved = base.resolve()
            except OSError:
                continue
            if resolved_target == base_resolved or base_resolved in resolved_target.parents:
                raise SeedError(
                    f"Refusing to seed primary browser directory ({browser_name}): {resolved_target}. "
                    "Use an isolated persistent --user-data-dir (e.g. ~/.cache/chrome-ai-headless)."
                )


def validate_seed_target_dir(user_data_dir: Path) -> Path:
    """Validate and prepare an isolated `0700` persistent Chrome `--user-data-dir`."""
    expanded = user_data_dir.expanduser()
    if expanded.is_symlink():
        raise SeedError(f"Refusing symlinked --user-data-dir: {expanded}")
    if expanded.exists() and not expanded.is_dir():
        raise SeedError(f"Target --user-data-dir exists and is not a directory: {expanded}")

    # Check existing ancestor symlinks only on the leaf itself; allow OS temp symlinks (/var -> /private/var)
    resolved = expanded.resolve() if expanded.exists() else expanded.parent.resolve() / expanded.name
    _reject_system_browser_dir(resolved)

    if not expanded.exists():
        expanded.mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        os.chmod(expanded, 0o700)
    except OSError:
        pass

    check_singleton_lock(expanded)
    return expanded.resolve()


def playwright_cookie_to_cdp(
    cookie: Dict[str, Any],
    *,
    now: Optional[float] = None,
) -> Optional[Dict[str, Any]]:
    """Convert one Playwright storageState cookie dict to a strict CDP CookieParam."""
    now_ts = time.time() if now is None else now
    name = str(cookie.get("name", "")).strip()
    value = str(cookie.get("value", ""))
    domain = str(cookie.get("domain", "")).strip()
    path = str(cookie.get("path", "") or "/")

    if (
        not name
        or not domain
        or any(ord(ch) <= 0x1F or ord(ch) == 0x7F or ch in ";=" for ch in name)
        or any((ord(ch) <= 0x1F and ch != "\t") or ord(ch) == 0x7F for ch in value)
        or any(ord(ch) <= 0x20 or ord(ch) == 0x7F or ch in "/@?#\\" for ch in domain)
        or ".." in domain
        or domain.endswith(".")
        or not path.startswith("/")
        or any(ord(ch) <= 0x1F or ord(ch) == 0x7F or ch == ";" for ch in path)
    ):
        return None

    secure = bool(cookie.get("secure", False))
    http_only = bool(cookie.get("httpOnly", False))

    lower_name = name.lower()
    is_host_prefix = lower_name.startswith("__host-")
    if is_host_prefix and (domain.startswith(".") or not secure or path != "/"):
        return None
    if lower_name.startswith("__secure-") and not secure:
        return None

    same_site_raw = str(cookie.get("sameSite", "") or "").strip()
    same_site: Optional[str] = same_site_raw if same_site_raw in _VALID_SAME_SITE else None
    if same_site == "None" and not secure:
        same_site = "Lax"

    expires_raw = cookie.get("expires")
    expires_val: Optional[float] = None
    if isinstance(expires_raw, (int, float)) and not isinstance(expires_raw, bool):
        f_exp = float(expires_raw)
        if math.isfinite(f_exp) and f_exp > 0:
            if f_exp <= now_ts:
                return None  # drop already-expired cookie
            expires_val = f_exp

    param: Dict[str, Any] = {
        "name": name,
        "value": value,
        "path": path,
        "httpOnly": http_only,
        "secure": secure,
    }
    if domain.startswith("."):
        bare = domain[1:].lower()
        if bare == "localhost" or not _is_valid_cookie_hostname(bare):
            return None
        try:
            ipaddress.IPv4Address(bare)
            return None  # leading-dot domain cookies are invalid for IP literals
        except ValueError:
            pass
        param["domain"] = f".{bare}"
    else:
        # Emit `url` without `domain` for ALL host-only cookies (not just `__Host-`):
        # Chromium CDP coerces any CookieParam carrying `domain` into a `.domain` cookie.
        scheme = "https" if secure else "http"
        if ":" in domain or "[" in domain or "]" in domain:
            ipv6 = _parse_cookie_ipv6_host(domain)
            if ipv6 is None:
                return None
            param["url"] = f"{scheme}://[{ipv6}]/"
        else:
            host_lower = domain.lower()
            if not _is_valid_cookie_hostname(host_lower):
                return None
            param["url"] = f"{scheme}://{host_lower}/"
    if expires_val is not None:
        param["expires"] = expires_val
    if same_site is not None:
        param["sameSite"] = same_site
    return param


def filter_state_for_domains(
    state: Dict[str, Any],
    domains: Sequence[str],
    *,
    include_local_storage: bool = True,
    now: Optional[float] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], int]:
    """Filter `storageState` strictly to `domains`, returning `(cdp_cookies, origins, dropped_cookies)`."""
    if not domains:
        raise SeedError("At least one explicit domain is required for `sessfork seed`.")
    normalized = [normalize_domain_filter(d) for d in domains]

    cdp_cookies: List[Dict[str, Any]] = []
    dropped = 0
    for raw_c in state.get("cookies", []) or []:
        if not isinstance(raw_c, dict):
            continue
        dom = str(raw_c.get("domain", "")).strip()
        if not dom or not _domain_matches(dom, normalized):
            continue
        converted = playwright_cookie_to_cdp(raw_c, now=now)
        if converted is None:
            dropped += 1
            continue
        cdp_cookies.append(converted)

    filtered_origins: List[Dict[str, Any]] = []
    if include_local_storage:
        merged_by_origin: Dict[str, Dict[str, str]] = {}
        for raw_o in state.get("origins", []) or []:
            if not isinstance(raw_o, dict):
                continue
            norm_origin = _normalize_origin_url(str(raw_o.get("origin", "")))
            if norm_origin is None:
                continue
            parsed = urlparse(norm_origin)
            if not parsed.hostname or not _domain_matches(parsed.hostname, normalized):
                continue
            bucket = merged_by_origin.setdefault(norm_origin, {})
            for it in (raw_o.get("localStorage") or []):
                if isinstance(it, dict) and "name" in it and "value" in it:
                    bucket[str(it["name"])] = str(it["value"])
        for norm_origin, kv in merged_by_origin.items():
            if kv:
                filtered_origins.append(
                    {
                        "origin": norm_origin,
                        "localStorage": [{"name": k, "value": v} for k, v in kv.items()],
                    }
                )

    return cdp_cookies, filtered_origins, dropped


def encode_ws_client_text_frame(text: str, *, mask_key: Optional[bytes] = None) -> bytes:
    """Encode an RFC-6455 masked client text frame (supports 7/16/64-bit payload lengths)."""
    payload = text.encode("utf-8")
    n = len(payload)
    key = mask_key if (mask_key is not None and len(mask_key) == 4) else secrets.token_bytes(4)
    header = bytearray([0x81])  # FIN=1, opcode=0x1 (text)
    if n < 126:
        header.append(0x80 | n)
    elif n <= 0xFFFF:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", n))
    header.extend(key)
    masked = bytes(b ^ key[i & 3] for i, b in enumerate(payload))
    return bytes(header) + masked


class _LoopbackCdpClient:
    """Minimal pure-stdlib RFC-6455 WebSocket client pinned strictly to `127.0.0.1`."""

    def __init__(self, port: int, ws_path: str, timeout: float = 10.0) -> None:
        if not (1 <= port <= 65535) or not ws_path.startswith("/"):
            raise SeedError(f"Invalid loopback CDP target: port={port}, path={ws_path!r}")
        self._sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        self._sock.settimeout(timeout)
        self._buf = bytearray()
        self._next_id = 1
        self._events: List[Dict[str, Any]] = []
        self._responses: Dict[int, Dict[str, Any]] = {}
        self._handshake(port, ws_path)

    def _handshake(self, port: int, ws_path: str) -> None:
        ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        req = (
            f"GET {ws_path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self._sock.sendall(req.encode("ascii"))
        while b"\r\n\r\n" not in self._buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise SeedError("Loopback CDP WebSocket closed during handshake")
            self._buf.extend(chunk)
        sep = self._buf.index(b"\r\n\r\n")
        head = bytes(self._buf[:sep]).decode("latin-1", errors="replace")
        del self._buf[: sep + 4]
        status_line = head.splitlines()[0] if head else ""
        if " 101 " not in status_line:
            raise SeedError(f"Loopback CDP WebSocket handshake failed: {status_line}")
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + _WS_MAGIC_GUID).encode("ascii")).digest()
        ).decode("ascii")
        if expected_accept not in head:
            raise SeedError("Loopback CDP WebSocket Sec-WebSocket-Accept mismatch")

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise SeedError("Loopback CDP WebSocket closed unexpectedly")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        key = secrets.token_bytes(4)
        n = len(payload)
        header = bytearray([0x80 | (opcode & 0x0F)])
        if n < 126:
            header.append(0x80 | n)
        elif n <= 0xFFFF:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", n))
        header.extend(key)
        masked = bytes(b ^ key[i & 3] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + masked)

    def _recv_message(self, timeout: float) -> Dict[str, Any]:
        self._sock.settimeout(timeout)
        fragments: List[bytes] = []
        while True:
            b1, b2 = self._read_exact(2)
            fin = (b1 & 0x80) != 0
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else b""
            data = self._read_exact(length)
            if masked:
                data = bytes(b ^ mask[i & 3] for i, b in enumerate(data))

            if opcode == 0x9:  # ping -> pong
                self._send_frame(0xA, data)
                continue
            if opcode == 0xA:  # pong
                continue
            if opcode == 0x8:  # close
                raise SeedError("Loopback CDP WebSocket closed by browser")
            if opcode in (0x1, 0x2, 0x0):
                fragments.append(data)
                if fin:
                    return json.loads(b"".join(fragments).decode("utf-8"))

    def send_command_nowait(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        session_id: Optional[str] = None,
    ) -> int:
        req_id = self._next_id
        self._next_id += 1
        payload: Dict[str, Any] = {"id": req_id, "method": method, "params": params or {}}
        if session_id is not None:
            payload["sessionId"] = session_id
        self._sock.sendall(encode_ws_client_text_frame(json.dumps(payload)))
        return req_id

    def pop_response(self, req_id: int) -> Optional[Dict[str, Any]]:
        return self._responses.pop(req_id, None)

    def call(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        session_id: Optional[str] = None,
        timeout: float = 10.0,
    ) -> Dict[str, Any]:
        req_id = self.send_command_nowait(method, params, session_id=session_id)
        deadline = time.monotonic() + timeout
        while True:
            cached = self._responses.pop(req_id, None)
            if cached is not None:
                if "error" in cached:
                    err_msg = cached["error"].get("message", "unknown CDP error")
                    raise SeedError(f"CDP '{method}' failed: {err_msg}")
                return cached.get("result") or {}
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise SeedError(f"CDP call '{method}' timed out after {timeout:.1f}s")
            try:
                msg = self._recv_message(rem)
            except (socket.timeout, TimeoutError) as exc:
                raise SeedError(f"CDP call '{method}' timed out after {timeout:.1f}s") from exc
            msg_id = msg.get("id")
            if msg_id == req_id:
                if "error" in msg:
                    err_msg = msg["error"].get("message", "unknown CDP error")
                    raise SeedError(f"CDP '{method}' failed: {err_msg}")
                return msg.get("result") or {}
            if isinstance(msg_id, int):
                self._responses[msg_id] = msg
            elif "method" in msg:
                self._events.append(msg)

    def pop_event(self, method: str, *, session_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        for idx, ev in enumerate(self._events):
            if ev.get("method") == method and (session_id is None or ev.get("sessionId") == session_id):
                return self._events.pop(idx)
        return None

    def wait_event(
        self,
        method: str,
        *,
        session_id: Optional[str] = None,
        timeout: float = 5.0,
    ) -> Optional[Dict[str, Any]]:
        cached = self.pop_event(method, session_id=session_id)
        if cached is not None:
            return cached
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return None
            try:
                msg = self._recv_message(rem)
            except (socket.timeout, TimeoutError):
                return None
            msg_id = msg.get("id")
            if isinstance(msg_id, int):
                self._responses[msg_id] = msg
                continue
            if msg.get("method") == method and (session_id is None or msg.get("sessionId") == session_id):
                return msg
            if "method" in msg:
                self._events.append(msg)

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass


def _wait_for_devtools_active_port(target_dir: Path, proc: subprocess.Popen[bytes], timeout: float) -> Tuple[int, str]:
    port_file = target_dir / "DevToolsActivePort"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            raise SeedError(f"Seed Chrome exited prematurely (code {rc}) before opening DevToolsActivePort")
        if port_file.is_file():
            try:
                lines = port_file.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                lines = []
            if len(lines) >= 2:
                try:
                    port = int(lines[0].strip())
                except ValueError:
                    port = 0
                ws_path = lines[1].strip()
                if 1 <= port <= 65535 and ws_path.startswith("/"):
                    return port, ws_path
        time.sleep(0.05)
    raise SeedError("Timed out waiting for headless Chrome DevToolsActivePort during `sessfork seed`")


def _seed_origin_local_storage(
    cdp: _LoopbackCdpClient,
    session_id: str,
    origin: str,
    items: List[Dict[str, str]],
    *,
    commit_timeout: float = 3.0,
) -> int:
    """Seed LocalStorage for one origin offline via Fetch.fulfillRequest (zero external traffic)."""
    norm_origin = _normalize_origin_url(origin)
    if norm_origin is None:
        return 0
    seed_url = f"{norm_origin}/__sessfork_seed__"
    nav_id = cdp.send_command_nowait("Page.navigate", {"url": seed_url}, session_id=session_id)

    nav_done = False
    fulfilled = False
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline and not (nav_done and fulfilled):
        if not nav_done and cdp.pop_response(nav_id) is not None:
            nav_done = True
            if fulfilled:
                break

        ev = cdp.pop_event("Fetch.requestPaused", session_id=session_id)
        if ev is not None:
            params = ev.get("params") or {}
            req_id = params.get("requestId")
            req_url = str((params.get("request") or {}).get("url") or "")
            if req_id:
                if req_url == seed_url:
                    cdp.call(
                        "Fetch.fulfillRequest",
                        {
                            "requestId": req_id,
                            "responseCode": 200,
                            "responseHeaders": [{"name": "Content-Type", "value": "text/html; charset=utf-8"}],
                            "body": _SEED_HTML_B64,
                        },
                        session_id=session_id,
                        timeout=5.0,
                    )
                    fulfilled = True
                else:
                    cdp.call(
                        "Fetch.failRequest",
                        {"requestId": req_id, "errorReason": "Aborted"},
                        session_id=session_id,
                        timeout=5.0,
                    )
            continue

        rem = max(0.05, min(0.5, deadline - time.monotonic()))
        try:
            msg = cdp._recv_message(rem)
        except (socket.timeout, TimeoutError):
            continue
        msg_id = msg.get("id")
        if msg_id == nav_id:
            nav_done = True
            continue
        if isinstance(msg_id, int):
            cdp._responses[msg_id] = msg
            continue
        if msg.get("method"):
            cdp._events.append(msg)

    if not fulfilled:
        return 0

    # Wait briefly for document origin to commit; fail closed so secrets never leak cross-origin.
    committed = False
    commit_deadline = time.monotonic() + commit_timeout
    while time.monotonic() < commit_deadline:
        res = cdp.call(
            "Runtime.evaluate",
            {"expression": "location.origin", "returnByValue": True},
            session_id=session_id,
            timeout=3.0,
        )
        cur_origin = str((res.get("result") or {}).get("value") or "")
        if _normalize_origin_url(cur_origin) == norm_origin:
            committed = True
            break
        time.sleep(0.05)

    if not committed:
        return 0

    # Inject LocalStorage entries cleanly without echoing secret values back
    entries_json = json.dumps([[it["name"], it["value"]] for it in items], ensure_ascii=True)
    eval_res = cdp.call(
        "Runtime.evaluate",
        {
            "expression": (
                f"(() => {{ const pairs = {entries_json}; let ok = 0; "
                "for (const [k, v] of pairs) { try { window.localStorage.setItem(k, v); ok++; } catch (_) {} } "
                "return ok; })()"
            ),
            "returnByValue": True,
        },
        session_id=session_id,
        timeout=5.0,
    )
    if eval_res.get("exceptionDetails"):
        return 0
    written = (eval_res.get("result") or {}).get("value")
    return int(written) if isinstance(written, int) else 0


def build_seed_chrome_command(
    chrome_bin: Path,
    target_dir: Path,
    *,
    use_mock_keychain: bool = True,
) -> List[str]:
    """Build the headless Chrome launch command for offline profile seeding.

    `chrome-devtools-mcp`, Puppeteer, and Playwright launch Chrome with
    `--password-store=basic --use-mock-keychain`. Matching those flags by default
    ensures seeded Cookies decrypt cleanly when those tools open `target_dir`.
    """
    cmd = [
        str(chrome_bin),
        f"--user-data-dir={target_dir}",
        "--headless=new",
        "--remote-debugging-address=127.0.0.1",
        "--remote-debugging-port=0",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-extensions",
        "--disable-sync",
    ]
    if use_mock_keychain:
        cmd.extend(["--password-store=basic", "--use-mock-keychain"])
    cmd.append("about:blank")
    return cmd


def seed_chrome_user_data_dir(
    domains: Sequence[str],
    user_data_dir: Path,
    *,
    state_path: Path = DEFAULT_STATE_PATH,
    include_local_storage: bool = True,
    chrome_path: Optional[Path] = None,
    use_mock_keychain: bool = True,
    timeout_secs: float = 15.0,
) -> Dict[str, Any]:
    """Seed domain-scoped Cookies + LocalStorage from `state_path` into a persistent Chrome profile."""
    started = time.monotonic()
    normalized_domains = [normalize_domain_filter(d) for d in domains]
    if not normalized_domains:
        raise SeedError("At least one explicit domain is required for `sessfork seed`.")

    target_dir = validate_seed_target_dir(user_data_dir)
    chrome_bin = find_system_chrome_binary(chrome_path)
    state = load_storage_state(state_path)
    cdp_cookies, origins, dropped_cookies = filter_state_for_domains(
        state,
        normalized_domains,
        include_local_storage=include_local_storage,
    )
    if not cdp_cookies and not origins:
        raise SeedError(
            f"No active cookies or LocalStorage found in {state_path} matching: "
            f"{', '.join(normalized_domains)}. Run `sessfork {' '.join(normalized_domains)}` first or pass --refresh."
        )

    # Remove stale DevToolsActivePort from any prior crashed run so we never connect to an old port
    stale_port_file = target_dir / "DevToolsActivePort"
    if stale_port_file.is_file():
        try:
            stale_port_file.unlink()
        except OSError:
            pass

    cmd = build_seed_chrome_command(chrome_bin, target_dir, use_mock_keychain=use_mock_keychain)
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    cdp: Optional[_LoopbackCdpClient] = None
    browser_closed = False
    seeded_origins = 0
    seeded_ls_keys = 0
    try:
        port, ws_path = _wait_for_devtools_active_port(target_dir, proc, timeout=min(timeout_secs, 12.0))
        cdp = _LoopbackCdpClient(port, ws_path, timeout=timeout_secs)

        # 1. Seed Cookies in safe chunks via Storage.setCookies
        for i in range(0, len(cdp_cookies), 100):
            batch = cdp_cookies[i : i + 100]
            cdp.call("Storage.setCookies", {"cookies": batch}, timeout=timeout_secs)

        # 2. Seed LocalStorage offline per origin via Fetch interception
        if origins:
            targets_res = cdp.call("Target.getTargets", {}, timeout=timeout_secs)
            page_target_id: Optional[str] = None
            for t in targets_res.get("targetInfos") or []:
                if t.get("type") == "page":
                    page_target_id = str(t["targetId"])
                    break
            if page_target_id is None:
                created = cdp.call("Target.createTarget", {"url": "about:blank"}, timeout=timeout_secs)
                page_target_id = str(created["targetId"])

            attached = cdp.call(
                "Target.attachToTarget",
                {"targetId": page_target_id, "flatten": True},
                timeout=timeout_secs,
            )
            session_id = str(attached["sessionId"])
            cdp.call("Page.enable", {}, session_id=session_id, timeout=5.0)
            cdp.call("Runtime.enable", {}, session_id=session_id, timeout=5.0)
            cdp.call(
                "Fetch.enable",
                {"patterns": [{"urlPattern": "http*", "requestStage": "Request"}]},
                session_id=session_id,
                timeout=5.0,
            )
            try:
                for orig in origins:
                    written = _seed_origin_local_storage(
                        cdp,
                        session_id,
                        orig["origin"],
                        orig["localStorage"],
                    )
                    if written > 0:
                        seeded_origins += 1
                        seeded_ls_keys += written
            finally:
                try:
                    cdp.call("Fetch.disable", {}, session_id=session_id, timeout=3.0)
                except (SeedError, OSError):
                    # Best-effort teardown before Browser.close; socket may already be closing.
                    pass

        # 3. Graceful shutdown so Chrome flushes SQLite Cookies + LevelDB cleanly to disk
        try:
            cdp.call("Browser.close", {}, timeout=5.0)
            browser_closed = True
        except (SeedError, OSError):
            browser_closed = False
    finally:
        if cdp is not None:
            cdp.close()
        if browser_closed:
            try:
                proc.wait(timeout=6.0)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        elif proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    elapsed_ms = int((time.monotonic() - started) * 1000)
    return {
        "ok": True,
        "action": "seed",
        "domains": normalized_domains,
        "user_data_dir": str(target_dir),
        "seeded_cookies": len(cdp_cookies),
        "dropped_invalid_or_expired_cookies": dropped_cookies,
        "seeded_origins": seeded_origins,
        "seeded_local_storage_keys": seeded_ls_keys,
        "elapsed_ms": elapsed_ms,
    }
