"""Zero-dependency loopback client for `sessfork-mcp serve-api` (pure Python stdlib)."""

from __future__ import annotations

import contextlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional
from urllib.parse import urlparse

from sessfork.chrome import BrowserProfileError, real_user_home
from sessfork.profiles import validate_profile_name

_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


def _clean_profile_ref(name: str, *, allow_default: bool = False) -> str:
    if not isinstance(name, str):
        raise ValueError(f"Invalid profile name: {name!r}")
    if allow_default and name.strip() == "default":
        return "default"
    try:
        return validate_profile_name(name)
    except BrowserProfileError as exc:
        raise ValueError(str(exc)) from exc


def _clean_session_id(session_id: str) -> str:
    if not isinstance(session_id, str) or not _SESSION_ID_RE.match(session_id):
        raise ValueError(f"Invalid session_id: {session_id!r}")
    return session_id


def _validate_loopback_base_url(raw: str) -> str:
    trimmed = raw.strip().rstrip("/")
    parsed = urlparse(trimmed)
    if parsed.scheme != "http" or not parsed.hostname:
        raise BrowserProfileError(
            f"Refusing non-http or malformed API base URL {raw!r}; expected http://127.0.0.1:<port>"
        )
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise BrowserProfileError("Refusing API base URL containing userinfo")
    host = parsed.hostname.lower()
    if host not in ("127.0.0.1", "localhost"):
        raise BrowserProfileError(
            f"Refusing non-loopback API host {host!r} (bearer tokens may only be sent to 127.0.0.1 or localhost)"
        )
    if parsed.port is None or parsed.port <= 0:
        raise BrowserProfileError("API base URL requires an explicit loopback port")
    if parsed.path or parsed.query or parsed.fragment:
        raise BrowserProfileError("API base URL must not include a path, query, or fragment")
    return trimmed


def _read_token_file(path: Path) -> str:
    p = path.expanduser()
    if p.is_symlink() or p.parent.is_symlink():
        raise BrowserProfileError(f"Refusing symlinked API token path: {p}")
    if not p.is_file():
        raise BrowserProfileError(f"API token file not found: {p}")
    tok = p.read_text(encoding="utf-8").strip()
    if not tok:
        raise BrowserProfileError(f"API token file is empty: {p}")
    return tok


class SessforkApiError(RuntimeError):
    """Error returned by `sessfork-mcp serve-api`."""

    def __init__(self, status: int, message: str, payload: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.message = message
        self.payload = payload or {}


@dataclass(frozen=True)
class SessforkApiSession:
    session_id: str
    profile: str
    engine: str
    cdp_http_url: str
    cdp_ws_url: str
    browser_context_id: Optional[str]
    target_id: str
    proxy_redacted: Optional[str]
    timezone: Optional[str]
    locale: Optional[str]
    ephemeral: bool


class SessforkApiClient:
    """Thin loopback HTTP client for `sessfork-mcp serve-api` (bypasses system proxies)."""

    def __init__(
        self,
        base_url: str,
        *,
        token: Optional[str] = None,
        token_file: Optional[Path] = None,
        timeout: float = 15.0,
    ) -> None:
        self.base_url = _validate_loopback_base_url(base_url)
        if token is not None:
            cleaned = token.strip()
            if not cleaned:
                raise BrowserProfileError("API bearer token must not be empty")
            self._token = cleaned
        else:
            tpath = token_file or (real_user_home() / ".sessfork" / "api-token")
            self._token = _read_token_file(tpath)
        self.timeout = timeout
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            raw_err = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw_err)
                msg = str(parsed.get("error") or exc.reason)
            except json.JSONDecodeError:
                parsed = {}
                msg = raw_err or str(exc.reason)
            raise SessforkApiError(exc.code, msg, parsed) from exc

    def health(self) -> Dict[str, Any]:
        return self._request("GET", "/v1/health")

    def list_profiles(self) -> List[Dict[str, Any]]:
        return list(self._request("GET", "/v1/profiles").get("profiles") or [])

    def get_profile(self, name: str) -> Dict[str, Any]:
        clean = _clean_profile_ref(name, allow_default=False)
        return dict(self._request("GET", f"/v1/profiles/{clean}").get("profile") or {})

    def create_profile(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        return dict(self._request("POST", "/v1/profiles", spec).get("profile") or {})

    def delete_profile(self, name: str, *, force: bool = False) -> bool:
        clean = _clean_profile_ref(name, allow_default=False)
        suffix = "?force=true" if force else ""
        return bool(self._request("DELETE", f"/v1/profiles/{clean}{suffix}").get("ok"))

    def list_sessions(self) -> List[Dict[str, Any]]:
        return list(self._request("GET", "/v1/sessions").get("sessions") or [])

    def start_profile(
        self,
        name: str,
        *,
        engine: Optional[str] = None,
        layout: bool = False,
        block_private_networks: Optional[bool] = None,
    ) -> SessforkApiSession:
        clean = _clean_profile_ref(name, allow_default=True)
        payload: Dict[str, Any] = {"layout": bool(layout)}
        if engine is not None:
            payload["engine"] = engine
        if block_private_networks is not None:
            payload["blockPrivateNetworks"] = bool(block_private_networks)
        res = self._request("POST", f"/v1/profiles/{clean}/start", payload)
        return SessforkApiSession(
            session_id=str(res["sessionId"]),
            profile=str(res["profile"]),
            engine=str(res["engine"]),
            cdp_http_url=str(res["cdpHttpUrl"]),
            cdp_ws_url=str(res["cdpWsUrl"]),
            browser_context_id=res.get("browserContextId"),
            target_id=str(res["targetId"]),
            proxy_redacted=res.get("proxyRedacted"),
            timezone=res.get("timezone"),
            locale=res.get("locale"),
            ephemeral=bool(res.get("ephemeral", False)),
        )

    def stop_session(self, session_id: str, *, save_state: bool = False) -> Dict[str, Any]:
        clean_sid = _clean_session_id(session_id)
        return self._request("POST", f"/v1/sessions/{clean_sid}/stop", {"saveState": bool(save_state)})

    def touch_session(self, session_id: str) -> Dict[str, Any]:
        clean_sid = _clean_session_id(session_id)
        return self._request("POST", f"/v1/sessions/{clean_sid}/touch", {})

    @contextlib.contextmanager
    def open_session(
        self,
        profile: str,
        *,
        save_state: bool = False,
        engine: Optional[str] = None,
        layout: bool = False,
        block_private_networks: Optional[bool] = None,
    ) -> Iterator[SessforkApiSession]:
        sess = self.start_profile(
            profile,
            engine=engine,
            layout=layout,
            block_private_networks=block_private_networks,
        )
        try:
            yield sess
        finally:
            try:
                self.stop_session(sess.session_id, save_state=save_state)
            except (SessforkApiError, OSError):
                if save_state:
                    # Best-effort force stop if saveState failed so child process never leaks.
                    try:
                        self.stop_session(sess.session_id, save_state=False)
                    except (SessforkApiError, OSError) as cleanup_err:
                        sys.stderr.write(f"sessfork api cleanup warning: {cleanup_err}\n")
                raise


@contextlib.contextmanager
def open_profile_session(
    profile: str,
    *,
    base_url: Optional[str] = None,
    token: Optional[str] = None,
    token_file: Optional[Path] = None,
    save_state: bool = False,
    engine: Optional[str] = None,
    layout: bool = False,
) -> Iterator[SessforkApiSession]:
    """Convenience context manager reading `SESSFORK_API_URL` if `base_url` is omitted."""
    url = base_url or os.environ.get("SESSFORK_API_URL", "")
    client = SessforkApiClient(url, token=token, token_file=token_file)
    with client.open_session(profile, save_state=save_state, engine=engine, layout=layout) as sess:
        yield sess
