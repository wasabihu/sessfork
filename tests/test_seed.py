"""Unit tests for `sessfork seed` (offline Chrome --user-data-dir seeding)."""

from __future__ import annotations

import json
import os
import socket
import struct
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from sessfork.seed import (
    SeedError,
    _LoopbackCdpClient,
    _seed_origin_local_storage,
    build_seed_chrome_command,
    check_singleton_lock,
    encode_ws_client_text_frame,
    filter_state_for_domains,
    playwright_cookie_to_cdp,
    validate_seed_target_dir,
)


class SessforkSeedUnitTests(unittest.TestCase):
    def test_playwright_cookie_to_cdp_enforces_rfc6265bis_and_expiry(self) -> None:
        now = 2_000_000_000.0
        # Valid domain cookie
        ok = playwright_cookie_to_cdp(
            {
                "name": "auth_token",
                "value": "tok123",
                "domain": ".x.com",
                "path": "/",
                "expires": now + 3600,
                "httpOnly": True,
                "secure": True,
                "sameSite": "None",
            },
            now=now,
        )
        self.assertIsNotNone(ok)
        assert ok is not None
        self.assertEqual(ok["domain"], ".x.com")
        self.assertEqual(ok["sameSite"], "None")
        self.assertNotIn("url", ok)

        # Valid __Host- cookie converts to exact host-only url without domain
        host_ok = playwright_cookie_to_cdp(
            {
                "name": "__Host-session",
                "value": "abc",
                "domain": "x.com",
                "path": "/",
                "expires": -1,
                "httpOnly": True,
                "secure": True,
                "sameSite": "Lax",
            },
            now=now,
        )
        self.assertIsNotNone(host_ok)
        assert host_ok is not None
        self.assertEqual(host_ok["url"], "https://x.com/")
        self.assertNotIn("domain", host_ok)

        # Malformed __Host- with leading dot or non-secure fails closed
        self.assertIsNone(
            playwright_cookie_to_cdp(
                {"name": "__Host-bad", "value": "1", "domain": ".x.com", "path": "/", "secure": True},
                now=now,
            )
        )
        self.assertIsNone(
            playwright_cookie_to_cdp(
                {"name": "__Secure-bad", "value": "1", "domain": "x.com", "path": "/", "secure": False},
                now=now,
            )
        )
        # Expired cookie dropped
        self.assertIsNone(
            playwright_cookie_to_cdp(
                {"name": "old", "value": "1", "domain": "x.com", "path": "/", "expires": now - 10},
                now=now,
            )
        )
        # Insecure SameSite=None downgraded safely to Lax
        downgraded = playwright_cookie_to_cdp(
            {"name": "c", "value": "v", "domain": "x.com", "path": "/", "secure": False, "sameSite": "None"},
            now=now,
        )
        self.assertIsNotNone(downgraded)
        assert downgraded is not None
        self.assertEqual(downgraded["sameSite"], "Lax")
        # Plain host-only cookies (no leading dot) must emit `url` without `domain`
        self.assertEqual(downgraded["url"], "http://x.com/")
        self.assertNotIn("domain", downgraded)

        # Secure host-only cookie (non-__Host- prefix, e.g. github.com user_session) preserves host-only isolation
        gh_host_only = playwright_cookie_to_cdp(
            {
                "name": "user_session",
                "value": "sess_tok",
                "domain": "github.com",
                "path": "/",
                "expires": now + 3600,
                "httpOnly": True,
                "secure": True,
                "sameSite": "Lax",
            },
            now=now,
        )
        self.assertIsNotNone(gh_host_only)
        assert gh_host_only is not None
        self.assertEqual(gh_host_only["url"], "https://github.com/")
        self.assertNotIn("domain", gh_host_only)

        # IPv6 host-only cookie is bracketed properly
        ipv6_ok = playwright_cookie_to_cdp(
            {"name": "sid", "value": "1", "domain": "::1", "path": "/", "secure": False},
            now=now,
        )
        self.assertIsNotNone(ipv6_ok)
        assert ipv6_ok is not None
        self.assertEqual(ipv6_ok["url"], "http://[::1]/")
        self.assertNotIn("domain", ipv6_ok)

        # Malformed domains and leading-dot IP/localhost fail closed
        for bad_domain in ["evil host", "x.com/path", "x.com:443", ".localhost", ".127.0.0.1", "x.com.", "..x.com"]:
            self.assertIsNone(
                playwright_cookie_to_cdp(
                    {"name": "k", "value": "v", "domain": bad_domain, "path": "/", "secure": True},
                    now=now,
                ),
                f"expected malformed domain {bad_domain!r} to be rejected",
            )

    def test_filter_state_strictly_isolates_requested_domains(self) -> None:
        now = time.time()
        state = {
            "cookies": [
                {"name": "auth_token", "value": "x_val", "domain": ".x.com", "path": "/", "expires": now + 3600, "secure": True},
                {"name": "SID", "value": "g_val", "domain": ".google.com", "path": "/", "expires": now + 3600, "secure": True},
                {"name": "bc", "value": "b_val", "domain": ".bugcrowd.com", "path": "/", "expires": now + 3600, "secure": True},
            ],
            "origins": [
                {"origin": "https://x.com", "localStorage": [{"name": "k1", "value": "v1"}]},
                {"origin": "https://accounts.google.com", "localStorage": [{"name": "g", "value": "secret"}]},
            ],
        }
        cookies, origins, dropped = filter_state_for_domains(state, ["x.com"], now=now)
        self.assertEqual(dropped, 0)
        self.assertEqual(len(cookies), 1)
        self.assertEqual(cookies[0]["domain"], ".x.com")
        self.assertEqual(len(origins), 1)
        self.assertEqual(origins[0]["origin"], "https://x.com")

    def test_validate_seed_target_dir_rejects_primary_chrome_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_primary = tmp_path / "PrimaryChrome"
            fake_primary.mkdir()
            sub_profile = fake_primary / "Profile 4"
            sub_profile.mkdir()

            with mock.patch("sessfork.seed._browser_base_dirs", return_value=[fake_primary]):
                with self.assertRaises(SeedError):
                    validate_seed_target_dir(fake_primary)
                with self.assertRaises(SeedError):
                    validate_seed_target_dir(sub_profile)

                # Symlink target rejected
                real_dir = tmp_path / "real_target"
                real_dir.mkdir()
                sym_dir = tmp_path / "sym_target"
                sym_dir.symlink_to(real_dir)
                with self.assertRaises(SeedError):
                    validate_seed_target_dir(sym_dir)

                # Isolated target succeeds and gets created
                isolated = tmp_path / "ai_work_profile"
                resolved = validate_seed_target_dir(isolated)
                self.assertEqual(resolved, isolated.resolve())
                self.assertTrue(isolated.is_dir())

    def test_check_singleton_lock_detects_live_pid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            lock = d / "SingletonLock"
            lock.symlink_to(f"{socket.gethostname()}-{os.getpid()}")
            with self.assertRaises(SeedError):
                check_singleton_lock(d)

    def test_ws_frame_encoding_small_and_extended_lengths(self) -> None:
        mask = b"\x01\x02\x03\x04"
        f_small = encode_ws_client_text_frame("hello", mask_key=mask)
        self.assertEqual(f_small[0], 0x81)
        self.assertEqual(f_small[1], 0x80 | 5)
        self.assertEqual(len(f_small), 2 + 4 + 5)

        big_text = "a" * 300
        f_med = encode_ws_client_text_frame(big_text, mask_key=mask)
        self.assertEqual(f_med[1], 0x80 | 126)
        self.assertEqual(struct.unpack("!H", f_med[2:4])[0], 300)
        self.assertEqual(len(f_med), 2 + 2 + 4 + 300)

    def test_build_seed_chrome_command_uses_mock_keychain_by_default(self) -> None:
        default_cmd = build_seed_chrome_command(Path("/bin/chrome"), Path("/tmp/profile"))
        self.assertIn("--password-store=basic", default_cmd)
        self.assertIn("--use-mock-keychain", default_cmd)

        sys_cmd = build_seed_chrome_command(
            Path("/bin/chrome"), Path("/tmp/profile"), use_mock_keychain=False
        )
        self.assertNotIn("--password-store=basic", sys_cmd)
        self.assertNotIn("--use-mock-keychain", sys_cmd)

    def test_filter_state_normalizes_default_ports_and_merges_origins(self) -> None:
        now = time.time()
        state = {
            "cookies": [],
            "origins": [
                {"origin": "https://x.com:443/", "localStorage": [{"name": "a", "value": "1"}]},
                {"origin": "https://x.com", "localStorage": [{"name": "b", "value": "2"}]},
                {"origin": "http://dev.to:80", "localStorage": [{"name": "c", "value": "3"}]},
            ],
        }
        _, origins, _ = filter_state_for_domains(state, ["x.com", "dev.to"], now=now)
        by_origin = {o["origin"]: {it["name"]: it["value"] for it in o["localStorage"]} for o in origins}
        self.assertEqual(by_origin, {"https://x.com": {"a": "1", "b": "2"}, "http://dev.to": {"c": "3"}})

    def test_cdp_client_buffers_interleaved_responses_and_wraps_timeout(self) -> None:
        def _server_text_frame(obj: dict) -> bytes:
            data = json.dumps(obj).encode("utf-8")
            return bytes([0x81, len(data)]) + data

        class _FakeSocket:
            def __init__(self, frames: list[bytes], raise_timeout: bool = False) -> None:
                self._chunks = list(frames)
                self._raise_timeout = raise_timeout
                self.sent: list[bytes] = []

            def settimeout(self, _t: float) -> None:
                pass

            def sendall(self, data: bytes) -> None:
                self.sent.append(data)

            def recv(self, _n: int) -> bytes:
                if self._chunks:
                    return self._chunks.pop(0)
                if self._raise_timeout:
                    raise socket.timeout("timed out")
                return b""

            def close(self) -> None:
                pass

        # Interleaved nav_id=1 response arrives before call's req_id=2 response
        cdp = _LoopbackCdpClient.__new__(_LoopbackCdpClient)
        cdp._sock = _FakeSocket(
            [
                _server_text_frame({"id": 1, "result": {"frameId": "F1"}}),
                _server_text_frame({"id": 2, "result": {"ok": True}}),
            ]
        )
        cdp._buf = bytearray()
        cdp._next_id = 2
        cdp._events = []
        cdp._responses = {}

        res = cdp.call("Fetch.fulfillRequest", {}, session_id="S1", timeout=2.0)
        self.assertEqual(res, {"ok": True})
        # Buffered nav_id=1 response must not be dropped
        self.assertEqual(cdp.pop_response(1), {"id": 1, "result": {"frameId": "F1"}})

        # Timeout inside call() must raise SeedError, not raw socket.timeout
        cdp_timeout = _LoopbackCdpClient.__new__(_LoopbackCdpClient)
        cdp_timeout._sock = _FakeSocket([], raise_timeout=True)
        cdp_timeout._buf = bytearray()
        cdp_timeout._next_id = 1
        cdp_timeout._events = []
        cdp_timeout._responses = {}
        with self.assertRaises(SeedError):
            cdp_timeout.call("Storage.setCookies", {}, timeout=1.0)

    def test_seed_origin_local_storage_fails_closed_when_origin_does_not_commit(self) -> None:
        class _StubCdp:
            def __init__(self) -> None:
                self._events = [
                    {
                        "method": "Fetch.requestPaused",
                        "sessionId": "S1",
                        "params": {
                            "requestId": "R1",
                            "request": {"url": "https://x.com/__sessfork_seed__"},
                        },
                    }
                ]
                self._responses: dict[int, dict] = {}
                self.eval_expressions: list[str] = []

            def send_command_nowait(self, _method: str, _params: dict, *, session_id: str | None = None) -> int:
                return 10

            def pop_response(self, req_id: int) -> dict | None:
                return self._responses.pop(req_id, None)

            def pop_event(self, method: str, *, session_id: str | None = None) -> dict | None:
                for idx, ev in enumerate(self._events):
                    if ev.get("method") == method and (session_id is None or ev.get("sessionId") == session_id):
                        return self._events.pop(idx)
                return None

            def call(self, method: str, params: dict, *, session_id: str | None = None, timeout: float = 5.0) -> dict:
                if method == "Fetch.fulfillRequest":
                    # Simulate nav_id=10 response arriving while fulfillRequest was in flight
                    self._responses[10] = {"id": 10, "result": {"frameId": "F1"}}
                    return {}
                if method == "Runtime.evaluate":
                    expr = str(params.get("expression", ""))
                    self.eval_expressions.append(expr)
                    if expr == "location.origin":
                        # Still stuck on previous origin!
                        return {"result": {"value": "https://dev.to"}}
                return {}

            def _recv_message(self, _rem: float) -> dict:
                raise AssertionError("Should not block waiting for nav_id once buffered")

        stub = _StubCdp()
        written = _seed_origin_local_storage(
            stub,  # type: ignore[arg-type]
            "S1",
            "https://x.com",
            [{"name": "secret", "value": "tok"}],
            commit_timeout=0.12,
        )
        self.assertEqual(written, 0)
        # Must never attempt window.localStorage.setItem when stuck on https://dev.to
        self.assertTrue(all("localStorage.setItem" not in e for e in stub.eval_expressions))

    def test_seed_cli_validates_target_dir_before_auto_fork(self) -> None:
        from sessfork.cli import _run_seed_cli

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "busy_profile"
            target.mkdir()
            (target / "SingletonLock").symlink_to(f"{socket.gethostname()}-{os.getpid()}")

            with mock.patch("sessfork.cli.sync_with_provider") as m_sync:
                rc = _run_seed_cli(["x.com", "--user-data-dir", str(target), "--refresh", "--json"])
                self.assertEqual(rc, 1)
                m_sync.assert_not_called()


if __name__ == "__main__":
    unittest.main()
