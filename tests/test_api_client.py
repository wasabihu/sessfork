"""Unit tests for `sessfork.api_client` (loopback validation, symlink token guard, lifecycle)."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sessfork.api_client import SessforkApiClient, SessforkApiError, open_profile_session
from sessfork.chrome import BrowserProfileError


class ApiClientTests(unittest.TestCase):
    def test_rejects_non_loopback_base_urls_and_symlink_token_files(self) -> None:
        for bad_url in (
            "https://127.0.0.1:8080",
            "http://192.168.1.10:8080",
            "http://evil.com:8080",
            "http://user:pw@127.0.0.1:8080",
            "http://127.0.0.1",
            "http://127.0.0.1:8080/v1",
        ):
            with self.assertRaises(BrowserProfileError, msg=f"bad URL should fail: {bad_url}"):
                SessforkApiClient(bad_url, token="sfk_test")

        with tempfile.TemporaryDirectory(prefix="sf_tok_") as tmp:
            tmp_p = Path(tmp)
            real_tok = tmp_p / "real_tok"
            real_tok.write_text("sfk_real", encoding="utf-8")
            sym_tok = tmp_p / "sym_tok"
            os.symlink(real_tok, sym_tok)
            with self.assertRaises(BrowserProfileError):
                SessforkApiClient("http://127.0.0.1:9000", token_file=sym_tok)

    def test_open_session_guarantees_stop_on_body_exception(self) -> None:
        client = SessforkApiClient("http://127.0.0.1:9001", token="sfk_dummy")
        calls = []

        def fake_request(method: str, path: str, body=None):
            calls.append((method, path, body))
            if path.endswith("/start"):
                return {
                    "ok": True,
                    "sessionId": "sfs_1",
                    "profile": "us-qa",
                    "engine": "moli",
                    "cdpHttpUrl": "http://127.0.0.1:50000",
                    "cdpWsUrl": "ws://127.0.0.1:50000/devtools/browser/1",
                    "browserContextId": None,
                    "targetId": "T1",
                    "proxyRedacted": None,
                    "timezone": "America/New_York",
                    "locale": "en-US",
                    "ephemeral": False,
                }
            return {"ok": True, "sessionId": "sfs_1", "savedCookies": 0, "savedOrigins": 0}

        with mock.patch.object(client, "_request", side_effect=fake_request):
            with self.assertRaises(RuntimeError):
                with client.open_session("us-qa", save_state=True):
                    raise RuntimeError("boom inside user script")

        self.assertEqual(calls[0][:2], ("POST", "/v1/profiles/us-qa/start"))
        self.assertEqual(calls[1], ("POST", "/v1/sessions/sfs_1/stop", {"saveState": True}))

    def test_open_profile_session_reads_env_and_surfaces_api_error(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_env_tok_") as tmp:
            tok_file = Path(tmp) / "api-token"
            tok_file.write_text("sfk_env_token\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"SESSFORK_API_URL": "http://127.0.0.1:9002"}):
                with mock.patch.object(
                    SessforkApiClient,
                    "_request",
                    side_effect=SessforkApiError(409, "Profile already active"),
                ):
                    with self.assertRaises(SessforkApiError) as ctx:
                        with open_profile_session("work", token_file=tok_file):
                            pass
                    self.assertEqual(ctx.exception.status, 409)

    def test_rejects_path_or_query_injection_before_request(self) -> None:
        client = SessforkApiClient("http://127.0.0.1:9003", token="sfk_dummy")
        with mock.patch.object(client, "_request", side_effect=AssertionError("must not send HTTP")):
            for bad_prof in ("../sessions", "vault?force=true", "vault#frag", "default"):
                with self.assertRaises(ValueError):
                    client.get_profile(bad_prof)
                with self.assertRaises(ValueError):
                    client.delete_profile(bad_prof)
            for bad_start in ("../sessions", "vault?x=1", "BadUpper"):
                with self.assertRaises(ValueError):
                    client.start_profile(bad_start)
            for bad_sid in ("s_bad/../../health", "s_1?force=true", ""):
                with self.assertRaises(ValueError):
                    client.stop_session(bad_sid)
                with self.assertRaises(ValueError):
                    client.touch_session(bad_sid)


if __name__ == "__main__":
    unittest.main()
