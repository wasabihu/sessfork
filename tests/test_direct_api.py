"""Unit tests for sessfork.direct_api and `sessfork api` CLI subcommands."""

from __future__ import annotations

import gzip
import io
import json
import os
import socket
import ssl
import stat
import tempfile
import threading
import unittest
import zlib
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List
from unittest import mock

from sessfork.cli import main
from sessfork.direct_api import (
    ACTION_PROOF_SCHEMA,
    EXIT_AUTH_EXPIRED,
    EXIT_EXPECTATION_FAILED,
    EXIT_OK,
    EXIT_WAF_FALLBACK,
    DirectApiError,
    _create_ssl_context,
    _ip_is_non_public,
    execute_direct_request,
    extract_ls_value,
    match_cookies_for_url,
    parse_expect_expression,
    render_recipe_url,
    save_recipe,
    validate_url_and_resolve,
    write_action_proof_0600,
)
from sessfork.profiles import create_or_update_profile, default_profiles_dir, profile_state_path
from sessfork.state import save_storage_state_atomic


class ApiWriteOutputTests(unittest.TestCase):
    args = ["api", "request", "https://example.invalid/save", "-X", "POST", "--allow-write", "--json"]

    def test_write_json_encoding_failure_returns_safe_error(self) -> None:
        response = {"ok": True, "status": 201, "data": {"title": "private-中文"}}
        err = io.StringIO()
        with mock.patch("sessfork.cli.execute_direct_request", return_value=response) as send:
            with io.TextIOWrapper(io.BytesIO(), encoding="ascii") as out:
                with redirect_stdout(out), redirect_stderr(err):
                    self.assertEqual(main(self.args), 1)
                out.flush()
                payload = json.loads(out.buffer.getvalue().decode("ascii"))
        send.assert_called_once()
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["exit_code"], 1)
        self.assertIn("Do not resubmit", payload["error"])
        self.assertNotIn("private", str(payload))
        self.assertEqual(err.getvalue(), "")

    def test_write_json_broken_stdout_falls_back_to_stderr(self) -> None:
        out, err = mock.Mock(), io.StringIO()
        out.write.side_effect = BrokenPipeError("private error detail")
        with mock.patch("sessfork.cli.execute_direct_request", return_value={"ok": True}) as send:
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(main(self.args), 1)
        send.assert_called_once()
        self.assertIn("Do not resubmit", err.getvalue())
        self.assertNotIn("private", err.getvalue())


class ApiWriteReceiptTests(unittest.TestCase):
    def _run(self, replies, method="PUT", **options):
        conn = mock.Mock()
        self.sent = conn.request.call_args_list
        responses = []
        for status, headers, body in replies:
            resp = mock.Mock(status=status)
            resp.getheaders.return_value = list(headers.items())
            resp.getheader.return_value = ""
            resp.read.side_effect = [body, b""]
            responses.append(resp)
        conn.getresponse.side_effect = responses
        addresses = [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", 80))]
        with mock.patch("sessfork.direct_api.load_storage_state", return_value={}), \
             mock.patch("socket.getaddrinfo", return_value=addresses), \
             mock.patch("sessfork.direct_api._PinnedHTTPConnection", return_value=conn):
            return execute_direct_request(
                url="http://127.0.0.1/save", method=method, allow_write=True, allow_private=True, **options
            )

    def test_condition_headers_belong_to_original_resource(self) -> None:
        conditions = ["If-Match", "IF-None-Match", "If-Modified-Since", "If-Unmodified-Since", "If-Range", "Range"]
        chain = [(303, {"Location": "/receipt"}, b""), (302, {"Location": "/final"}, b""), (200, {}, b"{}")]
        for method in ("PUT", "GET"):
            with self.subTest(method=method):
                self._run(chain, method, extra_headers=[f"{key}: *" for key in conditions] + ["X-Keep: yes"])
                self.assertEqual([call.args[0] for call in self.sent], [method, "GET", "GET"])
                for i, call in enumerate(self.sent):
                    headers = call.kwargs["headers"]
                    self.assertEqual(headers["X-Keep"], "yes")
                    for key in conditions:
                        self.assertEqual(key in headers, i == 0 or method == "GET", key)

    def test_failed_confirmation_does_not_imply_write_failed(self) -> None:
        for status in (500, 401, 429):
            with self.subTest(status=status):
                result = self._run([(303, {"Location": "/receipt"}, b""), (status, {}, b"")])
                self.assertEqual([call.args[0] for call in self.sent], ["PUT", "GET"])
                self.assertFalse(result["ok"])
                self.assertEqual(result["status"], status)
                self.assertIn("WRITE_STATE_UNKNOWN", result["next_action"])
                self.assertIn("Do not resubmit", result["next_action"])
                direct = self._run([(status, {}, b"")], "GET")
                self.assertEqual(direct["exit_code"], result["exit_code"])
                self.assertNotIn("WRITE_STATE_UNKNOWN", direct["next_action"])

    def test_unexpected_304_is_not_a_write_receipt(self) -> None:
        replies = [(303, {"Location": "/receipt"}, b""), (304, {}, b"")]
        result = self._run(replies)
        self.assertFalse(result["ok"])
        self.assertIn("WRITE_STATE_UNKNOWN", result["next_action"])
        self.assertTrue(self._run(replies, method="GET")["ok"])

    def test_unreadable_write_response_warns_before_resubmission(self) -> None:
        for reply in [
            (307, {}, b""), (201, {}, b"large"),
            (303, {"Location": "http://127.0.0.1:invalid/receipt"}, b""),
            (303, {"Location": "http://[invalid/receipt"}, b""),
        ]:
            with self.subTest(status=reply[0]):
                with self.assertRaisesRegex(DirectApiError, "WRITE_STATE_UNKNOWN.*Do not resubmit"):
                    self._run([reply], max_body_bytes=2)
                self.assertEqual(len(self.sent), 1)


class _MockApiHandler(BaseHTTPRequestHandler):
    received: List[Dict[str, Any]] = []

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _record_req(self, body: bytes = b"") -> None:
        self.__class__.received.append(
            {
                "method": self.command,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body.decode("utf-8", errors="replace"),
            }
        )

    def _redirect(self) -> None:
        self.send_response(int(self.path.rsplit("/", 1)[1]))
        self.send_header("Location", "/items")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_HEAD(self) -> None:
        self._record_req()
        if self.path.startswith("/redirect/"):
            return self._redirect()
        self.send_response(200)
        self.end_headers()

    def do_GET(self) -> None:
        self._record_req()
        if self.path.startswith("/redirect/"):
            return self._redirect()
        if self.path.startswith("/items-gzip"):
            payload = {"ok": True, "compressed": True}
            gz = gzip.compress(json.dumps(payload).encode("utf-8"))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(gz)))
            self.end_headers()
            self.wfile.write(gz)
        elif self.path == "/items" and self.headers.get("If-None-Match"):
            self.send_response(304)
            self.end_headers()
        elif self.path.startswith("/items"):
            payload = {
                "ok": True,
                "data": {
                    "items": [
                        {"id": 101, "title": "Alpha", "owner": {"login": "alice"}},
                        {"id": 102, "title": "Beta\tRow", "owner": {"login": "bob"}},
                        {"id": 103, "title": "Gamma", "owner": {"login": "carol"}},
                    ]
                },
            }
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif self.path == "/unauthorized":
            raw = b'{"error":"expired"}'
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif self.path == "/waf":
            raw = b"<html><title>Just a moment...</title><body>cf-browser-verification</body></html>"
            self.send_response(403)
            self.send_header("Content-Type", "text/html")
            self.send_header("cf-mitigated", "challenge")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif self.path == "/redirect-cross-host":
            self.send_response(302)
            self.send_header("Location", "https://sso.other-domain.example/login")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/redirect-cross-host-cdn":
            self.send_response(302)
            self.send_header("Location", "https://cdn.other-domain.example/assets/items.json")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/redirect-login-same-host":
            self.send_response(302)
            self.send_header("Location", "/accounts/login?next=/items")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/login-html":
            raw = b'<html><body><form><input type="password" name="pw"></form>Sign in</body></html>'
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif self.path.startswith("/proof-sample"):
            payload = {
                "ok": True,
                "error": None,
                "count": 0,
                "flag": False,
                "empty": "",
                "state": "saved",
                "data": {
                    "id": 123,
                    "score": 9.5,
                    "meta": {"workspace": "demo", "revision": 8},
                },
                "user": {
                    "name": "alice",
                    "secret_token": "SECRET_BODY_TOKEN_999",
                },
                "items": [
                    {"id": 101, "title": "Alpha"},
                    {"id": 102, "title": "Beta Row"},
                ],
            }
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif self.path.startswith("/plain-text"):
            raw = b"status=READY workspace=demo"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif self.path.startswith("/root-list"):
            raw = json.dumps([{"id": 1, "tag": "first"}, {"id": 2, "tag": "second"}]).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length > 0 else b""
        self._record_req(body)
        if self.path.startswith("/redirect/"):
            return self._redirect()
        if self.path == "/limited":
            self.send_response(429)
            self.end_headers()
            return
        raw = json.dumps({"created": True}).encode("utf-8")
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_PATCH = do_PUT = do_DELETE = do_POST


class DirectApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_file = self.root / "state.json"
        _MockApiHandler.received.clear()
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockApiHandler)
        self.port = int(self.srv.server_address[1])
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.thread.join(timeout=3)
        self._tmp.cleanup()

    def _write_test_state(self, path: Path, origin_url: str) -> None:
        save_storage_state_atomic(
            {
                "cookies": [
                    {
                        "name": "sid",
                        "value": "SECRET_SID_TEST_VAL",
                        "domain": "127.0.0.1",
                        "path": "/",
                        "secure": False,
                        "httpOnly": True,
                        "expires": 0,
                    },
                    {
                        "name": "csrftoken",
                        "value": "SECRET_CSRF_TEST_VAL",
                        "domain": "127.0.0.1",
                        "path": "/",
                        "secure": False,
                        "httpOnly": False,
                        "expires": 0,
                    },
                    {
                        "name": "other_dom",
                        "value": "MUST_NOT_LEAK_OTHER_DOMAIN",
                        "domain": ".evil-example.com",
                        "path": "/",
                        "secure": False,
                        "httpOnly": True,
                        "expires": 0,
                    },
                ],
                "origins": [
                    {
                        "origin": origin_url,
                        "localStorage": [
                            {
                                "name": "auth_store",
                                "value": json.dumps({"session": {"jwt": "SECRET_JWT_TEST_VAL"}}),
                            },
                            {"name": "flat_key", "value": "SECRET_FLAT_TEST_VAL"},
                        ],
                    }
                ],
            },
            path,
        )

    def test_cookie_matching_enforces_domain_path_secure_and_expiry(self) -> None:
        cookies = [
            {"name": "root_c", "value": "1", "domain": ".example.com", "path": "/", "secure": True, "expires": 0},
            {"name": "sub_only", "value": "2", "domain": "api.example.com", "path": "/v1", "secure": False, "expires": 0},
            {"name": "expired_c", "value": "3", "domain": ".example.com", "path": "/", "secure": False, "expires": 100.0},
            {"name": "evil_c", "value": "4", "domain": ".evil-example.com", "path": "/", "secure": False, "expires": 0},
        ]
        matched = match_cookies_for_url(cookies, "https://api.example.com/v1/users", now=500.0)
        names = [c["name"] for c in matched]
        self.assertEqual(names, ["sub_only", "root_c"])

        # Path boundary: /v1 must not match /v10
        matched_v10 = match_cookies_for_url(cookies, "https://api.example.com/v10/users", now=500.0)
        self.assertEqual([c["name"] for c in matched_v10], ["root_c"])

        # Secure cookie must never be sent over plain http
        matched_http = match_cookies_for_url(cookies, "http://api.example.com/v1/users", now=500.0)
        self.assertEqual([c["name"] for c in matched_http], ["sub_only"])

    def test_extract_ls_value_supports_exact_and_nested_dot_path(self) -> None:
        origins = [
            {
                "origin": "https://app.example.com",
                "localStorage": [
                    {"name": "a.b", "value": json.dumps({"token": "tok_nested"})},
                    {"name": "raw_tok", "value": "tok_flat"},
                ],
            }
        ]
        self.assertEqual(extract_ls_value(origins, "https://app.example.com/home", "raw_tok"), "tok_flat")
        self.assertEqual(extract_ls_value(origins, "https://app.example.com/home", "a.b.token"), "tok_nested")
        self.assertIsNone(extract_ls_value(origins, "https://other.example.com/home", "raw_tok"))

    def test_ssrf_blocks_loopback_and_private_without_flag(self) -> None:
        for target in (
            "http://127.0.0.1:8080/items",
            "http://localhost:8080/items",
            "http://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
        ):
            with self.assertRaises(DirectApiError):
                validate_url_and_resolve(target, allow_private=False)

    def test_tun_fake_ip_policy_allows_public_fqdn_and_blocks_literal_or_local_hosts(self) -> None:
        self.assertFalse(_ip_is_non_public("198.18.0.73", host="api.github.com"))
        self.assertTrue(_ip_is_non_public("198.18.0.73", host="198.18.0.73"))
        with self.assertRaises(DirectApiError):
            validate_url_and_resolve("http://198.18.0.73/items", allow_private=False)
        self.assertTrue(_ip_is_non_public("198.18.0.73", host="intranet.local"))
        self.assertTrue(_ip_is_non_public("198.18.0.73", host="localhost"))
        self.assertTrue(_ip_is_non_public("198.18.0.73", host="metadata"))
        self.assertTrue(_ip_is_non_public("127.0.0.1", host="api.github.com"))
        self.assertTrue(_ip_is_non_public("169.254.169.254", host="api.github.com"))
        self.assertTrue(_ip_is_non_public("10.0.0.1", host="api.github.com"))

    def test_gzip_response_decompression_is_bounded(self) -> None:
        base_url = f"http://127.0.0.1:{self.port}"
        self._write_test_state(self.state_file, base_url)
        res = execute_direct_request(
            url=f"{base_url}/items-gzip",
            state_file=self.state_file,
            allow_private=True,
        )
        self.assertEqual(res["exit_code"], EXIT_OK)
        self.assertEqual(res["data"], {"ok": True, "compressed": True})
        with self.assertRaises(DirectApiError):
            execute_direct_request(
                url=f"{base_url}/items-gzip",
                state_file=self.state_file,
                max_body_bytes=5,
                allow_private=True,
            )

    def test_direct_get_injects_vault_headers_and_never_echoes_secrets(self) -> None:
        base_url = f"http://127.0.0.1:{self.port}"
        self._write_test_state(self.state_file, base_url)

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            code = main(
                [
                    "api",
                    "get",
                    f"{base_url}/items",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "--header-from-cookie",
                    "X-CSRF-Token=csrftoken",
                    "--header-from-ls",
                    "Authorization=Bearer:auth_store.session.jwt",
                    "--root",
                    "data.items",
                    "--pick",
                    "id,title,owner.login",
                    "--limit",
                    "2",
                    "--format",
                    "tsv",
                    "--meta",
                ]
            )
        self.assertEqual(code, EXIT_OK)
        stdout_text = out_buf.getvalue()
        stderr_text = err_buf.getvalue()
        self.assertIn("id\ttitle\towner.login", stdout_text)
        self.assertIn("101\tAlpha\talice", stdout_text)
        self.assertIn("102\tBeta Row\tbob", stdout_text)
        self.assertNotIn("103", stdout_text)

        # Server actually received Cookie, X-CSRF-Token, Authorization
        self.assertEqual(len(_MockApiHandler.received), 1)
        hdrs = _MockApiHandler.received[0]["headers"]
        self.assertIn("sid=SECRET_SID_TEST_VAL", hdrs.get("cookie", ""))
        self.assertNotIn("MUST_NOT_LEAK_OTHER_DOMAIN", hdrs.get("cookie", ""))
        self.assertEqual(hdrs.get("x-csrf-token"), "SECRET_CSRF_TEST_VAL")
        self.assertEqual(hdrs.get("authorization"), "Bearer SECRET_JWT_TEST_VAL")

        # Zero secret echo across stdout/stderr
        for secret in ("SECRET_SID_TEST_VAL", "SECRET_CSRF_TEST_VAL", "SECRET_JWT_TEST_VAL", "SECRET_FLAT_TEST_VAL"):
            self.assertNotIn(secret, stdout_text)
            self.assertNotIn(secret, stderr_text)

    def test_write_methods_fail_closed_without_allow_write(self) -> None:
        base_url = f"http://127.0.0.1:{self.port}"
        self._write_test_state(self.state_file, base_url)
        with self.assertRaises(DirectApiError):
            execute_direct_request(
                url=f"{base_url}/items",
                method="POST",
                json_body='{"x":1}',
                state_file=self.state_file,
                allow_private=True,
            )
        self.assertEqual(len(_MockApiHandler.received), 0)

        res = execute_direct_request(
            url=f"{base_url}/items",
            method="POST",
            allow_write=True,
            json_body='{"x":1}',
            state_file=self.state_file,
            allow_private=True,
        )
        self.assertEqual(res["exit_code"], EXIT_OK)
        self.assertEqual(res["status"], 201)
        self.assertEqual(len(_MockApiHandler.received), 1)

    def test_redirects_never_replay_a_write(self) -> None:
        base = f"http://127.0.0.1:{self.port}/redirect"
        save_storage_state_atomic({"cookies": [], "origins": []}, self.state_file)
        for status in (301, 302, 303, 307, 308):
            for method in ("POST", "PUT", "PATCH", "DELETE"):
                with self.subTest(status=status, method=method):
                    requests = _MockApiHandler.received
                    requests.clear()
                    result = execute_direct_request(
                        url=f"{base}/{status}", method=method, allow_write=True,
                        json_body="{}", allow_private=True, state_file=self.state_file,
                        extra_headers=["content-LENGTH: 2", "Content-Language: en", "X-Test: keep", "If-None-Match: *"],
                    )
                    self.assertEqual(requests[0]["body"], "{}")
                    if status == 303 or (status in (301, 302) and method == "POST"):
                        self.assertTrue(result["ok"])
                        self.assertEqual([r["method"] for r in requests], [method, "GET"])
                        self.assertEqual(requests[1]["path"], "/items")
                        self.assertEqual(requests[0]["headers"]["if-none-match"], "*")
                        self.assertEqual(result["status"], 200)
                        self.assertEqual(result["data"]["data"]["items"][0]["id"], 101)
                        self.assertEqual(requests[1]["headers"]["x-test"], "keep")
                        self.assertFalse(any(k.startswith("content-") for k in requests[1]["headers"]))
                    else:
                        self.assertEqual(len(requests), 1)
                        self.assertFalse(result["ok"])
                        self.assertEqual(result["exit_code"], 1)
                        self.assertEqual(result["diagnosis"], "write_redirect_blocked")
                        self.assertIn("Do not resubmit", result["next_action"])
            for method in ("HEAD", "GET"):
                with self.subTest(status=status, method=method):
                    _MockApiHandler.received.clear()
                    result = execute_direct_request(
                        url=f"{base}/{status}", method=method, allow_private=True, state_file=self.state_file,
                    )
                    self.assertTrue(result["ok"])
                    self.assertEqual([r["method"] for r in _MockApiHandler.received], [method, method])

    def test_confirmation_get_requires_a_complete_response(self) -> None:
        def request(body: bytes, *, size=None, encoding="", status=200, method="PUT"):
            class ReceiptHandler(_MockApiHandler):
                def do_GET(self) -> None:
                    self._record_req()
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    if encoding:
                        self.send_header("Content-Encoding", encoding)
                    if status != 204:
                        self.send_header("Content-Length", str(len(body) if size is None else size))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)

                do_HEAD = do_GET

            self.srv.RequestHandlerClass = ReceiptHandler
            requests = _MockApiHandler.received
            requests.clear()
            path = "/redirect/303" if method == "PUT" else "/items"
            try:
                return execute_direct_request(
                    url=f"http://127.0.0.1:{self.port}{path}", method=method,
                    allow_write=True, allow_private=True, state_file=self.state_file,
                )
            finally:
                expected = [("PUT", path), ("GET", "/items")] if method == "PUT" else [(method, path)]
                self.assertEqual([(r["method"], r["path"]) for r in requests], expected)

        # A truncated number can be valid JSON with a different value.
        number = b"123456"
        self.assertEqual(request(number)["data"], 123456)
        for partial in (b"", b"123"):
            with self.subTest(partial=partial):
                with self.assertRaisesRegex(DirectApiError, "WRITE_STATE_UNKNOWN.*Do not resubmit"):
                    request(partial, size=len(number))
        for encoding, encoded in (("gzip", gzip.compress(number)), ("deflate", zlib.compress(number))):
            with self.subTest(encoding=encoding):
                self.assertEqual(request(encoded, encoding=encoding)["data"], 123456)
                # The wire length matches, but the integrity trailer is missing.
                for partial in (b"", encoded[:-1]):
                    with self.assertRaisesRegex(DirectApiError, "WRITE_STATE_UNKNOWN.*Do not resubmit"):
                        request(partial, encoding=encoding)

        multi_gz = gzip.compress(b"123") + gzip.compress(b"456")
        self.assertEqual(request(multi_gz, encoding="gzip")["data"], 123456)
        with self.assertRaisesRegex(DirectApiError, "WRITE_STATE_UNKNOWN.*Do not resubmit"):
            request(gzip.compress(b"123") + gzip.compress(b"456")[:-1], encoding="gzip")
        with self.assertRaisesRegex(DirectApiError, "WRITE_STATE_UNKNOWN.*Do not resubmit"):
            request(zlib.compress(number) + b"trailing", encoding="deflate")

        self.assertTrue(request(b"")["ok"])
        self.assertTrue(request(b"", status=204, encoding="gzip")["ok"])
        self.assertEqual(request(number, method="GET")["data"], 123456)
        with self.assertRaisesRegex(DirectApiError, "received 3 of 6 bytes") as truncated:
            request(b"123", method="GET", size=6)
        self.assertNotIn("WRITE_STATE_UNKNOWN", str(truncated.exception))
        self.assertTrue(request(b"", method="HEAD", size=6, encoding="gzip")["ok"])
        self.assertTrue(request(b"", method="GET", status=304, size=6, encoding="gzip")["ok"])
        stale = request(b"", status=304, size=6, encoding="gzip")
        self.assertFalse(stale["ok"])
        self.assertIn("WRITE_STATE_UNKNOWN", stale["next_action"])

    def test_invalid_output_options_stop_before_dispatch(self) -> None:
        url = f"http://127.0.0.1:{self.port}/items"
        save_recipe(name="create", url_template=url, method="POST", allow_write=True, state_file=self.state_file)
        common = ["--allow-write", "-s", str(self.state_file), "--allow-private"]
        for action in (["request", url, "-X", "POST"], ["run", "create"]):
            for options in (["--max-chars", "0"], ["--limit", "-1", "--json"], ["--limit", "-1", "--shape"]):
                with self.subTest(action=action[0], options=options):
                    with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                        self.assertEqual(main(["api", *action, *common, *options]), 1)
                    self.assertEqual(len(_MockApiHandler.received), 0)

    def test_write_output_failure_and_rate_limit_do_not_advise_a_replay(self) -> None:
        base = f"http://127.0.0.1:{self.port}"
        save_storage_state_atomic({"cookies": [], "origins": []}, self.state_file)
        args = ["-X", "POST", "--allow-write", "--allow-private", "-s", str(self.state_file)]
        err = io.StringIO()
        with redirect_stderr(err), mock.patch("sessfork.cli.shape_output_text", side_effect=ValueError):
            self.assertEqual(main(["api", "request", base + "/items", *args]), 1)
        self.assertEqual(len(_MockApiHandler.received), 1)
        self.assertIn("Do not resubmit", err.getvalue())
        with redirect_stderr(err):
            self.assertEqual(main(["api", "request", base + "/limited", *args]), EXIT_WAF_FALLBACK)
        self.assertEqual(len(_MockApiHandler.received), 2)
        self.assertNotIn("Retry", err.getvalue())

    def test_auth_expired_waf_and_cross_host_redirect_classification(self) -> None:
        base_url = f"http://127.0.0.1:{self.port}"
        self._write_test_state(self.state_file, base_url)

        res_401 = execute_direct_request(url=f"{base_url}/unauthorized", state_file=self.state_file, allow_private=True)
        self.assertEqual(res_401["exit_code"], EXIT_AUTH_EXPIRED)

        res_waf = execute_direct_request(url=f"{base_url}/waf", state_file=self.state_file, allow_private=True)
        self.assertEqual(res_waf["exit_code"], EXIT_WAF_FALLBACK)

        res_login_html = execute_direct_request(url=f"{base_url}/login-html", state_file=self.state_file, allow_private=True)
        self.assertEqual(res_login_html["exit_code"], EXIT_AUTH_EXPIRED)

        res_cross = execute_direct_request(url=f"{base_url}/redirect-cross-host", state_file=self.state_file, allow_private=True)
        self.assertEqual(res_cross["exit_code"], EXIT_AUTH_EXPIRED)
        self.assertEqual(res_cross["diagnosis"], "auth_redirect_blocked")

        res_cross_cdn = execute_direct_request(url=f"{base_url}/redirect-cross-host-cdn", state_file=self.state_file, allow_private=True)
        self.assertEqual(res_cross_cdn["exit_code"], EXIT_AUTH_EXPIRED)
        self.assertEqual(res_cross_cdn["diagnosis"], "cross_host_redirect_blocked")
        self.assertIn("cdn.other-domain.example", res_cross_cdn["next_action"])
        self.assertNotIn("sessfork 127.0.0.1", res_cross_cdn["next_action"])

        res_same_login = execute_direct_request(url=f"{base_url}/redirect-login-same-host", state_file=self.state_file, allow_private=True)
        self.assertEqual(res_same_login["exit_code"], EXIT_AUTH_EXPIRED)

    def test_recipe_lifecycle_vault_and_security_guards(self) -> None:
        base_url = f"http://127.0.0.1:{self.port}"
        profiles_dir = default_profiles_dir(self.state_file)
        create_or_update_profile("work", profiles_dir=profiles_dir, domains=["127.0.0.1"])
        vault_state = profile_state_path("work", profiles_dir)
        self._write_test_state(vault_state, base_url)

        # Reject hardcoded secrets in recipes
        with self.assertRaises(DirectApiError):
            save_recipe(
                name="bad.auth",
                url_template=f"{base_url}/items",
                extra_headers=["Authorization: Bearer HARDCODED"],
                state_file=self.state_file,
            )
        with self.assertRaises(DirectApiError):
            save_recipe(
                name="bad.query",
                url_template=f"{base_url}/items?token=literal_secret",
                state_file=self.state_file,
            )

        # Safe quoting inside path segment preserves exact authority, while placeholders in authority fail closed
        rendered_safe = render_recipe_url("https://api.example.com/{slug}/items", {"slug": "@evil.com"})
        self.assertEqual(rendered_safe, "https://api.example.com/%40evil.com/items")
        with self.assertRaises(DirectApiError):
            render_recipe_url("https://{sub}.example.com/items", {"sub": "a"})
        with self.assertRaises(DirectApiError):
            save_recipe(
                name="bad.host",
                url_template="https://{sub}.example.com/items",
                state_file=self.state_file,
            )

        # Save, run, list, delete via CLI
        out_save = io.StringIO()
        with redirect_stdout(out_save):
            code_save = main(
                [
                    "api",
                    "save",
                    "demo.items",
                    f"{base_url}/items?page={{page}}",
                    "-s",
                    str(self.state_file),
                    "--vault",
                    "work",
                    "--header-from-ls",
                    "Authorization=Bearer:flat_key",
                    "--root",
                    "data.items",
                    "--pick",
                    "id,title",
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(code_save, EXIT_OK)
        recipes_path = self.root / "api-recipes.json"
        self.assertEqual(stat.S_IMODE(os.lstat(recipes_path).st_mode), 0o600)
        recipes_doc = json.loads(recipes_path.read_text(encoding="utf-8"))
        self.assertNotIn("allow_private", recipes_doc["recipes"]["demo.items"])

        # Fail closed even if an older recipe JSON manually contains allow_private=True
        recipes_doc["recipes"]["demo.items"]["allow_private"] = True
        recipes_path.write_text(json.dumps(recipes_doc), encoding="utf-8")
        err_priv = io.StringIO()
        with redirect_stderr(err_priv):
            code_priv_blocked = main(
                [
                    "api",
                    "run",
                    "demo.items",
                    "--param",
                    "page=1",
                    "-s",
                    str(self.state_file),
                ]
            )
        self.assertEqual(code_priv_blocked, 1)
        self.assertEqual(len(_MockApiHandler.received), 0)

        out_run = io.StringIO()
        with redirect_stdout(out_run):
            code_run = main(
                [
                    "api",
                    "run",
                    "demo.items",
                    "--param",
                    "page=1",
                    "--allow-private",
                    "-s",
                    str(self.state_file),
                ]
            )
        self.assertEqual(code_run, EXIT_OK)
        parsed = json.loads(out_run.getvalue())
        self.assertEqual(len(parsed), 3)
        self.assertEqual(parsed[0]["id"], 101)
        self.assertEqual(_MockApiHandler.received[-1]["path"], "/items?page=1")
        self.assertEqual(_MockApiHandler.received[-1]["headers"].get("authorization"), "Bearer SECRET_FLAT_TEST_VAL")

        out_del = io.StringIO()
        with redirect_stdout(out_del):
            code_del = main(["api", "delete", "demo.items", "-s", str(self.state_file)])
        self.assertEqual(code_del, EXIT_OK)

    def test_shape_mode_emits_zero_raw_strings_and_suggests_projection(self) -> None:
        base_url = f"http://127.0.0.1:{self.port}"
        self._write_test_state(self.state_file, base_url)

        out_txt = io.StringIO()
        with redirect_stdout(out_txt):
            rc_txt = main(
                [
                    "api",
                    "get",
                    f"{base_url}/items",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "--shape",
                ]
            )
        self.assertEqual(rc_txt, EXIT_OK)
        shape_str = out_txt.getvalue()
        self.assertIn("$.data.items: array(3)", shape_str)
        self.assertIn("$.data.items[0].title: string", shape_str)
        self.assertIn("--root data.items", shape_str)
        self.assertIn("--pick id,title", shape_str)
        for forbidden in ("Alpha", "Gamma", "alice", "SECRET_SID_TEST_VAL"):
            self.assertNotIn(forbidden, shape_str)

        out_json = io.StringIO()
        with redirect_stdout(out_json):
            rc_json = main(
                [
                    "api",
                    "get",
                    f"{base_url}/items",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "--shape",
                    "--json",
                ]
            )
        self.assertEqual(rc_json, EXIT_OK)
        parsed = json.loads(out_json.getvalue())
        self.assertEqual(parsed["suggested_root"], "data.items")
        self.assertIn("id", parsed["suggested_pick"])
        self.assertIn("title", parsed["suggested_pick"])
        self.assertNotIn("Alpha", out_json.getvalue())

    def test_recipe_json_body_allows_query_payload_and_blocks_secrets(self) -> None:
        base_url = f"http://127.0.0.1:{self.port}"
        self._write_test_state(self.state_file, base_url)

        # Reject secrets inside --json-body while allowing benign `author*` keys and typed placeholders
        with self.assertRaises(DirectApiError):
            save_recipe(
                name="bad.body.pw",
                url_template=f"{base_url}/items",
                method="POST",
                allow_write=True,
                json_body='{"password":"123"}',
                state_file=self.state_file,
            )
        with self.assertRaises(DirectApiError):
            save_recipe(
                name="bad.body.tok",
                url_template=f"{base_url}/items",
                method="POST",
                allow_write=True,
                json_body='{"meta":{"jwt":"eyJabc.def.ghi"}}',
                state_file=self.state_file,
            )
        with self.assertRaises(DirectApiError):
            save_recipe(
                name="bad.body.oauth",
                url_template=f"{base_url}/items",
                method="POST",
                allow_write=True,
                json_body='{"oauth_token":"x"}',
                state_file=self.state_file,
            )

        out_s = io.StringIO()
        with redirect_stdout(out_s):
            rc_s = main(
                [
                    "api",
                    "save",
                    "query.post",
                    f"{base_url}/items",
                    "-X",
                    "POST",
                    "--allow-write",
                    "--json-body",
                    '{"keyword":"{kw}","page_no":"{page:int}","active":"{active:bool}","author_id":"42"}',
                    "-s",
                    str(self.state_file),
                ]
            )
        self.assertEqual(rc_s, EXIT_OK)

        # Executing a write/POST recipe without --allow-write still fails closed
        err_no_flag = io.StringIO()
        with redirect_stderr(err_no_flag):
            rc_blocked = main(
                [
                    "api",
                    "run",
                    "query.post",
                    "--allow-private",
                    "--param",
                    "kw=ok",
                    "--param",
                    "page=1",
                    "--param",
                    "active=true",
                    "-s",
                    str(self.state_file),
                ]
            )
        self.assertEqual(rc_blocked, 1)
        self.assertEqual(len(_MockApiHandler.received), 0)

        # Reject invalid typed body parameter fail-closed
        err_bad_int = io.StringIO()
        with redirect_stderr(err_bad_int):
            rc_bad_int = main(
                [
                    "api",
                    "run",
                    "query.post",
                    "--allow-write",
                    "--allow-private",
                    "--param",
                    "kw=ok",
                    "--param",
                    "page=not_an_int",
                    "--param",
                    "active=true",
                    "-s",
                    str(self.state_file),
                ]
            )
        self.assertEqual(rc_bad_int, 1)
        self.assertEqual(len(_MockApiHandler.received), 0)

        out_r = io.StringIO()
        with redirect_stdout(out_r):
            rc_r = main(
                [
                    "api",
                    "run",
                    "query.post",
                    "--allow-write",
                    "--allow-private",
                    "--param",
                    'kw=a"b}c',
                    "--param",
                    "page=2",
                    "--param",
                    "active=true",
                    "-s",
                    str(self.state_file),
                ]
            )
        self.assertEqual(rc_r, EXIT_OK)
        self.assertEqual(_MockApiHandler.received[-1]["method"], "POST")
        self.assertEqual(
            json.loads(_MockApiHandler.received[-1]["body"]),
            {"keyword": 'a"b}c', "page_no": 2, "active": True, "author_id": "42"},
        )

    def test_control_chars_in_vault_cookie_or_ls_fail_closed_with_zero_secret_leak(self) -> None:
        base_url = f"http://127.0.0.1:{self.port}"
        save_storage_state_atomic(
            {
                "cookies": [
                    {
                        "name": "bad_ck",
                        "value": "SECRET_COOKIE_CRLF\r\nX-Injected: 1",
                        "domain": "127.0.0.1",
                        "path": "/",
                        "secure": False,
                        "httpOnly": True,
                        "expires": 0,
                    }
                ],
                "origins": [],
            },
            self.state_file,
        )
        out_b = io.StringIO()
        err_b = io.StringIO()
        with redirect_stdout(out_b), redirect_stderr(err_b):
            rc_ck = main(["api", "get", f"{base_url}/items", "-s", str(self.state_file), "--allow-private"])
        self.assertEqual(rc_ck, 1)
        self.assertEqual(len(_MockApiHandler.received), 0)
        self.assertNotIn("SECRET_COOKIE_CRLF", out_b.getvalue() + err_b.getvalue())

        out_bj = io.StringIO()
        err_bj = io.StringIO()
        with redirect_stdout(out_bj), redirect_stderr(err_bj):
            rc_ck_j = main(["api", "get", f"{base_url}/items", "-s", str(self.state_file), "--allow-private", "--json"])
        self.assertEqual(rc_ck_j, 1)
        self.assertNotIn("SECRET_COOKIE_CRLF", out_bj.getvalue() + err_bj.getvalue())

        # Clean cookies + poisoned localStorage header mapping
        save_storage_state_atomic(
            {
                "cookies": [
                    {
                        "name": "sid",
                        "value": "CLEAN_SID",
                        "domain": "127.0.0.1",
                        "path": "/",
                        "secure": False,
                        "httpOnly": True,
                        "expires": 0,
                    }
                ],
                "origins": [
                    {
                        "origin": base_url,
                        "localStorage": [
                            {"name": "bad_ls", "value": "SECRET_LS_CRLF\r\nX-Injected: 2"}
                        ],
                    }
                ],
            },
            self.state_file,
        )
        out_l = io.StringIO()
        err_l = io.StringIO()
        with redirect_stdout(out_l), redirect_stderr(err_l):
            rc_ls = main(
                [
                    "api",
                    "get",
                    f"{base_url}/items",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "--header-from-ls",
                    "Authorization=Bearer:bad_ls",
                ]
            )
        self.assertEqual(rc_ls, 1)
        self.assertEqual(len(_MockApiHandler.received), 0)
        self.assertNotIn("SECRET_LS_CRLF", out_l.getvalue() + err_l.getvalue())

    def test_idn_host_header_is_idna_encoded_not_custom_header_error(self) -> None:
        def fake_getaddrinfo(host: Any, port: Any, *args: Any, **kwargs: Any) -> List[Any]:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", self.port))]

        for idn_host in ("例子.test", "bücher.test"):
            with self.subTest(host=idn_host):
                _MockApiHandler.received.clear()
                with mock.patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
                    res = execute_direct_request(
                        url=f"http://{idn_host}:{self.port}/items",
                        state_file=self.state_file,
                        allow_private=True,
                    )
                self.assertTrue(res["ok"], res)
                host_hdr = _MockApiHandler.received[-1]["headers"].get("host", "")
                expected = idn_host.encode("idna").decode("ascii")
                self.assertTrue(expected.startswith("xn--"), expected)
                self.assertEqual(host_hdr, f"{expected}:{self.port}")
                self.assertTrue(host_hdr.isascii(), host_hdr)

    def test_text_mode_auth_error_surfaces_skipped_cookie_tag_without_secret(self) -> None:
        base = {"domain": "127.0.0.1", "path": "/", "secure": False, "httpOnly": False, "expires": 0}
        save_storage_state_atomic(
            {
                "cookies": [
                    dict(base, name="sid", value="GOOD_SESSION_VAL"),
                    dict(base, name="wx_sess", value="秘密会话_SECRET_CJK"),
                ],
                "origins": [],
            },
            self.state_file,
        )
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main(
                ["api", "get", f"http://127.0.0.1:{self.port}/unauthorized", "-s", str(self.state_file), "--allow-private"]
            )
        self.assertEqual(rc, EXIT_AUTH_EXPIRED)
        self.assertIn("(skipped=1:non_latin1_value)", err.getvalue())
        self.assertIn("skipped session cookie may explain auth failures", err.getvalue())
        combined = out.getvalue() + err.getvalue()
        for secret in ("秘密会话_SECRET_CJK", "GOOD_SESSION_VAL", "wx_sess"):
            self.assertNotIn(secret, combined)

    def test_dirty_non_latin1_or_invalid_name_cookies_are_skipped_without_secret_leak(self) -> None:
        base_url = f"http://127.0.0.1:{self.port}"
        save_storage_state_atomic(
            {
                "cookies": [
                    {
                        "name": "sid",
                        "value": "GOOD_SESSION_VAL",
                        "domain": "127.0.0.1",
                        "path": "/",
                        "secure": False,
                        "httpOnly": True,
                        "expires": 0,
                    },
                    {
                        "name": "wx_nick",
                        "value": "秘密中文昵称_SECRET_CJK",
                        "domain": "127.0.0.1",
                        "path": "/",
                        "secure": False,
                        "httpOnly": False,
                        "expires": 0,
                    },
                    {
                        "name": "bad name;1",
                        "value": "SECRET_BAD_NAME_VAL",
                        "domain": "127.0.0.1",
                        "path": "/",
                        "secure": False,
                        "httpOnly": False,
                        "expires": 0,
                    },
                ],
                "origins": [],
            },
            self.state_file,
        )
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main(
                [
                    "api",
                    "get",
                    f"{base_url}/items",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "--json",
                ]
            )
        self.assertEqual(rc, EXIT_OK, err.getvalue())
        payload = json.loads(out.getvalue())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["matched_cookies"], 1)
        self.assertEqual(payload["skipped_invalid_cookies"], 2)
        self.assertEqual(
            payload["skipped_cookie_reasons"],
            {"non_latin1_value": 1, "invalid_cookie_name": 1},
        )
        combined = out.getvalue() + err.getvalue()
        self.assertNotIn("秘密中文昵称_SECRET_CJK", combined)
        self.assertNotIn("SECRET_BAD_NAME_VAL", combined)
        self.assertEqual(_MockApiHandler.received[-1]["headers"].get("cookie"), "sid=GOOD_SESSION_VAL")

        # Text output meta line surfaces skipped cookie count & reason without leaking values.
        out_txt = io.StringIO()
        err_txt = io.StringIO()
        with redirect_stdout(out_txt), redirect_stderr(err_txt):
            rc_txt = main(
                [
                    "api",
                    "get",
                    f"{base_url}/items",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "--meta",
                ]
            )
        self.assertEqual(rc_txt, EXIT_OK)
        self.assertIn("cookies=1 (skipped=2:invalid_cookie_name,non_latin1_value)", out_txt.getvalue())
        self.assertNotIn("秘密中文昵称_SECRET_CJK", out_txt.getvalue() + err_txt.getvalue())

        # Shape output (--shape) also surfaces skipped cookie count & reason without leaking values.
        out_shp = io.StringIO()
        err_shp = io.StringIO()
        with redirect_stdout(out_shp), redirect_stderr(err_shp):
            rc_shp = main(
                [
                    "api",
                    "get",
                    f"{base_url}/items",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "--shape",
                ]
            )
        self.assertEqual(rc_shp, EXIT_OK)
        self.assertIn("cookies=1 (skipped=2:invalid_cookie_name,non_latin1_value)", out_shp.getvalue())
        self.assertNotIn("秘密中文昵称_SECRET_CJK", out_shp.getvalue() + err_shp.getvalue())
        self.assertNotIn("SECRET_BAD_NAME_VAL", out_shp.getvalue() + err_shp.getvalue())

        # Negative control: explicitly mapping a skipped non-latin-1 cookie via --header-from-cookie
        # must fail closed instead of silently omitting the auth header.
        out_m = io.StringIO()
        err_m = io.StringIO()
        with redirect_stdout(out_m), redirect_stderr(err_m):
            rc_m = main(
                [
                    "api",
                    "get",
                    f"{base_url}/items",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "--header-from-cookie",
                    "X-Nick=wx_nick",
                ]
            )
        self.assertEqual(rc_m, 1)
        self.assertIn("non_latin1_value", err_m.getvalue())
        self.assertNotIn("秘密中文昵称_SECRET_CJK", out_m.getvalue() + err_m.getvalue())

    def test_malformed_request_parts_classify_target_custom_header_and_cookie_header(self) -> None:
        from sessfork.direct_api import _validate_http_request_parts

        base_url = f"http://127.0.0.1:{self.port}"
        save_storage_state_atomic({"cookies": [], "origins": []}, self.state_file)

        # 1. Non-ASCII URL path -> category=target (redacted)
        out_t = io.StringIO()
        err_t = io.StringIO()
        with redirect_stdout(out_t), redirect_stderr(err_t):
            rc_t = main(
                [
                    "api",
                    "get",
                    f"{base_url}/items/中文路径_SECRET_PATH",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                ]
            )
        self.assertEqual(rc_t, 1)
        self.assertIn("category=target", err_t.getvalue())
        self.assertNotIn("中文路径_SECRET_PATH", out_t.getvalue() + err_t.getvalue())

        # 2. Non-latin-1 custom header value -> category=custom_header (names header, redacts value)
        out_h = io.StringIO()
        err_h = io.StringIO()
        with redirect_stdout(out_h), redirect_stderr(err_h):
            rc_h = main(
                [
                    "api",
                    "get",
                    f"{base_url}/items",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "-H",
                    "X-Custom-Meta: 秘密头值_SECRET_HDR",
                ]
            )
        self.assertEqual(rc_h, 1)
        self.assertIn("category=custom_header", err_h.getvalue())
        self.assertIn("X-Custom-Meta", err_h.getvalue())
        self.assertNotIn("秘密头值_SECRET_HDR", out_h.getvalue() + err_h.getvalue())

        # 3. Direct validator defense-in-depth for category=cookie_header and illegal header name
        with self.assertRaises(DirectApiError) as cm:
            _validate_http_request_parts("/items", {"Cookie": "a=秘密_SECRET_CK"}, "127.0.0.1")
        self.assertIn("category=cookie_header", str(cm.exception))
        self.assertNotIn("秘密_SECRET_CK", str(cm.exception))

        with self.assertRaises(DirectApiError) as cm_name:
            _validate_http_request_parts("/items", {"Bad Header Name": "ok"}, "127.0.0.1")
        self.assertIn("category=custom_header", str(cm_name.exception))
        self.assertIn("Bad Header Name", str(cm_name.exception))

    def test_multi_path_cookie_shadowing_blocks_parent_fallback_and_ignores_dirty_parent(self) -> None:
        from sessfork.direct_api import _build_vault_headers_and_cookies

        # Case 1: More-specific path cookie is dirty (non-latin-1) -> must NOT fall back to parent "/" cookie
        # in Cookie header OR --header-from-cookie.
        state_dirty_specific = {
            "cookies": [
                {
                    "name": "auth",
                    "value": "PARENT_FALLBACK_VAL",
                    "domain": "127.0.0.1",
                    "path": "/",
                    "secure": False,
                    "httpOnly": True,
                    "expires": 0,
                },
                {
                    "name": "auth",
                    "value": "秘密_SPECIFIC_CJK",
                    "domain": "127.0.0.1",
                    "path": "/v1",
                    "secure": False,
                    "httpOnly": True,
                    "expires": 0,
                },
                {
                    "name": "sid",
                    "value": "CLEAN_SID",
                    "domain": "127.0.0.1",
                    "path": "/",
                    "secure": False,
                    "httpOnly": True,
                    "expires": 0,
                },
            ],
            "origins": [],
        }
        headers, count, missing, skipped = _build_vault_headers_and_cookies(
            state_data=state_dirty_specific,
            url="http://127.0.0.1:8080/v1/items",
            header_from_cookie=(),
            header_from_ls=(),
            extra_headers=(),
        )
        self.assertEqual(count, 1)
        self.assertEqual(headers.get("Cookie"), "sid=CLEAN_SID")
        self.assertNotIn("PARENT_FALLBACK_VAL", headers.get("Cookie", ""))
        self.assertEqual(missing, [])
        self.assertEqual(skipped, {"non_latin1_value": 1})

        with self.assertRaises(DirectApiError) as cm_map:
            _build_vault_headers_and_cookies(
                state_data=state_dirty_specific,
                url="http://127.0.0.1:8080/v1/items",
                header_from_cookie=("X-Auth=auth",),
                header_from_ls=(),
                extra_headers=(),
            )
        self.assertIn("non_latin1_value", str(cm_map.exception))
        self.assertNotIn("秘密_SPECIFIC_CJK", str(cm_map.exception))
        self.assertNotIn("PARENT_FALLBACK_VAL", str(cm_map.exception))

        # Case 2: More-specific path cookie is valid -> shadowed dirty parent "/" cookie must NOT
        # inflate skipped_invalid_cookies.
        state_valid_specific = {
            "cookies": [
                {
                    "name": "auth",
                    "value": "秘密_DIRTY_PARENT_CJK",
                    "domain": "127.0.0.1",
                    "path": "/",
                    "secure": False,
                    "httpOnly": True,
                    "expires": 0,
                },
                {
                    "name": "auth",
                    "value": "SPECIFIC_VALID_VAL",
                    "domain": "127.0.0.1",
                    "path": "/v1",
                    "secure": False,
                    "httpOnly": True,
                    "expires": 0,
                },
            ],
            "origins": [],
        }
        headers2, count2, missing2, skipped2 = _build_vault_headers_and_cookies(
            state_data=state_valid_specific,
            url="http://127.0.0.1:8080/v1/items",
            header_from_cookie=("X-Auth=auth",),
            header_from_ls=(),
            extra_headers=(),
        )
        self.assertEqual(count2, 1)
        self.assertEqual(headers2.get("Cookie"), "auth=SPECIFIC_VALID_VAL")
        self.assertEqual(headers2.get("X-Auth"), "SPECIFIC_VALID_VAL")
        self.assertEqual(missing2, [])
        self.assertEqual(skipped2, {})

    def test_ipv6_literal_host_header_is_bracketed(self) -> None:
        from urllib.parse import urlparse as _urlparse

        save_storage_state_atomic({"cookies": [], "origins": []}, self.state_file)
        seen_hosts: list[str] = []

        class _FakeResp:
            status = 200

            def __init__(self):
                self._buf = io.BytesIO(b'{"ok":true}')

            def getheaders(self):
                return [("Content-Type", "application/json")]

            def getheader(self, name: str, default: Any = None) -> Any:
                for k, v in self.getheaders():
                    if k.lower() == name.lower():
                        return v
                return default

            def read(self, n: int = -1) -> bytes:
                return self._buf.read(n)

        class _FakeConn:
            def __init__(self, host, port, resolved_ip, timeout=15.0, context=None):
                pass

            def request(self, method, target, body=None, headers=None):
                seen_hosts.append((headers or {}).get("Host", ""))

            def getresponse(self):
                return _FakeResp()

            def close(self):
                pass

        for target_url, expected_host in (
            ("http://[::1]:8080/items", "[::1]:8080"),
            ("http://[::1]/items", "[::1]"),
        ):
            parsed = _urlparse(target_url)
            resolved = [(socket.AF_INET6, "::1", parsed.port or 80)]
            with mock.patch("sessfork.direct_api.validate_url_and_resolve", return_value=(parsed, resolved)), mock.patch(
                "sessfork.direct_api._PinnedHTTPConnection", _FakeConn
            ):
                res = execute_direct_request(url=target_url, state_file=self.state_file, allow_private=True)
            self.assertTrue(res["ok"])
            self.assertEqual(seen_hosts[-1], expected_host)

    def test_readonly_request_retries_once_on_transient_ssl_eof_and_never_retries_post(self) -> None:
        from urllib.parse import urlparse as _urlparse

        save_storage_state_atomic({"cookies": [], "origins": []}, self.state_file)
        parsed = _urlparse("https://api.example.com/v1/items")
        resolved = [(socket.AF_INET, "93.184.216.34", 443)]

        # Verify OP_IGNORE_UNEXPECTED_EOF is set when supported by OpenSSL
        ctx = _create_ssl_context()
        expected_opt = getattr(ssl, "OP_IGNORE_UNEXPECTED_EOF", 0)
        if expected_opt:
            self.assertTrue(bool(ctx.options & expected_opt))

        attempts = {"count": 0}

        class _FlakyTLSResp:
            status = 200

            def __init__(self):
                self._buf = io.BytesIO(b'{"ok":true}')

            def getheaders(self):
                return [("Content-Type", "application/json")]

            def getheader(self, name: str, default: Any = None) -> Any:
                return "application/json" if name.lower() == "content-type" else default

            def read(self, n: int = -1) -> bytes:
                return self._buf.read(n)

        class _FlakyTLSConn:
            def __init__(self, host, port, resolved_ip, timeout=15.0, context=None):
                pass

            def request(self, method, target, body=None, headers=None):
                attempts["count"] += 1
                if attempts["count"] == 1:
                    raise ssl.SSLEOFError(8, "EOF occurred in violation of protocol")

            def getresponse(self):
                return _FlakyTLSResp()

            def close(self):
                pass

        with mock.patch("sessfork.direct_api.validate_url_and_resolve", return_value=(parsed, resolved)), mock.patch(
            "sessfork.direct_api._PinnedHTTPSConnection", _FlakyTLSConn
        ), mock.patch("sessfork.direct_api.time.sleep"):
            res = execute_direct_request(url="https://api.example.com/v1/items", state_file=self.state_file)
        self.assertTrue(res["ok"])
        self.assertEqual(attempts["count"], 2)

        # Mutating POST must never retry automatically
        attempts["count"] = 0
        with mock.patch("sessfork.direct_api.validate_url_and_resolve", return_value=(parsed, resolved)), mock.patch(
            "sessfork.direct_api._PinnedHTTPSConnection", _FlakyTLSConn
        ), mock.patch("sessfork.direct_api.time.sleep"):
            with self.assertRaises(DirectApiError) as cm:
                execute_direct_request(
                    url="https://api.example.com/v1/items",
                    method="POST",
                    allow_write=True,
                    state_file=self.state_file,
                )
        self.assertEqual(attempts["count"], 1)
        self.assertIn("closed TLS unexpectedly", str(cm.exception))
        self.assertIn("WRITE_STATE_UNKNOWN", str(cm.exception))
        self.assertNotIn("retry or fall back", str(cm.exception))

    def test_plain_http_disconnect_hint_and_empty_recipe_param(self) -> None:
        from urllib.parse import urlparse as _urlparse

        save_storage_state_atomic({"cookies": [], "origins": []}, self.state_file)
        parsed = _urlparse("http://93.184.216.34/items")
        resolved = [(socket.AF_INET, "93.184.216.34", 80)]

        class _ResetConn:
            def __init__(self, host, port, resolved_ip, timeout=15.0):
                pass

            def request(self, method, target, body=None, headers=None):
                raise ConnectionResetError("connection reset by peer")

            def getresponse(self):
                raise AssertionError("unreachable")

            def close(self):
                pass

        with mock.patch("sessfork.direct_api.validate_url_and_resolve", return_value=(parsed, resolved)), mock.patch(
            "sessfork.direct_api._PinnedHTTPConnection", _ResetConn
        ), mock.patch("sessfork.direct_api.time.sleep"):
            with self.assertRaises(DirectApiError) as cm:
                execute_direct_request(url="http://93.184.216.34/items", state_file=self.state_file)
        self.assertIn("closed the connection unexpectedly", str(cm.exception))
        self.assertNotIn("closed TLS unexpectedly", str(cm.exception))

        # Empty `--param kw=` value inside POST --json-body recipe renders cleanly as `""`
        base_url = f"http://127.0.0.1:{self.port}"
        _MockApiHandler.received.clear()
        out_s = io.StringIO()
        with redirect_stdout(out_s):
            rc_s = main(
                [
                    "api",
                    "save",
                    "query.empty",
                    f"{base_url}/items",
                    "-X",
                    "POST",
                    "--allow-write",
                    "--json-body",
                    '{"keyword":"{kw}","page_no":"{page:int}"}',
                    "-s",
                    str(self.state_file),
                ]
            )
        self.assertEqual(rc_s, EXIT_OK)
        out_r = io.StringIO()
        with redirect_stdout(out_r):
            rc_r = main(
                [
                    "api",
                    "run",
                    "query.empty",
                    "--allow-write",
                    "--allow-private",
                    "--param",
                    "kw=",
                    "--param",
                    "page=1",
                    "-s",
                    str(self.state_file),
                ]
            )
        self.assertEqual(rc_r, EXIT_OK)
        self.assertEqual(json.loads(_MockApiHandler.received[-1]["body"]), {"keyword": "", "page_no": 1})

    def test_ssrf_blocks_cgnat_nat64_v4mapped_and_numeric_tld_hosts(self) -> None:
        for ip_addr, host in (
            ("100.64.0.1", "api.example.com"),
            ("100.100.100.200", "100.100.100.200"),
            ("100.100.100.200", "ecs.example.com"),
            ("::ffff:100.100.100.200", "api.example.com"),
            ("::ffff:169.254.169.254", "api.example.com"),
            ("64:ff9b::a9fe:a9fe", "api.example.com"),
            ("64:ff9b::6464:64c8", "api.example.com"),
            ("64:ff9b:1::1", "api.example.com"),
            ("2002:7f00:0001::", "api.example.com"),
            ("192.0.2.1", "api.example.com"),
            ("198.18.0.73", "0177.0.0.1"),
            ("198.18.0.73", "127.1"),
            ("198.18.0.73", "2130706433"),
        ):
            self.assertTrue(
                _ip_is_non_public(ip_addr, host=host),
                f"expected non-public block for ip={ip_addr} host={host}",
            )

        with self.assertRaises(DirectApiError):
            validate_url_and_resolve("http://100.100.100.200/latest/meta-data/", allow_private=False)

        for ip_addr, host in (
            ("93.184.216.34", "api.example.com"),
            ("1.1.1.1", "api.example.com"),
            ("2606:4700:4700::1111", "api.example.com"),
            ("198.18.0.73", "api.github.com"),
        ):
            self.assertFalse(
                _ip_is_non_public(ip_addr, host=host),
                f"expected public allowance for ip={ip_addr} host={host}",
            )

    def test_write_request_never_replays_to_second_ip_after_dispatch_but_allows_preconnect_failover(self) -> None:
        from urllib.parse import urlparse as _urlparse

        save_storage_state_atomic({"cookies": [], "origins": []}, self.state_file)
        parsed = _urlparse("https://api.example.com/v1/orders")
        resolved = [
            (socket.AF_INET, "93.184.216.34", 443),
            (socket.AF_INET, "93.184.216.35", 443),
        ]

        class _OkResp:
            status = 200

            def __init__(self):
                self._buf = io.BytesIO(b'{"ok":true}')

            def getheaders(self):
                return [("Content-Type", "application/json")]

            def getheader(self, name: str, default: Any = None) -> Any:
                return "application/json" if name.lower() == "content-type" else default

            def read(self, n: int = -1) -> bytes:
                return self._buf.read(n)

        # Subcase A: post-connect failure on write request MUST NOT try 2nd IP
        dispatched: list[tuple[str, str, Any]] = []

        class _PostDispatchTimeoutConn:
            def __init__(self, host, port, resolved_ip, timeout=15.0, context=None):
                self.ip = resolved_ip

            def connect(self):
                return None

            def request(self, method, target, body=None, headers=None):
                dispatched.append((self.ip, method, body))

            def getresponse(self):
                if self.ip == "93.184.216.34":
                    raise TimeoutError("read timed out")
                return _OkResp()

            def close(self):
                pass

        for mut_method, json_body in (("POST", '{"qty":1}'), ("DELETE", None)):
            dispatched.clear()
            with mock.patch("sessfork.direct_api.validate_url_and_resolve", return_value=(parsed, resolved)), mock.patch(
                "sessfork.direct_api._PinnedHTTPSConnection", _PostDispatchTimeoutConn
            ), mock.patch("sessfork.direct_api.time.sleep"):
                with self.assertRaisesRegex(DirectApiError, "WRITE_STATE_UNKNOWN"):
                    execute_direct_request(
                        url="https://api.example.com/v1/orders",
                        method=mut_method,
                        allow_write=True,
                        json_body=json_body,
                        state_file=self.state_file,
                    )
            self.assertEqual(len(dispatched), 1, f"{mut_method} replayed to second IP: {dispatched}")
            self.assertEqual(dispatched[0][0], "93.184.216.34")

        # Subcase B: pre-connect TCP failure before dispatch STILL fails over to 2nd IP
        dispatched.clear()

        class _PreConnectRefusedConn:
            def __init__(self, host, port, resolved_ip, timeout=15.0, context=None):
                self.ip = resolved_ip

            def connect(self):
                if self.ip == "93.184.216.34":
                    raise ConnectionRefusedError("connection refused")

            def request(self, method, target, body=None, headers=None):
                dispatched.append((self.ip, method, body))

            def getresponse(self):
                return _OkResp()

            def close(self):
                pass

        with mock.patch("sessfork.direct_api.validate_url_and_resolve", return_value=(parsed, resolved)), mock.patch(
            "sessfork.direct_api._PinnedHTTPSConnection", _PreConnectRefusedConn
        ), mock.patch("sessfork.direct_api.time.sleep"):
            res_post = execute_direct_request(
                url="https://api.example.com/v1/orders",
                method="POST",
                allow_write=True,
                json_body='{"qty":1}',
                state_file=self.state_file,
            )
        self.assertTrue(res_post["ok"])
        self.assertEqual(dispatched, [("93.184.216.35", "POST", b'{"qty":1}')])

        # Subcase C: negative control - read-only GET still fails over on post-connect timeout
        dispatched.clear()
        with mock.patch("sessfork.direct_api.validate_url_and_resolve", return_value=(parsed, resolved)), mock.patch(
            "sessfork.direct_api._PinnedHTTPSConnection", _PostDispatchTimeoutConn
        ), mock.patch("sessfork.direct_api.time.sleep"):
            res_get = execute_direct_request(
                url="https://api.example.com/v1/orders",
                method="GET",
                state_file=self.state_file,
            )
        self.assertTrue(res_get["ok"])
        self.assertEqual([item[0] for item in dispatched], ["93.184.216.34", "93.184.216.35"])


class ActionProofTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_file = self.root / "state.json"
        _MockApiHandler.received.clear()
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockApiHandler)
        self.port = int(self.srv.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()
        save_storage_state_atomic(
            {
                "cookies": [
                    {
                        "name": "sid",
                        "value": "SECRET_SID_PROOF_VAL",
                        "domain": "127.0.0.1",
                        "path": "/",
                        "secure": False,
                        "httpOnly": True,
                        "expires": 0,
                    },
                ],
                "origins": [
                    {
                        "origin": self.base_url,
                        "localStorage": [
                            {"name": "jwt", "value": "SECRET_JWT_PROOF_VAL"},
                        ],
                    }
                ],
            },
            self.state_file,
        )

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.thread.join(timeout=3)
        self._tmp.cleanup()

    def test_expect_parser_accepts_valid_and_rejects_invalid_expressions_fail_closed(self) -> None:
        valid = [
            "status=200",
            "status==200",
            "status!=404",
            "status>=200",
            "status<=299",
            "status>199",
            "status<300",
            "status=2xx",
            "status!=5xx",
            "json:ok=true",
            "json:flag=false",
            "json:data.id=123",
            "json:data.score>=9.5",
            "json:items.length>=1",
            "json:items.0.id=101",
            "json:error=null",
            "json:user.name!=null",
            "json:state=saved",
            'json:code="+1000"',
            "json:version=1.2.3",
            'json:items.1.title="Beta Row"',
            'json:empty=""',
            'json:formula="=false"',
            "contains:Alpha",
            "not-contains:FATAL",
        ]
        for expr in valid:
            with self.subTest(valid=expr):
                spec = parse_expect_expression(expr)
                self.assertEqual(spec.expr, expr)

        invalid = [
            "",
            "   ",
            "foo=bar",
            "status",
            "status:200",
            "status=99",
            "status=600",
            "status=20x",
            "status>=2xx",
            "status=abc",
            "json:",
            "json:ok",
            "json:=true",
            "json:.ok=true",
            "json:ok.=true",
            "json:a..b=1",
            "json:ok=",
            "json:ok===true",
            "json:ok!==false",
            "json:ok=>true",
            "json:ok=<true",
            "json:ok=!true",
            "json:ok!=<1",
            "json:ok!=>1",
            "json:ok>=true",
            "json:amount!=NaN",
            "json:amount!=+1000",
            "json:amount!=1000.",
            "json:amount!=1e+",
            "json:amount!=.125",
            "json:amount=Infinity",
            "json:amount!=-Infinity",
            "json:error>=null",
            "json:state>=saved",
            'json:title="unterminated',
            "json:obj={}",
            "json:arr=[]",
            "contains:",
            "not-contains:",
            "contains:line1\nline2",
            "contains:" + ("a" * 600),
        ]
        for bad in invalid:
            with self.subTest(invalid=bad):
                with self.assertRaises(DirectApiError):
                    parse_expect_expression(bad)

        # CLI must fail closed BEFORE sending any network request on invalid --expect (including !==)
        for bad_cli_expr in ("status>=2xx", "json:flag!==false"):
            with self.subTest(bad_cli_expr=bad_cli_expr):
                err = io.StringIO()
                out = io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    rc = main(
                        [
                            "api",
                            "get",
                            f"{self.base_url}/proof-sample",
                            "-s",
                            str(self.state_file),
                            "--allow-private",
                            "--expect",
                            bad_cli_expr,
                        ]
                    )
                self.assertEqual(rc, 1)
                self.assertEqual(len(_MockApiHandler.received), 0)
                self.assertIn("Invalid --expect", err.getvalue())

    def test_expect_all_passing_and_proof_out_receipt_schema_and_zero_secrets(self) -> None:
        import hashlib

        proof_path = self.root / "receipts" / "proof.json"
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main(
                [
                    "api",
                    "get",
                    f"{self.base_url}/proof-sample?page=1&token=QUERY_SECRET_123&api_key=KEY_SECRET_456",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "--header-from-ls",
                    "Authorization=Bearer:jwt",
                    "--expect",
                    "status=200",
                    "--expect",
                    "status!=404",
                    "--expect",
                    "status>=200",
                    "--expect",
                    "status=2xx",
                    "--expect",
                    "json:ok=true",
                    "--expect",
                    "json:data.id=123",
                    "--expect",
                    "json:data.score>=9.5",
                    "--expect",
                    "json:data.meta.length=2",
                    "--expect",
                    "json:items.length>=2",
                    "--expect",
                    "json:items.0.id=101",
                    "--expect",
                    "json:items.0.title.length=5",
                    "--expect",
                    "json:error=null",
                    "--expect",
                    "json:user.name!=null",
                    "--expect",
                    "json:state=saved",
                    "--expect",
                    'json:empty=""',
                    "--expect",
                    "contains:Alpha",
                    "--expect",
                    "not-contains:FATAL",
                    "--pick",
                    "state",
                    "--proof-out",
                    str(proof_path),
                    "--json",
                ]
            )
        self.assertEqual(rc, EXIT_OK, err.getvalue())
        self.assertEqual(stat.S_IMODE(os.lstat(proof_path).st_mode), 0o600)

        cli_payload = json.loads(out.getvalue())
        receipt = json.loads(proof_path.read_text(encoding="utf-8"))
        self.assertEqual(cli_payload["action_proof"], receipt)
        self.assertEqual(receipt["schema"], ACTION_PROOF_SCHEMA)
        self.assertRegex(receipt["checked_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertEqual(receipt["method"], "GET")
        self.assertEqual(receipt["status"], 200)
        self.assertTrue(receipt["passed"])
        self.assertEqual(len(receipt["checks"]), 17)
        self.assertTrue(all(c["passed"] for c in receipt["checks"]))
        self.assertTrue(all(len(c["detail"]) <= 160 for c in receipt["checks"]))

        # Verify exact body SHA-256 and byte length
        expected_body = json.dumps(
            {
                "ok": True,
                "error": None,
                "count": 0,
                "flag": False,
                "empty": "",
                "state": "saved",
                "data": {"id": 123, "score": 9.5, "meta": {"workspace": "demo", "revision": 8}},
                "user": {"name": "alice", "secret_token": "SECRET_BODY_TOKEN_999"},
                "items": [{"id": 101, "title": "Alpha"}, {"id": 102, "title": "Beta Row"}],
            },
            separators=(",", ":"),
        ).encode("utf-8")
        self.assertEqual(receipt["body_bytes"], len(expected_body))
        self.assertEqual(receipt["body_sha256"], hashlib.sha256(expected_body).hexdigest())

        # URL redaction + zero secrets anywhere in receipt, stdout, or stderr
        self.assertIn("page=1", receipt["url"])
        combined_safe = proof_path.read_text(encoding="utf-8") + out.getvalue() + err.getvalue()
        for secret in (
            "QUERY_SECRET_123",
            "KEY_SECRET_456",
            "SECRET_SID_PROOF_VAL",
            "SECRET_JWT_PROOF_VAL",
            "SECRET_BODY_TOKEN_999",
        ):
            self.assertNotIn(secret, combined_safe)

    def test_expect_strict_types_missing_paths_and_zero_secret_on_failure(self) -> None:
        proof_path = self.root / "fail_proof.json"
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main(
                [
                    "api",
                    "get",
                    f"{self.base_url}/proof-sample",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "--expect",
                    "json:ok=1",
                    "--expect",
                    "json:count=false",
                    "--expect",
                    "json:ok>=0",
                    "--expect",
                    "json:missing=null",
                    "--expect",
                    "json:missing!=null",
                    "--expect",
                    "json:user.secret_token=wrong",
                    "--expect",
                    "json:items.99.id=1",
                    "--expect",
                    "contains:NOT_PRESENT",
                    "--expect",
                    "not-contains:Alpha",
                    "--proof-out",
                    str(proof_path),
                    "--json",
                ]
            )
        self.assertEqual(rc, EXIT_EXPECTATION_FAILED)
        cli_payload = json.loads(out.getvalue())
        self.assertFalse(cli_payload["ok"])
        self.assertEqual(cli_payload["exit_code"], EXIT_EXPECTATION_FAILED)
        receipt = json.loads(proof_path.read_text(encoding="utf-8"))
        self.assertFalse(receipt["passed"])
        self.assertEqual(len(receipt["checks"]), 9)
        self.assertTrue(all(not c["passed"] for c in receipt["checks"]))
        # Must NEVER echo actual response secret token on failure!
        combined = proof_path.read_text(encoding="utf-8") + out.getvalue() + err.getvalue()
        self.assertNotIn("SECRET_BODY_TOKEN_999", combined)
        self.assertNotIn("SECRET_SID_PROOF_VAL", combined)

    def _check_body_proof(self, body, expr, passed, *, content_type="application/json", status=200):
        class Reply(_MockApiHandler):
            def do_GET(self):
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.srv.RequestHandlerClass = Reply
        receipt = self.root / "body-proof.json"
        out = io.StringIO()
        with redirect_stdout(out):
            rc = main([
                "api", "get", self.base_url, "-s", str(self.state_file), "--allow-private",
                "--expect", expr, "--proof-out", str(receipt), "--json",
            ])
        proof = json.loads(receipt.read_text(encoding="utf-8"))
        self.assertEqual(json.loads(out.getvalue())["action_proof"], proof)
        self.assertEqual(rc, EXIT_OK if passed else EXIT_EXPECTATION_FAILED)
        self.assertIs(proof["passed"], passed)
        self.assertIs(proof["checks"][0]["passed"], passed)
        return json.loads(out.getvalue())

    def test_json_proof_does_not_reinterpret_utf8_as_a_legacy_charset(self) -> None:
        body = '{"state":"失败","ok":true}'.encode()
        for mime in ("application/json", "application/problem+json", "application/x-json",
                     "text/plain", "application/octet-stream"):
            ctype = mime + "; charset=ISO-8859-1"
            for expr in ("not-contains:失败", "json:state!=失败", "status=200"):
                with self.subTest(mime=mime, expr=expr):
                    result = self._check_body_proof(body, expr, expr == "status=200", content_type=ctype)
                    if expr == "status=200":
                        self.assertEqual(result["data"]["state"], "失败")
        self._check_body_proof(body, "json:ok=true", True,
                               content_type='application/json; profile="urn:example:charset:v1"')
        self._check_body_proof(body, "contains:失败", True,
                               content_type='text/plain; profile="urn:example:charset:v1"')
        self._check_body_proof("[提示]提交失败".encode("gbk"), "contains:失败", True,
                               content_type="text/plain; charset=gbk")
        self._check_body_proof(b'{"state":"bad\xff"}', "not-contains:失败", False,
                               content_type="application/json; charset=ISO-8859-1")

    def test_expect_body_requires_available_decodable_content(self) -> None:
        for charset in ("utf-8", "gbk"):
            with self.subTest(charset=charset):
                body = "提交失败".encode(charset)
                ctype = f'text/plain; Charset="{charset}"'
                self._check_body_proof(body, "not-contains:失败", False, content_type=ctype)
                self._check_body_proof(body, "contains:失败", True, content_type=ctype)
        for charset in ("utf-8", "no-such-encoding"):
            with self.subTest(malformed=charset):
                self._check_body_proof(b"bad\xff", "not-contains:ERR", False,
                                       content_type="text/plain; charset=" + charset)
        for status in (200, 204, 304):
            with self.subTest(status=status):
                self._check_body_proof(b"", "not-contains:ERR", False, status=status)
                self._check_body_proof(b"", f"status={status}", True, status=status)

    def test_expect_numbers_compare_exact_json_values(self) -> None:
        for number, check, passed in (
            ("1000", "!=1e3", False), ("1.0E+3", "=1000", True),
            ('"1e3"', '="1e3"', True), ('"1e3"', "=1e3", False),
            ("1000000000000000.01", "=1000000000000000.02", False),
            ("1000000000000000.01", "<1000000000000000.02", True),
            ("1.25e-4", "=0.000125", True), ("9" * 310, ">0", True),
            ("1e309", ">0", False), ("-1e309", "!=0", False),
            ("NaN", "!=0", False), ("Infinity", ">0", False), ("-Infinity", "!=0", False),
        ):
            with self.subTest(number=number, check=check):
                self._check_body_proof(('{"amount":' + number + '}').encode(), "json:amount" + check, passed)

    def test_expect_comparison_examples_are_shell_quoted(self) -> None:
        readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
        self.assertIn("--expect 'json:data.items.length>=1'", readme)
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit):
            main(["api", "get", "--help"])
        self.assertIn("'json:items.length>=1'", out.getvalue())

    def test_expect_plain_text_body_and_non_json_fail_closed(self) -> None:
        out_ok = io.StringIO()
        with redirect_stdout(out_ok):
            rc_ok = main(
                [
                    "api",
                    "get",
                    f"{self.base_url}/plain-text",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "--expect",
                    "status=200",
                    "--expect",
                    "contains:workspace=demo",
                    "--expect",
                    "not-contains:ERROR",
                ]
            )
        self.assertEqual(rc_ok, EXIT_OK)
        self.assertIn("workspace=demo", out_ok.getvalue())

        err_nonjson = io.StringIO()
        with redirect_stderr(err_nonjson):
            rc_fail = main(
                [
                    "api",
                    "get",
                    f"{self.base_url}/plain-text",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "--expect",
                    "json:ok=true",
                ]
            )
        self.assertEqual(rc_fail, EXIT_EXPECTATION_FAILED)
        self.assertIn("not valid JSON", err_nonjson.getvalue())

    def test_expect_http_404_auth_and_waf_fail_closed_semantics(self) -> None:
        # Explicit status=404 succeeds on 404
        out_404 = io.StringIO()
        with redirect_stdout(out_404):
            rc_404_ok = main(
                [
                    "api",
                    "get",
                    f"{self.base_url}/missing-endpoint",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "--expect",
                    "status=404",
                    "--json",
                ]
            )
        self.assertEqual(rc_404_ok, EXIT_OK)
        self.assertTrue(json.loads(out_404.getvalue())["action_proof"]["passed"])

        # Without explicit status check, 404 MUST NOT pass vacuous not-contains
        out_404_vac = io.StringIO()
        with redirect_stdout(out_404_vac):
            rc_404_fail = main(
                [
                    "api",
                    "get",
                    f"{self.base_url}/missing-endpoint",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "--expect",
                    "not-contains:BOOM",
                    "--json",
                ]
            )
        self.assertEqual(rc_404_fail, EXIT_EXPECTATION_FAILED)
        self.assertFalse(json.loads(out_404_vac.getvalue())["action_proof"]["passed"])

        # 200 HTML login wall MUST preserve EXIT_AUTH_EXPIRED and fail closed even with status=200
        proof_login = self.root / "login_proof.json"
        out_login = io.StringIO()
        with redirect_stdout(out_login):
            rc_login = main(
                [
                    "api",
                    "get",
                    f"{self.base_url}/login-html",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "--expect",
                    "status=200",
                    "--proof-out",
                    str(proof_login),
                    "--json",
                ]
            )
        self.assertEqual(rc_login, EXIT_AUTH_EXPIRED)
        self.assertFalse(json.loads(proof_login.read_text(encoding="utf-8"))["passed"])

        # WAF challenge MUST preserve EXIT_WAF_FALLBACK and fail closed
        out_waf = io.StringIO()
        with redirect_stdout(out_waf):
            rc_waf = main(
                [
                    "api",
                    "get",
                    f"{self.base_url}/waf",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "--expect",
                    "not-contains:BOOM",
                    "--json",
                ]
            )
        self.assertEqual(rc_waf, EXIT_WAF_FALLBACK)
        self.assertFalse(json.loads(out_waf.getvalue())["action_proof"]["passed"])

    def test_proof_out_rejects_symlinks_and_directories_before_dispatch(self) -> None:
        victim = self.root / "victim.txt"
        victim.write_text("KEEP_INTACT", encoding="utf-8")
        sym_file = self.root / "proof_sym.json"
        os.symlink(victim, sym_file)

        dangling_sym = self.root / "dangling_sym.json"
        os.symlink(self.root / "nonexistent_target.json", dangling_sym)

        real_dir = self.root / "real_dir"
        real_dir.mkdir()
        existing_sub = real_dir / "existing_sub"
        existing_sub.mkdir()
        sym_dir = self.root / "sym_dir"
        os.symlink(real_dir, sym_dir)

        for bad_target in (
            sym_file,
            dangling_sym,
            sym_dir / "proof.json",
            sym_dir / "existing_sub" / "proof.json",
            sym_dir / "nested" / "proof.json",
            real_dir,
        ):
            with self.subTest(bad_target=str(bad_target)):
                err = io.StringIO()
                with redirect_stderr(err):
                    rc = main(
                        [
                            "api",
                            "get",
                            f"{self.base_url}/proof-sample",
                            "-s",
                            str(self.state_file),
                            "--allow-private",
                            "--expect",
                            "status=200",
                            "--proof-out",
                            str(bad_target),
                        ]
                    )
                self.assertEqual(rc, 1)
                self.assertEqual(len(_MockApiHandler.received), 0)
        with self.assertRaises(DirectApiError):
            write_action_proof_0600(
                {"schema": ACTION_PROOF_SCHEMA, "passed": True, "checks": []},
                sym_dir / "existing_sub" / "proof.json",
            )
        self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP_INTACT")
        self.assertFalse((self.root / "nonexistent_target.json").exists())
        self.assertFalse((existing_sub / "proof.json").exists())
        self.assertFalse((real_dir / "nested").exists())

        # Overwriting an existing looser-permission file tightens mode to 0600 and truncates cleanly
        existing = self.root / "existing_proof.json"
        existing.write_text("X" * 4096, encoding="utf-8")
        os.chmod(existing, 0o644)
        out_ov = io.StringIO()
        with redirect_stdout(out_ov):
            rc_ov = main(
                [
                    "api",
                    "get",
                    f"{self.base_url}/root-list",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "--expect",
                    "json:length=2",
                    "--expect",
                    "json:0.id=1",
                    "--expect",
                    "json:1.tag=second",
                    "--proof-out",
                    str(existing),
                ]
            )
        self.assertEqual(rc_ov, EXIT_OK)
        self.assertEqual(stat.S_IMODE(os.lstat(existing).st_mode), 0o600)
        ov_receipt = json.loads(existing.read_text(encoding="utf-8"))
        self.assertTrue(ov_receipt["passed"])
        self.assertEqual(len(ov_receipt["checks"]), 3)

    def test_backward_compatibility_without_expect_or_proof_out(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            rc = main(
                [
                    "api",
                    "get",
                    f"{self.base_url}/proof-sample",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "--pick",
                    "state",
                    "--json",
                ]
            )
        self.assertEqual(rc, EXIT_OK)
        payload = json.loads(out.getvalue())
        self.assertNotIn("action_proof", payload)
        self.assertNotIn("proof_out", payload)
        self.assertEqual(payload["data"], {"state": "saved"})

        # --proof-out without --expect writes receipt cleanly with checks=[]
        solo_proof = self.root / "solo_proof.json"
        out_solo = io.StringIO()
        with redirect_stdout(out_solo):
            rc_solo = main(
                [
                    "api",
                    "get",
                    f"{self.base_url}/proof-sample",
                    "-s",
                    str(self.state_file),
                    "--allow-private",
                    "--proof-out",
                    str(solo_proof),
                ]
            )
        self.assertEqual(rc_solo, EXIT_OK)
        receipt = json.loads(solo_proof.read_text(encoding="utf-8"))
        self.assertEqual(receipt["schema"], ACTION_PROOF_SCHEMA)
        self.assertTrue(receipt["passed"])
        self.assertEqual(receipt["checks"], [])
        self.assertEqual(stat.S_IMODE(os.lstat(solo_proof).st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
