"""Unit and loopback HTTP integration tests for `vendors.py` and CLI vendor presets/imports."""

from __future__ import annotations

import errno
import http.client
import io
import json
import os
import socket
import stat
import tempfile
import threading
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, Tuple
from unittest import mock
from urllib.parse import parse_qs, urlparse

from sessfork import cli
from sessfork.chrome import BrowserProfileError
from sessfork.profiles import (
    create_or_update_profile,
    delete_profile,
    load_profile,
    profile_config_path,
    profile_dir,
)
from sessfork.vendors import (
    ADSPOWER_DEFAULT_PORT,
    SUPPORTED_CREATE_PRESETS,
    build_adspower_launcher,
    build_bitbrowser_launcher,
    build_moltskin_chromium_launcher,
    build_shardbrowser_launcher,
    detect_fingerprint_chromium_executable,
    detect_moltskin_chromium_executable,
    discover_adspower_endpoint,
    discover_and_import_vendors,
    generate_fingerprint_seed,
    rotate_profile_seed,
    slugify_vendor_profile_name,
)

HTTP_SCHEME = "http"
WS_SCHEME = "ws"


@contextmanager
def _run_loopback_mock_server(
    handler_fn: Callable[[str, str, Dict[str, str], bytes], Tuple[int, Any]],
) -> Iterator[int]:
    class _Handler(BaseHTTPRequestHandler):
        def _dispatch(self, method: str) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            raw_body = self.rfile.read(length) if length > 0 else b""
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            status, payload = handler_fn(method, self.path, hdrs, raw_body)
            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    try:
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    except PermissionError:
        virtual_port = 59123
        orig_connect = http.client.HTTPConnection.connect
        active_threads = []

        class _DummyServer:
            server_name = "127.0.0.1"
            server_port = virtual_port

        def _socketpair_connect(conn_self: http.client.HTTPConnection) -> None:
            if conn_self.host == "127.0.0.1" and conn_self.port == virtual_port:
                cli_sock, srv_sock = socket.socketpair()
                if conn_self.timeout is not None:
                    cli_sock.settimeout(conn_self.timeout)
                conn_self.sock = cli_sock

                def _serve_one() -> None:
                    try:
                        _Handler(srv_sock, ("127.0.0.1", 0), _DummyServer())  # type: ignore[arg-type]
                    finally:
                        try:
                            srv_sock.close()
                        except OSError:
                            pass

                t = threading.Thread(target=_serve_one, daemon=True)
                t.start()
                active_threads.append(t)
            else:
                orig_connect(conn_self)

        with mock.patch.object(http.client.HTTPConnection, "connect", _socketpair_connect):
            try:
                yield virtual_port
            finally:
                for t in active_threads:
                    t.join(timeout=1.0)
        return

    port = int(srv.server_address[1])
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        yield port
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2.0)


class VendorDiscoveryAndPresetsTests(unittest.TestCase):
    def test_fingerprint_chromium_preset_cli_create_and_seed_rotation_with_wipe(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_fp_preset_") as tmp:
            tmp_p = Path(tmp)
            root_state = tmp_p / "state.json"
            profiles_dir = tmp_p / "profiles"
            fake_bin = tmp_p / "fake-fingerprint-chromium"
            fake_bin.write_text("binary", encoding="utf-8")

            out = io.StringIO()
            with redirect_stdout(out):
                rc = cli.main(
                    [
                        "profile",
                        "create",
                        "shop-us",
                        "--preset",
                        "fingerprint-chromium",
                        "--executable",
                        str(fake_bin),
                        "--seed",
                        "1234567",
                        "--timezone",
                        "America/Los_Angeles",
                        "--locale",
                        "en-US",
                        "--accept-language",
                        "en-US,en;q=0.9",
                        "--no-require-proxy",
                        "--state-file",
                        str(root_state),
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            created = json.loads(out.getvalue())
            self.assertTrue(created["ok"])
            self.assertEqual(created["profile"]["vendor"], "fingerprint-chromium")
            self.assertEqual(created["profile"]["launcher_driver"], "spawn")
            self.assertEqual(created["profile"]["launcher_seed"], 1234567)
            self.assertEqual(created["profile"]["emulation"], "passthrough")

            cfg_path = profile_config_path("shop-us", profiles_dir)
            self.assertEqual(stat.S_IMODE(os.lstat(cfg_path).st_mode), 0o600)
            raw_cfg = load_profile("shop-us", profiles_dir)
            self.assertEqual(raw_cfg["emulation"], "passthrough")
            self.assertEqual(raw_cfg["launcher"]["driver"], "spawn")
            self.assertEqual(raw_cfg["launcher"]["seed"], 1234567)
            args_list = raw_cfg["launcher"]["args"]
            self.assertIn("--headless=new", args_list)
            self.assertIn("--fingerprint={seed}", args_list)
            self.assertIn("--fingerprint-brand=Chrome", args_list)
            self.assertIn("--timezone={timezone}", args_list)
            self.assertIn("--lang={locale}", args_list)
            self.assertIn("--accept-lang={accept_language}", args_list)
            self.assertIn("--disable-non-proxied-udp", args_list)
            self.assertIn("--use-mock-keychain", args_list)
            self.assertIn("--password-store=basic", args_list)
            self.assertIn("--user-data-dir={user_data_dir}", args_list)

            # Create dummy cached files + Chromium's own top-level lock/version sentinel symlinks
            # inside user-data/ and verify rotate-seed wipes them cleanly without following targets.
            pdir = profile_dir("shop-us", profiles_dir)
            udir = pdir / "user-data"
            (udir / "Default").mkdir(parents=True, exist_ok=True)
            stale_cookie = udir / "Default" / "Cookies"
            stale_cookie.write_text("old_seed_correlation_data", encoding="utf-8")
            sentinel_target = tmp_p / "sentinel_target_keep.txt"
            sentinel_target.write_text("must_keep", encoding="utf-8")
            for sentinel_name in (
                "RunningChromeVersion",
                "SingletonLock",
                "SingletonCookie",
                "SingletonSocket",
            ):
                os.symlink(sentinel_target, udir / sentinel_name)

            rot_out = io.StringIO()
            with redirect_stdout(rot_out):
                rc = cli.main(
                    [
                        "profile",
                        "rotate-seed",
                        "shop-us",
                        "--seed",
                        "7654321",
                        "--state-file",
                        str(root_state),
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            rot_json = json.loads(rot_out.getvalue())
            self.assertEqual(rot_json["old_seed"], 1234567)
            self.assertEqual(rot_json["new_seed"], 7654321)
            self.assertTrue(rot_json["wiped_user_data"])
            self.assertFalse(stale_cookie.exists())
            self.assertEqual(sentinel_target.read_text(encoding="utf-8"), "must_keep")
            self.assertTrue(udir.is_dir())
            self.assertEqual(stat.S_IMODE(os.lstat(udir).st_mode), 0o700)
            self.assertEqual(load_profile("shop-us", profiles_dir)["launcher"]["seed"], 7654321)

            # delete_profile also tolerates Chromium's top-level sentinel symlinks in user-data/.
            os.symlink("148.0.7778.215:1", udir / "RunningChromeVersion")
            os.symlink("host-1234", udir / "SingletonLock")
            # Symlink inside user-data/ MUST fail closed without deleting target.
            outside_target = tmp_p / "outside_keep.txt"
            outside_target.write_text("untouched", encoding="utf-8")
            os.symlink(outside_target, udir / "evil_link")
            with self.assertRaises(BrowserProfileError):
                rotate_profile_seed("shop-us", profiles_dir=profiles_dir, new_seed=999999)
            with self.assertRaises(BrowserProfileError):
                delete_profile("shop-us", profiles_dir=profiles_dir)
            self.assertEqual(outside_target.read_text(encoding="utf-8"), "untouched")
            (udir / "evil_link").unlink()
            # Nested sentinel name inside subdirectory MUST still be rejected fail-closed.
            (udir / "Default").mkdir(parents=True, exist_ok=True)
            os.symlink(outside_target, udir / "Default" / "SingletonLock")
            with self.assertRaises(BrowserProfileError):
                rotate_profile_seed("shop-us", profiles_dir=profiles_dir, new_seed=888888)
            (udir / "Default" / "SingletonLock").unlink()
            self.assertTrue(delete_profile("shop-us", profiles_dir=profiles_dir))

    def test_detect_fingerprint_chromium_darwin_uses_real_home_and_respects_sessfork_home(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_fp_detect_") as tmp:
            tmp_p = Path(tmp)
            real_home = tmp_p / "real_home"
            sandbox_home = tmp_p / "sandbox_home"
            exe = real_home / "Applications" / "Ungoogled Chromium.app" / "Contents" / "MacOS" / "Chromium"
            exe.parent.mkdir(parents=True, exist_ok=True)
            exe.write_text("#!/bin/sh\n", encoding="utf-8")

            with mock.patch("sessfork.vendors.sys.platform", "darwin"), mock.patch(
                "sessfork.vendors.real_user_home", return_value=real_home
            ), mock.patch("sessfork.vendors.Path.home", return_value=sandbox_home), mock.patch.dict(
                os.environ, {}, clear=False
            ):
                os.environ.pop("SESSFORK_FINGERPRINT_CHROMIUM_PATH", None)
                os.environ.pop("SESSFORK_HOME", None)
                with mock.patch("sessfork.vendors.Path.is_file", autospec=True) as mock_is_file:
                    def _only_under_real(p: Path) -> bool:
                        if str(p).startswith("/Applications/"):
                            return False
                        return Path.exists(p) and not p.is_dir()
                    mock_is_file.side_effect = _only_under_real
                    self.assertEqual(detect_fingerprint_chromium_executable(), str(exe))

            # When SESSFORK_HOME isolates the environment, real_user_home returns sandbox_home
            # and must NOT fall back to sandbox-unrelated Path.home().
            with mock.patch("sessfork.vendors.sys.platform", "darwin"), mock.patch(
                "sessfork.vendors.real_user_home", return_value=sandbox_home
            ), mock.patch("sessfork.vendors.Path.home", return_value=real_home), mock.patch.dict(
                os.environ, {"SESSFORK_HOME": str(sandbox_home)}, clear=False
            ), mock.patch("sessfork.vendors.shutil.which", return_value=None):
                os.environ.pop("SESSFORK_FINGERPRINT_CHROMIUM_PATH", None)
                with mock.patch("sessfork.vendors.Path.is_file", autospec=True) as mock_is_file:
                    def _no_sys_apps(p: Path) -> bool:
                        if str(p).startswith("/Applications/"):
                            return False
                        return Path.exists(p) and not p.is_dir()
                    mock_is_file.side_effect = _no_sys_apps
                    with self.assertRaises(BrowserProfileError):
                        detect_fingerprint_chromium_executable()

    def test_bitbrowser_loopback_discovery_collision_safe_slugs_and_redaction(self) -> None:
        bit_token = "BIT_TOP_SECRET_KEY_54345"

        def handle_bit(
            method: str, path: str, hdrs: Dict[str, str], body: bytes
        ) -> Tuple[int, Any]:
            if hdrs.get("x-api-key") != bit_token:
                return 401, {"success": False, "msg": "unauthorized"}
            if method == "POST" and path == "/browser/list":
                req = json.loads(body.decode("utf-8") or "{}")
                if req.get("page", 0) == 0:
                    return 200, {
                        "success": True,
                        "data": {
                            "totalNum": 2,
                            "list": [
                                {"id": "bb9900a1", "name": "Amazon Store"},
                                {"id": "bb9900b2", "name": "Amazon Store"},
                            ],
                        },
                    }
                return 200, {"success": True, "data": {"totalNum": 2, "list": []}}
            return 404, {"success": False}

        with tempfile.TemporaryDirectory(prefix="sf_bit_") as tmp, _run_loopback_mock_server(
            handle_bit
        ) as port:
            root_state = Path(tmp) / "state.json"
            profiles_dir = Path(tmp) / "profiles"

            out = io.StringIO()
            with redirect_stdout(out):
                rc = cli.main(
                    [
                        "profile",
                        "import",
                        "--vendor",
                        "bitbrowser",
                        "--port",
                        str(port),
                        "--token",
                        bit_token,
                        "--state-file",
                        str(root_state),
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            stdout_text = out.getvalue()
            self.assertNotIn(bit_token, stdout_text)
            report = json.loads(stdout_text)
            self.assertEqual(report["detected_vendors"], ["bitbrowser"])
            self.assertEqual(report["imported_count"], 2)

            names = [p["name"] for p in report["profiles"]]
            self.assertEqual(len(set(names)), 2)
            for item in report["profiles"]:
                self.assertEqual(item["vendor"], "bitbrowser")
                self.assertEqual(item["launcher_driver"], "http")
                self.assertTrue(item["has_launcher_auth"])
                self.assertEqual(item["emulation"], "passthrough")
                self.assertFalse(item["require_proxy"])

            cfg0 = load_profile(names[0], profiles_dir)
            self.assertEqual(cfg0["launcher"]["wsPointer"], "/data/ws")
            self.assertEqual(
                cfg0["launcher"]["start"]["url"],
                f"{HTTP_SCHEME}://127.0.0.1:{port}/browser/open",
            )
            self.assertEqual(
                cfg0["launcher"]["stop"]["url"],
                f"{HTTP_SCHEME}://127.0.0.1:{port}/browser/close",
            )
            self.assertEqual(
                cfg0["launcher"]["start"]["headers"]["x-api-key"],
                bit_token,
            )

    def test_adspower_local_api_file_discovery_normalizes_local_adspower_net(self) -> None:
        ads_key = "ADS_DYNAMIC_LOCAL_KEY_50325"

        def handle_ads(
            method: str, path: str, hdrs: Dict[str, str], _body: bytes
        ) -> Tuple[int, Any]:
            if hdrs.get("authorization") != f"Bearer {ads_key}":
                return 403, {"code": -1, "msg": "invalid api key"}
            parsed = urlparse(path)
            if method == "GET" and parsed.path == "/status":
                return 200, {"code": 0, "msg": "success"}
            if method == "GET" and parsed.path == "/api/v1/user/list":
                qs = parse_qs(parsed.query)
                if qs.get("page") == ["1"]:
                    return 200, {
                        "code": 0,
                        "data": {
                            "list": [
                                {"user_id": "k9x8m7", "name": "TikTok UK #1"},
                            ]
                        },
                    }
                return 200, {"code": 0, "data": {"list": []}}
            return 404, {"code": -1}

        with tempfile.TemporaryDirectory(prefix="sf_ads_") as tmp, _run_loopback_mock_server(
            handle_ads
        ) as port:
            tmp_p = Path(tmp)
            profiles_dir = tmp_p / "profiles"
            appdata = tmp_p / "appdata"
            local_api_file = appdata / "adspower_global/cwd_global/source/local_api"
            local_api_file.parent.mkdir(parents=True, exist_ok=True)
            local_api_file.write_text(
                f"{HTTP_SCHEME}://local.adspower.net:{port}/\n{ads_key}\n",
                encoding="utf-8",
            )

            disc_port, disc_key = discover_adspower_endpoint(appdata_roots=[appdata])
            self.assertEqual(disc_port, port)
            self.assertEqual(disc_key, ads_key)

            report = discover_and_import_vendors(
                vendor="adspower",
                profiles_dir=profiles_dir,
                appdata_roots=[appdata],
            )
            self.assertNotIn(ads_key, json.dumps(report))
            self.assertEqual(report["imported_count"], 1)
            slug = report["profiles"][0]["name"]

            cfg = load_profile(slug, profiles_dir)
            self.assertEqual(cfg["vendor"], "adspower")
            self.assertEqual(cfg["externalId"], "k9x8m7")
            self.assertEqual(cfg["emulation"], "passthrough")
            self.assertEqual(cfg["launcher"]["wsPointer"], "/data/ws/puppeteer")
            # Must normalize local.adspower.net -> 127.0.0.1 for strict offline loopback safety.
            self.assertTrue(
                cfg["launcher"]["start"]["url"].startswith(f"{HTTP_SCHEME}://127.0.0.1:{port}/")
            )
            self.assertIn("user_id=k9x8m7", cfg["launcher"]["start"]["url"])
            self.assertEqual(
                cfg["launcher"]["start"]["headers"]["Authorization"],
                f"Bearer {ads_key}",
            )

    def test_shardbrowser_loopback_health_jwt_auth_and_import(self) -> None:
        shard_jwt = "eyJhbGciOiJIUzI1NiJ9.SHARD_JWT_SECRET_40325"

        def handle_shard(
            method: str, path: str, hdrs: Dict[str, str], _body: bytes
        ) -> Tuple[int, Any]:
            if method == "GET" and path == "/health":
                return 200, {"status": "ok"}
            if method == "GET" and path == "/profiles":
                if hdrs.get("authorization") != f"Bearer {shard_jwt}":
                    return 401, {"error": "missing bearer token"}
                return 200, {
                    "profiles": [
                        {"id": "sb-uuid-01", "name": "Stripe EU"},
                    ]
                }
            return 404, {"error": "not found"}

        with tempfile.TemporaryDirectory(prefix="sf_shard_") as tmp, _run_loopback_mock_server(
            handle_shard
        ) as port:
            root_state = Path(tmp) / "state.json"
            profiles_dir = Path(tmp) / "profiles"

            # Unauthenticated import fails closed with clear 401 message.
            err_buf = io.StringIO()
            out_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc_unauth = cli.main(
                    [
                        "profile",
                        "import",
                        "--vendor",
                        "shardbrowser",
                        "--port",
                        str(port),
                        "--state-file",
                        str(root_state),
                    ]
                )
            self.assertEqual(rc_unauth, 1)
            self.assertIn("bearer", err_buf.getvalue().lower())

            # Authenticated import via SESSFORK_VENDOR_TOKEN env var succeeds & redacts JWT.
            out_ok = io.StringIO()
            old_env = os.environ.get("SESSFORK_VENDOR_TOKEN")
            os.environ["SESSFORK_VENDOR_TOKEN"] = shard_jwt
            try:
                with redirect_stdout(out_ok):
                    rc_ok = cli.main(
                        [
                            "profile",
                            "import",
                            "--vendor",
                            "shardbrowser",
                            "--port",
                            str(port),
                            "--no-close-on-exit",
                            "--state-file",
                            str(root_state),
                            "--json",
                        ]
                    )
            finally:
                if old_env is None:
                    os.environ.pop("SESSFORK_VENDOR_TOKEN", None)
                else:
                    os.environ["SESSFORK_VENDOR_TOKEN"] = old_env

            self.assertEqual(rc_ok, 0)
            out_str = out_ok.getvalue()
            self.assertNotIn(shard_jwt, out_str)
            parsed = json.loads(out_str)
            self.assertEqual(parsed["imported_count"], 1)
            slug = parsed["profiles"][0]["name"]

            cfg = load_profile(slug, profiles_dir)
            self.assertEqual(cfg["vendor"], "shardbrowser")
            self.assertFalse(cfg["launcher"]["closeOnExit"])
            self.assertEqual(cfg["launcher"]["wsPointer"], "/cdp/web_socket_debugger_url")
            self.assertEqual(
                cfg["launcher"]["start"]["url"],
                f"{HTTP_SCHEME}://127.0.0.1:{port}/profiles/sb-uuid-01/start",
            )
            self.assertEqual(
                cfg["launcher"]["stop"]["url"],
                f"{HTTP_SCHEME}://127.0.0.1:{port}/profiles/sb-uuid-01/stop",
            )

    def test_attach_cli_slug_bounds_and_seed_generator(self) -> None:
        for _ in range(32):
            s = generate_fingerprint_seed()
            self.assertGreaterEqual(s, 1)
            self.assertLessEqual(s, 2_147_483_647)

        self.assertEqual(discover_adspower_endpoint(appdata_roots=[Path("/nonexistent_dir_xyz")]), (ADSPOWER_DEFAULT_PORT, None))
        long_slug = slugify_vendor_profile_name("bit", "abcdef123456", "A" * 80)
        self.assertLessEqual(len(long_slug), 48)

        with tempfile.TemporaryDirectory(prefix="sf_att_") as tmp:
            root_state = Path(tmp) / "state.json"
            profiles_dir = Path(tmp) / "profiles"
            cdp_ep = f"{WS_SCHEME}://127.0.0.1:9333/devtools/browser/xyz"
            out = io.StringIO()
            with redirect_stdout(out):
                rc = cli.main(
                    [
                        "profile",
                        "create",
                        "local-attach",
                        "--attach-cdp",
                        cdp_ep,
                        "--no-require-proxy",
                        "--state-file",
                        str(root_state),
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            cfg = load_profile("local-attach", profiles_dir)
            self.assertEqual(cfg["emulation"], "passthrough")
            self.assertEqual(cfg["launcher"], {"driver": "attach", "cdpUrl": cdp_ep})

    def test_rotate_seed_blocks_dotdot_traversal_and_wipes_valid_profile_dir_udir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_rot_trav_") as tmp:
            tmp_p = Path(tmp)
            profiles_dir = tmp_p / "profiles"
            fake_exe = tmp_p / "fake-chromium"
            fake_exe.write_text("#!/bin/sh\n", encoding="utf-8")
            fake_exe.chmod(0o755)

            outside_victim = tmp_p / "outside_victim"
            outside_victim.mkdir()
            victim_file = outside_victim / "keep.txt"
            victim_file.write_text("must_survive", encoding="utf-8")

            pdir = profile_dir("trav-fp", profiles_dir)
            traversal_udir = str(pdir / "sub" / ".." / ".." / ".." / "outside_victim")
            create_or_update_profile(
                "trav-fp",
                profiles_dir=profiles_dir,
                launcher={
                    "driver": "spawn",
                    "executable": str(fake_exe),
                    "seed": 11111,
                    "userDataDir": traversal_udir,
                },
            )
            with self.assertRaises(BrowserProfileError):
                rotate_profile_seed("trav-fp", profiles_dir=profiles_dir, wipe_user_data=True)
            self.assertEqual(victim_file.read_text(encoding="utf-8"), "must_survive")

            # Positive control: `{profile_dir}/custom-udir` resolves inside vault and wipes cleanly
            create_or_update_profile(
                "valid-udir",
                profiles_dir=profiles_dir,
                launcher={
                    "driver": "spawn",
                    "executable": str(fake_exe),
                    "seed": 22222,
                    "userDataDir": "{profile_dir}/custom-udir",
                },
            )
            custom_udir = profile_dir("valid-udir", profiles_dir) / "custom-udir"
            custom_udir.mkdir(parents=True, exist_ok=True)
            stale = custom_udir / "old.txt"
            stale.write_text("wipe_me", encoding="utf-8")

            rot = rotate_profile_seed("valid-udir", profiles_dir=profiles_dir, new_seed=33333, wipe_user_data=True)
            self.assertEqual(rot["old_seed"], 22222)
            self.assertEqual(rot["new_seed"], 33333)
            self.assertTrue(rot["wiped_user_data"])
            self.assertFalse(stale.exists())
            self.assertTrue(custom_udir.is_dir())

    def test_table_driven_vendor_launchers_exact_schema_parity(self) -> None:
        self.assertEqual(
            build_bitbrowser_launcher("bit-1", port=54345, api_token="bb-tok", close_on_exit=True),
            {
                "driver": "http",
                "start": {
                    "method": "POST",
                    "url": f"{HTTP_SCHEME}://127.0.0.1:54345/browser/open",
                    "headers": {"x-api-key": "bb-tok"},
                    "body": {"id": "bit-1", "args": [], "loadExtensions": True},
                },
                "wsPointer": "/data/ws",
                "stop": {
                    "method": "POST",
                    "url": f"{HTTP_SCHEME}://127.0.0.1:54345/browser/close",
                    "headers": {"x-api-key": "bb-tok"},
                    "body": {"id": "bit-1"},
                },
                "closeOnExit": True,
            },
        )
        self.assertEqual(
            build_adspower_launcher("ads 1", port=50325, api_key="ads-key", close_on_exit=False),
            {
                "driver": "http",
                "start": {
                    "method": "GET",
                    "url": f"{HTTP_SCHEME}://127.0.0.1:50325/api/v1/browser/start?user_id=ads%201&open_tabs=1",
                    "headers": {"Authorization": "Bearer ads-key"},
                },
                "wsPointer": "/data/ws/puppeteer",
                "stop": {
                    "method": "GET",
                    "url": f"{HTTP_SCHEME}://127.0.0.1:50325/api/v1/browser/stop?user_id=ads%201",
                    "headers": {"Authorization": "Bearer ads-key"},
                },
                "closeOnExit": False,
            },
        )
        self.assertEqual(
            build_shardbrowser_launcher("sb/1", port=40325, token=None, close_on_exit=True),
            {
                "driver": "http",
                "start": {
                    "method": "POST",
                    "url": f"{HTTP_SCHEME}://127.0.0.1:40325/profiles/sb%2F1/start",
                    "body": {},
                },
                "wsPointer": "/cdp/web_socket_debugger_url",
                "stop": {
                    "method": "POST",
                    "url": f"{HTTP_SCHEME}://127.0.0.1:40325/profiles/sb%2F1/stop",
                    "body": {},
                },
                "closeOnExit": True,
            },
        )

    def test_rotate_seed_and_delete_profile_refuse_active_browser_process(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_running_prof_") as tmp:
            tmp_p = Path(tmp)
            profiles_dir = tmp_p / "profiles"
            pdir = profiles_dir / "shop-live"
            udir = pdir / "user-data"
            (udir / "Default").mkdir(parents=True, exist_ok=True)
            create_or_update_profile(
                "shop-live",
                profiles_dir=profiles_dir,
                require_proxy=False,
                engine="spawn",
                launcher={
                    "driver": "spawn",
                    "executable": "/usr/bin/chromium",
                    "args": ["--fingerprint={seed}", "--user-data-dir={profile_dir}/user-data"],
                    "seed": 1111111,
                },
            )
            cookies_file = udir / "Default" / "Cookies"
            cookies_file.write_text("active_cookie", encoding="utf-8")
            lock_path = udir / "SingletonLock"
            os.symlink(f"{socket.gethostname()}-{os.getpid()}", lock_path)

            with self.assertRaises(BrowserProfileError) as rot_cm:
                rotate_profile_seed("shop-live", profiles_dir=profiles_dir, new_seed=2222222)
            self.assertIn("still running", str(rot_cm.exception))
            self.assertIn(str(os.getpid()), str(rot_cm.exception))
            self.assertEqual(cookies_file.read_text(encoding="utf-8"), "active_cookie")
            self.assertTrue(lock_path.is_symlink())
            self.assertEqual(load_profile("shop-live", profiles_dir)["launcher"]["seed"], 1111111)

            with self.assertRaises(BrowserProfileError) as del_cm:
                delete_profile("shop-live", profiles_dir=profiles_dir)
            self.assertIn("still running", str(del_cm.exception))
            self.assertTrue(pdir.is_dir())
            self.assertEqual(cookies_file.read_text(encoding="utf-8"), "active_cookie")

            # Hyphenated hostname parsing (must split on rightmost '-')
            lock_path.unlink()
            os.symlink(f"my-macbook-pro.local-{os.getpid()}", lock_path)
            with mock.patch("sessfork.profiles.socket.gethostname", return_value="my-macbook-pro.local"):
                with self.assertRaises(BrowserProfileError):
                    rotate_profile_seed("shop-live", profiles_dir=profiles_dir, new_seed=2222222)

            # PermissionError (EPERM) from os.kill means live PID owned by another UID -> fail closed
            with mock.patch("sessfork.profiles.socket.gethostname", return_value="my-macbook-pro.local"), mock.patch(
                "sessfork.profiles.os.kill",
                side_effect=PermissionError(errno.EPERM, "Operation not permitted"),
            ):
                with self.assertRaises(BrowserProfileError):
                    rotate_profile_seed("shop-live", profiles_dir=profiles_dir, new_seed=2222222)
                with self.assertRaises(BrowserProfileError):
                    delete_profile("shop-live", profiles_dir=profiles_dir)

            # Negative control 1: wipe_user_data=False succeeds even while running
            res_keep = rotate_profile_seed(
                "shop-live",
                profiles_dir=profiles_dir,
                new_seed=2222222,
                wipe_user_data=False,
            )
            self.assertFalse(res_keep["wiped_user_data"])
            self.assertEqual(load_profile("shop-live", profiles_dir)["launcher"]["seed"], 2222222)
            self.assertEqual(cookies_file.read_text(encoding="utf-8"), "active_cookie")

            # Negative control 2: stale PID on same host (ESRCH) is treated as dead and cleaned
            with mock.patch(
                "sessfork.profiles.socket.gethostname", return_value="my-macbook-pro.local"
            ), mock.patch(
                "sessfork.profiles.os.kill",
                side_effect=ProcessLookupError(errno.ESRCH, "No such process"),
            ):
                res_wipe = rotate_profile_seed(
                    "shop-live",
                    profiles_dir=profiles_dir,
                    new_seed=3333333,
                    wipe_user_data=True,
                )
                self.assertTrue(res_wipe["wiped_user_data"])
                self.assertFalse(cookies_file.exists())
                self.assertTrue(delete_profile("shop-live", profiles_dir=profiles_dir))
                self.assertFalse(pdir.exists())

            # Custom in-vault launcher.userDataDir: delete_profile must also block live PID and clean stale sentinels
            create_or_update_profile(
                "shop-custom",
                profiles_dir=profiles_dir,
                require_proxy=False,
                engine="spawn",
                launcher={
                    "driver": "spawn",
                    "executable": "/usr/bin/chromium",
                    "args": ["--fingerprint={seed}", "--user-data-dir={profile_dir}/custom-udir"],
                    "seed": 4444444,
                    "userDataDir": "{profile_dir}/custom-udir",
                },
            )
            custom_pdir = profiles_dir / "shop-custom"
            custom_udir = custom_pdir / "custom-udir"
            custom_udir.mkdir(parents=True, exist_ok=True)
            os.symlink(f"{socket.gethostname()}-{os.getpid()}", custom_udir / "SingletonLock")
            keep_sentinel_target = tmp_p / "custom_sentinel_target.txt"
            keep_sentinel_target.write_text("keep_me", encoding="utf-8")
            os.symlink(keep_sentinel_target, custom_udir / "RunningChromeVersion")
            with self.assertRaises(BrowserProfileError):
                delete_profile("shop-custom", profiles_dir=profiles_dir)
            self.assertTrue(custom_udir.is_dir())
            with mock.patch(
                "sessfork.profiles.os.kill",
                side_effect=ProcessLookupError(errno.ESRCH, "No such process"),
            ):
                self.assertTrue(delete_profile("shop-custom", profiles_dir=profiles_dir))
            self.assertFalse(custom_pdir.exists())
            self.assertEqual(keep_sentinel_target.read_text(encoding="utf-8"), "keep_me")

    def test_moltskin_chromium_preset_cli_create_headed_and_seed_rotation(self) -> None:
        self.assertIn("moltskin-chromium", SUPPORTED_CREATE_PRESETS)
        with tempfile.TemporaryDirectory(prefix="sf_ms_preset_") as tmp:
            tmp_p = Path(tmp)
            root_state = tmp_p / "state.json"
            profiles_dir = tmp_p / "profiles"
            app_bundle = tmp_p / "Moltskin Browser.app"
            fake_bin = app_bundle / "Contents" / "MacOS" / "Chromium"
            fake_bin.parent.mkdir(parents=True, exist_ok=True)
            fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")

            # Passing a .app bundle directory resolves to Contents/MacOS/Chromium cleanly.
            out = io.StringIO()
            with redirect_stdout(out):
                rc = cli.main(
                    [
                        "profile",
                        "create",
                        "qa-ms",
                        "--preset",
                        "moltskin-chromium",
                        "--executable",
                        str(app_bundle),
                        "--seed",
                        "24681357",
                        "--timezone",
                        "America/New_York",
                        "--locale",
                        "en-US",
                        "--accept-language",
                        "en-US,en;q=0.9",
                        "--no-require-proxy",
                        "--state-file",
                        str(root_state),
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            created = json.loads(out.getvalue())
            self.assertTrue(created["ok"])
            self.assertEqual(created["profile"]["vendor"], "moltskin-chromium")
            self.assertEqual(created["profile"]["launcher_driver"], "spawn")
            self.assertEqual(created["profile"]["launcher_seed"], 24681357)
            self.assertEqual(created["profile"]["emulation"], "passthrough")

            raw_cfg = load_profile("qa-ms", profiles_dir)
            self.assertEqual(raw_cfg["launcher"]["executable"], str(fake_bin))
            args_list = raw_cfg["launcher"]["args"]
            self.assertIn("--headless=new", args_list)
            self.assertIn("--moltskin-hide-webdriver", args_list)
            self.assertIn("--moltskin-port-scan-protection", args_list)
            self.assertIn("--moltskin-hardware-seed={seed}", args_list)
            self.assertIn("--moltskin-canvas-noise={seed}", args_list)
            self.assertIn("--moltskin-client-rects-noise={seed}", args_list)
            self.assertIn("--moltskin-audio-noise={seed}", args_list)
            self.assertIn("--moltskin-locale={locale}", args_list)
            self.assertIn("--lang={locale}", args_list)
            self.assertIn("--accept-lang={accept_language}", args_list)
            self.assertIn("--force-webrtc-ip-handling-policy=disable_non_proxied_udp", args_list)
            self.assertIn("--webrtc-ip-handling-policy=disable_non_proxied_udp", args_list)
            self.assertIn("--use-mock-keychain", args_list)
            self.assertIn("--password-store=basic", args_list)
            self.assertIn("--user-data-dir={user_data_dir}", args_list)
            # Timezone is propagated via TZ env var by Rust launcher.rs (no --timezone flag).
            self.assertFalse(any(a.startswith("--timezone=") for a in args_list))

            # Headed mode omits --headless=new and accepts extra_args.
            headed_cfg = build_moltskin_chromium_launcher(
                executable=str(fake_bin),
                seed=998877,
                headless=False,
                extra_args=["--window-size=1280,800"],
            )
            self.assertNotIn("--headless=new", headed_cfg["args"])
            self.assertIn("--window-size=1280,800", headed_cfg["args"])

            # Seed rotation wipes user-data/ and updates seed cleanly.
            udir = profile_dir("qa-ms", profiles_dir) / "user-data"
            (udir / "Default").mkdir(parents=True, exist_ok=True)
            stale = udir / "Default" / "Cookies"
            stale.write_text("stale_ms_cookie", encoding="utf-8")
            rot_out = io.StringIO()
            with redirect_stdout(rot_out):
                rc = cli.main(
                    [
                        "profile",
                        "rotate-seed",
                        "qa-ms",
                        "--seed",
                        "87654321",
                        "--state-file",
                        str(root_state),
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            rot_json = json.loads(rot_out.getvalue())
            self.assertEqual(rot_json["old_seed"], 24681357)
            self.assertEqual(rot_json["new_seed"], 87654321)
            self.assertTrue(rot_json["wiped_user_data"])
            self.assertFalse(stale.exists())
            self.assertEqual(load_profile("qa-ms", profiles_dir)["launcher"]["seed"], 87654321)
            self.assertTrue(delete_profile("qa-ms", profiles_dir))

    def test_detect_moltskin_chromium_version_sorting_env_and_sessfork_home_isolation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_ms_detect_") as tmp:
            tmp_p = Path(tmp)
            real_home = tmp_p / "real_home"
            sandbox_home = tmp_p / "sandbox_home"
            kernels_root = real_home / "Library" / "Application Support" / "Moltskin" / "kernels"

            bins = {}
            for ver in ("99.0.0.1", "159.0.8154.59", "159.0.8154.113"):
                b = kernels_root / ver / "Moltskin Browser.app" / "Contents" / "MacOS" / "Chromium"
                b.parent.mkdir(parents=True, exist_ok=True)
                b.write_text("#!/bin/sh\n", encoding="utf-8")
                bins[ver] = b

            # Numeric version sorting picks 159.0.8154.113 over 159.0.8154.59 and 99.0.0.1.
            with mock.patch("sessfork.vendors.sys.platform", "darwin"), mock.patch(
                "sessfork.vendors.real_user_home", return_value=real_home
            ), mock.patch("sessfork.vendors.Path.home", return_value=sandbox_home), mock.patch(
                "sessfork.vendors._system_moltskin_app_roots", return_value=[]
            ), mock.patch(
                "sessfork.vendors.shutil.which", return_value=None
            ), mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("SESSFORK_MOLTSKIN_CHROMIUM_PATH", None)
                os.environ.pop("MOLTSKIN_CHROMIUM_BINARY", None)
                os.environ.pop("MOLTSKIN_DATA_DIR", None)
                os.environ.pop("SESSFORK_HOME", None)
                self.assertEqual(detect_moltskin_chromium_executable(), str(bins["159.0.8154.113"]))

            # SESSFORK_HOME test isolation: real_user_home returns empty sandbox_home,
            # must NOT leak into Path.home() (real_home).
            with mock.patch("sessfork.vendors.sys.platform", "darwin"), mock.patch(
                "sessfork.vendors.real_user_home", return_value=sandbox_home
            ), mock.patch("sessfork.vendors.Path.home", return_value=real_home), mock.patch(
                "sessfork.vendors._system_moltskin_app_roots", return_value=[]
            ), mock.patch(
                "sessfork.vendors.shutil.which", return_value=None
            ), mock.patch.dict(os.environ, {"SESSFORK_HOME": str(sandbox_home)}, clear=False):
                os.environ.pop("SESSFORK_MOLTSKIN_CHROMIUM_PATH", None)
                os.environ.pop("MOLTSKIN_CHROMIUM_BINARY", None)
                os.environ.pop("MOLTSKIN_DATA_DIR", None)
                with self.assertRaises(BrowserProfileError):
                    detect_moltskin_chromium_executable()

            # Env var override precedence: SESSFORK_MOLTSKIN_CHROMIUM_PATH > MOLTSKIN_CHROMIUM_BINARY
            env_bin_primary = tmp_p / "primary-bin"
            env_bin_primary.write_text("#!/bin/sh\n", encoding="utf-8")
            env_app_fallback = kernels_root / "159.0.8154.59" / "Moltskin Browser.app"
            with mock.patch.dict(
                os.environ,
                {
                    "SESSFORK_MOLTSKIN_CHROMIUM_PATH": str(env_bin_primary),
                    "MOLTSKIN_CHROMIUM_BINARY": str(env_app_fallback),
                },
                clear=False,
            ):
                self.assertEqual(detect_moltskin_chromium_executable(), str(env_bin_primary))
            with mock.patch.dict(
                os.environ,
                {
                    "SESSFORK_MOLTSKIN_CHROMIUM_PATH": "",
                    "MOLTSKIN_CHROMIUM_BINARY": str(env_app_fallback),
                },
                clear=False,
            ):
                self.assertEqual(detect_moltskin_chromium_executable(), str(bins["159.0.8154.59"]))

            # NUL / CRLF rejected fail-closed.
            with self.assertRaises(BrowserProfileError):
                detect_moltskin_chromium_executable("/tmp/bad\x00path")
            with self.assertRaises(BrowserProfileError):
                detect_moltskin_chromium_executable("/tmp/bad\npath")
            with mock.patch.dict(os.environ, {"SESSFORK_MOLTSKIN_CHROMIUM_PATH": "/tmp/bad\r\nbin"}):
                with self.assertRaises(BrowserProfileError):
                    detect_moltskin_chromium_executable()
            with mock.patch.dict(
                os.environ,
                {
                    "SESSFORK_MOLTSKIN_CHROMIUM_PATH": "",
                    "MOLTSKIN_CHROMIUM_BINARY": "",
                    "MOLTSKIN_DATA_DIR": "/tmp/bad\r\ndata",
                },
                clear=False,
            ):
                with self.assertRaises(BrowserProfileError):
                    detect_moltskin_chromium_executable()

            # Linux discovery checks ~/.local/share/Moltskin/kernels/<newest>/chrome
            lin_old = real_home / ".local" / "share" / "Moltskin" / "kernels" / "158.0.8127.88" / "chrome"
            lin_new = real_home / ".local" / "share" / "Moltskin" / "kernels" / "159.0.8154.113" / "chrome"
            for p in (lin_old, lin_new):
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("#!/bin/sh\n", encoding="utf-8")
            with mock.patch("sessfork.vendors.sys.platform", "linux"), mock.patch(
                "sessfork.vendors.os.name", "posix"
            ), mock.patch("sessfork.vendors.real_user_home", return_value=real_home), mock.patch(
                "sessfork.vendors._system_moltskin_app_roots", return_value=[]
            ), mock.patch(
                "sessfork.vendors.shutil.which", return_value=None
            ), mock.patch.dict(os.environ, {"SESSFORK_HOME": str(real_home)}, clear=False):
                os.environ.pop("SESSFORK_MOLTSKIN_CHROMIUM_PATH", None)
                os.environ.pop("MOLTSKIN_CHROMIUM_BINARY", None)
                os.environ.pop("MOLTSKIN_DATA_DIR", None)
                self.assertEqual(detect_moltskin_chromium_executable(), str(lin_new))

    def test_detect_moltskin_chromium_rejects_symlinks_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_ms_sym_") as tmp:
            tmp_p = Path(tmp)
            real_target = tmp_p / "real_bin"
            real_target.write_text("#!/bin/sh\n", encoding="utf-8")
            evil_link = tmp_p / "evil_link"
            os.symlink(real_target, evil_link)

            # Explicit symlink rejected fail-closed.
            with self.assertRaises(BrowserProfileError):
                detect_moltskin_chromium_executable(str(evil_link))

            # Env symlink rejected fail-closed.
            with mock.patch.dict(os.environ, {"SESSFORK_MOLTSKIN_CHROMIUM_PATH": str(evil_link)}):
                with self.assertRaises(BrowserProfileError):
                    detect_moltskin_chromium_executable()

            # Discovered newer version with symlinked binary is skipped in favor of real older version.
            real_home = tmp_p / "home"
            kernels_root = real_home / "Library" / "Application Support" / "Moltskin" / "kernels"
            real_159 = kernels_root / "159.0.8154.113" / "Moltskin Browser.app" / "Contents" / "MacOS" / "Chromium"
            real_159.parent.mkdir(parents=True, exist_ok=True)
            real_159.write_text("#!/bin/sh\n", encoding="utf-8")

            sym_160_bin = kernels_root / "160.0.0.1" / "Moltskin Browser.app" / "Contents" / "MacOS" / "Chromium"
            sym_160_bin.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(real_target, sym_160_bin)

            sym_161_dir = kernels_root / "161.0.0.1"
            os.symlink(kernels_root / "159.0.8154.113", sym_161_dir)

            with mock.patch("sessfork.vendors.sys.platform", "darwin"), mock.patch(
                "sessfork.vendors.real_user_home", return_value=real_home
            ), mock.patch(
                "sessfork.vendors._system_moltskin_app_roots", return_value=[]
            ), mock.patch("sessfork.vendors.shutil.which", return_value=None), mock.patch.dict(
                os.environ, {"SESSFORK_HOME": str(real_home)}, clear=False
            ):
                os.environ.pop("SESSFORK_MOLTSKIN_CHROMIUM_PATH", None)
                os.environ.pop("MOLTSKIN_CHROMIUM_BINARY", None)
                os.environ.pop("MOLTSKIN_DATA_DIR", None)
                self.assertEqual(detect_moltskin_chromium_executable(), str(real_159))

                # Removing the real binary leaves only symlinks -> must raise fail-closed.
                real_159.unlink()
                with self.assertRaises(BrowserProfileError):
                    detect_moltskin_chromium_executable()

    def test_detect_moltskin_chromium_resolves_nested_wrapper_app_bundle_and_blocks_symlinks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_ms_wrap_") as tmp:
            tmp_p = Path(tmp)
            wrapper_app = tmp_p / "Moltskin.app"
            nested_bin = (
                wrapper_app
                / "Contents"
                / "Resources"
                / "Moltskin Browser.app"
                / "Contents"
                / "MacOS"
                / "Chromium"
            )
            nested_bin.parent.mkdir(parents=True, exist_ok=True)
            nested_bin.write_text("#!/bin/sh\n", encoding="utf-8")

            # Explicit --executable pointing at outer Moltskin.app resolves to nested Chromium kernel.
            self.assertEqual(detect_moltskin_chromium_executable(str(wrapper_app)), str(nested_bin))

            # Env var pointing at outer Moltskin.app also resolves to nested Chromium kernel.
            with mock.patch.dict(
                os.environ,
                {"SESSFORK_MOLTSKIN_CHROMIUM_PATH": str(wrapper_app)},
                clear=False,
            ):
                self.assertEqual(detect_moltskin_chromium_executable(), str(nested_bin))

            # Symlinked nested kernel inside Moltskin.app is rejected fail-closed.
            real_target = tmp_p / "real_target"
            real_target.write_text("#!/bin/sh\n", encoding="utf-8")
            nested_bin.unlink()
            os.symlink(real_target, nested_bin)
            with self.assertRaises(BrowserProfileError):
                detect_moltskin_chromium_executable(str(wrapper_app))
            with mock.patch.dict(
                os.environ,
                {"SESSFORK_MOLTSKIN_CHROMIUM_PATH": str(wrapper_app)},
                clear=False,
            ):
                with self.assertRaises(BrowserProfileError):
                    detect_moltskin_chromium_executable()

    def test_detect_moltskin_chromium_blocks_all_intermediate_and_app_internal_symlinks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_ms_m1_") as tmp:
            tmp_p = Path(tmp)
            outside = tmp_p / "outside_payload"
            outside.mkdir()

            # Repro 1: macOS intermediate symlink `Library/Application Support/Moltskin` -> outside
            mac_home = tmp_p / "mac_home"
            mac_out_bin = outside / "mac_ms" / "kernels" / "159.0.8154.113" / "Moltskin Browser.app" / "Contents" / "MacOS" / "Chromium"
            mac_out_bin.parent.mkdir(parents=True, exist_ok=True)
            mac_out_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            (mac_home / "Library" / "Application Support").mkdir(parents=True, exist_ok=True)
            os.symlink(outside / "mac_ms", mac_home / "Library" / "Application Support" / "Moltskin")

            with mock.patch("sessfork.vendors.sys.platform", "darwin"), mock.patch(
                "sessfork.vendors.real_user_home", return_value=mac_home
            ), mock.patch("sessfork.vendors._system_moltskin_app_roots", return_value=[]), mock.patch(
                "sessfork.vendors.shutil.which", return_value=None
            ), mock.patch.dict(os.environ, {"SESSFORK_HOME": str(mac_home)}, clear=False):
                for k in ("SESSFORK_MOLTSKIN_CHROMIUM_PATH", "MOLTSKIN_CHROMIUM_BINARY", "MOLTSKIN_DATA_DIR"):
                    os.environ.pop(k, None)
                with self.assertRaises(BrowserProfileError):
                    detect_moltskin_chromium_executable()

            # Repro 2: macOS intermediate symlink `~/Applications` -> outside
            mac_apps_home = tmp_p / "mac_apps_home"
            mac_apps_home.mkdir()
            apps_out_bin = outside / "apps_dir" / "Moltskin Browser.app" / "Contents" / "MacOS" / "Chromium"
            apps_out_bin.parent.mkdir(parents=True, exist_ok=True)
            apps_out_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            os.symlink(outside / "apps_dir", mac_apps_home / "Applications")

            with mock.patch("sessfork.vendors.sys.platform", "darwin"), mock.patch(
                "sessfork.vendors.real_user_home", return_value=mac_apps_home
            ), mock.patch("sessfork.vendors._system_moltskin_app_roots", return_value=[]), mock.patch(
                "sessfork.vendors.shutil.which", return_value=None
            ), mock.patch.dict(os.environ, {"SESSFORK_HOME": str(mac_apps_home)}, clear=False):
                for k in ("SESSFORK_MOLTSKIN_CHROMIUM_PATH", "MOLTSKIN_CHROMIUM_BINARY", "MOLTSKIN_DATA_DIR"):
                    os.environ.pop(k, None)
                with self.assertRaises(BrowserProfileError):
                    detect_moltskin_chromium_executable()

            # Repro 3: Linux intermediate symlink `.local/share/Moltskin` -> outside
            lin_home = tmp_p / "lin_home"
            lin_out_bin = outside / "lin_ms" / "kernels" / "159.0.8154.113" / "chrome"
            lin_out_bin.parent.mkdir(parents=True, exist_ok=True)
            lin_out_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            (lin_home / ".local" / "share").mkdir(parents=True, exist_ok=True)
            os.symlink(outside / "lin_ms", lin_home / ".local" / "share" / "Moltskin")

            with mock.patch("sessfork.vendors.sys.platform", "linux"), mock.patch(
                "sessfork.vendors.os.name", "posix"
            ), mock.patch("sessfork.vendors.real_user_home", return_value=lin_home), mock.patch(
                "sessfork.vendors._system_moltskin_app_roots", return_value=[]
            ), mock.patch("sessfork.vendors.shutil.which", return_value=None), mock.patch.dict(
                os.environ, {"SESSFORK_HOME": str(lin_home)}, clear=False
            ):
                for k in ("SESSFORK_MOLTSKIN_CHROMIUM_PATH", "MOLTSKIN_CHROMIUM_BINARY", "MOLTSKIN_DATA_DIR"):
                    os.environ.pop(k, None)
                with self.assertRaises(BrowserProfileError):
                    detect_moltskin_chromium_executable()

            # Repro 4: Linux `/opt/moltskin` and `/opt/moltskin/browser` intermediate symlinks
            fake_opt = tmp_p / "fake_opt"
            fake_opt.mkdir()
            opt_out_chrome = outside / "opt_ms" / "browser" / "chrome"
            opt_out_chrome.parent.mkdir(parents=True, exist_ok=True)
            opt_out_chrome.write_text("#!/bin/sh\n", encoding="utf-8")
            os.symlink(outside / "opt_ms", fake_opt / "moltskin")

            empty_home = tmp_p / "empty_lin_home"
            empty_home.mkdir()
            with mock.patch("sessfork.vendors.sys.platform", "linux"), mock.patch(
                "sessfork.vendors.os.name", "posix"
            ), mock.patch("sessfork.vendors.real_user_home", return_value=empty_home), mock.patch(
                "sessfork.vendors._system_moltskin_app_roots",
                return_value=[(fake_opt, ("moltskin", "browser", "chrome"))],
            ), mock.patch("sessfork.vendors.shutil.which", return_value=None), mock.patch.dict(
                os.environ, {"SESSFORK_HOME": str(empty_home)}, clear=False
            ):
                for k in ("SESSFORK_MOLTSKIN_CHROMIUM_PATH", "MOLTSKIN_CHROMIUM_BINARY", "MOLTSKIN_DATA_DIR"):
                    os.environ.pop(k, None)
                with self.assertRaises(BrowserProfileError):
                    detect_moltskin_chromium_executable()

                # Also reject when `/opt/moltskin` is real dir but `/opt/moltskin/browser` is a symlink
                (fake_opt / "moltskin").unlink()
                (fake_opt / "moltskin").mkdir()
                os.symlink(outside / "opt_ms" / "browser", fake_opt / "moltskin" / "browser")
                with self.assertRaises(BrowserProfileError):
                    detect_moltskin_chromium_executable()

            # Repro 5: Windows intermediate symlink `AppData/Local/Moltskin` -> outside
            win_home = tmp_p / "win_home"
            win_out_exe = outside / "win_ms" / "kernels" / "159.0.8154.113" / "Browser" / "chrome.exe"
            win_out_exe.parent.mkdir(parents=True, exist_ok=True)
            win_out_exe.write_text("MZ", encoding="utf-8")
            (win_home / "AppData" / "Local").mkdir(parents=True, exist_ok=True)
            os.symlink(outside / "win_ms", win_home / "AppData" / "Local" / "Moltskin")

            with mock.patch("sessfork.vendors.sys.platform", "win32"), mock.patch(
                "sessfork.vendors.os.name", "nt"
            ), mock.patch("sessfork.vendors.real_user_home", return_value=win_home), mock.patch(
                "sessfork.vendors.shutil.which", return_value=None
            ), mock.patch.dict(os.environ, {"SESSFORK_HOME": str(win_home)}, clear=False):
                for k in ("SESSFORK_MOLTSKIN_CHROMIUM_PATH", "MOLTSKIN_CHROMIUM_BINARY", "MOLTSKIN_DATA_DIR"):
                    os.environ.pop(k, None)
                with self.assertRaises(BrowserProfileError):
                    detect_moltskin_chromium_executable()

            # Repro 6: Explicit/env path inside `.app` bundle with symlinked `MacOS` (and symlinked `.app` ancestor)
            fake_app = tmp_p / "Fake.app"
            real_macos = outside / "real_macos"
            real_macos.mkdir()
            (real_macos / "Chromium").write_text("#!/bin/sh\n", encoding="utf-8")
            (fake_app / "Contents").mkdir(parents=True)
            os.symlink(real_macos, fake_app / "Contents" / "MacOS")
            inside_bin = fake_app / "Contents" / "MacOS" / "Chromium"

            with self.assertRaises(BrowserProfileError):
                detect_moltskin_chromium_executable(str(inside_bin))
            with mock.patch.dict(
                os.environ,
                {"SESSFORK_MOLTSKIN_CHROMIUM_PATH": str(inside_bin)},
                clear=False,
            ):
                with self.assertRaises(BrowserProfileError):
                    detect_moltskin_chromium_executable()
            with mock.patch.dict(
                os.environ,
                {
                    "SESSFORK_MOLTSKIN_CHROMIUM_PATH": "",
                    "MOLTSKIN_CHROMIUM_BINARY": str(inside_bin),
                },
                clear=False,
            ):
                with self.assertRaises(BrowserProfileError):
                    detect_moltskin_chromium_executable()

            # Symlinked outer `.APP` (case-insensitive) ancestor also rejected when pointing at inner binary
            real_app_dir = outside / "RealBundle.app"
            real_inner = real_app_dir / "Contents" / "MacOS" / "Chromium"
            real_inner.parent.mkdir(parents=True)
            real_inner.write_text("#!/bin/sh\n", encoding="utf-8")
            sym_app = tmp_p / "Linked.APP"
            os.symlink(real_app_dir, sym_app)
            with self.assertRaises(BrowserProfileError):
                detect_moltskin_chromium_executable(str(sym_app / "Contents" / "MacOS" / "Chromium"))

    def test_detect_moltskin_chromium_cross_platform_nested_data_dir_xdg_fallback_and_suffix_sort(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_ms_m3_") as tmp:
            tmp_p = Path(tmp)

            # 1. Windows (`os.name == "nt"`) discovery including 2-level nested `<ver>/<sub>/Browser/chrome.exe`
            win_home = tmp_p / "win_home"
            win_kernels = win_home / "AppData" / "Local" / "Moltskin" / "kernels"
            nested_win_exe = (
                win_kernels
                / "159.0.8154.113-v118"
                / "moltskin-windows-x64"
                / "Browser"
                / "chrome.exe"
            )
            nested_win_exe.parent.mkdir(parents=True, exist_ok=True)
            nested_win_exe.write_text("MZ", encoding="utf-8")
            older_win_exe = win_kernels / "159.0.8154.59-v116" / "Browser" / "chrome.exe"
            older_win_exe.parent.mkdir(parents=True, exist_ok=True)
            older_win_exe.write_text("MZ", encoding="utf-8")
            # Empty newest directory must fall back cleanly to next valid version
            (win_kernels / "160.0.9999.1").mkdir(parents=True, exist_ok=True)

            with mock.patch("sessfork.vendors.sys.platform", "win32"), mock.patch(
                "sessfork.vendors.os.name", "nt"
            ), mock.patch("sessfork.vendors.real_user_home", return_value=win_home), mock.patch(
                "sessfork.vendors.shutil.which", return_value=None
            ), mock.patch.dict(os.environ, {"SESSFORK_HOME": str(win_home)}, clear=False):
                for k in ("SESSFORK_MOLTSKIN_CHROMIUM_PATH", "MOLTSKIN_CHROMIUM_BINARY", "MOLTSKIN_DATA_DIR"):
                    os.environ.pop(k, None)
                self.assertEqual(detect_moltskin_chromium_executable(), str(nested_win_exe))

            # 2. macOS 1-level nested `<ver>/<sub>/Moltskin Browser.app/Contents/MacOS/Chromium`,
            # suffixed version sorting (`159.0.8154.113-v118` > `159.0.8154.59-v116` > `158.0.8127.88`),
            # and empty/broken newest version fallback.
            mac_home = tmp_p / "mac_home"
            mac_kernels = mac_home / "Library" / "Application Support" / "Moltskin" / "kernels"
            (mac_kernels / "160.0.0.1" / "Moltskin Browser.app" / "Contents" / "MacOS").mkdir(parents=True)
            v118_nested = (
                mac_kernels
                / "159.0.8154.113-v118"
                / "moltskin-macos-arm64"
                / "Moltskin Browser.app"
                / "Contents"
                / "MacOS"
                / "Chromium"
            )
            v116_nested = (
                mac_kernels
                / "159.0.8154.113-v116"
                / "Moltskin Browser.app"
                / "Contents"
                / "MacOS"
                / "Chromium"
            )
            v59_suffix = (
                mac_kernels
                / "159.0.8154.59-v116"
                / "Moltskin Browser.app"
                / "Contents"
                / "MacOS"
                / "Chromium"
            )
            v158_plain = (
                mac_kernels
                / "158.0.8127.88"
                / "Moltskin Browser.app"
                / "Contents"
                / "MacOS"
                / "Chromium"
            )
            for p in (v118_nested, v116_nested, v59_suffix, v158_plain):
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("#!/bin/sh\n", encoding="utf-8")

            with mock.patch("sessfork.vendors.sys.platform", "darwin"), mock.patch(
                "sessfork.vendors.real_user_home", return_value=mac_home
            ), mock.patch("sessfork.vendors._system_moltskin_app_roots", return_value=[]), mock.patch(
                "sessfork.vendors.shutil.which", return_value=None
            ), mock.patch.dict(os.environ, {"SESSFORK_HOME": str(mac_home)}, clear=False):
                for k in ("SESSFORK_MOLTSKIN_CHROMIUM_PATH", "MOLTSKIN_CHROMIUM_BINARY", "MOLTSKIN_DATA_DIR"):
                    os.environ.pop(k, None)
                self.assertEqual(detect_moltskin_chromium_executable(), str(v118_nested))
                # Removing v118 falls back to v116 (same base version, lower -v build suffix)
                v118_nested.unlink()
                self.assertEqual(detect_moltskin_chromium_executable(), str(v116_nested))
                # Removing v116 falls back to 159.0.8154.59-v116 over 158.0.8127.88
                v116_nested.unlink()
                self.assertEqual(detect_moltskin_chromium_executable(), str(v59_suffix))

            # 3. MOLTSKIN_DATA_DIR precedence over OS default dirs + symlink fail-closed
            custom_data = tmp_p / "custom_moltskin_data"
            data_dir_bin = (
                custom_data
                / "kernels"
                / "159.0.8154.113"
                / "Moltskin Browser.app"
                / "Contents"
                / "MacOS"
                / "Chromium"
            )
            data_dir_bin.parent.mkdir(parents=True, exist_ok=True)
            data_dir_bin.write_text("#!/bin/sh\n", encoding="utf-8")

            with mock.patch("sessfork.vendors.sys.platform", "darwin"), mock.patch(
                "sessfork.vendors.real_user_home", return_value=mac_home
            ), mock.patch("sessfork.vendors._system_moltskin_app_roots", return_value=[]), mock.patch(
                "sessfork.vendors.shutil.which", return_value=None
            ), mock.patch.dict(
                os.environ,
                {
                    "SESSFORK_HOME": str(mac_home),
                    "SESSFORK_MOLTSKIN_CHROMIUM_PATH": "",
                    "MOLTSKIN_CHROMIUM_BINARY": "",
                    "MOLTSKIN_DATA_DIR": str(custom_data),
                },
                clear=False,
            ):
                self.assertEqual(detect_moltskin_chromium_executable(), str(data_dir_bin))

            sym_data = tmp_p / "sym_moltskin_data"
            os.symlink(custom_data, sym_data)
            with mock.patch("sessfork.vendors.sys.platform", "darwin"), mock.patch(
                "sessfork.vendors.real_user_home", return_value=mac_home
            ), mock.patch("sessfork.vendors._system_moltskin_app_roots", return_value=[]), mock.patch(
                "sessfork.vendors.shutil.which", return_value=None
            ), mock.patch.dict(
                os.environ,
                {
                    "SESSFORK_HOME": str(mac_home),
                    "SESSFORK_MOLTSKIN_CHROMIUM_PATH": "",
                    "MOLTSKIN_CHROMIUM_BINARY": "",
                    "MOLTSKIN_DATA_DIR": str(sym_data),
                },
                clear=False,
            ):
                with self.assertRaises(BrowserProfileError):
                    detect_moltskin_chromium_executable()

            # Symlinked `MOLTSKIN_DATA_DIR/kernels` is also rejected fail-closed.
            data_with_sym_kernels = tmp_p / "data_sym_kernels"
            data_with_sym_kernels.mkdir()
            os.symlink(custom_data / "kernels", data_with_sym_kernels / "kernels")
            with mock.patch("sessfork.vendors.sys.platform", "darwin"), mock.patch(
                "sessfork.vendors.real_user_home", return_value=mac_home
            ), mock.patch("sessfork.vendors._system_moltskin_app_roots", return_value=[]), mock.patch(
                "sessfork.vendors.shutil.which", return_value=None
            ), mock.patch.dict(
                os.environ,
                {
                    "SESSFORK_HOME": str(mac_home),
                    "SESSFORK_MOLTSKIN_CHROMIUM_PATH": "",
                    "MOLTSKIN_CHROMIUM_BINARY": "",
                    "MOLTSKIN_DATA_DIR": str(data_with_sym_kernels),
                },
                clear=False,
            ):
                with self.assertRaises(BrowserProfileError):
                    detect_moltskin_chromium_executable()

            # 4. Linux XDG_DATA_HOME discovery (including nested `<ver>/<sub>/chrome/chrome`) & fallback
            lin_home = tmp_p / "lin_xdg_home"
            xdg_root = tmp_p / "xdg_data"
            xdg_bin = xdg_root / "Moltskin" / "kernels" / "159.0.8154.113-v118" / "pkg" / "chrome" / "chrome"
            xdg_bin.parent.mkdir(parents=True, exist_ok=True)
            xdg_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            home_lin_bin = lin_home / ".local" / "share" / "Moltskin" / "kernels" / "158.0.8127.88" / "browser" / "chrome"
            home_lin_bin.parent.mkdir(parents=True, exist_ok=True)
            home_lin_bin.write_text("#!/bin/sh\n", encoding="utf-8")

            with mock.patch("sessfork.vendors.sys.platform", "linux"), mock.patch(
                "sessfork.vendors.os.name", "posix"
            ), mock.patch("sessfork.vendors.real_user_home", return_value=lin_home), mock.patch(
                "sessfork.vendors.Path.home", return_value=lin_home
            ), mock.patch("sessfork.vendors._system_moltskin_app_roots", return_value=[]), mock.patch(
                "sessfork.vendors.shutil.which", return_value=None
            ), mock.patch.dict(
                os.environ,
                {
                    "SESSFORK_MOLTSKIN_CHROMIUM_PATH": "",
                    "MOLTSKIN_CHROMIUM_BINARY": "",
                    "MOLTSKIN_DATA_DIR": "",
                    "XDG_DATA_HOME": str(xdg_root),
                },
                clear=False,
            ):
                os.environ.pop("SESSFORK_HOME", None)
                self.assertEqual(detect_moltskin_chromium_executable(), str(xdg_bin))

                # Removing XDG binary falls back to ~/.local/share/Moltskin/kernels
                xdg_bin.unlink()
                self.assertEqual(detect_moltskin_chromium_executable(), str(home_lin_bin))

            # Symlinked XDG_DATA_HOME/Moltskin and CRLF XDG_DATA_HOME are rejected fail-closed
            xdg_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            empty_lin_home = tmp_p / "empty_xdg_home"
            empty_lin_home.mkdir()
            sym_xdg = tmp_p / "sym_xdg"
            sym_xdg.mkdir()
            os.symlink(xdg_root / "Moltskin", sym_xdg / "Moltskin")
            with mock.patch("sessfork.vendors.sys.platform", "linux"), mock.patch(
                "sessfork.vendors.os.name", "posix"
            ), mock.patch("sessfork.vendors.real_user_home", return_value=empty_lin_home), mock.patch(
                "sessfork.vendors.Path.home", return_value=empty_lin_home
            ), mock.patch("sessfork.vendors._system_moltskin_app_roots", return_value=[]), mock.patch(
                "sessfork.vendors.shutil.which", return_value=None
            ), mock.patch.dict(
                os.environ,
                {
                    "SESSFORK_MOLTSKIN_CHROMIUM_PATH": "",
                    "MOLTSKIN_CHROMIUM_BINARY": "",
                    "MOLTSKIN_DATA_DIR": "",
                    "XDG_DATA_HOME": str(sym_xdg),
                },
                clear=False,
            ):
                os.environ.pop("SESSFORK_HOME", None)
                with self.assertRaises(BrowserProfileError):
                    detect_moltskin_chromium_executable()

            with mock.patch("sessfork.vendors.sys.platform", "linux"), mock.patch(
                "sessfork.vendors.os.name", "posix"
            ), mock.patch("sessfork.vendors.real_user_home", return_value=empty_lin_home), mock.patch(
                "sessfork.vendors.Path.home", return_value=empty_lin_home
            ), mock.patch("sessfork.vendors._system_moltskin_app_roots", return_value=[]), mock.patch(
                "sessfork.vendors.shutil.which", return_value=None
            ), mock.patch.dict(
                os.environ,
                {
                    "SESSFORK_MOLTSKIN_CHROMIUM_PATH": "",
                    "MOLTSKIN_CHROMIUM_BINARY": "",
                    "MOLTSKIN_DATA_DIR": "",
                    "XDG_DATA_HOME": "/tmp/bad\r\nxdg",
                },
                clear=False,
            ):
                os.environ.pop("SESSFORK_HOME", None)
                with self.assertRaises(BrowserProfileError):
                    detect_moltskin_chromium_executable()

            # SESSFORK_HOME isolates Linux discovery from ambient host XDG_DATA_HOME
            with mock.patch("sessfork.vendors.sys.platform", "linux"), mock.patch(
                "sessfork.vendors.os.name", "posix"
            ), mock.patch("sessfork.vendors.real_user_home", return_value=lin_home), mock.patch(
                "sessfork.vendors._system_moltskin_app_roots", return_value=[]
            ), mock.patch("sessfork.vendors.shutil.which", return_value=None), mock.patch.dict(
                os.environ,
                {
                    "SESSFORK_HOME": str(lin_home),
                    "SESSFORK_MOLTSKIN_CHROMIUM_PATH": "",
                    "MOLTSKIN_CHROMIUM_BINARY": "",
                    "MOLTSKIN_DATA_DIR": "",
                    "XDG_DATA_HOME": str(xdg_root),
                },
                clear=False,
            ):
                self.assertEqual(detect_moltskin_chromium_executable(), str(home_lin_bin))


if __name__ == "__main__":
    unittest.main()

