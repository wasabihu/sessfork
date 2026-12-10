"""Unit tests for named Profile Vaults (`profiles.py`) and CLI `profile` / `--vault` flows."""

from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from sessfork import cli
from sessfork.chrome import BrowserProfileError
from sessfork.profiles import (
    MAX_FINGERPRINT_SEED,
    create_or_update_profile,
    delete_profile,
    list_profiles,
    load_profile,
    profile_config_path,
    profile_hot_reload_mirror_path,
    profile_state_path,
    redact_profile_record,
    redact_proxy_url,
    validate_country_code,
    validate_launcher_config,
    validate_preflight_url,
    validate_profile_name,
    validate_proxy_url,
)
from sessfork.state import upsert_session_state


class ProfileVaultTests(unittest.TestCase):
    def test_slug_validation_fail_closed(self) -> None:
        for good in ("a", "us-qa", "work_01", "team-eu-2"):
            self.assertEqual(validate_profile_name(good), good)
        for bad in (
            "",
            "default",
            "../pwn",
            "..\\pwn",
            ".hidden",
            "-lead",
            "_lead",
            "UpperCase",
            "with space",
            "a/b",
            "a.b",
            "a" * 49,
        ):
            with self.assertRaises(BrowserProfileError, msg=f"slug should fail: {bad!r}"):
                validate_profile_name(bad)

    def test_proxy_validation_and_zero_credential_redaction(self) -> None:
        self.assertEqual(
            redact_proxy_url("socks5h://alice:SUPER_SECRET_PW@127.0.0.1:1080"),
            "socks5h://127.0.0.1:1080",
        )
        self.assertEqual(redact_proxy_url("http://[::1]:7890"), "http://[::1]:7890")
        self.assertEqual(validate_country_code("us"), "US")
        self.assertEqual(validate_preflight_url("https://example.com/trace"), "https://example.com/trace")

        for bad_proxy in (
            "",
            "127.0.0.1:7890",
            "ftp://127.0.0.1:21",
            "file:///etc/passwd",
            "http://127.0.0.1:0",
            "http://127.0.0.1:8080/path",
            "http://127.0.0.1:8080#frag",
            "http://127.0.0.1:8080\r\nX: 1",
            "http://user:TOP_SECRET_ERR@127.0.0.1:0",
        ):
            with self.assertRaises(BrowserProfileError) as ctx:
                validate_proxy_url(bad_proxy)
            self.assertNotIn("TOP_SECRET_ERR", str(ctx.exception))

        with self.assertRaises(BrowserProfileError):
            validate_preflight_url("https://user:pass@example.com/trace")
        with self.assertRaises(BrowserProfileError):
            validate_country_code("USA")

    def test_profile_crud_permissions_and_cli_redaction(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_prof_") as tmp:
            root_state = Path(tmp) / "state.json"
            profiles_dir = Path(tmp) / "profiles"

            out = io.StringIO()
            with redirect_stdout(out):
                rc = cli.main(
                    [
                        "profile",
                        "create",
                        "us-qa",
                        "--domains",
                        "example.com,app.example.com",
                        "--proxy",
                        "socks5h://u1:CLI_PROXY_SECRET_42@127.0.0.1:1080",
                        "--timezone",
                        "America/New_York",
                        "--locale",
                        "en-US",
                        "--state-file",
                        str(root_state),
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            raw_stdout = out.getvalue()
            self.assertNotIn("CLI_PROXY_SECRET_42", raw_stdout)
            created = json.loads(raw_stdout)
            self.assertTrue(created["ok"])
            self.assertEqual(created["profile"]["proxy_redacted"], "socks5h://127.0.0.1:1080")
            self.assertTrue(created["profile"]["has_proxy_auth"])

            cfg_path = profile_config_path("us-qa", profiles_dir)
            self.assertEqual(stat.S_IMODE(os.lstat(profiles_dir).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(cfg_path.parent).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(cfg_path).st_mode), 0o600)

            # Seed state into named vault and verify show/list/status never leak secrets.
            st_path = profile_state_path("us-qa", profiles_dir)
            mirror_path = profile_hot_reload_mirror_path("us-qa", profiles_dir)
            upsert_session_state(
                new_cookies=[
                    {
                        "name": "sid",
                        "value": "COOKIE_SECRET_99",
                        "domain": ".example.com",
                        "path": "/",
                        "expires": -1,
                        "httpOnly": True,
                        "secure": True,
                        "sameSite": "Lax",
                    }
                ],
                new_origins=[],
                refreshed_domains=["example.com"],
                state_path=st_path,
                mirror_path=mirror_path,
            )
            self.assertTrue(mirror_path.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(st_path).st_mode), 0o600)

            for sub_argv in (
                ["profile", "list", "--state-file", str(root_state), "--json"],
                ["profile", "show", "us-qa", "--state-file", str(root_state), "--json"],
                ["--vault", "us-qa", "--status", "--target", "none", "--state-file", str(root_state), "--json"],
            ):
                with mock.patch("sessfork.cli.inspect_mcp_headless_shell", return_value={
                    "playwright_headless_shell": None,
                    "auto_pin_disabled": False,
                    "pinned_mcp_configs": [],
                    "unpinned_mcp_configs": [],
                    "stale_mcp_configs": [],
                    "cdp_mcp_configs": {},
                    "engine_modes": {},
                    "moli_binary": None,
                    "moli_version": None,
                    "rust_mcp_binary": None,
                    "rust_mcp_version": None,
                    "warning": None,
                }), mock.patch("sessfork.cli.list_cached_key_browsers", return_value=[]):
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        rc = cli.main(sub_argv)
                self.assertEqual(rc, 0)
                text = buf.getvalue()
                self.assertNotIn("CLI_PROXY_SECRET_42", text)
                self.assertNotIn("COOKIE_SECRET_99", text)

            # Fork via `sessfork profile fork` using mocked extraction verifies `--vault` wiring.
            fake_cookies = [
                {
                    "name": "auth",
                    "value": "FORKED_SECRET_77",
                    "domain": ".example.com",
                    "path": "/",
                    "expires": -1,
                    "httpOnly": True,
                    "secure": True,
                    "sameSite": "Lax",
                }
            ]
            with mock.patch("sessfork.cli.extract_browser_session", return_value=(fake_cookies, [], "Default")):
                fork_out = io.StringIO()
                with redirect_stdout(fork_out):
                    rc = cli.main(
                        [
                            "profile",
                            "fork",
                            "us-qa",
                            "--state-file",
                            str(root_state),
                            "--json",
                        ]
                    )
                self.assertEqual(rc, 0)
                fork_json = json.loads(fork_out.getvalue())
                self.assertEqual(fork_json["vault"], "us-qa")
                self.assertEqual(fork_json["forked_cookies"], 1)
                self.assertNotIn("FORKED_SECRET_77", fork_out.getvalue())

            # Delete cleans up both profile dir and hot-reload mirror.
            self.assertTrue(delete_profile("us-qa", profiles_dir))
            self.assertFalse(cfg_path.parent.exists())
            self.assertFalse(mirror_path.exists())
            self.assertEqual(list_profiles(profiles_dir), [])

    def test_ephemeral_profile_refuses_disk_persistence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_eph_") as tmp:
            root_state = Path(tmp) / "state.json"
            profiles_dir = Path(tmp) / "profiles"
            create_or_update_profile("scratch", profiles_dir=profiles_dir, ephemeral=True)

            out = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = cli.main(
                    [
                        "example.com",
                        "--vault",
                        "scratch",
                        "--state-file",
                        str(root_state),
                        "--target",
                        "none",
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("ephemeral", err.getvalue().lower())
            self.assertFalse(profile_state_path("scratch", profiles_dir).exists())

    def test_symlink_refusal_for_profile_config_and_state(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_sym_") as tmp:
            tmp_p = Path(tmp)
            profiles_dir = tmp_p / "profiles"
            outside = tmp_p / "outside.json"
            outside.write_text('{"name":"evil"}', encoding="utf-8")

            p1 = profiles_dir / "evil"
            p1.mkdir(parents=True, exist_ok=True)
            os.symlink(outside, p1 / "profile.json")
            with self.assertRaises(BrowserProfileError):
                load_profile("evil", profiles_dir)

            p2 = profiles_dir / "badstate"
            p2.mkdir(parents=True, exist_ok=True)
            (p2 / "profile.json").write_text('{"name":"badstate"}', encoding="utf-8")
            os.symlink(outside, p2 / "state.json")
            with self.assertRaises(BrowserProfileError):
                profile_state_path("badstate", profiles_dir)

    def test_load_profile_rejects_tampered_domains_schema_engine_encryption(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_tamper_") as tmp:
            profiles_dir = Path(tmp) / "profiles"
            cases = (
                ("bad-dom", '{"schemaVersion":1,"name":"bad-dom","domains":["com"]}'),
                ("bad-ver", '{"schemaVersion":2,"name":"bad-ver","domains":["example.com"]}'),
                ("bad-enc", '{"schemaVersion":1,"name":"bad-enc","encryption":"aes"}'),
                ("bad-eng", '{"schemaVersion":1,"name":"bad-eng","engine":"webkit"}'),
            )
            for pname, body in cases:
                pdir = profiles_dir / pname
                pdir.mkdir(parents=True, exist_ok=True)
                (pdir / "profile.json").write_text(body, encoding="utf-8")
                with self.assertRaises(BrowserProfileError, msg=f"must reject {pname}"):
                    load_profile(pname, profiles_dir)

    def test_launcher_three_primitives_validation_ssrf_crlf_and_seed_bounds(self) -> None:
        h_scheme = "http"
        hs_scheme = "https"
        w_scheme = "ws"
        ws_tls = "wss"
        crlf = chr(13) + chr(10)

        # 1. Valid attach / spawn / http primitives
        for good_attach in (
            f"{h_scheme}://127.0.0.1:9222",
            f"{h_scheme}://localhost:9222",
            f"{w_scheme}://[::1]:9222/devtools/browser/abc-123",
        ):
            res = validate_launcher_config({"driver": "attach", "cdpUrl": good_attach})
            self.assertEqual(res["driver"], "attach")
            self.assertEqual(res["cdpUrl"], good_attach)

        spawn_cfg = validate_launcher_config(
            {
                "driver": "spawn",
                "executable": "/opt/fingerprint-chromium/chrome",
                "seed": MAX_FINGERPRINT_SEED,
                "args": ["--fingerprint={seed}", "--user-data-dir={user_data_dir}"],
                "env": {"TZ": "America/Los_Angeles"},
            }
        )
        self.assertEqual(spawn_cfg["seed"], MAX_FINGERPRINT_SEED)

        http_cfg = validate_launcher_config(
            {
                "driver": "http",
                "start": {
                    "method": "post",
                    "url": f"{h_scheme}://127.0.0.1:54345/browser/open",
                    "headers": {"x-api-key": "secret_tok"},
                    "body": {"id": "p1"},
                },
                "wsPointer": "/data/ws",
                "stop": {
                    "method": "POST",
                    "url": f"{h_scheme}://127.0.0.1:54345/browser/close",
                    "body": {"id": "p1"},
                },
                "closeOnExit": True,
            }
        )
        self.assertEqual(http_cfg["start"]["method"], "POST")

        # 2. Fail-closed SSRF, CRLF, header override, env injection, and seed bounds
        bad_launchers = (
            {"driver": "attach", "cdpUrl": f"{h_scheme}://0.0.0.0:9222"},
            {"driver": "attach", "cdpUrl": f"{h_scheme}://192.168.1.10:9222"},
            {"driver": "attach", "cdpUrl": f"{h_scheme}://169.254.169.254:80"},
            {"driver": "attach", "cdpUrl": f"{h_scheme}://127.0.0.1"},
            {"driver": "attach", "cdpUrl": f"{h_scheme}://user:pw@127.0.0.1:9222"},
            {"driver": "attach", "cdpUrl": f"{h_scheme}://127.0.0.1:9222#frag"},
            {"driver": "attach", "cdpUrl": f"{hs_scheme}://127.0.0.1:9222"},
            {"driver": "attach", "cdpUrl": f"{ws_tls}://127.0.0.1:9222/devtools/browser/1"},
            {"driver": "spawn", "executable": "/opt/fp", "seed": 0},
            {"driver": "spawn", "executable": "/opt/fp", "seed": -5},
            {"driver": "spawn", "executable": "/opt/fp", "seed": MAX_FINGERPRINT_SEED + 1},
            {"driver": "spawn", "executable": "/opt/fp", "seed": True},
            {"driver": "spawn", "executable": "/opt/fp", "args": ["--fingerprint={seed}"]},
            {"driver": "spawn", "executable": "/opt/fp", "env": {"LD_PRELOAD": "/tmp/evil.so"}},
            {"driver": "spawn", "executable": "/opt/fp", "env": {"DYLD_INSERT_LIBRARIES": "/tmp/a.dylib"}},
            {
                "driver": "http",
                "start": {
                    "method": "POST",
                    "url": f"{h_scheme}://127.0.0.1:54345/browser/open",
                    "headers": {"Host": "evil.local"},
                },
                "wsPointer": "/data/ws",
            },
            {
                "driver": "http",
                "start": {
                    "method": "POST",
                    "url": f"{h_scheme}://127.0.0.1:54345/browser/open",
                    "headers": {"Authorization": f"Bearer tok{crlf}X-Pwn: 1"},
                },
                "wsPointer": "/data/ws",
            },
            {
                "driver": "http",
                "start": {"method": "GET", "url": f"{h_scheme}://127.0.0.1:50325/api/v1/browser/start"},
                "wsPointer": "data/ws/puppeteer",
            },
        )
        for bad in bad_launchers:
            with self.assertRaises(BrowserProfileError, msg=f"must reject {bad!r}"):
                validate_launcher_config(bad)

    def test_launcher_secret_headers_redacted_across_cli_and_summaries(self) -> None:
        h_scheme = "http"
        jwt_secret = "SHARD_SUPER_SECRET_JWT_TOKEN_991"
        key_secret = "BIT_SUPER_SECRET_API_KEY_882"
        with tempfile.TemporaryDirectory(prefix="sf_lred_") as tmp:
            root_state = Path(tmp) / "state.json"
            profiles_dir = Path(tmp) / "profiles"
            cfg_path, summary = create_or_update_profile(
                "shard-shop",
                profiles_dir=profiles_dir,
                require_proxy=False,
                emulation="passthrough",
                vendor="shardbrowser",
                external_id="prof_77",
                launcher={
                    "driver": "http",
                    "start": {
                        "method": "POST",
                        "url": f"{h_scheme}://127.0.0.1:40325/profiles/prof_77/start",
                        "headers": {
                            "Authorization": f"Bearer {jwt_secret}",
                            "x-api-key": key_secret,
                        },
                        "body": {},
                    },
                    "wsPointer": "/cdp/web_socket_debugger_url",
                    "stop": {
                        "method": "POST",
                        "url": f"{h_scheme}://127.0.0.1:40325/profiles/prof_77/stop",
                        "headers": {"Authorization": f"Bearer {jwt_secret}"},
                        "body": {},
                    },
                    "closeOnExit": True,
                },
            )
            self.assertEqual(stat.S_IMODE(os.lstat(cfg_path).st_mode), 0o600)
            self.assertEqual(summary["launcher_driver"], "http")
            self.assertTrue(summary["has_launcher_auth"])
            self.assertEqual(summary["emulation"], "passthrough")
            self.assertNotIn(jwt_secret, json.dumps(summary))
            self.assertNotIn(key_secret, json.dumps(summary))

            loaded = load_profile("shard-shop", profiles_dir)
            redacted = redact_profile_record(loaded, profiles_dir)
            self.assertNotIn(jwt_secret, json.dumps(redacted))

            for argv in (
                ["profile", "list", "--state-file", str(root_state)],
                ["profile", "list", "--state-file", str(root_state), "--json"],
                ["profile", "show", "shard-shop", "--state-file", str(root_state)],
                ["profile", "show", "shard-shop", "--state-file", str(root_state), "--json"],
                ["--vault", "shard-shop", "--status", "--target", "none", "--state-file", str(root_state), "--json"],
            ):
                with mock.patch("sessfork.cli.inspect_mcp_headless_shell", return_value={
                    "playwright_headless_shell": None,
                    "auto_pin_disabled": False,
                    "pinned_mcp_configs": [],
                    "unpinned_mcp_configs": [],
                    "stale_mcp_configs": [],
                    "cdp_mcp_configs": {},
                    "engine_modes": {},
                    "moli_binary": None,
                    "moli_version": None,
                    "rust_mcp_binary": None,
                    "rust_mcp_version": None,
                    "warning": None,
                }), mock.patch("sessfork.cli.list_cached_key_browsers", return_value=[]):
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        rc = cli.main(argv)
                self.assertEqual(rc, 0)
                text = buf.getvalue()
                self.assertNotIn(jwt_secret, text)
                self.assertNotIn(key_secret, text)

    def test_delete_profile_blocks_nested_symlink_inside_user_data(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_delsym_") as tmp:
            tmp_p = Path(tmp)
            profiles_dir = tmp_p / "profiles"
            outside_cookie = tmp_p / "precious.sqlite"
            outside_cookie.write_text("keep_alive", encoding="utf-8")

            create_or_update_profile("fp-sym", profiles_dir=profiles_dir)
            nested = profiles_dir / "fp-sym" / "user-data" / "Default"
            nested.mkdir(parents=True, exist_ok=True)
            os.symlink(outside_cookie, nested / "Cookies")

            with self.assertRaises(BrowserProfileError):
                delete_profile("fp-sym", profiles_dir)
            self.assertEqual(outside_cookie.read_text(encoding="utf-8"), "keep_alive")

    def test_mcp_setup_pins_launcher_profile_without_requiring_moli(self) -> None:
        from sessfork import mcp_setup
        from sessfork.vendors import build_attach_launcher

        with tempfile.TemporaryDirectory(prefix="sf_mcp_prof_") as tmp:
            tmp_p = Path(tmp)
            home = tmp_p / "home"
            home.mkdir(mode=0o700)
            root_state = tmp_p / "sessfork" / "state.json"
            profiles_dir = tmp_p / "sessfork" / "profiles"
            fake_rust = tmp_p / "bin" / "sessfork-mcp"
            fake_rust.parent.mkdir(parents=True)
            fake_rust.write_text("#!/bin/sh\n", encoding="utf-8")
            fake_rust.chmod(0o755)

            create_or_update_profile(
                "fp-us",
                profiles_dir=profiles_dir,
                launcher=build_attach_launcher("http://127.0.0.1:9222"),
                emulation="passthrough",
                ephemeral=True,
            )
            create_or_update_profile(
                "fp-eu",
                profiles_dir=profiles_dir,
                launcher=build_attach_launcher("http://127.0.0.1:9333"),
                emulation="passthrough",
            )

            with mock.patch("sessfork.mcp_setup.find_moli_binary", return_value=None), mock.patch(
                "sessfork.mcp_setup.find_rust_mcp_binary", return_value=fake_rust
            ):
                entry = mcp_setup.build_managed_moli_mcp_entry(
                    state_path=root_state,
                    rust_mcp_bin=fake_rust,
                    home=home,
                    profile="fp-us",
                    profiles_dir=profiles_dir,
                )
                self.assertEqual(entry["command"], str(fake_rust))
                self.assertIn("--profile=fp-us", entry["args"])
                self.assertIn(f"--profiles-dir={profiles_dir.resolve()}", entry["args"])
                self.assertFalse(any(a.startswith("--moli=") for a in entry["args"]))
                self.assertNotIn("SESSFORK_MOLI_PATH", entry["env"])

                updated = mcp_setup.ensure_mcp_configured(
                    ["claude"],
                    state_path=root_state,
                    home=home,
                    profile="fp-us",
                    profiles_dir=profiles_dir,
                )
                claude_cfg = home / ".claude.json"
                self.assertEqual(updated, [claude_cfg])
                doc = json.loads(claude_cfg.read_text(encoding="utf-8"))
                args1 = doc["mcpServers"]["sessfork-browser"]["args"]
                self.assertIn("--profile=fp-us", args1)
                self.assertIn(f"--profiles-dir={profiles_dir.resolve()}", args1)

                # Subsequent setup without --vault preserves pinned launcher profile instead of degrading to chrome
                mcp_setup.ensure_mcp_configured(["claude"], state_path=root_state, home=home)
                doc2 = json.loads(claude_cfg.read_text(encoding="utf-8"))
                self.assertIn("--profile=fp-us", doc2["mcpServers"]["sessfork-browser"]["args"])

                # Switching profile replaces previous --profile / --profiles-dir cleanly without duplicates
                mcp_setup.ensure_mcp_configured(
                    ["claude"],
                    state_path=root_state,
                    home=home,
                    profile="fp-eu",
                    profiles_dir=profiles_dir,
                )
                doc3 = json.loads(claude_cfg.read_text(encoding="utf-8"))
                args3 = doc3["mcpServers"]["sessfork-browser"]["args"]
                self.assertEqual([a for a in args3 if a.startswith("--profile=")], ["--profile=fp-eu"])
                self.assertEqual(
                    [a for a in args3 if a.startswith("--profiles-dir=")],
                    [f"--profiles-dir={profiles_dir.resolve()}"],
                )

                # CLI `sessfork --setup --vault fp-eu` wires root state + profile into MCP cleanly
                with mock.patch("sessfork.mcp_setup.real_user_home", return_value=home), mock.patch(
                    "sessfork.cli.target_mcp_config_paths", return_value=[claude_cfg]
                ), mock.patch("sessfork.cli.install_agent_skills", return_value=[]):
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        rc = cli.main(
                            [
                                "--setup",
                                "--vault",
                                "fp-eu",
                                "--target",
                                "claude",
                                "--state-file",
                                str(root_state),
                                "--json",
                            ]
                        )
                self.assertEqual(rc, 0)
                out_json = json.loads(buf.getvalue())
                self.assertEqual(out_json["profile"], "fp-eu")
                self.assertEqual(out_json["state_file"], str(root_state.resolve()))

    def test_select_profile_mode_and_vendor_slug_parity(self) -> None:
        from sessfork.mcp_setup import _select_profile_mode
        from sessfork.profiles import validate_vendor_slug

        self.assertEqual(_select_profile_mode(None, True, True), "dual")
        self.assertEqual(_select_profile_mode(None, False, True), "moli")
        self.assertEqual(_select_profile_mode("dual", False, True), "moli")
        self.assertEqual(_select_profile_mode("moli", True, False), "moli")

        self.assertEqual(validate_vendor_slug("Custom.Vendor-1"), "custom.vendor-1")
        with self.assertRaises(BrowserProfileError):
            validate_vendor_slug("bad..vendor")


if __name__ == "__main__":
    unittest.main()
