"""Comprehensive unit & integration tests for RFC-001 L1 Providers, Provenance, and L2 --packs setup."""

from __future__ import annotations

import io
import json
import os
import stat
import sys
import tempfile
import textwrap
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import sessfork.cli as cli
from sessfork.mcp_setup import ensure_mcp_configured
from sessfork.providers import (
    EXIT_AUTH_REQUIRED,
    EXIT_CRYPTO_UNSUPPORTED,
    EXIT_INTERNAL_ERROR,
    EXIT_INVALID_REQUEST,
    EXIT_OK,
    EXIT_PERMISSION_DENIED,
    EXIT_POLICY_BLOCKED,
    EXIT_SOURCE_UNAVAILABLE,
    EXIT_TIMEOUT,
    MAX_STAGING_BYTES,
    PROVIDER_PROTOCOL,
    ProviderError,
    discover_external_provider_binary,
    list_providers,
    sync_with_provider,
    validate_provider_name,
)
from sessfork.state import (
    MAX_TTL_SECS,
    clear_state,
    load_provenance,
    load_storage_state,
    provenance_sidecar_path,
    prune_state,
    summarize_state,
    upsert_session_state,
)


def _write_mock_provider(directory: Path, name: str, body: str, mode: int = 0o700) -> Path:
    """Create a real executable `sessfork-provider-<name>` Python script."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    exe = directory / f"sessfork-provider-{name}"
    script = f"#!{sys.executable}\n" + textwrap.dedent(body).lstrip()
    exe.write_text(script, encoding="utf-8")
    os.chmod(exe, mode)
    return exe


_STANDARD_MOCK_BODY = r"""
import json, os, sys, time, subprocess

args = sys.argv[1:]
cmd = args[0] if args else ""
mode = os.environ.get("MOCK_MODE", "ok")

if cmd == "describe":
    print(json.dumps({
        "protocol": "sessfork.provider.v1",
        "name": os.environ.get("MOCK_NAME", "mock"),
        "version": "1.2.3",
        "description": "Mock test provider",
        "platforms": ["darwin", "linux"],
        "capabilities": ["cookies", "localStorage", "ttl"],
        "requiresUserGesture": False,
        "options": {"profile": {"type": "string"}},
    }))
    sys.exit(0)

if cmd == "health":
    print(json.dumps({
        "protocol": "sessfork.provider.v1",
        "ok": True,
        "ready": True,
        "detail": "mock healthy",
    }))
    sys.exit(0)

if cmd == "sync":
    staging = None
    for i, a in enumerate(args):
        if a == "--staging-file" and i + 1 < len(args):
            staging = args[i + 1]
    req = json.loads(sys.stdin.read() or "{}")
    if os.environ.get("MOCK_CAPTURE_PATH"):
        with open(os.environ["MOCK_CAPTURE_PATH"], "w", encoding="utf-8") as fh:
            json.dump({"argv": args, "req": req}, fh)

    if mode.startswith("exit:"):
        code = int(mode.split(":", 1)[1])
        err_map = {
            1: "INTERNAL_ERROR",
            2: "INVALID_REQUEST",
            10: "AUTH_REQUIRED",
            11: "PERMISSION_DENIED",
            12: "SOURCE_UNAVAILABLE",
            13: "CRYPTO_UNSUPPORTED",
            14: "TIMEOUT",
            15: "POLICY_BLOCKED",
        }
        print(json.dumps({
            "protocol": "sessfork.provider.v1",
            "requestId": req.get("requestId"),
            "ok": False,
            "provider": "mock",
            "error": {
                "code": err_map.get(code, "INTERNAL_ERROR"),
                "message": f"Simulated failure {code}",
                "hint": "Simulated hint",
                "retryable": code == 14,
            },
        }))
        sys.exit(code)

    if mode == "stdout_overflow":
        with open(staging, "w", encoding="utf-8") as fh:
            json.dump({"cookies": [], "origins": []}, fh)
        sys.stdout.write("X" * (70 * 1024))
        sys.stdout.flush()
        sys.exit(0)

    if mode == "bad_request_id":
        with open(staging, "w", encoding="utf-8") as fh:
            json.dump({"cookies": [], "origins": []}, fh)
        print(json.dumps({
            "protocol": "sessfork.provider.v1",
            "requestId": "req_wrong_id",
            "ok": True,
            "provider": "mock",
        }))
        sys.exit(0)

    if mode == "bad_protocol":
        with open(staging, "w", encoding="utf-8") as fh:
            json.dump({"cookies": [], "origins": []}, fh)
        print(json.dumps({
            "protocol": "sessfork.provider.v999",
            "requestId": req.get("requestId"),
            "ok": True,
            "provider": "mock",
        }))
        sys.exit(0)

    if mode == "short_and_long_ttl":
        now = time.time()
        with open(staging, "w", encoding="utf-8") as fh:
            json.dump({
                "cookies": [
                    {
                        "name": "short_exp",
                        "value": "short_val_1234567890",
                        "domain": ".github.com",
                        "path": "/",
                        "expires": now + 120,
                        "httpOnly": True,
                        "secure": True,
                        "sameSite": "Lax",
                    },
                    {
                        "name": "session_ck",
                        "value": "sess_val_1234567890",
                        "domain": ".github.com",
                        "path": "/",
                        "expires": -1,
                        "httpOnly": False,
                        "secure": True,
                        "sameSite": "Lax",
                    },
                    {
                        "name": "long_exp",
                        "value": "long_val_1234567890",
                        "domain": ".github.com",
                        "path": "/",
                        "expires": now + 86400 * 10,
                        "httpOnly": False,
                        "secure": True,
                        "sameSite": "Lax",
                    },
                ],
                "origins": [],
            }, fh)
        print(json.dumps({
            "protocol": "sessfork.provider.v1",
            "requestId": req.get("requestId"),
            "ok": True,
            "provider": "mock",
            "providerVersion": "1.2.3",
            "method": "mock-bridge",
            "sourceLabel": "mock-ttl",
            "domains": req.get("domains", []),
            "counts": {"cookies": 3, "httpOnlyCookies": 1, "origins": 0, "localStorageKeys": 0},
        }))
        sys.exit(0)

    if mode == "timeout_pg":
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        pid_file = os.environ.get("MOCK_CHILD_PID_FILE")
        if pid_file:
            with open(pid_file, "w", encoding="utf-8") as fh:
                fh.write(f"{os.getpid()},{child.pid}")
        time.sleep(60)
        sys.exit(0)

    if mode == "symlink_staging":
        target = os.environ["MOCK_SYMLINK_TARGET"]
        os.unlink(staging)
        os.symlink(target, staging)
        print(json.dumps({
            "protocol": "sessfork.provider.v1",
            "requestId": req.get("requestId"),
            "ok": True,
            "provider": "mock",
            "providerVersion": "1.2.3",
            "method": "mock-sync",
            "sourceLabel": "mock-src",
            "domains": req.get("domains", []),
            "counts": {"cookies": 1, "httpOnlyCookies": 0, "origins": 0, "localStorageKeys": 0},
        }))
        sys.exit(0)

    if mode == "bad_mode_staging":
        with open(staging, "w", encoding="utf-8") as fh:
            json.dump({"cookies": [], "origins": []}, fh)
        os.chmod(staging, 0o644)
        print(json.dumps({
            "protocol": "sessfork.provider.v1",
            "requestId": req.get("requestId"),
            "ok": True,
            "provider": "mock",
            "providerVersion": "1.2.3",
            "method": "mock-sync",
            "sourceLabel": "mock-src",
            "domains": req.get("domains", []),
            "counts": {"cookies": 0, "httpOnlyCookies": 0, "origins": 0, "localStorageKeys": 0},
        }))
        sys.exit(0)

    if mode == "oversize_staging":
        # Exceed 16 MiB
        with open(staging, "wb") as fh:
            fh.write(b'{"cookies":[],"origins":[],"pad":"')
            chunk = b"A" * (1024 * 1024)
            for _ in range(17):
                fh.write(chunk)
            fh.write(b'"}')
        print(json.dumps({
            "protocol": "sessfork.provider.v1",
            "requestId": req.get("requestId"),
            "ok": True,
            "provider": "mock",
            "providerVersion": "1.2.3",
            "method": "mock-sync",
            "sourceLabel": "mock-src",
            "domains": req.get("domains", []),
            "counts": {"cookies": 0, "httpOnlyCookies": 0, "origins": 0, "localStorageKeys": 0},
        }))
        sys.exit(0)

    now = time.time()
    cookies = []
    origins = []

    if mode == "all_foreign":
        cookies = [{
            "name": "evil_sid",
            "value": "evil_secret_value_12345",
            "domain": ".evil.example",
            "path": "/",
            "expires": now + 9999,
            "httpOnly": True,
            "secure": True,
            "sameSite": "Lax",
        }]
        origins = [{
            "origin": "https://evil.example",
            "localStorage": [{"name": "k", "value": "v_evil_0123456789"}],
        }]
    else:
        for d in req.get("domains", []):
            cookies.append({
                "name": f"sid_{d.replace('.', '_')}",
                "value": f"SUPER_SECRET_COOKIE_{d}_987654",
                "domain": f".{d}",
                "path": "/",
                "expires": now + 86400 * 30,
                "httpOnly": True,
                "secure": True,
                "sameSite": "Lax",
            })
            origins.append({
                "origin": f"https://{d}",
                "localStorage": [{"name": "auth_token", "value": f"LS_SECRET_VALUE_{d}_ABCDEF12"}],
            })
        if mode == "mixed_foreign":
            cookies.append({
                "name": "foreign_cookie",
                "value": "foreign_cookie_secret_0001",
                "domain": ".attacker.example",
                "path": "/",
                "expires": now + 3600,
                "httpOnly": False,
                "secure": True,
                "sameSite": "Lax",
            })
            origins.append({
                "origin": "https://attacker.example",
                "localStorage": [{"name": "x", "value": "foreign_ls_secret_0001"}],
            })

    with open(staging, "w", encoding="utf-8") as fh:
        json.dump({"cookies": cookies, "origins": origins}, fh)

    receipt = {
        "protocol": "sessfork.provider.v1",
        "requestId": req.get("requestId"),
        "ok": True,
        "provider": "mock",
        "providerVersion": "1.2.3",
        "method": "mock-bridge",
        "sourceLabel": "mock-profile",
        "domains": req.get("domains", []),
        "counts": {
            "cookies": len(cookies),
            "httpOnlyCookies": sum(1 for c in cookies if c.get("httpOnly")),
            "origins": len(origins),
            "localStorageKeys": sum(len(o["localStorage"]) for o in origins),
        },
        "ttlSecs": req.get("ttlSecs", 0),
        "warnings": [],
    }

    if mode == "echo_cookie_stdout":
        receipt["warnings"] = [f"leaked {cookies[0]['value']}"]
    elif mode == "echo_ls_stderr":
        sys.stderr.write(f"debug leaked {origins[0]['localStorage'][0]['value']}\n")
    elif mode == "echo_jwt_stdout":
        receipt["warnings"] = ["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEyMzQ1In0.sig999999999"]
    elif mode == "echo_jwt_stderr_fail":
        sys.stderr.write("error eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEyMzQ1In0.sig999999999\n")
        sys.exit(10)

    print(json.dumps(receipt))
    sys.exit(0)
"""


class ProviderProtocolTests(unittest.TestCase):
    def _setup_sandbox(self, tmp: str) -> tuple[Path, Path, Path]:
        home = Path(tmp) / "home"
        sessfork_dir = home / ".sessfork"
        prov_dir = sessfork_dir / "providers"
        prov_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(sessfork_dir, 0o700)
        os.chmod(prov_dir, 0o700)
        state_path = sessfork_dir / "state.json"
        return home, prov_dir, state_path

    def test_external_provider_describe_health_sync_happy_path_and_ttl(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_prov_ok_") as tmp:
            home, prov_dir, state_path = self._setup_sandbox(tmp)
            _write_mock_provider(prov_dir, "mock", _STANDARD_MOCK_BODY, mode=0o700)
            capture_path = Path(tmp) / "capture.json"

            env = {
                "SESSFORK_HOME": str(home),
                "MOCK_MODE": "ok",
                "MOCK_CAPTURE_PATH": str(capture_path),
            }
            with mock.patch.dict(os.environ, env, clear=False):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = cli.main(
                        [
                            "github.com",
                            "linear.app",
                            "--provider",
                            "mock",
                            "--ttl",
                            "3600",
                            "--provider-opt",
                            "profile=corp-1",
                            "--state-file",
                            str(state_path),
                            "--target",
                            "none",
                            "--json",
                        ]
                    )
                self.assertEqual(rc, EXIT_OK)
                payload = json.loads(out.getvalue())
                self.assertTrue(payload["ok"])
                self.assertEqual(payload["provider"], "mock")
                self.assertEqual(payload["forked_cookies"], 2)
                self.assertEqual(payload["forked_local_storage_keys"], 2)
                self.assertEqual(payload["ttl_secs"], 3600)

                # Verify stdin schema and zero secrets/options passed in argv
                captured = json.loads(capture_path.read_text(encoding="utf-8"))
                self.assertNotIn("corp-1", " ".join(captured["argv"]))
                self.assertEqual(captured["req"]["protocol"], PROVIDER_PROTOCOL)
                self.assertEqual(captured["req"]["action"], "sync")
                self.assertEqual(captured["req"]["domains"], ["github.com", "linear.app"])
                self.assertEqual(captured["req"]["ttlSecs"], 3600)
                self.assertEqual(captured["req"]["options"], {"profile": "corp-1"})

                # Verify state.json remains pure standard Playwright JSON (no provenance key!)
                raw_state = json.loads(state_path.read_text(encoding="utf-8"))
                self.assertEqual(sorted(raw_state.keys()), ["cookies", "origins"])
                self.assertEqual(stat.S_IMODE(os.stat(state_path).st_mode), 0o600)

                # Verify cookie expires clamped <= now + 3600 + slack
                now = time.time()
                for ck in raw_state["cookies"]:
                    self.assertLessEqual(ck["expires"], now + 3605)
                    self.assertGreater(ck["expires"], now + 3500)

                # Verify ttl.json written
                ttl_path = state_path.parent / "ttl.json"
                self.assertTrue(ttl_path.is_file())
                ttl_doc = json.loads(ttl_path.read_text(encoding="utf-8"))
                self.assertIn("github.com", ttl_doc["domains"])
                self.assertIn("linear.app", ttl_doc["domains"])

                # Verify provenance.json written atomically 0600 with RFC §2.2.5 exact schema
                prov_path = provenance_sidecar_path(state_path)
                self.assertTrue(prov_path.is_file())
                self.assertEqual(stat.S_IMODE(os.stat(prov_path).st_mode), 0o600)
                prov_doc = load_provenance(state_path)
                self.assertEqual(prov_doc["schemaVersion"], 1)
                gh_prov = prov_doc["domains"]["github.com"]
                self.assertEqual(gh_prov["provider"], "mock")
                self.assertEqual(gh_prov["providerVersion"], "1.2.3")
                self.assertEqual(gh_prov["method"], "mock-bridge")
                self.assertEqual(gh_prov["sourceLabel"], "mock-profile")
                self.assertEqual(gh_prov["cookies"], 1)
                self.assertEqual(gh_prov["httpOnlyCookies"], 1)
                self.assertEqual(gh_prov["origins"], 1)
                self.assertEqual(gh_prov["localStorageKeys"], 1)
                self.assertEqual(gh_prov["droppedForeignCookies"], 0)
                self.assertEqual(gh_prov["droppedForeignOrigins"], 0)
                self.assertIsInstance(gh_prov["ttlExpiresAt"], int)

                # Verify staging dir left completely empty
                staging_dir = state_path.parent / ".staging"
                self.assertEqual(list(staging_dir.iterdir()), [])

                # Verify providers health subcommand
                h_out = io.StringIO()
                with redirect_stdout(h_out):
                    rc_h = cli.main(["providers", "health", "mock", "--json"])
                self.assertEqual(rc_h, 0)
                h_doc = json.loads(h_out.getvalue())
                self.assertTrue(h_doc["ok"])
                self.assertTrue(h_doc["ready"])

    def test_foreign_domain_drop_and_all_foreign_policy_blocked(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_prov_for_") as tmp:
            home, prov_dir, state_path = self._setup_sandbox(tmp)
            _write_mock_provider(prov_dir, "mock", _STANDARD_MOCK_BODY, mode=0o700)

            # 1. Mixed foreign: keeps github.com, drops attacker.example & records counts
            with mock.patch.dict(os.environ, {"SESSFORK_HOME": str(home), "MOCK_MODE": "mixed_foreign"}):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = cli.main(
                        [
                            "github.com",
                            "--provider",
                            "mock",
                            "--state-file",
                            str(state_path),
                            "--target",
                            "none",
                            "--json",
                        ]
                    )
                self.assertEqual(rc, EXIT_OK)
                res = json.loads(out.getvalue())
                self.assertEqual(res["dropped_foreign_cookies"], 1)
                self.assertEqual(res["dropped_foreign_origins"], 1)
                st = load_storage_state(state_path)
                self.assertEqual([c["domain"] for c in st["cookies"]], [".github.com"])
                self.assertEqual([o["origin"] for o in st["origins"]], ["https://github.com"])
                prov = load_provenance(state_path)["domains"]["github.com"]
                self.assertEqual(prov["droppedForeignCookies"], 1)
                self.assertEqual(prov["droppedForeignOrigins"], 1)

            before_bytes = state_path.read_bytes()

            # 2. 100%-foreign: POLICY_BLOCKED (15), existing state.json preserved untouched
            with mock.patch.dict(os.environ, {"SESSFORK_HOME": str(home), "MOCK_MODE": "all_foreign"}):
                out = io.StringIO()
                err = io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    rc = cli.main(
                        [
                            "linear.app",
                            "--provider",
                            "mock",
                            "--state-file",
                            str(state_path),
                            "--target",
                            "none",
                            "--json",
                        ]
                    )
                self.assertEqual(rc, EXIT_POLICY_BLOCKED)
                err_doc = json.loads(out.getvalue())
                self.assertFalse(err_doc["ok"])
                self.assertEqual(err_doc["error"]["code"], "POLICY_BLOCKED")
                self.assertEqual(state_path.read_bytes(), before_bytes)

    def test_zero_secret_echo_violations_in_stdout_and_stderr(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_prov_echo_") as tmp:
            home, prov_dir, state_path = self._setup_sandbox(tmp)
            _write_mock_provider(prov_dir, "mock", _STANDARD_MOCK_BODY, mode=0o700)

            cases = [
                ("echo_cookie_stdout", "SUPER_SECRET_COOKIE_github.com_987654"),
                ("echo_ls_stderr", "LS_SECRET_VALUE_github.com_ABCDEF12"),
                ("echo_jwt_stdout", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"),
                ("echo_jwt_stderr_fail", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"),
            ]
            for mode_name, secret_token in cases:
                with self.subTest(mode=mode_name):
                    with mock.patch.dict(os.environ, {"SESSFORK_HOME": str(home), "MOCK_MODE": mode_name}):
                        out = io.StringIO()
                        err = io.StringIO()
                        with redirect_stdout(out), redirect_stderr(err):
                            rc = cli.main(
                                [
                                    "github.com",
                                    "--provider",
                                    "mock",
                                    "--state-file",
                                    str(state_path),
                                    "--target",
                                    "none",
                                    "--json",
                                ]
                            )
                        self.assertEqual(rc, EXIT_POLICY_BLOCKED)
                        combined = out.getvalue() + err.getvalue()
                        self.assertNotIn(secret_token, combined)
                        err_doc = json.loads(out.getvalue())
                        self.assertEqual(err_doc["error"]["code"], "POLICY_BLOCKED")
                        self.assertEqual(err_doc["error"]["subcode"], "PROVIDER_SECRET_ECHO_VIOLATION")
                        self.assertFalse(state_path.exists())
                        self.assertEqual(list((state_path.parent / ".staging").iterdir()), [])

    def test_staging_symlink_bad_mode_and_oversize_rejected_and_cleaned(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_prov_stage_") as tmp:
            home, prov_dir, state_path = self._setup_sandbox(tmp)
            _write_mock_provider(prov_dir, "mock", _STANDARD_MOCK_BODY, mode=0o700)
            victim = Path(tmp) / "victim.json"
            victim.write_text('{"cookies":[],"origins":[]}', encoding="utf-8")

            for mode_name in ("symlink_staging", "bad_mode_staging", "oversize_staging"):
                with self.subTest(mode=mode_name):
                    env = {
                        "SESSFORK_HOME": str(home),
                        "MOCK_MODE": mode_name,
                        "MOCK_SYMLINK_TARGET": str(victim),
                    }
                    with mock.patch.dict(os.environ, env):
                        out = io.StringIO()
                        with redirect_stdout(out):
                            rc = cli.main(
                                [
                                    "github.com",
                                    "--provider",
                                    "mock",
                                    "--state-file",
                                    str(state_path),
                                    "--target",
                                    "none",
                                    "--json",
                                ]
                            )
                        self.assertEqual(rc, EXIT_POLICY_BLOCKED)
                        self.assertFalse(state_path.exists())
                        self.assertTrue(victim.exists())
                        self.assertEqual(list((state_path.parent / ".staging").iterdir()), [])

    def test_bad_slug_world_writable_symlink_and_relative_path_rejections(self) -> None:
        # 1. Invalid slugs fail closed with exit code 2
        for bad in ("", "../evil", "BadUpper", "-leading", "a/b", "a\\b", "mock\n", "a" * 33, "has space"):
            with self.subTest(bad_slug=bad):
                with self.assertRaises(ProviderError) as ctx:
                    validate_provider_name(bad)
                self.assertEqual(ctx.exception.exit_code, EXIT_INVALID_REQUEST)

        # 2. World-writable / symlink / relative PATH provider rejection
        with tempfile.TemporaryDirectory(prefix="sf_prov_sec_") as tmp:
            home, prov_dir, state_path = self._setup_sandbox(tmp)
            bad_bin = _write_mock_provider(prov_dir, "writable", _STANDARD_MOCK_BODY, mode=0o777)
            os.chmod(bad_bin, 0o777)

            with self.assertRaises(ProviderError) as ctx:
                discover_external_provider_binary("writable", base_dir=home / ".sessfork", path_env="")
            self.assertEqual(ctx.exception.exit_code, EXIT_POLICY_BLOCKED)

            # Symlinked provider in PATH rejected
            path_dir = Path(tmp) / "bin"
            path_dir.mkdir(mode=0o755)
            real_target = _write_mock_provider(Path(tmp) / "other", "real", _STANDARD_MOCK_BODY, mode=0o700)
            os.symlink(real_target, path_dir / "sessfork-provider-symprov")
            with self.assertRaises(ProviderError) as ctx:
                discover_external_provider_binary("symprov", base_dir=home / ".sessfork", path_env=str(path_dir))
            self.assertEqual(ctx.exception.exit_code, EXIT_POLICY_BLOCKED)

            # Relative PATH entry `.` must be skipped
            rel_dir = Path(tmp) / "relcwd"
            _write_mock_provider(rel_dir, "relonly", _STANDARD_MOCK_BODY, mode=0o700)
            old_cwd = os.getcwd()
            try:
                os.chdir(rel_dir)
                with self.assertRaises(ProviderError) as ctx:
                    discover_external_provider_binary("relonly", base_dir=home / ".sessfork", path_env=".:")
                self.assertEqual(ctx.exception.exit_code, EXIT_SOURCE_UNAVAILABLE)
            finally:
                os.chdir(old_cwd)

            # Non-0700 ~/.sessfork/providers dir rejected
            _write_mock_provider(prov_dir, "goodbin", _STANDARD_MOCK_BODY, mode=0o700)
            os.chmod(prov_dir, 0o755)
            try:
                with self.assertRaises(ProviderError) as ctx:
                    discover_external_provider_binary("goodbin", base_dir=home / ".sessfork", path_env="")
                self.assertEqual(ctx.exception.exit_code, EXIT_POLICY_BLOCKED)
            finally:
                os.chmod(prov_dir, 0o700)

            # Bad domain filters & --all-domains on external provider fail closed (exit 2)
            with mock.patch.dict(os.environ, {"SESSFORK_HOME": str(home)}):
                for bad_dom in ("com", "co.uk", "github.io", "user@github.com"):
                    err = io.StringIO()
                    with redirect_stderr(err):
                        rc = cli.main(
                            [bad_dom, "--provider", "goodbin", "--state-file", str(state_path), "--target", "none"]
                        )
                    self.assertEqual(rc, EXIT_INVALID_REQUEST)
                err = io.StringIO()
                with redirect_stderr(err):
                    rc = cli.main(
                        ["--all-domains", "--provider", "goodbin", "--state-file", str(state_path), "--target", "none"]
                    )
                self.assertEqual(rc, EXIT_INVALID_REQUEST)

    def test_timeout_kills_process_group_and_cleans_staging(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_prov_to_") as tmp:
            home, prov_dir, state_path = self._setup_sandbox(tmp)
            _write_mock_provider(prov_dir, "mock", _STANDARD_MOCK_BODY, mode=0o700)
            pid_file = Path(tmp) / "pids.txt"

            env = {
                "SESSFORK_HOME": str(home),
                "MOCK_MODE": "timeout_pg",
                "MOCK_CHILD_PID_FILE": str(pid_file),
            }
            with mock.patch.dict(os.environ, env):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = cli.main(
                        [
                            "github.com",
                            "--provider",
                            "mock",
                            "--provider-timeout",
                            "1",
                            "--state-file",
                            str(state_path),
                            "--target",
                            "none",
                            "--json",
                        ]
                    )
                self.assertEqual(rc, EXIT_TIMEOUT)
                err_doc = json.loads(out.getvalue())
                self.assertEqual(err_doc["error"]["code"], "TIMEOUT")
                self.assertTrue(err_doc["error"]["retryable"])
                self.assertEqual(list((state_path.parent / ".staging").iterdir()), [])

                if pid_file.is_file():
                    parent_pid, child_pid = (int(x) for x in pid_file.read_text(encoding="utf-8").split(","))
                    # Brief settle for OS reap
                    time.sleep(0.2)
                    for pid in (parent_pid, child_pid):
                        with self.assertRaises(ProcessLookupError):
                            os.kill(pid, 0)

    def test_standardized_exit_codes_table(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_prov_ec_") as tmp:
            home, prov_dir, state_path = self._setup_sandbox(tmp)
            _write_mock_provider(prov_dir, "mock", _STANDARD_MOCK_BODY, mode=0o700)

            expected = [
                (EXIT_INTERNAL_ERROR, "INTERNAL_ERROR"),
                (EXIT_INVALID_REQUEST, "INVALID_REQUEST"),
                (EXIT_AUTH_REQUIRED, "AUTH_REQUIRED"),
                (EXIT_PERMISSION_DENIED, "PERMISSION_DENIED"),
                (EXIT_SOURCE_UNAVAILABLE, "SOURCE_UNAVAILABLE"),
                (EXIT_CRYPTO_UNSUPPORTED, "CRYPTO_UNSUPPORTED"),
                (EXIT_TIMEOUT, "TIMEOUT"),
                (EXIT_POLICY_BLOCKED, "POLICY_BLOCKED"),
            ]
            for exit_code, err_code in expected:
                with self.subTest(exit_code=exit_code, err_code=err_code):
                    with mock.patch.dict(
                        os.environ,
                        {"SESSFORK_HOME": str(home), "MOCK_MODE": f"exit:{exit_code}"},
                    ):
                        out = io.StringIO()
                        with redirect_stdout(out):
                            rc = cli.main(
                                [
                                    "github.com",
                                    "--provider",
                                    "mock",
                                    "--state-file",
                                    str(state_path),
                                    "--target",
                                    "none",
                                    "--json",
                                ]
                            )
                        self.assertEqual(rc, exit_code)
                        doc = json.loads(out.getvalue())
                        self.assertFalse(doc["ok"])
                        self.assertEqual(doc["error"]["code"], err_code)

    def test_builtin_file_import_and_external_provider_override(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_prov_file_") as tmp:
            home, prov_dir, state_path = self._setup_sandbox(tmp)
            src_json = Path(tmp) / "export.json"
            now = time.time()
            src_json.write_text(
                json.dumps(
                    {
                        "cookies": [
                            {
                                "name": "gh_sess",
                                "value": "FILE_IMPORT_SECRET_TOKEN_01",
                                "domain": ".github.com",
                                "path": "/",
                                "expires": now + 86400 * 10,
                                "httpOnly": True,
                                "secure": True,
                                "sameSite": "Lax",
                            },
                            {
                                "name": "evil_sess",
                                "value": "FOREIGN_SECRET_TOKEN_02",
                                "domain": ".other.example",
                                "path": "/",
                                "expires": now + 86400,
                                "httpOnly": False,
                                "secure": True,
                                "sameSite": "Lax",
                            },
                        ],
                        "origins": [
                            {
                                "origin": "https://github.com",
                                "localStorage": [{"name": "pref", "value": "dark"}],
                            },
                            {
                                "origin": "https://other.example",
                                "localStorage": [{"name": "bad", "value": "dropme"}],
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )

            # Happy path file-import with allowlist filtering & TTL clamping
            out = io.StringIO()
            with redirect_stdout(out):
                rc = cli.main(
                    [
                        "github.com",
                        "--provider",
                        "file-import",
                        "--provider-opt",
                        f"file={src_json}",
                        "--ttl",
                        "1800",
                        "--state-file",
                        str(state_path),
                        "--target",
                        "none",
                        "--json",
                    ]
                )
            self.assertEqual(rc, EXIT_OK)
            res = json.loads(out.getvalue())
            self.assertEqual(res["provider"], "file-import")
            self.assertEqual(res["forked_cookies"], 1)
            self.assertEqual(res["dropped_foreign_cookies"], 1)
            self.assertEqual(res["dropped_foreign_origins"], 1)
            st = load_storage_state(state_path)
            self.assertEqual([c["domain"] for c in st["cookies"]], [".github.com"])
            self.assertLessEqual(st["cookies"][0]["expires"], now + 1805)
            prov = load_provenance(state_path)["domains"]["github.com"]
            self.assertEqual(prov["provider"], "file-import")
            self.assertEqual(prov["sourceLabel"], "export.json")

            # Symlinked source file refused with POLICY_BLOCKED (15)
            sym_src = Path(tmp) / "sym.json"
            os.symlink(src_json, sym_src)
            out = io.StringIO()
            with redirect_stdout(out):
                rc_sym = cli.main(
                    [
                        "github.com",
                        "--provider",
                        "file-import",
                        "--provider-opt",
                        f"file={sym_src}",
                        "--state-file",
                        str(state_path),
                        "--target",
                        "none",
                        "--json",
                    ]
                )
            self.assertEqual(rc_sym, EXIT_POLICY_BLOCKED)

            # --external-provider bypasses built-in registry for `file-import`
            _write_mock_provider(prov_dir, "file-import", _STANDARD_MOCK_BODY, mode=0o700)
            with mock.patch.dict(os.environ, {"SESSFORK_HOME": str(home), "MOCK_NAME": "file-import"}):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc_ext = cli.main(
                        [
                            "linear.app",
                            "--provider",
                            "file-import",
                            "--external-provider",
                            "--state-file",
                            str(state_path),
                            "--target",
                            "none",
                            "--json",
                        ]
                    )
                self.assertEqual(rc_ext, EXIT_OK)
                ext_prov = load_provenance(state_path)["domains"]["linear.app"]
                self.assertEqual(ext_prov["method"], "mock-bridge")

    def test_providers_list_json_includes_builtins_and_valid_external_only(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_prov_list_") as tmp:
            home, prov_dir, state_path = self._setup_sandbox(tmp)
            _write_mock_provider(prov_dir, "mock", _STANDARD_MOCK_BODY, mode=0o700)
            bad = _write_mock_provider(prov_dir, "unsafe-ww", _STANDARD_MOCK_BODY, mode=0o777)
            os.chmod(bad, 0o777)

            with mock.patch.dict(os.environ, {"SESSFORK_HOME": str(home), "PATH": ""}, clear=False):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = cli.main(["providers", "list", "--state-file", str(state_path), "--json"])
                self.assertEqual(rc, EXIT_OK)
                doc = json.loads(out.getvalue())
                self.assertTrue(doc["ok"])
                self.assertEqual(doc["protocol"], PROVIDER_PROTOCOL)
                names = [p["name"] for p in doc["providers"]]
                for builtin in ("chrome-local", "native-host", "fingerprint-vendor", "file-import"):
                    self.assertIn(builtin, names)
                self.assertIn("mock", names)
                self.assertNotIn("unsafe-ww", names)

    def test_provenance_clear_prune_unknown_fields_and_status_json(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_prov_life_") as tmp:
            home, _, state_path = self._setup_sandbox(tmp)
            now = time.time()
            upsert_session_state(
                new_cookies=[
                    {
                        "name": "a_tok",
                        "value": "RAW_SECRET_ALPHA_999999",
                        "domain": ".alpha.example",
                        "path": "/",
                        "expires": now + 3600,
                        "httpOnly": True,
                        "secure": True,
                        "sameSite": "Lax",
                    },
                    {
                        "name": "b_tok",
                        "value": "RAW_SECRET_BETA_888888",
                        "domain": ".beta.example",
                        "path": "/",
                        "expires": now - 60,  # already expired
                        "httpOnly": False,
                        "secure": True,
                        "sameSite": "Lax",
                    },
                ],
                new_origins=[],
                refreshed_domains=["alpha.example", "beta.example"],
                state_path=state_path,
                provenance={
                    "alpha.example": {
                        "provider": "mock",
                        "providerVersion": "1.2.3",
                        "method": "mock-bridge",
                        "sourceLabel": "alpha-src",
                        "syncedAt": int(now),
                        "ttlExpiresAt": None,
                        "cookies": 1,
                        "httpOnlyCookies": 1,
                        "origins": 0,
                        "localStorageKeys": 0,
                        "droppedForeignCookies": 0,
                        "droppedForeignOrigins": 0,
                    },
                    "beta.example": {
                        "provider": "native-host",
                        "providerVersion": "0.8.0",
                        "method": "chrome-mv3-extension",
                        "sourceLabel": "Chrome/Default",
                        "syncedAt": int(now),
                        "ttlExpiresAt": None,
                        "cookies": 1,
                        "httpOnlyCookies": 0,
                        "origins": 0,
                        "localStorageKeys": 0,
                        "droppedForeignCookies": 0,
                        "droppedForeignOrigins": 0,
                    },
                },
            )

            # Inject an unknown sibling field (simulating Rust or third-party provider metadata)
            prov_path = provenance_sidecar_path(state_path)
            raw_prov = json.loads(prov_path.read_text(encoding="utf-8"))
            raw_prov["domains"]["alpha.example"]["customRustNote"] = "keep-me"
            prov_path.write_text(json.dumps(raw_prov, indent=2) + "\n", encoding="utf-8")
            os.chmod(prov_path, 0o600)

            # --status --json reports per-domain provider metadata with 0 secrets
            with mock.patch.dict(os.environ, {"SESSFORK_HOME": str(home)}):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = cli.main(["--status", "--state-file", str(state_path), "--target", "none", "--json"])
                self.assertEqual(rc, 0)
                status_text = out.getvalue()
                self.assertNotIn("RAW_SECRET_ALPHA_999999", status_text)
                self.assertNotIn("RAW_SECRET_BETA_888888", status_text)
                status_doc = json.loads(status_text)
                self.assertEqual(status_doc["domains"]["alpha.example"]["provider"], "mock")
                self.assertEqual(status_doc["provenance"]["alpha.example"]["provider"], "mock")
                self.assertEqual(status_doc["provenance"]["beta.example"]["provider"], "native-host")

            # prune_state removes beta.example (expired cookie -> 0 entries) and preserves alpha.example + customRustNote
            prune_state(state_path=state_path)
            raw_after_prune = json.loads(prov_path.read_text(encoding="utf-8"))
            self.assertIn("alpha.example", raw_after_prune["domains"])
            self.assertNotIn("beta.example", raw_after_prune["domains"])
            self.assertEqual(raw_after_prune["domains"]["alpha.example"]["customRustNote"], "keep-me")

            # clear_state(["alpha.example"]) removes last entry and deletes provenance.json completely
            clear_state(["alpha.example"], state_path=state_path)
            self.assertFalse(prov_path.exists())

    def test_provenance_aware_refresh_groups_by_provider_and_defaults_legacy_to_chrome_local(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_prov_ref_") as tmp:
            home, prov_dir, state_path = self._setup_sandbox(tmp)
            _write_mock_provider(prov_dir, "mock", _STANDARD_MOCK_BODY, mode=0o700)
            now = time.time()

            # Seed state with:
            # 1) github.com recorded under external provider "mock"
            # 2) legacy.example with NO provenance entry (should fall back to chrome-local)
            upsert_session_state(
                new_cookies=[
                    {
                        "name": "old_gh",
                        "value": "old_gh_val_000000000",
                        "domain": ".github.com",
                        "path": "/",
                        "expires": now + 3600,
                        "httpOnly": True,
                        "secure": True,
                        "sameSite": "Lax",
                    },
                    {
                        "name": "old_leg",
                        "value": "old_leg_val_000000000",
                        "domain": ".legacy.example",
                        "path": "/",
                        "expires": now + 3600,
                        "httpOnly": False,
                        "secure": True,
                        "sameSite": "Lax",
                    },
                ],
                new_origins=[],
                state_path=state_path,
                provenance={
                    "github.com": {
                        "provider": "mock",
                        "providerVersion": "1.2.3",
                        "method": "mock-bridge",
                        "sourceLabel": "mock-profile",
                        "syncedAt": int(now),
                        "ttlExpiresAt": None,
                        "cookies": 1,
                        "httpOnlyCookies": 1,
                        "origins": 0,
                        "localStorageKeys": 0,
                        "droppedForeignCookies": 0,
                        "droppedForeignOrigins": 0,
                    }
                },
            )

            chrome_calls: list[list[str]] = []

            def _fake_extract(domains, **_kwargs):
                chrome_calls.append(list(domains))
                return (
                    [
                        {
                            "name": "fresh_leg",
                            "value": "fresh_legacy_cookie_val",
                            "domain": ".legacy.example",
                            "path": "/",
                            "expires": now + 7200,
                            "httpOnly": False,
                            "secure": True,
                            "sameSite": "Lax",
                        }
                    ],
                    [],
                    "Default",
                )

            with (
                mock.patch.dict(os.environ, {"SESSFORK_HOME": str(home), "MOCK_MODE": "ok"}),
                mock.patch.object(cli, "extract_browser_session", side_effect=_fake_extract),
            ):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = cli.main(["--refresh", "--state-file", str(state_path), "--target", "none", "--json"])
                self.assertEqual(rc, 0)
                doc = json.loads(out.getvalue())
                providers_used = [p["provider"] for p in doc["providers"]]
                self.assertEqual(sorted(providers_used), ["chrome-local", "mock"])
                self.assertEqual(chrome_calls, [["legacy.example"]])

                st = load_storage_state(state_path)
                by_name = {c["name"]: c["value"] for c in st["cookies"]}
                self.assertEqual(by_name["sid_github_com"], "SUPER_SECRET_COOKIE_github.com_987654")
                self.assertEqual(by_name["fresh_leg"], "fresh_legacy_cookie_val")

                prov = load_provenance(state_path)["domains"]
                self.assertEqual(prov["github.com"]["provider"], "mock")
                self.assertEqual(prov["legacy.example"]["provider"], "chrome-local")

    def test_mcp_setup_and_cli_packs_passthrough_and_conflicts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_packs_") as tmp:
            sandbox_home = Path(tmp) / "home"
            bin_dir = sandbox_home / ".local" / "bin"
            bin_dir.mkdir(parents=True)
            fake_moli = bin_dir / "moli"
            fake_moli.write_text("#!/bin/sh\necho 'moli 1.1.31'\n", encoding="utf-8")
            fake_moli.chmod(0o755)
            fake_rust = bin_dir / "sessfork-mcp"
            fake_rust.write_text("#!/bin/sh\necho 'sessfork-mcp 0.8.0'\n", encoding="utf-8")
            fake_rust.chmod(0o755)

            state_path = sandbox_home / ".sessfork" / "state.json"
            state_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            state_path.write_text('{"cookies":[],"origins":[]}', encoding="utf-8")
            os.chmod(state_path, 0o600)
            cfg_path = sandbox_home / ".gemini" / "config" / "mcp_config.json"
            cfg_path.parent.mkdir(parents=True, exist_ok=True)

            # 1. Configure --packs, --deny-packs, --dynamic-packs
            ensure_mcp_configured(
                ["antigravity"],
                state_path=state_path,
                home=sandbox_home,
                npx_cmd="npx",
                sessfork_cmd="sessfork",
                moli_bin=fake_moli,
                packs="core,extract,handoff",
                deny_packs="eval",
                dynamic_packs=True,
            )
            entry = json.loads(cfg_path.read_text(encoding="utf-8"))["mcpServers"]["sessfork-moli"]
            self.assertIn("--packs=core,extract,handoff", entry["args"])
            self.assertIn("--deny-packs=eval", entry["args"])
            self.assertIn("--dynamic-packs", entry["args"])
            self.assertFalse(any(a.startswith("--toolset") for a in entry["args"]))

            # 2. Bare re-run preserves all three flags
            ensure_mcp_configured(
                ["antigravity"],
                state_path=state_path,
                home=sandbox_home,
                npx_cmd="npx",
                sessfork_cmd="sessfork",
                moli_bin=fake_moli,
            )
            preserved = json.loads(cfg_path.read_text(encoding="utf-8"))["mcpServers"]["sessfork-moli"]
            self.assertIn("--packs=core,extract,handoff", preserved["args"])
            self.assertIn("--deny-packs=eval", preserved["args"])
            self.assertIn("--dynamic-packs", preserved["args"])

            # 3. Switching to --toolset core strips stale --packs; clearing deny_packs & dynamic_packs works
            ensure_mcp_configured(
                ["antigravity"],
                state_path=state_path,
                home=sandbox_home,
                npx_cmd="npx",
                sessfork_cmd="sessfork",
                moli_bin=fake_moli,
                toolset="core",
                deny_packs="none",
                dynamic_packs=False,
            )
            switched = json.loads(cfg_path.read_text(encoding="utf-8"))["mcpServers"]["sessfork-moli"]
            self.assertIn("--toolset=core", switched["args"])
            self.assertFalse(any(a.startswith("--packs") for a in switched["args"]))
            self.assertFalse(any(a.startswith("--deny-packs") for a in switched["args"]))
            self.assertNotIn("--dynamic-packs", switched["args"])

            # 4. Fail-closed on combining --packs + --toolset (API + CLI exit code 2)
            with self.assertRaises(ValueError):
                ensure_mcp_configured(
                    ["antigravity"],
                    state_path=state_path,
                    home=sandbox_home,
                    moli_bin=fake_moli,
                    toolset="core",
                    packs="triage",
                )

            # Verify SESSFORK_HOME alone isolates target_mcp_config_paths from real $HOME
            with mock.patch.dict(os.environ, {"SESSFORK_HOME": str(sandbox_home)}):
                from sessfork.mcp_setup import target_mcp_config_paths

                isolated_paths = target_mcp_config_paths("antigravity")
                self.assertEqual(isolated_paths, [cfg_path])

            with mock.patch.dict(
                os.environ,
                {"SESSFORK_HOME": str(sandbox_home), "HOME": str(sandbox_home)},
            ):
                err = io.StringIO()
                with redirect_stderr(err):
                    rc_conflict = cli.main(
                        ["--setup", "--packs", "triage", "--toolset", "core", "--target", "antigravity"]
                    )
                self.assertEqual(rc_conflict, EXIT_INVALID_REQUEST)

                err = io.StringIO()
                with redirect_stderr(err):
                    rc_deny_core = cli.main(
                        ["--setup", "--deny-packs", "core", "--target", "antigravity"]
                    )
                self.assertEqual(rc_deny_core, EXIT_INVALID_REQUEST)

                # Explicit --packs triage + --no-guard-destructive fails closed with exit code 2
                err = io.StringIO()
                with redirect_stderr(err):
                    rc_guard_conflict = cli.main(
                        [
                            "--setup",
                            "--packs",
                            "triage",
                            "--no-guard-destructive",
                            "--target",
                            "antigravity",
                        ]
                    )
                self.assertEqual(rc_guard_conflict, EXIT_INVALID_REQUEST)

                # Upgrading an existing --no-guard-destructive config to --packs triage clears inherited --no-guard-destructive
                ensure_mcp_configured(
                    ["antigravity"],
                    state_path=state_path,
                    home=sandbox_home,
                    npx_cmd="npx",
                    sessfork_cmd="sessfork",
                    moli_bin=fake_moli,
                    guard_destructive=False,
                )
                pre_triage = json.loads(cfg_path.read_text(encoding="utf-8"))["mcpServers"]["sessfork-moli"]
                self.assertIn("--no-guard-destructive", pre_triage["args"])

                # CLI --setup --packs triage --deny-packs eval --dynamic-packs --json works end-to-end
                with mock.patch("sessfork.mcp_setup.find_moli_binary", return_value=fake_moli):
                    out = io.StringIO()
                    with redirect_stdout(out):
                        rc_ok = cli.main(
                            [
                                "--setup",
                                "--packs",
                                "triage",
                                "--deny-packs",
                                "eval",
                                "--dynamic-packs",
                                "--target",
                                "antigravity",
                                "--state-file",
                                str(state_path),
                                "--json",
                            ]
                        )
                    self.assertEqual(rc_ok, 0)
                    setup_doc = json.loads(out.getvalue())
                    self.assertEqual(setup_doc["packs"], "triage")
                    self.assertEqual(setup_doc["deny_packs"], "eval")
                    self.assertTrue(setup_doc["dynamic_packs"])
                    final_entry = json.loads(cfg_path.read_text(encoding="utf-8"))["mcpServers"]["sessfork-moli"]
                    self.assertIn("--packs=triage", final_entry["args"])
                    self.assertIn("--deny-packs=eval", final_entry["args"])
                    self.assertIn("--dynamic-packs", final_entry["args"])
                    self.assertNotIn("--no-guard-destructive", final_entry["args"])
                    self.assertFalse(any(a.startswith("--toolset") for a in final_entry["args"]))

                    # Passing --no-guard-destructive against an existing --packs=triage config fails closed
                    with self.assertRaises(ValueError):
                        ensure_mcp_configured(
                            ["antigravity"],
                            state_path=state_path,
                            home=sandbox_home,
                            npx_cmd="npx",
                            sessfork_cmd="sessfork",
                            moli_bin=fake_moli,
                            guard_destructive=False,
                        )

    def test_frozen_module_banners_present(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        frozen_paths = [
            repo_root / "src" / "sessfork" / "ui_server.py",
            repo_root / "src" / "sessfork" / "vendors.py",
            repo_root / "src" / "sessfork" / "moli_bridge.py",
            repo_root / "extension" / "idor_engine.js",
        ]
        for path in frozen_paths:
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:10])
            self.assertIn("FROZEN MODULE", head, f"Missing FROZEN banner in {path}")
            self.assertIn("RFC-001", head, f"Missing RFC-001 reference in {path}")

    def test_stdout_overflow_request_id_protocol_ttl_bounds_and_path_discovery(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_prov_edge_") as tmp:
            home, prov_dir, state_path = self._setup_sandbox(tmp)
            # Place a valid 0755 provider in an absolute PATH directory (not ~/.sessfork/providers/)
            abs_bin = Path(tmp) / "abs_bin"
            _write_mock_provider(abs_bin, "pathmock", _STANDARD_MOCK_BODY, mode=0o755)
            os.chmod(abs_bin, 0o755)

            # World-writable binary in PATH rejected
            ww_bin = _write_mock_provider(abs_bin, "wwpath", _STANDARD_MOCK_BODY, mode=0o777)
            os.chmod(ww_bin, 0o777)
            with self.assertRaises(ProviderError) as ctx:
                discover_external_provider_binary("wwpath", base_dir=home / ".sessfork", path_env=str(abs_bin))
            self.assertEqual(ctx.exception.exit_code, EXIT_POLICY_BLOCKED)

            base_env = {"SESSFORK_HOME": str(home), "PATH": str(abs_bin), "MOCK_NAME": "pathmock"}

            # 1. stdout > 64 KiB -> POLICY_BLOCKED (15)
            with mock.patch.dict(os.environ, {**base_env, "MOCK_MODE": "stdout_overflow"}):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = cli.main(
                        ["github.com", "--provider", "pathmock", "--state-file", str(state_path), "--target", "none", "--json"]
                    )
                self.assertEqual(rc, EXIT_POLICY_BLOCKED)

            # 2. requestId mismatch -> POLICY_BLOCKED (15)
            with mock.patch.dict(os.environ, {**base_env, "MOCK_MODE": "bad_request_id"}):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = cli.main(
                        ["github.com", "--provider", "pathmock", "--state-file", str(state_path), "--target", "none", "--json"]
                    )
                self.assertEqual(rc, EXIT_POLICY_BLOCKED)

            # 3. Unsupported protocol -> INVALID_REQUEST (2)
            with mock.patch.dict(os.environ, {**base_env, "MOCK_MODE": "bad_protocol"}):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = cli.main(
                        ["github.com", "--provider", "pathmock", "--state-file", str(state_path), "--target", "none", "--json"]
                    )
                self.assertEqual(rc, EXIT_INVALID_REQUEST)

            # 4. TTL > 7d or negative -> exit code 2
            for bad_ttl in (str(MAX_TTL_SECS + 1), "-5"):
                err = io.StringIO()
                with redirect_stderr(err):
                    rc = cli.main(
                        ["github.com", "--provider", "pathmock", "--ttl", bad_ttl, "--state-file", str(state_path), "--target", "none"]
                    )
                self.assertEqual(rc, EXIT_INVALID_REQUEST)

            # 5. TTL clamping keeps min(existing_expires, now + ttl) and clamps session & long cookies
            now = time.time()
            with mock.patch.dict(os.environ, {**base_env, "MOCK_MODE": "short_and_long_ttl"}):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = cli.main(
                        [
                            "github.com",
                            "--provider",
                            "pathmock",
                            "--ttl",
                            "600",
                            "--state-file",
                            str(state_path),
                            "--target",
                            "none",
                            "--json",
                        ]
                    )
                self.assertEqual(rc, EXIT_OK)
                by_name = {c["name"]: c["expires"] for c in load_storage_state(state_path)["cookies"]}
                # short_exp (~now+120) must NOT be extended to now+600
                self.assertLess(by_name["short_exp"], now + 200)
                # session_ck (-1) and long_exp (+10d) must both be clamped to ~now+600
                self.assertGreater(by_name["session_ck"], now + 550)
                self.assertLessEqual(by_name["session_ck"], now + 610)
                self.assertGreater(by_name["long_exp"], now + 550)
                self.assertLessEqual(by_name["long_exp"], now + 610)

            # 6. Symlinked provenance.json fails closed BEFORE mutating state.json
            prov_path = provenance_sidecar_path(state_path)
            target_file = Path(tmp) / "outside_prov.json"
            target_file.write_text('{"schemaVersion":1,"domains":{}}', encoding="utf-8")
            prov_path.unlink()
            os.symlink(target_file, prov_path)
            state_before = state_path.read_bytes()
            with self.assertRaises(Exception):
                load_provenance(state_path)
            with self.assertRaises(Exception):
                upsert_session_state(
                    new_cookies=[
                        {
                            "name": "should_not_write",
                            "value": "val_1234567890",
                            "domain": ".other.example",
                            "path": "/",
                            "expires": now + 3600,
                            "httpOnly": False,
                            "secure": True,
                            "sameSite": "Lax",
                        }
                    ],
                    refreshed_domains=["other.example"],
                    state_path=state_path,
                    provenance={
                        "other.example": {
                            "provider": "mock",
                            "providerVersion": "1.0.0",
                            "method": "mock",
                            "sourceLabel": "mock",
                            "syncedAt": int(now),
                            "ttlExpiresAt": None,
                            "cookies": 1,
                            "httpOnlyCookies": 0,
                            "origins": 0,
                            "localStorageKeys": 0,
                            "droppedForeignCookies": 0,
                            "droppedForeignOrigins": 0,
                        }
                    },
                )
            self.assertEqual(state_path.read_bytes(), state_before)
            with self.assertRaises(Exception):
                upsert_session_state([], state_path=state_path, replace_all=True)
            self.assertEqual(state_path.read_bytes(), state_before)
            with self.assertRaises(Exception):
                clear_state(["github.com"], state_path=state_path)
            self.assertEqual(state_path.read_bytes(), state_before)
            with self.assertRaises(Exception):
                clear_state(state_path=state_path)
            self.assertEqual(state_path.read_bytes(), state_before)
            with self.assertRaises(Exception):
                prune_state(state_path=state_path)
            self.assertEqual(state_path.read_bytes(), state_before)

    def test_builtin_native_host_and_fingerprint_vendor_providers(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sf_prov_bi_") as tmp:
            home, _, state_path = self._setup_sandbox(tmp)

            # 1. native-host missing binary -> SOURCE_UNAVAILABLE (12)
            with mock.patch("sessfork.providers.find_rust_mcp_binary", return_value=None):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = cli.main(
                        ["--provider", "native-host", "--state-file", str(state_path), "--target", "none", "--json"]
                    )
                self.assertEqual(rc, EXIT_SOURCE_UNAVAILABLE)

            # 2. native-host reachable framed ping/status -> passes --state-path= & --output-dir=
            fake_nh = Path(tmp) / "fake-sessfork-mcp"
            nh_argv_log = Path(tmp) / "nh_argv.json"
            fake_nh.write_text(
                f"#!{sys.executable}\n"
                "import json, os, struct, sys\n"
                "with open(os.environ['NH_ARGV_LOG'], 'w', encoding='utf-8') as fh:\n"
                "    json.dump(sys.argv[1:], fh)\n"
                "state_arg = next((a.split('=', 1)[1] for a in sys.argv[1:] if a.startswith('--state-path=')), '')\n"
                "hdr = sys.stdin.buffer.read(4)\n"
                "n = struct.unpack('=I', hdr)[0]\n"
                "req = json.loads(sys.stdin.buffer.read(n).decode())\n"
                "if req.get('action') == 'ping':\n"
                "    resp = {'ok': True, 'host': 'com.wasabihu.sessfork', 'version': '0.8.0', 'statePath': state_arg}\n"
                "else:\n"
                "    resp = {'ok': True, 'cookieCount': 4, 'originCount': 1, 'domains': ['github.com']}\n"
                "raw = json.dumps(resp).encode()\n"
                "sys.stdout.buffer.write(struct.pack('=I', len(raw)) + raw)\n"
                "sys.stdout.buffer.flush()\n",
                encoding="utf-8",
            )
            os.chmod(fake_nh, 0o700)
            custom_state = Path(tmp) / "custom_vault" / "state.json"
            with (
                mock.patch("sessfork.providers.find_rust_mcp_binary", return_value=fake_nh),
                mock.patch.dict(os.environ, {"NH_ARGV_LOG": str(nh_argv_log)}),
            ):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = cli.main(
                        [
                            "github.com",
                            "--provider",
                            "native-host",
                            "--state-file",
                            str(custom_state),
                            "--target",
                            "none",
                            "--json",
                        ]
                    )
                self.assertEqual(rc, EXIT_OK)
                doc = json.loads(out.getvalue())
                self.assertEqual(doc["provider"], "native-host")
                self.assertTrue(doc["providers"][0]["push_mode"])
                self.assertIn("Sync Current Site", doc["providers"][0]["guidance"])
                captured_argv = json.loads(nh_argv_log.read_text(encoding="utf-8"))
                self.assertIn(f"--state-path={custom_state}", captured_argv)
                self.assertTrue(any(a.startswith("--output-dir=") for a in captured_argv))
                self.assertFalse(any(a.startswith("--storage-state=") for a in captured_argv))

            # 2b. Live Rust `sessfork-mcp native-host` interop check when compiled binary exists
            from sessfork.providers import _probe_native_host_message

            repo_rust_bin = (
                Path(__file__).resolve().parent.parent
                / "rust"
                / "sessfork-mcp"
                / "target"
                / "release"
                / "sessfork-mcp"
            )
            if repo_rust_bin.is_file() and os.access(repo_rust_bin, os.X_OK):
                pong = _probe_native_host_message(
                    repo_rust_bin,
                    {"action": "ping"},
                    state_path=custom_state,
                )
                self.assertIsNotNone(pong)
                self.assertTrue(pong["ok"])
                self.assertEqual(pong["statePath"], str(custom_state))

            # 3. fingerprint-vendor with no local vendor API -> SOURCE_UNAVAILABLE (12)
            with mock.patch(
                "sessfork.providers.discover_and_import_vendors",
                return_value={"detected_vendors": [], "imported_count": 0, "profiles": [], "warnings": []},
            ):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = cli.main(
                        ["--provider", "fingerprint-vendor", "--state-file", str(state_path), "--target", "none", "--json"]
                    )
                self.assertEqual(rc, EXIT_SOURCE_UNAVAILABLE)

    def test_audit_regressions_isolation_all_domains_ttl_malformed_describe_and_fail_closed(self) -> None:
        from sessfork.chrome import BrowserProfileError
        from sessfork.mcp_setup import (
            build_managed_moli_mcp_entry,
            detect_installed_targets,
            install_agent_skills,
            target_mcp_config_paths,
        )
        from sessfork.providers import (
            ProviderError,
            describe_external_provider,
            discover_external_provider_binary,
            list_providers,
        )
        from sessfork.state import load_storage_state, prune_state, upsert_session_state

        with tempfile.TemporaryDirectory(prefix="sf_audit_reg_") as tmp:
            root = Path(tmp)
            sandbox_home = root / "sandbox_home"
            host_home = root / "host_home"
            (host_home / ".gemini" / "config" / "skills").mkdir(parents=True)
            (host_home / ".codex").mkdir(parents=True)
            sandbox_home.mkdir(parents=True)

            # 1. SESSFORK_HOME isolates install_agent_skills, codex target path, and detect_installed_targets from host HOME/CODEX_HOME
            with mock.patch.dict(
                os.environ,
                {
                    "SESSFORK_HOME": str(sandbox_home),
                    "HOME": str(host_home),
                    "CODEX_HOME": str(host_home / ".codex"),
                },
                clear=False,
            ):
                written = install_agent_skills()
                self.assertTrue(all(str(p).startswith(str(sandbox_home)) for p in written))
                self.assertFalse((host_home / ".gemini" / "config" / "skills" / "sessfork" / "SKILL.md").exists())
                self.assertEqual(
                    target_mcp_config_paths("codex"),
                    [sandbox_home / ".codex" / "config.toml"],
                )
                self.assertEqual(detect_installed_targets(), ["antigravity"])

            # 2. --all-domains --ttl writes ttl.json so LocalStorage origins expire on TTL
            state_path = sandbox_home / ".sessfork" / "state.json"
            state_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            upsert_session_state(
                new_cookies=[{"name": "sid", "value": "v", "domain": ".app.example.com", "path": "/", "expires": -1}],
                new_origins=[{"origin": "https://app.example.com", "localStorage": [{"name": "jwt", "value": "tok"}]}],
                refreshed_domains=[],
                state_path=state_path,
                ttl_secs=60,
            )
            ttl_file = state_path.parent / "ttl.json"
            self.assertTrue(ttl_file.is_file())
            ttl_doc = json.loads(ttl_file.read_text(encoding="utf-8"))
            self.assertIn("app.example.com", ttl_doc.get("domains", {}))
            # Force expiry in ttl.json and verify load_storage_state / prune_state drops LocalStorage origin
            ttl_doc["domains"]["app.example.com"] = 1
            ttl_file.write_text(json.dumps(ttl_doc), encoding="utf-8")
            loaded = load_storage_state(state_path)
            self.assertEqual(loaded["origins"], [])
            prune_state(state_path=state_path)
            reloaded = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(reloaded["origins"], [])

            # 3. Malformed non-dict describe JSON & non-list platforms/capabilities never crash with AttributeError/TypeError
            prov_dir = sandbox_home / ".sessfork" / "providers"
            prov_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(prov_dir, 0o700)
            bad_list_bin = _write_mock_provider(
                prov_dir,
                "badlist",
                "import sys\nif sys.argv[1] == 'describe': print('[]')\n",
                mode=0o700,
            )
            with self.assertRaises(ProviderError) as ctx_bad:
                describe_external_provider("badlist", bad_list_bin)
            self.assertEqual(ctx_bad.exception.code, "INVALID_REQUEST")

            weird_fields_bin = _write_mock_provider(
                prov_dir,
                "weirdfields",
                "import json, sys\n"
                "if sys.argv[1] == 'describe':\n"
                "    print(json.dumps({'protocol':'sessfork.provider.v1','name':'weirdfields','platforms':123,'capabilities':True}))\n"
                "elif sys.argv[1] == 'health':\n"
                "    print(json.dumps({'protocol':'sessfork.provider.v1','ok':True,'ready':True}))\n",
                mode=0o700,
            )
            desc_weird = describe_external_provider("weirdfields", weird_fields_bin)
            self.assertEqual(desc_weird["platforms"], [])
            self.assertEqual(desc_weird["capabilities"], [])
            with mock.patch.dict(os.environ, {"SESSFORK_HOME": str(sandbox_home), "PATH": ""}, clear=False):
                listed = list_providers(base_dir=sandbox_home / ".sessfork", include_health=False)
                by_name = {item["name"]: item for item in listed}
                self.assertIn("badlist", by_name)
                self.assertIn("error", by_name["badlist"])

            # 4. Tampered local ~/.sessfork/providers/ binary fails closed instead of falling through to PATH
            path_bin_dir = root / "path_bins"
            _write_mock_provider(path_bin_dir, "shadowed", _STANDARD_MOCK_BODY, mode=0o755)
            os.chmod(path_bin_dir, 0o755)
            _write_mock_provider(prov_dir, "shadowed", _STANDARD_MOCK_BODY, mode=0o777)
            with self.assertRaises(ProviderError) as ctx_shadow:
                discover_external_provider_binary(
                    "shadowed",
                    base_dir=sandbox_home / ".sessfork",
                    path_env=str(path_bin_dir),
                )
            self.assertEqual(ctx_shadow.exception.code, "POLICY_BLOCKED")

            # 5. build_managed_moli_mcp_entry fails closed when --packs/--deny-packs/--dynamic-packs/--guard-destructive requested without Rust sessfork-mcp
            fake_moli = root / "moli"
            fake_moli.write_text("#!/bin/sh\necho 'moli 1.1.31'\n", encoding="utf-8")
            fake_moli.chmod(0o755)
            with mock.patch("sessfork.mcp_setup.find_rust_mcp_binary", return_value=None):
                for kwargs in (
                    {"packs": "triage"},
                    {"deny_packs": "eval"},
                    {"dynamic_packs": True},
                    {"guard_destructive": True},
                ):
                    with self.assertRaises(BrowserProfileError):
                        build_managed_moli_mcp_entry(
                            state_path=state_path,
                            moli_bin=fake_moli,
                            home=sandbox_home,
                            **kwargs,
                        )


if __name__ == "__main__":
    unittest.main()
