import json
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sessfork.cli import main as cli_main
from sessfork.chrome import BrowserProfileError
from sessfork.state import (
    DEFAULT_PRUNE_MAX_LS_VALUE_BYTES,
    STATE_MAX_BYTES,
    STATE_WARN_BYTES,
    prune_state,
    save_storage_state_atomic,
    summarize_state,
)


class StatePruneTests(unittest.TestCase):
    def _sample_state(self, now: float) -> dict:
        big_cache = "x" * (48 * 1024)
        big_auth = "jwt_" + ("a" * (40 * 1024))
        return {
            "cookies": [
                {
                    "name": "sid",
                    "value": "RAW_COOKIE_SECRET_SHOULD_NOT_APPEAR",
                    "domain": ".example.com",
                    "path": "/",
                    "expires": now + 3600,
                    "httpOnly": True,
                    "secure": True,
                },
                {
                    "name": "old_tmp",
                    "value": "expired_val",
                    "domain": ".example.com",
                    "path": "/",
                    "expires": now - 10,
                    "httpOnly": False,
                    "secure": True,
                },
                {
                    "name": "other_expired",
                    "value": "expired_other",
                    "domain": ".other.org",
                    "path": "/",
                    "expires": now - 10,
                    "httpOnly": False,
                    "secure": True,
                },
            ],
            "origins": [
                {
                    "origin": "https://app.example.com",
                    "localStorage": [
                        {"name": "ui_theme", "value": "dark"},
                        {"name": "lego_config_cache2", "value": big_cache},
                        {"name": "oauth_access_token", "value": big_auth},
                    ],
                },
                {
                    "origin": "https://cdn-only.other.org",
                    "localStorage": [
                        {"name": "APLUS_S_CORE_bundle", "value": big_cache},
                    ],
                },
            ],
        }

    def test_summarize_state_reports_sizes_top_origins_without_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st_path = Path(td) / "state.json"
            save_storage_state_atomic(self._sample_state(time.time()), st_path)
            info = summarize_state(st_path)
            self.assertTrue(info["exists"])
            self.assertEqual(info["max_bytes"], STATE_MAX_BYTES)
            self.assertEqual(info["file_bytes"], st_path.stat().st_size)
            self.assertGreater(info["cookies_bytes"], 0)
            self.assertGreater(info["origins_bytes"], 0)
            self.assertEqual(info["oversized_ls_keys"], 3)
            self.assertGreater(info["oversized_ls_bytes"], 100 * 1024)
            self.assertEqual(len(info["top_origins"]), 2)
            self.assertEqual(info["top_origins"][0]["origin"], "https://app.example.com")
            self.assertEqual(info["top_origins"][0]["oversized_keys"], 2)
            self.assertIsNone(info["size_warning"])

            raw_dump = json.dumps(info)
            self.assertNotIn("RAW_COOKIE_SECRET_SHOULD_NOT_APPEAR", raw_dump)
            self.assertNotIn("oauth_access_token", raw_dump)
            self.assertNotIn("lego_config_cache2", raw_dump)

    def test_summarize_state_emits_size_warning_at_warn_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st_path = Path(td) / "state.json"
            payload = {
                "cookies": [],
                "origins": [
                    {
                        "origin": "https://work.example.com",
                        "localStorage": [
                            {"name": "bundle_cache", "value": "y" * (STATE_WARN_BYTES + 2048)}
                        ],
                    }
                ],
            }
            save_storage_state_atomic(payload, st_path)
            info = summarize_state(st_path)
            self.assertIsNotNone(info["size_warning"])
            self.assertIn("--prune", info["size_warning"])

    def test_prune_dry_run_preserves_disk_and_protects_auth_keys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st_path = Path(td) / "state.json"
            mirror_path = Path(td) / "mirror.json"
            save_storage_state_atomic(self._sample_state(time.time()), st_path, mirror_path=mirror_path)
            orig_bytes = st_path.read_bytes()
            orig_mtime = st_path.stat().st_mtime_ns

            preview = prune_state(st_path, dry_run=True, mirror_path=mirror_path)
            self.assertTrue(preview["dry_run"])
            self.assertEqual(preview["removed_expired_cookies"], 2)
            self.assertEqual(preview["removed_ls_keys"], 2)
            self.assertEqual(preview["protected_auth_keys"], 1)
            self.assertEqual(preview["removed_empty_origins"], 1)
            self.assertGreater(preview["saved_bytes"], 90 * 1024)
            self.assertEqual(st_path.read_bytes(), orig_bytes)
            self.assertEqual(st_path.stat().st_mtime_ns, orig_mtime)

            applied = prune_state(st_path, dry_run=False, mirror_path=mirror_path)
            self.assertFalse(applied["dry_run"])
            self.assertEqual(st_path.stat().st_size, preview["after_bytes"])
            self.assertEqual(mirror_path.stat().st_size, preview["after_bytes"])
            self.assertEqual(stat.S_IMODE(st_path.stat().st_mode), 0o600)

            after = json.loads(st_path.read_text(encoding="utf-8"))
            self.assertEqual([c["name"] for c in after["cookies"]], ["sid"])
            self.assertEqual(len(after["origins"]), 1)
            names = [it["name"] for it in after["origins"][0]["localStorage"]]
            self.assertEqual(names, ["ui_theme", "oauth_access_token"])

    def test_prune_domain_scope_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st_path = Path(td) / "state.json"
            save_storage_state_atomic(self._sample_state(time.time()), st_path)

            res = prune_state(st_path, domains=["other.org"])
            self.assertEqual(res["removed_expired_cookies"], 1)
            self.assertEqual(res["removed_ls_keys"], 1)
            self.assertEqual(res["remaining_cookies"], 2)
            self.assertEqual(res["remaining_origins"], 1)

            with self.assertRaises(ValueError):
                prune_state(st_path, max_ls_value_bytes=512)
            with self.assertRaises(ValueError):
                prune_state(st_path, max_ls_value_bytes=True)  # type: ignore[arg-type]

            link_path = Path(td) / "link_state.json"
            os.symlink(st_path, link_path)
            with self.assertRaises(BrowserProfileError):
                prune_state(link_path)

    def test_cli_prune_and_profile_prune(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st_path = Path(td) / "state.json"
            save_storage_state_atomic(self._sample_state(time.time()), st_path)

            rc = cli_main(["--state-file", str(st_path), "--prune", "--dry-run", "--json"])
            self.assertEqual(rc, 0)
            rc = cli_main(["--state-file", str(st_path), "--prune", "--max-ls-kb", "32", "--json"])
            self.assertEqual(rc, 0)
            after = json.loads(st_path.read_text(encoding="utf-8"))
            self.assertEqual(len(after["origins"]), 1)

            # Profile vault prune end-to-end
            rc = cli_main(["profile", "create", "demo", "--state-file", str(st_path), "--json"])
            self.assertEqual(rc, 0)
            v_state = Path(td) / "profiles" / "demo" / "state.json"
            save_storage_state_atomic(self._sample_state(time.time()), v_state)
            rc = cli_main(["profile", "prune", "demo", "--state-file", str(st_path), "--json"])
            self.assertEqual(rc, 0)
            v_after = json.loads(v_state.read_text(encoding="utf-8"))
            self.assertEqual([c["name"] for c in v_after["cookies"]], ["sid"])
            self.assertEqual(DEFAULT_PRUNE_MAX_LS_VALUE_BYTES, 32 * 1024)

            # Domains placed before --dry-run and `-- --clear` domain guard
            rc = cli_main(["profile", "prune", "demo", "other.org", "--dry-run", "--state-file", str(st_path), "--json"])
            self.assertEqual(rc, 0)
            rc_bad = cli_main(["profile", "prune", "demo", "--state-file", str(st_path), "--json", "--", "--clear"])
            self.assertEqual(rc_bad, 1)

    def test_prune_protects_oidc_and_generic_jwt_blobs_and_handles_over_16mib_vault(self) -> None:
        jwt_sample = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )
        with tempfile.TemporaryDirectory() as td:
            st_path = Path(td) / "state.json"
            payload = {
                "cookies": [{"name": "sid", "value": "ok", "domain": ".example.com", "path": "/", "expires": -1}],
                "origins": [
                    {
                        "origin": "https://sso.example.com",
                        "localStorage": [
                            {
                                "name": "oidc.user:https://sso.example.com:web",
                                "value": json.dumps({"id_token": jwt_sample, "pad": "z" * (36 * 1024)}),
                            },
                            {
                                "name": "persist:root",
                                "value": json.dumps({"auth": json.dumps({"accessToken": jwt_sample}), "pad": "p" * (36 * 1024)}),
                            },
                            {
                                "name": "bundle_cache",
                                "value": json.dumps({"loginUrl": "/login", "refresh_token_ttl": 3600, "blob": "b" * (STATE_MAX_BYTES + 512 * 1024)}),
                            },
                        ],
                    }
                ],
            }
            save_storage_state_atomic(payload, st_path)
            self.assertGreater(st_path.stat().st_size, STATE_MAX_BYTES)

            info = summarize_state(st_path)
            self.assertGreater(info["utilization_pct"], 100.0)
            self.assertIsNotNone(info["size_warning"])

            res = prune_state(st_path, dry_run=False)
            self.assertEqual(res["protected_auth_keys"], 2)
            self.assertEqual(res["removed_ls_keys"], 1)
            self.assertLess(st_path.stat().st_size, STATE_MAX_BYTES)

            after = json.loads(st_path.read_text(encoding="utf-8"))
            kept_names = [it["name"] for it in after["origins"][0]["localStorage"]]
            self.assertEqual(kept_names, ["oidc.user:https://sso.example.com:web", "persist:root"])


if __name__ == "__main__":
    unittest.main()
