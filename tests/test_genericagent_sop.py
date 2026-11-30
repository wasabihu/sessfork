"""Tests for examples/genericagent-sop/sessfork_mcp_client.py and SOP bundle."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SOP_DIR = REPO_ROOT / "examples" / "genericagent-sop"
HELPER_PATH = SOP_DIR / "sessfork_mcp_client.py"
SOP_MD_PATH = SOP_DIR / "sessfork_silent_browser_sop.md"


def _load_helper():
    spec = importlib.util.spec_from_file_location("sessfork_mcp_client", HELPER_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class GenericAgentSopTestSuite(unittest.TestCase):
    def test_url_validation_rejects_non_http_schemes(self) -> None:
        mod = _load_helper()
        self.assertEqual(mod.validate_http_url("  https://example.com/a "), "https://example.com/a")
        self.assertEqual(mod.validate_http_url("http://127.0.0.1:8080"), "http://127.0.0.1:8080")
        for bad in ("file:///etc/passwd", "javascript:alert(1)", "data:text/html,hi", "ftp://example.com"):
            with self.assertRaises(ValueError):
                mod.validate_http_url(bad)

    def test_build_mcp_command_flags_and_missing_state_skipped(self) -> None:
        mod = _load_helper()
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "missing.json"
            cmd = mod.build_mcp_command("/usr/local/bin/sessfork-mcp", storage_state=missing)
            self.assertEqual(cmd, ["/usr/local/bin/sessfork-mcp", "--compact", "--diff"])

            existing = Path(td) / "state.json"
            existing.write_text("{}", encoding="utf-8")
            cmd2 = mod.build_mcp_command(
                "/usr/local/bin/sessfork-mcp",
                storage_state=existing,
                cdp_url="http://127.0.0.1:9222",
                layout=True,
            )
            self.assertEqual(
                cmd2,
                [
                    "/usr/local/bin/sessfork-mcp",
                    "--compact",
                    "--diff",
                    "--layout",
                    "--cdp-url",
                    "http://127.0.0.1:9222",
                    "--storage-state",
                    str(existing),
                ],
            )

    def test_sop_markdown_contains_security_guardrails(self) -> None:
        text = SOP_MD_PATH.read_text(encoding="utf-8")
        self.assertIn("TMWebdriver", text)
        self.assertIn("--all-domains", text)
        self.assertIn("Content-Security-Policy", text)
        self.assertIn("browser_batch", text)
        self.assertIn("browser_frames", text)

    def test_live_initialize_and_tools_list_when_binary_present(self) -> None:
        mod = _load_helper()
        release_bin = REPO_ROOT / "rust" / "sessfork-mcp" / "target" / "release" / "sessfork-mcp"
        binary = str(release_bin) if release_bin.exists() else shutil.which("sessfork-mcp")
        if not binary:
            self.skipTest("sessfork-mcp binary not built/installed")
        cmd = mod.build_mcp_command(binary, storage_state=None)
        with mod.SessforkMcpClient(cmd) as client:
            res = client.request("tools/list", {})
            names = {t["name"] for t in res.get("tools") or []}
            self.assertIn("browser_frames", names)
            self.assertIn("browser_batch", names)
            self.assertNotIn("browser_cookie_list", names)
            self.assertNotIn("browser_storage_state", names)


if __name__ == "__main__":
    unittest.main()
