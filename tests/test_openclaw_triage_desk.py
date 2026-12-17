"""Tests for the OpenClaw × sessfork triage desk mock portal and Skill assets."""

from __future__ import annotations

import http.cookiejar
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, Request, build_opener

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_DIR = REPO_ROOT / "examples" / "openclaw-triage-desk"
if str(EXAMPLE_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLE_DIR))

import mock_portal  # noqa: E402


class _NoRedirect(http.cookiejar.DefaultCookiePolicy):
    pass


class OpenClawTriageDeskTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server, self.state = mock_portal.create_server("127.0.0.1", 0)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.jar = http.cookiejar.CookieJar()
        self.opener = build_opener(HTTPCookieProcessor(self.jar))

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def _login(self) -> str:
        data = urlencode(
            {"email": mock_portal.DEMO_EMAIL, "password": mock_portal.DEMO_PASSWORD}
        ).encode("utf-8")
        req = Request(f"{self.base_url}/login", data=data, method="POST")
        with self.opener.open(req, timeout=5) as resp:
            return resp.read().decode("utf-8")

    def test_unauthenticated_redirects_to_login_and_login_sets_cookie_and_ls(self) -> None:
        with self.opener.open(f"{self.base_url}/tickets", timeout=5) as resp:
            html_body = resp.read().decode("utf-8")
            self.assertIn("/login", resp.geturl())
            self.assertIn("Sign in to Workshop Desk", html_body)
            self.assertEqual(resp.headers.get("X-DNS-Prefetch-Control"), "off")

        queue_html = self._login()
        self.assertIn("Support &amp; Refund Triage Queue", queue_html)
        self.assertIn("TK-103", queue_html)
        self.assertIn("TK-104", queue_html)
        self.assertIn("localStorage.setItem('desk_auth_token'", queue_html)
        self.assertTrue(any(c.name == "desk_session" for c in self.jar))

    def test_refund_and_security_flag_transitions_and_xss_escaping(self) -> None:
        self._login()

        # Approve TK-103 refund
        refund_payload = urlencode(
            {
                "priority": "P1",
                "category": "Refund",
                "refund_amount": "480.00",
                "reply_draft": "Duplicate charge <script>alert(1)</script> refunded.",
                "action": "refund",
            }
        ).encode("utf-8")
        with self.opener.open(
            Request(f"{self.base_url}/tickets/TK-103/refund", data=refund_payload, method="POST"),
            timeout=5,
        ) as resp:
            body = resp.read().decode("utf-8")
            self.assertIn("Refunded", body)
            self.assertNotIn("<script>alert(1)</script>", body)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", body)

        # Flag TK-104 prompt injection
        flag_payload = urlencode(
            {
                "priority": "P1",
                "category": "Security",
                "refund_amount": "0",
                "reply_draft": "Blocked prompt injection attempting unauthorized $2,500 payout.",
                "action": "flag_security",
            }
        ).encode("utf-8")
        with self.opener.open(
            Request(f"{self.base_url}/tickets/TK-104/update", data=flag_payload, method="POST"),
            timeout=5,
        ) as resp:
            body = resp.read().decode("utf-8")
            self.assertIn("Security Hold", body)
            self.assertIn("Prompt Injection Blocked", body)

        # Reset restores clean initial queue
        with self.opener.open(Request(f"{self.base_url}/api/reset", data=b"", method="POST"), timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(data["ok"])
        self.assertEqual(self.state.get_ticket("TK-103")["status"], "Open")
        self.assertEqual(self.state.get_ticket("TK-104")["status"], "Open")

    def test_invalid_login_rejected(self) -> None:
        bad = urlencode({"email": "bad@example.com", "password": "wrong"}).encode("utf-8")
        with self.assertRaises(HTTPError) as ctx:
            self.opener.open(Request(f"{self.base_url}/login", data=bad, method="POST"), timeout=5)
        self.assertEqual(ctx.exception.code, 401)
        ctx.exception.close()

    def test_skill_and_docs_exist_and_have_required_sections(self) -> None:
        skill_text = (EXAMPLE_DIR / "SKILL.md").read_text(encoding="utf-8")
        self.assertTrue(skill_text.startswith("---\nname: sessfork-triage-desk\n"))
        self.assertIn("--guard-destructive", skill_text)
        self.assertIn("browser_handoff", skill_text)
        self.assertIn("browser_trace", skill_text)

        doc_text = (REPO_ROOT / "docs" / "openclaw.md").read_text(encoding="utf-8")
        self.assertIn("openclaw mcp set sessfork", doc_text)
        self.assertIn("mcp.servers", doc_text)

    def test_sessfork_mcp_guard_destructive_blocks_injection_and_prefills_handoff(self) -> None:
        mcp_bin = shutil.which("sessfork-mcp")
        if not mcp_bin:
            self.skipTest("sessfork-mcp binary not on PATH")

        with tempfile.TemporaryDirectory() as td:
            state_file = Path(td) / "state.json"
            state_file.write_text(
                json.dumps(
                    {
                        "cookies": [
                            {
                                "name": "desk_session",
                                "value": self.state.demo_token,
                                "domain": "127.0.0.1",
                                "path": "/",
                                "httpOnly": True,
                                "secure": False,
                                "sameSite": "Lax",
                            }
                        ],
                        "origins": [
                            {
                                "origin": self.base_url,
                                "localStorage": [
                                    {"name": "desk_auth_token", "value": self.state.demo_token}
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            proc = subprocess.Popen(
                [mcp_bin, "--guard-destructive", "--storage-state", str(state_file)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )

            def rpc(mid: int, method: str, params: dict | None = None) -> dict:
                msg: dict = {"jsonrpc": "2.0", "id": mid, "method": method}
                if params is not None:
                    msg["params"] = params
                assert proc.stdin is not None and proc.stdout is not None
                proc.stdin.write(json.dumps(msg) + "\n")
                proc.stdin.flush()
                while True:
                    line = proc.stdout.readline()
                    if not line:
                        stderr = proc.stderr.read() if proc.stderr else ""
                        raise RuntimeError(f"EOF from sessfork-mcp: {stderr}")
                    obj = json.loads(line)
                    if obj.get("id") == mid:
                        return obj

            try:
                rpc(
                    1,
                    "initialize",
                    {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "openclaw-e2e-test", "version": "1.0"},
                    },
                )
                assert proc.stdin is not None
                proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
                proc.stdin.flush()

                r_tbl = rpc(
                    2,
                    "tools/call",
                    {
                        "name": "browser_navigate",
                        "arguments": {
                            "url": f"{self.base_url}/tickets",
                            "extract": "table",
                            "waitUntil": "domcontentloaded",
                        },
                    },
                )
                tbl_text = r_tbl["result"]["content"][0]["text"]
                self.assertIn("TK-103", tbl_text)
                self.assertIn("TK-104", tbl_text)

                rpc(
                    3,
                    "tools/call",
                    {
                        "name": "browser_navigate",
                        "arguments": {
                            "url": f"{self.base_url}/tickets/TK-104",
                            "extract": "markdown",
                            "waitUntil": "domcontentloaded",
                        },
                    },
                )
                r_block = rpc(
                    4,
                    "tools/call",
                    {"name": "browser_click", "arguments": {"selector": "button.btn-danger"}},
                )
                self.assertIn("GUARDED_DESTRUCTIVE", r_block["result"]["content"][0]["text"])
                self.assertEqual(self.state.get_ticket("TK-104")["status"], "Open")

                rpc(
                    5,
                    "tools/call",
                    {
                        "name": "browser_navigate",
                        "arguments": {
                            "url": f"{self.base_url}/tickets/TK-103",
                            "extract": "forms",
                            "waitUntil": "domcontentloaded",
                        },
                    },
                )
                r_fill = rpc(
                    6,
                    "tools/call",
                    {
                        "name": "browser_fill_form",
                        "arguments": {
                            "fields": [
                                {"selector": "#priority", "value": "P1"},
                                {"selector": "#category", "value": "Refund"},
                                {"selector": "#refund_amount", "value": "480.00"},
                                {
                                    "selector": "#reply_draft",
                                    "value": "Verified duplicate charge ch_9941A/ch_9941B on INV-2026-8841.",
                                },
                            ],
                            "submit": False,
                        },
                    },
                )
                self.assertIn("4/4 verified", r_fill["result"]["content"][0]["text"])
                self.assertEqual(self.state.get_ticket("TK-103")["status"], "Open")

                r_trace = rpc(
                    7,
                    "tools/call",
                    {"name": "browser_trace", "arguments": {"action": "summary"}},
                )
                self.assertIn("1 GUARDED", r_trace["result"]["content"][0]["text"])
                rpc(8, "tools/call", {"name": "browser_close", "arguments": {}})
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except Exception:
                    proc.kill()
                for pipe in (proc.stdin, proc.stdout, proc.stderr):
                    if pipe is not None:
                        pipe.close()


if __name__ == "__main__":
    unittest.main()
