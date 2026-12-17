"""Isolated dispatch checks without user profiles, browsers or external websites."""
import contextlib
import io
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import sessfork_preview as preview
import sessfork_obscura as reader


URL = "https://example.org/docs/start.html"


def reply(text, error=False):
    result = {"content": [{"text": text}], "isError": error}
    return json.dumps({"result": result}).encode() + b"\n"


def extract(*responses):
    client = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(b'{"result":{}}\n' + b"".join(responses)))
    with patch.object(reader.select, "select", return_value=([True], [], [])):
        reader.read_page(client, URL)


class ReadPolicyTest(unittest.TestCase):
    def test_url_routing(self):
        for path in ("/rfc/rfc9110.html", "/doc", "/doc/stable/", "/docs/getting-started", "/articles/2026"):
            self.assertEqual(preview.plan("https://example.org" + path)[0], ("obscura", "moli"))
        for path in ("", "/", "/help/example-domains", "/wiki/Example"):
            self.assertEqual(preview.plan("https://example.org" + path)[0], ("moli", "obscura"))

    def test_unknown_or_action_url_not_replayed(self):
        for path in ("/other", "/docs/form.html", "/docs/checkout", "/docs/start?a=1",
                     "/docs/a#section", "/docs/a%20b", "/manual/confirm", "/blog/../sso",
                     "/doc/login", "/doc/upload", "/doc/stable/?preview=1", "/document"):
            self.assertEqual(preview.plan("https://example.org" + path)[0], ("moli",))
        self.assertEqual(preview.plan("https://account.example.org/")[0], ("moli",))

    def test_legacy_interactive_server_is_pinned(self):
        for requested, expected in (("auto", "moli"), ("obscura", "obscura")):
            with patch.object(sys, "argv", ["preview", "--legacy-mcp", "--engine", requested]), \
                    patch.object(preview, "local_proxy", return_value=[]), \
                    patch.object(preview, "run", return_value=0) as run:
                preview.main()
                run.assert_called_once_with(expected, proxy=None)

    def test_navigation_hint_is_visible_without_replaying(self):
        message = f"- Page URL: {URL}\n- Read Status: PARTIAL\n- Read Hint: navigation_only\n### Markdown\n"
        client = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(b'{"result":{}}\n' + reply(message)))

        def collect(*args, **kwargs):
            return reader.collect_page(client, URL, receipt=kwargs["receipt"])

        with patch.object(reader.select, "select", return_value=([True], [], [])), \
                patch.object(preview, "run", side_effect=collect) as run:
            row = preview.read_result(URL, "auto", None, None, 30)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(row["error"], "PARTIAL")
        self.assertEqual(row["attempts"][0]["hint"], "navigation_only")
        self.assertIn("只读到导航", row["events"][-1])
        self.assertEqual(row["markdown"], "")

    def test_hard_failures_and_certificates_stop(self):
        for why in ("certificate expired", "ERR_CERT_DATE_INVALID", "unknown CA", "access denied",
                    "redirect failed", "invalid peer certificate", "blocked by policy", "HTTP 403"):
            error = reader.navigation_failure("[TLS_ERROR] Navigation failed: " + why)
            self.assertFalse(error.recoverable)
        self.assertFalse(reader.navigation_failure("page says [NETWORK_ERROR]").recoverable)

    def test_initial_transient_transport_failure(self):
        for kind in ("DNS_ERROR", "TIMEOUT", "TLS_ERROR", "NETWORK_ERROR"):
            with self.assertRaises(reader.ReadFailure) as err:
                extract(reply(f"[{kind}] Navigation failed: connection reset", True))
            self.assertEqual(err.exception.code, kind)
            self.assertTrue(err.exception.recoverable)

    def test_transport_envelopes_distinguish_transient_and_permanent_failures(self):
        for kind, message, code, detail, retry in (
            ("NAVIGATION_ERROR", "ERR_CONNECTION_RESET", "NETWORK_ERROR", "reset", True),
            ("NAVIGATION_ERROR", "ERR_CONNECTION_CLOSED", "NETWORK_ERROR", "closed", True),
            ("NAVIGATION_ERROR", "ECONNREFUSED", "NETWORK_ERROR", "refused", True),
            ("NAVIGATION_ERROR", "ERR_CONNECTION_ABORTED", "NETWORK_ERROR", "aborted", True),
            ("NETWORK_ERROR", "net::ERR_ABORTED", "NETWORK_ERROR", "cancelled", False),
            ("NETWORK_ERROR", "net::ERR_INVALID_URL", "NETWORK_ERROR", "invalid_url", False),
            ("TLS_ERROR", "net::ERR_SSL_VERSION_OR_CIPHER_MISMATCH", "TLS_ERROR", "protocol", False),
            ("TLS_ERROR", "TLS handshake: unexpected EOF", "TLS_ERROR", "closed", True),
            ("TLS_ERROR", "TLS handshake failed", "TLS_ERROR", "handshake", True),
            ("TLS_ERROR", "TLS handshake failed: invalid peer certificate", "TLS_ERROR", "certificate", False),
        ):
            rec = {}
            with self.subTest(message=message):
                error = reader.navigation_failure(f"[{kind}] Navigation failed: {message}", rec)
                self.assertEqual((error.code, error.recoverable, rec["failure_kind"]), (code, retry, detail))

    def test_closed_local_channel_never_replays_or_learns_navigation(self):
        for message in ("CDP pipe is closed", "CDP transport is closed",
                        "CDP write failed for Page.navigate: Broken pipe"):
            def fail(*args, receipt, **kwargs):
                receipt["phase"] = "navigation"
                raise reader.navigation_failure("[NAVIGATION_ERROR] Navigation failed: " + message, receipt)
            with self.subTest(message=message), tempfile.TemporaryDirectory() as folder, \
                    patch.object(preview, "run", side_effect=fail) as run:
                path = Path(folder) / "routes.json"
                result = preview.read_result(URL, "auto", None, preview.Router(path), 20)
                self.assertEqual((run.call_count, result["error"]), (1, "MCP_CLOSED"))
                self.assertEqual(result["attempts"][0]["failure_stage"], "engine")
                self.assertFalse(path.exists())

    def test_startup_timeout_is_not_a_slow_site(self):
        def fail(*args, receipt, **kwargs):
            receipt["phase"] = "startup"
            raise TimeoutError
        with tempfile.TemporaryDirectory() as folder, patch.object(preview, "run", side_effect=fail):
            path = Path(folder) / "routes.json"
            result = preview.read_result(URL, "auto", None, preview.Router(path), 20)
            self.assertFalse(path.exists())
            self.assertEqual(len(result["attempts"]), 2)
            self.assertTrue(all(not a["transient_transport"] for a in result["attempts"]))

    def test_bad_http_partial_or_redirect_not_replayed(self):
        for status, target in (("PARTIAL", URL), ("EMPTY", URL + "/redirected"), ("LOADING", "")):
            with self.assertRaises(reader.ReadFailure) as err:
                extract(reply(f"- Page URL: {target}\n- Read Status: {status}\n\n### Markdown\n"))
            self.assertFalse(err.exception.recoverable)
        for code in (401, 403, 404, 429, 503):
            with self.assertRaises(reader.ReadFailure) as err:
                extract(reply(f"- Read Status: HTTP_ERROR\n- HTTP Status: {code}\n\n### Markdown\n"))
            self.assertEqual(err.exception.code, f"HTTP_{code}")
            self.assertFalse(err.exception.recoverable)

    def test_segment_failure_never_renavigates(self):
        header = "- Read Status: TRUNCATED\n- Segment chars: 3\n- Next cursor: md1.abc"
        with self.assertRaises(reader.ReadFailure) as err:
            extract(reply(header + "\n### Markdown\nold"), reply("[TIMEOUT] Navigation failed: timed out", True))
        self.assertFalse(err.exception.recoverable)

    def test_one_fallback_no_mixed_text(self):
        def engine(name, *args, **kwargs):
            if name == "obscura":
                raise reader.ReadFailure("TLS_ERROR", recoverable=True)
            return "good"
        out, log = io.StringIO(), io.StringIO()
        with patch.object(preview, "run", side_effect=engine) as run, \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(log):
            self.assertEqual(preview.read(URL, explain=True), 0)
        self.assertEqual([c.args[0] for c in run.call_args_list], ["obscura", "moli"])
        self.assertEqual(out.getvalue(), "good\n")
        self.assertIn("TLS_ERROR", log.getvalue())
        self.assertNotIn(URL, log.getvalue())

    def test_manual_engine_and_duplicate_failure_limits(self):
        for mode, count in (("auto", 2), ("obscura", 1), ("moli", 1)):
            out = io.StringIO()
            failure = reader.ReadFailure("EMPTY", recoverable=True)
            with patch.object(preview, "run", side_effect=failure) as run, \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(reader.ReadFailure):
                preview.read(URL, mode)
            self.assertEqual(run.call_count, count)
            self.assertEqual(out.getvalue(), "")

    def test_no_new_attempt_after_budget(self):
        for seconds in (20, 30, 120):
            with patch.object(preview.time, "monotonic", side_effect=[0, min(30, seconds) - 0.5]), \
                    patch.object(preview, "run", side_effect=reader.ReadFailure("TIMEOUT", recoverable=True)) as run, \
                    self.assertRaises(reader.ReadFailure):
                preview.read(URL, timeout=seconds)
            self.assertEqual(run.call_count, 1)

    def test_page_content_is_never_a_retry_reason(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            extract(reply("- Read Status: SUCCESS\n### Markdown\n[TLS_ERROR] Navigation failed: timeout"))
        self.assertIn("TLS_ERROR", out.getvalue())

    def test_threaded_results_are_ordered_isolated_and_deduplicated(self):
        urls = [URL + str(i) for i in range(6)]
        barrier = threading.Barrier(2, timeout=3)

        def fetch(name, url, *args, **kwargs):
            barrier.wait()
            if url == urls[2]:
                raise reader.ReadFailure("HTTP_503")
            if url == urls[3]:
                raise TimeoutError
            return url[-1] + "🌱" * 1000

        with patch.object(preview, "memory_pressure", return_value=1), \
                patch.object(preview, "run", side_effect=fetch) as run:
            rows = preview.batch_read(urls + [urls[0]], 2, None)
        self.assertEqual(run.call_count, 6)
        self.assertEqual([r["index"] for r in rows], list(range(1, 8)))
        self.assertEqual([r["error"] for r in rows[2:4]], ["HTTP_503", "TIMEOUT"])
        self.assertEqual([r["markdown"][:1] for r in rows], ["0", "1", "", "", "4", "5", "0"])
        self.assertEqual(rows[-1]["duplicate_of"], 1)

    def test_adapts_across_reads_and_respects_manual_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "routes.json"
            miss = reader.ReadFailure("EMPTY", recoverable=True)
            with patch.object(preview, "run", side_effect=[miss, "first", "second", "pinned"]) as run:
                first = preview.read_result(URL, "auto", None, preview.Router(path), 30)
                second = preview.batch_read([URL+"2"], 1, None, router=preview.Router(path))[0]
                previous = path.read_bytes()
                manual = preview.read_result(URL, "obscura", None, preview.Router(path), 30)
                self.assertEqual(path.read_bytes(), previous)
            self.assertEqual(len(first["attempts"]), 2)
            self.assertEqual(len(second["attempts"]), 1)
            self.assertEqual(manual["engine"], "obscura")
            self.assertEqual([x.args[0] for x in run.call_args_list], ["obscura","moli","moli","obscura"])

    def test_output_folder_is_exclusive_and_partial_failure_retains_successes(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "result"
            args = ["preview", "--batch", URL, "bad url", URL, "--jobs", "2", "--out", str(folder),
                    "--no-learn", "--explain"]
            stdout = io.StringIO()
            with patch.object(sys, "argv", args), patch.object(preview, "local_proxy", return_value=[]), \
                    patch.object(preview, "run", return_value="OK") as run, \
                    patch.object(preview, "Router") as router, patch.object(preview.signal, "signal"), \
                    contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(preview.main(), 1)
                with self.assertRaises(FileExistsError):
                    preview.main()
            run.assert_called_once()
            router.assert_not_called()
            rows = json.loads((folder / "results.json").read_text())
            self.assertEqual(rows, [json.loads(line) for line in stdout.getvalue().splitlines()])
            self.assertEqual(rows[1]["error"], "INVALID_URL")
            self.assertNotIn("markdown", rows[0])
            self.assertEqual((folder / "001.md").read_text(), "OK\n")
            self.assertFalse((folder / "002.md").exists())
            self.assertEqual((folder / "003.md").read_text(), "OK\n")

    def test_batch_limits_checked_before_launch(self):
        with patch.object(preview, "run") as run:
            for urls, jobs, seconds in (([], 1, 30), ([URL]*33, 1, 30), ([URL], 5, 30), ([URL], 2, 0)):
                with self.assertRaises(ValueError):
                    preview.batch_read(urls, jobs, None, timeout=seconds)
            run.assert_not_called()

    def test_deadline_also_limits_partial_protocol_line(self):
        mcp = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(b'{"partial":'))
        with patch.object(reader.select, "select", side_effect=[([True], [], []), ([], [], [])]), \
                self.assertRaises(TimeoutError):
            reader.collect_page(mcp, URL, deadline=reader.time.monotonic() + 2)


class DocumentRecheckTest(unittest.TestCase):
    token = "md1.0123456789abcdef.start"

    @staticmethod
    def check(text):
        return dict(status="verified" if "新版" in text else "unconfirmed", complete=True)

    def fetch(self, *replies, remaining=5, check=True):
        first = reply(f"- Page URL: {URL}\n- Read Status: SUCCESS\n"
                      f"- Recheck cursor: {self.token}\n### Markdown\n旧文")
        stream = io.BytesIO(b'{"result":{}}\n' + first + b"".join(replies))
        # The real worker sends one response only after receiving its request.
        client = SimpleNamespace(stdin=io.BytesIO(), stdout=SimpleNamespace(read1=stream.readline))
        receipt = {}
        readable = ([True], [], [])
        with patch.object(reader.select, "select", side_effect=[readable, readable]+
                          [readable]*len(replies)+[([], [], [])]), \
                patch.object(reader.time, "sleep"), patch.object(reader.time, "monotonic", return_value=10):
            text = reader.collect_page(client, URL, deadline=10+remaining, receipt=receipt,
                                       check=self.check if check else None)
        calls = [json.loads(line)["params"] for line in client.stdin.getvalue().splitlines()
                 if json.loads(line)["method"] == "tools/call"]
        self.assertEqual(sum(c["name"] == "browser_navigate" for c in calls), 1)
        return text, receipt, calls

    def test_recheck_uses_document_cursor_and_only_the_new_segments(self):
        text, rec, calls = self.fetch(
            reply(f"- Page URL: {URL}\n- Read Status: TRUNCATED\n- Segment chars: 2\n"
                  "- Next cursor: md1.suffix\n### Markdown\n新版..."),
            reply(f"- Page URL: {URL}\n- Read Status: SUCCESS\n### Markdown\n末节"))
        self.assertEqual(text, "新版末节")
        self.assertEqual(rec["quality"]["status"], "verified")
        self.assertEqual(rec["recheck"], "updated")
        self.assertEqual([c["arguments"]["cursor"] for c in calls[1:]], [self.token, "md1.suffix"])
        self.assertTrue(all(c["name"] == "browser_extract_markdown" and c["arguments"]["mainOnly"]
                            for c in calls[1:]))

    def test_recheck_timeout_rejection_or_navigation_retains_unconfirmed_snapshot(self):
        for replies, expected in [
            ([], "timeout"),
            ([reply("Markdown cursor belongs to a different page", True)], "failed"),
            ([reply(f"- Page URL: {URL}/elsewhere\n- Read Status: SUCCESS\n### Markdown\n新版")], "failed"),
            ([reply(f"- Page URL: {URL}\n- Read Status: HTTP_ERROR\n- HTTP Status: 403\n### Markdown\n新版")], "failed"),
            ([reply(f"- Page URL: {URL}\n- Read Status: TRUNCATED\n- Segment chars: 2\n"
                    "- Next cursor: md1.other\n### Markdown\n新版"),
              reply("error", True)], "failed"),
        ]:
            with self.subTest(expected=expected):
                text, rec, _ = self.fetch(*replies)
                self.assertEqual(text, "旧文")
                self.assertEqual(rec["quality"]["status"], "unconfirmed")
                self.assertEqual(rec["recheck"], expected)
                self.assertFalse(rec["direct"])

    def test_budget_and_plain_read_skip_second_rpc(self):
        for params in (dict(remaining=0.2), dict(check=False)):
            text, rec, calls = self.fetch(**params)
            self.assertEqual((text, len(calls)), ("旧文", 1))
            self.assertTrue(rec["direct"])
            self.assertNotIn("recheck", rec["timing_ms"])

    def test_recheck_extends_only_for_progress_and_never_combines_snapshots(self):
        def snapshot(body):
            return reply(f"- Page URL: {URL}\n- Read Status: SUCCESS\n### Markdown\n{body}")
        old, partial, final = map(snapshot, ("旧文", "尚缺末节的文章", "新版"))
        for replies, expected, reason, count in (
            ([old, old, final], "旧文", "unchanged", 2),
            ([old, final], "新版", "updated", 2),
            ([partial, partial, partial, final], "新版", "updated", 4),
            ([partial] * 4 + [final], "旧文", "not_confirmed", 4),
        ):
            with self.subTest(reason=reason, count=len(replies)):
                text, rec, calls = self.fetch(*replies)
                self.assertEqual((text, rec["recheck"]), (expected, reason))
                self.assertEqual(rec["recheck_count"], count)
                self.assertEqual(len(calls), rec["recheck_count"] + 1)
                self.assertTrue(all(call["arguments"]["cursor"] == self.token for call in calls[1:]))

    def test_changed_document_or_short_budget_cannot_extend_recheck(self):
        partial = reply(f"- Page URL: {URL}\n- Read Status: SUCCESS\n### Markdown\n正在更新文章")
        moved = reply(f"- Page URL: {URL}/other\n- Read Status: SUCCESS\n### Markdown\n新版")
        for left, expected, count in [(0.7, "not_confirmed", 1), (6, "failed", 2)]:
            text, rec, calls = self.fetch(partial, moved, remaining=left)
            self.assertEqual((text, rec["recheck"], len(calls)), ("旧文", expected, count + 1))
            self.assertEqual(rec["quality"]["status"], "unconfirmed")

    def test_last_poll_can_finish_a_document_with_32_segments(self):
        part = reply(f"- Page URL: {URL}\n- Read Status: TRUNCATED\n- Segment chars: 1\n"
                     "- Next cursor: md1.suffix\n### Markdown\n文")
        end = lambda tail: reply(f"- Page URL: {URL}\n- Read Status: SUCCESS\n### Markdown\n{tail}")
        text, rec, calls = self.fetch(*(([part] * 31 + [end("旧文")]) * 3 + [part] * 31 + [end("新版")]))
        self.assertEqual((text, rec["recheck_count"], len(calls)), ("文" * 31 + "新版", 4, 129))

    def test_loading_after_recheck_counts_once_without_replaying_navigation(self):
        def fetch(engine, url, *args, receipt, check, **kwargs):
            message = reply(f"- Page URL: {url}\n- Read Status: LOADING\n"
                            f"- Recheck cursor: {self.token}\n### Markdown\n")
            stream = io.BytesIO(b'{"result":{}}\n' + message * 2)
            client = SimpleNamespace(stdin=io.BytesIO(), stdout=SimpleNamespace(read1=stream.readline))
            with patch.object(reader.select, "select", return_value=([True], [], [])):
                return reader.collect_page(client, url, receipt=receipt, deadline=kwargs["deadline"], check=check)

        with tempfile.TemporaryDirectory() as folder, patch.object(preview, "run", side_effect=fetch) as run:
            router = preview.Router(Path(folder) / "routes.json")
            for _ in range(2):
                row = preview.read_result(URL, "auto", None, router, 12, check=self.check)
                self.assertEqual(row["error"], "LOADING")
                self.assertEqual(len(row["attempts"]), 1)
                self.assertFalse(row["attempts"][0]["retry"])
            self.assertEqual(run.call_count, 2)
            order = ("obscura", "moli")
            self.assertEqual(router.choose(URL, order, "doc", targeted=True)[0], order[::-1])
            self.assertEqual(router.choose(URL, order, "doc")[0], order)


class ReliabilityTest(unittest.TestCase):
    def test_localized_public_docs_have_one_safe_alternate(self):
        for path in ("/book/", "/en-US/docs/Web/HTML", "/en/learn/start", "/learn", "/zh-CN/tutorial/abc",
                     "/en/v1/manual/getting-started/", "/getting-started/intro", "/about.html",
                     "/en/get-started/hello", "/en/stable/quickstart/", "/cmake/help/latest/",
                     "/software/bash/manual/html_node/Introduction.html", "/javase/tutorial/getStarted/intro"):
            address = "https://example.org" + path
            self.assertEqual(preview.plan(address)[0], ("moli", "obscura"))
            self.assertEqual(preview.plan(address, "moli")[0], ("moli",))
        for path in ("/book/subscribe", "/en-US/docs/reset", "/learn/checkout", "/learn/send",
                     "/en/learn/?view=doc", "/book/#detail", "/learned", "/account/book",
                     "/app/help/update/", "/shop/quickstart", "/account/tutorial/run", "/software/a/api/manual",
                     "/en/stable/quickstart/submit", "/a/b/tutorial/action", "/about.html?x=1"):
            self.assertEqual(preview.plan("https://example.org" + path)[0], ("moli",))
        self.assertEqual(preview.plan("http://example.org/learn")[0], ("moli",))

    def test_transport_stage_never_keeps_raw_diagnostics(self):
        for reason, stage in (("net::ERR_CONNECTION_TIMED_OUT", "connect"), ("TLS handshake timed out", "tls"),
                              ("net::ERR_DNS_TIMED_OUT", "dns"), ("Page.navigate timed out", "navigation")):
            receipt = {}
            failure = reader.navigation_failure("[TIMEOUT] Navigation failed: " + reason, receipt)
            self.assertEqual(failure.code, "TIMEOUT")
            self.assertEqual(receipt["failure_stage"], stage)
        for desc, stage, kind in (("ERR_CONNECTION_REFUSED", "connect", "refused"),
                                  ("ERR_NAME_NOT_RESOLVED", "dns", "name_not_found"),
                                  ("connection reset", "navigation", "reset")):
            receipt = {}
            reader.navigation_failure("[NETWORK_ERROR] Navigation failed: " + desc + " OTHER", receipt)
            self.assertEqual(receipt, {"failure_stage": stage, "failure_kind": kind})
        timing = {"dns": None, "tls": None, "tcp": None}
        reader._read_timings({"Read timing ms": "81 11", "Transport ms":
                              '{"dns":0.25,"tcp":-1,"tls":true,"more":"ignored"}'}, timing)
        self.assertEqual(timing, {"dns": .25, "tcp": None, "tls": None, "page": 81, "extract": 11})
        reader._read_timings({"Read timing ms": "no data", "Transport ms": "not json"}, timing)
        self.assertEqual(timing["dns"], .25)

    def test_navigation_budget_is_applied_after_preparation(self):
        message = f"- Page URL: {URL}\n- Read Status: SUCCESS\n### Markdown\nOK"
        client = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(b'{"result":{}}\n' + reply(message)))
        client.stdout.read1 = client.stdout.readline  # One reply per request.
        receipt = {}
        with patch.object(reader.select, "select", return_value=([True], [], [])), \
                patch.object(reader.time, "monotonic", return_value=2):
            reader.collect_page(client, URL, timeout_ms=20000, navigation_deadline=20, receipt=receipt)
        self.assertEqual(receipt["navigation_timeout_ms"], 18000)
        sent = json.loads(client.stdin.getvalue().splitlines()[-1])
        self.assertEqual(sent["params"]["arguments"]["timeoutMs"], 18000)

    def test_both_native_and_pipe_timeout_release_only_the_owned_browser(self):
        from unittest.mock import Mock
        for error in (TimeoutError(), reader.ReadFailure("TIMEOUT"), reader.ReadFailure("HTTP_503")):
            slot = Mock()
            slot.acquire.return_value = (object(), 0)
            slot.browser.poll.return_value = None
            slot.browser.wait.side_effect = [preview.sp.TimeoutExpired("test", .15), 0]
            receipt = {}
            with patch.object(preview, "collect_page", side_effect=error), self.assertRaises(type(error)):
                preview.run("obscura", URL, slot=slot, receipt=receipt)
            slot.close.assert_called_once()
            if getattr(error, "code", "") == "HTTP_503":
                slot.browser.terminate.assert_not_called()
                self.assertNotIn("timeout_cleanup", receipt["timing_ms"])
            else:
                slot.browser.terminate.assert_called_once()
                slot.browser.kill.assert_called_once()
                self.assertIn("timeout_cleanup", receipt["timing_ms"])

    def test_different_hosts_required_for_adaptive_network_limit(self):
        limit = preview.NetworkLimit(4)
        fail = {"ok": False, "attempts": [{"transient_transport": True}]}
        ok = {"ok": True, "attempts": [{}]}
        error = {"ok": False, "attempts": [{"transient_transport": False}]}
        for _ in range(4):
            limit.observe(URL, fail)
        self.assertEqual(limit.limit, 4)
        limit.observe("https://second.org/", error)
        limit.observe("https://third.org/", fail)
        self.assertEqual(limit.limit, 4)
        limit.observe(URL, fail)
        self.assertEqual(limit.limit, 2)
        limit.observe(URL, ok)
        self.assertEqual(limit.limit, 2)
        limit.observe(URL, ok)
        self.assertEqual(limit.limit, 3)
        for _ in range(4):
            limit.observe(URL, ok)
        self.assertEqual(limit.limit, 4)

    def test_network_budget_uses_history_but_keeps_deadline(self):
        with tempfile.TemporaryDirectory() as tmp:
            router = preview.Router(Path(tmp) / "history.json")
            for elapsed in (5000, 5000, 60000):
                router.record(URL, ("obscura", "moli"), "moli", "SUCCESS", elapsed)
            with patch.object(preview.time, "monotonic", return_value=1), \
                    patch.object(preview, "run", side_effect=[
                        reader.ReadFailure("NETWORK_ERROR", recoverable=True), "ok"]) as run:
                result = preview.read_result(URL, "auto", None, router, 20)
        self.assertTrue(result["recovered"])
        self.assertEqual(result["attempts"][0]["budget_ms"], 12500)
        self.assertEqual(result["attempts"][1]["retry"], False)
        self.assertTrue(all(call.kwargs["deadline"] == 21 for call in run.call_args_list))

    def test_slow_pages_use_available_navigation_window_only_once(self):
        for seconds, cap in ((2, 2), (20, 20), (25, 25), (30, 30), (120, 30)):
            with self.subTest(seconds=seconds), patch.object(preview.time, "monotonic", return_value=1), \
                    patch.object(preview, "run", return_value="ok") as run:
                preview.read_result(URL, "auto", None, None, seconds, check=DocumentRecheckTest.check)
                self.assertEqual(run.call_args.kwargs["navigation_deadline"], 1 + cap)
                self.assertEqual(run.call_args.kwargs["deadline"], 1 + seconds)
        with patch.object(preview.time, "monotonic", side_effect=[0, 23.5, 23.6, 29]), \
                patch.object(preview, "run", side_effect=[
                    reader.ReadFailure("NETWORK_ERROR", recoverable=True), "ok"]):
            result = preview.read_result(URL, "auto", None, None, 30)
        self.assertEqual([a["budget_ms"] for a in result["attempts"]], [23500, 6400])

    def test_transport_diagnostics_never_parse_body_or_replay_permanent_errors(self):
        cases = [
            ("DNS_ERROR", "NXDOMAIN", "DNS_ERROR", False),
            ("NETWORK_ERROR", "net::ERR_NAME_NOT_RESOLVED", "DNS_ERROR", False),
            ("NETWORK_ERROR", "getaddrinfo ENOTFOUND", "DNS_ERROR", False),
            ("NAVIGATION_ERROR", "lookup EAI_AGAIN", "DNS_ERROR", True),
            ("NAVIGATION_ERROR", "Connection reset by peer", "NETWORK_ERROR", True),
            ("TLS_ERROR", "unsupported protocol", "TLS_ERROR", False),
            ("TLS_ERROR", "connection reset", "TLS_ERROR", True),
            ("NAVIGATION_ERROR", "unknown", "NAVIGATION_ERROR", False),
        ]
        for code, message, expected, retry in cases:
            with self.subTest(message=message):
                err = reader.navigation_failure(f"[{code}] Navigation failed: {message}")
                self.assertEqual((err.code, err.recoverable), (expected, retry))
        self.assertFalse(reader.navigation_failure("EAI_AGAIN").recoverable)

    def test_three_seconds_reserved_for_both_routes_and_one_whole_page(self):
        def attempt(engine, *args, receipt, **kw):
            if engine == "obscura":
                receipt["phase"] = "navigation"
                raise TimeoutError
            return "complete"

        with patch.object(preview.time, "monotonic", side_effect=[0, 1.8, 1.81, 2.5]), \
                patch.object(preview, "run", side_effect=attempt) as run:
            result = preview.read_result(URL, "auto", None, None, 3)
        first, second = run.call_args_list
        self.assertAlmostEqual(first.kwargs["navigation_deadline"], 1.6)
        self.assertEqual(second.kwargs["navigation_deadline"], 3)
        self.assertEqual([c.kwargs["deadline"] for c in (first, second)], [3, 3])
        self.assertEqual(result["markdown"], "complete")
        self.assertTrue(result["recovered"])
        self.assertEqual([a["retry"] for a in result["attempts"]], [True, False])

    def test_never_retry_a_partial_response_or_segment_timeout(self):
        for phase in ("response", "extract", "segment"):
            def timeout(*args, receipt, **kw):
                receipt["phase"] = phase
                raise TimeoutError

            with patch.object(preview, "run", side_effect=timeout) as run:
                row = preview.read_result(URL, "auto", None, None, 20)
                self.assertEqual(run.call_count, 1)
                self.assertFalse(row["attempts"][0]["retry"])
                self.assertEqual(row["error"], "TIMEOUT")

    def test_single_route_does_not_split_its_budget(self):
        for address, engine in ((URL, "moli"), (URL+"?a", "auto"), (URL+"#a", "auto")):
            with patch.object(preview.time, "monotonic", return_value=100), \
                    patch.object(preview, "run", return_value="ok") as run:
                preview.read_result(address, engine, None, None, 5)
                self.assertEqual(run.call_args.kwargs["navigation_deadline"], 105)

    def test_origin_failure_does_not_poison_another_site_or_future_batch(self):
        health = preview.BatchHealth()
        origin = preview.reuse_origin(URL)
        order = ("obscura", "moli")
        health.record(origin, "obscura", "NETWORK_ERROR", True, 10)
        self.assertEqual(health.choose(origin, order, 11), order)
        health.record(origin, "obscura", "TIMEOUT", True, 12)
        self.assertEqual(health.choose(origin, order, 71), ("moli",))
        self.assertEqual(health.choose(preview.reuse_origin("https://other.org/"), order, 71), order)
        self.assertEqual(preview.BatchHealth().choose(origin, order, 71), order)
        self.assertEqual(health.choose(origin, order, 72), order)

    def test_success_breaks_failure_streak_and_rejection_is_not_transport_failure(self):
        origin = preview.reuse_origin(URL)
        order = ("obscura", "moli")
        health = preview.BatchHealth()
        for i, (code, retry) in enumerate([("NETWORK_ERROR", True), ("SUCCESS", False),
                                           ("TIMEOUT", True), ("HTTP_503", False),
                                           ("TLS_ERROR", False), ("LOADING", True)]):
            health.record(origin, "obscura", code, retry, i)
        self.assertEqual(health.choose(origin, order, 10), order)

    def test_no_extra_probe_and_pin_still_wins_after_two_local_crashes(self):
        health = preview.BatchHealth()
        with patch.object(preview, "run", side_effect=[
            reader.ReadFailure("MCP_CLOSED"), reader.ReadFailure("MCP_CLOSED"), "ok", "pinned"
        ]) as run:
            for _ in range(2):
                preview.read_result(URL, "auto", None, None, 15, health=health)
            preview.read_result("https://other.org/docs/start", "auto", None, None, 15, health=health)
            preview.read_result(URL, "obscura", None, None, 15, health=health)
        self.assertEqual([c.args[0] for c in run.call_args_list], ["obscura", "obscura", "moli", "obscura"])

    def test_only_an_interrupted_startup_can_replay_a_closed_pipe(self):
        for phase, expected in (("prepare", 2), ("navigation", 1), ("segment", 1)):
            for error in (BrokenPipeError(), reader.ReadFailure("MCP_CLOSED")):
                def attempt(engine, *args, receipt, **kwargs):
                    if engine == "obscura":
                        receipt["phase"] = phase
                        raise error
                    return "ok"
                with patch.object(preview, "run", side_effect=attempt) as run:
                    row = preview.read_result(URL, "auto", None, None, 10)
                self.assertEqual(run.call_count, expected)
                self.assertEqual(row["recovered"], expected == 2)

    def test_exited_browser_before_ready_is_unavailable(self):
        with self.assertRaises(reader.ReadFailure) as err:
            reader.endpoint(SimpleNamespace(poll=lambda: 1), None)
        self.assertEqual(err.exception.code, "ENGINE_UNAVAILABLE")
        self.assertTrue(err.exception.recoverable)

    def test_http_response_resets_transient_streak_and_segments_are_not_outages(self):
        origin = preview.reuse_origin(URL)
        order = ("obscura", "moli")
        for code in ("HTTP_404", "HTTP_503", "PARTIAL", "EMPTY", "LOADING"):
            health = preview.BatchHealth()
            health.record(origin, "obscura", "NETWORK_ERROR", True, 1)
            health.record(origin, "obscura", code, code in ("LOADING", "EMPTY"), 2)
            health.record(origin, "obscura", "NETWORK_ERROR", True, 3)
            self.assertEqual(health.choose(origin, order, 4), order)
        for i in range(2):
            health.record(origin, "obscura", "ENGINE_ERROR", False, i+4, "segment")
        self.assertEqual(health.choose(preview.reuse_origin("https://other.org/"), order, 7), order)

    def test_pressure_caps_and_recovery_do_not_drop_or_duplicate_work(self):
        urls = [URL + str(i) for i in range(8)]
        for pressure, expected in [(0, 4), (1, 4), (2, 2), (4, 1)]:
            with patch.object(preview, "memory_pressure", return_value=pressure), \
                    patch.object(preview, "run", return_value="ok") as run:
                rows = preview.batch_read(urls, 4, None)
                self.assertEqual({r["jobs_limit"] for r in rows}, {expected})
                self.assertEqual(run.call_count, len(urls))
        with patch.object(preview, "memory_pressure", side_effect=[4, 2] + [1]*8), \
                patch.object(preview, "run", return_value="ok") as run:
            rows = preview.batch_read(urls, 4, None)
            self.assertEqual([r["jobs_limit"] for r in rows[:3]], [1, 2, 2])
            self.assertEqual(rows[-1]["jobs_limit"], 4)
            self.assertEqual(run.call_count, len(urls))

    def test_idle_worker_is_closed_while_sibling_is_busy(self):
        released = threading.Event()
        @contextlib.contextmanager
        def launch(engine, *args):
            try:
                yield SimpleNamespace(poll=lambda: None), None
            finally:
                released.set()

        def collect(proc, url, *, receipt, **kw):
            if url == URL and not released.wait(2):
                raise AssertionError("idle process was retained")
            receipt["direct"] = True
            return "ok"

        with patch.object(preview, "memory_pressure", return_value=1), \
                patch.object(preview, "engine_process", launch), patch.object(preview, "collect_page", collect):
            rows = preview.batch_read([URL, URL+"other"], 2, None)
        self.assertTrue(all(r["ok"] for r in rows))


class EngineReuseTest(unittest.TestCase):
    def setUp(self):
        self.started, self.stopped, self.calls = [], [], []

        @contextlib.contextmanager
        def launch(engine, proxy, deadline):
            proc = SimpleNamespace(poll=lambda: None)
            self.started.append(proc)
            try:
                yield proc, None
            finally:
                self.stopped.append(proc)

        def collect(proc, url, *, receipt, reuse_index, **kw):
            self.calls.append((proc, url, reuse_index))
            receipt["direct"] = "redirect" not in url
            if "error" in url:
                raise reader.ReadFailure("HTTP_503")
            if "setup" in url and reuse_index:
                raise reader.ReadFailure("ISOLATION_FAILED")
            return "OK"

        for attr, replacement in (("engine_process", launch), ("collect_page", collect)):
            mock = patch.object(preview, attr, replacement)
            mock.start()
            self.addCleanup(mock.stop)

    def tearDown(self):
        self.assertEqual(list(map(id, self.started)), list(map(id, self.stopped)))

    def test_bounded_per_batch_and_separate_from_manual_cold_runs(self):
        urls = [URL + str(i) for i in range(10)]
        rows = preview.batch_read(urls, 1, None)
        self.assertEqual([c[2] for c in self.calls], list(range(8)) + [0, 1])
        self.assertEqual(sum(r["attempts"][0]["reused"] for r in rows), 8)
        self.assertEqual(len(self.stopped), 2)
        preview.batch_read(urls[:2], 1, None, reuse=False)
        self.assertEqual(len(self.stopped), 4)
        preview.batch_read(urls[:2], 1, None)
        self.assertEqual(len(self.stopped), 5)

    def test_new_process_for_new_origin_action_and_query_even_when_pinned(self):
        other = URL.replace("example.org", "sub.example.org")
        urls = [URL, other, other + "a", other + "?a=1",
                other + "b", "https://sub.example.org/docs/login", other + "c"]
        preview.batch_read(urls, 1, None, engine="moli")
        self.assertEqual([c[2] for c in self.calls], [0, 0, 1, 0, 0, 0, 0])

    def test_engine_change_redirect_and_failed_navigation_retire_process(self):
        rows = preview.batch_read([URL, URL+"redirect", URL+"2", URL+"error",
                                   URL+"3", "https://example.org/help/index"], 1, None)
        self.assertEqual([c[2] for c in self.calls], [0, 1, 0, 1, 0, 0])
        self.assertEqual(rows[3]["error"], "HTTP_503")
        self.assertEqual(len(rows[3]["attempts"]), 1)

    def test_only_pre_navigation_isolation_failure_reopens(self):
        rows = preview.batch_read([URL, URL+"setup"], 1, None)
        self.assertEqual([c[2] for c in self.calls], [0, 1, 0])
        self.assertFalse(rows[1]["attempts"][0]["reused"])
        self.assertTrue(rows[1]["ok"])

    def test_dead_or_old_worker_is_replaced(self):
        slot = preview.EngineSlot()
        with contextlib.closing(slot):
            for i in range(3):
                preview.run("moli", URL, slot=slot)
                if i == 0:
                    slot.mcp.poll = lambda: 1
                if i == 1:
                    slot.created -= 61
        self.assertEqual(len(self.started), 3)

    def test_fresh_context_precedes_navigation_and_uses_distinct_request_ids(self):
        client = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(
            reply("opened") + reply("closed") +
            reply(f"- Page URL: {URL}\n- Read Status: SUCCESS\n### Markdown\nOK")))
        receipt = {}
        with patch.object(reader.select, "select", return_value=([True], [], [])):
            self.assertEqual(reader.collect_page(client, URL, reuse_index=2, receipt=receipt), "OK")
        sent = [json.loads(s) for s in client.stdin.getvalue().splitlines()]
        self.assertEqual([s["id"] for s in sent], [512, 513, 514])
        self.assertEqual(sent[0]["params"]["arguments"], {"action":"new", "isolatedContext":"read-2"})
        self.assertEqual(sent[1]["params"]["arguments"], {"action":"close", "index":0})
        self.assertEqual(sent[2]["params"]["name"], "browser_navigate")
        self.assertTrue(receipt["direct"])

    def test_setup_failure_does_not_navigate_and_stale_reply_is_rejected(self):
        for data, index, expected in (
            (reply("unavailable", True), 1, "ISOLATION_FAILED"),
            (b'{"id":53,"result":{}}\n', 0, "MCP_RESPONSE_MISMATCH"),
        ):
            client = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(data))
            with patch.object(reader.select, "select", return_value=([True], [], [])), \
                    self.assertRaises(reader.ReadFailure) as failure:
                reader.collect_page(client, URL, reuse_index=index)
            self.assertEqual(failure.exception.code, expected)
            self.assertNotIn(b"browser_navigate", client.stdin.getvalue())

    def test_preparation_obeys_navigation_deadline(self):
        client = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO())
        with patch.object(reader.time, "monotonic", return_value=10), \
                patch.object(reader.select, "select", return_value=([], [], [])) as wait, \
                self.assertRaises(TimeoutError):
            reader.collect_page(client, URL, reuse_index=1, deadline=40, navigation_deadline=11)
        self.assertEqual(wait.call_args.args[-1], 1)
        self.assertNotIn(b"browser_navigate", client.stdin.getvalue())

    def test_warm_success_counts_for_reliability_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.json"
            router = preview.Router(path)
            order = ("obscura", "moli")
            preview.batch_read([URL, URL + "2"], 1, None, router=router)
            rows = next(iter(json.loads(path.read_text()).values()))["obscura"]
            self.assertIsInstance(rows[0][2], int)
            self.assertEqual(rows[1][1:], ["SUCCESS", None])
            for _ in range(3):
                router.record(URL, order, "obscura", "SUCCESS", 500)
                router.record(URL, order, "moli", "SUCCESS", None)
            self.assertEqual(router.choose(URL, order, "test")[0], order)
            for _ in range(2):
                router.record(URL, order, "obscura", "LOADING", None)
            router.record(URL, order, "obscura", "SUCCESS", 500)
            self.assertEqual(router.choose(URL, order, "test")[0], order[::-1])


class SecurityAndProtocolRegressionTest(unittest.TestCase):
    def test_public_url_validators_block_private_loopback_metadata_and_ipv6_literals(self):
        blocked = (
            "http://example.org/docs",
            "file:///etc/passwd",
            "https://user:pass@example.org/docs",
            "https://127.0.0.1/docs",
            "https://10.0.0.1/internal",
            "https://172.16.0.1/internal",
            "https://192.168.1.1/admin",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/",
            "https://[fe80::1]/",
            "https://[fc00::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://[fd00:ec2::254]/",
            "https://localhost/",
            "https://api.localhost/",
            "https://printer.local/",
            "https://metadata.google.internal/",
            "https://router.home.arpa/",
            "https://example.org:0/",
        )
        for bad in blocked:
            with self.subTest(url=bad):
                self.assertFalse(preview.valid_url(bad))
                self.assertFalse(reader.valid_public_url(bad))
        for good in ("https://example.org/docs/start.html", "https://docs.python.org:443/3/"):
            with self.subTest(url=good):
                self.assertTrue(preview.valid_url(good))
                self.assertTrue(reader.valid_public_url(good))

    def test_preview_and_obscura_pass_block_private_networks_except_demo_mode(self):
        captured = []

        class FakeProc:
            stdin = io.BytesIO()
            stdout = io.BytesIO()
            pid = 4242

            def poll(self):
                return 0

            def wait(self, timeout=None):
                return 0

            def terminate(self):
                pass

            def kill(self):
                pass

        def fake_popen(cmd, **kwargs):
            captured.append(list(cmd))
            return FakeProc()

        with patch.object(preview, "executable", return_value="moli"), \
                patch.object(preview.shutil, "which", return_value="/usr/bin/moli"), \
                patch.object(preview.sp, "Popen", side_effect=fake_popen):
            with preview.engine_process("moli", None, None):
                pass
            with preview.engine_process("moli", None, None, block_private_networks=False):
                pass
        self.assertIn("--block-private-networks", captured[0])
        self.assertNotIn("--block-private-networks", captured[1])

        # Demo .test URL disables --block-private-networks via run(), while public URL keeps it enabled
        seen_flags = []

        @contextlib.contextmanager
        def spy_engine(engine, proxy, deadline, *, interactive=False, block_private_networks=True):
            seen_flags.append(block_private_networks)
            yield SimpleNamespace(poll=lambda: None), None

        with patch.object(preview, "engine_process", spy_engine), \
                patch.object(preview, "collect_page", return_value="OK"):
            preview.run("moli", "http://demo.test/article", "http://127.0.0.1:8080")
            preview.run("moli", URL, None)
        self.assertEqual(seen_flags, [False, True])

        # sessfork_obscura.main() rejects private URLs and passes --block-private-networks to sessfork-mcp
        with patch.object(sys, "argv", ["sessfork_obscura.py", "--read", "https://169.254.169.254/latest/meta-data/"]), \
                contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit) as err:
            reader.main()
        self.assertEqual(err.exception.code, 2)

        obscura_cmds = []

        def fake_obscura_popen(cmd, **kwargs):
            obscura_cmds.append(list(cmd))
            return FakeProc()

        with patch.object(sys, "argv", ["sessfork_obscura.py", "--read", URL]), \
                patch.object(reader, "executable", side_effect=lambda name: f"/bin/{name}"), \
                patch.object(reader, "local_proxy", return_value=[]), \
                patch.object(reader, "endpoint", return_value="http://127.0.0.1:9222"), \
                patch.object(reader, "read_page"), \
                patch.object(reader.signal, "signal"), \
                patch.object(reader.subprocess, "Popen", side_effect=fake_obscura_popen):
            self.assertEqual(reader.main(), 0)
        self.assertIn("--block-private-networks", obscura_cmds[1])

    def test_collect_page_buffers_multiline_chunks_and_skips_notifications_and_mismatched_ids(self):
        # Single read1 chunk contains: notification (no id), stale mismatched id, initialize reply (id=1),
        # another notification, and browser_navigate reply (id=2).
        blob = b"".join([
            b'{"jsonrpc":"2.0","method":"notifications/message","params":{"data":"hi"}}\n',
            b'{"jsonrpc":"2.0","id":999,"result":{"stale":true}}\n',
            b'{"jsonrpc":"2.0","id":1,"result":{}}\n',
            b'{"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}\n',
            json.dumps({
                "jsonrpc": "2.0",
                "id": 2,
                "result": {
                    "content": [{"text": f"- Page URL: {URL}\n- Read Status: SUCCESS\n### Markdown\nBuffered OK"}],
                    "isError": False,
                },
            }).encode() + b"\n",
        ])
        chunks = iter([blob, b""])

        class ChunkedStdout:
            def read1(self, _n):
                return next(chunks, b"")

        client = SimpleNamespace(stdin=io.BytesIO(), stdout=ChunkedStdout())
        with patch.object(reader.select, "select", return_value=([True], [], [])):
            text = reader.collect_page(client, URL, deadline=reader.time.monotonic() + 5)
        self.assertEqual(text, "Buffered OK")


if __name__ == "__main__":
    unittest.main()
