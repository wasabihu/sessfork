"""Test the preview MCP transport without touching external sites or user profiles."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import ANY, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import sessfork_preview as app
import sessfork_read_mcp as bridge


URL = "https://example.org/docs/page"


def row(text, **kwargs):
    return dict(ok=bool(text), engine="moli", events=[], attempts=[], markdown=text,
                error=None if text else "TIMEOUT", **kwargs)


class ReadMcpTests(unittest.TestCase):
    def setUp(self):
        self.reader = bridge.ReadTools(app, None, None, "auto", 30)

    def test_native_engine_and_routing_policy_are_independent(self):
        for mode in ("auto", "moli", "obscura"):
            process = contextlib.nullcontext(("native", None))
            with patch.object(sys, "argv", ["preview", "--engine", mode, "--no-learn"]), \
                    patch.object(app, "local_proxy", return_value=[]), \
                    patch.object(app, "engine_process", return_value=process) as start, \
                    patch.object(bridge, "serve", return_value=0) as serve:
                self.assertEqual(app.main(), 0)
                start.assert_called_once_with("moli" if mode == "auto" else mode, None, None)
                self.assertEqual(serve.call_args.args[1].engine, mode)
                self.assertIsNone(serve.call_args.args[1].router)

    def test_pinning_and_learning(self):
        router = object()
        auto = bridge.ReadTools(app, None, router, "auto", 22)
        pinned = bridge.ReadTools(app, None, None, "moli", 22)
        with patch.object(app, "read_result", return_value=row("好")) as read:
            self.assertTrue(auto.call(bridge.SINGLE, {"url": URL})["ok"])
            read.assert_called_once_with(URL, "auto", None, router, 22)
            auto.call(bridge.SINGLE, {"url": URL, "engine": "moli", "timeout": 10})
            read.assert_called_with(URL, "moli", None, None, 10)
            self.assertTrue(pinned.response(bridge.SINGLE, {"url": URL, "engine": "auto"})["isError"])
            self.assertEqual(read.call_count, 2)

    def test_targeted_history_isolated_and_deduplicated_across_calls(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "routes.json"
            checked = bridge.ReadTools(app, None, app.Router(db), "auto", 20)
            args = dict(url=URL, expectedText=["specific phrase"], expectedHeading="release")
            with patch.object(app, "run", side_effect=["old", "old", "# Release\nspecific phrase", "normal"]) as run:
                first = checked.call(bridge.BATCH, dict(urls=[URL, URL], expectedText=args["expectedText"],
                                                       expectedHeading="release"))
                self.assertEqual(first["results"][1]["quality"]["status"], "unconfirmed")
                self.assertEqual(run.call_count, 1)
                miss = checked.call(bridge.SINGLE, args)
                hit = checked.call(bridge.SINGLE, args)
                plain = checked.call(bridge.SINGLE, dict(url=URL))
                self.assertEqual([c.args[0] for c in run.call_args_list], ["obscura","obscura","moli","obscura"])
            self.assertTrue(miss["ok"])
            self.assertEqual(miss["attempts"][0]["quality_status"], "unconfirmed")
            self.assertEqual(miss["attempts"][0]["budget_ms"], 20000)
            self.assertEqual(hit["quality"]["status"], "verified")
            self.assertEqual(plain["attempts"][0]["budget_ms"], 13500)
            data = db.read_text()
            for private in ("specific phrase", "release", "example.org", "old", "/docs", "normal"):
                self.assertNotIn(private, data)
            self.assertEqual(data.count("UNCONFIRMED"), 2)
            self.assertEqual(data.count("VERIFIED"), 1)

    def test_invalid_args_rejected_before_navigation(self):
        invalid = [None, {}, [], {"cursor": "x", "url": URL}, {"url": URL, "maxChars": True},
                   {"url": URL, "out": "foo"}, {"url": URL, "timeout": 121}, {"url": URL, "engine": []}]
        invalid += [{"url": url} for url in ("file:///tmp/a", "http://example.org", "https://user@example.org",
                    "https://127.0.0.1", "https://localhost/", "https://a.local", "https://[::1]", 42, None)]
        batches = [{"urls": []}, {"urls": [URL]*33}, {"urls": [URL, None]}, {"urls": [URL], "jobs": 5},
                   {"urls": [URL], "reuse": 1}, {"urls": [URL], "jobs": True}, {"cursor": "x"}]
        with patch.object(app, "read_result") as read, patch.object(app, "batch_read") as batch:
            for name, cases in ((bridge.SINGLE, invalid), (bridge.BATCH, batches)):
                for args in cases:
                    reply = self.reader.response(name, args)
                    self.assertTrue(reply["isError"], args)
                    self.assertEqual(reply["structuredContent"]["error"], "INVALID_ARGUMENTS")
            read.assert_not_called()
            batch.assert_not_called()

    def test_cursor_continues_exact_unicode_without_refetching(self):
        text = "甲\n🌱乙" * 100
        with patch.object(app, "read_result", return_value=row(text)) as read:
            data = self.reader.call(bridge.SINGLE, {"url": URL, "maxChars": 7})
            first = data["nextCursor"]
            md = data["markdown"]
            while data["nextCursor"]:
                data = self.reader.call(bridge.SINGLE, {"cursor": data["nextCursor"], "maxChars": 29})
                self.assertEqual(data["offset"], len(md))
                md += data["markdown"]
            self.assertEqual(md, text)
            other = bridge.ReadTools(app, None, None, "auto", 30)
            self.assertEqual(other.call(bridge.SINGLE, {"cursor": first})["error"], "INVALID_CURSOR")
            with patch.object(bridge.time, "monotonic", return_value=float("inf")):
                self.assertEqual(self.reader.call(bridge.SINGLE, {"cursor": first})["error"], "INVALID_CURSOR")
            self.assertFalse(self.reader.docs)
            self.assertEqual(read.call_count, 1)

    def test_quality_is_optional_and_does_not_normalize_default_reads(self):
        with patch.object(app, "read_result", return_value=row("# Notice\n\n好。")), \
                patch.object(bridge, "_labels", side_effect=AssertionError):
            data = self.reader.call(bridge.SINGLE, {"url": URL})
        self.assertTrue(data["ok"])
        self.assertEqual(data["quality"], dict(status="not_requested", headings=1, complete=True,
                                               matched=0, requested=0, targetMatched=None))

    def test_quality_verifies_full_document_once_and_reuses_summary(self):
        text = "第一页🌱\n\n## [First steps](https://example.org/docs)\n\n尾页 [Get Started](/go)"
        with patch.object(app, "read_result", return_value=row(text)) as read, \
                patch.object(bridge, "_quality", wraps=bridge._quality) as check:
            data = self.reader.call(bridge.SINGLE, {"url": URL, "maxChars": 2,
                                    "expectedHeading": "FIRST   steps", "expectedText": ["尾页", "get started"]})
            self.assertEqual(data["markdown"], "第一")
            self.assertEqual(data["quality"], dict(status="verified", headings=1, complete=True,
                                                   matched=3, requested=3, targetMatched=True))
            for arg in ({"expectedText": ["other"]}, {"expectedHeading": "other"}):
                reply = self.reader.response(bridge.SINGLE, dict(arg, cursor=data["nextCursor"]))
                self.assertEqual(reply["structuredContent"]["error"], "INVALID_ARGUMENTS")
            rest = self.reader.call(bridge.SINGLE, {"cursor": data["nextCursor"]})
            self.assertEqual(rest["quality"], data["quality"])
            self.assertEqual(data["markdown"] + rest["markdown"], text)
            self.assertEqual((read.call_count, check.call_count), (1, 1))

    def test_targets_ignore_destinations_and_code_headings(self):
        text = ("# [Visible](https://example.org/chapter_(one)/wrong)\n"
                "![Logo](https://example.org/image-key.png)\n"
                "````md\n# Example\n```\n## Fake\n````\n"
                "~~~md\n# Another fake\n~~~\n[### Next section](https://example.org)")
        with patch.object(app, "read_result", return_value=row(text)):
            data = self.reader.call(bridge.SINGLE, {"url": URL, "expectedText": ["visible", "wrong", "image-key"],
                                                    "expectedHeading": "fake"})
            self.assertTrue(data["ok"])
            self.assertEqual(data["markdown"], text)
            self.assertEqual(data["quality"], dict(status="unconfirmed", headings=2, complete=True,
                                                   matched=1, requested=4, targetMatched=False))
            for term, expected in (("example", False), ("wrong", False), ("Next Section", True)):
                q = self.reader.call(bridge.SINGLE, {"url": URL, "expectedHeading": term})["quality"]
                self.assertIs(q["targetMatched"], expected)

    def test_quality_does_not_verify_truncated_text(self):
        with patch.object(app, "read_result", return_value=row("OK\n\n... [truncated at 2 chars; total 5 chars]")):
            data = self.reader.call(bridge.SINGLE, {"url": URL, "expectedText": ["ok"]})
        self.assertTrue(data["ok"])
        self.assertTrue(data["quality"]["targetMatched"])
        self.assertFalse(data["quality"]["complete"])
        self.assertEqual(data["quality"]["status"], "unconfirmed")
        self.assertEqual(data["diagnostic"]["code"], "truncated")

    def test_diagnostic_uses_full_document_and_only_reports_missing_positions(self):
        args = dict(urls=[URL, URL], expectedHeading="MongoDB",
                    expectedText=["MongoDB", "private term", "end"], maxChars=2)
        text = "# MongoDB\n\n[guide](/private-term)\nend"
        with patch.object(app, "run", return_value=text) as run:
            batch = self.reader.call(bridge.BATCH, args)
            first, duplicate = batch["results"]
            rest = self.reader.call(bridge.SINGLE, dict(cursor=duplicate["nextCursor"]))
        self.assertEqual(run.call_count, 1)
        self.assertTrue(batch["ok"])
        self.assertEqual(first["markdown"] + rest["markdown"], text)
        self.assertEqual(first["quality"]["matched"], 3)
        self.assertNotIn("reason", first["quality"])
        for page in (first, duplicate, rest):
            d = page["diagnostic"]
            self.assertEqual(d, first["diagnostic"])
            self.assertEqual(d["code"], "target_mismatch")
            self.assertEqual(d["missingTextIndexes"], [1])
            self.assertFalse(d["missingHeading"])
            self.assertIn("第 2", d["message"])
            self.assertNotIn("private term", json.dumps(page))

    def test_target_mismatch_does_not_disable_rechecks_or_echo_terms(self):
        targets = bridge._targets(dict(expectedHeading="private heading", expectedText=["a", "b", "a"]))
        q = bridge._quality("# B", targets)
        self.assertNotIn("reason", q)
        with patch.object(app, "run", side_effect=["# B", "# private heading\nA B", "好"]):
            miss, hit = [self.reader.call(bridge.SINGLE, dict(url=URL, expectedHeading="private heading",
                         expectedText=["a", "b", "a"])) for _ in range(2)]
            plain = self.reader.call(bridge.SINGLE, {"url": URL})
        self.assertEqual(miss["diagnostic"]["missingTextIndexes"], [0, 2])
        self.assertTrue(miss["diagnostic"]["missingHeading"])
        self.assertNotIn("private heading", json.dumps(miss))
        self.assertNotIn("diagnostic", hit)
        self.assertNotIn("diagnostic", plain)

    def test_notice_and_error_page_override_missing_targets(self):
        notice = "[Redirecting from `/old` to `https://example.org/new`](https://example.org/new)"
        for body, code in [(notice, "redirect_notice"), ("# 404 - Page not found", "suspected_error_page"),
                           ("# [Page not found](https://example.org)", "suspected_error_page")]:
            with self.subTest(code=code), patch.object(app, "run", return_value=body) as run:
                for options in ({}, {"expectedHeading": "absent"}):
                    first = self.reader.call(bridge.SINGLE, dict(url=URL, maxChars=2, **options))
                    rest = self.reader.call(bridge.SINGLE, dict(cursor=first["nextCursor"]))
                    self.assertTrue(first["ok"])
                    self.assertEqual(first["quality"]["status"], "unconfirmed" if options else "not_requested")
                    self.assertEqual(first["diagnostic"]["code"], code)
                    self.assertEqual(first["diagnostic"], rest["diagnostic"])
                    self.assertNotIn("example.org", json.dumps(first["diagnostic"]))
                self.assertEqual(run.call_count, 2)
        for body in (notice + "\n\nMore information.", notice + "[Guide](https://example.org/guide)",
                     "[Redirecting from `/old`](/a) [to `https://example.org/new`](/b)"):
            with patch.object(app, "run", return_value=body):
                self.assertNotIn("diagnostic", self.reader.call(bridge.SINGLE, dict(url=URL)))
                data = self.reader.call(bridge.SINGLE, dict(url=URL, expectedText=["redirecting"]))
                self.assertEqual(data["quality"]["status"], "verified")
                self.assertNotIn("diagnostic", data)

    def test_cli_keeps_markdown_clean_and_exports_diagnostics(self):
        text = "[Redirecting from `/old` to `https://example.org/new`](https://example.org/a_(b))"
        out, err = io.StringIO(), io.StringIO()
        with patch.object(app, "run", return_value=text), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            app.read(URL, explain=True)
        self.assertEqual(out.getvalue(), text + "\n")
        self.assertIn("迁移提示", err.getvalue())
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            app.export_batch([row(text, index=1), row("", index=2)], None, False)
        first, second = map(json.loads, stream.getvalue().splitlines())
        self.assertEqual(first["diagnostic"]["code"], "redirect_notice")
        self.assertEqual(second["diagnostic"]["code"], "read_timeout")

    def test_browser_error_url_is_not_article_evidence_and_never_triggers_retry(self):
        body = ("# This site can’t be reached\n\nThe webpage at "
                "**https://example.org/elixir/introduction.html** could not be loaded.\n\nnet::ERR_FAILED")
        for page in (body, body.replace("’", "'")):
            with patch.object(app, "run", return_value=page) as run:
                result = self.reader.call(bridge.SINGLE, dict(url=URL, expectedText=["Elixir", "introduction"]))
                self.assertEqual(run.call_count, 1)
                self.assertEqual(result["markdown"], page)
                self.assertTrue(result["ok"])
                self.assertEqual(result["quality"]["matched"], 0)
                self.assertEqual(result["quality"]["status"], "unconfirmed")
                self.assertFalse(result["quality"]["targetMatched"])
                self.assertEqual(result["diagnostic"]["code"], "suspected_network_page")
                self.assertNotIn("example.org", json.dumps(result["diagnostic"]))
                self.assertNotIn("TLS", result["diagnostic"]["message"])
        for example in ("# Network guide\n\n" + body, body + "\n\nSteps to resolve", "```\n" + body + "\n```"):
            self.assertEqual(bridge._quality(example, (["net::err_failed"], ""))["status"], "verified")

    def test_failure_diagnoses_only_the_evidence_from_the_final_attempt(self):
        cases = [
            ("DNS_ERROR", "dns", None, "dns_error"),
            ("TLS_ERROR", "tls", None, "tls_error"),
            ("NETWORK_ERROR", "navigation", None, "network_error"),
            ("NETWORK_ERROR", "connect", None, "connect_error"),
            ("TIMEOUT", "tls", None, "tls_timeout"),
            ("TIMEOUT", "response", None, "read_timeout"),
            ("TIMEOUT", "navigation", None, "navigation_timeout"),
            ("HTTP_503", "extract", None, "http_error"),
            ("LOADING", "extract", None, "loading"),
            ("EMPTY", "extract", None, "empty"),
            ("PARTIAL", "extract", None, "partial"),
            ("PARTIAL", "extract", "navigation_only", "navigation_only"),
            ("PARTIAL", "recheck", "unconfirmed_body", "unconfirmed_body"),
            ("PARTIAL", "extract", "controls_only", "controls_only"),
            ("MCP_CLOSED", "engine", None, "engine_error"),
        ]
        for status, stage, hint, code in cases:
            def fail(*args, receipt, **kwargs):
                receipt.update(phase="navigation", failure_stage=stage)
                if hint:
                    receipt["hint"] = hint
                raise app.ReadFailure(status)
            with self.subTest(status=status, stage=stage, hint=hint), patch.object(app, "run", side_effect=fail):
                response = self.reader.response(bridge.SINGLE, dict(url=URL, engine="moli", expectedText=["private"]))
                data = response["structuredContent"]
                self.assertTrue(response["isError"])
                self.assertEqual(data["error"], status)
                self.assertEqual(data["quality"]["status"], "unavailable")
                self.assertEqual(data["diagnostic"]["code"], code)
                self.assertTrue(data["diagnostic"]["message"])
                self.assertNotIn("private", json.dumps(data))
                if status == "NETWORK_ERROR":
                    self.assertNotIn("TLS", data["diagnostic"]["message"])
        first = app.ReadFailure("TLS_ERROR", recoverable=True)
        with patch.object(app, "run", side_effect=[first, app.ReadFailure("EMPTY"), first, "good"]):
            failed = self.reader.call(bridge.SINGLE, {"url": URL})
            recovered = self.reader.call(bridge.SINGLE, {"url": URL})
        self.assertEqual(failed["diagnostic"]["code"], "empty")
        self.assertEqual(failed["attempts"][0]["status"], "TLS_ERROR")
        self.assertTrue(recovered["recovered"])
        self.assertNotIn("diagnostic", recovered)

    def test_error_title_cannot_verify_target_even_if_link_labels_match(self):
        for title in ("# 404", "## 404 - Page Not Found", "Access denied", "**502 Bad Gateway**",
                      "Service unavailable", "Page not found | Docs", "错误 404", "页面未找到"):
            text = title + "\n\n[Elixir introduction](/docs)"
            with self.subTest(title=title), patch.object(app, "read_result", return_value=row(text)):
                data = self.reader.call(bridge.SINGLE, {"url": URL, "expectedText": ["Elixir", "introduction"]})
                self.assertTrue(data["ok"])
                self.assertEqual(data["markdown"], text)
                self.assertEqual(data["quality"]["matched"], 2)
                self.assertEqual(data["quality"]["status"], "unconfirmed")
                self.assertEqual(data["quality"]["reason"], "suspected_error_page")
        for title in ("# 404 examples", "## How to handle 404", "# 500 pages of notes", "Access denied in tests"):
            self.assertEqual(bridge._quality(title, ([title.casefold()], ""))["status"], "verified")

    def test_nested_image_link_exposes_only_its_label(self):
        text = "## [![Guide](https://cdn.example/inner)](https://example.org/outer)\n\n[normal] title"
        with patch.object(app, "read_result", return_value=row(text)):
            q = self.reader.call(bridge.SINGLE, {"url": URL, "expectedHeading": "guide",
                                "expectedText": ["[normal] title", "inner", "outer"]})["quality"]
        self.assertEqual((q["matched"], q["requested"], q["status"]), (2, 4, "unconfirmed"))

    def test_migration_notice_or_error_is_not_an_article_even_with_partial_matches(self):
        link = "[Redirecting from `/intro/` to `https://example.org/intro`](https://example.org/intro)"
        for heading in ("", "absent"):
            q = bridge._quality(link, (["intro"], heading))
            self.assertEqual((q["status"], q["reason"]), ("unconfirmed", "redirect_notice"))
            q = bridge._quality("# 404\n\nIntroduction", (["intro"], heading))
            self.assertEqual((q["status"], q["reason"]), ("unconfirmed", "suspected_error_page"))
        for body in (link + "\n\nIntroduction", "# Redirecting from HTTP to HTTPS", "Redirecting to another page"):
            self.assertEqual(bridge._quality(body, (["redirecting"], ""))["status"], "verified")
        self.assertEqual(bridge._quality(link, ([], ""))["status"], "not_requested")

    def test_renderer_escapes_and_list_examples_cannot_verify_the_target(self):
        text = (r"## [![Guide\](https://cdn.example/image-key.jpg)](https://example.org/outer)"
                "\n- ```sh\n  # demo\n  ```\n\n1. ~~~~python\n  # example\n  ~~~~\n\n## Real")
        with patch.object(app, "read_result", return_value=row(text)):
            for word in ("image-key", "demo", "example", "outer", "Guide", "Real"):
                q = self.reader.call(bridge.SINGLE, {"url": URL, "expectedHeading": word})["quality"]
                self.assertEqual(q["headings"], 2)
                self.assertEqual(q["targetMatched"], word in ("Guide", "Real"), word)
            q = self.reader.call(bridge.SINGLE, {"url": URL, "expectedText": ["image-key"]})["quality"]
            self.assertEqual(q["status"], "unconfirmed")

    def test_batch_targets_do_not_change_read_outcomes(self):
        rows = [row("好", index=1), row("资料", index=2), row("", index=3), row("好", index=4, duplicate_of=1)]
        with patch.object(app, "batch_read", return_value=rows):
            data = self.reader.call(bridge.BATCH, {"urls": [URL, URL+"2", URL+"3", URL], "expectedText": ["好"]})
        self.assertEqual((data["succeeded"], data["failed"]), (3, 1))
        q = [item["quality"] for item in data["results"]]
        self.assertEqual([v["status"] for v in q], ["verified", "unconfirmed", "unavailable", "verified"])
        self.assertEqual(q[0], q[3])
        self.assertIsNone(q[2]["targetMatched"])
        self.assertFalse(q[2]["complete"])

    def test_both_manifests_and_target_validation(self):
        with patch.object(app, "read_result") as read, patch.object(app, "batch_read") as batch:
            for name, args in ((bridge.SINGLE, {"url": URL}), (bridge.BATCH, {"urls": [URL]})):
                props = self.reader.tools[name]["inputSchema"]["properties"]
                self.assertEqual(props["expectedText"]["type"], "array")
                self.assertEqual(props["expectedHeading"]["type"], "string")
                for bad in ([], [""], "foo", None, [1], ["a"]*33):
                    out = self.reader.response(name, dict(args, expectedText=bad))
                    self.assertEqual(out["structuredContent"]["error"], "INVALID_ARGUMENTS")
                for bad in (None, "", "  ", False, ["foo"]):
                    out = self.reader.response(name, dict(args, expectedHeading=bad))
                    self.assertEqual(out["structuredContent"]["error"], "INVALID_ARGUMENTS")
            read.assert_not_called()
            batch.assert_not_called()

    def test_partial_batch_keeps_order_and_shared_continuation(self):
        rows = [row("中文" * 20000, index=1), row("", index=2), row("中文" * 20000, index=3, duplicate_of=1)]
        urls = [URL, URL+"2", URL]
        with patch.object(app, "batch_read", return_value=rows) as batch:
            reply = self.reader.response(bridge.BATCH, {"urls": urls, "maxChars": 65000, "reuse": False})
            batch.assert_called_once_with(urls, 2, None, None, "auto", 30, public_only=True,
                                          reuse=False, url_validator=ANY)
        self.assertFalse(reply["isError"])
        data = reply["structuredContent"]
        self.assertEqual(json.loads(reply["content"][0]["text"]), data)
        self.assertEqual((data["succeeded"], data["failed"], data["ok"]), (2, 1, False))
        a, b, c = data["results"]
        self.assertEqual((a["index"], b["error"], c["duplicate_of"]), (1, "TIMEOUT", 1))
        self.assertLessEqual(sum(len(i["markdown"]) for i in data["results"]), 65536)
        self.assertEqual(a["nextCursor"], c["nextCursor"])
        self.assertEqual(len(self.reader.docs), 1)
        rest = self.reader.call(bridge.SINGLE, {"cursor": c["nextCursor"], "maxChars": 65000})
        self.assertEqual(c["markdown"] + rest["markdown"], rows[0]["markdown"])

    def test_cache_limit_is_explicit_and_never_invalidates_siblings(self):
        rows = [row("abcdef", index=1), row("ghijkl", index=2)]
        with patch.object(bridge, "CACHE_CHARS", 7), patch.object(app, "batch_read", return_value=rows):
            data = self.reader.call(bridge.BATCH, {"urls": [URL, URL+"2"], "maxChars": 3})
            a, b = data["results"]
            self.assertEqual(b["error"], "READ_CACHE_LIMIT")
            self.assertEqual(self.reader.call(bridge.SINGLE, {"cursor": a["nextCursor"]})["markdown"], "def")

    def test_all_failed_and_specific_hint(self):
        failed = row("", index=1)
        failed.update(error="PARTIAL", attempts=[{"hint": "navigation_only"}], events=["只读到导航"])
        with patch.object(app, "batch_read", return_value=[failed]):
            reply = self.reader.response(bridge.BATCH, {"urls": [URL]})
        self.assertTrue(reply["isError"])
        self.assertEqual(reply["structuredContent"]["results"][0]["hint"], "navigation_only")

    def test_invalid_address_is_a_row_error(self):
        with patch.object(app, "read_result", return_value=row("好")) as read:
            reply = self.reader.call(bridge.BATCH, {"urls": [URL, "http://localhost", URL]})
        self.assertEqual(read.call_count, 1)
        a, b, c = reply["results"]
        self.assertEqual((a["markdown"], b["error"], c["duplicate_of"]), ("好", "INVALID_URL", 1))

    def test_native_failure_is_reported_once_and_not_replayed(self):
        for incoming in (b"", b'{"id":7}\n', b"bad\n"):
            native = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(incoming))
            sink = io.BytesIO()
            source = io.BytesIO(b'{"method":"ping","id":1}\n{"method":"ping","id":2}\n')
            self.assertEqual(bridge.serve(native, self.reader, source, sink), 0)
            out = [json.loads(line) for line in sink.getvalue().splitlines()]
            self.assertEqual([(v["id"], v["error"]["code"]) for v in out], [(1, -32603), (2, -32603)])
            self.assertEqual(len(native.stdin.getvalue().splitlines()), 1)

    def test_stdio_native_reads_notifications_and_invalid_json(self):
        def line(i, **payload):
            return json.dumps(dict(jsonrpc="2.0", id=i, **payload)).encode() + b"\n"
        old = {"name": "old", "inputSchema": {"type": "object"}}
        native = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(
            line(1, result={"tools": [old]}) + line("test", result={"native": True})))
        call = dict(name=bridge.SINGLE, arguments={"url": URL})
        source = io.BytesIO(b'not json\n' + line(1, method="tools/list") +
                            json.dumps({"method": "tools/call", "params": call}).encode() + b"\n" +
                            line(0, method="tools/call", params=call) +
                            line("test", method="tools/call", params={"name": "old"}))
        sink = io.BytesIO()
        with patch.object(app, "read_result", return_value=row("文")) as read:
            self.assertEqual(bridge.serve(native, self.reader, source, sink), 0)
            self.assertEqual(read.call_count, 1)
        out = [json.loads(line) for line in sink.getvalue().splitlines()]
        self.assertEqual(len(out), 4)
        out = {item["id"]: item for item in out}
        self.assertEqual(out[None]["error"]["code"], -32700)
        self.assertEqual(out[1]["result"]["tools"][0], old)
        self.assertEqual(len(out[1]["result"]["tools"]), 3)
        self.assertEqual(out[0]["result"]["structuredContent"]["markdown"], "文")
        self.assertEqual(out["test"]["result"], {"native": True})
        self.assertEqual(len(native.stdin.getvalue().splitlines()), 2)


if __name__ == "__main__":
    unittest.main()
