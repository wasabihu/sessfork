"""Offline tests for site-local scheduling, with a deterministic clock."""
import concurrent.futures
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
import sessfork_routing
from sessfork_routing import Router

URL = "https://example.org/docs/topic"
DOCS = ("obscura", "moli")
HOME = DOCS[::-1]


class RoutingTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "metrics.json"
        self.now = 1_000_000
        self.router = Router(self.path, clock=lambda: self.now)

    def record(self, name, outcome="SUCCESS", ms=300, url=URL):
        self.router.record(url, DOCS, name, outcome, ms)

    def choose(self, url=URL):
        return self.router.choose(url, DOCS, "默认")[0]

    def test_fallback_is_persistent_scoped_and_time_limited(self):
        self.record("obscura", "TLS_ERROR")
        self.assertEqual(self.choose(), DOCS)
        self.record("moli")
        self.now += 299
        other = Router(self.path, clock=lambda: self.now)
        order, reason = other.choose("https://EXAMPLE.org:443/docs/other", DOCS, "文档")
        self.assertEqual(order, HOME)
        self.assertIn("TLS_ERROR", reason)
        self.assertEqual(self.choose("https://other.org/docs/topic"), DOCS)
        self.assertEqual(other.choose("https://example.org/", HOME, "首页"), (HOME, "首页"))
        self.now += 1
        self.assertEqual(self.choose(), DOCS)
        self.record("obscura")
        self.assertEqual(self.choose(), DOCS)

    def test_budget_requires_recent_cold_samples_and_is_bounded(self):
        def reserve(seconds=20):
            return self.router.reserve(URL, DOCS, "moli", seconds, 5)

        for timing in (None, 800, 60000):
            self.record("moli", ms=timing)
        self.record("moli", "TIMEOUT", ms=20000)
        self.assertEqual(reserve(), 5)
        self.record("moli", ms=1000)
        self.assertEqual(reserve(), 2)
        for _ in range(4):
            self.record("moli", ms=18000)
        self.assertEqual(reserve(), 8)
        self.assertAlmostEqual(reserve(10), 4.5)
        self.now += 86400
        self.assertEqual(reserve(), 5)

    def test_failed_alternate_cannot_displace_primary(self):
        self.record("moli")
        self.record("obscura", "NETWORK_ERROR")
        self.record("moli", "TIMEOUT")
        self.assertEqual(self.choose(), DOCS)

    def test_checked_history_uses_real_hits_and_never_changes_plain_reads(self):
        for _ in range(3):
            self.record("obscura", ms=700)
            self.record("moli", ms=100)
        for outcome in ("UNCONFIRMED", "VERIFIED", "VERIFIED"):
            self.router.record(URL, DOCS, "obscura", outcome, 50, targeted=True)
            self.router.record(URL, DOCS, "moli", "VERIFIED", 500, targeted=True)
        order, why = self.router.choose(URL, DOCS, "doc", targeted=True)
        self.assertEqual(order, HOME)
        self.assertIn("命中率", why)
        self.router.record(URL, DOCS, "moli", "UNCONFIRMED", 10, targeted=True)
        self.assertEqual(self.router.choose(URL, DOCS, "doc", targeted=True)[0], DOCS)
        self.assertEqual(self.choose(), HOME)
        self.assertEqual(len(json.loads(self.path.read_text())), 2)
        self.now += 86400
        self.assertEqual(self.router.choose(URL, DOCS, "doc", targeted=True)[0], DOCS)

    def test_checked_reserve_does_not_starve_a_slow_verified_primary(self):
        def reserve():
            return self.router.reserve(URL, DOCS, "moli", 20, 0, targeted=True)
        self.router.record(URL, DOCS, "moli", "UNCONFIRMED", 25, targeted=True)
        self.assertEqual(reserve(), 0)
        self.router.record(URL, DOCS, "moli", "VERIFIED", None, targeted=True)
        self.assertEqual(reserve(), 0)
        self.router.record(URL, DOCS, "moli", "VERIFIED", 4000, targeted=True)
        self.assertEqual(reserve(), 6)
        self.router.record(URL, DOCS, "obscura", "VERIFIED", 19370, targeted=True)
        self.assertEqual(reserve(), 0)
        self.assertEqual(self.router.reserve(URL, DOCS, "moli", 20, 6.5), 6.5)

    def test_plain_budget_protects_a_recent_slow_read_or_two_failed_routes(self):
        def reserve():
            return self.router.reserve(URL, DOCS, "moli", 20, 6.5)
        for ms in (900, 1600, 17000):
            self.record("obscura", ms=ms)
        self.assertEqual(reserve(), 0)
        self.now += 300
        self.assertEqual(reserve(), 6.5)
        self.record("obscura", "TIMEOUT", 13500)
        self.assertEqual(reserve(), 6.5)
        self.record("moli", "TIMEOUT", 6300)
        self.assertEqual(reserve(), 3)
        self.assertEqual(self.router.reserve(URL + "?x", DOCS, "moli", 20, 6.5), 6.5)
        self.now += 300
        self.assertEqual(reserve(), 6.5)

    def test_timeout_alone_never_takes_time_from_a_new_checked_primary(self):
        def reserve(seconds=20):
            return self.router.reserve(URL, DOCS, "obscura", seconds, 0, targeted=True)
        self.assertEqual(reserve(), 0)
        self.router.record(URL, DOCS, "obscura", "TIMEOUT", 20000, targeted=True)
        self.assertEqual([reserve(n) for n in (5, 8, 20, 30)], [0, 0, 0, 0])
        self.assertEqual(self.router.reserve(URL, DOCS, "moli", 20, 0, targeted=True), 0)
        self.now += 300
        self.assertEqual(reserve(), 0)
        self.router.record(URL, DOCS, "obscura", "TIMEOUT", 1000, targeted=True)
        self.assertEqual(reserve(), 0)
        self.router.record(URL, DOCS, "obscura", "TIMEOUT", 20000, targeted=True)
        self.assertEqual(reserve(), 0)

    def test_fast_checked_backup_survives_only_one_recent_transport_failure(self):
        def reserve(seconds=20):
            return self.router.reserve(URL, DOCS, "obscura", seconds, 0, targeted=True)
        def add(code, ms=1000):
            self.router.record(URL, DOCS, "obscura", code, ms, targeted=True)
        for error in ("TIMEOUT", "NETWORK_ERROR", "TLS_ERROR", "DNS_ERROR"):
            add("VERIFIED", 2000)
            add(error)
            self.assertEqual((reserve(), reserve(8)), (3, 0))
            add(error)
            self.assertEqual(reserve(), 0)
        for ms in (None, 15000):
            add("VERIFIED", ms)
            add("TIMEOUT")
            self.assertEqual(reserve(), 0)
        add("VERIFIED")
        add("UNCONFIRMED")
        self.assertEqual(reserve(), 0)
        add("VERIFIED")
        self.now += 300
        add("TIMEOUT")
        self.assertEqual(reserve(), 0)

    def test_latest_slow_primary_overrides_fast_median_even_if_backup_verified(self):
        self.router.record(URL, DOCS, "moli", "VERIFIED", 3000, targeted=True)
        for ms in (1200, 1500, 19000):
            self.router.record(URL, DOCS, "obscura", "VERIFIED", ms, targeted=True)
        self.assertEqual(self.router.reserve(URL, DOCS, "moli", 20, 0, targeted=True), 0)
        self.assertEqual(self.router.reserve(URL, DOCS, "moli", 30, 0, targeted=True), 4.5)

    def test_explore_only_the_next_eligible_read_with_limited_backoff(self):
        def choose():
            return self.router.choose(URL, DOCS, "doc", targeted=True)[0]
        self.router.record(URL, DOCS, "obscura", "UNCONFIRMED", 20, targeted=True)
        self.assertEqual(choose(), DOCS)
        self.router.record(URL, DOCS, "obscura", "UNCONFIRMED", 20, targeted=True)
        self.assertEqual(choose(), HOME)
        self.assertEqual(self.choose(), DOCS)
        self.now += 300
        self.assertEqual(choose(), DOCS)
        self.router.record(URL, DOCS, "obscura", "TIMEOUT", 20000, targeted=True)
        self.assertEqual(choose(), HOME)
        self.assertEqual(self.router.choose(URL+"?a=b", DOCS, "doc", targeted=True)[0], DOCS)
        self.assertEqual(self.router.choose(URL, ("moli",), "manual", targeted=True)[0], ("moli",))
        self.record("obscura", "EXTRACT_ERROR")
        self.assertEqual(self.choose(), HOME)
        self.now += 300
        self.assertEqual(self.choose(), DOCS)

    def test_single_engine_ignored_and_query_never_recorded(self):
        for engines in (("moli",), ("obscura",), ()):
            self.router.record(URL, engines, "moli", "SUCCESS", 100)
            self.assertEqual(self.router.choose(URL, engines, "固定"), (engines, "固定"))
        for url in (URL + "?q=private", URL + "#section", "https://user@example.org/",
                    "http://example.org/docs/", "file:///tmp/notes"):
            self.record("moli", url=url)
        for outcome in ("HTTP_429", "PARTIAL", "HTTP_503", "unexpected raw data"):
            self.record("moli", outcome)
        self.assertEqual(list(self.path.parent.iterdir()), [])

    def test_loopback_fixture_and_private_data_minimization(self):
        url = "http://demo.test/docs/some-story"
        self.record("obscura", "LOADING", url=url)
        self.record("moli", url=url)
        self.assertEqual(self.choose(url), HOME)
        raw = self.path.read_text()
        for piece in ("demo", ".test", "http", "some-story", "docs"):
            self.assertNotIn(piece, raw)
        if os.name == "posix":
            self.assertEqual(self.path.stat().st_mode & 0o077, 0)

    def test_success_rate_precedes_latency_and_ages_out(self):
        self.record("obscura", "EMPTY")
        for _ in range(3):
            self.record("obscura", ms=200)
            self.record("moli", ms=800)
        self.assertEqual(self.choose(), HOME)
        self.now += 86400
        self.assertEqual(self.choose(), DOCS)
        self.record("moli")
        self.assertEqual(list(json.loads(self.path.read_text()).values()),
                         [{"moli": [[self.now, "SUCCESS", 300]]}])

    def test_latency_uses_median_and_requires_a_clear_advantage(self):
        # With four samples, 385 ms is only 23% faster than 500 ms.
        for ms in (300, 470, 470, 300):
            self.record("obscura", ms=500)
            self.record("moli", ms=ms)
            self.assertEqual(self.choose(), DOCS)
        self.record("moli", ms=300)
        self.assertEqual(self.choose(), HOME)
        short = "https://short.example.org/docs/"
        for _ in range(3):
            self.record("obscura", ms=80, url=short)
            self.record("moli", ms=20, url=short)
        self.assertEqual(self.choose(short), DOCS)

    def test_history_has_bounded_size(self):
        for i in range(130):
            self.record("obscura", url=f"https://s{i}.example.org/docs/a")
        for i in range(10):
            self.record("moli", ms=i)
        data = json.loads(self.path.read_text())
        self.assertEqual(len(data), 128)
        last = list(data.values())[-1]["moli"]
        self.assertEqual([r[-1] for r in last], list(range(2, 10)))

    def test_corrupt_unavailable_and_failed_replace(self):
        for broken in (b"{", b"[]", b"\xff", b'{"not-a-bucket":42}'):
            self.path.write_bytes(broken)
            self.assertEqual(self.choose(), DOCS)
            self.record("moli")
            self.assertEqual(len(json.loads(self.path.read_text())), 1)
        before = self.path.read_bytes()
        with patch("sessfork_routing.os.replace", side_effect=OSError("storage unavailable")):
            self.record("obscura", "DNS_ERROR")
        self.assertEqual(self.path.read_bytes(), before)
        unavailable = Router(self.path / "no-directory")
        unavailable.record(URL, DOCS, "moli", "SUCCESS", 10)
        self.assertEqual(unavailable.choose(URL, DOCS, "默认"), (DOCS, "默认"))

    def test_concurrent_threads_and_processes_preserve_updates(self):
        code = (
            "from pathlib import Path; from sessfork_routing import Router; "
            f"Router(Path({str(self.path)!r}),clock=lambda: {self.now}).record("
            f"{URL!r},{DOCS!r},'moli','SUCCESS',50)"
        )
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            tasks = [pool.submit(subprocess.run, [sys.executable, "-B", "-c", code],
                                 cwd=SCRIPTS, check=True, timeout=10) for _ in range(4)]
            tasks += [pool.submit(self.record, "obscura") for _ in range(8)]
            for task in tasks:
                task.result()
        group = next(iter(json.loads(self.path.read_text()).values()))
        self.assertEqual((len(group["obscura"]), len(group["moli"])), (8, 4))

    def test_lock_survives_brief_contention_and_bounds_stalled_wait(self):
        lock_path = self.path.with_name(self.path.name + ".lock")
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        acquired = threading.Event()
        release = threading.Event()

        def hold_lock(duration=None):
            with os.fdopen(os.open(lock_path, flags, 0o600), "r+b") as handle:
                sessfork_routing._lock(handle.fileno(), timeout=0)
                acquired.set()
                if duration is not None:
                    time.sleep(duration)
                else:
                    release.wait(timeout=5)

        # Hold the cross-process lock longer than the old 45 ms budget (120 ms).
        holder = threading.Thread(target=hold_lock, args=(0.12,))
        holder.start()
        self.assertTrue(acquired.wait(timeout=2))
        self.record("moli")
        holder.join(timeout=2)
        group = next(iter(json.loads(self.path.read_text()).values()))
        self.assertEqual(len(group["moli"]), 1)

        # A permanently stalled lock must still time out cleanly without hanging.
        acquired.clear()
        stalled = threading.Thread(target=hold_lock)
        stalled.start()
        try:
            self.assertTrue(acquired.wait(timeout=2))
            started = time.monotonic()
            with patch.object(sessfork_routing, "_LOCK_TIMEOUT", 0.05):
                self.record("obscura")
            elapsed = time.monotonic() - started
        finally:
            release.set()
            stalled.join(timeout=2)
        self.assertLess(elapsed, 0.5)
        group = next(iter(json.loads(self.path.read_text()).values()))
        self.assertNotIn("obscura", group)
        self.assertEqual(len(group["moli"]), 1)
