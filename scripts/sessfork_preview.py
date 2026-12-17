#!/usr/bin/env python3
"""sessfork 独立体验版。默认提供标准输入输出 MCP，使用临时配置，退出后清理。"""
import argparse
import contextlib
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess as sp
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

BASE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(BASE))
from sessfork_obscura import (
    ReadFailure,
    collect_page,
    endpoint,
    executable,
    local_proxy,
    stop,
    valid_public_url,
)
from sessfork_read_mcp import document_notice, failure_diagnostic
from sessfork_routing import Router

MCP = BASE / "sessfork-mcp"
if BASE.name == "scripts" and not MCP.is_file():
    MCP = BASE.parent / "rust/sessfork-mcp/target/release/sessfork-mcp"
HISTORY = Path.home() / ".local/state/sessfork-preview/routes.json"
MAX_BATCH = 32
MAX_JOBS = 4
MAX_PAGES_PER_ENGINE = 8
MAX_ENGINE_AGE = 60
MAX_NAV_SECONDS = 30  # Native browser_navigate ceiling across both routes.


def plan(url, engine=None):
    """Only a standalone, public document read can have a second engine."""
    if engine in ("moli", "obscura"):
        return (engine,), "手动指定"
    target = urlsplit(url)
    path = target.path.lower()
    single = ("moli",), "普通地址，仅访问一次"
    if ("?" in url or "#" in url or target.username is not None
            or not (target.scheme == "https" or (target.scheme == "http"
                    and (target.hostname or "").endswith(".test")))
            or target.port not in (None, 443) or not target.hostname
            or not re.fullmatch(r"[a-z0-9./_-]*", path) or ".." in path or "//" in path):
        return single
    words = set(re.findall(r"[a-z]+", target.hostname + "/" + path))
    if words.intersection({
        "auth", "oauth", "login", "logout", "signin", "signout", "account", "session",
        "verify", "confirm", "register", "reset", "callback", "invite", "unsubscribe", "sso",
        "subscribe", "activate", "admin", "api", "form", "submit", "upload", "download",
        "delete", "remove", "update", "edit", "cart", "order", "checkout", "pay", "payment", "billing",
        "action", "create", "send", "save", "accept", "join", "cancel", "redeem", "purchase",
    }):
        return single
    section = path.strip("/").partition("/")[0]
    if section in {"rfc", "doc", "docs", "manual", "reference", "guide", "guides", "articles", "blog"}:
        return ("obscura", "moli"), "文档或文章路径"
    if path in ("", "/", "/index.html") or section in {"help", "about", "wiki"}:
        return ("moli", "obscura"), "首页或说明页"
    # Preserve the old first engine for public books and localized documentation.
    if (path == "/about.html"
            or re.match(r"^/(?:[a-z]{2}(?:-[a-z]{2})?/)?(?:(?:stable|latest|v\d+(?:\.\d+)?)/)?"
                        r"(?:book|learn|docs|manual|guides|tutorials?|get(?:ting)?-started|quickstart)(?:/|$)", path)
            or re.match(r"^/(?:software/[\w.-]+/manual|[\w.-]+/(?:help/latest|tutorial))(?:/|$)", path)):
        return ("moli", "obscura"), "公开教程或多语言文档"
    return single


class BatchHealth:
    """Passive observations only. Never issue a probe or change a pinned route."""
    def __init__(self):
        self.lock = threading.Lock()
        self.failures = {}

    def record(self, origin, engine, code, retryable, now, phase="unknown"):
        local = code in ("MCP_CLOSED", "ENGINE_UNAVAILABLE") or (
            code in ("ENGINE_ERROR", "TIMEOUT") and phase in ("startup", "prepare"))
        transport = retryable and code in ("TIMEOUT", "NETWORK_ERROR", "DNS_ERROR", "TLS_ERROR")
        with self.lock:
            # A received HTTP response breaks a transport failure streak, even
            # if the document itself was not usable. Never count a bad article
            # or a failed continuation as a cross-site engine outage.
            if not local:
                self.failures.pop((None, engine), None)
            if not transport and not local:
                self.failures.pop((origin, engine), None)
            if local or transport:
                key = (None if local else origin, engine)
                count, last = self.failures.get(key, (0, 0))
                self.failures[key] = (count + 1 if now - last < 60 else 1, now)

    def choose(self, origin, engines, now):
        with self.lock:
            def ready(engine):
                return all(count < 2 or now - last >= 60 for count, last in
                           (self.failures.get((key, engine), (0, 0)) for key in (None, origin)))
            return tuple(name for name in engines if ready(name)) or engines[:1]


class NetworkLimit:
    """Two different hosts failing consecutively lower the limit for queued work."""
    def __init__(self, jobs):
        self.jobs = self.limit = jobs
        self.last_host = None
        self.clean = 0

    def observe(self, url, row):
        attempts = row.get("attempts", [])
        if not attempts:
            return
        last = attempts[-1]
        if last.get("transient_transport"):
            self.clean = 0
            host = urlsplit(url).hostname
            if self.last_host and self.last_host != host:
                self.limit = max(1, self.limit // 2)
                self.last_host = None
            else:
                self.last_host = host
        else:
            self.last_host = None
            self.clean = self.clean + 1 if row["ok"] and len(attempts) == 1 else 0
            if self.clean >= 2:
                self.limit = min(self.jobs, self.limit + 1)
                self.clean = 0


def read_result(url, engine, proxy, router, timeout, *, slot=None, health=None, check=None):
    """Keep selection, recovery and history identical for single and batch reads."""
    start = time.monotonic()
    deadline = start + timeout
    navigation_seconds = min(timeout, MAX_NAV_SECONDS)
    navigation_deadline = start + navigation_seconds
    default, reason = plan(url, engine)
    learn = router is not None and len(default) == 2
    targeted = check is not None
    engines = default
    if learn:
        engines, reason = router.choose(url, default, reason, targeted=targeted)
    origin = reuse_origin(url) if health and len(default) == 2 else None
    if origin:
        eligible = health.choose(origin, engines, start)
        if eligible != engines:
            reason += "，本批次连续故障，暂时退避"
        engines = eligible
    attempts = []
    events = [f"调度  {reason}，首选 {engines[0]}，备用 {engines[1] if len(engines) > 1 else '无'}"]
    text = ""
    for index, selected in enumerate(engines):
        before = time.monotonic() if index else start
        can_retry = False
        receipt = {"phase": "unknown", "timing_ms": dict(dns=None, tcp=None, tls=None)}
        # Leave enough time for a fresh browser and teardown on a safe
        # second route. The page deadline also covers all Markdown segments.
        limit = navigation_deadline
        if not index and len(engines) == 2 and timeout >= 3:
            # Checked reads start with the full window. Site history can
            # reserve a share for a useful alternate on later reads.
            reserve = 0 if targeted else min(6.5, max(1.4, timeout * 0.35))
            if learn:
                reserve = router.reserve(url, default, engines[1], navigation_seconds, reserve,
                                         targeted=targeted)
            limit -= reserve
        try:
            text = run(selected, url, proxy, deadline=deadline, navigation_deadline=limit,
                       slot=slot, receipt=receipt, check=check)
            if targeted and "quality" not in receipt:
                receipt["quality"] = check(text)
            code = "SUCCESS"
        except ReadFailure as error:
            code, can_retry = error.code, error.recoverable
            if code == "MCP_CLOSED" and receipt["phase"] == "prepare":
                can_retry = True
        except TimeoutError:
            code = "TIMEOUT"
            can_retry = receipt["phase"] in ("startup", "prepare", "navigation")
        except (OSError, ValueError, RuntimeError, KeyError, TypeError) as error:
            code = "ENGINE_ERROR"
            can_retry = isinstance(error, BrokenPipeError) and receipt["phase"] == "prepare"
        finished = time.monotonic()
        ms = round((finished - before) * 1000)
        reused = receipt.get("reused", False)
        retry = can_retry and index + 1 < len(engines) and finished < navigation_deadline - 1
        attempts.append({"engine": selected, "status": code, "ms": ms, "reused": reused,
                         "phase": "complete" if code == "SUCCESS" else receipt["phase"],
                         "retry": retry, "budget_ms": max(0, round((limit - before) * 1000)),
                         "navigation_timeout_ms": receipt.get("navigation_timeout_ms"),
                         "timing_ms": receipt["timing_ms"]})
        if not index and len(engines) == 2:
            attempts[-1]["reserve_ms"] = round((navigation_deadline - limit) * 1000)
        if code != "SUCCESS":
            transient = (can_retry and code in ("NETWORK_ERROR", "TIMEOUT", "TLS_ERROR", "DNS_ERROR")
                         and receipt["phase"] == "navigation")
            attempts[-1].update(
                failure_stage=receipt.get("failure_stage", receipt["phase"]),
                failure_kind=receipt.get("failure_kind", code.lower()),
                transient_transport=transient,
                retry_reason=("alternate" if retry else "not_recoverable" if not can_retry
                              else "budget" if index + 1 < len(engines) else "no_alternate"))
        if origin:
            health.record(origin, selected, code, can_retry, finished, receipt["phase"])
        if receipt.get("hint"):
            attempts[-1]["hint"] = receipt["hint"]
        if "recheck" in receipt:
            attempts[-1]["recheck"] = receipt["recheck"]
            attempts[-1]["recheck_count"] = receipt.get("recheck_count", 0)
        outcome = code
        if targeted and code == "SUCCESS":
            status = receipt["quality"]["status"]
            attempts[-1]["quality_status"] = status
            outcome = "VERIFIED" if status == "verified" else "UNCONFIRMED"
        elif targeted and (
            (code == "PARTIAL" and receipt.get("hint") in ("navigation_only", "unconfirmed_body"))
            or (code == "LOADING" and receipt.get("recheck") in ("failed", "timeout"))
        ):
            # A pending page is evidence for the next read, never a reason
            # to repeat the navigation we just rechecked.
            outcome = "UNCONFIRMED"
        if reused:
            events.append(f"复用  {selected} 进程，新建隔离页面")
        site_retry = can_retry and receipt["phase"] not in ("startup", "prepare")
        if learn and (code in ("SUCCESS", "EXTRACT_ERROR") or site_retry or outcome == "UNCONFIRMED"):
            router.record(url, default, selected, outcome, None if reused else ms, targeted=targeted)
        if not retry:
            break
        events.append(f"只读恢复  {selected} {code}，改用 {engines[index + 1]} 一次")
    elapsed = round((finished - start) * 1000)
    ok = code == "SUCCESS"
    if ok:
        events.append(f"完成  {selected}，{len(text):,} 个字符，{elapsed} 毫秒")
    else:
        diagnostic = failure_diagnostic(code, attempts[-1])
        events.append(f"失败  {selected} {code} {diagnostic['message']}")
    return dict(ok=ok, engine=selected, ms=elapsed, attempts=attempts, events=events,
                recovered=ok and len(attempts) > 1,
                error=None if ok else code, markdown=text,
                **({"diagnostic": diagnostic} if not ok else {}),
                **({"quality": receipt["quality"]} if ok and targeted else {}))


def read(url, engine=None, proxy=None, explain=False, *, router=None, timeout=30):
    result = read_result(url, engine, proxy, router, timeout)
    for line in result["events"]:
        if explain or line.startswith("只读恢复"):
            print(line, file=sys.stderr)
    if not result["ok"]:
        raise ReadFailure(f"{result['engine']} {result['error']} {result['diagnostic']['message']}")
    if explain:
        notice = document_notice(result["markdown"])
        if notice:
            print(notice["message"], file=sys.stderr)
    print(result["markdown"])
    return 0


def valid_url(url):
    return valid_public_url(url)


def _is_demo_url(url):
    if not isinstance(url, str):
        return False
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    return parsed.scheme == "http" and (parsed.hostname or "").lower().rstrip(".").endswith(".test")


def memory_pressure():
    """Read the OS pressure level, with no extra processes or external dependencies."""
    if sys.platform == "darwin":
        import ctypes
        try:
            level = ctypes.c_int()
            size = ctypes.c_size_t(ctypes.sizeof(level))
            if ctypes.CDLL(None).sysctlbyname(b"kern.memorystatus_vm_pressure_level",
                                             ctypes.byref(level), ctypes.byref(size), None, 0) == 0:
                return level.value
        except (OSError, AttributeError):
            pass
    return 0


def batch_read(urls, jobs, proxy, router=None, engine="auto", timeout=30, *, public_only=False,
               reuse=True, adaptive=True, url_validator=valid_url, check=None):
    """At most one browser per worker. Duplicate input keeps its position."""
    if not 1 <= jobs <= MAX_JOBS or not 1 <= len(urls) <= MAX_BATCH or not 1 <= timeout <= 120:
        raise ValueError("批量任务数、并发数或超时超出范围")

    slots = [EngineSlot() if reuse else None for _ in range(jobs)]
    available = slots.copy()
    health = BatchHealth()
    network = NetworkLimit(jobs)

    def worker(url, slot):
        if public_only and not url_validator(url):
            return dict(ok=False, engine=None, ms=0, attempts=[], events=["地址无效"],
                        error="INVALID_URL", markdown="")
        try:
            return read_result(url, engine, proxy, router, timeout, slot=slot, health=health, check=check)
        except Exception:
            # A broken individual worker must not invalidate sibling results or
            # include untrusted browser diagnostics in the batch manifest.
            return dict(ok=False, engine=None, ms=0, attempts=[], events=["单页处理异常"],
                        error="WORKER_ERROR", markdown="")
    first = {}
    for index, url in enumerate(urls, 1):
        first.setdefault(url, index)
    pending = deque(first)
    running, done = {}, {}
    pool = ThreadPoolExecutor(max_workers=jobs)
    try:
        while pending or running:
            pressure = memory_pressure() if pending and adaptive and jobs > 1 else 0
            memory = min(jobs, 1 if pressure >= 4 else 2 if pressure >= 2 else jobs)
            limit = min(memory, network.limit)
            reason = "network" if network.limit < memory else "memory" if limit < jobs else None
            while pending and len(running) < limit:
                url, slot = pending.popleft(), available.pop()
                running[pool.submit(worker, url, slot)] = url, slot, limit, reason
            # No queued work for these slots. Release them even if a sibling stalls.
            for slot in available:
                if slot is not None:
                    slot.close()
            completed, _ = wait(running, return_when=FIRST_COMPLETED)
            for task in completed:
                url, slot, cap, cause = running.pop(task)
                available.append(slot)
                row = task.result()
                if adaptive:
                    network.observe(url, row)
                row["jobs_limit"] = cap
                if cap < jobs:
                    row["limit_reason"] = cause
                    label = "网络波动" if cause == "network" else "内存压力"
                    row["events"].insert(0, f"{label}  并发上限从 {jobs} 降到 {cap}")
                done[url] = row
        results = []
        for index, url in enumerate(urls, 1):
            row = dict(done[url], index=index)
            if first[url] != index:
                row["duplicate_of"] = first[url]
            results.append(row)
        return results
    finally:
        pool.shutdown(wait=True, cancel_futures=True)
        with contextlib.ExitStack() as cleanup:
            for slot in slots:
                if slot is not None:
                    cleanup.callback(slot.close)


def export_batch(results, directory, explain):
    summary = []
    for result in results:
        row = result.copy()
        number = row["index"]
        events = row.pop("events")
        if row["ok"]:
            notice = document_notice(row["markdown"])
            if notice:
                row["diagnostic"] = notice
                events = events + [notice["message"]]
        elif "diagnostic" not in row:
            row["diagnostic"] = failure_diagnostic(row["error"], {})
        if explain:
            if "duplicate_of" in row:
                events = [f"复用第 {row['duplicate_of']} 项的结果"]
            for line in events:
                print(f"[{number}] {line}", file=sys.stderr)
        row["chars"] = len(row["markdown"])
        if directory:
            text = row.pop("markdown")
            if row["ok"]:
                filename = f"{number:03}.md"
                with (directory / filename).open("x", encoding="utf-8") as output:
                    output.write(text + "\n")
                row["file"] = filename
            summary.append(row)
        print(json.dumps(row, ensure_ascii=False))
    if directory:
        with (directory / "results.json").open("x", encoding="utf-8") as output:
            json.dump(summary, output, ensure_ascii=False, indent=2)
    return 0 if all(row["ok"] for row in results) else 1


@contextlib.contextmanager
def engine_process(engine, proxy, deadline, *, interactive=False, block_private_networks=True):
    binary = executable(engine)
    if not shutil.which(binary):
        raise ReadFailure("ENGINE_UNAVAILABLE", recoverable=True)
    with tempfile.TemporaryDirectory(prefix="sf-read-preview-") as tmp:
        folder = Path(tmp).resolve()
        env = {"PATH": os.defpath, "HOME": tmp, "SESSFORK_HOME": tmp, "TMPDIR": tmp, "LANG": "en_US.UTF-8"}
        cmd = [str(MCP), "--profiles-dir", str(folder / "profiles"),
               "--output-dir", str(folder / "output"), "--no-handoff", "--compact", "--diff"]
        if block_private_networks:
            cmd.append("--block-private-networks")
        browser = mcp = None
        try:
            if engine == "obscura":
                ready = folder / "ready.json"
                extra = ["--proxy", proxy] if proxy else []
                browser = sp.Popen([binary, "serve", "--host", "127.0.0.1",
                                    "--port", "0", "--ready-file", str(ready), "--quiet", *extra],
                                   cwd=folder, env=env, stdin=sp.DEVNULL, stdout=sp.DEVNULL)
                cmd += ["--cdp-url", endpoint(browser, ready, deadline=deadline)]
            else:
                cmd += ["--moli", binary]
                if proxy:
                    env.update(dict.fromkeys(("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"), proxy))
            stream = None if interactive else sp.PIPE
            if deadline is not None:
                env["SESSFORK_READ_TIMING"] = "1"
            mcp = sp.Popen(cmd, cwd=folder, env=env, stdin=stream, stdout=stream)
            yield mcp, browser
        finally:
            if mcp and mcp.stdin:
                with contextlib.suppress(BrokenPipeError):
                    mcp.stdin.close()
                try:
                    mcp.wait(timeout=0.2 if deadline and time.monotonic() >= deadline else 2)
                except sp.TimeoutExpired:
                    pass
            stop(mcp)
            if mcp and mcp.stdout:
                mcp.stdout.close()
            stop(browser)


class EngineSlot:
    """Exclusively leased to one batch worker. Never shared across batches."""
    def __init__(self):
        self.stack = contextlib.ExitStack()
        self.key = None
        self.browser = self.mcp = None

    def close(self):
        self.key = None
        self.stack.close()
        self.browser = self.mcp = None

    def acquire(self, key, deadline, *, block_private_networks=True):
        if (self.key != key or self.count >= MAX_PAGES_PER_ENGINE
                or time.monotonic() - self.created >= MAX_ENGINE_AGE
                or self.mcp.poll() is not None
                or (self.browser is not None and self.browser.poll() is not None)):
            self.close()
            engine, proxy, _origin = key
            self.created = time.monotonic()
            if deadline and self.created >= deadline:
                raise TimeoutError("Read deadline reached")
            if block_private_networks:
                self.mcp, self.browser = self.stack.enter_context(engine_process(engine, proxy, deadline))
            else:
                self.mcp, self.browser = self.stack.enter_context(
                    engine_process(engine, proxy, deadline, block_private_networks=False)
                )
            self.count = 0
            self.key = key
        return self.mcp, self.count


def reuse_origin(url):
    # Use the public-read allowlist even if the user pinned a specific engine.
    if len(plan(url)[0]) != 2:
        return None
    target = urlsplit(url)
    if target.scheme == "https" or (target.scheme == "http" and target.hostname.endswith(".test")):
        return target.scheme, target.hostname, target.port
    return None


def run(engine, url=None, proxy=None, *, deadline=None, navigation_deadline=None,
        slot=None, receipt=None, check=None):
    if not url:
        with engine_process(engine, proxy, deadline, interactive=True) as (mcp, browser):
            while mcp.poll() is None:
                if browser and browser.poll() is not None:
                    raise RuntimeError("Obscura 已停止")
                time.sleep(0.1)
            return mcp.returncode

    origin = reuse_origin(url) if slot is not None else None
    if slot is None:
        slot = EngineSlot()
    if not origin:
        slot.close()
    if receipt is None:
        receipt = {}
    keep = False
    closing = None
    try:
        while True:
            limit = navigation_deadline or deadline
            receipt["phase"] = "startup"
            started = time.perf_counter()
            mcp, index = slot.acquire(
                (engine, proxy, origin),
                limit,
                block_private_networks=not _is_demo_url(url),
            )
            receipt.setdefault("timing_ms", {})["acquire"] = round((time.perf_counter() - started) * 1000)
            receipt["phase"] = "prepare"
            receipt["reused"] = index > 0
            try:
                text = collect_page(mcp, url, deadline=deadline, navigation_deadline=limit,
                                    timeout_ms=MAX_NAV_SECONDS * 1000 if limit is not None else 15000,
                                    reuse_index=index, receipt=receipt, check=check)
                break
            except ReadFailure as exc:
                if not index or exc.code != "ISOLATION_FAILED":
                    raise
                # Setup failed before navigation. Use a new process for this page.
                slot.close()
        slot.count += 1
        keep = bool(origin and receipt.get("direct") and slot.count < MAX_PAGES_PER_ENGINE)
        return text
    except (TimeoutError, ReadFailure) as exc:
        # The CDP deadline may fire just before our pipe deadline. Both
        # timeout forms must retire the worker's own temporary browser promptly.
        if isinstance(exc, TimeoutError) or exc.code == "TIMEOUT":
            closing = time.perf_counter()
            if slot.browser is not None and slot.browser.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    slot.browser.terminate()
                    try:
                        slot.browser.wait(timeout=0.15)
                    except sp.TimeoutExpired:
                        slot.browser.kill()
                        slot.browser.wait()
        raise
    finally:
        if not keep:
            slot.close()
            if closing is not None:
                receipt.setdefault("timing_ms", {})["timeout_cleanup"] = round((time.perf_counter() - closing) * 1000)


def demo(engines):
    expected = "正文🌱A " * 30000 + "完"
    class Fixture(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            path = urlsplit(self.path).path
            if path not in ("/article", "/docs/article", "/docs/next", "/help/short", "/help/error"):
                self.send_error(404)
                return
            self.server.reads += 1
            data = """<!doctype html><meta charset=utf-8><title>本机文章</title>
            <main><h1>周报</h1><p>加载中…</p></main><script>
            setTimeout(()=>{document.querySelector("main").textContent="正文🌱A ".repeat(30000)+"完"},350)
            </script>""".encode()
            if path == "/docs/article" and self.server.reads == 1:
                data = b"<html><main>Loading...</main></html>"
            if path == "/help/short":
                data = b"<html><main>Short article</main></html>"
            self.send_response(503 if path == "/help/error" else 200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
    with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            proxy = f"http://127.0.0.1:{server.server_port}"
            for engine in engines:
                server.reads = 0
                started = time.monotonic()
                output = run(engine, "http://demo.test/article", proxy)
                if output != expected or server.reads != 1:
                    raise RuntimeError(f"{engine} 正文或主页面请求次数不符")
                print(f"{engine} 通过，延迟 350 毫秒，{len(expected):,} 个字符逐字一致，"
                      f"主页面请求 {server.reads} 次，含启动耗时 {(time.monotonic()-started)*1000:.0f} 毫秒")
            if len(engines) == 2:
                server.reads = 0
                with tempfile.TemporaryDirectory() as tmp:
                    cache = Path(tmp) / "routes.json"
                    first = read_result("http://demo.test/docs/article", "auto", proxy, Router(cache), 30)
                    if first["markdown"] != expected or server.reads != 2 or first["engine"] != "moli":
                        raise RuntimeError("自动恢复演示未通过")
                    print("自动恢复通过，Obscura 持续加载，Moli 读到完整正文")
                    urls = ["http://demo.test/" + p for p in ("docs/next", "help/error", "help/short")]
                    rows = batch_read(urls, 2, proxy, router=Router(cache))
                    if (rows[0]["engine"] != "moli" or len(rows[0]["attempts"]) != 1
                            or rows[0]["markdown"] != expected or rows[1]["error"] != "HTTP_503"
                            or rows[2]["markdown"] != "Short article"):
                        raise RuntimeError("自适应或并发演示未通过")
                    print("站点学习通过，同站下一篇文档直接使用 Moli")
                    print("两路并发通过，模拟一页 HTTP 503，另两页正文逐字一致")
        finally:
            server.shutdown()
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version="sessfork-preview 20261212-diagnostics · MCP 0.7.0 本地构建")
    parser.add_argument("--engine", choices=("auto", "moli", "obscura"), default="auto",
                        help="独立阅读自动调度，指定引擎后不切换。交互 MCP 默认 moli")
    parser.add_argument("--explain", action="store_true", help="将引擎选择依据和阅读耗时写到标准错误")
    parser.add_argument("--no-learn", action="store_true", help="本次不读写站点历史，沿用固定规则")
    parser.add_argument("--no-reuse", action="store_true", help="批量阅读时每页重新启动引擎")
    parser.add_argument("--jobs", type=int, choices=range(1, MAX_JOBS + 1), help="批量并发上限，默认 2，Mac 内存紧张时自动降低")
    parser.add_argument("--timeout", type=int, default=30, help="每页总预算，默认 30 秒，可设 1–120，主备导航合计最多 30 秒")
    parser.add_argument("--out", type=Path, help="将批量正文和 results.json 写入新目录")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--legacy-mcp", action="store_true", help="仅提供原有 MCP 工具，不启用独立阅读工具")
    group.add_argument("--read", metavar="HTTPS_URL", help="读取公开文章，自动分段并输出 Markdown")
    group.add_argument("--batch", nargs="+", metavar="HTTPS_URL", help="按输入顺序逐行返回 JSON，每批最多 32 页")
    group.add_argument("--demo", action="store_true", help="本机演示长文、自动恢复、站点学习和批量读取")
    args = parser.parse_args()
    if args.explain and not args.batch and args.read is None:
        parser.error("--explain 配合 --read 或 --batch 使用")
    if not args.batch and (args.jobs or args.out or args.no_reuse):
        parser.error("--jobs、--out 和 --no-reuse 只配合 --batch 使用")
    if not 1 <= args.timeout <= 120 or (args.batch and len(args.batch) > MAX_BATCH):
        parser.error("每页超时须在 1–120 秒之间，每批最多 32 页")
    def interrupt(signum, frame):
        raise SystemExit(128 + signum)
    for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, interrupt)
    if args.demo:
        return demo(["moli", "obscura"] if args.engine == "auto" else [args.engine])
    if args.read is not None and not valid_url(args.read):
        parser.error("请使用不含账号信息的公开 HTTPS 地址")
    proxy = local_proxy()
    proxy_url = proxy[-1] if proxy else None
    if args.read or args.batch:
        router = Router(HISTORY) if args.engine == "auto" and not args.no_learn else None
        if args.read:
            return read(args.read, args.engine, proxy_url, args.explain, router=router, timeout=args.timeout)
        if args.out:
            args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
        rows = batch_read(args.batch, args.jobs or 2, proxy_url, router, args.engine,
                          args.timeout, public_only=True, reuse=not args.no_reuse)
        return export_batch(rows, args.out, args.explain)
    interactive = "moli" if args.engine == "auto" else args.engine
    if args.legacy_mcp:
        return run(interactive, proxy=proxy_url)
    from sessfork_read_mcp import ReadTools, serve
    router = Router(HISTORY) if args.engine == "auto" and not args.no_learn else None
    tools = ReadTools(sys.modules[__name__], proxy_url, router, args.engine, args.timeout)
    with engine_process(interactive, proxy_url, None) as (native, _):
        return serve(native, tools, sys.stdin.buffer, sys.stdout.buffer)

if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError) as exc:
        sys.exit(f"sessfork-preview 读取失败，{exc}")
