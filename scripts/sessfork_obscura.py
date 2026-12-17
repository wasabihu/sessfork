#!/usr/bin/env python3
"""Optional one-session Obscura launcher for sessfork-mcp. No profile or setup changes."""

import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
from urllib.request import getproxies


def valid_public_url(url):
    """Allow only public HTTPS DNS URLs without credentials, IP literals, localhost, or private/local hosts."""
    if not isinstance(url, str) or re.search(r"[\s\x00-\x1f\\\x7f]", url):
        return False
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return False
    if (parsed.scheme != "https" or not parsed.hostname
            or parsed.username is not None or parsed.password is not None or port == 0):
        return False
    host = parsed.hostname.lower().rstrip(".")
    if not host or host == "localhost" or host.endswith((".localhost", ".local", ".internal", ".home.arpa")):
        return False
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        return False
    except ValueError:
        pass
    return re.fullmatch(r"(?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]*", host) is not None


def executable(name):
    local = Path.home() / ".local"
    if name == "obscura":
        pinned = local / "share" / "obscura" / "0.2.9" / name
        if pinned.is_file():
            return str(pinned)
    path = local / "bin" / name
    return str(path) if path.is_file() else shutil.which(name) or name


def local_proxy():
    # On macOS a local system proxy may resolve public names to synthetic addresses.
    # Only reuse an existing credential-free loopback HTTP proxy.
    proxies = getproxies()
    url = proxies.get("https")
    if url and proxies.get("http") == url:
        parsed = urlsplit(url)
        if (parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1")
                and parsed.port and parsed.username is None and not parsed.query
                and not parsed.fragment and parsed.path in ("", "/")):
            return ["--proxy", f"http://{parsed.hostname}:{parsed.port}"]
    return []


def endpoint(browser, ready, *, deadline=None):
    deadline = min(deadline or float("inf"), time.monotonic() + 10)
    while time.monotonic() < deadline:
        if browser.poll() is not None:
            raise ReadFailure("ENGINE_UNAVAILABLE", recoverable=True)
        if ready.is_file():
            info = json.loads(ready.read_text())
            port = info.get("port")
            if (info.get("pid") == browser.pid and info.get("host") == "127.0.0.1"
                    and type(port) is int and 0 < port <= 65535):
                return f"http://127.0.0.1:{port}"
            raise RuntimeError("Unexpected Obscura endpoint")
        time.sleep(0.01)
    raise TimeoutError("Obscura startup timed out")


def stop(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


class ReadFailure(RuntimeError):
    """A classified read failure. Only an initial navigation can be retried."""

    def __init__(self, code, *, recoverable=False):
        super().__init__(code)
        self.code = code
        self.recoverable = recoverable


def navigation_failure(text, receipt=None):
    # Classify only the native navigation envelope. Never use page text to
    # trigger a retry or expose raw URLs in diagnostics.
    match = re.match(r"^\[(TIMEOUT|NETWORK_ERROR|DNS_ERROR|TLS_ERROR|NAVIGATION_ERROR)\] Navigation failed:", text)
    if not match:
        return ReadFailure("NAVIGATION_ERROR")
    message = text[match.end():].lstrip()
    if message.startswith(("CDP pipe is closed", "CDP transport is closed",
                           "CDP write failed for Page.navigate:")):
        if receipt is not None:
            receipt.update(failure_stage="engine", failure_kind="cdp_closed")
        return ReadFailure("MCP_CLOSED")
    permanent = None
    for pattern, label in (
        (r"\berr_aborted\b", "cancelled"),
        (r"(?:bad|invalid)[ _]url|err_(?:unknown|disallowed)_url_scheme", "invalid_url"),
        (r"protocol[ _]version|unsupported[ _]protocol|version_or_cipher_mismatch", "protocol"),
    ):
        if re.search(pattern, message, re.I):
            permanent = label
            break
    blocked = re.search(
        r"cert|issuer|untrusted|unknown ca|hostname mismatch|invalid peer|denied|forbidden|"
        r"blocked|policy|redirect|authenticat|unauthori[sz]ed|\b(?:401|403|407|429)\b|"
        r"nxdomain|enotfound|name_not_resolved|no such host|name or service not known",
        text, re.I,
    )
    kind = match[1]
    if re.search(r"\b(?:nxdomain|eai_again|enotfound)\b|name_not_resolved|no such host|"
                 r"name or service not known|temporary failure in name resolution", text, re.I):
        kind = "DNS_ERROR"
    elif kind == "NAVIGATION_ERROR" and re.search(
            r"connection[ _](?:reset|closed|aborted|refused)|broken pipe|econn(?:reset|aborted|refused)|"
            r"network is unreachable", message, re.I):
        kind = "NETWORK_ERROR"
    if receipt is not None:
        # Keep a bounded classification, never the raw browser message.
        stage = {"DNS_ERROR": "dns", "TLS_ERROR": "tls"}.get(kind, "navigation")
        detail = "unspecified"
        for pattern, label in (
            (r"cert|issuer|unknown ca|hostname mismatch", "certificate"),
            (r"connection refused|connection_refused|econnrefused", "refused"),
            (r"connection reset|connection_reset|econnreset", "reset"),
            (r"connection closed|connection_closed|eof|broken pipe", "closed"),
            (r"connection[ _]aborted|econnaborted", "aborted"),
            (r"timeout|timed out|timed_out", "timeout"),
            (r"handshake", "handshake"),
            (r"nxdomain|name_not_resolved|enotfound", "name_not_found"),
            (r"network is unreachable|address_unreachable", "unreachable"),
            (r"err_failed", "engine_failed"),
        ):
            if re.search(pattern, text, re.I):
                detail = label
                break
        if kind == "TIMEOUT" and re.search(r"\bdns\b|err_dns_|name resolution", text, re.I):
            stage = "dns"
        elif kind == "TIMEOUT" and re.search(r"\b(?:tls|ssl)\b|err_(?:ssl|tls)_", text, re.I):
            stage = "tls"
        elif stage == "navigation" and (detail in ("refused", "unreachable")
                or re.search(r"connect(?:ion)?[ _](?:timed[ _]out|timeout)", text, re.I)):
            stage = "connect"
        receipt.update(failure_stage=stage, failure_kind=permanent or detail)
    return ReadFailure(kind, recoverable=not (blocked or permanent) and kind != "NAVIGATION_ERROR")


def _read_timings(meta, timing):
    pair = re.fullmatch(r"(\d{1,7}) (\d{1,7})", meta.get("Read timing ms", ""))
    if pair:
        timing.update(page=int(pair[1]), extract=int(pair[2]))
    try:
        spans = json.loads(meta.get("Transport ms", "{}"))
    except (ValueError, RecursionError):
        return
    if isinstance(spans, dict):
        for key in ("dns", "tcp", "tls"):
            value = spans.get(key)
            if type(value) in (int, float) and 0 < value <= 120000:
                timing[key] = value


def read_page(mcp, url, *, timeout_ms=15000):
    print(collect_page(mcp, url, timeout_ms=timeout_ms))


def collect_page(mcp, url, *, timeout_ms=15000, deadline=None, navigation_deadline=None,
                 reuse_index=0, receipt=None, check=None):
    """Return only the verified document. Each worker owns one MCP pipe."""
    page_deadline = deadline
    timing = receipt.setdefault("timing_ms", {}) if receipt is not None else {}
    if navigation_deadline is not None:
        deadline = min(navigation_deadline, deadline or float("inf"))
    buf = bytearray()

    def response_line():
        # A readable pipe may contain part of a large JSON line or multiple lines at once.
        until = min(deadline or float("inf"), time.monotonic() + 30)
        while True:
            nl = buf.find(b"\n")
            if nl != -1:
                raw_line = bytes(buf[:nl])
                del buf[:nl + 1]
                return raw_line
            remaining = until - time.monotonic()
            if remaining <= 0 or not select.select([mcp.stdout], [], [], remaining)[0]:
                raise TimeoutError("No response from sessfork-mcp")
            chunk = mcp.stdout.read1(65536) if deadline is not None else mcp.stdout.readline()
            if not chunk:
                raise ReadFailure("MCP_CLOSED")
            if receipt is not None and receipt.get("phase") == "navigation":
                receipt["phase"] = "response"
            buf.extend(chunk)

    def request(number, method, params):
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("Read deadline reached")
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        if number:
            message["id"] = number
        mcp.stdin.write(json.dumps(message).encode() + b"\n")
        mcp.stdin.flush()
        if number:
            saw_mismatch = False
            while True:
                try:
                    raw = response_line()
                except ReadFailure as exc:
                    if exc.code == "MCP_CLOSED" and saw_mismatch:
                        raise ReadFailure("MCP_RESPONSE_MISMATCH") from exc
                    raise
                if not raw.strip():
                    continue
                response = json.loads(raw)
                if not isinstance(response, dict):
                    continue
                if response.get("id") is None:
                    if "method" in response or ("result" not in response and "error" not in response):
                        continue
                    if "id" in response:
                        saw_mismatch = True
                        continue
                elif response["id"] != number:
                    saw_mismatch = True
                    continue
                if "error" in response:
                    err = response["error"]
                    raise RuntimeError(err.get("message", str(err)) if isinstance(err, dict) else str(err))
                if "result" not in response:
                    raise ReadFailure("MCP_RESPONSE_MISMATCH")
                return response["result"]

    # Two setup calls, five snapshots of up to 32 segments and one restart
    # must all fit before the next read's IDs on this pipe.
    base = reuse_index * 256
    if reuse_index:
        # The new isolated tab becomes current. Drop the previous tab before
        # navigating. A failure here has not issued a request for the new URL.
        try:
            for number, args in enumerate((
                {"action": "new", "isolatedContext": f"read-{reuse_index}"},
                {"action": "close", "index": 0},
            ), base):
                result = request(number, "tools/call", {"name": "browser_tabs", "arguments": args})
                if result.get("isError"):
                    raise ReadFailure("TAB_ERROR")
        except TimeoutError:
            raise
        except (OSError, RuntimeError, ValueError, KeyError) as exc:
            raise ReadFailure("ISOLATION_FAILED") from exc
    else:
        request(1, "initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                  "clientInfo": {"name": "sessfork-obscura", "version": "1"}})
        request(None, "notifications/initialized", {})
    if deadline is not None:
        remaining_ms = int((deadline - time.monotonic()) * 1000)
        if remaining_ms <= 0:
            raise TimeoutError("Navigation deadline reached")
        timeout_ms = max(1000, min(timeout_ms, remaining_ms))
    if receipt is not None:
        receipt["navigation_timeout_ms"] = timeout_ms
    call = {"name": "browser_navigate", "arguments": {
        "url": url, "waitUntil": "domcontentloaded", "timeoutMs": timeout_ms,
        "snapshot": False, "extract": "markdown", "maxChars": 65536}}
    request_id = base + 1
    restarted = False
    token = None

    def document(call, *, rechecking=False):
        nonlocal request_id, restarted, deadline, token
        parts = []
        while len(parts) < 32:
            request_id += 1
            first = request_id == base + 2
            if receipt is not None:
                receipt["phase"] = "recheck" if rechecking else ("navigation" if first else "segment")
            started = time.perf_counter()
            try:
                result = request(request_id, "tools/call", call)
            finally:
                if not rechecking:
                    key = "navigation_rpc" if first else "continuation"
                    timing[key] = timing.get(key, 0) + round((time.perf_counter() - started) * 1000)
            if first:
                deadline = page_deadline
            text = "\n".join(item.get("text", "") for item in result["content"])
            if result.get("isError"):
                restart = re.fullmatch(
                    r"\[MARKDOWN_CHANGED\] Discard all previous segments\. Restart cursor: (md1\.[a-f0-9]{16}\.start)",
                    text.strip(),
                )
                if restart and parts and not restarted and (not rechecking or restart[1] == token):
                    # The server binds this restart to the original document.
                    parts.clear()
                    restarted = True
                    call["arguments"]["cursor"] = restart[1]
                    continue
                if first:
                    if receipt is not None:
                        receipt["phase"] = "navigation"
                    raise navigation_failure(text, receipt)
                raise ReadFailure("MARKDOWN_CHANGED" if restart else "SEGMENT_ERROR")
            if receipt is not None and not rechecking:
                receipt["phase"] = "extract" if first else "segment"
            header, _, body = text.partition("### Markdown\n")
            meta = dict(line[2:].split(": ", 1) for line in header.splitlines()
                        if line.startswith("- ") and ": " in line)
            status = meta.get("Read Status")
            landed = meta.get("Page URL")
            same_page = landed == url or (not urlsplit(url).path and landed == url + "/")
            if rechecking and (not same_page or not status or "HTTP Status" in meta):
                raise ReadFailure("RECHECK_REJECTED")
            if first and receipt is not None:
                cursor = meta.get("Recheck cursor", "")
                if (same_page and "HTTP Status" not in meta
                        and re.fullmatch(r"md1\.[a-f0-9]{16}\.start", cursor)):
                    token = cursor
                _read_timings(meta, timing)
                # A body fallback can affect the MCP's site preference. Do not
                # carry that preference into the next independent task.
                receipt["direct"] = (same_page and status in ("SUCCESS", "TRUNCATED")
                                     and "Scope Hint" not in meta)
                if status == "PARTIAL" and meta.get("Read Hint") in (
                        "controls_only", "navigation_only", "unconfirmed_body"):
                    receipt["hint"] = meta["Read Hint"]
            if not status and first and body.strip() and body.strip() != "(empty page content)":
                # Compatibility with older local MCP builds that have no cursors.
                if re.search(r"\[truncated at \d+ chars; total \d+ chars\]\s*$", body):
                    raise RuntimeError("Truncated output. Update sessfork-mcp to continue reading.")
                return body.strip()
            if status not in ("SUCCESS", "TRUNCATED"):
                if status == "HTTP_ERROR" and re.fullmatch(r"[45]\d\d", meta.get("HTTP Status", "")):
                    raise ReadFailure("HTTP_" + meta["HTTP Status"])
                if status in ("EMPTY", "LOADING"):
                    raise ReadFailure(status, recoverable=first and same_page
                                      and not body.strip() and "HTTP Status" not in meta)
                raise ReadFailure("PARTIAL" if status == "PARTIAL" else "EXTRACT_ERROR")
            length = int(meta.get("Segment chars", len(body)))
            if not 0 < length <= len(body):
                raise RuntimeError("Invalid Markdown segment length")
            parts.append(body[:length])
            if status == "SUCCESS":
                return "".join(parts).rstrip("\n")
            cursor = meta.get("Next cursor")
            if not cursor or "Segment chars" not in meta:
                raise RuntimeError("Truncated output with no continuation cursor")
            call = {"name": "browser_extract_markdown", "arguments": {"cursor": cursor, "maxChars": 65536}}
            if rechecking:
                call["arguments"]["mainOnly"] = True
        raise RuntimeError("Document exceeds 32 Markdown segments. Use scoped extraction.")

    # No second navigation. Only a native receipt bound to the same document
    # allows us to extract a new snapshot before the isolated tab goes away.
    pending = None
    try:
        original = document(call)
    except ReadFailure as exc:
        hint = receipt.get("hint") if receipt else None
        uncertain = exc.code == "PARTIAL" and hint == "unconfirmed_body"
        still_loading = exc.code == "LOADING" or (exc.code == "PARTIAL" and hint == "navigation_only")
        if not token or not (uncertain or (check and still_loading)):
            raise
        original, pending = "", exc
    if receipt is None:
        return original
    quality = check(original) if check and original else None
    if quality:
        receipt["quality"] = quality
    mismatch = (quality and quality["status"] == "unconfirmed" and quality["complete"]
                and not quality.get("reason"))
    if token and page_deadline and (pending or mismatch):
        start = time.monotonic()
        left = page_deadline - start
        if left < 0.45:
            receipt["recheck"] = "skipped_budget"
        else:
            deadline = min(page_deadline, start + 2.8)
            receipt["phase"] = "recheck"
            # Pending regions already wait in the native extractor. For an
            # apparently complete article, sample at absolute offsets so a
            # slow extraction doesn't add its duration to every interval.
            offsets = (0,) if pending else (1.0, 1.8, 2.45, 4.1)
            progress = False
            try:
                for number, offset in enumerate(offsets, 1):
                    if number > 2 and not progress:
                        break
                    now = time.monotonic()
                    latest = deadline - 0.25
                    if number > 1 and latest - now < 0.2:
                        break
                    due = min(start + offset, latest)
                    if due > now:
                        time.sleep(due - now)
                    receipt["recheck_count"] = number
                    fresh = document({"name": "browser_extract_markdown", "arguments": {
                        "cursor": token, "mainOnly": True, "maxChars": 65536}}, rechecking=True)
                    updated = check(fresh) if check and fresh != original else quality
                    if pending or (updated and updated["status"] == "verified"):
                        receipt.pop("hint", None)
                        receipt["recheck"] = "updated"
                        if updated:
                            receipt["quality"] = updated
                        return fresh
                    receipt["recheck"] = "unchanged" if fresh == original else "not_confirmed"
                    if due == latest or not updated or updated.get("reason") or not updated["complete"]:
                        break
                    if len(fresh) > len(original) or updated.get("matched", 0) > quality.get("matched", 0):
                        progress = True
                        deadline = min(page_deadline, start + 4.6)
            except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
                # A late pipe reply could belong to this read. Retire this worker
                # and keep the last complete snapshot, never a mix of segments.
                receipt["direct"] = False
                receipt["recheck"] = "timeout" if isinstance(exc, TimeoutError) else "failed"
            finally:
                timing["recheck"] = round((time.monotonic() - start) * 1000)
    if pending:
        raise ReadFailure(pending.code)
    return original


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--read", metavar="HTTPS_URL", help="Print public Markdown and exit instead of serving MCP")
    args = parser.parse_args()
    if args.read is not None and not valid_public_url(args.read):
        parser.error("--read requires a public HTTPS URL without credentials or private/local hosts")

    def interrupt(signum, _frame):
        raise SystemExit(128 + signum)

    for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, interrupt)
    with tempfile.TemporaryDirectory(prefix="sessfork-obscura-") as tmp:
        root = Path(tmp).resolve()
        ready = root / "ready.json"
        env = {"PATH": os.defpath, "HOME": str(root), "SESSFORK_HOME": str(root),
               "TMPDIR": str(root), "LANG": "en_US.UTF-8"}
        browser = mcp = None
        try:
            browser = subprocess.Popen(
                [executable("obscura"), "serve", "--host", "127.0.0.1", "--port", "0",
                 "--ready-file", str(ready), "--quiet", *local_proxy()], cwd=root, env=env,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
            cmd = [executable("sessfork-mcp"), "--cdp-url", endpoint(browser, ready),
                   "--profiles-dir", str(root / "profiles"), "--output-dir", str(root / "output"),
                   "--no-handoff", "--compact", "--diff", "--block-private-networks"]
            stream = subprocess.PIPE if args.read else None
            mcp = subprocess.Popen(cmd, cwd=root, env=env, stdin=stream, stdout=stream)
            if args.read:
                read_page(mcp, args.read)
                return 0
            while mcp.poll() is None:
                if browser.poll() is not None:
                    raise RuntimeError("Obscura stopped unexpectedly")
                time.sleep(0.1)
            return mcp.returncode
        finally:
            stop(mcp)
            stop(browser)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError) as error:
        sys.exit(f"sessfork-obscura: {error}")
