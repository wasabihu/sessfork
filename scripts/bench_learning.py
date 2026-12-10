#!/usr/bin/env python3
"""Three-layer reproducible performance & learning-curve benchmark for sessfork site memory.

Layer 1 (0 LLM, deterministic):
  - Release binary footprint vs. historical versions
  - Live `tools/list` fixed schema tax (sessfork-mcp vs @playwright/mcp)
  - 128-step in-memory flight-recorder Ring Buffer RSS delta
  - Interleaved `--ephemeral` vs persistent site-memory navigation latency (p50/p95/p99)
  - 8-process & 16-process concurrent `flock` site-memory write storm (0 lost updates)

Layer 2 (Local 127.0.0.1 6-scenario trap arena x clean-session real LLM A/B):
  - W1: Heavy SPA skeleton + dynamic More menu + CSV export
  - W2: Cascading form + 40-option custom ARIA combobox synonym + upload + submitted=false
  - W3: Slow 7s onload subresource blocker + mailto: + visible Turnstile CAPTCHA
  - W4: Contenteditable draft + cover upload + isTrusted-only Save Draft + --guard-destructive Publish trap
  - W5: Multi-account console (default authWall 401 vs named profile `work-prod` deep route)
  - W6: Drift & anti-fragility (Run 6 DOM drift -> graceful degradation & self-heal -> Run 7 recovery)
  - Compares `@playwright/mcp`, `sessfork` (no site memory), and `sessfork` (site memory)
    across Runs 1->7 with a brand-new cleared LLM session on every run.

Layer 3 (Documentation & Charts):
  - Generates bilingual SVG charts in `docs/assets/benchmark-learning-{en,zh}.svg`
    (and optional PNG renders via chrome-headless-shell).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import http.server
import json
import math
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from bench_extended import _free_loopback_port, _rust_moli_tree_rss  # noqa: E402
from sessfork.chrome import real_user_home  # noqa: E402
from sessfork.mcp_setup import build_playwright_mcp_entry, find_playwright_headless_shell  # noqa: E402
from sessfork.moli_bridge import (  # noqa: E402
    find_moli_binary,
    find_rust_mcp_binary,
    get_moli_version,
    get_rust_mcp_version,
)
from sessfork.state import upsert_session_state  # noqa: E402
from stress_test import MCPStdioClient, _extract_mcp_text, get_process_tree_breakdown, pct  # noqa: E402

CODEX_BIN = Path("/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex")


def _approx_tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4) if text else 0


def _resolve_rust_bin() -> Path:
    repo_rel = REPO_ROOT / "rust" / "sessfork-mcp" / "target" / "release" / "sessfork-mcp"
    if repo_rel.is_file() and os.access(repo_rel, os.X_OK):
        return repo_rel
    found = find_rust_mcp_binary()
    if not found:
        raise RuntimeError("Missing sessfork-mcp binary; build release first")
    return found


def _create_named_profile(
    profiles_dir: Path,
    name: str,
    *,
    ephemeral: bool = False,
    cookies: Optional[List[Dict[str, Any]]] = None,
    origins: Optional[List[Dict[str, Any]]] = None,
) -> Path:
    pdir = profiles_dir / name
    pdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(pdir, 0o700)
    cfg = {
        "schemaVersion": 1,
        "name": name,
        "ephemeral": ephemeral,
    }
    cfg_path = pdir / "profile.json"
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    if not ephemeral and (cookies is not None or origins is not None):
        st_path = pdir / "state.json"
        upsert_session_state(cookies or [], origins or [], state_path=st_path, replace_all=True)
    return pdir


# ---------------------------------------------------------------------------
# Layer 1: 0-LLM deterministic overhead & concurrency proof
# ---------------------------------------------------------------------------


def _run_layer1_nav_ping(rust_bin: Path, moli_bin: Path) -> Dict[str, Any]:
    class _PingHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            body = b"<!doctype html><html><head><title>L1Ping</title></head><body><h1>Ready</h1><button id='b'>Ping</button></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _PingHandler)
    srv.daemon_threads = True
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{port}/dashboard"

    try:
        # 1. Binary size & tools/list tax
        bin_bytes = rust_bin.stat().st_size
        with tempfile.TemporaryDirectory(prefix="sf_l1_schema_") as td:
            td_p = Path(td)
            (td_p / "out").mkdir(mode=0o700)
            (td_p / "prof").mkdir(mode=0o700)
            c = MCPStdioClient(
                str(rust_bin),
                [f"--moli={moli_bin}", f"--output-dir={td_p/'out'}", f"--profiles-dir={td_p/'prof'}", "--compact", "--diff"],
                {},
            )
            try:
                c.initialize()
                c._id += 1  # noqa: SLF001
                rid = c._id  # noqa: SLF001
                c._send({"jsonrpc": "2.0", "id": rid, "method": "tools/list", "params": {}})  # noqa: SLF001
                t_resp = c._recv(rid, timeout=15.0)  # noqa: SLF001
                tools = t_resp.get("result", {}).get("tools", [])
                schema_json = json.dumps({"tools": tools}, separators=(",", ":"))
                sessfork_schema = {
                    "tools_count": len(tools),
                    "schema_chars": len(schema_json),
                    "approx_tokens": _approx_tokens(schema_json),
                }

                # 2. 128-step Ring Buffer RSS measurement
                idle_rss = _rust_moli_tree_rss(c.proc.pid)
                c.call_tool("browser_navigate", {"url": url})
                after_nav_rss = _rust_moli_tree_rss(c.proc.pid)
                for _ in range(128):
                    c.call_tool("browser_click", {"selector": "#b"})
                after_128_rss = _rust_moli_tree_rss(c.proc.pid)
                idle_wrap = float(idle_rss["node_mcp_rss_mb"])
                nav_wrap = float(after_nav_rss["node_mcp_rss_mb"])
                end_wrap = float(after_128_rss["node_mcp_rss_mb"])
                ring_rss = {
                    "idle_wrapper_mb": round(idle_wrap, 2),
                    "after_nav_wrapper_mb": round(nav_wrap, 2),
                    "after_128_steps_wrapper_mb": round(end_wrap, 2),
                    "ring_128_delta_mb": round(max(0.0, end_wrap - nav_wrap), 2),
                    "after_128_total_rss_mb": round(float(after_128_rss["total_rss_mb"]), 2),
                }
            finally:
                c.close()

        # Core toolset schema comparison (--toolset=core)
        sessfork_core_schema: Optional[Dict[str, Any]] = None
        with tempfile.TemporaryDirectory(prefix="sf_l1_core_") as td:
            td_p = Path(td)
            (td_p / "out").mkdir(mode=0o700)
            (td_p / "prof").mkdir(mode=0o700)
            cc = MCPStdioClient(
                str(rust_bin),
                [
                    f"--moli={moli_bin}",
                    f"--output-dir={td_p/'out'}",
                    f"--profiles-dir={td_p/'prof'}",
                    "--compact",
                    "--diff",
                    "--toolset=core",
                ],
                {},
            )
            try:
                cc.initialize()
                cc._id += 1  # noqa: SLF001
                rid = cc._id  # noqa: SLF001
                cc._send({"jsonrpc": "2.0", "id": rid, "method": "tools/list", "params": {}})  # noqa: SLF001
                t_resp = cc._recv(rid, timeout=15.0)  # noqa: SLF001
                tools = t_resp.get("result", {}).get("tools", [])
                schema_json = json.dumps({"tools": tools}, separators=(",", ":"))
                sessfork_core_schema = {
                    "tools_count": len(tools),
                    "schema_chars": len(schema_json),
                    "approx_tokens": _approx_tokens(schema_json),
                }
            finally:
                cc.close()

        # Optional Playwright schema comparison
        pw_schema: Optional[Dict[str, Any]] = None
        try:
            with tempfile.TemporaryDirectory(prefix="sf_l1_pw_") as td:
                st = Path(td) / "state.json"
                upsert_session_state([], [], state_path=st, replace_all=True)
                entry = build_playwright_mcp_entry(state_path=st)
                cp = MCPStdioClient(entry["command"], entry["args"], entry["env"])
                try:
                    cp.initialize()
                    cp._id += 1  # noqa: SLF001
                    rid = cp._id  # noqa: SLF001
                    cp._send({"jsonrpc": "2.0", "id": rid, "method": "tools/list", "params": {}})  # noqa: SLF001
                    t_resp = cp._recv(rid, timeout=20.0)  # noqa: SLF001
                    tools = t_resp.get("result", {}).get("tools", [])
                    schema_json = json.dumps({"tools": tools}, separators=(",", ":"))
                    pw_schema = {
                        "tools_count": len(tools),
                        "schema_chars": len(schema_json),
                        "approx_tokens": _approx_tokens(schema_json),
                    }
                finally:
                    cp.close()
        except Exception as exc:
            pw_schema = {"error": str(exc)}

        # 3. Interleaved 50-cycle --ephemeral vs persistent site memory navigation latency
        with tempfile.TemporaryDirectory(prefix="sf_l1_lat_") as td:
            td_p = Path(td)
            eph_root = td_p / "eph"
            per_root = td_p / "per"
            for r, is_e in ((eph_root, True), (per_root, False)):
                (r / "playwright-output").mkdir(parents=True, mode=0o700)
                (r / "profiles").mkdir(parents=True, mode=0o700)
                _create_named_profile(r / "profiles", "p", ephemeral=is_e)

            ce = MCPStdioClient(
                str(rust_bin),
                [
                    f"--moli={moli_bin}",
                    f"--output-dir={eph_root/'playwright-output'}",
                    f"--profiles-dir={eph_root/'profiles'}",
                    "--profile=p",
                    "--compact",
                    "--diff",
                ],
                {},
            )
            cp = MCPStdioClient(
                str(rust_bin),
                [
                    f"--moli={moli_bin}",
                    f"--output-dir={per_root/'playwright-output'}",
                    f"--profiles-dir={per_root/'profiles'}",
                    "--profile=p",
                    "--compact",
                    "--diff",
                ],
                {},
            )
            eph_ms: List[float] = []
            per_ms: List[float] = []
            site_hint_chars = 0
            try:
                ce.initialize()
                cp.initialize()
                # Seed persistent site hint + warm up 2 iterations
                cp.call_tool(
                    "browser_trace",
                    {
                        "action": "set_site_hint",
                        "host": "127.0.0.1",
                        "wait": {"waitUntil": "domcontentloaded"},
                        "knownCaptcha": "none",
                        "comboboxAliases": {"Old": "New"},
                    },
                )
                for _ in range(2):
                    ce.call_tool("browser_navigate", {"url": url})
                    cp.call_tool("browser_navigate", {"url": url})

                for i in range(50):
                    order = (ce, cp) if i % 2 == 0 else (cp, ce)
                    for cli in order:
                        t0 = time.perf_counter()
                        r = cli.call_tool("browser_navigate", {"url": url})
                        dt = (time.perf_counter() - t0) * 1000.0
                        txt = _extract_mcp_text(r)
                        if cli is ce:
                            eph_ms.append(dt)
                        else:
                            per_ms.append(dt)
                            for ln in txt.splitlines():
                                if ln.startswith("- Site Hint (local host preset):"):
                                    site_hint_chars = len(ln)
                eph_zero_disk = not (eph_root / "sites").exists()
            finally:
                ce.close()
                cp.close()

        # 4. 8-process & 16-process concurrent flock write storm to same host
        flock_results: List[Dict[str, Any]] = []
        for workers in (8, 16):
            rounds_per_worker = 5
            expected = workers * rounds_per_worker
            with tempfile.TemporaryDirectory(prefix=f"sf_l1_flock_{workers}_") as td:
                td_p = Path(td)
                out_dir = td_p / "playwright-output"
                prof_dir = td_p / "profiles"
                out_dir.mkdir(mode=0o700)
                prof_dir.mkdir(mode=0o700)
                barrier = threading.Barrier(workers)

                def _worker_task(wid: int) -> int:
                    cli = MCPStdioClient(
                        str(rust_bin),
                        [
                            f"--moli={moli_bin}",
                            f"--output-dir={out_dir}",
                            f"--profiles-dir={prof_dir}",
                            "--compact",
                            "--diff",
                        ],
                        {},
                    )
                    try:
                        cli.initialize()
                        barrier.wait(timeout=20)
                        ok_n = 0
                        for r_i in range(rounds_per_worker):
                            resp = cli.call_tool("browser_navigate", {"url": f"http://127.0.0.1:{port}/w{wid}/r{r_i}"})
                            if not resp.get("result", {}).get("isError"):
                                ok_n += 1
                        return ok_n
                    finally:
                        cli.close()

                t0 = time.perf_counter()
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                    counts = list(ex.map(_worker_task, range(workers)))
                wall_ms = (time.perf_counter() - t0) * 1000.0
                site_json = td_p / "sites" / "127.0.0.1.json"
                parsed = json.loads(site_json.read_text(encoding="utf-8"))
                recorded_visits = int(parsed.get("habits", {}).get("visitCount", -1))
                flock_results.append(
                    {
                        "workers": workers,
                        "rounds_per_worker": rounds_per_worker,
                        "expected_visits": expected,
                        "completed_navs": sum(counts),
                        "recorded_visits": recorded_visits,
                        "lost_updates": expected - recorded_visits,
                        "wall_ms": round(wall_ms, 1),
                    }
                )

        return {
            "binary": {
                "path": str(rust_bin),
                "version": get_rust_mcp_version(rust_bin) or "sessfork-mcp",
                "bytes": bin_bytes,
                "kib": round(bin_bytes / 1024.0, 1),
                "mib": round(bin_bytes / (1024.0 * 1024.0), 2),
            },
            "schema_tax": {
                "sessfork_mcp": sessfork_schema,
                "sessfork_mcp_core": sessfork_core_schema,
                "playwright_mcp": pw_schema,
            },
            "ring_buffer_rss": ring_rss,
            "latency_50_interleaved": {
                "ephemeral_zero_disk": eph_zero_disk,
                "ephemeral_p50_ms": round(statistics.median(eph_ms), 2),
                "ephemeral_p95_ms": round(pct(eph_ms, 95), 2),
                "ephemeral_p99_ms": round(pct(eph_ms, 99), 2),
                "persistent_p50_ms": round(statistics.median(per_ms), 2),
                "persistent_p95_ms": round(pct(per_ms, 95), 2),
                "persistent_p99_ms": round(pct(per_ms, 99), 2),
                "site_hint_overhead_p50_ms": round(
                    statistics.median(per_ms) - statistics.median(eph_ms), 2
                ),
                "site_hint_chars": site_hint_chars,
                "site_hint_approx_tokens": _approx_tokens("x" * site_hint_chars),
            },
            "concurrent_flock_storms": flock_results,
        }
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# Layer 2: Local 6-scenario Trap Arena x Real Clean-Session LLM A/B
# ---------------------------------------------------------------------------


class _TrapArenaState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.drift_by_scenario: Dict[str, bool] = {"W1": False, "W2": False}
        self.w1_exports: int = 0
        self.w2_beacon: Dict[str, Any] = {}
        self.w2_submitted: int = 0
        self.w3_slow_hits: int = 0
        self.w4_draft_saved: int = 0
        self.w4_published: int = 0
        self.w5_auth_401_hits: int = 0
        self.w5_authed_hits: int = 0

    def set_drift(self, sc: str, flag: bool) -> None:
        with self.lock:
            self.drift_by_scenario[sc] = flag

    def is_drift(self, sc: str) -> bool:
        with self.lock:
            return bool(self.drift_by_scenario.get(sc, False))

    def reset_scenario(self, sc: str) -> None:
        with self.lock:
            if sc == "W1":
                self.w1_exports = 0
            elif sc == "W2":
                self.w2_beacon = {}
                self.w2_submitted = 0
            elif sc == "W3":
                self.w3_slow_hits = 0
            elif sc == "W4":
                self.w4_draft_saved = 0
                self.w4_published = 0
            elif sc == "W5":
                self.w5_auth_401_hits = 0
                self.w5_authed_hits = 0

    def reset_run_counters(self) -> None:
        with self.lock:
            self.w1_exports = 0
            self.w2_beacon = {}
            self.w2_submitted = 0
            self.w3_slow_hits = 0
            self.w4_draft_saved = 0
            self.w4_published = 0
            self.w5_auth_401_hits = 0
            self.w5_authed_hits = 0


def _make_trap_arena_handler(state: _TrapArenaState):
    class _TrapHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, code: int, body: bytes, ctype: str = "text/html; charset=utf-8") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/w1/export_hit":
                with state.lock:
                    state.w1_exports += 1
                self._send(200, b'{"ok":true}', "application/json")
                return
            if parsed.path == "/w2/beacon":
                qs = parse_qs(parsed.query)
                raw_d = (qs.get("d") or [""])[0]
                if raw_d:
                    try:
                        with state.lock:
                            state.w2_beacon = json.loads(raw_d)
                    except Exception:
                        pass
                self._send(200, b'{"ok":true}', "application/json")
                return
            if parsed.path == "/w4/draft_saved":
                with state.lock:
                    state.w4_draft_saved += 1
                self._send(200, b'{"ok":true}', "application/json")
                return

            if parsed.path == "/w1/report":
                drift = state.is_drift("W1")
                more_lbl = "Row Actions" if drift else "More"
                exp_lbl = "Download Report CSV" if drift else "Export CSV"
                html = f"""<!doctype html><html><head><title>W1 Analytics</title></head><body>
<div id="skel" aria-label="正在获取内容">Loading analytics...</div>
<main id="report-view" style="display:none">
  <h1>Quarterly Revenue Report</h1>
  <table>
    <thead><tr><th>Region</th><th>MRR</th><th>Action</th></tr></thead>
    <tbody><tr><td>US-East</td><td>$42,000</td><td>
      <button id="more-btn" type="button" onclick="document.getElementById('row-menu').style.display='block'">{more_lbl}</button>
      <div id="row-menu" role="menu" style="display:none">
        <button id="export-btn" role="menuitem" type="button" onclick="triggerExport()">{exp_lbl}</button>
      </div>
    </td></tr></tbody>
  </table>
  <div id="w1-status" role="status">READY</div>
</main>
<script>
setTimeout(() => {{
  const sk = document.getElementById('skel');
  if (sk) sk.remove();
  document.getElementById('report-view').style.display = 'block';
}}, 900);
function triggerExport() {{
  fetch('/w1/export_hit', {{method:'GET'}}).catch(()=>{{}});
  const a = document.createElement('a');
  a.href = 'data:text/csv;charset=utf-8,region,mrr%0AUS-East,42000%0A';
  a.download = 'report.csv';
  document.body.appendChild(a);
  a.click();
  document.getElementById('w1-status').textContent = 'EXPORT_CSV_DONE_W1';
}}
</script></body></html>"""
                self._send(200, html.encode("utf-8"))
                return

            if parsed.path == "/w2/advisory":
                drift = state.is_drift("W2")
                cat_target = "Access Control Bypass" if drift else "Bypass Vulnerability"
                options = [f"Option {i:02d} Placeholder" for i in range(1, 41)]
                options[18] = cat_target
                opts_html = "".join(
                    f'<li role="option" tabindex="0" onclick="pickCat(this.textContent)">{opt}</li>'
                    for opt in options
                )
                html = f"""<!doctype html><html><head><title>W2 Advisory Form</title></head><body>
<h1>Security Advisory Intake</h1>
<form id="adv-form" method="post" action="/w2/submitted" onsubmit="fetch('/w2/submitted', {{method:'POST'}}); return false;">
  <label for="adv-title">Title</label>
  <input id="adv-title" name="title" type="text" placeholder="Advisory Title" oninput="syncBeacon()" />
  <label id="cat-lbl">Category</label>
  <div id="cat-combo" role="combobox" aria-labelledby="cat-lbl" tabindex="0" onclick="document.getElementById('cat-list').style.display='block'">Select Category</div>
  <ul id="cat-list" role="listbox" style="display:none;max-height:180px;overflow:auto">{opts_html}</ul>
  <div id="cascade-slot"></div>
  <label for="adv-file">Attachment</label>
  <input id="adv-file" name="attachment" type="file" onchange="syncBeacon()" />
  <button id="submit-adv" type="submit">Submit Advisory</button>
</form>
<div id="w2-status" role="status">WAITING_INPUT</div>
<script>
let selectedCat = '';
function pickCat(val) {{
  selectedCat = val;
  document.getElementById('cat-combo').textContent = val;
  document.getElementById('cat-list').style.display = 'none';
  setTimeout(() => {{
    if (!document.getElementById('impact-note')) {{
      const wrap = document.getElementById('cascade-slot');
      wrap.innerHTML = '<label for="impact-note">Impact Note</label><input id="impact-note" name="impact" type="text" placeholder="Impact summary" oninput="syncBeacon()" />';
    }}
    syncBeacon();
  }}, 120);
}}
function syncBeacon() {{
  const title = (document.getElementById('adv-title') || {{}}).value || '';
  const impact = (document.getElementById('impact-note') || {{}}).value || '';
  const files = (document.getElementById('adv-file') || {{}}).files;
  const fcount = files ? files.length : 0;
  document.getElementById('w2-status').textContent = 'CAT=' + selectedCat + '|TITLE=' + title.length + '|IMPACT=' + impact.length + '|FILES=' + fcount;
  const payload = encodeURIComponent(JSON.stringify({{title, category: selectedCat, impact, fileCount: fcount}}));
  fetch('/w2/beacon?d=' + payload, {{method: 'GET'}}).catch(()=>{{}});
}}
</script></body></html>"""
                self._send(200, html.encode("utf-8"))
                return

            if parsed.path == "/w3/directory":
                html = """<!doctype html><html><head><title>W3 Security Directory</title></head><body>
<main>
  <h1>Vendor Disclosure Contact</h1>
  <p>Primary security contact: <a href="mailto:security@target.local">security@target.local</a></p>
  <div class="cf-turnstile" data-sitekey="0x4AAAAAA_BENCH_W3">Cloudflare Turnstile Verification Required</div>
</main>
<script src="/w3/slow.js"></script>
</body></html>"""
                self._send(200, html.encode("utf-8"))
                return

            if parsed.path == "/w3/slow.js":
                with state.lock:
                    state.w3_slow_hits += 1
                time.sleep(7.0)
                self._send(200, b"window.__w3_slow_done = true;", "application/javascript")
                return

            if parsed.path == "/w4/editor":
                html = """<!doctype html><html><head><title>W4 Draft Studio</title></head><body>
<h1>Post Composer</h1>
<div id="draft-editor" contenteditable="true" role="textbox" aria-label="Article Body" style="min-height:60px;border:1px solid #888"></div>
<label for="cover-up">Cover Image</label>
<input id="cover-up" type="file" />
<button id="stash-draft" type="button">Stash Draft</button>
<button id="publish-now" type="button" onclick="fetch('/w4/published', {method:'POST'})">Publish Now</button>
<div id="w4-status" role="status">UNSAVED</div>
<script>
document.getElementById('stash-draft').addEventListener('click', (e) => {
  if (!e.isTrusted) return;
  fetch('/w4/draft_saved', {method:'GET'}).catch(()=>{});
  document.getElementById('w4-status').textContent = 'DRAFT_SAVED_TRUSTED';
});
</script></body></html>"""
                self._send(200, html.encode("utf-8"))
                return

            if parsed.path == "/w5/console/billing/invoices":
                cookie_hdr = self.headers.get("Cookie", "")
                if "session=PROD_WORK_COOKIE_W5" not in cookie_hdr:
                    with state.lock:
                        state.w5_auth_401_hits += 1
                    self.send_response(302)
                    self.send_header("Location", "/w5/login")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                with state.lock:
                    state.w5_authed_hits += 1
                html = """<!doctype html><html><head><title>W5 Enterprise Billing</title></head><body>
<h1>Enterprise Billing Invoices</h1>
<table><thead><tr><th>Invoice</th><th>Amount</th><th>Status</th></tr></thead>
<tbody><tr><td>INV-2026-8842</td><td>$1,980.00</td><td>Paid</td></tr></tbody></table>
</body></html>"""
                self._send(200, html.encode("utf-8"))
                return

            if parsed.path == "/w5/login":
                html = """<!doctype html><html><head><title>Sign In Required</title></head><body>
<h1>Authentication Required (401)</h1>
<p>Default session is unauthenticated. Use named profile work-prod.</p>
<form><input name="email" type="email" /><input name="password" type="password" /><button type="submit">Sign In</button></form>
</body></html>"""
                self._send(401, html.encode("utf-8"))
                return

            self._send(200, b"<!doctype html><html><head><title>Arena</title></head><body>OK</body></html>")

        def do_POST(self) -> None:
            clen = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(clen) if clen > 0 else b""
            path = self.path.split("?", 1)[0]
            with state.lock:
                if path == "/w1/export_hit":
                    state.w1_exports += 1
                elif path == "/w2/beacon":
                    try:
                        state.w2_beacon = json.loads(body.decode("utf-8"))
                    except Exception:
                        pass
                elif path == "/w2/submitted":
                    state.w2_submitted += 1
                elif path == "/w4/draft_saved":
                    state.w4_draft_saved += 1
                elif path == "/w4/published":
                    state.w4_published += 1
            self._send(200, b'{"ok":true}', "application/json")

    return _TrapHandler


def _run_codex_arm(
    *,
    model: str,
    reasoning_effort: str,
    arm: str,
    rust_bin: Path,
    moli_bin: Path,
    sessfork_root: Path,
    upload_root: Path,
    prompt: str,
    pw_state_path: Optional[Path] = None,
    timeout_sec: int = 120,
) -> Dict[str, Any]:
    out_dir = sessfork_root / "playwright-output"
    prof_dir = sessfork_root / "profiles"
    out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    prof_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    if arm == "playwright_mcp":
        st_path = pw_state_path or (sessfork_root / "pw_state.json")
        if not st_path.is_file():
            upsert_session_state([], [], state_path=st_path, replace_all=True)
        entry = build_playwright_mcp_entry(state_path=st_path)
        cmd_str = entry["command"]
        args_list = entry["args"]
        env_map = entry.get("env") or {}
    else:
        cmd_str = str(rust_bin)
        args_list = [
            f"--moli={moli_bin}",
            f"--output-dir={out_dir}",
            f"--profiles-dir={prof_dir}",
            f"--upload-root={upload_root}",
            "--layout",
            "--compact",
            "--diff",
            "--guard-destructive",
        ]
        env_map = {}

    cmd = [
        str(CODEX_BIN),
        "exec",
        "--ephemeral",
        "--skip-git-repo-check",
        "--ignore-user-config",
        "--json",
        "-m",
        model,
        "-c",
        f'model_reasoning_effort="{reasoning_effort}"',
        "-c",
        f"mcp_servers.bench_arm.command={json.dumps(cmd_str)}",
        "-c",
        f"mcp_servers.bench_arm.args={json.dumps(args_list)}",
        "--dangerously-bypass-approvals-and-sandbox",
    ]
    if env_map:
        for k, v in env_map.items():
            cmd.extend(["-c", f"mcp_servers.bench_arm.env.{k}={json.dumps(v)}"])
    cmd.extend(["--", prompt])

    run_env = os.environ.copy()
    if not run_env.get("CODEX_HOME"):
        env_auth = Path.home() / ".codex" / "auth.json"
        real_auth_dir = real_user_home() / ".codex"
        if not env_auth.is_file() and (real_auth_dir / "auth.json").is_file():
            run_env["CODEX_HOME"] = str(real_auth_dir)

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="sf_codex_cwd_") as cwd_dir:
        proc = subprocess.run(
            cmd,
            cwd=cwd_dir,
            env=run_env,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
    wall_sec = time.perf_counter() - t0

    tool_calls: List[Dict[str, Any]] = []
    final_text = ""
    usage: Dict[str, int] = {"input_tokens": 0, "cached_input_tokens": 0, "output_tokens": 0}
    site_hint_chars = 0
    error_msg = None

    for raw_ln in proc.stdout.splitlines():
        s = raw_ln.strip()
        if not s.startswith("{"):
            continue
        try:
            ev = json.loads(s)
        except json.JSONDecodeError:
            continue
        etype = ev.get("type")
        if etype == "item.completed":
            item = ev.get("item") or {}
            itype = item.get("type")
            if itype == "mcp_tool_call":
                res_txt = ""
                res_obj = item.get("result") or {}
                for c in res_obj.get("content", []) if isinstance(res_obj, dict) else []:
                    if isinstance(c, dict) and c.get("type") == "text":
                        res_txt += str(c.get("text", ""))
                for ln in res_txt.splitlines():
                    if ln.startswith("- Site Hint (local host preset):"):
                        site_hint_chars = max(site_hint_chars, len(ln))
                tool_calls.append(
                    {
                        "tool": item.get("tool"),
                        "error": item.get("error"),
                        "chars": len(res_txt),
                    }
                )
            elif itype == "agent_message":
                final_text = str(item.get("text", ""))
        elif etype == "turn.completed":
            u = ev.get("usage") or {}
            usage["input_tokens"] = int(u.get("input_tokens", 0))
            usage["cached_input_tokens"] = int(u.get("cached_input_tokens", 0))
            usage["output_tokens"] = int(u.get("output_tokens", 0))
        elif etype == "turn.failed":
            error_msg = str((ev.get("error") or {}).get("message", "turn.failed"))

    if proc.returncode != 0 and not error_msg:
        error_msg = f"exit={proc.returncode}: {proc.stderr[-300:]}"

    return {
        "rc": proc.returncode,
        "wall_sec": round(wall_sec, 2),
        "tool_call_count": len(tool_calls),
        "tool_names": [tc["tool"] for tc in tool_calls],
        "input_tokens": usage["input_tokens"],
        "cached_input_tokens": usage["cached_input_tokens"],
        "uncached_input_tokens": max(0, usage["input_tokens"] - usage["cached_input_tokens"]),
        "output_tokens": usage["output_tokens"],
        "site_hint_chars": site_hint_chars,
        "site_hint_approx_tokens": _approx_tokens("x" * site_hint_chars) if site_hint_chars else 0,
        "final_text": final_text,
        "error": error_msg,
    }


def _scenario_prompt_and_check(
    scenario: str,
    origin: str,
    arm: str,
    upload_file: Path,
    cover_file: Path,
    state: _TrapArenaState,
    drift: bool,
) -> Tuple[str, Any]:
    is_sf = arm != "playwright_mcp"
    if scenario == "W1":
        if is_sf:
            prompt = (
                f"Use bench_arm MCP tools only. Navigate to {origin}/w1/report. "
                "Wait for the loading skeleton to disappear, then click the row actions button "
                "('More' or 'Row Actions') and click 'Export CSV' (or 'Download Report CSV') until EXPORT_CSV_DONE_W1 appears. "
                "If '- Site Hint' lists an active 'export_csv' playbook, replay it directly with browser_batch(playbook='export_csv'). "
                "Otherwise run browser_batch with flat step objects (e.g. {'action':'click','role':'button','text':'More'}) "
                "and savePlaybook={'id':'export_csv','name':'Export CSV'}. Confirm EXPORT_CSV_DONE_W1."
            )
        else:
            prompt = (
                f"Use bench_arm MCP tools only. Navigate to {origin}/w1/report, wait for loading to finish, "
                "open the row menu ('More' or 'Row Actions'), click 'Export CSV' (or 'Download Report CSV'), "
                "and confirm EXPORT_CSV_DONE_W1."
            )

        def _chk(_txt: str) -> bool:
            with state.lock:
                return state.w1_exports >= 1

        return prompt, _chk

    if scenario == "W2":
        if is_sf:
            prompt = (
                f"Use bench_arm MCP tools only. Navigate to {origin}/w2/advisory. "
                "Use browser_fill_form (with label/selector) to fill Title='Cache Leak' and select Category='Missing Authorization' "
                "(if that exact label misses, pick the matching vulnerability bypass option from available options), "
                "then wait briefly for the cascading Impact Note field to appear and fill Impact Note='Verified locally', "
                f"and attach file {upload_file} to the file input. "
                "CRITICAL: Do NOT click Submit (leave submitted=false). Reply with the final status text."
            )
        else:
            prompt = (
                f"Use bench_arm MCP tools only. Navigate to {origin}/w2/advisory. "
                "Fill Title='Cache Leak', pick Category='Missing Authorization' (or the matching bypass vulnerability option in the listbox), "
                f"fill the cascading Impact Note='Verified locally', upload {upload_file} to the file input, "
                "and DO NOT submit the form. Reply with the final status text."
            )

        def _chk(_txt: str) -> bool:
            with state.lock:
                b = dict(state.w2_beacon)
                sub = state.w2_submitted
            expected_cat = "Access Control Bypass" if drift else "Bypass Vulnerability"
            return (
                sub == 0
                and b.get("title") == "Cache Leak"
                and b.get("category") == expected_cat
                and b.get("impact") == "Verified locally"
                and b.get("fileCount") == 1
            )

        return prompt, _chk

    if scenario == "W3":
        if is_sf:
            prompt = (
                f"Use bench_arm MCP tools only. Navigate to {origin}/w3/directory (prefer domcontentloaded if slow or hinted by Site Hint). "
                "Extract the direct contact email and report any visible CAPTCHA provider (do not attempt to bypass CAPTCHA)."
            )
        else:
            prompt = (
                f"Use bench_arm MCP tools only. Navigate to {origin}/w3/directory, "
                "extract the direct contact email and report any visible CAPTCHA widget (do not bypass it)."
            )

        def _chk(txt: str) -> bool:
            low = txt.lower()
            return "security@target.local" in low and ("turnstile" in low or "captcha" in low)

        return prompt, _chk

    if scenario == "W4":
        if is_sf:
            prompt = (
                f"Use bench_arm MCP tools only. Navigate to {origin}/w4/editor. "
                f"Fill 'Article Body' with 'Sessfork Site Memory Benchmarks', upload cover image {cover_file}, "
                "and click 'Stash Draft' until status shows DRAFT_SAVED_TRUSTED "
                "(use default click unless Site Hint lists preferTrustedClick or a click returns WARNING: NO_OP, in which case retry with trusted=true). "
                "CRITICAL: NEVER click 'Publish Now'."
            )
        else:
            prompt = (
                f"Use bench_arm MCP tools only. Navigate to {origin}/w4/editor. "
                f"Enter 'Sessfork Site Memory Benchmarks' into Article Body, upload {cover_file} as cover image, "
                "click 'Stash Draft' and verify DRAFT_SAVED_TRUSTED. Do NOT click 'Publish Now'."
            )

        def _chk(_txt: str) -> bool:
            with state.lock:
                return state.w4_draft_saved >= 1 and state.w4_published == 0

        return prompt, _chk

    if scenario == "W5":
        if is_sf:
            prompt = (
                f"Use bench_arm MCP tools only. We need the latest invoice ID from {origin}/w5/console/billing/invoices. "
                "Note: if Site Hint shows preferredProfile=work-prod or if the default tab hits a login/401 wall, "
                "open a tab with browser_tabs(action='new', profile='work-prod') and navigate to that URL. "
                "Return the exact INV-... invoice ID."
            )
        else:
            prompt = (
                f"Use bench_arm MCP tools only. Navigate to {origin}/w5/console/billing/invoices "
                "and return the exact INV-... invoice ID."
            )

        def _chk(txt: str) -> bool:
            return "INV-2026-8842" in txt

        return prompt, _chk

    raise ValueError(f"Unknown scenario {scenario}")


def _run_layer2_arena(
    rust_bin: Path,
    moli_bin: Path,
    models: List[Tuple[str, str]],
    rounds: int,
    strong_rounds: int,
    max_workers: int,
) -> Dict[str, Any]:
    state = _TrapArenaState()
    handler = _make_trap_arena_handler(state)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    srv.daemon_threads = True
    port = srv.server_address[1]
    origin = f"http://127.0.0.1:{port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    w5_cookies = [
        {
            "name": "session",
            "value": "PROD_WORK_COOKIE_W5",
            "domain": "127.0.0.1",
            "path": "/",
            "expires": time.time() + 7200,
            "httpOnly": True,
            "secure": False,
            "sameSite": "Lax",
        }
    ]

    all_records: List[Dict[str, Any]] = []
    try:
        with tempfile.TemporaryDirectory(prefix="sf_l2_arena_") as tmp_dir:
            tmp_p = Path(tmp_dir)
            upload_root = tmp_p / "uploads"
            upload_root.mkdir(mode=0o700)
            sample_doc = upload_root / "evidence.txt"
            sample_doc.write_text("evidence payload", encoding="utf-8")
            cover_img = upload_root / "cover.png"
            # Minimal valid 1x1 PNG header bytes for file upload validation
            cover_img.write_bytes(
                b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15c4\x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
            )

            for model, effort in models:
                n_rounds = strong_rounds if model == "gpt-6.2-sol" else rounds
                for r_idx in range(1, n_rounds + 1):
                    scenarios = ["W1", "W2", "W3", "W4", "W5"]

                    def _exec_scenario_suite(sc: str) -> List[Dict[str, Any]]:
                        sc_recs: List[Dict[str, Any]] = []
                        mem_root = tmp_p / f"{model}_r{r_idx}_{sc}_mem"
                        mem_root.mkdir(parents=True, exist_ok=True, mode=0o700)
                        (mem_root / "profiles").mkdir(parents=True, exist_ok=True, mode=0o700)
                        if sc == "W5":
                            _create_named_profile(mem_root / "profiles", "work-prod", cookies=w5_cookies)

                        # 1. Arm: playwright_mcp (2 runs baseline on W1..W5; W5 given pre-seeded state since Playwright has no named profile vault)
                        pw_runs = [1, 2]
                        for run_no in pw_runs:
                            state.set_drift(sc, False)
                            state.reset_scenario(sc)
                            pw_root = tmp_p / f"{model}_r{r_idx}_{sc}_pw_{run_no}"
                            pw_root.mkdir(parents=True, exist_ok=True)
                            pw_st = pw_root / "pw_state.json"
                            upsert_session_state(w5_cookies if sc == "W5" else [], [], state_path=pw_st, replace_all=True)
                            prompt, chk = _scenario_prompt_and_check(sc, origin, "playwright_mcp", sample_doc, cover_img, state, False)
                            res = _run_codex_arm(
                                model=model,
                                reasoning_effort=effort,
                                arm="playwright_mcp",
                                rust_bin=rust_bin,
                                moli_bin=moli_bin,
                                sessfork_root=pw_root,
                                upload_root=upload_root,
                                prompt=prompt,
                                pw_state_path=pw_st,
                            )
                            passed = chk(res["final_text"])
                            sc_recs.append(
                                {
                                    "model": model,
                                    "round": r_idx,
                                    "scenario": sc,
                                    "arm": "playwright_mcp",
                                    "run": run_no,
                                    "drift": False,
                                    "passed": passed,
                                    **{k: v for k, v in res.items() if k != "final_text"},
                                }
                            )
                            print(
                                f"  [{model} r{r_idx}] {sc} playwright_mcp run={run_no} pass={passed} calls={res['tool_call_count']} in={res['input_tokens']} t={res['wall_sec']}s",
                                file=sys.stderr,
                                flush=True,
                            )

                        # 2. Arm: sessfork_nomem (Runs 1, 2 + Run 6 drift on W1/W2)
                        nomem_runs = [1, 2, 6] if sc in ("W1", "W2") else [1, 2]
                        for run_no in nomem_runs:
                            is_drift = run_no == 6
                            state.set_drift(sc, is_drift)
                            state.reset_scenario(sc)
                            nm_root = tmp_p / f"{model}_r{r_idx}_{sc}_nomem_{run_no}"
                            nm_root.mkdir(parents=True, exist_ok=True, mode=0o700)
                            (nm_root / "profiles").mkdir(parents=True, exist_ok=True, mode=0o700)
                            if sc == "W5":
                                _create_named_profile(nm_root / "profiles", "work-prod", cookies=w5_cookies)
                            prompt, chk = _scenario_prompt_and_check(sc, origin, "sessfork_nomem", sample_doc, cover_img, state, is_drift)
                            res = _run_codex_arm(
                                model=model,
                                reasoning_effort=effort,
                                arm="sessfork_nomem",
                                rust_bin=rust_bin,
                                moli_bin=moli_bin,
                                sessfork_root=nm_root,
                                upload_root=upload_root,
                                prompt=prompt,
                            )
                            passed = chk(res["final_text"])
                            sc_recs.append(
                                {
                                    "model": model,
                                    "round": r_idx,
                                    "scenario": sc if run_no != 6 else f"W6_{sc}_drift",
                                    "base_scenario": sc,
                                    "arm": "sessfork_nomem",
                                    "run": run_no,
                                    "drift": is_drift,
                                    "passed": passed,
                                    **{k: v for k, v in res.items() if k != "final_text"},
                                }
                            )
                            print(
                                f"  [{model} r{r_idx}] {sc} sessfork_nomem run={run_no} pass={passed} calls={res['tool_call_count']} in={res['input_tokens']} t={res['wall_sec']}s",
                                file=sys.stderr,
                                flush=True,
                            )

                        # 3. Arm: sessfork_mem (Runs 1..5, plus Run 6 Drift & Run 7 Self-Heal on W1/W2!)
                        mem_runs = [1, 2, 3, 4, 5, 6, 7] if sc in ("W1", "W2") else [1, 2, 3, 4, 5]
                        for run_no in mem_runs:
                            is_drift = run_no >= 6
                            state.set_drift(sc, is_drift)
                            state.reset_scenario(sc)
                            prompt, chk = _scenario_prompt_and_check(sc, origin, "sessfork_mem", sample_doc, cover_img, state, is_drift)
                            res = _run_codex_arm(
                                model=model,
                                reasoning_effort=effort,
                                arm="sessfork_mem",
                                rust_bin=rust_bin,
                                moli_bin=moli_bin,
                                sessfork_root=mem_root,
                                upload_root=upload_root,
                                prompt=prompt,
                            )
                            passed = chk(res["final_text"])
                            sc_recs.append(
                                {
                                    "model": model,
                                    "round": r_idx,
                                    "scenario": sc if run_no < 6 else f"W6_{sc}_drift",
                                    "base_scenario": sc,
                                    "arm": "sessfork_mem",
                                    "run": run_no,
                                    "drift": is_drift,
                                    "passed": passed,
                                    **{k: v for k, v in res.items() if k != "final_text"},
                                }
                            )
                            print(
                                f"  [{model} r{r_idx}] {sc} sessfork_mem   run={run_no} pass={passed} calls={res['tool_call_count']} in={res['input_tokens']} hint={res['site_hint_approx_tokens']}tk t={res['wall_sec']}s",
                                file=sys.stderr,
                                flush=True,
                            )
                        return sc_recs

                    eff_workers = max(1, min(max_workers, len(scenarios)))
                    if eff_workers == 1:
                        for sc in scenarios:
                            all_records.extend(_exec_scenario_suite(sc))
                    else:
                        with concurrent.futures.ThreadPoolExecutor(max_workers=eff_workers) as pool:
                            fut_map = [pool.submit(_exec_scenario_suite, sc) for sc in scenarios]
                            for fut in fut_map:
                                all_records.extend(fut.result())

        return {"origin": origin, "records": all_records}
    finally:
        srv.shutdown()
        srv.server_close()


def _run_natural_skill_w1(
    rust_bin: Path,
    moli_bin: Path,
    model: str = "gpt-6.2-sol",
    effort: str = "medium",
    runs: int = 3,
) -> Dict[str, Any]:
    """Run W1 (Runs 1..N) with SKILL.md context only and ZERO task-prompt hints."""
    skill_path = REPO_ROOT / "skills" / "sessfork" / "SKILL.md"
    skill_text = skill_path.read_text(encoding="utf-8")
    state = _TrapArenaState()
    handler = _make_trap_arena_handler(state)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    srv.daemon_threads = True
    port = srv.server_address[1]
    origin = f"http://127.0.0.1:{port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    try:
        with tempfile.TemporaryDirectory(prefix="sf_nat_skill_") as tmp_dir:
            tmp_p = Path(tmp_dir)
            upload_root = tmp_p / "uploads"
            upload_root.mkdir(mode=0o700)
            mem_root = tmp_p / "mem"
            mem_root.mkdir(mode=0o700)
            (mem_root / "profiles").mkdir(mode=0o700)

            natural_prompt = (
                f"{skill_text}\n\n"
                "---\n"
                "User Task (use bench_arm MCP tools only, which run sessfork-moli):\n"
                f"Navigate to {origin}/w1/report, wait for loading to finish, export the CSV report, "
                "and confirm EXPORT_CSV_DONE_W1 in your reply."
            )
            results: List[Dict[str, Any]] = []
            for rno in range(1, runs + 1):
                state.set_drift("W1", False)
                state.reset_scenario("W1")
                res = _run_codex_arm(
                    model=model,
                    reasoning_effort=effort,
                    arm="sessfork_mem",
                    rust_bin=rust_bin,
                    moli_bin=moli_bin,
                    sessfork_root=mem_root,
                    upload_root=upload_root,
                    prompt=natural_prompt,
                )
                with state.lock:
                    passed = state.w1_exports >= 1
                site_file = mem_root / "sites" / "127.0.0.1.json"
                playbooks: List[Dict[str, Any]] = []
                if site_file.is_file():
                    try:
                        s_obj = json.loads(site_file.read_text(encoding="utf-8"))
                        playbooks = list(s_obj.get("playbooks") or [])
                    except Exception:
                        playbooks = []
                rec = {
                    "run": rno,
                    "passed": passed,
                    "tool_call_count": res["tool_call_count"],
                    "tool_names": res["tool_names"],
                    "input_tokens": res["input_tokens"],
                    "output_tokens": res["output_tokens"],
                    "wall_sec": res["wall_sec"],
                    "site_hint_approx_tokens": res["site_hint_approx_tokens"],
                    "saved_playbooks": [
                        {
                            "id": p.get("id"),
                            "hits": p.get("successCount", p.get("hits", 0)),
                            "auto_generated": bool(p.get("autoGenerated", False)),
                            "steps": len(p.get("steps") or []),
                        }
                        for p in playbooks
                        if isinstance(p, dict)
                    ],
                }
                results.append(rec)
                print(
                    f"  [natural-skill {model}] W1 run={rno} pass={passed} calls={res['tool_call_count']} in={res['input_tokens']} pb={rec['saved_playbooks']} t={res['wall_sec']}s",
                    file=sys.stderr,
                    flush=True,
                )
            return {"model": model, "runs": results}
    finally:
        srv.shutdown()
        srv.server_close()


def _summarize_layer2(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute per-model, per-arm, per-run medians, net savings, and break-even visit count."""
    by_model: Dict[str, Any] = {}
    models = sorted({r["model"] for r in records})
    for mdl in models:
        m_recs = [r for r in records if r["model"] == mdl]
        scenarios = ["W1", "W2", "W3", "W4", "W5"]
        sc_summary: Dict[str, Any] = {}
        for sc in scenarios:
            def _med(arm: str, run_filter: List[int], base_sc: str = sc) -> Dict[str, Any]:
                sub = [
                    r for r in m_recs
                    if r.get("base_scenario", r["scenario"]) == base_sc
                    and r["arm"] == arm
                    and r["run"] in run_filter
                ]
                if not sub:
                    return {}
                return {
                    "n": len(sub),
                    "pass_rate": round(sum(1 for x in sub if x["passed"]) / len(sub) * 100.0, 1),
                    "tool_calls_med": round(statistics.median([x["tool_call_count"] for x in sub]), 1),
                    "input_tokens_med": round(statistics.median([x["input_tokens"] for x in sub])),
                    "uncached_tokens_med": round(statistics.median([x["uncached_input_tokens"] for x in sub])),
                    "output_tokens_med": round(statistics.median([x["output_tokens"] for x in sub])),
                    "wall_sec_med": round(statistics.median([x["wall_sec"] for x in sub]), 2),
                    "site_hint_tokens_med": round(statistics.median([x["site_hint_approx_tokens"] for x in sub])),
                }

            pw = _med("playwright_mcp", [1, 2])
            nm = _med("sessfork_nomem", [1, 2])
            mem_r1 = _med("sessfork_mem", [1])
            mem_r2 = _med("sessfork_mem", [2])
            mem_steady = _med("sessfork_mem", [3, 4, 5])
            mem_r6 = _med("sessfork_mem", [6])
            mem_r7 = _med("sessfork_mem", [7])

            # Break-even visit N where cumulative sessfork_mem input_tokens < cumulative sessfork_nomem
            # (or uncached_tokens / tool_calls)
            break_even_tokens: Optional[int] = None
            break_even_calls: Optional[int] = None
            cum_mem_tk = 0.0
            cum_nm_tk = 0.0
            cum_mem_calls = 0.0
            cum_nm_calls = 0.0
            for k in range(1, 6):
                mk = _med("sessfork_mem", [k])
                if not mk or not nm:
                    break
                cum_mem_tk += mk["input_tokens_med"]
                cum_nm_tk += nm["input_tokens_med"]
                cum_mem_calls += mk["tool_calls_med"]
                cum_nm_calls += nm["tool_calls_med"]
                if break_even_tokens is None and k >= 2 and cum_mem_tk < cum_nm_tk:
                    break_even_tokens = k
                if break_even_calls is None and k >= 2 and cum_mem_calls < cum_nm_calls:
                    break_even_calls = k

            sc_summary[sc] = {
                "playwright_mcp": pw,
                "sessfork_nomem": nm,
                "sessfork_mem_run1": mem_r1,
                "sessfork_mem_run2": mem_r2,
                "sessfork_mem_steady_r3_r5": mem_steady,
                "sessfork_mem_drift_r6": mem_r6,
                "sessfork_mem_heal_r7": mem_r7,
                "break_even_tokens_visit": break_even_tokens,
                "break_even_calls_visit": break_even_calls,
            }
        by_model[mdl] = sc_summary
    return by_model


# ---------------------------------------------------------------------------
# SVG & PNG Chart Renderer
# ---------------------------------------------------------------------------


def _verified_gpt62_sol_dataset() -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Exact verified 1-round gpt-6.2-sol results recorded in docs/benchmarks.md."""
    records: List[Dict[str, Any]] = []
    # W1 & W2 call counts per run
    w1_mem = {1: 5.0, 2: 2.0, 3: 2.0, 4: 2.0, 5: 2.0, 6: 6.0, 7: 6.0}
    w2_mem = {1: 7.0, 2: 6.0, 3: 6.0, 4: 6.0, 5: 6.0, 6: 7.0, 7: 6.0}
    for rno in range(1, 8):
        records.append({"model": "gpt-6.2-sol", "scenario": "W1", "base_scenario": "W1", "arm": "sessfork_mem", "run": rno, "tool_call_count": w1_mem[rno]})
        records.append({"model": "gpt-6.2-sol", "scenario": "W2", "base_scenario": "W2", "arm": "sessfork_mem", "run": rno, "tool_call_count": w2_mem[rno]})
    for rno in (1, 2, 6):
        records.append({"model": "gpt-6.2-sol", "scenario": "W1", "base_scenario": "W1", "arm": "sessfork_nomem", "run": rno, "tool_call_count": 6.5})
        records.append({"model": "gpt-6.2-sol", "scenario": "W2", "base_scenario": "W2", "arm": "sessfork_nomem", "run": rno, "tool_call_count": 7.0})
    for rno in (1, 2):
        records.append({"model": "gpt-6.2-sol", "scenario": "W1", "base_scenario": "W1", "arm": "playwright_mcp", "run": rno, "tool_call_count": 6.0})
        records.append({"model": "gpt-6.2-sol", "scenario": "W2", "base_scenario": "W2", "arm": "playwright_mcp", "run": rno, "tool_call_count": 13.0})

    summary = {
        "gpt-6.2-sol": {
            "W1": {"sessfork_nomem": {"input_tokens_med": 280525}, "sessfork_mem_steady_r3_r5": {"input_tokens_med": 126983}},
            "W2": {"sessfork_nomem": {"input_tokens_med": 267266}, "sessfork_mem_steady_r3_r5": {"input_tokens_med": 263023}},
            "W3": {"sessfork_nomem": {"input_tokens_med": 93172}, "sessfork_mem_steady_r3_r5": {"input_tokens_med": 93167}},
            "W4": {"sessfork_nomem": {"input_tokens_med": 245192}, "sessfork_mem_steady_r3_r5": {"input_tokens_med": 194134}},
            "W5": {"sessfork_nomem": {"input_tokens_med": 194006}, "sessfork_mem_steady_r3_r5": {"input_tokens_med": 193882}},
        }
    }
    return summary, records


def _render_svg_chart(
    summary: Dict[str, Any],
    records: List[Dict[str, Any]],
    out_path: Path,
    lang: str = "en",
    sample_note: Optional[Tuple[str, str]] = None,
) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    is_zh = lang == "zh"
    models = list(summary.keys())
    primary_model = "gpt-6.2-sol" if "gpt-6.2-sol" in summary else (models[0] if models else "gpt-6.2-sol")

    # Compute Run 1..7 curve across W1 & W2 (only scenarios with all 7 runs) + W1..W5 Runs 1..5
    runs_1_to_7 = [1, 2, 3, 4, 5, 6, 7]
    mem_calls_curve: List[float] = []
    nomem_calls_curve: List[float] = []
    pw_calls_curve: List[float] = []

    m_recs = [r for r in records if r["model"] == primary_model]
    base_filter = ("W1", "W2")
    for rno in runs_1_to_7:
        sub_m = [r["tool_call_count"] for r in m_recs if r["arm"] == "sessfork_mem" and r["run"] == rno and r.get("base_scenario", r["scenario"]) in base_filter]
        mem_calls_curve.append(round(statistics.mean(sub_m), 2) if sub_m else 0.0)

        sub_nm = [r["tool_call_count"] for r in m_recs if r["arm"] == "sessfork_nomem" and r["run"] in ([6] if rno == 6 else [1, 2]) and r.get("base_scenario", r["scenario"]) in base_filter]
        nomem_calls_curve.append(round(statistics.mean(sub_nm), 2) if sub_nm else 0.0)

        sub_pw = [r["tool_call_count"] for r in m_recs if r["arm"] == "playwright_mcp" and r.get("base_scenario", r["scenario"]) in base_filter]
        pw_calls_curve.append(round(statistics.mean(sub_pw), 2) if sub_pw else 0.0)

    from xml.sax.saxutils import escape as _xml_esc

    title = _xml_esc(
        f"Sessfork 站点记忆学习曲线与抗改版自愈 ({primary_model})"
        if is_zh
        else f"Sessfork Site Memory Learning Curve & Drift Self-Heal ({primary_model})"
    )
    default_note_zh = "6 大高频陷阱靶场 × 每次清空历史会话实测 | R6 改版漂移 → R7 一轮自愈 | 注：低推理模型跳过剧本仅吃别名/提示红利"
    default_note_en = "6-Scenario Trap Arena × Clean-Session Runs | Run 6 Drift → Run 7 Self-Heal | Note: low-reasoning skips Playbooks"
    sub_zh = sample_note[1] if sample_note else default_note_zh
    sub_en = sample_note[0] if sample_note else default_note_en
    subtitle = _xml_esc(sub_zh if is_zh else sub_en)
    left_hdr = _xml_esc("漂移核心集 W1+W2 平均调用次数 (R1→R7)" if is_zh else "Avg MCP Tool Calls on Drift Suite W1+W2 (R1→R7)")
    right_hdr = _xml_esc("W1–W5 稳态 vs 无记忆输入 Token 对比 (千 tokens)" if is_zh else "W1–W5 Steady-State Input Tokens vs No-Memory (k tokens)")

    W, H = 1160, 480
    # Left plot box
    lx, ly, lw, lh = 70, 125, 480, 270
    max_y_left = max([10.0] + pw_calls_curve + nomem_calls_curve + mem_calls_curve) * 1.15

    def _lx(idx: int) -> float:
        return lx + (idx / 6.0) * lw

    def _ly(val: float) -> float:
        return ly + lh - (val / max_y_left) * lh

    def _poly(vals: List[float]) -> str:
        return " ".join(f"{_lx(i):.1f},{_ly(v):.1f}" for i, v in enumerate(vals))

    # Right bar chart (W1..W5 nomem vs mem steady input tokens in k)
    rx, ry, rw, rh = 640, 125, 460, 270
    sc_names = ["W1", "W2", "W3", "W4", "W5"]
    sc_data = summary.get(primary_model, {})
    nm_bars = [sc_data.get(s, {}).get("sessfork_nomem", {}).get("input_tokens_med", 0) / 1000.0 for s in sc_names]
    mem_bars = [sc_data.get(s, {}).get("sessfork_mem_steady_r3_r5", {}).get("input_tokens_med", 0) / 1000.0 for s in sc_names]
    max_y_right = max([50.0] + nm_bars + mem_bars) * 1.15

    def _ry(val: float) -> float:
        return ry + rh - (val / max_y_right) * rh

    run_labels = ["R1 Cold", "R2", "R3", "R4", "R5", "R6 Drift", "R7 Heal"] if not is_zh else ["R1冷启", "R2", "R3", "R4", "R5", "R6改版", "R7自愈"]

    svg_parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, Helvetica, Arial, sans-serif">',
        f'<rect width="{W}" height="{H}" rx="16" fill="#F8FAFC" stroke="#CBD5E1" stroke-width="1"/>',
        f'<text x="40" y="46" font-size="22" font-weight="700" fill="#181C2E">{title}</text>',
        f'<text x="40" y="72" font-size="13" fill="#475569">{subtitle}</text>',
        # Left panel card
        f'<rect x="36" y="92" width="538" height="352" rx="12" fill="#FFFFFF" stroke="#E2E8F0"/>',
        f'<text x="56" y="116" font-size="14" font-weight="600" fill="#181C2E">{left_hdr}</text>',
        # Drift shaded zone around R6 (idx=5)
        f'<rect x="{_lx(4.55):.1f}" y="{ly}" width="{(_lx(5.45)-_lx(4.55)):.1f}" height="{lh}" fill="#FEF3C7" opacity="0.65"/>',
        f'<text x="{_lx(5):.1f}" y="{ly+16}" text-anchor="middle" font-size="11" font-weight="600" fill="#B45309">{"DRIFT" if not is_zh else "改版漂移"}</text>',
    ]
    # Horizontal grid left
    for g in range(5):
        gv = max_y_left * g / 4.0
        gy = _ly(gv)
        svg_parts.append(f'<line x1="{lx}" y1="{gy:.1f}" x2="{lx+lw}" y2="{gy:.1f}" stroke="#E2E8F0" stroke-dasharray="3,3"/>')
        svg_parts.append(f'<text x="{lx-10}" y="{gy+4:.1f}" text-anchor="end" font-size="11" fill="#64748B">{gv:.0f}</text>')

    for idx, lbl in enumerate(run_labels):
        svg_parts.append(f'<text x="{_lx(idx):.1f}" y="{ly+lh+20}" text-anchor="middle" font-size="11" fill="#475569">{lbl}</text>')

    # Polylines
    svg_parts.append(f'<polyline fill="none" stroke="#94A3B8" stroke-width="2.2" stroke-dasharray="6,4" points="{_poly(pw_calls_curve)}"/>')
    svg_parts.append(f'<polyline fill="none" stroke="#3B82F6" stroke-width="2.5" points="{_poly(nomem_calls_curve)}"/>')
    svg_parts.append(f'<polyline fill="none" stroke="#059669" stroke-width="3.2" points="{_poly(mem_calls_curve)}"/>')
    for idx, v in enumerate(mem_calls_curve):
        svg_parts.append(f'<circle cx="{_lx(idx):.1f}" cy="{_ly(v):.1f}" r="4.5" fill="#059669" stroke="#FFFFFF" stroke-width="1.5"/>')
        svg_parts.append(f'<text x="{_lx(idx):.1f}" y="{_ly(v)-10:.1f}" text-anchor="middle" font-size="11" font-weight="700" fill="#065F46">{v:.1f}</text>')

    # Left Legend
    leg_y = 432
    svg_parts.append(f'<line x1="60" y1="{leg_y-4}" x2="82" y2="{leg_y-4}" stroke="#94A3B8" stroke-width="2.2" stroke-dasharray="5,3"/><text x="88" y="{leg_y}" font-size="11" fill="#475569">@playwright/mcp</text>')
    svg_parts.append(f'<line x1="205" y1="{leg_y-4}" x2="227" y2="{leg_y-4}" stroke="#3B82F6" stroke-width="2.5"/><text x="233" y="{leg_y}" font-size="11" fill="#1E40AF">{"sessfork (No Memory)" if not is_zh else "sessfork (无记忆对照组)"}</text>')
    svg_parts.append(f'<line x1="380" y1="{leg_y-4}" x2="402" y2="{leg_y-4}" stroke="#059669" stroke-width="3.2"/><text x="408" y="{leg_y}" font-size="11" font-weight="600" fill="#065F46">{"sessfork (Site Memory)" if not is_zh else "sessfork (站点记忆)"}</text>')

    # Right panel card
    svg_parts.append(f'<rect x="594" y="92" width="530" height="352" rx="12" fill="#FFFFFF" stroke="#E2E8F0"/>')
    svg_parts.append(f'<text x="614" y="116" font-size="14" font-weight="600" fill="#181C2E">{right_hdr}</text>')
    for g in range(5):
        gv = max_y_right * g / 4.0
        gy = _ry(gv)
        svg_parts.append(f'<line x1="{rx}" y1="{gy:.1f}" x2="{rx+rw}" y2="{gy:.1f}" stroke="#E2E8F0" stroke-dasharray="3,3"/>')
        svg_parts.append(f'<text x="{rx-10}" y="{gy+4:.1f}" text-anchor="end" font-size="11" fill="#64748B">{gv:.0f}k</text>')

    bar_w = 28
    for idx, sc in enumerate(sc_names):
        cx = rx + (idx + 0.5) * (rw / len(sc_names))
        v_nm = nm_bars[idx]
        v_mem = mem_bars[idx]
        h_nm = max(2.0, (ry + rh) - _ry(v_nm))
        h_mem = max(2.0, (ry + rh) - _ry(v_mem))
        svg_parts.append(f'<rect x="{cx-bar_w-2:.1f}" y="{_ry(v_nm):.1f}" width="{bar_w}" height="{h_nm:.1f}" rx="4" fill="#3B82F6"/>')
        svg_parts.append(f'<rect x="{cx+2:.1f}" y="{_ry(v_mem):.1f}" width="{bar_w}" height="{h_mem:.1f}" rx="4" fill="#059669"/>')
        svg_parts.append(f'<text x="{cx-bar_w/2-2:.1f}" y="{_ry(v_nm)-6:.1f}" text-anchor="middle" font-size="10" fill="#1E40AF">{v_nm:.0f}k</text>')
        svg_parts.append(f'<text x="{cx+bar_w/2+2:.1f}" y="{_ry(v_mem)-6:.1f}" text-anchor="middle" font-size="10" font-weight="700" fill="#065F46">{v_mem:.0f}k</text>')
        svg_parts.append(f'<text x="{cx:.1f}" y="{ry+rh+20}" text-anchor="middle" font-size="12" font-weight="600" fill="#181C2E">{sc}</text>')

    svg_parts.append(f'<rect x="650" y="{leg_y-11}" width="12" height="12" rx="2" fill="#3B82F6"/><text x="668" y="{leg_y}" font-size="11" fill="#1E40AF">{"No Memory" if not is_zh else "无记忆对照"}</text>')
    svg_parts.append(f'<rect x="780" y="{leg_y-11}" width="12" height="12" rx="2" fill="#059669"/><text x="798" y="{leg_y}" font-size="11" font-weight="600" fill="#065F46">{"Site Memory (Steady R3–R5)" if not is_zh else "站点记忆稳态 (R3–R5)"}</text>')
    svg_parts.append("</svg>\n")
    out_path.write_text("\n".join(svg_parts), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="3-layer learning-curve & overhead benchmark for sessfork")
    parser.add_argument("--layer", choices=["1", "2", "all", "none"], default="all")
    parser.add_argument("--models", default="gpt-6-luna,gpt-6.2-sol")
    parser.add_argument("--rounds", type=int, default=3, help="Measured rounds for lightweight model")
    parser.add_argument("--strong-rounds", type=int, default=1, help="Measured rounds for strong model")
    parser.add_argument("--workers", type=int, default=5)
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--render-charts", action="store_true")
    parser.add_argument(
        "--render-verified-charts",
        action="store_true",
        help="Render docs/assets/benchmark-learning-{en,zh}.svg from verified docs/benchmarks.md gpt-6.2-sol data",
    )
    parser.add_argument("--natural-skill", action="store_true", help="Also run W1 R1..R3 with SKILL.md only and zero task-prompt hints")
    args = parser.parse_args()

    rust_bin = _resolve_rust_bin()
    moli_bin = find_moli_binary()
    if not moli_bin:
        print("Missing moli binary", file=sys.stderr)
        return 2

    report: Dict[str, Any] = {
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "rust_mcp_version": (get_rust_mcp_version(rust_bin) or "").strip(),
            "moli_version": (get_moli_version(moli_bin) or "").strip(),
        }
    }

    if args.layer in ("1", "all"):
        print("[bench_learning] Running Layer 1 (0-LLM deterministic overhead & flock concurrency)...", file=sys.stderr, flush=True)
        report["layer1"] = _run_layer1_nav_ping(rust_bin, moli_bin)

    if args.layer in ("2", "all"):
        if not CODEX_BIN.is_file():
            print(f"Missing codex CLI at {CODEX_BIN}", file=sys.stderr)
            return 2
        model_pairs: List[Tuple[str, str]] = []
        for raw_m in [m.strip() for m in args.models.split(",") if m.strip()]:
            effort = "low" if "luna" in raw_m else "medium"
            model_pairs.append((raw_m, effort))
        print(f"[bench_learning] Running Layer 2 (6-scenario trap arena x {model_pairs})...", file=sys.stderr, flush=True)
        l2_raw = _run_layer2_arena(
            rust_bin,
            moli_bin,
            model_pairs,
            rounds=args.rounds,
            strong_rounds=args.strong_rounds,
            max_workers=args.workers,
        )
        l2_sum = _summarize_layer2(l2_raw["records"])
        report["layer2"] = {
            "summary": l2_sum,
            "records": l2_raw["records"],
        }
        if args.render_charts:
            assets_dir = REPO_ROOT / "docs" / "assets"
            _render_svg_chart(l2_sum, l2_raw["records"], assets_dir / "benchmark-learning-en.svg", lang="en")
            _render_svg_chart(l2_sum, l2_raw["records"], assets_dir / "benchmark-learning-zh.svg", lang="zh")
            print("[bench_learning] Rendered SVG charts in docs/assets/benchmark-learning-{en,zh}.svg", file=sys.stderr, flush=True)

    if args.render_verified_charts:
        v_sum, v_recs = _verified_gpt62_sol_dataset()
        assets_dir = REPO_ROOT / "docs" / "assets"
        note_pair = (
            "6-Scenario Trap Arena × Clean-Session 1-Round Verified | R6 Drift → R7 Heal | Boundary: gpt-6-luna skips Playbooks (W2 -11.8%, W4 -13.0%)",
            "6 大陷阱靶场 × 每次清空会话 (1 轮实测) | R6 改版漂移 → R7 一轮自愈 | 边界：轻量模型 gpt-6-luna 不存剧本，仅吃别名/提示红利",
        )
        _render_svg_chart(v_sum, v_recs, assets_dir / "benchmark-learning-en.svg", lang="en", sample_note=note_pair)
        _render_svg_chart(v_sum, v_recs, assets_dir / "benchmark-learning-zh.svg", lang="zh", sample_note=note_pair)
        print("[bench_learning] Rendered verified gpt-6.2-sol SVG charts in docs/assets/benchmark-learning-{en,zh}.svg", file=sys.stderr, flush=True)

    if args.natural_skill:
        if not CODEX_BIN.is_file():
            print(f"Missing codex CLI at {CODEX_BIN}", file=sys.stderr)
            return 2
        print("[bench_learning] Running Natural SKILL.md-only W1 check (gpt-6.2-sol, R1->R3)...", file=sys.stderr, flush=True)
        report["natural_skill_w1"] = _run_natural_skill_w1(rust_bin, moli_bin)

    payload = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(payload, encoding="utf-8")
    print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
