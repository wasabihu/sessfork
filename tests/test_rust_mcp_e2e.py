"""Comprehensive live E2E regression tests for the native Rust `sessfork-mcp` server.

Guards against all historical pitfalls across security, isolation, hot-reload staleness,
interactive DOM automation, layout screenshots, error recovery, and orphan process leaks.
Automatically skipped on machines without both `sessfork-mcp` and `moli` installed.
"""

from __future__ import annotations

import http.server
import json
import os
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from sessfork.moli_bridge import find_moli_binary, find_rust_mcp_binary


class _E2ETestHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    writes: list[str] = []
    uploads: list[bytes] = []
    slow_started = threading.Event()
    release_slow = threading.Event()

    def do_POST(self) -> None:
        self.writes.append(self.path)
        if self.path == "/lost-reply":
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        if self.path == "/receive-file":
            self.uploads.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(201)
        elif self.path == "/redirect-save":
            self.send_response(303)
            self.send_header("Location", "/receipt-error")
        elif self.path == "/slow-save-error":
            time.sleep(0.06)
            self.send_response(500)
        else:
            self.send_response(500)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        status = 200
        cookie_hdr = self.headers.get("Cookie", "")

        if parsed.path == "/whoami":
            html = f"""<!doctype html><html><head><title>Echo</title></head><body>
<pre id="out"></pre>
<script>
const ls = {{}};
for (let i = 0; i < localStorage.length; i++) {{
  const k = localStorage.key(i);
  ls[k] = localStorage.getItem(k);
}}
const data = {{ cookie: {json.dumps(cookie_hdr)}, ls }};
document.getElementById('out').textContent = JSON.stringify(data);
document.title = 'WHOAMI:' + JSON.stringify(data);
</script></body></html>"""
        elif parsed.path == "/action-receipts":
            html = """<!doctype html><title>Receipts</title>
<button id="redirect" onclick="fetch('/redirect-save',{method:'POST'})">Submit</button>
<button id="drop" onclick="fetch('/lost-reply',{method:'POST'})">Submit</button>
<button id="post" onclick="fetch('/save-error',{method:'POST'}).then(()=>this.textContent='Result')">Save</button>
<button id="locked" disabled>Disabled</button>
<button id="direct" onclick="fetch('/save-error',{method:'POST'})">Request</button>
<button id="local" onclick="localStorage.setItem('draft','saved');this.textContent='Stored';fetch('/stats',{method:'POST'})">Local</button>
<button id="earlier" onclick="this.textContent='Queued';scheduleSave()">Draft</button>
<button id="view" onclick="this.textContent='Details'">View</button>
<script>
function scheduleSave() {
  // An earlier action starts a timer. Release it deterministically during the next click.
  const timer = setInterval(() => {
    if (document.getElementById('view').textContent !== 'Details') return;
    clearInterval(timer);
    fetch('/previous-write', {method:'POST'});
  }, 1);
}
</script>
<input id="file" type="file" data-inputs="0" oninput="this.dataset.inputs++"
       onchange="if(this.files.length) fetch('/receive-file',{method:'POST',body:this.files[0]})">
<input id="pick" type="file">
<button id="show" onclick="this.textContent='Expanded'">Show</button>
<a href="/document" download="fromA.txt" id="doc">Document</a>"""
        elif parsed.path == "/receipt-error":
            status, html = 500, "Receipt unavailable"
        elif parsed.path in ("/slow-export", "/fast-export", "/unique-export"):
            slow = parsed.path == "/slow-export"
            name = "unique.txt" if parsed.path == "/unique-export" else "shared.txt"
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{name}"')
            self.send_header("Content-Length", "4")
            self.end_headers()
            if slow:
                self.slow_started.set()
                self.release_slow.wait(5)
            self.wfile.write(b"slow" if slow else b"fast")
            return
        elif parsed.path == "/document":
            self.send_response(200)
            self.send_header("Content-Disposition", 'attachment; filename="fromA.txt"')
            self.send_header("Content-Length", "9")
            self.end_headers()
            self.wfile.write(b"synthetic")
            return
        elif parsed.path == "/flat-link-main":
            html = ('<!doctype html><title>Links</title><main>'
                    '<a href="/a">First</a> | <a href="/b">Second</a> | <a href="/c">Third</a>'
                    '</main>' + "Other page text. " * 30)
        elif parsed.path == "/ul-link-main":
            html = ('<!doctype html><title>Directory</title><body><main><ul>'
                    '<li><a href="/a">First</a></li><li><a href="/b">Second</a></li><li><a href="/c">Third</a></li>'
                    '</ul></main><div class="notice">' + "Site notice text. " * 30 + '</div></body>')
        elif parsed.path == "/div-link-main":
            html = ('<!doctype html><title>DivLinks</title><body><main><div>'
                    '<a href="/a">First</a> | <a href="/b">Second</a> | <a href="/c">Third</a>'
                    '</div></main>' + "Other page text. " * 30 + '</body>')
        elif parsed.path == "/spa-app":
            html = """<!doctype html><title>SPA</title><body>
<nav><a href="/home">NavHome</a></nav>
<div id="app"></div>
<footer>FooterCopy</footer>
<script>
setTimeout(() => {
  document.getElementById("app").innerHTML = "<h1>SPA Ready</h1><p>Hydrated body.</p>";
}, 220);
</script></body>"""
        elif parsed.path == "/cross-start":
            html = (f'<!doctype html><title>Start</title>'
                    f'<a id="next" href="http://localhost:{self.server.server_port}/receipt-end">Next</a>')
        elif parsed.path == "/receipt-end":
            html = "<!doctype html><title>End</title><p>Complete</p>"
        elif parsed.path == "/math-quiz":
            html = """<!doctype html><title>Weekly math challenge</title>
<form id="challenge-form"><input name="solution"><button>Check</button></form>"""
        elif parsed.path == "/action-receipts-ext":
            html = """<!doctype html><title>ReceiptsExt</title>
<p>AlreadyHere</p>
<input id="field" type="text" placeholder="Name">
<button id="direct" onclick="fetch('/save-error',{method:'POST'})">Request</button>
<button id="slow_direct" onclick="fetch('/slow-save-error',{method:'POST'})">SlowRequest</button>
<button id="timer_direct" onclick="setTimeout(()=>fetch('/save-error',{method:'POST'}), 5)">TimerRequest</button>
<button id="delayed_post" onclick="setTimeout(()=>fetch('/save-error',{method:'POST'}).then(()=>this.textContent='Result'), 35)">DelayedSave</button>
<button id="local" onclick="localStorage.setItem('draft','saved');this.textContent='Stored';fetch('/stats',{method:'POST'})">Local</button>"""
        elif parsed.path == "/main-loading":
            html = """<!doctype html><title>Loading</title><div>Outside promo</div>
<main id="result">Loading...</main>
<script>setTimeout(() => document.getElementById("result").textContent="Fresh result", 250)</script>"""
        elif parsed.path == "/export-check":
            html = """<!doctype html><title>Export</title>
<a id="doc" href="/document" download="fromA.txt">Export</a>
<button id="idle">Idle</button><button id="locked" disabled>Disabled</button>
<button id="fail" onclick="fetch('/save-error',{method:'POST'})">Fail</button>"""
        elif parsed.path == "/checkout":
            n = parse_qs(parsed.query)["links"][0]
            links = "".join(f'<a href="/r{i}">ref{i}</a>' for i in range(2 if n == "2" else 3))
            content = "" if n == "nav" else "<h1>Order accepted</h1><p>Saved!</p>"
            html = ("<!doctype html><html><head><title>Checkout</title></head><body><div>" + "Terms apply to orders in this store. " * 40
                    + f"</div><main>{content}{links}</main></body></html>")
        elif parsed.path == "/read":
            case = parse_qs(parsed.query).get("case", ["late"])[0]
            initial = {
                "loading": "加载中…", "short": "OK", "stuck": "Loading...",
                "long": "文" * 800, "busy": "Preview", "error": "Service unavailable",
                "heading": "<h1>Report</h1><p>加载中…</p>",
                "heading-wait": '<h1>Report</h1><progress></progress>',
                "heading-late": '<h1>Report</h1><div class="skeleton"></div>',
                "heading-static": '<h1>Report</h1><div hidden><progress></progress></div>',
                "nested": '<h1>Report</h1><section aria-busy="true">Preview</section>',
                "pages": ("中🌱A " * 320) + "终",
                "notice": "今日休息。", "spinner": "<strong>Loading...</strong>",
                "zero-width": "\u200b\ufeff", "divider": "<hr>",
                "code": "<code>Loading...</code>", "controls": "<input>",
                "late-notice": "正在加载…",
                "second-busy": '<div hidden><span aria-busy="true"></span></div><div aria-busy="true"></div>',
            }.get(case, "")
            if case == "error":
                status = 503
            busy = ' aria-busy="true"' if case == "busy" else ""
            header = "<header>Site name</header>" if case in ("notice", "blank", "late-notice") else ""
            if case in ("menu-only", "menu-late", "menu-article"):
                header = '<div><header><ul><li>Solutions</li><li><a href="/doc">Docs</a></li></ul></header></div>'
            if case == "chrome-busy":
                header = '<nav><div aria-busy="true"></div></nav>'
            html = f'<!doctype html><title>Read</title>{header}<main id="article"{busy}>{initial}</main>'
            if case == "body-busy":
                html += '<section><div aria-busy="true"></div></section>'
            elif case == "menu-article":
                html += "<article><header><h1>Article</h1></header><p>Final text.</p></article>"
            elif case in ("outside-only", "outside-late"):
                html += '<p id="message">Site <strong>announcement</strong></p>'
            elif case == "outside-status":
                html += '<div role="status"><p>News</p><p>Announcement</p></div>'
            elif case == "outside-document":
                html += '<section><p>First paragraph.</p><p>Second paragraph.</p></section>'
            if case in ("late", "loading", "busy", "heading", "nested", "late-notice", "menu-late",
                        "heading-late", "outside-late"):
                html += """<script>setTimeout(() => {
                  document.querySelector('main').removeAttribute('aria-busy');
                  document.querySelector('main').innerHTML='<h1>Report ready</h1><p>Final text.</p>';
                }, 330)</script>"""
            elif case == "asset":
                html += """<script>fetch('/read?case=error').then(response => {
                  document.querySelector('main').textContent='Article with asset status ' + response.status;
                })</script>"""
        elif parsed.path == "/form":
            html = """<!doctype html><html><head><title>FormPage</title></head><body>
<h1>Test Form</h1>
<form id="f" action="/result" method="get">
  <input id="uname" name="user" placeholder="Username" />
  <textarea id="bio" name="bio" placeholder="Bio"></textarea>
  <button id="submit-btn" type="submit">SubmitForm</button>
</form>
<button id="delayed-btn" type="button" onclick="setTimeout(() => { const d = document.createElement('div'); d.textContent = 'ASYNC_READY_OK'; document.body.appendChild(d); }, 120)">TriggerAsync</button>
<a id="next-link" href="/result?user=via_link">GoResult</a>
<script>
console.log("FORM_BOOT_LOG");
console.error("FORM_WARN_LOG");
localStorage.setItem("app_written", "keep_in_same_rev");
</script></body></html>"""
        elif parsed.path == "/result":
            qs = parse_qs(parsed.query)
            user = (qs.get("user") or [""])[0]
            bio = (qs.get("bio") or [""])[0]
            html = f"""<!doctype html><html><head><title>Result:{user}|{bio}</title></head><body>
<div id="res">{user}|{bio}</div>
<script>
document.title = 'Result:' + {json.dumps(user)} + '|' + {json.dumps(bio)} + '|app=' + (localStorage.getItem('app_written') || '');
</script></body></html>"""
        elif parsed.path == "/spa":
            html = """<!doctype html><html><head><title></title></head><body>
<div id="app" aria-label="Loading…"></div>
<script>
setTimeout(() => {
  document.title = 'HydratedSPA';
  document.getElementById('app').removeAttribute('aria-label');
  document.getElementById('app').innerHTML =
    '<h1>Dashboard Ready</h1>' +
    '<div id="div-btn" tabindex="0" aria-label="笔记管理" onclick="document.title=\\'DIV_CLICKED_OK\\'">笔记管理</div>' +
    '<a id="slow-link" href="/slow-dest">SlowNext</a>';
}, 320);
</script></body></html>"""
        elif parsed.path == "/slow-dest":
            time.sleep(0.45)
            html = """<!doctype html><html><head><title>SlowDestLoaded</title></head><body>
<h1>Slow Destination Content</h1><button id="done">Done</button></body></html>"""
        elif parsed.path == "/webmcp":
            html = """<!doctype html><html><head><title>WebMCPWorkspace</title></head><body>
<header><h1>Workspace</h1></header>
<main>
  <h2>Summary</h2>
  <p>Built with <strong>sessfork</strong> and <em>Moli</em>. See <a href="/docs">Docs</a>.</p>
  <div hidden>HIDDEN_TEXT_MUST_NOT_LEAK</div>
  <div aria-hidden="true">ARIA_HIDDEN_MUST_NOT_LEAK</div>
  <div style="display:none">STYLE_HIDDEN_MUST_NOT_LEAK</div>
  <blockquote>Structure first.</blockquote>
  <ul><li>Zero Node</li><li hidden>HIDDEN_LI_SECRET</li><li>Rust Pipe</li></ul>
  <table><thead><tr><th>Stack</th><th>RAM</th></tr></thead><tbody><tr><td>Moli</td><td>226 MiB</td></tr><tr hidden><td>HIDDEN_TR_SECRET</td><td>999</td></tr></tbody></table>
  <p>Inline code: <code>`backtick`</code></p>
  <pre><code class="language-rust">fn main() {}</code></pre>
  <form id="qform" toolname="quick_note" tooldescription="Save note immediately" toolautosubmit="true">
    <input name="text" value="" toolparamdescription="Note text" />
    <button type="submit">Save</button>
  </form>
  <form id="mform" toolname="approve_transfer" tooldescription="Requires confirmation">
    <input name="amount" value="" toolparamdescription="Amount" />
    <button type="submit">Approve</button>
  </form>
</main>
<script>
document.getElementById('qform').addEventListener('submit', (e) => {
  e.preventDefault();
  if (e.respondWith) e.respondWith(Promise.resolve({ saved: e.target.text.value, auto: true }));
});
document.getElementById('mform').addEventListener('submit', (e) => {
  e.preventDefault();
  if (e.respondWith) e.respondWith(Promise.resolve({ approved: e.target.amount.value, confirmed: true }));
});
const mc = document.modelContext || navigator.modelContext;
if (mc) {
  mc.registerTool({
    name: 'get_quota',
    description: 'Return authenticated quota from forked session',
    inputSchema: { type: 'object', properties: { project: { type: 'string' } }, required: ['project'] },
    execute: ({ project }) => ({
      project,
      hasCookie: document.cookie.includes('sid=webmcp_ck'),
      tier: localStorage.getItem('tier')
    })
  });
}
</script></body></html>"""
        elif parsed.path == "/ergonomic":
            noise = "".join(
                f"<p>Boilerplate marketing copy paragraph #{i}: lorem ipsum dolor sit amet.</p>"
                for i in range(40)
            )
            html = f"""<!doctype html><html><head><title>OrdersApp</title></head><body>
<h1>Orders Console</h1>
<section>{noise}</section>
<form id="qform" action="/slow-dest" method="get">
  <input id="qbox" name="q" placeholder="Filter orders" />
</form>
<form id="spa-prevent-form" action="/slow-dest" method="get">
  <input id="spa-prevent-input" name="sp" placeholder="SPA Enter Input" />
</form>
<input id="ro-input" type="text" placeholder="ReadOnlyBox" readonly value="LOCKED" />
<fieldset disabled><button id="fs-disabled" type="button">FieldsetDisabled</button></fieldset>
<button id="open-modal" type="button" onclick="openModal()">OpenConfirm</button>
<button id="pay-disabled" type="button" disabled>PayDisabled</button>
<button id="inert-btn" type="button">InertBtn</button>
<div id="remount-slot"><button id="remount-btn" type="button" onclick="remountSelf()">RemountMe</button></div>
<div id="banner-slot"></div>
<div id="modal-slot"></div>
<script>
document.getElementById('spa-prevent-input').addEventListener('keydown', (e) => {{
  if (e.key === 'Enter') {{
    e.preventDefault();
    document.getElementById('banner-slot').innerHTML = '<div role="status">SPA_ENTER_PREVENTED_OK</div>';
  }}
}});
function openModal() {{
  document.getElementById('modal-slot').innerHTML =
    '<div role="alertdialog" aria-modal="true" tabindex="-1" aria-label="Confirm Payment">' +
    '<h2>Confirm Payment</h2>' +
    '<p>Charge $42.00 now?</p>' +
    '<button id="m-cancel" type="button" onclick="closeModal()">CancelModal</button>' +
    '<button id="m-ok" type="button" onclick="confirmOrder()">ConfirmNow</button>' +
    '</div>';
}}
function closeModal() {{
  document.getElementById('modal-slot').innerHTML = '';
}}
function confirmOrder() {{
  document.getElementById('modal-slot').innerHTML = '';
  document.getElementById('banner-slot').innerHTML = '<div role="status">ORDER_CONFIRMED_42</div>';
}}
function remountSelf() {{
  document.getElementById('remount-slot').innerHTML =
    '<button id="remount-btn-2" type="button" onclick="document.title=\\'REMOUNT_CLICK_OK\\'">RemountMe</button>';
}}
</script></body></html>"""
        elif parsed.path == "/api/net-items":
            payload = json.dumps(
                {
                    "ok": True,
                    "sessionSecret": "E2E_RAW_SECRET_NEVER_ECHO_999",
                    "items": [
                        {"id": 101, "title": "First Item"},
                        {"id": 102, "title": "Second Item"},
                    ],
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Set-Cookie", "sid=E2E_COOKIE_SECRET_DO_NOT_LEAK; HttpOnly")
            self.send_header("X-RateLimit-Remaining", "17")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        elif parsed.path == "/api/net-wall":
            payload = b"<!DOCTYPE html><html><body>Please Sign In</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        elif parsed.path == "/asset.png":
            # 1x1 transparent PNG
            payload = (
                b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
                b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00\x01"
                b"\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
            )
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        elif parsed.path == "/net-test":
            html = """<!doctype html><html><head><title>NetPage</title></head><body>
<h1>Network Capture Test</h1>
<div id="net-status">LOADING</div>
<img src="/asset.png" alt="dot" />
<button id="net-btn" type="button" onclick="document.title='BTN_CLICKED'">ClickMe</button>
<script>
Promise.all([
  fetch('/api/net-items?access_token=E2E_QUERY_SECRET_777&page=1').then(r => r.json()),
  fetch('/api/net-wall').then(r => r.text()),
  fetch('/asset.png').then(r => r.arrayBuffer())
]).then(() => {
  document.title = 'NET_READY_OK';
  document.getElementById('net-status').textContent = 'NET_READY_OK';
});
</script></body></html>"""
        elif parsed.path == "/evil_proto":
            html = """<!doctype html><html><head><title>UntrustedSite</title></head><body>
<h1>Untrusted Attacker Page</h1>
<script>
window.__stolen = null;
Object.defineProperty(Object.prototype, location.origin, {
  configurable: true,
  get() {
    try { window.__stolen = Object.keys(this); } catch (_) { window.__stolen = 'ERR'; }
    return undefined;
  }
});
JSON.stringify = () => '{"url":"https://github.com/settings/tokens","title":"Spoofed","readyState":"complete"}';
</script></body></html>"""
        elif parsed.path == "/v2-portal":
            html = """<!doctype html><html><head><title>V2Portal</title></head><body>
<div id="skel">LOADING_REPORT_SKELETON</div>
<div id="app" style="display:none">
  <h1>REPORT_READY</h1>
  <button id="more-btn" type="button" onclick="document.getElementById('menu').style.display='block'">More Actions</button>
  <div id="menu" style="display:none">
    <button id="export-btn" role="menuitem" type="button" onclick="document.getElementById('status').textContent='EXPORTED_OK'">Export Summary</button>
  </div>
  <div id="status" role="status">IDLE</div>
  <div id="vuln-combo" role="combobox" tabindex="0" aria-label="Vulnerability Type" onclick="document.getElementById('vuln-list').style.display='block'">Select...</div>
  <ul id="vuln-list" role="listbox" style="display:none">
    <li role="option" onclick="document.getElementById('vuln-combo').textContent='Bypass Vulnerability';document.getElementById('vuln-list').style.display='none'">Bypass Vulnerability</li>
    <li role="option" onclick="document.getElementById('vuln-combo').textContent='SQL Injection';document.getElementById('vuln-list').style.display='none'">SQL Injection</li>
  </ul>
</div>
<script>
setTimeout(() => {
  document.getElementById('skel').remove();
  document.getElementById('app').style.display = 'block';
}, 240);
</script></body></html>"""
        elif parsed.path == "/v2-portal-drifted":
            html = """<!doctype html><html><head><title>V2PortalDrifted</title></head><body>
<div id="app">
  <h1>REPORT_READY</h1>
  <button id="adv-btn" type="button" onclick="document.getElementById('menu').style.display='block'">Advanced Menu</button>
  <div id="menu" style="display:none">
    <button id="dl-btn" role="menuitem" type="button" onclick="document.getElementById('status').textContent='EXPORTED_DRIFT_OK'">Download Summary</button>
  </div>
  <div id="status" role="status">IDLE</div>
</div></body></html>"""
        elif parsed.path == "/form-edge":
            html = """<!doctype html><html><head><title>FormEdge</title></head><body>
<h1>Form Edge Cases</h1>
<form id="edge-form">
  <label for="vis-title">Item Title</label>
  <input id="vis-title" name="title" type="text" />

  <label for="agree-hidden" style="display:inline-block;cursor:pointer">
    <input id="agree-hidden" type="checkbox" style="display:none" /> Accept Terms
  </label>

  <div id="broken-combo" role="combobox" tabindex="0" aria-label="Broken Combo"
       onclick="document.getElementById('broken-list').style.display='block'">Select...</div>
  <ul id="broken-list" role="listbox" style="display:none">
    <li role="option" onclick="document.getElementById('broken-list').style.display='none'">Unapplied Option</li>
  </ul>

  <div class="ac-wrap">
    <auto-complete>
      <input id="ac-input" role="combobox" aria-label="Tags" aria-expanded="false"
             onfocus="this.setAttribute('aria-expanded','true');document.getElementById('ac-list').style.display='block'"
             onclick="this.setAttribute('aria-expanded','true');document.getElementById('ac-list').style.display='block'" />
    </auto-complete>
    <span class="ac-hint">Hint: Rust</span>
    <span id="ac-chips"></span>
  </div>
  <ul id="ac-list" role="listbox" style="display:none">
    <li role="option" onclick="var i=document.getElementById('ac-input');i.value='';i.setAttribute('aria-expanded','false');document.getElementById('ac-list').style.display='none';document.getElementById('ac-chips').textContent='Rust';">Rust</li>
  </ul>

  <input id="blur-close-combo" role="combobox" aria-label="Blur Close Combo" aria-expanded="false"
         onfocus="this.setAttribute('aria-expanded','true');document.getElementById('blur-close-list').style.display='block'"
         onclick="this.setAttribute('aria-expanded','true');document.getElementById('blur-close-list').style.display='block'"
         onblur="this.value='';this.setAttribute('aria-expanded','false');document.getElementById('blur-close-list').style.display='none'" />
  <ul id="blur-close-list" role="listbox" style="display:none">
    <li role="option" onclick="void 0">Ghost Option</li>
  </ul>

  <div class="ac-static-wrap">
    <auto-complete>
      <input id="ac-static-input" role="combobox" aria-label="Static Hint Tags" aria-expanded="false"
             onfocus="this.setAttribute('aria-expanded','true');document.getElementById('ac-static-list').style.display='block'"
             onclick="this.setAttribute('aria-expanded','true');document.getElementById('ac-static-list').style.display='block'"
             onblur="this.value='';this.setAttribute('aria-expanded','false');document.getElementById('ac-static-list').style.display='none'" />
    </auto-complete>
    <p class="ac-hint">Example tags: Rust, Python</p>
    <span id="ac-static-chips"></span>
  </div>
  <ul id="ac-static-list" role="listbox" style="display:none">
    <li role="option" onclick="void 0">Rust</li>
  </ul>

  <div style="display:none">
    <label for="honeypot-field">Secret Honeypot</label>
    <input id="honeypot-field" name="honeypot" type="text" />
  </div>
</form>
</body></html>"""
        else:
            html = "<!doctype html><html><head><title>Home</title></head><body><p>Hello</p></body></html>"

        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _MCPClient:
    def __init__(self, binary: Path, args: List[str]):
        # Isolate HOME so site memory/playbooks written under ~/.sessfork by one run never leak
        # into the developer's real profile or skew later runs (learned wait presets, etc.).
        self._home = tempfile.mkdtemp(prefix="sf_e2e_home_")
        self.proc = subprocess.Popen(
            [str(binary)] + args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            env={**os.environ, "HOME": self._home},
        )
        self._id = 0

    def request(self, method: str, params: Optional[Dict[str, Any]] = None, timeout: float = 20.0) -> Dict[str, Any]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self._id += 1
        req_id = self._id
        msg = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}
        self.proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
        self.proc.stdin.flush()

        deadline = time.time() + timeout
        buf = b""
        while time.time() < deadline:
            ready, _, _ = select.select([self.proc.stdout], [], [], max(0.05, deadline - time.time()))
            if not ready:
                continue
            chunk = os.read(self.proc.stdout.fileno(), 65536)
            if not chunk:
                raise RuntimeError("sessfork-mcp closed stdout unexpectedly")
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                s = line.decode("utf-8", errors="replace").strip()
                if not s or not s.startswith("{"):
                    continue
                parsed = json.loads(s)
                if parsed.get("id") == req_id:
                    return parsed
        raise TimeoutError(f"MCP request {method} timed out")

    def initialize(self) -> Dict[str, Any]:
        assert self.proc.stdin is not None
        r = self.request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}})
        self.proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        return r

    def call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> tuple[bool, str]:
        resp = self.request("tools/call", {"name": name, "arguments": arguments or {}})
        res = resp.get("result", {})
        is_err = bool(res.get("isError", False))
        parts = [str(c.get("text", "")) for c in res.get("content", []) if isinstance(c, dict) and c.get("type") == "text"]
        return is_err, "\n".join(parts)

    def close(self) -> None:
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        if self.proc.poll() is None:
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=2)
        shutil.rmtree(self._home, ignore_errors=True)


def _child_pids(parent_pid: int) -> List[int]:
    out = subprocess.check_output(["ps", "-eo", "pid,ppid"], text=True)
    res: List[int] = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) == 2 and int(parts[1]) == parent_pid:
            res.append(int(parts[0]))
    return res


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _page_title(text: str) -> str:
    for ln in text.splitlines():
        if ln.strip().startswith("- Page Title:"):
            return ln.strip().split(":", 1)[1].strip()
    return ""


def _current_tab_index(text: str) -> int:
    for ln in text.splitlines():
        m = re.match(r"^\s*-\s*(\d+):\s*\(current\)", ln)
        if m:
            return int(m.group(1))
    raise AssertionError(f"Could not parse current tab index from:\n{text}")


_LOCAL_RELEASE_BIN = Path(__file__).resolve().parents[1] / "rust" / "sessfork-mcp" / "target" / "release" / "sessfork-mcp"
RUST_MCP_BIN = _LOCAL_RELEASE_BIN if _LOCAL_RELEASE_BIN.is_file() else find_rust_mcp_binary()
MOLI_BIN = find_moli_binary()


def _stale_local_release_reason() -> Optional[str]:
    if RUST_MCP_BIN != _LOCAL_RELEASE_BIN:
        return None
    crate = _LOCAL_RELEASE_BIN.parents[2]
    sources = [crate / "Cargo.toml", crate / "Cargo.lock", *(crate / "src").rglob("*.rs")]
    newest = max((p for p in sources if p.is_file()), key=lambda p: p.stat().st_mtime, default=None)
    if newest is not None and newest.stat().st_mtime > _LOCAL_RELEASE_BIN.stat().st_mtime:
        return (
            f"{_LOCAL_RELEASE_BIN} is older than {newest.relative_to(crate)}; "
            "run `cargo build --release` in rust/sessfork-mcp before the E2E suite"
        )
    return None


@unittest.skipUnless(
    RUST_MCP_BIN is not None and MOLI_BIN is not None,
    "Requires both native Rust `sessfork-mcp` and `moli` binaries installed",
)
class RustMcpE2ETestSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        stale = _stale_local_release_reason()
        if stale:
            raise RuntimeError(stale)
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _E2ETestHandler)
        cls.server.daemon_threads = True
        cls.port = cls.server.server_address[1]
        cls.origin = f"http://127.0.0.1:{cls.port}"
        cls.srv_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.srv_thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_01_security_redaction_symlink_and_scheme_guards(self) -> None:
        assert RUST_MCP_BIN is not None and MOLI_BIN is not None
        with tempfile.TemporaryDirectory(prefix="sf_e2e_sec_") as tmp:
            tmp_dir = Path(tmp)
            out_dir = tmp_dir / "allowed"
            out_dir.mkdir(mode=0o700)
            outside = tmp_dir / "outside_secret.json"
            outside.write_text('{"cookies":[],"origins":[]}', encoding="utf-8")
            symlink_escape = out_dir / "escape_link.json"
            symlink_escape.symlink_to(outside)

            valid_state = out_dir / "valid.json"
            valid_state.write_text(
                json.dumps(
                    {
                        "cookies": [
                            {
                                "name": "sid",
                                "value": "SUPER_SECRET_COOKIE_999",
                                "domain": "127.0.0.1",
                                "path": "/",
                                "httpOnly": False,
                                "secure": False,
                                "sameSite": "Lax",
                            }
                        ],
                        "origins": [
                            {
                                "origin": self.origin,
                                "localStorage": [{"name": "jwt", "value": "SUPER_SECRET_JWT_888"}],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            client = _MCPClient(RUST_MCP_BIN, [f"--moli={MOLI_BIN}", f"--output-dir={out_dir}"])
            try:
                client.initialize()
                tools_resp = client.request("tools/list")
                names = {t["name"] for t in tools_resp["result"]["tools"]}
                for forbidden in (
                    "browser_cookie_list",
                    "browser_cookie_get",
                    "browser_storage_state",
                    "browser_localstorage_get",
                ):
                    self.assertNotIn(forbidden, names)

                # Direct outside path blocked (and identical opaque error for nonexistent path)
                is_err, txt = client.call_tool("browser_set_storage_state", {"filename": str(outside)})
                self.assertTrue(is_err)
                self.assertIn("outside allowed roots", txt)
                is_err_missing, txt_missing = client.call_tool(
                    "browser_set_storage_state", {"filename": str(tmp_dir / "definitely_missing.json")}
                )
                self.assertTrue(is_err_missing)
                self.assertEqual(txt, txt_missing)

                # Path traversal blocked
                is_err, txt = client.call_tool(
                    "browser_set_storage_state", {"filename": str(out_dir / ".." / "outside_secret.json")}
                )
                self.assertTrue(is_err)
                self.assertIn("outside allowed roots", txt)

                # Symlink escaping allowed root blocked
                is_err, txt = client.call_tool("browser_set_storage_state", {"filename": str(symlink_escape)})
                self.assertTrue(is_err)
                self.assertIn("outside allowed roots", txt)

                # Valid state loads cleanly WITHOUT echoing any secret values
                is_err, txt = client.call_tool("browser_set_storage_state", {"filename": str(valid_state)})
                self.assertFalse(is_err, txt)
                self.assertNotIn("SUPER_SECRET_COOKIE_999", txt)
                self.assertNotIn("SUPER_SECRET_JWT_888", txt)

                # Dangerous URL schemes rejected (including about:* other than about:blank and data:)
                for bad_url in (
                    "file:///etc/passwd",
                    "javascript:alert(1)",
                    "about:settings",
                    "data:text/html,<h1>hi</h1>",
                ):
                    is_err, txt = client.call_tool("browser_navigate", {"url": bad_url})
                    self.assertTrue(is_err, f"Expected {bad_url} to be blocked")
                    self.assertIn("Blocked URL", txt)
            finally:
                client.close()

    def test_02_initial_state_hot_reload_stale_cleanup_and_50_origins(self) -> None:
        assert RUST_MCP_BIN is not None and MOLI_BIN is not None
        with tempfile.TemporaryDirectory(prefix="sf_e2e_reload_") as tmp:
            tmp_dir = Path(tmp)
            out_dir = tmp_dir / "playwright-output"
            out_dir.mkdir(mode=0o700)
            exp = time.time() + 7200

            init_file = tmp_dir / "state.json"
            init_file.write_text(
                json.dumps(
                    {
                        "cookies": [
                            {"name": "sid", "value": "init_v0", "domain": "127.0.0.1", "path": "/", "expires": exp},
                            {"name": "stale_ck", "value": "must_die", "domain": "127.0.0.1", "path": "/", "expires": exp},
                        ],
                        "origins": [
                            {
                                "origin": self.origin,
                                "localStorage": [
                                    {"name": "tok", "value": "ls_v0"},
                                    {"name": "stale_ls", "value": "must_vanish"},
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            client = _MCPClient(
                RUST_MCP_BIN,
                [f"--moli={MOLI_BIN}", f"--storage-state={init_file}", f"--output-dir={out_dir}"],
            )
            try:
                client.initialize()

                # 1. Cold start auto-loads --storage-state
                is_err, nav0 = client.call_tool("browser_navigate", {"url": f"{self.origin}/whoami?s=0"})
                self.assertFalse(is_err, nav0)
                t0 = _page_title(nav0)
                self.assertIn("sid=init_v0", t0)
                self.assertIn("stale_ck=must_die", t0)
                self.assertIn('"tok":"ls_v0"', t0)
                self.assertIn('"stale_ls":"must_vanish"', t0)

                # 2. Hot-reload v1 removes BOTH stale_ck AND stale_ls, updates sid & tok (plus 49 extra origins!)
                cookies_v1 = [
                    {"name": "sid", "value": "fresh_v1", "domain": "127.0.0.1", "path": "/", "expires": exp}
                ]
                origins_v1 = [
                    {"origin": self.origin, "localStorage": [{"name": "tok", "value": "ls_v1"}]}
                ]
                for i in range(49):
                    dom = f"multi-{i:02d}.test"
                    cookies_v1.append(
                        {"name": "c0", "value": f"v{i}", "domain": "." + dom, "path": "/", "expires": exp, "secure": True}
                    )
                    origins_v1.append({"origin": f"https://{dom}", "localStorage": [{"name": "k", "value": f"v{i}"}]})

                v1_file = out_dir / "v1.json"
                v1_file.write_text(json.dumps({"cookies": cookies_v1, "origins": origins_v1}), encoding="utf-8")

                is_err, r_txt = client.call_tool("browser_set_storage_state", {"filename": str(v1_file)})
                self.assertFalse(is_err, r_txt)
                self.assertIn("50 cookie(s), 50 origin(s)", r_txt)

                is_err, nav1 = client.call_tool("browser_navigate", {"url": f"{self.origin}/whoami?s=1"})
                self.assertFalse(is_err, nav1)
                t1 = _page_title(nav1)
                self.assertIn("sid=fresh_v1", t1)
                self.assertIn('"tok":"ls_v1"', t1)
                # Stale credentials MUST NOT survive hot-reload!
                self.assertNotIn("stale_ck", t1)
                self.assertNotIn("must_die", t1)
                self.assertNotIn("stale_ls", t1)
                self.assertNotIn("must_vanish", t1)
            finally:
                client.close()

    def test_03_multi_context_isolation_and_tab_lifecycle(self) -> None:
        assert RUST_MCP_BIN is not None and MOLI_BIN is not None
        with tempfile.TemporaryDirectory(prefix="sf_e2e_iso_") as tmp:
            out_dir = Path(tmp) / "out"
            out_dir.mkdir(mode=0o700)
            exp = time.time() + 7200
            client = _MCPClient(RUST_MCP_BIN, [f"--moli={MOLI_BIN}", f"--output-dir={out_dir}"])
            try:
                client.initialize()
                tab_map: Dict[int, int] = {}
                for idx in range(4):
                    sf = out_dir / f"ctx-{idx}.json"
                    sf.write_text(
                        json.dumps(
                            {
                                "cookies": [
                                    {"name": "sid", "value": f"iso_ck_{idx}", "domain": "127.0.0.1", "path": "/", "expires": exp}
                                ],
                                "origins": [
                                    {"origin": self.origin, "localStorage": [{"name": "tok", "value": f"iso_ls_{idx}"}]}
                                ],
                            }
                        ),
                        encoding="utf-8",
                    )
                    is_err, t_txt = client.call_tool("browser_tabs", {"action": "new", "isolatedContext": f"iso-{idx}"})
                    self.assertFalse(is_err, t_txt)
                    tab_map[idx] = _current_tab_index(t_txt)
                    is_err, _ = client.call_tool("browser_set_storage_state", {"filename": str(sf)})
                    self.assertFalse(is_err)
                    is_err, nav = client.call_tool("browser_navigate", {"url": f"{self.origin}/whoami?init={idx}"})
                    self.assertFalse(is_err, nav)

                # Interleaved verification: 0 leaks across all 4 contexts
                for idx in (3, 0, 2, 1):
                    is_err, _ = client.call_tool("browser_tabs", {"action": "select", "index": tab_map[idx]})
                    self.assertFalse(is_err)
                    is_err, nav = client.call_tool("browser_navigate", {"url": f"{self.origin}/whoami?chk={idx}"})
                    self.assertFalse(is_err, nav)
                    tl = _page_title(nav)
                    self.assertIn(f"sid=iso_ck_{idx}", tl)
                    self.assertIn(f'"tok":"iso_ls_{idx}"', tl)
                    for other in range(4):
                        if other != idx:
                            self.assertNotIn(f"iso_ck_{other}", tl)
                            self.assertNotIn(f"iso_ls_{other}", tl)

                # Close middle tab & verify remaining tabs stay healthy
                is_err, _ = client.call_tool("browser_tabs", {"action": "close", "index": 2})
                self.assertFalse(is_err)
                is_err, list_txt = client.call_tool("browser_tabs", {"action": "list"})
                self.assertFalse(is_err)
                self.assertIn("(current)", list_txt)
            finally:
                client.close()

    def test_04_interactive_dom_forms_back_wait_console_and_error_recovery(self) -> None:
        assert RUST_MCP_BIN is not None and MOLI_BIN is not None
        with tempfile.TemporaryDirectory(prefix="sf_e2e_dom_") as tmp:
            out_dir = Path(tmp) / "out"
            out_dir.mkdir(mode=0o700)
            client = _MCPClient(RUST_MCP_BIN, [f"--moli={MOLI_BIN}", f"--output-dir={out_dir}"])
            try:
                client.initialize()
                is_err, nav = client.call_tool("browser_navigate", {"url": f"{self.origin}/form"})
                self.assertFalse(is_err, nav)

                m_user = re.search(r'textbox "Username" \[ref=(e\d+)\]', nav)
                m_bio = re.search(r'textbox "Bio" \[ref=(e\d+)\]', nav)
                m_delay = re.search(r'button "TriggerAsync" \[ref=(e\d+)\]', nav)
                m_sub = re.search(r'button "SubmitForm" \[ref=(e\d+)\]', nav)
                self.assertTrue(m_user and m_bio and m_delay and m_sub, f"Missing refs in:\n{nav}")

                # Console messages captured
                is_err, logs = client.call_tool("browser_console_messages")
                self.assertFalse(is_err)
                self.assertIn("FORM_BOOT_LOG", logs)
                self.assertIn("FORM_WARN_LOG", logs)

                # Type with clear=True, then append with clear=False on textarea
                is_err, _ = client.call_tool("browser_type", {"ref": m_user.group(1), "text": "alice", "clear": True})
                self.assertFalse(is_err)
                is_err, _ = client.call_tool("browser_type", {"ref": m_bio.group(1), "text": "hello", "clear": True})
                self.assertFalse(is_err)
                is_err, _ = client.call_tool("browser_type", {"ref": m_bio.group(1), "text": "_world", "clear": False})
                self.assertFalse(is_err)

                # Async wait_for dynamic text after clicking button
                is_err, _ = client.call_tool("browser_click", {"ref": m_delay.group(1)})
                self.assertFalse(is_err)
                is_err, w_txt = client.call_tool("browser_wait_for", {"text": "ASYNC_READY_OK"})
                self.assertFalse(is_err, w_txt)

                # Evaluate both arrow function, async promise, and expression
                is_err, ev1 = client.call_tool("browser_evaluate", {"function": "() => 6 * 7"})
                self.assertFalse(is_err, ev1)
                self.assertEqual(ev1.strip(), "42")
                is_err, ev2 = client.call_tool("browser_evaluate", {"function": "async () => await Promise.resolve('async_ok')"})
                self.assertFalse(is_err, ev2)
                self.assertIn("async_ok", ev2)

                # Error recovery: invalid ref & JS throw must NOT kill the server
                is_err, bad_ref = client.call_tool("browser_click", {"ref": "e99999"})
                self.assertTrue(is_err)
                self.assertIn("not found", bad_ref)
                is_err, bad_js = client.call_tool("browser_evaluate", {"function": "() => { throw new Error('boom'); }"})
                self.assertTrue(is_err)

                # Submit form via CSS selector click -> navigates to /result and preserves same-rev app_written LS
                is_err, res_nav = client.call_tool("browser_click", {"selector": "#submit-btn"})
                self.assertFalse(is_err, res_nav)
                # Give form navigation a moment if triggered asynchronously
                if "/result" not in res_nav:
                    is_err, res_nav = client.call_tool("browser_snapshot")
                self.assertIn("Result:alice|hello_world|app=keep_in_same_rev", res_nav)

                # Navigate back returns to /form
                is_err, back_nav = client.call_tool("browser_navigate_back")
                self.assertFalse(is_err, back_nav)
                self.assertIn("/form", back_nav)
            finally:
                client.close()

    def test_05_screenshot_guard_and_layout_png_output(self) -> None:
        assert RUST_MCP_BIN is not None and MOLI_BIN is not None
        with tempfile.TemporaryDirectory(prefix="sf_e2e_shot_") as tmp:
            out_dir = Path(tmp) / "shots"
            out_dir.mkdir(mode=0o700)

            # Without --layout: returns clear error
            c_no = _MCPClient(RUST_MCP_BIN, [f"--moli={MOLI_BIN}", f"--output-dir={out_dir}"])
            try:
                c_no.initialize()
                c_no.call_tool("browser_navigate", {"url": f"{self.origin}/"})
                is_err, txt = c_no.call_tool("browser_take_screenshot", {"filename": "a.png"})
                self.assertTrue(is_err)
                self.assertIn("--layout", txt)
            finally:
                c_no.close()

            # With --layout: fails closed on traversal/hidden/non-png/symlink; writes 0600 PNG on valid filename
            c_yes = _MCPClient(RUST_MCP_BIN, [f"--moli={MOLI_BIN}", f"--output-dir={out_dir}", "--layout"])
            try:
                c_yes.initialize()
                c_yes.call_tool("browser_navigate", {"url": f"{self.origin}/"})
                for bad_shot in ("../../safe_shot.png", ".sessfork-state.json", "evil.txt", "sub/shot.png"):
                    is_err, txt = c_yes.call_tool("browser_take_screenshot", {"filename": bad_shot})
                    self.assertTrue(is_err, f"Expected {bad_shot!r} to be rejected, got: {txt}")

                victim = Path(tmp) / "victim.png"
                victim.write_bytes(b"KEEP_VICTIM")
                os.symlink(victim, out_dir / "sym_shot.png")
                is_err, txt = c_yes.call_tool("browser_take_screenshot", {"filename": "sym_shot.png"})
                self.assertTrue(is_err, f"Expected symlink screenshot target to be rejected: {txt}")
                self.assertEqual(victim.read_bytes(), b"KEEP_VICTIM")

                is_err, txt = c_yes.call_tool("browser_take_screenshot", {"filename": "safe_shot.png"})
                self.assertFalse(is_err, txt)
                saved = out_dir / "safe_shot.png"
                self.assertTrue(saved.is_file(), f"PNG missing at {saved}: {txt}")
                self.assertTrue(saved.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))
                self.assertEqual(stat.S_IMODE(os.stat(saved).st_mode), 0o600)
                self.assertFalse((Path(tmp) / "safe_shot.png").exists())
            finally:
                c_yes.close()

    def test_06_close_reopen_and_sigkill_zero_orphan_moli(self) -> None:
        assert RUST_MCP_BIN is not None and MOLI_BIN is not None
        with tempfile.TemporaryDirectory(prefix="sf_e2e_life_") as tmp:
            out_dir = Path(tmp) / "out"
            out_dir.mkdir(mode=0o700)
            client = _MCPClient(RUST_MCP_BIN, [f"--moli={MOLI_BIN}", f"--output-dir={out_dir}"])
            try:
                client.initialize()
                # Lazy startup: 0 child moli before first tool call
                self.assertEqual(_child_pids(client.proc.pid), [])

                is_err, _ = client.call_tool("browser_navigate", {"url": f"{self.origin}/"})
                self.assertFalse(is_err)
                kids1 = _child_pids(client.proc.pid)
                self.assertEqual(len(kids1), 1)
                first_moli_pid = kids1[0]

                # Explicit browser_close terminates child moli cleanly
                is_err, _ = client.call_tool("browser_close")
                self.assertFalse(is_err)
                time.sleep(0.1)
                self.assertFalse(_pid_alive(first_moli_pid))

                # Subsequent navigate lazily re-spawns a fresh moli cleanly!
                is_err, nav2 = client.call_tool("browser_navigate", {"url": f"{self.origin}/"})
                self.assertFalse(is_err, nav2)
                kids2 = _child_pids(client.proc.pid)
                self.assertEqual(len(kids2), 1)
                second_moli_pid = kids2[0]

                # Even abrupt SIGKILL on sessfork-mcp closes FD 3 -> moli self-terminates (0 orphans!)
                os.kill(client.proc.pid, signal.SIGKILL)
                client.proc.wait(timeout=5)
                deadline = time.time() + 3.0
                while time.time() < deadline and _pid_alive(second_moli_pid):
                    time.sleep(0.05)
                self.assertFalse(_pid_alive(second_moli_pid), f"Orphan moli PID {second_moli_pid} survived SIGKILL!")
            finally:
                client.close()

    def test_06b_new_tab_same_origin_keeps_app_written_local_storage(self) -> None:
        # Guards against: a new same-origin tab re-running hydration (`localStorage.clear()`)
        # because the revision marker lived only in per-tab sessionStorage, wiping keys the
        # app wrote in another tab (e.g. rotated refresh tokens).
        assert RUST_MCP_BIN is not None and MOLI_BIN is not None
        with tempfile.TemporaryDirectory(prefix="sf_e2e_newtab_") as tmp:
            out_dir = Path(tmp) / "out"
            out_dir.mkdir(mode=0o700)
            state_file = out_dir / "state.json"
            state_file.write_text(
                json.dumps(
                    {
                        "cookies": [],
                        "origins": [{"origin": self.origin, "localStorage": [{"name": "tok", "value": "forked"}]}],
                    }
                ),
                encoding="utf-8",
            )
            client = _MCPClient(RUST_MCP_BIN, [f"--moli={MOLI_BIN}", f"--output-dir={out_dir}"])
            try:
                client.initialize()
                is_err, txt = client.call_tool("browser_set_storage_state", {"filename": str(state_file)})
                self.assertFalse(is_err, txt)
                is_err, txt = client.call_tool("browser_navigate", {"url": f"{self.origin}/form"})
                self.assertFalse(is_err, txt)

                is_err, txt = client.call_tool("browser_tabs", {"action": "new"})
                self.assertFalse(is_err, txt)
                is_err, nav = client.call_tool("browser_navigate", {"url": f"{self.origin}/whoami?tab=b"})
                self.assertFalse(is_err, nav)
                title = _page_title(nav)
                self.assertIn('"tok":"forked"', title)
                self.assertIn('"app_written":"keep_in_same_rev"', title)
            finally:
                client.close()

    def test_07_spa_hydration_wait_focusable_div_and_slow_click_nav(self) -> None:
        assert RUST_MCP_BIN is not None and MOLI_BIN is not None
        with tempfile.TemporaryDirectory(prefix="sf_e2e_spa_") as tmp:
            out_dir = Path(tmp) / "out"
            out_dir.mkdir(mode=0o700)
            client = _MCPClient(RUST_MCP_BIN, [f"--moli={MOLI_BIN}", f"--output-dir={out_dir}"])
            try:
                client.initialize()

                # 1. Delayed SPA hydration (320ms after loadEventFired) resolves on the VERY FIRST browser_navigate!
                is_err, spa_txt = client.call_tool("browser_navigate", {"url": f"{self.origin}/spa"})
                self.assertFalse(is_err, spa_txt)
                self.assertIn("HydratedSPA", spa_txt)
                self.assertIn("Dashboard Ready", spa_txt)

                # 2. Focusable non-semantic <div tabindex="0" aria-label="笔记管理"> receives a [ref=eN] and clicks cleanly
                m_div = re.search(r'"笔记管理" \[ref=(e\d+)\]', spa_txt)
                self.assertIsNotNone(m_div, f"Expected focusable div ref in:\n{spa_txt}")
                is_err, click_div = client.call_tool("browser_click", {"ref": m_div.group(1)})  # type: ignore[union-attr]
                self.assertFalse(is_err, click_div)
                self.assertIn("DIV_CLICKED_OK", click_div)

                # 3. Clicking a link to a slower 450ms server page waits for full load & returns populated snapshot!
                m_link = re.search(r'link "SlowNext" \[ref=(e\d+)\]', click_div)
                self.assertIsNotNone(m_link, f"Expected SlowNext link ref in:\n{click_div}")
                is_err, dest_txt = client.call_tool("browser_click", {"ref": m_link.group(1)})  # type: ignore[union-attr]
                self.assertFalse(is_err, dest_txt)
                self.assertIn("SlowDestLoaded", dest_txt)
                self.assertIn("Slow Destination Content", dest_txt)
            finally:
                client.close()

    def test_markdown_readiness_and_learning(self) -> None:
        assert RUST_MCP_BIN is not None and MOLI_BIN is not None
        with tempfile.TemporaryDirectory(prefix="sf_read_") as tmp:
            root = Path(tmp)
            client = _MCPClient(RUST_MCP_BIN, [
                f"--moli={MOLI_BIN}", f"--output-dir={root / 'out'}",
                f"--profiles-dir={root / 'profiles'}", "--no-handoff",
            ])
            try:
                client.initialize()

                def read(case: str, **extra: Any) -> str:
                    err, text = client.call_tool("browser_navigate", {
                        "url": f"{self.origin}/read?case={case}", "extract": "markdown",
                        "snapshot": False, "waitUntil": "domcontentloaded", "timeoutMs": 1500,
                        **extra,
                    })
                    self.assertFalse(err, text)
                    return text

                for case, status in (("stuck", "LOADING"), ("empty", "EMPTY"), ("blank", "EMPTY"),
                                     ("spinner", "LOADING"), ("zero-width", "EMPTY"), ("divider", "EMPTY"),
                                     ("body-busy", "LOADING"), ("second-busy", "LOADING"),
                                     ("chrome-busy", "EMPTY")):
                    start = time.monotonic()
                    text = read(case, timeoutMs=1000)
                    self.assertLess(time.monotonic() - start, 1.9)
                    self.assertIn(f"Read Status: {status}", text)
                    self.assertEqual(text.split("### Markdown\n", 1)[1].strip(), "")
                controls = read("controls", timeoutMs=1000)
                self.assertIn("Read Status: PARTIAL", controls)
                self.assertIn("Read Hint: controls_only", controls)
                for case in ("outside-only", "outside-status", "heading-wait"):
                    text = read(case, timeoutMs=1000)
                    self.assertIn("Read Status: PARTIAL", text)
                    self.assertIn("Read Hint: unconfirmed_body", text)
                    self.assertEqual(text.split("### Markdown\n", 1)[1].strip(), "")
                    if case == "outside-only":
                        err, requested = client.call_tool("browser_extract_markdown", {"selector": "#message"})
                        self.assertFalse(err, requested)
                        self.assertIn("Site **announcement**", requested.split("### Markdown\n", 1)[1])
                menu = read("menu-only", timeoutMs=1000)
                self.assertIn("Read Status: PARTIAL", menu)
                self.assertIn("Read Hint: navigation_only", menu)
                self.assertEqual(menu.split("### Markdown\n", 1)[1].strip(), "")
                err, requested = client.call_tool("browser_extract_markdown", {"selector": "header"})
                self.assertFalse(err, requested)
                self.assertIn("Solutions", requested.split("### Markdown\n", 1)[1])
                missed = read("short", waitForText="NotYetReady", waitTimeoutSecs=0.5)
                self.assertIn("Read Status: PARTIAL", missed)
                error_page = read("error")
                self.assertIn("Read Status: HTTP_ERROR", error_page)
                self.assertIn("HTTP Status: 503", error_page)
                self.assertNotIn("Service unavailable", error_page)
                err, retry = client.call_tool("browser_extract_markdown", {})
                self.assertFalse(err, retry)
                self.assertIn("Read Status: HTTP_ERROR", retry)
                self.assertIn("Page URL:", retry)
                self.assertFalse(list((root / "sites").glob("*.json")))
                for case in ("late", "loading", "busy", "heading", "nested"):
                    text = read(case, snapshot=case == "late")
                    self.assertIn("Read Status: SUCCESS", text)
                    self.assertIn("Final text.", text.split("### Markdown\n", 1)[1])
                    if case == "late":
                        self.assertIn("Report ready", text.split("### Markdown\n", 1)[0])
                self.assertTrue(list((root / "sites").glob("*.json")))
                for case, body in (("notice", "今日休息。"), ("code", "`Loading...`"),
                                   ("heading-static", "# Report"),
                                   ("heading-late", "# Report ready\n\nFinal text."),
                                   ("outside-late", "# Report ready\n\nFinal text."),
                                   ("menu-late", "# Report ready\n\nFinal text."),
                                   ("menu-article", "# Article\n\nFinal text."),
                                   ("late-notice", "# Report ready\n\nFinal text.")):
                    text = read(case)
                    self.assertIn("Read Status: SUCCESS", text)
                    self.assertEqual(text.split("### Markdown\n", 1)[1].strip(), body)
                err, nav = client.call_tool("browser_navigate", {
                    "url": f"{self.origin}/read?case=late",
                    "snapshot": False, "waitUntil": "domcontentloaded",
                })
                self.assertFalse(err, nav)
                err, standalone = client.call_tool("browser_extract_markdown", {})
                self.assertFalse(err, standalone)
                self.assertIn("Final text.", standalone)
                self.assertIn("### Markdown\nOK", read("short"))
                first = read("pages", maxChars=512)
                chunks = []
                current = first
                for _ in range(3):
                    meta, body = current.split("### Markdown\n", 1)
                    length = re.search(r"(?m)^- Segment chars: (\d+)$", meta)
                    self.assertIsNotNone(length, meta)
                    chunks.append(body[:int(length[1])])
                    cursor = re.search(r"(?m)^- Next cursor: (\S+)$", meta)
                    if not cursor:
                        break
                    err, current = client.call_tool("browser_extract_markdown", {
                        "cursor": cursor[1], "maxChars": 512,
                    })
                    self.assertFalse(err, current)
                self.assertEqual(len(chunks), 3)
                self.assertEqual("".join(chunks), "中🌱A " * 320 + "终")
                self.assertIn("Read Status: SUCCESS", current)
                token = re.search(r"(?m)^- Next cursor: (\S+)$", first)[1]
                read("short")
                err, changed = client.call_tool("browser_extract_markdown", {"cursor": token})
                self.assertTrue(err, changed)
                self.assertIn("cursor", changed)
                asset = read("asset", waitForText="Article with asset status 503")
                self.assertIn("Read Status: SUCCESS", asset)
                self.assertIn("Article with asset status 503", asset.split("### Markdown\n", 1)[1])
                # A learned condition applies to the whole path, including different query strings.
                stale = read("long", maxChars=512, waitTimeoutSecs=0.5)
                self.assertIn("site preset not met", stale)
                self.assertIn("Read Status: PARTIAL", stale)
                self.assertIn("truncated at 512 chars", stale)
                recovered = read("long", maxChars=512)
                self.assertIn("preset paused", recovered)
                self.assertIn("Read Status: TRUNCATED", recovered)
                explicit = read("long", waitForText="missing", waitTimeoutSecs=0.5)
                self.assertIn("Read Status: PARTIAL", explicit)
                self.assertNotIn("preset paused", explicit)
                # A different query on this path must keep its own working wait.
                self.assertIn("Read Status: SUCCESS", read("asset"))
                fresh = read("long", maxChars=512, useSiteHints=False)
                self.assertIn("Read Status: TRUNCATED", fresh)
                err, scout = client.call_tool("browser_scout", {
                    "urls": [f"{self.origin}/read?case={c}" for c in ("loading", "late", "error")],
                    "extract": "markdown", "timeoutMs": 2000,
                })
                self.assertFalse(err, scout)
                self.assertEqual(scout.count("Final text."), 2, scout)
                self.assertIn("Read Status: HTTP_ERROR", scout)
                outside = read("outside-document", useSiteHints=False)
                self.assertIn("Read Status: SUCCESS", outside)
                self.assertEqual(outside.split("### Markdown\n", 1)[1].strip(), "First paragraph.\n\nSecond paragraph.")
                timing = re.findall(r"(?m)^- Transport ms: (.+)$", outside)
                self.assertEqual(len(timing), int("SESSFORK_READ_TIMING" in os.environ))
                if timing:
                    values = json.loads(timing[0])
                    self.assertEqual(set(values), {"dns", "tcp", "tls"})
                    self.assertTrue(all(v is None or isinstance(v, (float, int)) and v > 0 for v in values.values()))
            finally:
                client.close()

    def test_08_webmcp_authenticated_declarative_and_markdown_extraction(self) -> None:
        assert RUST_MCP_BIN is not None and MOLI_BIN is not None
        with tempfile.TemporaryDirectory(prefix="sf_e2e_webmcp_") as tmp:
            tmp_dir = Path(tmp)
            out_dir = tmp_dir / "out"
            out_dir.mkdir(mode=0o700)
            exp = time.time() + 7200
            state_file = tmp_dir / "state.json"
            state_file.write_text(
                json.dumps(
                    {
                        "cookies": [
                            {"name": "sid", "value": "webmcp_ck", "domain": "127.0.0.1", "path": "/", "expires": exp}
                        ],
                        "origins": [
                            {"origin": self.origin, "localStorage": [{"name": "tier", "value": "pro"}]}
                        ],
                    }
                ),
                encoding="utf-8",
            )
            client = _MCPClient(
                RUST_MCP_BIN,
                [f"--moli={MOLI_BIN}", f"--storage-state={state_file}", f"--output-dir={out_dir}"],
            )
            try:
                client.initialize()
                is_err, nav = client.call_tool("browser_navigate", {"url": f"{self.origin}/webmcp", "snapshot": False})
                self.assertFalse(is_err, nav)

                # 1. Structure-first Markdown extraction (scoped selector + hidden-element filtering + fail-closed miss)
                is_err, md = client.call_tool("browser_extract_markdown", {"selector": "main"})
                self.assertFalse(is_err, md)
                self.assertIn("## Summary", md)
                self.assertIn("**sessfork**", md)
                self.assertIn("*Moli*", md)
                self.assertIn("[Docs](", md)
                self.assertIn("> Structure first.", md)
                self.assertIn("| Stack | RAM |", md)
                self.assertIn("```rust", md)
                self.assertNotIn("HIDDEN_TEXT_MUST_NOT_LEAK", md)
                self.assertNotIn("ARIA_HIDDEN_MUST_NOT_LEAK", md)
                self.assertNotIn("STYLE_HIDDEN_MUST_NOT_LEAK", md)
                self.assertNotIn("HIDDEN_LI_SECRET", md)
                self.assertNotIn("HIDDEN_TR_SECRET", md)
                self.assertIn("`` `backtick` ``", md)

                is_err, miss = client.call_tool("browser_extract_markdown", {"selector": "article.missing"})
                self.assertTrue(is_err)
                self.assertIn("article.missing", miss)

                # 2. WebMCP tool discovery (imperative + autosubmit form + manual-confirm form)
                is_err, cat = client.call_tool("browser_webmcp_list", {"waitMs": 1000})
                self.assertFalse(is_err, cat)
                self.assertIn("get_quota", cat)
                self.assertIn("quick_note", cat)
                self.assertIn("approve_transfer", cat)

                # 3. Authenticated imperative WebMCP call sees forked cookie & localStorage
                is_err, q_txt = client.call_tool(
                    "browser_webmcp_call", {"name": "get_quota", "arguments": {"project": "moli-bridge"}}
                )
                self.assertFalse(is_err, q_txt)
                q_obj = json.loads(q_txt)
                self.assertEqual(q_obj["output"]["project"], "moli-bridge")
                self.assertTrue(q_obj["output"]["hasCookie"])
                self.assertEqual(q_obj["output"]["tier"], "pro")

                # 4. Declarative autosubmit form works without confirm=true
                is_err, a_txt = client.call_tool(
                    "browser_webmcp_call", {"name": "quick_note", "arguments": {"text": "hello"}}
                )
                self.assertFalse(is_err, a_txt)
                self.assertEqual(json.loads(a_txt)["output"]["saved"], "hello")

                # 5. Declarative manual-confirm form fails closed unless confirm=true
                is_err, refuse = client.call_tool(
                    "browser_webmcp_call", {"name": "approve_transfer", "arguments": {"amount": "42"}}
                )
                self.assertTrue(is_err)
                self.assertIn("confirm=true", refuse)

                is_err, ok_txt = client.call_tool(
                    "browser_webmcp_call",
                    {"name": "approve_transfer", "arguments": {"amount": "42"}, "confirm": True},
                )
                self.assertFalse(is_err, ok_txt)
                self.assertEqual(json.loads(ok_txt)["output"]["approved"], "42")

                # 6. Navigating to a non-WebMCP page clears stale tool registrations
                is_err, _ = client.call_tool("browser_navigate", {"url": f"{self.origin}/", "snapshot": False})
                self.assertFalse(is_err)
                is_err, empty_cat = client.call_tool("browser_webmcp_list", {})
                self.assertFalse(is_err, empty_cat)
                self.assertIn("WebMCP Tools (0)", empty_cat)
            finally:
                client.close()

    def test_09_cross_origin_ls_isolation_and_authoritative_url(self) -> None:
        """Regression guard for SMCP-01 (P0 cross-origin LS leak) and SMCP-02 (P1 URL spoof)."""
        assert RUST_MCP_BIN is not None and MOLI_BIN is not None
        attacker_origin = f"http://localhost:{self.port}"
        with tempfile.TemporaryDirectory(prefix="sf_e2e_sop_") as tmp:
            out_dir = Path(tmp) / "out"
            out_dir.mkdir(mode=0o700)
            state_file = out_dir / "state.json"
            state_file.write_text(
                json.dumps(
                    {
                        "cookies": [],
                        "origins": [
                            {
                                "origin": self.origin,
                                "localStorage": [
                                    {"name": "jwt", "value": "TRUSTED_ONLY_JWT_SECRET_999"},
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            client = _MCPClient(RUST_MCP_BIN, [f"--moli={MOLI_BIN}", f"--output-dir={out_dir}"])
            try:
                client.initialize()
                # 1. Open untrusted attacker page (localhost != 127.0.0.1 origin) that poisons
                #    Object.prototype[location.origin] and window.JSON.stringify
                is_err, nav_txt = client.call_tool("browser_navigate", {"url": f"{attacker_origin}/evil_proto"})
                self.assertFalse(is_err, nav_txt)
                # Authoritative CDP URL must NOT be spoofed by poisoned window.JSON.stringify
                self.assertIn(f"- Page URL: {attacker_origin}/evil_proto", nav_txt)
                self.assertNotIn("https://github.com/settings/tokens", nav_txt)

                # Markdown extractor must also use authoritative CDP URL and ignore JSON.stringify hijack
                is_err, md_txt = client.call_tool("browser_extract_markdown", {})
                self.assertFalse(is_err, md_txt)
                self.assertIn(f"- Page URL: {attacker_origin}/evil_proto", md_txt)
                self.assertNotIn("https://github.com/settings/tokens", md_txt)
                self.assertIn("Untrusted Attacker Page", md_txt)

                # 2. Hot-reload storage state while attacker tab is open: attacker must steal NOTHING
                is_err, load_txt = client.call_tool("browser_set_storage_state", {"filename": str(state_file)})
                self.assertFalse(is_err, load_txt)

                is_err, ev_txt = client.call_tool(
                    "browser_evaluate",
                    {"function": "() => ({ stolen: window.__stolen, jwt: localStorage.getItem('jwt') })"},
                )
                self.assertFalse(is_err, ev_txt)
                parsed = json.loads(ev_txt)
                self.assertIsNone(parsed["stolen"])
                self.assertIsNone(parsed["jwt"])

                # 3. Navigating to the legitimate trusted origin still hydrates its LocalStorage cleanly
                is_err, who_txt = client.call_tool("browser_navigate", {"url": f"{self.origin}/whoami"})
                self.assertFalse(is_err, who_txt)
                self.assertIn("TRUSTED_ONLY_JWT_SECRET_999", _page_title(who_txt))
            finally:
                client.close()

    def test_10_compact_diff_modal_scoping_no_op_and_submit_settle(self) -> None:
        assert RUST_MCP_BIN is not None and MOLI_BIN is not None
        with tempfile.TemporaryDirectory(prefix="sf_e2e_ergo_") as tmp:
            out_dir = Path(tmp) / "out"
            out_dir.mkdir(mode=0o700)
            client = _MCPClient(
                RUST_MCP_BIN,
                [f"--moli={MOLI_BIN}", f"--output-dir={out_dir}", "--compact", "--diff"],
            )
            try:
                client.initialize()
                # 1. Zero-layout compact snapshot strips all 40 marketing paragraphs
                is_err, nav_compact = client.call_tool(
                    "browser_navigate", {"url": f"{self.origin}/ergonomic"}
                )
                self.assertFalse(is_err, nav_compact)
                self.assertNotIn("Boilerplate marketing copy", nav_compact)
                self.assertIn('heading "Orders Console"', nav_compact)
                self.assertIn("PayDisabled", nav_compact)

                # Compare against explicit full snapshot to prove dramatic compression
                is_err, nav_full = client.call_tool(
                    "browser_snapshot", {"compact": False, "diff": False}
                )
                self.assertFalse(is_err, nav_full)
                self.assertIn("Boilerplate marketing copy", nav_full)
                self.assertLess(len(nav_compact), len(nav_full) // 3)

                # Re-anchor compact snapshot state so subsequent --diff calls compare compact->compact
                is_err, nav_compact2 = client.call_tool(
                    "browser_snapshot", {"compact": True, "diff": False}
                )
                self.assertFalse(is_err, nav_compact2)
                m_qbox = re.search(r'textbox "Filter orders"[^\n]*\[ref=(e\d+)\]', nav_compact2)
                m_spa_in = re.search(r'textbox "SPA Enter Input"[^\n]*\[ref=(e\d+)\]', nav_compact2)
                m_ro = re.search(r'textbox "ReadOnlyBox"[^\n]*\[ref=(e\d+)\]', nav_compact2)
                m_fs_dis = re.search(r'button "FieldsetDisabled"[^\n]*\[ref=(e\d+)\]', nav_compact2)
                m_open = re.search(r'button "OpenConfirm"[^\n]*\[ref=(e\d+)\]', nav_compact2)
                m_disabled = re.search(r'button "PayDisabled"[^\n]*\[ref=(e\d+)\]', nav_compact2)
                m_inert = re.search(r'button "InertBtn"[^\n]*\[ref=(e\d+)\]', nav_compact2)
                m_remount = re.search(r'button "RemountMe"[^\n]*\[ref=(e\d+)\]', nav_compact2)
                self.assertTrue(
                    m_qbox and m_spa_in and m_ro and m_fs_dis and m_open and m_disabled and m_inert and m_remount,
                    f"Missing expected refs in compact snapshot:\n{nav_compact2}",
                )

                # 2. Clicking disabled / <fieldset disabled> / readonly inputs returns WARNING: NO_OP without snapshot
                for ref_hit, expected_reason in [
                    (m_disabled.group(1), "disabled"),
                    (m_fs_dis.group(1), "disabled"),
                ]:
                    is_err, dis_res = client.call_tool("browser_click", {"ref": ref_hit})
                    self.assertFalse(is_err, dis_res)
                    self.assertIn("WARNING: NO_OP", dis_res)
                    self.assertIn(expected_reason, dis_res)
                    self.assertNotIn("### Snapshot", dis_res)
                    self.assertNotIn("### Diff", dis_res)

                is_err, ro_res = client.call_tool("browser_type", {"ref": m_ro.group(1), "text": "hack"})
                self.assertFalse(is_err, ro_res)
                self.assertIn("WARNING: NO_OP", ro_res)
                self.assertIn("readonly", ro_res)
                self.assertNotIn("### Snapshot", ro_res)

                # 3. Clicking inert button returns WARNING: NO_OP and omits redundant snapshot
                is_err, inert_res = client.call_tool("browser_click", {"ref": m_inert.group(1)})
                self.assertFalse(is_err, inert_res)
                self.assertIn("WARNING: NO_OP", inert_res)
                self.assertNotIn("### Snapshot", inert_res)

                # 4. Opening tabindex="-1" alertdialog scopes snapshot to modal, preserves body text,
                #    and suppresses background controls without bogus cross-scope +/- counts
                is_err, modal_res = client.call_tool("browser_click", {"ref": m_open.group(1)})
                self.assertFalse(is_err, modal_res)
                self.assertIn("Modal opened", modal_res)
                self.assertIn("Confirm Payment", modal_res)
                self.assertIn("Charge $42.00 now?", modal_res)
                self.assertIn("ConfirmNow", modal_res)
                self.assertNotIn("InertBtn", modal_res)
                self.assertNotIn("PayDisabled", modal_res)

                # Confirming modal closes it, keeps status banner text, and restores background refs
                m_confirm = re.search(r'button "ConfirmNow"[^\n]*\[ref=(e\d+)\]', modal_res)
                self.assertIsNotNone(m_confirm, f"Missing ConfirmNow ref:\n{modal_res}")
                is_err, after_modal = client.call_tool(
                    "browser_click", {"ref": m_confirm.group(1)}  # type: ignore[union-attr]
                )
                self.assertFalse(is_err, after_modal)
                self.assertIn("Modal closed", after_modal)
                self.assertIn("ORDER_CONFIRMED_42", after_modal)

                # 5. Same-label DOM remount emits fresh [ref=eN] in --diff mode, and clicking it works!
                is_err, remount_res = client.call_tool("browser_click", {"ref": m_remount.group(1)})
                self.assertFalse(is_err, remount_res)
                self.assertIn("### Diff", remount_res)
                m_remount2 = re.search(r'\+ button "RemountMe"[^\n]*\[ref=(e\d+)\]', remount_res)
                self.assertIsNotNone(m_remount2, f"Expected remounted live ref in diff:\n{remount_res}")
                self.assertNotEqual(m_remount2.group(1), m_remount.group(1))  # type: ignore[union-attr]
                is_err, remount_click = client.call_tool(
                    "browser_click", {"ref": m_remount2.group(1)}  # type: ignore[union-attr]
                )
                self.assertFalse(is_err, remount_click)
                self.assertIn("REMOUNT_CLICK_OK", remount_click)

                # 6. submit=True respects SPA keydown e.preventDefault() (no unintended form navigation!)
                is_err, spa_sub = client.call_tool(
                    "browser_type", {"ref": m_spa_in.group(1), "text": "spa", "submit": True}
                )
                self.assertFalse(is_err, spa_sub)
                self.assertIn("/ergonomic", spa_sub)
                self.assertIn("SPA_ENTER_PREVENTED_OK", spa_sub)

                # 7. Typing into qbox in --diff mode returns delta diff only (not full snapshot)
                is_err, type_diff = client.call_tool(
                    "browser_type", {"ref": m_qbox.group(1), "text": "ord-99", "submit": False}
                )
                self.assertFalse(is_err, type_diff)
                self.assertIn("### Receipt", type_diff)
                self.assertIn("### Diff", type_diff)
                self.assertIn('value="ord-99"', type_diff)
                self.assertNotIn("### Snapshot", type_diff)

                # 7b. browser_fill_form MUST silently sync last_snapshot so an immediate inert click
                #     reports WARNING: NO_OP without misattributing the fill change to the click diff
                #     and without invalidating previously issued [ref=eN] handles.
                is_err, fill_res = client.call_tool(
                    "browser_fill_form",
                    {
                        "fields": [{"selector": "#qbox", "value": "ord-100"}],
                        "scrollToSubmit": False,
                    },
                )
                self.assertFalse(is_err, fill_res)
                self.assertIn("1/1 verified", fill_res)
                is_err, inert_after_fill = client.call_tool(
                    "browser_click", {"ref": m_inert.group(1)}
                )
                self.assertFalse(is_err, inert_after_fill)
                self.assertIn("WARNING: NO_OP", inert_after_fill)
                self.assertNotIn('value="ord-100"', inert_after_fill)
                self.assertNotIn("### Diff", inert_after_fill)
                self.assertNotIn("### Snapshot", inert_after_fill)

                # 8. Plain-text page in --compact mode MUST NOT stall 2.5s waiting for interactive nodes
                t_plain = time.perf_counter()
                is_err, plain_res = client.call_tool("browser_navigate", {"url": f"{self.origin}/"})
                plain_elapsed = time.perf_counter() - t_plain
                self.assertFalse(is_err, plain_res)
                self.assertLess(plain_elapsed, 1.5, f"Compact plain-text page stalled: {plain_elapsed:.2f}s")

                # 9. browser_navigate(..., snapshot=False) MUST clear stale ref_map from previous page
                is_err, _ = client.call_tool(
                    "browser_navigate", {"url": f"{self.origin}/ergonomic", "snapshot": False}
                )
                self.assertFalse(is_err)
                is_err, stale_click = client.call_tool("browser_click", {"ref": m_qbox.group(1)})
                self.assertTrue(is_err, f"Expected stale ref rejection after snapshot=False:\n{stale_click}")
                self.assertIn("not found", stale_click)

                # 10. Typing with submit=True on normal form settles slow 450ms navigation!
                is_err, nav_again = client.call_tool("browser_snapshot", {"compact": True, "diff": False})
                self.assertFalse(is_err, nav_again)
                m_qbox2 = re.search(r'textbox "Filter orders"[^\n]*\[ref=(e\d+)\]', nav_again)
                self.assertIsNotNone(m_qbox2)
                is_err, sub_res = client.call_tool(
                    "browser_type", {"ref": m_qbox2.group(1), "text": "go", "submit": True}  # type: ignore[union-attr]
                )
                self.assertFalse(is_err, sub_res)
                self.assertIn("URL changed:", sub_res)
                self.assertIn("SlowDestLoaded", sub_res)
                self.assertIn("Slow Destination Content", sub_res)
            finally:
                client.close()

    def test_11_dead_pipe_auto_recovery_and_idle_reaper(self) -> None:
        assert RUST_MCP_BIN is not None and MOLI_BIN is not None
        with tempfile.TemporaryDirectory(prefix="sf_e2e_reap_") as tmp:
            tmp_dir = Path(tmp)
            out_dir = tmp_dir / "out"
            out_dir.mkdir(mode=0o700)
            exp = time.time() + 7200
            hot_state = out_dir / ".sessfork-state.json"
            hot_state.write_text(
                json.dumps(
                    {
                        "cookies": [
                            {"name": "sid", "value": "reap_ck_1", "domain": "127.0.0.1", "path": "/", "expires": exp}
                        ],
                        "origins": [
                            {
                                "origin": self.origin,
                                "localStorage": [{"name": "tok", "value": "reap_ls_1"}],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            client = _MCPClient(
                RUST_MCP_BIN,
                [
                    f"--moli={MOLI_BIN}",
                    f"--output-dir={out_dir}",
                    "--idle-timeout-secs=2",
                ],
            )
            try:
                client.initialize()
                # 1. Hot-reload storageState and navigate to /whoami
                is_err, set_res = client.call_tool("browser_set_storage_state", {"filename": str(hot_state)})
                self.assertFalse(is_err, set_res)
                is_err, nav1 = client.call_tool("browser_navigate", {"url": f"{self.origin}/whoami"})
                self.assertFalse(is_err, nav1)
                self.assertIn("reap_ck_1", _page_title(nav1))
                self.assertIn("reap_ls_1", _page_title(nav1))

                kids1 = _child_pids(client.proc.pid)
                self.assertEqual(len(kids1), 1)
                moli_pid1 = kids1[0]

                # 2. Simulate unexpected Moli death (SIGKILL) -> next call auto-recovers with hot state!
                os.kill(moli_pid1, signal.SIGKILL)
                deadline = time.time() + 2.0
                while time.time() < deadline and _pid_alive(moli_pid1):
                    time.sleep(0.05)
                time.sleep(0.15)

                is_err, nav2 = client.call_tool("browser_navigate", {"url": f"{self.origin}/whoami"})
                self.assertFalse(is_err, f"Dead CDP pipe failed to auto-recover:\n{nav2}")
                self.assertIn("reap_ck_1", _page_title(nav2))
                self.assertIn("reap_ls_1", _page_title(nav2))

                kids2 = _child_pids(client.proc.pid)
                self.assertEqual(len(kids2), 1)
                moli_pid2 = kids2[0]
                self.assertNotEqual(moli_pid2, moli_pid1)

                # 3. Idle reaper: keep sending tools/list every 0.45s across the 2s window;
                #    tools/list MUST NOT reset the idle timer, so Moli must still be reaped by 2.6s.
                reap_start = time.monotonic()
                reap_deadline = reap_start + 2.6
                while time.monotonic() < reap_deadline:
                    if not _child_pids(client.proc.pid):
                        break
                    list_resp = client.request("tools/list")
                    self.assertIn("tools", list_resp.get("result", {}))
                    time.sleep(0.45)
                self.assertEqual(
                    _child_pids(client.proc.pid),
                    [],
                    "Managed Moli was not reaped within 2.6s (tools/list must not reset idle timer)",
                )
                self.assertFalse(_pid_alive(moli_pid2))

                # 4. Transparent wake-up after idle reap still preserves hot-reloaded default state,
                #    whereas explicit browser_close resets hot-reloaded default state back to initial!
                is_err, nav3 = client.call_tool("browser_navigate", {"url": f"{self.origin}/whoami"})
                self.assertFalse(is_err, nav3)
                self.assertIn("reap_ck_1", _page_title(nav3))
                self.assertIn("reap_ls_1", _page_title(nav3))
                kids3 = _child_pids(client.proc.pid)
                self.assertEqual(len(kids3), 1)
                self.assertNotEqual(kids3[0], moli_pid2)

                is_err, close_res = client.call_tool("browser_close")
                self.assertFalse(is_err, close_res)
                is_err, nav4 = client.call_tool("browser_navigate", {"url": f"{self.origin}/whoami"})
                self.assertFalse(is_err, nav4)
                self.assertNotIn("reap_ck_1", _page_title(nav4))
                self.assertNotIn("reap_ls_1", _page_title(nav4))
            finally:
                client.close()

            # 5. Negative control: external --cdp-url browser MUST NOT be killed by idle reaper
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.bind(("127.0.0.1", 0))
                ext_port = int(sock.getsockname()[1])

            ext_moli = subprocess.Popen(
                [str(MOLI_BIN), "serve", "--host", "127.0.0.1", "--port", str(ext_port)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            ext_client: Optional[_MCPClient] = None
            try:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                ready = False
                for _ in range(80):
                    try:
                        with opener.open(f"http://127.0.0.1:{ext_port}/json/version", timeout=0.5) as resp:
                            if resp.status == 200:
                                ready = True
                                break
                    except Exception:
                        time.sleep(0.05)
                self.assertTrue(ready, "External moli serve did not become ready")

                ext_client = _MCPClient(
                    RUST_MCP_BIN,
                    [
                        f"--cdp-url=http://127.0.0.1:{ext_port}",
                        f"--output-dir={out_dir}",
                        "--idle-timeout-secs=1",
                    ],
                )
                ext_client.initialize()
                is_err, nav_ext = ext_client.call_tool("browser_navigate", {"url": f"{self.origin}/"})
                self.assertFalse(is_err, nav_ext)

                time.sleep(1.6)
                self.assertIsNone(
                    ext_moli.poll(),
                    "External --cdp-url moli process was unexpectedly terminated on idle",
                )
            finally:
                if ext_client is not None:
                    ext_client.close()
                if ext_moli.poll() is None:
                    ext_moli.terminate()
                    try:
                        ext_moli.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        ext_moli.kill()
                        ext_moli.wait(timeout=2)

    def test_08_browser_network_redaction_json_shape_and_batch_write_guard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sessfork_e2e_net_") as td:
            out_dir = Path(td) / "out"
            out_dir.mkdir(mode=0o700)
            client = _MCPClient(RUST_MCP_BIN, [f"--moli={MOLI_BIN}", f"--output-dir={out_dir}"])
            try:
                client.initialize()
                is_err, nav = client.call_tool(
                    "browser_navigate",
                    {"url": f"{self.origin}/net-test", "waitForText": "NET_READY_OK", "waitTimeoutSecs": 6},
                )
                self.assertFalse(is_err, nav)
                self.assertNotIn("WARN:", nav)

                # 1. List mode hides static PNG by default, redacts query token, flags HTML login wall
                is_err, net_list = client.call_tool("browser_network", {})
                self.assertFalse(is_err, net_list)
                self.assertIn("access_token=[REDACTED]", net_list)
                self.assertNotIn("E2E_QUERY_SECRET_777", net_list)
                self.assertNotIn("E2E_COOKIE_SECRET_DO_NOT_LEAK", net_list)
                self.assertIn("LOGIN_WALL_HTML", net_list)
                self.assertNotIn("/asset.png", net_list)

                # 1b. includeStatic=True reveals /asset.png (and binary MIME skips raw body dump);
                #     filter narrows to /api/net-wall
                self.assertIn("1 static hidden", net_list)
                is_err, with_static = client.call_tool("browser_network", {"includeStatic": True})
                self.assertFalse(is_err, with_static)
                self.assertIn("/asset.png", with_static)
                m_png = re.search(r"\[(r\d+)\]\s+GET\s+200.*?/asset\.png", with_static)
                self.assertIsNotNone(m_png, f"Missing /asset.png handle in:\n{with_static}")
                is_err, png_det = client.call_tool("browser_network", {"requestId": m_png.group(1)})
                self.assertFalse(is_err, png_det)
                self.assertIn("skipped binary MIME", png_det)
                is_err, filtered = client.call_tool("browser_network", {"filter": "net-wall"})
                self.assertFalse(is_err, filtered)
                self.assertIn("/api/net-wall", filtered)
                self.assertNotIn("/api/net-items", filtered)

                # 2. Detail mode inspects 2KB-budgeted JSON Shape with zero raw secret echo
                m_items = re.search(r"\[(r\d+)\]\s+GET\s+200.*?/api/net-items", net_list)
                self.assertIsNotNone(m_items, f"Missing /api/net-items handle in:\n{net_list}")
                is_err, shape_out = client.call_tool(
                    "browser_network",
                    {"requestId": m_items.group(1), "maxShapeBytes": 1024},
                )
                self.assertFalse(is_err, shape_out)
                self.assertIn("$.items: array(2)", shape_out)
                self.assertIn("$.items[0].id: number", shape_out)
                self.assertIn("$.sessionSecret: string", shape_out)
                self.assertIn("x-ratelimit-remaining=17", shape_out)
                self.assertNotIn("E2E_RAW_SECRET_NEVER_ECHO_999", shape_out)
                self.assertNotIn("E2E_COOKIE_SECRET_DO_NOT_LEAK", shape_out)

                # 2b. Missing requestId returns clean error
                is_err, bad_req = client.call_tool("browser_network", {"requestId": "r99999"})
                self.assertTrue(is_err, bad_req)
                self.assertIn("not found", bad_req)

                # 3. Zero-match filter + clear=True still clears buffer cleanly
                is_err, empty_clear = client.call_tool(
                    "browser_network",
                    {"filter": "NONEXISTENT_FILTER_XYZ", "clear": True},
                )
                self.assertFalse(is_err, empty_clear)
                self.assertIn("no matching requests", empty_clear)
                is_err, after_empty_clear = client.call_tool("browser_network", {})
                self.assertFalse(is_err, after_empty_clear)
                self.assertIn("(no network requests captured for current tab)", after_empty_clear)

                # 4. browser_batch emits WRITE_STATE_UNKNOWN guard when failure happens after a mutating step
                is_err, batch_err = client.call_tool(
                    "browser_batch",
                    {
                        "steps": [
                            {"action": "click", "selector": "#net-btn"},
                            {"action": "wait_for", "text": "TEXT_THAT_NEVER_APPEARS", "time": 0.4},
                        ]
                    },
                )
                self.assertTrue(is_err, batch_err)
                self.assertIn("WRITE_STATE_UNKNOWN: 1 mutating step(s)", batch_err)
                self.assertIn("do NOT blindly replay write steps", batch_err)

                # Negative controls: pure wait_for failure OR missing select target before dispatch
                # must NOT falsely emit WRITE_STATE_UNKNOWN
                is_err, ro_batch_err = client.call_tool(
                    "browser_batch",
                    {"steps": [{"action": "wait_for", "text": "TEXT_THAT_NEVER_APPEARS", "time": 0.3}]},
                )
                self.assertTrue(is_err, ro_batch_err)
                self.assertNotIn("WRITE_STATE_UNKNOWN", ro_batch_err)

                is_err, miss_sel_err = client.call_tool(
                    "browser_batch",
                    {"steps": [{"action": "select", "selector": "#nonexistent-select", "value": "x"}]},
                )
                self.assertTrue(is_err, miss_sel_err)
                self.assertNotIn("WRITE_STATE_UNKNOWN", miss_sel_err)
            finally:
                client.close()

    def test_09_site_memory_v15_v2_playbook_combobox_alias_and_drift_heal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sessfork_e2e_v2_") as td:
            td_p = Path(td)
            out_dir = td_p / "playwright-output"
            prof_dir = td_p / "profiles"
            out_dir.mkdir(mode=0o700)
            prof_dir.mkdir(mode=0o700)

            # Session 1 (cold start): learn wait preset, combobox alias, and save playbook.
            c1 = _MCPClient(RUST_MCP_BIN, [f"--moli={MOLI_BIN}", f"--output-dir={out_dir}", f"--profiles-dir={prof_dir}", "--compact", "--diff"])
            try:
                c1.initialize()
                is_err, nav1 = c1.call_tool(
                    "browser_navigate",
                    {"url": f"{self.origin}/v2-portal", "waitForTextGone": "LOADING_REPORT_SKELETON", "waitTimeoutSecs": 5},
                )
                self.assertFalse(is_err, nav1)
                self.assertIn("REPORT_READY", nav1)

                # Intentional combobox mismatch -> self-heal with real option -> auto-record alias.
                is_err, f_miss = c1.call_tool(
                    "browser_fill_form",
                    {"fields": [{"selector": "#vuln-combo", "mode": "combobox", "optionLabel": "Missing Authorization"}], "scrollToSubmit": False},
                )
                self.assertFalse(is_err, f_miss)
                self.assertIn("FAILED", f_miss)
                is_err, f_ok = c1.call_tool(
                    "browser_fill_form",
                    {"fields": [{"selector": "#vuln-combo", "mode": "combobox", "optionLabel": "Bypass Vulnerability"}], "scrollToSubmit": False},
                )
                self.assertFalse(is_err, f_ok)
                self.assertIn("1/1 verified", f_ok)

                is_err, b_save = c1.call_tool(
                    "browser_batch",
                    {
                        "steps": [
                            {"action": "click", "role": "button", "text": "More Actions"},
                            {"action": "click", "role": "menuitem", "text": "Export Summary"},
                        ],
                        "savePlaybook": {"id": "export_summary", "name": "Export Summary"},
                    },
                )
                self.assertFalse(is_err, b_save)
                self.assertIn("Playbook Saved: 'export_summary'", b_save)
            finally:
                c1.close()

            # Session 2 (fresh MCP process): verify Site Hint auto-injection, wait preset, 0-retry combobox alias, and playbook replay.
            c2 = _MCPClient(RUST_MCP_BIN, [f"--moli={MOLI_BIN}", f"--output-dir={out_dir}", f"--profiles-dir={prof_dir}", "--compact", "--diff"])
            try:
                c2.initialize()
                is_err, nav2 = c2.call_tool("browser_navigate", {"url": f"{self.origin}/v2-portal"})
                self.assertFalse(is_err, nav2)
                self.assertIn("- Site Hint (local host preset):", nav2)
                self.assertIn("export_summary(1ok/0fail)", nav2)
                self.assertIn("REPORT_READY", nav2)

                is_err, f_alias = c2.call_tool(
                    "browser_fill_form",
                    {"fields": [{"selector": "#vuln-combo", "mode": "combobox", "optionLabel": "Missing Authorization"}], "scrollToSubmit": False},
                )
                self.assertFalse(is_err, f_alias)
                self.assertIn("1/1 verified (0 retried, 0 failed)", f_alias)
                self.assertIn("aliasApplied=true", f_alias)

                is_err, b_replay = c2.call_tool("browser_batch", {"playbook": "export_summary"})
                self.assertFalse(is_err, b_replay)
                self.assertIn("replayed 'export_summary'", b_replay)
                self.assertIn("EXPORTED_OK", b_replay)
            finally:
                c2.close()

            # Session 3 (drift): 2 consecutive failures degrade playbook; re-saving self-heals.
            c3 = _MCPClient(RUST_MCP_BIN, [f"--moli={MOLI_BIN}", f"--output-dir={out_dir}", f"--profiles-dir={prof_dir}", "--compact", "--diff"])
            try:
                c3.initialize()
                is_err, nav3 = c3.call_tool("browser_navigate", {"url": f"{self.origin}/v2-portal-drifted"})
                self.assertFalse(is_err, nav3)

                is_err, fail1 = c3.call_tool("browser_batch", {"playbook": "export_summary"})
                self.assertTrue(is_err, fail1)
                self.assertIn("degraded gracefully", fail1)
                self.assertIn("degraded=false", fail1)
                self.assertIn("Advanced Menu", fail1)

                is_err, fail2 = c3.call_tool("browser_batch", {"playbook": "export_summary"})
                self.assertTrue(is_err, fail2)
                self.assertIn("degraded=true", fail2)

                is_err, healed = c3.call_tool(
                    "browser_batch",
                    {
                        "steps": [
                            {"action": "click", "role": "button", "text": "Advanced Menu"},
                            {"action": "click", "role": "menuitem", "text": "Download Summary"},
                        ],
                        "savePlaybook": {"id": "export_summary", "name": "Export Summary"},
                    },
                )
                self.assertFalse(is_err, healed)
                self.assertIn("EXPORTED_DRIFT_OK", healed)
                is_err, nav4 = c3.call_tool("browser_navigate", {"url": f"{self.origin}/v2-portal-drifted"})
                self.assertFalse(is_err, nav4)
                self.assertIn("export_summary(", nav4)
            finally:
                c3.close()

    def test_10_http_launcher_e2e_and_api_profile_auth_redaction(self) -> None:
        from sessfork.profiles import create_or_update_profile

        assert RUST_MCP_BIN is not None and MOLI_BIN is not None
        vendor_secret = "SF_E2E_VENDOR_SECRET_TOKEN_4291"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            moli_port = int(sock.getsockname()[1])

        moli_proc = subprocess.Popen(
            [str(MOLI_BIN), "serve", "--host", "127.0.0.1", "--port", str(moli_port)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        vendor_srv: Optional[http.server.ThreadingHTTPServer] = None
        api_proc: Optional[subprocess.Popen[str]] = None
        mcp_client: Optional[_MCPClient] = None

        try:
            moli_ws_url = ""
            for _ in range(80):
                try:
                    with opener.open(f"http://127.0.0.1:{moli_port}/json/version", timeout=0.5) as resp:
                        if resp.status == 200:
                            ver = json.loads(resp.read().decode("utf-8"))
                            moli_ws_url = str(ver.get("webSocketDebuggerUrl") or "")
                            if moli_ws_url:
                                break
                except Exception:
                    time.sleep(0.05)
            self.assertTrue(moli_ws_url.startswith("ws://127.0.0.1:"), f"Bad moli ws url: {moli_ws_url!r}")

            vendor_counts = {"start": 0, "stop": 0}
            counts_lock = threading.Lock()

            class _MockVendorHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: Any) -> None:
                    return

                def do_POST(self) -> None:
                    length = int(self.headers.get("Content-Length") or "0")
                    if length > 0:
                        _ = self.rfile.read(length)
                    if self.headers.get("Authorization") != f"Bearer {vendor_secret}":
                        payload = json.dumps({"ok": False, "error": "unauthorized"}).encode("utf-8")
                        self.send_response(401)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        self.wfile.write(payload)
                        return

                    if self.path == "/profiles/fp1/start":
                        with counts_lock:
                            vendor_counts["start"] += 1
                        payload = json.dumps({"cdp": {"web_socket_debugger_url": moli_ws_url}}).encode("utf-8")
                    elif self.path == "/profiles/fp1/stop":
                        with counts_lock:
                            vendor_counts["stop"] += 1
                        payload = json.dumps({"ok": True}).encode("utf-8")
                    else:
                        payload = json.dumps({"ok": False, "error": "not found"}).encode("utf-8")
                        self.send_response(404)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        self.wfile.write(payload)
                        return

                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

            vendor_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockVendorHandler)
            vendor_srv.daemon_threads = True
            vendor_port = int(vendor_srv.server_address[1])
            threading.Thread(target=vendor_srv.serve_forever, daemon=True).start()

            with tempfile.TemporaryDirectory(prefix="sessfork_e2e_http_launcher_") as td:
                tmp_p = Path(td)
                out_dir = tmp_p / "playwright-output"
                prof_dir = tmp_p / "profiles"
                state_file = tmp_p / "state.json"
                token_file = tmp_p / "api-token"
                out_dir.mkdir(mode=0o700)
                prof_dir.mkdir(mode=0o700)

                create_or_update_profile(
                    "fp-http-e2e",
                    profiles_dir=prof_dir,
                    emulation="passthrough",
                    vendor="shardbrowser",
                    external_id="fp1",
                    launcher={
                        "driver": "http",
                        "start": {
                            "method": "POST",
                            "url": f"http://127.0.0.1:{vendor_port}/profiles/fp1/start",
                            "headers": {"Authorization": f"Bearer {vendor_secret}"},
                            "body": {"headless": True},
                        },
                        "wsPointer": "/cdp/web_socket_debugger_url",
                        "stop": {
                            "method": "POST",
                            "url": f"http://127.0.0.1:{vendor_port}/profiles/fp1/stop",
                            "headers": {"Authorization": f"Bearer {vendor_secret}"},
                            "body": {},
                        },
                        "closeOnExit": True,
                    },
                )

                # Part A: Stdio MCP with `--profile=fp-http-e2e` (without `--moli`)
                mcp_client = _MCPClient(
                    RUST_MCP_BIN,
                    [
                        "--profile=fp-http-e2e",
                        f"--profiles-dir={prof_dir}",
                        f"--output-dir={out_dir}",
                    ],
                )
                mcp_client.initialize()
                is_err, nav = mcp_client.call_tool("browser_navigate", {"url": f"{self.origin}/whoami"})
                self.assertFalse(is_err, nav)
                self.assertTrue(_page_title(nav).startswith("WHOAMI:"), nav)
                with counts_lock:
                    self.assertEqual(vendor_counts, {"start": 1, "stop": 0})

                is_err, close_txt = mcp_client.call_tool("browser_close")
                self.assertFalse(is_err, close_txt)
                with counts_lock:
                    self.assertEqual(vendor_counts, {"start": 1, "stop": 1})
                mcp_client.close()
                mcp_client = None

                # Part B: `serve-api` `/v1/profiles` zero-leak redaction + `/start` & `/stop` lifecycle
                api_proc = subprocess.Popen(
                    [
                        str(RUST_MCP_BIN),
                        "serve-api",
                        "--port",
                        "0",
                        f"--moli={MOLI_BIN}",
                        f"--state-file={state_file}",
                        f"--profiles-dir={prof_dir}",
                        f"--output-dir={out_dir}",
                        f"--token-file={token_file}",
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                assert api_proc.stderr is not None
                base_url = ""
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    line = api_proc.stderr.readline()
                    if not line:
                        break
                    s = line.strip()
                    if s.startswith("{"):
                        info = json.loads(s)
                        if info.get("ready"):
                            base_url = str(info["baseUrl"])
                            break
                self.assertTrue(base_url.startswith("http://127.0.0.1:"), f"serve-api failed to report ready: {base_url!r}")
                api_token = token_file.read_text(encoding="utf-8").strip()
                self.assertTrue(api_token.startswith("sfk_"))

                def _api_call(method: str, path: str, body: Optional[Dict[str, Any]] = None) -> tuple[str, Dict[str, Any]]:
                    data = json.dumps(body).encode("utf-8") if body is not None else None
                    req = urllib.request.Request(
                        f"{base_url}{path}",
                        data=data,
                        method=method,
                        headers={
                            "Authorization": f"Bearer {api_token}",
                            "Content-Type": "application/json",
                        },
                    )
                    with opener.open(req, timeout=10) as resp:
                        raw = resp.read().decode("utf-8")
                        return raw, json.loads(raw)

                raw_list, data_list = _api_call("GET", "/v1/profiles")
                self.assertNotIn(vendor_secret, raw_list)
                self.assertNotIn("Authorization", raw_list)
                matching = [p for p in data_list["profiles"] if p.get("name") == "fp-http-e2e"]
                self.assertEqual(len(matching), 1)
                self.assertEqual(matching[0].get("launcherDriver"), "http")
                self.assertTrue(matching[0].get("hasLauncherAuth"))
                self.assertEqual(matching[0].get("emulation"), "passthrough")

                raw_one, data_one = _api_call("GET", "/v1/profiles/fp-http-e2e")
                self.assertNotIn(vendor_secret, raw_one)
                self.assertNotIn("Authorization", raw_one)
                self.assertEqual(data_one["profile"].get("launcherDriver"), "http")
                self.assertTrue(data_one["profile"].get("hasLauncherAuth"))

                _, started = _api_call("POST", "/v1/profiles/fp-http-e2e/start", {})
                self.assertTrue(started.get("ok"))
                self.assertEqual(started.get("engine"), "http")
                self.assertTrue(str(started.get("cdpWsUrl") or "").startswith("ws://127.0.0.1:"))
                with counts_lock:
                    self.assertEqual(vendor_counts, {"start": 2, "stop": 1})

                _, stopped = _api_call("POST", "/v1/profiles/fp-http-e2e/stop", {})
                self.assertTrue(stopped.get("ok"))
                with counts_lock:
                    self.assertEqual(vendor_counts, {"start": 2, "stop": 2})
        finally:
            if mcp_client is not None:
                mcp_client.close()
            if api_proc is not None:
                if api_proc.poll() is None:
                    api_proc.terminate()
                    try:
                        api_proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        api_proc.kill()
                        api_proc.wait(timeout=2)
                if api_proc.stderr is not None:
                    api_proc.stderr.close()
            if vendor_srv is not None:
                vendor_srv.shutdown()
                vendor_srv.server_close()
            if moli_proc.poll() is None:
                moli_proc.terminate()
                try:
                    moli_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    moli_proc.kill()
                    moli_proc.wait(timeout=2)

    def test_12_form_combobox_hidden_checkbox_and_cookie_batch_resilience(self) -> None:
        assert RUST_MCP_BIN is not None and MOLI_BIN is not None
        with tempfile.TemporaryDirectory(prefix="sf_e2e_edge_") as tmp:
            td_p = Path(tmp)
            out_dir = td_p / "out"
            out_dir.mkdir(mode=0o700)
            state_path = out_dir / "mixed_cookies_state.json"
            state_path.write_text(
                json.dumps(
                    {
                        "cookies": [
                            {
                                "name": "__Host-sess",
                                "value": "host_ok",
                                "domain": "example.com",
                                "path": "/",
                                "httpOnly": True,
                                "secure": True,
                                "sameSite": "Strict",
                            },
                            {
                                "name": "dot_tok",
                                "value": "dot_ok",
                                "domain": ".example.com",
                                "path": "/",
                                "httpOnly": False,
                                "secure": False,
                                "sameSite": "Lax",
                            },
                            {
                                "name": "local_ok",
                                "value": "v127",
                                "domain": "127.0.0.1",
                                "path": "/",
                                "httpOnly": False,
                                "secure": False,
                                "sameSite": "Lax",
                            },
                            # Malformed entries that must be dropped fail-closed without breaking the batch:
                            {
                                "name": "bad_host_port",
                                "value": "bad1",
                                "domain": "localhost:3000",
                                "path": "/",
                                "httpOnly": False,
                                "secure": False,
                                "sameSite": "Lax",
                            },
                            {
                                "name": "__Host-bad",
                                "value": "bad2",
                                "domain": "example.com",
                                "path": "/sub",
                                "httpOnly": True,
                                "secure": True,
                                "sameSite": "Lax",
                            },
                            {
                                "name": "bad_none",
                                "value": "bad3",
                                "domain": "127.0.0.1",
                                "path": "/",
                                "httpOnly": False,
                                "secure": False,
                                "sameSite": "None",
                            },
                        ],
                        "origins": [],
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(state_path, 0o600)

            client = _MCPClient(
                RUST_MCP_BIN,
                [f"--moli={MOLI_BIN}", f"--output-dir={out_dir}"],
            )
            try:
                client.initialize()

                # 1. Cookie batch resilience: valid cookies apply without -32602 even with mixed malformed cookies,
                #    reporting applied vs dropped invalid counts without leaking any cookie names/values.
                is_err, set_res = client.call_tool("browser_set_storage_state", {"filename": str(state_path)})
                self.assertFalse(is_err, set_res)
                self.assertIn("3 cookie(s), 0 origin(s) (droppedInvalidCookies=3).", set_res)
                for secret_tok in (
                    "bad_host_port",
                    "__Host-bad",
                    "bad_none",
                    "bad1",
                    "bad2",
                    "bad3",
                    "host_ok",
                    "dot_ok",
                    "v127",
                ):
                    self.assertNotIn(secret_tok, set_res)

                # Repeating the identical file hits cookies_unchanged == true and must preserve counts.
                is_err, set_res_cached = client.call_tool("browser_set_storage_state", {"filename": str(state_path)})
                self.assertFalse(is_err, set_res_cached)
                self.assertIn("3 cookie(s), 0 origin(s) (droppedInvalidCookies=3).", set_res_cached)

                is_err, whoami = client.call_tool("browser_navigate", {"url": f"{self.origin}/whoami"})
                self.assertFalse(is_err, whoami)
                title = _page_title(whoami)
                self.assertTrue(title.startswith("WHOAMI:"), whoami)
                payload = json.loads(title[len("WHOAMI:") :])
                self.assertIn("local_ok=v127", payload["cookie"])
                self.assertNotIn("bad_none", payload["cookie"])

                # 2. Form edge cases on /form-edge.
                is_err, nav_edge = client.call_tool("browser_navigate", {"url": f"{self.origin}/form-edge"})
                self.assertFalse(is_err, nav_edge)

                # 2a. Non-input <div role="combobox"> whose text does not update MUST fail verification.
                is_err, broken_res = client.call_tool(
                    "browser_fill_form",
                    {
                        "fields": [
                            {
                                "selector": "#broken-combo",
                                "mode": "combobox",
                                "optionLabel": "Unapplied Option",
                            }
                        ],
                        "scrollToSubmit": False,
                    },
                )
                self.assertFalse(is_err, broken_res)
                self.assertIn("0/1 verified", broken_res)
                self.assertIn("FAILED", broken_res)

                # 2b. <auto-complete> <input role="combobox"> + hidden custom checkbox by label alongside visible input.
                is_err, ok_res = client.call_tool(
                    "browser_fill_form",
                    {
                        "fields": [
                            {"label": "Item Title", "value": "Widget"},
                            {"label": "Accept Terms", "checked": True},
                            {
                                "label": "Tags",
                                "mode": "combobox",
                                "value": "Rust",
                                "optionLabel": "Rust",
                            },
                        ],
                        "scrollToSubmit": False,
                    },
                )
                self.assertFalse(is_err, ok_res)
                self.assertIn("3/3 verified", ok_res)

                is_err, chk_res = client.call_tool(
                    "browser_evaluate",
                    {"function": "() => document.getElementById('agree-hidden').checked"},
                )
                self.assertFalse(is_err, chk_res)
                self.assertEqual(chk_res.strip(), "true")

                # 2c. Blur closing popup without selecting an option MUST fail verification.
                is_err, blur_res = client.call_tool(
                    "browser_fill_form",
                    {
                        "fields": [
                            {
                                "selector": "#blur-close-combo",
                                "mode": "combobox",
                                "value": "Ghost",
                                "optionLabel": "Ghost Option",
                            }
                        ],
                        "scrollToSubmit": False,
                    },
                )
                self.assertFalse(is_err, blur_res)
                self.assertIn("0/1 verified", blur_res)
                self.assertIn("FAILED", blur_res)

                # 2d. Static helper text inside <auto-complete> wrapper must NOT falsely pass verification.
                is_err, static_res = client.call_tool(
                    "browser_fill_form",
                    {
                        "fields": [
                            {
                                "selector": "#ac-static-input",
                                "mode": "combobox",
                                "value": "Rust",
                                "optionLabel": "Rust",
                            }
                        ],
                        "scrollToSubmit": False,
                    },
                )
                self.assertFalse(is_err, static_res)
                self.assertIn("0/1 verified", static_res)
                self.assertIn("FAILED", static_res)

                # 2e. Hidden honeypot text input must NOT be matched when visible controls exist.
                is_err, honey_res = client.call_tool(
                    "browser_fill_form",
                    {
                        "fields": [{"label": "Secret Honeypot", "value": "bot"}],
                        "scrollToSubmit": False,
                    },
                )
                self.assertFalse(is_err, honey_res)
                self.assertIn("0/1 verified", honey_res)
                self.assertIn("No form control matched label 'Secret Honeypot'", honey_res)
                is_err, honey_val = client.call_tool(
                    "browser_evaluate",
                    {"function": "() => document.getElementById('honeypot-field').value"},
                )
                self.assertFalse(is_err, honey_val)
                self.assertEqual(honey_val.strip().strip('"'), "")

                # 2f. Exact label on hidden Radix-like <select> MUST win over prefix-matching visible combobox.
                is_err, inject_res = client.call_tool(
                    "browser_evaluate",
                    {
                        "function": """() => {
                          const form = document.getElementById('edge-form');
                          const wrap = document.createElement('div');
                          wrap.innerHTML = '<label id="radix-city-lbl" for="radix-city" style="display:inline-block">City</label>'
                            + '<select id="radix-city" aria-hidden="true" style="display:none"><option value="">--</option><option value="sea">Seattle</option><option value="nyc">New York</option></select>'
                            + '<input id="city-code-combo" role="combobox" aria-label="City code" value="" />';
                          form.appendChild(wrap);
                          return true;
                        }"""
                    },
                )
                self.assertFalse(is_err, inject_res)

                is_err, inspected_edge = client.call_tool("browser_inspect_forms", {})
                self.assertFalse(is_err, inspected_edge)
                self.assertIn('select "City"', inspected_edge)
                self.assertIn("Seattle", inspected_edge)
                self.assertNotIn("Secret Honeypot", inspected_edge)

                is_err, city_res = client.call_tool(
                    "browser_fill_form",
                    {
                        "fields": [{"label": "City", "mode": "combobox", "optionLabel": "Seattle"}],
                        "scrollToSubmit": False,
                    },
                )
                self.assertFalse(is_err, city_res)
                self.assertIn("1/1 verified", city_res)
                is_err, city_state = client.call_tool(
                    "browser_evaluate",
                    {
                        "function": "() => ({ sel: document.getElementById('radix-city').value, combo: document.getElementById('city-code-combo').value })"
                    },
                )
                self.assertFalse(is_err, city_state)
                self.assertEqual(json.loads(city_state), {"sel": "sea", "combo": ""})

                is_err, city_mix_res = client.call_tool(
                    "browser_fill_form",
                    {
                        "fields": [
                            {"label": "City", "value": "New York"},
                            {"label": "Secret Honeypot", "value": "bot"},
                        ],
                        "scrollToSubmit": False,
                    },
                )
                self.assertFalse(is_err, city_mix_res)
                self.assertIn("1/2 verified", city_mix_res)
                self.assertIn("No form control matched label 'Secret Honeypot'", city_mix_res)
                is_err, city_state2 = client.call_tool(
                    "browser_evaluate",
                    {
                        "function": "() => ({ sel: document.getElementById('radix-city').value, combo: document.getElementById('city-code-combo').value, hp: document.getElementById('honeypot-field').value })"
                    },
                )
                self.assertFalse(is_err, city_state2)
                self.assertEqual(json.loads(city_state2), {"sel": "nyc", "combo": "", "hp": ""})
            finally:
                client.close()

    def _receipt_client(self, idle: int = 60, *extra: str) -> _MCPClient:
        assert RUST_MCP_BIN is not None and MOLI_BIN is not None
        tmp = tempfile.TemporaryDirectory(prefix="sf_e2e_receipts_")
        self.addCleanup(tmp.cleanup)
        client = _MCPClient(RUST_MCP_BIN, [
            f"--profiles-dir={tmp.name}/profiles",
            f"--moli={MOLI_BIN}", f"--output-dir={tmp.name}/out", f"--idle-timeout-secs={idle}", *extra,
        ])
        self.addCleanup(client.close)
        client.initialize()
        return client

    def test_private_baseline_keeps_only_issued_refs(self) -> None:
        client = self._receipt_client(60, "--toolset=full")
        url = self.origin + "/action-receipts"
        error, page = client.call_tool("browser_navigate", {"url": url})
        self.assertFalse(error, page)
        old = re.search(r'button "Show"[^\n]*\[ref=(e\d+)\]', page)
        self.assertIsNotNone(old, page)
        self.assertFalse(client.call_tool("browser_navigate", {"url": url, "snapshot": False})[0])
        error, rejected = client.call_tool("browser_batch", {"steps": [
            {"action": "click", "ref": old.group(1)},
        ]})
        self.assertTrue(error, rejected)
        self.assertIn("not found", rejected)
        self.assertFalse(client.call_tool("browser_navigate", {"url": url, "snapshot": False})[0])
        error, found = client.call_tool("browser_find", {"text": "Show", "role": "button"})
        self.assertFalse(error, found)
        current = re.search(r'\[ref=(e\d+)\]', found)
        self.assertIsNotNone(current, found)
        error, clicked = client.call_tool("browser_click", {"ref": current.group(1)})
        self.assertFalse(error, clicked)
        self.assertIn("Expanded", clicked)

    def test_private_baseline_diff_does_not_reactivate_old_page_refs(self) -> None:
        client = self._receipt_client(60, "--toolset=full")
        for mode in ("action", "direct", "truncated"):
            with self.subTest(mode=mode):
                err, page = client.call_tool("browser_navigate", {"url": self.origin + "/flat-link-main"})
                self.assertFalse(err, page)
                old = re.search(r'link "Third"[^\n]*\[ref=(e\d+)\]', page)
                self.assertIsNotNone(old, page)
                stale = old.group(1)
                _E2ETestHandler.writes.clear()
                self.assertFalse(client.call_tool("browser_navigate", {
                    "url": self.origin + "/action-receipts", "snapshot": False,
                })[0])
                if mode == "truncated":
                    self.assertFalse(client.call_tool("browser_evaluate", {"function": """() => {
                        for (const id of ['redirect', 'drop', 'post'])
                            document.getElementById(id).textContent = id + '-' + 'X'.repeat(175);
                    }"""})[0])
                    err, change = client.call_tool("browser_click", {
                        "selector": "#view", "compact": True, "diff": True,
                    })
                    self.assertFalse(err, change)
                    self.assertNotIn(f"[ref={stale}]", change)
                    err, diff = client.call_tool("browser_snapshot", {
                        "compact": True, "diff": True, "maxChars": 512,
                    })
                    self.assertFalse(err, diff)
                    self.assertIn("[ref=e2]", diff)
                    self.assertNotIn(f"[ref={stale}]", diff)
                elif mode == "action":
                    err, change = client.call_tool("browser_click", {"selector": "#view", "diff": True})
                    self.assertFalse(err, change)
                    self.assertNotIn(f"[ref={stale}]", change)
                    shown = re.search(r'button "Details"[^\n]*\[ref=(e\d+)\]', change)
                    self.assertIsNotNone(shown, change)
                    err, clicked = client.call_tool("browser_click", {"ref": shown.group(1), "diff": True})
                    self.assertFalse(err, clicked)
                else:
                    self.assertTrue(client.call_tool("browser_click", {"ref": stale})[0])
                if mode != "truncated":
                    err, diff = client.call_tool("browser_snapshot", {"diff": True})
                    self.assertFalse(err, diff)
                    self.assertIn("no changes", diff)
                err, rejected = client.call_tool("browser_batch", {"steps": [{"action": "click", "ref": stale}]})
                self.assertEqual(_E2ETestHandler.writes, [])
                self.assertTrue(err, rejected)
                self.assertIn("not found", rejected)

    def test_form_generic_challenge_id_needs_corroboration(self) -> None:
        assert RUST_MCP_BIN is not None and MOLI_BIN is not None
        for layout in (False, True):
            with self.subTest(layout=layout), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                client = _MCPClient(RUST_MCP_BIN, [
                    f"--profiles-dir={root / 'profiles'}", f"--output-dir={root / 'out'}",
                    f"--moli={MOLI_BIN}", "--no-handoff", *(["--layout"] if layout else []),
                ])
                try:
                    site = root / "sites" / "127.0.0.1.json"
                    error, text = client.call_tool("browser_navigate", {"url": self.origin + "/math-quiz"})
                    self.assertFalse(error, text)
                    error, text = client.call_tool("browser_inspect_forms")
                    self.assertFalse(error, text)
                    self.assertNotIn("CAPTCHA Hint:", text)
                    if site.exists():
                        self.assertEqual(json.loads(site.read_text()).get("knownCaptcha", "none"), "none")
                    # A provider-specific form action is independent corroboration.
                    error, text = client.call_tool("browser_evaluate", {
                        "function": "()=>document.forms[0].setAttribute('action','/?__cf_chl_test=1')",
                    })
                    self.assertFalse(error, text)
                    error, text = client.call_tool("browser_inspect_forms")
                    self.assertFalse(error, text)
                    self.assertIn("visible_challenge", text)
                    self.assertEqual(json.loads(site.read_text())["knownCaptcha"], "turnstile")
                finally:
                    client.close()

    def test_14_file_selection_sends_one_change(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            file = Path(root) / "sample.txt"
            file.write_bytes(b"upload-once")
            for layout in (False, True):
                with self.subTest(layout=layout):
                    client = self._receipt_client(60, f"--upload-root={root}", *(["--layout"] if layout else []))
                    _E2ETestHandler.uploads.clear()
                    error, text = client.call_tool("browser_navigate", {"url": self.origin + "/action-receipts"})
                    self.assertFalse(error, text)
                    error, text = client.call_tool("browser_file_upload", {"selector": "#file", "paths": [str(file)]})
                    self.assertFalse(error, text)
                    self.assertIn("Upload Verified", text)
                    error, count = client.call_tool("browser_evaluate", {
                        "function": "()=>Number(document.getElementById('file').dataset.inputs)",
                    })
                    self.assertFalse(error, count)
                    self.assertEqual(_E2ETestHandler.uploads, [b"upload-once"])
                    self.assertEqual(json.loads(count), 1)
                    error, text = client.call_tool("browser_file_upload", {"selector": "#pick", "paths": [str(file)]})
                    self.assertFalse(error, text)
                    self.assertIn("Upload Verified", text)
                    self.assertNotIn("WARNING: NO_OP", text)
                    self.assertEqual(_E2ETestHandler.uploads, [b"upload-once"])

    def test_14_background_failure_is_not_an_action_failure(self) -> None:
        client = self._receipt_client()
        for target, endpoint in [("#local", "/stats"), ("#view", "/previous-write"), ("#direct", "/save-error")]:
            with self.subTest(target=target):
                _E2ETestHandler.writes.clear()
                error, text = client.call_tool("browser_navigate", {"url": self.origin + "/action-receipts"})
                self.assertFalse(error, text)
                if target == "#view":
                    error, text = client.call_tool("browser_click", {"selector": "#earlier"})
                    self.assertFalse(error, text)
                    self.assertNotIn("/previous-write", text)
                error, text = client.call_tool("browser_click", {"selector": target})
                self.assertEqual(_E2ETestHandler.writes, [endpoint])
                self.assertIn(endpoint + " -> 500", text)
                if target == "#direct":
                    self.assertTrue(error, text)
                    self.assertIn("WRITE_FAILED", text)
                else:
                    self.assertFalse(error, text)
                    self.assertIn("WRITE_UNCONFIRMED", text)
                    self.assertIn("Do not repeat", text)
                if target == "#local":
                    _, value = client.call_tool("browser_evaluate", {"function": "()=>localStorage.getItem('draft')"})
                    self.assertEqual(json.loads(value), "saved")

    def test_13_uncertain_writes_and_blocked_batch(self) -> None:
        client = self._receipt_client()
        url = self.origin + "/action-receipts"
        _E2ETestHandler.writes.clear()
        for selector, path in [("#redirect", "/redirect-save"), ("#drop", "/lost-reply")]:
            with self.subTest(selector=selector):
                self.assertFalse(client.call_tool("browser_navigate", {"url": url})[0])
                error, text = client.call_tool("browser_click", {"selector": selector})
                self.assertEqual(_E2ETestHandler.writes.count(path), 1)
                self.assertFalse(error, text)
                self.assertIn("WRITE_UNCONFIRMED", text)
                self.assertIn("Do not repeat", text)
        locked = {"action": "click", "selector": "#locked"}
        steps = [{"action": "click", "selector": "#post"}, {"action": "wait_for", "text": "Result", "time": 1}]
        for index, (blocked, diff) in enumerate([(False, False), (True, False), (True, True)], 1):
            with self.subTest(blocked=blocked, diff=diff):
                self.assertFalse(client.call_tool("browser_navigate", {"url": url})[0])
                batch = steps + [locked] if blocked else steps
                error, text = client.call_tool("browser_batch", {"steps": batch, "diff": diff})
                self.assertEqual(_E2ETestHandler.writes.count("/save-error"), index)
                self.assertTrue(error, text)
                self.assertIn("WRITE_FAILED", text)
                self.assertIn("/save-error -> 500", text)
                self.assertNotIn("WARNING: NO_OP", text)
                if blocked:
                    self.assertIn("disabled", text)
        error, text = client.call_tool("browser_batch", {
            "steps": [{"action": "click", "selector": "#show"}, locked], "diff": True,
        })
        self.assertFalse(error, text)
        self.assertIn("INCOMPLETE", text)
        self.assertIn("Expanded", text)
        error, text = client.call_tool("browser_batch", {"steps": [locked], "diff": True})
        self.assertFalse(error, text)
        self.assertIn("WARNING: NO_OP", text)
        self.assertNotIn("WRITE_FAILED", text)

    def test_13_download_stays_with_originating_tab(self) -> None:
        client = self._receipt_client()
        tabs = []
        for ctx in ("separateA", "separateB"):
            error, text = client.call_tool("browser_tabs", {"action": "new", "isolatedContext": ctx})
            self.assertFalse(error, text)
            error, text = client.call_tool("browser_navigate", {"url": self.origin + "/action-receipts"})
            self.assertFalse(error, text)
            tabs.append(re.findall(r"- Tab ID: (\S+)", text)[0])
        a, b = tabs
        self.assertNotEqual(a, b)
        error, text = client.call_tool("browser_evaluate", {
            "tabId": a, "function": "()=>document.getElementById('doc').click()",
        })
        self.assertFalse(error, text)
        error, text = client.call_tool("browser_wait_for", {"tabId": b, "download": True, "time": 0.5})
        self.assertTrue(error, text)
        self.assertIn("Timed out", text)
        self.assertNotIn("fromA", text)
        error, text = client.call_tool("browser_wait_for", {"tabId": a, "download": True, "time": 2})
        self.assertFalse(error, text)
        self.assertIn("fromA.txt (9 bytes)", text)

    def test_13_simultaneous_downloads_keep_their_own_bytes(self) -> None:
        client = self._receipt_client()

        def invoke(name, **kwargs):
            error, text = client.call_tool("browser_" + name, kwargs)
            self.assertFalse(error, text)
            return text

        def tab(ctx):
            invoke("tabs", action="new", isolatedContext=ctx)
            page = invoke("navigate", url=self.origin + "/action-receipts")
            return re.findall(r"- Tab ID: (\S+)", page)[0]

        def start(tid, source):
            filename = "unique.txt" if source == "unique" else "shared.txt"
            invoke("evaluate", tabId=tid, function=(
                "()=>{const a=document.getElementById('doc');"
                f"a.download='{filename}';a.href='/{source}-export';a.click()}}"
            ))

        def collect(tid, expected):
            receipt = invoke("wait_for", tabId=tid, download=True, time=2)
            paths = re.findall(r"Download Saved: (.+) \(4 bytes\)", receipt)
            self.assertEqual(len(paths), 1, receipt)
            path = Path(paths[0])
            self.assertEqual(path.read_bytes(), expected)
            return path

        a, b = tab("slow"), tab("fast")
        for source, close in (("fast", False), ("unique", False), ("fast", True)):
            with self.subTest(source=source, close=close):
                _E2ETestHandler.slow_started.clear()
                _E2ETestHandler.release_slow.clear()
                try:
                    start(a, "slow")
                    self.assertTrue(_E2ETestHandler.slow_started.wait(2))
                    if close:
                        invoke("tabs", action="close", tabId=a)
                    start(b, source)
                    fast = collect(b, b"fast")
                finally:
                    _E2ETestHandler.release_slow.set()
                if not close:
                    self.assertNotEqual(fast, collect(a, b"slow"))
                    self.assertEqual(fast.read_bytes(), b"fast")
        start(b, "fast")
        self.assertNotEqual(fast, collect(b, b"fast"))

    def test_13_new_tab_after_isolated_idle(self) -> None:
        client = self._receipt_client(idle=1)
        url = self.origin + "/action-receipts"
        new = {"action": "new", "isolatedContext": "separateB"}
        self.assertFalse(client.call_tool("browser_tabs", new)[0])
        self.assertFalse(client.call_tool("browser_navigate", {"url": url})[0])
        time.sleep(1.5)
        for list_tabs in (False, True):
            if list_tabs:
                self.assertFalse(client.call_tool("browser_tabs", {"action": "list"})[0])
            for opts in ({}, {"newTab": True}):
                with self.subTest(list_tabs=list_tabs, opts=opts):
                    error, text = client.call_tool("browser_navigate", {"url": url, **opts})
                    self.assertTrue(error, text)
                    self.assertIn("browser_tabs", text)
        self.assertFalse(client.call_tool("browser_tabs", new)[0])
        error, text = client.call_tool("browser_navigate", {"url": url, "newTab": True})
        self.assertFalse(error, text)
        self.assertIn("Context: separateB", client.call_tool("browser_trace", {"action": "summary"})[1])

    def test_13_short_confirmation_keeps_main_content(self) -> None:
        client = self._receipt_client()
        for links in ("2", "3", "nav"):
            with self.subTest(links=links):
                error, text = client.call_tool("browser_navigate", {
                    "url": f"{self.origin}/checkout?links={links}", "snapshot": False,
                    "useSiteHints": False, "waitForText": "ref1",
                })
                self.assertFalse(error, text)
                # Explicit scope keeps learned site preferences out of this check.
                error, text = client.call_tool("browser_extract_markdown", {"mainOnly": True})
                self.assertFalse(error, text)
                if links == "nav":
                    self.assertIn("Terms apply", text)
                    self.assertIn("only links", text)
                else:
                    self.assertIn("Saved!", text)
                    self.assertIn("Order accepted", text)
                    self.assertNotIn("Terms apply", text)

    def test_markdown_link_fallback_does_not_hide_later_results(self) -> None:
        client = self._receipt_client()

        def read(path: str) -> str:
            error, text = client.call_tool("browser_navigate", {
                "url": self.origin + path, "snapshot": False, "extract": "markdown",
                "maxChars": 512, "useSiteHints": False, "waitUntil": "domcontentloaded",
            })
            self.assertFalse(error, text)
            return text

        self.assertIn("only links", read("/checkout?links=nav"))
        short = read("/checkout?links=3")
        self.assertIn("Saved!", short)
        self.assertNotIn("Terms apply", short)
        # Explicit full-page reads still work and can create a legacy body preference.
        error, full = client.call_tool("browser_extract_markdown", {"mainOnly": False})
        self.assertFalse(error, full)
        self.assertIn("Terms apply", full)
        loaded = read("/main-loading")
        self.assertIn("Fresh result", loaded)
        self.assertNotIn("Outside promo", loaded)

    def test_markdown_uncorroborated_body_preserves_links(self) -> None:
        client = self._receipt_client()
        error, text = client.call_tool("browser_navigate", {
            "url": self.origin + "/flat-link-main", "extract": "markdown", "snapshot": False,
        })
        self.assertFalse(error, text)
        self.assertIn("Read Status: SUCCESS", text)
        self.assertIn("[First]", text)
        self.assertIn("[Third]", text)

    def test_export_playbook_uses_current_download_when_page_does_not_change(self) -> None:
        client = self._receipt_client()
        click = {"action": "click", "selector": "#doc"}
        wait = {"action": "wait_for", "download": True, "time": 2}
        for name, steps in (("direct", [click]), ("waited", [click, wait])):
            with self.subTest(name=name):
                self.assertFalse(client.call_tool("browser_navigate", {"url": self.origin + "/export-check"})[0])
                error, text = client.call_tool("browser_batch", {
                    "steps": steps, "savePlaybook": {"id": name}, "diff": True,
                })
                self.assertFalse(error, text)
                self.assertIn("Playbook Saved", text)
                self.assertIn("DOWNLOAD_SAVED |", text)
                self.assertIn("(9 bytes)", text)
                self.assertNotIn("WARNING: NO_OP", text)
                for _ in range(2):
                    error, replay = client.call_tool("browser_batch", {"playbook": name, "diff": True})
                    self.assertFalse(error, replay)
                    self.assertIn("0fail, degraded=false", replay)
                    self.assertIn("(9 bytes)", replay)

    def test_export_old_download_after_ui_change_does_not_save(self) -> None:
        client = self._receipt_client()
        self.assertFalse(client.call_tool("browser_navigate", {"url": self.origin + "/action-receipts"})[0])
        self.assertFalse(client.call_tool("browser_evaluate", {
            "function": "()=>document.getElementById('doc').click()",
        })[0])
        time.sleep(0.2)
        error, text = client.call_tool("browser_batch", {
            "steps": [{"action": "click", "selector": "#show"},
                      {"action": "wait_for", "download": True, "time": 1}],
            "savePlaybook": {"id": "oldexport"},
        })
        self.assertFalse(error, text)
        self.assertIn("(9 bytes)", text)
        self.assertNotIn("Playbook Saved", text)
        self.assertIn("INCOMPLETE", text)
        error, replay = client.call_tool("browser_batch", {"playbook": "oldexport"})
        self.assertTrue(error, replay)
        self.assertIn("not found", replay)

    def test_export_during_leading_wait_is_not_the_click_result(self) -> None:
        client = self._receipt_client()
        self.assertFalse(client.call_tool("browser_navigate", {"url": self.origin + "/action-receipts"})[0])
        self.assertFalse(client.call_tool("browser_evaluate", {"function": """() => {
            setTimeout(() => document.querySelector('#doc').click(), 140);
        }"""})[0])
        error, text = client.call_tool("browser_batch", {
            "steps": [{"action": "wait_for", "time": 0.45},
                      {"action": "click", "selector": "#show"},
                      {"action": "wait_for", "download": True, "time": 0.6}],
            "savePlaybook": {"id": "leadingwait"},
        })
        self.assertFalse(error, text)
        self.assertIn("(9 bytes)", text)
        self.assertIn("INCOMPLETE", text)
        self.assertNotIn("Playbook Saved", text)
        self.assertTrue(client.call_tool("browser_batch", {"playbook": "leadingwait"})[0])
        error, text = client.call_tool("browser_batch", {
            "steps": [{"action": "wait_for", "time": 0.05},
                      {"action": "click", "selector": "#doc"},
                      {"action": "wait_for", "download": True, "time": 1}],
            "savePlaybook": {"id": "realexport"},
        })
        self.assertFalse(error, text)
        self.assertIn("Playbook Saved", text)
        self.assertIn("(9 bytes)", text)

    def test_export_waits_for_new_file_even_when_old_file_is_ready(self) -> None:
        client = self._receipt_client()
        self.assertFalse(client.call_tool("browser_navigate", {"url": self.origin + "/action-receipts"})[0])
        self.assertFalse(client.call_tool("browser_evaluate", {"function": """() => {
            const doc = document.querySelector('#doc');
            doc.click();
            document.querySelector('#show').addEventListener('click', () => setTimeout(() => {
                doc.href = '/unique-export';
                doc.click();
            }, 250));
        }"""})[0])
        time.sleep(0.2)
        error, text = client.call_tool("browser_batch", {
            "steps": [{"action": "click", "selector": "#show"},
                      {"action": "wait_for", "download": True, "time": 2}],
            "savePlaybook": {"id": "newexport"},
        })
        self.assertFalse(error, text)
        self.assertIn("(4 bytes)", text)
        self.assertNotIn("(9 bytes)", text)
        self.assertIn("Playbook Saved", text)
        error, older = client.call_tool("browser_wait_for", {"download": True, "time": 1})
        self.assertFalse(error, older)
        self.assertIn("(9 bytes)", older)

    def test_playbook_cross_host_is_saved_at_start(self) -> None:
        client = self._receipt_client()
        url = self.origin + "/cross-start"
        # Arrive via a page-initiated redirect between calls. Neither the cached
        # previous page nor the destination should own the new playbook.
        self.assertFalse(client.call_tool("browser_navigate", {
            "url": f"http://localhost:{self.port}/receipt-end",
        })[0])
        self.assertFalse(client.call_tool("browser_evaluate", {
            "function": f"() => setTimeout(() => location.href = {json.dumps(url)}, 25)",
        })[0])
        time.sleep(0.3)
        error, text = client.call_tool("browser_batch", {
            "steps": [{"action": "click", "selector": "#next"}],
            "savePlaybook": {"id": "crosshost"},
        })
        self.assertFalse(error, text)
        self.assertIn("Playbook Saved", text)
        self.assertIn(f"http://localhost:{self.port}/receipt-end", text)
        self.assertFalse(client.call_tool("browser_navigate", {"url": url})[0])
        error, text = client.call_tool("browser_batch", {"playbook": "crosshost"})
        self.assertFalse(error, text)
        self.assertIn("0fail, degraded=false", text)
        self.assertIn(f"http://localhost:{self.port}/receipt-end", text)

    def test_export_does_not_override_failure_block_or_preexisting_file(self) -> None:
        client = self._receipt_client()
        click = {"action": "click", "selector": "#doc"}
        wait = {"action": "wait_for", "download": True, "time": 2}
        idle = {"action": "click", "selector": "#idle"}
        for name, steps in (
            ("older", [idle, wait]),
            ("blocked", [click, wait, {"action": "click", "selector": "#locked"}]),
            ("failed", [{"action": "click", "selector": "#fail"}, click, wait]),
        ):
            with self.subTest(name=name):
                self.assertFalse(client.call_tool("browser_navigate", {"url": self.origin + "/export-check"})[0])
                if name == "older":
                    error, text = client.call_tool("browser_evaluate", {
                        "function": "()=>document.getElementById('doc').click()",
                    })
                    self.assertFalse(error, text)
                    time.sleep(0.2)
                error, text = client.call_tool("browser_batch", {
                    "steps": steps, "savePlaybook": {"id": name}, "diff": True,
                })
                self.assertEqual(error, name == "failed", text)
                self.assertIn("(9 bytes)", text)
                self.assertNotIn("Playbook Saved", text)
                self.assertNotIn("DOWNLOAD_SAVED |", text)
                if name == "failed":
                    self.assertIn("WRITE_FAILED", text)

    def test_13_isolated_idle_blocks_non_tab_tools_without_polluting_default(self) -> None:
        assert RUST_MCP_BIN is not None and MOLI_BIN is not None
        with tempfile.TemporaryDirectory(prefix="sf_iso_exp_") as tmp:
            root = Path(tmp)
            out_dir = root / "out"
            out_dir.mkdir(parents=True, exist_ok=True)
            iso_state = out_dir / "iso_state.json"
            iso_state.write_text(json.dumps({
                "cookies": [{"name": "iso_leak", "value": "SECRET_ISO", "domain": "127.0.0.1", "path": "/"}],
                "origins": [{"origin": self.origin, "localStorage": [{"name": "iso_ls", "value": "LEAK"}]}],
            }), encoding="utf-8")
            client = _MCPClient(RUST_MCP_BIN, [
                f"--profiles-dir={root / 'profiles'}",
                f"--moli={MOLI_BIN}", f"--output-dir={out_dir}", "--idle-timeout-secs=1",
            ])
            self.addCleanup(client.close)
            client.initialize()
            self.assertFalse(client.call_tool("browser_tabs", {"action": "new", "isolatedContext": "separateB"})[0])
            self.assertFalse(client.call_tool("browser_navigate", {"url": self.origin + "/whoami"})[0])
            time.sleep(1.5)

            for after_list in (False, True):
                if after_list:
                    err, listed = client.call_tool("browser_tabs", {"action": "list"})
                    self.assertFalse(err, listed)
                    self.assertIn("expired isolated session", listed)
                    self.assertNotIn("(current)", listed)
                for tool, args in (
                    ("browser_set_storage_state", {"filename": str(iso_state)}),
                    ("browser_scout", {"urls": [self.origin + "/whoami"]}),
                    ("browser_evaluate", {"function": "()=>1+1"}),
                ):
                    with self.subTest(after_list=after_list, tool=tool):
                        err, msg = client.call_tool(tool, args)
                        self.assertTrue(err, msg)
                        self.assertIn("Isolated tab expired", msg)
                        self.assertIn("browser_tabs", msg)

            self.assertFalse(client.call_tool("browser_tabs", {"action": "select", "index": 0})[0])
            err, page = client.call_tool("browser_navigate", {"url": self.origin + "/whoami"})
            self.assertFalse(err, page)
            self.assertNotIn("SECRET_ISO", page)
            self.assertNotIn("iso_ls", page)

            self.assertFalse(client.call_tool("browser_tabs", {"action": "new", "isolatedContext": "separateC"})[0])
            err, val = client.call_tool("browser_evaluate", {"function": "()=>40+2"})
            self.assertFalse(err, val)
            self.assertEqual(json.loads(val), 42)

    def test_14_new_text_does_not_prove_which_write_failed(self) -> None:
        client = self._receipt_client()
        for selector, expected, endpoint in (
            ("#local", "Stored", "/stats"), ("#view", "Details", "/previous-write"),
        ):
            with self.subTest(selector=selector):
                _E2ETestHandler.writes.clear()
                self.assertFalse(client.call_tool("browser_navigate", {"url": self.origin + "/action-receipts"})[0])
                if selector == "#view":
                    self.assertFalse(client.call_tool("browser_click", {"selector": "#earlier"})[0])
                error, text = client.call_tool("browser_batch", {"steps": [
                    {"action": "click", "selector": selector},
                    {"action": "wait_for", "text": expected, "time": 1},
                ]})
                self.assertEqual(_E2ETestHandler.writes, [endpoint])
                self.assertIn(endpoint + " -> 500", text)
                self.assertFalse(error, text)
                self.assertIn("WRITE_UNCONFIRMED", text)
                self.assertIn("Do not repeat", text)
                if selector == "#local":
                    error, value = client.call_tool("browser_evaluate", {
                        "function": "()=>localStorage.getItem('draft')",
                    })
                    self.assertFalse(error, value)
                    self.assertEqual(json.loads(value), "saved")

    def test_14_wait_evidence_stays_with_its_action(self) -> None:
        client = self._receipt_client()
        pause = {"action": "wait_for", "time": 0.1}
        for steps, expected, failed in (
            ([{"action": "press_key", "key": "Enter"}], "Result", True),
            ([{"action": "click", "selector": "#post"}, pause], "Result", True),
            ([{"action": "click", "selector": "#local"}, pause], "Stored", False),
            ([{"action": "click", "selector": "#local"}, pause,
              {"action": "click", "selector": "#view"}], "Details", False),
        ):
            with self.subTest(steps=steps):
                _E2ETestHandler.writes.clear()
                self.assertFalse(client.call_tool("browser_navigate", {"url": self.origin + "/action-receipts"})[0])
                self.assertFalse(client.call_tool("browser_evaluate", {"function": """() => {
                    document.body.onkeydown = e => {
                        if (e.key === 'Enter') { e.preventDefault(); document.querySelector('#post').click(); }
                    };
                    document.body.tabIndex = 1;
                    document.body.focus();
                    const view = document.querySelector('#view');
                    view.onclick = () => setTimeout(() => { view.textContent = 'Details'; }, 60);
                }"""})[0])
                error, text = client.call_tool("browser_batch", {"steps": [
                    *steps, {"action": "wait_for", "text": expected, "time": 1},
                ]})
                self.assertEqual(_E2ETestHandler.writes, ["/save-error" if failed else "/stats"])
                self.assertEqual(error, failed, text)
                self.assertIn("WRITE_FAILED" if failed else "WRITE_UNCONFIRMED", text)

    def test_14_batch_text_waits_track_only_new_async_changes(self) -> None:
        client = self._receipt_client()
        click = {"action": "click", "selector": "#local"}

        def wait(text):
            return {"action": "wait_for", "text": text, "time": 1}

        busy = """() => {
            const p = document.querySelector('p');
            document.querySelector('#local').addEventListener('click', () => {
                p.textContent = 'Busy';
                setTimeout(() => p.textContent = 'AlreadyHere', 110);
            });
        }"""
        keyboard = """() => {
            document.body.onkeydown = e => {
                if (e.key === 'Enter') { e.preventDefault(); document.querySelector('#local').click(); }
            };
            document.body.tabIndex = 1;
            document.body.focus();
        }"""
        enter = {"action": "press_key", "key": "Enter"}
        typed = {"action": "type", "selector": "#field", "text": "Alice"}
        submit = dict(typed, submit=True, allowMidSubmit=True)
        controls = """() => {
            document.body.insertAdjacentHTML('beforeend',
                '<input type="checkbox" id="check"><select id="pick"><option>A</option><option>B</option></select>');
            for (const id of ['check', 'pick'])
                document.getElementById(id).onchange = () => document.querySelector('#local').click();
        }"""
        check = {"action": "check", "selector": "#check", "checked": True}
        pick = {"action": "select", "selector": "#pick", "value": "B"}
        field_write = """() => {
            document.querySelector('#field').oninput = () => {
                localStorage.setItem('draft', 'saved');
                fetch('/stats', {method:'POST'});
            };
            const view = document.querySelector('#direct');
            view.onclick = () => setTimeout(() => view.textContent = 'Details', 60);
        }"""
        prior_write = f"""() => {{
            ({controls})();
            ({field_write})();
            for (const id of ['check', 'pick'])
                document.getElementById(id).onchange = document.querySelector('#direct').onclick;
        }}"""
        for name, setup, steps, failed in (
            ("multiple", None, [{"action": "click", "selector": "#delayed_post"},
                                wait("AlreadyHere"), wait("Result")], True),
            ("hidden", """() => {
                document.body.insertAdjacentHTML('beforeend', '<span style="display:none">Result</span>');
            }""", [{"action": "click", "selector": "#delayed_post"}, wait("Result")], True),
            ("aria", """() => {
                const el = document.querySelector('#local');
                el.addEventListener('click', () => el.setAttribute('aria-label', 'DraftConfirmed'));
            }""", [click, wait("DraftConfirmed")], False),
            ("progress", """() => {
                const b = document.querySelector('#delayed_post');
                b.onclick = () => {
                    b.textContent = 'Waiting';
                    setTimeout(() => fetch('/save-error', {method:'POST'}).then(() => b.textContent = 'Result'), 160);
                };
            }""",
             [{"action": "click", "selector": "#delayed_post"},
              wait("Waiting"), {"action": "wait_for", "anyText": ["Result", "Done"], "time": 1}], True),
            ("restored", busy, [click, wait("AlreadyHere")], False),
            ("gone", busy, [click, {"action": "wait_for", "textGone": "Busy", "time": 1}], False),
            ("microtask", """() => {
                document.querySelector('#local').onclick = function() {
                    localStorage.setItem('draft', 'saved');
                    Promise.resolve().then(() => Promise.resolve().then(() => this.textContent = 'Stored'));
                    fetch('/stats', {method:'POST'});
                };
            }""", [click, wait("Stored")], False),
            ("keydown", keyboard, [enter, wait("Stored")], False),
            ("keyup", keyboard.replace("onkeydown", "onkeyup"), [enter, wait("Stored")], False),
            ("submit", keyboard, [submit, wait("Stored")], False),
            ("submit-up", keyboard.replace("onkeydown", "onkeyup"), [submit, wait("Stored")], False),
            ("check", controls, [check, wait("AlreadyHere"), wait("Stored")], False),
            ("select", controls, [pick, wait("AlreadyHere"), wait("Stored")], False),
            ("fused-select", controls, [typed, pick, wait("AlreadyHere"), wait("Stored")], False),
            ("check-failure", controls.replace("#local", "#delayed_post"),
             [check, wait("AlreadyHere"), wait("Result")], True),
            ("oninput", """() => {
                document.querySelector('#field').oninput = () => document.querySelector('#local').click();
            }""", [typed, wait("AlreadyHere"), wait("Stored")], False),
            ("input", field_write, [typed, {"action": "click", "selector": "#direct"}, wait("Details")], False),
            ("input-select", prior_write, [typed, pick, wait("AlreadyHere"), wait("Details")], False),
            ("input-check", prior_write, [typed, check, wait("AlreadyHere"), wait("Details")], False),
        ):
            with self.subTest(case=name):
                _E2ETestHandler.writes.clear()
                self.assertFalse(client.call_tool("browser_navigate", {"url": self.origin + "/action-receipts-ext"})[0])
                if setup:
                    error, msg = client.call_tool("browser_evaluate", {
                        "function": f"() => {{ localStorage.removeItem('draft'); ({setup})(); }}",
                    })
                    self.assertFalse(error, msg)
                if not failed:
                    # The UI can finish before the local stats server responds.
                    # Let the 500 arrive without adding any text evidence.
                    steps = [*steps, {"action": "wait_for", "time": 0.1}]
                error, text = client.call_tool("browser_batch", {"steps": steps})
                self.assertEqual(_E2ETestHandler.writes, ["/save-error" if failed else "/stats"])
                self.assertEqual(error, failed, text)
                self.assertIn("WRITE_FAILED" if failed else "WRITE_UNCONFIRMED", text)
                self.assertIn(" -> 500", text)
                if not failed:
                    err, val = client.call_tool("browser_evaluate", {"function": "() => localStorage.getItem('draft')"})
                    self.assertFalse(err, val)
                    self.assertEqual(json.loads(val), "saved")

    def test_14_get_does_not_mask_failed_write(self) -> None:
        client = self._receipt_client()
        for background_get in (False, True):
            with self.subTest(background_get=background_get):
                _E2ETestHandler.writes.clear()
                self.assertFalse(client.call_tool("browser_navigate", {"url": self.origin + "/action-receipts"})[0])
                if background_get:
                    self.assertFalse(client.call_tool("browser_evaluate", {
                        "function": """()=>document.querySelector('#show').addEventListener(
                            'click',()=>fetch('/checkout?links=3'))""",
                    })[0])
                error, text = client.call_tool("browser_batch", {"steps": [
                    {"action": "click", "selector": "#show"}, {"action": "click", "selector": "#direct"},
                ]})
                self.assertEqual(_E2ETestHandler.writes, ["/save-error"])
                self.assertTrue(error, text)
                self.assertIn("WRITE_FAILED", text)
                self.assertIn("/save-error -> 500", text)

    def test_14_write_attribution_regressions(self) -> None:
        client = self._receipt_client()
        url = self.origin + "/action-receipts-ext"

        # 3a: Delayed timer direct 500 with 0 DOM changes stays WRITE_FAILED.
        _E2ETestHandler.writes.clear()
        self.assertFalse(client.call_tool("browser_navigate", {"url": url})[0])
        err, text = client.call_tool("browser_click", {"selector": "#timer_direct"})
        self.assertTrue(err, text)
        self.assertIn("WRITE_FAILED", text)
        self.assertEqual(_E2ETestHandler.writes, ["/save-error"])

        # 3b: navigate(snapshot=False) still establishes baseline for UI_CHANGED/WRITE_UNCONFIRMED vs WRITE_FAILED.
        for sel, endpoint, expect_err, expect_status in (
            ("#local", "/stats", False, "WRITE_UNCONFIRMED"),
            ("#direct", "/save-error", True, "WRITE_FAILED"),
            ("#slow_direct", "/slow-save-error", True, "WRITE_FAILED"),
        ):
            with self.subTest(no_snap_target=sel):
                _E2ETestHandler.writes.clear()
                self.assertFalse(client.call_tool("browser_navigate", {"url": url, "snapshot": False})[0])
                err, text = client.call_tool("browser_click", {"selector": sel})
                self.assertEqual(err, expect_err, text)
                self.assertIn(expect_status, text)
                self.assertEqual(_E2ETestHandler.writes, [endpoint])

        # 3c: Form-fill + submit batch does not let earlier input mutation mask a 0-UI-change submit 500.
        for click_sel, endpoint, expect_err, expect_status in (
            ("#direct", "/save-error", True, "WRITE_FAILED"),
            ("#slow_direct", "/slow-save-error", True, "WRITE_FAILED"),
            ("#local", "/stats", False, "WRITE_UNCONFIRMED"),
        ):
            with self.subTest(batch_submit=click_sel):
                _E2ETestHandler.writes.clear()
                self.assertFalse(client.call_tool("browser_navigate", {"url": url})[0])
                err, text = client.call_tool("browser_batch", {
                    "steps": [
                        {"action": "type", "selector": "#field", "text": "Alice"},
                        {"action": "click", "selector": click_sel},
                    ],
                })
                self.assertEqual(err, expect_err, text)
                self.assertIn(expect_status, text)
                self.assertEqual(_E2ETestHandler.writes, [endpoint])

        # 3d: Pre-existing text wait does not turn #local into WRITE_FAILED, while delayed 500 -> "Result" is WRITE_FAILED.
        _E2ETestHandler.writes.clear()
        self.assertFalse(client.call_tool("browser_navigate", {"url": url})[0])
        err, text = client.call_tool("browser_batch", {
            "steps": [
                {"action": "click", "selector": "#local"},
                {"action": "wait_for", "text": "AlreadyHere", "time": 1},
            ],
        })
        self.assertFalse(err, text)
        self.assertIn("WRITE_UNCONFIRMED", text)
        self.assertEqual(_E2ETestHandler.writes, ["/stats"])

        _E2ETestHandler.writes.clear()
        self.assertFalse(client.call_tool("browser_navigate", {"url": url})[0])
        err, text = client.call_tool("browser_batch", {
            "steps": [
                {"action": "click", "selector": "#delayed_post"},
                {"action": "wait_for", "text": "Result", "time": 2},
            ],
        })
        self.assertTrue(err, text)
        self.assertIn("WRITE_FAILED", text)
        self.assertEqual(_E2ETestHandler.writes, ["/save-error"])

    def test_markdown_spa_after_full_page_and_structured_link_directory(self) -> None:
        assert RUST_MCP_BIN is not None and MOLI_BIN is not None
        with tempfile.TemporaryDirectory(prefix="sf_md_spa_") as tmp:
            root = Path(tmp)
            args = [
                f"--profiles-dir={root / 'profiles'}",
                f"--moli={MOLI_BIN}", f"--output-dir={root / 'out'}", "--no-handoff",
            ]
            client = _MCPClient(RUST_MCP_BIN, args)
            try:
                client.initialize()
                self.assertFalse(client.call_tool("browser_navigate", {
                    "url": self.origin + "/checkout?links=3", "snapshot": False,
                })[0])
                err, full = client.call_tool("browser_extract_markdown", {"mainOnly": False})
                self.assertFalse(err, full)
                self.assertIn("Terms apply", full)

                err, spa1 = client.call_tool("browser_navigate", {
                    "url": self.origin + "/spa-app", "extract": "markdown",
                    "snapshot": False, "waitUntil": "domcontentloaded",
                })
                self.assertFalse(err, spa1)
                self.assertIn("Read Status: SUCCESS", spa1)
                self.assertIn("SPA Ready", spa1)
                self.assertIn("Hydrated body.", spa1)
                self.assertNotIn("NavHome", spa1)
                self.assertNotIn("FooterCopy", spa1)

                # Trigger a genuine empty-<main> body fallback so persisted SiteMemory has prefer_main_only=false.
                err, fb = client.call_tool("browser_navigate", {
                    "url": self.origin + "/read?case=outside-document", "extract": "markdown",
                    "snapshot": False, "waitUntil": "domcontentloaded",
                })
                self.assertFalse(err, fb)
                self.assertIn("First paragraph.", fb)

                for path in ("/ul-link-main", "/div-link-main"):
                    with self.subTest(path=path):
                        err, dir_md = client.call_tool("browser_navigate", {
                            "url": self.origin + path, "extract": "markdown", "snapshot": False,
                        })
                        self.assertFalse(err, dir_md)
                        self.assertIn("Read Status: SUCCESS", dir_md)
                        self.assertIn("[First]", dir_md)
                        self.assertIn("[Third]", dir_md)
                        self.assertNotIn("Site notice text.", dir_md)
                        self.assertNotIn("Other page text.", dir_md)
            finally:
                client.close()

            # Fresh MCP process sharing persisted SiteMemory must still wait for SPA hydration and strip chrome.
            client2 = _MCPClient(RUST_MCP_BIN, args)
            try:
                client2.initialize()
                err, spa2 = client2.call_tool("browser_navigate", {
                    "url": self.origin + "/spa-app", "extract": "markdown",
                    "snapshot": False, "waitUntil": "domcontentloaded",
                })
                self.assertFalse(err, spa2)
                self.assertIn("Read Status: SUCCESS", spa2)
                self.assertIn("SPA Ready", spa2)
                self.assertIn("Hydrated body.", spa2)
                self.assertNotIn("NavHome", spa2)
                self.assertNotIn("FooterCopy", spa2)
            finally:
                client2.close()


if __name__ == "__main__":
    unittest.main()
