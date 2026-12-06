#!/usr/bin/env python3
"""Build Chrome Web Store compliant package & 24-bit RGB promotional assets.

Outputs (under `dist/cws-store/`):
  - `sessfork-cws-<version>.zip`   (deterministic MV3 ZIP, `"key"` stripped, least-privilege check)
  - `icon-128x128.png`             (128x128 store icon copied from extension/icons/icon128.png)
  - `tile-small-440x280.png`       (440x280 RGB-24bit, NO alpha channel)
  - `tile-large-1400x560.png`      (1400x560 RGB-24bit, NO alpha channel)
  - `screenshot-en-1280x800.png`   (1280x800 RGB-24bit, NO alpha channel)
  - `screenshot-zh-1280x800.png`   (1280x800 RGB-24bit, NO alpha channel)
"""

from __future__ import annotations

import argparse
import base64
import html
import json
import os
import pathlib
import shutil
import struct
import subprocess
import tempfile
import zipfile
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXT_DIR = ROOT / "extension"
OUT_DIR = ROOT / "dist" / "cws-store"
EDGE_DIR = ROOT / "dist" / "edge-store"
FIXED_ZIP_DT = (1980, 1, 1, 0, 0, 0)
ZIP_FILE_ATTRS = 0o100644 << 16

REQUIRED_EXT_FILES = (
    "icons/icon128.png",
    "icons/icon16.png",
    "icons/icon48.png",
    "idor_engine.js",
    "popup.html",
    "popup.js",
)


def _write_zip_bytes(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    info = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DT)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = ZIP_FILE_ATTRS
    zf.writestr(info, data)


def build_cws_zip() -> tuple[pathlib.Path, str]:
    """Build deterministic Chrome Web Store ZIP with strict MV3 least-privilege checks."""
    manifest = json.loads((EXT_DIR / "manifest.json").read_text(encoding="utf-8"))
    version = manifest["version"]
    # Strip "key": CWS assigns the permanent Store Extension ID on upload.
    manifest.pop("key", None)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    zip_path = OUT_DIR / f"sessfork-cws-{version}.zip"

    entries: list[tuple[str, bytes]] = [
        ("manifest.json", (json.dumps(manifest, indent=2) + "\n").encode("utf-8")),
    ]
    for rel in REQUIRED_EXT_FILES:
        src = EXT_DIR / rel
        if not src.is_file():
            raise FileNotFoundError(f"Missing required extension file: {src}")
        entries.append((rel, src.read_bytes()))
    entries.sort(key=lambda item: item[0])

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for arcname, payload in entries:
            _write_zip_bytes(zf, arcname, payload)

    with zipfile.ZipFile(zip_path, "r") as zf:
        check = json.loads(zf.read("manifest.json").decode("utf-8"))
        assert "key" not in check, "manifest.json in CWS ZIP must NOT contain 'key'"
        assert "host_permissions" not in check, "CWS ZIP must NOT declare upfront host_permissions"
        assert check.get("optional_host_permissions") == [
            "http://*/*",
            "https://*/*",
        ], f"Unexpected optional_host_permissions: {check.get('optional_host_permissions')}"
        perms = check.get("permissions", [])
        assert "storage" in perms, "CWS ZIP must declare 'storage' permission for ephemeral session snapshots"
        assert "tabs" not in perms, "CWS ZIP must NOT declare 'tabs' permission"
        assert "background" not in check, "CWS ZIP must NOT declare background script"
        assert check["manifest_version"] == 3
        assert len(check["name"]) <= 45, f"name exceeds 45 chars: {len(check['name'])}"
        assert len(check["description"]) <= 132, (
            f"description exceeds 132 chars: {len(check['description'])}"
        )

    return zip_path, version


def read_png_info(path: pathlib.Path) -> tuple[int, int, int, int]:
    """Return `(width, height, bit_depth, color_type)` for a PNG file."""
    data = path.read_bytes()
    if not data.startswith(b"\x89PNG\r\n\x1a\n") or data[12:16] != b"IHDR":
        raise ValueError(f"Invalid PNG header: {path}")
    w, h, bit_depth, color_type = struct.unpack(">IIBB", data[16:26])
    return w, h, bit_depth, color_type


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _png_chunk(tag: bytes, payload: bytes) -> bytes:
    return (
        struct.pack(">I", len(payload))
        + tag
        + payload
        + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
    )


def flatten_png_to_rgb24(
    src_path: pathlib.Path,
    dst_path: pathlib.Path,
    bg_rgb: tuple[int, int, int] = (11, 15, 25),
) -> tuple[int, int]:
    """Convert any 8-bit RGB/RGBA PNG to opaque 24-bit RGB PNG (color_type=2, zero dependencies)."""
    raw = src_path.read_bytes()
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError(f"Not a PNG file: {src_path}")

    pos = 8
    width = height = bit_depth = color_type = interlace = 0
    idat_parts: list[bytes] = []
    while pos + 8 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        tag = raw[pos + 4 : pos + 8]
        data = raw[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if tag == b"IHDR":
            width, height, bit_depth, color_type, _, _, interlace = struct.unpack(">IIBBBBB", data)
        elif tag == b"IDAT":
            idat_parts.append(data)
        elif tag == b"IEND":
            break

    if bit_depth != 8 or interlace != 0 or color_type not in (2, 6):
        raise ValueError(
            f"Unsupported PNG format ({width}x{height} depth={bit_depth} color={color_type} interlace={interlace})"
        )

    if color_type == 2 and src_path != dst_path:
        dst_path.write_bytes(raw)
        return width, height

    bpp = 4 if color_type == 6 else 3
    stride = width * bpp
    decompressed = zlib.decompress(b"".join(idat_parts))
    expected_len = height * (1 + stride)
    if len(decompressed) != expected_len:
        raise ValueError(f"Unexpected PNG scanline length: {len(decompressed)} != {expected_len}")

    out_rows = bytearray()
    prev = bytearray(stride)
    bg_r, bg_g, bg_b = bg_rgb

    offset = 0
    for _ in range(height):
        flt = decompressed[offset]
        offset += 1
        row = bytearray(decompressed[offset : offset + stride])
        offset += stride

        if flt == 1:
            for i in range(bpp, stride):
                row[i] = (row[i] + row[i - bpp]) & 0xFF
        elif flt == 2:
            for i in range(stride):
                row[i] = (row[i] + prev[i]) & 0xFF
        elif flt == 3:
            for i in range(stride):
                left = row[i - bpp] if i >= bpp else 0
                row[i] = (row[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif flt == 4:
            for i in range(stride):
                a = row[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                row[i] = (row[i] + _paeth(a, b, c)) & 0xFF
        elif flt != 0:
            raise ValueError(f"Unsupported PNG filter type {flt}")

        prev = row
        out_rows.append(0)
        if bpp == 3:
            out_rows.extend(row)
        else:
            for px in range(0, stride, 4):
                r, g, b, a = row[px], row[px + 1], row[px + 2], row[px + 3]
                if a == 255:
                    out_rows.extend((r, g, b))
                elif a == 0:
                    out_rows.extend((bg_r, bg_g, bg_b))
                else:
                    inv = 255 - a
                    out_rows.extend(
                        (
                            (r * a + bg_r * inv + 127) // 255,
                            (g * a + bg_g * inv + 127) // 255,
                            (b * a + bg_b * inv + 127) // 255,
                        )
                    )

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    out_png = (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", zlib.compress(bytes(out_rows), 9))
        + _png_chunk(b"IEND", b"")
    )
    dst_path.write_bytes(out_png)
    return width, height


def _find_chrome_binary() -> str | None:
    env_bin = os.environ.get("CHROME_BIN", "").strip()
    candidates = [
        env_bin,
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        shutil.which("google-chrome") or "",
        shutil.which("chromium") or "",
        shutil.which("chromium-browser") or "",
    ]
    for cand in candidates:
        if cand and pathlib.Path(cand).is_file():
            return cand
    return None


def _render_html_to_rgb24(
    chrome_bin: str,
    html_text: str,
    width: int,
    height: int,
    dst_path: pathlib.Path,
) -> None:
    with tempfile.TemporaryDirectory(prefix="sessfork-cws-art-") as tmp:
        tmp_dir = pathlib.Path(tmp)
        html_file = tmp_dir / "card.html"
        raw_png = tmp_dir / "raw.png"
        html_file.write_text(html_text, encoding="utf-8")
        cmd = [
            chrome_bin,
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--hide-scrollbars",
            "--force-device-scale-factor=1",
            f"--window-size={width},{height}",
            f"--screenshot={raw_png}",
            html_file.as_uri(),
        ]
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        w, h = flatten_png_to_rgb24(raw_png, dst_path)
        assert (w, h) == (width, height), f"Rendered {dst_path.name} as {w}x{h}, expected {width}x{height}"


def _build_small_tile_html(icon_uri: str) -> str:
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{width:440px;height:280px;overflow:hidden;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;
background:radial-gradient(360px 240px at 88% 82%,rgba(16,185,129,.22),transparent 70%),
radial-gradient(320px 220px at 8% 12%,rgba(56,189,248,.14),transparent 65%),#0b0f19;color:#f8fafc;padding:28px;display:flex;flex-direction:column;justify-content:space-between}}
.top{{display:flex;align-items:center;gap:14px}}
.logo{{width:48px;height:48px;border-radius:11px;box-shadow:0 8px 24px rgba(16,185,129,.25)}}
.brand{{font-size:28px;font-weight:800;letter-spacing:-.02em;line-height:1.1}}
.badge{{display:inline-block;margin-top:5px;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;color:#34d399;background:rgba(16,185,129,.12);border:1px solid rgba(52,211,153,.35)}}
.headline{{font-size:22px;font-weight:700;line-height:1.3;letter-spacing:-.01em;margin:8px 0}}
.pills{{display:flex;gap:8px;flex-wrap:wrap}}
.pill{{padding:6px 10px;border-radius:8px;background:rgba(19,27,46,.9);border:1px solid rgba(148,163,184,.2);font-size:12px;color:#cbd5e1;font-weight:600}}
</style></head>
<body>
  <div class="top">
    <img class="logo" src="{icon_uri}" alt="sessfork">
    <div>
      <div class="brand">sessfork</div>
      <div class="badge">100% Local · Per-Site Access</div>
    </div>
  </div>
  <div class="headline">Fork Logged-In Sessions for Headless AI Agents</div>
  <div class="pills">
    <span class="pill">HttpOnly Cookies + LS</span>
    <span class="pill">Zero Focus Theft</span>
    <span class="pill">Rust MCP</span>
  </div>
</body></html>"""


def _build_large_tile_html(icon_uri: str, version: str) -> str:
    ver = html.escape(version)
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{width:1400px;height:560px;overflow:hidden;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;
background:radial-gradient(640px 420px at 86% 85%,rgba(16,185,129,.18),transparent 70%),
radial-gradient(640px 420px at 14% 12%,rgba(56,189,248,.14),transparent 65%),#0b0f19;color:#f8fafc;
padding:54px 72px;display:flex;align-items:center;justify-content:space-between;gap:56px}}
.left{{flex:1;max-width:740px}}
.brand-row{{display:flex;align-items:center;gap:16px;margin-bottom:26px}}
.logo{{width:58px;height:58px;border-radius:14px;box-shadow:0 12px 30px rgba(16,185,129,.28)}}
.brand-name{{font-size:36px;font-weight:800;letter-spacing:-.02em}}
.pill-tag{{padding:5px 14px;border-radius:999px;font-size:14px;font-weight:700;color:#34d399;background:rgba(16,185,129,.12);border:1px solid rgba(52,211,153,.35)}}
h1{{font-size:52px;font-weight:800;line-height:1.12;letter-spacing:-.03em;margin-bottom:18px}}
h1 span{{color:#22c55e;display:block}}
.sub{{font-size:21px;line-height:1.5;color:#cbd5e1;margin-bottom:30px;max-width:690px}}
.feats{{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}}
.feat{{padding:16px 18px;border-radius:12px;background:rgba(19,27,46,.9);border:1px solid rgba(148,163,184,.18)}}
.feat strong{{display:block;font-size:17px;margin-bottom:5px;color:#f8fafc}}
.feat span{{font-size:13.5px;color:#94a3b8}}
.card{{width:448px;border-radius:18px;background:#111827;border:1px solid rgba(148,163,184,.22);padding:22px;box-shadow:0 24px 64px rgba(0,0,0,.55)}}
.card-top{{display:flex;align-items:center;justify-content:space-between;margin-bottom:18px}}
.card-title{{font-size:18px;font-weight:700}}
.conn{{display:inline-flex;align-items:center;gap:6px;padding:4px 11px;border-radius:999px;font-size:12.5px;font-weight:700;color:#34d399;background:rgba(16,185,129,.15)}}
.conn i{{width:7px;height:7px;border-radius:50%;background:#34d399;display:inline-block}}
.site-box{{border-radius:12px;background:#1a2438;border:1px solid rgba(148,163,184,.18);padding:18px;margin-bottom:14px}}
.site-dom{{font-size:22px;font-weight:700;margin-bottom:4px}}
.site-meta{{font-size:13.5px;color:#94a3b8;margin-bottom:16px}}
.cta{{height:44px;border-radius:10px;background:#10b981;color:#052e16;font-size:15.5px;font-weight:800;display:flex;align-items:center;justify-content:center}}
.toast{{border-radius:10px;background:rgba(16,185,129,.12);border:1px solid rgba(52,211,153,.32);color:#6ee7b7;padding:12px 14px;font-size:13.5px;font-weight:600}}
</style></head>
<body>
  <div class="left">
    <div class="brand-row">
      <img class="logo" src="{icon_uri}" alt="sessfork">
      <div class="brand-name">sessfork Companion</div>
      <div class="pill-tag">MIT Open Source · MV3 · v{ver}</div>
    </div>
    <h1>Fork Live Login Sessions.<span>Zero Window Focus Theft.</span></h1>
    <p class="sub">Sync HttpOnly Cookies &amp; LocalStorage with auto-expiring TTL to local Rust <code>sessfork-mcp</code> — or run pure-browser read-only IDOR checks on your own sites with zero CLI setup.</p>
    <div class="feats">
      <div class="feat"><strong>Per-Site Optional Access</strong><span>Prompted only on click</span></div>
      <div class="feat"><strong>Session TTL Auto-Purge</strong><span>15m / 1h / 4h local clamp</span></div>
      <div class="feat"><strong>Read-Only IDOR Check</strong><span>0-CLI salted HTML report</span></div>
    </div>
  </div>
  <div class="card">
    <div class="card-top">
      <div class="card-title">sessfork v{ver}</div>
      <div class="conn"><i></i>Connected</div>
    </div>
    <div class="site-box">
      <div class="site-dom">github.com</div>
      <div class="site-meta">17 cookies (11 HttpOnly) · 128 localStorage keys</div>
      <div class="cta">Fork This Site</div>
    </div>
    <div class="toast">✓ Synced to local sessfork-mcp (hot-reload ready)</div>
  </div>
</body></html>"""


def _build_screenshot_html(icon_uri: str, version: str, lang: str) -> str:
    ver = html.escape(version)
    if lang == "zh":
        eyebrow = f"CHROME &amp; EDGE 伴生扩展 · v{ver}"
        h1_a = "一键同步当前登录态"
        h1_b = "后台浏览零抢焦点"
        lead = "前台继续正常浏览和写代码，支持带过期 TTL 一键同步登录态给本机 Rust sessfork-mcp，并内置纯浏览器只读双身份越权（IDOR）快检。"
        b1_t, b1_d = "按站点最小授权 + 自动过期 TTL", "安装零全局权限；支持 15m/1h/4h 自动清理本地会话，防止长期凭证滞留磁盘。"
        b2_t, b2_d = "免终端：纯浏览器只读 GET 越权快检", "仅对同源只读 GET 做匿名/身份 B 加盐指纹对比，零原始 PII 留存并导出白/黑主题 HTML 报告。"
        b3_t, b3_d = "原生支持 Windows v20 加密与 Mac/Linux", "通过浏览器官方接口按需导出与比对，零后台脚本、零杀软误报、零云端上传。"
        status_lbl = "已连接"
        active_lbl = "当前站点"
        synced_lbl = "已同步"
        sub_lbl = "已缓存 17 条 Cookie · 128 条 LocalStorage"
        btn_lbl = "重新同步"
        other_lbl = "批量同步其他打开的标签页（2）"
        sess_lbl = "已同步站点"
        clear_lbl = "清空全部"
        foot_l = "纯本地 · 零云端 · 按站逐次授权"
        foot_r = "2 站 · 23 Cookie"
    else:
        eyebrow = f"CHROME &amp; EDGE COMPANION · v{ver}"
        h1_a = "Fork Logged-In Sessions"
        h1_b = "to Local AI Agents."
        h1_c = "Zero Focus Theft."
        lead = "Fork logged-in sessions with auto-expiring TTL to local Rust sessfork-mcp, or run zero-CLI pure-browser read-only IDOR checks on your apps."
        b1_t, b1_d = "Least-Privilege Access + Session TTL", "Zero upfront all-sites access on install; clamp synced session lifetime to 15m / 1h / 4h with auto-purge."
        b2_t, b2_d = "Zero-CLI Read-Only IDOR Quick-Check", "Compare Identity A vs. Anonymous or Identity B via same-origin GET salted fingerprints and export an HTML report."
        b3_t, b3_d = "Windows v20 ABE, macOS &amp; Linux Ready", "Native Chrome APIs with zero background service workers, zero raw PII storage, and zero cloud uploads."
        status_lbl = "Connected"
        active_lbl = "ACTIVE SITE"
        synced_lbl = "Synced"
        sub_lbl = "17 cookies · 128 localStorage keys synced"
        btn_lbl = "Re-Sync Site"
        other_lbl = "Other Open Tabs (2)"
        sess_lbl = "SYNCED SESSIONS"
        clear_lbl = "Clear All"
        foot_l = "Local only · Zero cloud · Per-site consent"
        foot_r = "2 site(s) · 23 cookies"

    h1_block = (
        f"<h1>{h1_a}<span>{h1_b}</span></h1>"
        if lang == "zh"
        else f"<h1>{h1_a}<br>{h1_b}<span>{h1_c}</span></h1>"
    )
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{width:1280px;height:800px;overflow:hidden;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei UI",system-ui,sans-serif;
background:radial-gradient(640px 440px at 88% 85%,rgba(16,185,129,.18),transparent 70%),
radial-gradient(620px 420px at 12% 10%,rgba(56,189,248,.12),transparent 65%),#0b0f19;color:#f8fafc;
padding:56px 68px;display:flex;align-items:center;justify-content:space-between;gap:56px}}
.left{{flex:1;max-width:650px}}
.eyebrow{{display:inline-block;padding:6px 14px;border-radius:999px;font-size:13px;font-weight:700;letter-spacing:.04em;
color:#34d399;background:rgba(16,185,129,.1);border:1px solid rgba(52,211,153,.35);margin-bottom:24px}}
h1{{font-size:48px;font-weight:800;line-height:1.12;letter-spacing:-.025em;margin-bottom:18px}}
h1 span{{color:#10b981;display:block}}
.lead{{font-size:19px;line-height:1.55;color:#cbd5e1;margin-bottom:32px}}
.bullets{{display:flex;flex-direction:column;gap:14px}}
.bul{{display:flex;align-items:flex-start;gap:14px;padding:16px 18px;border-radius:12px;background:rgba(19,27,46,.92);border:1px solid rgba(148,163,184,.18)}}
.b-dot{{width:10px;height:10px;border-radius:50%;background:#10b981;margin-top:6px;flex-shrink:0;box-shadow:0 0 10px rgba(16,185,129,.6)}}
.bul strong{{display:block;font-size:16px;margin-bottom:4px;color:#f8fafc}}
.bul span{{font-size:13.5px;color:#94a3b8;line-height:1.45}}
.browser-frame{{width:420px;border-radius:16px;background:#0d1322;border:1px solid rgba(148,163,184,.22);padding:14px;box-shadow:0 28px 70px rgba(0,0,0,.6)}}
.b-bar{{display:flex;align-items:center;gap:10px;padding:6px 8px 12px}}
.dots{{display:flex;gap:6px}}
.dots i{{width:10px;height:10px;border-radius:50%;display:block}}
.url{{flex:1;padding:6px 12px;border-radius:8px;background:#161f33;border:1px solid rgba(148,163,184,.18);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:#cbd5e1}}
.b-ext{{width:26px;height:26px;border-radius:6px}}
.popup{{background:#0b1120;border:1px solid #23304a;border-radius:14px;padding:16px}}
.p-top{{display:flex;align-items:center;justify-content:space-between;margin-bottom:14px}}
.p-brand{{display:flex;align-items:center;gap:8px}}
.p-brand img{{width:24px;height:24px;border-radius:6px}}
.p-name{{font-weight:700;font-size:15px}}
.p-ver{{font-family:ui-monospace,monospace;font-size:11px;color:#94a3b8;background:#131c31;border:1px solid #23304a;border-radius:999px;padding:2px 7px}}
.p-right{{display:flex;align-items:center;gap:6px}}
.p-lang{{padding:3px 8px;border-radius:6px;background:#131c31;border:1px solid #23304a;font-size:11px;color:#cbd5e1;font-weight:600}}
.p-stat{{display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:999px;background:rgba(16,185,129,.15);color:#34d399;font-size:11.5px;font-weight:600}}
.p-stat i{{width:6px;height:6px;border-radius:50%;background:#34d399;display:block}}
.p-card{{background:#131c31;border:1px solid #23304a;border-radius:10px;padding:13px;margin-bottom:11px}}
.p-hdr{{display:flex;justify-content:space-between;align-items:center;margin-bottom:9px}}
.p-lbl{{font-size:11px;font-weight:600;color:#94a3b8;letter-spacing:.04em}}
.p-chip{{font-size:11px;font-weight:600;color:#34d399;background:rgba(16,185,129,.15);border-radius:999px;padding:2px 8px}}
.p-site{{display:flex;align-items:center;gap:10px;margin-bottom:11px}}
.p-globe{{width:34px;height:34px;border-radius:8px;background:#0b1120;border:1px solid #23304a;display:grid;place-items:center;color:#10b981;font-weight:700}}
.p-dom{{font-weight:700;font-size:14.5px}}
.p-sub{{font-size:11.5px;color:#94a3b8;margin-top:2px}}
.p-btns{{display:flex;gap:8px}}
.p-btn{{flex:1;height:38px;border-radius:8px;background:#10b981;color:#052e16;font-weight:700;font-size:13.5px;display:flex;align-items:center;justify-content:center}}
.p-trash{{width:38px;height:38px;border-radius:8px;background:#0b1120;border:1px solid #23304a;display:grid;place-items:center;color:#94a3b8}}
.p-drawer{{display:flex;justify-content:space-between;align-items:center;font-size:12.5px;font-weight:600;color:#f8fafc}}
.p-sess-row{{display:flex;justify-content:space-between;align-items:center;padding:8px 10px;border-radius:8px;background:#0b1120;border:1px solid #23304a;margin-top:6px}}
.p-sess-dom{{font-size:12.5px;font-weight:600}}
.p-sess-cnt{{font-size:11px;color:#94a3b8;margin-top:2px}}
.p-x{{color:#94a3b8;font-size:14px}}
.p-foot{{display:flex;justify-content:space-between;align-items:center;font-size:11px;color:#94a3b8;padding-top:4px}}
</style></head>
<body>
  <div class="left">
    <div class="eyebrow">{eyebrow}</div>
    {h1_block}
    <p class="lead">{lead}</p>
    <div class="bullets">
      <div class="bul"><i class="b-dot"></i><div><strong>{b1_t}</strong><span>{b1_d}</span></div></div>
      <div class="bul"><i class="b-dot"></i><div><strong>{b2_t}</strong><span>{b2_d}</span></div></div>
      <div class="bul"><i class="b-dot"></i><div><strong>{b3_t}</strong><span>{b3_d}</span></div></div>
    </div>
  </div>
  <div class="browser-frame">
    <div class="b-bar">
      <div class="dots"><i style="background:#ef4444"></i><i style="background:#f59e0b"></i><i style="background:#22c55e"></i></div>
      <div class="url">https://github.com/wasabihu/sessfork</div>
      <img class="b-ext" src="{icon_uri}" alt="">
    </div>
    <div class="popup">
      <div class="p-top">
        <div class="p-brand"><img src="{icon_uri}" alt=""><span class="p-name">sessfork</span><span class="p-ver">v{ver}</span></div>
        <div class="p-right"><span class="p-lang">{"EN" if lang == "zh" else "中文"}</span><span class="p-stat"><i></i>{status_lbl}</span></div>
      </div>
      <div class="p-card">
        <div class="p-hdr"><span class="p-lbl">{active_lbl}</span><span class="p-chip">{synced_lbl}</span></div>
        <div class="p-site">
          <div class="p-globe">⊕</div>
          <div><div class="p-dom">github.com</div><div class="p-sub">{sub_lbl}</div></div>
        </div>
        <div class="p-btns"><div class="p-btn">{btn_lbl}</div><div class="p-trash">🗑</div></div>
      </div>
      <div class="p-card p-drawer"><span>{other_lbl}</span><span style="color:#94a3b8">⌄</span></div>
      <div class="p-card">
        <div class="p-hdr"><span class="p-lbl">{sess_lbl}</span><span style="font-size:11.5px;color:#94a3b8;font-weight:600">{clear_lbl}</span></div>
        <div class="p-sess-row"><div><div class="p-sess-dom">github.com</div><div class="p-sess-cnt">17 cookies · 128 keys</div></div><span class="p-x">×</span></div>
        <div class="p-sess-row"><div><div class="p-sess-dom">linear.app</div><div class="p-sess-cnt">6 cookies · 24 keys</div></div><span class="p-x">×</span></div>
      </div>
      <div class="p-foot"><span>{foot_l}</span><span>{foot_r}</span></div>
    </div>
  </div>
</body></html>"""


def build_store_assets(version: str) -> list[pathlib.Path]:
    """Generate and validate all CWS store PNG assets (RGB 24-bit for promo/screenshots)."""
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    icon_src = EXT_DIR / "icons" / "icon128.png"
    if not icon_src.is_file():
        raise FileNotFoundError(f"Missing store icon: {icon_src}")

    icon_dst = OUT_DIR / "icon-128x128.png"
    shutil.copy2(icon_src, icon_dst)
    iw, ih, _, _ = read_png_info(icon_dst)
    assert (iw, ih) == (128, 128), f"icon-128x128.png must be 128x128, got {iw}x{ih}"

    icon_uri = "data:image/png;base64," + base64.b64encode(icon_src.read_bytes()).decode("ascii")
    chrome_bin = _find_chrome_binary()

    # Reuse version-neutral small tile if Edge Store asset exists in valid 440x280 RGB-24bit form.
    small_dst = OUT_DIR / "tile-small-440x280.png"
    edge_small = EDGE_DIR / "tile-small-440x280.png"
    if edge_small.is_file() and read_png_info(edge_small) == (440, 280, 8, 2):
        shutil.copy2(edge_small, small_dst)
    else:
        if not chrome_bin:
            raise RuntimeError("Google Chrome not found; cannot render CWS promo PNGs (pass --zip-only)")
        _render_html_to_rgb24(chrome_bin, _build_small_tile_html(icon_uri), 440, 280, small_dst)

    if not chrome_bin:
        raise RuntimeError("Google Chrome not found; cannot render CWS promo PNGs (pass --zip-only)")

    large_dst = OUT_DIR / "tile-large-1400x560.png"
    _render_html_to_rgb24(chrome_bin, _build_large_tile_html(icon_uri, version), 1400, 560, large_dst)

    shot_en_dst = OUT_DIR / "screenshot-en-1280x800.png"
    _render_html_to_rgb24(chrome_bin, _build_screenshot_html(icon_uri, version, "en"), 1280, 800, shot_en_dst)

    shot_zh_dst = OUT_DIR / "screenshot-zh-1280x800.png"
    _render_html_to_rgb24(chrome_bin, _build_screenshot_html(icon_uri, version, "zh"), 1280, 800, shot_zh_dst)

    expected_rgb = [
        (small_dst, 440, 280),
        (large_dst, 1400, 560),
        (shot_en_dst, 1280, 800),
        (shot_zh_dst, 1280, 800),
    ]
    for path, ew, eh in expected_rgb:
        w, h, depth, ctype = read_png_info(path)
        assert (w, h, depth, ctype) == (ew, eh, 8, 2), (
            f"{path.name} expected {ew}x{eh} 8-bit RGB (color_type=2), got {w}x{h} depth={depth} color_type={ctype}"
        )

    return [icon_dst, small_dst, large_dst, shot_en_dst, shot_zh_dst]


def main() -> None:
    parser = argparse.ArgumentParser(description="Package Chrome Web Store ZIP and 24-bit RGB assets.")
    parser.add_argument(
        "--zip-only",
        action="store_true",
        help="Build and verify only the CWS MV3 ZIP without rendering promo PNGs.",
    )
    args = parser.parse_args()

    zip_path, version = build_cws_zip()
    print(f"OK: CWS Store ZIP -> {zip_path} ({zip_path.stat().st_size} bytes, version={version}, least-privilege)")
    if not args.zip_only:
        assets = build_store_assets(version)
        for p in assets:
            w, h, depth, ctype = read_png_info(p)
            mode = "RGB-24bit" if ctype == 2 else f"color_type={ctype}"
            print(f"OK: CWS Asset     -> {p} ({w}x{h}, {mode}, {p.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
