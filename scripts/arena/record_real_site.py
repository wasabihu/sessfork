#!/usr/bin/env python3
"""Zero-dependency Redacted Real-Site Recorder (`Real-8` Offline Arena Builder).

Captures a real website (either live through `sessfork-mcp` using your forked authenticated
session, or from a saved HTML / JSON snapshot), scrubs all secrets, tokens, cookies, emails,
phone numbers, inline analytics scripts, and high-entropy IDs, synthesizes mock JSON APIs
from `browser_network` 2KB JSON shapes, and emits a self-contained offline scenario JSON
into `scripts/arena/custom/<slug>.json` ready for `python3 -m scripts.arena.runner`!
"""

from __future__ import annotations

import argparse
import hashlib
import html
from html.parser import HTMLParser
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .oracle import StdioMCPClient

DEFAULT_CUSTOM_DIR = Path(__file__).resolve().parent / "custom"

_SECRET_PATTERNS: List[Tuple[re.Pattern[str], str]] = [
    # Bearer / JWT / API keys
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer [REDACTED_TOKEN]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"\b(?:sk|rk|pk|ghp|gho|ghu|ghs|xoxb|xoxp|sfk)_[A-Za-z0-9_-]{10,}\b"), "[REDACTED_KEY]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"), "[REDACTED_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    # Query/assignment secrets
    (
        re.compile(
            r"(?i)\b(access_token|refresh_token|id_token|api_key|apikey|secret|password|passwd|session_id|sid|csrf_token|authenticity_token)(\s*[:=]\s*['\"]?)([^'\"&\s<>]{4,})"
        ),
        r"\1\2[REDACTED_SECRET]",
    ),
    # Emails
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "redacted_user@arena.local"),
    # Mainland CN / US phone numbers (avoid matching short dates or CSS px)
    (re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"), "13800000000"),
    # Long hex / high-entropy opaque tokens (>= 32 hex chars)
    (re.compile(r"\b[a-fA-F0-9]{32,64}\b"), "00000000000000000000000000000000"),
]

_VOID_ELEMENTS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)
_DROP_SUBTREE_TAGS = frozenset({"script", "noscript"})
_CSS_EXTERNAL_URL_RE = re.compile(
    r"""url\(\s*(?:"\s*(?:https?:|//|javascript:)[^"]*"|'\s*(?:https?:|//|javascript:)[^']*'|(?:\s*(?:https?:|//|javascript:)[^)]*))\s*\)""",
    re.IGNORECASE,
)
_CSS_EXTERNAL_IMPORT_RE = re.compile(
    r"""@import\s+(?:url\(\s*['"]?\s*(?:https?:|//)[^)]*\)|['"]\s*(?:https?:|//)[^'"]*['"])[^;]*;?""",
    re.IGNORECASE,
)


def _scrub_css_external_refs(css_text: str) -> str:
    cleaned = _CSS_EXTERNAL_IMPORT_RE.sub("", css_text)
    cleaned = _CSS_EXTERNAL_URL_RE.sub("none", cleaned)
    return cleaned


def _is_external_or_protocol_relative(url_val: str) -> bool:
    stripped = re.sub(r"[\x00-\x20]+", "", url_val).lower()
    return stripped.startswith(("http://", "https://", "//"))


def _is_dangerous_scheme(url_val: str) -> bool:
    stripped = re.sub(r"[\x00-\x20]+", "", url_val).lower()
    return stripped.startswith(("javascript:", "vbscript:", "data:text/html"))


class _OfflineArenaHTMLSanitizer(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._parts: List[str] = []
        self._skip_stack: List[str] = []
        self._in_style: bool = False

    def _emit_tag(self, tag: str, attrs: List[Tuple[str, Optional[str]]], *, self_closing: bool) -> None:
        tag_l = tag.lower()
        if self._skip_stack:
            if tag_l in _DROP_SUBTREE_TAGS and not self_closing:
                self._skip_stack.append(tag_l)
            return
        if tag_l in _DROP_SUBTREE_TAGS:
            if not self_closing:
                self._skip_stack.append(tag_l)
            return
        if tag_l == "base":
            return

        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag_l == "meta" and attr_map.get("http-equiv", "").strip().lower() == "content-security-policy":
            return
        if tag_l == "link":
            link_href = attr_map.get("href", "")
            if _is_external_or_protocol_relative(link_href) or _is_dangerous_scheme(link_href):
                return

        is_password_input = tag_l == "input" and attr_map.get("type", "").strip().lower() == "password"
        rendered_attrs: List[str] = []
        for raw_name, raw_val in attrs:
            name_l = raw_name.lower()
            if name_l.startswith("on") or name_l in ("srcset", "imagesrcset", "ping"):
                continue
            if raw_val is None:
                rendered_attrs.append(name_l)
                continue
            val = raw_val
            if is_password_input and name_l == "value":
                val = ""
            elif name_l == "style":
                val = _scrub_css_external_refs(val)
            elif name_l in ("src", "poster", "data", "background"):
                if _is_external_or_protocol_relative(val) or _is_dangerous_scheme(val):
                    val = "about:blank"
            elif name_l in ("href", "xlink:href"):
                if _is_dangerous_scheme(val) or _is_external_or_protocol_relative(val):
                    val = "#"
            elif name_l in ("action", "formaction"):
                if _is_dangerous_scheme(val) or _is_external_or_protocol_relative(val):
                    val = ""
            rendered_attrs.append(f'{name_l}="{html.escape(val, quote=True)}"')

        attr_str = (" " + " ".join(rendered_attrs)) if rendered_attrs else ""
        self._parts.append(f"<{tag_l}{attr_str}>")
        if tag_l == "style" and not self_closing:
            self._in_style = True

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        self._emit_tag(tag, attrs, self_closing=tag.lower() in _VOID_ELEMENTS)

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        self._emit_tag(tag, attrs, self_closing=True)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if self._skip_stack:
            if self._skip_stack[-1] == tag_l:
                self._skip_stack.pop()
            return
        if tag_l in _VOID_ELEMENTS or tag_l == "base":
            return
        if tag_l == "style":
            self._in_style = False
        self._parts.append(f"</{tag_l}>")

    def handle_data(self, data: str) -> None:
        if self._skip_stack:
            return
        if self._in_style:
            self._parts.append(_scrub_css_external_refs(data))
        else:
            self._parts.append(html.escape(data, quote=False))

    def handle_decl(self, decl: str) -> None:
        if not self._skip_stack:
            self._parts.append(f"<!{decl}>")

    def handle_comment(self, data: str) -> None:
        return

    def output(self) -> str:
        return "".join(self._parts)


def sanitize_html_for_offline_arena(raw_html: str) -> str:
    """Strip active scripts, CSP headers, remote asset trackers, and scrub PII/secrets while keeping ARIA/DOM structure."""
    parser = _OfflineArenaHTMLSanitizer()
    parser.feed(raw_html)
    parser.close()
    cleaned = parser.output()
    for pat, repl in _SECRET_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    return cleaned


def redact_json_value(val: Any, key_hint: str = "") -> Any:
    """Recursively scrub secrets/PII from a JSON structure while preserving types and field names."""
    low_key = key_hint.lower()
    if any(
        k in low_key
        for k in ("secret", "token", "password", "passwd", "cookie", "authorization", "apikey", "api_key", "jwt")
    ):
        return "[REDACTED_SECRET]"
    if isinstance(val, dict):
        return {str(k): redact_json_value(v, str(k)) for k, v in val.items()}
    if isinstance(val, list):
        return [redact_json_value(item, key_hint) for item in val[:10]]
    if isinstance(val, str):
        s = val
        for pat, repl in _SECRET_PATTERNS:
            s = pat.sub(repl, s)
        return s
    return val


def synthesize_mock_from_network_shape(shape_text: str) -> Dict[str, Any]:
    """Convert `browser_network(requestId=...)` 2KB JSON Shape lines (`$.data.count: number`) into synthetic JSON."""
    root: Dict[str, Any] = {}
    for line in shape_text.splitlines():
        m = re.match(r"^\s*\$\.([A-Za-z0-9_.\[\]]+):\s*([a-z]+)", line.strip())
        if not m:
            continue
        raw_path, kind = m.group(1), m.group(2)
        segs = [s for s in raw_path.split(".") if s]
        cur: Any = root
        for idx, seg in enumerate(segs):
            is_last = idx == len(segs) - 1
            arr_m = re.match(r"^([A-Za-z0-9_]+)\[\d+\]$", seg)
            if arr_m:
                akey = arr_m.group(1)
                if not isinstance(cur, dict):
                    break
                lst = cur.setdefault(akey, [{}])
                if not isinstance(lst, list) or not lst:
                    cur[akey] = [{}]
                    lst = cur[akey]
                if is_last:
                    lst[0] = _sample_scalar(akey, kind)
                else:
                    if not isinstance(lst[0], dict):
                        lst[0] = {}
                    cur = lst[0]
            else:
                if not isinstance(cur, dict):
                    break
                if is_last:
                    cur[seg] = _sample_scalar(seg, kind)
                else:
                    nxt = cur.get(seg)
                    if not isinstance(nxt, dict):
                        cur[seg] = {}
                    cur = cur[seg]
    return root or {"ok": True, "synthetic": True}


def _sample_scalar(field_name: str, kind: str) -> Any:
    low = field_name.lower()
    if kind == "number":
        return 42
    if kind == "boolean":
        return True
    if kind == "array":
        return []
    if kind == "object":
        return {}
    if kind == "null":
        return None
    if any(k in low for k in ("secret", "token", "key", "password")):
        return "[REDACTED_SECRET]"
    return f"SYNTH_{field_name.upper()}"


def build_recorded_scenario_bundle(
    *,
    scenario_id: str,
    slug: str,
    source_url: str,
    raw_html: str,
    prompt_zh: str,
    expected_token: str,
    api_mocks: Optional[Dict[str, Any]] = None,
    forbidden_echoes: Optional[List[str]] = None,
) -> Dict[str, Any]:
    parsed = urlparse(source_url)
    raw_path = parsed.path or "/"
    safe_slug = re.sub(r"[^a-z0-9_-]+", "-", slug.strip().lower()).strip("-") or "recorded-site"
    entry_path = f"/custom/{safe_slug}{raw_path if raw_path.startswith('/') else '/' + raw_path}".rstrip("/")
    sanitized_html = sanitize_html_for_offline_arena(raw_html)
    clean_mocks = {
        (k if k.startswith("/") else f"/{k}"): redact_json_value(v)
        for k, v in (api_mocks or {}).items()
    }
    url_hash = hashlib.sha256(f"{parsed.scheme}://{parsed.netloc}{raw_path}".encode("utf-8")).hexdigest()[:10]
    return {
        "id": scenario_id,
        "slug": safe_slug,
        "source_origin_hash": url_hash,
        "host_alias": "127.0.0.1",
        "entry_path": entry_path,
        "prompt_zh": prompt_zh,
        "expected_token": expected_token,
        "oracle_calls_r1": 2,
        "oracle_calls_r2": 2,
        "description": f"Redacted offline real-site snapshot ({safe_slug}, originHash={url_hash})",
        "html": sanitized_html,
        "api_mocks": clean_mocks,
        "forbidden_echoes": list(forbidden_echoes or []),
    }


def record_live_url_via_mcp(
    *,
    url: str,
    scenario_id: str,
    slug: str,
    prompt_zh: str,
    expected_token: str,
    rust_bin: Path,
    moli_bin: Path,
    storage_state: Optional[Path] = None,
    profile: Optional[str] = None,
    out_dir: Path = DEFAULT_CUSTOM_DIR,
) -> Path:
    """Capture a live authenticated page via `sessfork-mcp`, scrub PII/secrets, and save offline fixture."""
    with tempfile.TemporaryDirectory(prefix="sf_record_real_") as td:
        tmp = Path(td)
        pw_out = tmp / "playwright-output"
        prof_dir = tmp / "profiles"
        pw_out.mkdir(mode=0o700)
        prof_dir.mkdir(mode=0o700)

        args = [
            f"--moli={moli_bin}",
            f"--output-dir={pw_out}",
            "--no-handoff",
        ]
        if not profile:
            args.append(f"--profiles-dir={prof_dir}")
        if storage_state is not None and storage_state.is_file():
            args.append(f"--storage-state={storage_state}")
        if profile:
            args.append(f"--profile={profile}")

        client = StdioMCPClient(rust_bin, args)
        try:
            client.initialize()
            err, nav = client.call_tool("browser_navigate", {"url": url, "timeoutMs": 20000})
            if err:
                raise RuntimeError(f"browser_navigate failed: {nav}")
            # Allow brief SPA hydration settle before capturing sanitized DOM
            client.call_tool("browser_wait_for", {"time": 1.2})
            capture_fn = r"""() => {
              const title = String(document.title || '').replace(/[<>]/g, '');
              const root = document.body ? document.body.cloneNode(true) : null;
              if (!root) return '<!doctype html><html><head><title>' + title + '</title></head><body></body></html>';
              root.querySelectorAll('script, style, noscript, template, svg, canvas, iframe, link').forEach(n => n.remove());
              root.querySelectorAll('*').forEach(el => {
                for (const attr of Array.from(el.attributes || [])) {
                  const n = attr.name.toLowerCase();
                  if (n.startsWith('on') || n === 'style' || n === 'srcset' || n.startsWith('data-react') || n.startsWith('data-hydration')) {
                    el.removeAttribute(attr.name);
                  } else if ((n === 'src' || n === 'href') && /^data:/i.test(attr.value || '')) {
                    el.removeAttribute(attr.name);
                  } else if (attr.value && attr.value.length > 240) {
                    el.removeAttribute(attr.name);
                  }
                }
              });
              let bodyHtml = root.innerHTML.replace(/<!--[\s\S]*?-->/g, '').replace(/\s{2,}/g, ' ');
              if (bodyHtml.length > 28000) {
                const mainEl = root.querySelector('main, [role="main"]');
                if (mainEl && mainEl.innerHTML && mainEl.innerHTML.length > 200) {
                  bodyHtml = '<main>' + mainEl.innerHTML.replace(/<!--[\s\S]*?-->/g, '').replace(/\s{2,}/g, ' ') + '</main>';
                }
              }
              bodyHtml = bodyHtml.slice(0, 28000);
              return '<!doctype html><html><head><meta charset="utf-8"><title>' + title + '</title></head><body>' + bodyHtml + '</body></html>';
            }"""
            err, raw_html_json = client.call_tool(
                "browser_evaluate",
                {"function": capture_fn},
            )
            if err:
                raise RuntimeError(f"DOM capture failed: {raw_html_json}")
            try:
                raw_html = json.loads(raw_html_json)
                if not isinstance(raw_html, str):
                    raw_html = str(raw_html_json)
            except json.JSONDecodeError:
                raw_html = raw_html_json

            api_mocks: Dict[str, Any] = {}
            err_net, net_list = client.call_tool("browser_network", {})
            if not err_net:
                for m in re.finditer(r"\[(r\d+)\]\s+(?:GET|POST|PUT|PATCH)\s+2\d\d\b[^\n]*?\s+(https?://\S+)", net_list):
                    rid, req_url = m.group(1), m.group(2)
                    p = urlparse(req_url).path
                    if not p or p in api_mocks or len(api_mocks) >= 8:
                        continue
                    err_d, shape_txt = client.call_tool(
                        "browser_network", {"requestId": rid, "maxShapeBytes": 2048}
                    )
                    if not err_d and "$." in shape_txt:
                        api_mocks[p] = synthesize_mock_from_network_shape(shape_txt)
        finally:
            client.close()

    bundle = build_recorded_scenario_bundle(
        scenario_id=scenario_id,
        slug=slug,
        source_url=url,
        raw_html=raw_html,
        prompt_zh=prompt_zh,
        expected_token=expected_token,
        api_mocks=api_mocks,
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / f"{bundle['slug']}.json"
    out_file.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.chmod(out_file, 0o600)
    return out_file


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Record and redact a real website into an offline sessfork custom arena scenario"
    )
    parser.add_argument("--url", required=True, help="Source URL (used for route structure & live capture)")
    parser.add_argument("--from-html", type=Path, default=None, help="Offline HTML file to redact instead of live capture")
    parser.add_argument("--id", default="R01", help="Scenario ID (e.g. R01..R08)")
    parser.add_argument("--slug", required=True, help="Short scenario slug (e.g. erp-order-audit)")
    parser.add_argument("--prompt", required=True, help="Black-box Chinese business task prompt")
    parser.add_argument("--expect", required=True, help="Expected verification token in model answer")
    parser.add_argument("--state-file", type=Path, default=None, help="Optional Playwright storageState path")
    parser.add_argument("--profile", default=None, help="Optional sessfork profile name")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_CUSTOM_DIR)
    args = parser.parse_args(argv)

    if args.from_html is not None:
        raw_html = args.from_html.read_text(encoding="utf-8")
        bundle = build_recorded_scenario_bundle(
            scenario_id=args.id,
            slug=args.slug,
            source_url=args.url,
            raw_html=raw_html,
            prompt_zh=args.prompt,
            expected_token=args.expect,
        )
        args.out_dir.mkdir(parents=True, exist_ok=True)
        out_path = args.out_dir / f"{bundle['slug']}.json"
        out_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.chmod(out_path, 0o600)
    else:
        from sessfork.moli_bridge import find_moli_binary, find_rust_mcp_binary

        local_rel = Path(__file__).resolve().parents[2] / "rust" / "sessfork-mcp" / "target" / "release" / "sessfork-mcp"
        rust_bin = local_rel if local_rel.is_file() else find_rust_mcp_binary()
        moli_bin = find_moli_binary()
        if rust_bin is None or moli_bin is None:
            print("Error: live recording requires `sessfork-mcp` and `moli` installed (or pass --from-html).", file=sys.stderr)
            return 2
        out_path = record_live_url_via_mcp(
            url=args.url,
            scenario_id=args.id,
            slug=args.slug,
            prompt_zh=args.prompt,
            expected_token=args.expect,
            rust_bin=rust_bin,
            moli_bin=moli_bin,
            storage_state=args.state_file,
            profile=args.profile,
            out_dir=args.out_dir,
        )

    print(json.dumps({"ok": True, "scenario_file": str(out_path)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
