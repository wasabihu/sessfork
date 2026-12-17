"""Two isolated, read-only tools in front of the preview's native stdio MCP."""
from concurrent.futures import ThreadPoolExecutor
import json
import re
import secrets
import threading
import time
from urllib.parse import urlsplit

SINGLE, BATCH = "browser_read", "browser_read_batch"
MAX_CHARS = 65536
CACHE_CHARS = 8 * 1024 * 1024
CACHE_TTL = 300
_MARKS = re.compile(
    r"^(?: {0,3}\[?#{1,6}[ \t]+(\S[^\r\n]*)| *(?:(?:[-*+]|\d+\.)[ \t]+)?(`{3,}|~{3,})([^\r\n]*))", re.M)
_TRUNCATED = re.compile(r"\[truncated at \d+ chars; total \d+ chars\]\s*\Z")
# An error page can repeat the requested title in its links. Match the leading
# message only, so an article discussing a status code remains readable.
_ERROR_TITLE = re.compile(
    r"(?:(?:(?:error|错误)\s*)?[45]\d\d\s*(?:[-:–—]\s*)?)?"
    r"(?:(?:page )?not found|access denied|forbidden|bad gateway|service unavailable|"
    r"internal server error|gateway time-?out|too many requests|页面未找到|页面不存在)"
    r"(?:\s*[|:–—-]\s*.*)?|(?:(?:error|错误)\s*)?[45]\d\d", re.I)


def manifest(app):
    url = {"type": "string", "format": "uri", "description": "Public HTTPS document URL"}
    common = {
        "engine": {"type": "string", "enum": ["auto", "moli", "obscura"]},
        "timeout": {"type": "integer", "minimum": 1, "maximum": 120,
                    "description": "Seconds per page, including recovery"},
        "maxChars": {"type": "integer", "minimum": 1, "maximum": MAX_CHARS, "default": 8192},
        "expectedText": {"type": "array", "items": {"type": "string", "minLength": 1},
                         "minItems": 1, "maxItems": 32,
                         "description": "Optional case-insensitive phrases. Check all in each full document before paging."},
        "expectedHeading": {"type": "string", "minLength": 1,
                            "description": "Optional case-insensitive phrase in a Markdown heading. See quality.status."},
    }
    single = dict(common, url=url, cursor={"type": "string", "description": "nextCursor of a prior read"})
    batch = dict(common, urls={"type": "array", "items": url, "minItems": 1, "maxItems": app.MAX_BATCH},
                 jobs={"type": "integer", "minimum": 1, "maximum": app.MAX_JOBS, "default": 2},
                 reuse={"type": "boolean", "default": True})

    def tool(name, description, props, required):
        return {"name": name, "description": description + " Check quality.status separately from ok. "
                "Optional diagnostic explains failures or unverified content. "
                "missingTextIndexes are zero-based positions in expectedText.",
                "annotations": {"readOnlyHint": True, "openWorldHint": True},
                "inputSchema": {"type": "object", "properties": props, "required": required,
                                "additionalProperties": False}}

    return [
        tool(SINGLE, "Read a public HTTPS page as Markdown in an isolated browser. Pass url OR "
             "resume a single/batch result with cursor and optional maxChars. Cursors are local "
             "to this server, valid up to 5 minutes. Does not change the interactive tab.", single, []),
        tool(BATCH, "Read public HTTPS pages independently in input order. Duplicates share a read. "
             "Check each result.ok. Up to 65536 characters total per response. Continue any row "
             "via browser_read with its nextCursor.", batch, ["urls"]),
    ]


def _public_url(app, url):
    if not isinstance(url, str) or not app.valid_url(url) or re.search(r"[\x00-\x1f\\\x7f]", url):
        return False
    # Only ordinary DNS names. No local names, literal addresses or URL credentials.
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    return (host != "localhost"
            and not host.endswith((".localhost", ".local", ".internal", ".home.arpa"))
            and re.fullmatch(r"(?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]*", host) is not None)


def _integer(args, key, default, maximum):
    value = args.get(key, default)
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"{key} 需要 1–{maximum} 之间的整数")
    return value


def _fold(text):
    return " ".join(text.casefold().split())


def _targets(args):
    terms = args.get("expectedText", [])
    if "expectedText" in args and (not isinstance(terms, list) or not 1 <= len(terms) <= 32):
        raise ValueError("expectedText 需要 1–32 个非空字符串")
    heading = args.get("expectedHeading", "")
    if any(not isinstance(x, str) or not x.strip() for x in terms) or (
            "expectedHeading" in args and (not isinstance(heading, str) or not heading.strip())):
        raise ValueError("核验条件需要非空文字")
    return [_fold(term) for term in terms], _fold(heading)


def _labels(text):
    """Keep rendered labels and alt text. Destinations may contain balanced parentheses."""
    if "](" not in text:
        return text
    parts, openings, start, depth = [], [], 0, 0
    for token in re.finditer(r"\\\]\(|\\[\\()\[\]]|!?\[|\]\(|[\]()\n]", text):
        mark = token[0]
        # The extractor escapes a closing bracket inside a link label.
        if mark == r"\](" and len(openings) > 1 and parts[openings[-1]] == "![":
            mark = "]("
        if depth:
            if mark in ("(", "]("):
                depth += 1
            elif mark == ")":
                depth -= 1
                if not depth:
                    start = token.end()
            elif mark == "\n":
                depth, start = 0, token.start()
        elif mark in ("[", "!["):
            # An image can itself be the label of a link.
            parts.extend((text[start:token.start()], mark))
            openings.append(len(parts) - 1)
            start = token.end()
        elif mark == "]" and openings:
            openings.pop()
        elif mark == "](" and openings:
            parts[openings.pop()] = ""
            parts.append(text[start:token.start()])
            depth = 1
    if not depth:
        parts.append(text[start:])
    return "".join(parts)


def _headings(text):
    """Count only ATX headings from the extractor, outside fenced examples."""
    if "#" not in text:
        return
    fence = ""
    for match in _MARKS.finditer(text):
        title, marker, info = match.groups()
        if fence:
            if marker and marker.startswith(fence) and not info.strip():
                fence = ""
        elif marker:
            fence = marker
        else:
            yield title


def document_notice(text, visible=None):
    # A browser may render a network error as a normal document. Match only
    # the full template, never an error code in an article or code example.
    if len(text) <= 4096 and text.startswith("# This site can") and re.fullmatch(
            r"# This site can['’]t be reached\n\nThe webpage at \*\*https?://\S+\*\* "
            r"could not be loaded\.\n\nnet::ERR_[A-Z0-9_]+", text):
        return dict(code="suspected_network_page", message="疑似浏览器网络错误页，未取得目标正文")
    title = (text if visible is None else visible)[:513].partition("\n")[0]
    if visible is None and len(title) <= 512 and "](" in title:
        title = _labels(title)
    if len(title) <= 512 and _ERROR_TITLE.fullmatch(title.strip("#*_ \t\r。.!！")):
        return dict(code="suspected_error_page", message="页面标题疑似错误提示，正文未确认")
    # Match a single link in the original Markdown, never a concatenation of
    # unrelated labels. Treat its destination only as data.
    if len(text) <= 2048 and text.startswith("[") and text.count("](") == 1:
        match = re.fullmatch(r"\[(Redirecting from `[^`\r\n]+` to `https?://[^`\s]+`)\]\(\S+\)", text, re.I)
        if match and (visible if visible is not None else _labels(text)) == match[1]:
            return dict(code="redirect_notice", message="只读到页面迁移提示，尚未取得目标正文")
    return None


def failure_diagnostic(error, attempt):
    """Translate bounded codes only. A failed navigation cannot identify the faulty network hop."""
    stage = attempt.get("failure_stage")
    if error == "TIMEOUT":
        code, message = {
            "dns": ("dns_timeout", "域名解析超时"),
            "connect": ("connect_timeout", "建立连接超时"),
            "tls": ("tls_timeout", "TLS 握手超时"),
            "navigation": ("navigation_timeout", "等待页面导航结果超时，具体阶段未确认"),
            "startup": ("startup_timeout", "启动阅读引擎超时"),
            "prepare": ("prepare_timeout", "准备阅读环境超时"),
        }.get(stage, ("read_timeout", "读取超时，未取得完整结果"))
    elif error == "PARTIAL":
        hint = attempt.get("hint")
        messages = {"controls_only": "页面只有控件，没有可读文字",
                    "navigation_only": "只读到导航菜单，正文尚未出现",
                    "unconfirmed_body": "主区正文尚未确认，只看到公告或占位内容"}
        code, message = (hint, messages[hint]) if hint in messages else ("partial", "只取得部分内容，原因未确认")
    elif error == "NETWORK_ERROR" and stage == "connect":
        code, message = "connect_error", "未能建立连接"
    elif re.fullmatch(r"HTTP_[45]\d\d", error):
        code, message = "http_error", f"页面返回 HTTP {error[5:]}"
    elif error in ("MCP_CLOSED", "ENGINE_ERROR", "ENGINE_UNAVAILABLE", "MCP_RESPONSE_MISMATCH"):
        code, message = "engine_error", "阅读引擎或通信通道异常"
    else:
        code, message = {
            "TLS_ERROR": ("tls_error", "TLS 连接失败，无法确定故障在哪一端"),
            "DNS_ERROR": ("dns_error", "域名解析失败"),
            "NETWORK_ERROR": ("network_error", "网络请求失败，具体阶段未确认"),
            "NAVIGATION_ERROR": ("navigation_error", "页面导航失败"),
            "LOADING": ("loading", "页面仍在加载，尚未取得正文"),
            "EMPTY": ("empty", "未提取到可读文字，无法确定是否仍在加载"),
            "EXTRACT_ERROR": ("extract_error", "正文提取失败"),
            "SEGMENT_ERROR": ("segment_error", "长文分段读取失败"),
            "MARKDOWN_CHANGED": ("markdown_changed", "续读期间正文发生变化"),
            "INVALID_URL": ("invalid_url", "网址不符合公开阅读要求"),
        }.get(error, ("read_error", "未能完成阅读"))
    return dict(code=code, message=message)


def _quality(text, targets):
    terms, heading = targets
    requested = len(terms) + bool(heading)
    if not text:
        return dict(status="unavailable", headings=0, targetMatched=None, complete=False,
                    matched=0, requested=requested)
    complete = not _TRUNCATED.search(text)
    # Most calls need neither link parsing nor a normalized full-document copy.
    visible = _labels(text) if requested else text
    count, heading_hit = 0, False
    for title in _headings(visible):
        count += 1
        if heading and not heading_hit and heading in _fold(title):
            heading_hit = True
    missing = []
    if terms:
        folded = _fold(visible)
        missing = [i for i, term in enumerate(terms) if term not in folded]
    matched = int(heading_hit) + len(terms) - len(missing)
    hit = matched == requested if requested else None
    status = "verified" if hit and complete else "unconfirmed"
    if not requested and complete:
        status = "not_requested"
    result = dict(status=status, headings=count, targetMatched=hit, complete=complete,
                  matched=matched, requested=requested)
    # A normal mismatch must not set reason: the live reader can still
    # recheck the same document. Only expose the final snapshot's diagnosis.
    notice = document_notice(text, visible if requested else None) if complete else None
    if notice:
        if requested:
            result.update(status="unconfirmed", reason=notice["code"])
            if notice["code"] == "suspected_network_page":
                # No article content. The printed URL can contain every search term.
                result.update(matched=0, targetMatched=False)
        result["diagnostic"] = notice
    elif not complete:
        result["diagnostic"] = dict(code="truncated", message="正文已截断，无法核验全文")
    elif hit is False:
        missing_heading = bool(heading and not heading_hit)
        parts = ["未匹配指定标题"] if missing_heading else []
        if missing:
            positions = "、".join(str(i + 1) for i in missing)
            parts.append(f"未匹配第 {positions} 个指定短语")
        result["diagnostic"] = dict(code="target_mismatch", message="，".join(parts),
                                    missingHeading=missing_heading, missingTextIndexes=missing)
    return result


class ReadTools:
    def __init__(self, app, proxy, router, engine, timeout):
        self.app, self.proxy, self.router = app, proxy, router
        self.engine, self.timeout = engine, timeout
        self.tools = {item["name"]: item for item in manifest(app)}
        self.docs = {}

    def _prune(self):
        now = time.monotonic()
        self.docs = {key: pair for key, pair in self.docs.items() if pair[0] > now}

    @staticmethod
    def _page(text, key, offset, size, quality):
        end = min(len(text), offset + size)
        summary = quality.copy()
        diagnostic = summary.pop("diagnostic", None)
        page = dict(ok=True, chars=len(text), offset=offset, markdown=text[offset:end], quality=summary,
                    nextCursor=f"{key}.{end}" if end < len(text) else None)
        if diagnostic:
            page["diagnostic"] = diagnostic
        return page

    def _continue(self, cursor, size):
        self._prune()
        if isinstance(cursor, str) and re.fullmatch(r"[0-9a-f]{32}\.[1-9][0-9]{0,7}", cursor):
            key, offset = cursor.split(".")
            if key in self.docs and int(offset) < len(self.docs[key][1]):
                _, text, quality = self.docs[key]
                return self._page(text, key, int(offset), size, quality)
        return dict(ok=False, error="INVALID_CURSOR", message="续读标记无效或已过期，请重新读取原网址")

    def _format(self, rows, size, targets):
        self._prune()
        previous = iter(list(self.docs))
        used = sum(len(value) for _, value, _ in self.docs.values())
        results = []
        for row in rows:
            if "duplicate_of" in row:
                first = row["duplicate_of"]
                results.append(dict(results[first - 1], index=row["index"], duplicate_of=first))
                continue
            item = {k: v for k, v in row.items() if k not in ("events", "markdown")}
            results.append(item)
            if not item["ok"]:
                item.update(chars=0, markdown="", nextCursor=None, quality=_quality("", targets))
                if "diagnostic" not in item:
                    item["diagnostic"] = failure_diagnostic(item["error"], item["attempts"][-1] if item["attempts"] else {})
                if item["attempts"] and item["attempts"][-1].get("hint"):
                    item["hint"] = item["attempts"][-1]["hint"]
                    item["message"] = row["events"][-1]
                continue
            text, key = row["markdown"], None
            if len(text) > size:
                # Never issue a cursor that is already invalidated by a sibling.
                while used + len(text) > CACHE_CHARS or len(self.docs) >= 64:
                    old = next(previous, None)
                    if old is None:
                        break
                    used -= len(self.docs.pop(old)[1])
                if used + len(text) > CACHE_CHARS or len(self.docs) >= 64:
                    item.update(ok=False, error="READ_CACHE_LIMIT", chars=len(text), markdown="",
                                quality=_quality("", targets), nextCursor=None,
                                message="本批长文超过续读缓存上限，请分小批读取")
                    continue
                key = secrets.token_hex(16)
            # Reuse the decision made while the live page was still available.
            quality = item.get("quality") or _quality(text, targets)
            if key:
                self.docs[key] = (time.monotonic() + CACHE_TTL, text, quality)
                used += len(text)
            item.update(self._page(text, key, 0, size, quality))
        return results

    def call(self, name, args):
        props = self.tools[name]["inputSchema"]["properties"]
        if not isinstance(args, dict) or args.keys() - props.keys():
            raise ValueError("参数格式错误或包含不支持的参数")
        size = _integer(args, "maxChars", 8192, MAX_CHARS)
        if "cursor" in args:
            if args.keys() - {"cursor", "maxChars"}:
                raise ValueError("续读只接受 cursor 和 maxChars")
            return self._continue(args["cursor"], size)
        targets = _targets(args)
        options = {"check": lambda text: _quality(text, targets)} if any(targets) else {}
        engine = args.get("engine", self.engine)
        if engine not in ("auto", "moli", "obscura") or self.engine not in ("auto", engine):
            raise ValueError("请选择可用引擎，不能覆盖启动时固定的引擎")
        timeout = _integer(args, "timeout", self.timeout, 120)
        router = self.router if engine == "auto" else None
        if name == SINGLE:
            url = args.get("url")
            if not _public_url(self.app, url):
                raise ValueError("请提供公开 HTTPS 网址或续读标记")
            row = self.app.read_result(url, engine, self.proxy, router, timeout, **options)
            return self._format([row], size, targets)[0]
        urls, reuse = args.get("urls"), args.get("reuse", True)
        jobs = _integer(args, "jobs", 2, self.app.MAX_JOBS)
        if type(reuse) is not bool or not isinstance(urls, list) or not 1 <= len(urls) <= self.app.MAX_BATCH:
            raise ValueError("请检查 urls 数组长度和 reuse 布尔值")
        if not all(isinstance(url, str) for url in urls):
            raise ValueError("urls 中的每个地址都应为字符串")
        rows = self.app.batch_read(urls, jobs, self.proxy, router, engine, timeout, public_only=True,
                                   reuse=reuse, url_validator=lambda url: _public_url(self.app, url), **options)
        results = self._format(rows, min(size, MAX_CHARS // len(rows)), targets)
        successes = sum(row["ok"] for row in results)
        return dict(ok=successes == len(results), succeeded=successes, failed=len(results) - successes,
                    results=results)

    def response(self, name, args):
        try:
            data = self.call(name, args)
        except ValueError as exc:
            data = dict(ok=False, error="INVALID_ARGUMENTS", message=str(exc))
        except Exception:
            data = dict(ok=False, error="READ_ERROR", message="独立阅读失败")
        return {"isError": not (data["ok"] or data.get("succeeded")),
                "structuredContent": data, "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}]}


def serve(native, tools, source, sink):
    """Serialize isolated reads independently so the native tools and ping stay available."""
    lock = threading.Lock()
    native_ok = True

    def send(reply):
        line = json.dumps(reply, ensure_ascii=False).encode("utf-8") + b"\n"
        with lock:
            sink.write(line)
            sink.flush()

    def read(req_id, name, args):
        send({"jsonrpc": "2.0", "id": req_id, "result": tools.response(name, args)})

    def forward(line, msg):
        nonlocal native_ok
        if native_ok:
            try:
                native.stdin.write(line.rstrip(b"\r\n") + b"\n")
                native.stdin.flush()
                result = json.loads(native.stdout.readline())
                if isinstance(result, dict) and result.get("id") == msg["id"]:
                    if msg["method"] == "tools/list" and "result" in result:
                        result["result"]["tools"].extend(tools.tools.values())
                    return result
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                pass
            # The native call may have taken effect. Never replay it or silently
            # open another interactive browser after losing its response.
            native_ok = False
        return {"jsonrpc": "2.0", "id": msg["id"],
                "error": {"code": -32603, "message": "原生 MCP 通道已断开，请重新启动体验版"}}

    with ThreadPoolExecutor(max_workers=1) as reads:
        for line in source:
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except (ValueError, RecursionError):
                send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                continue
            if not isinstance(msg, dict) or not isinstance(msg.get("method"), str):
                send({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}})
                continue
            if "id" not in msg:
                # The native implementation ignores all notifications.
                continue
            params = msg.get("params")
            name = params.get("name") if isinstance(params, dict) else None
            if msg["method"] == "tools/call" and isinstance(name, str) and name in tools.tools:
                reads.submit(read, msg["id"], name, params.get("arguments", {}))
            else:
                send(forward(line, msg))
    return 0
