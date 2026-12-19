use serde_json::Value;
use std::hash::{DefaultHasher, Hash, Hasher};

/// Build a zero-layout DOM-to-Markdown JavaScript extractor.
/// Reads live DOM nodes directly without calling getComputedStyle/getBoundingClientRect,
/// keeping Moli on its structure-first (no layout/paint) fast path.
pub fn build_markdown_extract_expression(
    selector: Option<&str>,
    main_only: bool,
) -> Result<String, String> {
    build_site_markdown_expression(selector, Some(main_only))
}

// None denotes a learned body preference, never an explicit mainOnly=false.
// A real main region on this page takes precedence over a host-wide guess.
pub fn build_site_markdown_expression(
    selector: Option<&str>,
    main_only: Option<bool>,
) -> Result<String, String> {
    let sel_json = match selector.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => {
            serde_json::to_string(s).map_err(|e| format!("Invalid selector encoding: {}", e))?
        }
        None => "null".to_string(),
    };
    // Keep chrome stripping and hydration readiness active when no <main> exists on SPA pages.
    let main_only_js = match main_only {
        Some(false) => "false",
        Some(true) | None => "true",
    };
    let timing = std::env::var_os("SESSFORK_READ_TIMING").is_some();

    Ok(format!(
        r##"(() => {{
  const sel = {sel_json};
  // Use rendered content, not raw character counts, to choose the scope.
  // Otherwise a site header can hide a spinner or pollute a valid short reply.
  const body = document.body || document.documentElement;
  const cand = sel ? null : document.querySelector('main, [role="main"]') || document.querySelector('article');
  const mainOnly = {main_only_js};
  const root = sel ? document.querySelector(sel) : (mainOnly && cand) || body;
  if (!root) {{
    if (sel) {{
      const cands = [];
      const probes = ['main', '[role="main"]', 'article', '[role="article"]', '#content', '#main', '.content', '.article'];
      for (const p of probes) {{
        if (cands.length >= 4) break;
        try {{ if (document.querySelector(p)) cands.push(p); }} catch (_) {{}}
      }}
      const hint = cands.length
        ? (" (available containers: " + cands.join(", ") + "; omit selector to auto-detect)")
        : " (omit selector to auto-detect)";
      return {{ ok: false, error: "No element matched CSS selector: " + sel + hint }};
    }}
    return {{ ok: false, error: "Document has no body" }};
  }}

  const MAX_DEPTH = 64;
  const SKIP_TAGS = new Set([
    "SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "SVG", "CANVAS", "IFRAME", "HEAD", "META", "LINK", "OBJECT", "EMBED"
  ]);
  const CHROME_TAGS = new Set(["NAV", "MENU", "FOOTER", "ASIDE"]);
  const CHROME_ROLES = new Set(["navigation", "menu", "menubar", "contentinfo", "complementary", "banner"]);
  let hasText = false;
  let hasControls = false;
  let hasNavigation = false;
  let inLink = false, linkCount = 0, hasStandaloneText = false;
  let checkingBody = false, structuredMain = false, firstBlock = null, bodyEvidence = false;
  function noteText(text, node) {{
    if (hasText && (checkingBody ? bodyEvidence : hasStandaloneText)) return;
    if (!/[^\s\u200b-\u200d\u2060\ufeff]/.test(text)) return;
    hasText = true;
    if (!checkingBody) {{
      // A single word such as "Saved" matters. Ignore only menu separators.
      if (!inLink && /[^\s\u200b-\u200d\u2060\ufeff|·•›»/>\-]/.test(text)) hasStandaloneText = true;
      return;
    }}

    // Nodes inside <main> must not self-corroborate via inner <li>/<div> tags during body checks.
    if (contentRoot && contentRoot !== body && contentRoot.contains(node)) {{
      if (structuredMain) return;
      bodyEvidence = !!firstBlock && firstBlock !== body;
      firstBlock = firstBlock || body;
      return;
    }}

    // Corroborate the surrounding body before using it as the main content.
    // Inline formatting in a single notice must not count as extra paragraphs.
    let block = null, structured = false;
    for (let p = node.nodeType === 3 ? node.parentNode : node; p && p !== body; p = p.parentNode) {{
      const tag = tagOf(p);
      const role = p.getAttribute?.("role");
      const live = p.getAttribute?.("aria-live");
      if (role === "status" || role === "alert" || role === "progressbar" ||
          live === "polite" || live === "assertive") return;
      if (/^(LI|PRE|TABLE|BLOCKQUOTE|ARTICLE)$/.test(tag) || role === "article") structured = true;
      if (!block && /^(P|DIV|SECTION|H[1-6])$/.test(tag)) block = p;
    }}
    block = block || body;
    bodyEvidence = structured || (!!firstBlock && block !== firstBlock);
    firstBlock = block;
  }}

  function tagOf(node) {{
    return String(node.tagName || "").toUpperCase();
  }}

  function isHidden(el) {{
    if (el.hidden) return true;
    const ariaHidden = el.getAttribute && el.getAttribute("aria-hidden");
    if (ariaHidden === "true") return true;
    const st = el.style;
    if (st && (st.display === "none" || st.visibility === "hidden")) return true;
    return false;
  }}

  // A nested header can hold the only heading or form on a page. Require
  // menu structure before excluding it, and keep article headers intact.
  function isPageChrome(node, tag) {{
    const role = String(node.getAttribute?.("role") || "").toLowerCase();
    if (CHROME_TAGS.has(tag) || CHROME_ROLES.has(role)) return true;
    if (tag !== "HEADER") return false;
    if (node.parentNode === body) return true;
    for (let p = node.parentNode; p && p !== body; p = p.parentNode) {{
      const t = tagOf(p);
      if (t === "MAIN" || t === "ARTICLE" || t === "SECTION" || p.getAttribute?.("role") === "main") return false;
    }}
    return !!node.querySelector?.('nav, menu, ul, ol, [role="navigation"], [role="menu"], [role="menubar"], [role="menuitem"]');
  }}

  function outsideMain(article) {{
    for (let p = article; p && p !== body; p = p.parentNode) {{
      if (p === root || isHidden(p) || isPageChrome(p, tagOf(p))) return false;
    }}
    return true;
  }}

  function attrString(el, prop, attr) {{
    const v = el[prop];
    if (typeof v === "string" && v) return v;
    return (el.getAttribute && el.getAttribute(attr)) || "";
  }}

  function cleanInline(s) {{
    return String(s || "").replace(/[\uE000-\uF8FF]/g, " ").replace(/\s+/g, " ");
  }}

  function wrapInlineCode(raw) {{
    let maxRun = 0;
    let cur = 0;
    for (let i = 0; i < raw.length; i++) {{
      if (raw[i] === "`") {{
        cur++;
        if (cur > maxRun) maxRun = cur;
      }} else {{
        cur = 0;
      }}
    }}
    const fence = "`".repeat(maxRun + 1);
    const pad = raw.startsWith("`") || raw.endsWith("`") ? " " : "";
    return fence + pad + raw + pad + fence;
  }}

  function renderChildren(node, ctx, depth) {{
    if (depth >= MAX_DEPTH) return "";
    let out = "";
    for (let child = node.firstChild; child; child = child.nextSibling) {{
      out += renderNode(child, ctx, depth + 1);
    }}
    return out;
  }}

  function collectDirectTableRows(table) {{
    const rows = [];
    for (let child = table.firstChild; child; child = child.nextSibling) {{
      if (child.nodeType !== 1 || isHidden(child)) continue;
      const t = tagOf(child);
      if (t === "TR") {{
        rows.push(child);
      }} else if (t === "THEAD" || t === "TBODY" || t === "TFOOT") {{
        for (let r = child.firstChild; r; r = r.nextSibling) {{
          if (r.nodeType === 1 && !isHidden(r) && tagOf(r) === "TR") {{
            rows.push(r);
          }}
        }}
      }}
    }}
    return rows;
  }}

  function renderTable(table, ctx, depth) {{
    const rows = collectDirectTableRows(table);
    if (!rows.length) return "";
    const grid = [];
    for (const tr of rows) {{
      const cells = [];
      for (let c = tr.firstChild; c; c = c.nextSibling) {{
        if (c.nodeType !== 1 || isHidden(c)) continue;
        const ct = tagOf(c);
        if (ct === "TH" || ct === "TD") {{
          cells.push(cleanInline(renderChildren(c, ctx, depth + 1)).trim().replace(/\|/g, "\\|"));
        }}
      }}
      if (cells.length > 0) grid.push(cells);
    }}
    if (!grid.length) return "";
    const cols = grid.reduce((m, r) => (r.length > m ? r.length : m), 0);
    const pad = r => Array.from({{ length: cols }}, (_, i) => r[i] || "");
    const header = pad(grid[0]);
    const sep = Array.from({{ length: cols }}, () => "---");
    const lines = [
      "| " + header.join(" | ") + " |",
      "| " + sep.join(" | ") + " |",
      ...grid.slice(1).map(r => "| " + pad(r).join(" | ") + " |")
    ];
    return "\n\n" + lines.join("\n") + "\n\n";
  }}

  function renderNode(node, ctx, depth) {{
    if (!node || depth > MAX_DEPTH) return "";
    if (node.nodeType === 3) {{
      const text = cleanInline(node.nodeValue || "");
      noteText(text, node);
      return text;
    }}
    if (node.nodeType !== 1) return "";
    const tag = tagOf(node);
    if (SKIP_TAGS.has(tag) || isHidden(node)) return "";
    if (!sel && mainOnly && depth > 0 && isPageChrome(node, tag)) {{
      if (!hasNavigation && node.querySelector?.('a[href], button, li, [role="menuitem"], [role="link"]')) {{
        hasNavigation = true;
      }}
      return "";
    }}

    if ((tag === "INPUT" && String(node.getAttribute("type")).toLowerCase() !== "hidden")
        || tag === "SELECT" || tag === "TEXTAREA" || tag === "BUTTON") hasControls = true;
    if (tag === "TEXTAREA") return "";
    if (tag === "BR") return "  \n";
    if (tag === "HR") return "\n\n---\n\n";

    if (/^H[1-6]$/.test(tag)) {{
      const level = Number(tag[1]);
      const inner = renderChildren(node, ctx, depth).trim();
      return inner ? ("\n\n" + "#".repeat(level) + " " + inner + "\n\n") : "";
    }}

    if (tag === "PRE") {{
      const codeEl = node.querySelector("code");
      const raw = (codeEl ? codeEl.textContent : node.textContent) || "";
      noteText(raw, node);
      const langMatch = codeEl && typeof codeEl.className === "string"
        ? codeEl.className.match(/language-([a-zA-Z0-9_+-]+)/)
        : null;
      const lang = langMatch ? langMatch[1] : "";
      const trimmed = raw.replace(/^\n+|\n+$/g, "");
      const fence = trimmed.includes("```") ? "~~~~" : "```";
      return "\n\n" + fence + lang + "\n" + trimmed + "\n" + fence + "\n\n";
    }}

    if (tag === "CODE") {{
      const raw = (node.textContent || "").trim();
      noteText(raw, node);
      return raw ? wrapInlineCode(raw) : "";
    }}

    if (tag === "STRONG" || tag === "B") {{
      const inner = renderChildren(node, ctx, depth).trim();
      return inner ? ("**" + inner + "**") : "";
    }}

    if (tag === "EM" || tag === "I") {{
      const inner = renderChildren(node, ctx, depth).trim();
      return inner ? ("*" + inner + "*") : "";
    }}

    if (tag === "A") {{
      const href = attrString(node, "href", "href");
      const linked = href && !href.toLowerCase().startsWith("javascript:");
      const parentLink = inLink;
      inLink = parentLink || linked;
      const label = renderChildren(node, ctx, depth).trim();
      inLink = parentLink;
      if (!label) return "";
      if (!linked) return label;
      linkCount++;
      return "[" + label.replace(/\]/g, "\\]") + "](" + href + ")";
    }}

    if (tag === "IMG") {{
      const alt = (node.getAttribute("alt") || "").trim();
      noteText(alt, node);
      const rawSrc = attrString(node, "src", "src");
      if (!alt && !rawSrc) return "";
      if (!rawSrc) return alt;
      const src = rawSrc.startsWith("data:") && rawSrc.length > 200 ? "inline-image" : rawSrc;
      return "![" + alt.replace(/\]/g, "\\]") + "](" + src + ")";
    }}

    if (tag === "BLOCKQUOTE") {{
      const inner = renderChildren(node, ctx, depth).trim();
      if (!inner) return "";
      const quoted = inner.split("\n").map(line => "> " + line).join("\n");
      return "\n\n" + quoted + "\n\n";
    }}

    if (tag === "UL" || tag === "OL") {{
      const ordered = tag === "OL";
      const nextCtx = {{ listDepth: ctx.listDepth + 1 }};
      const indent = "  ".repeat(ctx.listDepth);
      let idx = 1;
      const lines = [];
      for (let child = node.firstChild; child; child = child.nextSibling) {{
        if (child.nodeType === 1 && !isHidden(child) && tagOf(child) === "LI") {{
          const body = renderChildren(child, nextCtx, depth + 1).trim().replace(/\n+/g, "\n" + indent + "  ");
          if (body) {{
            const bullet = ordered ? (idx++ + ". ") : "- ";
            lines.push(indent + bullet + body);
          }}
        }}
      }}
      if (!lines.length) return "";
      return (ctx.listDepth ? "\n" : "\n\n") + lines.join("\n") + (ctx.listDepth ? "" : "\n\n");
    }}

    if (tag === "TABLE") {{
      return renderTable(node, ctx, depth);
    }}

    if (tag === "P" || tag === "SECTION" || tag === "ARTICLE" || tag === "MAIN" || tag === "HEADER" || tag === "FOOTER" || tag === "DIV" || tag === "FORM") {{
      const inner = renderChildren(node, ctx, depth).trim();
      if (!inner) return "";
      if (tag === "P" || tag === "ARTICLE" || tag === "SECTION" || tag === "MAIN") {{
        return "\n\n" + inner + "\n\n";
      }}
      return "\n" + inner + "\n";
    }}

    return renderChildren(node, ctx, depth);
  }}

  const normalizeMd = (s) => s.replace(/[ \t]+\n/g, "\n").replace(/\n{{3,}}/g, "\n\n").trim();
  const readScope = node => normalizeMd(renderNode(node, {{ listDepth: 0 }}, 0));
  let contentRoot = cand || root;
  let normalized = readScope(root);
  let fellBackToBody = false;
  if (!sel && mainOnly && root !== body && body && !hasText && !hasControls) {{
    // A sibling article is more specific than the entire surrounding page.
    for (const article of document.querySelectorAll("article")) {{
      if (!outsideMain(article)) continue;
      normalized = readScope(article);
      if (hasText || hasControls) {{
        contentRoot = article;
        break;
      }}
    }}
    if (!hasText && !hasControls) {{
      checkingBody = true;
      contentRoot = body;
      normalized = readScope(body);
      checkingBody = false;
      fellBackToBody = hasText;
    }}
  }}
  const plainTextLen = (md) => md
    .replace(/!\[[^\]]*\]\([^)]*\)/g, "")
    .replace(/\[[^\]]*\]\([^)]*\)/g, "")
    .replace(/[#>*`_|~-]+/g, " ")
    .replace(/\s+/g, " ")
    .trim().length;
  // Count real, rendered links in the first pass. Images and literal Markdown
  // can look like links in the output, but do not establish a navigation shell.
  let navigationFallback = false;
  if (!sel && mainOnly && contentRoot !== body && body && normalized.length < 500 &&
      !hasControls && !hasStandaloneText && linkCount >= 3) {{
    const saved = [hasText, hasControls, hasNavigation, firstBlock, bodyEvidence];
    structuredMain = !!contentRoot.querySelector?.("ul, ol, table, dl");
    checkingBody = true;
    const bodyMd = readScope(body);
    checkingBody = false;
    structuredMain = false;
    // Never discard readable links for a body the readiness check below
    // would suppress as an unconfirmed single notice.
    if ((bodyEvidence || hasControls) && plainTextLen(bodyMd) >= 240) {{
      contentRoot = body;
      normalized = bodyMd;
      fellBackToBody = true;
      navigationFallback = true;
    }} else {{
      [hasText, hasControls, hasNavigation, firstBlock, bodyEvidence] = saved;
    }}
  }}

  function pendingHeading() {{
    if (!/^#{{1,6}} [^\n]+$/.test(normalized)) return false;
    const selector = 'progress:not([value]), [role="progressbar"]:not([aria-valuenow]), .skeleton, .spinner, [data-loading="true"]';
    outer: for (const item of contentRoot.querySelectorAll(selector)) {{
      for (let p = item; p && p !== contentRoot; p = p.parentNode) {{
        if (isHidden(p) || isPageChrome(p, tagOf(p))) continue outer;
      }}
      return true;
    }}
    return false;
  }}
  const unconfirmedBody = !sel && mainOnly && hasText && !hasControls &&
    ((fellBackToBody && !bodyEvidence) || pendingHeading());

  // Passive timing from this document only. Zero-length or redacted intervals
  // have no usable measurement. Never serialize the entry itself.
  function transportMs() {{
    try {{
      const nav = globalThis.performance?.getEntriesByType?.("navigation")?.[0];
      const now = globalThis.performance?.now?.();
      if (!nav || !Number.isFinite(now)) return null;
      const elapsed = (a, b) => Number.isFinite(a) && Number.isFinite(b) && a >= 0 && b > a && b <= now
        ? Math.round((b - a) * 1000) / 1000 || null : null;
      const {{ domainLookupStart: ds, domainLookupEnd: de, connectStart: cs, connectEnd: ce, secureConnectionStart: ss }} = nav;
      const secure = Number.isFinite(ss) && ss > 0 && ss >= cs && ss <= ce;
      return {{
        dns: elapsed(ds, de),
        tcp: elapsed(cs, secure ? ss : ss === 0 ? ce : null),
        tls: secure ? elapsed(ss, ce) : null
      }};
    }} catch (_) {{ return null; }}
  }}
  function hasPendingChild() {{
    const items = contentRoot.querySelectorAll?.('[aria-busy="true"]');
    if (!items) return false;
    outer: for (const item of items) {{
      for (let p = item; p && p !== contentRoot; p = p.parentNode) {{
        if (isHidden(p) || isPageChrome(p, tagOf(p))) continue outer;
      }}
      if (isHidden(contentRoot)) return false;
      return true;
    }}
    return false;
  }}
  return {{
    ok: true,
    title: String(document.title || ""),
    // A separator, empty table or unlabelled image is not article text.
    markdown: hasText || sel || !mainOnly ? normalized : "",
    controlsOnly: hasControls && !hasText,
    navigationOnly: hasNavigation && !hasText && !hasControls,
    unconfirmedBody,
    transportMs: {timing} ? transportMs() : null,
    readyState: String(document.readyState || ""),
    busy: contentRoot.getAttribute?.("aria-busy") === "true" || root.getAttribute?.("aria-busy") === "true",
    pendingChild: hasPendingChild(),
    usedMainOnly: mainOnly,
    navigationFallback: navigationFallback || undefined,
    fellBackToBody: fellBackToBody && !unconfirmedBody
  }};
}})()"##,
        sel_json = sel_json,
        main_only_js = main_only_js
    ))
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ReadStatus {
    Success,
    Truncated,
    Empty,
    Loading,
    Partial,
    HttpError,
}

impl ReadStatus {
    pub fn usable(self) -> bool {
        matches!(self, Self::Success | Self::Truncated)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Success => "SUCCESS",
            Self::Truncated => "TRUNCATED",
            Self::Empty => "EMPTY",
            Self::Loading => "LOADING",
            Self::Partial => "PARTIAL",
            Self::HttpError => "HTTP_ERROR",
        }
    }
}

// Match complete UI messages, not substrings, inline code or paragraphs about loading.
fn loading_shell(text: &str) -> bool {
    let mut found = false;
    for line in text.lines().map(str::trim).filter(|s| !s.is_empty()) {
        let label = line.trim_start_matches('#');
        let heading = label.len() < line.len() && label.starts_with(' ');
        let marker = if heading { label } else { line };
        let marker = marker.trim_matches(|c: char| {
            c.is_whitespace() || matches!(c, '*' | '.' | '…' | '。' | '\u{200b}' | '\u{feff}')
        });
        if marker.eq_ignore_ascii_case("loading")
            || marker.eq_ignore_ascii_case("loading, please wait")
            || marker.eq_ignore_ascii_case("loading data")
            || matches!(
                marker,
                "加载中"
                    | "正在加载"
                    | "載入中"
                    | "正在載入"
                    | "加载中，请稍候"
                    | "正在加载，请稍候"
            )
        {
            found = true;
        } else if !heading {
            return false;
        }
    }
    found
}

fn incomplete_status(parsed: &Value) -> Option<ReadStatus> {
    let text = parsed["markdown"]
        .as_str()
        .unwrap_or("")
        .trim_matches(|c: char| {
            c.is_whitespace() || matches!(c, '\u{200b}'..='\u{200d}' | '\u{2060}' | '\u{feff}')
        });
    if parsed["busy"] == true || loading_shell(text) {
        return Some(ReadStatus::Loading);
    }
    if parsed["unconfirmedBody"] == true {
        return Some(ReadStatus::Partial);
    }
    if text.is_empty() {
        return Some(
            if parsed["readyState"] == "loading" || parsed["pendingChild"] == true {
                ReadStatus::Loading
            } else if parsed["controlsOnly"] == true || parsed["navigationOnly"] == true {
                ReadStatus::Partial
            } else {
                ReadStatus::Empty
            },
        );
    }
    (parsed["pendingChild"] == true).then_some(ReadStatus::Partial)
}

pub fn pending_markdown(parsed: &Value) -> bool {
    parsed["ok"] == true && incomplete_status(parsed).is_some()
}

fn transport_ms(parsed: &Value) -> Value {
    let duration = |field: &str| {
        parsed["transportMs"][field]
            .as_f64()
            .filter(|ms| ms.is_finite() && *ms > 0.0 && *ms <= 86_400_000.0)
    };
    serde_json::json!({"dns": duration("dns"), "tcp": duration("tcp"), "tls": duration("tls")})
}

// No document cache. Recheck the live DOM and reject a cursor if the
// document, tab, navigation or rendered content no longer matches.
pub struct MarkdownPage<'a> {
    pub session: &'a str,
    pub url: &'a str,
    pub navigation: u64,
    pub cursor: Option<&'a str>,
}

impl MarkdownPage<'_> {
    fn document(&self) -> String {
        let mut hash = DefaultHasher::new();
        (self.session, self.url, self.navigation).hash(&mut hash);
        format!("md1.{:016x}.", hash.finish())
    }

    fn token(&self, text: &str, offset: usize) -> String {
        let mut hash = DefaultHasher::new();
        (text, offset).hash(&mut hash);
        format!("{}{offset}.{:016x}", self.document(), hash.finish())
    }

    fn offset(&self, text: &str) -> Result<usize, String> {
        let Some(cursor) = self.cursor else {
            return Ok(0);
        };
        let doc = self.document();
        let tail = cursor
            .strip_prefix(&doc)
            .ok_or("Markdown cursor belongs to a different page")?;
        if tail == "start" {
            return Ok(0);
        }
        let offset = tail
            .split_once('.')
            .filter(|(_, key)| key.len() == 16 && key.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|(n, _)| n.parse::<usize>().ok())
            .filter(|n| *n > 0)
            .ok_or("Invalid Markdown cursor")?;
        if self.token(text, offset) != cursor {
            return Err(format!(
                "[MARKDOWN_CHANGED] Discard all previous segments. Restart cursor: {doc}start"
            ));
        }
        Ok(offset)
    }
}

pub fn format_markdown_response(
    authoritative_url: Option<&str>,
    parsed: &Value,
    max_chars: usize,
    condition_met: bool,
    page: Option<MarkdownPage<'_>>,
) -> Result<(ReadStatus, String), String> {
    if !parsed.is_object() {
        return Err("Failed to parse markdown extractor output: expected JSON object".to_string());
    }

    if parsed.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        let err_msg = parsed
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown markdown extraction failure");
        return Err(err_msg.to_string());
    }

    let title = parsed.get("title").and_then(|v| v.as_str()).unwrap_or("");
    let md = parsed
        .get("markdown")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let fell_back = parsed
        .get("fellBackToBody")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let offset = page.as_ref().map_or(Ok(0), |p| p.offset(md))?;
    let remaining = if offset == 0 {
        md
    } else {
        let (start, _) = md
            .char_indices()
            .nth(offset)
            .ok_or("Markdown cursor past end of document")?;
        &md[start..]
    };
    let status = if let Some(incomplete) = incomplete_status(parsed) {
        incomplete
    } else if !condition_met {
        ReadStatus::Partial
    } else if remaining.chars().nth(max_chars).is_some() {
        ReadStatus::Truncated
    } else {
        ReadStatus::Success
    };

    let mut out = String::new();
    if let Some(url) = authoritative_url {
        out.push_str(&format!(
            "### Page\n- Page URL: {url}\n- Page Title: {title}\n"
        ));
    }
    out.push_str(&format!("- Read Status: {}\n", status.label()));
    if std::env::var_os("SESSFORK_READ_TIMING").is_some() {
        out.push_str(&format!("- Transport ms: {}\n", transport_ms(parsed)));
        // Only isolated readers request the receipt. Bind a second extraction to
        // this tab and navigation while allowing the DOM to finish rendering.
        if condition_met {
            if let Some(p) = page.as_ref().filter(|p| p.cursor.is_none()) {
                out.push_str(&format!("- Recheck cursor: {}start\n", p.document()));
            }
        }
    }
    if status == ReadStatus::Partial && parsed["controlsOnly"] == true {
        out.push_str("- Read Hint: controls_only\n");
    } else if status == ReadStatus::Partial && parsed["navigationOnly"] == true {
        out.push_str("- Read Hint: navigation_only\n");
    } else if status == ReadStatus::Partial && parsed["unconfirmedBody"] == true {
        out.push_str("- Read Hint: unconfirmed_body\n");
    }
    if let Some(ref page) = page {
        if status == ReadStatus::Truncated {
            let next = page.token(md, offset + max_chars);
            out.push_str(&format!(
                "- Segment chars: {max_chars}\n- Next cursor: {next}\n"
            ));
        } else if status == ReadStatus::Success && offset > 0 {
            out.push_str(&format!("- Segment chars: {}\n", remaining.chars().count()));
        }
    }
    if fell_back {
        if parsed["navigationFallback"] == true {
            out.push_str("- Scope Hint: Main content contained only links; used <body> instead\n");
        } else {
            out.push_str("- Scope Hint: No readable text in main content; used <body> instead\n");
        }
    }
    out.push_str("\n### Markdown\n");
    if !matches!(status, ReadStatus::Empty | ReadStatus::Loading)
        && parsed["unconfirmedBody"] != true
        && !remaining.is_empty()
    {
        let body = if status == ReadStatus::Truncated && page.is_some() {
            // Preserve spaces and newlines at boundaries for exact reassembly.
            let segment: String = remaining.chars().take(max_chars).collect();
            format!(
                "{segment}\n\n... [truncated at {} chars; total {} chars]",
                offset + max_chars,
                md.chars().count()
            )
        } else {
            truncate_chars(remaining, max_chars)
        };
        out.push_str(&body);
        if !body.ends_with('\n') {
            out.push('\n');
        }
    }
    Ok((status, out))
}

pub fn truncate_chars(input: &str, max_chars: usize) -> String {
    let count = input.chars().count();
    if count <= max_chars {
        return input.to_string();
    }
    let truncated: String = input.chars().take(max_chars).collect();
    format!(
        "{}\n\n... [truncated at {} chars; total {} chars]",
        truncated.trim_end(),
        max_chars,
        count
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(url: &str, parsed: &Value, limit: usize) -> Result<String, String> {
        format_markdown_response(Some(url), parsed, limit, true, None).map(|(_, text)| text)
    }

    #[test]
    fn cursor_restart_is_bound_to_one_document() {
        let mut page = MarkdownPage {
            session: "tab",
            url: "https://example.com",
            navigation: 2,
            cursor: None,
        };
        let token = page.token("旧文 abc", 2);
        page.cursor = Some(&token);
        assert_eq!(page.offset("旧文 abc").unwrap(), 2);
        let error = page.offset("新文 abc").unwrap_err();
        assert!(error.starts_with("[MARKDOWN_CHANGED]"));
        let restart = error.split_once("Restart cursor: ").unwrap().1;
        page.cursor = Some(restart);
        assert_eq!(page.offset("新文 abc").unwrap(), 0);
        page.navigation += 1;
        assert!(page
            .offset("新文 abc")
            .unwrap_err()
            .contains("different page"));
        page.cursor = Some("md1.invalid");
        assert!(page.offset("新文 abc").is_err());
    }

    #[test]
    fn distinguishes_early_reads_from_valid_short_results() {
        use ReadStatus::*;
        for (text, ready, met, expected) in [
            ("", "loading", true, Loading),
            ("", "complete", true, Empty),
            ("## Loading…", "complete", true, Loading),
            ("**Loading...**", "complete", true, Loading),
            ("*Loading, please wait...*", "interactive", true, Loading),
            ("**正在加载，请稍候…**", "complete", true, Loading),
            ("\u{200b} \u{feff}\u{2060}", "complete", true, Empty),
            ("# Daily report\n\n加载中…", "complete", true, Loading),
            (
                "# Status\n\nLoading\n\nA real paragraph",
                "complete",
                true,
                Success,
            ),
            ("正在加载...", "interactive", true, Loading),
            ("OK", "complete", true, Success),
            ("0", "complete", true, Success),
            ("🌱", "complete", true, Success),
            ("# 加载中状态设计", "complete", true, Success),
            ("# Loading\n\n页面加载机制。", "complete", true, Success),
            ("代码显示「加载中」", "complete", true, Success),
            ("#Loading", "complete", true, Success),
            ("'Loading'", "complete", true, Success),
            ("暂无数据", "complete", true, Success),
            ("Loading images efficiently", "complete", true, Success),
            ("预览", "complete", false, Partial),
        ] {
            let data = serde_json::json!({"ok":true, "markdown":text, "readyState":ready});
            let (status, output) = format_markdown_response(None, &data, 128, met, None).unwrap();
            assert_eq!(status, expected);
            if matches!(status, Empty | Loading) {
                assert!(output.ends_with("### Markdown\n"));
            } else {
                assert!(output.contains(text));
            }
        }
    }

    #[test]
    fn distinguishes_controls_and_busy_regions_from_empty_text() {
        use ReadStatus::*;
        for (md, controls, pending, expected) in [
            ("", true, false, Partial),
            ("", true, true, Loading),
            ("", false, true, Loading),
            ("摘要", false, true, Partial),
            ("提交", false, false, Success),
        ] {
            let data = serde_json::json!({
                "ok": true, "markdown": md, "readyState": "complete",
                "controlsOnly": controls, "pendingChild": pending
            });
            let (status, output) = format_markdown_response(None, &data, 128, true, None).unwrap();
            assert_eq!(status, expected);
            assert_eq!(pending_markdown(&data), status != Success);
            assert_eq!(
                output.contains("Read Hint: controls_only"),
                controls && !pending
            );
        }
    }

    #[test]
    fn navigation_alone_waits_for_content_without_hiding_real_indexes() {
        let mut data = serde_json::json!({
            "ok": true, "markdown": "", "readyState": "complete", "navigationOnly": true
        });
        assert!(pending_markdown(&data));
        let (status, output) = format_markdown_response(None, &data, 100, true, None).unwrap();
        assert_eq!(status, ReadStatus::Partial);
        assert!(output.contains("- Read Hint: navigation_only\n"));
        assert!(output.ends_with("### Markdown\n"));
        data["busy"] = true.into();
        assert_eq!(incomplete_status(&data), Some(ReadStatus::Loading));
        data["busy"] = false.into();
        data["navigationOnly"] = false.into();
        for body in ["好", "- [One](/one)\n- Two\n- [Three](/three)"] {
            data["markdown"] = body.into();
            assert!(!pending_markdown(&data));
            let (status, output) = format_markdown_response(None, &data, 100, true, None).unwrap();
            assert_eq!(status, ReadStatus::Success);
            assert!(!output.contains("Read Hint:"));
            assert!(output.contains(body));
        }
    }

    #[test]
    fn uncertain_fallback_waits_and_never_exposes_a_placeholder() {
        for body in ["# Title", "公告", "More than an excerpt"] {
            let data = serde_json::json!({
                "ok": true, "markdown": body, "readyState": "complete", "unconfirmedBody": true
            });
            assert!(pending_markdown(&data));
            let (status, output) = format_markdown_response(None, &data, 2, true, None).unwrap();
            assert_eq!(status, ReadStatus::Partial);
            assert!(output.contains("- Read Hint: unconfirmed_body\n"));
            assert!(output.ends_with("### Markdown\n"));
        }
    }

    #[test]
    fn recheck_is_scoped_to_the_original_document_and_not_a_paging_cursor() {
        let page = |cursor| MarkdownPage {
            session: "tab",
            url: "https://example.org/docs",
            navigation: 12,
            cursor,
        };
        let token = format!("{}start", page(None).document());
        let parsed = serde_json::json!({"ok":true, "markdown":"initial"});
        for (met, cursor) in [(true, None), (false, None), (true, Some(token.as_str()))] {
            let (_, text) =
                format_markdown_response(None, &parsed, 64, met, Some(page(cursor))).unwrap();
            assert_eq!(
                text.contains(&format!("- Recheck cursor: {token}\n")),
                met && cursor.is_none() && std::env::var_os("SESSFORK_READ_TIMING").is_some()
            );
        }
        let mut same_url = page(Some(&token));
        assert_eq!(same_url.offset("updated").unwrap(), 0);
        same_url.navigation += 1;
        assert!(same_url.offset("updated").is_err());
    }

    #[test]
    fn transport_metadata_is_optional_and_only_includes_measured_intervals() {
        let parsed = serde_json::json!({"ok": true, "markdown": "OK", "transportMs": {
            "dns": 1.25, "tcp": 0, "tls": "unknown", "name": "ignored"
        }});
        let expected = serde_json::json!({"dns": 1.25, "tcp": null, "tls": null});
        assert_eq!(transport_ms(&parsed), expected);
        let output = render("https://example.com", &parsed, 100).unwrap();
        assert_eq!(
            output.contains(&format!("- Transport ms: {expected}\n")),
            std::env::var_os("SESSFORK_READ_TIMING").is_some()
        );
        for bad in [
            serde_json::json!({}),
            serde_json::json!({"transportMs":{"dns":-1, "tcp":false, "tls":1e20}}),
        ] {
            assert_eq!(
                transport_ms(&bad),
                serde_json::json!({"dns": null, "tcp": null, "tls": null})
            );
        }
    }

    #[test]
    fn formats_empty_and_truncates_utf8_markdown_safely() {
        let payload = serde_json::json!({
            "ok": true,
            "title": "Demo Post",
            "markdown": "# 你好世界\n\n这是一段包含中文字符的测试文本。"
        });

        let full = render("https://example.com/post", &payload, 1000).expect("full");
        assert!(full.contains("- Page URL: https://example.com/post"));
        assert!(full.contains("# 你好世界"));

        let cut = render("https://example.com/post", &payload, 6).expect("utf8 safe truncation");
        assert!(cut.contains("[truncated at 6 chars"));
        assert!(cut.contains("Read Status: TRUNCATED"));
        assert!(cut.contains("# 你好世界"));

        let exact = render(
            "https://a.test",
            &serde_json::json!({"ok": true, "title": "T", "markdown": "123456"}),
            6,
        )
        .expect("exact boundary");
        assert!(!exact.contains("truncated"));

        let empty = render(
            "https://a.test",
            &serde_json::json!({"ok": true, "title": "T", "markdown": ""}),
            100,
        )
        .expect("empty page");
        assert!(empty.contains("- Read Status: EMPTY"));
        assert!(empty.ends_with("### Markdown\n"));
    }

    #[test]
    fn surfaces_selector_miss_and_non_object_errors() {
        let payload = serde_json::json!({
            "ok": false,
            "error": "No element matched CSS selector: article.missing"
        });
        let err = render("https://a.test", &payload, 1000).expect_err("must fail");
        assert!(err.contains("article.missing"));

        let bad_val = render("https://a.test", &Value::Null, 1000).expect_err("non-object");
        assert!(bad_val.contains("Failed to parse markdown extractor output"));
    }

    #[test]
    fn escapes_css_selector_safely_in_expression() {
        let expr = build_markdown_extract_expression(Some("main[data-id=\"a'b\"]"), true)
            .expect("selector json encoding");
        assert!(expr.contains(r#"const sel = "main[data-id=\"a'b\"]";"#));
        assert!(expr.contains("const mainOnly = true;"));
        assert!(expr.contains("grid.reduce("));
        assert!(!expr.contains("Math.max(..."));
        assert!(!expr.contains("JSON.stringify"));

        let expr_full = build_markdown_extract_expression(None, false).expect("full body");
        assert!(expr_full.contains("const mainOnly = false;"));
        assert!(expr_full.contains("fellBackToBody"));
        assert!(expr_full.contains("available containers:"));
        assert!(expr_full.contains("plainTextLen"));

        let fb = render(
            "https://creem.test/dashboard",
            &serde_json::json!({
                "ok": true,
                "title": "Creem",
                "markdown": "TidyUse MRR $0.00",
                "fellBackToBody": true
            }),
            1000,
        )
        .expect("fallback note");
        assert!(fb.contains("Scope Hint: No readable text in main content"));
        assert!(fb.contains("TidyUse MRR $0.00"));
    }

    #[test]
    fn markdown_navigation_fallback_keeps_short_text_and_reports_links_only() {
        let expr = build_markdown_extract_expression(None, true).expect("main-only expression");
        assert!(expr.contains("!hasControls && !hasStandaloneText && linkCount >= 3"));
        let parsed = serde_json::json!({
            "ok": true,
            "markdown": "Dashboard",
            "fellBackToBody": true,
            "navigationFallback": true
        });
        let output = render("https://a.test", &parsed, 1000).unwrap();
        assert!(output.contains("Scope Hint: Main content contained only links"));
        assert!(!output.contains("No readable text"));
    }

    #[test]
    fn markdown_extract_expression_syncs_content_root_on_body_fallback_and_scans_all_busy_children()
    {
        let expr = build_markdown_extract_expression(None, true).expect("main-only expression");
        assert!(
            expr.contains("checkingBody = true;\n      contentRoot = body;\n      normalized = readScope(body);"),
            "body fallback must update contentRoot to body"
        );
        assert!(
            expr.contains("contentRoot.querySelectorAll?.('[aria-busy=\"true\"]')"),
            "pendingChild must inspect all [aria-busy=true] descendants"
        );
        assert!(
            expr.contains("if (isHidden(p) || isPageChrome(p, tagOf(p))) continue outer;"),
            "pendingChild must check ancestor chain for hidden and chrome elements"
        );
        assert!(
            expr.contains("pendingChild: hasPendingChild(),"),
            "result must report hasPendingChild()"
        );

        let learned_body =
            build_site_markdown_expression(None, None).expect("learned body expression");
        assert!(
            learned_body.contains("const mainOnly = true;"),
            "learned body hint must keep chrome stripping and SPA readiness active"
        );
        assert!(
            learned_body.contains("structuredMain = !!contentRoot.querySelector"),
            "structured link directories inside <main> must not self-corroborate single notices"
        );
    }
}
