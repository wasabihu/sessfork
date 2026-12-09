//! Two-Tier Same-Origin Memory & Flight Recorder Spine (Plan A+ V1).

use crate::native_host::{
    ensure_dir_no_symlink, origin_host, validate_domain, write_file_atomic, StateLockGuard,
};
use crate::network::{redact_text, redact_url, sanitize_inline};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub const DEFAULT_TRACE_RING_STEPS: usize = 128;
pub const MIN_TRACE_RING_STEPS: usize = 1;
pub const MAX_TRACE_RING_STEPS_LIMIT: usize = 1024;
pub const DEFAULT_TRACE_SUMMARY_STEPS: usize = 20;
pub const SITE_MEMORY_SCHEMA_VERSION: u32 = 1;

const MAX_TRACKED_CONTEXTS: usize = 32;
const MAX_TRACE_FILES: usize = 32;
const MAX_TRACE_DIR_BYTES: u64 = 16 * 1024 * 1024;
const MAX_STREAM_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SITE_JSON_BYTES: u64 = 256 * 1024;
const MAX_FREQUENT_PATHS: usize = 12;
const MAX_AX_DIFF_LINES: usize = 8;
const MAX_NET_ALERTS: usize = 4;

static TRACE_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceAction {
    Summary,
    Save,
    Start,
    Stop,
    Clear,
}

impl TraceAction {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self::Summary);
        };
        match s.to_ascii_lowercase().as_str() {
            "summary" | "status" => Ok(Self::Summary),
            "save" | "flush" => Ok(Self::Save),
            "start" => Ok(Self::Start),
            "stop" => Ok(Self::Stop),
            "clear" => Ok(Self::Clear),
            other => Err(format!(
                "Unsupported browser_trace action '{}' (expected summary, save, start, stop, or clear)",
                other
            )),
        }
    }
}

/// Parse and validate `--trace-steps` / `SESSFORK_TRACE_STEPS` ring buffer capacity (`1..=1024`).
pub fn parse_trace_ring_steps(raw: &str) -> Result<usize, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "Invalid trace steps '{}': expected integer in {}..={}",
            raw, MIN_TRACE_RING_STEPS, MAX_TRACE_RING_STEPS_LIMIT
        ));
    }
    let n: usize = trimmed.parse().map_err(|_| {
        format!(
            "Invalid trace steps '{}': expected integer in {}..={}",
            raw, MIN_TRACE_RING_STEPS, MAX_TRACE_RING_STEPS_LIMIT
        )
    })?;
    if !(MIN_TRACE_RING_STEPS..=MAX_TRACE_RING_STEPS_LIMIT).contains(&n) {
        return Err(format!(
            "Invalid trace steps {}: must be in {}..={}",
            n, MIN_TRACE_RING_STEPS, MAX_TRACE_RING_STEPS_LIMIT
        ));
    }
    Ok(n)
}

/// Parse and strictly validate `browser_trace` MCP tool arguments upfront against `max_steps`.
/// Rejects caller-controlled filesystem path parameters fail-closed.
pub fn parse_trace_call_args_with_max(
    args: &Value,
    max_steps: usize,
) -> Result<(TraceAction, usize), String> {
    if let Some(obj) = args.as_object() {
        for forbidden_key in ["path", "filename", "file", "output", "dir", "outputDir"] {
            if obj.contains_key(forbidden_key) {
                return Err(format!(
                    "Parameter '{}' is disallowed in browser_trace: trace files are managed automatically inside the private traces directory and arbitrary paths are never read or written",
                    forbidden_key
                ));
            }
        }
    }
    let cap = max_steps.clamp(MIN_TRACE_RING_STEPS, MAX_TRACE_RING_STEPS_LIMIT);
    let action = TraceAction::parse(args.get("action").and_then(Value::as_str))?;
    let last = match args.get("last") {
        None | Some(Value::Null) => DEFAULT_TRACE_SUMMARY_STEPS.min(cap),
        Some(v) => {
            let Some(n) = v.as_u64() else {
                return Err(format!(
                    "Parameter 'last' must be an integer in 1..={}",
                    cap
                ));
            };
            if n == 0 || n > cap as u64 {
                return Err(format!(
                    "Parameter 'last' must be in 1..={} (got {})",
                    cap, n
                ));
            }
            n as usize
        }
    };
    Ok((action, last))
}

#[cfg(test)]
pub fn parse_trace_call_args(args: &Value) -> Result<(TraceAction, usize), String> {
    parse_trace_call_args_with_max(args, DEFAULT_TRACE_RING_STEPS)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Resolve the isolated runtime storage root (`~/.sessfork` in production, or the test sandbox root)
/// from `profiles_dir` and `output_dir` so tests never pollute real `~/.sessfork`.
pub fn resolve_sessfork_root(profiles_dir: &Path, output_dir: &Path) -> PathBuf {
    if profiles_dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "profiles")
    {
        if let Some(parent) = profiles_dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            return parent.to_path_buf();
        }
    }
    if output_dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "playwright-output")
    {
        if let Some(parent) = output_dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            return parent.to_path_buf();
        }
    }
    profiles_dir.join(".sessfork-data")
}

fn reject_symlink_if_exists(path: &Path, label: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("Refusing symlinked {}: '{}'", label, path.display()));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "Cannot inspect {} '{}': {}",
            label,
            path.display(),
            e
        )),
    }
}

/// Create/enforce a `0700` non-symlink private directory and place a `0600` `.metadata_never_index`
/// marker inside it so macOS Spotlight (`mds`) never indexes trace files or visited site filenames.
pub fn ensure_private_dir_with_noindex(dir: &Path) -> Result<(), String> {
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        reject_symlink_if_exists(parent, "storage root directory")?;
    }
    ensure_dir_no_symlink(dir, true)?;

    let marker = dir.join(".metadata_never_index");
    reject_symlink_if_exists(&marker, ".metadata_never_index")?;
    if !marker.exists() {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(&marker) {
            Ok(f) => {
                #[cfg(unix)]
                let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
                #[cfg(not(unix))]
                let _ = f;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(format!(
                    "Failed to create Spotlight guard '{}': {}",
                    marker.display(),
                    e
                ));
            }
        }
    }
    Ok(())
}

/// Dual-anchor target identifier (`[ref=eN]` + semantic `{ role, name }` + portable CSS `selector`)
/// bridging V1 flight-recorder post-mortems and V2/V3 playbook promotion.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetAnchor {
    #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
}

impl TargetAnchor {
    pub fn is_empty(&self) -> bool {
        self.ref_id.is_none()
            && self.role.is_none()
            && self.name.is_none()
            && self.selector.is_none()
    }

    pub fn sanitized(
        ref_id: Option<&str>,
        role: Option<&str>,
        name: Option<&str>,
        selector: Option<&str>,
    ) -> Option<Self> {
        let clean_ref = ref_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| sanitize_inline(s, 32));
        let clean_role = role
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| sanitize_inline(s, 32));
        let clean_name = name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| redact_text(s, 80));
        let clean_sel = selector
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(redact_selector);
        let anchor = Self {
            ref_id: clean_ref,
            role: clean_role,
            name: clean_name,
            selector: clean_sel,
        };
        if anchor.is_empty() {
            None
        } else {
            Some(anchor)
        }
    }

    pub fn compact_label(&self) -> String {
        let mut parts = Vec::with_capacity(3);
        if let Some(ref r) = self.ref_id {
            parts.push(format!("ref={}", r));
        }
        match (&self.role, &self.name) {
            (Some(role), Some(name)) => parts.push(format!("{} \"{}\"", role, name)),
            (Some(role), None) => parts.push(role.clone()),
            (None, Some(name)) => parts.push(format!("\"{}\"", name)),
            (None, None) => {}
        }
        if let Some(ref sel) = self.selector {
            parts.push(format!("sel={}", sel));
        }
        parts.join(" ")
    }
}

/// Scrub `[value="..."]` / `[value='...']` attribute literals inside CSS selectors so DOM input
/// values never leak into anchors or playbooks.
pub fn redact_selector(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(168));
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &raw[i..];
        if bytes
            .get(i..i + 5)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"value"))
        {
            let mut k = i + 5;
            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if bytes
                .get(k)
                .is_some_and(|b| matches!(b, b'~' | b'|' | b'^' | b'$' | b'*'))
            {
                k += 1;
            }
            if bytes.get(k) == Some(&b'=') {
                let mut val_start = k + 1;
                while val_start < bytes.len() && bytes[val_start].is_ascii_whitespace() {
                    val_start += 1;
                }
                out.push_str(&raw[i..val_start]);
                if val_start == bytes.len() {
                    i = val_start;
                    continue;
                }
                let q = bytes[val_start];
                if q == b'"' || q == b'\'' {
                    let mut j = val_start + 1;
                    while j < bytes.len() {
                        if bytes[j] == b'\\' {
                            j += 1;
                            if let Some(esc) = raw[j..].chars().next() {
                                j += esc.len_utf8();
                            }
                            continue;
                        }
                        if bytes[j] == q {
                            j += 1;
                            break;
                        }
                        if let Some(ch) = raw[j..].chars().next() {
                            j += ch.len_utf8();
                        } else {
                            break;
                        }
                    }
                    out.push(q as char);
                    out.push_str("[REDACTED]");
                    out.push(q as char);
                    i = j;
                    continue;
                } else {
                    let mut j = val_start;
                    while j < bytes.len() {
                        if bytes[j] == b'\\' {
                            j += 1;
                            if let Some(esc) = raw[j..].chars().next() {
                                j += esc.len_utf8();
                            }
                            continue;
                        }
                        if bytes[j].is_ascii_whitespace() || bytes[j] == b']' {
                            break;
                        }
                        if let Some(ch) = raw[j..].chars().next() {
                            j += ch.len_utf8();
                        } else {
                            break;
                        }
                    }
                    out.push_str("[REDACTED]");
                    i = j;
                    continue;
                }
            }
        }
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    redact_text(&out, 160)
}

/// Extract `(role, accessible_name)` from a formatted AX `SnapshotEntry.key`.
pub fn parse_role_and_name_from_ax_key(key: &str) -> (Option<String>, Option<String>) {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed.starts_with("text:") {
        return (None, None);
    }
    let (role_part, rest) = match trimmed.split_once(' ') {
        Some((r, tail)) => (r.trim(), tail.trim_start()),
        None => (trimmed, ""),
    };
    if role_part.is_empty()
        || !role_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return (None, None);
    }
    let role = Some(sanitize_inline(role_part, 32));
    if !rest.starts_with('"') {
        return (role, None);
    }
    let mut name_buf = String::new();
    let mut chars = rest[1..].chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(escaped) = chars.next() {
                name_buf.push(escaped);
            }
            continue;
        }
        if ch == '"' {
            break;
        }
        name_buf.push(ch);
    }
    let name = if name_buf.trim().is_empty() {
        None
    } else {
        Some(redact_text(&name_buf, 80))
    };
    (role, name)
}

/// Redact embedded `http(s)://` URLs and inline secrets inside a single-line diagnostic/receipt string.
pub fn scrub_urls_and_secrets_in_line(raw: &str, max_chars: usize) -> String {
    let mut rebuilt = String::with_capacity(raw.len().min(max_chars.saturating_add(64)));
    for (idx, tok) in raw.split_whitespace().enumerate() {
        if idx > 0 {
            rebuilt.push(' ');
        }
        if let Some(pos) = tok.find("https://").or_else(|| tok.find("http://")) {
            let prefix = &tok[..pos];
            let url_cand = &tok[pos..];
            let trimmed_end = url_cand.trim_end_matches([')', ']', ',', ';', '"', '\'']);
            let suffix = &url_cand[trimmed_end.len()..];
            rebuilt.push_str(prefix);
            rebuilt.push_str(&redact_url(trimmed_end));
            rebuilt.push_str(suffix);
        } else {
            rebuilt.push_str(tok);
        }
    }
    redact_text(&rebuilt, max_chars)
}

fn replace_first_quoted_string_with_redacted(line: &str) -> String {
    let Some(open_idx) = line.find('"') else {
        return line.to_string();
    };
    let mut out = String::with_capacity(line.len().min(160));
    out.push_str(&line[..open_idx + 1]);
    out.push_str("[REDACTED]");
    let after = &line[open_idx + 1..];
    let mut consumed = 0usize;
    let mut closed = false;
    let mut chars = after.chars();
    while let Some(ch) = chars.next() {
        consumed += ch.len_utf8();
        if ch == '\\' {
            if let Some(esc) = chars.next() {
                consumed += esc.len_utf8();
            }
            continue;
        }
        if ch == '"' {
            out.push('"');
            closed = true;
            break;
        }
    }
    if !closed {
        out.push('"');
    }
    out.push_str(&after[consumed..]);
    out
}

fn ax_diff_should_redact_quoted_text(tool_name: &str, line: &str, had_value_attr: bool) -> bool {
    if !matches!(
        tool_name,
        "browser_type" | "browser_fill_form" | "browser_press_key" | "browser_batch"
    ) {
        return false;
    }
    let body = line
        .trim_start()
        .trim_start_matches(['+', '-'])
        .trim_start();
    if body.starts_with("text: \"") {
        return true;
    }
    let role = body.split_whitespace().next().unwrap_or("");
    if matches!(
        role,
        "StaticText"
            | "InlineTextBox"
            | "paragraph"
            | "generic"
            | "blockquote"
            | "listitem"
            | "heading"
            | "code"
            | "pre"
    ) {
        return true;
    }
    !had_value_attr && matches!(role, "textbox" | "searchbox" | "combobox" | "spinbutton")
}

/// Scrub `value="..."` (and typed rich-text/contenteditable text on input tools) from AX diff lines.
pub fn redact_ax_diff_line_for_tool(tool_name: &str, line: &str) -> String {
    let had_value_attr = line.contains(" value=\"");
    let mut out = String::with_capacity(line.len().min(160));
    let mut rest = line;
    while let Some(pos) = rest.find(" value=\"") {
        out.push_str(&rest[..pos]);
        out.push_str(" value=\"[REDACTED]\"");
        let after = &rest[pos + 8..];
        let mut consumed = 0usize;
        let mut chars = after.chars();
        while let Some(ch) = chars.next() {
            consumed += ch.len_utf8();
            if ch == '\\' {
                if let Some(esc) = chars.next() {
                    consumed += esc.len_utf8();
                }
                continue;
            }
            if ch == '"' {
                break;
            }
        }
        rest = &after[consumed..];
    }
    out.push_str(rest);
    if ax_diff_should_redact_quoted_text(tool_name, &out, had_value_attr) {
        out = replace_first_quoted_string_with_redacted(&out);
    }
    scrub_urls_and_secrets_in_line(&out, 140)
}

/// Classify MCP tool risk tier for trace filtering and diagnostics.
pub fn classify_tool_risk(tool_name: &str) -> &'static str {
    match tool_name {
        "browser_snapshot"
        | "browser_find"
        | "browser_inspect_forms"
        | "browser_extract_table"
        | "browser_frames"
        | "browser_wait_for"
        | "browser_console_messages"
        | "browser_network"
        | "browser_extract_markdown"
        | "browser_webmcp_list" => "read_only",
        "browser_navigate" | "browser_navigate_back" | "browser_scout" => "navigation",
        "browser_click"
        | "browser_type"
        | "browser_fill_form"
        | "browser_press_key"
        | "browser_file_upload"
        | "browser_batch"
        | "browser_evaluate"
        | "browser_webmcp_call"
        | "browser_handoff" => "mutation",
        _ => "local_state",
    }
}

/// Strict allowlist argument redactor: drops all typed plaintext, form values, JS source code,
/// local file paths, WebMCP argument values, and unknown properties before recording.
pub fn redact_tool_args(tool_name: &str, raw_args: &Value) -> Value {
    let Some(obj) = raw_args.as_object() else {
        return json!({});
    };
    let mut safe = Map::new();
    let copy_bool = |safe: &mut Map<String, Value>, key: &str| {
        if let Some(b) = obj.get(key).and_then(Value::as_bool) {
            safe.insert(key.to_string(), Value::Bool(b));
        }
    };
    let copy_u64 = |safe: &mut Map<String, Value>, key: &str| {
        if let Some(n) = obj.get(key).and_then(Value::as_u64) {
            safe.insert(key.to_string(), json!(n));
        }
    };

    match tool_name {
        "browser_navigate" => {
            if let Some(u) = obj.get("url").and_then(Value::as_str) {
                safe.insert("url".to_string(), Value::String(redact_url(u)));
            }
            if let Some(wu) = obj.get("waitUntil").and_then(Value::as_str) {
                safe.insert(
                    "waitUntil".to_string(),
                    Value::String(sanitize_inline(wu, 24)),
                );
            }
            if let Some(ex) = obj.get("extract").and_then(Value::as_str) {
                safe.insert(
                    "extract".to_string(),
                    Value::String(sanitize_inline(ex, 24)),
                );
            }
            copy_bool(&mut safe, "compact");
            copy_bool(&mut safe, "snapshot");
            copy_u64(&mut safe, "timeoutMs");
            if obj.get("waitForText").is_some()
                || obj.get("waitForTextGone").is_some()
                || obj.get("waitForAnyText").is_some()
            {
                safe.insert("hasWaitCondition".to_string(), Value::Bool(true));
            }
        }
        "browser_click" => {
            if let Some(r) = obj.get("ref").and_then(Value::as_str) {
                safe.insert("ref".to_string(), Value::String(sanitize_inline(r, 32)));
            }
            if let Some(s) = obj.get("selector").and_then(Value::as_str) {
                safe.insert("selector".to_string(), Value::String(redact_selector(s)));
            }
            copy_bool(&mut safe, "trusted");
            copy_bool(&mut safe, "diff");
            copy_bool(&mut safe, "compact");
        }
        "browser_type" => {
            if let Some(r) = obj.get("ref").and_then(Value::as_str) {
                safe.insert("ref".to_string(), Value::String(sanitize_inline(r, 32)));
            }
            if let Some(s) = obj.get("selector").and_then(Value::as_str) {
                safe.insert("selector".to_string(), Value::String(redact_selector(s)));
            }
            let text_len = obj
                .get("text")
                .and_then(Value::as_str)
                .map(|t| t.chars().count())
                .unwrap_or(0);
            safe.insert("textLen".to_string(), json!(text_len));
            copy_bool(&mut safe, "clear");
            copy_bool(&mut safe, "submit");
        }
        "browser_fill_form" => {
            let field_count = obj
                .get("fields")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            let upload_count = obj
                .get("uploads")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            safe.insert("fieldCount".to_string(), json!(field_count));
            if upload_count > 0 {
                safe.insert("uploadCount".to_string(), json!(upload_count));
            }
            copy_bool(&mut safe, "submit");
        }
        "browser_batch" => {
            if let Some(steps) = obj.get("steps").and_then(Value::as_array) {
                safe.insert("stepCount".to_string(), json!(steps.len()));
                let actions: Vec<String> = steps
                    .iter()
                    .take(12)
                    .map(|st| {
                        let act = st
                            .get("action")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown");
                        if act == "type" {
                            let n = st
                                .get("text")
                                .and_then(Value::as_str)
                                .map(|t| t.chars().count())
                                .unwrap_or(0);
                            format!("type(len={})", n)
                        } else {
                            sanitize_inline(act, 24)
                        }
                    })
                    .collect();
                safe.insert("actions".to_string(), json!(actions));
            }
        }
        "browser_press_key" => {
            if let Some(k) = obj.get("key").and_then(Value::as_str) {
                let clean_k = if k.chars().count() == 1 {
                    "<char>".to_string()
                } else {
                    sanitize_inline(k, 24)
                };
                safe.insert("key".to_string(), Value::String(clean_k));
            }
        }
        "browser_file_upload" => {
            if let Some(r) = obj.get("ref").and_then(Value::as_str) {
                safe.insert("ref".to_string(), Value::String(sanitize_inline(r, 32)));
            }
            if let Some(s) = obj.get("selector").and_then(Value::as_str) {
                safe.insert("selector".to_string(), Value::String(redact_selector(s)));
            }
            let file_count = obj
                .get("paths")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            safe.insert("fileCount".to_string(), json!(file_count));
        }
        "browser_evaluate" => {
            let script_len = obj
                .get("function")
                .or_else(|| obj.get("expression"))
                .and_then(Value::as_str)
                .map(|s| s.chars().count())
                .unwrap_or(0);
            safe.insert("scriptLen".to_string(), json!(script_len));
            if let Some(fid) = obj.get("frameId").and_then(Value::as_str) {
                safe.insert(
                    "frameId".to_string(),
                    Value::String(sanitize_inline(fid, 48)),
                );
            }
            copy_bool(&mut safe, "allowCrossOrigin");
            if let Some(eo) = obj.get("expectedOrigin").and_then(Value::as_str) {
                safe.insert("expectedOrigin".to_string(), Value::String(redact_url(eo)));
            }
        }
        "browser_webmcp_call" => {
            if let Some(name) = obj.get("name").and_then(Value::as_str) {
                safe.insert("name".to_string(), Value::String(sanitize_inline(name, 64)));
            }
            if let Some(arg_obj) = obj.get("arguments").and_then(Value::as_object) {
                let keys: Vec<String> = arg_obj
                    .keys()
                    .take(16)
                    .map(|k| sanitize_inline(k, 32))
                    .collect();
                safe.insert("argKeys".to_string(), json!(keys));
            }
            copy_bool(&mut safe, "confirm");
        }
        "browser_handoff" => {
            if let Some(act) = obj.get("action").and_then(Value::as_str) {
                safe.insert(
                    "action".to_string(),
                    Value::String(sanitize_inline(act, 24)),
                );
            }
            copy_bool(&mut safe, "persist");
            copy_bool(&mut safe, "carryDomState");
            copy_bool(&mut safe, "replaceExisting");
            if let Some(arr) = obj.get("fields").and_then(Value::as_array) {
                safe.insert("fieldCount".to_string(), json!(arr.len()));
            }
            if let Some(arr) = obj.get("uploads").and_then(Value::as_array) {
                safe.insert("uploadCount".to_string(), json!(arr.len()));
            }
        }
        "browser_tabs" => {
            if let Some(act) = obj.get("action").and_then(Value::as_str) {
                safe.insert(
                    "action".to_string(),
                    Value::String(sanitize_inline(act, 16)),
                );
            }
            copy_u64(&mut safe, "index");
            if let Some(p) = obj.get("profile").and_then(Value::as_str) {
                safe.insert(
                    "profile".to_string(),
                    Value::String(sanitize_inline(p, 48)),
                );
            }
            if let Some(ic) = obj.get("isolatedContext").and_then(Value::as_str) {
                safe.insert(
                    "isolatedContext".to_string(),
                    Value::String(sanitize_inline(ic, 48)),
                );
            }
        }
        "browser_scout" => {
            if let Some(urls) = obj.get("urls").and_then(Value::as_array) {
                safe.insert("urlCount".to_string(), json!(urls.len()));
                if let Some(first) = urls.first().and_then(Value::as_str) {
                    safe.insert("firstUrl".to_string(), Value::String(redact_url(first)));
                }
            }
            if let Some(ex) = obj.get("extract").and_then(Value::as_str) {
                safe.insert(
                    "extract".to_string(),
                    Value::String(sanitize_inline(ex, 24)),
                );
            }
        }
        "browser_find" => {
            if let Some(r) = obj.get("role").and_then(Value::as_str) {
                safe.insert("role".to_string(), Value::String(sanitize_inline(r, 32)));
            }
            if let Some(t) = obj.get("text").and_then(Value::as_str) {
                safe.insert("textLen".to_string(), json!(t.chars().count()));
            }
            if let Some(any) = obj.get("anyOf").and_then(Value::as_array) {
                safe.insert("anyOfCount".to_string(), json!(any.len()));
            }
        }
        "browser_network" => {
            if let Some(rid) = obj.get("requestId").and_then(Value::as_str) {
                safe.insert(
                    "requestId".to_string(),
                    Value::String(sanitize_inline(rid, 24)),
                );
            }
            copy_bool(&mut safe, "includeStatic");
            copy_bool(&mut safe, "clear");
        }
        "browser_set_storage_state" => {
            safe.insert(
                "filename".to_string(),
                Value::String("<storageState>".to_string()),
            );
        }
        "browser_take_screenshot" => {
            if let Some(f) = obj.get("filename").and_then(Value::as_str) {
                let base_name = Path::new(f)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| sanitize_inline(n, 64))
                    .unwrap_or_else(|| "<screenshot>".to_string());
                safe.insert("filename".to_string(), Value::String(base_name));
            }
        }
        _ => {
            copy_bool(&mut safe, "compact");
            copy_bool(&mut safe, "diff");
            copy_bool(&mut safe, "snapshot");
            if let Some(s) = obj.get("selector").and_then(Value::as_str) {
                safe.insert("selector".to_string(), Value::String(redact_selector(s)));
            }
        }
    }
    Value::Object(safe)
}

/// Extract structured `(outcome, receipt_line, ax_diff_lines)` from a tool's `Result<String, String>`.
pub fn summarize_tool_output(
    tool_name: &str,
    result: &Result<String, String>,
) -> (String, String, Vec<String>) {
    match result {
        Err(err) => {
            if err.contains("GUARDED_DESTRUCTIVE") {
                return (
                    "GUARDED".to_string(),
                    scrub_urls_and_secrets_in_line(err, 220),
                    Vec::new(),
                );
            }
            if tool_name == "browser_evaluate" && err.starts_with("JavaScript exception:") {
                return (
                    "ERROR".to_string(),
                    "JavaScript exception (details omitted from trace)".to_string(),
                    Vec::new(),
                );
            }
            (
                "ERROR".to_string(),
                scrub_urls_and_secrets_in_line(err, 220),
                Vec::new(),
            )
        }
        Ok(text) => {
            let receipt_owned: String;
            let receipt_raw: &str = if let Some(pos) = text.find("### Receipt\n") {
                text[pos + 12..].lines().next().unwrap_or("OK")
            } else if matches!(
                tool_name,
                "browser_evaluate"
                    | "browser_webmcp_call"
                    | "browser_extract_markdown"
                    | "browser_extract_table"
                    | "browser_console_messages"
                    | "browser_find"
                    | "browser_inspect_forms"
                    | "browser_snapshot"
                    | "browser_network"
            ) {
                receipt_owned = format!("OK ({} chars)", text.chars().count());
                &receipt_owned
            } else {
                text.lines()
                    .find(|l| {
                        let t = l.trim();
                        !t.is_empty() && !t.starts_with("###")
                    })
                    .unwrap_or("OK")
            };

            let outcome = if receipt_raw.contains("GUARDED_DESTRUCTIVE")
                || text.contains("BLOCKED: GUARDED_DESTRUCTIVE")
                || text.contains("STOPPED_GUARDED")
            {
                "GUARDED"
            } else if receipt_raw.contains("WARNING: NO_OP")
                || text.contains("WARNING: NO_OP")
                || text.contains("STOPPED_BLOCKED")
            {
                "NO_OP"
            } else {
                "OK"
            };

            let mut diff_lines = Vec::new();
            if let Some(dpos) = text.find("### Diff\n```diff\n") {
                let rest = &text[dpos + 17..];
                for line in rest.lines() {
                    if line.starts_with("```") {
                        break;
                    }
                    if (line.starts_with("+ ") || line.starts_with("- "))
                        && diff_lines.len() < MAX_AX_DIFF_LINES
                    {
                        diff_lines.push(redact_ax_diff_line_for_tool(tool_name, line));
                    }
                }
            }

            (
                outcome.to_string(),
                scrub_urls_and_secrets_in_line(receipt_raw, 220),
                diff_lines,
            )
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StepEvent {
    pub v: u8,
    pub seq: u64,
    pub ts_ms: u64,
    pub dur_ms: u64,
    pub context: String,
    pub ephemeral: bool,
    pub tool: String,
    pub risk: String,
    pub url_before: String,
    pub url_after: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<TargetAnchor>,
    pub args: Value,
    pub outcome: String,
    pub receipt: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ax_diff: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub net_alerts: Vec<String>,
}

struct ActiveTraceStream {
    path: PathBuf,
    file: File,
    steps_written: u64,
    bytes_written: u64,
    saturated: bool,
}

pub struct TraceRecorder {
    sessfork_root: PathBuf,
    ring_capacity: usize,
    next_seq: u64,
    rings: HashMap<String, VecDeque<StepEvent>>,
    context_order: VecDeque<String>,
    streams: HashMap<String, ActiveTraceStream>,
}

impl TraceRecorder {
    #[cfg(test)]
    pub fn new(sessfork_root: PathBuf) -> Self {
        Self::with_capacity(sessfork_root, DEFAULT_TRACE_RING_STEPS)
    }

    pub fn with_capacity(sessfork_root: PathBuf, ring_capacity: usize) -> Self {
        let clamped = ring_capacity.clamp(MIN_TRACE_RING_STEPS, MAX_TRACE_RING_STEPS_LIMIT);
        Self {
            sessfork_root,
            ring_capacity: clamped,
            next_seq: 1,
            rings: HashMap::new(),
            context_order: VecDeque::new(),
            streams: HashMap::new(),
        }
    }

    pub fn ring_capacity(&self) -> usize {
        self.ring_capacity
    }

    pub fn sessfork_root(&self) -> &Path {
        &self.sessfork_root
    }

    pub fn traces_dir(&self) -> PathBuf {
        self.sessfork_root.join("traces")
    }

    #[cfg(test)]
    pub fn buffered_len(&self, context_name: &str) -> usize {
        self.rings.get(context_name).map_or(0, VecDeque::len)
    }

    #[cfg(test)]
    pub fn is_streaming(&self, context_name: &str) -> Option<&Path> {
        self.streams.get(context_name).map(|s| s.path.as_path())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_step(
        &mut self,
        context_name: &str,
        ephemeral: bool,
        tool_name: &str,
        dur_ms: u64,
        raw_url_before: &str,
        raw_url_after: &str,
        anchor: Option<TargetAnchor>,
        raw_args: &Value,
        result: &Result<String, String>,
        raw_net_alerts: Vec<String>,
    ) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);

        let (outcome, receipt, ax_diff) = summarize_tool_output(tool_name, result);
        let net_alerts: Vec<String> = raw_net_alerts
            .into_iter()
            .take(MAX_NET_ALERTS)
            .map(|a| scrub_urls_and_secrets_in_line(&a, 180))
            .collect();

        let event = StepEvent {
            v: 1,
            seq,
            ts_ms: now_unix_ms(),
            dur_ms,
            context: sanitize_inline(context_name, 64),
            ephemeral,
            tool: sanitize_inline(tool_name, 48),
            risk: classify_tool_risk(tool_name).to_string(),
            url_before: redact_url(raw_url_before),
            url_after: redact_url(raw_url_after),
            anchor,
            args: redact_tool_args(tool_name, raw_args),
            outcome,
            receipt,
            ax_diff,
            net_alerts,
        };

        if !ephemeral {
            if let Some(stream) = self.streams.get_mut(context_name) {
                let _ = Self::write_event_to_stream(stream, &event);
            }
        }

        if !self.rings.contains_key(context_name) {
            while self.rings.len() >= MAX_TRACKED_CONTEXTS {
                let Some(oldest) = self.context_order.pop_front() else {
                    break;
                };
                if !self.streams.contains_key(&oldest) {
                    self.rings.remove(&oldest);
                }
            }
            self.context_order.push_back(context_name.to_string());
        }

        let ring = self
            .rings
            .entry(context_name.to_string())
            .or_insert_with(|| VecDeque::with_capacity(self.ring_capacity.min(256)));
        if ring.back().is_some_and(|prev| prev.ephemeral != ephemeral) {
            // Never mix ephemeral and persistent steps if a context name is reused across lifetimes.
            ring.clear();
        }
        while ring.len() >= self.ring_capacity {
            ring.pop_front();
        }
        ring.push_back(event);
    }

    fn write_event_to_stream(stream: &mut ActiveTraceStream, ev: &StepEvent) -> Result<(), String> {
        if stream.saturated {
            return Ok(());
        }
        let mut line = serde_json::to_vec(ev)
            .map_err(|e| format!("Failed to serialize trace step: {}", e))?;
        line.push(b'\n');
        if stream.bytes_written.saturating_add(line.len() as u64) > MAX_STREAM_FILE_BYTES {
            stream.saturated = true;
            return Ok(());
        }
        stream
            .file
            .write_all(&line)
            .and_then(|()| stream.file.flush())
            .map_err(|e| {
                format!(
                    "Failed to append trace stream '{}': {}",
                    stream.path.display(),
                    e
                )
            })?;
        stream.steps_written += 1;
        stream.bytes_written += line.len() as u64;
        Ok(())
    }

    fn open_new_trace_file(&self) -> Result<(PathBuf, File), String> {
        let traces_dir = self.traces_dir();
        ensure_private_dir_with_noindex(&traces_dir)?;
        let active_paths: Vec<&Path> = self.streams.values().map(|s| s.path.as_path()).collect();
        prune_old_trace_files(&traces_dir, &active_paths)?;

        let ts = now_unix_secs();
        let pid = std::process::id();
        let seq = TRACE_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let filename = format!("trace_{}_{}_{}.jsonl", ts, pid, seq);
        let path = traces_dir.join(filename);
        reject_symlink_if_exists(&path, "trace output file")?;

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts
            .open(&path)
            .map_err(|e| format!("Failed to create trace file '{}': {}", path.display(), e))?;
        #[cfg(unix)]
        {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("Failed to enforce 0600 on '{}': {}", path.display(), e))?;
        }
        Ok((path, file))
    }

    pub fn save_ring_to_disk(
        &self,
        context_name: &str,
        ephemeral: bool,
    ) -> Result<String, String> {
        if ephemeral {
            return Err(format!(
                "Refused to save trace to disk: context '{}' is running in ephemeral (zero-disk) mode",
                context_name
            ));
        }
        let ring = self.rings.get(context_name);
        let (path, mut file) = self.open_new_trace_file()?;
        let mut step_count = 0usize;
        let mut total_bytes = 0usize;

        if let Some(events) = ring {
            for ev in events.iter().filter(|ev| !ev.ephemeral) {
                let mut line = serde_json::to_vec(ev)
                    .map_err(|e| format!("Failed to serialize trace event: {}", e))?;
                line.push(b'\n');
                file.write_all(&line).map_err(|e| {
                    format!("Failed to write trace file '{}': {}", path.display(), e)
                })?;
                step_count += 1;
                total_bytes += line.len();
            }
        }
        file.flush()
            .map_err(|e| format!("Failed to flush trace file '{}': {}", path.display(), e))?;

        Ok(format!(
            "Saved {} redacted step(s) ({} bytes, mode 0600) for context '{}' -> {}",
            step_count,
            total_bytes,
            context_name,
            path.display()
        ))
    }

    pub fn start_stream(&mut self, context_name: &str, ephemeral: bool) -> Result<String, String> {
        if ephemeral {
            return Err(format!(
                "Refused to start disk trace stream: context '{}' is running in ephemeral (zero-disk) mode",
                context_name
            ));
        }
        if let Some(existing) = self.streams.get(context_name) {
            return Ok(format!(
                "Trace streaming is already active for context '{}' ({} step(s) written) -> {}",
                context_name,
                existing.steps_written,
                existing.path.display()
            ));
        }

        let (path, file) = self.open_new_trace_file()?;
        let mut stream = ActiveTraceStream {
            path: path.clone(),
            file,
            steps_written: 0,
            bytes_written: 0,
            saturated: false,
        };
        if let Some(ring) = self.rings.get(context_name) {
            for ev in ring.iter().filter(|ev| !ev.ephemeral) {
                Self::write_event_to_stream(&mut stream, ev)?;
            }
        }
        let initial_steps = stream.steps_written;
        self.streams.insert(context_name.to_string(), stream);
        Ok(format!(
            "Started live redacted trace stream for context '{}' (flushed {} buffered step(s); auto-seals on idle timeout or browser_close) -> {}",
            context_name,
            initial_steps,
            path.display()
        ))
    }

    pub fn stop_stream(&mut self, context_name: &str) -> String {
        if let Some(mut stream) = self.streams.remove(context_name) {
            let _ = stream.file.flush();
            format!(
                "Stopped and sealed trace stream for context '{}' ({} step(s), {} bytes) -> {}",
                context_name,
                stream.steps_written,
                stream.bytes_written,
                stream.path.display()
            )
        } else {
            format!(
                "No active disk trace stream for context '{}' ({}-step in-memory flight recorder remains active).",
                context_name, self.ring_capacity
            )
        }
    }

    pub fn seal_all_streams(&mut self) -> usize {
        let count = self.streams.len();
        for (_, mut stream) in self.streams.drain() {
            let _ = stream.file.flush();
        }
        count
    }

    pub fn purge_ephemeral_rings(&mut self) {
        self.rings
            .retain(|_, ring| !ring.iter().any(|ev| ev.ephemeral));
        self.context_order
            .retain(|ctx| self.rings.contains_key(ctx));
    }

    pub fn clear_context(&mut self, context_name: &str) -> String {
        let had_stream = self.streams.remove(context_name).map(|mut s| {
            let _ = s.file.flush();
            s.path
        });
        let cleared = self.rings.remove(context_name).map_or(0, |r| r.len());
        self.context_order.retain(|c| c != context_name);
        match had_stream {
            Some(p) => format!(
                "Cleared {} in-memory step(s) for context '{}' and sealed active stream ({}).",
                cleared,
                context_name,
                p.display()
            ),
            None => format!(
                "Cleared {} in-memory step(s) for context '{}'.",
                cleared, context_name
            ),
        }
    }

    pub fn format_summary(
        &self,
        context_name: &str,
        ephemeral: bool,
        last_n: usize,
        current_url: Option<&str>,
    ) -> String {
        let ring = self.rings.get(context_name);
        let total = ring.map_or(0, VecDeque::len);
        let stream_status = match self.streams.get(context_name) {
            Some(s) => format!(
                "streaming -> {} ({} step(s), {}B)",
                s.path.display(),
                s.steps_written,
                s.bytes_written
            ),
            None if ephemeral => "RAM-only (ephemeral zero-disk enforced)".to_string(),
            None => "RAM-only (0 disk writes; call action='save' to flush .jsonl)".to_string(),
        };

        let (mut ok_cnt, mut noop_cnt, mut guard_cnt, mut err_cnt, mut net_alert_steps) =
            (0usize, 0usize, 0usize, 0usize, 0usize);
        if let Some(events) = ring {
            for ev in events {
                match ev.outcome.as_str() {
                    "OK" => ok_cnt += 1,
                    "NO_OP" => noop_cnt += 1,
                    "GUARDED" => guard_cnt += 1,
                    _ => err_cnt += 1,
                }
                if !ev.net_alerts.is_empty() {
                    net_alert_steps += 1;
                }
            }
        }

        let mut out = String::from("### Flight Recorder Summary\n");
        out.push_str(&format!("- Context: {}\n", context_name));
        out.push_str(&format!(
            "- Buffer: {}/{} step(s) in RAM\n",
            total, self.ring_capacity
        ));
        out.push_str(&format!("- Persistence: {}\n", stream_status));
        out.push_str(&format!(
            "- Outcomes: {} OK, {} NO_OP, {} GUARDED, {} ERROR ({} step(s) with network alerts)\n",
            ok_cnt, noop_cnt, guard_cnt, err_cnt, net_alert_steps
        ));

        if let Some(events) = ring.filter(|r| !r.is_empty()) {
            let shown_cap = last_n.clamp(1, self.ring_capacity);
            let skip = events.len().saturating_sub(shown_cap);
            out.push_str(&format!(
                "\n### Recent Steps (showing {} of {})\n",
                events.len() - skip,
                events.len()
            ));
            for ev in events.iter().skip(skip) {
                let target_str = ev
                    .anchor
                    .as_ref()
                    .map(|a| format!(" [{}]", a.compact_label()))
                    .unwrap_or_default();
                let url_note = if ev.url_before != ev.url_after && !ev.url_after.is_empty() {
                    format!(" ({} -> {})", ev.url_before, ev.url_after)
                } else if !ev.url_after.is_empty() {
                    format!(" ({})", ev.url_after)
                } else {
                    String::new()
                };
                out.push_str(&format!(
                    "- #{} [{}] {} ({}ms){}{} — {}\n",
                    ev.seq, ev.outcome, ev.tool, ev.dur_ms, target_str, url_note, ev.receipt
                ));
                for alert in &ev.net_alerts {
                    out.push_str(&format!("  - Net Alert: {}\n", alert));
                }
            }
        } else {
            out.push_str("\n(no steps recorded in this context yet)\n");
        }

        if !ephemeral {
            if let Some(url) = current_url {
                if let Ok(host) = validate_site_host(url) {
                    if let Ok(Some(mem)) = load_site_memory(&self.sessfork_root, &host) {
                        out.push_str(&format_site_memory_section(&mem));
                    }
                }
            }
        }
        out
    }
}

impl Drop for TraceRecorder {
    fn drop(&mut self) {
        let _ = self.seal_all_streams();
    }
}

fn prune_old_trace_files(traces_dir: &Path, active_paths: &[&Path]) -> Result<(), String> {
    let entries = match fs::read_dir(traces_dir) {
        Ok(e) => e,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!(
                "Failed to read traces directory '{}': {}",
                traces_dir.display(),
                e
            ))
        }
    };

    let mut files: Vec<(PathBuf, SystemTime, u64)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if active_paths.contains(&path.as_path()) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !fname.starts_with("trace_") || !fname.ends_with(".jsonl") {
            continue;
        }
        let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
        files.push((path, mtime, meta.len()));
    }

    files.sort_by_key(|a| a.1);
    let mut total_bytes: u64 = files.iter().map(|(_, _, sz)| *sz).sum();
    let mut remaining = files.len();

    for (path, _, sz) in files {
        if remaining < MAX_TRACE_FILES && total_bytes <= MAX_TRACE_DIR_BYTES {
            break;
        }
        if fs::remove_file(&path).is_ok() {
            remaining = remaining.saturating_sub(1);
            total_bytes = total_bytes.saturating_sub(sz);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PathHabit {
    pub path: String,
    pub visits: u64,
    pub last_visited_secs: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SiteHabits {
    pub visit_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_profile: Option<String>,
    #[serde(default)]
    pub frequent_paths: Vec<PathHabit>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SiteQuirks {
    pub dom_content_loaded_fallbacks: u64,
    pub trusted_click_successes: u64,
    pub untrusted_no_op_count: u64,
    pub auth_wall_redirects: u64,
    pub http_401_403_count: u64,
    pub http_429_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlaybookStepTemplate {
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<TargetAnchor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub param_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SitePlaybook {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub params: Vec<String>,
    #[serde(default)]
    pub steps: Vec<PlaybookStepTemplate>,
    pub success_count: u64,
    pub fail_count: u64,
    pub updated_at_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SiteMemory {
    pub schema_version: u32,
    pub host: String,
    pub updated_at_secs: u64,
    #[serde(default)]
    pub habits: SiteHabits,
    #[serde(default)]
    pub quirks: SiteQuirks,
    #[serde(default)]
    pub playbooks: Vec<SitePlaybook>,
}

impl SiteMemory {
    pub fn new(host: String) -> Self {
        Self {
            schema_version: SITE_MEMORY_SCHEMA_VERSION,
            host,
            updated_at_secs: now_unix_secs(),
            habits: SiteHabits::default(),
            quirks: SiteQuirks::default(),
            playbooks: Vec::new(),
        }
    }
}

/// Strictly validate an `http(s)://` URL or domain into a concrete, non-public-suffix site host.
pub fn validate_site_host(url_or_host: &str) -> Result<String, String> {
    let trimmed = url_or_host.trim();
    let candidate = if trimmed.contains("://") {
        origin_host(trimmed)
            .ok_or_else(|| format!("Cannot derive valid http(s) origin host from '{}'", trimmed))?
    } else {
        trimmed.to_string()
    };
    validate_domain(&candidate)
}

fn site_host_filename(validated_host: &str) -> Result<String, String> {
    if validated_host.is_empty()
        || validated_host.len() > 253
        || validated_host.contains("..")
        || validated_host.starts_with('.')
        || validated_host.ends_with('.')
    {
        return Err(format!("Unsafe site host '{}'", validated_host));
    }
    if validated_host.contains(':') {
        if validated_host.parse::<Ipv6Addr>().is_err() {
            return Err(format!("Invalid host with colon '{}'", validated_host));
        }
        let clean_v6: String = validated_host
            .chars()
            .map(|c| if c == ':' { '_' } else { c })
            .collect();
        return Ok(format!("ipv6_{}.json", clean_v6));
    }
    if !validated_host
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-'))
    {
        return Err(format!(
            "Unsafe characters in site host '{}'",
            validated_host
        ));
    }
    Ok(format!("{}.json", validated_host))
}

pub fn site_memory_path(
    sessfork_root: &Path,
    url_or_host: &str,
) -> Result<(String, PathBuf), String> {
    let host = validate_site_host(url_or_host)?;
    let fname = site_host_filename(&host)?;
    Ok((host, sessfork_root.join("sites").join(fname)))
}

fn is_dynamic_or_sensitive_segment(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    if seg.len() > 32
        || seg.contains('@')
        || seg.contains('=')
        || seg.starts_with("eyJ")
        || seg.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    let hex_or_dash = seg
        .bytes()
        .all(|b| b.is_ascii_hexdigit() || b == b'-' || b == b'_');
    if hex_or_dash && seg.len() >= 12 && seg.bytes().any(|b| b.is_ascii_digit()) {
        return true;
    }
    if seg.len() >= 16
        && seg.bytes().any(|b| b.is_ascii_digit())
        && seg.bytes().any(|b| b.is_ascii_uppercase())
        && seg.bytes().any(|b| b.is_ascii_lowercase())
    {
        return true;
    }
    !seg.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Distill a full `http(s)://` URL into a structural, query-free, ID-normalized route path.
pub fn sanitize_habit_path(url: &str) -> String {
    let trimmed = url.trim();
    let Some(scheme_pos) = trimmed.find("://") else {
        return "/".to_string();
    };
    let after_scheme = &trimmed[scheme_pos + 3..];
    let without_frag = after_scheme
        .split_once('#')
        .map_or(after_scheme, |(a, _)| a);
    let without_query = without_frag
        .split_once('?')
        .map_or(without_frag, |(a, _)| a);
    let raw_path = match without_query.find('/') {
        Some(idx) => &without_query[idx..],
        None => "/",
    };

    let mut segs: Vec<&str> = Vec::with_capacity(4);
    for seg in raw_path.split('/').filter(|s| !s.is_empty()).take(4) {
        if is_dynamic_or_sensitive_segment(seg) {
            segs.push(":id");
        } else {
            segs.push(seg);
        }
    }
    if segs.is_empty() {
        "/".to_string()
    } else {
        let joined = format!("/{}", segs.join("/"));
        sanitize_inline(&joined, 96)
    }
}

fn load_site_memory_unlocked(
    path: &Path,
    expected_host: &str,
) -> Result<Option<SiteMemory>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!(
            "Cannot inspect site file '{}': {}",
            path.display(),
            e
        )),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "Refusing symlinked or non-regular site file '{}'",
                    path.display()
                ));
            }
            if meta.len() > MAX_SITE_JSON_BYTES {
                return Err(format!(
                    "Site memory file '{}' exceeds {} bytes cap",
                    path.display(),
                    MAX_SITE_JSON_BYTES
                ));
            }
            let mut opts = OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            {
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            let file = opts.open(path).map_err(|e| {
                #[cfg(unix)]
                if e.raw_os_error() == Some(libc::ELOOP) {
                    return format!("Refusing symlinked or non-regular site file '{}'", path.display());
                }
                format!("Failed to read site file '{}': {}", path.display(), e)
            })?;
            let fmeta = file.metadata().map_err(|e| {
                format!("Cannot inspect site file '{}': {}", path.display(), e)
            })?;
            if !fmeta.is_file() {
                return Err(format!(
                    "Refusing symlinked or non-regular site file '{}'",
                    path.display()
                ));
            }
            if fmeta.len() > MAX_SITE_JSON_BYTES {
                return Err(format!(
                    "Site memory file '{}' exceeds {} bytes cap",
                    path.display(),
                    MAX_SITE_JSON_BYTES
                ));
            }
            let mut raw = String::new();
            (&file)
                .take(MAX_SITE_JSON_BYTES + 1)
                .read_to_string(&mut raw)
                .map_err(|e| format!("Failed to read site file '{}': {}", path.display(), e))?;
            if raw.len() as u64 > MAX_SITE_JSON_BYTES {
                return Err(format!(
                    "Site memory file '{}' exceeds {} bytes cap",
                    path.display(),
                    MAX_SITE_JSON_BYTES
                ));
            }
            let mem: SiteMemory = serde_json::from_str(&raw)
                .map_err(|e| format!("Corrupt site memory JSON '{}': {}", path.display(), e))?;
            if mem.schema_version != SITE_MEMORY_SCHEMA_VERSION {
                return Err(format!(
                    "Unsupported site memory schemaVersion {} in '{}'",
                    mem.schema_version,
                    path.display()
                ));
            }
            if mem.host != expected_host {
                return Err(format!(
                    "Site memory host mismatch in '{}' (expected '{}', got '{}')",
                    path.display(),
                    expected_host,
                    mem.host
                ));
            }
            Ok(Some(mem))
        }
    }
}

pub fn load_site_memory(
    sessfork_root: &Path,
    url_or_host: &str,
) -> Result<Option<SiteMemory>, String> {
    reject_symlink_if_exists(sessfork_root, "storage root directory")?;
    let (host, path) = site_memory_path(sessfork_root, url_or_host)?;
    if let Some(parent) = path.parent() {
        reject_symlink_if_exists(parent, "sites directory")?;
    }
    load_site_memory_unlocked(&path, &host)
}

/// Atomically mutate `<sessfork_root>/sites/{host}.json` under cross-process `flock`,
/// enforcing `0700` dir + `.metadata_never_index` + `0600` `O_NOFOLLOW` file permissions.
/// Strictly no-ops whenever `ephemeral` is true.
pub fn update_site_memory<F>(
    sessfork_root: &Path,
    url_or_host: &str,
    ephemeral: bool,
    mutate: F,
) -> Result<Option<SiteMemory>, String>
where
    F: FnOnce(&mut SiteMemory),
{
    if ephemeral {
        return Ok(None);
    }
    let (host, path) = site_memory_path(sessfork_root, url_or_host)?;
    let sites_dir = sessfork_root.join("sites");
    ensure_private_dir_with_noindex(&sites_dir)?;

    let _lock = StateLockGuard::acquire(&path)?;
    let mut mem = load_site_memory_unlocked(&path, &host)?
        .unwrap_or_else(|| SiteMemory::new(host.clone()));
    mutate(&mut mem);
    mem.updated_at_secs = now_unix_secs();

    let encoded = serde_json::to_vec_pretty(&mem)
        .map_err(|e| format!("Failed to serialize site memory for '{}': {}", host, e))?;
    if encoded.len() as u64 > MAX_SITE_JSON_BYTES {
        return Err(format!(
            "Refusing to write oversized site memory for '{}' ({} bytes)",
            host,
            encoded.len()
        ));
    }
    write_file_atomic(&path, &encoded, true)?;
    Ok(Some(mem))
}

pub fn record_site_navigation(
    sessfork_root: &Path,
    landed_url: &str,
    ephemeral: bool,
    profile_name: Option<&str>,
    dom_content_loaded_fallback: bool,
    auth_wall_redirect: bool,
) {
    if ephemeral || !(landed_url.starts_with("http://") || landed_url.starts_with("https://")) {
        return;
    }
    let route = sanitize_habit_path(landed_url);
    let now = now_unix_secs();
    let clean_prof = profile_name
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "default")
        .map(|s| sanitize_inline(s, 48));

    let _ = update_site_memory(sessfork_root, landed_url, ephemeral, |mem| {
        mem.habits.visit_count = mem.habits.visit_count.saturating_add(1);
        if let Some(p) = clean_prof {
            mem.habits.last_profile = Some(p);
        }
        if let Some(existing) = mem
            .habits
            .frequent_paths
            .iter_mut()
            .find(|p| p.path == route)
        {
            existing.visits = existing.visits.saturating_add(1);
            existing.last_visited_secs = now;
        } else {
            mem.habits.frequent_paths.push(PathHabit {
                path: route,
                visits: 1,
                last_visited_secs: now,
            });
        }
        mem.habits.frequent_paths.sort_by(|a, b| {
            b.visits
                .cmp(&a.visits)
                .then_with(|| b.last_visited_secs.cmp(&a.last_visited_secs))
        });
        if mem.habits.frequent_paths.len() > MAX_FREQUENT_PATHS {
            mem.habits.frequent_paths.truncate(MAX_FREQUENT_PATHS);
        }
        if dom_content_loaded_fallback {
            mem.quirks.dom_content_loaded_fallbacks =
                mem.quirks.dom_content_loaded_fallbacks.saturating_add(1);
        }
        if auth_wall_redirect {
            mem.quirks.auth_wall_redirects = mem.quirks.auth_wall_redirects.saturating_add(1);
        }
    });
}

pub fn record_site_interaction_quirks(
    sessfork_root: &Path,
    page_url: &str,
    ephemeral: bool,
    trusted_click_ok: bool,
    untrusted_click_noop: bool,
    http_401_403_hits: u64,
    http_429_hits: u64,
) {
    if ephemeral || !(page_url.starts_with("http://") || page_url.starts_with("https://")) {
        return;
    }
    if !trusted_click_ok
        && !untrusted_click_noop
        && http_401_403_hits == 0
        && http_429_hits == 0
    {
        return;
    }
    let _ = update_site_memory(sessfork_root, page_url, ephemeral, |mem| {
        if trusted_click_ok {
            mem.quirks.trusted_click_successes =
                mem.quirks.trusted_click_successes.saturating_add(1);
        }
        if untrusted_click_noop {
            mem.quirks.untrusted_no_op_count = mem.quirks.untrusted_no_op_count.saturating_add(1);
        }
        mem.quirks.http_401_403_count = mem
            .quirks
            .http_401_403_count
            .saturating_add(http_401_403_hits);
        mem.quirks.http_429_count = mem.quirks.http_429_count.saturating_add(http_429_hits);
    });
}

fn format_site_memory_section(mem: &SiteMemory) -> String {
    let mut out = format!("\n### Same-Origin Site Memory ({})\n", mem.host);
    let prof_str = mem.habits.last_profile.as_deref().unwrap_or("default");
    out.push_str(&format!(
        "- Habits: {} visit(s), preferredProfile={}\n",
        mem.habits.visit_count, prof_str
    ));
    if !mem.habits.frequent_paths.is_empty() {
        let routes: Vec<String> = mem
            .habits
            .frequent_paths
            .iter()
            .take(5)
            .map(|p| format!("{} ({}x)", p.path, p.visits))
            .collect();
        out.push_str(&format!("- Frequent Routes: {}\n", routes.join(", ")));
    }
    out.push_str(&format!(
        "- Quirks: domContentLoaded={}, trustedClickOk={}, untrustedNoOp={}, authWallRedirects={}, http401_403={}, http429={}\n",
        mem.quirks.dom_content_loaded_fallbacks,
        mem.quirks.trusted_click_successes,
        mem.quirks.untrusted_no_op_count,
        mem.quirks.auth_wall_redirects,
        mem.quirks.http_401_403_count,
        mem.quirks.http_429_count
    ));
    out.push_str(&format!(
        "- Playbooks (V2/V3 slot): {} saved\n",
        mem.playbooks.len()
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(1);

    fn temp_root(tag: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test_tmp")
            .join(format!("trace_{}_{}_{}", tag, std::process::id(), n));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test root");
        dir
    }

    #[test]
    fn parse_trace_call_args_rejects_disallowed_params_and_bounds() {
        let (act, last) = parse_trace_call_args(&json!({})).expect("defaults");
        assert_eq!(act, TraceAction::Summary);
        assert_eq!(last, DEFAULT_TRACE_SUMMARY_STEPS);

        let (act2, last2) =
            parse_trace_call_args(&json!({ "action": "save", "last": 128 })).expect("save 128");
        assert_eq!(act2, TraceAction::Save);
        assert_eq!(last2, 128);

        let (_, custom_last) =
            parse_trace_call_args_with_max(&json!({ "last": 256 }), 256).expect("custom max 256");
        assert_eq!(custom_last, 256);
        let (_, capped_default) =
            parse_trace_call_args_with_max(&json!({}), 10).expect("capped default 10");
        assert_eq!(capped_default, 10);

        for key in ["path", "filename", "file", "output", "dir", "outputDir"] {
            let mut m = Map::new();
            m.insert("action".to_string(), Value::String("save".to_string()));
            m.insert(key.to_string(), Value::String("custom_name".to_string()));
            let err = parse_trace_call_args(&Value::Object(m)).expect_err("must reject");
            assert!(err.contains("disallowed"), "got: {}", err);
        }

        assert!(parse_trace_call_args(&json!({ "last": 0 })).is_err());
        assert!(parse_trace_call_args(&json!({ "last": 129 })).is_err());
        assert!(parse_trace_call_args(&json!({ "action": "unknown" })).is_err());

        assert_eq!(parse_trace_ring_steps("1").unwrap(), 1);
        assert_eq!(parse_trace_ring_steps(" 128 ").unwrap(), 128);
        assert_eq!(parse_trace_ring_steps("1024").unwrap(), 1024);
        for bad in ["", "0", "-1", "1025", "abc"] {
            assert!(parse_trace_ring_steps(bad).is_err(), "expected err for '{bad}'");
        }
    }

    #[test]
    fn ring_buffer_defaults_to_128_supports_custom_capacity_isolates_contexts_and_writes_zero_disk_by_default() {
        let root = temp_root("ring_isolation");
        let mut rec = TraceRecorder::new(root.clone());
        let cart_url = format!("{}?code=MARKER_ALPHA", ["https:", "", "shop.example.com", "cart"].join("/"));
        let checkout_url = ["https:", "", "shop.example.com", "checkout"].join("/");
        let dash_url = ["https:", "", "board.example.org", "dashboard"].join("/");
        let dash_with_q = format!("{}?code=MARKER_GAMMA", dash_url);
        let alert_line = format!("HTTP 429 GET {}?code=MARKER_DELTA", dash_url);

        for i in 0..140 {
            let anchor = TargetAnchor::sanitized(
                Some(&format!("e{}", i)),
                Some("button"),
                Some("Submit Order"),
                Some("#submit-order"),
            );
            rec.record_step(
                "default",
                false,
                "browser_click",
                12,
                &cart_url,
                &checkout_url,
                anchor,
                &json!({ "ref": format!("e{}", i), "diff": true }),
                &Ok("### Page\n\n### Receipt\nOK | +1 -0 elements\n".to_string()),
                Vec::new(),
            );
        }

        rec.record_step(
            "profile:work-eu",
            false,
            "browser_navigate",
            45,
            "about:blank",
            &dash_url,
            None,
            &json!({ "url": dash_with_q }),
            &Ok(format!("### Page\n- Page URL: {}\n", dash_url)),
            vec![alert_line],
        );

        assert_eq!(rec.buffered_len("default"), DEFAULT_TRACE_RING_STEPS);
        assert_eq!(rec.buffered_len("profile:work-eu"), 1);
        assert!(!root.join("traces").exists());

        let default_summary = rec.format_summary("default", false, 5, None);
        assert!(default_summary.contains("Buffer: 128/128 step(s) in RAM"));
        assert!(default_summary.contains("ref=e139 button \"Submit Order\" sel=#submit-order"));
        assert!(!default_summary.contains("board.example.org"));
        assert!(!default_summary.contains("MARKER_ALPHA"));

        let eu_summary = rec.format_summary("profile:work-eu", false, 5, None);
        assert!(eu_summary.contains("Buffer: 1/128 step(s) in RAM"));
        assert!(eu_summary.contains("Net Alert: HTTP 429"));
        assert!(!eu_summary.contains("MARKER_GAMMA"));
        assert!(!eu_summary.contains("MARKER_DELTA"));
        assert!(!eu_summary.contains("shop.example.com"));

        // Configurable custom capacity (e.g. 16 steps)
        let custom_root = temp_root("ring_custom");
        let mut custom_rec = TraceRecorder::with_capacity(custom_root.clone(), 16);
        for i in 0..25 {
            custom_rec.record_step(
                "default",
                false,
                "browser_click",
                5,
                &cart_url,
                &cart_url,
                None,
                &json!({ "ref": format!("e{}", i) }),
                &Ok("OK".to_string()),
                Vec::new(),
            );
        }
        assert_eq!(custom_rec.buffered_len("default"), 16);
        let custom_summary = custom_rec.format_summary("default", false, 20, None);
        assert!(custom_summary.contains("Buffer: 16/16 step(s) in RAM"));

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&custom_root);
    }

    #[test]
    fn redacts_typed_inputs_form_values_js_code_ax_values_and_selector_literals() {
        let typed_args = redact_tool_args(
            "browser_type",
            &json!({
                "ref": "e4",
                "text": "TYPED_INPUT_SAMPLE_ONE",
                "clear": true,
                "submit": false
            }),
        );
        assert!(!typed_args.to_string().contains("TYPED_INPUT_SAMPLE_ONE"));
        assert_eq!(typed_args.get("textLen"), Some(&json!(22)));

        let form_args = redact_tool_args(
            "browser_fill_form",
            &json!({
                "fields": [
                    { "ref": "f1", "value": "FORM_SAMPLE_ONE" },
                    { "selector": "#note", "value": "FORM_SAMPLE_TWO" }
                ],
                "submit": false
            }),
        );
        assert!(!form_args.to_string().contains("FORM_SAMPLE_ONE"));
        assert_eq!(form_args.get("fieldCount"), Some(&json!(2)));

        let eval_args = redact_tool_args(
            "browser_evaluate",
            &json!({ "expression": "document.title.length" }),
        );
        assert!(!eval_args.to_string().contains("document.title"));
        assert_eq!(eval_args.get("scriptLen"), Some(&json!(21)));

        let scrubbed_sel = redact_selector("input.entry[value='RAW_ATTR_VAL']");
        assert!(!scrubbed_sel.contains("RAW_ATTR_VAL"));
        assert!(scrubbed_sel.contains("[REDACTED]"));

        let unquoted_sel = redact_selector("input[value=UNQUOTED_SECRET_99]");
        assert!(!unquoted_sel.contains("UNQUOTED_SECRET_99"));
        assert!(!unquoted_sel.contains("value=value="));
        assert!(unquoted_sel.contains("[REDACTED]"));

        let spaced_sel = redact_selector("input[value *= \"SPACED_SECRET\"]");
        assert!(!spaced_sel.contains("SPACED_SECRET"));
        assert!(spaced_sel.contains("[REDACTED]"));

        let pipe_sel = redact_selector("input[value|=PIPE_SECRET]");
        assert!(!pipe_sel.contains("PIPE_SECRET"));
        assert!(pipe_sel.contains("[REDACTED]"));

        let utf8_escaped_sel = redact_selector("input[value=\"a\\中\"]");
        assert!(utf8_escaped_sel.contains("[REDACTED]"));

        let untouched_sel = redact_selector("div.value-box[id=\"keep_me\"]");
        assert!(untouched_sel.contains("keep_me"));

        let shot_args = redact_tool_args(
            "browser_take_screenshot",
            &json!({ "filename": "/Users/alice/private_dir/shot.png" }),
        );
        assert!(!shot_args.to_string().contains("private_dir"));
        assert_eq!(shot_args.get("filename"), Some(&json!("shot.png")));

        let (_, _, diffs) = summarize_tool_output(
            "browser_type",
            &Ok(
                "### Page\n\n### Receipt\nOK\n\n### Diff\n```diff\n+ textbox \"Note\" value=\"RAW_AX_VAL\"\n```\n"
                    .to_string(),
            ),
        );
        assert_eq!(diffs.len(), 1);
        assert!(!diffs[0].contains("RAW_AX_VAL"));
        assert!(diffs[0].contains("value=\"[REDACTED]\""));
        assert!(diffs[0].contains("\"Note\""));

        let (_, _, rich_diffs) = summarize_tool_output(
            "browser_type",
            &Ok(
                "### Page\n\n### Receipt\nOK\n\n### Diff\n```diff\n+   text: \"TYPED_RICHTEXT_SECRET\"\n+ StaticText \"TYPED_STATIC_SECRET\"\n+ paragraph \"TYPED_PARA_SECRET\"\n+ textbox \"TYPED_CONTENTEDITABLE_SECRET\" [focused]\n+ button \"Keep Button Label\" [ref=e9]\n```\n"
                    .to_string(),
            ),
        );
        assert_eq!(rich_diffs.len(), 5);
        for secret in [
            "TYPED_RICHTEXT_SECRET",
            "TYPED_STATIC_SECRET",
            "TYPED_PARA_SECRET",
            "TYPED_CONTENTEDITABLE_SECRET",
        ] {
            assert!(
                !rich_diffs.iter().any(|d| d.contains(secret)),
                "typed AX diff leaked '{}': {:?}",
                secret,
                rich_diffs
            );
        }
        assert!(rich_diffs[0].contains("\"[REDACTED]\""));
        assert!(rich_diffs[3].contains("[focused]"));
        assert!(rich_diffs[4].contains("Keep Button Label"));

        let (eval_out, eval_rcpt, _) = summarize_tool_output(
            "browser_evaluate",
            &Ok("\"OPAQUE_COOKIE_VALUE_XYZ\"".to_string()),
        );
        assert_eq!(eval_out, "OK");
        assert!(!eval_rcpt.contains("OPAQUE_COOKIE_VALUE_XYZ"));
        assert!(eval_rcpt.starts_with("OK ("));

        let (eval_err_out, eval_err_rcpt, _) = summarize_tool_output(
            "browser_evaluate",
            &Err("JavaScript exception: SyntaxError SECRET_SNIPPET".to_string()),
        );
        assert_eq!(eval_err_out, "ERROR");
        assert!(!eval_err_rcpt.contains("SECRET_SNIPPET"));

        let (md_out, md_rcpt, _) = summarize_tool_output(
            "browser_extract_markdown",
            &Ok("Private first line from page body".to_string()),
        );
        assert_eq!(md_out, "OK");
        assert!(!md_rcpt.contains("Private first line"));

        let (role, name) = parse_role_and_name_from_ax_key("button \"Confirm\" [focused]");
        assert_eq!(role.as_deref(), Some("button"));
        assert_eq!(name.as_deref(), Some("Confirm"));
    }

    #[test]
    fn save_stream_ephemeral_and_site_memory_enforce_0600_and_same_origin_isolation() {
        let root = temp_root("storage_spine");
        let mut rec = TraceRecorder::new(root.clone());
        let app_url = ["https:", "", "app.example.com", "items"].join("/");

        rec.record_step(
            "default",
            false,
            "browser_click",
            18,
            &app_url,
            &app_url,
            TargetAnchor::sanitized(Some("e2"), Some("button"), Some("Remove"), Some("#rm")),
            &json!({ "ref": "e2" }),
            &Ok("### Page\n\n### Receipt\nBLOCKED: GUARDED_DESTRUCTIVE | Remove\n".to_string()),
            Vec::new(),
        );

        let save_msg = rec.save_ring_to_disk("default", false).expect("save ring");
        assert!(save_msg.contains("Saved 1 redacted step(s)"));
        assert!(rec.traces_dir().join(".metadata_never_index").is_file());

        let _ = rec.start_stream("default", false).expect("start stream");
        let stream_path = rec.is_streaming("default").expect("stream").to_path_buf();
        assert_eq!(rec.seal_all_streams(), 1);
        assert!(rec.is_streaming("default").is_none());

        #[cfg(unix)]
        {
            let dmode = fs::metadata(rec.traces_dir()).unwrap().permissions().mode() & 0o777;
            let fmode = fs::metadata(&stream_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dmode, 0o700);
            assert_eq!(fmode, 0o600);
        }

        let events: Vec<StepEvent> = fs::read_to_string(&stream_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str::<StepEvent>(l).unwrap())
            .collect();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].outcome, "GUARDED");

        let ephem_root = temp_root("ephem");
        let mut ephem_rec = TraceRecorder::new(ephem_root.clone());
        assert!(ephem_rec.save_ring_to_disk("profile:ghost", true).is_err());
        assert!(ephem_rec.start_stream("profile:ghost", true).is_err());
        record_site_navigation(&ephem_root, &app_url, true, Some("ghost"), true, true);
        assert!(!ephem_root.join("traces").exists());
        assert!(!ephem_root.join("sites").exists());

        let console_proj_url = format!(
            "{}?code=MARKER_Q",
            ["https:", "", "console.example.com", "projects", "449102", "settings"].join("/")
        );
        let norm_route = sanitize_habit_path(&console_proj_url);
        let segs: Vec<&str> = norm_route.split('/').filter(|s| !s.is_empty()).collect();
        assert_eq!(segs, vec!["projects", ":id", "settings"]);
        assert!(validate_site_host("co.uk").is_err());
        assert!(validate_site_host("about:blank").is_err());

        record_site_navigation(
            &root,
            &console_proj_url,
            false,
            Some("work-us"),
            true,
            false,
        );
        record_site_interaction_quirks(
            &root,
            &console_proj_url,
            false,
            true,
            true,
            1,
            2,
        );
        let other_url = ["https:", "", "other.example.org", "home"].join("/");
        record_site_navigation(&root, &other_url, false, None, false, true);

        let sites_dir = root.join("sites");
        let site_file = sites_dir.join("console.example.com.json");
        assert!(sites_dir.join(".metadata_never_index").is_file());
        #[cfg(unix)]
        {
            assert_eq!(
                fs::metadata(&sites_dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&site_file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let raw_site = fs::read_to_string(&site_file).unwrap();
        assert!(!raw_site.contains("MARKER_Q"));
        assert!(!raw_site.contains("449102"));

        let mem = load_site_memory(&root, "console.example.com")
            .unwrap()
            .unwrap();
        assert_eq!(mem.habits.visit_count, 1);
        assert_eq!(mem.habits.last_profile.as_deref(), Some("work-us"));
        assert_eq!(mem.quirks.dom_content_loaded_fallbacks, 1);
        assert_eq!(mem.quirks.trusted_click_successes, 1);
        assert_eq!(mem.quirks.untrusted_no_op_count, 1);
        assert_eq!(mem.quirks.http_401_403_count, 1);
        assert_eq!(mem.quirks.http_429_count, 2);

        let other = load_site_memory(&root, "other.example.org")
            .unwrap()
            .unwrap();
        assert_eq!(other.quirks.auth_wall_redirects, 1);
        assert_eq!(other.quirks.trusted_click_successes, 0);

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&ephem_root);
    }

    #[cfg(unix)]
    #[test]
    fn unix_symlink_targets_fail_closed_for_traces_and_site_memory() {
        use std::os::unix::fs::symlink;

        let outside = temp_root("symlink_outside");
        let outside_traces = outside.join("outside_traces");
        let outside_sites = outside.join("outside_sites");
        fs::create_dir_all(&outside_traces).expect("mkdir outside_traces");
        fs::create_dir_all(&outside_sites).expect("mkdir outside_sites");

        let decoy_marker = outside.join("decoy_marker");
        fs::write(&decoy_marker, "marker").expect("write decoy marker");

        let decoy_site = outside.join("decoy_site.json");
        let decoy_json = serde_json::to_string_pretty(&SiteMemory::new(
            "app.example.com".to_string(),
        ))
        .expect("serialize decoy");
        fs::write(&decoy_site, &decoy_json).expect("write decoy site");

        let app_url = ["https:", "", "app.example.com", "home"].join("/");

        // 1. Symlinked traces/ directory must fail closed for save & start.
        let root1 = temp_root("sym_traces_dir");
        symlink(&outside_traces, root1.join("traces")).expect("symlink traces dir");
        let mut rec1 = TraceRecorder::new(root1.clone());
        rec1.record_step(
            "default",
            false,
            "browser_click",
            5,
            &app_url,
            &app_url,
            None,
            &json!({}),
            &Ok("OK".to_string()),
            Vec::new(),
        );
        let err_save = rec1
            .save_ring_to_disk("default", false)
            .expect_err("symlinked traces/ save must fail");
        assert!(
            err_save.to_ascii_lowercase().contains("symlink"),
            "got: {}",
            err_save
        );
        let err_start = rec1
            .start_stream("default", false)
            .expect_err("symlinked traces/ start must fail");
        assert!(
            err_start.to_ascii_lowercase().contains("symlink"),
            "got: {}",
            err_start
        );
        assert_eq!(
            fs::read_dir(&outside_traces).expect("read outside_traces").count(),
            0
        );

        // 2. Symlinked traces/.metadata_never_index must fail closed.
        let root2 = temp_root("sym_traces_noindex");
        let traces2 = root2.join("traces");
        fs::create_dir_all(&traces2).expect("mkdir traces2");
        fs::set_permissions(&traces2, fs::Permissions::from_mode(0o700)).expect("chmod traces2");
        symlink(&decoy_marker, traces2.join(".metadata_never_index"))
            .expect("symlink .metadata_never_index");
        let mut rec2 = TraceRecorder::new(root2.clone());
        rec2.record_step(
            "default",
            false,
            "browser_click",
            5,
            &app_url,
            &app_url,
            None,
            &json!({}),
            &Ok("OK".to_string()),
            Vec::new(),
        );
        let err_noindex = rec2
            .save_ring_to_disk("default", false)
            .expect_err("symlinked .metadata_never_index must fail");
        assert!(
            err_noindex.to_ascii_lowercase().contains("symlink"),
            "got: {}",
            err_noindex
        );

        // 3. Symlinked sites/ directory must fail closed for load & update.
        let root3 = temp_root("sym_sites_dir");
        symlink(&outside_sites, root3.join("sites")).expect("symlink sites dir");
        let err_load_dir = load_site_memory(&root3, "app.example.com")
            .expect_err("symlinked sites/ load must fail");
        assert!(
            err_load_dir.to_ascii_lowercase().contains("symlink"),
            "got: {}",
            err_load_dir
        );
        let err_upd_dir = update_site_memory(&root3, &app_url, false, |_| {})
            .expect_err("symlinked sites/ update must fail");
        assert!(
            err_upd_dir.to_ascii_lowercase().contains("symlink"),
            "got: {}",
            err_upd_dir
        );
        assert_eq!(
            fs::read_dir(&outside_sites).expect("read outside_sites").count(),
            0
        );

        // 4. Symlinked sites/{host}.json must fail closed on read & write without mutating target.
        let root4 = temp_root("sym_site_file");
        let sites4 = root4.join("sites");
        fs::create_dir_all(&sites4).expect("mkdir sites4");
        fs::set_permissions(&sites4, fs::Permissions::from_mode(0o700)).expect("chmod sites4");
        symlink(&decoy_site, sites4.join("app.example.com.json")).expect("symlink site file");
        let err_load_file = load_site_memory(&root4, "app.example.com")
            .expect_err("symlinked site json load must fail");
        assert!(
            err_load_file.to_ascii_lowercase().contains("symlink"),
            "got: {}",
            err_load_file
        );
        let err_upd_file = update_site_memory(
            &root4,
            &["https:", "", "app.example.com", "settings"].join("/"),
            false,
            |m| {
                m.habits.visit_count += 1;
            },
        )
        .expect_err("symlinked site json update must fail");
        assert!(
            err_upd_file.to_ascii_lowercase().contains("symlink"),
            "got: {}",
            err_upd_file
        );
        assert_eq!(
            fs::read_to_string(&decoy_site).expect("read decoy site"),
            decoy_json
        );

        // 5. Symlinked sites/.{host}.json.lock must fail closed.
        let root5 = temp_root("sym_site_lock");
        let sites5 = root5.join("sites");
        fs::create_dir_all(&sites5).expect("mkdir sites5");
        fs::set_permissions(&sites5, fs::Permissions::from_mode(0o700)).expect("chmod sites5");
        symlink(&decoy_marker, sites5.join(".other.example.org.json.lock"))
            .expect("symlink lock file");
        let other_url = ["https:", "", "other.example.org", ""].join("/");
        let err_lock = update_site_memory(&root5, &other_url, false, |_| {})
            .expect_err("symlinked lock file must fail");
        assert!(
            err_lock.to_ascii_lowercase().contains("symlink"),
            "got: {}",
            err_lock
        );

        let _ = fs::remove_dir_all(&root1);
        let _ = fs::remove_dir_all(&root2);
        let _ = fs::remove_dir_all(&root3);
        let _ = fs::remove_dir_all(&root4);
        let _ = fs::remove_dir_all(&root5);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn ephemeral_steps_never_leak_to_disk_on_context_reuse_or_purge() {
        let root = temp_root("ephemeral_reuse");
        let mut rec = TraceRecorder::new(root.clone());
        let app_url = ["https:", "", "ephem.example.com", "secret"].join("/");

        rec.record_step(
            "reused_ctx",
            true,
            "browser_navigate",
            10,
            "about:blank",
            &app_url,
            None,
            &json!({ "url": app_url }),
            &Ok("OK".to_string()),
            Vec::new(),
        );
        assert_eq!(rec.buffered_len("reused_ctx"), 1);

        // Even before purge, reusing the same context name in non-ephemeral mode must wipe old ephemeral steps.
        rec.record_step(
            "reused_ctx",
            false,
            "browser_click",
            5,
            &app_url,
            &app_url,
            None,
            &json!({ "selector": "#ok" }),
            &Ok("### Page\n\n### Receipt\nOK\n".to_string()),
            Vec::new(),
        );
        assert_eq!(rec.buffered_len("reused_ctx"), 1);

        let save_msg = rec.save_ring_to_disk("reused_ctx", false).expect("save");
        assert!(save_msg.contains("Saved 1 redacted step(s)"), "got: {}", save_msg);

        // And purge_ephemeral_rings clears any ephemeral context completely.
        rec.record_step(
            "eph_only",
            true,
            "browser_click",
            5,
            &app_url,
            &app_url,
            None,
            &json!({}),
            &Ok("OK".to_string()),
            Vec::new(),
        );
        assert_eq!(rec.buffered_len("eph_only"), 1);
        rec.purge_ephemeral_rings();
        assert_eq!(rec.buffered_len("eph_only"), 0);
        assert_eq!(rec.buffered_len("reused_ctx"), 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn active_trace_stream_survives_trace_file_rotation() {
        let root = temp_root("active_stream_rotation");
        let mut rec = TraceRecorder::new(root.clone());
        let app_url = ["https:", "", "stream.example.com", "edit"].join("/");

        rec.record_step(
            "stream_ctx",
            false,
            "browser_click",
            5,
            &app_url,
            &app_url,
            None,
            &json!({ "selector": "#start" }),
            &Ok("### Page\n\n### Receipt\nOK\n".to_string()),
            Vec::new(),
        );
        let start_msg = rec.start_stream("stream_ctx", false).expect("start stream");
        let stream_path = start_msg
            .split("-> ")
            .last()
            .expect("stream path")
            .trim()
            .to_string();
        assert!(Path::new(&stream_path).is_file());

        // Trigger more than MAX_TRACE_FILES (32) rotations via another context.
        for idx in 0..=MAX_TRACE_FILES + 4 {
            rec.record_step(
                "other_ctx",
                false,
                "browser_click",
                idx as u64,
                &app_url,
                &app_url,
                None,
                &json!({ "selector": "#step" }),
                &Ok("### Page\n\n### Receipt\nOK\n".to_string()),
                Vec::new(),
            );
            rec.save_ring_to_disk("other_ctx", false)
                .expect("save rotation");
        }

        // Active stream file MUST still exist and accept subsequent steps.
        assert!(
            Path::new(&stream_path).is_file(),
            "active stream file '{}' was unlinked during rotation",
            stream_path
        );
        rec.record_step(
            "stream_ctx",
            false,
            "browser_click",
            9,
            &app_url,
            &app_url,
            None,
            &json!({ "selector": "#after" }),
            &Ok("### Page\n\n### Receipt\nOK\n".to_string()),
            Vec::new(),
        );
        let stop_msg = rec.stop_stream("stream_ctx");
        assert!(stop_msg.contains("2 step(s)"), "got: {}", stop_msg);
        let content = fs::read_to_string(&stream_path).expect("read stream");
        assert_eq!(content.lines().count(), 2);

        let _ = fs::remove_dir_all(&root);
    }
}


