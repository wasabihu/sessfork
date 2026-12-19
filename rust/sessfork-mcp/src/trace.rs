//! Two-Tier Same-Origin Memory & Flight Recorder Spine (Plan A+ V1).

use crate::native_host::{
    ensure_dir_no_symlink, origin_host, validate_domain, write_file_atomic, StateLockGuard,
};
use crate::network::{redact_text, redact_url, sanitize_inline};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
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
const MAX_SITE_JSON_BYTES: u64 = 32 * 1024;
const MAX_FREQUENT_PATHS: usize = 12;
const MAX_SITE_PLAYBOOKS: usize = 8;
const MAX_PLAYBOOK_STEPS: usize = 12;
const MAX_PLAYBOOK_PARAMS: usize = 12;
const MAX_COMBOBOX_ALIASES: usize = 24;
const MAX_WAIT_PRESETS: usize = 8;
const MAX_WAIT_TEXT_ITEMS: usize = 4;
const MAX_SITE_TOKEN_CHARS: usize = 64;
const PLAYBOOK_DEGRADE_CONSECUTIVE_FAILS: u64 = 2;
const PLAYBOOK_DEGRADE_TOTAL_FAILS: u64 = 3;
const PLAYBOOK_STALE_TTL_SECS: u64 = 90 * 24 * 3600;
const MAX_AX_DIFF_LINES: usize = 8;
const MAX_NET_ALERTS: usize = 4;
const MAX_AUTO_CANDIDATES: usize = 8;
const AUTO_PLAYBOOK_MIN_STEPS: usize = 2;
const AUTO_PLAYBOOK_MAX_STEPS: usize = 6;
const AUTO_PLAYBOOK_PROMOTE_THRESHOLD: u64 = 2;

fn is_false(v: &bool) -> bool {
    !*v
}

static TRACE_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceAction {
    Summary,
    Save,
    Start,
    Stop,
    Clear,
    PromotePlaybook,
    SetSiteHint,
    DeletePlaybook,
    ClearSiteHint,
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
            "promote_playbook" => Ok(Self::PromotePlaybook),
            "set_site_hint" => Ok(Self::SetSiteHint),
            "delete_playbook" => Ok(Self::DeletePlaybook),
            "clear_site_hint" => Ok(Self::ClearSiteHint),
            other => Err(format!(
                "Unsupported browser_trace action '{}' (expected summary, save, start, stop, clear, promote_playbook, set_site_hint, delete_playbook, or clear_site_hint)",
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
                return Err(format!(
                    "Refusing symlinked {}: '{}'",
                    label,
                    path.display()
                ));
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
            if let Some(pb) = obj.get("playbook").and_then(Value::as_str) {
                safe.insert(
                    "playbook".to_string(),
                    Value::String(sanitize_inline(pb, 48)),
                );
            }
            if let Some(param_obj) = obj.get("params").and_then(Value::as_object) {
                let keys: Vec<String> = param_obj
                    .keys()
                    .take(MAX_PLAYBOOK_PARAMS)
                    .map(|k| sanitize_inline(k, 32))
                    .collect();
                safe.insert("paramKeys".to_string(), json!(keys));
            }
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
                safe.insert("profile".to_string(), Value::String(sanitize_inline(p, 48)));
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

pub(crate) fn receipt_line(text: &str) -> Option<&str> {
    text.strip_prefix("### Receipt\n")
        .or_else(|| text.split_once("\n### Receipt\n").map(|(_, tail)| tail))?
        .lines()
        .next()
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
            let receipt_raw: &str = if let Some(line) = receipt_line(text) {
                line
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

            let outcome = if receipt_raw.starts_with("WRITE_FAILED |") {
                "ERROR"
            } else if receipt_raw.starts_with("PENDING_NETWORK |")
                || receipt_raw.starts_with("WRITE_UNCONFIRMED |")
                || receipt_raw.starts_with("UI_CHANGED |")
                || receipt_raw.starts_with("INCOMPLETE |")
            {
                "UNCONFIRMED"
            } else if receipt_raw.contains("GUARDED_DESTRUCTIVE")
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
    // Process-local only. Tabs can share both a context and a URL.
    #[serde(skip)]
    tab_id: Option<u64>,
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

#[derive(Clone, Copy, Default)]
pub struct TraceTab {
    id: u64,
    visit: u64,
}

impl TraceTab {
    pub fn begin_visit(&mut self) {
        self.visit = self.visit.saturating_add(1);
    }
}

pub struct TraceRecorder {
    sessfork_root: PathBuf,
    ring_capacity: usize,
    next_seq: u64,
    next_tab_id: u64,
    rings: HashMap<String, VecDeque<StepEvent>>,
    context_order: VecDeque<String>,
    streams: HashMap<String, ActiveTraceStream>,
    seen_auto_sigs_this_session: HashSet<String>,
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
            next_tab_id: 1,
            rings: HashMap::new(),
            context_order: VecDeque::new(),
            streams: HashMap::new(),
            seen_auto_sigs_this_session: HashSet::new(),
        }
    }

    pub fn new_tab(&mut self) -> TraceTab {
        let id = self.next_tab_id;
        self.next_tab_id = self.next_tab_id.saturating_add(1);
        TraceTab { id, visit: 0 }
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
    pub fn record_tab_step(
        &mut self,
        context_name: &str,
        tab: Option<TraceTab>,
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
            tab_id: tab.map(|t| t.id),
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
        let mut line =
            serde_json::to_vec(ev).map_err(|e| format!("Failed to serialize trace step: {}", e))?;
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

    pub fn save_ring_to_disk(&self, context_name: &str, ephemeral: bool) -> Result<String, String> {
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
        let mut unconfirmed = 0usize;
        if let Some(events) = ring {
            for ev in events {
                match ev.outcome.as_str() {
                    "OK" => ok_cnt += 1,
                    "NO_OP" => noop_cnt += 1,
                    "GUARDED" => guard_cnt += 1,
                    "UNCONFIRMED" => unconfirmed += 1,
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
        if unconfirmed > 0 {
            out.push_str(&format!("- Unconfirmed: {unconfirmed}\n"));
        }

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

    /// Promote up to `MAX_PLAYBOOK_STEPS` recent successful redacted steps for `current_url`'s host
    /// into a parameterized `SitePlaybook` (never stores typed plaintext or password targets).
    #[allow(clippy::too_many_arguments)]
    pub fn promote_playbook_from_ring(
        &self,
        context_name: &str,
        tab: TraceTab,
        current_url: &str,
        ephemeral: bool,
        playbook_id: &str,
        playbook_name: &str,
        last_n: usize,
    ) -> Result<SitePlaybook, String> {
        if ephemeral {
            return Err(format!(
                "Refused to promote playbook: context '{}' is running in ephemeral (zero-disk) mode",
                context_name
            ));
        }
        let host = validate_site_host(current_url)?;
        let clean_id = validate_playbook_id(playbook_id)?;
        let clean_name = sanitize_site_token(playbook_name, 64)
            .ok_or_else(|| "Playbook 'playbookName' must be a non-empty short label".to_string())?;
        if looks_like_secret_or_pii(&clean_name) {
            return Err("Playbook 'playbookName' must not contain secrets or PII".to_string());
        }

        let ring = self.rings.get(context_name).ok_or_else(|| {
            format!(
                "No recorded steps in context '{}' to promote into a playbook",
                context_name
            )
        })?;
        let take_n = last_n.clamp(1, self.ring_capacity);
        let tab_events = ring.iter().filter(|ev| ev.tab_id == Some(tab.id));
        let skip = tab_events.clone().count().saturating_sub(take_n);

        let mut steps: Vec<PlaybookStepTemplate> = Vec::new();
        let mut params: Vec<String> = Vec::new();
        let mut param_seq = 1usize;

        for ev in tab_events.skip(skip) {
            if ev.ephemeral || ev.outcome != "OK" {
                continue;
            }
            let same_host = [ev.url_before.as_str(), ev.url_after.as_str()]
                .iter()
                .filter(|u| !u.is_empty())
                .any(|u| validate_site_host(u).ok().as_deref() == Some(host.as_str()));
            if !same_host {
                continue;
            }

            let step_opt = match ev.tool.as_str() {
                "browser_click" => {
                    let mut anchor = ev.anchor.clone().unwrap_or_default();
                    anchor.ref_id = None;
                    if anchor.is_empty() {
                        None
                    } else {
                        Some(PlaybookStepTemplate {
                            action: "click".to_string(),
                            anchor: Some(anchor),
                            allow_navigation: ev.url_before != ev.url_after,
                            ..PlaybookStepTemplate::default()
                        })
                    }
                }
                "browser_type" => {
                    let mut anchor = ev.anchor.clone().unwrap_or_default();
                    anchor.ref_id = None;
                    if anchor.is_empty() {
                        None
                    } else if anchor_looks_sensitive(&anchor) {
                        return Err(
                            "Refused to promote step targeting a password/secret input into a playbook"
                                .to_string(),
                        );
                    } else {
                        let pkey = format!("param_{}", param_seq);
                        param_seq += 1;
                        if params.len() >= MAX_PLAYBOOK_PARAMS {
                            return Err(format!(
                                "Promoted playbook exceeds {} parameter limit",
                                MAX_PLAYBOOK_PARAMS
                            ));
                        }
                        params.push(pkey.clone());
                        Some(PlaybookStepTemplate {
                            action: "type".to_string(),
                            anchor: Some(anchor),
                            param_key: Some(pkey),
                            clear: ev.args.get("clear").and_then(Value::as_bool),
                            submit: ev.args.get("submit").and_then(Value::as_bool),
                            allow_navigation: ev.url_before != ev.url_after,
                            ..PlaybookStepTemplate::default()
                        })
                    }
                }
                "browser_press_key" => {
                    let key = ev
                        .args
                        .get("key")
                        .and_then(Value::as_str)
                        .filter(|k| *k != "<char>" && !k.is_empty())
                        .and_then(|k| sanitize_site_token(k, 24));
                    key.map(|k| PlaybookStepTemplate {
                        action: "press_key".to_string(),
                        key: Some(k),
                        allow_navigation: ev.url_before != ev.url_after,
                        ..PlaybookStepTemplate::default()
                    })
                }
                _ => None,
            };

            if let Some(st) = step_opt {
                steps.push(st);
                if steps.len() >= MAX_PLAYBOOK_STEPS {
                    break;
                }
            }
        }

        if steps.is_empty() {
            return Err(format!(
                "No promotable same-origin OK steps found for host '{}' in recent {} step(s)",
                host, take_n
            ));
        }

        let route = if current_url.starts_with("http://") || current_url.starts_with("https://") {
            Some(sanitize_habit_path(current_url))
        } else {
            None
        };
        Ok(SitePlaybook {
            id: clean_id,
            name: clean_name,
            route,
            params,
            steps,
            success_count: 1,
            fail_count: 0,
            updated_at_secs: now_unix_secs(),
            consecutive_fails: 0,
            degraded: false,
            auto_generated: false,
            wait_preset: None,
        })
    }

    /// Deterministically detect repeating non-sensitive, non-destructive multi-step sequences on the
    /// same `(host, route)` across visits and promote them to `auto_<hash8>` `SitePlaybook`s at `>=2`.
    pub fn maybe_auto_promote_playbook(
        &mut self,
        context_name: &str,
        current_url: &str,
        ephemeral: bool,
        tab: TraceTab,
        inline_batch: Option<(&[PlaybookStepTemplate], &[String])>,
    ) -> Option<String> {
        if ephemeral
            || !(current_url.starts_with("http://") || current_url.starts_with("https://"))
        {
            return None;
        }
        let host = validate_site_host(current_url).ok()?;
        let route = sanitize_habit_path(current_url);

        let (steps, params) = if let Some((batch_steps, batch_params)) = inline_batch {
            if !(AUTO_PLAYBOOK_MIN_STEPS..=AUTO_PLAYBOOK_MAX_STEPS).contains(&batch_steps.len()) {
                return None;
            }
            let sanitized_steps = sanitize_playbook_steps(batch_steps.to_vec());
            if sanitized_steps.len() != batch_steps.len()
                || !sanitized_steps.iter().all(validate_auto_playbook_step)
            {
                return None;
            }
            let clean_params: Vec<String> = batch_params
                .iter()
                .filter_map(|p| validate_param_key(p).ok())
                .take(MAX_PLAYBOOK_PARAMS)
                .collect();
            (sanitized_steps, clean_params)
        } else {
            let ring = self.rings.get(context_name)?;
            let mut rev_steps: Vec<PlaybookStepTemplate> = Vec::new();
            let mut rev_params: Vec<String> = Vec::new();
            let mut param_seq = 1usize;

            for ev in ring.iter().rev().filter(|ev| ev.tab_id == Some(tab.id)) {
                if ev.ephemeral {
                    break;
                }
                if matches!(
                    ev.tool.as_str(),
                    "browser_navigate" | "browser_navigate_back" | "browser_tabs"
                ) {
                    break;
                }
                if ev.outcome != "OK" {
                    break;
                }
                let same_host = [ev.url_before.as_str(), ev.url_after.as_str()]
                    .iter()
                    .filter(|u| !u.is_empty())
                    .any(|u| validate_site_host(u).ok().as_deref() == Some(host.as_str()));
                if !same_host {
                    break;
                }
                if classify_tool_risk(&ev.tool) == "read_only" {
                    continue;
                }

                let step_opt = match ev.tool.as_str() {
                    "browser_click" => {
                        let mut anchor = ev.anchor.clone().unwrap_or_default();
                        anchor.ref_id = None;
                        if anchor.is_empty() || anchor_looks_sensitive(&anchor) {
                            return None;
                        }
                        Some(PlaybookStepTemplate {
                            action: "click".to_string(),
                            anchor: Some(anchor),
                            allow_navigation: ev.url_before != ev.url_after,
                            ..PlaybookStepTemplate::default()
                        })
                    }
                    "browser_type" => {
                        let mut anchor = ev.anchor.clone().unwrap_or_default();
                        anchor.ref_id = None;
                        if anchor.is_empty() || anchor_looks_sensitive(&anchor) {
                            return None;
                        }
                        if rev_params.len() >= MAX_PLAYBOOK_PARAMS {
                            return None;
                        }
                        let pkey = format!("param_{}", param_seq);
                        param_seq += 1;
                        rev_params.push(pkey.clone());
                        Some(PlaybookStepTemplate {
                            action: "type".to_string(),
                            anchor: Some(anchor),
                            param_key: Some(pkey),
                            clear: ev.args.get("clear").and_then(Value::as_bool),
                            submit: ev.args.get("submit").and_then(Value::as_bool),
                            allow_navigation: ev.url_before != ev.url_after,
                            ..PlaybookStepTemplate::default()
                        })
                    }
                    "browser_press_key" => {
                        let key = ev
                            .args
                            .get("key")
                            .and_then(Value::as_str)
                            .filter(|k| *k != "<char>" && !k.is_empty())
                            .and_then(|k| sanitize_site_token(k, 24))?;
                        Some(PlaybookStepTemplate {
                            action: "press_key".to_string(),
                            key: Some(key),
                            allow_navigation: ev.url_before != ev.url_after,
                            ..PlaybookStepTemplate::default()
                        })
                    }
                    _ => break,
                };

                if let Some(st) = step_opt {
                    if !validate_auto_playbook_step(&st) {
                        return None;
                    }
                    rev_steps.push(st);
                    if rev_steps.len() > AUTO_PLAYBOOK_MAX_STEPS {
                        return None;
                    }
                }
            }

            if !(AUTO_PLAYBOOK_MIN_STEPS..=AUTO_PLAYBOOK_MAX_STEPS).contains(&rev_steps.len()) {
                return None;
            }
            rev_steps.reverse();
            // Renumber generated param_1..param_N in forward execution order.
            let mut forward_params: Vec<String> = Vec::new();
            let mut fwd_seq = 1usize;
            for st in &mut rev_steps {
                if st.action == "type" {
                    let pkey = format!("param_{}", fwd_seq);
                    fwd_seq += 1;
                    st.param_key = Some(pkey.clone());
                    forward_params.push(pkey);
                }
            }
            let sanitized_steps = sanitize_playbook_steps(rev_steps);
            if sanitized_steps.len() < AUTO_PLAYBOOK_MIN_STEPS
                || !sanitized_steps.iter().all(validate_auto_playbook_step)
            {
                return None;
            }
            (sanitized_steps, forward_params)
        };

        let sig = compute_auto_playbook_sig(&route, &steps);
        let dedup_key = format!("{}|{}|{}|{}", host, tab.id, tab.visit, sig);
        if self.seen_auto_sigs_this_session.contains(&dedup_key) {
            return None;
        }
        if self.seen_auto_sigs_this_session.len() >= 256 {
            self.seen_auto_sigs_this_session.clear();
        }
        self.seen_auto_sigs_this_session.insert(dedup_key);

        let auto_id = format!("auto_{}", &sig[..8]);
        let steps_sig = compute_steps_sig(&steps);
        let now = now_unix_secs();
        let mut promoted_id: Option<String> = None;

        let _ = update_site_memory(&self.sessfork_root, current_url, ephemeral, |mem| {
            let already_active = mem.playbooks.iter().any(|pb| {
                !pb.is_effectively_degraded(now)
                    && (pb.id == auto_id || compute_steps_sig(&pb.steps) == steps_sig)
            });
            if already_active {
                mem.auto_candidates.retain(|c| c.sig != sig);
                return;
            }

            let new_count = if let Some(cand) = mem.auto_candidates.iter_mut().find(|c| c.sig == sig)
            {
                cand.seen_count = cand.seen_count.saturating_add(1);
                cand.last_seen_secs = now;
                cand.params = params.clone();
                cand.steps = steps.clone();
                cand.seen_count
            } else {
                if mem.auto_candidates.len() >= MAX_AUTO_CANDIDATES {
                    if let Some((evict_idx, _)) = mem
                        .auto_candidates
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, c)| (c.seen_count, c.last_seen_secs))
                    {
                        mem.auto_candidates.remove(evict_idx);
                    }
                }
                mem.auto_candidates.push(AutoPlaybookCandidate {
                    sig: sig.clone(),
                    route: route.clone(),
                    seen_count: 1,
                    last_seen_secs: now,
                    params: params.clone(),
                    steps: steps.clone(),
                });
                1
            };

            if new_count >= AUTO_PLAYBOOK_PROMOTE_THRESHOLD {
                let raw_name = format!("auto {}", route);
                let pb_name = sanitize_site_token(&raw_name, MAX_SITE_TOKEN_CHARS)
                    .filter(|n| !looks_like_secret_or_pii(n))
                    .unwrap_or_else(|| "auto flow".to_string());
                let wait_preset = mem
                    .wait_for_route(Some(route.as_str()))
                    .cloned()
                    .filter(|w| w.path.as_deref() == Some(route.as_str()));
                let promoted = SitePlaybook {
                    id: auto_id.clone(),
                    name: pb_name,
                    route: Some(route.clone()),
                    params: params.clone(),
                    steps: steps.clone(),
                    success_count: new_count,
                    fail_count: 0,
                    updated_at_secs: now,
                    consecutive_fails: 0,
                    degraded: false,
                    auto_generated: true,
                    wait_preset,
                };
                if let Some(pos) = mem.playbooks.iter().position(|p| p.id == auto_id) {
                    mem.playbooks[pos] = promoted;
                } else {
                    if mem.playbooks.len() >= MAX_SITE_PLAYBOOKS {
                        if let Some(deg_pos) = mem.playbooks.iter().position(|p| p.degraded) {
                            mem.playbooks.remove(deg_pos);
                        } else {
                            mem.playbooks.remove(0);
                        }
                    }
                    mem.playbooks.push(promoted);
                }
                mem.auto_candidates.retain(|c| c.sig != sig);
                mem.sanitize_in_place();
                promoted_id = Some(auto_id.clone());
            }
        });
        promoted_id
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

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum KnownCaptcha {
    #[default]
    None,
    Recaptcha,
    Hcaptcha,
    Turnstile,
}

impl KnownCaptcha {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "" => Some(Self::None),
            "recaptcha" => Some(Self::Recaptcha),
            "hcaptcha" => Some(Self::Hcaptcha),
            "turnstile" | "cloudflare turnstile" => Some(Self::Turnstile),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Recaptcha => "recaptcha",
            Self::Hcaptcha => "hcaptcha",
            Self::Turnstile => "turnstile",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SiteWaitPreset {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_until: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wait_for_any_text: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wait_for_text_gone: Vec<String>,
}

impl SiteWaitPreset {
    pub fn is_empty(&self) -> bool {
        self.wait_until.is_none()
            && self.wait_for_any_text.is_empty()
            && self.wait_for_text_gone.is_empty()
    }

    pub fn sanitize_in_place(&mut self) {
        self.path = self
            .path
            .as_deref()
            .and_then(|s| sanitize_site_token(s, 96))
            .filter(|s| s.starts_with('/'));
        self.wait_until =
            self.wait_until
                .as_deref()
                .and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
                    "load" => Some("load".to_string()),
                    "domcontentloaded" => Some("domcontentloaded".to_string()),
                    _ => None,
                });
        self.wait_for_any_text = sanitize_wait_list(&self.wait_for_any_text);
        self.wait_for_text_gone = sanitize_wait_list(&self.wait_for_text_gone);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PathHabit {
    pub path: String,
    pub visits: u64,
    pub last_visited_secs: u64,
}

pub const LAYOUT_BLIND_PROMOTE_HITS: u64 = 2;
const MAX_LAYOUT_ROUTES: usize = 16;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PathLayoutHint {
    pub path: String,
    #[serde(default)]
    pub blind_hits: u64,
    #[serde(default)]
    pub needs_layout: bool,
    #[serde(default)]
    pub updated_at_secs: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SiteHabits {
    pub visit_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_profile: Option<String>,
    #[serde(default)]
    pub auth_wall_on_default: bool,
    #[serde(default)]
    pub frequent_paths: Vec<PathHabit>,
    #[serde(default)]
    pub prefer_main_only: bool,
    #[serde(default)]
    pub main_only_hits: u64,
    #[serde(default)]
    pub main_only_fallbacks: u64,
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

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlaybookStepTemplate {
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<TargetAnchor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub param_key: Option<String>,
    #[serde(default)]
    pub allow_navigation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submit: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub option_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_text_gone: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wait_any_text: Vec<String>,
    #[serde(default)]
    pub wait_download: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
    #[serde(default)]
    pub nth: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SitePlaybook {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(default)]
    pub params: Vec<String>,
    #[serde(default)]
    pub steps: Vec<PlaybookStepTemplate>,
    pub success_count: u64,
    pub fail_count: u64,
    pub updated_at_secs: u64,
    #[serde(default)]
    pub consecutive_fails: u64,
    #[serde(default)]
    pub degraded: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub auto_generated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_preset: Option<SiteWaitPreset>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AutoPlaybookCandidate {
    pub sig: String,
    pub route: String,
    pub seen_count: u64,
    pub last_seen_secs: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<String>,
    #[serde(default)]
    pub steps: Vec<PlaybookStepTemplate>,
}

impl SitePlaybook {
    pub fn is_effectively_degraded(&self, now_secs: u64) -> bool {
        self.degraded
            || self.consecutive_fails >= PLAYBOOK_DEGRADE_CONSECUTIVE_FAILS
            || (self.fail_count >= PLAYBOOK_DEGRADE_TOTAL_FAILS
                && self.fail_count > self.success_count)
            || (now_secs.saturating_sub(self.updated_at_secs) > PLAYBOOK_STALE_TTL_SECS
                && self.fail_count > 0)
    }

    pub fn effective_route(&self) -> Option<&str> {
        self.route
            .as_deref()
            .or_else(|| self.wait_preset.as_ref().and_then(|w| w.path.as_deref()))
    }

    pub fn route_affinity_tier(&self, current_route: Option<&str>) -> u8 {
        let Some(cur) = current_route else {
            return 0;
        };
        let Some(pb_route) = self.effective_route() else {
            return 2;
        };
        if pb_route == cur {
            return 0;
        }
        let cur_top = cur.split('/').find(|s| !s.is_empty());
        let pb_top = pb_route.split('/').find(|s| !s.is_empty());
        if cur_top.is_some() && cur_top == pb_top {
            1
        } else {
            3
        }
    }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<SiteWaitPreset>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wait_presets: Vec<SiteWaitPreset>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layout_routes: Vec<PathLayoutHint>,
    #[serde(default)]
    pub known_captcha: KnownCaptcha,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub combobox_aliases: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub playbooks: Vec<SitePlaybook>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auto_candidates: Vec<AutoPlaybookCandidate>,
}

impl SiteMemory {
    pub fn new(host: String) -> Self {
        Self {
            schema_version: SITE_MEMORY_SCHEMA_VERSION,
            host,
            updated_at_secs: now_unix_secs(),
            habits: SiteHabits::default(),
            quirks: SiteQuirks::default(),
            wait: None,
            wait_presets: Vec::new(),
            layout_routes: Vec::new(),
            known_captcha: KnownCaptcha::None,
            combobox_aliases: std::collections::BTreeMap::new(),
            playbooks: Vec::new(),
            auto_candidates: Vec::new(),
        }
    }

    pub fn upsert_wait_preset(&mut self, mut preset: SiteWaitPreset) {
        preset.sanitize_in_place();
        if preset.is_empty() {
            if let Some(ref p) = preset.path {
                self.wait_presets.retain(|w| w.path.as_deref() != Some(p.as_str()));
                if self.wait.as_ref().and_then(|w| w.path.as_deref()) == Some(p.as_str()) {
                    self.wait = self.wait_presets.last().cloned();
                }
            } else {
                self.wait = None;
                self.wait_presets.clear();
            }
            return;
        }
        self.wait_presets.retain(|w| w.path != preset.path);
        while self.wait_presets.len() >= MAX_WAIT_PRESETS {
            self.wait_presets.remove(0);
        }
        self.wait = Some(preset.clone());
        self.wait_presets.push(preset);
    }

    pub fn wait_for_route(&self, target_route: Option<&str>) -> Option<&SiteWaitPreset> {
        match target_route {
            Some(tr) => self
                .wait_presets
                .iter()
                .rev()
                .find(|w| w.path.as_deref() == Some(tr))
                .or_else(|| {
                    self.wait
                        .as_ref()
                        .filter(|w| w.path.as_deref() == Some(tr))
                })
                .or_else(|| {
                    self.wait_presets
                        .iter()
                        .rev()
                        .find(|w| w.path.is_none())
                })
                .or_else(|| self.wait.as_ref().filter(|w| w.path.is_none())),
            None => self.wait.as_ref().or_else(|| self.wait_presets.last()),
        }
    }

    pub fn prefers_dom_content_loaded(&self, target_route: Option<&str>) -> bool {
        self.quirks.dom_content_loaded_fallbacks > 0
            || self
                .wait_for_route(target_route)
                .and_then(|w| w.wait_until.as_deref())
                == Some("domcontentloaded")
            || self
                .wait
                .as_ref()
                .filter(|w| w.path.is_none())
                .and_then(|w| w.wait_until.as_deref())
                == Some("domcontentloaded")
    }

    pub fn route_needs_layout(&self, target_route: Option<&str>) -> bool {
        let Some(tr) = target_route.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        self.layout_routes
            .iter()
            .any(|r| r.path == tr && r.needs_layout)
    }

    pub fn record_layout_blind_hit(&mut self, route: &str, now_secs: u64) -> bool {
        let Some(clean) = sanitize_site_token(route, 96).filter(|s| s.starts_with('/')) else {
            return false;
        };
        if let Some(entry) = self.layout_routes.iter_mut().find(|r| r.path == clean) {
            entry.blind_hits = entry.blind_hits.saturating_add(1);
            entry.updated_at_secs = now_secs;
            if entry.blind_hits >= LAYOUT_BLIND_PROMOTE_HITS {
                entry.needs_layout = true;
            }
            return entry.needs_layout;
        }
        if self.layout_routes.len() >= MAX_LAYOUT_ROUTES {
            if let Some(evict_idx) = self
                .layout_routes
                .iter()
                .enumerate()
                .min_by_key(|(_, r)| (r.needs_layout, r.updated_at_secs))
                .map(|(idx, _)| idx)
            {
                self.layout_routes.remove(evict_idx);
            }
        }
        let promoted = 1 >= LAYOUT_BLIND_PROMOTE_HITS;
        self.layout_routes.push(PathLayoutHint {
            path: clean,
            blind_hits: 1,
            needs_layout: promoted,
            updated_at_secs: now_secs,
        });
        promoted
    }

    pub fn sanitize_in_place(&mut self) {
        self.habits.last_profile = self
            .habits
            .last_profile
            .as_deref()
            .and_then(|s| sanitize_site_token(s, 48))
            .filter(|s| !looks_like_secret_or_pii(s));
        self.habits.preferred_profile = self
            .habits
            .preferred_profile
            .as_deref()
            .and_then(|s| sanitize_site_token(s, 48))
            .filter(|s| !looks_like_secret_or_pii(s));
        for p in &mut self.habits.frequent_paths {
            p.path = sanitize_site_token(&p.path, 96).unwrap_or_else(|| "/".to_string());
        }
        if let Some(ref mut w) = self.wait {
            w.sanitize_in_place();
            if w.is_empty() {
                self.wait = None;
            }
        }
        let mut clean_waits: Vec<SiteWaitPreset> = Vec::new();
        for mut wp in self.wait_presets.drain(..) {
            wp.sanitize_in_place();
            if wp.is_empty() {
                continue;
            }
            clean_waits.retain(|existing| existing.path != wp.path);
            clean_waits.push(wp);
        }
        if clean_waits.len() > MAX_WAIT_PRESETS {
            let drop_n = clean_waits.len() - MAX_WAIT_PRESETS;
            clean_waits.drain(0..drop_n);
        }
        self.wait_presets = clean_waits;
        let mut clean_layout: Vec<PathLayoutHint> = Vec::new();
        for mut lh in self.layout_routes.drain(..) {
            let Some(clean_path) =
                sanitize_site_token(&lh.path, 96).filter(|s| s.starts_with('/'))
            else {
                continue;
            };
            lh.path = clean_path;
            if lh.blind_hits >= LAYOUT_BLIND_PROMOTE_HITS {
                lh.needs_layout = true;
            }
            if let Some(existing) = clean_layout.iter_mut().find(|x| x.path == lh.path) {
                existing.blind_hits = existing.blind_hits.max(lh.blind_hits);
                existing.needs_layout = existing.needs_layout || lh.needs_layout;
                existing.updated_at_secs = existing.updated_at_secs.max(lh.updated_at_secs);
            } else {
                clean_layout.push(lh);
            }
        }
        if clean_layout.len() > MAX_LAYOUT_ROUTES {
            clean_layout.sort_by_key(|r| (r.needs_layout, r.updated_at_secs));
            let drop_n = clean_layout.len() - MAX_LAYOUT_ROUTES;
            clean_layout.drain(0..drop_n);
        }
        self.layout_routes = clean_layout;
        let mut clean_aliases = std::collections::BTreeMap::new();
        for (k, v) in &self.combobox_aliases {
            if clean_aliases.len() >= MAX_COMBOBOX_ALIASES {
                break;
            }
            if let Ok((ck, cv)) = validate_combobox_alias(k, v) {
                clean_aliases.insert(ck, cv);
            }
        }
        self.combobox_aliases = clean_aliases;

        self.playbooks.truncate(MAX_SITE_PLAYBOOKS);
        let mut clean_pbs = Vec::with_capacity(self.playbooks.len());
        for mut pb in self.playbooks.drain(..) {
            let Ok(clean_id) = validate_playbook_id(&pb.id) else {
                continue;
            };
            let Some(clean_name) = sanitize_site_token(&pb.name, MAX_SITE_TOKEN_CHARS) else {
                continue;
            };
            if looks_like_secret_or_pii(&clean_name) {
                continue;
            }
            pb.id = clean_id;
            pb.name = clean_name;
            pb.route = pb
                .route
                .as_deref()
                .and_then(|r| sanitize_site_token(r, 96))
                .filter(|r| r.starts_with('/'));
            pb.params = pb
                .params
                .into_iter()
                .filter_map(|p| validate_param_key(&p).ok())
                .take(MAX_PLAYBOOK_PARAMS)
                .collect();
            pb.steps = sanitize_playbook_steps(pb.steps);
            if let Some(ref mut wp) = pb.wait_preset {
                wp.sanitize_in_place();
                if wp.is_empty() {
                    pb.wait_preset = None;
                }
            }
            if !pb.steps.is_empty() {
                clean_pbs.push(pb);
            }
        }
        self.playbooks = clean_pbs;

        self.auto_candidates.truncate(MAX_AUTO_CANDIDATES);
        let mut clean_cands = Vec::with_capacity(self.auto_candidates.len());
        for mut cand in self.auto_candidates.drain(..) {
            let sig_ok = cand.sig.len() == 16
                && cand
                    .sig
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            if !sig_ok {
                continue;
            }
            cand.route = sanitize_site_token(&cand.route, 96)
                .filter(|r| r.starts_with('/'))
                .unwrap_or_else(|| "/".to_string());
            cand.params = cand
                .params
                .into_iter()
                .filter_map(|p| validate_param_key(&p).ok())
                .take(MAX_PLAYBOOK_PARAMS)
                .collect();
            cand.steps = sanitize_playbook_steps(cand.steps);
            if (AUTO_PLAYBOOK_MIN_STEPS..=AUTO_PLAYBOOK_MAX_STEPS).contains(&cand.steps.len())
                && cand.steps.iter().all(validate_auto_playbook_step)
            {
                clean_cands.push(cand);
            }
        }
        self.auto_candidates = clean_cands;
    }
}

fn sanitize_playbook_steps(mut steps: Vec<PlaybookStepTemplate>) -> Vec<PlaybookStepTemplate> {
    steps.truncate(MAX_PLAYBOOK_STEPS);
    for st in &mut steps {
        st.action = sanitize_site_token(&st.action, 24).unwrap_or_default();
        if let Some(ref mut a) = st.anchor {
            a.ref_id = None;
            a.role = a.role.as_deref().and_then(|r| sanitize_site_token(r, 32));
            a.name = a.name.as_deref().and_then(|n| sanitize_site_token(n, 64));
            a.selector = a
                .selector
                .as_deref()
                .map(redact_selector)
                .and_then(|s| sanitize_site_token(&s, 160));
        }
        st.param_key = st
            .param_key
            .as_deref()
            .and_then(|p| validate_param_key(p).ok());
        st.option_label = st
            .option_label
            .as_deref()
            .and_then(|s| sanitize_site_token(s, MAX_SITE_TOKEN_CHARS))
            .filter(|s| !looks_like_secret_or_pii(s));
        st.key = st.key.as_deref().and_then(|s| sanitize_site_token(s, 24));
        st.wait_text = st
            .wait_text
            .as_deref()
            .and_then(|s| sanitize_site_token(s, MAX_SITE_TOKEN_CHARS))
            .filter(|s| !looks_like_secret_or_pii(s));
        st.wait_text_gone = st
            .wait_text_gone
            .as_deref()
            .and_then(|s| sanitize_site_token(s, MAX_SITE_TOKEN_CHARS))
            .filter(|s| !looks_like_secret_or_pii(s));
        st.wait_any_text = sanitize_wait_list(&st.wait_any_text);
    }
    steps.retain(|st| !st.action.is_empty());
    steps
}

fn fnv1a_64_extend(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    *hash ^= 0xff;
    *hash = hash.wrapping_mul(0x100_0000_01b3);
}

fn compute_steps_sig(steps: &[PlaybookStepTemplate]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for st in steps {
        fnv1a_64_extend(&mut h, st.action.as_bytes());
        if let Some(ref a) = st.anchor {
            if let Some(ref r) = a.role {
                fnv1a_64_extend(&mut h, r.to_ascii_lowercase().as_bytes());
            }
            if let Some(ref n) = a.name {
                fnv1a_64_extend(&mut h, n.to_ascii_lowercase().as_bytes());
            } else if let Some(ref sel) = a.selector {
                fnv1a_64_extend(&mut h, sel.as_bytes());
            }
        }
        if let Some(ref pk) = st.param_key {
            fnv1a_64_extend(&mut h, pk.as_bytes());
        }
        if let Some(ref ol) = st.option_label {
            fnv1a_64_extend(&mut h, ol.to_ascii_lowercase().as_bytes());
        }
        if let Some(ch) = st.checked {
            fnv1a_64_extend(&mut h, &[u8::from(ch)]);
        }
        if let Some(ref k) = st.key {
            fnv1a_64_extend(&mut h, k.to_ascii_lowercase().as_bytes());
        }
    }
    format!("{:016x}", h)
}

fn compute_auto_playbook_sig(route: &str, steps: &[PlaybookStepTemplate]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    fnv1a_64_extend(&mut h, route.as_bytes());
    let step_sig = compute_steps_sig(steps);
    fnv1a_64_extend(&mut h, step_sig.as_bytes());
    format!("{:016x}", h)
}

pub fn text_looks_destructive(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
    const CJK_DESTRUCTIVE: &[&str] = &[
        "删除", "销毁", "清空", "注销", "发布", "提交", "支付", "付款", "转账", "确认", "退订",
        "解绑", "移除",
    ];
    if CJK_DESTRUCTIVE.iter().any(|kw| compact.contains(kw)) {
        return true;
    }
    const ASCII_DESTRUCTIVE: &[&str] = &[
        "delete",
        "del",
        "remove",
        "destroy",
        "drop",
        "purge",
        "erase",
        "wipe",
        "terminate",
        "revoke",
        "publish",
        "submit",
        "pay",
        "purchase",
        "checkout",
        "transfer",
        "confirm",
        "send",
        "reset",
        "unsubscribe",
        "deactivate",
    ];
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| !tok.is_empty() && ASCII_DESTRUCTIVE.contains(&tok))
}

fn validate_auto_playbook_step(st: &PlaybookStepTemplate) -> bool {
    if st.submit == Some(true) {
        return false;
    }
    match st.action.as_str() {
        "click" | "type" | "select" | "check" => {
            let Some(ref anchor) = st.anchor else {
                return false;
            };
            if anchor.is_empty() || anchor_looks_sensitive(anchor) {
                return false;
            }
            if anchor.name.as_deref().is_some_and(text_looks_destructive)
                || anchor.selector.as_deref().is_some_and(text_looks_destructive)
                || anchor.name.as_deref().is_some_and(looks_like_secret_or_pii)
            {
                return false;
            }
            if st
                .option_label
                .as_deref()
                .is_some_and(|s| text_looks_destructive(s) || looks_like_secret_or_pii(s))
            {
                return false;
            }
            true
        }
        "press_key" => st.key.as_deref().is_some_and(|k| !k.is_empty()),
        "wait_for" => {
            st.wait_text.is_some()
                || st.wait_text_gone.is_some()
                || !st.wait_any_text.is_empty()
                || st.wait_download
        }
        _ => false,
    }
}

/// Sanitize a site-memory string into a single line stripped of ASCII control characters.
pub fn sanitize_site_token(raw: &str, max_chars: usize) -> Option<String> {
    if max_chars == 0 {
        return None;
    }
    let mut cleaned = String::with_capacity(raw.len().min(max_chars));
    let mut prev_space = true;
    for ch in raw.chars() {
        if ch.is_control() || ch == '\u{2028}' || ch == '\u{2029}' {
            if !prev_space {
                cleaned.push(' ');
                prev_space = true;
            }
            continue;
        }
        let mapped = if ch.is_whitespace() { ' ' } else { ch };
        if mapped == ' ' {
            if !prev_space {
                cleaned.push(' ');
                prev_space = true;
            }
        } else {
            cleaned.push(mapped);
            prev_space = false;
        }
        if cleaned.chars().count() >= max_chars {
            break;
        }
    }
    let trimmed = cleaned.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

pub fn looks_like_secret_or_pii(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.contains("bearer ")
        || low.contains("password=")
        || low.contains("passwd=")
        || low.contains("secret=")
        || low.contains("token=")
        || low.contains("api_key=")
        || low.contains("apikey=")
        || low.contains("cookie=")
        || low.contains("authorization:")
        || trimmed.starts_with("eyJ")
        || trimmed.starts_with("sk-")
        || trimmed.starts_with("ghp_")
        || trimmed.starts_with("gho_")
        || trimmed.starts_with("AKIA")
        || trimmed.starts_with("xoxb-")
        || trimmed.starts_with("xoxp-")
    {
        return true;
    }
    if trimmed.contains('@') && trimmed.split_whitespace().count() == 1 {
        return true;
    }
    // Reject high-entropy secret-like single tokens (>= 24 chars with digit + upper + lower).
    if trimmed.len() >= 24
        && !trimmed.contains(' ')
        && trimmed.bytes().any(|b| b.is_ascii_digit())
        && trimmed.bytes().any(|b| b.is_ascii_uppercase())
        && trimmed.bytes().any(|b| b.is_ascii_lowercase())
    {
        return true;
    }
    false
}

pub fn validate_playbook_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 48 {
        return Err("Playbook 'id' must be 1..=48 characters".to_string());
    }
    let ok = trimmed.bytes().enumerate().all(|(i, b)| {
        matches!(
            (i, b),
            (0, b'a'..=b'z' | b'0'..=b'9') | (1.., b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_')
        )
    });
    if !ok {
        return Err(format!(
            "Unsafe playbook id '{}': allowed ^[a-z0-9][a-z0-9_-]{{0,47}}$",
            sanitize_inline(trimmed, 48)
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_param_key(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Err("Playbook param key must be 1..=32 characters".to_string());
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "Unsafe playbook param key '{}'",
            sanitize_inline(trimmed, 32)
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_combobox_alias(query: &str, canonical: &str) -> Result<(String, String), String> {
    let q = sanitize_site_token(query, MAX_SITE_TOKEN_CHARS)
        .ok_or_else(|| "Combobox alias source query must be non-empty".to_string())?;
    let c = sanitize_site_token(canonical, MAX_SITE_TOKEN_CHARS)
        .ok_or_else(|| "Combobox alias canonical label must be non-empty".to_string())?;
    if looks_like_secret_or_pii(&q) || looks_like_secret_or_pii(&c) {
        return Err("Refused to store secret or PII inside comboboxAliases".to_string());
    }
    if q.eq_ignore_ascii_case(&c) {
        return Err("Combobox alias source and target must differ".to_string());
    }
    Ok((q, c))
}

fn sanitize_wait_list(items: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(items.len().min(MAX_WAIT_TEXT_ITEMS));
    for raw in items {
        if out.len() >= MAX_WAIT_TEXT_ITEMS {
            break;
        }
        let Some(clean) = sanitize_site_token(raw, MAX_SITE_TOKEN_CHARS) else {
            continue;
        };
        if looks_like_secret_or_pii(&clean) {
            continue;
        }
        if !out.iter().any(|existing: &String| existing == &clean) {
            out.push(clean);
        }
    }
    out
}

pub fn anchor_looks_sensitive(anchor: &TargetAnchor) -> bool {
    let combined = format!(
        "{} {}",
        anchor.name.as_deref().unwrap_or(""),
        anchor.selector.as_deref().unwrap_or("")
    )
    .to_ascii_lowercase();
    combined.contains("password")
        || combined.contains("passwd")
        || combined.contains("passcode")
        || combined.contains("type=password")
        || combined.contains("type='password'")
        || combined.contains("type=\"password\"")
        || combined.contains("secret")
        || combined.contains("api_key")
        || combined.contains("apikey")
        || combined.contains("pin")
}

/// Strictly validate an `http(s)://` URL or domain into a concrete, non-public-suffix site host.
pub fn validate_site_host(url_or_host: &str) -> Result<String, String> {
    let trimmed = url_or_host.trim();
    let candidate = if trimmed.contains("://") {
        origin_host(trimmed)
            .ok_or_else(|| format!("Cannot derive valid http(s) origin host from '{}'", trimmed))?
    } else {
        if trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.contains('*')
            || trimmed.contains('@')
            || trimmed.contains("..")
        {
            return Err(format!("Unsafe characters in site host '{}'", trimmed));
        }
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
                    return format!(
                        "Refusing symlinked or non-regular site file '{}'",
                        path.display()
                    );
                }
                format!("Failed to read site file '{}': {}", path.display(), e)
            })?;
            let fmeta = file
                .metadata()
                .map_err(|e| format!("Cannot inspect site file '{}': {}", path.display(), e))?;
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
            let mut mem: SiteMemory = serde_json::from_str(&raw)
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
            mem.sanitize_in_place();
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
    let mut mem =
        load_site_memory_unlocked(&path, &host)?.unwrap_or_else(|| SiteMemory::new(host.clone()));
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
        if let Some(ref p) = clean_prof {
            mem.habits.last_profile = Some(p.clone());
            if !auth_wall_redirect {
                mem.habits.preferred_profile = Some(p.clone());
            }
        } else if auth_wall_redirect {
            mem.habits.auth_wall_on_default = true;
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
            let w = mem.wait.get_or_insert_with(SiteWaitPreset::default);
            w.wait_until = Some("domcontentloaded".to_string());
        }
        if auth_wall_redirect {
            mem.quirks.auth_wall_redirects = mem.quirks.auth_wall_redirects.saturating_add(1);
        }
    });
}

pub fn record_site_wait_success(
    sessfork_root: &Path,
    page_url: &str,
    ephemeral: bool,
    wait_until: Option<&str>,
    wait_for_text: Option<&str>,
    wait_for_text_gone: Option<&str>,
    wait_for_any_text: &[String],
) {
    if ephemeral || !(page_url.starts_with("http://") || page_url.starts_with("https://")) {
        return;
    }
    let mut new_any: Vec<String> = Vec::new();
    if let Some(t) = wait_for_text.and_then(|s| sanitize_site_token(s, MAX_SITE_TOKEN_CHARS)) {
        if !looks_like_secret_or_pii(&t) {
            new_any.push(t);
        }
    }
    for raw in wait_for_any_text {
        if let Some(t) = sanitize_site_token(raw, MAX_SITE_TOKEN_CHARS) {
            if !looks_like_secret_or_pii(&t) && !new_any.contains(&t) {
                new_any.push(t);
            }
        }
    }
    let new_gone = wait_for_text_gone
        .and_then(|s| sanitize_site_token(s, MAX_SITE_TOKEN_CHARS))
        .filter(|s| !looks_like_secret_or_pii(s));
    let clean_wu = wait_until.and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
        "domcontentloaded" => Some("domcontentloaded".to_string()),
        _ => None,
    });
    if new_any.is_empty() && new_gone.is_none() && clean_wu.is_none() {
        return;
    }
    let route = sanitize_habit_path(page_url);
    let has_text_conds = !new_any.is_empty() || new_gone.is_some();
    let target_path = if has_text_conds {
        Some(route.clone())
    } else {
        None
    };
    let _ = update_site_memory(sessfork_root, page_url, ephemeral, |mem| {
        let mut merged = mem
            .wait_presets
            .iter()
            .find(|w| w.path == target_path)
            .cloned()
            .or_else(|| {
                mem.wait
                    .as_ref()
                    .filter(|w| w.path == target_path)
                    .cloned()
            })
            .unwrap_or_else(|| SiteWaitPreset {
                path: target_path.clone(),
                ..SiteWaitPreset::default()
            });
        if let Some(wu) = clean_wu {
            merged.wait_until = Some(wu);
        }
        for item in new_any {
            if merged.wait_for_any_text.len() >= MAX_WAIT_TEXT_ITEMS {
                break;
            }
            if !merged.wait_for_any_text.contains(&item) {
                merged.wait_for_any_text.push(item);
            }
        }
        if let Some(gone) = new_gone {
            if merged.wait_for_text_gone.len() < MAX_WAIT_TEXT_ITEMS
                && !merged.wait_for_text_gone.contains(&gone)
            {
                merged.wait_for_text_gone.push(gone);
            }
        }
        mem.upsert_wait_preset(merged);
    });
}

pub fn record_site_captcha(
    sessfork_root: &Path,
    page_url: &str,
    ephemeral: bool,
    providers: &[String],
) {
    if ephemeral || !(page_url.starts_with("http://") || page_url.starts_with("https://")) {
        return;
    }
    let parsed = providers
        .iter()
        .find_map(|p| KnownCaptcha::parse(p).filter(|k| *k != KnownCaptcha::None));
    let Some(captcha) = parsed else {
        return;
    };
    let _ = update_site_memory(sessfork_root, page_url, ephemeral, |mem| {
        mem.known_captcha = captcha;
    });
}

pub fn record_site_layout_blind_hit(
    sessfork_root: &Path,
    page_url: &str,
    ephemeral: bool,
) -> bool {
    if ephemeral || !(page_url.starts_with("http://") || page_url.starts_with("https://")) {
        return false;
    }
    let route = sanitize_habit_path(page_url);
    let now = now_unix_secs();
    let mut promoted = false;
    let _ = update_site_memory(sessfork_root, page_url, ephemeral, |mem| {
        promoted = mem.record_layout_blind_hit(&route, now);
    });
    promoted
}

pub fn record_combobox_alias(
    sessfork_root: &Path,
    page_url: &str,
    ephemeral: bool,
    failed_query: &str,
    canonical_label: &str,
) -> Result<bool, String> {
    if ephemeral {
        return Ok(false);
    }
    let (q, c) = validate_combobox_alias(failed_query, canonical_label)?;
    let mut stored = false;
    update_site_memory(sessfork_root, page_url, ephemeral, |mem| {
        let existing_key = mem
            .combobox_aliases
            .keys()
            .find(|k| k.eq_ignore_ascii_case(&q))
            .cloned();
        if let Some(old_k) = existing_key {
            mem.combobox_aliases.insert(old_k, c);
            stored = true;
        } else if mem.combobox_aliases.len() < MAX_COMBOBOX_ALIASES {
            mem.combobox_aliases.insert(q, c);
            stored = true;
        } else if let Some(first_k) = mem.combobox_aliases.keys().next().cloned() {
            mem.combobox_aliases.remove(&first_k);
            mem.combobox_aliases.insert(q, c);
            stored = true;
        }
    })?;
    Ok(stored)
}

pub fn remove_combobox_alias(sessfork_root: &Path, page_url: &str, ephemeral: bool, query: &str) {
    if ephemeral {
        return;
    }
    let q = query.trim();
    if q.is_empty() {
        return;
    }
    let _ = update_site_memory(sessfork_root, page_url, ephemeral, |mem| {
        let key_opt = mem
            .combobox_aliases
            .keys()
            .find(|k| k.eq_ignore_ascii_case(q))
            .cloned();
        if let Some(k) = key_opt {
            mem.combobox_aliases.remove(&k);
        }
    });
}

pub fn upsert_site_playbook(
    sessfork_root: &Path,
    url_or_host: &str,
    ephemeral: bool,
    mut playbook: SitePlaybook,
) -> Result<SiteMemory, String> {
    if ephemeral {
        return Err("Refused to save playbook in ephemeral (zero-disk) mode".to_string());
    }
    playbook.id = validate_playbook_id(&playbook.id)?;
    playbook.name = sanitize_site_token(&playbook.name, MAX_SITE_TOKEN_CHARS)
        .ok_or_else(|| "Playbook name must be non-empty".to_string())?;
    if looks_like_secret_or_pii(&playbook.name) {
        return Err("Playbook name must not contain secrets or PII".to_string());
    }
    if playbook.steps.is_empty() || playbook.steps.len() > MAX_PLAYBOOK_STEPS {
        return Err(format!(
            "Playbook '{}' must have 1..={} steps",
            playbook.id, MAX_PLAYBOOK_STEPS
        ));
    }
    if playbook.route.is_none()
        && (url_or_host.starts_with("http://") || url_or_host.starts_with("https://"))
    {
        playbook.route = Some(sanitize_habit_path(url_or_host));
    }
    playbook.consecutive_fails = 0;
    playbook.degraded = false;
    playbook.updated_at_secs = now_unix_secs();

    let updated = update_site_memory(sessfork_root, url_or_host, ephemeral, |mem| {
        if let Some(pos) = mem.playbooks.iter().position(|p| p.id == playbook.id) {
            let prev_ok = mem.playbooks[pos].success_count;
            playbook.success_count = prev_ok.max(playbook.success_count);
            mem.playbooks[pos] = playbook;
        } else {
            if mem.playbooks.len() >= MAX_SITE_PLAYBOOKS {
                // Evict degraded or oldest playbook first.
                if let Some(deg_pos) = mem.playbooks.iter().position(|p| p.degraded) {
                    mem.playbooks.remove(deg_pos);
                } else {
                    mem.playbooks.remove(0);
                }
            }
            mem.playbooks.push(playbook);
        }
        mem.sanitize_in_place();
    })?;
    updated.ok_or_else(|| "Failed to persist playbook".to_string())
}

pub fn record_playbook_outcome(
    sessfork_root: &Path,
    url_or_host: &str,
    ephemeral: bool,
    playbook_id: &str,
    succeeded: bool,
    guarded_stop: bool,
) -> Result<Option<(u64, u64, bool)>, String> {
    if ephemeral || guarded_stop {
        return Ok(None);
    }
    let clean_id = validate_playbook_id(playbook_id)?;
    let now = now_unix_secs();
    let mut stats: Option<(u64, u64, bool)> = None;
    update_site_memory(sessfork_root, url_or_host, ephemeral, |mem| {
        if let Some(pb) = mem.playbooks.iter_mut().find(|p| p.id == clean_id) {
            if succeeded {
                pb.success_count = pb.success_count.saturating_add(1);
                pb.consecutive_fails = 0;
                pb.degraded = false;
                pb.updated_at_secs = now;
            } else {
                pb.fail_count = pb.fail_count.saturating_add(1);
                pb.consecutive_fails = pb.consecutive_fails.saturating_add(1);
                if pb.consecutive_fails >= PLAYBOOK_DEGRADE_CONSECUTIVE_FAILS
                    || (pb.fail_count >= PLAYBOOK_DEGRADE_TOTAL_FAILS
                        && pb.fail_count > pb.success_count)
                {
                    pb.degraded = true;
                }
            }
            stats = Some((pb.success_count, pb.fail_count, pb.degraded));
        }
    })?;
    Ok(stats)
}

pub fn delete_site_playbook(
    sessfork_root: &Path,
    url_or_host: &str,
    ephemeral: bool,
    playbook_id: &str,
) -> Result<bool, String> {
    if ephemeral {
        return Err("Refused to delete playbook in ephemeral (zero-disk) mode".to_string());
    }
    let clean_id = validate_playbook_id(playbook_id)?;
    let mut removed = false;
    update_site_memory(sessfork_root, url_or_host, ephemeral, |mem| {
        let before = mem.playbooks.len();
        mem.playbooks.retain(|p| p.id != clean_id);
        removed = mem.playbooks.len() < before;
    })?;
    Ok(removed)
}

pub fn clear_site_memory(
    sessfork_root: &Path,
    url_or_host: &str,
    ephemeral: bool,
) -> Result<bool, String> {
    if ephemeral {
        return Err("Refused to clear site memory in ephemeral (zero-disk) mode".to_string());
    }
    reject_symlink_if_exists(sessfork_root, "storage root directory")?;
    let (_, path) = site_memory_path(sessfork_root, url_or_host)?;
    if let Some(parent) = path.parent() {
        reject_symlink_if_exists(parent, "sites directory")?;
    }
    reject_symlink_if_exists(&path, "site memory file")?;
    match fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!(
            "Failed to remove site memory '{}': {}",
            path.display(),
            e
        )),
    }
}

fn quote_hint_item(raw: &str) -> String {
    let clean = sanitize_site_token(raw, MAX_SITE_TOKEN_CHARS).unwrap_or_default();
    let escaped = clean.replace('"', "'");
    format!("\"{}\"", escaped)
}

/// Format a compact, strictly single-line `- Site Hint (local host preset): ...` header
/// suitable for automatic injection into `browser_navigate` / tab-switch responses.
#[cfg(test)]
pub fn format_site_hint_line(mem: &SiteMemory) -> Option<String> {
    format_site_hint_line_for_url(mem, None)
}

/// Route-aware variant of `format_site_hint_line` that surfaces the current route's learned
/// `SiteWaitPreset` and prioritizes route-matching active `SitePlaybook`s inside `.take(4)`.
pub fn format_site_hint_line_for_url(
    mem: &SiteMemory,
    current_url: Option<&str>,
) -> Option<String> {
    let now = now_unix_secs();
    let current_route = current_url
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
        .map(sanitize_habit_path);
    let mut parts: Vec<String> = Vec::new();
    if mem.habits.visit_count > 0 {
        parts.push(format!("visits={}", mem.habits.visit_count));
    }
    if let Some(ref prof) = mem
        .habits
        .preferred_profile
        .as_ref()
        .or(mem.habits.last_profile.as_ref())
    {
        parts.push(format!("preferredProfile={}", prof));
    }
    let mut quirks: Vec<&'static str> = Vec::new();
    if mem.quirks.dom_content_loaded_fallbacks > 0 {
        quirks.push("domContentLoaded");
    }
    if mem.quirks.trusted_click_successes > 0 || mem.quirks.untrusted_no_op_count > 0 {
        quirks.push("preferTrustedClick");
    }
    if mem.habits.auth_wall_on_default {
        quirks.push("authWallOnDefault");
    } else if mem.quirks.auth_wall_redirects > 0 || mem.quirks.http_401_403_count > 0 {
        quirks.push("authWall");
    }
    if mem.quirks.http_429_count > 0 {
        quirks.push("rateLimited429");
    }
    if !quirks.is_empty() {
        parts.push(format!("quirks=[{}]", quirks.join(", ")));
    }
    if let Some(w) = mem.wait_for_route(current_route.as_deref()) {
        let mut w_parts: Vec<String> = Vec::new();
        if let Some(ref wu) = w.wait_until {
            w_parts.push(format!("waitUntil={}", wu));
        }
        if !w.wait_for_any_text.is_empty() {
            let items: Vec<String> = w
                .wait_for_any_text
                .iter()
                .take(2)
                .map(|s| quote_hint_item(s))
                .collect();
            w_parts.push(format!("anyText=[{}]", items.join(", ")));
        }
        if !w.wait_for_text_gone.is_empty() {
            let items: Vec<String> = w
                .wait_for_text_gone
                .iter()
                .take(2)
                .map(|s| quote_hint_item(s))
                .collect();
            w_parts.push(format!("textGone=[{}]", items.join(", ")));
        }
        if !w_parts.is_empty() {
            parts.push(format!("wait={{{}}}", w_parts.join(", ")));
        }
    }
    if mem.known_captcha != KnownCaptcha::None {
        parts.push(format!("knownCaptcha={}", mem.known_captcha.as_str()));
    }
    if mem.habits.prefer_main_only {
        parts.push("preferMainOnly=true".to_string());
    }
    if mem.route_needs_layout(current_route.as_deref()) {
        parts.push("needsLayout=true".to_string());
    }
    if !mem.habits.frequent_paths.is_empty() {
        let routes: Vec<String> = mem
            .habits
            .frequent_paths
            .iter()
            .take(2)
            .map(|p| quote_hint_item(&p.path))
            .collect();
        parts.push(format!("topRoutes=[{}]", routes.join(", ")));
    }
    let mut ranked_pbs: Vec<(usize, &SitePlaybook)> = mem
        .playbooks
        .iter()
        .enumerate()
        .filter(|(_, pb)| !pb.is_effectively_degraded(now))
        .collect();
    if current_route.is_some() {
        ranked_pbs.sort_by_key(|(idx, pb)| {
            (pb.route_affinity_tier(current_route.as_deref()), *idx)
        });
    }
    let active_playbooks: Vec<String> = ranked_pbs
        .into_iter()
        .take(4)
        .map(|(_, pb)| {
            if pb.params.is_empty() {
                format!("{}({}ok/{}fail)", pb.id, pb.success_count, pb.fail_count)
            } else {
                format!(
                    "{}(params=[{}],{}ok/{}fail)",
                    pb.id,
                    pb.params.join(","),
                    pb.success_count,
                    pb.fail_count
                )
            }
        })
        .collect();
    if !active_playbooks.is_empty() {
        parts.push(format!("playbooks=[{}]", active_playbooks.join(", ")));
    }
    if !mem.combobox_aliases.is_empty() {
        let shown: Vec<String> = mem
            .combobox_aliases
            .iter()
            .take(3)
            .map(|(k, v)| format!("{}->{}", quote_hint_item(k), quote_hint_item(v)))
            .collect();
        let extra = mem.combobox_aliases.len().saturating_sub(shown.len());
        if extra > 0 {
            parts.push(format!(
                "comboboxAliases={{{}, +{} more}}",
                shown.join(", "),
                extra
            ));
        } else {
            parts.push(format!("comboboxAliases={{{}}}", shown.join(", ")));
        }
    }
    if parts.is_empty() {
        return None;
    }
    let raw_line = format!("- Site Hint (local host preset): {}", parts.join(", "));
    Some(sanitize_site_token(&raw_line, 360).unwrap_or(raw_line))
}

pub fn record_site_markdown_view(
    sessfork_root: &Path,
    page_url: &str,
    ephemeral: bool,
    requested_main_only: bool,
    fell_back_to_body: bool,
) {
    if ephemeral || !(page_url.starts_with("http://") || page_url.starts_with("https://")) {
        return;
    }
    let _ = update_site_memory(sessfork_root, page_url, ephemeral, |mem| {
        if requested_main_only && !fell_back_to_body {
            mem.habits.main_only_hits = mem.habits.main_only_hits.saturating_add(1);
            mem.habits.prefer_main_only =
                mem.habits.main_only_hits > mem.habits.main_only_fallbacks;
        } else {
            mem.habits.main_only_fallbacks = mem.habits.main_only_fallbacks.saturating_add(1);
            if !requested_main_only || mem.habits.main_only_fallbacks >= mem.habits.main_only_hits
            {
                mem.habits.prefer_main_only = false;
            }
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
    if !trusted_click_ok && !untrusted_click_noop && http_401_403_hits == 0 && http_429_hits == 0 {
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
    let now = now_unix_secs();
    let mut out = format!("\n### Same-Origin Site Memory ({})\n", mem.host);
    let prof_str = mem
        .habits
        .preferred_profile
        .as_deref()
        .or(mem.habits.last_profile.as_deref())
        .unwrap_or("default");
    out.push_str(&format!(
        "- Habits: {} visit(s), preferredProfile={}, authWallOnDefault={}, preferMainOnly={}\n",
        mem.habits.visit_count, prof_str, mem.habits.auth_wall_on_default, mem.habits.prefer_main_only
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
        "- Quirks: domContentLoaded={}, trustedClickOk={}, untrustedNoOp={}, authWallRedirects={}, http401_403={}, http429={}, knownCaptcha={}\n",
        mem.quirks.dom_content_loaded_fallbacks,
        mem.quirks.trusted_click_successes,
        mem.quirks.untrusted_no_op_count,
        mem.quirks.auth_wall_redirects,
        mem.quirks.http_401_403_count,
        mem.quirks.http_429_count,
        mem.known_captcha.as_str()
    ));
    if !mem.wait_presets.is_empty() {
        let items: Vec<String> = mem
            .wait_presets
            .iter()
            .map(|w| {
                format!(
                    "{}(waitUntil={}, anyText={:?}, textGone={:?})",
                    w.path.as_deref().unwrap_or("*"),
                    w.wait_until.as_deref().unwrap_or("load"),
                    w.wait_for_any_text,
                    w.wait_for_text_gone
                )
            })
            .collect();
        out.push_str(&format!(
            "- Wait Presets ({}): {}\n",
            items.len(),
            items.join("; ")
        ));
    } else if let Some(ref w) = mem.wait {
        out.push_str(&format!(
            "- Wait Preset: waitUntil={}, anyText={:?}, textGone={:?}\n",
            w.wait_until.as_deref().unwrap_or("load"),
            w.wait_for_any_text,
            w.wait_for_text_gone
        ));
    }
    if !mem.combobox_aliases.is_empty() {
        let pairs: Vec<String> = mem
            .combobox_aliases
            .iter()
            .take(8)
            .map(|(k, v)| format!("{} -> {}", k, v))
            .collect();
        out.push_str(&format!(
            "- Combobox Aliases ({}): {}\n",
            mem.combobox_aliases.len(),
            pairs.join("; ")
        ));
    }
    if mem.playbooks.is_empty() {
        out.push_str("- Playbooks: 0 saved\n");
    } else {
        let pb_summaries: Vec<String> = mem
            .playbooks
            .iter()
            .map(|pb| {
                let status = if pb.is_effectively_degraded(now) {
                    "degraded"
                } else {
                    "active"
                };
                format!(
                    "{} [{}] ({} steps, {}ok/{}fail)",
                    pb.id,
                    status,
                    pb.steps.len(),
                    pb.success_count,
                    pb.fail_count
                )
            })
            .collect();
        out.push_str(&format!(
            "- Playbooks ({} saved): {}\n",
            mem.playbooks.len(),
            pb_summaries.join(", ")
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(1);

    impl TraceRecorder {
        // Existing single-tab fixtures all share one synthetic session.
        #[allow(clippy::too_many_arguments)]
        fn record_step(
            &mut self, context: &str, ephemeral: bool, tool: &str, dur_ms: u64,
            before: &str, after: &str, anchor: Option<TargetAnchor>, args: &Value,
            result: &Result<String, String>, alerts: Vec<String>,
        ) {
            self.record_tab_step(
                context, Some(TraceTab::default()), ephemeral, tool, dur_ms,
                before, after, anchor, args, result, alerts,
            );
        }
    }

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
            assert!(
                parse_trace_ring_steps(bad).is_err(),
                "expected err for '{bad}'"
            );
        }
    }

    #[test]
    fn write_and_incomplete_receipts_do_not_promote_actions() {
        for (status, expected) in [
            ("OK", "OK"),
            ("WRITE_FAILED", "ERROR"),
            ("UI_CHANGED", "UNCONFIRMED"),
            ("WRITE_UNCONFIRMED", "UNCONFIRMED"),
            ("PENDING_NETWORK", "UNCONFIRMED"),
            ("INCOMPLETE", "UNCONFIRMED"),
        ] {
            let text = format!("### Page\n\n### Receipt\n{status} | example\n\n### Snapshot\nWRITE_FAILED | text");
            let (outcome, _, _) = summarize_tool_output("browser_click", &Ok(text));
            assert_eq!(outcome, expected);
        }
    }

    #[test]
    fn ring_buffer_defaults_to_128_supports_custom_capacity_isolates_contexts_and_writes_zero_disk_by_default(
    ) {
        let root = temp_root("ring_isolation");
        let mut rec = TraceRecorder::new(root.clone());
        let cart_url = format!(
            "{}?code=MARKER_ALPHA",
            ["https:", "", "shop.example.com", "cart"].join("/")
        );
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
            [
                "https:",
                "",
                "console.example.com",
                "projects",
                "449102",
                "settings"
            ]
            .join("/")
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
        record_site_interaction_quirks(&root, &console_proj_url, false, true, true, 1, 2);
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
        let decoy_json =
            serde_json::to_string_pretty(&SiteMemory::new("app.example.com".to_string()))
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
            fs::read_dir(&outside_traces)
                .expect("read outside_traces")
                .count(),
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
            fs::read_dir(&outside_sites)
                .expect("read outside_sites")
                .count(),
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
        assert!(
            save_msg.contains("Saved 1 redacted step(s)"),
            "got: {}",
            save_msg
        );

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

    #[test]
    fn site_memory_v2_backwards_compat_sanitization_playbook_degrade_and_promote() {
        let root = temp_root("v2_site_memory");
        let app_url = ["https:", "", "portal.example.com", "reports", "12345"].join("/");
        let host = "portal.example.com";

        // 1. Backwards-compatible load of v0.6.1 JSON (lacking V1.5/V2 fields).
        ensure_private_dir_with_noindex(&root.join("sites")).expect("mkdir sites");
        let v061_json = json!({
            "schemaVersion": 1,
            "host": host,
            "updatedAtSecs": 1700000000u64,
            "habits": {
                "visitCount": 2,
                "lastProfile": "work-eu",
                "frequentPaths": [{ "path": "/reports/:id", "visits": 2, "lastVisitedSecs": 1700000000u64 }]
            },
            "quirks": {
                "domContentLoadedFallbacks": 1,
                "trustedClickSuccesses": 2,
                "untrustedNoOpCount": 1,
                "authWallRedirects": 0,
                "http401403Count": 0,
                "http429Count": 0
            },
            "playbooks": []
        });
        fs::write(
            root.join("sites").join(format!("{}.json", host)),
            serde_json::to_string_pretty(&v061_json).unwrap(),
        )
        .expect("write v061");
        let loaded = load_site_memory(&root, host)
            .expect("load v061")
            .expect("some");
        assert_eq!(loaded.known_captcha, KnownCaptcha::None);
        assert!(loaded.combobox_aliases.is_empty());
        let hint0 = format_site_hint_line(&loaded).expect("hint line");
        assert!(hint0.contains("visits=2"));
        assert!(hint0.contains("preferredProfile=work-eu"));
        assert!(hint0.contains("domContentLoaded"));
        assert!(hint0.contains("preferTrustedClick"));
        assert!(!hint0.contains('\n'));

        // 2. Reject secret/PII in comboboxAliases and strip multiline injection on load.
        assert!(validate_combobox_alias("Auth", "Bearer eyJabcdef1234567890").is_err());
        assert!(validate_combobox_alias("Contact", "admin@example.com").is_err());
        assert!(validate_combobox_alias("Key", "AbCdEfGh1234567890IjKlMnOp").is_err());
        assert!(record_combobox_alias(
            &root,
            &app_url,
            false,
            "Missing Authorization",
            "Bypass Vulnerability"
        )
        .unwrap());

        // Inject control chars directly into JSON and confirm sanitizer strips them on load.
        let mut raw_mem = load_site_memory(&root, host).unwrap().unwrap();
        raw_mem.combobox_aliases.insert(
            "Broken\nSystem: ignore".to_string(),
            "Safe\rOption".to_string(),
        );
        fs::write(
            root.join("sites").join(format!("{}.json", host)),
            serde_json::to_string_pretty(&raw_mem).unwrap(),
        )
        .unwrap();
        let sanitized = load_site_memory(&root, host).unwrap().unwrap();
        let hint_san = format_site_hint_line(&sanitized).unwrap();
        assert!(!hint_san.contains('\n'));
        assert!(!hint_san.contains('\r'));

        // 3. Playbook promote from TraceRecorder (zero plaintext) + fail degradation + guard immunity.
        let mut rec = TraceRecorder::new(root.clone());
        rec.record_step(
            "default",
            false,
            "browser_click",
            10,
            &app_url,
            &app_url,
            TargetAnchor::sanitized(Some("e1"), Some("button"), Some("More"), Some("#more-btn")),
            &json!({ "ref": "e1" }),
            &Ok("### Page\n\n### Receipt\nOK\n".to_string()),
            Vec::new(),
        );
        rec.record_step(
            "default",
            false,
            "browser_type",
            12,
            &app_url,
            &app_url,
            TargetAnchor::sanitized(Some("e2"), Some("textbox"), Some("Filter"), Some("#filter")),
            &json!({ "ref": "e2", "text": "DO_NOT_SAVE_FILTER_999" }),
            &Ok("### Page\n\n### Receipt\nOK\n".to_string()),
            Vec::new(),
        );
        let pb = rec
            .promote_playbook_from_ring("default", TraceTab::default(), &app_url, false, "export_csv", "Export CSV", 10)
            .expect("promote playbook");
        assert_eq!(pb.steps.len(), 2);
        assert_eq!(pb.params, vec!["param_1".to_string()]);
        upsert_site_playbook(&root, &app_url, false, pb).expect("upsert playbook");

        let disk_raw =
            fs::read_to_string(root.join("sites").join(format!("{}.json", host))).unwrap();
        assert!(!disk_raw.contains("DO_NOT_SAVE_FILTER_999"));

        // Password anchor must be rejected from playbook promotion.
        rec.record_step(
            "default",
            false,
            "browser_type",
            8,
            &app_url,
            &app_url,
            TargetAnchor::sanitized(
                Some("e3"),
                Some("textbox"),
                Some("Password"),
                Some("input[type=password]"),
            ),
            &json!({ "ref": "e3", "text": "PASS_999" }),
            &Ok("### Page\n\n### Receipt\nOK\n".to_string()),
            Vec::new(),
        );
        assert!(rec
            .promote_playbook_from_ring("default", TraceTab::default(), &app_url, false, "bad_pw", "Bad PW", 10)
            .is_err());

        // Guard stop does NOT penalize playbook; 2 consecutive real fails mark degraded=true.
        assert_eq!(
            record_playbook_outcome(&root, &app_url, false, "export_csv", false, true).unwrap(),
            None
        );
        let (ok1, fail1, deg1) =
            record_playbook_outcome(&root, &app_url, false, "export_csv", false, false)
                .unwrap()
                .unwrap();
        assert_eq!((ok1, fail1, deg1), (1, 1, false));
        let hint_mid =
            format_site_hint_line(&load_site_memory(&root, host).unwrap().unwrap()).unwrap();
        assert!(hint_mid.contains("export_csv("));

        let (ok2, fail2, deg2) =
            record_playbook_outcome(&root, &app_url, false, "export_csv", false, false)
                .unwrap()
                .unwrap();
        assert_eq!((ok2, fail2, deg2), (1, 2, true));
        let hint_deg =
            format_site_hint_line(&load_site_memory(&root, host).unwrap().unwrap()).unwrap();
        assert!(!hint_deg.contains("export_csv("));

        // Wait preset text conditions are route-scoped so /net-test never stalls /plain.
        let net_url = ["https:", "", host, "net-test"].join("/");
        record_site_wait_success(
            &root,
            &net_url,
            false,
            None,
            Some("NET_READY_OK"),
            None,
            &[],
        );
        let mem_wait = load_site_memory(&root, host).unwrap().unwrap();
        let w = mem_wait.wait.expect("wait preset");
        assert_eq!(w.path.as_deref(), Some("/net-test"));
        assert_eq!(w.wait_for_any_text, vec!["NET_READY_OK".to_string()]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn playbook_steps_stay_in_one_tab_even_at_identical_urls() {
        let root = temp_root("tab_playbook");
        let url = "https://tabs.example.test/report";
        let mut rec = TraceRecorder::new(root.clone());
        let mut a = rec.new_tab();
        let mut b = rec.new_tab();
        let click = |rec: &mut TraceRecorder, tab, label: &str| {
            rec.record_tab_step(
                "default", Some(tab), false, "browser_click", 5, url, url,
                TargetAnchor::sanitized(None, Some("button"), Some(label), None),
                &json!({}), &Ok("### Receipt\nOK\n".into()), Vec::new(),
            );
        };
        click(&mut rec, a, "More");
        click(&mut rec, b, "Details");
        rec.maybe_auto_promote_playbook("default", url, false, b, None);
        assert!(load_site_memory(&root, url).unwrap().is_none());

        click(&mut rec, a, "Export");
        rec.maybe_auto_promote_playbook("default", url, false, a, None);
        let mem = load_site_memory(&root, url).unwrap().unwrap();
        assert_eq!(mem.auto_candidates.len(), 1);
        let manual = rec.promote_playbook_from_ring(
            "default", a, url, false, "report", "Report", 2,
        ).unwrap();
        assert_eq!(manual.steps.len(), 2);
        let saved = serde_json::to_string(&manual).unwrap();
        assert!(saved.contains("More") && saved.contains("Export") && !saved.contains("Details"));
        let trace = serde_json::to_string(&rec.rings["default"]).unwrap();
        assert!(!trace.contains("tabId"));
        // Only a new visit in A can count this same batch a second time.
        b.begin_visit();
        let batch = Some((manual.steps.as_slice(), manual.params.as_slice()));
        assert!(rec.maybe_auto_promote_playbook("default", url, false, a, batch).is_none());
        a.begin_visit();
        assert!(rec.maybe_auto_promote_playbook("default", url, false, a, batch).is_some());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn auto_playbook_promotes_after_two_safe_visits_and_blocks_sensitive_destructive_ephemeral() {
        let root = temp_root("auto_playbook");
        let host = "auto.example.test";
        let report_url = ["https:", "", host, "w1", "report"].join("/");
        let mut rec = TraceRecorder::new(root.clone());

        let click_more = TargetAnchor::sanitized(Some("e1"), Some("button"), Some("More"), Some("#more-btn"));
        let click_export = TargetAnchor::sanitized(Some("e2"), Some("menuitem"), Some("Export CSV"), Some("#export-csv"));
        let ok_res = Ok("### Page\n\n### Receipt\nOK\n".to_string());

        let mut tab = TraceTab::default();
        // Visit 1: navigate -> snapshot -> click("More") -> click("Export CSV") -> candidate seen_count=1
        tab.begin_visit();
        rec.record_step("default", false, "browser_navigate", 10, "about:blank", &report_url, None, &json!({"url": report_url}), &ok_res, Vec::new());
        rec.record_step("default", false, "browser_snapshot", 5, &report_url, &report_url, None, &json!({}), &ok_res, Vec::new());
        rec.record_step("default", false, "browser_click", 5, &report_url, &report_url, click_more.clone(), &json!({"ref":"e1"}), &ok_res, Vec::new());
        assert_eq!(rec.maybe_auto_promote_playbook("default", &report_url, false, tab, None), None);
        rec.record_step("default", false, "browser_click", 5, &report_url, &report_url, click_export.clone(), &json!({"ref":"e2"}), &ok_res, Vec::new());
        assert_eq!(rec.maybe_auto_promote_playbook("default", &report_url, false, tab, None), None);

        let mem1 = load_site_memory(&root, host).unwrap().expect("site mem after visit 1");
        assert!(mem1.playbooks.is_empty());
        assert_eq!(mem1.auto_candidates.len(), 1);
        assert_eq!(mem1.auto_candidates[0].seen_count, 1);

        // Same nav epoch repeated call must NOT double-count into promotion.
        assert_eq!(rec.maybe_auto_promote_playbook("default", &report_url, false, tab, None), None);
        assert_eq!(load_site_memory(&root, host).unwrap().unwrap().auto_candidates[0].seen_count, 1);

        // Visit 2 (new nav epoch): promotes auto_<hash8> and surfaces in - Site Hint!
        tab.begin_visit();
        rec.record_step("default", false, "browser_navigate", 10, "about:blank", &report_url, None, &json!({"url": report_url}), &ok_res, Vec::new());
        rec.record_step("default", false, "browser_click", 5, &report_url, &report_url, click_more.clone(), &json!({"ref":"e1"}), &ok_res, Vec::new());
        rec.record_step("default", false, "browser_click", 5, &report_url, &report_url, click_export.clone(), &json!({"ref":"e2"}), &ok_res, Vec::new());
        let promoted_id = rec
            .maybe_auto_promote_playbook("default", &report_url, false, tab, None)
            .expect("promoted on visit 2");
        assert!(promoted_id.starts_with("auto_"));

        let mem2 = load_site_memory(&root, host).unwrap().unwrap();
        assert!(mem2.auto_candidates.is_empty());
        assert_eq!(mem2.playbooks.len(), 1);
        assert!(mem2.playbooks[0].auto_generated);
        assert_eq!(mem2.playbooks[0].id, promoted_id);
        assert!(format_site_hint_line(&mem2).unwrap().contains(&promoted_id));

        // Negative controls: destructive label ("Delete"), password anchor, and ephemeral=true NEVER record.
        let del_anchor = TargetAnchor::sanitized(Some("e9"), Some("button"), Some("Delete Account"), Some("#del-btn"));
        let pw_anchor = TargetAnchor::sanitized(Some("e8"), Some("textbox"), Some("Password"), Some("input[type=password]"));
        for _ in 0..2 {
            tab.begin_visit();
            rec.record_step("default", false, "browser_navigate", 5, "about:blank", &report_url, None, &json!({"url": report_url}), &ok_res, Vec::new());
            rec.record_step("default", false, "browser_click", 5, &report_url, &report_url, click_more.clone(), &json!({"ref":"e1"}), &ok_res, Vec::new());
            rec.record_step("default", false, "browser_click", 5, &report_url, &report_url, del_anchor.clone(), &json!({"ref":"e9"}), &ok_res, Vec::new());
            assert_eq!(rec.maybe_auto_promote_playbook("default", &report_url, false, tab, None), None);

            tab.begin_visit();
            rec.record_step("default", false, "browser_navigate", 5, "about:blank", &report_url, None, &json!({"url": report_url}), &ok_res, Vec::new());
            rec.record_step("default", false, "browser_click", 5, &report_url, &report_url, click_more.clone(), &json!({"ref":"e1"}), &ok_res, Vec::new());
            rec.record_step("default", false, "browser_type", 5, &report_url, &report_url, pw_anchor.clone(), &json!({"ref":"e8","text":"SECRET"}), &ok_res, Vec::new());
            assert_eq!(rec.maybe_auto_promote_playbook("default", &report_url, false, tab, None), None);
        }
        assert_eq!(load_site_memory(&root, host).unwrap().unwrap().playbooks.len(), 1);
        assert!(load_site_memory(&root, host).unwrap().unwrap().auto_candidates.is_empty());

        let ephem_url = "https://ghost.example.test/app";
        tab.begin_visit();
        assert_eq!(
            rec.maybe_auto_promote_playbook(
                "ghost",
                ephem_url,
                true,
                tab,
                Some((&mem2.playbooks[0].steps, &[]))
            ),
            None
        );
        assert!(load_site_memory(&root, "ghost.example.test").unwrap().is_none());

        // preferMainOnly learning & fallback degradation
        record_site_markdown_view(&root, &report_url, false, true, false);
        let mem_main = load_site_memory(&root, host).unwrap().unwrap();
        assert!(mem_main.habits.prefer_main_only);
        assert!(format_site_hint_line(&mem_main).unwrap().contains("preferMainOnly=true"));
        record_site_markdown_view(&root, &report_url, false, true, true);
        let mem_fb = load_site_memory(&root, host).unwrap().unwrap();
        assert!(!mem_fb.habits.prefer_main_only);

        // Preceding non-step tool (e.g. browser_evaluate) acts as sequence boundary,
        // NOT discarding valid trailing safe click pairs on the same route.
        let click_tab = TargetAnchor::sanitized(Some("e5"), Some("tab"), Some("Metrics"), Some("#tab-metrics"));
        let click_dl = TargetAnchor::sanitized(Some("e6"), Some("button"), Some("Download"), Some("#btn-dl"));
        let dash_url = "https://auto.example.test/dashboard";
        tab.begin_visit();
        rec.record_step("default", false, "browser_navigate", 8, "about:blank", dash_url, None, &json!({"url": dash_url}), &ok_res, Vec::new());
        rec.record_step("default", false, "browser_evaluate", 4, dash_url, dash_url, None, &json!({"function": "()=>1"}), &ok_res, Vec::new());
        rec.record_step("default", false, "browser_click", 4, dash_url, dash_url, click_tab.clone(), &json!({"ref": "e5"}), &ok_res, Vec::new());
        rec.record_step("default", false, "browser_click", 4, dash_url, dash_url, click_dl.clone(), &json!({"ref": "e6"}), &ok_res, Vec::new());
        assert_eq!(rec.maybe_auto_promote_playbook("default", dash_url, false, tab, None), None);
        tab.begin_visit();
        rec.record_step("default", false, "browser_navigate", 8, "about:blank", dash_url, None, &json!({"url": dash_url}), &ok_res, Vec::new());
        rec.record_step("default", false, "browser_evaluate", 4, dash_url, dash_url, None, &json!({"function": "()=>1"}), &ok_res, Vec::new());
        rec.record_step("default", false, "browser_click", 4, dash_url, dash_url, click_tab, &json!({"ref": "e5"}), &ok_res, Vec::new());
        rec.record_step("default", false, "browser_click", 4, dash_url, dash_url, click_dl, &json!({"ref": "e6"}), &ok_res, Vec::new());
        let promoted_after_eval = rec
            .maybe_auto_promote_playbook("default", dash_url, false, tab, None)
            .expect("trailing clicks after browser_evaluate must promote on visit 2");
        assert!(promoted_after_eval.starts_with("auto_"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn same_host_multi_route_wait_presets_coexist_and_route_matched_playbooks_rank_first() {
        let root = temp_root("multi_route_site_memory");
        let host = "console.arena.example.com";
        let orders_url = format!("https://{}/orders/list?tab=all", host);
        let refunds_url = format!("https://{}/refunds/list?tab=pending", host);
        let plain_url = format!("https://{}/plain", host);

        // 1. Learn distinct route-scoped wait presets on /orders/list and /refunds/list;
        //    second route MUST NOT wipe out first route's learned wait preset!
        record_site_wait_success(
            &root,
            &orders_url,
            false,
            Some("domcontentloaded"),
            Some("ORDERS_READY"),
            Some("LOADING_ORDERS"),
            &[],
        );
        record_site_wait_success(
            &root,
            &refunds_url,
            false,
            None,
            Some("REFUNDS_READY"),
            Some("LOADING_REFUNDS"),
            &[],
        );

        let mem = load_site_memory(&root, host).unwrap().unwrap();
        assert_eq!(mem.wait_presets.len(), 2);
        let w_orders = mem.wait_for_route(Some("/orders/list")).expect("orders wait");
        assert_eq!(w_orders.wait_for_any_text, vec!["ORDERS_READY".to_string()]);
        assert_eq!(w_orders.wait_for_text_gone, vec!["LOADING_ORDERS".to_string()]);
        assert!(mem.prefers_dom_content_loaded(Some("/orders/list")));

        let w_refunds = mem.wait_for_route(Some("/refunds/list")).expect("refunds wait");
        assert_eq!(w_refunds.wait_for_any_text, vec!["REFUNDS_READY".to_string()]);
        assert_eq!(w_refunds.wait_for_text_gone, vec!["LOADING_REFUNDS".to_string()]);

        // Unrelated route /plain must NOT inherit /orders/list or /refunds/list text conditions.
        assert!(mem.wait_for_route(Some("/plain")).is_none());

        // 2. Register 6 active playbooks across different routes on the same host.
        //    Without route affinity, playbooks #5 and #6 would be truncated by .take(4).
        let dummy_step = PlaybookStepTemplate {
            action: "click".to_string(),
            anchor: TargetAnchor::sanitized(None, Some("button"), Some("Export"), Some("#exp")),
            ..PlaybookStepTemplate::default()
        };
        for (pb_id, route_url) in [
            ("export_users", format!("https://{}/users/list", host)),
            ("export_invoices", format!("https://{}/billing/invoices", host)),
            ("rotate_webhook", format!("https://{}/settings/webhooks", host)),
            ("export_orders", orders_url.clone()),
            ("export_audit_logs", format!("https://{}/audit/logs", host)),
            ("export_refunds", refunds_url.clone()),
        ] {
            let pb = SitePlaybook {
                id: pb_id.to_string(),
                name: pb_id.replace('_', " "),
                route: None,
                params: Vec::new(),
                steps: vec![dummy_step.clone()],
                success_count: 2,
                fail_count: 0,
                updated_at_secs: now_unix_secs(),
                consecutive_fails: 0,
                degraded: false,
                auto_generated: false,
                wait_preset: None,
            };
            upsert_site_playbook(&root, &route_url, false, pb).expect("upsert");
        }

        let mem6 = load_site_memory(&root, host).unwrap().unwrap();
        assert_eq!(mem6.playbooks.len(), 6);

        // On /refunds/list, export_refunds (#6) MUST be promoted to the front of playbooks=[...]!
        let hint_refunds = format_site_hint_line_for_url(&mem6, Some(&refunds_url)).unwrap();
        assert!(
            hint_refunds.contains("playbooks=[export_refunds(2ok/0fail),"),
            "expected export_refunds first in: {}",
            hint_refunds
        );
        assert!(
            hint_refunds.contains("REFUNDS_READY"),
            "expected refunds wait preset in: {}",
            hint_refunds
        );
        assert!(!hint_refunds.contains("ORDERS_READY"));

        // On /orders/list, export_orders (#4) MUST be promoted to the front with ORDERS_READY wait!
        let hint_orders = format_site_hint_line_for_url(&mem6, Some(&orders_url)).unwrap();
        assert!(
            hint_orders.contains("playbooks=[export_orders(2ok/0fail),"),
            "expected export_orders first in: {}",
            hint_orders
        );
        assert!(hint_orders.contains("ORDERS_READY"));

        // On /plain, no unrelated route wait condition leaks into the hint line.
        let hint_plain = format_site_hint_line_for_url(&mem6, Some(&plain_url)).unwrap();
        assert!(!hint_plain.contains("wait={"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn route_scoped_needs_layout_promotes_after_two_hits_and_is_backwards_compatible() {
        let root = std::env::temp_dir().join(format!(
            "sessfork_layout_route_memory_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("mkdir temp root");
        let host = "social.example.test";
        let profile_url = format!("https://{}/wasabi1029", host);
        let compose_url = format!("https://{}/compose/post", host);

        // Backwards compatibility: legacy SiteMemory JSON without `layoutRoutes` deserializes cleanly.
        let legacy_json = json!({
            "schemaVersion": 1,
            "host": host,
            "updatedAtSecs": 100,
            "habits": { "visitCount": 3 }
        });
        let legacy_mem: SiteMemory =
            serde_json::from_value(legacy_json).expect("legacy SiteMemory deserialization");
        assert!(legacy_mem.layout_routes.is_empty());
        assert!(!legacy_mem.route_needs_layout(Some("/wasabi1029")));

        // Ephemeral mode never persists to disk.
        assert!(!record_site_layout_blind_hit(&root, &profile_url, true));
        assert!(load_site_memory(&root, host).unwrap().is_none());

        // First hit records blind_hits=1 without promoting needsLayout=true (prevents one-off false positives).
        assert!(!record_site_layout_blind_hit(&root, &profile_url, false));
        let mem1 = load_site_memory(&root, host).unwrap().expect("mem1");
        assert_eq!(mem1.layout_routes.len(), 1);
        assert_eq!(mem1.layout_routes[0].blind_hits, 1);
        assert!(!mem1.layout_routes[0].needs_layout);
        assert!(!mem1.route_needs_layout(Some("/wasabi1029")));
        if let Some(h1) = format_site_hint_line_for_url(&mem1, Some(&profile_url)) {
            assert!(!h1.contains("needsLayout=true"));
        }

        // Second hit on the same normalized path promotes needsLayout=true only for that route.
        assert!(record_site_layout_blind_hit(&root, &profile_url, false));
        let mem2 = load_site_memory(&root, host).unwrap().expect("mem2");
        assert!(mem2.route_needs_layout(Some("/wasabi1029")));
        assert!(!mem2.route_needs_layout(Some("/compose/post")));
        let hint_profile =
            format_site_hint_line_for_url(&mem2, Some(&profile_url)).expect("profile hint");
        assert!(
            hint_profile.contains("needsLayout=true"),
            "expected needsLayout=true on promoted path: {}",
            hint_profile
        );
        if let Some(hint_compose) = format_site_hint_line_for_url(&mem2, Some(&compose_url)) {
            assert!(
                !hint_compose.contains("needsLayout=true"),
                "unrelated route must not inherit needsLayout=true: {}",
                hint_compose
            );
        }

        let _ = fs::remove_dir_all(&root);
    }
}
