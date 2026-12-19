use crate::ax::{
    ax_nodes_contain_iframe, compute_snapshot_diff, find_in_ax_tree,
    format_ax_subtree_with_options, format_ax_tree_with_options, format_snapshot_diff,
    merge_iframe_ax_nodes, resolve_ax_target_backend_id, AxFindQuery, AxSnapshot, CachedAxTree,
    ChildFrameAxAttachment, ChildFrameAxKind, RefRegistry, SnapshotEntry, SnapshotOptions,
    SubtreeSnapshotError,
};
use crate::cdp::{
    format_dialog_opened_error, ActiveJsDialog, AxDeltaDrain, CdpPipeClient, DiscoveredPageTarget,
    NavProbeOutcome, WebMcpInvokeWait, WebMcpResponseWait,
};
use crate::downloads::{ensure_downloads_incoming_dir, finalize_incoming_download};
use crate::forms::{
    batch_fill_form_function_decl, build_batch_fill_evaluate_expression,
    build_find_control_by_label_expression, build_inspect_forms_expression,
    build_post_fill_check_expression, build_submit_form_expression, contains_dangerous_html,
    extract_json_pointer, extract_markdown_section, format_fill_receipt,
    format_fill_receipt_with_uploads, format_inspect_forms_response, parse_form_fill_fields,
    parse_handoff_uploads, single_field_fill_function_decl, unique_selector_for_object_js,
    FormFieldMode, FormFillField, HandoffUploadSpec, ResolvedFormField, MAX_FORM_FILL_FIELDS,
};
use crate::guard::{
    build_click_function_decl, build_dirty_dom_collect_js_for_origin,
    build_form_submit_guard_check_js, build_fused_batch_runner_decl, build_guard_arm_js,
    build_guard_disarm_js, build_guard_drain_js, build_press_key_precheck_js,
    build_runtime_fence_init_js, build_trusted_click_prep_decl, build_type_function_decl,
    build_untrusted_free_trusted_click_prep_decl, format_guard_receipt, generate_guard_token,
    guard_eval_isolated_init_js, is_activation_key, parse_guard_intercept_value,
    sanitize_guard_text, ActionBlock, GuardIntercept, GUARD_DEFAULT_WINDOW_MS,
    GUARD_EVAL_ISOLATED_WORLD_NAME,
};
use crate::handoff::{
    collect_handoff_state, find_headed_browser_binary, launch_handoff_window, parse_allow_domains,
    raw_cdp_cookie_unfiltered, sanitize_reason, sanitize_url_for_receipt,
    validate_http_handoff_url, ActiveHandoff, HandoffLaunchRequest, HANDOFF_START_COOLDOWN,
};
use crate::launcher::{launch_profile_session, LaunchedSession};
use crate::markdown::{
    build_markdown_extract_expression, build_site_markdown_expression, format_markdown_response,
    pending_markdown, truncate_chars,
    MarkdownPage, ReadStatus,
};
use crate::native_host::{
    default_home_dir, host_matches_domain, load_existing_state_strict, origin_host,
    save_state_and_mirror, StateLockGuard,
};
use crate::network::{
    detect_login_wall, format_batch_failure, format_shape_lines, infer_json_shape,
    is_obviously_binary_mime, is_static_resource, parse_network_handle_seq, redact_text,
    sanitize_inline, select_network_entries_for_display, shell_quote_if_needed, shell_single_quote,
    suggest_cli_projection, url_looks_like_readonly_query_post, CliProjectionHint, ShapeOptions,
    MAX_NETWORK_BODY_BYTES, MAX_NETWORK_TOTAL_BUFFER_BYTES,
};
use crate::profile::{
    load_named_profile, profile_hot_reload_mirror_path, EmulationMode, GeoCoords, LoadedProfile,
};
use crate::proxy::{extract_country_from_preflight_body, ProxySpec, DEFAULT_PROXY_PROBE_TIMEOUT};
use crate::storage::{
    build_origin_script_index_incremental, build_single_origin_local_storage_script,
    compute_cookies_fingerprint, cookies_to_cdp_params_with_stats, file_mtime_fingerprint,
    load_storage_state_file, normalize_origin, read_form_value_file, validate_allowed_path,
    validate_upload_path, ContentFingerprint128, OriginScriptIndex, OriginState, StorageState,
};
use crate::table::{build_extract_table_expression, format_extract_table_response};
#[cfg(test)]
use crate::trace::DEFAULT_TRACE_RING_STEPS;
use crate::trace::{
    anchor_looks_sensitive, clear_site_memory, delete_site_playbook, format_site_hint_line_for_url,
    load_site_memory, looks_like_secret_or_pii, parse_role_and_name_from_ax_key,
    record_combobox_alias, record_playbook_outcome, record_site_captcha,
    record_site_interaction_quirks, record_site_layout_blind_hit, record_site_markdown_view,
    record_site_navigation, record_site_wait_success, remove_combobox_alias, resolve_sessfork_root,
    sanitize_habit_path,
    sanitize_site_token, update_site_memory, upsert_site_playbook, validate_param_key,
    validate_playbook_id, validate_site_host, KnownCaptcha, PlaybookStepTemplate, SitePlaybook,
    SiteWaitPreset, TargetAnchor, TraceAction, TraceRecorder, TraceTab,
};
use crate::webmcp::{format_invocation_outcome, format_tool_catalog, select_tool, FrameOriginInfo};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

const DEFAULT_CDP_TIMEOUT: Duration = Duration::from_secs(20);
const DEFAULT_LOAD_TIMEOUT: Duration = Duration::from_secs(15);
const SPA_HYDRATION_SETTLE_TIMEOUT: Duration = Duration::from_millis(2500);
const NAV_START_PROBE_WINDOW: Duration = Duration::from_millis(20);
const NO_OP_RECHECK_DELAY: Duration = Duration::from_millis(150);
const NO_OP_IDLE_RECHECK_DELAY: Duration = Duration::from_millis(35);
const NO_OP_NETWORK_RECHECK_DELAY: Duration = Duration::from_millis(1_200);
const WAIT_TIMEOUT_PREVIEW_TIMEOUT: Duration = Duration::from_millis(1_500);
const WAIT_TIMEOUT_PREVIEW_MAX_CHARS: usize = 280;
const DEFAULT_MAX_SNAPSHOT_CHARS: usize = 32_000;
const ISOLATED_WORLD_NAME: &str = "__sessfork_ls_isolated";
const EVAL_ISOLATED_WORLD_NAME: &str = "__sessfork_eval_isolated";
pub const MAX_BATCH_STEPS: usize = 12;
const MAX_BATCH_STEP_WAIT_SECS: f64 = 10.0;
const MAX_BATCH_TOTAL_WAIT_SECS: f64 = 15.0;
const DEFAULT_BATCH_TEXT_WAIT_SECS: f64 = 5.0;
const MAX_BATCH_WALL_TIMEOUT: Duration = Duration::from_secs(25);
const TRUSTED_CLICK_HOVER_DELAY: Duration = Duration::from_millis(40);
pub const MAX_UPLOAD_FILES: usize = 20;
pub const MAX_SCOUT_URLS: usize = 8;
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 300;
pub const MAX_IDLE_TIMEOUT_SECS: u64 = 86_400;

// Read-only rechecks on the current document. No navigation, clicks or request replay.
// Some engines emit no mutation events, so back off to a bounded periodic check.
fn settle_markdown(
    cdp: &CdpPipeClient,
    sid: &str,
    deadline: Instant,
    path: &str,
    mut evaluate: impl FnMut() -> Result<Value, String>,
) -> Result<Value, String> {
    let deadline = deadline.min(Instant::now() + SPA_HYDRATION_SETTLE_TIMEOUT);
    let nav_seq = cdp.current_nav_start_seq(sid);
    let mut result = evaluate()?;
    if !result.pointer(path).is_some_and(pending_markdown) {
        return Ok(result);
    }
    let mut delay = Duration::from_millis(35);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let seq = cdp.current_mutation_seq(sid);
        let started = Instant::now();
        if cdp.wait_for_mutation_advance(sid, seq, delay.min(remaining)) {
            // Coalesce rapid mutations instead of repeatedly rendering the entire DOM.
            thread::sleep(
                Duration::from_millis(20)
                    .saturating_sub(started.elapsed())
                    .min(remaining),
            );
        }
        if cdp.is_closed() || cdp.current_nav_start_seq(sid) != nav_seq {
            return Err(
                "Page changed while waiting for Markdown; read the current page again".into(),
            );
        }
        result = evaluate()?;
        if !result.pointer(path).is_some_and(pending_markdown) {
            break;
        }
        delay = (delay * 2).min(Duration::from_millis(180));
    }
    Ok(result)
}

fn navigation_error(message: &str) -> String {
    let lower = message.to_ascii_lowercase();
    let kind = if lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("timed_out")
    {
        "TIMEOUT"
    } else if lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| matches!(word, "tls" | "ssl"))
        || lower.contains("certificate")
        || lower.contains("err_cert_")
    {
        "TLS_ERROR"
    } else if lower.contains("dns") || lower.contains("name_not_resolved") {
        "DNS_ERROR"
    } else if lower.contains("net::err_")
        || lower.contains("network error")
        || lower.contains("connection refused")
    {
        "NETWORK_ERROR"
    } else {
        "NAVIGATION_ERROR"
    };
    format!("[{kind}] Navigation failed: {}", redact_text(message, 400))
}

// Only attribute an observed HTTP failure to the landed document. Failed assets
// or an unrelated iframe must not invalidate an otherwise usable article.
fn markdown_http_error(
    cdp: &CdpPipeClient,
    sid: &str,
    since: u64,
    landed: &str,
) -> Option<(ReadStatus, String)> {
    let url = crate::network::redact_url(landed.split('#').next()?);
    let code = cdp
        .network_entries_since(sid, since)
        .into_iter()
        .rev()
        .find(|e| e.resource_type == "Document" && e.url.split('#').next() == Some(url.as_str()))?
        .status
        .filter(|code| *code >= 400)?;
    let status = ReadStatus::HttpError;
    Some((
        status,
        format!(
            "- Read Status: {}\n- HTTP Status: {code}\n\n### Markdown\n",
            status.label()
        ),
    ))
}

/// Parse `--idle-timeout-secs` / `SESSFORK_MOLI_IDLE_TIMEOUT_SECS` (`0` disables idle reaping;
/// `1..=86400` sets the inactivity window). Fails closed on empty, negative, or oversized values.
pub fn parse_idle_timeout_secs(raw: &str) -> Result<Option<Duration>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("idle timeout must not be empty (use 0 to disable, or 1..=86400)".to_string());
    }
    let secs: u64 = trimmed.parse().map_err(|_| {
        format!(
            "invalid idle timeout '{}': expected an integer in 0..={}",
            trimmed, MAX_IDLE_TIMEOUT_SECS
        )
    })?;
    if secs == 0 {
        return Ok(None);
    }
    if secs > MAX_IDLE_TIMEOUT_SECS {
        return Err(format!(
            "idle timeout {} exceeds maximum {} seconds (24h)",
            secs, MAX_IDLE_TIMEOUT_SECS
        ));
    }
    Ok(Some(Duration::from_secs(secs)))
}

/// Parse and validate `browser_file_upload` path list upfront (Parse, don't validate).
pub fn parse_upload_paths(paths_val: &Value) -> Result<Vec<PathBuf>, String> {
    let Some(arr) = paths_val.as_array() else {
        return Err("Parameter 'paths' must be a JSON array of file paths".to_string());
    };
    if arr.len() > MAX_UPLOAD_FILES {
        return Err(format!(
            "Parameter 'paths' accepts at most {} files per upload (got {})",
            MAX_UPLOAD_FILES,
            arr.len()
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let Some(raw) = item.as_str() else {
            return Err(format!("Upload path at index {} must be a string", idx));
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            return Err(format!(
                "Upload path at index {} must be a non-empty path without NUL bytes",
                idx
            ));
        }
        out.push(PathBuf::from(trimmed));
    }
    Ok(out)
}

/// Compute the 4-corner centroid of a CDP `DOM.getBoxModel` quad (`[x1, y1, ..., x4, y4]`).
/// Averaging all four corners preserves accuracy under CSS `transform: rotate(...)` / `skew(...)`.
/// Fails closed on degenerate, zero-area, non-finite, or negative (off-screen) quads.
pub fn compute_quad_center(quad: &[f64]) -> Result<(f64, f64), String> {
    if quad.len() != 8 {
        return Err(format!(
            "Invalid DOM box-model quad length {} (expected 8 coordinates)",
            quad.len()
        ));
    }
    if !quad.iter().all(|v| v.is_finite()) {
        return Err("DOM box-model quad contains non-finite coordinates".to_string());
    }
    let xs = [quad[0], quad[2], quad[4], quad[6]];
    let ys = [quad[1], quad[3], quad[5], quad[7]];
    let min_x = xs.into_iter().fold(f64::INFINITY, f64::min);
    let max_x = xs.into_iter().fold(f64::NEG_INFINITY, f64::max);
    let min_y = ys.into_iter().fold(f64::INFINITY, f64::min);
    let max_y = ys.into_iter().fold(f64::NEG_INFINITY, f64::max);
    if (max_x - min_x) < 0.5 || (max_y - min_y) < 0.5 {
        return Err(
            "Target element has zero or collapsed bounding box (hidden or not laid out)"
                .to_string(),
        );
    }
    let cx = (xs[0] + xs[1] + xs[2] + xs[3]) / 4.0;
    let cy = (ys[0] + ys[1] + ys[2] + ys[3]) / 4.0;
    if cx < 0.0 || cy < 0.0 {
        return Err(format!(
            "Target element center ({:.1}, {:.1}) is outside the visible viewport",
            cx, cy
        ));
    }
    Ok((cx, cy))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavigationWaitUntil {
    Load,
    DomContentLoaded,
}

impl NavigationWaitUntil {
    pub fn parse(raw: Option<&str>, default_val: Self) -> Result<Self, String> {
        let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(default_val);
        };
        match s.to_ascii_lowercase().as_str() {
            "load" => Ok(Self::Load),
            "domcontentloaded" | "dom" => Ok(Self::DomContentLoaded),
            other => Err(format!(
                "Unsupported waitUntil '{}' (allowed: load, domcontentloaded)",
                other
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavigateExtractMode {
    None,
    Markdown,
    Forms,
    Table,
}

impl NavigateExtractMode {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self::None);
        };
        match s.to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "markdown" | "md" => Ok(Self::Markdown),
            "forms" | "form" => Ok(Self::Forms),
            "table" | "tables" => Ok(Self::Table),
            other => Err(format!(
                "Unsupported extract '{}' (allowed: markdown, forms, table)",
                other
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct NavigateCallOptions {
    pub include_snapshot: bool,
    pub max_chars: usize,
    pub compact: Option<bool>,
    pub scope_modal: Option<bool>,
    pub include_chrome: Option<bool>,
    pub wait_until: NavigationWaitUntil,
    pub wait_until_explicit: bool,
    pub use_site_hints: bool,
    pub new_tab: bool,
    pub explicit_tab_id: bool,
    pub timeout_ms: u64,
    pub wait_for_text: Option<String>,
    pub wait_for_text_gone: Option<String>,
    pub wait_for_any_text: Vec<String>,
    pub wait_timeout_secs: f64,
    pub extract: NavigateExtractMode,
}

impl Default for NavigateCallOptions {
    fn default() -> Self {
        Self {
            include_snapshot: true,
            max_chars: DEFAULT_MAX_SNAPSHOT_CHARS,
            compact: None,
            scope_modal: None,
            include_chrome: None,
            wait_until: NavigationWaitUntil::Load,
            wait_until_explicit: false,
            use_site_hints: true,
            new_tab: false,
            explicit_tab_id: false,
            timeout_ms: 20_000,
            wait_for_text: None,
            wait_for_text_gone: None,
            wait_for_any_text: Vec::new(),
            wait_timeout_secs: 10.0,
            extract: NavigateExtractMode::None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SavePlaybookSpec {
    pub id: String,
    pub name: String,
    pub param_keys_by_index: HashMap<usize, String>,
    pub ordered_param_keys: Vec<String>,
}

pub fn parse_save_playbook_spec(raw: &Value) -> Result<SavePlaybookSpec, String> {
    let Some(obj) = raw.as_object() else {
        return Err(
            "Parameter 'savePlaybook' must be a JSON object { id, name, paramKeys? }".to_string(),
        );
    };
    let raw_id = obj
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| "savePlaybook requires string 'id'".to_string())?;
    let id = validate_playbook_id(raw_id)?;
    let raw_name = obj.get("name").and_then(Value::as_str).unwrap_or(&id);
    let name = sanitize_site_token(raw_name, 64)
        .ok_or_else(|| "savePlaybook 'name' must be non-empty".to_string())?;
    if looks_like_secret_or_pii(&name) {
        return Err("savePlaybook 'name' must not contain secrets or PII".to_string());
    }
    let mut param_keys_by_index = HashMap::new();
    let mut ordered_param_keys = Vec::new();
    match obj.get("paramKeys") {
        None | Some(Value::Null) => {}
        Some(Value::Array(arr)) => {
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    "savePlaybook 'paramKeys' entries must be strings".to_string()
                })?;
                ordered_param_keys.push(validate_param_key(s)?);
            }
        }
        Some(Value::Object(map)) => {
            for (k, v) in map {
                let idx: usize = k.parse().map_err(|_| {
                    format!("savePlaybook.paramKeys object keys must be 0-based step indices (got '{}')", k)
                })?;
                let pkey = v
                    .as_str()
                    .ok_or_else(|| "savePlaybook.paramKeys values must be strings".to_string())?;
                param_keys_by_index.insert(idx, validate_param_key(pkey)?);
            }
        }
        Some(_) => {
            return Err(
                "savePlaybook 'paramKeys' must be an array of parameter names or index map"
                    .to_string(),
            );
        }
    }
    Ok(SavePlaybookSpec {
        id,
        name,
        param_keys_by_index,
        ordered_param_keys,
    })
}

pub fn parse_batch_params(raw: Option<&Value>) -> Result<HashMap<String, String>, String> {
    let mut out = HashMap::new();
    let Some(val) = raw.filter(|v| !v.is_null()) else {
        return Ok(out);
    };
    let Some(obj) = val.as_object() else {
        return Err("Parameter 'params' must be a JSON object".to_string());
    };
    for (k, v) in obj {
        let key = validate_param_key(k)?;
        let s = match v {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            _ => {
                return Err(format!(
                    "Playbook param '{}' must be a string, number, or boolean",
                    key
                ));
            }
        };
        out.insert(key, s);
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScoutExtractMode {
    Forms,
    Markdown,
    Summary,
}

impl ScoutExtractMode {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self::Forms);
        };
        match s.to_ascii_lowercase().as_str() {
            "forms" | "form" => Ok(Self::Forms),
            "markdown" | "md" => Ok(Self::Markdown),
            "summary" => Ok(Self::Summary),
            other => Err(format!(
                "Unsupported scout extract '{}' (allowed: forms, markdown, summary)",
                other
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScoutCallOptions {
    pub urls: Vec<String>,
    pub timeout_ms: u64,
    pub wait_until: NavigationWaitUntil,
    pub extract: ScoutExtractMode,
    pub max_chars_per_url: usize,
    pub isolated_context: Option<String>,
}

pub fn parse_scout_options(args: &Value) -> Result<ScoutCallOptions, String> {
    if args.get("proxy").is_some()
        || args.get("proxyServer").is_some()
        || args.get("proxyBypassList").is_some()
    {
        return Err(
            "Direct proxy parameters are disabled in MCP tools to prevent proxy-exfiltration attacks"
                .to_string(),
        );
    }
    let Some(arr) = args.get("urls").and_then(|v| v.as_array()) else {
        return Err("Missing required non-empty array parameter 'urls'".to_string());
    };
    if arr.is_empty() {
        return Err("Parameter 'urls' must be a non-empty array of http(s):// URLs".to_string());
    }
    if arr.len() > MAX_SCOUT_URLS {
        return Err(format!(
            "Parameter 'urls' accepts at most {} URLs per scout call (got {})",
            MAX_SCOUT_URLS,
            arr.len()
        ));
    }
    let mut urls = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let Some(raw) = item.as_str() else {
            return Err(format!("urls[{}] must be a string", idx));
        };
        let trimmed = raw.trim();
        if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
            return Err(format!(
                "Blocked URL '{}' at urls[{}]: only http:// and https:// are permitted",
                trimmed, idx
            ));
        }
        urls.push(trimmed.to_string());
    }
    let timeout_ms = args
        .get("timeoutMs")
        .and_then(|v| v.as_u64())
        .map(|v| v.clamp(1_000, 25_000))
        .unwrap_or(8_000);
    let wait_until = NavigationWaitUntil::parse(
        args.get("waitUntil").and_then(|v| v.as_str()),
        NavigationWaitUntil::DomContentLoaded,
    )?;
    let extract = ScoutExtractMode::parse(args.get("extract").and_then(|v| v.as_str()))?;
    let max_chars_per_url = args
        .get("maxCharsPerUrl")
        .and_then(|v| v.as_u64())
        .map(|v| v.clamp(500, 16_000) as usize)
        .unwrap_or(3_000);
    let isolated_context = args
        .get("isolatedContext")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    Ok(ScoutCallOptions {
        urls,
        timeout_ms,
        wait_until,
        extract,
        max_chars_per_url,
        isolated_context,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchTarget {
    pub ref_id: Option<String>,
    pub selector: Option<String>,
    pub role: Option<String>,
    pub text: Option<String>,
    pub nth: usize,
}

impl BatchTarget {
    fn parse(
        obj: &serde_json::Map<String, Value>,
        step_no: usize,
        action_name: &str,
    ) -> Result<Self, String> {
        let ref_id = obj
            .get("ref")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let selector = obj
            .get("selector")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let role = obj
            .get("role")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let text = obj
            .get("targetText")
            .or_else(|| {
                if action_name != "type" {
                    obj.get("text")
                } else {
                    None
                }
            })
            .or_else(|| obj.get("name"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let nth = match obj.get("nth") {
            None | Some(Value::Null) => 0,
            Some(v) => {
                let Some(n) = v.as_u64() else {
                    return Err(format!(
                        "Batch step {} ('{}') 'nth' must be a non-negative integer",
                        step_no, action_name
                    ));
                };
                n.min(50) as usize
            }
        };
        if ref_id.is_none() && selector.is_none() && role.is_none() && text.is_none() {
            return Err(format!(
                "Batch step {} ('{}') requires 'ref', 'selector', 'role', or 'text'/'name'",
                step_no, action_name
            ));
        }
        Ok(Self {
            ref_id,
            selector,
            role,
            text,
            nth,
        })
    }

    pub fn display_label(&self) -> String {
        if let Some(ref r) = self.ref_id {
            return r.clone();
        }
        if let Some(ref s) = self.selector {
            return s.clone();
        }
        match (&self.role, &self.text, self.nth) {
            (Some(r), Some(t), 0) => format!("{}:\"{}\"", r, t),
            (Some(r), Some(t), n) => format!("{}:\"{}\"[{}]", r, t, n),
            (Some(r), None, 0) => r.clone(),
            (Some(r), None, n) => format!("{}[{}]", r, n),
            (None, Some(t), 0) => format!("\"{}\"", t),
            (None, Some(t), n) => format!("\"{}\"[{}]", t, n),
            (None, None, _) => "target".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum BatchStep {
    Click {
        target: BatchTarget,
        allow_navigation: bool,
    },
    Type {
        target: BatchTarget,
        text: String,
        clear: bool,
        submit: bool,
        allow_navigation: bool,
    },
    Select {
        target: BatchTarget,
        value: Option<String>,
        option_label: Option<String>,
    },
    Check {
        target: BatchTarget,
        checked: bool,
    },
    PressKey {
        key: String,
        allow_navigation: bool,
    },
    WaitFor {
        text: Option<String>,
        text_gone: Option<String>,
        any_text: Vec<String>,
        download: bool,
        seconds: Option<f64>,
    },
}

/// Parse and strictly validate all `browser_batch` steps upfront (Parse, don't validate).
/// Rejects disallowed actions, resource-amplification budgets, and mid-batch submissions
/// before starting the browser or causing any side effects.
pub fn parse_batch_steps(steps_val: &Value) -> Result<Vec<BatchStep>, String> {
    let Some(arr) = steps_val.as_array() else {
        return Err("Parameter 'steps' must be a non-empty JSON array".to_string());
    };
    if arr.is_empty() {
        return Err("Parameter 'steps' must be a non-empty JSON array".to_string());
    }
    if arr.len() > MAX_BATCH_STEPS {
        return Err(format!(
            "Parameter 'steps' accepts at most {} steps per batch (got {})",
            MAX_BATCH_STEPS,
            arr.len()
        ));
    }

    let mut out = Vec::with_capacity(arr.len());
    let mut total_wait_secs = 0.0_f64;

    for (idx, item) in arr.iter().enumerate() {
        let step_no = idx + 1;
        let Some(obj) = item.as_object() else {
            return Err(format!("Batch step {} must be a JSON object", step_no));
        };
        let action = obj
            .get("action")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        match action {
            "click" => {
                let target = BatchTarget::parse(obj, step_no, "click")?;
                let allow_navigation = obj
                    .get("allowNavigation")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                out.push(BatchStep::Click {
                    target,
                    allow_navigation,
                });
            }
            "type" => {
                let target = BatchTarget::parse(obj, step_no, "type")?;
                let Some(text) = obj.get("text").and_then(|v| v.as_str()) else {
                    return Err(format!(
                        "Batch step {} ('type') requires string 'text'",
                        step_no
                    ));
                };
                let clear = obj.get("clear").and_then(|v| v.as_bool()).unwrap_or(true);
                let submit = obj.get("submit").and_then(|v| v.as_bool()).unwrap_or(false);
                let allow_mid_submit = obj
                    .get("allowMidSubmit")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let allow_navigation = obj
                    .get("allowNavigation")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if submit && !allow_mid_submit && idx + 1 < arr.len() {
                    return Err(format!(
                        "Batch step {} ('type'): submit=true is only allowed on the final batch step (unless allowMidSubmit=true is explicitly set)",
                        step_no
                    ));
                }
                out.push(BatchStep::Type {
                    target,
                    text: text.to_string(),
                    clear,
                    submit,
                    allow_navigation,
                });
            }
            "select" => {
                let target = BatchTarget::parse(obj, step_no, "select")?;
                let value = obj
                    .get("value")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string);
                let option_label = obj
                    .get("optionLabel")
                    .or_else(|| obj.get("label"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                if value.is_none() && option_label.is_none() {
                    return Err(format!(
                        "Batch step {} ('select') requires 'value' or 'optionLabel'",
                        step_no
                    ));
                }
                out.push(BatchStep::Select {
                    target,
                    value,
                    option_label,
                });
            }
            "check" => {
                let target = BatchTarget::parse(obj, step_no, "check")?;
                let checked = obj.get("checked").and_then(|v| v.as_bool()).unwrap_or(true);
                out.push(BatchStep::Check { target, checked });
            }
            "press_key" => {
                let key = obj
                    .get("key")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        format!(
                            "Batch step {} ('press_key') requires non-empty 'key'",
                            step_no
                        )
                    })?;
                let allow_navigation = obj
                    .get("allowNavigation")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                out.push(BatchStep::PressKey {
                    key: key.to_string(),
                    allow_navigation,
                });
            }
            "wait_for" => {
                let text = obj
                    .get("text")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                let text_gone = obj
                    .get("textGone")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                let any_text: Vec<String> = obj
                    .get("anyText")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToString::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                let seconds = match obj.get("time") {
                    None | Some(Value::Null) => None,
                    Some(v) => {
                        let Some(sec) = v.as_f64() else {
                            return Err(format!(
                                "Batch step {} ('wait_for') 'time' must be a finite non-negative number",
                                step_no
                            ));
                        };
                        if !sec.is_finite() || sec < 0.0 {
                            return Err(format!(
                                "Batch step {} ('wait_for') 'time' must be a finite non-negative number",
                                step_no
                            ));
                        }
                        if sec > MAX_BATCH_STEP_WAIT_SECS {
                            return Err(format!(
                                "Batch step {} ('wait_for') 'time' ({:.1}s) exceeds per-step cap of {:.0}s",
                                step_no, sec, MAX_BATCH_STEP_WAIT_SECS
                            ));
                        }
                        Some(sec)
                    }
                };
                let download = obj
                    .get("download")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if text.is_none()
                    && text_gone.is_none()
                    && any_text.is_empty()
                    && !download
                    && seconds.is_none()
                {
                    return Err(format!(
                        "Batch step {} ('wait_for') requires 'text', 'textGone', 'anyText', 'download', or 'time'",
                        step_no
                    ));
                }
                let step_budget = seconds.unwrap_or(DEFAULT_BATCH_TEXT_WAIT_SECS);
                total_wait_secs += step_budget;
                if total_wait_secs > MAX_BATCH_TOTAL_WAIT_SECS + f64::EPSILON {
                    return Err(format!(
                        "Batch total wait budget ({:.1}s) exceeds cap of {:.0}s",
                        total_wait_secs, MAX_BATCH_TOTAL_WAIT_SECS
                    ));
                }
                out.push(BatchStep::WaitFor {
                    text,
                    text_gone,
                    any_text,
                    download,
                    seconds,
                });
            }
            other => {
                return Err(format!(
                    "Unsupported batch action '{}' at step {} (allowed: click, type, select, check, press_key, wait_for)",
                    other, step_no
                ));
            }
        }
    }
    Ok(out)
}

/// Strip query strings, fragments, and embedded URL userinfo before returning
/// frame URLs to callers (defense-in-depth against OAuth/session query token leakage).
/// frame URLs to the model (prevents leaking OAuth codes/tokens/state).
pub fn sanitize_frame_url_for_display(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed == "about:blank" {
        return "about:blank".to_string();
    }
    let scheme_prefix = if trimmed.starts_with("https://") {
        "https://"
    } else if trimmed.starts_with("http://") {
        "http://"
    } else {
        let scheme = trimmed.split_once(':').map(|(s, _)| s).unwrap_or("unknown");
        return format!("{}:[redacted]", scheme);
    };

    let rest = &trimmed[scheme_prefix.len()..];
    let without_frag = rest.split_once('#').map(|(a, _)| a).unwrap_or(rest);
    let without_query = without_frag
        .split_once('?')
        .map(|(a, _)| a)
        .unwrap_or(without_frag);
    let (authority, path) = match without_query.find('/') {
        Some(idx) => (&without_query[..idx], &without_query[idx..]),
        None => (without_query, ""),
    };
    let clean_authority = match authority.rsplit_once('@') {
        Some((_, host_port)) => host_port,
        None => authority,
    };
    format!("{}{}{}", scheme_prefix, clean_authority, path)
}

/// Validate `expectedOrigin` before launching/querying the browser (fail-closed).
pub fn validate_expected_origin(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return Err(
            "Parameter 'expectedOrigin' must be an exact http:// or https:// origin".to_string(),
        );
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or("");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(
            "Parameter 'expectedOrigin' must be a plain origin without userinfo".to_string(),
        );
    }
    let normalized = normalize_origin(trimmed);
    if normalized.is_empty() {
        return Err(
            "Parameter 'expectedOrigin' must be an exact http:// or https:// origin".to_string(),
        );
    }
    Ok(normalized)
}

pub(crate) fn build_guarded_frame_eval_expression(
    expr: &str,
    expected_origin: &str,
) -> Result<String, String> {
    let norm = validate_expected_origin(expected_origin)?;
    let expected_json = serde_json::to_string(&norm)
        .map_err(|e| format!("Failed to encode expectedOrigin: {e}"))?;
    Ok(format!(
        "(() => {{ if (typeof window !== 'undefined' && window.origin === 'null') {{ throw new Error('Blocked opaque sandboxed frame origin'); }} const __exp = {expected}; if (typeof location !== 'undefined' && location.origin && location.origin.toLowerCase() !== __exp) {{ throw new Error('Blocked frame evaluation: frame origin changed before execution'); }} return {inner}; }})()",
        expected = expected_json,
        inner = expr,
    ))
}

/// Authorize `browser_evaluate` against a specific `frameId` using browser-authoritative
/// `Page.getFrameTree` metadata. Same-origin frames are allowed by default; cross-origin
/// frames fail closed unless both `allowCrossOrigin=true` and an exact `expectedOrigin`
/// match are provided. Opaque (`null`) and non-http(s) frames are always rejected.
pub fn authorize_frame_evaluate<'a>(
    frame_id: &str,
    top_frame: &FrameOriginInfo,
    frame_map: &'a HashMap<String, FrameOriginInfo>,
    allow_cross_origin: bool,
    expected_origin: Option<&str>,
) -> Result<&'a FrameOriginInfo, String> {
    let fid = frame_id.trim();
    if fid.is_empty() {
        return Err("Parameter 'frameId' must be non-empty when specified".to_string());
    }
    let target = frame_map.get(fid).ok_or_else(|| {
        format!(
            "Frame '{}' not found in current page (call browser_frames first)",
            fid
        )
    })?;
    let is_http_url = target.url.starts_with("http://") || target.url.starts_with("https://");
    if !is_http_url || target.origin.is_empty() || target.origin == "null" {
        return Err(format!(
            "Blocked frame evaluation for '{}': non-http(s) or opaque sandboxed frame origin is not permitted",
            fid
        ));
    }

    let same_origin =
        target.is_top || crate::webmcp::is_same_origin_frame(Some(target), &top_frame.origin);
    if same_origin {
        if let Some(exp_raw) = expected_origin.map(str::trim).filter(|s| !s.is_empty()) {
            let exp = validate_expected_origin(exp_raw)?;
            let target_norm = normalize_origin(&target.origin);
            if exp != target_norm {
                return Err(format!(
                    "Blocked frame evaluation for '{}': expectedOrigin '{}' does not match frame origin '{}'",
                    fid, exp, target_norm
                ));
            }
        }
        return Ok(target);
    }

    if !allow_cross_origin {
        return Err(format!(
            "Blocked cross-origin frame evaluation for '{}' (frame origin '{}' != top origin '{}'). Pass allowCrossOrigin=true AND expectedOrigin='{}' explicitly if intended.",
            fid, target.origin, top_frame.origin, target.origin
        ));
    }
    let exp_raw = expected_origin
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "Cross-origin frame evaluation requires explicit 'expectedOrigin' matching the target frame origin".to_string()
        })?;
    let exp = validate_expected_origin(exp_raw)?;
    let target_norm = normalize_origin(&target.origin);
    if exp != target_norm {
        return Err(format!(
            "Blocked cross-origin frame evaluation for '{}': expectedOrigin '{}' does not match browser-authoritative origin '{}'",
            fid, exp, target_norm
        ));
    }
    Ok(target)
}

fn origin_from_url(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        normalize_origin(trimmed)
    } else {
        String::new()
    }
}

const MAX_SAME_ORIGIN_IFRAMES: usize = 16;
const MAX_IFRAME_DEPTH: usize = 4;

#[derive(Debug, Clone)]
struct FrameTreeEntry {
    info: FrameOriginInfo,
    children: Vec<FrameTreeEntry>,
}

fn parse_frame_origin_info(frame: &Value, is_top: bool) -> Option<FrameOriginInfo> {
    let fid = frame.get("id")?.as_str()?.trim().to_string();
    if fid.is_empty() {
        return None;
    }
    let url = frame
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let raw_origin = frame
        .get("securityOrigin")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let origin = if raw_origin == "null" || raw_origin == "://" {
        // Explicit opaque securityOrigin (e.g. sandboxed iframe without allow-same-origin)
        // must stay opaque and NEVER inherit the URL's origin.
        "null".to_string()
    } else if !raw_origin.is_empty() {
        normalize_origin(raw_origin)
    } else {
        origin_from_url(&url)
    };
    Some(FrameOriginInfo {
        frame_id: fid,
        url,
        origin,
        is_top,
    })
}

fn collect_frame_tree_node(
    node: &Value,
    is_top: bool,
    out: &mut HashMap<String, FrameOriginInfo>,
) -> Option<FrameOriginInfo> {
    let frame = node.get("frame")?;
    let info = parse_frame_origin_info(frame, is_top)?;
    out.insert(info.frame_id.clone(), info.clone());
    if let Some(children) = node.get("childFrames").and_then(|v| v.as_array()) {
        for child in children {
            let _ = collect_frame_tree_node(child, false, out);
        }
    }
    Some(info)
}

fn collect_frame_tree_hierarchy(node: &Value, is_top: bool) -> Option<FrameTreeEntry> {
    let frame = node.get("frame")?;
    let info = parse_frame_origin_info(frame, is_top)?;
    let mut children = Vec::new();
    if let Some(raw_children) = node.get("childFrames").and_then(|v| v.as_array()) {
        for child in raw_children {
            if let Some(entry) = collect_frame_tree_hierarchy(child, false) {
                children.push(entry);
            }
        }
    }
    Some(FrameTreeEntry { info, children })
}

/// Fail-closed check deciding whether a child iframe is eligible for automatic same-origin
/// accessibility traversal (preserving `allowCrossOrigin` strict isolation for cross-origin
/// and opaque/non-http(s) frames).
fn is_same_origin_http_iframe(top: &FrameOriginInfo, child: &FrameOriginInfo) -> bool {
    let top_http = top.url.starts_with("http://") || top.url.starts_with("https://");
    let child_http = child.url.starts_with("http://") || child.url.starts_with("https://");
    if !top_http || !child_http {
        return false;
    }
    if top.origin.is_empty() || top.origin == "null" {
        return false;
    }
    if child.origin.is_empty() || child.origin == "null" {
        return false;
    }
    crate::webmcp::is_same_origin_frame(Some(child), &top.origin)
}

/// Defense-in-depth HTML `sandbox` attribute check on an `<iframe>` owner from `DOM.describeNode`.
/// Per HTML Standard, any `sandbox` attribute without `allow-same-origin` forces an opaque origin.
fn iframe_describe_is_sandboxed_opaque(desc: &Value) -> bool {
    let Some(attrs) = desc.pointer("/node/attributes").and_then(Value::as_array) else {
        return false;
    };
    for pair in attrs.as_chunks::<2>().0 {
        let name = pair[0].as_str().unwrap_or("");
        if name.eq_ignore_ascii_case("sandbox") {
            let val = pair[1].as_str().unwrap_or("");
            let allows_same_origin = val
                .split_ascii_whitespace()
                .any(|tok| tok.eq_ignore_ascii_case("allow-same-origin"));
            return !allows_same_origin;
        }
    }
    false
}

fn validate_screenshot_filename(filename: Option<&str>) -> Result<String, String> {
    let Some(raw) = filename.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok("screenshot.png".to_string());
    };
    if raw.contains('/')
        || raw.contains('\\')
        || raw.contains("..")
        || raw.contains('\0')
        || raw.starts_with('.')
    {
        return Err(format!(
            "Invalid screenshot filename '{}': must be a plain non-hidden .png filename inside --output-dir",
            raw
        ));
    }
    if !raw.to_ascii_lowercase().ends_with(".png") || raw.len() <= 4 {
        return Err(format!(
            "Invalid screenshot filename '{}': must end with .png",
            raw
        ));
    }
    Ok(raw.to_string())
}

fn write_private_screenshot_file(
    output_dir: &Path,
    filename: &str,
    bytes: &[u8],
) -> Result<PathBuf, String> {
    if fs::symlink_metadata(output_dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err("Refusing to write screenshot into symlinked --output-dir".to_string());
    }
    #[cfg(unix)]
    {
        if !output_dir.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(output_dir)
                .map_err(|e| format!("Failed to create output dir: {}", e))?;
        }
        fs::set_permissions(output_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Failed to enforce 0700 on output dir: {}", e))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(output_dir)
            .map_err(|e| format!("Failed to create output dir: {}", e))?;
    }

    let canon_dir =
        fs::canonicalize(output_dir).map_err(|e| format!("Failed to resolve output dir: {}", e))?;
    let out_path = canon_dir.join(filename);
    if fs::symlink_metadata(&out_path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(format!(
            "Refusing to overwrite symlinked screenshot target '{}'",
            out_path.display()
        ));
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&out_path).map_err(|e| {
        format!(
            "Failed to open screenshot target '{}': {}",
            out_path.display(),
            e
        )
    })?;
    #[cfg(unix)]
    {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                format!(
                    "Failed to enforce 0600 on screenshot '{}': {}",
                    out_path.display(),
                    e
                )
            })?;
    }
    file.write_all(bytes)
        .map_err(|e| format!("Failed to save screenshot '{}': {}", out_path.display(), e))?;
    Ok(out_path)
}

#[derive(Debug, Clone, Default)]
struct ContextEnv {
    profile_name: Option<String>,
    proxy_redacted: Option<String>,
    timezone: Option<String>,
    locale: Option<String>,
    accept_language: Option<String>,
    geolocation: Option<GeoCoords>,
    emulation: EmulationMode,
    ephemeral: bool,
}

impl ContextEnv {
    fn from_profile(p: &LoadedProfile) -> Self {
        Self {
            profile_name: Some(p.config.name.clone()),
            proxy_redacted: p.proxy.as_ref().map(ProxySpec::redacted_url),
            timezone: p.config.timezone.clone(),
            locale: p.config.locale.clone(),
            accept_language: p.config.accept_language.clone(),
            geolocation: p.config.geolocation.clone(),
            emulation: p.config.emulation,
            ephemeral: p.config.ephemeral,
        }
    }

    fn redacted_suffix(&self) -> String {
        let mut parts = Vec::new();
        if let Some(ref name) = self.profile_name {
            parts.push(format!("profile={}", name));
        }
        if let Some(ref proxy) = self.proxy_redacted {
            parts.push(format!("proxy={}", proxy));
        }
        if let Some(ref tz) = self.timezone {
            parts.push(format!("tz={}", tz));
        }
        if let Some(ref loc) = self.locale {
            parts.push(format!("locale={}", loc));
        }
        if self.emulation == EmulationMode::Passthrough {
            parts.push("passthrough".to_string());
        }
        if self.ephemeral {
            parts.push("ephemeral".to_string());
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!(" [{}]", parts.join(" "))
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct StorageApplySummary {
    applied_cookies: usize,
    dropped_invalid_cookies: usize,
    origins: usize,
}

struct ContextState {
    browser_context_id: String,
    cookies_fp: Option<ContentFingerprint128>,
    last_cookie_counts: (usize, usize),
    origin_index: OriginScriptIndex,
    ever_hydrated_origins: std::collections::HashSet<String>,
    removed_origins_rev: HashMap<String, u64>,
    state_rev: u64,
    env: ContextEnv,
    origins_cache: Vec<OriginState>,
}

struct LastSnapshotState {
    url: String,
    title: String,
    entries: Vec<SnapshotEntry>,
    active_modal: Option<String>,
    opts: SnapshotOptions,
    truncated: bool,
}

#[derive(Debug, Clone)]
struct StagedUpload {
    origin: String,
    selector: String,
    paths: Vec<PathBuf>,
}

struct SavedDownload {
    path: PathBuf,
    bytes: u64,
    first_seen: Instant,
}

struct TabState {
    trace_tab: TraceTab,
    target_id: String,
    session_id: String,
    context_name: String,
    url: String,
    title: String,
    init_script_id: Option<String>,
    installed_init_origin: Option<(String, u64)>,
    ref_map: HashMap<String, i64>,
    scope_ref_map: HashMap<String, i64>,
    ref_frame_map: HashMap<String, String>,
    ref_top_nav_seq: u64,
    has_child_frames: bool,
    selector_ref_map: HashMap<String, String>,
    ref_registry: RefRegistry,
    last_snapshot: Option<LastSnapshotState>,
    last_subtree_snapshot: Option<(i64, LastSnapshotState)>,
    ax_cache: Option<CachedAxTree>,
    ax_dirty_without_events: bool,
    fresh_meta: Option<((u64, u64), String, String, String)>,
    webmcp_error: Option<String>,
    staged_uploads: Vec<StagedUpload>,
    last_hinted_host: Option<String>,
    pending_combobox_mismatch: Option<(String, String, String)>,
    consecutive_no_op: Option<(String, u32)>,
    last_observed_popup_seq: u64,
    last_layout_blind_recorded_nav: Option<(u64, String)>,
}

impl TabState {
    fn clear_snapshot_state(&mut self) {
        self.ref_map.clear();
        self.scope_ref_map.clear();
        self.ref_frame_map.clear();
        self.selector_ref_map.clear();
        self.last_snapshot = None;
        self.last_subtree_snapshot = None;
        self.ax_cache = None;
        self.ax_dirty_without_events = false;
        self.has_child_frames = false;
        self.ref_registry.reset();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ToolsetMode {
    #[default]
    Full,
    Core,
}

impl ToolsetMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "full" => Ok(Self::Full),
            "core" => Ok(Self::Core),
            other => Err(format!(
                "invalid toolset '{}': expected 'full' or 'core'",
                other
            )),
        }
    }
}

pub struct BrowserConfig {
    pub moli_bin: Option<PathBuf>,
    pub cdp_url: Option<String>,
    pub initial_storage_state: Option<PathBuf>,
    pub output_dir: PathBuf,
    pub profiles_dir: PathBuf,
    pub default_profile: Option<String>,
    pub block_private_networks: bool,
    pub upload_roots: Vec<PathBuf>,
    pub max_upload_bytes: u64,
    pub enable_layout: bool,
    pub default_compact: bool,
    pub default_diff: bool,
    pub guard_destructive: bool,
    pub idle_timeout: Option<Duration>,
    pub headed_browser: Option<PathBuf>,
    pub handoff_enabled: bool,
    pub handoff_timeout: Duration,
    pub trace_ring_steps: usize,
    pub toolset: ToolsetMode,
}

pub(crate) struct PreToolTraceSnapshot {
    context_name: String,
    ephemeral: bool,
    url_before: String,
    anchor: Option<TargetAnchor>,
    session_id: Option<String>,
    net_seq_before: u64,
}

pub struct BrowserManager {
    cfg: BrowserConfig,
    cdp: Option<CdpPipeClient>,
    active_launched: Option<LaunchedSession>,
    default_profile_has_launcher: bool,
    default_profile_ephemeral: bool,
    preloaded_default_profile: Option<LoadedProfile>,
    contexts: HashMap<String, ContextState>,
    tabs: Vec<TabState>,
    current_tab: usize,
    scoped_tab_active: bool,
    isolated_tab_expired: bool,
    active_default_storage_state: Option<PathBuf>,
    default_state_fingerprint: Option<(SystemTime, u64)>,
    default_state_host_cookies: HashMap<String, usize>,
    last_activity: Option<Instant>,
    active_handoff: Option<ActiveHandoff>,
    last_handoff_started: Option<Instant>,
    guard_token: String,
    trace_recorder: TraceRecorder,
    // Session-only backoff for a mismatched path preset, scoped to one exact URL.
    paused_waits: HashMap<u64, Instant>,
}

#[derive(Debug, PartialEq, Eq)]
enum BatchOutcome {
    Complete,
    Incomplete,
    Guarded,
}

#[derive(Default)]
struct ActionEvidence {
    // Last request observed when the input command returned, before settling.
    dispatch_seq: Option<u64>,
    file_selected: bool,
    download_saved: bool,
    // A later request cannot be corroborated by an earlier text wait.
    waited_through: Option<u64>,
    // Post-fill, pre-submit DOM signature so earlier batch input edits do not mask a submit error.
    pre_write_dom_sig: Option<String>,
}

struct FormBatchOutcome {
    results: Vec<(String, Value)>,
    inline_post_check: Option<Value>,
    need_fresh_post_check: bool,
    tried_aliases: Vec<Option<String>>,
}

impl BrowserManager {
    #[cfg(test)]
    pub fn new(cfg: BrowserConfig) -> Self {
        Self::new_with_default_profile(cfg, None)
    }

    pub fn new_with_default_profile(
        cfg: BrowserConfig,
        preloaded_default: Option<LoadedProfile>,
    ) -> Self {
        let sessfork_root = resolve_sessfork_root(&cfg.profiles_dir, &cfg.output_dir);
        let active_default_storage_state = cfg.initial_storage_state.clone();
        let trace_ring_steps = cfg.trace_ring_steps;
        let resolved_preloaded = preloaded_default.or_else(|| {
            cfg.default_profile
                .as_deref()
                .and_then(|name| load_named_profile(&cfg.profiles_dir, name).ok())
        });
        let default_profile_has_launcher = resolved_preloaded
            .as_ref()
            .is_some_and(|p| p.config.launcher.is_some());
        let default_profile_ephemeral = match (&cfg.default_profile, &resolved_preloaded) {
            (None, _) => false,
            (Some(_), Some(p)) => p.config.ephemeral,
            (Some(_), None) => true,
        };
        Self {
            cfg,
            cdp: None,
            active_launched: None,
            default_profile_has_launcher,
            default_profile_ephemeral,
            preloaded_default_profile: resolved_preloaded,
            contexts: HashMap::new(),
            tabs: Vec::new(),
            current_tab: 0,
            scoped_tab_active: false,
            isolated_tab_expired: false,
            active_default_storage_state,
            default_state_fingerprint: None,
            default_state_host_cookies: HashMap::new(),
            last_activity: None,
            active_handoff: None,
            last_handoff_started: None,
            guard_token: generate_guard_token(),
            trace_recorder: TraceRecorder::with_capacity(sessfork_root, trace_ring_steps),
            paused_waits: HashMap::new(),
        }
    }

    fn default_profile_uses_launcher(&self) -> bool {
        self.active_launched.is_some() || self.default_profile_has_launcher
    }

    pub fn trace_ring_capacity(&self) -> usize {
        self.trace_recorder.ring_capacity()
    }

    pub fn toolset_mode(&self) -> ToolsetMode {
        self.cfg.toolset
    }

    pub fn handoff_enabled(&self) -> bool {
        self.cfg.handoff_enabled
    }

    pub fn has_storage_state(&self) -> bool {
        self.cfg.initial_storage_state.is_some() || self.active_default_storage_state.is_some()
    }

    fn list_registered_profile_names(&self) -> Vec<String> {
        let dir = &self.cfg.profiles_dir;
        let Ok(meta) = fs::symlink_metadata(dir) else {
            return Vec::new();
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Vec::new();
        }
        let Ok(rd) = fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut names = Vec::new();
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(em) = fs::symlink_metadata(&p) else {
                continue;
            };
            if em.file_type().is_symlink() || !em.is_dir() {
                continue;
            }
            if !p.join("profile.json").is_file() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str() {
                if crate::profile::validate_profile_name(name).is_ok() {
                    names.push(name.to_string());
                }
            }
        }
        names.sort();
        names.truncate(16);
        names
    }

    pub fn touch_activity(&mut self) {
        if self.cdp.as_ref().is_some_and(|c| !c.is_closed()) {
            self.last_activity = Some(Instant::now());
        }
    }

    pub fn next_idle_deadline(&self) -> Option<Instant> {
        if let Some(ref ho) = self.active_handoff {
            return Some(ho.expires_at);
        }
        if self.cfg.cdp_url.is_some()
            || self
                .active_launched
                .as_ref()
                .is_some_and(|s| !s.reap_on_idle)
        {
            return None;
        }
        let timeout = self.cfg.idle_timeout?;
        let cdp = self.cdp.as_ref()?;
        if cdp.is_closed() {
            return None;
        }
        self.last_activity.map(|last| last + timeout)
    }

    pub fn reap_if_idle(&mut self, now: Instant) -> bool {
        if self
            .active_handoff
            .as_ref()
            .is_some_and(|ho| ho.is_expired(now))
        {
            if let Some(mut ho) = self.active_handoff.take() {
                ho.cleanup();
            }
            if self.cdp.as_ref().is_some_and(|c| !c.is_closed()) {
                self.last_activity = Some(now);
            }
            return true;
        }
        if self.active_handoff.is_some() {
            return false;
        }
        let Some(deadline) = self.next_idle_deadline() else {
            return false;
        };
        if now < deadline {
            return false;
        }
        // Auto-seal any open streaming trace files before idle browser teardown.
        self.trace_recorder.seal_all_streams();
        self.trace_recorder.purge_ephemeral_rings();
        // Close managed browser cleanly while preserving `active_default_storage_state`
        // so the next tool call transparently respawns with the active auth state.
        let owned_spawn = self
            .active_launched
            .as_ref()
            .is_some_and(|l| l.reap_on_idle);
        if owned_spawn {
            if let Some(ref cdp) = self.cdp {
                if !cdp.is_closed() {
                    let _ = cdp.call(
                        "Browser.close",
                        json!({}),
                        None,
                        Duration::from_millis(1500),
                    );
                }
            }
        }
        self.cdp.take();
        if let Some(mut launched) = self.active_launched.take() {
            if owned_spawn {
                launched.cleanup_after_cdp_close(Duration::from_millis(1500));
            } else {
                launched.cleanup();
            }
        }
        self.clear_disconnected_tabs();
        true
    }

    fn clear_disconnected_tabs(&mut self) {
        // Listing tabs after a restart may create a default tab. It does not
        // explicitly select a replacement for the expired isolated context.
        self.isolated_tab_expired |= self
            .tabs
            .get(self.current_tab)
            .is_some_and(|t| t.context_name != "default");
        self.contexts.clear();
        self.tabs.clear();
        self.current_tab = 0;
        self.last_activity = None;
    }

    fn ensure_started(&mut self) -> Result<(), String> {
        self.ensure_started_inner(true, false)
    }

    fn ensure_started_with_state_hydration(
        &mut self,
        hydrate_default_state: bool,
    ) -> Result<(), String> {
        self.ensure_started_inner(hydrate_default_state, false)
    }

    fn ensure_started_allowing_expired(&mut self) -> Result<(), String> {
        self.ensure_started_inner(true, true)
    }

    fn ensure_started_inner(
        &mut self,
        hydrate_default_state: bool,
        allow_expired_isolated: bool,
    ) -> Result<(), String> {
        // Never respawn into a blank default tab after resolving an explicit target.
        if self.scoped_tab_active {
            return self.require_tab_connection();
        }
        if let Some(ref cdp) = self.cdp {
            if !cdp.is_closed() {
                if !allow_expired_isolated && self.isolated_tab_expired {
                    return Err(
                        "Isolated tab expired. Use browser_tabs to create or select a tab before continuing."
                            .to_string(),
                    );
                }
                self.last_activity = Some(Instant::now());
                return Ok(());
            }
            // Managed child exited/crashed or external CDP closed: clear stale handles
            // before respawning while preserving `active_default_storage_state`.
            self.cdp.take();
            if let Some(mut launched) = self.active_launched.take() {
                launched.cleanup();
            }
            self.clear_disconnected_tabs();
        }
        if !allow_expired_isolated && self.isolated_tab_expired {
            return Err(
                "Isolated tab expired. Use browser_tabs to create or select a tab before continuing."
                    .to_string(),
            );
        }
        let default_profile_loaded = if let Some(ref prof_name) = self.cfg.default_profile {
            let loaded = match self.preloaded_default_profile.take() {
                Some(p) => p,
                None => load_named_profile(&self.cfg.profiles_dir, prof_name)?,
            };
            self.default_profile_has_launcher = loaded.config.launcher.is_some();
            self.default_profile_ephemeral = loaded.config.ephemeral;
            Some(loaded)
        } else {
            None
        };
        let client = if let Some(ref cdp_url) = self.cfg.cdp_url {
            CdpPipeClient::connect_external_cdp(cdp_url)?
        } else if let Some(prof) = default_profile_loaded
            .as_ref()
            .filter(|p| p.config.launcher.is_some())
        {
            let sessions_dir = self
                .trace_recorder
                .sessfork_root()
                .join("launcher-sessions");
            let mut launched = launch_profile_session(prof, &sessions_dir)?;
            match CdpPipeClient::connect_external_cdp_addr(launched.cdp_addr, &launched.ws_path) {
                Ok(c) => {
                    self.active_launched = Some(launched);
                    c
                }
                Err(err) => {
                    launched.cleanup();
                    return Err(err);
                }
            }
        } else {
            let moli_bin = self
                .cfg
                .moli_bin
                .as_deref()
                .ok_or_else(|| "Neither --moli nor --cdp-url is configured".to_string())?;
            CdpPipeClient::spawn_moli_with_options(
                moli_bin,
                self.cfg.enable_layout,
                self.cfg.block_private_networks,
            )?
        };
        self.cdp = Some(client);

        // Best-effort target discovery so page-initiated popups (target="_blank" / window.open)
        // surface in compact Tab Status hints; unsupported CDP backends continue cleanly.
        if let Ok(c) = self.cdp() {
            if let Err(_unsupported) = c.call(
                "Target.setDiscoverTargets",
                json!({ "discover": true }),
                None,
                Duration::from_secs(2),
            ) {
                // Intentionally ignored: some minimal CDP targets omit Target.setDiscoverTargets.
            }
        }

        let init_res: Result<(), String> = (|| {
            let explicit_state = self.active_default_storage_state.clone();
            // Create default isolated context + initial blank tab (index 0).
            let _ = self.open_tab_in_context_with_profile(
                "default",
                default_profile_loaded.as_ref(),
                hydrate_default_state && explicit_state.is_none(),
            )?;

            // Auto-load initial --storage-state or most recent hot-reloaded default state.
            let is_ephemeral = default_profile_loaded
                .as_ref()
                .is_some_and(|p| p.config.ephemeral);
            if hydrate_default_state && !is_ephemeral {
                if let Some(ref state_path) = explicit_state {
                    if state_path.is_file() {
                        let st = load_storage_state_file(state_path)?;
                        self.record_default_state_meta(state_path, &st);
                        let summary = self.apply_storage_state_to_context("default", &st)?;
                        if summary.dropped_invalid_cookies > 0 {
                            eprintln!(
                                "sessfork-mcp: dropped {} invalid cookie(s) while hydrating context 'default'",
                                summary.dropped_invalid_cookies
                            );
                        }
                    }
                }
            }
            Ok(())
        })();

        if let Err(err) = init_res {
            // Roll back partial initialization so `self.cdp` never remains wedged without a tab
            // or missing auth state on the next tool call.
            self.cdp.take();
            if let Some(mut launched) = self.active_launched.take() {
                launched.cleanup();
            }
            self.contexts.clear();
            self.tabs.clear();
            self.current_tab = 0;
            self.last_activity = None;
            return Err(err);
        }

        self.last_activity = Some(Instant::now());
        Ok(())
    }

    fn cdp(&self) -> Result<&CdpPipeClient, String> {
        self.cdp
            .as_ref()
            .ok_or_else(|| "Browser engine is not started".to_string())
    }

    fn current_context_name(&self) -> &str {
        self.tabs
            .get(self.current_tab)
            .map(|t| t.context_name.as_str())
            .unwrap_or("default")
    }

    fn collect_vault_auth_key_names(&self, redacted_url: &str) -> (Vec<String>, Vec<String>) {
        let Some(host) = origin_host(redacted_url) else {
            return (Vec::new(), Vec::new());
        };
        let ctx_name = self.current_context_name();
        let state_opt: Option<StorageState> = if ctx_name == "default" {
            self.active_default_storage_state
                .as_ref()
                .filter(|p| p.is_file())
                .and_then(|p| load_storage_state_file(p).ok())
        } else if let Ok(prof) = load_named_profile(&self.cfg.profiles_dir, ctx_name) {
            if !prof.config.ephemeral && prof.state_path.is_file() {
                load_storage_state_file(&prof.state_path).ok()
            } else {
                None
            }
        } else {
            None
        };
        let Some(state) = state_opt else {
            return (Vec::new(), Vec::new());
        };
        const KEY_NEEDLES: &[&str] = &[
            "csrf", "xsrf", "token", "auth", "jwt", "session", "key", "bearer", "sid",
        ];
        let matches_auth_key = |raw_name: &str| -> Option<String> {
            let clean = sanitize_inline(raw_name.trim(), 64);
            if clean.is_empty() {
                return None;
            }
            let lower = clean.to_ascii_lowercase();
            if KEY_NEEDLES.iter().any(|n| lower.contains(n)) {
                Some(clean)
            } else {
                None
            }
        };
        let mut cookie_keys: Vec<String> = Vec::new();
        for c in &state.cookies {
            if !host_matches_domain(&host, &c.domain) {
                continue;
            }
            if let Some(clean) = matches_auth_key(&c.name) {
                if !cookie_keys.contains(&clean) {
                    cookie_keys.push(clean);
                }
            }
        }
        cookie_keys.sort();
        cookie_keys.truncate(8);

        let mut ls_keys: Vec<String> = Vec::new();
        for orig in &state.origins {
            let Some(ohost) = origin_host(&orig.origin) else {
                continue;
            };
            if ohost != host {
                continue;
            }
            for item in &orig.local_storage {
                if let Some(clean) = matches_auth_key(&item.name) {
                    if !ls_keys.contains(&clean) {
                        ls_keys.push(clean);
                    }
                }
            }
        }
        ls_keys.sort();
        ls_keys.truncate(8);
        (cookie_keys, ls_keys)
    }

    fn format_cli_replay_hint(
        &self,
        entry: &crate::network::NetworkEntry,
        cookie_candidates: &[String],
        ls_candidates: &[String],
        proj_hint: Option<&CliProjectionHint>,
    ) -> Option<String> {
        let is_get =
            entry.method.eq_ignore_ascii_case("GET") || entry.method.eq_ignore_ascii_case("HEAD");
        let is_json_post = entry.method.eq_ignore_ascii_case("POST")
            && entry
                .request_content_type
                .as_deref()
                .is_some_and(|ct| ct.to_ascii_lowercase().contains("json"))
            && url_looks_like_readonly_query_post(&entry.url);
        let status_ok = entry.status.is_some_and(|s| (200..300).contains(&s));
        let mime_low = entry.mime_type.to_ascii_lowercase();
        if (!is_get && !is_json_post) || !status_ok || !mime_low.contains("json") {
            return None;
        }
        let clean_url = sanitize_inline(&entry.url, 240);
        if clean_url.is_empty() || clean_url.ends_with("...") {
            return None;
        }
        let quoted_url = shell_single_quote(&clean_url);
        let mut cmd = if is_get {
            format!("sessfork api get {}", quoted_url)
        } else {
            format!(
                "sessfork api request -X POST {} --json-body '{{}}'",
                quoted_url
            )
        };
        let ctx_name = self.current_context_name();
        if ctx_name != "default" {
            cmd.push_str(&format!(
                " --vault {}",
                shell_quote_if_needed(&sanitize_inline(ctx_name, 64))
            ));
        } else if let Some(ref prof_name) = self.cfg.default_profile {
            if prof_name != "default" {
                cmd.push_str(&format!(
                    " --vault {}",
                    shell_quote_if_needed(&sanitize_inline(prof_name, 64))
                ));
            }
        }
        for hdr in &entry.request_auth_header_names {
            if hdr == "cookie" {
                continue;
            }
            if hdr == "authorization" {
                let scheme = entry.request_auth_scheme.as_deref().unwrap_or("Bearer");
                let ls_key = ls_candidates
                    .first()
                    .map(|s| s.as_str())
                    .unwrap_or("<ls_key>");
                let mapping = shell_single_quote(&format!("authorization={}:{}", scheme, ls_key));
                cmd.push_str(&format!(" --header-from-ls {}", mapping));
            } else if hdr.contains("csrf") || hdr.contains("xsrf") {
                let ck_key = cookie_candidates
                    .iter()
                    .find(|k| {
                        let low = k.to_ascii_lowercase();
                        low.contains("csrf") || low.contains("xsrf")
                    })
                    .or_else(|| cookie_candidates.first())
                    .map(|s| s.as_str())
                    .unwrap_or("<cookie_name>");
                let mapping = shell_single_quote(&format!("{}={}", hdr, ck_key));
                cmd.push_str(&format!(" --header-from-cookie {}", mapping));
            } else {
                let ls_key = ls_candidates
                    .first()
                    .map(|s| s.as_str())
                    .unwrap_or("<ls_key>");
                let mapping = shell_single_quote(&format!("{}={}", hdr, ls_key));
                cmd.push_str(&format!(" --header-from-ls {}", mapping));
            }
        }
        if let Some(proj) = proj_hint {
            if let Some(ref root) = proj.root {
                cmd.push_str(&format!(" --root {}", shell_quote_if_needed(root)));
            }
            if !proj.pick.is_empty() {
                cmd.push_str(&format!(
                    " --pick {} --format tsv",
                    shell_quote_if_needed(&proj.pick.join(","))
                ));
            } else {
                cmd.push_str(&format!(" --pick {}", shell_single_quote("<fields>")));
            }
        } else {
            cmd.push_str(&format!(" --pick {}", shell_single_quote("<fields>")));
        }
        Some(cmd)
    }

    fn verify_context_preflight(
        &self,
        ctx_id: &str,
        preflight_url: &str,
        expected_country: Option<&str>,
        proxy: Option<&ProxySpec>,
    ) -> Result<(), String> {
        let scrub = |msg: String| -> String {
            match proxy {
                Some(p) => p.redact_secrets_in_text(&msg),
                None => msg,
            }
        };
        let create_params = if ctx_id.is_empty() {
            json!({ "url": "about:blank" })
        } else {
            json!({ "url": "about:blank", "browserContextId": ctx_id })
        };
        let tgt = self
            .cdp()?
            .call(
                "Target.createTarget",
                create_params,
                None,
                DEFAULT_CDP_TIMEOUT,
            )
            .map_err(&scrub)?;
        let Some(target_id) = tgt
            .get("targetId")
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
        else {
            return Err("PROXY_PREFLIGHT_FAILED: failed to allocate probe tab".to_string());
        };

        let mut session_id_opt: Option<String> = None;
        let check_res: Result<(), String> = (|| {
            let att = self
                .cdp()?
                .call(
                    "Target.attachToTarget",
                    json!({ "targetId": &target_id, "flatten": true }),
                    None,
                    DEFAULT_CDP_TIMEOUT,
                )
                .map_err(&scrub)?;
            let sid = att
                .get("sessionId")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "PROXY_PREFLIGHT_FAILED: missing CDP sessionId".to_string())?
                .to_string();
            session_id_opt = Some(sid.clone());

            let _ = self
                .cdp()?
                .call("Page.enable", json!({}), Some(&sid), DEFAULT_CDP_TIMEOUT);
            let prev_seq = self.cdp()?.current_load_seq(&sid);
            let nav = self
                .cdp()?
                .call(
                    "Page.navigate",
                    json!({ "url": preflight_url }),
                    Some(&sid),
                    DEFAULT_LOAD_TIMEOUT,
                )
                .map_err(|e| format!("PROXY_PREFLIGHT_FAILED: {}", scrub(e)))?;
            if let Some(err_text) = nav.get("errorText").and_then(|v| v.as_str()) {
                if !err_text.is_empty() {
                    return Err(format!(
                        "PROXY_PREFLIGHT_FAILED: {}",
                        scrub(err_text.to_string())
                    ));
                }
            }
            let _ = self
                .cdp()?
                .wait_for_load_advance(&sid, prev_seq, DEFAULT_LOAD_TIMEOUT);

            let (top_frame, _) = self
                .query_frame_tree(&sid)
                .map_err(|e| format!("PROXY_PREFLIGHT_FAILED: {}", scrub(e)))?;
            let ev = self
                .eval_in_isolated_world(
                    &sid,
                    &top_frame.frame_id,
                    "String((document.body && document.body.innerText) || '')",
                )
                .map_err(|e| format!("PROXY_PREFLIGHT_FAILED: {}", scrub(e)))?;
            let body = ev
                .pointer("/result/value")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if body.trim().is_empty() {
                return Err(
                    "PROXY_PREFLIGHT_FAILED: empty response body from preflightUrl".to_string(),
                );
            }
            if let Some(want_cc) = expected_country {
                let got_cc = extract_country_from_preflight_body(body).ok_or_else(|| {
                    "PROXY_PREFLIGHT_FAILED: could not extract 2-letter country code from preflightUrl response"
                        .to_string()
                })?;
                if got_cc != want_cc {
                    return Err(format!(
                        "PROXY_COUNTRY_MISMATCH: expected exit country {}, got {}",
                        want_cc, got_cc
                    ));
                }
            }
            Ok(())
        })();

        let _ = self.cdp().map(|c| {
            let _ = c.call(
                "Target.closeTarget",
                json!({ "targetId": target_id }),
                None,
                DEFAULT_CDP_TIMEOUT,
            );
            if let Some(ref sid) = session_id_opt {
                c.clear_session_state(sid);
            }
        });
        check_res
    }

    fn build_context_emulation_calls(&self, env: &ContextEnv) -> Vec<(&'static str, Value)> {
        if env.emulation == EmulationMode::Passthrough {
            return Vec::new();
        }
        let mut calls = Vec::new();
        if let Some(ref tz) = env.timezone {
            calls.push(("Emulation.setTimezoneOverride", json!({ "timezoneId": tz })));
        }
        if let Some(ref loc) = env.locale {
            calls.push(("Emulation.setLocaleOverride", json!({ "locale": loc })));
        }
        if let Some(ref lang) = env.accept_language {
            let ua = self
                .cdp()
                .ok()
                .and_then(|c| {
                    c.call("Browser.getVersion", json!({}), None, DEFAULT_CDP_TIMEOUT)
                        .ok()
                })
                .and_then(|v| {
                    v.get("userAgent")
                        .and_then(|u| u.as_str())
                        .map(ToString::to_string)
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Mozilla/5.0".to_string());
            calls.push((
                "Emulation.setUserAgentOverride",
                json!({ "userAgent": ua, "acceptLanguage": lang }),
            ));
        }
        if let Some(ref geo) = env.geolocation {
            calls.push((
                "Emulation.setGeolocationOverride",
                json!({
                    "latitude": geo.latitude,
                    "longitude": geo.longitude,
                    "accuracy": geo.accuracy.unwrap_or(50.0),
                }),
            ));
        }
        calls
    }

    fn ensure_context(&mut self, context_name: &str) -> Result<String, String> {
        let (ctx_id, _) = self.ensure_context_with_profile(context_name, None)?;
        Ok(ctx_id)
    }

    fn ensure_context_with_profile(
        &mut self,
        context_name: &str,
        profile: Option<&LoadedProfile>,
    ) -> Result<(String, bool), String> {
        if let Some(ctx) = self.contexts.get(context_name) {
            if let Some(p) = profile {
                if ctx.env.profile_name.as_deref() != Some(p.config.name.as_str()) {
                    return Err(format!(
                        "Context '{}' already exists with a different profile configuration",
                        context_name
                    ));
                }
            }
            return Ok((ctx.browser_context_id.clone(), false));
        }

        if let Some(p) = profile {
            if let Some(ref proxy) = p.proxy {
                if p.config.require_proxy {
                    proxy.probe_tcp_reachability(DEFAULT_PROXY_PROBE_TIMEOUT)?;
                }
            }
        }

        // Dedicated launcher profiles run in their own isolated vendor/fingerprint browser process.
        // Using the primary non-incognito browser context (`ctx_id == ""`) preserves nurtured
        // cookies, extensions, IndexedDB, and ServiceWorkers unless proxy auth forces an incognito
        // `Target.createBrowserContext` override.
        let use_primary_ctx = context_name == "default"
            && self.active_launched.is_some()
            && !profile
                .and_then(|p| p.proxy.as_ref())
                .is_some_and(ProxySpec::has_auth);

        let ctx_id = if use_primary_ctx {
            String::new()
        } else {
            let mut create_params = json!({});
            if let Some(p) = profile {
                if let Some(ref proxy) = p.proxy {
                    if let Some(obj) = create_params.as_object_mut() {
                        obj.insert(
                            "proxyServer".to_string(),
                            Value::String(proxy.cdp_proxy_server_internal()),
                        );
                        if let Some(bypass) = proxy.bypass_list() {
                            obj.insert(
                                "proxyBypassList".to_string(),
                                Value::String(bypass.to_string()),
                            );
                        }
                    }
                }
            }

            let res = self
                .cdp()?
                .call(
                    "Target.createBrowserContext",
                    create_params,
                    None,
                    DEFAULT_CDP_TIMEOUT,
                )
                .map_err(|err| {
                    if let Some(proxy) = profile.and_then(|p| p.proxy.as_ref()) {
                        proxy.redact_secrets_in_text(&err)
                    } else {
                        err
                    }
                })?;
            res.get("browserContextId")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    "CDP Target.createBrowserContext returned no browserContextId".to_string()
                })?
                .to_string()
        };

        if let Some(p) = profile {
            if let Some(ref preflight_url) = p.config.preflight_url {
                if let Err(err) = self.verify_context_preflight(
                    &ctx_id,
                    preflight_url,
                    p.config.expected_country.as_deref(),
                    p.proxy.as_ref(),
                ) {
                    if !ctx_id.is_empty() {
                        let _ = self.cdp().map(|c| {
                            let _ = c.call(
                                "Target.disposeBrowserContext",
                                json!({ "browserContextId": &ctx_id }),
                                None,
                                DEFAULT_CDP_TIMEOUT,
                            );
                        });
                    }
                    return Err(err);
                }
            }
        }

        if let Ok((_dl_dir, incoming_dir)) = ensure_downloads_incoming_dir(&self.cfg.output_dir) {
            // Keep the native file keyed by GUID until its owning tab claims it.
            let dl_params = if ctx_id.is_empty() {
                json!({
                    "behavior": "allowAndName",
                    "downloadPath": incoming_dir.display().to_string(),
                    "eventsEnabled": true,
                })
            } else {
                json!({
                    "behavior": "allowAndName",
                    "browserContextId": &ctx_id,
                    "downloadPath": incoming_dir.display().to_string(),
                    "eventsEnabled": true,
                })
            };
            let _ = self.cdp()?.call(
                "Browser.setDownloadBehavior",
                dl_params,
                None,
                DEFAULT_CDP_TIMEOUT,
            );
        }

        let env = profile.map(ContextEnv::from_profile).unwrap_or_default();
        self.contexts.insert(
            context_name.to_string(),
            ContextState {
                browser_context_id: ctx_id.clone(),
                cookies_fp: None,
                last_cookie_counts: (0, 0),
                origin_index: OriginScriptIndex::default(),
                ever_hydrated_origins: std::collections::HashSet::new(),
                removed_origins_rev: HashMap::new(),
                state_rev: 0,
                env,
                origins_cache: Vec::new(),
            },
        );
        Ok((ctx_id, true))
    }

    fn open_tab_in_context(&mut self, context_name: &str) -> Result<usize, String> {
        self.open_tab_in_context_with_profile(context_name, None, true)
    }

    fn open_tab_in_context_with_profile(
        &mut self,
        context_name: &str,
        profile: Option<&LoadedProfile>,
        hydrate_profile_state: bool,
    ) -> Result<usize, String> {
        // Parse & validate profile state.json upfront BEFORE allocating any CDP context/tab
        // so corrupt state files fail closed cleanly with zero leaked targets.
        let preloaded_state = if hydrate_profile_state && !self.contexts.contains_key(context_name)
        {
            if let Some(p) = profile {
                if !p.config.ephemeral && p.state_path.is_file() {
                    Some(load_storage_state_file(&p.state_path)?)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let (ctx_id, created_new) = self.ensure_context_with_profile(context_name, profile)?;
        let mut existing_blank_tid: Option<String> = None;
        if ctx_id.is_empty()
            && created_new
            && !self.tabs.iter().any(|t| t.context_name == context_name)
        {
            if let Ok(resp) =
                self.cdp()?
                    .call("Target.getTargets", json!({}), None, DEFAULT_CDP_TIMEOUT)
            {
                if let Some(infos) = resp.get("targetInfos").and_then(|v| v.as_array()) {
                    for info in infos {
                        let is_page = info.get("type").and_then(|v| v.as_str()) == Some("page");
                        let is_blank =
                            info.get("url").and_then(|v| v.as_str()) == Some("about:blank");
                        let is_primary = info
                            .get("browserContextId")
                            .and_then(|v| v.as_str())
                            .is_none_or(str::is_empty);
                        if is_page && is_blank && is_primary {
                            if let Some(tid) = info.get("targetId").and_then(|v| v.as_str()) {
                                existing_blank_tid = Some(tid.to_string());
                                break;
                            }
                        }
                    }
                }
            }
        }
        let target_id = if let Some(tid) = existing_blank_tid {
            tid
        } else {
            let create_params = if ctx_id.is_empty() {
                json!({ "url": "about:blank" })
            } else {
                json!({ "url": "about:blank", "browserContextId": ctx_id })
            };
            let tgt = self.cdp()?.call(
                "Target.createTarget",
                create_params,
                None,
                DEFAULT_CDP_TIMEOUT,
            )?;
            tgt.get("targetId")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "CDP Target.createTarget returned no targetId".to_string())?
                .to_string()
        };

        let att = self.cdp()?.call(
            "Target.attachToTarget",
            json!({ "targetId": target_id, "flatten": true }),
            None,
            DEFAULT_CDP_TIMEOUT,
        )?;
        let session_id = att
            .get("sessionId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "CDP Target.attachToTarget returned no sessionId".to_string())?
            .to_string();

        enum TabInitOp {
            BestEffort,
            NetworkEnable,
            WebMcpEnable,
            Emulation,
            GuardFence,
        }

        let emu_calls = self
            .contexts
            .get(context_name)
            .map(|c| self.build_context_emulation_calls(&c.env))
            .unwrap_or_default();
        let dl_incoming_dir = ensure_downloads_incoming_dir(&self.cfg.output_dir)
            .ok()
            .map(|(_dl_dir, incoming_dir)| incoming_dir);

        let mut init_calls: Vec<(&str, Value, Option<&str>)> =
            Vec::with_capacity(8 + emu_calls.len());
        let mut init_tags: Vec<TabInitOp> = Vec::with_capacity(8 + emu_calls.len());
        let sid_opt = Some(session_id.as_str());

        for domain in [
            "Page.enable",
            "DOM.enable",
            "Runtime.enable",
            "Accessibility.enable",
        ] {
            init_calls.push((domain, json!({}), sid_opt));
            init_tags.push(TabInitOp::BestEffort);
        }
        init_calls.push((
            "Network.enable",
            json!({
                "maxTotalBufferSize": MAX_NETWORK_TOTAL_BUFFER_BYTES,
                "maxResourceBufferSize": MAX_NETWORK_BODY_BYTES,
            }),
            sid_opt,
        ));
        init_tags.push(TabInitOp::NetworkEnable);

        init_calls.push(("WebMCP.enable", json!({}), sid_opt));
        init_tags.push(TabInitOp::WebMcpEnable);

        for (em_method, em_params) in emu_calls {
            init_calls.push((em_method, em_params, sid_opt));
            init_tags.push(TabInitOp::Emulation);
        }

        if let Some(ref incoming_dir) = dl_incoming_dir {
            init_calls.push((
                "Page.setDownloadBehavior",
                json!({
                    "behavior": "allowAndName",
                    "downloadPath": incoming_dir.display().to_string(),
                }),
                sid_opt,
            ));
            init_tags.push(TabInitOp::BestEffort);
        }

        if self.cfg.guard_destructive {
            init_calls.push((
                "Page.addScriptToEvaluateOnNewDocument",
                json!({ "source": build_runtime_fence_init_js(&self.guard_token) }),
                sid_opt,
            ));
            init_tags.push(TabInitOp::GuardFence);
        }

        let init_results = match self.cdp()?.call_pipelined(&init_calls, DEFAULT_CDP_TIMEOUT) {
            Ok(r) => r,
            Err(err) => {
                let _ = self.cdp().map(|c| {
                    let _ = c.call(
                        "Target.closeTarget",
                        json!({ "targetId": &target_id }),
                        None,
                        DEFAULT_CDP_TIMEOUT,
                    );
                    c.clear_session_state(&session_id);
                });
                return Err(err);
            }
        };

        let mut need_plain_network_fallback = false;
        let mut webmcp_error: Option<String> = None;
        let mut emulation_err: Option<String> = None;
        let mut guard_fence_err: Option<String> = None;

        for (tag, res) in init_tags.into_iter().zip(init_results) {
            match tag {
                TabInitOp::BestEffort => {}
                TabInitOp::NetworkEnable => {
                    if res.is_err() {
                        need_plain_network_fallback = true;
                    }
                }
                TabInitOp::WebMcpEnable => {
                    webmcp_error = res.err();
                }
                TabInitOp::Emulation => {
                    if let Err(err) = res {
                        if emulation_err.is_none() {
                            emulation_err = Some(err);
                        }
                    }
                }
                TabInitOp::GuardFence => {
                    if let Err(err) = res {
                        if guard_fence_err.is_none() {
                            guard_fence_err = Some(format!(
                                "Failed to install --guard-destructive runtime fence: {}",
                                err
                            ));
                        }
                    }
                }
            }
        }

        if let Some(err) = emulation_err.or(guard_fence_err) {
            let _ = self.cdp().map(|c| {
                let _ = c.call(
                    "Target.closeTarget",
                    json!({ "targetId": &target_id }),
                    None,
                    DEFAULT_CDP_TIMEOUT,
                );
                c.clear_session_state(&session_id);
            });
            return Err(err);
        }

        if need_plain_network_fallback {
            let _ = self.cdp()?.call(
                "Network.enable",
                json!({}),
                Some(&session_id),
                DEFAULT_CDP_TIMEOUT,
            );
        }

        self.tabs.push(TabState {
            trace_tab: self.trace_recorder.new_tab(),
            target_id,
            session_id,
            context_name: context_name.to_string(),
            url: "about:blank".to_string(),
            title: String::new(),
            init_script_id: None,
            installed_init_origin: None,
            ref_map: HashMap::new(),
            scope_ref_map: HashMap::new(),
            ref_frame_map: HashMap::new(),
            ref_top_nav_seq: 0,
            has_child_frames: false,
            selector_ref_map: HashMap::new(),
            ref_registry: RefRegistry::new(),
            last_snapshot: None,
            last_subtree_snapshot: None,
            ax_cache: None,
            ax_dirty_without_events: false,
            fresh_meta: None,
            webmcp_error,
            staged_uploads: Vec::new(),
            last_hinted_host: None,
            pending_combobox_mismatch: None,
            consecutive_no_op: None,
            last_observed_popup_seq: 0,
            last_layout_blind_recorded_nav: None,
        });
        let idx = self.tabs.len() - 1;
        self.current_tab = idx;

        if created_new {
            if let Some(ref st) = preloaded_state {
                if context_name == "default" {
                    if let Some(p) = self.cfg.initial_storage_state.clone() {
                        self.record_default_state_meta(&p, st);
                    }
                }
                let summary = self.apply_storage_state_to_context(context_name, st)?;
                if summary.dropped_invalid_cookies > 0 {
                    eprintln!(
                        "sessfork-mcp: dropped {} invalid cookie(s) while hydrating context '{}'",
                        summary.dropped_invalid_cookies, context_name
                    );
                }
            }
        }
        Ok(idx)
    }

    fn query_frame_tree_on_cdp(
        cdp: &CdpPipeClient,
        sid: &str,
        timeout: Duration,
    ) -> Result<(FrameOriginInfo, HashMap<String, FrameOriginInfo>), String> {
        let resp = cdp.call("Page.getFrameTree", json!({}), Some(sid), timeout)?;
        let mut map = HashMap::new();
        let top = resp
            .get("frameTree")
            .and_then(|ft| collect_frame_tree_node(ft, true, &mut map))
            .ok_or_else(|| "CDP Page.getFrameTree returned no top frame".to_string())?;
        cdp.cache_top_frame(sid, &top.frame_id, &top.url);
        Ok((top, map))
    }

    fn is_missing_context_before_exec_error(err: &str) -> bool {
        let low = err.to_ascii_lowercase();
        low.contains("cannot find context")
            || low.contains("frame with the given id")
            || low.contains("no frame for given id")
    }

    fn is_destroyed_during_exec_error(err: &str) -> bool {
        let low = err.to_ascii_lowercase();
        low.contains("execution context was destroyed")
            || low.contains("inspected target navigated")
            || (low.contains("execution context") && !low.contains("cannot find context"))
    }

    fn eval_in_isolated_world_named_on_cdp(
        cdp: &CdpPipeClient,
        sid: &str,
        frame_id: &str,
        world_name: &str,
        expression: &str,
        await_promise: bool,
        timeout: Duration,
    ) -> Result<Value, String> {
        if frame_id.is_empty() {
            return Err("Missing frameId for isolated world execution".to_string());
        }
        let build_eval_params = |cid: i64| -> Value {
            if await_promise {
                json!({
                    "expression": expression,
                    "contextId": cid,
                    "awaitPromise": true,
                    "returnByValue": true,
                })
            } else {
                json!({
                    "expression": expression,
                    "contextId": cid,
                    "returnByValue": true,
                })
            }
        };

        if let Some(cached_ctx_id) = cdp.get_isolated_world(sid, frame_id, world_name) {
            match cdp.call(
                "Runtime.evaluate",
                build_eval_params(cached_ctx_id),
                Some(sid),
                timeout,
            ) {
                Ok(val) => return Ok(val),
                Err(err) if Self::is_missing_context_before_exec_error(&err) => {
                    cdp.invalidate_isolated_world(sid, frame_id, world_name, cached_ctx_id);
                }
                Err(err) if Self::is_destroyed_during_exec_error(&err) => {
                    cdp.invalidate_isolated_world(sid, frame_id, world_name, cached_ctx_id);
                    return Err(err);
                }
                Err(err) => return Err(err),
            }
        }

        let world = cdp.call(
            "Page.createIsolatedWorld",
            json!({
                "frameId": frame_id,
                "worldName": world_name,
            }),
            Some(sid),
            timeout,
        )?;
        let ctx_id = world
            .get("executionContextId")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| {
                format!(
                    "Failed to create isolated execution world for frame '{}'",
                    frame_id
                )
            })?;
        cdp.set_isolated_world(sid, frame_id, world_name, ctx_id);
        cdp.call(
            "Runtime.evaluate",
            build_eval_params(ctx_id),
            Some(sid),
            timeout,
        )
    }

    fn eval_in_isolated_world_on_cdp(
        cdp: &CdpPipeClient,
        sid: &str,
        frame_id: &str,
        expression: &str,
        timeout: Duration,
    ) -> Result<Value, String> {
        Self::eval_in_isolated_world_named_on_cdp(
            cdp,
            sid,
            frame_id,
            ISOLATED_WORLD_NAME,
            expression,
            false,
            timeout,
        )
    }

    fn eval_in_guarded_isolated_world_on_cdp(
        cdp: &CdpPipeClient,
        sid: &str,
        frame_id: &str,
        expression: &str,
        timeout: Duration,
    ) -> Result<Value, String> {
        if let Some(cached_ctx_id) =
            cdp.get_isolated_world(sid, frame_id, GUARD_EVAL_ISOLATED_WORLD_NAME)
        {
            match cdp.call(
                "Runtime.evaluate",
                json!({
                    "expression": expression,
                    "contextId": cached_ctx_id,
                    "awaitPromise": true,
                    "returnByValue": true,
                }),
                Some(sid),
                timeout,
            ) {
                Ok(val) => return Ok(val),
                Err(err) if Self::is_missing_context_before_exec_error(&err) => {
                    cdp.invalidate_isolated_world(
                        sid,
                        frame_id,
                        GUARD_EVAL_ISOLATED_WORLD_NAME,
                        cached_ctx_id,
                    );
                }
                Err(err) if Self::is_destroyed_during_exec_error(&err) => {
                    cdp.invalidate_isolated_world(
                        sid,
                        frame_id,
                        GUARD_EVAL_ISOLATED_WORLD_NAME,
                        cached_ctx_id,
                    );
                    return Err(err);
                }
                Err(err) => return Err(err),
            }
        }

        let world = cdp.call(
            "Page.createIsolatedWorld",
            json!({
                "frameId": frame_id,
                "worldName": GUARD_EVAL_ISOLATED_WORLD_NAME,
            }),
            Some(sid),
            timeout,
        )?;
        let ctx_id = world
            .get("executionContextId")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| {
                format!(
                    "Failed to create guarded isolated evaluation world for frame '{}'",
                    frame_id
                )
            })?;

        let init_res = cdp.call(
            "Runtime.evaluate",
            json!({
                "expression": guard_eval_isolated_init_js(),
                "contextId": ctx_id,
                "returnByValue": true,
            }),
            Some(sid),
            timeout,
        )?;
        if let Some(exc) = init_res.get("exceptionDetails") {
            return Err(format!(
                "Failed to initialize guarded isolated evaluation world: {}",
                exc
            ));
        }

        cdp.set_isolated_world(sid, frame_id, GUARD_EVAL_ISOLATED_WORLD_NAME, ctx_id);
        cdp.call(
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "contextId": ctx_id,
                "awaitPromise": true,
                "returnByValue": true,
            }),
            Some(sid),
            timeout,
        )
    }

    fn arm_guard_fence(&self, sid: &str, window_ms: u64) {
        if !self.cfg.guard_destructive {
            return;
        }
        if let Ok(cdp) = self.cdp() {
            let expr = build_guard_arm_js(&self.guard_token, window_ms);
            let _ = cdp.call(
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            );
        }
    }

    fn disarm_guard_fence(&self, sid: &str) {
        if !self.cfg.guard_destructive {
            return;
        }
        if let Ok(cdp) = self.cdp() {
            let expr = build_guard_disarm_js(&self.guard_token);
            let _ = cdp.call(
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            );
        }
    }

    fn drain_guard_fence(&self, sid: &str, wait_if_empty_ms: u64) -> Option<GuardIntercept> {
        if !self.cfg.guard_destructive {
            return None;
        }
        let cdp = self.cdp().ok()?;
        let expr = build_guard_drain_js(&self.guard_token, wait_if_empty_ms);
        let ev = cdp
            .call(
                "Runtime.evaluate",
                json!({
                    "expression": expr,
                    "awaitPromise": wait_if_empty_ms > 0,
                    "returnByValue": true,
                }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )
            .ok()?;
        let arr = ev.pointer("/result/value")?.as_array()?;
        arr.first()
            .and_then(|item| parse_guard_intercept_value(item, "runtime_fence"))
    }

    fn record_staged_upload(
        &mut self,
        sid: &str,
        obj_id: &str,
        explicit_selector: Option<&str>,
        ref_id: Option<&str>,
        paths: &[PathBuf],
    ) {
        let is_top_doc = self
            .cdp()
            .ok()
            .and_then(|cdp| {
                cdp.call(
                    "Runtime.callFunctionOn",
                    json!({
                        "objectId": obj_id,
                        "functionDeclaration": "function() { return Boolean(this && this.ownerDocument === window.document); }",
                        "returnByValue": true,
                    }),
                    Some(sid),
                    DEFAULT_CDP_TIMEOUT,
                )
                .ok()
            })
            .and_then(|r| r.pointer("/result/value").and_then(|v| v.as_bool()));
        if is_top_doc == Some(false) {
            return;
        }

        let computed_sel = self.cdp().ok().and_then(|cdp| {
            let res = cdp
                .call(
                    "Runtime.callFunctionOn",
                    json!({
                        "objectId": obj_id,
                        "functionDeclaration": unique_selector_for_object_js(),
                        "returnByValue": true,
                    }),
                    Some(sid),
                    DEFAULT_CDP_TIMEOUT,
                )
                .ok()?;
            res.pointer("/result/value")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        });
        let selector = computed_sel
            .or_else(|| {
                explicit_selector
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
            })
            .or_else(|| ref_id.and_then(|r| self.export_portable_selector_from_current_tab(sid, r)))
            .unwrap_or_else(|| "input[type='file']".to_string());

        let origin = self
            .query_frame_tree(sid)
            .ok()
            .map(|(top, _)| normalize_origin(&top.origin))
            .filter(|o| !o.is_empty())
            .or_else(|| {
                self.tabs
                    .get(self.current_tab)
                    .map(|t| normalize_origin(&t.url))
                    .filter(|o| !o.is_empty())
            })
            .unwrap_or_default();

        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            if paths.is_empty() {
                tab.staged_uploads.retain(|u| {
                    !(u.origin == origin
                        && (u.selector == selector
                            || explicit_selector.is_some_and(|es| u.selector == es.trim())))
                });
            } else if !origin.is_empty() {
                if let Some(slot) = tab
                    .staged_uploads
                    .iter_mut()
                    .find(|u| u.origin == origin && u.selector == selector)
                {
                    slot.paths = paths.to_vec();
                } else if tab.staged_uploads.len() < crate::forms::MAX_HANDOFF_UPLOADS {
                    tab.staged_uploads.push(StagedUpload {
                        origin,
                        selector,
                        paths: paths.to_vec(),
                    });
                }
            }
        }
    }

    fn query_frame_tree(
        &self,
        sid: &str,
    ) -> Result<(FrameOriginInfo, HashMap<String, FrameOriginInfo>), String> {
        Self::query_frame_tree_on_cdp(self.cdp()?, sid, DEFAULT_CDP_TIMEOUT)
    }

    fn eval_in_isolated_world_strict(
        &self,
        sid: &str,
        frame_id: &str,
        expression: &str,
    ) -> Result<Value, String> {
        Self::eval_in_isolated_world_on_cdp(
            self.cdp()?,
            sid,
            frame_id,
            expression,
            DEFAULT_CDP_TIMEOUT,
        )
    }

    fn is_isolated_world_unsupported_error(err: &str) -> bool {
        if err.starts_with("Failed to create isolated execution world") {
            return true;
        }
        if !err.starts_with("CDP Page.createIsolatedWorld error:") {
            return false;
        }
        let low = err.to_ascii_lowercase();
        (low.contains("page.createisolatedworld")
            && (low.contains("not found") || low.contains("wasn't found")))
            || low.contains("method not found")
            || low.contains("unknown method")
            || low.contains("not supported")
            || low.contains("unsupported")
            || low.contains("not implemented")
    }

    fn eval_in_isolated_world(
        &self,
        sid: &str,
        frame_id: &str,
        expression: &str,
    ) -> Result<Value, String> {
        if !frame_id.is_empty() {
            match Self::eval_in_isolated_world_on_cdp(
                self.cdp()?,
                sid,
                frame_id,
                expression,
                DEFAULT_CDP_TIMEOUT,
            ) {
                Ok(val) => return Ok(val),
                Err(err) if Self::is_isolated_world_unsupported_error(&err) => {}
                Err(err) => return Err(err),
            }
        }
        self.cdp()?.call(
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "returnByValue": true,
            }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )
    }

    fn apply_storage_state_to_context(
        &mut self,
        context_name: &str,
        state: &StorageState,
    ) -> Result<StorageApplySummary, String> {
        let ctx_id = self.ensure_context(context_name)?;
        let new_cookies_fp = compute_cookies_fingerprint(&state.cookies);
        let cookies_unchanged =
            self.contexts.get(context_name).and_then(|c| c.cookies_fp) == Some(new_cookies_fp);

        let (applied_cookies, dropped_invalid_cookies) = if !cookies_unchanged {
            let cookie_batch = cookies_to_cdp_params_with_stats(&state.cookies);
            let applied = cookie_batch.cookies.len();
            let dropped = cookie_batch.dropped_invalid;
            // Never wipe cookies on the primary non-incognito browser context (`ctx_id.is_empty()`),
            // so nurtured cookies inside a fingerprint/vendor profile's user-data-dir survive.
            if !ctx_id.is_empty() {
                self.cdp()?.call(
                    "Storage.clearCookies",
                    json!({ "browserContextId": &ctx_id }),
                    None,
                    DEFAULT_CDP_TIMEOUT,
                )?;
            }

            if !cookie_batch.cookies.is_empty() {
                let set_params = if ctx_id.is_empty() {
                    json!({ "cookies": cookie_batch.cookies })
                } else {
                    json!({
                        "browserContextId": &ctx_id,
                        "cookies": cookie_batch.cookies,
                    })
                };
                self.cdp()?
                    .call("Storage.setCookies", set_params, None, DEFAULT_CDP_TIMEOUT)?;
            }
            if let Some(ctx) = self.contexts.get_mut(context_name) {
                ctx.cookies_fp = Some(new_cookies_fp);
                ctx.last_cookie_counts = (applied, dropped);
            }
            (applied, dropped)
        } else {
            self.contexts
                .get(context_name)
                .map(|c| c.last_cookie_counts)
                .unwrap_or((new_cookies_fp.0, 0))
        };
        if let Some(ctx) = self.contexts.get_mut(context_name) {
            ctx.state_rev += 1;
            let next_rev = ctx.state_rev;
            let origin_index = build_origin_script_index_incremental(
                &state.origins,
                next_rev,
                Some(&ctx.origin_index),
            );
            for orig in origin_index.by_origin.keys() {
                ctx.ever_hydrated_origins.insert(orig.clone());
                ctx.removed_origins_rev.remove(orig);
            }
            let removed_now: Vec<String> = ctx
                .ever_hydrated_origins
                .iter()
                .filter(|o| !origin_index.by_origin.contains_key(*o))
                .cloned()
                .collect();
            for orig in removed_now {
                ctx.removed_origins_rev.entry(orig).or_insert(next_rev);
            }
            ctx.origin_index = origin_index;
            ctx.origins_cache = state.origins.clone();
        }

        let tab_indices: Vec<usize> = self
            .tabs
            .iter()
            .enumerate()
            .filter(|(_, t)| t.context_name == context_name)
            .map(|(i, _)| i)
            .collect();

        for idx in tab_indices {
            let sid = self.tabs[idx].session_id.clone();
            // Use browser-authoritative CDP FrameTree origin (never untrusted JS location.href)
            // and differentially update ONLY tabs whose origin revision actually changed.
            if let Ok((top_frame, _)) = self.query_frame_tree(&sid) {
                if !top_frame.url.is_empty() {
                    self.tabs[idx].url = top_frame.url.clone();
                }
                if top_frame.url.starts_with("http://") || top_frame.url.starts_with("https://") {
                    let cur_origin = normalize_origin(&top_frame.origin);
                    let desired_live: Option<(u64, String)> =
                        self.contexts.get(context_name).and_then(|c| {
                            if let Some(prebuilt) = c.origin_index.by_origin.get(&cur_origin) {
                                Some((prebuilt.rev, prebuilt.sync_source.clone()))
                            } else if let Some(&wipe_rev) = c.removed_origins_rev.get(&cur_origin) {
                                Some((
                                    wipe_rev,
                                    build_single_origin_local_storage_script(
                                        &cur_origin,
                                        &[],
                                        wipe_rev,
                                    ),
                                ))
                            } else {
                                None
                            }
                        });
                    let already_synced = match desired_live.as_ref() {
                        Some((target_rev, _)) => {
                            self.tabs[idx].init_script_id.is_some()
                                && self.tabs[idx].installed_init_origin.as_ref().is_some_and(
                                    |(orig, r)| orig == &cur_origin && *r == *target_rev,
                                )
                        }
                        None => {
                            self.tabs[idx].init_script_id.is_none()
                                && self.tabs[idx].installed_init_origin.is_none()
                        }
                    };
                    if !already_synced {
                        let _ = self.prepare_tab_init_script_for_origin(idx, &cur_origin);
                        if let Some((_, live_src)) = desired_live {
                            let _ = self.eval_in_isolated_world_strict(
                                &sid,
                                &top_frame.frame_id,
                                &live_src,
                            );
                        }
                    }
                } else {
                    let _ = self.prepare_tab_init_script_for_origin(idx, "about:blank");
                }
            } else {
                let _ = self.prepare_tab_init_script_for_origin(idx, "about:blank");
            }
        }

        Ok(StorageApplySummary {
            applied_cookies,
            dropped_invalid_cookies,
            origins: state.origins.len(),
        })
    }

    fn prepare_tab_init_script_for_origin(
        &mut self,
        tab_idx: usize,
        target_url_or_origin: &str,
    ) -> Result<(), String> {
        let Some(tab) = self.tabs.get(tab_idx) else {
            return Ok(());
        };
        let sid = tab.session_id.clone();
        let ctx_name = tab.context_name.clone();
        let prev_installed = tab.installed_init_origin.clone();
        let has_prev_id = tab.init_script_id.is_some();

        let trimmed = target_url_or_origin.trim();
        let wanted_origin = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            normalize_origin(trimmed)
        } else {
            String::new()
        };

        let (rev, desired_src) = match self.contexts.get(&ctx_name) {
            Some(ctx) if ctx.state_rev > 0 && !wanted_origin.is_empty() => {
                if let Some(prebuilt) = ctx.origin_index.by_origin.get(&wanted_origin) {
                    (prebuilt.rev, Some(prebuilt.init_source.clone()))
                } else if let Some(&wipe_rev) = ctx.removed_origins_rev.get(&wanted_origin) {
                    (
                        wipe_rev,
                        Some(build_single_origin_local_storage_script(
                            &wanted_origin,
                            &[],
                            wipe_rev,
                        )),
                    )
                } else {
                    (ctx.state_rev, None)
                }
            }
            Some(ctx) => (ctx.state_rev, None),
            None => (0, None),
        };

        let desired_marker = desired_src.as_ref().map(|_| (wanted_origin, rev));
        if prev_installed == desired_marker
            && ((desired_marker.is_some() && has_prev_id)
                || (desired_marker.is_none() && !has_prev_id))
        {
            return Ok(());
        }

        if let Some(old_id) = self.tabs[tab_idx].init_script_id.take() {
            let _ = self.cdp()?.call(
                "Page.removeScriptToEvaluateOnNewDocument",
                json!({ "identifier": old_id }),
                Some(&sid),
                DEFAULT_CDP_TIMEOUT,
            );
        }
        self.tabs[tab_idx].installed_init_origin = None;

        if let Some(src) = desired_src {
            if let Ok(r) = self.cdp()?.call(
                "Page.addScriptToEvaluateOnNewDocument",
                json!({ "source": src, "worldName": ISOLATED_WORLD_NAME }),
                Some(&sid),
                DEFAULT_CDP_TIMEOUT,
            ) {
                self.tabs[tab_idx].init_script_id = r
                    .get("identifier")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string);
                if self.tabs[tab_idx].init_script_id.is_some() {
                    self.tabs[tab_idx].installed_init_origin = desired_marker;
                }
            }
        }
        Ok(())
    }

    fn reconcile_tab_landed_origin(&mut self, tab_idx: usize) {
        let Some(tab) = self.tabs.get(tab_idx) else {
            return;
        };
        let sid = tab.session_id.clone();
        let ctx_name = tab.context_name.clone();

        let Ok((top_frame, _)) = self.query_frame_tree(&sid) else {
            return;
        };
        if !top_frame.url.is_empty() {
            if let Some(t) = self.tabs.get_mut(tab_idx) {
                t.url = top_frame.url.clone();
            }
        }
        if !(top_frame.url.starts_with("http://") || top_frame.url.starts_with("https://")) {
            let _ = self.prepare_tab_init_script_for_origin(tab_idx, "about:blank");
            return;
        }

        let landed_origin = normalize_origin(&top_frame.origin);
        if landed_origin.is_empty() {
            return;
        }

        let (rev, sync_opt) = match self.contexts.get(&ctx_name) {
            Some(ctx) if ctx.state_rev > 0 => {
                if let Some(prebuilt) = ctx.origin_index.by_origin.get(&landed_origin) {
                    (prebuilt.rev, Some(prebuilt.sync_source.clone()))
                } else if let Some(&wipe_rev) = ctx.removed_origins_rev.get(&landed_origin) {
                    (
                        wipe_rev,
                        Some(build_single_origin_local_storage_script(
                            &landed_origin,
                            &[],
                            wipe_rev,
                        )),
                    )
                } else {
                    (ctx.state_rev, None)
                }
            }
            _ => return,
        };

        let was_already_installed = self.tabs.get(tab_idx).is_some_and(|t| {
            t.init_script_id.is_some()
                && t.installed_init_origin
                    .as_ref()
                    .is_some_and(|(orig, r)| orig == &landed_origin && *r == rev)
        });

        let _ = self.prepare_tab_init_script_for_origin(tab_idx, &landed_origin);

        if !was_already_installed {
            if let Some(sync_src) = sync_opt {
                let _ = self.eval_in_isolated_world_strict(&sid, &top_frame.frame_id, &sync_src);
            }
        }
    }

    fn current_session_id(&self) -> Result<String, String> {
        self.tabs
            .get(self.current_tab)
            .map(|t| t.session_id.clone())
            .ok_or_else(|| "No active tab open".to_string())
    }

    fn require_tab_connection(&self) -> Result<(), String> {
        if self.cdp.as_ref().is_none_or(CdpPipeClient::is_closed) {
            return Err("Tab connection lost; call browser_tabs list to refresh tab IDs".to_string());
        }
        Ok(())
    }

    pub(crate) fn activate_tab_by_id_scoped(
        &mut self,
        tab_id: &str,
    ) -> Result<Option<String>, String> {
        let Some(target_idx) = self.tabs.iter().position(|t| t.target_id == tab_id) else {
            return Err(format!(
                "Unknown tabId '{}' (open tabs: {}; call browser_tabs to inspect active tab IDs)",
                tab_id,
                self.tabs.len()
            ));
        };
        self.require_tab_connection()?;
        Ok(self.activate_tab_scoped(target_idx))
    }

    fn activate_tab_scoped(&mut self, target_idx: usize) -> Option<String> {
        let prev_target_id = self.tabs.get(self.current_tab).map(|t| t.target_id.clone());
        self.current_tab = target_idx;
        self.scoped_tab_active = true;
        prev_target_id
    }

    pub(crate) fn restore_tab_after_scoped(&mut self, prev_target_id: Option<String>) {
        self.scoped_tab_active = false;
        if self.tabs.is_empty() {
            self.current_tab = 0;
            return;
        }
        if let Some(prev) = prev_target_id {
            if let Some(idx) = self.tabs.iter().position(|t| t.target_id == prev) {
                self.current_tab = idx;
                return;
            }
        }
        if self.current_tab >= self.tabs.len() {
            self.current_tab = self.tabs.len() - 1;
        }
    }

    fn resolve_tab_index_for_action(
        &self,
        action: &str,
        index: Option<usize>,
        tab_id: Option<&str>,
        default_to_current: bool,
    ) -> Result<usize, String> {
        match (tab_id, index) {
            (Some(tid), Some(idx)) => {
                let Some(found) = self.tabs.iter().position(|t| t.target_id == tid) else {
                    return Err(format!(
                        "Unknown tabId '{}' (open tabs: {}; call browser_tabs to inspect active tab IDs)",
                        tid,
                        self.tabs.len()
                    ));
                };
                if found != idx {
                    return Err(format!(
                        "Conflicting 'tabId' ('{}', index {}) and 'index' ({}) for browser_tabs action='{}'",
                        tid, found, idx, action
                    ));
                }
                Ok(found)
            }
            (Some(tid), None) => self
                .tabs
                .iter()
                .position(|t| t.target_id == tid)
                .ok_or_else(|| {
                    format!(
                        "Unknown tabId '{}' (open tabs: {}; call browser_tabs to inspect active tab IDs)",
                        tid,
                        self.tabs.len()
                    )
                }),
            (None, Some(idx)) => {
                if idx >= self.tabs.len() {
                    return Err(format!(
                        "Tab index {} out of range (open tabs: {})",
                        idx,
                        self.tabs.len()
                    ));
                }
                Ok(idx)
            }
            (None, None) => {
                if default_to_current {
                    if self.isolated_tab_expired {
                        return Err(
                            "Isolated tab expired. Use browser_tabs to create or select a tab before continuing."
                                .to_string(),
                        );
                    }
                    if self.current_tab >= self.tabs.len() {
                        return Err(format!(
                            "Tab index {} out of range (open tabs: {})",
                            self.current_tab,
                            self.tabs.len()
                        ));
                    }
                    Ok(self.current_tab)
                } else {
                    Err(format!(
                        "browser_tabs action='{}' requires 'tabId' or 'index'",
                        action
                    ))
                }
            }
        }
    }

    fn format_open_tabs(&self) -> String {
        let mut out = String::from("### Open tabs\n");
        for (i, t) in self.tabs.iter().enumerate() {
            let marker = if i == self.current_tab && !self.isolated_tab_expired {
                "(current) "
            } else {
                ""
            };
            let title = if !t.title.is_empty() {
                &t.title
            } else if t.url.is_empty() || t.url == "about:blank" {
                "about:blank"
            } else {
                "(untitled)"
            };
            let env_suffix = self
                .contexts
                .get(&t.context_name)
                .map(|c| c.env.redacted_suffix())
                .unwrap_or_default();
            let id_suffix = if t.target_id.is_empty() {
                String::new()
            } else {
                format!(" [tabId={}]", t.target_id)
            };
            out.push_str(&format!(
                "- {}: {}[{}]({}){}{}\n",
                i, marker, title, t.url, env_suffix, id_suffix
            ));
        }
        if self.isolated_tab_expired {
            out.push_str("- Status: (expired isolated session; select or create a tab)\n");
        }
        let avail_profiles = self.list_registered_profile_names();
        if !avail_profiles.is_empty() {
            out.push_str(&format!(
                "- Available profiles: {}\n",
                avail_profiles.join(", ")
            ));
        }
        if !self.isolated_tab_expired {
            if let Some(status_line) =
                Self::format_tab_status_line(self.tabs.len(), self.current_tab, &[])
            {
                out.push_str(&status_line);
            }
        }
        out
    }

    fn collect_new_popups_for_current_tab(&mut self) -> Vec<DiscoveredPageTarget> {
        let Some(cur_tab) = self.tabs.get(self.current_tab) else {
            return Vec::new();
        };
        if cur_tab.target_id.is_empty() {
            return Vec::new();
        }
        let Ok(cdp) = self.cdp() else {
            return Vec::new();
        };
        // Fast-path atomic watermark check: zero heap allocation and zero mutex lock
        // when no new page targets have been discovered since this tab last checked.
        let cur_seq = cdp.current_target_seq();
        let after_seq = cur_tab.last_observed_popup_seq;
        if cur_seq <= after_seq {
            return Vec::new();
        }
        let cur_target_id = cur_tab.target_id.clone();
        let known_ids: Vec<&str> = self.tabs.iter().map(|t| t.target_id.as_str()).collect();
        let popups = cdp.popups_for_opener_since(after_seq, &cur_target_id, &known_ids);
        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            tab.last_observed_popup_seq = cur_seq;
        }
        popups
    }

    /// Compact single-line status footer surfaced only when a page-initiated popup
    /// appeared or open tabs reached the memory-reuse threshold (0 bytes in normal 1..4 tab flows).
    fn format_tab_status_line(
        open_tabs: usize,
        current_tab: usize,
        new_popups: &[DiscoveredPageTarget],
    ) -> Option<String> {
        const TAB_REUSE_HINT_THRESHOLD: usize = 5;
        const MAX_POPUP_HINTS_PER_LINE: usize = 3;

        if new_popups.is_empty() && open_tabs < TAB_REUSE_HINT_THRESHOLD {
            return None;
        }
        let mut parts: Vec<String> = Vec::with_capacity(3);
        parts.push(format!(
            "tabs: {} open (current: {})",
            open_tabs, current_tab
        ));
        if !new_popups.is_empty() {
            let shown: Vec<String> = new_popups
                .iter()
                .take(MAX_POPUP_HINTS_PER_LINE)
                .map(|p| match (p.title.is_empty(), p.url.is_empty()) {
                    (false, false) => format!("{:?} ({})", p.title, p.url),
                    (false, true) => format!("{:?}", p.title),
                    (true, false) => p.url.clone(),
                    (true, true) => "about:blank".to_string(),
                })
                .collect();
            let extra = new_popups.len().saturating_sub(MAX_POPUP_HINTS_PER_LINE);
            let suffix = if extra > 0 {
                format!(" (+{} more)", extra)
            } else {
                String::new()
            };
            parts.push(format!(
                "new popup from tab {}: {}{}",
                current_tab,
                shown.join(", "),
                suffix
            ));
        }
        if open_tabs >= TAB_REUSE_HINT_THRESHOLD {
            parts.push(
                "consider reusing a tab via browser_navigate or closing unused tabs via browser_tabs(action=\"close\") to save RAM"
                    .to_string(),
            );
        }
        Some(format!("- Tab Status: [{}]\n", parts.join(" | ")))
    }

    fn clear_current_tab_fresh_meta(&mut self) {
        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            tab.fresh_meta = None;
        }
    }

    fn mark_current_tab_action_dispatched(&mut self) {
        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            tab.ax_dirty_without_events = true;
        }
    }

    fn store_current_tab_meta(
        &mut self,
        seqs: (u64, u64),
        url: &str,
        title: &str,
        ready_state: &str,
    ) {
        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            if !url.is_empty() {
                tab.url = url.to_string();
            }
            tab.title = title.to_string();
            tab.fresh_meta = Some((
                seqs,
                url.to_string(),
                title.to_string(),
                ready_state.to_string(),
            ));
        }
    }

    fn sync_current_page_meta(&mut self) -> Result<(String, String, String), String> {
        let sid = self.current_session_id()?;
        // Fast path: when browser-authoritative top-frame metadata is cached from
        // Page.frameNavigated / Page.navigatedWithinDocument / Page.getFrameTree,
        // verify isolated-world location.href matches cached_url in 1 CDP round-trip.
        if let Some((top_fid, cached_url)) = self.cdp()?.cached_top_frame(&sid) {
            if let Ok(ev) = self.eval_in_isolated_world(
                &sid,
                &top_fid,
                "({href: String(location.href || ''), title: String(document.title || ''), readyState: String(document.readyState || '')})",
            ) {
                if ev.get("exceptionDetails").is_none() {
                    if let Some(parsed) = ev.pointer("/result/value") {
                        let href = parsed.get("href").and_then(|v| v.as_str()).unwrap_or("");
                        if href == cached_url {
                            let title = parsed
                                .get("title")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let ready_state = parsed
                                .get("readyState")
                                .and_then(|v| v.as_str())
                                .unwrap_or("complete")
                                .to_string();
                            let seqs = (
                                self.cdp()?.current_load_seq(&sid),
                                self.cdp()?.current_mutation_seq(&sid),
                            );
                            self.store_current_tab_meta(seqs, &cached_url, &title, &ready_state);
                            return Ok((cached_url, title, ready_state));
                        }
                    }
                }
            }
        }

        // Fallback: obtain authoritative URL from browser-side CDP FrameTree (never trust main-world JS).
        let (top_frame, _) = self.query_frame_tree(&sid)?;
        let url = top_frame.url;
        let ev = self.eval_in_isolated_world(
            &sid,
            &top_frame.frame_id,
            "({title: String(document.title || ''), readyState: String(document.readyState || '')})",
        )?;
        let parsed = ev
            .pointer("/result/value")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let title = parsed
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let ready_state = parsed
            .get("readyState")
            .and_then(|v| v.as_str())
            .unwrap_or("complete")
            .to_string();
        let seqs = (
            self.cdp()?.current_load_seq(&sid),
            self.cdp()?.current_mutation_seq(&sid),
        );
        self.store_current_tab_meta(seqs, &url, &title, &ready_state);
        Ok((url, title, ready_state))
    }

    fn record_default_state_meta(&mut self, state_path: &Path, state: &StorageState) {
        self.default_state_fingerprint = file_mtime_fingerprint(state_path);
        let mut counts: HashMap<String, usize> = HashMap::new();
        for c in &state.cookies {
            let dom = c.domain.trim().trim_start_matches('.').to_ascii_lowercase();
            if !dom.is_empty() {
                *counts.entry(dom).or_insert(0) += 1;
            }
        }
        self.default_state_host_cookies = counts;
    }

    fn count_default_cookies_for_url(&self, url: &str) -> usize {
        let Some(host) = origin_host(url) else {
            return 0;
        };
        if host.is_empty() {
            return 0;
        }
        let mut total = 0usize;
        for (dom, cnt) in &self.default_state_host_cookies {
            if host_matches_domain(&host, dom) {
                total += cnt;
            }
        }
        total
    }

    fn maybe_auto_reload_default_state(&mut self) -> Option<String> {
        let is_default = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.context_name == "default")
            .unwrap_or(true);
        if !is_default {
            return None;
        }
        let state_path = self.active_default_storage_state.clone()?;
        let cur_fp = file_mtime_fingerprint(&state_path)?;
        if self.default_state_fingerprint == Some(cur_fp) {
            return None;
        }
        match load_storage_state_file(&state_path) {
            Ok(st) => {
                self.record_default_state_meta(&state_path, &st);
                match self.apply_storage_state_to_context("default", &st) {
                    Ok(summary) => {
                        if summary.dropped_invalid_cookies > 0 {
                            Some(format!(
                                "auto-reloaded {} cookie(s) from updated state file (droppedInvalidCookies={})",
                                summary.applied_cookies, summary.dropped_invalid_cookies
                            ))
                        } else {
                            Some(format!(
                                "auto-reloaded {} cookie(s) from updated state file",
                                summary.applied_cookies
                            ))
                        }
                    }
                    Err(_) => None,
                }
            }
            Err(_) => None,
        }
    }

    fn resolve_snapshot_options_with_chrome(
        &self,
        compact: Option<bool>,
        scope_modal: Option<bool>,
        include_chrome: Option<bool>,
    ) -> SnapshotOptions {
        let interactive_only = compact.unwrap_or(self.cfg.default_compact);
        let scope = scope_modal.unwrap_or(interactive_only);
        let collapse_chrome = interactive_only && !include_chrome.unwrap_or(false);
        SnapshotOptions {
            interactive_only,
            scope_modal: scope,
            collapse_chrome,
        }
    }

    fn resolve_snapshot_options(
        &self,
        compact: Option<bool>,
        scope_modal: Option<bool>,
    ) -> SnapshotOptions {
        self.resolve_snapshot_options_with_chrome(compact, scope_modal, None)
    }

    fn resolve_diff_mode(&self, diff: Option<bool>) -> bool {
        diff.unwrap_or(self.cfg.default_diff)
    }

    fn enrich_ax_nodes_with_same_origin_iframes(
        &self,
        sid: &str,
        top_nodes: Vec<Value>,
    ) -> (Vec<Value>, bool) {
        if !ax_nodes_contain_iframe(&top_nodes) {
            return (top_nodes, false);
        }
        let Ok(cdp) = self.cdp() else {
            return (top_nodes, false);
        };
        let Ok(resp) = cdp.call(
            "Page.getFrameTree",
            json!({}),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        ) else {
            return (top_nodes, false);
        };
        let Some(root) = resp
            .get("frameTree")
            .and_then(|ft| collect_frame_tree_hierarchy(ft, true))
        else {
            return (top_nodes, false);
        };
        if root.children.is_empty() {
            return (top_nodes, false);
        }

        let top_frame = root.info.clone();
        let mut attachments: Vec<ChildFrameAxAttachment> = Vec::new();
        let mut same_origin_fetched: usize = 0;
        let mut current_level: Vec<&FrameTreeEntry> = root.children.iter().collect();

        for depth in 0..=MAX_IFRAME_DEPTH {
            if current_level.is_empty() {
                break;
            }
            let owner_calls: Vec<(&str, Value, Option<&str>)> = current_level
                .iter()
                .map(|entry| {
                    (
                        "DOM.getFrameOwner",
                        json!({ "frameId": entry.info.frame_id }),
                        Some(sid),
                    )
                })
                .collect();
            let Ok(owner_results) = cdp.call_pipelined(&owner_calls, DEFAULT_CDP_TIMEOUT) else {
                break;
            };

            let mut sandbox_candidates: Vec<(&FrameTreeEntry, i64)> = Vec::new();
            for (entry, owner_res) in current_level.iter().zip(owner_results) {
                let Some(owner_bid) = owner_res
                    .ok()
                    .and_then(|v| v.get("backendNodeId").and_then(Value::as_i64))
                else {
                    continue;
                };

                if !is_same_origin_http_iframe(&top_frame, &entry.info) {
                    // Fail-closed: NEVER call Accessibility.getFullAXTree or descend into
                    // cross-origin, opaque, or non-http(s) child frames.
                    let (boundary_label, sanitized_origin) = if entry.info.origin.is_empty()
                        || entry.info.origin == "null"
                        || !(entry.info.url.starts_with("http://")
                            || entry.info.url.starts_with("https://"))
                    {
                        ("opaque/sandboxed".to_string(), None)
                    } else {
                        ("cross-origin".to_string(), Some(entry.info.origin.clone()))
                    };
                    attachments.push(ChildFrameAxAttachment {
                        frame_id: entry.info.frame_id.clone(),
                        owner_backend_node_id: owner_bid,
                        kind: ChildFrameAxKind::IsolatedBoundary {
                            boundary_label,
                            sanitized_origin,
                        },
                    });
                    continue;
                }

                if depth >= MAX_IFRAME_DEPTH || same_origin_fetched >= MAX_SAME_ORIGIN_IFRAMES {
                    attachments.push(ChildFrameAxAttachment {
                        frame_id: entry.info.frame_id.clone(),
                        owner_backend_node_id: owner_bid,
                        kind: ChildFrameAxKind::IsolatedBoundary {
                            boundary_label: "iframe limit reached".to_string(),
                            sanitized_origin: None,
                        },
                    });
                    continue;
                }

                sandbox_candidates.push((entry, owner_bid));
            }

            if sandbox_candidates.is_empty() {
                break;
            }

            // Defense-in-depth: inspect owner <iframe> attributes via DOM.describeNode to block
            // sandboxed iframes without `allow-same-origin` even if engine frameTree omitted null origin.
            let desc_calls: Vec<(&str, Value, Option<&str>)> = sandbox_candidates
                .iter()
                .map(|&(_, bid)| {
                    (
                        "DOM.describeNode",
                        json!({ "backendNodeId": bid, "depth": 0 }),
                        Some(sid),
                    )
                })
                .collect();
            let Ok(desc_results) = cdp.call_pipelined(&desc_calls, DEFAULT_CDP_TIMEOUT) else {
                break;
            };

            let mut verified_same_origin: Vec<(&FrameTreeEntry, i64)> = Vec::new();
            for ((entry, owner_bid), desc_res) in sandbox_candidates.into_iter().zip(desc_results) {
                match desc_res {
                    Ok(desc_val) if iframe_describe_is_sandboxed_opaque(&desc_val) => {
                        attachments.push(ChildFrameAxAttachment {
                            frame_id: entry.info.frame_id.clone(),
                            owner_backend_node_id: owner_bid,
                            kind: ChildFrameAxKind::IsolatedBoundary {
                                boundary_label: "opaque/sandboxed".to_string(),
                                sanitized_origin: None,
                            },
                        });
                    }
                    Ok(_) => {
                        if same_origin_fetched < MAX_SAME_ORIGIN_IFRAMES {
                            same_origin_fetched += 1;
                            verified_same_origin.push((entry, owner_bid));
                        } else {
                            attachments.push(ChildFrameAxAttachment {
                                frame_id: entry.info.frame_id.clone(),
                                owner_backend_node_id: owner_bid,
                                kind: ChildFrameAxKind::IsolatedBoundary {
                                    boundary_label: "iframe limit reached".to_string(),
                                    sanitized_origin: None,
                                },
                            });
                        }
                    }
                    Err(_) => {
                        // Fail-closed if owner element cannot be inspected (e.g. detached mid-flight).
                    }
                }
            }

            if verified_same_origin.is_empty() {
                break;
            }

            let ax_calls: Vec<(&str, Value, Option<&str>)> = verified_same_origin
                .iter()
                .map(|&(entry, _)| {
                    (
                        "Accessibility.getFullAXTree",
                        json!({ "frameId": entry.info.frame_id }),
                        Some(sid),
                    )
                })
                .collect();
            let Ok(ax_results) = cdp.call_pipelined(&ax_calls, DEFAULT_CDP_TIMEOUT) else {
                break;
            };

            let mut next_level: Vec<&FrameTreeEntry> = Vec::new();
            for ((entry, owner_bid), ax_res) in verified_same_origin.into_iter().zip(ax_results) {
                if let Ok(ax_val) = ax_res {
                    if let Some(nodes) = ax_val.get("nodes").and_then(Value::as_array) {
                        if !nodes.is_empty() {
                            attachments.push(ChildFrameAxAttachment {
                                frame_id: entry.info.frame_id.clone(),
                                owner_backend_node_id: owner_bid,
                                kind: ChildFrameAxKind::SameOrigin {
                                    nodes: nodes.clone(),
                                },
                            });
                            next_level.extend(entry.children.iter());
                        }
                    }
                }
            }
            current_level = next_level;
        }

        let merged = merge_iframe_ax_nodes(top_nodes, &attachments);
        (merged, true)
    }

    fn format_ax_nodes(
        &mut self,
        ax: &Value,
        max_chars: usize,
        opts: SnapshotOptions,
        reset_refs: bool,
    ) -> AxSnapshot {
        let nodes = ax
            .get("nodes")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let cur_nav_seq = self
            .current_session_id()
            .ok()
            .and_then(|sid| self.cdp().ok().map(|c| c.current_nav_start_seq(&sid)))
            .unwrap_or(0);
        let mut fallback_reg = RefRegistry::new();
        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            if reset_refs {
                tab.ref_registry.reset();
            }
            let mut s = format_ax_tree_with_options(nodes, max_chars, opts, &mut tab.ref_registry);
            tab.ref_map = std::mem::take(&mut s.ref_map);
            tab.scope_ref_map = std::mem::take(&mut s.scope_ref_map);
            tab.ref_frame_map = std::mem::take(&mut s.ref_frame_map);
            tab.ref_top_nav_seq = cur_nav_seq;
            s
        } else {
            format_ax_tree_with_options(nodes, max_chars, opts, &mut fallback_reg)
        }
    }

    fn store_ax_nodes_in_cache(
        &mut self,
        nodes: Vec<Value>,
        ax_seq: u64,
        load_seq: u64,
        mut_seq: u64,
        has_child_frames: bool,
    ) -> Option<Value> {
        let Some(tab) = self.tabs.get_mut(self.current_tab) else {
            return Some(json!({ "nodes": nodes }));
        };
        tab.ax_dirty_without_events = false;
        tab.has_child_frames = has_child_frames;
        if nodes.is_empty() {
            tab.ax_cache = None;
            return Some(json!({ "nodes": [] }));
        }
        if !has_child_frames {
            if let Some(c) = CachedAxTree::from_full_nodes(nodes.clone(), ax_seq, load_seq, mut_seq)
            {
                tab.ax_cache = Some(c);
                return None;
            }
        }
        tab.ax_cache = None;
        Some(json!({ "nodes": nodes }))
    }

    fn can_reuse_or_patch_ax_cache(&self, sid: &str) -> bool {
        let Ok(cdp) = self.cdp() else {
            return false;
        };
        let Some(tab) = self.tabs.get(self.current_tab) else {
            return false;
        };
        if tab.has_child_frames {
            return false;
        }
        let Some(ref cache) = tab.ax_cache else {
            return false;
        };
        if cdp.ax_events_supported(sid) {
            cdp.can_sync_ax_incrementally(sid, cache.ax_seq)
        } else {
            !tab.ax_dirty_without_events
                && cache.load_seq == cdp.current_load_seq(sid)
                && cache.mutation_seq == cdp.current_mutation_seq(sid)
        }
    }

    /// Synchronize `tab.ax_cache` via incremental `Accessibility.nodesUpdated` deltas (or 0-RTT
    /// sequence check when clean), falling back to `Accessibility.getFullAXTree` only on cold start,
    /// top-level navigation, child-frame presence, delta queue overflow, or oversized (>16,384-node) trees.
    /// Returns `Ok(None)` when `tab.ax_cache` holds the authoritative tree, or `Ok(Some(ax))` when
    /// an oversized or iframe-merged tree is returned directly.
    fn ensure_synced_ax_cache(&mut self, sid: &str) -> Result<Option<Value>, String> {
        let has_child_frames = self
            .tabs
            .get(self.current_tab)
            .is_some_and(|t| t.has_child_frames);
        let (load_seq, mut_seq, ax_supported) = {
            let c = self.cdp()?;
            (
                c.current_load_seq(sid),
                c.current_mutation_seq(sid),
                c.ax_events_supported(sid),
            )
        };

        if !has_child_frames {
            if ax_supported {
                if let Some(cached_seq) = self
                    .tabs
                    .get(self.current_tab)
                    .and_then(|t| t.ax_cache.as_ref().map(|c| c.ax_seq))
                {
                    let drain = self.cdp()?.drain_ax_deltas(sid, cached_seq);
                    match drain {
                        AxDeltaDrain::UpToDate(_) => {
                            if let Some(tab) = self.tabs.get_mut(self.current_tab) {
                                tab.ax_dirty_without_events = false;
                                if let Some(ref mut c) = tab.ax_cache {
                                    c.mark_observed(load_seq, mut_seq);
                                }
                            }
                            return Ok(None);
                        }
                        AxDeltaDrain::Deltas { patches, seq } => {
                            let patched_ok = self
                                .tabs
                                .get_mut(self.current_tab)
                                .and_then(|t| {
                                    t.ax_dirty_without_events = false;
                                    t.ax_cache.as_mut().map(|c| {
                                        c.apply_nodes_updated(&patches, seq, load_seq, mut_seq)
                                    })
                                })
                                .unwrap_or(false);
                            if patched_ok {
                                let now_has_iframe = self
                                    .tabs
                                    .get(self.current_tab)
                                    .and_then(|t| t.ax_cache.as_ref())
                                    .is_some_and(|c| ax_nodes_contain_iframe(c.nodes()));
                                if !now_has_iframe {
                                    return Ok(None);
                                }
                            }
                        }
                        AxDeltaDrain::NeedsFullReload { .. } => {}
                    }
                }
            } else if let Some(tab) = self.tabs.get(self.current_tab) {
                if !tab.ax_dirty_without_events {
                    if let Some(ref cache) = tab.ax_cache {
                        if cache.load_seq == load_seq && cache.mutation_seq == mut_seq {
                            return Ok(None);
                        }
                    }
                }
            }
        }

        let (sync_seq, ax, f_load, f_mut) = {
            let c = self.cdp()?;
            let s_seq = c.begin_ax_full_tree_sync(sid);
            let val = c.call(
                "Accessibility.getFullAXTree",
                json!({}),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )?;
            (
                s_seq,
                val,
                c.current_load_seq(sid),
                c.current_mutation_seq(sid),
            )
        };
        let top_nodes = ax
            .get("nodes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let (merged_nodes, found_child_frames) =
            self.enrich_ax_nodes_with_same_origin_iframes(sid, top_nodes);
        Ok(self.store_ax_nodes_in_cache(merged_nodes, sync_seq, f_load, f_mut, found_child_frames))
    }

    fn format_cached_or_overflow_ax(
        &mut self,
        overflow_ax: Option<&Value>,
        max_chars: usize,
        opts: SnapshotOptions,
        reset_refs: bool,
    ) -> AxSnapshot {
        if let Some(ax) = overflow_ax {
            return self.format_ax_nodes(ax, max_chars, opts, reset_refs);
        }
        let cur_nav_seq = self
            .current_session_id()
            .ok()
            .and_then(|sid| self.cdp().ok().map(|c| c.current_nav_start_seq(&sid)))
            .unwrap_or(0);
        let mut fallback_reg = RefRegistry::new();
        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            if reset_refs {
                tab.ref_registry.reset();
            }
            let nodes: &[Value] = tab.ax_cache.as_ref().map_or(&[], CachedAxTree::nodes);
            let mut s = format_ax_tree_with_options(nodes, max_chars, opts, &mut tab.ref_registry);
            tab.ref_map = std::mem::take(&mut s.ref_map);
            tab.scope_ref_map = std::mem::take(&mut s.scope_ref_map);
            tab.ref_frame_map = std::mem::take(&mut s.ref_frame_map);
            tab.ref_top_nav_seq = cur_nav_seq;
            s
        } else {
            format_ax_tree_with_options(&[], max_chars, opts, &mut fallback_reg)
        }
    }

    fn capture_snapshot(
        &mut self,
        max_chars: usize,
        opts: SnapshotOptions,
        reset_refs: bool,
    ) -> Result<AxSnapshot, String> {
        let sid = self.current_session_id()?;
        let overflow_ax = self.ensure_synced_ax_cache(&sid)?;
        Ok(self.format_cached_or_overflow_ax(overflow_ax.as_ref(), max_chars, opts, reset_refs))
    }

    fn capture_settled_snapshot(
        &mut self,
        max_chars: usize,
        opts: SnapshotOptions,
        settle_spa: bool,
        force_reset_refs: bool,
        reset_if_url_ne: Option<&str>,
    ) -> Result<(String, String, AxSnapshot), String> {
        let sid = self.current_session_id()?;
        let cur_seqs = (
            self.cdp()?.current_load_seq(&sid),
            self.cdp()?.current_mutation_seq(&sid),
        );
        let taken_fresh = self
            .tabs
            .get_mut(self.current_tab)
            .and_then(|t| t.fresh_meta.take())
            .filter(|(seqs, _, _, _)| *seqs == cur_seqs);

        let (mut url, mut title, mut ready_state, mut snap) = if let Some((_, u, t, rs)) =
            taken_fresh
        {
            let reset_refs = force_reset_refs || reset_if_url_ne.is_some_and(|prev| prev != u);
            let s = self.capture_snapshot(max_chars, opts, reset_refs)?;
            (u, t, rs, s)
        } else {
            let warm_handles = {
                let cdp = self.cdp()?;
                cdp.cached_top_frame(&sid).and_then(|(fid, curl)| {
                    cdp.get_isolated_world(&sid, &fid, ISOLATED_WORLD_NAME)
                        .map(|cid| (fid, curl, cid))
                })
            };
            if let Some((top_fid, cached_url, ctx_id)) = warm_handles {
                let can_skip_full_ax = self.can_reuse_or_patch_ax_cache(&sid);
                let meta_eval_params = json!({
                    "expression": "({href: String(location.href || ''), title: String(document.title || ''), readyState: String(document.readyState || '')})",
                    "contextId": ctx_id,
                    "returnByValue": true,
                });

                let (ev_res, ax_opt_with_seq) = if can_skip_full_ax {
                    let ev = self.cdp()?.call(
                        "Runtime.evaluate",
                        meta_eval_params,
                        Some(sid.as_str()),
                        DEFAULT_CDP_TIMEOUT,
                    );
                    (ev, None)
                } else {
                    let sync_seq = self.cdp()?.begin_ax_full_tree_sync(&sid);
                    let batch = [
                        ("Runtime.evaluate", meta_eval_params, Some(sid.as_str())),
                        ("Accessibility.getFullAXTree", json!({}), Some(sid.as_str())),
                    ];
                    let mut res_iter = self
                        .cdp()?
                        .call_pipelined(&batch, DEFAULT_CDP_TIMEOUT)?
                        .into_iter();
                    let ev_r = res_iter
                        .next()
                        .unwrap_or_else(|| Err("missing pipelined meta response".to_string()));
                    let ax_r = res_iter
                        .next()
                        .unwrap_or_else(|| Err("missing pipelined AXTree response".to_string()));
                    (ev_r, Some((sync_seq, ax_r)))
                };

                if let Err(ref e) = ev_res {
                    if Self::is_missing_context_before_exec_error(e)
                        || Self::is_destroyed_during_exec_error(e)
                    {
                        if let Ok(c) = self.cdp() {
                            c.invalidate_isolated_world(
                                &sid,
                                &top_fid,
                                ISOLATED_WORLD_NAME,
                                ctx_id,
                            );
                        }
                    }
                }

                let fast_meta = ev_res.ok().and_then(|ev| {
                    if ev.get("exceptionDetails").is_some() {
                        return None;
                    }
                    let val = ev.pointer("/result/value")?;
                    let href = val.get("href").and_then(|v| v.as_str()).unwrap_or("");
                    if href != cached_url {
                        return None;
                    }
                    let t = val
                        .get("title")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let rs = val
                        .get("readyState")
                        .and_then(|v| v.as_str())
                        .unwrap_or("complete")
                        .to_string();
                    Some((cached_url, t, rs))
                });

                let (u, t, rs) = if let Some((u, t, rs)) = fast_meta {
                    if let Some(tab) = self.tabs.get_mut(self.current_tab) {
                        if !u.is_empty() {
                            tab.url = u.clone();
                        }
                        tab.title = t.clone();
                    }
                    (u, t, rs)
                } else {
                    let synced = self.sync_current_page_meta()?;
                    self.clear_current_tab_fresh_meta();
                    synced
                };

                let reset_refs = force_reset_refs || reset_if_url_ne.is_some_and(|prev| prev != u);
                let s = match ax_opt_with_seq {
                    Some((sync_seq, Ok(ax_val))) => {
                        let (f_load, f_mut) = self
                            .cdp()
                            .map(|c| (c.current_load_seq(&sid), c.current_mutation_seq(&sid)))
                            .unwrap_or(cur_seqs);
                        let top_nodes = ax_val
                            .get("nodes")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        let (merged_nodes, found_child_frames) =
                            self.enrich_ax_nodes_with_same_origin_iframes(&sid, top_nodes);
                        let overflow = self.store_ax_nodes_in_cache(
                            merged_nodes,
                            sync_seq,
                            f_load,
                            f_mut,
                            found_child_frames,
                        );
                        self.format_cached_or_overflow_ax(
                            overflow.as_ref(),
                            max_chars,
                            opts,
                            reset_refs,
                        )
                    }
                    _ => self.capture_snapshot(max_chars, opts, reset_refs)?,
                };
                (u, t, rs, s)
            } else {
                let (u, t, rs) = self.sync_current_page_meta()?;
                self.clear_current_tab_fresh_meta();
                let reset_refs = force_reset_refs || reset_if_url_ne.is_some_and(|prev| prev != u);
                let s = self.capture_snapshot(max_chars, opts, reset_refs)?;
                (u, t, rs, s)
            }
        };

        let is_http = url.starts_with("http://") || url.starts_with("https://");
        if settle_spa && is_http && (snap.looks_like_loading_shell || ready_state != "complete") {
            let deadline = Instant::now() + SPA_HYDRATION_SETTLE_TIMEOUT;
            let mut last_mut_seq = self
                .cdp()
                .map(|c| c.current_mutation_seq(&sid))
                .unwrap_or(0);
            let mut last_load_seq = self.cdp().map(|c| c.current_load_seq(&sid)).unwrap_or(0);
            while Instant::now() < deadline
                && (snap.looks_like_loading_shell || ready_state != "complete")
            {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                let step_wait = rem.min(Duration::from_millis(120));
                let (advanced, ax_supported) = if let Ok(c) = self.cdp() {
                    let adv = c.wait_for_mutation_advance(&sid, last_mut_seq, step_wait);
                    if adv {
                        // Coalesce hydration bursts within a 12ms quiet window (capped at 24ms).
                        let coalesce_cap = Instant::now() + Duration::from_millis(24).min(rem);
                        while Instant::now() < coalesce_cap {
                            let cur_m = c.current_mutation_seq(&sid);
                            let q_wait = coalesce_cap
                                .saturating_duration_since(Instant::now())
                                .min(Duration::from_millis(12));
                            if q_wait.is_zero() || !c.wait_for_mutation_advance(&sid, cur_m, q_wait)
                            {
                                break;
                            }
                        }
                    }
                    (adv, c.ax_events_supported(&sid))
                } else {
                    thread::sleep(step_wait);
                    (false, false)
                };
                let cur_load_seq = self
                    .cdp()
                    .map(|c| c.current_load_seq(&sid))
                    .unwrap_or(last_load_seq);
                last_mut_seq = self
                    .cdp()
                    .map(|c| c.current_mutation_seq(&sid))
                    .unwrap_or(last_mut_seq);
                let load_advanced = cur_load_seq != last_load_seq;
                last_load_seq = cur_load_seq;

                if !advanced && !load_advanced && ax_supported && ready_state == "complete" {
                    continue;
                }
                if let Ok((u, t, rs)) = self.sync_current_page_meta() {
                    self.clear_current_tab_fresh_meta();
                    url = u;
                    title = t;
                    ready_state = rs;
                }
                if !ax_supported {
                    if let Some(tab) = self.tabs.get_mut(self.current_tab) {
                        tab.ax_dirty_without_events = true;
                    }
                }
                if let Ok(next_snap) = self.capture_snapshot(max_chars, opts, false) {
                    let improved = next_snap.content_lines > snap.content_lines
                        || !next_snap.looks_like_loading_shell;
                    snap = next_snap;
                    if improved && !snap.looks_like_loading_shell && ready_state == "complete" {
                        break;
                    }
                }
            }
        }
        Ok((url, title, snap))
    }

    fn append_compact_static_text_note(out: &mut String, opts: SnapshotOptions, omitted: usize) {
        if opts.interactive_only && omitted >= 3 {
            out.push_str(&format!(
                "_Note: compact snapshot omitted {} static text block(s); pass extract=\"markdown\" on navigate/click or call browser_extract_markdown / browser_snapshot(compact=false) to read full card/body text._\n",
                omitted
            ));
        }
    }

    fn strip_compact_static_text_note(out: &mut String) {
        if let Some(pos) = out.find("_Note: compact snapshot omitted ") {
            let end = out[pos..]
                .find('\n')
                .map(|off| pos + off + 1)
                .unwrap_or(out.len());
            out.replace_range(pos..end, "");
        }
    }

    fn looks_like_playwright_pseudo_selector(sel: &str) -> bool {
        sel.contains(":has-text(")
            || sel.contains(":text(")
            || sel.contains(":text-is(")
            || sel.starts_with("text=")
            || sel.starts_with("xpath=")
            || sel.contains(">>")
    }

    fn format_page_header(url: &str, title: &str, snap: Option<&AxSnapshot>) -> String {
        let mut out = format!("### Page\n- Page URL: {}\n- Page Title: {}\n", url, title);
        if let Some(s) = snap {
            if let Some(ref root_lbl) = s.scoped_root_label {
                out.push_str(&format!("- Scoped Subtree: {}\n", root_lbl));
            } else if s.modal_scoped {
                if let Some(ref m) = s.active_modal {
                    out.push_str(&format!(
                        "- Active Modal: \"{}\" (scoped; {} background control(s) suppressed)\n",
                        m, s.obscured_interactive_count
                    ));
                }
            }
            if s.same_origin_iframe_count > 0 || s.isolated_iframe_count > 0 {
                out.push_str(&format!(
                    "- Iframes: {} same-origin traversed, {} isolated\n",
                    s.same_origin_iframe_count, s.isolated_iframe_count
                ));
            }
        }
        out
    }

    fn record_last_snapshot(
        &mut self,
        url: String,
        title: String,
        entries: Vec<SnapshotEntry>,
        active_modal: Option<String>,
        opts: SnapshotOptions,
        truncated: bool,
    ) {
        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            tab.last_snapshot = Some(LastSnapshotState {
                url,
                title,
                entries,
                active_modal,
                opts,
                truncated,
            });
        }
    }

    // Populate a diff baseline after navigate(snapshot=false) so the first action
    // still detects UI changes and in-flight no-op writes consistently.
    fn ensure_baseline_snapshot(&mut self, opts: SnapshotOptions) {
        if !self
            .tabs
            .get(self.current_tab)
            .is_some_and(|t| t.last_snapshot.is_none())
        {
            return;
        }
        let (saved_refs, saved_scope_refs, saved_frame_refs) = self
            .tabs
            .get(self.current_tab)
            .map(|t| {
                (
                    t.ref_map.clone(),
                    t.scope_ref_map.clone(),
                    t.ref_frame_map.clone(),
                )
            })
            .unwrap_or_default();
        if let Ok((url, title, snap)) = self.capture_settled_snapshot(
            DEFAULT_MAX_SNAPSHOT_CHARS,
            opts,
            false,
            false,
            None,
        ) {
            if let Some(tab) = self.tabs.get_mut(self.current_tab) {
                for (k, v) in saved_refs {
                    tab.ref_map.entry(k).or_insert(v);
                }
                for (k, v) in saved_scope_refs {
                    tab.scope_ref_map.entry(k).or_insert(v);
                }
                for (k, v) in saved_frame_refs {
                    tab.ref_frame_map.entry(k).or_insert(v);
                }
            }
            self.record_last_snapshot(
                url,
                title,
                snap.entries,
                snap.active_modal,
                opts,
                snap.truncated,
            );
        }
    }

    fn dom_write_signature_js() -> &'static str {
        r#"(() => {
  let win = globalThis;
  try { if (win.top && win.top.document) win = win.top; } catch (_) {}
  const doc = win.document || ((typeof document !== 'undefined') ? document : null);
  if (!doc) return '';
  const docs = [doc];
  try {
    const frames = doc.querySelectorAll ? doc.querySelectorAll('iframe, frame') : [];
    for (let f = 0; f < frames.length && docs.length < 6; f++) {
      try { if (frames[f].contentDocument) docs.push(frames[f].contentDocument); } catch (_) {}
    }
  } catch (_) {}
  const parts = [
    (win.location) ? String(win.location.href || '') : '',
    String(doc.title || ''),
  ];
  let budget = 2500;
  for (let d = 0; d < docs.length && budget > 0; d++) {
    const root = docs[d].body || docs[d].documentElement;
    if (!root || !root.querySelectorAll) continue;
    const walk = root.querySelectorAll('*');
    parts.push(String(walk.length));
    for (let i = 0; i < walk.length && budget > 0; i++, budget--) {
      const el = walk[i];
      const tag = String(el.tagName || '');
      if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT') continue;
      const st = el.style;
      const disp = st ? (st.display + '/' + st.visibility) : '';
      const val = ('value' in el && (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT')) ? String(el.value || '') : '';
      const chk = ('checked' in el && tag === 'INPUT') ? (el.checked ? '1' : '0') : '';
      const opn = ('open' in el) ? (el.open ? '1' : '0') : '';
      const attrs = (el.hidden ? 'H' : '') + (el.disabled ? 'D' : '')
        + (el.getAttribute ? [
            el.getAttribute('role') || '',
            el.getAttribute('aria-hidden') || '',
            el.getAttribute('aria-expanded') || '',
            el.getAttribute('aria-checked') || '',
            el.getAttribute('aria-selected') || '',
            el.getAttribute('aria-invalid') || '',
            el.getAttribute('aria-busy') || '',
            el.getAttribute('aria-disabled') || '',
          ].join(',') : '');
      let directTxt = '';
      for (let c = el.firstChild; c; c = c.nextSibling) {
        if (c.nodeType === 3 && c.nodeValue) directTxt += c.nodeValue;
      }
      parts.push(tag + ':' + disp + ':' + opn + ':' + attrs + ':' + chk + ':' + val + ':' + directTxt.trim());
    }
  }
  return parts.join('\n');
})()"#
    }

    fn capture_dom_write_sig(&self, sid: &str) -> Option<String> {
        let c = self.cdp().ok()?;
        let res = c
            .call(
                "Runtime.evaluate",
                json!({
                    "expression": Self::dom_write_signature_js(),
                    "returnByValue": true,
                }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )
            .ok()?;
        res.pointer("/result/value")
            .and_then(Value::as_str)
            .map(ToString::to_string)
    }

    fn wait_condition_already_satisfied(
        &self,
        sid: &str,
        text: Option<&str>,
        text_gone: Option<&str>,
        any_text: &[String],
    ) -> bool {
        let needle = text.map(str::trim).filter(|s| !s.is_empty());
        let gone = text_gone.map(str::trim).filter(|s| !s.is_empty());
        let branches: Vec<String> = any_text
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if needle.is_none() && gone.is_none() && branches.is_empty() {
            return false;
        }
        let needle_js = serde_json::to_string(&needle).unwrap_or_else(|_| "null".to_string());
        let gone_js = serde_json::to_string(&gone).unwrap_or_else(|_| "null".to_string());
        let branches_js = serde_json::to_string(&branches).unwrap_or_else(|_| "[]".to_string());
        let expr = format!(
            r#"(() => {{
  const needle = {needle_js};
  const gone = {gone_js};
  const branches = {branches_js};
  const hasPos = Boolean(needle || branches.length);
  const isNodeVisible = (node) => {{
    let cur = node;
    while (cur && cur.nodeType === 1) {{
      if (cur.hidden) return false;
      if (cur.getAttribute && cur.getAttribute("aria-hidden") === "true") return false;
      const st = cur.style;
      if (st && (st.display === "none" || st.visibility === "hidden")) return false;
      const cl = cur.classList;
      if (cl && (cl.contains("ant-select-dropdown-hidden") || cl.contains("hidden"))) return false;
      if (cur === document.body) break;
      cur = cur.parentElement;
    }}
    return true;
  }};
  const isComputedVisible = (el) => {{
    if (!isNodeVisible(el)) return false;
    if (typeof getComputedStyle === "function") {{
      try {{
        const cs = getComputedStyle(el);
        if (cs && (cs.display === "none" || cs.visibility === "hidden")) return false;
      }} catch (_) {{}}
    }}
    return true;
  }};
  const collectVisibleDomText = (root) => {{
    if (!root) return "";
    const out = [];
    const stack = [root];
    let visited = 0;
    while (stack.length > 0 && visited < 4000) {{
      const node = stack.pop();
      visited++;
      if (!node) continue;
      if (node.nodeType === 3) {{
        const v = node.nodeValue;
        if (v && v.trim()) out.push(v);
        continue;
      }}
      if (node.nodeType !== 1) continue;
      const tag = String(node.tagName || "").toUpperCase();
      if (tag === "SCRIPT" || tag === "STYLE" || tag === "NOSCRIPT" || tag === "TEMPLATE") continue;
      if (!isComputedVisible(node)) continue;
      const kids = node.childNodes;
      if (kids && kids.length) {{
        for (let i = kids.length - 1; i >= 0; i--) {{
          stack.push(kids[i]);
        }}
      }}
    }}
    return out.join("\n");
  }};
  const matchPositive = (hay) => {{
    if (needle && hay.includes(needle)) return true;
    for (let i = 0; i < branches.length; i++) {{
      if (hay.includes(branches[i])) return true;
    }}
    return false;
  }};
  const visibleText = (document.body && document.body.innerText) ? document.body.innerText : "";
  let posOk = hasPos ? matchPositive(visibleText) : false;
  if (!gone && posOk) return true;
  let bodyText = visibleText;
  if (document.body && (gone || (hasPos && !posOk))) {{
    const domVisible = collectVisibleDomText(document.body);
    if (domVisible) {{
      bodyText = bodyText ? (bodyText + "\n" + domVisible) : domVisible;
      if (hasPos && !posOk) posOk = matchPositive(bodyText);
      if (!gone && posOk) return true;
    }}
    const ariaParts = [];
    const ariaNodes = document.body.querySelectorAll('[aria-label]');
    for (let i = 0; i < ariaNodes.length && i < 200; i++) {{
      const el = ariaNodes[i];
      if (!isNodeVisible(el)) continue;
      const al = el.getAttribute("aria-label");
      if (al) ariaParts.push(al);
    }}
    if (ariaParts.length) {{
      bodyText = bodyText + "\n" + ariaParts.join("\n");
      if (hasPos && !posOk) posOk = matchPositive(bodyText);
    }}
  }}
  const goneOk = gone ? (!bodyText.includes(gone)) : true;
  if (gone && hasPos) return goneOk && posOk;
  if (posOk) return true;
  if (gone && goneOk) return true;
  return false;
}})()"#
        );
        let Ok(c) = self.cdp() else {
            return false;
        };
        c.call(
            "Runtime.evaluate",
            json!({ "expression": expr, "returnByValue": true }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )
        .ok()
        .and_then(|v| v.pointer("/result/value").and_then(Value::as_bool))
        .unwrap_or(false)
    }

    fn format_page_response(
        &mut self,
        include_snapshot: bool,
        max_chars: usize,
        settle_spa: bool,
        opts: SnapshotOptions,
        diff_mode: bool,
        reset_refs: bool,
    ) -> Result<String, String> {
        if !include_snapshot {
            let (url, title, _) = self.sync_current_page_meta()?;
            return Ok(Self::format_page_header(&url, &title, None));
        }

        let prev = if reset_refs {
            None
        } else {
            self.tabs
                .get_mut(self.current_tab)
                .and_then(|t| t.last_snapshot.take())
        };

        let (url, title, snap) =
            self.capture_settled_snapshot(max_chars, opts, settle_spa, reset_refs, None)?;
        let mut out = Self::format_page_header(&url, &title, Some(&snap));

        let can_diff = diff_mode
            && prev.as_ref().is_some_and(|p| {
                p.url == url
                    && p.opts == opts
                    && p.active_modal == snap.active_modal
                    && !p.truncated
                    && !snap.truncated
            });

        if can_diff {
            if let Some(ref p) = prev {
                let diff = compute_snapshot_diff(&p.entries, &snap.entries);
                if diff.is_empty() && p.title == title {
                    out.push_str("\n### Diff\n(no changes since previous snapshot)\n");
                } else if diff.is_empty() {
                    out.push_str(&format!("\n### Diff\nTitle changed: \"{}\"\n", title));
                } else {
                    out.push_str("\n### Diff\n```diff\n");
                    out.push_str(&format_snapshot_diff(&diff, max_chars));
                    out.push_str("```\n");
                }
            }
        } else {
            out.push_str("\n### Snapshot\n```yaml\n");
            out.push_str(&snap.yaml);
            out.push_str("```\n");
            Self::append_compact_static_text_note(&mut out, opts, snap.omitted_static_text_count);
        }

        self.record_last_snapshot(
            url,
            title,
            snap.entries,
            snap.active_modal,
            opts,
            snap.truncated,
        );
        Ok(out)
    }

    fn wait_after_interaction(
        &mut self,
        sid: &str,
        before_url: &str,
        prev_seqs: (u64, u64),
        wait_load_ms: u64,
    ) -> (bool, bool) {
        let (prev_load_seq, prev_nav_seq) = prev_seqs;
        let probe_dur = Duration::from_millis(wait_load_ms).min(NAV_START_PROBE_WINDOW);
        let mut nav_started = false;
        let mut loaded = if !probe_dur.is_zero() {
            match self
                .cdp()
                .map(|c| c.wait_for_nav_or_load(sid, prev_load_seq, prev_nav_seq, probe_dur))
            {
                Ok(NavProbeOutcome::Loaded) => true,
                Ok(NavProbeOutcome::NavStarted) => {
                    nav_started = true;
                    false
                }
                Ok(NavProbeOutcome::Idle) | Err(_) => false,
            }
        } else {
            false
        };
        if nav_started && !loaded {
            if let Ok(cdp) = self.cdp() {
                if cdp.wait_for_load_advance(sid, prev_load_seq, Duration::from_secs(8)) {
                    loaded = true;
                }
            }
            self.clear_current_tab_fresh_meta();
        }
        let mut should_settle = loaded || nav_started;
        if let Ok((after_url, _, ready_state)) = self.sync_current_page_meta() {
            if after_url != before_url || ready_state != "complete" {
                should_settle = true;
                if !loaded && ready_state != "complete" {
                    if let Ok(cdp) = self.cdp() {
                        if cdp.wait_for_load_advance(sid, prev_load_seq, Duration::from_secs(8)) {
                            loaded = true;
                        }
                    }
                    self.clear_current_tab_fresh_meta();
                    let _ = self.sync_current_page_meta();
                }
            }
        }
        (should_settle, loaded)
    }

    fn track_no_op_streak(&mut self, action_label: &str, is_no_op: bool) -> u32 {
        let Some(tab) = self.tabs.get_mut(self.current_tab) else {
            return 0;
        };
        if !is_no_op {
            tab.consecutive_no_op = None;
            return 0;
        }
        match tab.consecutive_no_op.as_mut() {
            Some((prev_label, count)) if prev_label == action_label => {
                *count = count.saturating_add(1);
                *count
            }
            _ => {
                tab.consecutive_no_op = Some((action_label.to_string(), 1));
                1
            }
        }
    }

    fn trusted_click_supported(&self) -> bool {
        self.cfg.enable_layout || self.cfg.cdp_url.is_some() || self.default_profile_uses_launcher()
    }

    fn parse_virtual_list_blind_probe(val: &Value) -> Option<String> {
        let blind = val.get("blind").and_then(Value::as_bool).unwrap_or(false);
        if !blind {
            return None;
        }
        let reason = val
            .get("reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("virtualized list container rendered 0 items");
        Some(reason.to_string())
    }

    fn format_zero_layout_virtual_list_hint(reason: &str, promoted_needs_layout: bool) -> String {
        let route_note = if promoted_needs_layout {
            " (route marked needsLayout=true)"
        } else {
            ""
        };
        format!(
            "- Layout Hint: WARN: zero-layout mode may omit virtualized list items ({}); re-verify with sessfork-browser or restart sessfork-mcp with --layout before assuming items are absent{}\n",
            reason, route_note
        )
    }

    fn insert_header_lines(out: &mut String, header_lines: &str) {
        if header_lines.is_empty() {
            return;
        }
        if let Some(pos) = out.find("\n\n") {
            out.insert_str(pos + 1, header_lines);
        } else {
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(header_lines);
        }
    }

    fn detect_zero_layout_virtual_list_hint(&mut self, record_memory: bool) -> Option<String> {
        // Zero overhead when real layout rendering is already enabled (--layout / --cdp-url / launcher).
        if self.trusted_click_supported() {
            return None;
        }
        let (sid, url) = {
            let tab = self.tabs.get(self.current_tab)?;
            (tab.session_id.clone(), tab.url.clone())
        };
        if !(url.starts_with("http://") || url.starts_with("https://"))
            || url_looks_like_auth_wall(&url)
        {
            return None;
        }
        const VIRTUAL_LIST_BLIND_PROBE_JS: &str = r#"(() => {
  try {
    if (document.querySelector(
      '[role="dialog"][aria-modal="true"], article, [role="article"], ' +
      '[data-testid="tweet"], [data-testid="cellInnerDiv"], ' +
      '[data-testid="emptyState"], [data-testid="loginButton"]'
    )) {
      return { blind: false, reason: '' };
    }
    // Read the whole page only for a potential warning. Always inspect the live DOM.
    function checkPageText(reason) {
      const bodyText = ((document.body && document.body.innerText) || '').trim();
      if (
        bodyText.length < 40 ||
        /(no posts yet|nothing to see here|hasn't posted|还没有发帖|还没有帖子|暂无内容|暂时没有)/i.test(bodyText)
      ) {
        return { blind: false, reason: '' };
      }
      return { blind: true, reason };
    }
    const primaryCol = document.querySelector('[data-testid="primaryColumn"]');
    if (primaryCol) {
      const timeline = primaryCol.querySelector(
        'section[role="region"], [aria-label*="timeline" i], [aria-label*="时间线"], [aria-label*="時間軸"]'
      );
      if (timeline) {
        const tlText = (timeline.innerText || '').trim();
        if (tlText.length < 160) {
          return checkPageText('timeline/virtual-list skeleton rendered 0 items');
        }
      }
    }
    const virtNodes = document.querySelectorAll(
      '.ReactVirtualized__Grid, .ReactVirtualized__List, [data-virtualized], [data-testid*="virtual" i], .vue-recycle-scroller, cdk-virtual-scroll-viewport, [role="feed"]'
    );
    for (const el of virtNodes) {
      const role = (el.getAttribute('role') || '').toLowerCase();
      const isGenericFeed = role === 'feed' && !el.matches(
        '.ReactVirtualized__Grid, .ReactVirtualized__List, [data-virtualized], [data-testid*="virtual" i], .vue-recycle-scroller, cdk-virtual-scroll-viewport'
      );
      if (isGenericFeed) {
        const styleAttr = (el.getAttribute('style') || '').toLowerCase();
        const firstStyle = (el.firstElementChild && el.firstElementChild.getAttribute('style') || '').toLowerCase();
        const hasVirtStyle = /min-height|height:|position:\s*relative|transform:/i.test(styleAttr + ' ' + firstStyle);
        if (!hasVirtStyle) continue;
      }
      const hasItems = !!el.querySelector('article, [role="article"], [role="listitem"], [role="row"], li, [data-index]');
      if (!hasItems && (el.innerText || '').trim().length < 80) {
        return checkPageText('virtualized list container rendered 0 items');
      }
    }
    return { blind: false, reason: '' };
  } catch (_) {
    return { blind: false, reason: '' };
  }
})()"#;
        let eval_res = self
            .cdp()
            .ok()?
            .call(
                "Runtime.evaluate",
                json!({
                    "expression": VIRTUAL_LIST_BLIND_PROBE_JS,
                    "returnByValue": true,
                }),
                Some(&sid),
                Duration::from_secs(2),
            )
            .ok()?;
        let val = eval_res.pointer("/result/value")?;
        let reason = Self::parse_virtual_list_blind_probe(val)?;

        let mut promoted = false;
        let (_ctx_name, ctx_ephemeral, _ctx_prof) = self.current_context_trace_meta();
        if record_memory && !ctx_ephemeral {
            let nav_seq = self.cdp().ok().map_or(0, |c| c.current_nav_start_seq(&sid));
            let already_recorded = self
                .tabs
                .get(self.current_tab)
                .and_then(|t| t.last_layout_blind_recorded_nav.as_ref())
                .is_some_and(|(s, u)| *s == nav_seq && *u == url);
            if !already_recorded {
                promoted = record_site_layout_blind_hit(
                    self.trace_recorder.sessfork_root(),
                    &url,
                    ctx_ephemeral,
                );
                if let Some(tab) = self.tabs.get_mut(self.current_tab) {
                    tab.last_layout_blind_recorded_nav = Some((nav_seq, url));
                }
            }
        }
        Some(Self::format_zero_layout_virtual_list_hint(&reason, promoted))
    }

    #[cfg(test)]
    fn format_loop_guard_suffix(streak: u32) -> String {
        Self::format_loop_guard_suffix_for_mode(streak, true)
    }

    fn format_loop_guard_suffix_for_mode(streak: u32, trusted_supported: bool) -> String {
        if streak >= 2 {
            if trusted_supported {
                format!(
                    "\nLOOP_GUARD: Same action repeated {}x with 0 page changes. Stop repeating this call — retry once with trusted=true, wait with browser_wait_for, inspect a different ref/snapshot, or stop and report current state.",
                    streak
                )
            } else {
                format!(
                    "\nLOOP_GUARD: Same action repeated {}x with 0 page changes. Stop repeating this call — wait with browser_wait_for, check browser_network, inspect a different ref/snapshot, or use a layout-enabled profile (--layout) / browser_handoff if real pointer geometry is required.",
                    streak
                )
            }
        } else {
            String::new()
        }
    }

    /// Only write requests (POST/PUT/PATCH/DELETE) issued after the action count as
    /// network-side progress. Background GET polling must never mask a real NO_OP,
    /// otherwise LOOP_GUARD stops firing on pages that poll continuously.
    fn collect_triggered_writes(
        cdp: &CdpPipeClient,
        sid: &str,
        prev_net_seq: u64,
    ) -> Vec<crate::network::NetworkEntry> {
        cdp.network_entries_since(sid, prev_net_seq)
            .into_iter()
            .filter(|e| e.involves_write())
            .collect()
    }

    fn entry_still_inflight(e: &crate::network::NetworkEntry) -> bool {
        !e.failed && !e.finished
    }

    fn action_allows_learning(response: &str) -> bool {
        crate::trace::receipt_line(response)
            .is_some_and(|line| line == "OK" || line.starts_with("OK |"))
    }

    fn write_status(writes: &[&crate::network::NetworkEntry], ui_changed: bool) -> &'static str {
        // A lost reply or failed confirmation page cannot tell us whether
        // the original write took effect. Only direct HTTP errors count.
        let mut failures = 0;
        for e in writes {
            let http_error = e.status.is_some_and(|s| s >= 400);
            if e.failed || http_error {
                if !http_error || e.redirected_write.is_some() {
                    return "WRITE_UNCONFIRMED";
                }
                failures += 1;
            }
        }
        if failures > 0 && failures < writes.len() {
            "WRITE_UNCONFIRMED"
        } else if failures > 0 {
            "WRITE_FAILED"
        } else if writes.iter().any(|e| Self::entry_still_inflight(e)) {
            "PENDING_NETWORK"
        } else if ui_changed && writes.iter().all(|e| {
            e.redirected_write.is_none() && matches!(e.status, Some(200..=299))
        }) {
            "UI_CHANGED"
        } else {
            // A transport-level 2xx (possibly after a redirect) is no business receipt.
            "WRITE_UNCONFIRMED"
        }
    }

    fn format_compact_api_list(entries: &[&crate::network::NetworkEntry], limit: usize) -> String {
        let shown: Vec<String> = entries
            .iter()
            .take(limit)
            .map(|e| e.format_compact_trigger_summary())
            .collect();
        let extra = entries.len().saturating_sub(limit);
        if extra > 0 {
            format!("{}; +{} more", shown.join("; "), extra)
        } else {
            shown.join("; ")
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn format_action_response(
        &mut self,
        action_label: &str,
        before_url: &str,
        blocked: Option<&ActionBlock>,
        max_chars: usize,
        should_settle: bool,
        page_reloaded: bool,
        opts: SnapshotOptions,
        diff_mode: bool,
        prev_net_seq: Option<u64>,
        evidence: ActionEvidence,
    ) -> Result<String, String> {
        let prev = self
            .tabs
            .get_mut(self.current_tab)
            .and_then(|t| t.last_snapshot.take());

        // Fast path for explicitly blocked DOM-state actions (disabled / readonly) in diff mode when we
        // already hold a baseline snapshot: skip redundant AXTree fetch AND preserve `prev` so
        // any concurrent background DOM change is never swallowed.
        let trusted_supported = self.trusted_click_supported();
        if let Some(ActionBlock::DomState(reason)) = blocked {
            // A later blocked step does not cancel earlier dispatched batch steps.
            if diff_mode && prev_net_seq.is_none() {
                if let Some(p) = prev {
                    let streak = self.track_no_op_streak(action_label, true);
                    let loop_hint =
                        Self::format_loop_guard_suffix_for_mode(streak, trusted_supported);
                    let out = format!(
                        "### Page\n- Page URL: {}\n- Page Title: {}\n\n### Receipt\nWARNING: NO_OP | {} target is {} (0 page changes). Resolve prerequisite validation or enable the control first.{}\n",
                        p.url, p.title, action_label, reason, loop_hint
                    );
                    if let Some(tab) = self.tabs.get_mut(self.current_tab) {
                        tab.last_snapshot = Some(p);
                    }
                    return Ok(out);
                }
            }
        }

        self.mark_current_tab_action_dispatched();
        let sid_opt = self.current_session_id().ok();
        let prev_mut_seq = sid_opt
            .as_deref()
            .and_then(|s| self.cdp().ok().map(|c| c.current_mutation_seq(s)))
            .unwrap_or(0);

        let (mut url, mut title, mut snap) = self.capture_settled_snapshot(
            max_chars,
            opts,
            should_settle,
            page_reloaded,
            Some(before_url),
        )?;

        let mut prev_url = prev.as_ref().map(|p| p.url.as_str()).unwrap_or(before_url);
        let mut url_changed = url != prev_url;
        if url_changed && normalize_origin(&url) != normalize_origin(prev_url) {
            self.reconcile_tab_landed_origin(self.current_tab);
        }
        let mut title_changed = prev.as_ref().is_some_and(|p| p.title != title);
        let mut modal_changed = prev
            .as_ref()
            .is_some_and(|p| p.active_modal != snap.active_modal);

        let mut comparable = !page_reloaded
            && !url_changed
            && !modal_changed
            && !snap.truncated
            && prev
                .as_ref()
                .is_some_and(|p| p.opts == opts && !p.truncated);
        let mut diff = if comparable {
            prev.as_ref()
                .map(|p| compute_snapshot_diff(&p.entries, &snap.entries))
        } else {
            None
        };

        let mut new_popups = if blocked.is_none() {
            self.collect_new_popups_for_current_tab()
        } else {
            Vec::new()
        };

        let mut is_no_op = (blocked.is_some() && prev_net_seq.is_none())
            || (new_popups.is_empty()
                && comparable
                && !title_changed
                && diff.as_ref().is_some_and(crate::ax::SnapshotDiff::is_empty));

        // Catch short async SPA DOM/network updates with ONE event-driven bounded re-check
        // only when the immediate post-action snapshot looks like a NO_OP.
        if is_no_op && blocked.is_none() && !should_settle {
            let mut should_recheck_snapshot = true;
            if let Some(ref sid) = sid_opt {
                let mut had_write_activity = false;
                if let Ok(c) = self.cdp() {
                    let new_writes = prev_net_seq
                        .map(|seq| Self::collect_triggered_writes(c, sid, seq))
                        .unwrap_or_default();
                    had_write_activity = !new_writes.is_empty();
                    if had_write_activity {
                        if let Some(seq) = prev_net_seq {
                            if new_writes.iter().any(Self::entry_still_inflight) {
                                c.wait_for_writes_since(sid, seq, NO_OP_NETWORK_RECHECK_DELAY);
                            }
                        }
                        // The request itself is already observable. Use the same short
                        // DOM grace as an idle page instead of a second full network wait.
                        let _ = c.wait_for_mutation_advance(sid, prev_mut_seq, NO_OP_IDLE_RECHECK_DELAY);
                    } else {
                        // Unchanged pre-existing behavior for actions without new writes.
                        let recheck_budget = if c.has_inflight_network(sid) {
                            NO_OP_RECHECK_DELAY
                        } else {
                            NO_OP_IDLE_RECHECK_DELAY
                        };
                        let mut_advanced =
                            c.wait_for_mutation_advance(sid, prev_mut_seq, recheck_budget);
                        if !mut_advanced
                            && c.ax_events_supported(sid)
                            && self
                                .tabs
                                .get(self.current_tab)
                                .filter(|t| !t.has_child_frames)
                                .and_then(|t| t.ax_cache.as_ref())
                                .is_some_and(|cache| c.is_ax_cache_up_to_date(sid, cache.ax_seq))
                        {
                            should_recheck_snapshot = false;
                        }
                    }
                }
                if had_write_activity {
                    should_recheck_snapshot = true;
                }
            } else {
                thread::sleep(NO_OP_IDLE_RECHECK_DELAY);
            }
            let late_popups = self.collect_new_popups_for_current_tab();
            if !late_popups.is_empty() {
                new_popups.extend(late_popups);
                is_no_op = false;
                should_recheck_snapshot = false;
            }
            if should_recheck_snapshot {
                self.clear_current_tab_fresh_meta();
                let (u2, t2, s2) =
                    self.capture_settled_snapshot(max_chars, opts, false, false, Some(before_url))?;
                let (u2, t2, s2) = if u2 != before_url && s2.looks_like_loading_shell {
                    self.capture_settled_snapshot(max_chars, opts, true, false, None)?
                } else {
                    (u2, t2, s2)
                };
                url = u2;
                title = t2;
                snap = s2;
                prev_url = prev.as_ref().map(|p| p.url.as_str()).unwrap_or(before_url);
                url_changed = url != prev_url;
                title_changed = prev.as_ref().is_some_and(|p| p.title != title);
                modal_changed = prev
                    .as_ref()
                    .is_some_and(|p| p.active_modal != snap.active_modal);
                comparable = !page_reloaded
                    && !url_changed
                    && !modal_changed
                    && !snap.truncated
                    && prev
                        .as_ref()
                        .is_some_and(|p| p.opts == opts && !p.truncated);
                diff = if comparable {
                    prev.as_ref()
                        .map(|p| compute_snapshot_diff(&p.entries, &snap.entries))
                } else {
                    None
                };
                is_no_op = comparable
                    && !title_changed
                    && diff.as_ref().is_some_and(crate::ax::SnapshotDiff::is_empty);
            }
        }

        // Earlier form-fill steps in a batch make `is_no_op` false even when the
        // trailing submit step itself produced 0 DOM changes and left a write in flight.
        let mut post_write_dom_unchanged: Option<bool> = None;
        if !is_no_op
            && blocked.is_none()
            && !should_settle
            && !page_reloaded
            && !url_changed
            && !modal_changed
            && !title_changed
            && new_popups.is_empty()
        {
            if let (Some(pre_sig), Some(seq), Some(sid)) = (
                evidence.pre_write_dom_sig.as_deref(),
                prev_net_seq,
                sid_opt.as_deref(),
            ) {
                let has_inflight_write = self.cdp().ok().is_some_and(|c| {
                    Self::collect_triggered_writes(c, sid, seq)
                        .iter()
                        .any(Self::entry_still_inflight)
                });
                if has_inflight_write
                    && self
                        .capture_dom_write_sig(sid)
                        .as_deref()
                        .is_some_and(|cur| cur == pre_sig)
                {
                    if let Ok(c) = self.cdp() {
                        c.wait_for_writes_since(sid, seq, NO_OP_NETWORK_RECHECK_DELAY);
                        let _ = c.wait_for_mutation_advance(
                            sid,
                            prev_mut_seq,
                            NO_OP_IDLE_RECHECK_DELAY,
                        );
                    }
                    let late_popups = self.collect_new_popups_for_current_tab();
                    if !late_popups.is_empty() {
                        new_popups.extend(late_popups);
                    }
                    self.clear_current_tab_fresh_meta();
                    let (u2, t2, s2) = self.capture_settled_snapshot(
                        max_chars,
                        opts,
                        false,
                        false,
                        Some(before_url),
                    )?;
                    url = u2;
                    title = t2;
                    snap = s2;
                    prev_url = prev.as_ref().map(|p| p.url.as_str()).unwrap_or(before_url);
                    url_changed = url != prev_url;
                    title_changed = prev.as_ref().is_some_and(|p| p.title != title);
                    modal_changed = prev
                        .as_ref()
                        .is_some_and(|p| p.active_modal != snap.active_modal);
                    comparable = !page_reloaded
                        && !url_changed
                        && !modal_changed
                        && !snap.truncated
                        && prev
                            .as_ref()
                            .is_some_and(|p| p.opts == opts && !p.truncated);
                    diff = if comparable {
                        prev.as_ref()
                            .map(|p| compute_snapshot_diff(&p.entries, &snap.entries))
                    } else {
                        None
                    };
                }
            }
        }

        let triggered_write_entries: Vec<crate::network::NetworkEntry> =
            match (prev_net_seq, sid_opt.as_deref()) {
                (Some(seq), Some(sid)) => self
                    .cdp()
                    .ok()
                    .map(|c| Self::collect_triggered_writes(c, sid, seq))
                    .unwrap_or_default(),
                _ => Vec::new(),
            };
        let triggered_writes: Vec<&crate::network::NetworkEntry> =
            triggered_write_entries.iter().collect();
        let network_only_progress = blocked.is_none() && is_no_op && !triggered_writes.is_empty();
        if !triggered_writes.is_empty() || evidence.file_selected {
            is_no_op = false;
        }

        if url_changed || page_reloaded {
            if let Some(tab) = self.tabs.get_mut(self.current_tab) {
                tab.staged_uploads.clear();
                tab.consecutive_no_op = None;
            }
        }

        let download_only = evidence.download_saved && is_no_op && blocked.is_none();
        let no_op_for_streak =
            is_no_op && !download_only && !matches!(blocked, Some(ActionBlock::Guarded(_)));
        let no_op_streak = self.track_no_op_streak(action_label, no_op_for_streak);
        let loop_hint = Self::format_loop_guard_suffix_for_mode(no_op_streak, trusted_supported);

        // Build structured Action Receipt.
        let receipt = if let Some(block) = blocked.filter(|_| triggered_writes.is_empty()) {
            match block {
                ActionBlock::DomState(reason) if !is_no_op => format!(
                    "INCOMPLETE | {action_label} | Later step blocked: target is {reason}. Check earlier steps before retrying."
                ),
                ActionBlock::DomState(reason) => format!(
                    "WARNING: NO_OP | {} target is {} (0 page changes). Resolve prerequisite validation or enable the control first.{}",
                    action_label, reason, loop_hint
                ),
                ActionBlock::Guarded(intercept) => {
                    format_guard_receipt(action_label, intercept, self.cfg.handoff_enabled)
                }
            }
        } else if download_only {
            format!("DOWNLOAD_SAVED | {action_label} | File saved without a page change.")
        } else if is_no_op {
            if opts.interactive_only {
                format!(
                    "WARNING: NO_OP | {} produced 0 URL, title, modal, or interactive-control changes. Element may be disabled, obscured, already active, or awaiting prior form validation.{}",
                    action_label, loop_hint
                )
            } else {
                format!(
                    "WARNING: NO_OP | {} produced 0 URL, title, modal, or accessibility-tree changes. Element may be disabled, obscured, already active, or awaiting prior form validation.{}",
                    action_label, loop_hint
                )
            }
        } else {
            let mut parts: Vec<String> = Vec::with_capacity(4);
            if url_changed {
                parts.push(format!("URL changed: {} -> {}", prev_url, url));
            } else if page_reloaded {
                parts.push("Page reloaded".to_string());
            }
            if modal_changed {
                match snap.active_modal.as_deref() {
                    Some(m) if snap.modal_scoped => parts.push(format!(
                        "Modal opened: \"{}\" | Scoped ({} interactive, {} background suppressed)",
                        m, snap.interactive_count, snap.obscured_interactive_count
                    )),
                    Some(m) => parts.push(format!("Modal opened: \"{}\"", m)),
                    None => parts.push("Modal closed".to_string()),
                }
            }
            if title_changed && !url_changed {
                parts.push(format!("Title changed: \"{}\"", title));
            }
            if !new_popups.is_empty() {
                parts.push(format!(
                    "Opened {} popup tab(s) from tab {}",
                    new_popups.len(),
                    self.current_tab
                ));
            }
            if let Some(ref d) = diff {
                if !d.is_empty() {
                    parts.push(format!("+{} -{} elements", d.added.len(), d.removed.len()));
                }
            } else if url_changed || page_reloaded {
                parts.push(format!(
                    "{} elements ({} interactive)",
                    snap.entries.len(),
                    snap.interactive_count
                ));
            }
            if !triggered_writes.is_empty() {
                let ui_changed = !parts.is_empty();
                if ui_changed
                    && !page_reloaded
                    && !url_changed
                    && !modal_changed
                    && !title_changed
                    && new_popups.is_empty()
                {
                    if let (Some(pre_sig), Some(sid)) =
                        (evidence.pre_write_dom_sig.as_deref(), sid_opt.as_deref())
                    {
                        if triggered_writes
                            .iter()
                            .any(|e| e.failed || e.status.is_some_and(|s| s >= 400))
                        {
                            post_write_dom_unchanged =
                                self.capture_dom_write_sig(sid).map(|cur| cur == pre_sig);
                        }
                    }
                }
                let effective_ui_changed = ui_changed && post_write_dom_unchanged != Some(true);
                let mut status = Self::write_status(
                    &triggered_writes,
                    blocked.is_none() && effective_ui_changed,
                );
                // A failed background fetch alongside UI progress need not belong to
                // this action. When the action produced 0 UI progress (or was explicitly
                // waited through), keep direct HTTP errors as WRITE_FAILED.
                if status == "WRITE_FAILED"
                    && effective_ui_changed
                    && triggered_writes.iter().any(|e| {
                        e.resource_type != "Document"
                            && (e.failed || e.status.is_some_and(|s| s >= 400))
                            && (evidence.dispatch_seq.is_some_and(|seq| e.seq > seq)
                                || evidence.waited_through.is_none_or(|seq| e.seq > seq))
                    })
                {
                    status = "WRITE_UNCONFIRMED";
                    parts.push("HTTP error observed; link to this action uncertain".to_string());
                }
                if network_only_progress {
                    parts.push("0 immediate DOM changes".to_string());
                }
                parts.push(Self::format_compact_api_list(&triggered_writes, 2));
                if let Some(block) = blocked {
                    parts.push(match block {
                        ActionBlock::DomState(reason) => {
                            format!("Later step blocked: target is {reason}")
                        }
                        ActionBlock::Guarded(intercept) => {
                            format_guard_receipt(action_label, intercept, self.cfg.handoff_enabled)
                        }
                    });
                }
                format!(
                    "{status} | {action_label} | {}. Do not repeat. Verify the result via browser_network or browser_wait_for.",
                    parts.join(" | ")
                )
            } else if evidence.file_selected {
                format!("UI_CHANGED | {action_label} | File selected locally; server receipt not verified.")
            } else if parts.is_empty() {
                format!("OK | {}", action_label)
            } else {
                format!("OK | {}", parts.join(" | "))
            }
        };

        let mut out = Self::format_page_header(&url, &title, Some(&snap));
        out.push_str("\n### Receipt\n");
        out.push_str(&receipt);
        out.push('\n');

        if diff_mode && comparable {
            if !is_no_op {
                if let Some(ref d) = diff {
                    if !d.is_empty() {
                        out.push_str("\n### Diff\n```diff\n");
                        out.push_str(&format_snapshot_diff(d, max_chars));
                        out.push_str("```\n");
                    }
                }
            }
        } else {
            out.push_str("\n### Snapshot\n```yaml\n");
            out.push_str(&snap.yaml);
            out.push_str("```\n");
            Self::append_compact_static_text_note(&mut out, opts, snap.omitted_static_text_count);
        }

        if let Some(status_line) =
            Self::format_tab_status_line(self.tabs.len(), self.current_tab, &new_popups)
        {
            out.push_str(&status_line);
        }

        self.record_last_snapshot(
            url,
            title,
            snap.entries,
            snap.active_modal,
            opts,
            snap.truncated,
        );
        Ok(out)
    }

    fn resolve_target_on_cdp(
        cdp: &CdpPipeClient,
        sid: &str,
        ref_map: Option<&HashMap<String, i64>>,
        scope_ref_map: Option<&HashMap<String, i64>>,
        selector_ref_map: Option<&HashMap<String, String>>,
        ref_id: Option<&str>,
        selector: Option<&str>,
    ) -> Result<String, String> {
        if let Some(r) = ref_id.filter(|s| !s.is_empty()) {
            if let Some(bid) = ref_map.and_then(|m| m.get(r).copied()) {
                let resolved = cdp.call(
                    "DOM.resolveNode",
                    json!({ "backendNodeId": bid }),
                    Some(sid),
                    DEFAULT_CDP_TIMEOUT,
                )?;
                return resolved
                    .pointer("/object/objectId")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .ok_or_else(|| format!("Failed to resolve DOM node for ref '{}'", r));
            }

            if scope_ref_map.is_some_and(|m| m.contains_key(r)) {
                return Err(format!(
                    "Element ref '{}' is a structural container ref for browser_snapshot(ref=...), not an interactive control; snapshot it to obtain clickable [ref=eN] handles",
                    r
                ));
            }

            if let Some(mapped_sel) = selector_ref_map.and_then(|m| m.get(r).cloned()) {
                let expr = format!(
                    "document.querySelector({})",
                    serde_json::to_string(&mapped_sel).unwrap_or_else(|_| "\"\"".to_string())
                );
                let ev = cdp.call(
                    "Runtime.evaluate",
                    json!({ "expression": expr, "returnByValue": false }),
                    Some(sid),
                    DEFAULT_CDP_TIMEOUT,
                )?;
                return ev
                    .pointer("/result/objectId")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .ok_or_else(|| {
                        format!(
                            "Failed to resolve DOM node for ref '{}' (page may have updated)",
                            r
                        )
                    });
            }

            return Err(format!(
                "Element ref '{}' not found in current snapshot (run browser_snapshot, browser_inspect_forms, or browser_extract_table first)",
                r
            ));
        }

        if let Some(sel) = selector.filter(|s| !s.is_empty()) {
            let expr = format!(
                "document.querySelector({})",
                serde_json::to_string(sel).unwrap_or_else(|_| "\"\"".to_string())
            );
            let ev = cdp.call(
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": false }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )?;
            if let Some(exc) = ev.get("exceptionDetails") {
                if Self::looks_like_playwright_pseudo_selector(sel) {
                    return Err(format!(
                        "Invalid CSS selector '{}': Playwright pseudo-selectors (:has-text, text=, xpath=, >>) are not valid CSS. Use [ref=eN] from snapshot or locate the control with browser_find.",
                        sel
                    ));
                }
                return Err(format!("Invalid CSS selector '{}': {}", sel, exc));
            }
            return ev
                .pointer("/result/objectId")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| {
                    if Self::looks_like_playwright_pseudo_selector(sel) {
                        format!(
                            "No element matched '{}': Playwright pseudo-selectors (:has-text, text=, xpath=, >>) are not valid CSS. Use [ref=eN] from snapshot or locate the control with browser_find.",
                            sel
                        )
                    } else {
                        format!("No element matched CSS selector '{}'", sel)
                    }
                });
        }

        Err("Either 'ref' or 'selector' is required".to_string())
    }

    fn resolve_target_object_id(
        &self,
        sid: &str,
        ref_id: Option<&str>,
        selector: Option<&str>,
    ) -> Result<String, String> {
        let tab = self.tabs.get(self.current_tab);
        Self::resolve_target_on_cdp(
            self.cdp()?,
            sid,
            tab.map(|t| &t.ref_map),
            tab.map(|t| &t.scope_ref_map),
            tab.map(|t| &t.selector_ref_map),
            ref_id,
            selector,
        )
    }

    fn maybe_site_hint_for_current_tab(&mut self, force: bool) -> Option<String> {
        let (_, ctx_ephemeral, _) = self.current_context_trace_meta();
        if ctx_ephemeral {
            return None;
        }
        let url = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return None;
        }
        let host = validate_site_host(&url).ok()?;
        if !force
            && self
                .tabs
                .get(self.current_tab)
                .and_then(|t| t.last_hinted_host.as_deref())
                == Some(host.as_str())
        {
            return None;
        }
        let mem = load_site_memory(self.trace_recorder.sessfork_root(), &host)
            .ok()
            .flatten()?;
        let line = format_site_hint_line_for_url(&mem, Some(&url))?;
        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            tab.last_hinted_host = Some(host);
        }
        Some(line)
    }

    fn resolve_batch_target_object_id(
        &self,
        sid: &str,
        target: &BatchTarget,
    ) -> Result<String, String> {
        if target.ref_id.is_some() {
            return self.resolve_target_object_id(
                sid,
                target.ref_id.as_deref(),
                target.selector.as_deref(),
            );
        }
        if let Some(ref sel) = target.selector {
            match self.resolve_target_object_id(sid, None, Some(sel.as_str())) {
                Ok(oid) => return Ok(oid),
                Err(sel_err) => {
                    if target.role.is_none() && target.text.is_none() {
                        return Err(sel_err);
                    }
                }
            }
        }
        let cdp = self.cdp()?;

        // 1. Zero-RTT resolution from fresh per-tab CachedAxTree when up-to-date.
        let mut cached_root_bid: Option<i64> = None;
        let mut no_active_modal = true;
        if let Some(tab) = self.tabs.get(self.current_tab) {
            no_active_modal = tab
                .last_snapshot
                .as_ref()
                .is_none_or(|s| s.active_modal.is_none());
            if let Some(ref cache) = tab.ax_cache {
                cached_root_bid = cache.root_backend_node_id();
                let cache_fresh = if cdp.ax_events_supported(sid) {
                    cdp.is_ax_cache_up_to_date(sid, cache.ax_seq)
                } else {
                    !tab.ax_dirty_without_events
                        && cache.load_seq == cdp.current_load_seq(sid)
                        && cache.mutation_seq == cdp.current_mutation_seq(sid)
                };
                if cache_fresh {
                    if let Some(bid) = resolve_ax_target_backend_id(
                        cache.nodes(),
                        target.role.as_deref(),
                        target.text.as_deref(),
                        target.nth,
                    ) {
                        let resolved = cdp.call(
                            "DOM.resolveNode",
                            json!({ "backendNodeId": bid }),
                            Some(sid),
                            DEFAULT_CDP_TIMEOUT,
                        )?;
                        if let Some(oid) =
                            resolved.pointer("/object/objectId").and_then(Value::as_str)
                        {
                            return Ok(oid.to_string());
                        }
                    }
                }
            }
        }

        // 2. Targeted Accessibility.queryAXTree (<1 KB vs 1.07 MB) when no modal scopes the page.
        if no_active_modal {
            if let Some(root_bid) = cached_root_bid {
                let mut q_params = json!({ "backendNodeId": root_bid });
                if let Some(ref r) = target.role {
                    q_params["role"] = Value::String(r.clone());
                }
                if let Some(ref t) = target.text {
                    q_params["accessibleName"] = Value::String(t.clone());
                }
                if let Ok(q_res) = cdp.call(
                    "Accessibility.queryAXTree",
                    q_params,
                    Some(sid),
                    DEFAULT_CDP_TIMEOUT,
                ) {
                    let q_nodes = q_res
                        .get("nodes")
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    if let Some(bid) = resolve_ax_target_backend_id(
                        q_nodes,
                        target.role.as_deref(),
                        target.text.as_deref(),
                        target.nth,
                    ) {
                        let resolved = cdp.call(
                            "DOM.resolveNode",
                            json!({ "backendNodeId": bid }),
                            Some(sid),
                            DEFAULT_CDP_TIMEOUT,
                        )?;
                        if let Some(oid) =
                            resolved.pointer("/object/objectId").and_then(Value::as_str)
                        {
                            return Ok(oid.to_string());
                        }
                    }
                }
            }
        }

        // 3. Authoritative fallback to Accessibility.getFullAXTree.
        let ax = cdp.call(
            "Accessibility.getFullAXTree",
            json!({}),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        let nodes = ax
            .get("nodes")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let bid = resolve_ax_target_backend_id(
            nodes,
            target.role.as_deref(),
            target.text.as_deref(),
            target.nth,
        )
        .ok_or_else(|| format!("No visible element matched {}", target.display_label()))?;
        let resolved = cdp.call(
            "DOM.resolveNode",
            json!({ "backendNodeId": bid }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        resolved
            .pointer("/object/objectId")
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
            .ok_or_else(|| format!("Failed to resolve DOM node for {}", target.display_label()))
    }

    fn export_portable_selector_from_current_tab(&self, sid: &str, ref_id: &str) -> Option<String> {
        let tab = self.tabs.get(self.current_tab)?;
        if tab.ref_frame_map.contains_key(ref_id) {
            return None;
        }
        if let Some(mapped) = tab.selector_ref_map.get(ref_id) {
            return Some(mapped.clone());
        }
        let bid = tab.ref_map.get(ref_id).copied()?;
        let cdp = self.cdp().ok()?;
        let resolved = cdp
            .call(
                "DOM.resolveNode",
                json!({ "backendNodeId": bid }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )
            .ok()?;
        let obj_id = resolved.pointer("/object/objectId")?.as_str()?;
        let sel_res = cdp
            .call(
                "Runtime.callFunctionOn",
                json!({
                    "objectId": obj_id,
                    "functionDeclaration": unique_selector_for_object_js(),
                    "returnByValue": true,
                }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )
            .ok()?;
        sel_res
            .pointer("/result/value")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    }

    pub fn tool_tabs(
        &mut self,
        action: &str,
        index: Option<usize>,
        tab_id: Option<&str>,
        isolated_context: Option<&str>,
        profile: Option<&str>,
    ) -> Result<String, String> {
        let trimmed_tab_id = tab_id.map(str::trim).filter(|s| !s.is_empty());
        if trimmed_tab_id.is_some() && !matches!(action, "select" | "close") {
            return Err(
                "Parameter 'tabId' is only supported with browser_tabs action='select' or 'close'"
                    .to_string(),
            );
        }
        let loaded_profile = match (action, profile.map(str::trim).filter(|s| !s.is_empty())) {
            ("new", Some(prof_name)) => Some(
                load_named_profile(&self.cfg.profiles_dir, prof_name).map_err(|e| {
                    let avail = self.list_registered_profile_names();
                    if !avail.is_empty() && e.contains("not found") {
                        format!("{} (available local profiles: {})", e, avail.join(", "))
                    } else {
                        e
                    }
                })?,
            ),
            (_, Some(_)) => {
                return Err(
                    "Parameter 'profile' is only supported with browser_tabs action='new'"
                        .to_string(),
                );
            }
            _ => None,
        };
        if matches!(action, "select" | "close") {
            self.require_tab_connection()?;
        } else if matches!(action, "list" | "new") {
            self.ensure_started_allowing_expired()?;
        } else {
            return Err(format!(
                "Unsupported browser_tabs action '{}'; expected list, new, select, or close",
                action
            ));
        }
        match action {
            "list" => Ok(self.format_open_tabs()),
            "new" => {
                if let Some(ref loaded) = loaded_profile {
                    let ctx_name = isolated_context
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .unwrap_or_else(|| format!("profile:{}", loaded.config.name));
                    let _ = self.open_tab_in_context_with_profile(&ctx_name, Some(loaded), true)?;
                } else {
                    let ctx_name = isolated_context
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("default");
                    let _ = self.open_tab_in_context(ctx_name)?;
                }
                self.isolated_tab_expired = false;
                Ok(self.format_open_tabs())
            }
            "select" => {
                let idx = self.resolve_tab_index_for_action(
                    "select",
                    index,
                    trimmed_tab_id,
                    false,
                )?;
                self.current_tab = idx;
                self.isolated_tab_expired = false;
                let mut out = self.format_open_tabs();
                if let Some(hint) = self.maybe_site_hint_for_current_tab(false) {
                    out.push_str(&hint);
                    out.push('\n');
                }
                Ok(out)
            }
            "close" => {
                let idx =
                    self.resolve_tab_index_for_action("close", index, trimmed_tab_id, true)?;
                let removed = self.tabs.remove(idx);
                let _ = self.cdp()?.call(
                    "Target.closeTarget",
                    json!({ "targetId": removed.target_id }),
                    None,
                    DEFAULT_CDP_TIMEOUT,
                );
                // Clear session buffers AFTER Target.closeTarget finishes so trailing
                // teardown events cannot re-populate a permanently orphaned entry.
                self.cdp()?.clear_session_state(&removed.session_id);
                if removed.context_name != "default"
                    && !self
                        .tabs
                        .iter()
                        .any(|t| t.context_name == removed.context_name)
                {
                    let (was_ephem, _) =
                        self.resolve_context_ephemeral_and_profile(&removed.context_name);
                    if was_ephem {
                        let _ = self.trace_recorder.clear_context(&removed.context_name);
                    } else {
                        let _ = self.trace_recorder.stop_stream(&removed.context_name);
                    }
                }
                if self.tabs.is_empty() {
                    let _ = self.open_tab_in_context("default")?;
                } else if idx < self.current_tab {
                    self.current_tab -= 1;
                } else if self.current_tab >= self.tabs.len() {
                    self.current_tab = self.tabs.len() - 1;
                }
                Ok(self.format_open_tabs())
            }
            other => Err(format!(
                "Unsupported browser_tabs action '{}'; expected list, new, select, or close",
                other
            )),
        }
    }

    pub fn tool_set_storage_state(&mut self, filename: &str) -> Result<String, String> {
        let validated = validate_allowed_path(
            Path::new(filename),
            std::slice::from_ref(&self.cfg.output_dir),
            self.cfg.initial_storage_state.as_slice(),
        )?;
        let st = load_storage_state_file(&validated)?;
        self.ensure_started_with_state_hydration(false)?;
        let ctx_name = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.context_name.clone())
            .unwrap_or_else(|| "default".to_string());
        let summary = self.apply_storage_state_to_context(&ctx_name, &st)?;
        if ctx_name == "default" {
            self.record_default_state_meta(&validated, &st);
            self.active_default_storage_state = Some(validated);
        }
        if summary.dropped_invalid_cookies > 0 {
            Ok(format!(
                "Loaded storage state into context '{}': {} cookie(s), {} origin(s) (droppedInvalidCookies={}).",
                ctx_name, summary.applied_cookies, summary.origins, summary.dropped_invalid_cookies
            ))
        } else {
            Ok(format!(
                "Loaded storage state into context '{}': {} cookie(s), {} origin(s).",
                ctx_name, summary.applied_cookies, summary.origins
            ))
        }
    }

    pub fn tool_navigate(
        &mut self,
        url: &str,
        include_snapshot: bool,
        max_chars: usize,
        compact: Option<bool>,
        scope_modal: Option<bool>,
        include_chrome: Option<bool>,
    ) -> Result<String, String> {
        let opts = NavigateCallOptions {
            include_snapshot,
            max_chars,
            compact,
            scope_modal,
            include_chrome,
            ..NavigateCallOptions::default()
        };
        self.tool_navigate_with_options(url, &opts)
    }

    fn navigation_profile_tab(
        &mut self,
        profile: &LoadedProfile,
        new_tab: bool,
    ) -> Result<usize, String> {
        let ctx = format!("profile:{}", profile.config.name);
        if !new_tab {
            if let Some(idx) = self.tabs.iter().position(|tab| tab.context_name == ctx) {
                return Ok(idx);
            }
        }
        self.open_tab_in_context_with_profile(&ctx, Some(profile), true)
    }

    pub fn tool_navigate_with_options(
        &mut self,
        url: &str,
        nav_opts: &NavigateCallOptions,
    ) -> Result<String, String> {
        let trimmed = url.trim();
        let allowed_scheme = trimmed.starts_with("http://")
            || trimmed.starts_with("https://")
            || trimmed == "about:blank";
        if !allowed_scheme {
            return Err(format!(
                "Blocked URL '{}': only http://, https://, and about:blank are permitted",
                trimmed
            ));
        }
        if nav_opts.new_tab && nav_opts.explicit_tab_id {
            return Err("Parameters 'newTab' and 'tabId' cannot be combined".to_string());
        }
        // Do not respawn into default when the originating isolated tab went stale.
        if !nav_opts.explicit_tab_id && self.isolated_tab_expired {
            return Err(
                "Isolated tab expired. Use browser_tabs to create or select a tab before navigating."
                    .to_string(),
            );
        }
        if self.tabs.get(self.current_tab).is_some_and(|t| t.context_name != "default") {
            self.require_tab_connection()?;
            self.last_activity = Some(Instant::now());
        } else {
            self.ensure_started()?;
        }
        // Only the default context may opt into remembered profile routing.
        let (ctx_name_pre, ctx_ephemeral_pre, _) = self.current_context_trace_meta();
        let pre_mem = if !ctx_ephemeral_pre
            && nav_opts.use_site_hints
            && (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        {
            load_site_memory(self.trace_recorder.sessfork_root(), trimmed)
                .ok()
                .flatten()
        } else {
            None
        };
        let mut auto_routed_profile: Option<String> = None;
        if !nav_opts.explicit_tab_id
            && ctx_name_pre == "default"
            && !ctx_ephemeral_pre
            && self.cfg.default_profile.is_none()
            && nav_opts.use_site_hints
            && (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        {
            if let Some(ref mem) = pre_mem {
                if mem.habits.auth_wall_on_default {
                    if let Some(ref pref_name) = mem.habits.preferred_profile {
                        if let Ok(loaded) = load_named_profile(&self.cfg.profiles_dir, pref_name) {
                            if loaded.config.launcher.is_none() && !loaded.config.ephemeral {
                                match self.navigation_profile_tab(&loaded, nav_opts.new_tab) {
                                    Ok(idx) => {
                                        self.current_tab = idx;
                                        auto_routed_profile = Some(loaded.config.name);
                                    }
                                    Err(err) if nav_opts.new_tab => return Err(err),
                                    Err(_) => {}
                                }
                            }
                        }
                    }
                }
            }
        }
        if nav_opts.new_tab && auto_routed_profile.is_none() {
            self.open_tab_in_context(&ctx_name_pre)?;
        }
        let reload_note = self.maybe_auto_reload_default_state();
        let target_route = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            Some(sanitize_habit_path(trimmed))
        } else {
            None
        };
        let effective_wait_until = if !nav_opts.wait_until_explicit
            && pre_mem
                .as_ref()
                .is_some_and(|m| m.prefers_dom_content_loaded(target_route.as_deref()))
        {
            NavigationWaitUntil::DomContentLoaded
        } else {
            nav_opts.wait_until
        };
        let has_caller_wait_cond = nav_opts
            .wait_for_text
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || nav_opts
                .wait_for_text_gone
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || nav_opts
                .wait_for_any_text
                .iter()
                .any(|s| !s.trim().is_empty());
        let preset_wait = if !has_caller_wait_cond && nav_opts.use_site_hints {
            pre_mem
                .as_ref()
                .and_then(|m| m.wait_for_route(target_route.as_deref()))
        } else {
            None
        };
        let wait_key = preset_wait
            .filter(|w| nav_opts.extract == NavigateExtractMode::Markdown && w.path.is_some())
            .filter(|w| !w.wait_for_any_text.is_empty() || !w.wait_for_text_gone.is_empty())
            .map(|w| {
                let mut hasher = DefaultHasher::new();
                (
                    &ctx_name_pre,
                    trimmed,
                    &w.wait_for_any_text,
                    &w.wait_for_text_gone,
                )
                    .hash(&mut hasher);
                hasher.finish()
            });
        let paused = wait_key.is_some_and(|key| {
            self.paused_waits
                .get(&key)
                .is_some_and(|until| *until > Instant::now())
        });
        let preset_wait = preset_wait.filter(|_| !paused);
        let eff_wait_for_text = nav_opts.wait_for_text.clone();
        let eff_wait_for_text_gone = nav_opts
            .wait_for_text_gone
            .clone()
            .or_else(|| preset_wait.and_then(|w| w.wait_for_text_gone.first().cloned()));
        let eff_wait_for_any_text = if !nav_opts.wait_for_any_text.is_empty() {
            nav_opts.wait_for_any_text.clone()
        } else {
            preset_wait
                .map(|w| w.wait_for_any_text.clone())
                .unwrap_or_default()
        };

        let sid = self.current_session_id()?;
        let prev_url = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        let prev_load_seq = self.cdp()?.current_load_seq(&sid);
        let prev_dom_seq = self.cdp()?.current_dom_seq(&sid);
        let nav_timeout = Duration::from_millis(nav_opts.timeout_ms.clamp(1_000, 30_000));
        let nav_deadline = Instant::now() + nav_timeout;
        self.clear_current_tab_fresh_meta();
        self.cdp()?.clear_cached_top_frame(&sid);
        self.prepare_tab_init_script_for_origin(self.current_tab, trimmed)?;

        let is_markdown = nav_opts.extract == NavigateExtractMode::Markdown;
        let net_before = if is_markdown {
            self.cdp()?.last_network_seq(&sid)
        } else {
            0
        };
        let mut subresource_timeout_note = false;
        let page_started = Instant::now();
        match self.cdp()?.call(
            "Page.navigate",
            json!({ "url": trimmed }),
            Some(&sid),
            nav_timeout,
        ) {
            Ok(nav_res) => {
                if let Some(err_text) = nav_res.get("errorText").and_then(|v| v.as_str()) {
                    if !err_text.is_empty() {
                        return Err(navigation_error(err_text));
                    }
                }
            }
            Err(err) => {
                let dom_advanced = effective_wait_until == NavigationWaitUntil::DomContentLoaded
                    && err.contains("timed out")
                    && self.cdp()?.current_dom_seq(&sid) > prev_dom_seq;
                let landed_valid_http = dom_advanced
                    && self.query_frame_tree(&sid).is_ok_and(|(top, _)| {
                        (top.url.starts_with("http://") || top.url.starts_with("https://"))
                            && top.url != prev_url
                    });
                if landed_valid_http {
                    subresource_timeout_note = true;
                } else {
                    return Err(navigation_error(&err));
                }
            }
        }

        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            tab.trace_tab.begin_visit();
        }

        // Share the navigation budget across Markdown readiness phases. Leave
        // the independent form / snapshot wait timeouts unchanged.
        let cap_wait = |duration: Duration| {
            if is_markdown {
                duration.min(nav_deadline.saturating_duration_since(Instant::now()))
            } else {
                duration
            }
        };
        // Independent reads already have a page deadline. A streamed document
        // may still be arriving after the interactive load wait has expired.
        let isolated_read = is_markdown && std::env::var_os("SESSFORK_READ_TIMING").is_some();
        let load_wait =
            if isolated_read && effective_wait_until == NavigationWaitUntil::DomContentLoaded {
                // Leave time to classify a response (including a slow HTTP
                // error) and send it before the reader closes its pipe.
                cap_wait(nav_timeout).saturating_sub(Duration::from_millis(250))
            } else {
                cap_wait(nav_timeout.min(DEFAULT_LOAD_TIMEOUT))
            };
        let mut event_seen = true;
        if !subresource_timeout_note {
            match effective_wait_until {
                NavigationWaitUntil::DomContentLoaded => {
                    event_seen = self
                        .cdp()?
                        .wait_for_dom_advance(&sid, prev_dom_seq, load_wait);
                }
                NavigationWaitUntil::Load => {
                    let loaded = self
                        .cdp()?
                        .wait_for_load_advance(&sid, prev_load_seq, load_wait);
                    if !loaded && self.cdp()?.current_dom_seq(&sid) > prev_dom_seq {
                        subresource_timeout_note = true;
                    }
                    event_seen = loaded || subresource_timeout_note;
                }
            }
        }
        self.reconcile_tab_landed_origin(self.current_tab);

        let has_wait_cond = eff_wait_for_text
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || eff_wait_for_text_gone
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || eff_wait_for_any_text.iter().any(|s| !s.trim().is_empty());
        let mut wait_succeeded = false;
        let wait_note = if paused {
            Some("Site preset paused for this URL after a previous miss. Checking the page directly.".to_string())
        } else if has_wait_cond {
            let safe_wt = if nav_opts.wait_timeout_secs.is_finite() {
                let base = nav_opts.wait_timeout_secs.clamp(0.5, 25.0);
                if has_caller_wait_cond {
                    base
                } else {
                    base.min(8.0)
                }
            } else {
                8.0
            };
            let w_dur = cap_wait(Duration::from_secs_f64(safe_wt));
            match self.poll_wait_condition(
                &sid,
                eff_wait_for_text.as_deref(),
                eff_wait_for_text_gone.as_deref(),
                &eff_wait_for_any_text,
                w_dur,
            ) {
                Ok(msg) => {
                    wait_succeeded = true;
                    Some(msg)
                }
                Err(msg) if !has_caller_wait_cond => {
                    Some(format!("WARN: site preset not met ({msg})"))
                }
                Err(msg) => Some(format!("WARN: {msg}")),
            }
        } else {
            None
        };

        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            tab.clear_snapshot_state();
            tab.staged_uploads.clear();
            tab.last_hinted_host = None;
            tab.pending_combobox_mismatch = None;
        }
        // Skip readyState=='complete' 2.5s settle when caller or preset opted into DomContentLoaded.
        let settle = !has_wait_cond
            && !is_markdown
            && effective_wait_until == NavigationWaitUntil::Load
            && !subresource_timeout_note;
        let has_extract = nav_opts.extract != NavigateExtractMode::None;
        let snap_budget = if has_extract && nav_opts.include_snapshot {
            (nav_opts.max_chars / 2).max(512)
        } else {
            nav_opts.max_chars
        };
        let extract_budget = if has_extract && nav_opts.include_snapshot {
            nav_opts.max_chars.saturating_sub(snap_budget).max(512)
        } else {
            nav_opts.max_chars
        };
        // Settle the requested content first so a returned snapshot is not the old shell.
        let condition_met = event_seen && (!has_wait_cond || wait_succeeded);
        let extract_started = Instant::now();
        let markdown = is_markdown.then(|| {
            self.read_markdown(
                None,
                extract_budget,
                None,
                Some((nav_deadline, net_before)),
                condition_met,
                None,
            )
        });
        let extract_elapsed = extract_started.elapsed();
        if let Some(key) = wait_key {
            // Never weaken an explicit caller wait, and never treat an HTTP
            // failure, an empty response or a redirect as evidence of a stale preset.
            if !paused
                && event_seen
                && !wait_succeeded
                && self
                    .tabs
                    .get(self.current_tab)
                    .is_some_and(|t| t.url == trimmed)
                && matches!(&markdown, Some(Ok((ReadStatus::Partial, _))))
            {
                self.paused_waits.retain(|_, until| *until > Instant::now());
                if self.paused_waits.len() < 64 {
                    self.paused_waits
                        .insert(key, Instant::now() + Duration::from_secs(300));
                }
            }
        }
        let learn = condition_met
            && markdown
                .as_ref()
                .is_none_or(|r| r.as_ref().is_ok_and(|(status, _)| status.usable()));
        let opts = self.resolve_snapshot_options_with_chrome(
            nav_opts.compact,
            nav_opts.scope_modal,
            nav_opts.include_chrome,
        );
        let mut out = self.format_page_response(
            nav_opts.include_snapshot,
            snap_budget,
            settle,
            opts,
            false,
            true,
        )?;

        let mut extra_headers = String::new();
        if let Some(tid) = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.target_id.as_str())
            .filter(|s| !s.is_empty())
        {
            extra_headers.push_str(&format!("- Tab ID: {}\n", tid));
        }
        if isolated_read {
            extra_headers.push_str(&format!(
                "- Read timing ms: {} {}\n",
                extract_started.duration_since(page_started).as_millis(),
                extract_elapsed.as_millis()
            ));
        }
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            let landed_url = self
                .tabs
                .get(self.current_tab)
                .map(|t| t.url.clone())
                .unwrap_or_else(|| trimmed.to_string());
            let cookie_cnt = self.count_default_cookies_for_url(&landed_url);
            let req_is_auth = url_looks_like_auth_wall(trimmed);
            let landed_is_auth = url_looks_like_auth_wall(&landed_url);
            let mut hint_parts = Vec::new();
            if let Some(note) = reload_note {
                hint_parts.push(note);
            }
            hint_parts.push(format!("{} cookie(s) for host", cookie_cnt));
            if let Some(ref prof_name) = auto_routed_profile {
                hint_parts.push(format!(
                    "auto-routed to profile '{}' (site memory)",
                    prof_name
                ));
            }
            if !req_is_auth && landed_is_auth {
                hint_parts.push(
                    "redirected to login/auth page (run `sessfork <domain> -p \"Profile 4\"` or `browser_handoff`)"
                        .to_string(),
                );
            }
            if subresource_timeout_note {
                hint_parts.push("DOMContentLoaded ready (slow subresources skipped)".to_string());
            } else if effective_wait_until == NavigationWaitUntil::DomContentLoaded
                && !nav_opts.wait_until_explicit
            {
                hint_parts.push("site waitUntil=domcontentloaded preset applied".to_string());
            }
            extra_headers.push_str(&format!("- Auth Hint: {}\n", hint_parts.join("; ")));
            let (_ctx_name, ctx_ephemeral, ctx_profile) = self.current_context_trace_meta();
            if learn || (!req_is_auth && landed_is_auth) {
                record_site_navigation(
                    self.trace_recorder.sessfork_root(),
                    &landed_url,
                    ctx_ephemeral,
                    ctx_profile.as_deref(),
                    learn
                        && (subresource_timeout_note
                            || effective_wait_until == NavigationWaitUntil::DomContentLoaded),
                    !req_is_auth && landed_is_auth,
                );
            }
            if learn && has_caller_wait_cond && wait_succeeded {
                let wu_str = if effective_wait_until == NavigationWaitUntil::DomContentLoaded {
                    Some("domcontentloaded")
                } else {
                    None
                };
                record_site_wait_success(
                    self.trace_recorder.sessfork_root(),
                    &landed_url,
                    ctx_ephemeral,
                    wu_str,
                    nav_opts.wait_for_text.as_deref(),
                    nav_opts.wait_for_text_gone.as_deref(),
                    &nav_opts.wait_for_any_text,
                );
            }
            let layout_hint = self.detect_zero_layout_virtual_list_hint(nav_opts.use_site_hints);
            if nav_opts.use_site_hints {
                if let Some(site_hint_line) = self.maybe_site_hint_for_current_tab(true) {
                    extra_headers.push_str(&site_hint_line);
                    extra_headers.push('\n');
                }
            }
            if let Some(lh) = layout_hint {
                extra_headers.push_str(&lh);
            }
        }
        if !event_seen {
            extra_headers.push_str("- Wait Hint: WARN: navigation event deadline reached\n");
        }
        if let Some(wn) = wait_note {
            extra_headers.push_str(&format!("- Wait Hint: {}\n", wn));
        }
        if !extra_headers.is_empty() {
            if let Some(pos) = out.find("\n\n") {
                out.insert_str(pos + 1, &extra_headers);
            } else {
                out.push_str(&extra_headers);
            }
        }

        match nav_opts.extract {
            NavigateExtractMode::None => {}
            NavigateExtractMode::Markdown => {
                Self::strip_compact_static_text_note(&mut out);
                out.push('\n');
                match markdown.expect("Markdown extraction requested") {
                    Ok((_, section)) => out.push_str(&section),
                    Err(e) => out.push_str(&format!(
                        "- Read Status: ERROR\n- Extract Hint: WARN ({e})\n"
                    )),
                }
            }
            NavigateExtractMode::Forms => match self.tool_inspect_forms(None) {
                Ok(forms_resp) => {
                    out.push('\n');
                    out.push_str(&truncate_chars(&forms_resp, extract_budget));
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                }
                Err(e) => out.push_str(&format!("\n- Extract Hint: WARN ({})\n", e)),
            },
            NavigateExtractMode::Table => {
                match self.tool_extract_table(None, 0, None, 30, extract_budget) {
                    Ok(tbl_resp) => {
                        out.push('\n');
                        out.push_str(&tbl_resp);
                    }
                    Err(e) => out.push_str(&format!("\n- Extract Hint: WARN ({})\n", e)),
                }
            }
        }
        Ok(out)
    }

    pub fn tool_snapshot(
        &mut self,
        max_chars: usize,
        compact: Option<bool>,
        diff: Option<bool>,
        scope_modal: Option<bool>,
        include_chrome: Option<bool>,
    ) -> Result<String, String> {
        self.tool_snapshot_with_ref(max_chars, compact, diff, scope_modal, include_chrome, None)
    }

    pub fn tool_snapshot_with_ref(
        &mut self,
        max_chars: usize,
        compact: Option<bool>,
        diff: Option<bool>,
        scope_modal: Option<bool>,
        include_chrome: Option<bool>,
        root_ref: Option<&str>,
    ) -> Result<String, String> {
        self.ensure_started()?;
        self.clear_current_tab_fresh_meta();
        let opts = self.resolve_snapshot_options_with_chrome(compact, scope_modal, include_chrome);
        // Explicit `browser_snapshot` defaults to full view unless `diff=true` is explicitly passed.
        let diff_mode = diff.unwrap_or(false);
        let Some(raw_ref) = root_ref else {
            let mut out =
                self.format_page_response(true, max_chars, false, opts, diff_mode, false)?;
            if let Some(lh) = self.detect_zero_layout_virtual_list_hint(true) {
                Self::insert_header_lines(&mut out, &lh);
            }
            return Ok(out);
        };

        let r = raw_ref.trim();
        if r.is_empty() {
            return Err(
                "Parameter 'ref' must be a non-empty snapshot element ref (e.g. 'e1' or 'c1')"
                    .to_string(),
            );
        }

        let sid = self.current_session_id()?;
        let (url, title, _) = self.sync_current_page_meta()?;
        let cur_nav_seq = self.cdp()?.current_nav_start_seq(&sid);

        enum SubtreeRefSource {
            BackendId(i64),
            Selector(String),
        }

        let source = {
            let Some(tab) = self.tabs.get(self.current_tab) else {
                return Err(format!(
                    "Unknown or stale snapshot ref '{}': no active tab (run browser_snapshot without 'ref' first)",
                    r
                ));
            };
            let known_bid = tab
                .ref_map
                .get(r)
                .copied()
                .or_else(|| tab.scope_ref_map.get(r).copied());
            let known_sel = tab.selector_ref_map.get(r).cloned();
            if known_bid.is_none() && known_sel.is_none() {
                return Err(format!(
                    "Unknown or stale snapshot ref '{}': not found in current tab (run browser_snapshot without 'ref' first)",
                    r
                ));
            }
            if cur_nav_seq != tab.ref_top_nav_seq {
                return Err(format!(
                    "Stale snapshot ref '{}': page navigated since ref was captured (run browser_snapshot without 'ref' to refresh)",
                    r
                ));
            }
            if let Some(bid) = known_bid {
                SubtreeRefSource::BackendId(bid)
            } else if let Some(sel) = known_sel {
                SubtreeRefSource::Selector(sel)
            } else {
                return Err(format!(
                    "Unknown or stale snapshot ref '{}': not found in current tab (run browser_snapshot without 'ref' first)",
                    r
                ));
            }
        };

        let target_backend_id = match source {
            SubtreeRefSource::BackendId(bid) => {
                // Verify live DOM attachment (fail closed if node was removed/detached).
                let resolved = self.cdp()?.call(
                    "DOM.resolveNode",
                    json!({ "backendNodeId": bid }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                );
                let live_oid = resolved.ok().and_then(|v| {
                    v.pointer("/object/objectId")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                });
                let Some(oid) = live_oid else {
                    return Err(format!(
                        "Stale or detached snapshot ref '{}': DOM node no longer exists (run browser_snapshot without 'ref' to refresh)",
                        r
                    ));
                };
                if let Ok(conn_res) = self.cdp()?.call(
                    "Runtime.callFunctionOn",
                    json!({
                        "objectId": oid,
                        "functionDeclaration": "function(){ return Boolean(this && this.isConnected !== false); }",
                        "returnByValue": true,
                    }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                ) {
                    if conn_res.pointer("/result/value").and_then(Value::as_bool) == Some(false) {
                        return Err(format!(
                            "Stale or detached snapshot ref '{}': element is detached from the live DOM (run browser_snapshot without 'ref' to refresh)",
                            r
                        ));
                    }
                }
                bid
            }
            SubtreeRefSource::Selector(sel) => {
                let expr = format!(
                    "document.querySelector({})",
                    serde_json::to_string(&sel).unwrap_or_else(|_| "\"\"".to_string())
                );
                let ev = self.cdp()?.call(
                    "Runtime.evaluate",
                    json!({ "expression": expr, "returnByValue": false }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                )?;
                let Some(oid) = ev.pointer("/result/objectId").and_then(Value::as_str) else {
                    return Err(format!(
                        "Stale or detached snapshot ref '{}': selector target no longer exists in DOM (run browser_snapshot without 'ref' to refresh)",
                        r
                    ));
                };
                let desc = self.cdp()?.call(
                    "DOM.describeNode",
                    json!({ "objectId": oid, "depth": 0 }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                )?;
                let Some(bid) = desc.pointer("/node/backendNodeId").and_then(Value::as_i64) else {
                    return Err(format!(
                        "Stale or detached snapshot ref '{}': failed to inspect DOM node (run browser_snapshot without 'ref' to refresh)",
                        r
                    ));
                };
                bid
            }
        };

        // Force a fresh live AX read for subtree scoping so detached/hidden/mutated subtrees
        // never silently return stale cached nodes.
        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            tab.ax_dirty_without_events = true;
            tab.ax_cache = None;
        }
        let overflow_ax = self.ensure_synced_ax_cache(&sid)?;

        let prev_subtree = self
            .tabs
            .get_mut(self.current_tab)
            .and_then(|t| t.last_subtree_snapshot.take());

        let snap_res = {
            let Some(tab) = self.tabs.get_mut(self.current_tab) else {
                return Err(format!(
                    "Unknown or stale snapshot ref '{}': no active tab",
                    r
                ));
            };
            let nodes: &[Value] = if let Some(ref ax_val) = overflow_ax {
                ax_val
                    .get("nodes")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or(&[])
            } else {
                tab.ax_cache.as_ref().map_or(&[], CachedAxTree::nodes)
            };
            let res = format_ax_subtree_with_options(
                nodes,
                target_backend_id,
                max_chars,
                opts,
                &mut tab.ref_registry,
            );
            if let Ok(ref s) = res {
                // Merge subtree refs without wiping unrelated live refs on the same page.
                for (k, &v) in &s.ref_map {
                    tab.ref_map.insert(k.clone(), v);
                }
                for (k, &v) in &s.scope_ref_map {
                    tab.scope_ref_map.insert(k.clone(), v);
                }
                for (k, v) in &s.ref_frame_map {
                    tab.ref_frame_map.insert(k.clone(), v.clone());
                }
            }
            res
        };

        let snap = snap_res.map_err(|err| match err {
            SubtreeSnapshotError::NotFound => format!(
                "Stale or detached snapshot ref '{}': element is no longer present in the current accessibility tree (run browser_snapshot without 'ref' to refresh)",
                r
            ),
            SubtreeSnapshotError::Hidden => format!(
                "Stale or hidden snapshot ref '{}': element is hidden in the current accessibility tree (run browser_snapshot without 'ref' to refresh)",
                r
            ),
            SubtreeSnapshotError::Isolated => format!(
                "Blocked snapshot ref '{}': target belongs to an isolated cross-origin or opaque iframe (not traversed without explicit allowCrossOrigin authorization)",
                r
            ),
        })?;

        let mut out = Self::format_page_header(&url, &title, Some(&snap));
        let can_diff = diff_mode
            && prev_subtree.as_ref().is_some_and(|(prev_bid, p)| {
                *prev_bid == target_backend_id
                    && p.url == url
                    && p.opts == opts
                    && !p.truncated
                    && !snap.truncated
            });
        if can_diff {
            if let Some((_, ref p)) = prev_subtree {
                let diff = compute_snapshot_diff(&p.entries, &snap.entries);
                if diff.is_empty() && p.title == title {
                    out.push_str("\n### Diff\n(no changes since previous subtree snapshot)\n");
                } else if diff.is_empty() {
                    out.push_str(&format!("\n### Diff\nTitle changed: \"{}\"\n", title));
                } else {
                    out.push_str("\n### Diff\n```diff\n");
                    out.push_str(&format_snapshot_diff(&diff, max_chars));
                    out.push_str("```\n");
                }
            }
        } else {
            out.push_str("\n### Snapshot\n```yaml\n");
            out.push_str(&snap.yaml);
            out.push_str("```\n");
            Self::append_compact_static_text_note(&mut out, opts, snap.omitted_static_text_count);
        }

        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            tab.last_subtree_snapshot = Some((
                target_backend_id,
                LastSnapshotState {
                    url,
                    title,
                    entries: snap.entries,
                    active_modal: snap.active_modal,
                    opts,
                    truncated: snap.truncated,
                },
            ));
        }
        Ok(out)
    }

    fn execute_click_once(
        &self,
        sid: &str,
        ref_id: Option<&str>,
        selector: Option<&str>,
    ) -> Result<Option<ActionBlock>, String> {
        let obj_id = self.resolve_target_object_id(sid, ref_id, selector)?;
        self.execute_click_object(sid, &obj_id)
    }

    fn execute_click_object(&self, sid: &str, obj_id: &str) -> Result<Option<ActionBlock>, String> {
        let decl = if self.cfg.guard_destructive {
            build_click_function_decl(&self.guard_token, GUARD_DEFAULT_WINDOW_MS)
        } else {
            r#"function(){
                    const isDisabled = Boolean(
                        this.disabled
                        || (typeof this.matches === 'function' && this.matches(':disabled'))
                        || (this.getAttribute && this.getAttribute('aria-disabled') === 'true')
                    );
                    if (isDisabled) { return { blocked: 'disabled' }; }
                    if (typeof this.scrollIntoView === 'function'){ try{this.scrollIntoView({block:'center'});}catch(_){} }
                    this.focus && this.focus();
                    this.click();
                    return { blocked: null };
                }"#
            .to_string()
        };
        let click_res = self.cdp()?.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId": obj_id,
                "functionDeclaration": decl,
                "returnByValue": true,
            }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        if let Some(exc) = click_res.get("exceptionDetails") {
            return Err(format!("Click JavaScript exception: {}", exc));
        }
        if let Some(guard_val) = click_res.pointer("/result/value/guardBlocked") {
            if let Some(intercept) = parse_guard_intercept_value(guard_val, "pre_gate") {
                return Ok(Some(ActionBlock::Guarded(intercept)));
            }
        }
        Ok(click_res
            .pointer("/result/value/blocked")
            .and_then(|v| v.as_str())
            .map(|s| ActionBlock::DomState(s.to_string())))
    }

    fn execute_trusted_click_once(
        &self,
        sid: &str,
        ref_id: Option<&str>,
        selector: Option<&str>,
    ) -> Result<Option<ActionBlock>, String> {
        let obj_id = self.resolve_target_object_id(sid, ref_id, selector)?;
        let decl = if self.cfg.guard_destructive {
            build_trusted_click_prep_decl(&self.guard_token, GUARD_DEFAULT_WINDOW_MS)
        } else {
            build_untrusted_free_trusted_click_prep_decl()
        };
        let prep_res = self.cdp()?.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId": obj_id,
                "functionDeclaration": decl,
                "returnByValue": true,
            }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        if let Some(exc) = prep_res.get("exceptionDetails") {
            return Err(format!("Trusted click prep JavaScript exception: {}", exc));
        }
        if let Some(guard_val) = prep_res.pointer("/result/value/guardBlocked") {
            if let Some(intercept) = parse_guard_intercept_value(guard_val, "pre_gate") {
                return Ok(Some(ActionBlock::Guarded(intercept)));
            }
        }
        if let Some(reason) = prep_res
            .pointer("/result/value/blocked")
            .and_then(|v| v.as_str())
        {
            return Ok(Some(ActionBlock::DomState(reason.to_string())));
        }

        let vw = prep_res
            .pointer("/result/value/vw")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let vh = prep_res
            .pointer("/result/value/vh")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let has_transform = prep_res
            .pointer("/result/value/hasTransform")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let needs_hover = prep_res
            .pointer("/result/value/needsHover")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let fast_center = if !has_transform {
            prep_res.pointer("/result/value/rect").and_then(|r| {
                let x = r.get("x")?.as_f64()?;
                let y = r.get("y")?.as_f64()?;
                let w = r.get("w")?.as_f64()?;
                let h = r.get("h")?.as_f64()?;
                if x.is_finite()
                    && y.is_finite()
                    && w.is_finite()
                    && h.is_finite()
                    && w > 0.0
                    && h > 0.0
                {
                    let cx = x + w * 0.5;
                    let cy = y + h * 0.5;
                    if cx >= 0.0 && cy >= 0.0 {
                        return Some((cx, cy));
                    }
                }
                None
            })
        } else {
            None
        };

        let (cx, cy) = if let Some(center) = fast_center {
            center
        } else {
            let box_res = self.cdp()?.call(
                "DOM.getBoxModel",
                json!({ "objectId": obj_id }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )?;
            let quad: Vec<f64> = box_res
                .pointer("/model/content")
                .and_then(|v| v.as_array())
                .ok_or_else(|| {
                    "DOM.getBoxModel returned no content quad (element may be hidden or layout disabled)".to_string()
                })?
                .iter()
                .filter_map(|v| v.as_f64())
                .collect();
            compute_quad_center(&quad)?
        };

        if (vw > 0.0 && cx > vw) || (vh > 0.0 && cy > vh) {
            return Err(format!(
                "Target element center ({:.1}, {:.1}) is outside viewport ({:.0}x{:.0})",
                cx, cy, vw, vh
            ));
        }

        let move_ev = json!({
            "type": "mouseMoved",
            "x": cx,
            "y": cy,
            "button": "none",
            "buttons": 0,
        });
        let press_ev = json!({
            "type": "mousePressed",
            "x": cx,
            "y": cy,
            "button": "left",
            "buttons": 1,
            "clickCount": 1,
        });
        let release_ev = json!({
            "type": "mouseReleased",
            "x": cx,
            "y": cy,
            "button": "left",
            "buttons": 0,
            "clickCount": 1,
        });

        if needs_hover {
            self.cdp()?.call(
                "Input.dispatchMouseEvent",
                move_ev,
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )?;
            thread::sleep(Duration::from_millis(16).min(TRUSTED_CLICK_HOVER_DELAY));
            let click_batch = [
                ("Input.dispatchMouseEvent", press_ev, Some(sid)),
                ("Input.dispatchMouseEvent", release_ev, Some(sid)),
            ];
            for r in self
                .cdp()?
                .call_pipelined(&click_batch, DEFAULT_CDP_TIMEOUT)?
            {
                r?;
            }
        } else {
            let full_batch = [
                ("Input.dispatchMouseEvent", move_ev, Some(sid)),
                ("Input.dispatchMouseEvent", press_ev, Some(sid)),
                ("Input.dispatchMouseEvent", release_ev, Some(sid)),
            ];
            for r in self
                .cdp()?
                .call_pipelined(&full_batch, DEFAULT_CDP_TIMEOUT)?
            {
                r?;
            }
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tool_click(
        &mut self,
        ref_id: Option<&str>,
        selector: Option<&str>,
        trusted: bool,
        compact: Option<bool>,
        diff: Option<bool>,
        scope_modal: Option<bool>,
        extract_markdown: bool,
    ) -> Result<String, String> {
        if trusted && !self.trusted_click_supported() {
            return Err(
                "Trusted clicks require layout rendering. Restart sessfork-mcp with --layout (or attach to Chromium via --cdp-url), or omit trusted=true."
                    .to_string(),
            );
        }
        self.ensure_started()?;
        let opts = self.resolve_snapshot_options(compact, scope_modal);
        self.ensure_baseline_snapshot(opts);
        let sid = self.current_session_id()?;
        let before_url = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        let prev_seqs = (
            self.cdp()?.current_load_seq(&sid),
            self.cdp()?.current_nav_start_seq(&sid),
        );
        let click_start = Instant::now();
        let prev_dl_seq = self.cdp()?.current_download_seq();
        let prev_net_seq = self.cdp()?.last_network_seq(&sid);
        self.clear_current_tab_fresh_meta();
        let mut blocked = if trusted {
            self.execute_trusted_click_once(&sid, ref_id, selector)?
        } else {
            self.execute_click_once(&sid, ref_id, selector)?
        };

        let dispatch_seq = self.cdp()?.last_network_seq(&sid);
        let (should_settle, page_reloaded) = if blocked.is_some() {
            (false, false)
        } else {
            self.wait_after_interaction(&sid, &before_url, prev_seqs, 300)
        };
        if blocked.is_none() && self.cfg.guard_destructive && !page_reloaded {
            let wait_ms = if should_settle { 0 } else { 55 };
            if let Some(intercept) = self.drain_guard_fence(&sid, wait_ms) {
                blocked = Some(ActionBlock::Guarded(intercept));
            }
        }
        let saved_downloads = if blocked.is_some() {
            Vec::new()
        } else {
            self.harvest_downloads(&sid, prev_dl_seq, Duration::from_millis(2_500), false)
        };
        let opts = self.resolve_snapshot_options(compact, scope_modal);
        let diff_mode = self.resolve_diff_mode(diff);
        let label = format!(
            "browser_click({}{})",
            ref_id.or(selector).unwrap_or("target"),
            if trusted { ", trusted=true" } else { "" }
        );
        let mut resp = self.format_action_response(
            &label,
            &before_url,
            blocked.as_ref(),
            DEFAULT_MAX_SNAPSHOT_CHARS,
            should_settle,
            page_reloaded,
            opts,
            diff_mode,
            blocked.is_none().then_some(prev_net_seq),
            ActionEvidence {
                dispatch_seq: Some(dispatch_seq),
                download_saved: saved_downloads.iter().any(|file| file.first_seen >= click_start),
                ..Default::default()
            },
        )?;
        Self::append_download_receipt_lines(&mut resp, &saved_downloads);
        if extract_markdown && blocked.is_none() {
            Self::strip_compact_static_text_note(&mut resp);
            match self.read_markdown(None, 16_000, None, None, true, None) {
                Ok((_, full_md)) => {
                    let body = full_md
                        .find("\n### Markdown")
                        .map(|i| &full_md[i + 1..])
                        .or_else(|| full_md.find("### Markdown").map(|i| &full_md[i..]))
                        .unwrap_or(full_md.as_str());
                    resp.push('\n');
                    resp.push_str(body);
                }
                Err(e) => {
                    resp.push_str(&format!("\n- Extract Hint: WARN ({e})\n"));
                }
            }
        }
        Ok(resp)
    }

    fn execute_type_once(
        &self,
        sid: &str,
        ref_id: Option<&str>,
        selector: Option<&str>,
        text: &str,
        clear: bool,
        submit: bool,
    ) -> Result<Option<ActionBlock>, String> {
        let obj_id = self.resolve_target_object_id(sid, ref_id, selector)?;
        self.execute_type_object(sid, &obj_id, text, clear, submit)
    }

    fn execute_type_object(
        &self,
        sid: &str,
        obj_id: &str,
        text: &str,
        clear: bool,
        submit: bool,
    ) -> Result<Option<ActionBlock>, String> {
        let func = build_type_function_decl(self.cfg.guard_destructive, &self.guard_token);

        let type_res = self.cdp()?.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId": obj_id,
                "functionDeclaration": func,
                "arguments": [
                    { "value": text },
                    { "value": clear },
                    { "value": submit },
                ],
                "returnByValue": true,
            }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        if let Some(exc) = type_res.get("exceptionDetails") {
            return Err(format!("Type JavaScript exception: {}", exc));
        }
        if let Some(guard_val) = type_res.pointer("/result/value/guardBlocked") {
            if let Some(intercept) = parse_guard_intercept_value(guard_val, "pre_gate") {
                return Ok(Some(ActionBlock::Guarded(intercept)));
            }
        }
        Ok(type_res
            .pointer("/result/value/blocked")
            .and_then(|v| v.as_str())
            .map(|s| ActionBlock::DomState(s.to_string())))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tool_type(
        &mut self,
        ref_id: Option<&str>,
        selector: Option<&str>,
        text: &str,
        clear: bool,
        submit: bool,
        compact: Option<bool>,
        diff: Option<bool>,
        scope_modal: Option<bool>,
    ) -> Result<String, String> {
        self.ensure_started()?;
        let opts = self.resolve_snapshot_options(compact, scope_modal);
        self.ensure_baseline_snapshot(opts);
        let sid = self.current_session_id()?;
        let before_url = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        let prev_seqs = (
            self.cdp()?.current_load_seq(&sid),
            self.cdp()?.current_nav_start_seq(&sid),
        );
        let prev_net_seq = self.cdp()?.last_network_seq(&sid);
        self.clear_current_tab_fresh_meta();
        let blocked = self.execute_type_once(&sid, ref_id, selector, text, clear, submit)?;

        let dispatch_seq = self.cdp()?.last_network_seq(&sid);
        let (should_settle, page_reloaded) = if submit && blocked.is_none() {
            self.wait_after_interaction(&sid, &before_url, prev_seqs, 300)
        } else {
            (false, false)
        };
        let opts = self.resolve_snapshot_options(compact, scope_modal);
        let diff_mode = self.resolve_diff_mode(diff);
        let label = format!(
            "browser_type({}{})",
            ref_id.or(selector).unwrap_or("target"),
            if submit { ", submit=true" } else { "" }
        );
        self.format_action_response(
            &label,
            &before_url,
            blocked.as_ref(),
            DEFAULT_MAX_SNAPSHOT_CHARS,
            should_settle,
            page_reloaded,
            opts,
            diff_mode,
            blocked.is_none().then_some(prev_net_seq),
            ActionEvidence { dispatch_seq: Some(dispatch_seq), ..Default::default() },
        )
    }

    fn validate_upload_paths_against_roots(
        &self,
        paths: &[PathBuf],
    ) -> Result<(Vec<String>, Vec<String>), String> {
        if self.cfg.upload_roots.is_empty() {
            return Err(
                "File upload is disabled: pass one or more --upload-root <DIR> flags to allow uploading files from specific directories"
                    .to_string(),
            );
        }
        if paths.len() > MAX_UPLOAD_FILES {
            return Err(format!(
                "Parameter 'paths' accepts at most {} files per upload (got {})",
                MAX_UPLOAD_FILES,
                paths.len()
            ));
        }

        let forbidden_dirs = [self.cfg.output_dir.clone(), self.cfg.profiles_dir.clone()];
        let mut forbidden_files: Vec<PathBuf> = Vec::new();
        if let Some(ref p) = self.cfg.initial_storage_state {
            forbidden_files.push(p.clone());
        }
        if let Some(ref p) = self.active_default_storage_state {
            if !forbidden_files.contains(p) {
                forbidden_files.push(p.clone());
            }
        }
        let mut canonical_strings = Vec::with_capacity(paths.len());
        let mut basenames = Vec::with_capacity(paths.len());
        for p in paths {
            let canon = validate_upload_path(
                p,
                &self.cfg.upload_roots,
                &forbidden_dirs,
                &forbidden_files,
                self.cfg.max_upload_bytes,
            )?;
            let cdp_path = crate::native_host::strip_windows_verbatim_prefix(&canon);
            let s = cdp_path
                .to_str()
                .ok_or_else(|| "Upload file path is not valid UTF-8".to_string())?
                .to_string();
            let name = canon
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file")
                .to_string();
            canonical_strings.push(s);
            basenames.push(name);
        }
        Ok((canonical_strings, basenames))
    }

    const MOLI_SINGLE_REQUEST_UPLOAD_LIMIT_BYTES: u64 = 16 * 1024 * 1024;

    fn annotate_upload_transport_error(
        err: String,
        max_file_bytes: u64,
        is_managed_moli: bool,
    ) -> String {
        if is_managed_moli
            && max_file_bytes >= Self::MOLI_SINGLE_REQUEST_UPLOAD_LIMIT_BYTES
            && (err.contains("CDP transport is closed") || err.contains("CDP pipe is closed"))
        {
            format!(
                "{} (hint: Moli closes the CDP session when a page submits a >=16 MiB single-request upload; use sessfork-browser or --cdp-url Chromium for large media uploads)",
                err
            )
        } else {
            err
        }
    }

    fn set_file_input_on_cdp(
        cdp: &CdpPipeClient,
        sid: &str,
        obj_id: &str,
        canonical_strings: &[String],
    ) -> Result<String, String> {
        let max_file_bytes = canonical_strings
            .iter()
            .filter_map(|p| fs::metadata(p).ok().map(|m| m.len()))
            .max()
            .unwrap_or(0);
        if let Err(err) = cdp.call(
            "DOM.setFileInputFiles",
            json!({ "objectId": obj_id, "files": canonical_strings }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        ) {
            if err.contains("UnableToSetFileInput") {
                return Err(format!(
                    "{} (target must be an <input type=\"file\">; uploading multiple files requires the 'multiple' attribute)",
                    err
                ));
            }
            return Err(Self::annotate_upload_transport_error(
                err,
                max_file_bytes,
                cdp.is_managed_child(),
            ));
        }

        // DOM.setFileInputFiles already dispatches input/change. Reading the
        // selection must not trigger a second upload from a page listener.
        let mut verified_summary = String::new();
        if let Ok(sync_res) = cdp.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId": obj_id,
                "functionDeclaration": r#"function(){
                    const files = this.files ? Array.from(this.files).map(f => ({ name: f.name, size: Number(f.size || 0) })) : [];
                    return { count: files.length, files };
                }"#,
                "returnByValue": true,
            }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        ) {
            if let Some(files) = sync_res
                .pointer("/result/value/files")
                .and_then(|v| v.as_array())
            {
                let parts: Vec<String> = files
                    .iter()
                    .filter_map(|f| {
                        let name = f.get("name").and_then(|v| v.as_str())?;
                        let sz = f.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                        Some(format!("{} ({} bytes)", name, sz))
                    })
                    .collect();
                if !parts.is_empty() {
                    verified_summary = parts.join(", ");
                }
            }
        }
        Ok(verified_summary)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tool_file_upload(
        &mut self,
        ref_id: Option<&str>,
        selector: Option<&str>,
        paths: &[PathBuf],
        compact: Option<bool>,
        diff: Option<bool>,
        scope_modal: Option<bool>,
    ) -> Result<String, String> {
        let trimmed_ref = ref_id.map(str::trim).filter(|s| !s.is_empty());
        let trimmed_sel = selector.map(str::trim).filter(|s| !s.is_empty());
        if trimmed_ref.is_none() && trimmed_sel.is_none() {
            return Err("Either 'ref' or 'selector' is required".to_string());
        }
        let (canonical_strings, basenames) = self.validate_upload_paths_against_roots(paths)?;

        self.ensure_started()?;
        let opts = self.resolve_snapshot_options(compact, scope_modal);
        self.ensure_baseline_snapshot(opts);
        let sid = self.current_session_id()?;
        let before_url = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        let prev_seqs = (
            self.cdp()?.current_load_seq(&sid),
            self.cdp()?.current_nav_start_seq(&sid),
        );
        let prev_net_seq = self.cdp()?.last_network_seq(&sid);
        self.clear_current_tab_fresh_meta();
        let obj_id = self.resolve_target_object_id(&sid, trimmed_ref, trimmed_sel)?;
        let verified_raw =
            Self::set_file_input_on_cdp(self.cdp()?, &sid, &obj_id, &canonical_strings)?;
        let dispatch_seq = self.cdp()?.last_network_seq(&sid);
        self.record_staged_upload(&sid, &obj_id, trimmed_sel, trimmed_ref, paths);
        let verified_summary = if verified_raw.is_empty() {
            String::new()
        } else {
            format!("; verified: {}", verified_raw)
        };

        let (should_settle, page_reloaded) =
            self.wait_after_interaction(&sid, &before_url, prev_seqs, 150);
        let opts = self.resolve_snapshot_options(compact, scope_modal);
        let diff_mode = self.resolve_diff_mode(diff);
        let target_label = trimmed_ref.or(trimmed_sel).unwrap_or("target");
        let label = if basenames.is_empty() {
            format!("browser_file_upload({}, cleared)", target_label)
        } else {
            format!(
                "browser_file_upload({}, {} file(s): {}{})",
                target_label,
                basenames.len(),
                basenames.join(", "),
                verified_summary
            )
        };
        let mut resp = self.format_action_response(
            &label,
            &before_url,
            None,
            DEFAULT_MAX_SNAPSHOT_CHARS,
            should_settle,
            page_reloaded,
            opts,
            diff_mode,
            Some(prev_net_seq),
            ActionEvidence {
                dispatch_seq: Some(dispatch_seq),
                file_selected: !verified_raw.is_empty(),
                ..Default::default()
            },
        )?;
        if !verified_summary.is_empty() {
            let line = format!(
                "\n- Upload Verified: {}",
                verified_summary.trim_start_matches("; verified: ")
            );
            if let Some(pos) = resp.find("\n### Receipt\n") {
                let insert_at = resp[pos + 13..]
                    .find('\n')
                    .map(|off| pos + 13 + off)
                    .unwrap_or(resp.len());
                resp.insert_str(insert_at, &line);
            } else {
                resp.push_str(&line);
                resp.push('\n');
            }
        }
        Ok(resp)
    }

    fn resolve_dialog_key_decision(
        key: &str,
        dialog: &ActiveJsDialog,
        guard_destructive: bool,
    ) -> Result<bool, &'static str> {
        if key == " " {
            return if guard_destructive && dialog.dialog_type != "alert" {
                Err("guard_blocked")
            } else {
                Ok(true)
            };
        }
        match key.trim() {
            "Escape" | "Esc" | "Cancel" => Ok(false),
            k if is_activation_key(k) => {
                if guard_destructive && dialog.dialog_type != "alert" {
                    Err("guard_blocked")
                } else {
                    Ok(true)
                }
            }
            _ => Err("unsupported_key"),
        }
    }

    fn format_dialog_guard_blocked_response(
        &self,
        label: &str,
        dialog: &ActiveJsDialog,
        before_url: &str,
    ) -> String {
        let summary = if dialog.message.is_empty() {
            format!("JavaScript {} dialog", dialog.dialog_type)
        } else {
            format!(
                "JavaScript {} dialog: {}",
                dialog.dialog_type, dialog.message
            )
        };
        let intercept = GuardIntercept {
            layer: "dialog_gate",
            kind: dialog.dialog_type.clone(),
            target_summary: summary,
            signal: "native_js_dialog_confirm".to_string(),
            dirty_controls: 0,
        };
        let receipt = format_guard_receipt(label, &intercept, self.cfg.handoff_enabled);
        let cur_title = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.title.as_str())
            .unwrap_or("");
        let mut out = Self::format_page_header(before_url, cur_title, None);
        out.push_str("\n### Receipt\n");
        out.push_str(&receipt);
        out.push_str("\n- Dialog Hint: Dismiss safely with browser_press_key(key=\"Escape\").\n");
        out
    }

    fn handle_active_js_dialog(
        &mut self,
        sid: &str,
        key: &str,
        dialog: &ActiveJsDialog,
        before_url: &str,
        prev_seqs: (u64, u64),
        view: (Option<bool>, Option<bool>, Option<bool>),
    ) -> Result<String, String> {
        let (compact, diff, scope_modal) = view;
        let label = format!("browser_press_key({})", key);
        let accept =
            match Self::resolve_dialog_key_decision(key, dialog, self.cfg.guard_destructive) {
                Ok(accept) => accept,
                Err("guard_blocked") => {
                    return Ok(
                        self.format_dialog_guard_blocked_response(&label, dialog, before_url)
                    );
                }
                Err(_) => return Err(format_dialog_opened_error("browser_press_key", dialog)),
            };

        self.cdp()?.call(
            "Page.handleJavaScriptDialog",
            json!({ "accept": accept }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        self.cdp()?.clear_active_dialog_if_seq(sid, dialog.seq);
        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            tab.ax_dirty_without_events = true;
            tab.ax_cache = None;
        }

        let (should_settle, page_reloaded) =
            self.wait_after_interaction(sid, before_url, prev_seqs, 300);
        let opts = self.resolve_snapshot_options(compact, scope_modal);
        let diff_mode = self.resolve_diff_mode(diff);
        let prev = self
            .tabs
            .get_mut(self.current_tab)
            .and_then(|t| t.last_snapshot.take());
        self.mark_current_tab_action_dispatched();
        let (url, title, snap) = self.capture_settled_snapshot(
            DEFAULT_MAX_SNAPSHOT_CHARS,
            opts,
            should_settle,
            page_reloaded,
            Some(before_url),
        )?;
        let prev_url = prev.as_ref().map(|p| p.url.as_str()).unwrap_or(before_url);
        let url_changed = url != prev_url;
        if url_changed && normalize_origin(&url) != normalize_origin(prev_url) {
            self.reconcile_tab_landed_origin(self.current_tab);
        }
        if url_changed || page_reloaded {
            if let Some(tab) = self.tabs.get_mut(self.current_tab) {
                tab.staged_uploads.clear();
                tab.consecutive_no_op = None;
            }
        }
        let modal_changed = prev
            .as_ref()
            .is_some_and(|p| p.active_modal != snap.active_modal);
        let new_popups = self.collect_new_popups_for_current_tab();
        let verb = if accept { "Accepted" } else { "Dismissed" };
        let msg_suffix = if dialog.message.is_empty() {
            String::new()
        } else {
            format!(" ({:?})", dialog.message)
        };
        let mut out = Self::format_page_header(&url, &title, Some(&snap));
        out.push_str(&format!(
            "\n### Receipt\nOK | {} JavaScript {} dialog{}\n",
            verb, dialog.dialog_type, msg_suffix
        ));
        let comparable = !page_reloaded
            && !url_changed
            && !modal_changed
            && !snap.truncated
            && prev
                .as_ref()
                .is_some_and(|p| p.opts == opts && !p.truncated);
        if diff_mode && comparable {
            if let Some(ref p) = prev {
                let d = compute_snapshot_diff(&p.entries, &snap.entries);
                if !d.is_empty() {
                    out.push_str("\n### Diff\n```diff\n");
                    out.push_str(&format_snapshot_diff(&d, DEFAULT_MAX_SNAPSHOT_CHARS));
                    out.push_str("```\n");
                }
            }
        } else {
            out.push_str("\n### Snapshot\n```yaml\n");
            out.push_str(&snap.yaml);
            out.push_str("```\n");
            Self::append_compact_static_text_note(&mut out, opts, snap.omitted_static_text_count);
        }
        if let Some(status_line) =
            Self::format_tab_status_line(self.tabs.len(), self.current_tab, &new_popups)
        {
            out.push_str(&status_line);
        }
        self.record_last_snapshot(
            url,
            title,
            snap.entries,
            snap.active_modal,
            opts,
            snap.truncated,
        );
        Ok(out)
    }

    pub fn tool_press_key(
        &mut self,
        key: &str,
        compact: Option<bool>,
        diff: Option<bool>,
        scope_modal: Option<bool>,
    ) -> Result<String, String> {
        self.ensure_started()?;
        let sid = self.current_session_id()?;
        if self.cdp()?.active_dialog(&sid).is_none()
            && (self.cfg.default_diff
                || self.cfg.default_compact
                || diff.is_some()
                || compact.is_some()
                || scope_modal.is_some())
        {
            let pre_opts = self.resolve_snapshot_options(compact, scope_modal);
            self.ensure_baseline_snapshot(pre_opts);
        }
        let before_url = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        let prev_seqs = (
            self.cdp()?.current_load_seq(&sid),
            self.cdp()?.current_nav_start_seq(&sid),
        );
        self.clear_current_tab_fresh_meta();

        if let Some(dialog) = self.cdp()?.active_dialog(&sid) {
            return self.handle_active_js_dialog(
                &sid,
                key,
                &dialog,
                &before_url,
                prev_seqs,
                (compact, diff, scope_modal),
            );
        }

        let prev_net_seq = self.cdp()?.last_network_seq(&sid);
        let mut blocked: Option<ActionBlock> = None;
        let mut guard_armed = false;
        if self.cfg.guard_destructive && is_activation_key(key) {
            let pre_js =
                build_press_key_precheck_js(key, &self.guard_token, GUARD_DEFAULT_WINDOW_MS);
            let pre_res = self.cdp()?.call(
                "Runtime.evaluate",
                json!({ "expression": pre_js, "returnByValue": true }),
                Some(&sid),
                DEFAULT_CDP_TIMEOUT,
            )?;
            if let Some(guard_val) = pre_res.pointer("/result/value/guardBlocked") {
                if let Some(intercept) = parse_guard_intercept_value(guard_val, "pre_gate") {
                    blocked = Some(ActionBlock::Guarded(intercept));
                }
            }
            if blocked.is_none() {
                guard_armed = pre_res
                    .pointer("/result/value/armed")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
            }
        }

        if blocked.is_none() {
            for event_type in ["keyDown", "keyUp"] {
                self.cdp()?.call(
                    "Input.dispatchKeyEvent",
                    json!({ "type": event_type, "key": key }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                )?;
            }
        }

        let dispatch_seq = self.cdp()?.last_network_seq(&sid);
        let wait_ms = if blocked.is_some() {
            0
        } else if matches!(key, "Enter" | "Return" | "NumpadEnter")
            || (self.cfg.guard_destructive && guard_armed)
        {
            300
        } else {
            0
        };
        let (should_settle, page_reloaded) = if blocked.is_some() {
            (false, false)
        } else {
            self.wait_after_interaction(&sid, &before_url, prev_seqs, wait_ms)
        };
        if blocked.is_none() && self.cfg.guard_destructive && guard_armed && !page_reloaded {
            let drain_wait = if should_settle { 0 } else { 55 };
            if let Some(intercept) = self.drain_guard_fence(&sid, drain_wait) {
                blocked = Some(ActionBlock::Guarded(intercept));
            }
        }

        // Preserve legacy zero-snapshot fast response when no ergonomic flags are enabled AND not guarded.
        let ergonomic_active = self.cfg.default_diff
            || self.cfg.default_compact
            || diff.is_some()
            || compact.is_some()
            || scope_modal.is_some()
            || blocked.is_some();
        if !ergonomic_active {
            let opts = SnapshotOptions::default();
            let mut out = self.format_page_response(
                false,
                DEFAULT_MAX_SNAPSHOT_CHARS,
                false,
                opts,
                false,
                false,
            )?;
            let new_popups = self.collect_new_popups_for_current_tab();
            if let Some(status_line) =
                Self::format_tab_status_line(self.tabs.len(), self.current_tab, &new_popups)
            {
                out.push_str(&status_line);
            }
            return Ok(out);
        }

        let opts = self.resolve_snapshot_options(compact, scope_modal);
        let diff_mode = self.resolve_diff_mode(diff);
        let label = format!("browser_press_key({})", key);
        self.format_action_response(
            &label,
            &before_url,
            blocked.as_ref(),
            DEFAULT_MAX_SNAPSHOT_CHARS,
            should_settle,
            page_reloaded,
            opts,
            diff_mode,
            blocked.is_none().then_some(prev_net_seq),
            ActionEvidence { dispatch_seq: Some(dispatch_seq), ..Default::default() },
        )
    }

    pub fn tool_frames(&mut self) -> Result<String, String> {
        self.ensure_started()?;
        let sid = self.current_session_id()?;
        let (top_frame, frame_map) = self.query_frame_tree(&sid)?;
        let mut frames: Vec<&FrameOriginInfo> = frame_map.values().collect();
        frames.sort_by(|a, b| {
            b.is_top
                .cmp(&a.is_top)
                .then_with(|| a.frame_id.cmp(&b.frame_id))
        });

        let mut out = format!(
            "### Frames ({})\nTop origin: {}\n",
            frames.len(),
            if top_frame.origin.is_empty() {
                "(none)"
            } else {
                &top_frame.origin
            }
        );
        for f in frames {
            let role = if f.is_top { "top" } else { "child" };
            let scope = if f.origin.is_empty() || f.origin == "null" {
                "opaque"
            } else if f.is_top || crate::webmcp::is_same_origin_frame(Some(f), &top_frame.origin) {
                "same-origin"
            } else {
                "cross-origin"
            };
            let safe_url = sanitize_frame_url_for_display(&f.url);
            out.push_str(&format!(
                "- [{}] {} ({}) | origin={} | url={}\n",
                f.frame_id,
                role,
                scope,
                if f.origin.is_empty() {
                    "(none)"
                } else {
                    &f.origin
                },
                safe_url
            ));
        }
        Ok(truncate_chars(&out, DEFAULT_MAX_SNAPSHOT_CHARS))
    }

    pub fn tool_evaluate(
        &mut self,
        script: &str,
        frame_id: Option<&str>,
        allow_cross_origin: bool,
        expected_origin: Option<&str>,
    ) -> Result<String, String> {
        let target_frame_id = frame_id.map(str::trim).filter(|s| !s.is_empty());
        let validated_expected = match expected_origin.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(validate_expected_origin(raw)?),
            None => None,
        };
        if allow_cross_origin && target_frame_id.is_none() {
            return Err("Parameter 'allowCrossOrigin' requires an explicit 'frameId'".to_string());
        }
        if allow_cross_origin && validated_expected.is_none() {
            return Err(
                "Cross-origin frame evaluation requires explicit 'expectedOrigin' matching the target frame origin".to_string(),
            );
        }

        self.ensure_started()?;
        self.clear_current_tab_fresh_meta();
        self.mark_current_tab_action_dispatched();
        let sid = self.current_session_id()?;
        let trimmed = script.trim();
        let expr = format!(
            "(() => {{ const __r = ({}); return typeof __r === 'function' ? __r() : __r; }})()",
            trimmed
        );

        if self.cfg.guard_destructive {
            self.arm_guard_fence(&sid, 15_000);
        }
        let ev_res = if let Some(fid) = target_frame_id {
            let (top_frame, frame_map) = self.query_frame_tree(&sid)?;
            let target = authorize_frame_evaluate(
                fid,
                &top_frame,
                &frame_map,
                allow_cross_origin,
                validated_expected.as_deref(),
            )?;
            if target.is_top {
                let top_expr = if let Some(ref exp) = validated_expected {
                    build_guarded_frame_eval_expression(&expr, exp)?
                } else {
                    expr
                };
                if self.cfg.guard_destructive {
                    Self::eval_in_guarded_isolated_world_on_cdp(
                        self.cdp()?,
                        &sid,
                        &target.frame_id,
                        &top_expr,
                        DEFAULT_CDP_TIMEOUT,
                    )
                } else {
                    self.cdp()?.call(
                        "Runtime.evaluate",
                        json!({
                            "expression": top_expr,
                            "awaitPromise": true,
                            "returnByValue": true,
                        }),
                        Some(&sid),
                        DEFAULT_CDP_TIMEOUT,
                    )
                }
            } else {
                // Fail-closed: NEVER fall back to top-document Runtime.evaluate if creating
                // an isolated world in the requested child frame fails.
                // Defense-in-depth: enforce BOTH non-opaque origin and exact target origin
                // inside the isolated world right before execution to defeat mid-navigation TOCTOU.
                let expected_target = normalize_origin(&target.origin);
                let guarded_expr = build_guarded_frame_eval_expression(&expr, &expected_target)?;
                if self.cfg.guard_destructive {
                    Self::eval_in_guarded_isolated_world_on_cdp(
                        self.cdp()?,
                        &sid,
                        &target.frame_id,
                        &guarded_expr,
                        DEFAULT_CDP_TIMEOUT,
                    )
                } else {
                    Self::eval_in_isolated_world_named_on_cdp(
                        self.cdp()?,
                        &sid,
                        &target.frame_id,
                        EVAL_ISOLATED_WORLD_NAME,
                        &guarded_expr,
                        true,
                        DEFAULT_CDP_TIMEOUT,
                    )
                }
            }
        } else {
            let root_expr = if let Some(ref exp) = validated_expected {
                build_guarded_frame_eval_expression(&expr, exp)?
            } else {
                expr
            };
            if self.cfg.guard_destructive {
                let (top_frame, _) = self.query_frame_tree(&sid)?;
                Self::eval_in_guarded_isolated_world_on_cdp(
                    self.cdp()?,
                    &sid,
                    &top_frame.frame_id,
                    &root_expr,
                    DEFAULT_CDP_TIMEOUT,
                )
            } else {
                self.cdp()?.call(
                    "Runtime.evaluate",
                    json!({
                        "expression": root_expr,
                        "awaitPromise": true,
                        "returnByValue": true,
                    }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                )
            }
        };
        if self.cfg.guard_destructive {
            self.disarm_guard_fence(&sid);
            if let Some(intercept) = self.drain_guard_fence(&sid, 0) {
                return Err(format_guard_receipt(
                    "browser_evaluate",
                    &intercept,
                    self.cfg.handoff_enabled,
                ));
            }
        }
        let ev = ev_res?;
        if let Some(exc) = ev.get("exceptionDetails") {
            return Err(format!("JavaScript exception: {}", exc));
        }
        let val = ev
            .pointer("/result/value")
            .cloned()
            .unwrap_or_else(|| ev.get("result").cloned().unwrap_or(Value::Null));
        let rendered = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
        Ok(truncate_chars(&rendered, DEFAULT_MAX_SNAPSHOT_CHARS))
    }

    fn snapshot_anchor_for_batch_target(
        &self,
        sid: &str,
        target: &BatchTarget,
    ) -> Option<TargetAnchor> {
        let mut role = target.role.clone();
        let mut name = target.text.clone();
        let mut selector = target.selector.clone();
        if let Some(ref r) = target.ref_id {
            if let Some(tab) = self.tabs.get(self.current_tab) {
                if role.is_none() || name.is_none() {
                    if let Some(ref snap) = tab.last_snapshot {
                        let suffix = format!(" [ref={}]", r);
                        if let Some(entry) =
                            snap.entries.iter().find(|e| e.rendered.ends_with(&suffix))
                        {
                            let (ax_role, ax_name) = parse_role_and_name_from_ax_key(entry.key());
                            if role.is_none() {
                                role = ax_role;
                            }
                            if name.is_none() {
                                name = ax_name;
                            }
                        }
                    }
                }
                if selector.is_none() {
                    selector = tab.selector_ref_map.get(r).cloned();
                }
            }
            if selector.is_none() && role.is_none() && name.is_none() {
                selector = self.export_portable_selector_from_current_tab(sid, r);
            }
        }
        TargetAnchor::sanitized(None, role.as_deref(), name.as_deref(), selector.as_deref())
    }

    fn build_playbook_from_batch_steps(
        &self,
        sid: &str,
        steps: &[BatchStep],
        spec: &SavePlaybookSpec,
    ) -> Result<SitePlaybook, String> {
        let mut templates = Vec::with_capacity(steps.len());
        let mut params = Vec::new();
        let mut ordered_iter = spec.ordered_param_keys.iter();
        let mut auto_seq = 1usize;

        for (idx, step) in steps.iter().enumerate() {
            match step {
                BatchStep::Click {
                    target,
                    allow_navigation,
                } => {
                    let anchor = self
                        .snapshot_anchor_for_batch_target(sid, target)
                        .ok_or_else(|| {
                            format!(
                                "Step {} (click) has no portable role/name/selector anchor to save into a playbook",
                                idx + 1
                            )
                        })?;
                    templates.push(PlaybookStepTemplate {
                        action: "click".to_string(),
                        anchor: Some(anchor),
                        allow_navigation: *allow_navigation,
                        nth: target.nth,
                        ..PlaybookStepTemplate::default()
                    });
                }
                BatchStep::Type {
                    target,
                    text: _,
                    clear,
                    submit,
                    allow_navigation,
                } => {
                    let anchor = self
                        .snapshot_anchor_for_batch_target(sid, target)
                        .ok_or_else(|| {
                            format!(
                                "Step {} (type) has no portable role/name/selector anchor to save into a playbook",
                                idx + 1
                            )
                        })?;
                    if anchor_looks_sensitive(&anchor) {
                        return Err(format!(
                            "Refused to save step {} targeting a password/secret input into a playbook",
                            idx + 1
                        ));
                    }
                    if let Ok(obj_id) = self.resolve_batch_target_object_id(sid, target) {
                        let is_pw = self
                            .cdp()
                            .and_then(|c| {
                                c.call(
                                    "Runtime.callFunctionOn",
                                    json!({
                                        "objectId": obj_id,
                                        "functionDeclaration": "function() { const t = String(this.type || '').toLowerCase(); const n = String(this.name || '').toLowerCase(); const ac = String((this.getAttribute && this.getAttribute('autocomplete')) || '').toLowerCase(); return t === 'password' || /password|passwd|passcode|pin|secret/.test(n) || ac.includes('password'); }",
                                        "returnByValue": true,
                                    }),
                                    Some(sid),
                                    DEFAULT_CDP_TIMEOUT,
                                )
                            })
                            .ok()
                            .and_then(|v| v.pointer("/result/value").and_then(Value::as_bool))
                            .unwrap_or(false);
                        if is_pw {
                            return Err(format!(
                                "Refused to save step {} targeting a password/secret input into a playbook",
                                idx + 1
                            ));
                        }
                    }
                    let pkey = if let Some(explicit) = spec.param_keys_by_index.get(&idx) {
                        explicit.clone()
                    } else if let Some(next_k) = ordered_iter.next() {
                        next_k.clone()
                    } else {
                        let k = format!("param_{}", auto_seq);
                        auto_seq += 1;
                        k
                    };
                    if !params.contains(&pkey) {
                        params.push(pkey.clone());
                    }
                    templates.push(PlaybookStepTemplate {
                        action: "type".to_string(),
                        anchor: Some(anchor),
                        param_key: Some(pkey),
                        clear: Some(*clear),
                        submit: Some(*submit),
                        allow_navigation: *allow_navigation,
                        nth: target.nth,
                        ..PlaybookStepTemplate::default()
                    });
                }
                BatchStep::Select {
                    target,
                    value,
                    option_label,
                } => {
                    let anchor = self
                        .snapshot_anchor_for_batch_target(sid, target)
                        .ok_or_else(|| {
                            format!(
                                "Step {} (select) has no portable anchor to save into a playbook",
                                idx + 1
                            )
                        })?;
                    let lbl = option_label
                        .as_deref()
                        .or(value.as_deref())
                        .and_then(|s| sanitize_site_token(s, 64))
                        .ok_or_else(|| {
                            format!("Step {} (select) missing safe option label", idx + 1)
                        })?;
                    if looks_like_secret_or_pii(&lbl) {
                        return Err(format!(
                            "Refused to store secret/PII in step {} (select)",
                            idx + 1
                        ));
                    }
                    templates.push(PlaybookStepTemplate {
                        action: "select".to_string(),
                        anchor: Some(anchor),
                        option_label: Some(lbl),
                        nth: target.nth,
                        ..PlaybookStepTemplate::default()
                    });
                }
                BatchStep::Check { target, checked } => {
                    let anchor = self
                        .snapshot_anchor_for_batch_target(sid, target)
                        .ok_or_else(|| {
                            format!(
                                "Step {} (check) has no portable anchor to save into a playbook",
                                idx + 1
                            )
                        })?;
                    templates.push(PlaybookStepTemplate {
                        action: "check".to_string(),
                        anchor: Some(anchor),
                        checked: Some(*checked),
                        nth: target.nth,
                        ..PlaybookStepTemplate::default()
                    });
                }
                BatchStep::PressKey {
                    key,
                    allow_navigation,
                } => {
                    let clean_key = sanitize_site_token(key, 24)
                        .ok_or_else(|| format!("Step {} (press_key) invalid key", idx + 1))?;
                    templates.push(PlaybookStepTemplate {
                        action: "press_key".to_string(),
                        key: Some(clean_key),
                        allow_navigation: *allow_navigation,
                        ..PlaybookStepTemplate::default()
                    });
                }
                BatchStep::WaitFor {
                    text,
                    text_gone,
                    any_text,
                    download,
                    seconds,
                } => {
                    let clean_t = text
                        .as_deref()
                        .and_then(|s| sanitize_site_token(s, 64))
                        .filter(|s| !looks_like_secret_or_pii(s));
                    let clean_g = text_gone
                        .as_deref()
                        .and_then(|s| sanitize_site_token(s, 64))
                        .filter(|s| !looks_like_secret_or_pii(s));
                    let clean_any: Vec<String> = any_text
                        .iter()
                        .filter_map(|s| sanitize_site_token(s, 64))
                        .filter(|s| !looks_like_secret_or_pii(s))
                        .take(4)
                        .collect();
                    let wait_ms = seconds.map(|s| (s.clamp(0.0, 10.0) * 1000.0).round() as u64);
                    templates.push(PlaybookStepTemplate {
                        action: "wait_for".to_string(),
                        wait_text: clean_t,
                        wait_text_gone: clean_g,
                        wait_any_text: clean_any,
                        wait_download: *download,
                        wait_ms,
                        ..PlaybookStepTemplate::default()
                    });
                }
            }
        }

        Ok(SitePlaybook {
            id: spec.id.clone(),
            name: spec.name.clone(),
            route: None,
            params,
            steps: templates,
            success_count: 1,
            fail_count: 0,
            updated_at_secs: 0,
            consecutive_fails: 0,
            degraded: false,
            auto_generated: false,
            wait_preset: None,
        })
    }

    fn materialize_playbook_steps(
        pb: &SitePlaybook,
        params: &HashMap<String, String>,
    ) -> Result<Vec<BatchStep>, String> {
        let mut out = Vec::with_capacity(pb.steps.len());
        for (idx, tmpl) in pb.steps.iter().enumerate() {
            let target_from_anchor = |a: &Option<TargetAnchor>| -> Result<BatchTarget, String> {
                let anc = a.as_ref().ok_or_else(|| {
                    format!(
                        "Playbook '{}' step {} is missing target anchor",
                        pb.id,
                        idx + 1
                    )
                })?;
                if anc.role.is_none() && anc.name.is_none() && anc.selector.is_none() {
                    return Err(format!(
                        "Playbook '{}' step {} has empty anchor",
                        pb.id,
                        idx + 1
                    ));
                }
                Ok(BatchTarget {
                    ref_id: None,
                    selector: anc.selector.clone(),
                    role: anc.role.clone(),
                    text: anc.name.clone(),
                    nth: tmpl.nth,
                })
            };
            match tmpl.action.as_str() {
                "click" => out.push(BatchStep::Click {
                    target: target_from_anchor(&tmpl.anchor)?,
                    allow_navigation: tmpl.allow_navigation,
                }),
                "type" => {
                    let target = target_from_anchor(&tmpl.anchor)?;
                    let pkey = tmpl.param_key.as_deref().ok_or_else(|| {
                        format!(
                            "Playbook '{}' step {} ('type') lacks parameter placeholder",
                            pb.id,
                            idx + 1
                        )
                    })?;
                    let text = params.get(pkey).cloned().ok_or_else(|| {
                        format!(
                            "Missing required parameter '{}' for playbook '{}'",
                            pkey, pb.id
                        )
                    })?;
                    out.push(BatchStep::Type {
                        target,
                        text,
                        clear: tmpl.clear.unwrap_or(true),
                        submit: tmpl.submit.unwrap_or(false),
                        allow_navigation: tmpl.allow_navigation,
                    });
                }
                "select" => {
                    let target = target_from_anchor(&tmpl.anchor)?;
                    let opt = if let Some(ref pkey) = tmpl.param_key {
                        params.get(pkey).cloned().ok_or_else(|| {
                            format!(
                                "Missing required parameter '{}' for playbook '{}'",
                                pkey, pb.id
                            )
                        })?
                    } else {
                        tmpl.option_label.clone().ok_or_else(|| {
                            format!(
                                "Playbook '{}' step {} ('select') lacks optionLabel",
                                pb.id,
                                idx + 1
                            )
                        })?
                    };
                    out.push(BatchStep::Select {
                        target,
                        value: None,
                        option_label: Some(opt),
                    });
                }
                "check" => out.push(BatchStep::Check {
                    target: target_from_anchor(&tmpl.anchor)?,
                    checked: tmpl.checked.unwrap_or(true),
                }),
                "press_key" => {
                    let key = tmpl.key.clone().ok_or_else(|| {
                        format!(
                            "Playbook '{}' step {} ('press_key') lacks key",
                            pb.id,
                            idx + 1
                        )
                    })?;
                    out.push(BatchStep::PressKey {
                        key,
                        allow_navigation: tmpl.allow_navigation,
                    });
                }
                "wait_for" => out.push(BatchStep::WaitFor {
                    text: tmpl.wait_text.clone(),
                    text_gone: tmpl.wait_text_gone.clone(),
                    any_text: tmpl.wait_any_text.clone(),
                    download: tmpl.wait_download,
                    seconds: tmpl.wait_ms.map(|ms| (ms as f64) / 1000.0),
                }),
                other => {
                    return Err(format!(
                        "Unsupported action '{}' inside playbook '{}'",
                        other, pb.id
                    ));
                }
            }
        }
        Ok(out)
    }

    pub fn tool_batch_with_playbook(
        &mut self,
        steps_opt: Option<&[BatchStep]>,
        playbook_id_opt: Option<&str>,
        params: &HashMap<String, String>,
        save_playbook: Option<&SavePlaybookSpec>,
        snapshot_opts: (Option<bool>, Option<bool>, Option<bool>),
    ) -> Result<String, String> {
        let (compact, diff, scope_modal) = snapshot_opts;
        let (ctx_name, ctx_ephemeral, _) = self.current_context_trace_meta();
        if let Some(raw_pb_id) = playbook_id_opt {
            if steps_opt.is_some() {
                return Err("Pass either 'steps' or 'playbook', not both".to_string());
            }
            if save_playbook.is_some() {
                return Err("'savePlaybook' cannot be combined with 'playbook' replay".to_string());
            }
            let pb_id = validate_playbook_id(raw_pb_id)?;
            self.ensure_started()?;
            let (cur_url, _, _) = self.sync_current_page_meta()?;
            let host = validate_site_host(&cur_url).map_err(|e| {
                format!(
                    "Playbook '{}' requires an active http(s) page: {}",
                    pb_id, e
                )
            })?;
            let mem = load_site_memory(self.trace_recorder.sessfork_root(), &host)?
                .ok_or_else(|| format!("No site memory or playbooks found for host '{}'", host))?;
            let pb = mem
                .playbooks
                .iter()
                .find(|p| p.id == pb_id)
                .ok_or_else(|| format!("Playbook '{}' not found for host '{}'", pb_id, host))?
                .clone();
            let steps = Self::materialize_playbook_steps(&pb, params)?;
            let res = self.tool_batch(&steps, compact, diff, scope_modal);
            match res {
                Ok((mut resp, outcome)) => {
                    let stats = record_playbook_outcome(
                        self.trace_recorder.sessfork_root(),
                        &cur_url,
                        ctx_ephemeral,
                        &pb_id,
                        outcome == BatchOutcome::Complete,
                        outcome == BatchOutcome::Guarded,
                    )
                    .ok()
                    .flatten();
                    if let Some((ok_c, fail_c, deg)) = stats {
                        let status = if outcome == BatchOutcome::Complete {
                            "replayed"
                        } else {
                            "incomplete"
                        };
                        let note = format!(
                            "\n- Playbook: {status} '{pb_id}' ({ok_c}ok/{fail_c}fail, degraded={deg})\n"
                        );
                        if let Some(pos) = resp.find("\n### Receipt\n") {
                            resp.insert_str(pos, &note);
                        } else {
                            resp.push_str(&note);
                        }
                    }
                    Ok(resp)
                }
                Err(err_msg) => {
                    let guarded = err_msg.contains("GUARDED_DESTRUCTIVE");
                    let stats = record_playbook_outcome(
                        self.trace_recorder.sessfork_root(),
                        &cur_url,
                        ctx_ephemeral,
                        &pb_id,
                        false,
                        guarded,
                    )
                    .ok()
                    .flatten();
                    let status_note = match stats {
                        Some((ok_c, fail_c, deg)) => {
                            format!(" ({}ok/{}fail, degraded={})", ok_c, fail_c, deg)
                        }
                        None => String::new(),
                    };
                    let snap_fallback = self
                        .tool_snapshot(8_000, Some(true), Some(false), scope_modal, None)
                        .unwrap_or_default();
                    Err(format!(
                        "Playbook '{}' failed and degraded gracefully{}: {}\nFallback: continue with live page controls below instead of retrying this playbook.\n\n{}",
                        pb_id, status_note, err_msg, snap_fallback
                    ))
                }
            }
        } else if let Some(steps) = steps_opt {
            if !self.scoped_tab_active && self.isolated_tab_expired {
                return Err(
                    "Isolated tab expired. Use browser_tabs to create or select a tab before continuing."
                        .to_string(),
                );
            }
            let start_url = self
                .tabs
                .get(self.current_tab)
                .map(|t| t.url.clone())
                .unwrap_or_default();
            let (pending_pb, pending_auto_pb) = if let Some(spec) = save_playbook {
                if ctx_ephemeral {
                    return Err("Refused 'savePlaybook' in ephemeral (zero-disk) mode".to_string());
                }
                self.ensure_started()?;
                let sid = self.current_session_id()?;
                (
                    Some(self.build_playbook_from_batch_steps(&sid, steps, spec)?),
                    None,
                )
            } else if !ctx_ephemeral && (2..=6).contains(&steps.len()) {
                let captured = self.current_session_id().ok().and_then(|sid| {
                    let dummy = SavePlaybookSpec {
                        id: "auto_candidate".to_string(),
                        name: "Auto candidate".to_string(),
                        param_keys_by_index: HashMap::new(),
                        ordered_param_keys: Vec::new(),
                    };
                    self.build_playbook_from_batch_steps(&sid, steps, &dummy)
                        .ok()
                });
                (None, captured)
            } else {
                (None, None)
            };
            let (mut resp, outcome) = self.tool_batch(steps, compact, diff, scope_modal)?;
            let clean_batch = outcome == BatchOutcome::Complete;
            if let Some(mut pb) = pending_pb {
                if clean_batch {
                    let cur_url = self
                        .tabs
                        .get(self.current_tab)
                        .map(|t| t.url.clone())
                        .unwrap_or_default();
                    if cur_url.starts_with("http://") || cur_url.starts_with("https://") {
                        if start_url.starts_with("http://") || start_url.starts_with("https://") {
                            pb.route = Some(sanitize_habit_path(&start_url));
                        }
                        let pb_id = pb.id.clone();
                        let n_steps = pb.steps.len();
                        let pb_params = pb.params.clone();
                        upsert_site_playbook(
                            self.trace_recorder.sessfork_root(),
                            &cur_url,
                            ctx_ephemeral,
                            pb,
                        )?;
                        let note = format!(
                            "\n- Playbook Saved: '{}' ({} steps, params={:?})\n",
                            pb_id, n_steps, pb_params
                        );
                        if let Some(pos) = resp.find("\n### Receipt\n") {
                            resp.insert_str(pos, &note);
                        } else {
                            resp.push_str(&note);
                        }
                    }
                }
            } else if let Some(pb) = pending_auto_pb {
                if clean_batch
                    && Self::action_allows_learning(&resp)
                    && (start_url.starts_with("http://") || start_url.starts_with("https://"))
                {
                    if let Some(tab) = self.tabs.get(self.current_tab) {
                        let _ = self.trace_recorder.maybe_auto_promote_playbook(
                            &ctx_name,
                            &start_url,
                            ctx_ephemeral,
                            tab.trace_tab,
                            Some((&pb.steps, &pb.params)),
                        );
                    }
                }
            }
            Ok(resp)
        } else {
            Err("browser_batch requires either 'steps' or 'playbook'".to_string())
        }
    }

    fn batch_target_can_fuse(&self, target: &BatchTarget) -> bool {
        if let Some(ref r) = target.ref_id {
            if let Some(tab) = self.tabs.get(self.current_tab) {
                if tab.ref_map.contains_key(r) || tab.selector_ref_map.contains_key(r) {
                    return true;
                }
            }
            return target.selector.is_some() || target.role.is_some() || target.text.is_some();
        }
        target.selector.is_some() || target.role.is_some() || target.text.is_some()
    }

    fn batch_target_frame_key<'a>(&'a self, target: &BatchTarget) -> Option<&'a str> {
        let r = target.ref_id.as_deref()?;
        self.tabs
            .get(self.current_tab)
            .and_then(|t| t.ref_frame_map.get(r).map(String::as_str))
    }

    fn compute_fusable_batch_end(&self, steps: &[BatchStep], start: usize) -> usize {
        let mut end = start;
        let mut segment_frame: Option<Option<&str>> = None;
        while end < steps.len() {
            match &steps[end] {
                BatchStep::Type {
                    target,
                    submit: false,
                    ..
                }
                | BatchStep::Select { target, .. }
                | BatchStep::Check { target, .. } => {
                    if !self.batch_target_can_fuse(target) {
                        break;
                    }
                    let fk = self.batch_target_frame_key(target);
                    // Avoid mixing different JS execution worlds (e.g. top frame + same-origin iframe)
                    // or child-frame ref + non-ref selector/role target inside one Runtime.callFunctionOn.
                    if let Some(first_fk) = segment_frame {
                        if first_fk != fk || (first_fk.is_some() && target.ref_id.is_none()) {
                            break;
                        }
                    } else {
                        segment_frame = Some(fk);
                    }
                    end += 1;
                }
                BatchStep::Click { target, .. } => {
                    if !self.batch_target_can_fuse(target) {
                        break;
                    }
                    let fk = self.batch_target_frame_key(target);
                    if let Some(first_fk) = segment_frame {
                        if first_fk != fk || (first_fk.is_some() && target.ref_id.is_none()) {
                            break;
                        }
                    }
                    end += 1;
                    break;
                }
                _ => break,
            }
        }
        end
    }

    #[allow(clippy::too_many_arguments)]
    fn try_execute_fused_batch_segment(
        &mut self,
        sid: &str,
        steps: &[BatchStep],
        start: usize,
        mut end: usize,
        batch_start: Instant,
        last_step_url: &mut String,
        logs: &mut Vec<String>,
        mutated_dispatched: &mut usize,
        blocked_reason: &mut Option<ActionBlock>,
        should_settle: &mut bool,
        page_reloaded: &mut bool,
        stopped_early: &mut Option<String>,
    ) -> Result<(usize, Option<String>), String> {
        if end.saturating_sub(start) < 2 {
            return Ok((0, None));
        }
        let (prev_seq, prev_nav_seq) = {
            let c = self.cdp().map_err(|err| {
                format_batch_failure(
                    logs,
                    *mutated_dispatched,
                    start + 1,
                    &format!("CDP connection unavailable: {}", err),
                )
            })?;
            (c.current_load_seq(sid), c.current_nav_start_seq(sid))
        };

        let mut ref_lookups: Vec<(usize, i64)> = Vec::new();
        let mut mapped_selectors: Vec<Option<String>> = vec![None; end - start];
        if let Some(tab) = self.tabs.get(self.current_tab) {
            for (off, step) in steps[start..end].iter().enumerate() {
                let target = match step {
                    BatchStep::Type { target, .. }
                    | BatchStep::Select { target, .. }
                    | BatchStep::Check { target, .. }
                    | BatchStep::Click { target, .. } => target,
                    _ => break,
                };
                if let Some(ref r) = target.ref_id {
                    if let Some(&bid) = tab.ref_map.get(r) {
                        ref_lookups.push((off, bid));
                    } else if let Some(sel) = tab.selector_ref_map.get(r) {
                        mapped_selectors[off] = Some(sel.clone());
                    }
                }
            }
        }

        let mut resolved_oids: Vec<Option<String>> = vec![None; end - start];
        if !ref_lookups.is_empty() {
            let calls: Vec<(&str, Value, Option<&str>)> = ref_lookups
                .iter()
                .map(|&(_, bid)| {
                    (
                        "DOM.resolveNode",
                        json!({ "backendNodeId": bid }),
                        Some(sid),
                    )
                })
                .collect();
            let Ok(pipe_res) = self
                .cdp()
                .and_then(|c| c.call_pipelined(&calls, DEFAULT_CDP_TIMEOUT))
            else {
                return Ok((0, None));
            };
            for ((off, _), item_res) in ref_lookups.into_iter().zip(pipe_res) {
                let oid_opt = item_res.ok().and_then(|v| {
                    v.pointer("/object/objectId")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                });
                if let Some(oid) = oid_opt {
                    resolved_oids[off] = Some(oid);
                } else {
                    end = start + off;
                    break;
                }
            }
            if end.saturating_sub(start) < 2 {
                return Ok((0, None));
            }
        }

        let seg_len = end - start;
        let mut call_args: Vec<Value> = Vec::with_capacity(1 + seg_len);
        call_args.push(Value::Null);
        let mut anchor_oid: Option<String> = None;
        let mut plan: Vec<Value> = Vec::with_capacity(seg_len);

        for (off, step) in steps[start..end].iter().enumerate() {
            let arg_idx = if let Some(ref oid) = resolved_oids[off] {
                if anchor_oid.is_none() {
                    anchor_oid = Some(oid.clone());
                }
                let idx_in_args = call_args.len();
                call_args.push(json!({ "objectId": oid }));
                Some(idx_in_args)
            } else {
                None
            };
            match step {
                BatchStep::Type {
                    target,
                    text,
                    clear,
                    allow_navigation,
                    ..
                } => {
                    let sel = target
                        .selector
                        .clone()
                        .or_else(|| mapped_selectors[off].clone());
                    plan.push(json!({
                        "kind": "type",
                        "argIdx": arg_idx,
                        "selector": sel,
                        "role": target.role,
                        "textTarget": target.text,
                        "nth": target.nth,
                        "text": text,
                        "clear": clear,
                        "allowNavigation": allow_navigation,
                    }));
                }
                BatchStep::Select {
                    target,
                    value,
                    option_label,
                } => {
                    let sel = target
                        .selector
                        .clone()
                        .or_else(|| mapped_selectors[off].clone());
                    plan.push(json!({
                        "kind": "select",
                        "argIdx": arg_idx,
                        "selector": sel,
                        "role": target.role,
                        "text": target.text,
                        "nth": target.nth,
                        "value": value,
                        "optionLabel": option_label,
                    }));
                }
                BatchStep::Check { target, checked } => {
                    let sel = target
                        .selector
                        .clone()
                        .or_else(|| mapped_selectors[off].clone());
                    plan.push(json!({
                        "kind": "check",
                        "argIdx": arg_idx,
                        "selector": sel,
                        "role": target.role,
                        "text": target.text,
                        "nth": target.nth,
                        "checked": checked,
                    }));
                }
                BatchStep::Click {
                    target,
                    allow_navigation,
                } => {
                    let sel = target
                        .selector
                        .clone()
                        .or_else(|| mapped_selectors[off].clone());
                    plan.push(json!({
                        "kind": "click",
                        "argIdx": arg_idx,
                        "selector": sel,
                        "role": target.role,
                        "text": target.text,
                        "nth": target.nth,
                        "allowNavigation": allow_navigation,
                    }));
                }
                _ => unreachable!(),
            }
        }
        call_args[0] = json!({ "value": plan });

        self.clear_current_tab_fresh_meta();
        self.mark_current_tab_action_dispatched();
        let base_decl = build_fused_batch_runner_decl(
            self.cfg.guard_destructive,
            &self.guard_token,
            GUARD_DEFAULT_WINDOW_MS,
        );
        let split_tail_click =
            seg_len >= 2 && matches!(steps.get(end - 1), Some(BatchStep::Click { .. }));
        let decl = if split_tail_click {
            format!(
                r#"async function(plan) {{
  const __run = {base_decl};
  const __sig = () => ({sig_js});
  const __rest = Array.prototype.slice.call(arguments, 1);
  const __pre = plan.slice(0, -1);
  const __tail = plan.slice(-1);
  const r1 = await __run.apply(this, [__pre, ...__rest]);
  const res1 = (r1 && Array.isArray(r1.results)) ? r1.results : [];
  if (res1.length !== __pre.length || res1.some(x => !x || x.status !== 'ok' || x.navigated)) {{
    return {{ results: res1 }};
  }}
  const preClickSig = __sig();
  const r2 = await __run.apply(this, [__tail, ...__rest]);
  const res2 = (r2 && Array.isArray(r2.results)) ? r2.results : [];
  return {{ results: res1.concat(res2), preClickSig }};
}}"#,
                base_decl = base_decl,
                sig_js = Self::dom_write_signature_js(),
            )
        } else {
            base_decl
        };

        let raw_call = if let Some(ref oid) = anchor_oid {
            self.cdp().and_then(|c| {
                c.call(
                    "Runtime.callFunctionOn",
                    json!({
                        "objectId": oid,
                        "functionDeclaration": decl,
                        "arguments": call_args,
                        "awaitPromise": true,
                        "returnByValue": true,
                    }),
                    Some(sid),
                    DEFAULT_CDP_TIMEOUT,
                )
            })
        } else {
            let plan_str =
                serde_json::to_string(&call_args[0]["value"]).unwrap_or_else(|_| "[]".to_string());
            let expr = format!("({})({})", decl, plan_str);
            self.cdp().and_then(|c| {
                c.call(
                    "Runtime.evaluate",
                    json!({
                        "expression": expr,
                        "awaitPromise": true,
                        "returnByValue": true,
                    }),
                    Some(sid),
                    DEFAULT_CDP_TIMEOUT,
                )
            })
        };

        let ev = match raw_call {
            Ok(v) if v.get("exceptionDetails").is_none() => v,
            Err(ref e)
                if Self::is_destroyed_during_exec_error(e)
                    && matches!(steps.get(end - 1), Some(BatchStep::Click { .. })) =>
            {
                for off in 0..(seg_len - 1) {
                    let s_idx = start + off;
                    let step_no = s_idx + 1;
                    *mutated_dispatched += 1;
                    match &steps[s_idx] {
                        BatchStep::Type { target, text, .. } => {
                            logs.push(format!(
                                "step {}: type({}, {} chars) -> OK",
                                step_no,
                                target.display_label(),
                                text.chars().count()
                            ));
                        }
                        BatchStep::Select { target, .. } => {
                            logs.push(format!(
                                "step {}: select({}) -> OK",
                                step_no,
                                target.display_label()
                            ));
                        }
                        BatchStep::Check { target, checked } => {
                            logs.push(format!(
                                "step {}: check({}, {}) -> OK",
                                step_no,
                                target.display_label(),
                                checked
                            ));
                        }
                        _ => {}
                    }
                }
                let click_idx = end - 1;
                let click_no = click_idx + 1;
                let is_last = click_no == steps.len();
                if let BatchStep::Click {
                    target,
                    allow_navigation,
                } = &steps[click_idx]
                {
                    let (step_settle, _) = self.wait_after_interaction(
                        sid,
                        last_step_url,
                        (prev_seq, prev_nav_seq),
                        200,
                    );
                    *mutated_dispatched += 1;
                    *should_settle |= step_settle;
                    *page_reloaded = true;
                    let cur_url = self
                        .sync_current_page_meta()
                        .map(|(u, _, _)| u)
                        .unwrap_or_else(|_| last_step_url.clone());
                    *last_step_url = cur_url;
                    self.on_batch_step_navigated(
                        sid,
                        prev_seq,
                        true,
                        *allow_navigation,
                        last_step_url,
                        batch_start,
                    );
                    logs.push(format!(
                        "step {}: click({}) -> OK (navigated)",
                        click_no,
                        target.display_label()
                    ));
                    if !is_last && !*allow_navigation {
                        *stopped_early = Some(format!(
                            "STOPPED_NAVIGATED after step {} (URL/page changed; remaining {} step(s) skipped to prevent blind clicks)",
                            click_no,
                            steps.len() - click_no
                        ));
                    }
                }
                return Ok((seg_len, None));
            }
            Ok(v) => {
                let exc = v
                    .pointer("/exceptionDetails/exception/description")
                    .or_else(|| v.pointer("/exceptionDetails/text"))
                    .and_then(Value::as_str)
                    .unwrap_or("unhandled JS exception during fused batch");
                return Err(format_batch_failure(
                    logs,
                    (*mutated_dispatched).max(1),
                    start + 1,
                    exc,
                ));
            }
            Err(e) => {
                return Err(format_batch_failure(
                    logs,
                    (*mutated_dispatched).max(1),
                    start + 1,
                    &format!("fused batch interrupted: {}", e),
                ));
            }
        };

        let pre_click_sig = ev
            .pointer("/result/value/preClickSig")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let Some(res_arr) = ev
            .pointer("/result/value/results")
            .and_then(Value::as_array)
        else {
            return Ok((0, None));
        };

        let mut consumed = 0usize;
        for (off, item) in res_arr.iter().enumerate() {
            let s_idx = start + off;
            let step_no = s_idx + 1;
            let is_last = step_no == steps.len();
            let status = item
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("fallback_rust");
            if status == "fallback_rust" {
                break;
            }
            match (&steps[s_idx], status) {
                (
                    BatchStep::Type {
                        target,
                        text,
                        allow_navigation,
                        ..
                    },
                    "ok",
                ) => {
                    *mutated_dispatched += 1;
                    let js_nav = item
                        .get("navigated")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if js_nav {
                        if let Ok((auth_url, _, _)) = self.sync_current_page_meta() {
                            if !auth_url.is_empty() {
                                *last_step_url = auth_url;
                            }
                        }
                        self.on_batch_step_navigated(
                            sid,
                            prev_seq,
                            false,
                            *allow_navigation,
                            last_step_url,
                            batch_start,
                        );
                    }
                    logs.push(format!(
                        "step {}: type({}, {} chars) -> OK{}",
                        step_no,
                        target.display_label(),
                        text.chars().count(),
                        if js_nav { " (navigated)" } else { "" }
                    ));
                    consumed += 1;
                    if js_nav && !is_last && !*allow_navigation {
                        *stopped_early = Some(format!(
                            "STOPPED_NAVIGATED after step {} (URL/page changed; remaining {} step(s) skipped)",
                            step_no,
                            steps.len() - step_no
                        ));
                        break;
                    }
                }
                (BatchStep::Type { target, text, .. }, "blocked") => {
                    let reason = item
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("disabled")
                        .to_string();
                    logs.push(format!(
                        "step {}: type({}, {} chars) -> BLOCKED ({})",
                        step_no,
                        target.display_label(),
                        text.chars().count(),
                        reason
                    ));
                    *blocked_reason = Some(ActionBlock::DomState(reason));
                    if !is_last {
                        *stopped_early = Some(format!(
                            "STOPPED_BLOCKED at step {} (remaining {} step(s) skipped)",
                            step_no,
                            steps.len() - step_no
                        ));
                    }
                    consumed += 1;
                    break;
                }
                (BatchStep::Select { target, .. }, "ok") => {
                    *mutated_dispatched += 1;
                    let js_nav = item
                        .get("navigated")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if js_nav {
                        if let Ok((auth_url, _, _)) = self.sync_current_page_meta() {
                            if !auth_url.is_empty() {
                                *last_step_url = auth_url;
                            }
                        }
                        self.on_batch_step_navigated(
                            sid,
                            prev_seq,
                            false,
                            false,
                            last_step_url,
                            batch_start,
                        );
                    }
                    logs.push(format!(
                        "step {}: select({}) -> OK{}",
                        step_no,
                        target.display_label(),
                        if js_nav { " (navigated)" } else { "" }
                    ));
                    consumed += 1;
                    if js_nav && !is_last {
                        *stopped_early = Some(format!(
                            "STOPPED_NAVIGATED after step {} (URL/page changed; remaining {} step(s) skipped)",
                            step_no,
                            steps.len() - step_no
                        ));
                        break;
                    }
                }
                (BatchStep::Check { target, checked }, "ok") => {
                    *mutated_dispatched += 1;
                    let js_nav = item
                        .get("navigated")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if js_nav {
                        if let Ok((auth_url, _, _)) = self.sync_current_page_meta() {
                            if !auth_url.is_empty() {
                                *last_step_url = auth_url;
                            }
                        }
                        self.on_batch_step_navigated(
                            sid,
                            prev_seq,
                            false,
                            false,
                            last_step_url,
                            batch_start,
                        );
                    }
                    logs.push(format!(
                        "step {}: check({}, {}) -> OK{}",
                        step_no,
                        target.display_label(),
                        checked,
                        if js_nav { " (navigated)" } else { "" }
                    ));
                    consumed += 1;
                    if js_nav && !is_last {
                        *stopped_early = Some(format!(
                            "STOPPED_NAVIGATED after step {} (URL/page changed; remaining {} step(s) skipped)",
                            step_no,
                            steps.len() - step_no
                        ));
                        break;
                    }
                }
                (
                    BatchStep::Click {
                        target,
                        allow_navigation,
                    },
                    "ok",
                ) => {
                    let js_nav = item
                        .get("navigated")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let (step_settle, step_reloaded) = self.wait_after_interaction(
                        sid,
                        last_step_url,
                        (prev_seq, prev_nav_seq),
                        200,
                    );
                    if self.cfg.guard_destructive && !step_reloaded {
                        if let Some(intercept) = self.drain_guard_fence(sid, 0) {
                            logs.push(format!(
                                "step {}: click({}) -> BLOCKED (GUARDED_DESTRUCTIVE: {} [{}])",
                                step_no,
                                target.display_label(),
                                intercept.target_summary,
                                intercept.signal
                            ));
                            *stopped_early = Some(format!(
                                "STOPPED_GUARDED at step {} (0 submissions dispatched; prior {} step(s) preserved in tab; remaining {} step(s) skipped)",
                                step_no,
                                s_idx,
                                steps.len() - step_no
                            ));
                            *blocked_reason = Some(ActionBlock::Guarded(intercept));
                            consumed += 1;
                            break;
                        }
                    }
                    *mutated_dispatched += 1;
                    *should_settle |= step_settle;
                    *page_reloaded |= step_reloaded;
                    if js_nav && !step_reloaded {
                        let _ = self.sync_current_page_meta();
                    }
                    let cur_url = self
                        .tabs
                        .get(self.current_tab)
                        .map(|t| t.url.clone())
                        .filter(|u| !u.is_empty())
                        .unwrap_or_else(|| last_step_url.clone());
                    let navigated = js_nav || step_reloaded || cur_url != *last_step_url;
                    *last_step_url = cur_url;
                    if navigated {
                        self.on_batch_step_navigated(
                            sid,
                            prev_seq,
                            step_reloaded,
                            *allow_navigation,
                            last_step_url,
                            batch_start,
                        );
                    }
                    logs.push(format!(
                        "step {}: click({}) -> OK{}",
                        step_no,
                        target.display_label(),
                        if navigated { " (navigated)" } else { "" }
                    ));
                    consumed += 1;
                    if navigated && !is_last && !*allow_navigation {
                        *stopped_early = Some(format!(
                            "STOPPED_NAVIGATED after step {} (URL/page changed; remaining {} step(s) skipped to prevent blind clicks)",
                            step_no,
                            steps.len() - step_no
                        ));
                        break;
                    }
                }
                (BatchStep::Click { target, .. }, "guarded") => {
                    if let Some(guard_val) = item.get("intercept") {
                        if let Some(intercept) = parse_guard_intercept_value(guard_val, "pre_gate")
                        {
                            logs.push(format!(
                                "step {}: click({}) -> BLOCKED (GUARDED_DESTRUCTIVE: {} [{}])",
                                step_no,
                                target.display_label(),
                                intercept.target_summary,
                                intercept.signal
                            ));
                            *stopped_early = Some(format!(
                                "STOPPED_GUARDED at step {} (0 submissions dispatched; prior {} step(s) preserved in tab; remaining {} step(s) skipped)",
                                step_no,
                                s_idx,
                                steps.len() - step_no
                            ));
                            *blocked_reason = Some(ActionBlock::Guarded(intercept));
                            consumed += 1;
                            break;
                        }
                    }
                    break;
                }
                (BatchStep::Click { target, .. }, "blocked") => {
                    let reason = item
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("disabled")
                        .to_string();
                    logs.push(format!(
                        "step {}: click({}) -> BLOCKED ({})",
                        step_no,
                        target.display_label(),
                        reason
                    ));
                    *blocked_reason = Some(ActionBlock::DomState(reason));
                    if !is_last {
                        *stopped_early = Some(format!(
                            "STOPPED_BLOCKED at step {} (remaining {} step(s) skipped)",
                            step_no,
                            steps.len() - step_no
                        ));
                    }
                    consumed += 1;
                    break;
                }
                (step_ref, "error") => {
                    let err_msg = item
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("step failed");
                    let dispatched = item
                        .get("dispatched")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let detail = match step_ref {
                        BatchStep::Type { target, text, .. } => format!(
                            "type({}, {} chars) failed: {}",
                            target.display_label(),
                            text.chars().count(),
                            err_msg
                        ),
                        BatchStep::Select { target, .. } => {
                            format!("select({}) failed: {}", target.display_label(), err_msg)
                        }
                        BatchStep::Check { target, .. } => {
                            format!("check({}) failed: {}", target.display_label(), err_msg)
                        }
                        BatchStep::Click { target, .. } => {
                            format!("click({}) failed: {}", target.display_label(), err_msg)
                        }
                        _ => err_msg.to_string(),
                    };
                    return Err(format_batch_failure(
                        logs,
                        *mutated_dispatched + usize::from(dispatched),
                        step_no,
                        &detail,
                    ));
                }
                _ => break,
            }
        }
        let effective_sig =
            (consumed == seg_len && blocked_reason.is_none()).then_some(pre_click_sig).flatten();
        Ok((consumed, effective_sig))
    }

    fn batch_outcome(
        blocked: Option<&ActionBlock>,
        stopped: bool,
        logged_steps: usize,
        total_steps: usize,
        mutations: usize,
        response: &str,
    ) -> BatchOutcome {
        // The final step can be blocked even when every step has a log entry.
        if matches!(blocked, Some(ActionBlock::Guarded(_))) {
            return BatchOutcome::Guarded;
        }
        if blocked.is_some() || stopped || logged_steps != total_steps {
            return BatchOutcome::Incomplete;
        }
        // A wait-only batch can complete without any visible page changes.
        let line = crate::trace::receipt_line(response).unwrap_or_default();
        if line.starts_with("DOWNLOAD_SAVED |") {
            return BatchOutcome::Complete;
        }
        let wait_only_noop = mutations == 0 && line.starts_with("WARNING: NO_OP |");
        // An explicit UI sequence can finish before an async job does.
        // The job itself remains unconfirmed and cannot drive auto-promotion.
        let ui_completed = mutations > 0 && line.starts_with("UI_CHANGED |");
        if !wait_only_noop && !ui_completed && !Self::action_allows_learning(response) {
            return BatchOutcome::Incomplete;
        }
        BatchOutcome::Complete
    }

    fn tool_batch(
        &mut self,
        steps: &[BatchStep],
        compact: Option<bool>,
        diff: Option<bool>,
        scope_modal: Option<bool>,
    ) -> Result<(String, BatchOutcome), String> {
        if steps.is_empty() || steps.len() > MAX_BATCH_STEPS {
            return Err(format!(
                "browser_batch requires 1..={} steps (got {})",
                MAX_BATCH_STEPS,
                steps.len()
            ));
        }
        self.ensure_started()?;
        let pre_opts = self.resolve_snapshot_options(compact, scope_modal);
        let has_mutation_step = steps
            .iter()
            .any(|s| !matches!(s, BatchStep::WaitFor { .. }));
        if has_mutation_step {
            self.ensure_baseline_snapshot(pre_opts);
        }
        let sid = self.current_session_id()?;
        let initial_url = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();

        let mut pre_satisfied_waits = vec![false; steps.len()];
        if has_mutation_step {
            for (i, st) in steps.iter().enumerate() {
                if let BatchStep::WaitFor {
                    text,
                    text_gone,
                    any_text,
                    download: false,
                    ..
                } = st
                {
                    if text.is_some() || text_gone.is_some() || !any_text.is_empty() {
                        pre_satisfied_waits[i] = self.wait_condition_already_satisfied(
                            &sid,
                            text.as_deref(),
                            text_gone.as_deref(),
                            any_text,
                        );
                    }
                }
            }
        }

        let batch_start = Instant::now();
        let batch_dl_seq = self.cdp()?.current_download_seq();
        let batch_net_seq = self.cdp()?.last_network_seq(&sid);
        let mut evidence = ActionEvidence::default();
        let mut logs: Vec<String> = Vec::with_capacity(steps.len());
        let mut mutated_dispatched: usize = 0;
        let mut blocked_reason: Option<ActionBlock> = None;
        let mut should_settle = false;
        let mut page_reloaded = false;
        let mut stopped_early: Option<String> = None;
        let mut last_step_url = initial_url.clone();

        let mut next_idx = 0usize;
        while next_idx < steps.len() {
            if batch_start.elapsed() >= MAX_BATCH_WALL_TIMEOUT {
                stopped_early = Some(format!(
                    "STOPPED_TIMEOUT before step {} (wall timeout {}s exceeded)",
                    next_idx + 1,
                    MAX_BATCH_WALL_TIMEOUT.as_secs()
                ));
                break;
            }

            let fusable_end = self.compute_fusable_batch_end(steps, next_idx);
            if fusable_end.saturating_sub(next_idx) >= 2 {
                let no_writes_yet = self
                    .cdp()
                    .ok()
                    .is_some_and(|c| c.last_network_seq(&sid) == batch_net_seq);
                let (consumed, seg_pre_sig) = self.try_execute_fused_batch_segment(
                    &sid,
                    steps,
                    next_idx,
                    fusable_end,
                    batch_start,
                    &mut last_step_url,
                    &mut logs,
                    &mut mutated_dispatched,
                    &mut blocked_reason,
                    &mut should_settle,
                    &mut page_reloaded,
                    &mut stopped_early,
                )?;
                if consumed > 0 {
                    if no_writes_yet {
                        if let Some(sig) = seg_pre_sig {
                            evidence.pre_write_dom_sig = Some(sig);
                        }
                    }
                    next_idx += consumed;
                    if stopped_early.is_some() || blocked_reason.is_some() {
                        break;
                    }
                    continue;
                }
            }

            let idx = next_idx;
            next_idx += 1;
            let step = &steps[idx];
            let step_no = idx + 1;
            let is_last = idx + 1 == steps.len();

            let (prev_seq, prev_nav_seq) = {
                let c = self.cdp().map_err(|err| {
                    format_batch_failure(
                        &logs,
                        mutated_dispatched,
                        step_no,
                        &format!("CDP connection unavailable: {}", err),
                    )
                })?;
                (c.current_load_seq(&sid), c.current_nav_start_seq(&sid))
            };
            self.clear_current_tab_fresh_meta();
            self.mark_current_tab_action_dispatched();
            match step {
                BatchStep::Click {
                    target,
                    allow_navigation,
                } => {
                    if mutated_dispatched > 0
                        && self
                            .cdp()
                            .ok()
                            .is_some_and(|c| c.last_network_seq(&sid) == batch_net_seq)
                    {
                        evidence.pre_write_dom_sig = self.capture_dom_write_sig(&sid);
                    }
                    let target_lbl = target.display_label();
                    let mut step_dispatched = false;
                    let click_attempt =
                        self.resolve_batch_target_object_id(&sid, target)
                            .and_then(|obj_id| {
                                step_dispatched = true;
                                self.execute_click_object(&sid, &obj_id)
                            });
                    match click_attempt {
                        Ok(Some(ActionBlock::Guarded(intercept))) => {
                            logs.push(format!(
                                "step {}: click({}) -> BLOCKED (GUARDED_DESTRUCTIVE: {} [{}])",
                                step_no, target_lbl, intercept.target_summary, intercept.signal
                            ));
                            stopped_early = Some(format!(
                                "STOPPED_GUARDED at step {} (0 submissions dispatched; prior {} step(s) preserved in tab; remaining {} step(s) skipped)",
                                step_no,
                                idx,
                                steps.len() - step_no
                            ));
                            blocked_reason = Some(ActionBlock::Guarded(intercept));
                            break;
                        }
                        Ok(Some(ActionBlock::DomState(reason))) => {
                            logs.push(format!(
                                "step {}: click({}) -> BLOCKED ({})",
                                step_no, target_lbl, reason
                            ));
                            blocked_reason = Some(ActionBlock::DomState(reason));
                            if !is_last {
                                stopped_early = Some(format!(
                                    "STOPPED_BLOCKED at step {} (remaining {} step(s) skipped)",
                                    step_no,
                                    steps.len() - step_no
                                ));
                            }
                            break;
                        }
                        Ok(None) => {
                            let (step_settle, step_reloaded) = self.wait_after_interaction(
                                &sid,
                                &last_step_url,
                                (prev_seq, prev_nav_seq),
                                200,
                            );
                            if self.cfg.guard_destructive && !step_reloaded {
                                let drain_wait = if step_settle { 0 } else { 55 };
                                if let Some(intercept) = self.drain_guard_fence(&sid, drain_wait) {
                                    logs.push(format!(
                                        "step {}: click({}) -> BLOCKED (GUARDED_DESTRUCTIVE: {} [{}])",
                                        step_no,
                                        target_lbl,
                                        intercept.target_summary,
                                        intercept.signal
                                    ));
                                    stopped_early = Some(format!(
                                        "STOPPED_GUARDED at step {} (0 submissions dispatched; prior {} step(s) preserved in tab; remaining {} step(s) skipped)",
                                        step_no,
                                        idx,
                                        steps.len() - step_no
                                    ));
                                    blocked_reason = Some(ActionBlock::Guarded(intercept));
                                    break;
                                }
                            }
                            mutated_dispatched += 1;
                            should_settle |= step_settle;
                            page_reloaded |= step_reloaded;
                            let cur_url = self
                                .tabs
                                .get(self.current_tab)
                                .map(|t| t.url.clone())
                                .filter(|u| !u.is_empty())
                                .unwrap_or_else(|| last_step_url.clone());
                            let navigated = step_reloaded || cur_url != last_step_url;
                            last_step_url = cur_url;
                            if navigated {
                                self.on_batch_step_navigated(
                                    &sid,
                                    prev_seq,
                                    step_reloaded,
                                    *allow_navigation,
                                    &last_step_url,
                                    batch_start,
                                );
                            }
                            logs.push(format!(
                                "step {}: click({}) -> OK{}",
                                step_no,
                                target_lbl,
                                if navigated { " (navigated)" } else { "" }
                            ));
                            if navigated && !is_last && !*allow_navigation {
                                stopped_early = Some(format!(
                                    "STOPPED_NAVIGATED after step {} (URL/page changed; remaining {} step(s) skipped to prevent blind clicks)",
                                    step_no,
                                    steps.len() - step_no
                                ));
                                break;
                            }
                        }
                        Err(err) => {
                            return Err(format_batch_failure(
                                &logs,
                                mutated_dispatched + usize::from(step_dispatched),
                                step_no,
                                &format!("click({}) failed: {}", target_lbl, err),
                            ));
                        }
                    }
                }
                BatchStep::Type {
                    target,
                    text,
                    clear,
                    submit,
                    allow_navigation,
                } => {
                    let target_lbl = target.display_label();
                    let char_len = text.chars().count();
                    let mut step_dispatched = false;
                    let type_attempt =
                        self.resolve_batch_target_object_id(&sid, target)
                            .and_then(|obj_id| {
                                step_dispatched = true;
                                self.execute_type_object(&sid, &obj_id, text, *clear, *submit)
                            });
                    match type_attempt {
                        Ok(Some(ActionBlock::Guarded(intercept))) => {
                            // Zero-echo: never include typed plaintext in receipts/logs.
                            logs.push(format!(
                                "step {}: type({}, {} chars) -> BLOCKED (GUARDED_DESTRUCTIVE: {} [{}])",
                                step_no, target_lbl, char_len, intercept.target_summary, intercept.signal
                            ));
                            stopped_early = Some(format!(
                                "STOPPED_GUARDED at step {} (0 submissions dispatched; prior {} step(s) preserved in tab; remaining {} step(s) skipped)",
                                step_no,
                                idx,
                                steps.len() - step_no
                            ));
                            blocked_reason = Some(ActionBlock::Guarded(intercept));
                            break;
                        }
                        Ok(Some(ActionBlock::DomState(reason))) => {
                            // Zero-echo: never include typed plaintext in receipts/logs.
                            logs.push(format!(
                                "step {}: type({}, {} chars) -> BLOCKED ({})",
                                step_no, target_lbl, char_len, reason
                            ));
                            blocked_reason = Some(ActionBlock::DomState(reason));
                            if !is_last {
                                stopped_early = Some(format!(
                                    "STOPPED_BLOCKED at step {} (remaining {} step(s) skipped)",
                                    step_no,
                                    steps.len() - step_no
                                ));
                            }
                            break;
                        }
                        Ok(None) => {
                            mutated_dispatched += 1;
                            let mut navigated = false;
                            if *submit {
                                let (step_settle, step_reloaded) = self.wait_after_interaction(
                                    &sid,
                                    &last_step_url,
                                    (prev_seq, prev_nav_seq),
                                    300,
                                );
                                should_settle |= step_settle;
                                page_reloaded |= step_reloaded;
                                let cur_url = self
                                    .tabs
                                    .get(self.current_tab)
                                    .map(|t| t.url.clone())
                                    .filter(|u| !u.is_empty())
                                    .unwrap_or_else(|| last_step_url.clone());
                                navigated = step_reloaded || cur_url != last_step_url;
                                last_step_url = cur_url;
                                if navigated {
                                    self.on_batch_step_navigated(
                                        &sid,
                                        prev_seq,
                                        step_reloaded,
                                        *allow_navigation,
                                        &last_step_url,
                                        batch_start,
                                    );
                                }
                            }
                            logs.push(format!(
                                "step {}: type({}, {} chars{}) -> OK{}",
                                step_no,
                                target_lbl,
                                char_len,
                                if *submit { ", submit=true" } else { "" },
                                if navigated { " (navigated)" } else { "" }
                            ));
                            if navigated && !is_last && !*allow_navigation {
                                stopped_early = Some(format!(
                                    "STOPPED_NAVIGATED after step {} (URL/page changed; remaining {} step(s) skipped)",
                                    step_no,
                                    steps.len() - step_no
                                ));
                                break;
                            }
                        }
                        Err(err) => {
                            return Err(format_batch_failure(
                                &logs,
                                mutated_dispatched + usize::from(step_dispatched),
                                step_no,
                                &format!(
                                    "type({}, {} chars) failed: {}",
                                    target_lbl, char_len, err
                                ),
                            ));
                        }
                    }
                }
                BatchStep::Select {
                    target,
                    value,
                    option_label,
                } => {
                    let target_lbl = target.display_label();
                    let spec = json!({
                        "mode": "select",
                        "value": value,
                        "optionLabel": option_label,
                    });
                    let mut step_dispatched = false;
                    let resolved_obj = if target.ref_id.is_some() || target.selector.is_some() {
                        self.resolve_form_target_object_id(
                            &sid,
                            target.ref_id.as_deref(),
                            target.selector.as_deref(),
                            true,
                        )
                    } else {
                        self.resolve_batch_target_object_id(&sid, target)
                    };
                    let exec_res = resolved_obj.and_then(|obj_id| {
                        step_dispatched = true;
                        self.execute_form_spec_on_object(&sid, &obj_id, &spec)
                    });
                    match exec_res {
                        Ok(res) if res.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                            mutated_dispatched += 1;
                            logs.push(format!("step {}: select({}) -> OK", step_no, target_lbl));
                        }
                        Ok(res) => {
                            let err_msg = res
                                .get("error")
                                .and_then(|v| v.as_str())
                                .unwrap_or("select failed");
                            let retried = res
                                .get("retried")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            return Err(format_batch_failure(
                                &logs,
                                mutated_dispatched + usize::from(retried),
                                step_no,
                                &format!("select({}) failed: {}", target_lbl, err_msg),
                            ));
                        }
                        Err(err) => {
                            return Err(format_batch_failure(
                                &logs,
                                mutated_dispatched + usize::from(step_dispatched),
                                step_no,
                                &format!("select({}) failed: {}", target_lbl, err),
                            ));
                        }
                    }
                }
                BatchStep::Check { target, checked } => {
                    let target_lbl = target.display_label();
                    let spec = json!({
                        "mode": "checkbox",
                        "checked": checked,
                    });
                    let mut step_dispatched = false;
                    let resolved_obj = if target.ref_id.is_some() || target.selector.is_some() {
                        self.resolve_form_target_object_id(
                            &sid,
                            target.ref_id.as_deref(),
                            target.selector.as_deref(),
                            true,
                        )
                    } else {
                        self.resolve_batch_target_object_id(&sid, target)
                    };
                    let exec_res = resolved_obj.and_then(|obj_id| {
                        step_dispatched = true;
                        self.execute_form_spec_on_object(&sid, &obj_id, &spec)
                    });
                    match exec_res {
                        Ok(res) if res.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                            mutated_dispatched += 1;
                            logs.push(format!(
                                "step {}: check({}, {}) -> OK",
                                step_no, target_lbl, checked
                            ));
                        }
                        Ok(res) => {
                            let err_msg = res
                                .get("error")
                                .and_then(|v| v.as_str())
                                .unwrap_or("check failed");
                            let retried = res
                                .get("retried")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            return Err(format_batch_failure(
                                &logs,
                                mutated_dispatched + usize::from(retried),
                                step_no,
                                &format!("check({}) failed: {}", target_lbl, err_msg),
                            ));
                        }
                        Err(err) => {
                            return Err(format_batch_failure(
                                &logs,
                                mutated_dispatched + usize::from(step_dispatched),
                                step_no,
                                &format!("check({}) failed: {}", target_lbl, err),
                            ));
                        }
                    }
                }
                BatchStep::PressKey {
                    key,
                    allow_navigation,
                } => {
                    if mutated_dispatched > 0
                        && self
                            .cdp()
                            .ok()
                            .is_some_and(|c| c.last_network_seq(&sid) == batch_net_seq)
                    {
                        evidence.pre_write_dom_sig = self.capture_dom_write_sig(&sid);
                    }
                    let cdp = self.cdp().map_err(|err| {
                        format_batch_failure(
                            &logs,
                            mutated_dispatched,
                            step_no,
                            &format!("press_key({}) failed: {}", key, err),
                        )
                    })?;
                    if let Some(dialog) = cdp.active_dialog(&sid) {
                        match Self::resolve_dialog_key_decision(
                            key,
                            &dialog,
                            self.cfg.guard_destructive,
                        ) {
                            Ok(accept) => {
                                if let Err(err) = cdp.call(
                                    "Page.handleJavaScriptDialog",
                                    json!({ "accept": accept }),
                                    Some(&sid),
                                    DEFAULT_CDP_TIMEOUT,
                                ) {
                                    return Err(format_batch_failure(
                                        &logs,
                                        mutated_dispatched + 1,
                                        step_no,
                                        &format!(
                                            "press_key({}) dialog handling failed: {}",
                                            key, err
                                        ),
                                    ));
                                }
                                cdp.clear_active_dialog_if_seq(&sid, dialog.seq);
                                let verb = if accept { "accepted" } else { "dismissed" };
                                let (step_settle, step_reloaded) = self.wait_after_interaction(
                                    &sid,
                                    &last_step_url,
                                    (prev_seq, prev_nav_seq),
                                    250,
                                );
                                should_settle |= step_settle;
                                page_reloaded |= step_reloaded;
                                mutated_dispatched += 1;
                                logs.push(format!(
                                    "step {}: press_key({}) -> OK ({} JavaScript {} dialog)",
                                    step_no, key, verb, dialog.dialog_type
                                ));
                                continue;
                            }
                            Err("guard_blocked") => {
                                let label = format!("browser_batch.press_key({})", key);
                                return Ok((
                                    self.format_dialog_guard_blocked_response(
                                        &label,
                                        &dialog,
                                        &last_step_url,
                                    ),
                                    BatchOutcome::Guarded,
                                ));
                            }
                            Err(_) => {
                                return Err(format_batch_failure(
                                    &logs,
                                    mutated_dispatched,
                                    step_no,
                                    &format_dialog_opened_error("browser_batch.press_key", &dialog),
                                ));
                            }
                        }
                    }
                    let mut guard_armed = false;
                    if self.cfg.guard_destructive && is_activation_key(key) {
                        let pre_js = build_press_key_precheck_js(
                            key,
                            &self.guard_token,
                            GUARD_DEFAULT_WINDOW_MS,
                        );
                        let pre_res = cdp
                            .call(
                                "Runtime.evaluate",
                                json!({ "expression": pre_js, "returnByValue": true }),
                                Some(&sid),
                                DEFAULT_CDP_TIMEOUT,
                            )
                            .map_err(|err| {
                                format_batch_failure(
                                    &logs,
                                    mutated_dispatched,
                                    step_no,
                                    &format!("press_key({}) precheck failed: {}", key, err),
                                )
                            })?;
                        if let Some(guard_val) = pre_res.pointer("/result/value/guardBlocked") {
                            if let Some(intercept) =
                                parse_guard_intercept_value(guard_val, "pre_gate")
                            {
                                logs.push(format!(
                                    "step {}: press_key({}) -> BLOCKED (GUARDED_DESTRUCTIVE: {} [{}])",
                                    step_no, key, intercept.target_summary, intercept.signal
                                ));
                                stopped_early = Some(format!(
                                    "STOPPED_GUARDED at step {} (0 submissions dispatched; prior {} step(s) preserved in tab; remaining {} step(s) skipped)",
                                    step_no,
                                    idx,
                                    steps.len() - step_no
                                ));
                                blocked_reason = Some(ActionBlock::Guarded(intercept));
                                break;
                            }
                        }
                        guard_armed = pre_res
                            .pointer("/result/value/armed")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                    }
                    for event_type in ["keyDown", "keyUp"] {
                        if let Err(err) = cdp.call(
                            "Input.dispatchKeyEvent",
                            json!({ "type": event_type, "key": key }),
                            Some(&sid),
                            DEFAULT_CDP_TIMEOUT,
                        ) {
                            return Err(format_batch_failure(
                                &logs,
                                mutated_dispatched + 1,
                                step_no,
                                &format!("press_key({}) failed: {}", key, err),
                            ));
                        }
                    }
                    let wait_ms = if matches!(key.as_str(), "Enter" | "Return" | "NumpadEnter")
                        || (self.cfg.guard_destructive && guard_armed)
                    {
                        250
                    } else {
                        50
                    };
                    let (step_settle, step_reloaded) = self.wait_after_interaction(
                        &sid,
                        &last_step_url,
                        (prev_seq, prev_nav_seq),
                        wait_ms,
                    );
                    if self.cfg.guard_destructive && guard_armed && !step_reloaded {
                        let drain_wait = if step_settle { 0 } else { 55 };
                        if let Some(intercept) = self.drain_guard_fence(&sid, drain_wait) {
                            logs.push(format!(
                                "step {}: press_key({}) -> BLOCKED (GUARDED_DESTRUCTIVE: {} [{}])",
                                step_no, key, intercept.target_summary, intercept.signal
                            ));
                            stopped_early = Some(format!(
                                "STOPPED_GUARDED at step {} (0 submissions dispatched; prior {} step(s) preserved in tab; remaining {} step(s) skipped)",
                                step_no,
                                idx,
                                steps.len() - step_no
                            ));
                            blocked_reason = Some(ActionBlock::Guarded(intercept));
                            break;
                        }
                    }
                    mutated_dispatched += 1;
                    should_settle |= step_settle;
                    page_reloaded |= step_reloaded;
                    let cur_url = self
                        .tabs
                        .get(self.current_tab)
                        .map(|t| t.url.clone())
                        .filter(|u| !u.is_empty())
                        .unwrap_or_else(|| last_step_url.clone());
                    let navigated = step_reloaded || cur_url != last_step_url;
                    last_step_url = cur_url;
                    if navigated {
                        self.on_batch_step_navigated(
                            &sid,
                            prev_seq,
                            step_reloaded,
                            *allow_navigation,
                            &last_step_url,
                            batch_start,
                        );
                    }
                    logs.push(format!(
                        "step {}: press_key({}) -> OK{}",
                        step_no,
                        key,
                        if navigated { " (navigated)" } else { "" }
                    ));
                    if navigated && !is_last && !*allow_navigation {
                        stopped_early = Some(format!(
                            "STOPPED_NAVIGATED after step {} (URL/page changed; remaining {} step(s) skipped)",
                            step_no,
                            steps.len() - step_no
                        ));
                        break;
                    }
                }
                BatchStep::WaitFor {
                    text,
                    text_gone,
                    any_text,
                    download,
                    seconds,
                } => {
                    if *download {
                        let cap_secs = seconds.unwrap_or(DEFAULT_BATCH_TEXT_WAIT_SECS);
                        let remaining_wall =
                            MAX_BATCH_WALL_TIMEOUT.saturating_sub(batch_start.elapsed());
                        let wait_cap = Duration::from_secs_f64(cap_secs).min(remaining_wall);
                        match self.wait_for_downloads_impl(&sid, wait_cap) {
                            Ok(files) => {
                                // Waiting may legitimately return an older download. Only a
                                // new one can corroborate actions dispatched by this batch.
                                evidence.download_saved |= mutated_dispatched > 0
                                    && files.iter().any(|file| file.first_seen >= batch_start);
                                let names: Vec<String> = files
                                    .iter()
                                    .map(|file| format!("{} ({} bytes)", file.path.display(), file.bytes))
                                    .collect();
                                logs.push(format!(
                                    "step {}: wait_for(download=true) -> OK ({})",
                                    step_no,
                                    names.join(", ")
                                ));
                            }
                            Err(err_msg) => {
                                return Err(format_batch_failure(
                                    &logs,
                                    mutated_dispatched,
                                    step_no,
                                    &err_msg,
                                ));
                            }
                        }
                    } else if text.is_some() || text_gone.is_some() || !any_text.is_empty() {
                        let cap_secs = seconds.unwrap_or(DEFAULT_BATCH_TEXT_WAIT_SECS);
                        let remaining_wall =
                            MAX_BATCH_WALL_TIMEOUT.saturating_sub(batch_start.elapsed());
                        let wait_cap = Duration::from_secs_f64(cap_secs).min(remaining_wall);
                        match self.poll_wait_condition(
                            &sid,
                            text.as_deref(),
                            text_gone.as_deref(),
                            any_text,
                            wait_cap,
                        ) {
                            Ok(msg) => {
                                let after_wait = self.cdp()?.last_network_seq(&sid);
                                let pre_satisfied = !page_reloaded
                                    && last_step_url == initial_url
                                    && pre_satisfied_waits.get(idx).copied().unwrap_or(false);
                                if mutated_dispatched > 0 && !pre_satisfied {
                                    evidence.waited_through = Some(after_wait);
                                }
                                logs.push(format!("step {}: wait_for -> {}", step_no, msg));
                            }
                            Err(err_msg) => {
                                return Err(format_batch_failure(
                                    &logs,
                                    mutated_dispatched,
                                    step_no,
                                    &err_msg,
                                ));
                            }
                        }
                    } else if let Some(sec) = seconds {
                        let remaining_wall =
                            MAX_BATCH_WALL_TIMEOUT.saturating_sub(batch_start.elapsed());
                        let sleep_dur = Duration::from_secs_f64(*sec);
                        if sleep_dur > remaining_wall {
                            stopped_early = Some(format!(
                                "STOPPED_TIMEOUT before step {step_no} (insufficient time for wait)"
                            ));
                            break;
                        }
                        thread::sleep(sleep_dur);
                        logs.push(format!(
                            "step {}: wait_for({:.2}s) -> OK",
                            step_no,
                            sleep_dur.as_secs_f64()
                        ));
                    }
                }
            }
        }

        let saved_downloads =
            self.harvest_downloads(&sid, batch_dl_seq, Duration::from_millis(2_500), false);
        let opts = self.resolve_snapshot_options(compact, scope_modal);
        let diff_mode = self.resolve_diff_mode(diff);
        evidence.download_saved = mutated_dispatched > 0
            && stopped_early.is_none()
            && logs.len() == steps.len()
            && (evidence.download_saved
                || saved_downloads.iter().any(|file| file.first_seen >= batch_start));
        let label = format!("browser_batch({}/{})", logs.len(), steps.len());
        let mut resp = self
            .format_action_response(
                &label,
                &initial_url,
                blocked_reason.as_ref(),
                DEFAULT_MAX_SNAPSHOT_CHARS,
                should_settle,
                page_reloaded,
                opts,
                diff_mode,
                (mutated_dispatched > 0).then_some(batch_net_seq),
                evidence,
            )
            .map_err(|err| {
                format_batch_failure(
                    &logs,
                    mutated_dispatched,
                    steps.len(),
                    &format!("post-batch snapshot failed: {}", err),
                )
            })?;
        let outcome = Self::batch_outcome(
            blocked_reason.as_ref(),
            stopped_early.is_some(),
            logs.len(),
            steps.len(),
            mutated_dispatched,
            &resp,
        );
        let mut batch_section = String::from("\n### Batch\n");
        for line in &logs {
            batch_section.push_str("- ");
            batch_section.push_str(line);
            batch_section.push('\n');
        }
        if let Some(reason) = stopped_early {
            if let Some(pos) = resp.find("\n### Receipt\nOK |") {
                let start = pos + "\n### Receipt\n".len();
                resp.replace_range(start..start + 2, "INCOMPLETE");
            }
            batch_section.push_str("- ");
            batch_section.push_str(&reason);
            batch_section.push('\n');
        }
        if let Some(pos) = resp.find("\n### Receipt\n") {
            resp.insert_str(pos, &batch_section);
        } else {
            resp.push_str(&batch_section);
        }
        Self::append_download_receipt_lines(&mut resp, &saved_downloads);
        Ok((resp, outcome))
    }

    pub fn tool_navigate_back(&mut self) -> Result<String, String> {
        self.ensure_started()?;
        let sid = self.current_session_id()?;
        let hist = self.cdp()?.call(
            "Page.getNavigationHistory",
            json!({}),
            Some(&sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        let cur = hist
            .get("currentIndex")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let mut navigated = false;
        if cur > 0 {
            if let Some(entry_id) = hist
                .pointer(&format!("/entries/{}/id", cur - 1))
                .and_then(|v| v.as_i64())
            {
                if let Some(target_hist_url) = hist
                    .pointer(&format!("/entries/{}/url", cur - 1))
                    .and_then(|v| v.as_str())
                {
                    let _ =
                        self.prepare_tab_init_script_for_origin(self.current_tab, target_hist_url);
                }
                let prev_seq = self.cdp()?.current_load_seq(&sid);
                self.clear_current_tab_fresh_meta();
                self.cdp()?.clear_cached_top_frame(&sid);
                let _ = self.cdp()?.call(
                    "Page.navigateToHistoryEntry",
                    json!({ "entryId": entry_id }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                );
                let _ = self
                    .cdp()?
                    .wait_for_load_advance(&sid, prev_seq, DEFAULT_LOAD_TIMEOUT);
                self.reconcile_tab_landed_origin(self.current_tab);
                navigated = true;
            }
        }
        if navigated {
            if let Some(tab) = self.tabs.get_mut(self.current_tab) {
                tab.clear_snapshot_state();
                tab.staged_uploads.clear();
            }
        }
        let opts = self.resolve_snapshot_options(None, None);
        let mut out = self.format_page_response(
            true,
            DEFAULT_MAX_SNAPSHOT_CHARS,
            navigated,
            opts,
            false,
            navigated,
        )?;
        if navigated {
            if let Some(hint) = self.maybe_site_hint_for_current_tab(false) {
                let line = format!("{}\n", hint);
                if let Some(pos) = out.find("\n\n") {
                    out.insert_str(pos + 1, &line);
                } else {
                    out.push_str(&line);
                }
            }
        }
        Ok(out)
    }

    fn on_batch_step_navigated(
        &mut self,
        sid: &str,
        prev_seq: u64,
        step_reloaded: bool,
        allow_navigation: bool,
        new_url: &str,
        batch_start: Instant,
    ) {
        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            tab.url = new_url.to_string();
            tab.clear_snapshot_state();
            tab.staged_uploads.clear();
        }
        // Only wait for a full document load if readyState != 'complete' (avoids hanging 8s on SPA pushState!).
        if allow_navigation && !step_reloaded {
            let still_loading = self
                .sync_current_page_meta()
                .map(|(_, _, rs)| rs != "complete")
                .unwrap_or(false);
            if still_loading {
                let rem = MAX_BATCH_WALL_TIMEOUT
                    .saturating_sub(batch_start.elapsed())
                    .min(Duration::from_secs(8));
                if !rem.is_zero() {
                    if let Ok(c) = self.cdp() {
                        let _ = c.wait_for_load_advance(sid, prev_seq, rem);
                    }
                }
            }
        }
        self.reconcile_tab_landed_origin(self.current_tab);
    }

    fn execute_form_spec_on_object(
        &self,
        sid: &str,
        obj_id: &str,
        spec: &Value,
    ) -> Result<Value, String> {
        let call_res = self.cdp()?.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId": obj_id,
                "functionDeclaration": single_field_fill_function_decl(),
                "arguments": [{ "value": spec }],
                "awaitPromise": true,
                "returnByValue": true,
            }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        if let Some(exc) = call_res.get("exceptionDetails") {
            return Err(format!("Form control JavaScript exception: {}", exc));
        }
        call_res
            .pointer("/result/value")
            .cloned()
            .ok_or_else(|| "form control returned no receipt".to_string())
    }

    fn poll_wait_condition(
        &self,
        sid: &str,
        text: Option<&str>,
        text_gone: Option<&str>,
        any_text: &[String],
        timeout: Duration,
    ) -> Result<String, String> {
        let needle = text.map(str::trim).filter(|s| !s.is_empty());
        let gone = text_gone.map(str::trim).filter(|s| !s.is_empty());
        let branches: Vec<String> = any_text
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let needle_js = serde_json::to_string(&needle).unwrap_or_else(|_| "null".to_string());
        let gone_js = serde_json::to_string(&gone).unwrap_or_else(|_| "null".to_string());
        let branches_js = serde_json::to_string(&branches).unwrap_or_else(|_| "[]".to_string());

        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            let slice_ms = (rem.as_millis() as u64).clamp(1, 15_000);
            let expr = format!(
                r#"(async () => {{
  const needle = {needle_js};
  const gone = {gone_js};
  const branches = {branches_js};
  const hasPos = Boolean(needle || branches.length);
  const isNodeVisible = (node) => {{
    let cur = node;
    while (cur && cur.nodeType === 1) {{
      if (cur.hidden) return false;
      if (cur.getAttribute && cur.getAttribute("aria-hidden") === "true") return false;
      const st = cur.style;
      if (st && (st.display === "none" || st.visibility === "hidden")) return false;
      const cl = cur.classList;
      if (cl && (cl.contains("ant-select-dropdown-hidden") || cl.contains("hidden"))) return false;
      if (cur === document.body) break;
      cur = cur.parentElement;
    }}
    return true;
  }};
  const isComputedVisible = (el) => {{
    if (!isNodeVisible(el)) return false;
    if (typeof getComputedStyle === "function") {{
      try {{
        const cs = getComputedStyle(el);
        if (cs && (cs.display === "none" || cs.visibility === "hidden")) return false;
      }} catch (_) {{}}
    }}
    return true;
  }};
  const collectVisibleDomText = (root) => {{
    if (!root) return "";
    const out = [];
    const stack = [root];
    let visited = 0;
    while (stack.length > 0 && visited < 4000) {{
      const node = stack.pop();
      visited++;
      if (!node) continue;
      if (node.nodeType === 3) {{
        const v = node.nodeValue;
        if (v && v.trim()) out.push(v);
        continue;
      }}
      if (node.nodeType !== 1) continue;
      const tag = String(node.tagName || "").toUpperCase();
      if (tag === "SCRIPT" || tag === "STYLE" || tag === "NOSCRIPT" || tag === "TEMPLATE") continue;
      if (!isComputedVisible(node)) continue;
      const kids = node.childNodes;
      if (kids && kids.length) {{
        for (let i = kids.length - 1; i >= 0; i--) {{
          stack.push(kids[i]);
        }}
      }}
    }}
    return out.join("\n");
  }};
  const matchPositive = (hay) => {{
    if (needle && hay.includes(needle)) return "Found text '" + needle + "'.";
    if (branches.length) {{
      for (let i = 0; i < branches.length; i++) {{
        if (hay.includes(branches[i])) return "Matched text: '" + branches[i] + "'.";
      }}
    }}
    return null;
  }};
  const checkNow = () => {{
    const visibleText = (document.body && document.body.innerText) ? document.body.innerText : "";
    let posReason = hasPos ? matchPositive(visibleText) : null;
    if (!gone && posReason) {{
      return {{ done: true, reason: posReason }};
    }}
    let bodyText = visibleText;
    if (document.body && (gone || (hasPos && !posReason))) {{
      const domVisible = collectVisibleDomText(document.body);
      if (domVisible) {{
        bodyText = bodyText ? (bodyText + "\n" + domVisible) : domVisible;
        if (hasPos && !posReason) posReason = matchPositive(bodyText);
        if (!gone && posReason) {{
          return {{ done: true, reason: posReason }};
        }}
      }}
      const ariaParts = [];
      const ariaNodes = document.body.querySelectorAll('[aria-label]');
      for (let i = 0; i < ariaNodes.length && i < 200; i++) {{
        const el = ariaNodes[i];
        if (!isNodeVisible(el)) continue;
        const al = el.getAttribute("aria-label");
        if (al) ariaParts.push(al);
      }}
      if (ariaParts.length) {{
        bodyText = bodyText + "\n" + ariaParts.join("\n");
        if (hasPos && !posReason) posReason = matchPositive(bodyText);
      }}
    }}
    const goneOk = gone ? (!bodyText.includes(gone)) : true;
    if (gone && hasPos) {{
      if (goneOk && posReason) {{
        return {{ done: true, reason: "Text disappeared: '" + gone + "'; " + posReason }};
      }}
      return {{ done: false }};
    }}
    if (posReason) return {{ done: true, reason: posReason }};
    if (gone && goneOk) return {{ done: true, reason: "Text disappeared: '" + gone + "'." }};
    return {{ done: false }};
  }};

  const immediate = checkNow();
  if (immediate.done) return immediate;
  if (typeof setTimeout !== "function") return {{ done: false, noAsync: true }};

  const budgetMs = {slice_ms};
  return await new Promise((resolve) => {{
    let settled = false;
    let debounceTimer = null;
    let fallbackInterval = null;
    let deadlineTimer = null;
    let observer = null;
    const cleanup = () => {{
      if (observer) {{ try {{ observer.disconnect(); }} catch (_) {{}} observer = null; }}
      if (debounceTimer !== null) {{ clearTimeout(debounceTimer); debounceTimer = null; }}
      if (fallbackInterval !== null) {{ clearInterval(fallbackInterval); fallbackInterval = null; }}
      if (deadlineTimer !== null) {{ clearTimeout(deadlineTimer); deadlineTimer = null; }}
    }};
    const finish = (res) => {{
      if (settled) return;
      settled = true;
      cleanup();
      resolve(res);
    }};
    const runCheck = () => {{
      debounceTimer = null;
      if (settled) return;
      const res = checkNow();
      if (res.done) finish(res);
    }};
    const scheduleCheck = () => {{
      if (settled || debounceTimer !== null) return;
      debounceTimer = setTimeout(runCheck, 16);
    }};
    const root = (typeof document !== "undefined") ? (document.documentElement || document.body) : null;
    if (typeof MutationObserver === "function" && root) {{
      try {{
        observer = new MutationObserver(scheduleCheck);
        observer.observe(root, {{
          childList: true,
          subtree: true,
          characterData: true,
          attributes: true,
          attributeFilter: ["aria-label", "aria-hidden", "class", "style", "hidden", "open", "disabled"]
        }});
      }} catch (_) {{ observer = null; }}
    }}
    if (typeof addEventListener === "function") {{
      try {{ addEventListener("load", scheduleCheck, {{ once: true }}); }} catch (_) {{}}
    }}
    if (typeof setInterval === "function") {{
      fallbackInterval = setInterval(runCheck, observer ? 200 : 25);
    }}
    deadlineTimer = setTimeout(() => finish(checkNow()), budgetMs);
  }});
}})()"#,
                needle_js = needle_js,
                gone_js = gone_js,
                branches_js = branches_js,
                slice_ms = slice_ms
            );

            let cdp = self.cdp()?;
            let prev_mut = cdp.current_mutation_seq(sid);
            let prev_dom = cdp.current_dom_seq(sid);
            let call_timeout = Duration::from_millis(slice_ms.saturating_add(2_000));
            match cdp.call(
                "Runtime.evaluate",
                json!({
                    "expression": expr,
                    "awaitPromise": true,
                    "returnByValue": true,
                }),
                Some(sid),
                call_timeout,
            ) {
                Ok(ev) => {
                    if ev.pointer("/result/value/done").and_then(Value::as_bool) == Some(true) {
                        let msg = ev
                            .pointer("/result/value/reason")
                            .and_then(Value::as_str)
                            .unwrap_or("Condition satisfied.")
                            .to_string();
                        return Ok(msg);
                    }
                    if Instant::now() < deadline {
                        let wait_rem = deadline
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(50));
                        let _ = cdp.wait_for_mutation_advance(sid, prev_mut, wait_rem);
                    }
                }
                Err(_) => {
                    if Instant::now() < deadline {
                        let wait_rem = deadline
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(80));
                        let _ = cdp.wait_for_dom_advance(sid, prev_dom, wait_rem);
                    }
                }
            }
        }

        let mut msg = format!(
            "Timed out waiting for condition (text={:?}, textGone={:?}, anyText={:?})",
            needle, gone, branches
        );
        if let Some(diag) = self.capture_wait_timeout_summary(sid) {
            msg.push_str(&diag);
        }
        Err(msg)
    }

    fn capture_wait_timeout_summary(&self, sid: &str) -> Option<String> {
        let cdp = self.cdp().ok()?;
        let expr = format!(
            r#"(() => {{
  const title = String(document.title || '').replace(/\s+/g, ' ').trim().slice(0, 120);
  const text = String((document.body && document.body.innerText) || '').replace(/\s+/g, ' ').trim().slice(0, {});
  return {{ url: String(location.href || ''), title, text }};
}})()"#,
            WAIT_TIMEOUT_PREVIEW_MAX_CHARS
        );
        let ev = cdp
            .call(
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true }),
                Some(sid),
                WAIT_TIMEOUT_PREVIEW_TIMEOUT,
            )
            .ok()?;
        let url_raw = ev
            .pointer("/result/value/url")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let url = sanitize_url_for_receipt(url_raw);
        let title = sanitize_reason(ev.pointer("/result/value/title").and_then(Value::as_str))
            .unwrap_or_default();
        let preview = sanitize_reason(ev.pointer("/result/value/text").and_then(Value::as_str))
            .unwrap_or_default();
        if url.is_empty() && title.is_empty() && preview.is_empty() {
            return None;
        }
        let mut out = String::new();
        if !title.is_empty() || !url.is_empty() {
            out.push_str(&format!(" | Current Page: \"{}\" ({})", title, url));
        }
        if !preview.is_empty() {
            out.push_str(&format!(" | Preview: {}", preview));
        }
        Some(out)
    }

    fn append_download_receipt_lines(out: &mut String, downloads: &[SavedDownload]) {
        if downloads.is_empty() {
            return;
        }
        let mut block = String::new();
        for file in downloads {
            block.push_str(&format!(
                "- Download Saved: {} ({} bytes)\n",
                file.path.display(),
                file.bytes
            ));
        }
        if let Some(pos) = out
            .find("\n### Diff\n")
            .or_else(|| out.find("\n### Snapshot\n"))
        {
            out.insert_str(pos, &format!("\n{}", block.trim_end()));
        } else {
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&block);
        }
    }

    fn harvest_downloads(
        &self,
        session_id: &str,
        after_seq: u64,
        timeout: Duration,
        wait_for_start: bool,
    ) -> Vec<SavedDownload> {
        let mut out = Vec::new();
        let Ok((dl_dir, incoming_dir)) = ensure_downloads_incoming_dir(&self.cfg.output_dir) else {
            return out;
        };
        let Ok(cdp) = self.cdp() else {
            return out;
        };
        for ev in cdp.take_downloads(session_id, after_seq, timeout, wait_for_start) {
            if let Ok((saved_path, bytes)) = finalize_incoming_download(
                &dl_dir,
                &incoming_dir,
                &ev.guid,
                &ev.suggested_filename,
            ) {
                out.push(SavedDownload {
                    path: saved_path,
                    bytes,
                    first_seen: ev.first_seen,
                });
            }
        }
        out
    }

    fn wait_for_downloads_impl(
        &self,
        session_id: &str,
        timeout: Duration,
    ) -> Result<Vec<SavedDownload>, String> {
        let files = self.harvest_downloads(session_id, 0, timeout, true);
        if files.is_empty() {
            return Err(format!(
                "Timed out waiting for completed download after {:.1}s",
                timeout.as_secs_f64()
            ));
        }
        Ok(files)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tool_wait_for(
        &mut self,
        text: Option<&str>,
        text_gone: Option<&str>,
        any_text: &[String],
        download: bool,
        seconds: Option<f64>,
        include_snapshot: bool,
        max_chars: usize,
    ) -> Result<String, String> {
        if let Some(sec) = seconds {
            if !sec.is_finite() || sec < 0.0 {
                return Err("Parameter 'time' must be a finite non-negative number".to_string());
            }
        }
        self.ensure_started()?;
        let mut msg = if download {
            let wait_secs = seconds.unwrap_or(15.0).clamp(0.5, 30.0);
            let sid = self.current_session_id()?;
            let files = self.wait_for_downloads_impl(&sid, Duration::from_secs_f64(wait_secs))?;
            let mut out = String::from("Waited for completed download:\n");
            for file in files {
                out.push_str(&format!(
                    "- Download Saved: {} ({} bytes)\n",
                    file.path.display(),
                    file.bytes
                ));
            }
            out
        } else {
            let has_cond = text.is_some_and(|s| !s.trim().is_empty())
                || text_gone.is_some_and(|s| !s.trim().is_empty())
                || any_text.iter().any(|s| !s.trim().is_empty());
            if has_cond {
                let sid = self.current_session_id()?;
                let wait_secs = seconds.unwrap_or(15.0).clamp(0.5, 30.0);
                let out = self.poll_wait_condition(
                    &sid,
                    text,
                    text_gone,
                    any_text,
                    Duration::from_secs_f64(wait_secs),
                )?;
                self.mark_current_tab_action_dispatched();
                let (_, ctx_ephemeral, _) = self.current_context_trace_meta();
                if let Some(cur_url) = self
                    .tabs
                    .get(self.current_tab)
                    .map(|t| t.url.clone())
                    .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
                {
                    record_site_wait_success(
                        self.trace_recorder.sessfork_root(),
                        &cur_url,
                        ctx_ephemeral,
                        None,
                        text,
                        text_gone,
                        any_text,
                    );
                }
                out
            } else if let Some(sec) = seconds {
                let bounded = sec.clamp(0.0, 30.0);
                thread::sleep(Duration::from_secs_f64(bounded));
                format!("Waited {:.2}s.", bounded)
            } else {
                return Err(
                    "browser_wait_for requires 'text', 'textGone', 'anyText', 'download', or 'time'"
                        .to_string(),
                );
            }
        };
        if include_snapshot {
            let snap = self.tool_snapshot(max_chars, None, Some(false), None, None)?;
            if !msg.ends_with('\n') {
                msg.push_str("\n\n");
            } else {
                msg.push('\n');
            }
            msg.push_str(&snap);
        }
        Ok(msg)
    }

    pub fn tool_scout(&mut self, opts: &ScoutCallOptions) -> Result<String, String> {
        // Build extractor JS upfront BEFORE allocating any CDP context/targets.
        let forms_expr = build_inspect_forms_expression(None)?;
        let md_expr = build_markdown_extract_expression(None, true)?;

        self.ensure_started()?;
        let _ = self.maybe_auto_reload_default_state();
        let ctx_name = opts
            .isolated_context
            .as_deref()
            .unwrap_or("default")
            .to_string();
        let (ctx_id, created_new_ctx) = self.ensure_context_with_profile(&ctx_name, None)?;
        let per_url_init_scripts: Vec<Option<String>> = self
            .contexts
            .get(&ctx_name)
            .map(|c| {
                opts.urls
                    .iter()
                    .map(|u| {
                        let norm = normalize_origin(u);
                        c.origin_index
                            .by_origin
                            .get(&norm)
                            .map(|p| p.init_source.clone())
                    })
                    .collect()
            })
            .unwrap_or_else(|| vec![None; opts.urls.len()]);
        let ctx_env = self.contexts.get(&ctx_name).map(|c| c.env.clone());

        struct ScoutCleanupGuard<'a> {
            cdp: &'a CdpPipeClient,
            targets: Vec<(String, String)>,
            dispose_ctx_id: Option<String>,
        }
        impl Drop for ScoutCleanupGuard<'_> {
            fn drop(&mut self) {
                if !self.targets.is_empty() {
                    let close_calls: Vec<(&str, Value, Option<&str>)> = self
                        .targets
                        .iter()
                        .map(|(tid, _)| ("Target.closeTarget", json!({ "targetId": tid }), None))
                        .collect();
                    let _ = self
                        .cdp
                        .call_pipelined(&close_calls, Duration::from_secs(3));
                    for (_tid, sid) in &self.targets {
                        if !sid.is_empty() {
                            self.cdp.clear_session_state(sid);
                        }
                    }
                }
                if let Some(cid) = self.dispose_ctx_id.as_deref().filter(|s| !s.is_empty()) {
                    let _ = self.cdp.call(
                        "Target.disposeBrowserContext",
                        json!({ "browserContextId": cid }),
                        None,
                        Duration::from_secs(5),
                    );
                }
            }
        }

        let dispose_ephemeral_ctx = created_new_ctx && ctx_name != "default";
        let emu_calls = if let Some(ref env) = ctx_env {
            self.build_context_emulation_calls(env)
        } else {
            Vec::new()
        };
        let mut raw_targets: Vec<(String, String)> = Vec::with_capacity(opts.urls.len());
        let setup_res: Result<(), String> = (|| {
            // 1. Pipeline all Target.createTarget calls in 1 RTT batch.
            let create_batch: Vec<(&str, Value, Option<&str>)> = opts
                .urls
                .iter()
                .map(|_| {
                    let params = if ctx_id.is_empty() {
                        json!({ "url": "about:blank" })
                    } else {
                        json!({ "url": "about:blank", "browserContextId": &ctx_id })
                    };
                    ("Target.createTarget", params, None)
                })
                .collect();
            let create_results = self
                .cdp()?
                .call_pipelined(&create_batch, DEFAULT_CDP_TIMEOUT)?;
            let mut created_tids = Vec::with_capacity(create_results.len());
            let mut first_create_err: Option<String> = None;
            for res in create_results {
                match res {
                    Ok(v) => {
                        if let Some(tid) = v.get("targetId").and_then(|t| t.as_str()) {
                            created_tids.push(tid.to_string());
                        } else if first_create_err.is_none() {
                            first_create_err =
                                Some("CDP Target.createTarget returned no targetId".to_string());
                        }
                    }
                    Err(e) if first_create_err.is_none() => first_create_err = Some(e),
                    Err(_) => {}
                }
            }
            if let Some(err) = first_create_err {
                for tid in created_tids {
                    raw_targets.push((tid, String::new()));
                }
                return Err(err);
            }

            // 2. Pipeline all Target.attachToTarget calls in 1 RTT batch.
            let attach_batch: Vec<(&str, Value, Option<&str>)> = created_tids
                .iter()
                .map(|tid| {
                    (
                        "Target.attachToTarget",
                        json!({ "targetId": tid, "flatten": true }),
                        None,
                    )
                })
                .collect();
            let attach_results = match self
                .cdp()?
                .call_pipelined(&attach_batch, DEFAULT_CDP_TIMEOUT)
            {
                Ok(r) => r,
                Err(e) => {
                    for tid in created_tids {
                        raw_targets.push((tid, String::new()));
                    }
                    return Err(e);
                }
            };
            let mut first_attach_err: Option<String> = None;
            for (tid, res) in created_tids.into_iter().zip(attach_results) {
                match res {
                    Ok(v) => {
                        if let Some(sid) = v.get("sessionId").and_then(|s| s.as_str()) {
                            raw_targets.push((tid, sid.to_string()));
                        } else {
                            raw_targets.push((tid, String::new()));
                            if first_attach_err.is_none() {
                                first_attach_err = Some(
                                    "CDP Target.attachToTarget returned no sessionId".to_string(),
                                );
                            }
                        }
                    }
                    Err(e) => {
                        raw_targets.push((tid, String::new()));
                        if first_attach_err.is_none() {
                            first_attach_err = Some(e);
                        }
                    }
                }
            }
            if let Some(err) = first_attach_err {
                return Err(err);
            }

            // 3. Pipeline Page.enable, download deny, emulation & initScript across all scout tabs in 1 RTT batch.
            let mut cfg_batch: Vec<(&str, Value, Option<&str>)> =
                Vec::with_capacity(raw_targets.len() * (3 + emu_calls.len()));
            for ((_tid, sid), init_opt) in raw_targets.iter().zip(per_url_init_scripts.iter()) {
                let s = Some(sid.as_str());
                cfg_batch.push(("Page.enable", json!({}), s));
                if opts.extract == ScoutExtractMode::Markdown {
                    cfg_batch.push(("Network.enable", json!({}), s));
                }
                cfg_batch.push(("Page.setDownloadBehavior", json!({ "behavior": "deny" }), s));
                for (em_method, em_params) in &emu_calls {
                    cfg_batch.push((*em_method, em_params.clone(), s));
                }
                if let Some(ref src) = init_opt {
                    cfg_batch.push((
                        "Page.addScriptToEvaluateOnNewDocument",
                        json!({ "source": src, "worldName": ISOLATED_WORLD_NAME }),
                        s,
                    ));
                }
            }
            let _ = self
                .cdp()?
                .call_pipelined(&cfg_batch, Duration::from_secs(5))?;
            Ok(())
        })();

        if let Err(setup_err) = setup_res {
            if let Ok(c) = self.cdp() {
                let _guard = ScoutCleanupGuard {
                    cdp: c,
                    targets: raw_targets,
                    dispose_ctx_id: if dispose_ephemeral_ctx {
                        Some(ctx_id.clone())
                    } else {
                        None
                    },
                };
            }
            if dispose_ephemeral_ctx {
                self.contexts.remove(&ctx_name);
            }
            return Err(setup_err);
        }

        let active_extract_js = match opts.extract {
            ScoutExtractMode::Forms | ScoutExtractMode::Summary => forms_expr.as_str(),
            ScoutExtractMode::Markdown => md_expr.as_str(),
        };
        let combined_scout_expr = format!(
            "(() => {{ const __t = String(document.title || ''); const __rs = String(document.readyState || ''); const __bl = (document.body && document.body.innerText) ? document.body.innerText.trim().length : 0; let __ex = null, __err = null; try {{ __ex = ({}); }} catch (e) {{ __err = String(e && e.message ? e.message : e); }} return {{ title: __t, readyState: __rs, bodyLen: __bl, extract: __ex, error: __err }}; }})()",
            active_extract_js
        );

        let start = Instant::now();
        let timeout = Duration::from_millis(opts.timeout_ms);
        let wait_until = opts.wait_until;
        let extract_mode = opts.extract;
        let max_chars = opts.max_chars_per_url;
        let sessfork_root_for_scout = self.trace_recorder.sessfork_root().to_path_buf();
        let (_, scout_ephemeral, _) = self.current_context_trace_meta();

        struct ScoutSiteObservation {
            landed_url: String,
            dom_fallback: bool,
            auth_wall: bool,
            captchas: Vec<String>,
        }

        let results: Vec<(String, Option<ScoutSiteObservation>)> = {
            let cdp_ref = self.cdp()?;
            let guard = ScoutCleanupGuard {
                cdp: cdp_ref,
                targets: raw_targets,
                dispose_ctx_id: if dispose_ephemeral_ctx {
                    Some(ctx_id.clone())
                } else {
                    None
                },
            };
            thread::scope(|s| {
                let mut handles = Vec::with_capacity(opts.urls.len());
                for (idx, ((_tid, sid), url)) in
                    guard.targets.iter().zip(opts.urls.iter()).enumerate()
                {
                    let combined_js = combined_scout_expr.as_str();
                    let root_ref = sessfork_root_for_scout.as_path();
                    handles.push(s.spawn(move || {
                        let clean_line = |raw: &str| sanitize_reason(Some(raw)).unwrap_or_default();
                        let item_start = Instant::now();
                        let item_deadline = item_start + timeout;
                        cdp_ref.clear_cached_top_frame(sid);
                        let prev_load = cdp_ref.current_load_seq(sid);
                        let prev_dom = cdp_ref.current_dom_seq(sid);
                        let nav_call = cdp_ref.call(
                            "Page.navigate",
                            json!({ "url": url }),
                            Some(sid),
                            timeout,
                        );
                        let mut nav_err: Option<String> = None;
                        let mut dom_fallback = wait_until == NavigationWaitUntil::DomContentLoaded;
                        match nav_call {
                            Ok(v) => {
                                if let Some(et) = v.get("errorText").and_then(|x| x.as_str()) {
                                    if !et.is_empty() {
                                        nav_err = Some(et.to_string());
                                    }
                                }
                            }
                            Err(e) => {
                                let partial_ok = wait_until
                                    == NavigationWaitUntil::DomContentLoaded
                                    && e.contains("timed out")
                                    && cdp_ref.current_dom_seq(sid) > prev_dom
                                    && Self::query_frame_tree_on_cdp(
                                        cdp_ref,
                                        sid,
                                        Duration::from_secs(3),
                                    )
                                    .is_ok_and(|(top, _)| {
                                        top.url.starts_with("http://")
                                            || top.url.starts_with("https://")
                                    });
                                if partial_ok {
                                    dom_fallback = true;
                                } else {
                                    nav_err = Some(e);
                                }
                            }
                        }
                        if let Some(err_msg) = nav_err {
                            return (
                                format!(
                                    "#### [{}] {} ({}ms) — FAILED\n- Error: {}\n",
                                    idx + 1,
                                    sanitize_url_for_receipt(url),
                                    item_start.elapsed().as_millis(),
                                    clean_line(&navigation_error(&err_msg))
                                ),
                                None,
                            );
                        }
                        let rem = timeout.saturating_sub(item_start.elapsed());
                        let event_seen = match wait_until {
                            NavigationWaitUntil::DomContentLoaded => {
                                cdp_ref.wait_for_dom_advance(sid, prev_dom, rem)
                            }
                            NavigationWaitUntil::Load => {
                                let loaded = cdp_ref.wait_for_load_advance(sid, prev_load, rem);
                                dom_fallback = !loaded && cdp_ref.current_dom_seq(sid) > prev_dom;
                                loaded || dom_fallback
                            }
                        };

                        // Authoritative browser URL via Page.frameNavigated event cache or Page.getFrameTree.
                        let (top_frame_id, raw_landed_url) =
                            if let Some(cached) = cdp_ref.cached_top_frame(sid) {
                                cached
                            } else {
                                let ft_budget = item_deadline
                                    .saturating_duration_since(Instant::now())
                                    .clamp(Duration::from_secs(1), Duration::from_secs(4));
                                match Self::query_frame_tree_on_cdp(
                                    cdp_ref,
                                    sid,
                                    ft_budget,
                                ) {
                                    Ok((top, _)) => (top.frame_id, top.url),
                                    Err(e) => {
                                        return (
                                            format!(
                                                "#### [{}] {} ({}ms) — FAILED\n- Error: {}\n",
                                                idx + 1,
                                                sanitize_url_for_receipt(url),
                                                item_start.elapsed().as_millis(),
                                                clean_line(&e)
                                            ),
                                            None,
                                        );
                                    }
                                }
                            };
                        let safe_landed = sanitize_url_for_receipt(&raw_landed_url);
                        if extract_mode == ScoutExtractMode::Markdown {
                            // Each scout session is freshly created for a single document.
                            if let Some((_, section)) = markdown_http_error(cdp_ref, sid, 0, &raw_landed_url) {
                                return (format!(
                                    "#### [{}] {} ({}ms) — FAILED\n{}",
                                    idx + 1, safe_landed, item_start.elapsed().as_millis(), section
                                ), None);
                            }
                        }

                        // Markdown shares the single-page readiness check. Keep the
                        // original one-shot shell retry for form and summary mode.
                        let evaluate = || {
                            let eval_budget = item_deadline
                                .saturating_duration_since(Instant::now())
                                .clamp(Duration::from_secs(1), Duration::from_secs(5));
                            Self::eval_in_isolated_world_on_cdp(
                                cdp_ref,
                                sid,
                                &top_frame_id,
                                combined_js,
                                eval_budget,
                            )
                        };
                        let eval_res = if extract_mode == ScoutExtractMode::Markdown {
                            settle_markdown(cdp_ref, sid, item_start + timeout, "/result/value/extract", evaluate)
                        } else {
                            let initial = evaluate();
                            if initial.as_ref().is_ok_and(|ev| {
                                ev.pointer("/result/value/bodyLen") == Some(&json!(0))
                                    && ev.pointer("/result/value/readyState").and_then(Value::as_str) != Some("complete")
                            }) {
                                let cap = timeout.saturating_sub(item_start.elapsed()).min(Duration::from_millis(120));
                                if !cap.is_zero() {
                                    cdp_ref.wait_for_mutation_advance(sid, cdp_ref.current_mutation_seq(sid), cap);
                                    evaluate()
                                } else {
                                    initial
                                }
                            } else {
                                initial
                            }
                        };

                        let raw_title = eval_res
                            .as_ref()
                            .ok()
                            .and_then(|ev| {
                                ev.pointer("/result/value/title")
                                    .and_then(|v| v.as_str())
                                    .map(ToString::to_string)
                            })
                            .unwrap_or_default();
                        let safe_title = clean_line(&raw_title);

                        let auth_wall = !url_looks_like_auth_wall(url)
                            && url_looks_like_auth_wall(&raw_landed_url);
                        let mut sec = format!(
                            "#### [{}] {} ({}ms)\n- Landed URL: {}\n- Title: {}\n",
                            idx + 1,
                            sanitize_url_for_receipt(url),
                            item_start.elapsed().as_millis(),
                            safe_landed,
                            safe_title
                        );
                        if auth_wall {
                            sec.push_str("- Auth Hint: redirected to login/auth page\n");
                        }
                        if !scout_ephemeral {
                            if let Ok(Some(mem)) = load_site_memory(root_ref, &raw_landed_url) {
                                if let Some(hint) =
                                    format_site_hint_line_for_url(&mem, Some(&raw_landed_url))
                                {
                                    sec.push_str(&hint);
                                    sec.push('\n');
                                }
                            }
                        }

                        let mut observed_captchas: Vec<String> = Vec::new();
                        let mut learn = extract_mode != ScoutExtractMode::Markdown;
                        match eval_res {
                            Ok(ev) => {
                                if let Some(js_err) = ev
                                    .pointer("/result/value/error")
                                    .and_then(|v| v.as_str())
                                    .filter(|s| !s.is_empty())
                                {
                                    sec.push_str(&format!(
                                        "- Extract Hint: WARN ({})\n",
                                        clean_line(js_err)
                                    ));
                                } else if let Some(val) =
                                    ev.pointer("/result/value/extract").filter(|v| !v.is_null())
                                {
                                    if let Some(arr) =
                                        val.get("captchaProviders").and_then(|v| v.as_array())
                                    {
                                        for item in arr {
                                            if let Some(s) = item.as_str() {
                                                observed_captchas.push(s.to_string());
                                            }
                                        }
                                    }
                                    match extract_mode {
                                        ScoutExtractMode::Forms => {
                                            let mut dummy_refs = HashMap::new();
                                            if let Ok(formatted) = format_inspect_forms_response(
                                                &safe_landed,
                                                val,
                                                &mut dummy_refs,
                                            ) {
                                                let body = formatted
                                                    .lines()
                                                    .skip(1)
                                                    .collect::<Vec<_>>()
                                                    .join("\n");
                                                sec.push_str(&truncate_chars(&body, max_chars));
                                                if !sec.ends_with('\n') {
                                                    sec.push('\n');
                                                }
                                            }
                                        }
                                        ScoutExtractMode::Summary => {
                                            let groups = val
                                                .get("groups")
                                                .and_then(|v| v.as_array())
                                                .map(Vec::as_slice)
                                                .unwrap_or(&[]);
                                            let total_fields: usize = groups
                                                .iter()
                                                .map(|g| {
                                                    g.get("fields")
                                                        .and_then(|f| f.as_array())
                                                        .map_or(0, Vec::len)
                                                })
                                                .sum();
                                            let emails: Vec<&str> = val
                                                .get("directEmails")
                                                .and_then(|v| v.as_array())
                                                .map(|a| {
                                                    a.iter().filter_map(|x| x.as_str()).collect()
                                                })
                                                .unwrap_or_default();
                                            let captchas: Vec<&str> = val
                                                .get("captchaProviders")
                                                .and_then(|v| v.as_array())
                                                .map(|a| {
                                                    a.iter().filter_map(|x| x.as_str()).collect()
                                                })
                                                .unwrap_or_default();
                                            sec.push_str(&format!(
                                                "- Forms Summary: {} group(s), {} control(s)\n",
                                                groups.len(),
                                                total_fields
                                            ));
                                            if !emails.is_empty() {
                                                sec.push_str(&format!(
                                                    "- Direct Emails: {}\n",
                                                    emails.join(", ")
                                                ));
                                            }
                                            if !captchas.is_empty() {
                                                sec.push_str(&format!(
                                                    "- CAPTCHA Hint: detected {}\n",
                                                    captchas.join(", ")
                                                ));
                                            }
                                        }
                                        ScoutExtractMode::Markdown => {
                                            match format_markdown_response(None, val, max_chars, event_seen, None) {
                                                Ok((status, section)) => {
                                                    learn = status.usable();
                                                    sec.push_str(&section);
                                                }
                                                Err(err) => sec.push_str(&format!("- Read Status: ERROR\n- Extract Hint: WARN ({})\n", clean_line(&err))),
                                            }
                                        }
                                    }
                                }
                            }
                            Err(e) => sec
                                .push_str(&format!("- Extract Hint: WARN ({})\n", clean_line(&e))),
                        }
                        (
                            sec,
                            (learn || auth_wall).then_some(ScoutSiteObservation {
                                landed_url: raw_landed_url,
                                dom_fallback: dom_fallback && learn,
                                auth_wall,
                                captchas: observed_captchas,
                            }),
                        )
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| ("#### Worker panicked\n".to_string(), None))
                    })
                    .collect()
            })
        };

        if dispose_ephemeral_ctx {
            self.contexts.remove(&ctx_name);
        }

        let mut sections = Vec::with_capacity(results.len());
        for (sec, obs_opt) in results {
            sections.push(sec);
            if !scout_ephemeral {
                if let Some(obs) = obs_opt {
                    record_site_navigation(
                        self.trace_recorder.sessfork_root(),
                        &obs.landed_url,
                        scout_ephemeral,
                        None,
                        obs.dom_fallback,
                        obs.auth_wall,
                    );
                    if !obs.captchas.is_empty() {
                        record_site_captcha(
                            self.trace_recorder.sessfork_root(),
                            &obs.landed_url,
                            scout_ephemeral,
                            &obs.captchas,
                        );
                    }
                }
            }
        }

        let mut out = format!(
            "### Scout Results ({} URL(s), parallel elapsed {}ms)\n\n",
            opts.urls.len(),
            start.elapsed().as_millis()
        );
        for sec in sections {
            out.push_str(&sec);
            if !out.ends_with("\n\n") {
                out.push('\n');
            }
        }
        Ok(out)
    }

    pub fn tool_console_messages(&mut self) -> Result<String, String> {
        self.ensure_started()?;
        let sid = self.current_session_id()?;
        let logs = self.cdp()?.console_logs(&sid);
        if logs.is_empty() {
            Ok("(no console messages)".to_string())
        } else {
            Ok(truncate_chars(&logs.join("\n"), DEFAULT_MAX_SNAPSHOT_CHARS))
        }
    }

    pub fn tool_network(
        &mut self,
        include_static: bool,
        filter: Option<&str>,
        request_id: Option<&str>,
        max_entries: usize,
        max_shape_bytes: usize,
        clear: bool,
    ) -> Result<String, String> {
        self.ensure_started()?;
        let sid = self.current_session_id()?;
        let req_key = request_id.map(str::trim).filter(|s| !s.is_empty());
        let filter_trimmed = filter.map(str::trim).filter(|s| !s.is_empty());

        if clear && req_key.is_none() && filter_trimmed.is_none() {
            let cleared = self.cdp()?.clear_network_entries(&sid);
            return Ok(format!(
                "Cleared {} captured network entry(s) for current tab.",
                cleared
            ));
        }

        let entries = self.cdp()?.network_entries(&sid);
        if let Some(key) = req_key {
            let parsed_seq = parse_network_handle_seq(key);
            let Some(entry) = entries
                .iter()
                .find(|e| parsed_seq.is_some_and(|s| e.seq == s) || e.request_id.as_ref() == key)
            else {
                return Err(format!(
                    "Network request '{}' not found in current tab buffer ({} captured). Call browser_network without requestId first to list handles (e.g. r1, r2).",
                    key,
                    entries.len()
                ));
            };

            let mut out = String::new();
            out.push_str(&format!("### Network Request [{}]\n", entry.handle()));
            out.push_str(&format!("- Method: {}\n", entry.method));
            out.push_str(&format!("- URL: {}\n", entry.url));
            out.push_str(&format!("- Type: {}\n", entry.resource_type));
            if let Some(code) = entry.status {
                out.push_str(&format!("- Status: {}\n", code));
            } else if entry.failed {
                out.push_str("- Status: FAILED\n");
            } else {
                out.push_str("- Status: pending\n");
            }
            if !entry.mime_type.is_empty() {
                out.push_str(&format!("- MIME: {}\n", entry.mime_type));
            }
            if let Some(sz) = entry.encoded_data_length {
                out.push_str(&format!("- Encoded Size: {} bytes\n", sz));
            }
            out.push_str(&format!(
                "- Request Auth Header Present: {}\n",
                if entry.request_had_auth { "yes" } else { "no" }
            ));
            let auth_names_line = if entry.request_auth_header_names.is_empty() {
                "none".to_string()
            } else {
                entry
                    .request_auth_header_names
                    .iter()
                    .map(|name| {
                        if name == "authorization" {
                            if let Some(ref scheme) = entry.request_auth_scheme {
                                format!("authorization ({})", scheme)
                            } else {
                                name.clone()
                            }
                        } else {
                            name.clone()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            out.push_str(&format!(
                "- Request Auth Headers (names only): {}\n",
                auth_names_line
            ));
            if !entry.request_custom_header_names.is_empty() {
                out.push_str(&format!(
                    "- Request Custom Headers (names only): {}\n",
                    entry.request_custom_header_names.join(", ")
                ));
            }
            if let Some(ref ct) = entry.request_content_type {
                out.push_str(&format!("- Request Content-Type: {}\n", ct));
            }
            let has_non_cookie_auth = entry
                .request_auth_header_names
                .iter()
                .any(|h| h != "cookie");
            let (cookie_candidates, ls_candidates) = self.collect_vault_auth_key_names(&entry.url);
            if has_non_cookie_auth && (!cookie_candidates.is_empty() || !ls_candidates.is_empty()) {
                let mut key_parts = Vec::new();
                if !cookie_candidates.is_empty() {
                    key_parts.push(format!("cookies=[{}]", cookie_candidates.join(", ")));
                }
                if !ls_candidates.is_empty() {
                    key_parts.push(format!("localStorage=[{}]", ls_candidates.join(", ")));
                }
                out.push_str(&format!(
                    "- Vault Candidate Keys (names only, zero values): {}\n",
                    key_parts.join("; ")
                ));
            }
            if let Some(ref err_txt) = entry.error_text {
                out.push_str(&format!("- Error: {}\n", err_txt));
            }
            if !entry.safe_response_headers.is_empty() {
                let hdrs: Vec<String> = entry
                    .safe_response_headers
                    .iter()
                    .map(|(k, v)| format!("{}={}", k, v))
                    .collect();
                out.push_str(&format!("- Safe Response Headers: {}\n", hdrs.join("; ")));
            }

            let mut body_section = String::new();
            let mut proj_hint: Option<CliProjectionHint> = None;

            if is_obviously_binary_mime(&entry.mime_type) {
                if let Some(diag) = entry.login_wall_hint() {
                    body_section.push_str(&format!("- Diagnosis: {}\n", diag));
                }
                body_section.push_str(&format!(
                    "- Body Shape: skipped binary MIME '{}' (raw bytes omitted)\n",
                    entry.mime_type
                ));
            } else if entry
                .encoded_data_length
                .is_some_and(|n| n > (MAX_NETWORK_BODY_BYTES as u64).saturating_mul(2))
            {
                if let Some(diag) = entry.login_wall_hint() {
                    body_section.push_str(&format!("- Diagnosis: {}\n", diag));
                }
                body_section.push_str(&format!(
                    "- Body Shape: skipped oversized transfer ({} bytes > {}B cap; raw payload omitted)\n",
                    entry.encoded_data_length.unwrap_or(0),
                    MAX_NETWORK_BODY_BYTES
                ));
            } else {
                let body_res = self.cdp()?.call(
                    "Network.getResponseBody",
                    json!({ "requestId": entry.request_id.as_ref() }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                );
                match body_res {
                    Ok(res) => {
                        let is_b64 = res
                            .get("base64Encoded")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let body = res.get("body").and_then(|v| v.as_str()).unwrap_or("");
                        if let Some(diag) = detect_login_wall(
                            entry.status,
                            &entry.mime_type,
                            &entry.resource_type,
                            if is_b64 { None } else { Some(body) },
                        ) {
                            body_section.push_str(&format!("- Diagnosis: {}\n", diag));
                        }
                        if is_b64 {
                            body_section.push_str(&format!(
                                "- Body Shape: binary/base64 payload ({} encoded bytes; raw bytes omitted)\n",
                                body.len()
                            ));
                        } else if body.len() > MAX_NETWORK_BODY_BYTES {
                            body_section.push_str(&format!(
                                "- Body Shape: oversized payload ({} bytes > {}B cap; raw payload omitted)\n",
                                body.len(),
                                MAX_NETWORK_BODY_BYTES
                            ));
                        } else if let Ok(parsed) = serde_json::from_str::<Value>(body) {
                            proj_hint = Some(suggest_cli_projection(&parsed));
                            let shape = infer_json_shape(
                                &parsed,
                                ShapeOptions {
                                    max_bytes: max_shape_bytes,
                                    ..ShapeOptions::default()
                                },
                            );
                            body_section.push_str(&format!(
                                "\n### JSON Shape ({}B body, zero raw values, budget <= {}B{})\n```text\n{}\n```",
                                body.len(),
                                max_shape_bytes,
                                if shape.truncated { ", truncated" } else { "" },
                                format_shape_lines(&shape)
                            ));
                        } else {
                            body_section.push_str(&format!(
                                "- Body Shape: non-JSON payload ({} bytes; raw text omitted to prevent credential/PII echo)\n",
                                body.len()
                            ));
                        }
                    }
                    Err(err) => {
                        if let Some(diag) = entry.login_wall_hint() {
                            body_section.push_str(&format!("- Diagnosis: {}\n", diag));
                        }
                        body_section.push_str(&format!(
                            "- Body Shape: unavailable ({})\n",
                            redact_text(&err, 200)
                        ));
                    }
                }
            }

            if let Some(hint_cmd) = self.format_cli_replay_hint(
                entry,
                &cookie_candidates,
                &ls_candidates,
                proj_hint.as_ref(),
            ) {
                out.push_str(&format!("- CLI Replay Hint: {}\n", hint_cmd));
            }
            out.push_str(&body_section);

            if clear {
                let _ = self.cdp()?.clear_network_entries(&sid);
            }
            return Ok(truncate_chars(&out, DEFAULT_MAX_SNAPSHOT_CHARS));
        }

        if entries.is_empty() {
            if clear {
                let _ = self.cdp()?.clear_network_entries(&sid);
            }
            return Ok("(no network requests captured for current tab)".to_string());
        }

        let needle_low = filter_trimmed.map(|s| s.to_ascii_lowercase());
        let mut hidden_static = 0usize;
        let mut matched: Vec<&crate::network::NetworkEntry> = Vec::new();
        for e in &entries {
            if !include_static && is_static_resource(&e.resource_type, &e.url) {
                hidden_static += 1;
                continue;
            }
            if let Some(ref q) = needle_low {
                let status_str = e.status.map(|c| c.to_string()).unwrap_or_else(|| {
                    if e.failed {
                        "failed".to_string()
                    } else {
                        "pending".to_string()
                    }
                });
                let hit = e.url.to_ascii_lowercase().contains(q)
                    || e.method.to_ascii_lowercase().contains(q)
                    || e.resource_type.to_ascii_lowercase().contains(q)
                    || e.mime_type.to_ascii_lowercase().contains(q)
                    || status_str.contains(q);
                if !hit {
                    continue;
                }
            }
            matched.push(e);
        }

        let total_matched = matched.len();
        let (shown, hidden_scripts) = select_network_entries_for_display(
            &matched,
            max_entries,
            include_static,
            needle_low.is_some(),
        );

        let mut out = String::new();
        if hidden_scripts > 0 {
            let api_matched = total_matched.saturating_sub(hidden_scripts);
            out.push_str(&format!(
                "### Network Requests (showing {}/{} API/doc matched, {} total captured, {} static + {} script hidden)\n",
                shown.len(),
                api_matched,
                entries.len(),
                hidden_static,
                hidden_scripts
            ));
        } else {
            out.push_str(&format!(
                "### Network Requests (showing {}/{} matched, {} total captured, {} static hidden)\n",
                shown.len(),
                total_matched,
                entries.len(),
                hidden_static
            ));
        }
        if shown.is_empty() {
            out.push_str("(no matching requests; pass includeStatic=true or broaden filter)\n");
            if clear {
                let _ = self.cdp()?.clear_network_entries(&sid);
            }
            return Ok(out);
        }
        for e in shown {
            let status_str = match e.status {
                Some(code) => code.to_string(),
                None if e.failed => "ERR".to_string(),
                None => "...".to_string(),
            };
            let mime = if e.mime_type.is_empty() {
                "-"
            } else {
                e.mime_type.as_str()
            };
            let size_str = e
                .encoded_data_length
                .map(|n| format!(" ({}B)", n))
                .unwrap_or_default();
            let auth_tag = if e.request_had_auth { " [AUTH]" } else { "" };
            let wall_tag = e
                .login_wall_hint()
                .map(|h| format!(" [{}]", h))
                .unwrap_or_default();
            let err_tag = e
                .error_text
                .as_deref()
                .map(|m| format!(" [err: {}]", m))
                .unwrap_or_default();
            out.push_str(&format!(
                "- [{}] {} {} {} {} {}{}{}{}{}\n",
                e.handle(),
                e.method,
                status_str,
                e.resource_type,
                mime,
                e.url,
                size_str,
                auth_tag,
                wall_tag,
                err_tag
            ));
        }
        if hidden_scripts > 0 {
            out.push_str(
                "Tip: call browser_network(requestId=\"rN\") to inspect a JSON response's 2KB-budgeted structural shape (zero raw secret values); pass includeStatic=true or filter=\"script\" to inspect hidden JS bundles.",
            );
        } else {
            out.push_str("Tip: call browser_network(requestId=\"rN\") to inspect a JSON response's 2KB-budgeted structural shape (zero raw secret values).");
        }
        if clear {
            let _ = self.cdp()?.clear_network_entries(&sid);
        }
        Ok(truncate_chars(&out, DEFAULT_MAX_SNAPSHOT_CHARS))
    }

    pub fn tool_take_screenshot(&mut self, filename: Option<&str>) -> Result<String, String> {
        self.ensure_started()?;
        if !self.cfg.enable_layout
            && self.cfg.cdp_url.is_none()
            && !self.default_profile_uses_launcher()
        {
            return Err(
                "Screenshots require layout rendering. Restart sessfork-mcp with --layout (or attach to Chromium via --cdp-url)."
                    .to_string(),
            );
        }
        let safe_name = validate_screenshot_filename(filename)?;
        let sid = self.current_session_id()?;
        let res = self.cdp()?.call(
            "Page.captureScreenshot",
            json!({ "format": "png" }),
            Some(&sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        let b64 = res
            .get("data")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Page.captureScreenshot returned no image data".to_string())?;
        let bytes = decode_base64(b64)?;

        let out_path = write_private_screenshot_file(&self.cfg.output_dir, &safe_name, &bytes)?;
        Ok(format!(
            "Saved screenshot ({} bytes) -> {}",
            bytes.len(),
            out_path.display()
        ))
    }

    pub fn tool_extract_markdown(
        &mut self,
        selector: Option<&str>,
        max_chars: usize,
        main_only_opt: Option<bool>,
        cursor: Option<&str>,
    ) -> Result<String, String> {
        self.ensure_started()?;
        let mut text = self
            .read_markdown(selector, max_chars, main_only_opt, None, true, cursor)
            .map(|(_, text)| text)?;
        if selector.is_none() && cursor.is_none() {
            if let Some(lh) = self.detect_zero_layout_virtual_list_hint(true) {
                Self::insert_header_lines(&mut text, &lh);
            }
        }
        Ok(text)
    }

    fn read_markdown(
        &mut self,
        selector: Option<&str>,
        max_chars: usize,
        main_only_opt: Option<bool>,
        navigation: Option<(Instant, u64)>,
        condition_met: bool,
        cursor: Option<&str>,
    ) -> Result<(ReadStatus, String), String> {
        let sid = self.current_session_id()?;
        let (top_frame, _) = self.query_frame_tree(&sid)?;
        let since = navigation.map_or(0, |(_, seq)| seq);
        if let Some((status, mut section)) =
            markdown_http_error(self.cdp()?, &sid, since, &top_frame.url)
        {
            if navigation.is_none() {
                section.insert_str(
                    0,
                    &format!(
                        "### Page\n- Page URL: {}\n",
                        sanitize_url_for_receipt(&top_frame.url)
                    ),
                );
            }
            return Ok((status, section));
        }
        let (_, ctx_ephemeral, _) = self.current_context_trace_meta();
        let mut scope = Some(main_only_opt.unwrap_or(true));
        if main_only_opt.is_none()
            && selector.is_none()
            && !ctx_ephemeral
            && (top_frame.url.starts_with("http://") || top_frame.url.starts_with("https://"))
            && load_site_memory(self.trace_recorder.sessfork_root(), &top_frame.url)
                .ok()
                .flatten()
                .is_some_and(|m| !m.habits.prefer_main_only && m.habits.main_only_fallbacks > 0)
        {
            scope = None; // Honor a learned body preference only when no main region exists.
        }
        let expr = build_site_markdown_expression(selector, scope)?;
        let now = Instant::now();
        let deadline = if selector.is_none() && condition_met && top_frame.url.starts_with("http") {
            navigation.map_or(now + SPA_HYDRATION_SETTLE_TIMEOUT, |(deadline, _)| deadline)
        } else {
            now
        };
        let ev = settle_markdown(self.cdp()?, &sid, deadline, "/result/value", || {
            self.eval_in_isolated_world(&sid, &top_frame.frame_id, &expr)
        })?;
        if let Some(exc) = ev.get("exceptionDetails") {
            return Err(format!("Markdown extraction JavaScript exception: {}", exc));
        }
        let val = ev
            .pointer("/result/value")
            .ok_or_else(|| "Markdown extractor returned no object payload".to_string())?;
        let fell_back = val
            .get("fellBackToBody")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let response = format_markdown_response(
            navigation.is_none().then_some(top_frame.url.as_str()),
            val,
            max_chars,
            condition_met,
            Some(MarkdownPage {
                session: &sid,
                url: &top_frame.url,
                navigation: self.cdp()?.current_nav_start_seq(&sid),
                cursor,
            }),
        )?;
        if selector.is_none()
            && cursor.is_none()
            && main_only_opt != Some(false)
            && response.0.usable()
            && val["navigationFallback"] != true
        {
            record_site_markdown_view(
                self.trace_recorder.sessfork_root(),
                &top_frame.url,
                ctx_ephemeral,
                val["usedMainOnly"] == true,
                fell_back,
            );
        }
        Ok(response)
    }

    pub fn tool_find(
        &mut self,
        text: Option<&str>,
        any_of: &[String],
        role: Option<&str>,
        max_results: usize,
        context_siblings: usize,
    ) -> Result<String, String> {
        let has_text = text.is_some_and(|s| !s.trim().is_empty());
        let has_any = any_of.iter().any(|s| !s.trim().is_empty());
        let has_role = role.is_some_and(|s| !s.trim().is_empty());
        if !has_text && !has_any && !has_role {
            return Err(
                "browser_find requires at least one of 'text', 'anyOf', or 'role'".to_string(),
            );
        }
        self.ensure_started()?;
        let (url, title, _) = self.sync_current_page_meta()?;
        let sid = self.current_session_id()?;
        let overflow_ax = self.ensure_synced_ax_cache(&sid)?;

        let query = AxFindQuery {
            text,
            any_of,
            role,
            max_results: max_results.clamp(1, 30),
            context_siblings: context_siblings.min(6),
        };
        let cur_nav_seq = self
            .cdp()
            .map(|c| c.current_nav_start_seq(&sid))
            .unwrap_or(0);
        let mut fallback_reg = RefRegistry::new();
        let res = if let Some(ref ax_val) = overflow_ax {
            let nodes = ax_val
                .get("nodes")
                .and_then(|v| v.as_array())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if let Some(tab) = self.tabs.get_mut(self.current_tab) {
                let r = find_in_ax_tree(nodes, &query, &mut tab.ref_registry);
                for (k, v) in &r.ref_map {
                    tab.ref_map.insert(k.clone(), *v);
                }
                for (k, v) in &r.scope_ref_map {
                    tab.scope_ref_map.insert(k.clone(), *v);
                }
                for (k, v) in &r.ref_frame_map {
                    tab.ref_frame_map.insert(k.clone(), v.clone());
                }
                tab.ref_top_nav_seq = cur_nav_seq;
                r
            } else {
                find_in_ax_tree(nodes, &query, &mut fallback_reg)
            }
        } else if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            let nodes: &[Value] = tab.ax_cache.as_ref().map_or(&[], CachedAxTree::nodes);
            let r = find_in_ax_tree(nodes, &query, &mut tab.ref_registry);
            for (k, v) in &r.ref_map {
                tab.ref_map.insert(k.clone(), *v);
            }
            for (k, v) in &r.scope_ref_map {
                tab.scope_ref_map.insert(k.clone(), *v);
            }
            for (k, v) in &r.ref_frame_map {
                tab.ref_frame_map.insert(k.clone(), v.clone());
            }
            tab.ref_top_nav_seq = cur_nav_seq;
            r
        } else {
            find_in_ax_tree(&[], &query, &mut fallback_reg)
        };

        Ok(format!(
            "### Page\n- Page URL: {}\n- Page Title: {}\n- Matches: {} shown / {} total\n\n{}",
            url, title, res.match_count, res.total_matches, res.formatted
        ))
    }

    pub fn tool_inspect_forms(&mut self, selector: Option<&str>) -> Result<String, String> {
        self.ensure_started()?;
        let (url, _, _) = self.sync_current_page_meta()?;
        let sid = self.current_session_id()?;
        let expr = build_inspect_forms_expression(selector)?;
        let ev = self.cdp()?.call(
            "Runtime.evaluate",
            json!({ "expression": expr, "returnByValue": true }),
            Some(&sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        if let Some(exc) = ev.get("exceptionDetails") {
            return Err(format!("Form inspector JavaScript exception: {}", exc));
        }
        let val = ev
            .pointer("/result/value")
            .ok_or_else(|| "Form inspector returned no object payload".to_string())?;
        let (_, ctx_ephemeral, _) = self.current_context_trace_meta();
        if !ctx_ephemeral {
            if let Some(arr) = val.get("captchaProviders").and_then(|v| v.as_array()) {
                let providers: Vec<String> = arr
                    .iter()
                    .filter_map(|x| x.as_str())
                    .map(ToString::to_string)
                    .collect();
                if !providers.is_empty() {
                    record_site_captcha(
                        self.trace_recorder.sessfork_root(),
                        &url,
                        ctx_ephemeral,
                        &providers,
                    );
                }
            }
        }
        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            format_inspect_forms_response(&url, val, &mut tab.selector_ref_map)
        } else {
            let mut tmp = HashMap::new();
            format_inspect_forms_response(&url, val, &mut tmp)
        }
    }

    fn resolve_form_target_object_id(
        &self,
        sid: &str,
        ref_id: Option<&str>,
        selector: Option<&str>,
        allow_mount_wait: bool,
    ) -> Result<String, String> {
        let cdp = self.cdp()?;
        let tab = self.tabs.get(self.current_tab);
        let ref_map = tab.map(|t| &t.ref_map);
        let scope_ref_map = tab.map(|t| &t.scope_ref_map);
        let selector_ref_map = tab.map(|t| &t.selector_ref_map);
        match Self::resolve_target_on_cdp(
            cdp,
            sid,
            ref_map,
            scope_ref_map,
            selector_ref_map,
            ref_id,
            selector,
        ) {
            Ok(id) => Ok(id),
            Err(first_err) if allow_mount_wait && selector.is_some() && ref_id.is_none() => {
                let deadline = Instant::now() + Duration::from_millis(750);
                let mut last_err = first_err;
                while Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(60));
                    match Self::resolve_target_on_cdp(
                        cdp,
                        sid,
                        ref_map,
                        scope_ref_map,
                        selector_ref_map,
                        None,
                        selector,
                    ) {
                        Ok(id) => return Ok(id),
                        Err(e) => last_err = e,
                    }
                }
                Err(last_err)
            }
            Err(e) => Err(e),
        }
    }

    fn execute_single_form_field_on_cdp(
        cdp: &CdpPipeClient,
        sid: &str,
        tab: Option<&TabState>,
        target: (Option<&str>, Option<&str>, Option<&str>),
        spec: &Value,
        allow_mount_wait: bool,
    ) -> Result<Value, String> {
        let ref_map = tab.map(|t| &t.ref_map);
        let scope_ref_map = tab.map(|t| &t.scope_ref_map);
        let selector_ref_map = tab.map(|t| &t.selector_ref_map);
        let (ref_id, selector, label) = target;
        let obj_id = if ref_id.is_some() || selector.is_some() {
            match Self::resolve_target_on_cdp(
                cdp,
                sid,
                ref_map,
                scope_ref_map,
                selector_ref_map,
                ref_id,
                selector,
            ) {
                Ok(id) => id,
                Err(first_err) if allow_mount_wait && selector.is_some() && ref_id.is_none() => {
                    let deadline = Instant::now() + Duration::from_millis(750);
                    let mut last_err = first_err;
                    let mut found_id = None;
                    while Instant::now() < deadline {
                        thread::sleep(Duration::from_millis(60));
                        match Self::resolve_target_on_cdp(
                            cdp,
                            sid,
                            ref_map,
                            scope_ref_map,
                            selector_ref_map,
                            None,
                            selector,
                        ) {
                            Ok(id) => {
                                found_id = Some(id);
                                break;
                            }
                            Err(e) => last_err = e,
                        }
                    }
                    match found_id {
                        Some(id) => id,
                        None => return Err(last_err),
                    }
                }
                Err(e) => return Err(e),
            }
        } else if let Some(lbl) = label.filter(|s| !s.trim().is_empty()) {
            let expr = build_find_control_by_label_expression(
                lbl,
                spec.get("mode").and_then(|v| v.as_str()),
            )?;
            let ev = cdp.call(
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": false }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )?;
            ev.pointer("/result/objectId")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| format!("No form control matched label '{}'", lbl))?
        } else {
            return Err("Control requires 'ref', 'selector', or 'label'".to_string());
        };

        let call_res = cdp.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId": obj_id,
                "functionDeclaration": single_field_fill_function_decl(),
                "arguments": [{ "value": spec }],
                "awaitPromise": true,
                "returnByValue": true,
            }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        if let Some(exc) = call_res.get("exceptionDetails") {
            return Err(format!("Form fill JavaScript exception: {}", exc));
        }
        call_res
            .pointer("/result/value")
            .cloned()
            .ok_or_else(|| "Form fill returned no receipt object".to_string())
    }

    fn execute_single_form_field(
        &self,
        sid: &str,
        ref_id: Option<&str>,
        selector: Option<&str>,
        label: Option<&str>,
        spec: &Value,
        allow_mount_wait: bool,
    ) -> Result<Value, String> {
        let tab = self.tabs.get(self.current_tab);
        Self::execute_single_form_field_on_cdp(
            self.cdp()?,
            sid,
            tab,
            (ref_id, selector, label),
            spec,
            allow_mount_wait,
        )
    }

    fn resolve_form_fields_from_config(
        &self,
        fields: &[FormFillField],
    ) -> Result<Vec<ResolvedFormField>, String> {
        let forbidden_dirs = [self.cfg.output_dir.clone(), self.cfg.profiles_dir.clone()];
        let mut forbidden_files: Vec<PathBuf> = Vec::new();
        if let Some(ref p) = self.cfg.initial_storage_state {
            forbidden_files.push(p.clone());
        }
        if let Some(ref p) = self.active_default_storage_state {
            if !forbidden_files.contains(p) {
                forbidden_files.push(p.clone());
            }
        }

        let mut resolved_fields: Vec<ResolvedFormField> = Vec::with_capacity(fields.len());
        for f in fields {
            let final_value = if let Some(ref file_spec) = f.value_from_file {
                let raw = read_form_value_file(
                    &file_spec.path,
                    &self.cfg.upload_roots,
                    &forbidden_dirs,
                    &forbidden_files,
                )?;
                let extracted = if let Some(ref ptr) = file_spec.json_pointer {
                    extract_json_pointer(&raw, ptr)?
                } else if let Some(ref sec) = file_spec.markdown_section {
                    extract_markdown_section(&raw, sec)?
                } else {
                    raw
                };
                if f.mode == FormFieldMode::Richtext && contains_dangerous_html(&extracted) {
                    return Err(format!(
                        "Refused dangerous HTML (<script>/<iframe>/on*=) in file '{}'",
                        file_spec.path.display()
                    ));
                }
                Some(extracted)
            } else {
                if let Some(ref inline_val) = f.value {
                    if f.mode == FormFieldMode::Richtext && contains_dangerous_html(inline_val) {
                        return Err(
                            "Refused dangerous HTML (<script>/<iframe>/on*=) in richtext field"
                                .to_string(),
                        );
                    }
                }
                f.value.clone()
            };

            let display_target = f
                .ref_id
                .clone()
                .or_else(|| f.selector.clone())
                .or_else(|| f.label.clone())
                .unwrap_or_else(|| "field".to_string());

            resolved_fields.push(ResolvedFormField {
                display_target,
                ref_id: f.ref_id.clone(),
                selector: f.selector.clone(),
                label: f.label.clone(),
                mode: f.mode,
                value: final_value,
                checked: f.checked,
                option_label: f.option_label.clone(),
                clear: f.clear,
                wait_after_ms: f.wait_after_ms,
            });
        }
        Ok(resolved_fields)
    }

    fn execute_form_field_batch(
        &self,
        sid: &str,
        batch: &[ResolvedFormField],
        batch_start_idx: usize,
        include_post_check: bool,
        scroll_to_submit: bool,
        combobox_aliases: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<FormBatchOutcome, String> {
        let tab = self.tabs.get(self.current_tab);
        let ref_map = tab.map(|t| &t.ref_map);
        let scope_ref_map = tab.map(|t| &t.scope_ref_map);
        let selector_ref_map = tab.map(|t| &t.selector_ref_map);

        let mut items: Vec<Value> = Vec::with_capacity(batch.len());
        let mut specs: Vec<Value> = Vec::with_capacity(batch.len());
        let mut tried_aliases: Vec<Option<String>> = Vec::with_capacity(batch.len());
        // (item_idx, ref_id, backend_node_id)
        let mut pending_resolve: Vec<(usize, String, i64)> = Vec::new();

        for (local_idx, rf) in batch.iter().enumerate() {
            let query_opt = rf
                .option_label
                .as_deref()
                .or(rf.value.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let alias_match = if matches!(
                rf.mode,
                FormFieldMode::Combobox | FormFieldMode::Auto | FormFieldMode::Select
            ) {
                combobox_aliases.and_then(|map| {
                    query_opt.and_then(|q| {
                        map.iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(q))
                            .map(|(_, v)| v.clone())
                    })
                })
            } else {
                None
            };
            tried_aliases.push(alias_match.clone());
            let mut spec_map = serde_json::Map::new();
            spec_map.insert("mode".to_string(), json!(rf.mode.as_str()));
            spec_map.insert("value".to_string(), json!(rf.value));
            spec_map.insert("checked".to_string(), json!(rf.checked));
            spec_map.insert("optionLabel".to_string(), json!(rf.option_label));
            spec_map.insert("clear".to_string(), json!(rf.clear));
            if let Some(ref alias_lbl) = alias_match {
                spec_map.insert("aliasOptionLabel".to_string(), json!(alias_lbl));
            }
            let spec = Value::Object(spec_map);
            if let Some(r) = rf.ref_id.as_deref().filter(|s| !s.is_empty()) {
                if let Some(bid) = ref_map.and_then(|m| m.get(r).copied()) {
                    pending_resolve.push((local_idx, r.to_string(), bid));
                    items.push(Value::Null);
                } else if scope_ref_map.is_some_and(|m| m.contains_key(r)) {
                    items.push(json!({
                        "kind": "error",
                        "error": format!(
                            "Element ref '{}' is a structural container ref for browser_snapshot(ref=...), not a form control; snapshot it first to obtain [ref=eN] handles",
                            r
                        ),
                    }));
                } else if let Some(mapped_sel) = selector_ref_map.and_then(|m| m.get(r)) {
                    items.push(json!({
                        "kind": "selector",
                        "selector": mapped_sel,
                        "spec": spec,
                    }));
                } else {
                    items.push(json!({
                        "kind": "error",
                        "error": format!(
                            "Element ref '{}' not found in current snapshot (run browser_snapshot, browser_inspect_forms, or browser_extract_table first)",
                            r
                        ),
                    }));
                }
            } else if let Some(sel) = rf.selector.as_deref().filter(|s| !s.is_empty()) {
                items.push(json!({
                    "kind": "selector",
                    "selector": sel,
                    "spec": spec,
                }));
            } else if let Some(lbl) = rf.label.as_deref().filter(|s| !s.trim().is_empty()) {
                items.push(json!({
                    "kind": "label",
                    "label": lbl,
                    "spec": spec,
                }));
            } else {
                items.push(json!({
                    "kind": "error",
                    "error": "Control requires 'ref', 'selector', or 'label'",
                }));
            }
            specs.push(spec);
        }

        let mut resolved_obj_ids: Vec<String> = Vec::with_capacity(pending_resolve.len());
        if !pending_resolve.is_empty() {
            let resolve_calls: Vec<(&str, Value, Option<&str>)> = pending_resolve
                .iter()
                .map(|(_, _, bid)| {
                    (
                        "DOM.resolveNode",
                        json!({ "backendNodeId": bid }),
                        Some(sid),
                    )
                })
                .collect();
            let resolved_res = self
                .cdp()?
                .call_pipelined(&resolve_calls, DEFAULT_CDP_TIMEOUT)?;
            for ((local_idx, ref_id, _), res) in pending_resolve.into_iter().zip(resolved_res) {
                match res {
                    Ok(val) => {
                        if let Some(oid) = val.pointer("/object/objectId").and_then(|v| v.as_str())
                        {
                            let arg_idx = resolved_obj_ids.len();
                            resolved_obj_ids.push(oid.to_string());
                            items[local_idx] = json!({
                                "kind": "arg",
                                "argIndex": arg_idx,
                                "spec": specs[local_idx],
                            });
                        } else {
                            items[local_idx] = json!({
                                "kind": "error",
                                "error": format!("Failed to resolve DOM node for ref '{}'", ref_id),
                            });
                        }
                    }
                    Err(e) => {
                        items[local_idx] = json!({
                            "kind": "error",
                            "error": e,
                        });
                    }
                }
            }
        }

        let payload = json!({
            "items": items,
            "includePostCheck": include_post_check,
            "scrollToSubmit": scroll_to_submit,
        });

        let call_res = if let Some(first_oid) = resolved_obj_ids.first() {
            let mut args = Vec::with_capacity(1 + resolved_obj_ids.len());
            args.push(json!({ "value": payload }));
            for oid in &resolved_obj_ids {
                args.push(json!({ "objectId": oid }));
            }
            self.cdp()?.call(
                "Runtime.callFunctionOn",
                json!({
                    "objectId": first_oid,
                    "functionDeclaration": batch_fill_form_function_decl(),
                    "arguments": args,
                    "awaitPromise": true,
                    "returnByValue": true,
                }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )?
        } else {
            let expr = build_batch_fill_evaluate_expression(&payload)?;
            self.cdp()?.call(
                "Runtime.evaluate",
                json!({
                    "expression": expr,
                    "awaitPromise": true,
                    "returnByValue": true,
                }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )?
        };

        if let Some(exc) = call_res.get("exceptionDetails") {
            return Err(format!("Form fill JavaScript exception: {}", exc));
        }
        let val = call_res
            .pointer("/result/value")
            .ok_or_else(|| "Form fill returned no receipt object".to_string())?;
        let raw_results = val
            .get("results")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "Batch form fill returned invalid results payload".to_string())?;

        let mut out_results: Vec<(String, Value)> = Vec::with_capacity(batch.len());
        let mut need_fresh_post_check = false;
        for (local_idx, rf) in batch.iter().enumerate() {
            let global_idx = batch_start_idx + local_idx;
            let mut field_res = raw_results.get(local_idx).cloned().unwrap_or_else(|| {
                json!({ "ok": false, "verified": false, "retried": false, "error": "Missing field result" })
            });
            let is_not_found = field_res
                .get("notFound")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if is_not_found && global_idx > 0 && rf.selector.is_some() && rf.ref_id.is_none() {
                match self.execute_single_form_field(
                    sid,
                    None,
                    rf.selector.as_deref(),
                    None,
                    &specs[local_idx],
                    true,
                ) {
                    Ok(v) => field_res = v,
                    Err(e) => {
                        field_res =
                            json!({ "ok": false, "verified": false, "retried": false, "error": e });
                    }
                }
                need_fresh_post_check = true;
            }
            out_results.push((rf.display_target.clone(), field_res));
        }

        let inline_post_check = val.get("postCheck").filter(|v| !v.is_null()).cloned();
        Ok(FormBatchOutcome {
            results: out_results,
            inline_post_check,
            need_fresh_post_check,
            tried_aliases,
        })
    }

    pub fn tool_fill_form(
        &mut self,
        fields: &[FormFillField],
        uploads: &[HandoffUploadSpec],
        submit: bool,
        scroll_to_submit: bool,
    ) -> Result<String, String> {
        if fields.is_empty() && uploads.is_empty() {
            return Err("Parameter 'fields' must be a non-empty array".to_string());
        }
        let resolved_fields = if fields.is_empty() {
            Vec::new()
        } else {
            self.resolve_form_fields_from_config(fields)?
        };

        struct PreparedFillUpload {
            display_target: String,
            ref_id: Option<String>,
            selector: Option<String>,
            paths: Vec<PathBuf>,
            canon: Vec<String>,
            names: Vec<String>,
        }
        let mut prepared_uploads: Vec<PreparedFillUpload> = Vec::with_capacity(uploads.len());
        for u in uploads {
            let (canon, names) = self.validate_upload_paths_against_roots(&u.paths)?;
            let display_target = u
                .ref_id
                .clone()
                .or_else(|| u.selector.clone())
                .unwrap_or_else(|| "input[type='file']".to_string());
            prepared_uploads.push(PreparedFillUpload {
                display_target,
                ref_id: u.ref_id.clone(),
                selector: u.selector.clone(),
                paths: u.paths.clone(),
                canon,
                names,
            });
        }

        self.ensure_started()?;
        self.clear_current_tab_fresh_meta();
        self.mark_current_tab_action_dispatched();
        let sid = self.current_session_id()?;
        if self.cfg.guard_destructive {
            self.disarm_guard_fence(&sid);
        }
        let (_ctx_name, ctx_ephemeral, _) = self.current_context_trace_meta();
        let cur_url = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        let cur_host = if !ctx_ephemeral
            && (cur_url.starts_with("http://") || cur_url.starts_with("https://"))
        {
            validate_site_host(&cur_url).ok()
        } else {
            None
        };
        let pre_site_mem = cur_host.as_deref().and_then(|h| {
            load_site_memory(self.trace_recorder.sessfork_root(), h)
                .ok()
                .flatten()
        });
        let mut results: Vec<(String, Value)> = Vec::with_capacity(resolved_fields.len());
        let mut tried_aliases: Vec<Option<String>> = Vec::with_capacity(resolved_fields.len());
        let mut inline_post_check: Option<Value> = None;
        let mut need_fresh_post_check = prepared_uploads.is_empty() && resolved_fields.is_empty();

        if !resolved_fields.is_empty() {
            let mut batch_ranges: Vec<(usize, usize)> = Vec::new();
            let mut start = 0usize;
            let tab_ref = self.tabs.get(self.current_tab);
            for (idx, rf) in resolved_fields.iter().enumerate() {
                let cur_frame = rf
                    .ref_id
                    .as_deref()
                    .and_then(|r| tab_ref.and_then(|t| t.ref_frame_map.get(r).map(String::as_str)));
                let next_diff_frame = resolved_fields.get(idx + 1).is_some_and(|next_rf| {
                    let next_frame = next_rf.ref_id.as_deref().and_then(|r| {
                        tab_ref.and_then(|t| t.ref_frame_map.get(r).map(String::as_str))
                    });
                    cur_frame != next_frame
                });
                if rf.wait_after_ms > 0 || next_diff_frame || idx + 1 == resolved_fields.len() {
                    batch_ranges.push((start, idx + 1));
                    start = idx + 1;
                }
            }
            let num_batches = batch_ranges.len();
            for (b_idx, (b_start, b_end)) in batch_ranges.into_iter().enumerate() {
                let is_last_batch = b_idx + 1 == num_batches;
                let want_inline_post = is_last_batch && prepared_uploads.is_empty();
                let outcome = self.execute_form_field_batch(
                    &sid,
                    &resolved_fields[b_start..b_end],
                    b_start,
                    want_inline_post,
                    scroll_to_submit && (!submit || self.cfg.guard_destructive),
                    pre_site_mem.as_ref().map(|m| &m.combobox_aliases),
                )?;
                results.extend(outcome.results);
                tried_aliases.extend(outcome.tried_aliases);
                if want_inline_post {
                    inline_post_check = outcome.inline_post_check;
                }
                if outcome.need_fresh_post_check {
                    need_fresh_post_check = true;
                }
                let tail_wait = resolved_fields[b_end - 1].wait_after_ms;
                if tail_wait > 0 {
                    thread::sleep(Duration::from_millis(tail_wait));
                }
            }
        }

        if let Some(ref host) = cur_host {
            let canonical_field_key = |rf: &ResolvedFormField, tab: Option<&TabState>| -> String {
                if let Some(ref s) = rf.selector {
                    return s.clone();
                }
                if let Some(ref r) = rf.ref_id {
                    if let Some(mapped) = tab.and_then(|t| t.selector_ref_map.get(r)) {
                        return mapped.clone();
                    }
                    return r.clone();
                }
                rf.label
                    .clone()
                    .unwrap_or_else(|| rf.display_target.clone())
            };
            let sess_root = self.trace_recorder.sessfork_root().to_path_buf();
            for (idx, (rf, (_, res))) in resolved_fields.iter().zip(results.iter()).enumerate() {
                let ok = res.get("ok").and_then(Value::as_bool).unwrap_or(false);
                let mode_str = res.get("mode").and_then(Value::as_str).unwrap_or("");
                let err_str = res.get("error").and_then(Value::as_str).unwrap_or("");
                let field_key = res
                    .get("controlKey")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| canonical_field_key(rf, self.tabs.get(self.current_tab)));
                let query_opt = rf
                    .option_label
                    .as_deref()
                    .or(rf.value.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());

                if !ok
                    && (rf.mode == FormFieldMode::Combobox
                        || mode_str == "combobox"
                        || err_str.contains("No combobox option matched"))
                {
                    if let Some(q) = query_opt {
                        if tried_aliases.get(idx).and_then(|a| a.as_ref()).is_some() {
                            remove_combobox_alias(&sess_root, &cur_url, ctx_ephemeral, q);
                        }
                        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
                            tab.pending_combobox_mismatch =
                                Some((host.clone(), field_key, q.to_string()));
                        }
                    }
                } else if ok && mode_str == "combobox" {
                    if let Some(matched_lbl) = res.get("matchedLabel").and_then(Value::as_str) {
                        let pending_match = self
                            .tabs
                            .get(self.current_tab)
                            .and_then(|t| t.pending_combobox_mismatch.as_ref())
                            .filter(|(p_host, p_key, _)| p_host == host && p_key == &field_key)
                            .map(|(_, _, q)| q.clone());
                        if let Some(failed_q) = pending_match {
                            if !failed_q.eq_ignore_ascii_case(matched_lbl) {
                                let _ = record_combobox_alias(
                                    &sess_root,
                                    &cur_url,
                                    ctx_ephemeral,
                                    &failed_q,
                                    matched_lbl,
                                );
                            }
                            if let Some(tab) = self.tabs.get_mut(self.current_tab) {
                                tab.pending_combobox_mismatch = None;
                            }
                        }
                    }
                }
            }
        }

        let mut upload_results: Vec<(String, Result<String, String>)> =
            Vec::with_capacity(prepared_uploads.len());
        for item in &prepared_uploads {
            let target_ref = item.ref_id.as_deref();
            let target_sel = item.selector.as_deref().or_else(|| {
                if target_ref.is_none() {
                    Some("input[type='file']")
                } else {
                    None
                }
            });
            let res = match self.resolve_target_object_id(&sid, target_ref, target_sel) {
                Ok(obj_id) => {
                    match Self::set_file_input_on_cdp(self.cdp()?, &sid, &obj_id, &item.canon) {
                        Ok(verified_raw) => {
                            self.record_staged_upload(
                                &sid,
                                &obj_id,
                                item.selector.as_deref(),
                                target_ref,
                                &item.paths,
                            );
                            Ok(if verified_raw.is_empty() {
                                format!("{} file(s): {}", item.names.len(), item.names.join(", "))
                            } else {
                                format!(
                                    "{} file(s): {} (verified: {})",
                                    item.names.len(),
                                    item.names.join(", "),
                                    verified_raw
                                )
                            })
                        }
                        Err(e) => Err(e),
                    }
                }
                Err(e) => Err(e),
            };
            upload_results.push((item.display_target.clone(), res));
        }

        let scope_form_selector = results.iter().rev().find_map(|(_, res)| {
            res.get("formSelector")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        });

        let eff_scroll = scroll_to_submit && (!submit || self.cfg.guard_destructive);
        let post_check = if !need_fresh_post_check && prepared_uploads.is_empty() {
            if let Some(pc) = inline_post_check {
                pc
            } else {
                let check_expr =
                    build_post_fill_check_expression(eff_scroll, scope_form_selector.as_deref());
                let check_ev = self.cdp()?.call(
                    "Runtime.evaluate",
                    json!({ "expression": check_expr, "returnByValue": true }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                )?;
                check_ev
                    .pointer("/result/value")
                    .cloned()
                    .unwrap_or_else(|| json!({}))
            }
        } else {
            let check_expr =
                build_post_fill_check_expression(eff_scroll, scope_form_selector.as_deref());
            let check_ev = self.cdp()?.call(
                "Runtime.evaluate",
                json!({ "expression": check_expr, "returnByValue": true }),
                Some(&sid),
                DEFAULT_CDP_TIMEOUT,
            )?;
            check_ev
                .pointer("/result/value")
                .cloned()
                .unwrap_or_else(|| json!({}))
        };

        let mut actually_submitted = false;
        let mut guarded_submit_receipt: Option<String> = None;
        if submit {
            let mut allow_submit = true;
            if self.cfg.guard_destructive {
                let guard_expr = build_form_submit_guard_check_js(scope_form_selector.as_deref());
                let guard_ev = self.cdp()?.call(
                    "Runtime.evaluate",
                    json!({ "expression": guard_expr, "returnByValue": true }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                )?;
                let is_search = guard_ev
                    .pointer("/result/value/isReadOnlySearch")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if !is_search {
                    allow_submit = false;
                    let target_summary = guard_ev
                        .pointer("/result/value/targetSummary")
                        .and_then(|v| v.as_str())
                        .map(|s| sanitize_guard_text(s, 80))
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "form submit".to_string());
                    let dirty_controls = guard_ev
                        .pointer("/result/value/dirtyControls")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(results.len() as u64)
                        as usize;
                    let intercept = GuardIntercept {
                        layer: "pre_gate",
                        kind: "submit".to_string(),
                        target_summary,
                        signal: "fill_form_submit_guarded".to_string(),
                        dirty_controls,
                    };
                    guarded_submit_receipt = Some(format_guard_receipt(
                        "browser_fill_form(submit=true)",
                        &intercept,
                        self.cfg.handoff_enabled,
                    ));
                }
            }
            if allow_submit {
                let before_url = self
                    .tabs
                    .get(self.current_tab)
                    .map(|t| t.url.clone())
                    .unwrap_or_default();
                let prev_seqs = (
                    self.cdp()?.current_load_seq(&sid),
                    self.cdp()?.current_nav_start_seq(&sid),
                );
                self.clear_current_tab_fresh_meta();
                let submit_expr = build_submit_form_expression(scope_form_selector.as_deref());
                let sub_ev = self.cdp()?.call(
                    "Runtime.evaluate",
                    json!({
                        "expression": submit_expr,
                        "returnByValue": true
                    }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                )?;
                if sub_ev.pointer("/result/value").and_then(|v| v.as_bool()) == Some(true) {
                    actually_submitted = true;
                    let _ = self.wait_after_interaction(&sid, &before_url, prev_seqs, 400);
                }
            }
        }

        // Sync diff baseline after form fill/upload so a subsequent inert click
        // accurately reports WARNING: NO_OP instead of diffing against pre-fill state.
        let prev_snap_opts = self
            .tabs
            .get(self.current_tab)
            .and_then(|t| t.last_snapshot.as_ref())
            .map(|s| (s.url.clone(), s.opts));
        if let Some((prev_snap_url, snap_opts)) = prev_snap_opts {
            self.clear_current_tab_fresh_meta();
            let cur_url_now = self
                .sync_current_page_meta()
                .map(|(u, _, _)| u)
                .unwrap_or_default();
            if actually_submitted && !cur_url_now.is_empty() && cur_url_now != prev_snap_url {
                if let Some(tab) = self.tabs.get_mut(self.current_tab) {
                    tab.clear_snapshot_state();
                    tab.staged_uploads.clear();
                }
            } else if let Ok((u_now, t_now, fresh_snap)) = self.capture_settled_snapshot(
                DEFAULT_MAX_SNAPSHOT_CHARS,
                snap_opts,
                false,
                false,
                None,
            ) {
                self.record_last_snapshot(
                    u_now,
                    t_now,
                    fresh_snap.entries,
                    fresh_snap.active_modal,
                    snap_opts,
                    fresh_snap.truncated,
                );
            }
        }

        let mut out = format_fill_receipt_with_uploads(
            &results,
            &upload_results,
            &post_check,
            actually_submitted,
        );
        if let Some(guard_msg) = guarded_submit_receipt {
            out.push_str("\n### Receipt\n");
            out.push_str(&guard_msg);
            out.push('\n');
        }
        Ok(out)
    }

    pub fn tool_extract_table(
        &mut self,
        selector: Option<&str>,
        table_index: usize,
        filter_text: Option<&str>,
        max_rows: usize,
        max_chars: usize,
    ) -> Result<String, String> {
        self.ensure_started()?;
        let (url, _, _) = self.sync_current_page_meta()?;
        let sid = self.current_session_id()?;
        let expr = build_extract_table_expression(
            selector,
            table_index,
            filter_text,
            max_rows.clamp(1, 200),
        )?;
        let ev = self.cdp()?.call(
            "Runtime.evaluate",
            json!({ "expression": expr, "returnByValue": true }),
            Some(&sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        if let Some(exc) = ev.get("exceptionDetails") {
            return Err(format!("Table extractor JavaScript exception: {}", exc));
        }
        let val = ev
            .pointer("/result/value")
            .ok_or_else(|| "Table extractor returned no object payload".to_string())?;
        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            format_extract_table_response(&url, val, max_chars, &mut tab.selector_ref_map)
        } else {
            let mut tmp = HashMap::new();
            format_extract_table_response(&url, val, max_chars, &mut tmp)
        }
    }

    fn ensure_webmcp_supported(&self) -> Result<(), String> {
        if let Some(err) = self
            .tabs
            .get(self.current_tab)
            .and_then(|t| t.webmcp_error.as_deref())
        {
            return Err(format!(
                "Current Moli/browser build does not support the WebMCP CDP domain ({})",
                err
            ));
        }
        Ok(())
    }

    pub fn tool_webmcp_list(
        &mut self,
        frame_id: Option<&str>,
        wait_ms: u64,
    ) -> Result<String, String> {
        self.ensure_started()?;
        self.ensure_webmcp_supported()?;
        let sid = self.current_session_id()?;
        // First wait for any late-registering tools (after a lightweight barrier flush if wait_ms == 0).
        if wait_ms == 0 {
            let _ = self.cdp()?.call(
                "Page.getFrameTree",
                json!({}),
                Some(&sid),
                DEFAULT_CDP_TIMEOUT,
            )?;
        }
        let tools = self
            .cdp()?
            .webmcp_tools(&sid, frame_id, Duration::from_millis(wait_ms));
        // Query authoritative frame tree AFTER waiting so late-loaded child iframes are attributed.
        let (top_frame, frame_map) = self.query_frame_tree(&sid)?;
        let title_ev =
            self.eval_in_isolated_world(&sid, &top_frame.frame_id, "String(document.title || '')");
        let title = title_ev
            .ok()
            .and_then(|ev| {
                ev.pointer("/result/value")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_default();
        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            if !top_frame.url.is_empty() {
                tab.url = top_frame.url.clone();
            }
            tab.title = title.clone();
        }
        Ok(format_tool_catalog(
            &top_frame.url,
            &title,
            &tools,
            &frame_map,
            &top_frame.origin,
        ))
    }

    fn confirm_declarative_webmcp_form(
        &self,
        sid: &str,
        backend_node_id: i64,
    ) -> Result<(), String> {
        let resolved = self.cdp()?.call(
            "DOM.resolveNode",
            json!({ "backendNodeId": backend_node_id }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        let object_id = resolved
            .pointer("/object/objectId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                format!(
                    "Failed to resolve declarative WebMCP form node {}",
                    backend_node_id
                )
            })?
            .to_string();

        let submit_result = self.cdp()?.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId": &object_id,
                "userGesture": true,
                "functionDeclaration": r#"function() {
                    if (!this.matches(':tool-form-active')) {
                        throw new Error('The declarative WebMCP form is no longer active.');
                    }
                    const button = Array.from(this.elements || []).find(el => el.matches(':tool-submit-active'))
                        || (typeof this.querySelector === 'function' ? this.querySelector(':tool-submit-active') : null);
                    if (button) {
                        if (button.matches(':disabled')) {
                            throw new Error('The declarative WebMCP submit button is disabled.');
                        }
                        button.click();
                    } else if (typeof this.requestSubmit === 'function') {
                        this.requestSubmit();
                    } else {
                        this.submit();
                    }
                }"#,
                "returnByValue": true,
            }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        );

        let _ = self.cdp()?.call(
            "Runtime.releaseObject",
            json!({ "objectId": &object_id }),
            Some(sid),
            Duration::from_secs(5),
        );

        let res = submit_result?;
        if let Some(exc) = res.get("exceptionDetails") {
            return Err(format!(
                "Declarative WebMCP form confirmation failed: {}",
                exc
            ));
        }
        Ok(())
    }

    fn cancel_webmcp_best_effort(&self, sid: &str, invocation_id: &str) {
        if let Ok(cdp) = self.cdp() {
            if !cdp.is_closed() {
                let _ = cdp.call(
                    "WebMCP.cancelInvocation",
                    json!({ "invocationId": invocation_id }),
                    Some(sid),
                    Duration::from_secs(5),
                );
            }
        }
    }

    pub fn tool_webmcp_call(
        &mut self,
        name: &str,
        arguments: Value,
        frame_id: Option<&str>,
        confirm: bool,
        timeout_ms: u64,
    ) -> Result<String, String> {
        if name.trim().is_empty() {
            return Err("Parameter 'name' must be a non-empty WebMCP tool name".to_string());
        }
        if !arguments.is_object() {
            return Err("Parameter 'arguments' must be a JSON object".to_string());
        }
        self.ensure_started()?;
        self.ensure_webmcp_supported()?;
        let sid = self.current_session_id()?;
        let (top_frame, frame_map) = self.query_frame_tree(&sid)?;
        let tools = self.cdp()?.webmcp_tools(&sid, None, Duration::ZERO);
        let tool = select_tool(&tools, name, frame_id, &frame_map, &top_frame.origin)?.clone();

        if self.cfg.guard_destructive {
            let is_read_only = !tool.is_declarative_form()
                && tool.raw_annotations.as_ref().is_some_and(|a| {
                    a.get("readOnlyHint").and_then(Value::as_bool) == Some(true)
                        || a.get("readOnly").and_then(Value::as_bool) == Some(true)
                });
            if tool.requires_manual_confirmation() || !is_read_only {
                let intercept = GuardIntercept {
                    layer: "pre_gate",
                    kind: if tool.is_declarative_form() {
                        "submit".to_string()
                    } else {
                        "destructive".to_string()
                    },
                    target_summary: sanitize_guard_text(&tool.name, 80),
                    signal: "webmcp_non_readonly".to_string(),
                    dirty_controls: 0,
                };
                return Ok(format!(
                    "### Receipt\n{}\n",
                    format_guard_receipt(
                        &format!("browser_webmcp_call({})", tool.name),
                        &intercept,
                        self.cfg.handoff_enabled,
                    )
                ));
            }
        }

        if tool.requires_manual_confirmation() && !confirm {
            return Err(format!(
                "WebMCP tool '{}' is a declarative form without autosubmit and requires explicit confirmation. Review the arguments and re-call browser_webmcp_call with confirm=true.",
                tool.name
            ));
        }

        if self.cfg.guard_destructive {
            self.arm_guard_fence(&sid, timeout_ms.clamp(300, 30_000));
        }

        self.clear_current_tab_fresh_meta();
        self.mark_current_tab_action_dispatched();
        let nav_gen = self.cdp()?.current_webmcp_nav_gen(&sid);
        let invoke_outcome: Result<String, String> = (|| {
            let inv = self.cdp()?.call(
                "WebMCP.invokeTool",
                json!({
                    "frameId": tool.frame_id,
                    "toolName": tool.name,
                    "input": arguments,
                }),
                Some(&sid),
                DEFAULT_CDP_TIMEOUT,
            )?;
            let invocation_id = inv
                .get("invocationId")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "CDP WebMCP.invokeTool returned no invocationId".to_string())?
                .to_string();

            let timeout = Duration::from_millis(timeout_ms);
            let deadline = Instant::now() + timeout;

            if tool.requires_manual_confirmation() {
                if let Some(backend_node_id) = tool.backend_node_id {
                    let wait_cap = deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_secs(5));
                    match self.cdp()?.wait_for_webmcp_invoked_or_responded(
                        &sid,
                        &invocation_id,
                        nav_gen,
                        wait_cap,
                    ) {
                        WebMcpInvokeWait::Responded(resp) => {
                            return format_invocation_outcome(&tool.name, &resp);
                        }
                        WebMcpInvokeWait::Invoked => {
                            if let Err(err) =
                                self.confirm_declarative_webmcp_form(&sid, backend_node_id)
                            {
                                // A response may have arrived concurrently (e.g. page auto-completed
                                // right before submit); deliver it instead of discarding it.
                                if let Some(resp) =
                                    self.cdp()?.take_webmcp_response(&sid, &invocation_id)
                                {
                                    return format_invocation_outcome(&tool.name, &resp);
                                }
                                self.cancel_webmcp_best_effort(&sid, &invocation_id);
                                return Err(err);
                            }
                        }
                        WebMcpInvokeWait::Navigated => {
                            return Err(format!(
                                "Page navigated away while declarative WebMCP form '{}' was pending",
                                tool.name
                            ));
                        }
                        WebMcpInvokeWait::TimedOut => {
                            self.cancel_webmcp_best_effort(&sid, &invocation_id);
                            return Err(format!(
                                "Timed out waiting for declarative WebMCP form '{}' to activate",
                                tool.name
                            ));
                        }
                        WebMcpInvokeWait::Closed => {
                            return Err("CDP pipe closed while waiting for WebMCP form activation"
                                .to_string());
                        }
                    }
                }
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            match self
                .cdp()?
                .wait_for_webmcp_response(&sid, &invocation_id, nav_gen, remaining)
            {
                WebMcpResponseWait::Responded(resp) => format_invocation_outcome(&tool.name, &resp),
                WebMcpResponseWait::Navigated => Err(format!(
                    "Page navigated away while WebMCP tool '{}' was running",
                    tool.name
                )),
                WebMcpResponseWait::TimedOut => {
                    self.cancel_webmcp_best_effort(&sid, &invocation_id);
                    Err(format!(
                        "WebMCP tool '{}' invocation '{}' timed out after {}ms",
                        tool.name,
                        invocation_id,
                        timeout.as_millis()
                    ))
                }
                WebMcpResponseWait::Closed => {
                    Err("CDP pipe closed while waiting for WebMCP tool response".to_string())
                }
            }
        })();

        if self.cfg.guard_destructive {
            self.disarm_guard_fence(&sid);
            if let Some(intercept) = self.drain_guard_fence(&sid, 0) {
                return Ok(format!(
                    "### Receipt\n{}\n",
                    format_guard_receipt(
                        &format!("browser_webmcp_call({})", tool.name),
                        &intercept,
                        self.cfg.handoff_enabled,
                    )
                ));
            }
        }
        invoke_outcome
    }

    fn resolve_handoff_upload_selector(
        &self,
        sid: Option<&str>,
        explicit_selector: Option<&str>,
        ref_id: Option<&str>,
    ) -> Result<String, String> {
        if let Some(sel) = explicit_selector.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(sel.to_string());
        }
        if let Some(r) = ref_id.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(tab) = self.tabs.get(self.current_tab) {
                if let Some(mapped) = tab.selector_ref_map.get(r) {
                    return Ok(mapped.clone());
                }
            }
            if let Some(s) = sid {
                if let Some(computed) = self.export_portable_selector_from_current_tab(s, r) {
                    return Ok(computed);
                }
            }
            return Err(format!(
                "Upload target ref '{}' could not be mapped to a CSS selector; pass explicit 'selector'",
                r
            ));
        }
        Ok("input[type='file']".to_string())
    }

    fn apply_handoff_prefill_and_uploads(
        ho: &ActiveHandoff,
        resolved_fields: &[ResolvedFormField],
        validated_uploads: &[(String, Vec<String>, Vec<String>)],
        scroll_to_submit: bool,
        expected_origin: Option<&str>,
    ) -> Result<String, String> {
        let cdp = ho
            .cdp
            .as_ref()
            .filter(|c| !c.is_closed())
            .ok_or_else(|| "Handoff browser CDP connection is closed".to_string())?;
        let sid = ho.cdp_session_id.as_str();

        if let Some(exp) = expected_origin.map(str::trim).filter(|s| !s.is_empty()) {
            let (top, _) = Self::query_frame_tree_on_cdp(cdp, sid, Duration::from_secs(3))?;
            let landed_orig = normalize_origin(&top.origin);
            if landed_orig.is_empty() || landed_orig != exp {
                return Err(format!(
                    "Skipped prefill/uploads because headed window navigated cross-origin (expected '{}', landed on '{}')",
                    exp,
                    if landed_orig.is_empty() { "(opaque)" } else { &landed_orig }
                ));
            }
        }

        // Briefly wait up to 3s for SPA/CSR form controls to mount in the headed Chrome tab.
        let mut probe_selectors: Vec<&str> = resolved_fields
            .iter()
            .filter_map(|rf| rf.selector.as_deref())
            .collect();
        for (sel, _, _) in validated_uploads {
            if !probe_selectors.contains(&sel.as_str()) {
                probe_selectors.push(sel.as_str());
            }
        }
        if !probe_selectors.is_empty() {
            let sels_json =
                serde_json::to_string(&probe_selectors).unwrap_or_else(|_| "[]".to_string());
            let probe_expr = format!(
                "{}.some((s) => {{ try {{ return Boolean(document.querySelector(s)); }} catch (_) {{ return false; }} }})",
                sels_json
            );
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                let found = cdp
                    .call(
                        "Runtime.evaluate",
                        json!({ "expression": probe_expr, "returnByValue": true }),
                        Some(sid),
                        Duration::from_secs(2),
                    )
                    .ok()
                    .and_then(|v| v.pointer("/result/value").and_then(|b| b.as_bool()))
                    .unwrap_or(false);
                if found {
                    break;
                }
                thread::sleep(Duration::from_millis(120));
            }
        }

        let mut receipt_parts: Vec<String> = Vec::new();
        let mut scope_form_selector: Option<String> = None;

        if !resolved_fields.is_empty() {
            let mut results: Vec<(String, Value)> = Vec::with_capacity(resolved_fields.len());
            for (idx, rf) in resolved_fields.iter().enumerate() {
                let spec = json!({
                    "mode": rf.mode.as_str(),
                    "value": rf.value,
                    "checked": rf.checked,
                    "optionLabel": rf.option_label,
                    "clear": rf.clear,
                });
                let eff_sel = rf.selector.as_deref();
                let res = if eff_sel.is_none() && rf.label.is_none() {
                    Err(format!(
                        "Ref '{}' could not be mapped to a CSS selector for the headed window; pass 'selector' or 'label'",
                        rf.ref_id.as_deref().unwrap_or("?")
                    ))
                } else {
                    Self::execute_single_form_field_on_cdp(
                        cdp,
                        sid,
                        None,
                        (None, eff_sel, rf.label.as_deref()),
                        &spec,
                        idx > 0,
                    )
                };
                match res {
                    Ok(v) => results.push((rf.display_target.clone(), v)),
                    Err(e) => results.push((
                        rf.display_target.clone(),
                        json!({ "ok": false, "verified": false, "retried": false, "error": e }),
                    )),
                }
                if rf.wait_after_ms > 0 {
                    thread::sleep(Duration::from_millis(rf.wait_after_ms));
                }
            }
            scope_form_selector = results.iter().rev().find_map(|(_, res)| {
                res.get("formSelector")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
            });
            let check_expr =
                build_post_fill_check_expression(scroll_to_submit, scope_form_selector.as_deref());
            let post_check = cdp
                .call(
                    "Runtime.evaluate",
                    json!({ "expression": check_expr, "returnByValue": true }),
                    Some(sid),
                    DEFAULT_CDP_TIMEOUT,
                )
                .ok()
                .and_then(|ev| ev.pointer("/result/value").cloned())
                .unwrap_or_else(|| json!({}));
            // Security invariant: browser_handoff NEVER clicks Submit automatically.
            receipt_parts.push(format_fill_receipt(&results, &post_check, false));
        }

        if !validated_uploads.is_empty() {
            let mut upload_lines = Vec::with_capacity(validated_uploads.len());
            for (sel, canon_strings, basenames) in validated_uploads {
                match Self::resolve_target_on_cdp(
                    cdp,
                    sid,
                    None,
                    None,
                    None,
                    None,
                    Some(sel.as_str()),
                ) {
                    Ok(obj_id) => {
                        match Self::set_file_input_on_cdp(cdp, sid, &obj_id, canon_strings) {
                            Ok(summary) => {
                                let label = if summary.is_empty() {
                                    basenames.join(", ")
                                } else {
                                    summary
                                };
                                upload_lines.push(format!("- Upload Verified: {}", label));
                            }
                            Err(err) => {
                                upload_lines.push(format!("- Upload FAILED ({}): {}", sel, err));
                            }
                        }
                    }
                    Err(err) => {
                        upload_lines.push(format!("- Upload FAILED ({}): {}", sel, err));
                    }
                }
            }
            receipt_parts.push(upload_lines.join("\n"));
        } else if resolved_fields.is_empty() && scroll_to_submit {
            let check_expr = build_post_fill_check_expression(true, scope_form_selector.as_deref());
            let _ = cdp.call(
                "Runtime.evaluate",
                json!({ "expression": check_expr, "returnByValue": true }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            );
        }

        Ok(receipt_parts.join("\n"))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tool_handoff(
        &mut self,
        action: &str,
        handoff_id: Option<&str>,
        reason: Option<&str>,
        persist: bool,
        allow_domains_val: Option<&Value>,
        fields_val: Option<&Value>,
        uploads_val: Option<&Value>,
        scroll_to_submit: bool,
        replace_existing: bool,
        carry_dom_state: Option<bool>,
        snapshot_opts: (Option<bool>, Option<bool>),
    ) -> Result<String, String> {
        let (compact, scope_modal) = snapshot_opts;
        self.clear_current_tab_fresh_meta();
        self.mark_current_tab_action_dispatched();
        let now = Instant::now();
        if self
            .active_handoff
            .as_ref()
            .is_some_and(|ho| ho.is_expired(now))
        {
            if let Some(mut ho) = self.active_handoff.take() {
                ho.cleanup();
            }
        }
        if !self.cfg.handoff_enabled {
            return Err("browser_handoff is disabled by --no-handoff configuration".to_string());
        }
        if !self.scoped_tab_active && self.isolated_tab_expired {
            return Err(
                "Isolated tab expired. Use browser_tabs to create or select a tab before continuing."
                    .to_string(),
            );
        }

        match action.trim() {
            "start" => {
                // Parse & fail-closed validate prefill specs BEFORE spawning any window.
                let parsed_fields = match fields_val {
                    None | Some(Value::Null) => Vec::new(),
                    Some(v) => parse_form_fill_fields(v)?,
                };
                let mut resolved_fields = if parsed_fields.is_empty() {
                    Vec::new()
                } else {
                    self.resolve_form_fields_from_config(&parsed_fields)?
                };
                struct PreparedHandoffUpload {
                    ref_id: Option<String>,
                    selector: Option<String>,
                    canon: Vec<String>,
                    names: Vec<String>,
                }
                let parsed_uploads = parse_handoff_uploads(uploads_val)?;
                let mut validated_uploads_raw = Vec::with_capacity(parsed_uploads.len());
                for u in &parsed_uploads {
                    let (canon, names) = self.validate_upload_paths_against_roots(&u.paths)?;
                    validated_uploads_raw.push(PreparedHandoffUpload {
                        ref_id: u.ref_id.clone(),
                        selector: u.selector.clone(),
                        canon,
                        names,
                    });
                }

                if self
                    .active_handoff
                    .as_mut()
                    .is_some_and(|ho| !ho.is_window_alive())
                {
                    if let Some(mut dead_ho) = self.active_handoff.take() {
                        dead_ho.cleanup();
                    }
                }
                if replace_existing {
                    if let Some(mut old_ho) = self.active_handoff.take() {
                        old_ho.cleanup();
                    }
                }
                if let Some(ref existing) = self.active_handoff {
                    let existing_url = existing
                        .query_current_url()
                        .unwrap_or_else(|| existing.start_url.clone());
                    return Err(format!(
                        "A human handoff session is already active (id={}, url={}); pass replaceExisting=true on start to close and replace it, or call status/fill/complete/cancel",
                        existing.handoff_id,
                        sanitize_url_for_receipt(&existing_url)
                    ));
                }
                if let Some(last) = self.last_handoff_started {
                    let elapsed = now.saturating_duration_since(last);
                    if elapsed < HANDOFF_START_COOLDOWN {
                        let rem_ms = (HANDOFF_START_COOLDOWN - elapsed).as_millis();
                        return Err(format!(
                            "browser_handoff start cooldown active ({}ms remaining); wait briefly before opening another window",
                            rem_ms
                        ));
                    }
                }

                let extra_allow = parse_allow_domains(allow_domains_val)?;
                if self.cdp.as_ref().is_none_or(|c| c.is_closed()) || self.tabs.is_empty() {
                    return Err(
                        "browser_handoff requires an active http:// or https:// tab (run browser_navigate first)"
                            .to_string(),
                    );
                }

                let tab = self
                    .tabs
                    .get(self.current_tab)
                    .ok_or_else(|| "No active tab open".to_string())?;
                let tab_target_id = tab.target_id.clone();
                let sid = tab.session_id.clone();
                let src_context_name = tab.context_name.clone();

                let (top_frame, _) = self.query_frame_tree(&sid)?;
                let start_url = validate_http_handoff_url(&top_frame.url)?;
                let start_host = origin_host(&start_url)
                    .ok_or_else(|| "Unable to determine active tab host".to_string())?;
                let live_origin = crate::storage::normalize_origin(&start_url);

                // Map Moli `eN`/`fN`/`tN` refs to portable CSS selectors before opening headed Chrome.
                for rf in &mut resolved_fields {
                    if rf.selector.is_none() {
                        if let Some(ref r) = rf.ref_id {
                            rf.selector = self.export_portable_selector_from_current_tab(&sid, r);
                        }
                    }
                }
                let mut validated_uploads: Vec<(String, Vec<String>, Vec<String>)> =
                    Vec::with_capacity(validated_uploads_raw.len());
                for item in validated_uploads_raw {
                    let eff_sel = self.resolve_handoff_upload_selector(
                        Some(&sid),
                        item.selector.as_deref(),
                        item.ref_id.as_deref(),
                    )?;
                    validated_uploads.push((eff_sel, item.canon, item.names));
                }

                let should_carry_dom = carry_dom_state.unwrap_or(parsed_fields.is_empty());
                let mut carried_fields_count = 0usize;
                let mut carried_uploads_count = 0usize;
                if should_carry_dom && resolved_fields.len() < MAX_FORM_FILL_FIELDS {
                    let collect_js = build_dirty_dom_collect_js_for_origin(Some(&live_origin));
                    if let Ok(ev) = self.cdp()?.call(
                        "Runtime.evaluate",
                        json!({ "expression": collect_js, "returnByValue": true }),
                        Some(&sid),
                        DEFAULT_CDP_TIMEOUT,
                    ) {
                        if let Some(items) = ev.pointer("/result/value").and_then(|v| v.as_array()) {
                            for item in items {
                                if resolved_fields.len() >= MAX_FORM_FILL_FIELDS {
                                    break;
                                }
                                let Some(sel) = item
                                    .get("selector")
                                    .and_then(|v| v.as_str())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                else {
                                    continue;
                                };
                                if resolved_fields
                                    .iter()
                                    .any(|rf| rf.selector.as_deref() == Some(sel))
                                {
                                    continue;
                                }
                                let mode = item
                                    .get("mode")
                                    .and_then(|v| v.as_str())
                                    .and_then(|m| FormFieldMode::parse(m).ok())
                                    .unwrap_or(FormFieldMode::Text);
                                let value = item
                                    .get("value")
                                    .and_then(|v| v.as_str())
                                    .map(ToString::to_string);
                                if mode == FormFieldMode::Richtext
                                    && value.as_deref().is_some_and(contains_dangerous_html)
                                {
                                    continue;
                                }
                                let checked = item.get("checked").and_then(|v| v.as_bool());
                                let option_label = item
                                    .get("optionLabel")
                                    .and_then(|v| v.as_str())
                                    .map(ToString::to_string);
                                let clear = item
                                    .get("clear")
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(true);
                                resolved_fields.push(ResolvedFormField {
                                    display_target: sel.to_string(),
                                    ref_id: None,
                                    selector: Some(sel.to_string()),
                                    label: None,
                                    mode,
                                    value,
                                    checked,
                                    option_label,
                                    clear,
                                    wait_after_ms: 0,
                                });
                                carried_fields_count += 1;
                            }
                        }
                    }
                }
                if should_carry_dom && parsed_uploads.is_empty() {
                    let staged = self
                        .tabs
                        .get(self.current_tab)
                        .map(|t| t.staged_uploads.clone())
                        .unwrap_or_default();
                    for st_item in staged {
                        if validated_uploads.len() >= crate::forms::MAX_HANDOFF_UPLOADS {
                            break;
                        }
                        if st_item.origin.is_empty() || st_item.origin != live_origin {
                            continue;
                        }
                        if validated_uploads
                            .iter()
                            .any(|(s, _, _)| s == &st_item.selector)
                        {
                            continue;
                        }
                        if let Ok((canon, names)) =
                            self.validate_upload_paths_against_roots(&st_item.paths)
                        {
                            validated_uploads.push((st_item.selector, canon, names));
                            carried_uploads_count += 1;
                        }
                    }
                }

                let mut start_allowed = vec![start_host];
                for d in &extra_allow {
                    if !start_allowed.contains(d) {
                        start_allowed.push(d.clone());
                    }
                }

                let (src_ctx_id, src_env, cached_origins) = self
                    .contexts
                    .get(&src_context_name)
                    .map(|c| {
                        (
                            c.browser_context_id.clone(),
                            c.env.clone(),
                            c.origins_cache.clone(),
                        )
                    })
                    .ok_or_else(|| format!("Unknown context '{}'", src_context_name))?;

                let get_cookies_params = if src_ctx_id.is_empty() {
                    json!({})
                } else {
                    json!({ "browserContextId": &src_ctx_id })
                };
                let cookies_resp = self.cdp()?.call(
                    "Storage.getCookies",
                    get_cookies_params,
                    None,
                    DEFAULT_CDP_TIMEOUT,
                )?;
                let raw_cookies = cookies_resp
                    .get("cookies")
                    .and_then(|v| v.as_array())
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let scoped_cookies = raw_cookies
                    .iter()
                    .filter_map(raw_cdp_cookie_unfiltered)
                    .filter(|c| start_allowed.iter().any(|d| host_matches_domain(&c.domain, d)))
                    .collect();

                let mut scoped_origins: Vec<OriginState> = cached_origins
                    .into_iter()
                    .filter(|o| {
                        origin_host(&o.origin)
                            .is_some_and(|h| start_allowed.iter().any(|d| host_matches_domain(&h, d)))
                    })
                    .collect();

                // Also carry live runtime `window.localStorage` (e.g. OAuth PKCE verifiers or
                // nonces written dynamically before hitting 2FA/SSO) into the handoff window.
                let live_origin_json =
                    serde_json::to_string(&live_origin).unwrap_or_else(|_| "\"\"".to_string());
                let ls_read_expr = format!(
                    "(() => {{ try {{ const __exp={live_origin_json}; if(!__exp||location.origin.toLowerCase()!==__exp) return '[]'; return JSON.stringify(Object.entries(window.localStorage || {{}})); }} catch (_) {{ return '[]'; }} }})()"
                );
                if let Ok(eval_res) =
                    self.eval_in_isolated_world_strict(&sid, &top_frame.frame_id, &ls_read_expr)
                {
                    if let Some(raw_entries) =
                        eval_res.pointer("/result/value").and_then(|v| v.as_str())
                    {
                        if let Ok(pairs) = serde_json::from_str::<Vec<(String, String)>>(raw_entries)
                        {
                            if !pairs.is_empty() && !live_origin.is_empty() {
                                let live_items: Vec<crate::storage::LocalStorageItem> = pairs
                                    .into_iter()
                                    .take(512)
                                    .map(|(name, value)| crate::storage::LocalStorageItem {
                                        name,
                                        value,
                                    })
                                    .collect();
                                if let Some(existing) = scoped_origins.iter_mut().find(|o| {
                                    crate::storage::normalize_origin(&o.origin) == live_origin
                                }) {
                                    for item in live_items {
                                        if let Some(slot) = existing
                                            .local_storage
                                            .iter_mut()
                                            .find(|x| x.name == item.name)
                                        {
                                            slot.value = item.value;
                                        } else {
                                            existing.local_storage.push(item);
                                        }
                                    }
                                } else {
                                    scoped_origins.push(OriginState {
                                        origin: live_origin.clone(),
                                        local_storage: live_items,
                                    });
                                }
                            }
                        }
                    }
                }

                let scoped_initial = StorageState {
                    cookies: scoped_cookies,
                    origins: scoped_origins,
                };

                let headed_bin = find_headed_browser_binary(self.cfg.headed_browser.as_deref())?;
                let profile_loaded = match src_env.profile_name {
                    Some(ref pname) => Some(load_named_profile(&self.cfg.profiles_dir, pname)?),
                    None => None,
                };
                let handoff_root = self
                    .cfg
                    .profiles_dir
                    .parent()
                    .unwrap_or(&self.cfg.output_dir)
                    .join("handoff");

                let has_prefill = !resolved_fields.is_empty() || !validated_uploads.is_empty();
                let ho = launch_handoff_window(HandoffLaunchRequest {
                    headed_bin: &headed_bin,
                    handoff_root: &handoff_root,
                    tab_target_id: &tab_target_id,
                    source_context_name: &src_context_name,
                    start_url: &start_url,
                    initial_state: &scoped_initial,
                    profile: profile_loaded.as_ref(),
                    timeout: self.cfg.handoff_timeout,
                    wait_for_load: has_prefill,
                })?;

                let id = ho.handoff_id.clone();
                let expires_secs = ho.remaining_secs(Instant::now());
                let prefill_receipt = if has_prefill {
                    match Self::apply_handoff_prefill_and_uploads(
                        &ho,
                        &resolved_fields,
                        &validated_uploads,
                        scroll_to_submit,
                        Some(&live_origin),
                    ) {
                        Ok(r) => Some(r),
                        Err(err) => {
                            carried_fields_count = 0;
                            carried_uploads_count = 0;
                            Some(format!("Prefill warning (window kept open for manual retry via browser_handoff action=\"fill\"): {}", err))
                        }
                    }
                } else {
                    None
                };

                self.last_handoff_started = Some(Instant::now());
                self.active_handoff = Some(ho);

                let sanitized_url = sanitize_url_for_receipt(&start_url);
                let mut msg = format!(
                    "HANDOFF_STARTED id={} url={} expiresInSecs={}",
                    id, sanitized_url, expires_secs
                );
                if carried_fields_count > 0 || carried_uploads_count > 0 {
                    msg.push_str(&format!(
                        " carriedFields={} carriedUploads={}",
                        carried_fields_count, carried_uploads_count
                    ));
                }
                if let Some(clean_reason) = sanitize_reason(reason) {
                    msg.push_str(&format!(" reason={:?}", clean_reason));
                }
                if let Some(receipt) = prefill_receipt {
                    if !receipt.is_empty() {
                        msg.push_str("\n\n");
                        msg.push_str(receipt.trim_end());
                    }
                    msg.push_str(&format!(
                        "\n\nReview the prefilled fields & attachments in the opened isolated window, manually click Submit when ready, then call browser_handoff(action=\"complete\", handoffId=\"{}\").",
                        id
                    ));
                } else {
                    msg.push_str(&format!(
                        "\nAsk the user to complete manual verification/login in the opened isolated window, then call browser_handoff(action=\"complete\", handoffId=\"{}\").",
                        id
                    ));
                }
                Ok(msg)
            }
            "fill" => {
                let parsed_fields = match fields_val {
                    None | Some(Value::Null) => Vec::new(),
                    Some(v) => parse_form_fill_fields(v)?,
                };
                let resolved_fields = if parsed_fields.is_empty() {
                    Vec::new()
                } else {
                    self.resolve_form_fields_from_config(&parsed_fields)?
                };
                let parsed_uploads = parse_handoff_uploads(uploads_val)?;
                if resolved_fields.is_empty() && parsed_uploads.is_empty() {
                    return Err("browser_handoff action='fill' requires non-empty 'fields' or 'uploads'".to_string());
                }
                let active_sid = self.tabs.get(self.current_tab).map(|t| t.session_id.clone());
                let mut validated_uploads = Vec::with_capacity(parsed_uploads.len());
                for u in &parsed_uploads {
                    let (canon, names) = self.validate_upload_paths_against_roots(&u.paths)?;
                    let eff_sel = self.resolve_handoff_upload_selector(
                        active_sid.as_deref(),
                        u.selector.as_deref(),
                        u.ref_id.as_deref(),
                    )?;
                    validated_uploads.push((eff_sel, canon, names));
                }

                let req_id = handoff_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "Missing required parameter 'handoffId'".to_string())?;
                let Some(ho) = self.active_handoff.as_mut() else {
                    return Err("No active browser_handoff session".to_string());
                };
                if ho.handoff_id != req_id {
                    return Err(format!(
                        "Handoff '{}' does not match active handoff '{}'",
                        req_id, ho.handoff_id
                    ));
                }
                if !ho.is_window_alive() {
                    return Err(format!("Handoff '{}' window is already closed", req_id));
                }

                let cur_url = ho
                    .query_current_url()
                    .unwrap_or_else(|| ho.start_url.clone());
                let receipt = Self::apply_handoff_prefill_and_uploads(
                    ho,
                    &resolved_fields,
                    &validated_uploads,
                    scroll_to_submit,
                    None,
                )?;
                let sanitized = sanitize_url_for_receipt(&cur_url);
                Ok(format!(
                    "HANDOFF_FILLED id={} url={}\n\n{}\n\nAsk the user to review and manually click Submit in the opened window, then call browser_handoff(action=\"complete\", handoffId=\"{}\").",
                    req_id, sanitized, receipt.trim_end(), req_id
                ))
            }
            "status" => {
                let req_id = handoff_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "Missing required parameter 'handoffId'".to_string())?;
                let Some(ho) = self.active_handoff.as_mut() else {
                    return Err("No active browser_handoff session".to_string());
                };
                if ho.handoff_id != req_id {
                    return Err(format!(
                        "Handoff '{}' does not match active handoff '{}'",
                        req_id, ho.handoff_id
                    ));
                }
                let alive = ho.is_window_alive();
                let cur_url = ho
                    .query_current_url()
                    .unwrap_or_else(|| ho.start_url.clone());
                let sanitized = sanitize_url_for_receipt(&cur_url);
                let rem = ho.remaining_secs(Instant::now());
                Ok(format!(
                    "HANDOFF_STATUS id={} windowOpen={} url={} expiresInSecs={}",
                    ho.handoff_id, alive, sanitized, rem
                ))
            }
            "cancel" => {
                let req_id = handoff_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "Missing required parameter 'handoffId'".to_string())?;
                let matches = self
                    .active_handoff
                    .as_ref()
                    .is_some_and(|ho| ho.handoff_id == req_id);
                if !matches {
                    return Err(format!("No active handoff matching '{}'", req_id));
                }
                if let Some(mut ho) = self.active_handoff.take() {
                    ho.cleanup();
                }
                Ok(format!(
                    "HANDOFF_CANCELLED id={} — temporary handoff window closed cleanly and state discarded.",
                    req_id
                ))
            }
            "complete" => {
                let req_id = handoff_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "Missing required parameter 'handoffId'".to_string())?;
                let extra_allow = parse_allow_domains(allow_domains_val)?;

                let (src_context_name, tab_target_id) = {
                    let Some(ho) = self.active_handoff.as_ref() else {
                        return Err("No active browser_handoff session".to_string());
                    };
                    if ho.handoff_id != req_id {
                        return Err(format!(
                            "Handoff '{}' does not match active handoff '{}'",
                            req_id, ho.handoff_id
                        ));
                    }
                    (ho.source_context_name.clone(), ho.tab_target_id.clone())
                };

                let (src_ctx_id, src_env, existing_origins) = self
                    .contexts
                    .get(&src_context_name)
                    .map(|c| {
                        (
                            c.browser_context_id.clone(),
                            c.env.clone(),
                            c.origins_cache.clone(),
                        )
                    })
                    .ok_or_else(|| {
                        format!("Source headless context '{}' no longer exists", src_context_name)
                    })?;

                let persist_targets: Option<(PathBuf, Option<PathBuf>)> = if persist {
                    if src_env.ephemeral {
                        return Err("Refusing persist=true on an ephemeral profile".to_string());
                    }
                    if let Some(ref prof_name) = src_env.profile_name {
                        let loaded = load_named_profile(&self.cfg.profiles_dir, prof_name)?;
                        let mirror = profile_hot_reload_mirror_path(&self.cfg.output_dir, prof_name);
                        Some((loaded.state_path, Some(mirror)))
                    } else if src_context_name == "default" {
                        let st_path = self
                            .active_default_storage_state
                            .clone()
                            .unwrap_or_else(|| default_home_dir().join(".sessfork").join("state.json"));
                        let mirror = self.cfg.output_dir.join(".sessfork-state.json");
                        Some((st_path, Some(mirror)))
                    } else {
                        return Err(
                            "Refusing persist=true on an unnamed isolatedContext; use persist=false for memory-only return or attach a named profile"
                                .to_string(),
                        );
                    }
                } else {
                    None
                };

                let collected = {
                    let ho = self
                        .active_handoff
                        .as_ref()
                        .ok_or_else(|| "Handoff disappeared unexpectedly".to_string())?;
                    collect_handoff_state(ho, &extra_allow)?
                };

                // Preserve existing headless-context cookies and origins outside the handoff domain scope.
                let cur_cookies_params = if src_ctx_id.is_empty() {
                    json!({})
                } else {
                    json!({ "browserContextId": &src_ctx_id })
                };
                let cur_cookies_resp = self.cdp()?.call(
                    "Storage.getCookies",
                    cur_cookies_params,
                    None,
                    DEFAULT_CDP_TIMEOUT,
                )?;
                let mut merged_cookies: Vec<_> = cur_cookies_resp
                    .get("cookies")
                    .and_then(|v| v.as_array())
                    .map(Vec::as_slice)
                    .unwrap_or(&[])
                    .iter()
                    .filter_map(raw_cdp_cookie_unfiltered)
                    .filter(|c| {
                        !collected
                            .allowed_domains
                            .iter()
                            .any(|d| host_matches_domain(&c.domain, d))
                    })
                    .collect();
                merged_cookies.extend(collected.state.cookies.clone());

                let mut merged_origins: Vec<OriginState> = existing_origins
                    .into_iter()
                    .filter(|o| {
                        let norm = normalize_origin(&o.origin);
                        !collected
                            .state
                            .origins
                            .iter()
                            .any(|no| normalize_origin(&no.origin) == norm)
                    })
                    .collect();
                merged_origins.extend(collected.state.origins.clone());

                let merged_ctx_state = StorageState {
                    cookies: merged_cookies,
                    origins: merged_origins,
                };
                let apply_summary =
                    self.apply_storage_state_to_context(&src_context_name, &merged_ctx_state)?;

                if let Some((ref state_path, ref mirror_opt)) = persist_targets {
                    let _lock = StateLockGuard::acquire(state_path)?;
                    let mut disk_state = load_existing_state_strict(state_path)?;
                    disk_state.cookies.retain(|c| {
                        !collected
                            .allowed_domains
                            .iter()
                            .any(|d| host_matches_domain(&c.domain, d))
                    });
                    disk_state.cookies.extend(collected.state.cookies.clone());
                    disk_state.origins.retain(|o| {
                        let norm = normalize_origin(&o.origin);
                        !collected
                            .state
                            .origins
                            .iter()
                            .any(|no| normalize_origin(&no.origin) == norm)
                    });
                    disk_state.origins.extend(collected.state.origins.clone());
                    save_state_and_mirror(&disk_state, state_path, mirror_opt.as_deref())?;
                    if src_context_name == "default" {
                        self.active_default_storage_state = Some(state_path.clone());
                    }
                }

                if let Some(mut ho) = self.active_handoff.take() {
                    ho.cleanup();
                }

                if let Some(idx) = self.tabs.iter().position(|t| t.target_id == tab_target_id) {
                    self.current_tab = idx;
                }
                let nav_out = self.tool_navigate(
                    &collected.end_url,
                    true,
                    DEFAULT_MAX_SNAPSHOT_CHARS,
                    compact,
                    scope_modal,
                    None,
                )?;
                let sanitized_end = sanitize_url_for_receipt(&collected.end_url);
                let invalid_suffix = if apply_summary.dropped_invalid_cookies > 0 {
                    format!(
                        " droppedInvalidCookies={}",
                        apply_summary.dropped_invalid_cookies
                    )
                } else {
                    String::new()
                };
                Ok(format!(
                    "HANDOFF_COMPLETED id={} url={} restoredCookies={} restoredOrigins={} droppedForeignCookies={}{} persisted={}\n\n{}",
                    req_id,
                    sanitized_end,
                    collected.state.cookies.len(),
                    collected.state.origins.len(),
                    collected.dropped_foreign_cookies,
                    invalid_suffix,
                    persist,
                    nav_out
                ))
            }
            other => Err(format!(
                "Invalid browser_handoff action '{}': expected 'start', 'fill', 'status', 'complete', or 'cancel'",
                other
            )),
        }
    }

    fn resolve_context_ephemeral_and_profile(&self, context_name: &str) -> (bool, Option<String>) {
        if let Some(ctx) = self.contexts.get(context_name) {
            return (ctx.env.ephemeral, ctx.env.profile_name.clone());
        }
        if context_name == "default" {
            if let Some(ref prof_name) = self.cfg.default_profile {
                return (self.default_profile_ephemeral, Some(prof_name.clone()));
            }
            return (false, None);
        }
        if let Some(prof_name) = context_name.strip_prefix("profile:") {
            let ephem = load_named_profile(&self.cfg.profiles_dir, prof_name)
                .map(|p| p.config.ephemeral)
                .unwrap_or(true);
            return (ephem, Some(prof_name.to_string()));
        }
        (false, None)
    }

    fn current_context_trace_meta(&self) -> (String, bool, Option<String>) {
        let ctx_name = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.context_name.clone())
            .unwrap_or_else(|| "default".to_string());
        let (ephem, prof) = self.resolve_context_ephemeral_and_profile(&ctx_name);
        (ctx_name, ephem, prof)
    }

    fn extract_dual_anchor_before_call(
        &self,
        tool_name: &str,
        args: &Value,
    ) -> Option<TargetAnchor> {
        let target_obj = match tool_name {
            "browser_click" | "browser_type" | "browser_file_upload" => args.as_object(),
            "browser_batch" => args
                .get("steps")
                .and_then(Value::as_array)
                .and_then(|arr| {
                    arr.iter().find(|st| {
                        st.get("ref").is_some()
                            || st.get("selector").is_some()
                            || st.get("role").is_some()
                    })
                })
                .and_then(Value::as_object),
            "browser_fill_form" => args
                .get("fields")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_object),
            _ => return None,
        }?;

        let ref_id = target_obj
            .get("ref")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let explicit_sel = target_obj
            .get("selector")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let explicit_role = target_obj
            .get("role")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let explicit_name = target_obj
            .get("element")
            .or_else(|| target_obj.get("label"))
            .or_else(|| target_obj.get("targetText"))
            .or_else(|| target_obj.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut resolved_role: Option<String> = explicit_role.map(ToString::to_string);
        let mut resolved_name: Option<String> = explicit_name.map(ToString::to_string);
        let mut resolved_sel: Option<String> = explicit_sel.map(ToString::to_string);

        if let Some(r) = ref_id {
            if let Some(tab) = self.tabs.get(self.current_tab) {
                if resolved_role.is_none() || resolved_name.is_none() {
                    if let Some(ref snap) = tab.last_snapshot {
                        let suffix = format!(" [ref={}]", r);
                        if let Some(entry) =
                            snap.entries.iter().find(|e| e.rendered.ends_with(&suffix))
                        {
                            let (ax_role, ax_name) = parse_role_and_name_from_ax_key(entry.key());
                            if resolved_role.is_none() {
                                resolved_role = ax_role;
                            }
                            if resolved_name.is_none() {
                                resolved_name = ax_name;
                            }
                        }
                    }
                }
                if resolved_sel.is_none() {
                    resolved_sel = tab.selector_ref_map.get(r).cloned();
                }
            }
        }

        TargetAnchor::sanitized(
            ref_id,
            resolved_role.as_deref(),
            resolved_name.as_deref(),
            resolved_sel.as_deref(),
        )
    }

    pub(crate) fn begin_tool_trace(
        &mut self,
        tool_name: &str,
        args: &Value,
    ) -> PreToolTraceSnapshot {
        let (context_name, ephemeral, _) = self.current_context_trace_meta();
        let url_before = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        let session_id = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.session_id.clone());
        let net_seq_before = session_id
            .as_deref()
            .and_then(|sid| self.cdp.as_ref().map(|c| c.last_network_seq(sid)))
            .unwrap_or(0);
        let anchor = self.extract_dual_anchor_before_call(tool_name, args);
        PreToolTraceSnapshot {
            context_name,
            ephemeral,
            url_before,
            anchor,
            session_id,
            net_seq_before,
        }
    }

    pub(crate) fn finish_tool_trace(
        &mut self,
        snap: PreToolTraceSnapshot,
        tool_name: &str,
        args: &Value,
        elapsed: Duration,
        outcome: &Result<String, String>,
    ) {
        let (active_ctx, active_ephem, _) = self.current_context_trace_meta();
        let tabs_action = if tool_name == "browser_tabs" {
            args.get("action").and_then(Value::as_str)
        } else {
            None
        };
        let switched_ctx = active_ctx != snap.context_name;
        let (rec_ctx, rec_ephem, url_before_for_rec, url_after) = if (tool_name == "browser_tabs"
            && outcome.is_ok() && !matches!(tabs_action, Some("close")))
            || (tool_name == "browser_navigate" && switched_ctx)
        {
            let before = if switched_ctx {
                String::new()
            } else {
                snap.url_before.clone()
            };
            let after = self
                .tabs
                .get(self.current_tab)
                .map(|t| t.url.clone())
                .unwrap_or_default();
            (active_ctx, active_ephem, before, after)
        } else {
            let after = if switched_ctx {
                String::new()
            } else {
                self.tabs
                    .get(self.current_tab)
                    .map(|t| t.url.clone())
                    .unwrap_or_else(|| snap.url_before.clone())
            };
            (
                snap.context_name,
                snap.ephemeral,
                snap.url_before.clone(),
                after,
            )
        };

        let mut net_alerts = Vec::new();
        let mut http_401_403_hits = 0u64;
        let mut http_429_hits = 0u64;
        let cur_sid = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.session_id.clone());
        let same_session =
            snap.session_id.is_none() || snap.session_id.as_deref() == cur_sid.as_deref();
        let sid_for_net = cur_sid.or(snap.session_id);
        if same_session {
            if let (Some(ref cdp), Some(ref sid)) = (&self.cdp, &sid_for_net) {
                for e in cdp.network_entries_since(sid, snap.net_seq_before) {
                    if matches!(e.status, Some(401 | 403)) {
                        http_401_403_hits = http_401_403_hits.saturating_add(1);
                    } else if e.status == Some(429) {
                        http_429_hits = http_429_hits.saturating_add(1);
                    }
                    let hint = e.login_wall_hint();
                    if e.failed || e.status.is_some_and(|s| s >= 400) || hint.is_some() {
                        let code_lbl = match e.status {
                            Some(c) => format!("HTTP {}", c),
                            None => "FAILED".to_string(),
                        };
                        let wall_lbl = hint.map(|h| format!(" [{}]", h)).unwrap_or_default();
                        net_alerts.push(format!("{} {} {}{}", code_lbl, e.method, e.url, wall_lbl));
                    }
                }
            }
        }

        let dur_ms = elapsed.as_millis() as u64;
        let trace_tab = self.tabs.get(self.current_tab).map(|tab| tab.trace_tab);
        self.trace_recorder.record_tab_step(
            &rec_ctx,
            trace_tab,
            rec_ephem,
            tool_name,
            dur_ms,
            &url_before_for_rec,
            &url_after,
            snap.anchor,
            args,
            outcome,
            net_alerts,
        );

        let trusted_flag = args
            .get("trusted")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let is_click = tool_name == "browser_click";
        let is_noop_ok = outcome
            .as_ref()
            .is_ok_and(|txt| txt.contains("WARNING: NO_OP"));
        let is_clean_ok = outcome.as_ref().is_ok_and(|txt| Self::action_allows_learning(txt));
        let trusted_click_ok = is_click && trusted_flag && is_clean_ok;
        let untrusted_click_noop = is_click && !trusted_flag && is_noop_ok;
        let site_url = if !url_after.is_empty() && url_after != "about:blank" {
            &url_after
        } else {
            &url_before_for_rec
        };
        record_site_interaction_quirks(
            self.trace_recorder.sessfork_root(),
            site_url,
            rec_ephem,
            trusted_click_ok,
            untrusted_click_noop,
            http_401_403_hits,
            http_429_hits,
        );
        if is_clean_ok
            && matches!(
                tool_name,
                "browser_click" | "browser_type" | "browser_press_key"
            )
        {
            if let Some(tab) = trace_tab {
                let _ = self.trace_recorder.maybe_auto_promote_playbook(
                    &rec_ctx, site_url, rec_ephem, tab, None,
                );
            }
        }
    }

    pub fn tool_trace_with_args(
        &mut self,
        action: TraceAction,
        last: usize,
        args: &Value,
    ) -> Result<String, String> {
        let (ctx_name, ephemeral, _) = self.current_context_trace_meta();
        let cur_url = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.url.clone())
            .filter(|u| !u.is_empty());
        match action {
            TraceAction::Summary => Ok(self.trace_recorder.format_summary(
                &ctx_name,
                ephemeral,
                last,
                cur_url.as_deref(),
            )),
            TraceAction::Save => self.trace_recorder.save_ring_to_disk(&ctx_name, ephemeral),
            TraceAction::Start => self.trace_recorder.start_stream(&ctx_name, ephemeral),
            TraceAction::Stop => Ok(self.trace_recorder.stop_stream(&ctx_name)),
            TraceAction::Clear => Ok(self.trace_recorder.clear_context(&ctx_name)),
            TraceAction::PromotePlaybook => {
                let target_url = args
                    .get("host")
                    .and_then(Value::as_str)
                    .map(|h| format!("https://{}/", h.trim()))
                    .or(cur_url)
                    .ok_or_else(|| {
                        "promote_playbook requires an active http(s) tab or 'host'".to_string()
                    })?;
                let pb_id = args
                    .get("playbookId")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "promote_playbook requires 'playbookId'".to_string())?;
                let pb_name = args
                    .get("playbookName")
                    .and_then(Value::as_str)
                    .unwrap_or(pb_id);
                let pb = self.trace_recorder.promote_playbook_from_ring(
                    &ctx_name,
                    self.tabs.get(self.current_tab).ok_or("No active tab open")?.trace_tab,
                    &target_url,
                    ephemeral,
                    pb_id,
                    pb_name,
                    last,
                )?;
                let n_steps = pb.steps.len();
                let params = pb.params.clone();
                let saved = upsert_site_playbook(
                    self.trace_recorder.sessfork_root(),
                    &target_url,
                    ephemeral,
                    pb,
                )?;
                Ok(format!(
                    "Promoted playbook '{}' for host '{}' ({} steps, params={:?}; {} total playbooks)",
                    pb_id,
                    saved.host,
                    n_steps,
                    params,
                    saved.playbooks.len()
                ))
            }
            TraceAction::SetSiteHint => {
                if ephemeral {
                    return Err("Refused set_site_hint in ephemeral (zero-disk) mode".to_string());
                }
                let target_host = args
                    .get("host")
                    .and_then(Value::as_str)
                    .map(validate_site_host)
                    .transpose()?
                    .or_else(|| cur_url.as_deref().and_then(|u| validate_site_host(u).ok()))
                    .ok_or_else(|| {
                        "set_site_hint requires an active http(s) tab or 'host'".to_string()
                    })?;

                let mut parsed_wait: Option<SiteWaitPreset> = None;
                if let Some(w_obj) = args.get("wait").and_then(Value::as_object) {
                    let wu = w_obj
                        .get("waitUntil")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_ascii_lowercase());
                    if let Some(ref wu_s) = wu {
                        if wu_s != "load" && wu_s != "domcontentloaded" {
                            return Err(format!(
                                "Unsupported wait.waitUntil '{}': expected 'load' or 'domcontentloaded'",
                                wu_s
                            ));
                        }
                    }
                    let any_text: Vec<String> = w_obj
                        .get("waitForAnyText")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(ToString::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let text_gone: Vec<String> = w_obj
                        .get("waitForTextGone")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(ToString::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let mut wp = SiteWaitPreset {
                        path: w_obj
                            .get("path")
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                        wait_until: wu,
                        wait_for_any_text: any_text,
                        wait_for_text_gone: text_gone,
                    };
                    wp.sanitize_in_place();
                    parsed_wait = Some(wp);
                }

                let parsed_captcha = match args.get("knownCaptcha").and_then(Value::as_str) {
                    Some(raw) => Some(KnownCaptcha::parse(raw).ok_or_else(|| {
                        format!(
                            "Unsupported knownCaptcha '{}': expected none, recaptcha, hcaptcha, or turnstile",
                            raw
                        )
                    })?),
                    None => None,
                };

                let mut parsed_aliases: Vec<(String, String)> = Vec::new();
                if let Some(alias_obj) = args.get("comboboxAliases").and_then(Value::as_object) {
                    for (k, v) in alias_obj {
                        let vs = v
                            .as_str()
                            .ok_or_else(|| "comboboxAliases values must be strings".to_string())?;
                        parsed_aliases.push(crate::trace::validate_combobox_alias(k, vs)?);
                    }
                }

                let updated = update_site_memory(
                    self.trace_recorder.sessfork_root(),
                    &target_host,
                    ephemeral,
                    |mem| {
                        if let Some(ref wp) = parsed_wait {
                            mem.upsert_wait_preset(wp.clone());
                        }
                        if let Some(cap) = parsed_captcha {
                            mem.known_captcha = cap;
                        }
                        for (k, v) in &parsed_aliases {
                            if mem.combobox_aliases.len() < 24
                                || mem.combobox_aliases.contains_key(k)
                            {
                                mem.combobox_aliases.insert(k.clone(), v.clone());
                            }
                        }
                        mem.sanitize_in_place();
                    },
                )?
                .ok_or_else(|| "Failed to update site memory".to_string())?;
                Ok(format!(
                    "Updated site hint for '{}': {}",
                    updated.host,
                    format_site_hint_line_for_url(&updated, cur_url.as_deref())
                        .unwrap_or_else(|| "(empty)".to_string())
                ))
            }
            TraceAction::DeletePlaybook => {
                let target_host = args
                    .get("host")
                    .and_then(Value::as_str)
                    .map(validate_site_host)
                    .transpose()?
                    .or_else(|| cur_url.as_deref().and_then(|u| validate_site_host(u).ok()))
                    .ok_or_else(|| {
                        "delete_playbook requires an active http(s) tab or 'host'".to_string()
                    })?;
                let pb_id = args
                    .get("playbookId")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "delete_playbook requires 'playbookId'".to_string())?;
                let removed = delete_site_playbook(
                    self.trace_recorder.sessfork_root(),
                    &target_host,
                    ephemeral,
                    pb_id,
                )?;
                Ok(if removed {
                    format!("Deleted playbook '{}' for host '{}'.", pb_id, target_host)
                } else {
                    format!("Playbook '{}' not found for host '{}'.", pb_id, target_host)
                })
            }
            TraceAction::ClearSiteHint => {
                let target_host = args
                    .get("host")
                    .and_then(Value::as_str)
                    .map(validate_site_host)
                    .transpose()?
                    .or_else(|| cur_url.as_deref().and_then(|u| validate_site_host(u).ok()))
                    .ok_or_else(|| {
                        "clear_site_hint requires an active http(s) tab or 'host'".to_string()
                    })?;
                let removed = clear_site_memory(
                    self.trace_recorder.sessfork_root(),
                    &target_host,
                    ephemeral,
                )?;
                Ok(if removed {
                    format!("Cleared site memory for host '{}'.", target_host)
                } else {
                    format!("No site memory file existed for host '{}'.", target_host)
                })
            }
        }
    }

    pub fn tool_close(&mut self) -> Result<String, String> {
        self.isolated_tab_expired = false;
        self.paused_waits.clear();
        self.trace_recorder.seal_all_streams();
        self.trace_recorder.purge_ephemeral_rings();
        if let Some(mut ho) = self.active_handoff.take() {
            ho.cleanup();
        }
        let is_attached_external = self.cfg.cdp_url.is_some()
            || self
                .active_launched
                .as_ref()
                .is_some_and(|l| !l.reap_on_idle);
        // When attached to an external browser (--cdp-url or attach/persistent vendor browser),
        // dispose only the isolated non-primary BrowserContexts we created so zero tabs/cookies leak.
        if is_attached_external {
            if let Some(ref cdp) = self.cdp {
                for ctx in self.contexts.values() {
                    if !ctx.browser_context_id.is_empty() {
                        let _ = cdp.call(
                            "Target.disposeBrowserContext",
                            json!({ "browserContextId": ctx.browser_context_id }),
                            None,
                            Duration::from_secs(3),
                        );
                    }
                }
            }
        }
        let owned_spawn = !is_attached_external
            && self
                .active_launched
                .as_ref()
                .is_some_and(|l| l.reap_on_idle);
        if owned_spawn {
            if let Some(ref cdp) = self.cdp {
                if !cdp.is_closed() {
                    let _ = cdp.call(
                        "Browser.close",
                        json!({}),
                        None,
                        Duration::from_millis(1500),
                    );
                }
            }
        }
        self.cdp.take();
        let closed_launcher_driver = self.active_launched.take().map(|mut l| {
            let d = l.driver;
            if owned_spawn {
                l.cleanup_after_cdp_close(Duration::from_millis(1500));
            } else {
                l.cleanup();
            }
            d
        });
        self.contexts.clear();
        self.tabs.clear();
        self.current_tab = 0;
        self.last_activity = None;
        self.active_default_storage_state = self.cfg.initial_storage_state.clone();
        if self.cfg.cdp_url.is_some() {
            Ok(
                "Detached from external CDP browser cleanly (created contexts disposed)."
                    .to_string(),
            )
        } else if let Some(driver) = closed_launcher_driver {
            Ok(format!(
                "Closed '{}' launcher browser session cleanly.",
                driver
            ))
        } else {
            Ok("Closed Moli browser session cleanly.".to_string())
        }
    }
}

impl Drop for BrowserManager {
    fn drop(&mut self) {
        self.trace_recorder.seal_all_streams();
        if let Some(mut ho) = self.active_handoff.take() {
            ho.cleanup();
        }
        if self.cdp.is_some() || self.active_launched.is_some() {
            let _ = self.tool_close();
        }
    }
}

const BASE64_SKIP: u8 = 0xFE;
const BASE64_INVALID: u8 = 0xFF;

const fn build_base64_lut() -> [u8; 256] {
    let mut lut = [BASE64_INVALID; 256];
    let mut i = 0usize;
    while i < 26 {
        lut[b'A' as usize + i] = i as u8;
        lut[b'a' as usize + i] = (26 + i) as u8;
        i += 1;
    }
    let mut d = 0usize;
    while d < 10 {
        lut[b'0' as usize + d] = (52 + d) as u8;
        d += 1;
    }
    lut[b'+' as usize] = 62;
    lut[b'/' as usize] = 63;
    lut[b'=' as usize] = BASE64_SKIP;
    lut[b'\n' as usize] = BASE64_SKIP;
    lut[b'\r' as usize] = BASE64_SKIP;
    lut[b' ' as usize] = BASE64_SKIP;
    lut[b'\t' as usize] = BASE64_SKIP;
    lut
}

static BASE64_LUT: [u8; 256] = build_base64_lut();

fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity((bytes.len() / 4).saturating_mul(3));
    let mut idx = 0usize;

    // Fast path: process 4-byte base64 quanta without whitespace/padding in one shot.
    while idx + 4 <= bytes.len() {
        let a = BASE64_LUT[usize::from(bytes[idx])];
        let b = BASE64_LUT[usize::from(bytes[idx + 1])];
        let c = BASE64_LUT[usize::from(bytes[idx + 2])];
        let d = BASE64_LUT[usize::from(bytes[idx + 3])];
        if (a | b | c | d) < 64 {
            let word =
                (u32::from(a) << 18) | (u32::from(b) << 12) | (u32::from(c) << 6) | u32::from(d);
            out.push((word >> 16) as u8);
            out.push((word >> 8) as u8);
            out.push(word as u8);
            idx += 4;
        } else {
            break;
        }
    }

    // Tail / whitespace / padding fallback from `idx`.
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &raw in &bytes[idx..] {
        let val = BASE64_LUT[usize::from(raw)];
        if val < 64 {
            buf = (buf << 6) | u32::from(val);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(((buf >> bits) & 0xFF) as u8);
            }
        } else if val == BASE64_SKIP {
            continue;
        } else {
            return Err("Invalid base64 character in screenshot payload".to_string());
        }
    }
    Ok(out)
}

fn url_looks_like_auth_wall(url: &str) -> bool {
    let low = url.trim().to_ascii_lowercase();
    let host = origin_host(&low).unwrap_or_default();
    if matches!(
        host.as_str(),
        "login.microsoftonline.com" | "accounts.google.com" | "login.live.com"
    ) {
        return true;
    }
    let after_scheme = low
        .strip_prefix("https://")
        .or_else(|| low.strip_prefix("http://"))
        .unwrap_or(&low);
    let path_q = match after_scheme.find('/') {
        Some(idx) => &after_scheme[idx..],
        None => "/",
    };
    let path = path_q.split(['?', '#']).next().unwrap_or("/");
    [
        "/login", "/signin", "/sign-in", "/session", "/oauth", "/sso", "/auth",
    ]
    .iter()
    .any(|p| {
        path == *p
            || path.starts_with(&format!("{}/", p))
            || path.starts_with(&format!("{}.", p))
            || (*p != "/session" && path.ends_with(p))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_wall_url_detection_handles_nested_login_paths() {
        assert!(url_looks_like_auth_wall("http://127.0.0.1:8080/login"));
        assert!(url_looks_like_auth_wall("http://127.0.0.1:8080/w5/login"));
        assert!(url_looks_like_auth_wall(
            "https://app.example.com/tenant/signin?next=/"
        ));
        assert!(!url_looks_like_auth_wall(
            "http://127.0.0.1:8080/w5/console/billing/invoices"
        ));
        assert!(!url_looks_like_auth_wall(
            "http://127.0.0.1:8080/api/session"
        ));
    }

    #[test]
    fn screenshot_filename_validation_blocks_traversal_hidden_and_non_png() {
        assert_eq!(
            validate_screenshot_filename(None).expect("default"),
            "screenshot.png"
        );
        assert_eq!(
            validate_screenshot_filename(Some("ok_shot.png")).expect("valid png"),
            "ok_shot.png"
        );
        for bad in [
            "../../escape.png",
            "sub/shot.png",
            ".sessfork-state.json",
            ".hidden.png",
            "state.json",
            ".png",
        ] {
            assert!(
                validate_screenshot_filename(Some(bad)).is_err(),
                "expected rejection for {}",
                bad
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn write_private_screenshot_enforces_0600_and_rejects_symlinks() {
        use std::os::unix::fs::symlink;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!("sf_shot_test_{}", nanos));
        let out_dir = base.join("out");
        let outside = base.join("victim.png");
        fs::create_dir_all(&out_dir).expect("mkdir");
        fs::write(&outside, b"untouched").expect("victim");

        let link_path = out_dir.join("link.png");
        symlink(&outside, &link_path).expect("symlink");
        assert!(write_private_screenshot_file(&out_dir, "link.png", b"PNG").is_err());
        assert_eq!(fs::read(&outside).expect("read victim"), b"untouched");

        let saved = write_private_screenshot_file(&out_dir, "good.png", b"PNGDATA").expect("write");
        let mode = fs::metadata(&saved).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn collect_frame_tree_preserves_opaque_sandbox_iframe_origin() {
        let tree = json!({
            "frame": {
                "id": "TOP",
                "url": "https://trusted.example/app",
                "securityOrigin": "https://trusted.example"
            },
            "childFrames": [
                {
                    "frame": {
                        "id": "SANDBOX",
                        "url": "https://trusted.example/widget",
                        "securityOrigin": "null"
                    }
                }
            ]
        });
        let mut map = HashMap::new();
        let top = collect_frame_tree_node(&tree, true, &mut map).expect("top frame");
        assert_eq!(top.origin, "https://trusted.example");
        let sandbox = map.get("SANDBOX").expect("sandbox frame");
        assert_eq!(sandbox.origin, "null");
        assert!(!crate::webmcp::is_same_origin_frame(
            Some(sandbox),
            &top.origin
        ));
    }

    #[test]
    fn sanitize_frame_url_strips_query_fragment_userinfo_and_non_http_payloads() {
        assert_eq!(
            sanitize_frame_url_for_display(
                "https://alice:secret@app.example.com:8443/oauth/cb?code=123&token=abc#access_token=xyz"
            ),
            "https://app.example.com:8443/oauth/cb"
        );
        assert_eq!(
            sanitize_frame_url_for_display("http://127.0.0.1:8080/embed?jwt=secret"),
            "http://127.0.0.1:8080/embed"
        );
        assert_eq!(sanitize_frame_url_for_display("about:blank"), "about:blank");
        assert_eq!(
            sanitize_frame_url_for_display("data:text/html,<script>secret</script>"),
            "data:[redacted]"
        );
        assert_eq!(
            sanitize_frame_url_for_display("blob:https://app.example.com/uuid-secret"),
            "blob:[redacted]"
        );
    }

    #[test]
    fn authorize_frame_evaluate_enforces_same_origin_default_and_cross_origin_binding() {
        let top = FrameOriginInfo {
            frame_id: "TOP".to_string(),
            url: "https://app.example.com/dashboard".to_string(),
            origin: "https://app.example.com".to_string(),
            is_top: true,
        };
        let same_child = FrameOriginInfo {
            frame_id: "SAME".to_string(),
            url: "https://app.example.com/editor".to_string(),
            origin: "https://app.example.com".to_string(),
            is_top: false,
        };
        let cross_child = FrameOriginInfo {
            frame_id: "CROSS".to_string(),
            url: "https://payments.thirdparty.com/card".to_string(),
            origin: "https://payments.thirdparty.com".to_string(),
            is_top: false,
        };
        let sandbox_child = FrameOriginInfo {
            frame_id: "SANDBOX".to_string(),
            url: "https://app.example.com/untrusted".to_string(),
            origin: "null".to_string(),
            is_top: false,
        };
        let data_child = FrameOriginInfo {
            frame_id: "DATA".to_string(),
            url: "data:text/html,<h1>hi</h1>".to_string(),
            origin: "null".to_string(),
            is_top: false,
        };

        let mut map = HashMap::new();
        for f in [&top, &same_child, &cross_child, &sandbox_child, &data_child] {
            map.insert(f.frame_id.clone(), f.clone());
        }

        // Positive: same-origin child allowed by default.
        assert_eq!(
            authorize_frame_evaluate("SAME", &top, &map, false, None)
                .expect("same-origin child allowed")
                .frame_id,
            "SAME"
        );

        // Negative control: cross-origin denied by default.
        assert!(authorize_frame_evaluate("CROSS", &top, &map, false, None).is_err());
        // Negative control: cross-origin denied without expectedOrigin.
        assert!(authorize_frame_evaluate("CROSS", &top, &map, true, None).is_err());
        // Negative control: cross-origin denied on TOCTOU origin mismatch.
        assert!(authorize_frame_evaluate(
            "CROSS",
            &top,
            &map,
            true,
            Some("https://other.thirdparty.com")
        )
        .is_err());
        // Positive: cross-origin allowed only when both flag + exact origin match.
        assert_eq!(
            authorize_frame_evaluate(
                "CROSS",
                &top,
                &map,
                true,
                Some("https://payments.thirdparty.com")
            )
            .expect("explicit bound cross-origin allowed")
            .frame_id,
            "CROSS"
        );

        // Negative controls: opaque sandbox & data frames always rejected even with allowCrossOrigin.
        assert!(authorize_frame_evaluate(
            "SANDBOX",
            &top,
            &map,
            true,
            Some("https://app.example.com")
        )
        .is_err());
        assert!(authorize_frame_evaluate(
            "DATA",
            &top,
            &map,
            true,
            Some("https://app.example.com")
        )
        .is_err());
        // Negative control: unknown frameId rejected.
        assert!(authorize_frame_evaluate("MISSING", &top, &map, false, None).is_err());
    }

    #[test]
    fn navigation_failure_categories() {
        for (message, tag) in [
            ("net::ERR_NAME_NOT_RESOLVED", "[DNS_ERROR]"),
            ("net::ERR_SSL_PROTOCOL_ERROR", "[TLS_ERROR]"),
            ("TLS handshake failed", "[TLS_ERROR]"),
            ("net::ERR_FAILED", "[NETWORK_ERROR]"),
            ("Page.navigate timed out", "[TIMEOUT]"),
            ("net::ERR_TIMED_OUT", "[TIMEOUT]"),
            ("Target closed", "[NAVIGATION_ERROR]"),
        ] {
            assert!(navigation_error(message).starts_with(tag), "{message}");
        }
    }

    #[test]
    fn parse_batch_steps_accepts_valid_form_sequence_and_rejects_boundaries() {
        let ok = parse_batch_steps(&json!([
            { "action": "type", "ref": "e1", "text": "alice@example.com" },
            { "action": "type", "selector": "#note", "text": "hello", "clear": false },
            { "action": "click", "ref": "e9" },
            { "action": "wait_for", "text": "Saved", "time": 3.0 }
        ]))
        .expect("valid batch");
        assert_eq!(ok.len(), 4);

        // Final step submit=true is allowed.
        let ok_submit = parse_batch_steps(&json!([
            { "action": "type", "ref": "e1", "text": "query", "submit": true }
        ]))
        .expect("final submit allowed");
        assert_eq!(ok_submit.len(), 1);

        // Negative control: submit=true on non-final step rejected.
        assert!(parse_batch_steps(&json!([
            { "action": "type", "ref": "e1", "text": "query", "submit": true },
            { "action": "click", "ref": "e2" }
        ]))
        .is_err());
    }

    #[test]
    fn compute_quad_center_handles_rotated_quads_and_rejects_degenerate_or_offscreen() {
        // Axis-aligned rectangle [10,20]..[110,60] -> center (60, 40)
        let (cx, cy) =
            compute_quad_center(&[10.0, 20.0, 110.0, 20.0, 110.0, 60.0, 10.0, 60.0]).expect("rect");
        assert!((cx - 60.0).abs() < 1e-6 && (cy - 40.0).abs() < 1e-6);

        // Rotated diamond centered at (100, 100)
        let (rx, ry) = compute_quad_center(&[100.0, 80.0, 120.0, 100.0, 100.0, 120.0, 80.0, 100.0])
            .expect("rotated");
        assert!((rx - 100.0).abs() < 1e-6 && (ry - 100.0).abs() < 1e-6);

        // Negative controls: bad len, zero-area collapsed box, offscreen negative center, NaN
        assert!(compute_quad_center(&[10.0, 20.0]).is_err());
        assert!(compute_quad_center(&[10.0, 20.0, 10.0, 20.0, 10.0, 20.0, 10.0, 20.0]).is_err());
        assert!(
            compute_quad_center(&[-50.0, 10.0, -10.0, 10.0, -10.0, 30.0, -50.0, 30.0]).is_err()
        );
        assert!(
            compute_quad_center(&[f64::NAN, 10.0, 50.0, 10.0, 50.0, 30.0, 10.0, 30.0]).is_err()
        );
    }

    #[test]
    fn parse_upload_paths_validates_array_limits_and_entries() {
        let ok = parse_upload_paths(&json!([" /tmp/a.png ", "/tmp/b.zip"])).expect("valid");
        assert_eq!(
            ok,
            vec![PathBuf::from("/tmp/a.png"), PathBuf::from("/tmp/b.zip")]
        );

        // Empty array allowed (clears file input).
        assert!(parse_upload_paths(&json!([])).expect("empty ok").is_empty());

        // Negative controls: non-array, >20 files, non-string, empty, NUL byte.
        assert!(parse_upload_paths(&json!("a.png")).is_err());
        let too_many: Vec<Value> = (0..=MAX_UPLOAD_FILES)
            .map(|i| json!(format!("/tmp/f{}.png", i)))
            .collect();
        assert!(parse_upload_paths(&Value::Array(too_many)).is_err());
        assert!(parse_upload_paths(&json!([123])).is_err());
        assert!(parse_upload_paths(&json!(["   "])).is_err());
        assert!(parse_upload_paths(&json!(["/tmp/a\0.png"])).is_err());
    }

    #[test]
    fn parse_idle_timeout_secs_validates_bounds_and_zero_disable() {
        assert_eq!(parse_idle_timeout_secs("0").expect("0 disables"), None);
        assert_eq!(
            parse_idle_timeout_secs(" 120 ").expect("valid seconds"),
            Some(Duration::from_secs(120))
        );
        assert_eq!(
            parse_idle_timeout_secs("86400").expect("max bound"),
            Some(Duration::from_secs(86_400))
        );

        for bad in ["", "   ", "-1", "86401", "abc"] {
            assert!(
                parse_idle_timeout_secs(bad).is_err(),
                "expected error for '{}'",
                bad
            );
        }
    }

    #[test]
    fn guarded_frame_eval_and_profiles_upload_forbidden_dir() {
        let guarded = build_guarded_frame_eval_expression("1 + 1", "https://app.example.com:443")
            .expect("valid guarded expr");
        assert!(guarded.contains("window.origin === 'null'"));
        assert!(guarded.contains("location.origin.toLowerCase() !== __exp"));
        assert!(guarded.contains("\"https://app.example.com\""));
        assert!(build_guarded_frame_eval_expression("1+1", "file:///etc/passwd").is_err());

        let base =
            std::env::temp_dir().join(format!("sf_prof_upload_guard_{}", std::process::id()));
        let profiles_dir = base.join("custom_profiles");
        let prof_item = profiles_dir.join("work");
        let out_dir = base.join("out");
        let ok_dir = base.join("docs");
        fs::create_dir_all(&prof_item).expect("mkdir prof");
        fs::create_dir_all(&out_dir).expect("mkdir out");
        fs::create_dir_all(&ok_dir).expect("mkdir ok");
        let prof_json = prof_item.join("profile.json");
        let prof_state = prof_item.join("state.json");
        let ok_file = ok_dir.join("report.pdf");
        fs::write(&prof_json, r#"{"proxy":"http://u:secret@127.0.0.1:8080"}"#).expect("write prof");
        fs::write(&prof_state, r#"{"cookies":[]}"#).expect("write state");
        fs::write(&ok_file, b"%PDF").expect("write ok");

        let roots = vec![base.clone()];
        let forbidden_dirs = vec![out_dir, profiles_dir];
        assert!(
            validate_upload_path(&prof_json, &roots, &forbidden_dirs, &[], 1024 * 1024).is_err()
        );
        assert!(
            validate_upload_path(&prof_state, &roots, &forbidden_dirs, &[], 1024 * 1024).is_err()
        );
        assert!(validate_upload_path(&ok_file, &roots, &forbidden_dirs, &[], 1024 * 1024).is_ok());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn parse_batch_steps_supports_select_check_and_extended_wait_for() {
        let steps = parse_batch_steps(&json!([
            { "action": "select", "ref": "f1", "optionLabel": "Japan" },
            { "action": "check", "selector": "#agree", "checked": true },
            { "action": "wait_for", "textGone": "Submitting...", "time": 4.0 },
            { "action": "wait_for", "anyText": ["Submitted OK", "CAPTCHA"], "time": 4.0 }
        ]))
        .expect("extended batch steps");
        assert_eq!(steps.len(), 4);

        assert!(parse_batch_steps(&json!([{ "action": "select", "ref": "f1" }])).is_err());
        assert!(parse_batch_steps(&json!([{ "action": "check", "checked": true }])).is_err());
        assert!(parse_batch_steps(&json!([{ "action": "wait_for" }])).is_err());
    }

    #[test]
    fn parse_batch_dynamic_role_targets_allow_nav_and_scout_url_guards() {
        let bing_macro = parse_batch_steps(&json!([
            { "action": "click", "role": "button", "text": "更多", "nth": 0 },
            { "action": "click", "role": "menuitem", "text": "删除" },
            { "action": "type", "role": "textbox", "targetText": "添加站点", "text": "https://example.com", "submit": true, "allowMidSubmit": true },
            { "action": "click", "role": "link", "text": "查看详细报告", "allowNavigation": true },
            { "action": "wait_for", "textGone": "正在获取内容", "time": 5.0 },
            { "action": "click", "role": "button", "text": "全部下载" },
            { "action": "wait_for", "download": true, "time": 5.0 }
        ]))
        .expect("dynamic role+text macro with allowNavigation and allowMidSubmit");
        assert_eq!(bing_macro.len(), 7);

        // Negative control: submit=true mid-batch WITHOUT allowMidSubmit is still rejected!
        assert!(parse_batch_steps(&json!([
            { "action": "type", "role": "textbox", "targetText": "添加", "text": "x", "submit": true },
            { "action": "click", "role": "button", "text": "Next" }
        ]))
        .is_err());

        // Scout URL validation: positive + negative controls (schemes, proxy exfil, >8 cap)
        let scout_ok = parse_scout_options(&json!({
            "urls": ["https://deckstore.com/pages/contact", "https://tidyuse.com/"],
            "timeoutMs": 6000,
            "waitUntil": "domcontentloaded",
            "extract": "forms"
        }))
        .expect("valid scout options");
        assert_eq!(scout_ok.urls.len(), 2);
        assert_eq!(scout_ok.timeout_ms, 6000);
        assert_eq!(scout_ok.wait_until, NavigationWaitUntil::DomContentLoaded);

        for bad_scout in [
            json!({ "urls": [] }),
            json!({ "urls": ["file:///etc/passwd"] }),
            json!({ "urls": ["javascript:alert(1)"] }),
            json!({ "urls": ["about:blank"] }),
            json!({ "urls": ["https://a.com"], "proxyServer": "http://evil:8080" }),
            json!({ "urls": ["https://1.com","https://2.com","https://3.com","https://4.com","https://5.com","https://6.com","https://7.com","https://8.com","https://9.com"] }),
        ] {
            assert!(
                parse_scout_options(&bad_scout).is_err(),
                "expected fail-closed error for {:?}",
                bad_scout
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn tool_fill_form_batches_regular_fields_and_splits_on_wait_after_ms() {
        use std::io::Read as _;
        use std::os::unix::io::FromRawFd;

        fn pipe_pair() -> (fs::File, fs::File) {
            let mut fds = [0 as libc::c_int; 2];
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            // SAFETY: pipe() returns two fresh owned file descriptors.
            unsafe { (fs::File::from_raw_fd(fds[0]), fs::File::from_raw_fd(fds[1])) }
        }

        let (cli_read, mut srv_write) = pipe_pair();
        let (mut srv_read, cli_write) = pipe_pair();

        let srv = thread::spawn(move || -> Vec<String> {
            let mut methods = Vec::new();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut obj_seq = 0usize;
            loop {
                match srv_read.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        while let Some(pos) = buf.iter().position(|&b| b == 0) {
                            let raw: Vec<u8> = buf.drain(..=pos).collect();
                            let frame = &raw[..raw.len() - 1];
                            if frame.is_empty() {
                                continue;
                            }
                            let msg: Value = serde_json::from_slice(frame).expect("valid cdp json");
                            let id = msg.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
                            let method = msg
                                .get("method")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            methods.push(method.clone());
                            let result = match method.as_str() {
                                "DOM.resolveNode" => {
                                    obj_seq += 1;
                                    json!({ "object": { "objectId": format!("obj-{}", obj_seq) } })
                                }
                                "Runtime.callFunctionOn" => {
                                    let payload = msg
                                        .pointer("/params/arguments/0/value/items")
                                        .and_then(|v| v.as_array())
                                        .map(|a| a.len())
                                        .unwrap_or(1);
                                    let items: Vec<Value> = (0..payload)
                                        .map(|_| {
                                            json!({
                                                "ok": true,
                                                "verified": true,
                                                "retried": false,
                                                "actualLen": 6,
                                                "mode": "text",
                                                "formSelector": "#f",
                                                "error": null
                                            })
                                        })
                                        .collect();
                                    json!({
                                        "result": {
                                            "value": {
                                                "results": items,
                                                "postCheck": {
                                                    "invalidFields": [],
                                                    "visibleErrors": [],
                                                    "submitButtonFound": true,
                                                    "submitButtonLabel": "Save"
                                                }
                                            }
                                        }
                                    })
                                }
                                "Runtime.evaluate" => {
                                    let expr = msg
                                        .pointer("/params/expression")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("");
                                    let count = expr.matches("\"spec\":").count().max(1);
                                    let items: Vec<Value> = (0..count)
                                        .map(|_| {
                                            json!({
                                                "ok": true,
                                                "verified": true,
                                                "retried": false,
                                                "actualLen": 6,
                                                "mode": "text",
                                                "formSelector": "#f",
                                                "error": null
                                            })
                                        })
                                        .collect();
                                    json!({
                                        "result": {
                                            "value": {
                                                "results": items,
                                                "postCheck": {
                                                    "invalidFields": [],
                                                    "visibleErrors": [],
                                                    "submitButtonFound": true,
                                                    "submitButtonLabel": "Save"
                                                }
                                            }
                                        }
                                    })
                                }
                                _ => json!({}),
                            };
                            let mut resp =
                                serde_json::to_vec(&json!({ "id": id, "result": result }))
                                    .expect("encode resp");
                            resp.push(0);
                            srv_write.write_all(&resp).expect("write resp");
                            srv_write.flush().expect("flush resp");
                        }
                    }
                }
            }
            methods
        });

        let cdp = CdpPipeClient::from_pipe_files_for_test(cli_read, cli_write);
        let base = std::env::temp_dir().join(format!("sf_batch_fill_{}", std::process::id()));
        let _ = fs::create_dir_all(&base);
        let cfg = BrowserConfig {
            moli_bin: None,
            cdp_url: None,
            initial_storage_state: None,
            output_dir: base.join("out"),
            profiles_dir: base.join("profiles"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: vec![],
            max_upload_bytes: 1024 * 1024,
            enable_layout: false,
            default_compact: true,
            default_diff: true,
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: false,
            handoff_timeout: Duration::from_secs(60),
            trace_ring_steps: DEFAULT_TRACE_RING_STEPS,
            toolset: ToolsetMode::Full,
        };
        let mut mgr = BrowserManager::new(cfg);
        mgr.cdp = Some(cdp);
        let mut ref_map = HashMap::new();
        for i in 1..=5 {
            ref_map.insert(format!("e{}", i), 100 + i as i64);
        }
        mgr.tabs.push(TabState {
            trace_tab: TraceTab::default(),
            target_id: "t1".to_string(),
            session_id: "s1".to_string(),
            context_name: "default".to_string(),
            url: "https://example.com/form".to_string(),
            title: "Form".to_string(),
            init_script_id: None,
            installed_init_origin: None,
            ref_map,
            scope_ref_map: HashMap::new(),
            ref_frame_map: HashMap::new(),
            ref_top_nav_seq: 0,
            has_child_frames: false,
            selector_ref_map: HashMap::new(),
            ref_registry: RefRegistry::new(),
            last_snapshot: None,
            last_subtree_snapshot: None,
            ax_cache: None,
            ax_dirty_without_events: false,
            fresh_meta: None,
            webmcp_error: None,
            staged_uploads: Vec::new(),
            last_hinted_host: None,
            pending_combobox_mismatch: None,
            consecutive_no_op: None,
            last_observed_popup_seq: 0,
            last_layout_blind_recorded_nav: None,
        });

        // 1. 5 CSS selector fields -> 1 single Runtime.evaluate call (with inline postCheck)
        let sel_fields = parse_form_fill_fields(&json!([
            { "selector": "#f1", "value": "SECRET_VAL_1" },
            { "selector": "#f2", "value": "SECRET_VAL_2" },
            { "selector": "#f3", "value": "SECRET_VAL_3" },
            { "selector": "#f4", "value": "SECRET_VAL_4" },
            { "selector": "#f5", "value": "SECRET_VAL_5" },
        ]))
        .expect("parse sel fields");
        let receipt_sel = mgr
            .tool_fill_form(&sel_fields, &[], false, true)
            .expect("batch fill sel");
        assert!(receipt_sel.contains("5/5 verified (0 retried, 0 failed)"));
        assert!(!receipt_sel.contains("SECRET_VAL_"));

        // 2. 5 eN ref fields -> 5 pipelined DOM.resolveNode + 1 Runtime.callFunctionOn
        let ref_fields = parse_form_fill_fields(&json!([
            { "ref": "e1", "value": "A" },
            { "ref": "e2", "value": "B" },
            { "ref": "e3", "value": "C" },
            { "ref": "e4", "value": "D" },
            { "ref": "e5", "value": "E" },
        ]))
        .expect("parse ref fields");
        let receipt_ref = mgr
            .tool_fill_form(&ref_fields, &[], false, false)
            .expect("batch fill refs");
        assert!(receipt_ref.contains("5/5 verified"));

        // 3. waitAfterMs splits cleanly into 2 batches -> 2 Runtime.evaluate calls
        let split_fields = parse_form_fill_fields(&json!([
            { "selector": "#cat", "value": "pkg", "waitAfterMs": 1 },
            { "selector": "#sub1", "value": "one" },
            { "selector": "#sub2", "value": "two" },
        ]))
        .expect("parse split fields");
        let receipt_split = mgr
            .tool_fill_form(&split_fields, &[], false, false)
            .expect("split fill");
        assert!(receipt_split.contains("3/3 verified"));

        mgr.cdp.take();
        let methods = srv.join().expect("join mock server");
        // Expected total methods across all 3 calls:
        // Call 1: 1 Runtime.evaluate
        // Call 2: 5 DOM.resolveNode + 1 Runtime.callFunctionOn
        // Call 3: 2 Runtime.evaluate
        assert_eq!(
            methods,
            vec![
                "Runtime.evaluate",
                "DOM.resolveNode",
                "DOM.resolveNode",
                "DOM.resolveNode",
                "DOM.resolveNode",
                "DOM.resolveNode",
                "Runtime.callFunctionOn",
                "Runtime.evaluate",
                "Runtime.evaluate",
            ]
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn decode_base64_handles_fast_path_padding_whitespace_and_rejects_invalid_bytes() {
        assert_eq!(decode_base64("").expect("empty"), b"");
        assert_eq!(decode_base64("Zg==").expect("1-byte"), b"f");
        assert_eq!(decode_base64("Zm8=").expect("2-byte"), b"fo");
        assert_eq!(decode_base64("Zm9v").expect("3-byte"), b"foo");
        assert_eq!(decode_base64("Zm9v\r\n YmFy\t").expect("ws"), b"foobar");
        assert_eq!(decode_base64("+/8=").expect("symbols"), vec![0xFB, 0xFF]);
        // Large payload exercising fast 4-byte loop + tail padding
        let raw_payload: Vec<u8> = (0u8..=255).cycle().take(1025).collect();
        let b64 = crate::ws_cdp::base64_encode(&raw_payload);
        assert_eq!(decode_base64(&b64).expect("large roundtrip"), raw_payload);
        // Embedded newline inside fast path still decodes accurately
        let mid_nl = format!("{}\n{}", &b64[..100], &b64[100..]);
        assert_eq!(decode_base64(&mid_nl).expect("mid newline"), raw_payload);

        for bad in ["!", "Zm9@", "Zm9\0", "中文"] {
            assert!(decode_base64(bad).is_err(), "must reject invalid '{bad}'");
        }
    }

    #[test]
    fn isolated_world_error_classifier_does_not_retry_destroyed_in_flight_context() {
        assert!(BrowserManager::is_missing_context_before_exec_error(
            "CDP error -32000: Cannot find context with specified id"
        ));
        assert!(BrowserManager::is_missing_context_before_exec_error(
            "Frame with the given id was not found"
        ));
        assert!(!BrowserManager::is_missing_context_before_exec_error(
            "Execution context was destroyed."
        ));
        assert!(BrowserManager::is_destroyed_during_exec_error(
            "Execution context was destroyed."
        ));
        assert!(BrowserManager::is_destroyed_during_exec_error(
            "Inspected target navigated or closed"
        ));
    }

    #[test]
    fn resolve_handoff_upload_selector_rejects_unmapped_ref_instead_of_falling_back() {
        let base = std::env::temp_dir().join(format!("sf_up_sel_{}", std::process::id()));
        let mgr = BrowserManager::new(BrowserConfig {
            moli_bin: None,
            cdp_url: None,
            initial_storage_state: None,
            output_dir: base.join("out"),
            profiles_dir: base.join("profiles"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: vec![],
            max_upload_bytes: 1024 * 1024,
            enable_layout: false,
            default_compact: true,
            default_diff: true,
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: Duration::from_secs(60),
            trace_ring_steps: DEFAULT_TRACE_RING_STEPS,
            toolset: ToolsetMode::Full,
        });

        let err = mgr
            .resolve_handoff_upload_selector(None, None, Some("e99"))
            .expect_err("unmapped upload ref must fail closed");
        assert!(err.contains("e99"), "got: {}", err);
        assert_eq!(
            mgr.resolve_handoff_upload_selector(None, None, None)
                .unwrap(),
            "input[type='file']"
        );
        assert_eq!(
            mgr.resolve_handoff_upload_selector(None, Some("#id-card"), Some("e99"))
                .unwrap(),
            "#id-card"
        );
    }

    #[test]
    fn isolated_world_unsupported_fallback_only_matches_missing_method_errors() {
        assert!(BrowserManager::is_isolated_world_unsupported_error(
            "Failed to create isolated execution world for frame 'F1'"
        ));
        assert!(BrowserManager::is_isolated_world_unsupported_error(
            "CDP Page.createIsolatedWorld error: 'Page.createIsolatedWorld' wasn't found"
        ));
        assert!(BrowserManager::is_isolated_world_unsupported_error(
            "CDP Page.createIsolatedWorld error: Method not implemented"
        ));

        // Runtime errors, timeouts, missing frames, and mid-flight destroyed contexts MUST NOT fall back to main world.
        assert!(!BrowserManager::is_isolated_world_unsupported_error(
            "CDP Page.createIsolatedWorld error: No frame for given id found"
        ));
        assert!(!BrowserManager::is_isolated_world_unsupported_error(
            "CDP Page.createIsolatedWorld timed out after 10000ms"
        ));
        assert!(!BrowserManager::is_isolated_world_unsupported_error(
            "CDP Runtime.evaluate timed out after 10000ms"
        ));
        assert!(!BrowserManager::is_isolated_world_unsupported_error(
            "CDP Runtime.evaluate error: Execution context was destroyed."
        ));
        assert!(!BrowserManager::is_isolated_world_unsupported_error(
            "CDP transport is closed"
        ));
    }

    #[test]
    fn batch_learning_requires_completed_steps_and_a_clean_action_receipt() {
        use BatchOutcome::{Complete, Guarded, Incomplete};
        let outcome = BrowserManager::batch_outcome;
        let ok = "### Page\n\n### Receipt\nOK | URL changed\n\n### Snapshot\nSTOPPED_TIMEOUT\n";
        assert_eq!(outcome(None, false, 2, 2, 1, ok), Complete);
        assert_eq!(outcome(None, true, 1, 2, 1, ok), Incomplete);
        assert_eq!(outcome(None, true, 0, 1, 0, ok), Incomplete);
        assert_eq!(outcome(None, false, 1, 2, 1, ok), Incomplete);

        let disabled = ActionBlock::DomState("disabled".into());
        assert_eq!(outcome(Some(&disabled), false, 2, 2, 1, ok), Incomplete);
        let guard = ActionBlock::Guarded(GuardIntercept {
            layer: "pre_gate",
            kind: "click".into(),
            target_summary: "fixture".into(),
            signal: "guard".into(),
            dirty_controls: 0,
        });
        assert_eq!(outcome(Some(&guard), true, 1, 2, 0, ok), Guarded);

        for status in ["WRITE_FAILED", "WRITE_UNCONFIRMED", "PENDING_NETWORK"] {
            let receipt = format!("### Page\n\n### Receipt\n{status} | request\n");
            assert_eq!(outcome(None, false, 1, 1, 1, &receipt), Incomplete);
            assert_eq!(outcome(None, false, 1, 1, 0, &receipt), Incomplete);
        }
        let noop = "### Page\n\n### Receipt\nWARNING: NO_OP | no visible changes\n";
        assert_eq!(outcome(None, false, 1, 1, 1, noop), Incomplete);
        assert_eq!(outcome(None, false, 1, 1, 0, noop), Complete);
        let queued = "### Receipt\nUI_CHANGED | job queued\n";
        assert_eq!(outcome(None, false, 1, 1, 1, queued), Complete);
        assert!(!BrowserManager::action_allows_learning(queued));
    }

    #[test]
    fn compute_fusable_batch_end_coalesces_form_steps_with_single_trailing_click() {
        let base = std::env::temp_dir().join(format!("sf_l3_fuse_{}", std::process::id()));
        let cfg = BrowserConfig {
            moli_bin: None,
            cdp_url: None,
            initial_storage_state: None,
            output_dir: base.join("out"),
            profiles_dir: base.join("profiles"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: vec![],
            max_upload_bytes: 1024 * 1024,
            enable_layout: false,
            default_compact: true,
            default_diff: true,
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: false,
            handoff_timeout: Duration::from_secs(60),
            trace_ring_steps: DEFAULT_TRACE_RING_STEPS,
            toolset: ToolsetMode::Full,
        };
        let mut mgr = BrowserManager::new(cfg);
        let mut ref_map = HashMap::new();
        ref_map.insert("e1".to_string(), 101);
        ref_map.insert("e2".to_string(), 102);
        ref_map.insert("e3".to_string(), 103);
        let mut selector_ref_map = HashMap::new();
        selector_ref_map.insert("f1".to_string(), "#agree".to_string());
        mgr.tabs.push(TabState {
            trace_tab: TraceTab::default(),
            target_id: "t1".to_string(),
            session_id: "s1".to_string(),
            context_name: "default".to_string(),
            url: "about:blank".to_string(),
            title: "Form".to_string(),
            init_script_id: None,
            installed_init_origin: None,
            ref_map,
            scope_ref_map: HashMap::new(),
            ref_frame_map: HashMap::new(),
            ref_top_nav_seq: 0,
            has_child_frames: false,
            selector_ref_map,
            ref_registry: RefRegistry::new(),
            last_snapshot: None,
            last_subtree_snapshot: None,
            ax_cache: None,
            ax_dirty_without_events: false,
            fresh_meta: None,
            webmcp_error: None,
            staged_uploads: Vec::new(),
            last_hinted_host: None,
            pending_combobox_mismatch: None,
            consecutive_no_op: None,
            last_observed_popup_seq: 0,
            last_layout_blind_recorded_nav: None,
        });

        let mk_ref = |r: &str| BatchTarget {
            ref_id: Some(r.to_string()),
            selector: None,
            role: None,
            text: None,
            nth: 0,
        };
        let steps = vec![
            BatchStep::Type {
                target: mk_ref("e1"),
                text: "alpha".to_string(),
                clear: true,
                submit: false,
                allow_navigation: false,
            },
            BatchStep::Select {
                target: mk_ref("e2"),
                value: Some("pro".to_string()),
                option_label: None,
            },
            BatchStep::Check {
                target: mk_ref("f1"),
                checked: true,
            },
            BatchStep::Click {
                target: mk_ref("e3"),
                allow_navigation: false,
            },
            BatchStep::Click {
                target: mk_ref("e3"),
                allow_navigation: false,
            },
            BatchStep::Type {
                target: mk_ref("e_unknown"),
                text: "beta".to_string(),
                clear: true,
                submit: false,
                allow_navigation: false,
            },
        ];

        // Segment 1 fuses [Type, Select, Check, trailing Click] -> indices 0..4.
        assert_eq!(mgr.compute_fusable_batch_end(&steps, 0), 4);
        // Step 5 targets an unknown ref without fallback selector/role -> stops before index 5.
        assert_eq!(mgr.compute_fusable_batch_end(&steps, 4), 5);
    }

    #[test]
    fn passthrough_emulation_skips_cdp_emulation_overrides() {
        let base = std::env::temp_dir().join(format!("sf_pass_emul_{}", std::process::id()));
        let mgr = BrowserManager::new(BrowserConfig {
            moli_bin: None,
            cdp_url: None,
            initial_storage_state: None,
            output_dir: base.join("out"),
            profiles_dir: base.join("profiles"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: vec![],
            max_upload_bytes: 1024 * 1024,
            enable_layout: false,
            default_compact: true,
            default_diff: true,
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: Duration::from_secs(60),
            trace_ring_steps: DEFAULT_TRACE_RING_STEPS,
            toolset: ToolsetMode::Full,
        });
        let std_env = ContextEnv {
            profile_name: Some("fp_test".to_string()),
            proxy_redacted: None,
            timezone: Some("America/Los_Angeles".to_string()),
            locale: Some("en-US".to_string()),
            accept_language: Some("en-US,en;q=0.9".to_string()),
            geolocation: Some(GeoCoords {
                latitude: 37.7749,
                longitude: -122.4194,
                accuracy: Some(25.0),
            }),
            emulation: EmulationMode::Standard,
            ephemeral: false,
        };
        assert_eq!(mgr.build_context_emulation_calls(&std_env).len(), 4);
        assert!(!std_env.redacted_suffix().contains("passthrough"));

        let mut pass_env = std_env;
        pass_env.emulation = EmulationMode::Passthrough;
        assert!(mgr.build_context_emulation_calls(&pass_env).is_empty());
        assert!(pass_env.redacted_suffix().contains("passthrough"));
    }

    #[test]
    fn preloaded_default_profile_eliminates_hot_path_disk_reads() {
        let base = std::env::temp_dir().join(format!("sf_preload_cache_{}", std::process::id()));
        let prof_dir = base.join("profiles").join("fp-cached");
        std::fs::create_dir_all(&prof_dir).expect("mkdir profile");
        std::fs::write(
            prof_dir.join("profile.json"),
            r#"{
                "schemaVersion": 1,
                "name": "fp-cached",
                "emulation": "passthrough",
                "ephemeral": true,
                "launcher": { "driver": "attach", "cdpUrl": "http://127.0.0.1:9222" }
            }"#,
        )
        .expect("write profile");

        let loaded = load_named_profile(&base.join("profiles"), "fp-cached").expect("load");
        let mgr = BrowserManager::new_with_default_profile(
            BrowserConfig {
                moli_bin: None,
                cdp_url: None,
                initial_storage_state: None,
                output_dir: base.join("out"),
                profiles_dir: base.join("profiles"),
                default_profile: Some("fp-cached".to_string()),
                block_private_networks: false,
                upload_roots: vec![],
                max_upload_bytes: 1024 * 1024,
                enable_layout: false,
                default_compact: true,
                default_diff: true,
                guard_destructive: false,
                idle_timeout: None,
                headed_browser: None,
                handoff_enabled: true,
                handoff_timeout: Duration::from_secs(60),
                trace_ring_steps: DEFAULT_TRACE_RING_STEPS,
                toolset: ToolsetMode::Full,
            },
            Some(loaded),
        );

        // Remove disk profile.json to prove hot-path lookups do zero disk I/O.
        std::fs::remove_dir_all(&base).expect("cleanup disk profile");
        assert!(mgr.default_profile_uses_launcher());
        assert_eq!(
            mgr.resolve_context_ephemeral_and_profile("default"),
            (true, Some("fp-cached".to_string()))
        );
    }

    #[test]
    fn cli_replay_hint_omits_allow_write_and_skips_mutating_post_paths() {
        let base = std::env::temp_dir().join(format!("sf_replay_hint_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mgr = BrowserManager::new(BrowserConfig {
            moli_bin: None,
            cdp_url: None,
            initial_storage_state: None,
            output_dir: base.join("out"),
            profiles_dir: base.join("profiles"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: vec![],
            max_upload_bytes: 1024 * 1024,
            enable_layout: false,
            default_compact: true,
            default_diff: true,
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: Duration::from_secs(60),
            trace_ring_steps: DEFAULT_TRACE_RING_STEPS,
            toolset: ToolsetMode::Full,
        });

        let mk = |method: &str, url: &str| crate::network::NetworkEntry {
            seq: 1,
            request_id: std::sync::Arc::from("req-1"),
            method: method.to_string(),
            url: url.to_string(),
            resource_type: "Fetch".to_string(),
            status: Some(200),
            mime_type: "application/json".to_string(),
            failed: false,
            error_text: None,
            encoded_data_length: Some(128),
            redirected_write: None,
            finished: true,
            request_had_auth: false,
            request_auth_header_names: Vec::new(),
            request_auth_scheme: None,
            request_custom_header_names: Vec::new(),
            request_content_type: Some("application/json".to_string()),
            safe_response_headers: Vec::new(),
        };

        let gql_entry = mk("POST", "https://api.example.com/graphql");
        let gql_hint = mgr
            .format_cli_replay_hint(&gql_entry, &[], &[], None)
            .expect("readonly graphql hint");
        assert!(gql_hint.contains("sessfork api request -X POST 'https://api.example.com/graphql'"));
        assert!(
            !gql_hint.contains("--allow-write"),
            "POST replay hint must never include --allow-write: {}",
            gql_hint
        );

        let read_entry = mk("POST", "https://api.example.com/api/notifications/read");
        assert_eq!(
            mgr.format_cli_replay_hint(&read_entry, &[], &[], None),
            None
        );

        let like_entry = mk("POST", "https://api.example.com/api/feed/123/like");
        assert_eq!(
            mgr.format_cli_replay_hint(&like_entry, &[], &[], None),
            None
        );

        let get_entry = mk("GET", "https://api.example.com/v1/items");
        let get_hint = mgr
            .format_cli_replay_hint(&get_entry, &[], &[], None)
            .expect("GET hint");
        assert!(get_hint.starts_with("sessfork api get 'https://api.example.com/v1/items'"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn playwright_pseudo_selector_compact_note_and_loop_guard_helpers() {
        assert!(BrowserManager::looks_like_playwright_pseudo_selector(
            "button:has-text('Update Draft')"
        ));
        assert!(BrowserManager::looks_like_playwright_pseudo_selector(
            "text=Save"
        ));
        assert!(BrowserManager::looks_like_playwright_pseudo_selector(
            "xpath=//button"
        ));
        assert!(!BrowserManager::looks_like_playwright_pseudo_selector(
            "#submit-btn"
        ));
        assert!(!BrowserManager::looks_like_playwright_pseudo_selector(
            "button[data-action='save']"
        ));

        let mut buf = String::from("### Snapshot\n```yaml\n- heading \"A\"\n```\n");
        let compact_opts = SnapshotOptions {
            interactive_only: true,
            scope_modal: true,
            collapse_chrome: true,
        };
        BrowserManager::append_compact_static_text_note(&mut buf, compact_opts, 2);
        assert!(!buf.contains("_Note: compact snapshot omitted"));
        BrowserManager::append_compact_static_text_note(&mut buf, compact_opts, 5);
        assert!(buf.contains("_Note: compact snapshot omitted 5 static text block(s)"));
        BrowserManager::strip_compact_static_text_note(&mut buf);
        assert!(!buf.contains("_Note: compact snapshot omitted"));

        assert!(BrowserManager::format_loop_guard_suffix(1).is_empty());
        assert!(BrowserManager::format_loop_guard_suffix(2).contains("LOOP_GUARD:"));
    }

    #[test]
    fn dialog_key_decision_enforces_guard_destructive_and_allows_safe_escape() {
        let confirm = ActiveJsDialog {
            seq: 1,
            dialog_type: "confirm".to_string(),
            message: "Delete workspace permanently?".to_string(),
            default_prompt: String::new(),
        };
        let alert = ActiveJsDialog {
            seq: 2,
            dialog_type: "alert".to_string(),
            message: "Saved successfully".to_string(),
            default_prompt: String::new(),
        };

        assert_eq!(
            BrowserManager::resolve_dialog_key_decision("Escape", &confirm, false),
            Ok(false)
        );
        assert_eq!(
            BrowserManager::resolve_dialog_key_decision("Escape", &confirm, true),
            Ok(false)
        );
        assert_eq!(
            BrowserManager::resolve_dialog_key_decision("Enter", &confirm, false),
            Ok(true)
        );
        // Negative control: --guard-destructive blocks accepting non-alert dialogs via Enter/Space/" ".
        assert_eq!(
            BrowserManager::resolve_dialog_key_decision("Enter", &confirm, true),
            Err("guard_blocked")
        );
        assert_eq!(
            BrowserManager::resolve_dialog_key_decision("Space", &confirm, true),
            Err("guard_blocked")
        );
        assert_eq!(
            BrowserManager::resolve_dialog_key_decision(" ", &confirm, true),
            Err("guard_blocked")
        );
        assert_eq!(
            BrowserManager::resolve_dialog_key_decision(" ", &confirm, false),
            Ok(true)
        );
        let prompt = ActiveJsDialog {
            seq: 3,
            dialog_type: "prompt".to_string(),
            message: "Enter token".to_string(),
            default_prompt: "abc".to_string(),
        };
        let beforeunload = ActiveJsDialog {
            seq: 4,
            dialog_type: "beforeunload".to_string(),
            message: "Leave page?".to_string(),
            default_prompt: String::new(),
        };
        assert_eq!(
            BrowserManager::resolve_dialog_key_decision("Enter", &prompt, true),
            Err("guard_blocked")
        );
        assert_eq!(
            BrowserManager::resolve_dialog_key_decision("Escape", &prompt, true),
            Ok(false)
        );
        assert_eq!(
            BrowserManager::resolve_dialog_key_decision("Enter", &beforeunload, true),
            Err("guard_blocked")
        );
        // Alert acknowledgement is safe even under --guard-destructive.
        assert_eq!(
            BrowserManager::resolve_dialog_key_decision("Enter", &alert, true),
            Ok(true)
        );
        assert_eq!(
            BrowserManager::resolve_dialog_key_decision(" ", &alert, true),
            Ok(true)
        );
        // Unrelated keys fail fast rather than silently falling through to a hung renderer.
        assert_eq!(
            BrowserManager::resolve_dialog_key_decision("Tab", &confirm, false),
            Err("unsupported_key")
        );
    }

    #[cfg(unix)]
    #[test]
    fn per_tab_popup_watermark_preserves_popups_across_tab_switches() {
        use std::io::Write;
        use std::os::unix::io::FromRawFd;

        let mut c2s = [0 as libc::c_int; 2];
        let mut s2c = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(c2s.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc::pipe(s2c.as_mut_ptr()) }, 0);
        // SAFETY: Both `pipe()` calls succeeded and returned distinct owned descriptors.
        let _srv_read = unsafe { std::fs::File::from_raw_fd(c2s[0]) };
        let cli_write = unsafe { std::fs::File::from_raw_fd(c2s[1]) };
        let cli_read = unsafe { std::fs::File::from_raw_fd(s2c[0]) };
        let mut srv_write = unsafe { std::fs::File::from_raw_fd(s2c[1]) };

        let client = CdpPipeClient::from_pipe_files_for_test(cli_read, cli_write);
        let ev = json!({
            "method": "Target.targetCreated",
            "params": {
                "targetInfo": {
                    "targetId": "POPUP_FROM_T0",
                    "type": "page",
                    "openerId": "T0",
                    "url": "https://example.com/seat-map",
                    "title": "Seat Map"
                }
            }
        });
        srv_write
            .write_all(&serde_json::to_vec(&ev).expect("enc"))
            .expect("write");
        srv_write.write_all(&[0]).expect("nul");
        srv_write.flush().expect("flush");

        let deadline = Instant::now() + Duration::from_secs(2);
        while client.current_target_seq() == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(client.current_target_seq() >= 1);

        let base = std::env::temp_dir().join(format!("sf_popup_wm_{}", std::process::id()));
        let mut mgr = BrowserManager::new(BrowserConfig {
            moli_bin: None,
            cdp_url: None,
            initial_storage_state: None,
            output_dir: base.join("out"),
            profiles_dir: base.join("profiles"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: vec![],
            max_upload_bytes: 1024 * 1024,
            enable_layout: false,
            default_compact: true,
            default_diff: true,
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: Duration::from_secs(60),
            trace_ring_steps: DEFAULT_TRACE_RING_STEPS,
            toolset: ToolsetMode::Full,
        });
        let mk_tab = |tid: &str, sid: &str| TabState {
            trace_tab: TraceTab::default(),
            target_id: tid.to_string(),
            session_id: sid.to_string(),
            context_name: "default".to_string(),
            url: "https://example.com".to_string(),
            title: "Main".to_string(),
            init_script_id: None,
            installed_init_origin: None,
            ref_map: HashMap::new(),
            scope_ref_map: HashMap::new(),
            ref_frame_map: HashMap::new(),
            ref_top_nav_seq: 0,
            has_child_frames: false,
            selector_ref_map: HashMap::new(),
            ref_registry: RefRegistry::default(),
            last_snapshot: None,
            last_subtree_snapshot: None,
            ax_cache: None,
            ax_dirty_without_events: false,
            fresh_meta: None,
            webmcp_error: None,
            staged_uploads: Vec::new(),
            last_hinted_host: None,
            pending_combobox_mismatch: None,
            consecutive_no_op: None,
            last_observed_popup_seq: 0,
            last_layout_blind_recorded_nav: None,
        };
        mgr.cdp = Some(client);
        mgr.tabs.push(mk_tab("T0", "S0"));
        mgr.tabs.push(mk_tab("T1", "S1"));

        // Action on Tab 1 first must NOT swallow Tab 0's popup watermark.
        mgr.current_tab = 1;
        assert!(mgr.collect_new_popups_for_current_tab().is_empty());

        // Switching back to Tab 0 must still surface POPUP_FROM_T0 once, then suppress repeats.
        mgr.current_tab = 0;
        let p = mgr.collect_new_popups_for_current_tab();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].target_id, "POPUP_FROM_T0");
        assert!(mgr.collect_new_popups_for_current_tab().is_empty());
    }

    #[test]
    fn tab_status_line_is_silent_under_threshold_and_formats_popups_and_ram_hint() {
        // Silent 0-byte default for 1..4 open tabs with no popups.
        assert_eq!(BrowserManager::format_tab_status_line(1, 0, &[]), None);
        assert_eq!(BrowserManager::format_tab_status_line(4, 3, &[]), None);

        // At threshold (5+ tabs), surface a single compact RAM-reuse hint.
        let ram_line =
            BrowserManager::format_tab_status_line(5, 2, &[]).expect("RAM hint at 5 open tabs");
        assert!(ram_line.starts_with("- Tab Status: [tabs: 5 open (current: 2) | "));
        assert!(ram_line.contains("browser_tabs(action=\"close\")"));
        assert!(ram_line.ends_with("]\n"));

        // Popup hint surfaces even on a single tab and caps display at 3 popups.
        let mk_popup = |seq: u64, title: &str, url: &str| DiscoveredPageTarget {
            target_id: format!("T{}", seq),
            opener_id: Some("T0".to_string()),
            url: url.to_string(),
            title: title.to_string(),
            created_seq: seq,
        };
        let popups = vec![
            mk_popup(1, "Seat map", "https://example.com/seats"),
            mk_popup(2, "Invoice", "https://example.com/inv"),
            mk_popup(3, "", "https://example.com/raw"),
            mk_popup(4, "Overflow", "https://example.com/extra"),
        ];
        let popup_line =
            BrowserManager::format_tab_status_line(1, 0, &popups).expect("popup status line");
        assert!(popup_line.contains("new popup from tab 0:"));
        assert!(popup_line.contains("\"Seat map\" (https://example.com/seats)"));
        assert!(popup_line.contains("(+1 more)"));
        assert!(!popup_line.contains("Overflow"));
        assert!(!popup_line.contains("save RAM"));
    }

    #[test]
    fn same_origin_iframe_authorization_and_sandbox_attribute_fail_closed() {
        let top = FrameOriginInfo {
            frame_id: "TOP".to_string(),
            url: "http://127.0.0.1:4100/app".to_string(),
            origin: "http://127.0.0.1:4100".to_string(),
            is_top: true,
        };
        let same = FrameOriginInfo {
            frame_id: "SAME".to_string(),
            url: "http://127.0.0.1:4100/inner".to_string(),
            origin: "http://127.0.0.1:4100".to_string(),
            is_top: false,
        };
        let cross_port = FrameOriginInfo {
            frame_id: "CROSS".to_string(),
            url: "http://127.0.0.1:4101/xorigin".to_string(),
            origin: "http://127.0.0.1:4101".to_string(),
            is_top: false,
        };
        let opaque = FrameOriginInfo {
            frame_id: "OPAQUE".to_string(),
            url: "http://127.0.0.1:4100/sandbox".to_string(),
            origin: "null".to_string(),
            is_top: false,
        };
        let data_frame = FrameOriginInfo {
            frame_id: "DATA".to_string(),
            url: "data:text/html,<button>Hi</button>".to_string(),
            origin: "null".to_string(),
            is_top: false,
        };

        assert!(is_same_origin_http_iframe(&top, &same));
        assert!(!is_same_origin_http_iframe(&top, &cross_port));
        assert!(!is_same_origin_http_iframe(&top, &opaque));
        assert!(!is_same_origin_http_iframe(&top, &data_frame));

        // Defense-in-depth HTML sandbox attribute check via DOM.describeNode.
        assert!(!iframe_describe_is_sandboxed_opaque(&json!({
            "node": { "attributes": ["id", "f1", "src", "/inner"] }
        })));
        assert!(iframe_describe_is_sandboxed_opaque(&json!({
            "node": { "attributes": ["id", "sf1", "sandbox", "", "src", "/s"] }
        })));
        assert!(iframe_describe_is_sandboxed_opaque(&json!({
            "node": { "attributes": ["id", "sf2", "sandbox", "allow-scripts allow-forms"] }
        })));
        assert!(!iframe_describe_is_sandboxed_opaque(&json!({
            "node": { "attributes": ["id", "sf3", "sandbox", "allow-scripts ALLOW-SAME-ORIGIN"] }
        })));
    }

    #[cfg(unix)]
    fn make_unix_pipe_files() -> (std::fs::File, std::fs::File) {
        use std::os::unix::io::FromRawFd;
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-element array passed to POSIX `pipe`.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: `pipe()` succeeded and returned two distinct owned descriptors.
        let r = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        // SAFETY: `fds[1]` is the distinct write end owned by this caller.
        let w = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        (r, w)
    }

    #[cfg(unix)]
    #[test]
    fn mock_cdp_subtree_snapshot_and_same_origin_iframe_actions_with_cross_origin_isolation() {
        let (cli_read, srv_write) = make_unix_pipe_files();
        let (srv_read, cli_write) = make_unix_pipe_files();
        let detached_panel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let detached_srv = std::sync::Arc::clone(&detached_panel);

        let srv = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut r = srv_read;
            let mut w = srv_write;
            let mut acc: Vec<u8> = Vec::new();
            let mut buf = [0u8; 4096];
            let mut ax_requested_frames: Vec<Option<String>> = Vec::new();
            let mut resolved_bids: Vec<i64> = Vec::new();

            loop {
                while let Some(pos) = acc.iter().position(|&b| b == 0) {
                    let frame = acc.drain(..pos).collect::<Vec<u8>>();
                    acc.remove(0);
                    let req: Value = serde_json::from_slice(&frame).expect("valid cdp json");
                    let id = req["id"].as_u64().expect("id");
                    let method = req["method"].as_str().unwrap_or("");
                    let params = &req["params"];

                    let reply = match method {
                        "Page.getFrameTree" => json!({
                            "id": id,
                            "result": {
                                "frameTree": {
                                    "frame": {
                                        "id": "F_TOP",
                                        "url": "http://127.0.0.1:4100/",
                                        "securityOrigin": "http://127.0.0.1:4100"
                                    },
                                    "childFrames": [
                                        {
                                            "frame": {
                                                "id": "F_SAME",
                                                "url": "http://127.0.0.1:4100/inner",
                                                "securityOrigin": "http://127.0.0.1:4100"
                                            }
                                        },
                                        {
                                            "frame": {
                                                "id": "F_SANDBOX",
                                                "url": "http://127.0.0.1:4100/sandbox",
                                                "securityOrigin": "http://127.0.0.1:4100"
                                            }
                                        },
                                        {
                                            "frame": {
                                                "id": "F_CROSS",
                                                "url": "http://127.0.0.1:4101/xorigin",
                                                "securityOrigin": "http://127.0.0.1:4101"
                                            },
                                            "childFrames": [
                                                {
                                                    "frame": {
                                                        "id": "F_CROSS_NESTED",
                                                        "url": "http://127.0.0.1:4100/sneaky",
                                                        "securityOrigin": "http://127.0.0.1:4100"
                                                    }
                                                }
                                            ]
                                        }
                                    ]
                                }
                            }
                        }),
                        "Page.createIsolatedWorld" => json!({
                            "id": id,
                            "result": { "executionContextId": 10 }
                        }),
                        "Runtime.evaluate" => json!({
                            "id": id,
                            "result": {
                                "result": {
                                    "type": "object",
                                    "value": {
                                        "href": "http://127.0.0.1:4100/",
                                        "title": "Iframe Host",
                                        "readyState": "complete"
                                    }
                                }
                            }
                        }),
                        "DOM.getFrameOwner" => {
                            let bid = match params["frameId"].as_str().unwrap_or("") {
                                "F_SAME" => 200,
                                "F_SANDBOX" => 300,
                                "F_CROSS" => 400,
                                _ => 0,
                            };
                            json!({ "id": id, "result": { "backendNodeId": bid } })
                        }
                        "DOM.describeNode" => {
                            let bid = params["backendNodeId"].as_i64().unwrap_or(0);
                            if bid == 300 {
                                json!({
                                    "id": id,
                                    "result": {
                                        "node": { "attributes": ["id", "sf", "sandbox", "allow-scripts"] }
                                    }
                                })
                            } else {
                                json!({
                                    "id": id,
                                    "result": {
                                        "node": { "attributes": ["id", "same-f", "src", "/inner"] }
                                    }
                                })
                            }
                        }
                        "Accessibility.getFullAXTree" => {
                            let fid = params["frameId"].as_str().map(ToString::to_string);
                            ax_requested_frames.push(fid.clone());
                            if fid.as_deref() == Some("F_SAME") {
                                json!({
                                    "id": id,
                                    "result": {
                                        "nodes": [
                                            {
                                                "nodeId": "1",
                                                "ignored": false,
                                                "role": {"value": "RootWebArea"},
                                                "name": {"value": "Inner"},
                                                "childIds": ["2", "3"]
                                            },
                                            {
                                                "nodeId": "2",
                                                "backendDOMNodeId": 201,
                                                "ignored": false,
                                                "role": {"value": "textbox"},
                                                "name": {"value": "Inner Token"},
                                                "childIds": []
                                            },
                                            {
                                                "nodeId": "3",
                                                "backendDOMNodeId": 202,
                                                "ignored": false,
                                                "role": {"value": "button"},
                                                "name": {"value": "Inner Submit"},
                                                "childIds": []
                                            }
                                        ]
                                    }
                                })
                            } else {
                                let mut root_kids = vec!["same_f", "sandbox_f", "cross_f"];
                                if !detached_srv.load(std::sync::atomic::Ordering::SeqCst) {
                                    root_kids.insert(0, "panel");
                                }
                                let mut top_nodes = vec![
                                    json!({
                                        "nodeId": "0",
                                        "ignored": false,
                                        "role": {"value": "RootWebArea"},
                                        "name": {"value": "Iframe Host"},
                                        "childIds": root_kids
                                    }),
                                    json!({
                                        "nodeId": "same_f",
                                        "backendDOMNodeId": 200,
                                        "ignored": false,
                                        "role": {"value": "Iframe"},
                                        "name": {"value": "Same Frame"},
                                        "properties": [{"name": "focusable", "value": {"value": true}}],
                                        "childIds": []
                                    }),
                                    json!({
                                        "nodeId": "sandbox_f",
                                        "backendDOMNodeId": 300,
                                        "ignored": false,
                                        "role": {"value": "Iframe"},
                                        "name": {"value": "Sandbox Frame"},
                                        "properties": [{"name": "focusable", "value": {"value": true}}],
                                        "childIds": []
                                    }),
                                    json!({
                                        "nodeId": "cross_f",
                                        "backendDOMNodeId": 400,
                                        "ignored": false,
                                        "role": {"value": "Iframe"},
                                        "name": {"value": "Cross Frame"},
                                        "properties": [{"name": "focusable", "value": {"value": true}}],
                                        "childIds": []
                                    }),
                                ];
                                if !detached_srv.load(std::sync::atomic::Ordering::SeqCst) {
                                    top_nodes.push(json!({
                                        "nodeId": "panel",
                                        "backendDOMNodeId": 100,
                                        "ignored": false,
                                        "role": {"value": "region"},
                                        "name": {"value": "Host Panel"},
                                        "childIds": ["host_btn"]
                                    }));
                                    top_nodes.push(json!({
                                        "nodeId": "host_btn",
                                        "backendDOMNodeId": 101,
                                        "ignored": false,
                                        "role": {"value": "button"},
                                        "name": {"value": "Host Save"},
                                        "childIds": []
                                    }));
                                }
                                json!({ "id": id, "result": { "nodes": top_nodes } })
                            }
                        }
                        "DOM.resolveNode" => {
                            let bid = params["backendNodeId"].as_i64().unwrap_or(0);
                            resolved_bids.push(bid);
                            if bid == 100 && detached_srv.load(std::sync::atomic::Ordering::SeqCst)
                            {
                                json!({
                                    "id": id,
                                    "error": { "code": -32000, "message": "No node with given id found" }
                                })
                            } else {
                                json!({
                                    "id": id,
                                    "result": { "object": { "objectId": format!("obj-{}", bid) } }
                                })
                            }
                        }
                        "Runtime.callFunctionOn" => {
                            let decl = params["functionDeclaration"].as_str().unwrap_or("");
                            if decl.contains("isConnected") {
                                json!({ "id": id, "result": { "result": { "value": true } } })
                            } else {
                                json!({
                                    "id": id,
                                    "result": { "result": { "value": { "blocked": null } } }
                                })
                            }
                        }
                        _ => json!({ "id": id, "result": {} }),
                    };
                    let mut bytes = serde_json::to_vec(&reply).expect("encode");
                    bytes.push(0);
                    let _ = w.write_all(&bytes);
                    let _ = w.flush();
                }
                match r.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => acc.extend_from_slice(&buf[..n]),
                }
            }
            (ax_requested_frames, resolved_bids)
        });

        let cdp = CdpPipeClient::from_pipe_files_for_test(cli_read, cli_write);
        let base = std::env::temp_dir().join(format!("sessfork_p2_mock_{}", std::process::id()));
        let mut mgr = BrowserManager::new(BrowserConfig {
            moli_bin: None,
            cdp_url: None,
            initial_storage_state: None,
            output_dir: base.join("out"),
            profiles_dir: base.join("profiles"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: vec![],
            max_upload_bytes: 1024 * 1024,
            enable_layout: false,
            default_compact: false,
            default_diff: false,
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: false,
            handoff_timeout: Duration::from_secs(60),
            trace_ring_steps: DEFAULT_TRACE_RING_STEPS,
            toolset: ToolsetMode::Full,
        });
        mgr.cdp = Some(cdp);
        mgr.tabs.push(TabState {
            trace_tab: TraceTab::default(),
            target_id: "T1".to_string(),
            session_id: "S1".to_string(),
            context_name: "default".to_string(),
            url: "http://127.0.0.1:4100/".to_string(),
            title: "Iframe Host".to_string(),
            init_script_id: None,
            installed_init_origin: None,
            ref_map: HashMap::new(),
            scope_ref_map: HashMap::new(),
            ref_frame_map: HashMap::new(),
            ref_top_nav_seq: 0,
            has_child_frames: false,
            selector_ref_map: HashMap::new(),
            ref_registry: RefRegistry::new(),
            last_snapshot: None,
            last_subtree_snapshot: None,
            ax_cache: None,
            ax_dirty_without_events: false,
            fresh_meta: None,
            webmcp_error: None,
            staged_uploads: Vec::new(),
            last_hinted_host: None,
            pending_combobox_mismatch: None,
            consecutive_no_op: None,
            last_observed_popup_seq: 0,
            last_layout_blind_recorded_nav: None,
        });

        // 1. Full snapshot traverses same-origin iframe, isolates cross-origin + sandboxed iframes.
        let full = mgr
            .tool_snapshot(32_000, Some(false), Some(false), Some(false), Some(true))
            .expect("full snapshot");
        assert!(full.contains("region \"Host Panel\" [ref=c1]"));
        assert!(full.contains("button \"Host Save\" [ref=e1]"));
        assert!(full.contains("Iframe \"Same Frame\" [ref=c2]"));
        assert!(full.contains("textbox \"Inner Token\" [ref=e2]"));
        assert!(full.contains("button \"Inner Submit\" [ref=e3]"));
        assert!(
            full.contains("Iframe \"Sandbox Frame\" [isolated: opaque/sandboxed; not traversed]")
        );
        assert!(full.contains(
            "Iframe \"Cross Frame\" [isolated: cross-origin http://127.0.0.1:4101; not traversed]"
        ));
        assert!(full.contains("- Iframes: 1 same-origin traversed, 2 isolated"));

        // 2. Subtree snapshot on container ref c1 returns ONLY Host Panel while preserving e2/e3 in tab.ref_map.
        let panel_sub = mgr
            .tool_snapshot_with_ref(
                32_000,
                Some(false),
                Some(false),
                Some(false),
                Some(true),
                Some("c1"),
            )
            .expect("panel subtree");
        assert!(panel_sub.contains("- Scoped Subtree: region \"Host Panel\""));
        assert!(panel_sub.contains("button \"Host Save\" [ref=e1]"));
        assert!(!panel_sub.contains("Inner Submit"));
        assert_eq!(mgr.tabs[0].ref_map.get("e3"), Some(&202));

        // 3. Subtree snapshot on same-origin iframe ref c2 scopes strictly to same-origin iframe contents.
        let iframe_sub = mgr
            .tool_snapshot_with_ref(
                32_000,
                Some(false),
                Some(false),
                Some(false),
                Some(true),
                Some("c2"),
            )
            .expect("iframe subtree");
        assert!(iframe_sub.contains("textbox \"Inner Token\" [ref=e2]"));
        assert!(iframe_sub.contains("button \"Inner Submit\" [ref=e3]"));
        assert!(!iframe_sub.contains("Host Save"));

        // 4. Interaction tools work directly on same-origin iframe refs (e2, e3).
        let type_out = mgr
            .tool_type(
                Some("e2"),
                None,
                "tok-fixture-iframe-001",
                true,
                false,
                Some(false),
                Some(false),
                Some(false),
            )
            .expect("type into same-origin iframe input");
        assert!(type_out.contains("### Receipt"));
        let click_out = mgr
            .tool_click(
                Some("e3"),
                None,
                false,
                Some(false),
                Some(false),
                Some(false),
                false,
            )
            .expect("click same-origin iframe button");
        assert!(click_out.contains("### Receipt"));

        // 5. Clicking a structural container ref fails closed with actionable guidance.
        let click_container_err = mgr
            .tool_click(Some("c1"), None, false, None, None, None, false)
            .expect_err("container ref cannot be clicked");
        assert!(click_container_err.contains("structural container ref"));

        // 6. Unknown ref fails closed.
        let unknown_err = mgr
            .tool_snapshot_with_ref(32_000, None, None, None, None, Some("e999"))
            .expect_err("unknown ref must fail closed");
        assert!(unknown_err.contains("Unknown or stale snapshot ref 'e999'"));

        // 7. Detached ref fails closed cleanly.
        detached_panel.store(true, std::sync::atomic::Ordering::SeqCst);
        let detached_err = mgr
            .tool_snapshot_with_ref(32_000, None, None, None, None, Some("c1"))
            .expect_err("detached ref must fail closed");
        assert!(detached_err.contains("Stale or detached snapshot ref 'c1'"));

        drop(mgr);
        let (ax_frames, resolved_bids) = srv.join().expect("join mock server");
        assert!(ax_frames.iter().any(|f| f.as_deref() == Some("F_SAME")));
        assert!(
            !ax_frames.iter().any(|f| f.as_deref() == Some("F_CROSS")),
            "NEVER fetch AX tree of cross-origin iframe: {:?}",
            ax_frames
        );
        assert!(
            !ax_frames
                .iter()
                .any(|f| f.as_deref() == Some("F_CROSS_NESTED")),
            "NEVER descend through cross-origin iframe into nested frame: {:?}",
            ax_frames
        );
        assert!(
            !ax_frames.iter().any(|f| f.as_deref() == Some("F_SANDBOX")),
            "NEVER fetch AX tree of opaque sandboxed iframe: {:?}",
            ax_frames
        );
        assert!(resolved_bids.contains(&201));
        assert!(resolved_bids.contains(&202));
    }

    #[cfg(unix)]
    #[test]
    fn frame_aware_batch_and_fill_form_isolate_distinct_js_worlds() {
        let (cli_read, srv_write) = make_unix_pipe_files();
        let (srv_read, cli_write) = make_unix_pipe_files();
        let srv = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut r = srv_read;
            let mut w = srv_write;
            let mut acc: Vec<u8> = Vec::new();
            let mut buf = [0u8; 4096];
            let mut call_arg_oid_groups: Vec<Vec<String>> = Vec::new();
            loop {
                while let Some(pos) = acc.iter().position(|&b| b == 0) {
                    let frame = acc.drain(..pos).collect::<Vec<u8>>();
                    acc.remove(0);
                    let req: Value = serde_json::from_slice(&frame).expect("cdp req");
                    let id = req["id"].as_u64().expect("id");
                    let method = req["method"].as_str().unwrap_or("");
                    let reply = match method {
                        "DOM.resolveNode" => {
                            let bid = req["params"]["backendNodeId"].as_i64().unwrap_or(0);
                            json!({ "id": id, "result": { "object": { "objectId": format!("oid-{}", bid) } } })
                        }
                        "Runtime.callFunctionOn" => {
                            let oids: Vec<String> = req["params"]["arguments"]
                                .as_array()
                                .into_iter()
                                .flatten()
                                .filter_map(|a| a.get("objectId").and_then(Value::as_str))
                                .map(ToString::to_string)
                                .collect();
                            call_arg_oid_groups.push(oids);
                            let n = req["params"]["arguments"][0]["value"]["items"]
                                .as_array()
                                .map_or(0, Vec::len);
                            let res: Vec<Value> = (0..n)
                                .map(|_| json!({ "ok": true, "verified": true, "retried": false, "actualLen": 4, "mode": "text" }))
                                .collect();
                            json!({
                                "id": id,
                                "result": { "result": { "value": { "results": res, "postCheck": { "invalidFields": [], "visibleErrors": [] } } } }
                            })
                        }
                        _ => json!({ "id": id, "result": {} }),
                    };
                    let mut bytes = serde_json::to_vec(&reply).expect("encode");
                    bytes.push(0);
                    let _ = w.write_all(&bytes);
                    let _ = w.flush();
                }
                match r.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => acc.extend_from_slice(&buf[..n]),
                }
            }
            call_arg_oid_groups
        });

        let cdp = CdpPipeClient::from_pipe_files_for_test(cli_read, cli_write);
        let base = std::env::temp_dir().join(format!("sessfork_p2_world_{}", std::process::id()));
        let mut mgr = BrowserManager::new(BrowserConfig {
            moli_bin: None,
            cdp_url: None,
            initial_storage_state: None,
            output_dir: base.join("out"),
            profiles_dir: base.join("profiles"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: vec![],
            max_upload_bytes: 1024 * 1024,
            enable_layout: false,
            default_compact: true,
            default_diff: true,
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: false,
            handoff_timeout: Duration::from_secs(60),
            trace_ring_steps: DEFAULT_TRACE_RING_STEPS,
            toolset: ToolsetMode::Full,
        });
        mgr.cdp = Some(cdp);

        let mut ref_map = HashMap::new();
        ref_map.insert("e1".to_string(), 101); // top frame
        ref_map.insert("e2".to_string(), 201); // F_SAME
        ref_map.insert("e3".to_string(), 202); // F_SAME
        let mut ref_frame_map = HashMap::new();
        ref_frame_map.insert("e2".to_string(), "F_SAME".to_string());
        ref_frame_map.insert("e3".to_string(), "F_SAME".to_string());

        mgr.tabs.push(TabState {
            trace_tab: TraceTab::default(),
            target_id: "T1".to_string(),
            session_id: "S1".to_string(),
            context_name: "default".to_string(),
            url: "http://127.0.0.1:4100/".to_string(),
            title: "Form".to_string(),
            init_script_id: None,
            installed_init_origin: None,
            ref_map,
            scope_ref_map: HashMap::new(),
            ref_frame_map,
            ref_top_nav_seq: 0,
            has_child_frames: true,
            selector_ref_map: HashMap::new(),
            ref_registry: RefRegistry::new(),
            last_snapshot: None,
            last_subtree_snapshot: None,
            ax_cache: None,
            ax_dirty_without_events: false,
            fresh_meta: None,
            webmcp_error: None,
            staged_uploads: Vec::new(),
            last_hinted_host: None,
            pending_combobox_mismatch: None,
            consecutive_no_op: None,
            last_observed_popup_seq: 0,
            last_layout_blind_recorded_nav: None,
        });

        // 1. Batch fusion breaks cleanly between top-frame e1 and child-frame e2, while fusing e2+e3 inside F_SAME.
        let mk_type = |r: &str| BatchStep::Type {
            target: BatchTarget {
                ref_id: Some(r.to_string()),
                selector: None,
                role: None,
                text: None,
                nth: 0,
            },
            text: "val".to_string(),
            clear: true,
            submit: false,
            allow_navigation: false,
        };
        let steps = vec![mk_type("e1"), mk_type("e2"), mk_type("e3")];
        assert_eq!(mgr.compute_fusable_batch_end(&steps, 0), 1);
        assert_eq!(mgr.compute_fusable_batch_end(&steps, 1), 3);

        // 2. tool_fill_form splits e1 (top) and [e2, e3] (F_SAME) into 2 separate Runtime.callFunctionOn batches.
        let fields = parse_form_fill_fields(&json!([
            { "ref": "e1", "value": "host-val" },
            { "ref": "e2", "value": "inner-a" },
            { "ref": "e3", "value": "inner-b" }
        ]))
        .expect("parse fields");
        let receipt = mgr
            .tool_fill_form(&fields, &[], false, false)
            .expect("fill form across host + same-origin iframe");
        assert!(receipt.contains("3/3"));

        drop(mgr);
        let oid_groups = srv.join().expect("join mock server");
        assert_eq!(
            oid_groups,
            vec![
                vec!["oid-101".to_string()],
                vec!["oid-201".to_string(), "oid-202".to_string()],
            ]
        );
    }

    #[test]
    fn loop_guard_and_compact_api_receipt_respect_layout_mode() {
        let with_layout = BrowserManager::format_loop_guard_suffix_for_mode(2, true);
        assert!(with_layout.contains("LOOP_GUARD:"));
        assert!(with_layout.contains("trusted=true"));

        let zero_layout = BrowserManager::format_loop_guard_suffix_for_mode(2, false);
        assert!(zero_layout.contains("LOOP_GUARD:"));
        assert!(
            !zero_layout.contains("trusted=true"),
            "zero-layout loop guard must not suggest trusted=true: {}",
            zero_layout
        );
        assert!(zero_layout.contains("browser_network"));

        let mk_entry = |seq: u64, method: &str, url: &str, status: Option<u16>, failed: bool| {
            crate::network::NetworkEntry {
                seq,
                request_id: std::sync::Arc::from(format!("req-{}", seq)),
                method: method.to_string(),
                url: url.to_string(),
                resource_type: "Fetch".to_string(),
                status,
                mime_type: "application/json".to_string(),
                failed,
                error_text: None,
                encoded_data_length: status.map(|_| 42),
                redirected_write: None,
                finished: status.is_some(),
                request_had_auth: false,
                request_auth_header_names: Vec::new(),
                request_auth_scheme: None,
                request_custom_header_names: Vec::new(),
                request_content_type: None,
                safe_response_headers: Vec::new(),
            }
        };
        let e1 = mk_entry(
            10,
            "POST",
            "https://example.com/api/submit",
            Some(200),
            false,
        );
        let e2 = mk_entry(11, "POST", "https://example.com/api/audit", None, false);
        let e3 = mk_entry(12, "DELETE", "https://example.com/api/draft", None, true);
        let mut headers_only = e1.clone();
        headers_only.finished = false;
        let http_error = mk_entry(15, "POST", "https://example.com/status", Some(500), false);
        assert_eq!(BrowserManager::write_status(&[&e1], false), "WRITE_UNCONFIRMED");
        assert_eq!(BrowserManager::write_status(&[&e1], true), "UI_CHANGED");
        assert_eq!(BrowserManager::write_status(&[&headers_only], true), "PENDING_NETWORK");
        assert_eq!(BrowserManager::write_status(&[&http_error], true), "WRITE_FAILED");
        assert_eq!(BrowserManager::write_status(&[&e3], true), "WRITE_UNCONFIRMED");
        assert_eq!(BrowserManager::write_status(&[&e3, &http_error], false), "WRITE_UNCONFIRMED");
        let mut confirmation = http_error.clone();
        confirmation.remember_write_redirect(Some(303));
        confirmation.method = "GET".into();
        assert_eq!(BrowserManager::write_status(&[&confirmation], false), "WRITE_UNCONFIRMED");
        for mixed in [[&e2, &e3], [&e1, &http_error], [&http_error, &e1], [&e3, &e1]] {
            for changed in [true, false] {
                assert_eq!(BrowserManager::write_status(&mixed, changed), "WRITE_UNCONFIRMED");
            }
        }
        let refs = vec![&e1, &e2, &e3];
        let summary = BrowserManager::format_compact_api_list(&refs, 2);
        assert!(summary.contains("POST https://example.com/api/submit -> 200 [r10]"));
        assert!(summary.contains("POST https://example.com/api/audit -> inflight [r11]"));
        assert!(summary.contains("+1 more"));
        assert!(e3
            .format_compact_trigger_summary()
            .contains("DELETE https://example.com/api/draft -> FAILED [r12]"));

        // Background GET polling must never count as write progress (keeps NO_OP / LOOP_GUARD intact).
        let poll = mk_entry(13, "GET", "https://example.com/api/poll", None, false);
        assert!(!poll.is_write_method());
        assert!(BrowserManager::entry_still_inflight(&poll));
        assert!(e1.is_write_method() && !BrowserManager::entry_still_inflight(&e1));
        assert!(!BrowserManager::entry_still_inflight(&e3));

        // Aborted / 404 static assets stay in the lowest eviction tier; failed API calls are kept.
        let mut aborted_img = mk_entry(14, "GET", "https://cdn.example.com/a.png", None, true);
        aborted_img.resource_type = "Image".to_string();
        assert_eq!(aborted_img.eviction_priority(false), 0);
        let mut img_404 = mk_entry(15, "GET", "https://cdn.example.com/b.png", Some(404), false);
        img_404.resource_type = "Image".to_string();
        assert_eq!(img_404.eviction_priority(false), 0);
        let mut xhr_fail = mk_entry(16, "GET", "https://example.com/api/x", None, true);
        xhr_fail.resource_type = "XHR".to_string();
        assert_eq!(xhr_fail.eviction_priority(false), 2);
        assert_eq!(poll.eviction_priority(false), 1);
        assert_eq!(aborted_img.eviction_priority(true), 2);
    }

    #[test]
    fn tab_id_scoped_activation_restore_and_open_tabs_format() {
        let mut mgr = BrowserManager::new(BrowserConfig {
            moli_bin: Some(PathBuf::from("moli")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: std::env::temp_dir(),
            profiles_dir: std::env::temp_dir().join("sessfork_test_profiles_tab_scope"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: Vec::new(),
            max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
            enable_layout: false,
            default_compact: false,
            default_diff: false,
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: false,
            handoff_timeout: Duration::from_secs(600),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
            toolset: ToolsetMode::Full,
        });

        let mk_tab = |tid: &str, sid: &str, url: &str, title: &str| TabState {
            trace_tab: TraceTab::default(),
            target_id: tid.to_string(),
            session_id: sid.to_string(),
            context_name: "default".to_string(),
            url: url.to_string(),
            title: title.to_string(),
            init_script_id: None,
            installed_init_origin: None,
            ref_map: HashMap::new(),
            scope_ref_map: HashMap::new(),
            ref_frame_map: HashMap::new(),
            ref_top_nav_seq: 0,
            has_child_frames: false,
            selector_ref_map: HashMap::new(),
            ref_registry: RefRegistry::default(),
            last_snapshot: None,
            last_subtree_snapshot: None,
            ax_cache: None,
            ax_dirty_without_events: false,
            fresh_meta: None,
            webmcp_error: None,
            staged_uploads: Vec::new(),
            last_hinted_host: None,
            pending_combobox_mismatch: None,
            consecutive_no_op: None,
            last_observed_popup_seq: 0,
            last_layout_blind_recorded_nav: None,
        };

        mgr.tabs.push(mk_tab("TGT_A", "SID_A", "https://a.example/", "Site A"));
        mgr.tabs.push(mk_tab("TGT_B", "SID_B", "https://b.example/", "Site B"));
        mgr.current_tab = 1;

        let open_list = mgr.format_open_tabs();
        assert!(open_list.contains("- 0: [Site A](https://a.example/) [tabId=TGT_A]"));
        assert!(open_list.contains("- 1: (current) [Site B](https://b.example/) [tabId=TGT_B]"));
        mgr.tabs[0].title.clear();
        assert!(mgr.format_open_tabs().contains("[(untitled)](https://a.example/)"));

        // A stale ID cannot trigger a respawn or redirect the operation to the default tab.
        let stale = mgr.activate_tab_by_id_scoped("TGT_A").unwrap_err();
        assert!(stale.contains("Tab connection lost"));
        assert_eq!(mgr.current_tab, 1);
        assert!(!mgr.scoped_tab_active);

        // Simulate losing the connection after selecting TGT_A, before dispatch.
        let prev = mgr.activate_tab_scoped(0);
        assert_eq!(prev.as_deref(), Some("TGT_B"));
        assert_eq!(mgr.current_tab, 0);
        assert_eq!(mgr.current_session_id().as_deref(), Ok("SID_A"));
        assert_eq!(mgr.ensure_started(), Err(stale));

        // Even if tab 0 shifts after inserting before TGT_B, restore follows target_id.
        mgr.tabs.insert(
            0,
            mk_tab("TGT_PRE", "SID_PRE", "https://pre.example/", "Pre"),
        );
        mgr.restore_tab_after_scoped(prev);
        assert!(!mgr.scoped_tab_active);
        assert_eq!(mgr.current_tab, 2);
        assert_eq!(mgr.current_session_id().as_deref(), Ok("SID_B"));

        // Negative control: unknown tabId fails closed without mutating current_tab.
        let err = mgr
            .activate_tab_by_id_scoped("TGT_GONE")
            .expect_err("unknown tabId must fail closed");
        assert!(err.contains("Unknown tabId 'TGT_GONE'"));
        assert_eq!(mgr.current_tab, 2);

        // Action index resolution: by tabId, by index, consistent pair, conflicting pair, missing.
        assert_eq!(
            mgr.resolve_tab_index_for_action("select", None, Some("TGT_A"), false),
            Ok(1)
        );
        assert_eq!(
            mgr.resolve_tab_index_for_action("select", Some(1), Some("TGT_A"), false),
            Ok(1)
        );
        let conflict = mgr
            .resolve_tab_index_for_action("select", Some(0), Some("TGT_A"), false)
            .expect_err("conflicting tabId and index must error");
        assert!(conflict.contains("Conflicting"));
        let missing_select = mgr
            .resolve_tab_index_for_action("select", None, None, false)
            .expect_err("select without tabId or index must error");
        assert!(missing_select.contains("requires 'tabId' or 'index'"));
        assert_eq!(
            mgr.resolve_tab_index_for_action("close", None, None, true),
            Ok(2)
        );
        assert!(mgr
            .resolve_tab_index_for_action("close", None, Some("TGT_GONE"), true)
            .is_err());

        // Normal navigation can reuse a remembered profile tab. A new tab needs
        // a fresh CDP target and must fail here rather than returning the old index.
        mgr.tabs[1].context_name = "profile:demo".to_string();
        let profile = LoadedProfile {
            config: serde_json::from_value(json!({"name":"demo"})).unwrap(),
            proxy: None,
            state_path: PathBuf::new(),
        };
        assert_eq!(mgr.navigation_profile_tab(&profile, false), Ok(1));
        assert!(mgr.navigation_profile_tab(&profile, true).is_err());
        assert_eq!(mgr.tabs[1].url, "https://a.example/");
        assert_eq!(mgr.current_tab, 2);

        mgr.tabs[2].context_name = "isolated-B".to_string();
        let opts = NavigateCallOptions { new_tab: true, ..Default::default() };
        let err = mgr.tool_navigate_with_options("about:blank", &opts).unwrap_err();
        assert!(err.contains("Tab connection lost"));
        assert_eq!(mgr.current_session_id().as_deref(), Ok("SID_B"));
    }

    #[test]
    fn zero_layout_virtual_list_probe_parsing_and_header_insertion() {
        assert_eq!(
            BrowserManager::parse_virtual_list_blind_probe(&json!({ "blind": false, "reason": "" })),
            None
        );
        assert_eq!(
            BrowserManager::parse_virtual_list_blind_probe(&json!({
                "blind": true,
                "reason": "timeline/virtual-list skeleton rendered 0 items"
            })),
            Some("timeline/virtual-list skeleton rendered 0 items".to_string())
        );

        let hint1 = BrowserManager::format_zero_layout_virtual_list_hint(
            "timeline/virtual-list skeleton rendered 0 items",
            false,
        );
        assert!(hint1.starts_with("- Layout Hint: WARN:"));
        assert!(hint1.contains("sessfork-browser"));
        assert!(hint1.contains("--layout"));
        assert!(!hint1.contains("needsLayout=true"));

        let hint2 = BrowserManager::format_zero_layout_virtual_list_hint(
            "virtualized list container rendered 0 items",
            true,
        );
        assert!(hint2.contains("needsLayout=true"));

        let mut page =
            "### Page\n- Page URL: https://x.com/wasabi1029\n- Page Title: X\n\n### Snapshot\n```yaml\n- heading \"X\"\n```\n"
                .to_string();
        BrowserManager::insert_header_lines(&mut page, &hint1);
        assert!(page.contains("- Page Title: X\n- Layout Hint: WARN:"));
        assert!(page.contains("\n\n### Snapshot\n"));
    }

    #[test]
    fn upload_transport_closed_annotation_only_triggers_for_large_files_on_moli() {
        let base = "CDP transport is closed (moli exited with code 0)".to_string();
        // Positive: managed Moli + >=16 MiB file + CDP transport closed adds actionable hint.
        let large_moli =
            BrowserManager::annotate_upload_transport_error(base.clone(), 16 * 1024 * 1024, true);
        assert!(large_moli.starts_with(&base));
        assert!(large_moli.contains(">=16 MiB"));
        assert!(large_moli.contains("sessfork-browser"));

        // Negative controls: <16 MiB, external Chromium (--cdp-url), or unrelated errors stay unchanged.
        assert_eq!(
            BrowserManager::annotate_upload_transport_error(
                base.clone(),
                16 * 1024 * 1024 - 1,
                true
            ),
            base
        );
        assert_eq!(
            BrowserManager::annotate_upload_transport_error(base.clone(), 50 * 1024 * 1024, false),
            base
        );
        let other = "CDP DOM.setFileInputFiles error: Node not found".to_string();
        assert_eq!(
            BrowserManager::annotate_upload_transport_error(other.clone(), 50 * 1024 * 1024, true),
            other
        );
    }
}
