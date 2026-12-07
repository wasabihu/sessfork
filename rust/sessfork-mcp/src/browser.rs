use crate::ax::{
    compute_snapshot_diff, find_in_ax_tree, format_ax_tree_with_options, format_snapshot_diff,
    resolve_ax_target_backend_id, AxFindQuery, AxSnapshot, RefRegistry, SnapshotEntry,
    SnapshotOptions,
};
use crate::cdp::{CdpPipeClient, WebMcpInvokeWait, WebMcpResponseWait};
use crate::downloads::{ensure_downloads_incoming_dir, finalize_incoming_download};
use crate::forms::{
    build_find_control_by_label_expression, build_inspect_forms_expression,
    build_post_fill_check_expression, build_submit_form_expression, contains_dangerous_html,
    extract_json_pointer, extract_markdown_section, format_fill_receipt,
    format_fill_receipt_with_uploads, format_inspect_forms_response, parse_form_fill_fields,
    parse_handoff_uploads, single_field_fill_function_decl, unique_selector_for_object_js,
    FormFieldMode, FormFillField, HandoffUploadSpec, ResolvedFormField,
};
use crate::handoff::{
    collect_handoff_state, find_headed_browser_binary, launch_handoff_window, parse_allow_domains,
    raw_cdp_cookie_unfiltered, sanitize_reason, sanitize_url_for_receipt,
    validate_http_handoff_url, ActiveHandoff, HandoffLaunchRequest, HANDOFF_START_COOLDOWN,
};
use crate::markdown::{
    build_markdown_extract_expression, format_markdown_response, truncate_chars,
};
use crate::native_host::{
    default_home_dir, host_matches_domain, load_existing_state_strict, origin_host,
    save_state_and_mirror, StateLockGuard,
};
use crate::network::{
    detect_login_wall, format_batch_failure, format_shape_lines, infer_json_shape,
    is_obviously_binary_mime, is_static_resource, parse_network_handle_seq, redact_text,
    ShapeOptions, MAX_NETWORK_BODY_BYTES, MAX_NETWORK_TOTAL_BUFFER_BYTES,
};
use crate::profile::{
    load_named_profile, profile_hot_reload_mirror_path, GeoCoords, LoadedProfile,
};
use crate::proxy::{extract_country_from_preflight_body, ProxySpec, DEFAULT_PROXY_PROBE_TIMEOUT};
use crate::storage::{
    build_local_storage_init_script, build_single_origin_local_storage_sync_script,
    cookies_to_cdp_params, file_mtime_fingerprint, load_storage_state_file, normalize_origin,
    read_form_value_file, validate_allowed_path, validate_upload_path, OriginState, StorageState,
};
use crate::table::{build_extract_table_expression, format_extract_table_response};
use crate::webmcp::{format_invocation_outcome, format_tool_catalog, select_tool, FrameOriginInfo};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

const DEFAULT_CDP_TIMEOUT: Duration = Duration::from_secs(20);
const DEFAULT_LOAD_TIMEOUT: Duration = Duration::from_secs(15);
const SPA_HYDRATION_SETTLE_TIMEOUT: Duration = Duration::from_millis(2500);
const NO_OP_RECHECK_DELAY: Duration = Duration::from_millis(150);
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
            timeout_ms: 20_000,
            wait_for_text: None,
            wait_for_text_gone: None,
            wait_for_any_text: Vec::new(),
            wait_timeout_secs: 10.0,
            extract: NavigateExtractMode::None,
        }
    }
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

fn collect_frame_tree_node(
    node: &Value,
    is_top: bool,
    out: &mut HashMap<String, FrameOriginInfo>,
) -> Option<FrameOriginInfo> {
    let frame = node.get("frame")?;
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
    let info = FrameOriginInfo {
        frame_id: fid.clone(),
        url,
        origin,
        is_top,
    };
    out.insert(fid, info.clone());
    if let Some(children) = node.get("childFrames").and_then(|v| v.as_array()) {
        for child in children {
            let _ = collect_frame_tree_node(child, false, out);
        }
    }
    Some(info)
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

struct ContextState {
    browser_context_id: String,
    init_script_source: Option<String>,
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

struct TabState {
    target_id: String,
    session_id: String,
    context_name: String,
    url: String,
    title: String,
    init_script_id: Option<String>,
    ref_map: HashMap<String, i64>,
    selector_ref_map: HashMap<String, String>,
    ref_registry: RefRegistry,
    last_snapshot: Option<LastSnapshotState>,
    webmcp_error: Option<String>,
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
    pub idle_timeout: Option<Duration>,
    pub headed_browser: Option<PathBuf>,
    pub handoff_enabled: bool,
    pub handoff_timeout: Duration,
}

pub struct BrowserManager {
    cfg: BrowserConfig,
    cdp: Option<CdpPipeClient>,
    contexts: HashMap<String, ContextState>,
    tabs: Vec<TabState>,
    current_tab: usize,
    active_default_storage_state: Option<PathBuf>,
    default_state_fingerprint: Option<(SystemTime, u64)>,
    default_state_host_cookies: HashMap<String, usize>,
    last_activity: Option<Instant>,
    last_observed_download_seq: u64,
    active_handoff: Option<ActiveHandoff>,
    last_handoff_started: Option<Instant>,
}

impl BrowserManager {
    pub fn new(cfg: BrowserConfig) -> Self {
        let active_default_storage_state = cfg.initial_storage_state.clone();
        Self {
            cfg,
            cdp: None,
            contexts: HashMap::new(),
            tabs: Vec::new(),
            current_tab: 0,
            active_default_storage_state,
            default_state_fingerprint: None,
            default_state_host_cookies: HashMap::new(),
            last_activity: None,
            last_observed_download_seq: 0,
            active_handoff: None,
            last_handoff_started: None,
        }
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
        if self.cfg.cdp_url.is_some() {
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
        // Close managed Moli cleanly while preserving `active_default_storage_state`
        // so the next tool call transparently respawns with the active auth state.
        self.cdp.take();
        self.contexts.clear();
        self.tabs.clear();
        self.current_tab = 0;
        self.last_activity = None;
        true
    }

    fn ensure_started(&mut self) -> Result<(), String> {
        self.ensure_started_with_state_hydration(true)
    }

    fn ensure_started_with_state_hydration(
        &mut self,
        hydrate_default_state: bool,
    ) -> Result<(), String> {
        if let Some(ref cdp) = self.cdp {
            if !cdp.is_closed() {
                self.last_activity = Some(Instant::now());
                return Ok(());
            }
            // Managed child exited/crashed or external CDP closed: clear stale handles
            // before respawning while preserving `active_default_storage_state`.
            self.cdp.take();
            self.contexts.clear();
            self.tabs.clear();
            self.current_tab = 0;
            self.last_activity = None;
        }
        let client = if let Some(ref cdp_url) = self.cfg.cdp_url {
            CdpPipeClient::connect_external_cdp(cdp_url)?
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

        let init_res: Result<(), String> = (|| {
            let default_profile_loaded = if let Some(ref prof_name) = self.cfg.default_profile {
                Some(load_named_profile(&self.cfg.profiles_dir, prof_name)?)
            } else {
                None
            };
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
                        self.apply_storage_state_to_context("default", &st)?;
                    }
                }
            }
            Ok(())
        })();

        if let Err(err) = init_res {
            // Roll back partial initialization so `self.cdp` never remains wedged without a tab
            // or missing auth state on the next tool call.
            self.cdp.take();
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
        let tgt = self
            .cdp()?
            .call(
                "Target.createTarget",
                json!({ "url": "about:blank", "browserContextId": ctx_id }),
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

    fn apply_context_emulation(&self, sid: &str, env: &ContextEnv) -> Result<(), String> {
        if let Some(ref tz) = env.timezone {
            self.cdp()?.call(
                "Emulation.setTimezoneOverride",
                json!({ "timezoneId": tz }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )?;
        }
        if let Some(ref loc) = env.locale {
            self.cdp()?.call(
                "Emulation.setLocaleOverride",
                json!({ "locale": loc }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )?;
        }
        if let Some(ref lang) = env.accept_language {
            let ua = self
                .cdp()?
                .call("Browser.getVersion", json!({}), None, DEFAULT_CDP_TIMEOUT)
                .ok()
                .and_then(|v| {
                    v.get("userAgent")
                        .and_then(|u| u.as_str())
                        .map(ToString::to_string)
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Mozilla/5.0".to_string());
            self.cdp()?.call(
                "Emulation.setUserAgentOverride",
                json!({ "userAgent": ua, "acceptLanguage": lang }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )?;
        }
        if let Some(ref geo) = env.geolocation {
            self.cdp()?.call(
                "Emulation.setGeolocationOverride",
                json!({
                    "latitude": geo.latitude,
                    "longitude": geo.longitude,
                    "accuracy": geo.accuracy.unwrap_or(50.0),
                }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )?;
        }
        Ok(())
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

        let mut create_params = json!({});
        if let Some(p) = profile {
            if let Some(ref proxy) = p.proxy {
                if p.config.require_proxy {
                    proxy.probe_tcp_reachability(DEFAULT_PROXY_PROBE_TIMEOUT)?;
                }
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
        let ctx_id = res
            .get("browserContextId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                "CDP Target.createBrowserContext returned no browserContextId".to_string()
            })?
            .to_string();

        if let Some(p) = profile {
            if let Some(ref preflight_url) = p.config.preflight_url {
                if let Err(err) = self.verify_context_preflight(
                    &ctx_id,
                    preflight_url,
                    p.config.expected_country.as_deref(),
                    p.proxy.as_ref(),
                ) {
                    let _ = self.cdp().map(|c| {
                        let _ = c.call(
                            "Target.disposeBrowserContext",
                            json!({ "browserContextId": &ctx_id }),
                            None,
                            DEFAULT_CDP_TIMEOUT,
                        );
                    });
                    return Err(err);
                }
            }
        }

        if let Ok((_dl_dir, incoming_dir)) = ensure_downloads_incoming_dir(&self.cfg.output_dir) {
            let _ = self.cdp()?.call(
                "Browser.setDownloadBehavior",
                json!({
                    "behavior": "allow",
                    "browserContextId": &ctx_id,
                    "downloadPath": incoming_dir.display().to_string(),
                    "eventsEnabled": true,
                }),
                None,
                DEFAULT_CDP_TIMEOUT,
            );
        }

        let env = profile.map(ContextEnv::from_profile).unwrap_or_default();
        self.contexts.insert(
            context_name.to_string(),
            ContextState {
                browser_context_id: ctx_id.clone(),
                init_script_source: None,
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
        let tgt = self.cdp()?.call(
            "Target.createTarget",
            json!({ "url": "about:blank", "browserContextId": ctx_id }),
            None,
            DEFAULT_CDP_TIMEOUT,
        )?;
        let target_id = tgt
            .get("targetId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "CDP Target.createTarget returned no targetId".to_string())?
            .to_string();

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

        for domain in [
            "Page.enable",
            "DOM.enable",
            "Runtime.enable",
            "Accessibility.enable",
        ] {
            let _ = self
                .cdp()?
                .call(domain, json!({}), Some(&session_id), DEFAULT_CDP_TIMEOUT);
        }
        if self
            .cdp()?
            .call(
                "Network.enable",
                json!({
                    "maxTotalBufferSize": MAX_NETWORK_TOTAL_BUFFER_BYTES,
                    "maxResourceBufferSize": MAX_NETWORK_BODY_BYTES,
                }),
                Some(&session_id),
                DEFAULT_CDP_TIMEOUT,
            )
            .is_err()
        {
            let _ = self.cdp()?.call(
                "Network.enable",
                json!({}),
                Some(&session_id),
                DEFAULT_CDP_TIMEOUT,
            );
        }
        let webmcp_error = self
            .cdp()?
            .call(
                "WebMCP.enable",
                json!({}),
                Some(&session_id),
                DEFAULT_CDP_TIMEOUT,
            )
            .err();

        if let Some(ctx_env) = self.contexts.get(context_name).map(|c| c.env.clone()) {
            if let Err(err) = self.apply_context_emulation(&session_id, &ctx_env) {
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
        }

        if let Ok((_dl_dir, incoming_dir)) = ensure_downloads_incoming_dir(&self.cfg.output_dir) {
            let _ = self.cdp()?.call(
                "Page.setDownloadBehavior",
                json!({
                    "behavior": "allow",
                    "downloadPath": incoming_dir.display().to_string(),
                }),
                Some(&session_id),
                DEFAULT_CDP_TIMEOUT,
            );
        }

        let mut init_script_id = None;
        if let Some(src) = self
            .contexts
            .get(context_name)
            .and_then(|c| c.init_script_source.clone())
        {
            if let Ok(r) = self.cdp()?.call(
                "Page.addScriptToEvaluateOnNewDocument",
                json!({ "source": src, "worldName": ISOLATED_WORLD_NAME }),
                Some(&session_id),
                DEFAULT_CDP_TIMEOUT,
            ) {
                init_script_id = r
                    .get("identifier")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
            }
        }

        self.tabs.push(TabState {
            target_id,
            session_id,
            context_name: context_name.to_string(),
            url: "about:blank".to_string(),
            title: String::new(),
            init_script_id,
            ref_map: HashMap::new(),
            selector_ref_map: HashMap::new(),
            ref_registry: RefRegistry::new(),
            last_snapshot: None,
            webmcp_error,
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
                self.apply_storage_state_to_context(context_name, st)?;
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
        Ok((top, map))
    }

    fn eval_in_isolated_world_on_cdp(
        cdp: &CdpPipeClient,
        sid: &str,
        frame_id: &str,
        expression: &str,
        timeout: Duration,
    ) -> Result<Value, String> {
        if frame_id.is_empty() {
            return Err("Missing frameId for isolated world execution".to_string());
        }
        let world = cdp.call(
            "Page.createIsolatedWorld",
            json!({
                "frameId": frame_id,
                "worldName": ISOLATED_WORLD_NAME,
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
        cdp.call(
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "contextId": ctx_id,
                "returnByValue": true,
            }),
            Some(sid),
            timeout,
        )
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

    fn eval_in_isolated_world(
        &self,
        sid: &str,
        frame_id: &str,
        expression: &str,
    ) -> Result<Value, String> {
        if !frame_id.is_empty() {
            if let Ok(world) = self.cdp()?.call(
                "Page.createIsolatedWorld",
                json!({
                    "frameId": frame_id,
                    "worldName": ISOLATED_WORLD_NAME,
                }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            ) {
                if let Some(ctx_id) = world.get("executionContextId").and_then(|v| v.as_i64()) {
                    return self.cdp()?.call(
                        "Runtime.evaluate",
                        json!({
                            "expression": expression,
                            "contextId": ctx_id,
                            "returnByValue": true,
                        }),
                        Some(sid),
                        DEFAULT_CDP_TIMEOUT,
                    );
                }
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
    ) -> Result<(usize, usize), String> {
        let ctx_id = self.ensure_context(context_name)?;
        let cdp_cookies = cookies_to_cdp_params(&state.cookies);

        self.cdp()?.call(
            "Storage.clearCookies",
            json!({ "browserContextId": ctx_id }),
            None,
            DEFAULT_CDP_TIMEOUT,
        )?;

        if !cdp_cookies.is_empty() {
            self.cdp()?.call(
                "Storage.setCookies",
                json!({
                    "browserContextId": ctx_id,
                    "cookies": cdp_cookies,
                }),
                None,
                DEFAULT_CDP_TIMEOUT,
            )?;
        }

        let next_rev = if let Some(ctx) = self.contexts.get_mut(context_name) {
            ctx.state_rev += 1;
            ctx.state_rev
        } else {
            1
        };
        let init_src = build_local_storage_init_script(&state.origins, next_rev);
        if let Some(ctx) = self.contexts.get_mut(context_name) {
            ctx.init_script_source = Some(init_src.clone());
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
            let old_id = self.tabs[idx].init_script_id.take();
            if let Some(old) = old_id {
                let _ = self.cdp()?.call(
                    "Page.removeScriptToEvaluateOnNewDocument",
                    json!({ "identifier": old }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                );
            }
            if let Ok(r) = self.cdp()?.call(
                "Page.addScriptToEvaluateOnNewDocument",
                json!({ "source": &init_src, "worldName": ISOLATED_WORLD_NAME }),
                Some(&sid),
                DEFAULT_CDP_TIMEOUT,
            ) {
                self.tabs[idx].init_script_id = r
                    .get("identifier")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
            }
            // Use browser-authoritative CDP FrameTree origin (never untrusted JS location.href)
            // and send ONLY entries belonging to this tab's exact origin inside an isolated world.
            if let Ok((top_frame, _)) = self.query_frame_tree(&sid) {
                if !top_frame.url.is_empty() {
                    self.tabs[idx].url = top_frame.url.clone();
                }
                if top_frame.url.starts_with("http://") || top_frame.url.starts_with("https://") {
                    let live_src = build_single_origin_local_storage_sync_script(
                        &top_frame.origin,
                        &state.origins,
                        next_rev,
                    );
                    let _ =
                        self.eval_in_isolated_world_strict(&sid, &top_frame.frame_id, &live_src);
                }
            }
        }

        Ok((cdp_cookies.len(), state.origins.len()))
    }

    fn current_session_id(&self) -> Result<String, String> {
        self.tabs
            .get(self.current_tab)
            .map(|t| t.session_id.clone())
            .ok_or_else(|| "No active tab open".to_string())
    }

    fn format_open_tabs(&self) -> String {
        let mut out = String::from("### Open tabs\n");
        for (i, t) in self.tabs.iter().enumerate() {
            let marker = if i == self.current_tab {
                "(current) "
            } else {
                ""
            };
            let title = if t.title.is_empty() {
                "about:blank"
            } else {
                &t.title
            };
            let env_suffix = self
                .contexts
                .get(&t.context_name)
                .map(|c| c.env.redacted_suffix())
                .unwrap_or_default();
            out.push_str(&format!(
                "- {}: {}[{}]({}){}\n",
                i, marker, title, t.url, env_suffix
            ));
        }
        out
    }

    fn sync_current_page_meta(&mut self) -> Result<(String, String, String), String> {
        let sid = self.current_session_id()?;
        // Obtain authoritative URL from browser-side CDP FrameTree (never trust main-world JS).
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
        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            if !url.is_empty() {
                tab.url = url.clone();
            }
            tab.title = title.clone();
        }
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
                    Ok((nc, _)) => Some(format!(
                        "auto-reloaded {} cookie(s) from updated state file",
                        nc
                    )),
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

    fn capture_snapshot(
        &mut self,
        max_chars: usize,
        opts: SnapshotOptions,
        reset_refs: bool,
    ) -> Result<AxSnapshot, String> {
        let sid = self.current_session_id()?;
        let ax = self.cdp()?.call(
            "Accessibility.getFullAXTree",
            json!({}),
            Some(&sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        let nodes = ax
            .get("nodes")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut fallback_reg = RefRegistry::new();
        let snap = if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            if reset_refs {
                tab.ref_registry.reset();
            }
            let s = format_ax_tree_with_options(nodes, max_chars, opts, &mut tab.ref_registry);
            tab.ref_map = s.ref_map.clone();
            s
        } else {
            format_ax_tree_with_options(nodes, max_chars, opts, &mut fallback_reg)
        };
        Ok(snap)
    }

    fn capture_settled_snapshot(
        &mut self,
        max_chars: usize,
        opts: SnapshotOptions,
        settle_spa: bool,
        force_reset_refs: bool,
        reset_if_url_ne: Option<&str>,
    ) -> Result<(String, String, AxSnapshot), String> {
        let (mut url, mut title, mut ready_state) = self.sync_current_page_meta()?;
        let reset_refs = force_reset_refs || reset_if_url_ne.is_some_and(|prev| prev != url);
        let mut snap = self.capture_snapshot(max_chars, opts, reset_refs)?;
        let is_http = url.starts_with("http://") || url.starts_with("https://");
        if settle_spa && is_http && (snap.looks_like_loading_shell || ready_state != "complete") {
            let deadline = Instant::now() + SPA_HYDRATION_SETTLE_TIMEOUT;
            while Instant::now() < deadline
                && (snap.looks_like_loading_shell || ready_state != "complete")
            {
                thread::sleep(Duration::from_millis(150));
                if let Ok((u, t, rs)) = self.sync_current_page_meta() {
                    url = u;
                    title = t;
                    ready_state = rs;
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

    fn format_page_header(url: &str, title: &str, snap: Option<&AxSnapshot>) -> String {
        let mut out = format!("### Page\n- Page URL: {}\n- Page Title: {}\n", url, title);
        if let Some(s) = snap {
            if s.modal_scoped {
                if let Some(ref m) = s.active_modal {
                    out.push_str(&format!(
                        "- Active Modal: \"{}\" (scoped; {} background control(s) suppressed)\n",
                        m, s.obscured_interactive_count
                    ));
                }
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
        prev_seq: u64,
        wait_load_ms: u64,
    ) -> (bool, bool) {
        let mut loaded = if wait_load_ms > 0 {
            self.cdp()
                .map(|c| {
                    c.wait_for_load_advance(sid, prev_seq, Duration::from_millis(wait_load_ms))
                })
                .unwrap_or(false)
        } else {
            false
        };
        let mut should_settle = loaded;
        if let Ok((after_url, _, ready_state)) = self.sync_current_page_meta() {
            if after_url != before_url || ready_state != "complete" {
                should_settle = true;
                if !loaded && ready_state != "complete" {
                    if let Ok(cdp) = self.cdp() {
                        if cdp.wait_for_load_advance(sid, prev_seq, Duration::from_secs(8)) {
                            loaded = true;
                        }
                    }
                }
            }
        }
        (should_settle, loaded)
    }

    #[allow(clippy::too_many_arguments)]
    fn format_action_response(
        &mut self,
        action_label: &str,
        before_url: &str,
        blocked_reason: Option<&str>,
        max_chars: usize,
        should_settle: bool,
        page_reloaded: bool,
        opts: SnapshotOptions,
        diff_mode: bool,
    ) -> Result<String, String> {
        let prev = self
            .tabs
            .get_mut(self.current_tab)
            .and_then(|t| t.last_snapshot.take());

        // Fast path for explicitly blocked actions (disabled / readonly) in diff mode when we
        // already hold a baseline snapshot: skip redundant AXTree fetch AND preserve `prev` so
        // any concurrent background DOM change is never swallowed.
        if let Some(reason) = blocked_reason {
            if diff_mode {
                if let Some(p) = prev {
                    let out = format!(
                        "### Page\n- Page URL: {}\n- Page Title: {}\n\n### Receipt\nWARNING: NO_OP | {} target is {} (0 page changes). Resolve prerequisite validation or enable the control first.\n",
                        p.url, p.title, action_label, reason
                    );
                    if let Some(tab) = self.tabs.get_mut(self.current_tab) {
                        tab.last_snapshot = Some(p);
                    }
                    return Ok(out);
                }
            }
        }

        let (mut url, mut title, mut snap) = self.capture_settled_snapshot(
            max_chars,
            opts,
            should_settle,
            page_reloaded,
            Some(before_url),
        )?;

        let mut prev_url = prev.as_ref().map(|p| p.url.as_str()).unwrap_or(before_url);
        let mut url_changed = url != prev_url;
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

        let mut is_no_op = blocked_reason.is_some()
            || (comparable
                && !title_changed
                && diff.as_ref().is_some_and(crate::ax::SnapshotDiff::is_empty));

        // Catch short async SPA DOM updates (50–150ms) with ONE bounded re-check
        // only when the immediate post-action snapshot looks like a NO_OP.
        if is_no_op && blocked_reason.is_none() && !should_settle {
            thread::sleep(NO_OP_RECHECK_DELAY);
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

        // Build structured Action Receipt.
        let receipt = if let Some(reason) = blocked_reason {
            format!(
                "WARNING: NO_OP | {} target is {} (0 page changes). Resolve prerequisite validation or enable the control first.",
                action_label, reason
            )
        } else if is_no_op {
            if opts.interactive_only {
                format!(
                    "WARNING: NO_OP | {} produced 0 URL, title, modal, or interactive-control changes. Element may be disabled, obscured, already active, or awaiting prior form validation.",
                    action_label
                )
            } else {
                format!(
                    "WARNING: NO_OP | {} produced 0 URL, title, modal, or accessibility-tree changes. Element may be disabled, obscured, already active, or awaiting prior form validation.",
                    action_label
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
                        m,
                        snap.ref_map.len(),
                        snap.obscured_interactive_count
                    )),
                    Some(m) => parts.push(format!("Modal opened: \"{}\"", m)),
                    None => parts.push("Modal closed".to_string()),
                }
            }
            if title_changed && !url_changed {
                parts.push(format!("Title changed: \"{}\"", title));
            }
            if let Some(ref d) = diff {
                if !d.is_empty() {
                    parts.push(format!("+{} -{} elements", d.added.len(), d.removed.len()));
                }
            } else if url_changed || page_reloaded {
                parts.push(format!(
                    "{} elements ({} interactive)",
                    snap.entries.len(),
                    snap.ref_map.len()
                ));
            }
            if parts.is_empty() {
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
                return Err(format!("Invalid CSS selector '{}': {}", sel, exc));
            }
            return ev
                .pointer("/result/objectId")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| format!("No element matched CSS selector '{}'", sel));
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
            tab.map(|t| &t.selector_ref_map),
            ref_id,
            selector,
        )
    }

    fn resolve_batch_target_object_id(
        &self,
        sid: &str,
        target: &BatchTarget,
    ) -> Result<String, String> {
        if target.ref_id.is_some() || target.selector.is_some() {
            return self.resolve_target_object_id(
                sid,
                target.ref_id.as_deref(),
                target.selector.as_deref(),
            );
        }
        let cdp = self.cdp()?;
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
        isolated_context: Option<&str>,
        profile: Option<&str>,
    ) -> Result<String, String> {
        let loaded_profile = match (action, profile.map(str::trim).filter(|s| !s.is_empty())) {
            ("new", Some(prof_name)) => {
                Some(load_named_profile(&self.cfg.profiles_dir, prof_name)?)
            }
            (_, Some(_)) => {
                return Err(
                    "Parameter 'profile' is only supported with browser_tabs action='new'"
                        .to_string(),
                );
            }
            _ => None,
        };
        self.ensure_started()?;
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
                Ok(self.format_open_tabs())
            }
            "select" => {
                let idx = index
                    .ok_or_else(|| "browser_tabs action='select' requires 'index'".to_string())?;
                if idx >= self.tabs.len() {
                    return Err(format!(
                        "Tab index {} out of range (open tabs: {})",
                        idx,
                        self.tabs.len()
                    ));
                }
                self.current_tab = idx;
                Ok(self.format_open_tabs())
            }
            "close" => {
                let idx = index.unwrap_or(self.current_tab);
                if idx >= self.tabs.len() {
                    return Err(format!("Tab index {} out of range", idx));
                }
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
        let (n_cookies, n_origins) = self.apply_storage_state_to_context(&ctx_name, &st)?;
        if ctx_name == "default" {
            self.record_default_state_meta(&validated, &st);
            self.active_default_storage_state = Some(validated);
        }
        Ok(format!(
            "Loaded storage state into context '{}': {} cookie(s), {} origin(s).",
            ctx_name, n_cookies, n_origins
        ))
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
        self.ensure_started()?;
        let reload_note = self.maybe_auto_reload_default_state();
        let sid = self.current_session_id()?;
        let prev_url = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        let prev_load_seq = self.cdp()?.current_load_seq(&sid);
        let prev_dom_seq = self.cdp()?.current_dom_seq(&sid);
        let nav_timeout = Duration::from_millis(nav_opts.timeout_ms.clamp(1_000, 30_000));

        let mut subresource_timeout_note = false;
        match self.cdp()?.call(
            "Page.navigate",
            json!({ "url": trimmed }),
            Some(&sid),
            nav_timeout,
        ) {
            Ok(nav_res) => {
                if let Some(err_text) = nav_res.get("errorText").and_then(|v| v.as_str()) {
                    if !err_text.is_empty() {
                        return Err(format!("Navigation failed: {}", err_text));
                    }
                }
            }
            Err(err) => {
                let dom_advanced = nav_opts.wait_until == NavigationWaitUntil::DomContentLoaded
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
                    return Err(err);
                }
            }
        }

        let load_wait = nav_timeout.min(DEFAULT_LOAD_TIMEOUT);
        if !subresource_timeout_note {
            match nav_opts.wait_until {
                NavigationWaitUntil::DomContentLoaded => {
                    let _ = self
                        .cdp()?
                        .wait_for_dom_advance(&sid, prev_dom_seq, load_wait);
                }
                NavigationWaitUntil::Load => {
                    let _ = self
                        .cdp()?
                        .wait_for_load_advance(&sid, prev_load_seq, load_wait);
                }
            }
        }

        let has_wait_cond = nav_opts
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
        let wait_note = if has_wait_cond {
            let safe_wt = if nav_opts.wait_timeout_secs.is_finite() {
                nav_opts.wait_timeout_secs.clamp(0.5, 25.0)
            } else {
                10.0
            };
            let w_dur = Duration::from_secs_f64(safe_wt);
            match self.poll_wait_condition(
                &sid,
                nav_opts.wait_for_text.as_deref(),
                nav_opts.wait_for_text_gone.as_deref(),
                &nav_opts.wait_for_any_text,
                w_dur,
            ) {
                Ok(msg) => Some(msg),
                Err(warn_msg) => Some(format!("WARN: {}", warn_msg)),
            }
        } else {
            None
        };

        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            tab.ref_map.clear();
            tab.selector_ref_map.clear();
            tab.last_snapshot = None;
            tab.ref_registry.reset();
        }
        // Skip readyState=='complete' 2.5s settle when caller explicitly opted into DomContentLoaded.
        let settle = !has_wait_cond && nav_opts.wait_until == NavigationWaitUntil::Load;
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
            if !req_is_auth && landed_is_auth {
                hint_parts.push(
                    "redirected to login/auth page (run `sessfork <domain> -p \"Profile 4\"` or `browser_handoff`)"
                        .to_string(),
                );
            }
            if subresource_timeout_note {
                hint_parts.push("DOMContentLoaded ready (slow subresources skipped)".to_string());
            }
            extra_headers.push_str(&format!("- Auth Hint: {}\n", hint_parts.join("; ")));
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
                match self.tool_extract_markdown(None, extract_budget, true) {
                    Ok(md_resp) => {
                        if let Some(pos) = md_resp.find("\n### Markdown\n") {
                            out.push_str(&md_resp[pos..]);
                        } else {
                            out.push('\n');
                            out.push_str(&md_resp);
                        }
                    }
                    Err(e) => out.push_str(&format!("\n- Extract Hint: WARN ({})\n", e)),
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
        self.ensure_started()?;
        let opts = self.resolve_snapshot_options_with_chrome(compact, scope_modal, include_chrome);
        // Explicit `browser_snapshot` defaults to full view unless `diff=true` is explicitly passed.
        let diff_mode = diff.unwrap_or(false);
        self.format_page_response(true, max_chars, false, opts, diff_mode, false)
    }

    fn execute_click_once(
        &self,
        sid: &str,
        ref_id: Option<&str>,
        selector: Option<&str>,
    ) -> Result<Option<String>, String> {
        let obj_id = self.resolve_target_object_id(sid, ref_id, selector)?;
        self.execute_click_object(sid, &obj_id)
    }

    fn execute_click_object(&self, sid: &str, obj_id: &str) -> Result<Option<String>, String> {
        let click_res = self.cdp()?.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId": obj_id,
                "functionDeclaration": r#"function(){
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
                }"#,
                "returnByValue": true,
            }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        if let Some(exc) = click_res.get("exceptionDetails") {
            return Err(format!("Click JavaScript exception: {}", exc));
        }
        Ok(click_res
            .pointer("/result/value/blocked")
            .and_then(|v| v.as_str())
            .map(ToString::to_string))
    }

    fn execute_trusted_click_once(
        &self,
        sid: &str,
        ref_id: Option<&str>,
        selector: Option<&str>,
    ) -> Result<Option<String>, String> {
        let obj_id = self.resolve_target_object_id(sid, ref_id, selector)?;
        let prep_res = self.cdp()?.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId": obj_id,
                "functionDeclaration": r#"function(){
                    const isDisabled = Boolean(
                        this.disabled
                        || (typeof this.matches === 'function' && this.matches(':disabled'))
                        || (this.getAttribute && this.getAttribute('aria-disabled') === 'true')
                    );
                    if (isDisabled) { return { blocked: 'disabled' }; }
                    if (typeof this.scrollIntoView === 'function'){
                        try { this.scrollIntoView({ block: 'center', inline: 'center' }); } catch(_) {}
                    }
                    return {
                        blocked: null,
                        vw: Number(window.innerWidth || 0),
                        vh: Number(window.innerHeight || 0)
                    };
                }"#,
                "returnByValue": true,
            }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        if let Some(exc) = prep_res.get("exceptionDetails") {
            return Err(format!("Trusted click prep JavaScript exception: {}", exc));
        }
        if let Some(reason) = prep_res
            .pointer("/result/value/blocked")
            .and_then(|v| v.as_str())
        {
            return Ok(Some(reason.to_string()));
        }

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
        let (cx, cy) = compute_quad_center(&quad)?;

        let vw = prep_res
            .pointer("/result/value/vw")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let vh = prep_res
            .pointer("/result/value/vh")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        if (vw > 0.0 && cx > vw) || (vh > 0.0 && cy > vh) {
            return Err(format!(
                "Target element center ({:.1}, {:.1}) is outside viewport ({:.0}x{:.0})",
                cx, cy, vw, vh
            ));
        }

        // Dispatch a complete CDP mouse lifecycle so hover-dependent components and
        // isTrusted=true event listeners respond identically to a real pointer click.
        self.cdp()?.call(
            "Input.dispatchMouseEvent",
            json!({
                "type": "mouseMoved",
                "x": cx,
                "y": cy,
                "button": "none",
                "buttons": 0,
            }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        thread::sleep(TRUSTED_CLICK_HOVER_DELAY);
        self.cdp()?.call(
            "Input.dispatchMouseEvent",
            json!({
                "type": "mousePressed",
                "x": cx,
                "y": cy,
                "button": "left",
                "buttons": 1,
                "clickCount": 1,
            }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        self.cdp()?.call(
            "Input.dispatchMouseEvent",
            json!({
                "type": "mouseReleased",
                "x": cx,
                "y": cy,
                "button": "left",
                "buttons": 0,
                "clickCount": 1,
            }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        Ok(None)
    }

    pub fn tool_click(
        &mut self,
        ref_id: Option<&str>,
        selector: Option<&str>,
        trusted: bool,
        compact: Option<bool>,
        diff: Option<bool>,
        scope_modal: Option<bool>,
    ) -> Result<String, String> {
        if trusted && !self.cfg.enable_layout && self.cfg.cdp_url.is_none() {
            return Err(
                "Trusted clicks require layout rendering. Restart sessfork-mcp with --layout (or attach to Chromium via --cdp-url), or omit trusted=true."
                    .to_string(),
            );
        }
        self.ensure_started()?;
        let sid = self.current_session_id()?;
        let before_url = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        let prev_seq = self.cdp()?.current_load_seq(&sid);
        let prev_dl_seq = self.cdp()?.current_download_seq();
        let blocked_reason = if trusted {
            self.execute_trusted_click_once(&sid, ref_id, selector)?
        } else {
            self.execute_click_once(&sid, ref_id, selector)?
        };

        let (should_settle, page_reloaded) = if blocked_reason.is_some() {
            (false, false)
        } else {
            self.wait_after_interaction(&sid, &before_url, prev_seq, 300)
        };
        let saved_downloads = if blocked_reason.is_some() {
            Vec::new()
        } else {
            self.harvest_downloads(prev_dl_seq, Duration::from_millis(2_500))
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
            blocked_reason.as_deref(),
            DEFAULT_MAX_SNAPSHOT_CHARS,
            should_settle,
            page_reloaded,
            opts,
            diff_mode,
        )?;
        Self::append_download_receipt_lines(&mut resp, &saved_downloads);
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
    ) -> Result<Option<String>, String> {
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
    ) -> Result<Option<String>, String> {
        // React/Vue-compatible native value setter + input/change event dispatch.
        let func = r#"function(val, doClear, doSubmit) {
            if (
                this.disabled
                || (typeof this.matches === 'function' && this.matches(':disabled'))
                || (this.getAttribute && this.getAttribute('aria-disabled') === 'true')
            ) {
                return { blocked: 'disabled' };
            }
            if (
                this.readOnly
                || (this.getAttribute && this.getAttribute('aria-readonly') === 'true')
            ) {
                return { blocked: 'readonly' };
            }
            this.focus && this.focus();
            const isInput = this.tagName === 'INPUT';
            const isTextarea = this.tagName === 'TEXTAREA';
            const currentVal = (isInput || isTextarea || 'value' in this)
                ? (this.value || '')
                : (this.textContent || '');
            const nextVal = doClear ? val : (currentVal + val);
            if (isInput || isTextarea) {
                const proto = isTextarea
                    ? HTMLTextAreaElement.prototype
                    : HTMLInputElement.prototype;
                const desc = Object.getOwnPropertyDescriptor(proto, 'value');
                if (desc && typeof desc.set === 'function') {
                    desc.set.call(this, nextVal);
                } else {
                    this.value = nextVal;
                }
            } else if ('value' in this) {
                this.value = nextVal;
            } else {
                this.textContent = nextVal;
            }
            this.dispatchEvent(new Event('input', { bubbles: true }));
            this.dispatchEvent(new Event('change', { bubbles: true }));
            if (doSubmit) {
                const kd = new KeyboardEvent('keydown', {
                    key: 'Enter',
                    code: 'Enter',
                    keyCode: 13,
                    bubbles: true,
                    cancelable: true
                });
                const allowDefault = this.dispatchEvent(kd);
                this.dispatchEvent(new KeyboardEvent('keyup', {
                    key: 'Enter',
                    code: 'Enter',
                    keyCode: 13,
                    bubbles: true
                }));
                if (allowDefault && this.form) {
                    if (typeof this.form.requestSubmit === 'function') {
                        this.form.requestSubmit();
                    } else {
                        this.form.submit();
                    }
                }
            }
            return { blocked: null };
        }"#;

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
        Ok(type_res
            .pointer("/result/value/blocked")
            .and_then(|v| v.as_str())
            .map(ToString::to_string))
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
        let sid = self.current_session_id()?;
        let before_url = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        let prev_seq = self.cdp()?.current_load_seq(&sid);
        let blocked_reason = self.execute_type_once(&sid, ref_id, selector, text, clear, submit)?;

        let (should_settle, page_reloaded) = if submit && blocked_reason.is_none() {
            self.wait_after_interaction(&sid, &before_url, prev_seq, 300)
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
            blocked_reason.as_deref(),
            DEFAULT_MAX_SNAPSHOT_CHARS,
            should_settle,
            page_reloaded,
            opts,
            diff_mode,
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

    fn set_file_input_on_cdp(
        cdp: &CdpPipeClient,
        sid: &str,
        obj_id: &str,
        canonical_strings: &[String],
    ) -> Result<String, String> {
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
            return Err(err);
        }

        let mut verified_summary = String::new();
        if let Ok(sync_res) = cdp.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId": obj_id,
                "functionDeclaration": r#"function(){
                    this.dispatchEvent(new Event('input', { bubbles: true }));
                    this.dispatchEvent(new Event('change', { bubbles: true }));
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
        let sid = self.current_session_id()?;
        let before_url = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        let prev_seq = self.cdp()?.current_load_seq(&sid);
        let obj_id = self.resolve_target_object_id(&sid, trimmed_ref, trimmed_sel)?;
        let verified_raw =
            Self::set_file_input_on_cdp(self.cdp()?, &sid, &obj_id, &canonical_strings)?;
        let verified_summary = if verified_raw.is_empty() {
            String::new()
        } else {
            format!("; verified: {}", verified_raw)
        };

        let (should_settle, page_reloaded) =
            self.wait_after_interaction(&sid, &before_url, prev_seq, 150);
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

    pub fn tool_press_key(
        &mut self,
        key: &str,
        compact: Option<bool>,
        diff: Option<bool>,
        scope_modal: Option<bool>,
    ) -> Result<String, String> {
        self.ensure_started()?;
        let sid = self.current_session_id()?;
        let before_url = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        let prev_seq = self.cdp()?.current_load_seq(&sid);
        for event_type in ["keyDown", "keyUp"] {
            self.cdp()?.call(
                "Input.dispatchKeyEvent",
                json!({ "type": event_type, "key": key }),
                Some(&sid),
                DEFAULT_CDP_TIMEOUT,
            )?;
        }

        // Preserve legacy zero-snapshot fast response when no ergonomic flags are enabled.
        let ergonomic_active = self.cfg.default_diff
            || self.cfg.default_compact
            || diff.is_some()
            || compact.is_some()
            || scope_modal.is_some();
        if !ergonomic_active {
            let opts = SnapshotOptions::default();
            return self.format_page_response(
                false,
                DEFAULT_MAX_SNAPSHOT_CHARS,
                false,
                opts,
                false,
                false,
            );
        }

        let wait_ms = if matches!(key, "Enter" | "Return") {
            300
        } else {
            0
        };
        let (should_settle, page_reloaded) =
            self.wait_after_interaction(&sid, &before_url, prev_seq, wait_ms);
        let opts = self.resolve_snapshot_options(compact, scope_modal);
        let diff_mode = self.resolve_diff_mode(diff);
        let label = format!("browser_press_key({})", key);
        self.format_action_response(
            &label,
            &before_url,
            None,
            DEFAULT_MAX_SNAPSHOT_CHARS,
            should_settle,
            page_reloaded,
            opts,
            diff_mode,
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
        let sid = self.current_session_id()?;
        let trimmed = script.trim();
        let expr = format!(
            "(() => {{ const __r = ({}); return typeof __r === 'function' ? __r() : __r; }})()",
            trimmed
        );

        let ev = if let Some(fid) = target_frame_id {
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
                self.cdp()?.call(
                    "Runtime.evaluate",
                    json!({
                        "expression": top_expr,
                        "awaitPromise": true,
                        "returnByValue": true,
                    }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                )?
            } else {
                // Fail-closed: NEVER fall back to top-document Runtime.evaluate if creating
                // an isolated world in the requested child frame fails.
                let world = self.cdp()?.call(
                    "Page.createIsolatedWorld",
                    json!({
                        "frameId": target.frame_id,
                        "worldName": EVAL_ISOLATED_WORLD_NAME,
                    }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                )?;
                let ctx_id = world
                    .get("executionContextId")
                    .and_then(|v| v.as_i64())
                    .ok_or_else(|| {
                        format!(
                            "Failed to create isolated execution world for frame '{}'",
                            target.frame_id
                        )
                    })?;
                // Defense-in-depth: enforce BOTH non-opaque origin and exact target origin
                // inside the isolated world right before execution to defeat mid-navigation TOCTOU.
                let expected_target = normalize_origin(&target.origin);
                let guarded_expr = build_guarded_frame_eval_expression(&expr, &expected_target)?;
                self.cdp()?.call(
                    "Runtime.evaluate",
                    json!({
                        "expression": guarded_expr,
                        "contextId": ctx_id,
                        "awaitPromise": true,
                        "returnByValue": true,
                    }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                )?
            }
        } else {
            let root_expr = if let Some(ref exp) = validated_expected {
                build_guarded_frame_eval_expression(&expr, exp)?
            } else {
                expr
            };
            self.cdp()?.call(
                "Runtime.evaluate",
                json!({
                    "expression": root_expr,
                    "awaitPromise": true,
                    "returnByValue": true,
                }),
                Some(&sid),
                DEFAULT_CDP_TIMEOUT,
            )?
        };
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

    pub fn tool_batch(
        &mut self,
        steps: &[BatchStep],
        compact: Option<bool>,
        diff: Option<bool>,
        scope_modal: Option<bool>,
    ) -> Result<String, String> {
        if steps.is_empty() || steps.len() > MAX_BATCH_STEPS {
            return Err(format!(
                "browser_batch requires 1..={} steps (got {})",
                MAX_BATCH_STEPS,
                steps.len()
            ));
        }
        self.ensure_started()?;
        let sid = self.current_session_id()?;
        let initial_url = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();

        let batch_start = Instant::now();
        let batch_dl_seq = self.cdp()?.current_download_seq();
        let mut logs: Vec<String> = Vec::with_capacity(steps.len());
        let mut mutated_dispatched: usize = 0;
        let mut blocked_reason: Option<String> = None;
        let mut should_settle = false;
        let mut page_reloaded = false;
        let mut stopped_early: Option<String> = None;
        let mut last_step_url = initial_url.clone();

        for (idx, step) in steps.iter().enumerate() {
            let step_no = idx + 1;
            let is_last = idx + 1 == steps.len();
            if batch_start.elapsed() >= MAX_BATCH_WALL_TIMEOUT {
                stopped_early = Some(format!(
                    "STOPPED_TIMEOUT before step {} (wall timeout {}s exceeded)",
                    step_no,
                    MAX_BATCH_WALL_TIMEOUT.as_secs()
                ));
                break;
            }

            let prev_seq = self
                .cdp()
                .map_err(|err| {
                    format_batch_failure(
                        &logs,
                        mutated_dispatched,
                        step_no,
                        &format!("CDP connection unavailable: {}", err),
                    )
                })?
                .current_load_seq(&sid);
            match step {
                BatchStep::Click {
                    target,
                    allow_navigation,
                } => {
                    let target_lbl = target.display_label();
                    let mut step_dispatched = false;
                    let click_attempt =
                        self.resolve_batch_target_object_id(&sid, target)
                            .and_then(|obj_id| {
                                step_dispatched = true;
                                self.execute_click_object(&sid, &obj_id)
                            });
                    match click_attempt {
                        Ok(Some(reason)) => {
                            logs.push(format!(
                                "step {}: click({}) -> BLOCKED ({})",
                                step_no, target_lbl, reason
                            ));
                            blocked_reason = Some(reason);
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
                            let (step_settle, step_reloaded) =
                                self.wait_after_interaction(&sid, &last_step_url, prev_seq, 200);
                            should_settle |= step_settle;
                            page_reloaded |= step_reloaded;
                            let cur_url = self
                                .query_frame_tree(&sid)
                                .map(|(top, _)| top.url)
                                .unwrap_or_else(|_| last_step_url.clone());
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
                        Ok(Some(reason)) => {
                            // Zero-echo: never include typed plaintext in receipts/logs.
                            logs.push(format!(
                                "step {}: type({}, {} chars) -> BLOCKED ({})",
                                step_no, target_lbl, char_len, reason
                            ));
                            blocked_reason = Some(reason);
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
                                    prev_seq,
                                    300,
                                );
                                should_settle |= step_settle;
                                page_reloaded |= step_reloaded;
                                let cur_url = self
                                    .query_frame_tree(&sid)
                                    .map(|(top, _)| top.url)
                                    .unwrap_or_else(|_| last_step_url.clone());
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
                    let cdp = self.cdp().map_err(|err| {
                        format_batch_failure(
                            &logs,
                            mutated_dispatched,
                            step_no,
                            &format!("press_key({}) failed: {}", key, err),
                        )
                    })?;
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
                    mutated_dispatched += 1;
                    let wait_ms = if matches!(key.as_str(), "Enter" | "Return") {
                        250
                    } else {
                        50
                    };
                    let (step_settle, step_reloaded) =
                        self.wait_after_interaction(&sid, &last_step_url, prev_seq, wait_ms);
                    should_settle |= step_settle;
                    page_reloaded |= step_reloaded;
                    let cur_url = self
                        .query_frame_tree(&sid)
                        .map(|(top, _)| top.url)
                        .unwrap_or_else(|_| last_step_url.clone());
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
                        match self.wait_for_downloads_impl(wait_cap) {
                            Ok(files) => {
                                let names: Vec<String> = files
                                    .iter()
                                    .map(|(p, bytes)| format!("{} ({} bytes)", p.display(), bytes))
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
                        let sleep_dur = Duration::from_secs_f64(*sec).min(remaining_wall);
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

        let saved_downloads = self.harvest_downloads(batch_dl_seq, Duration::from_millis(2_500));
        let opts = self.resolve_snapshot_options(compact, scope_modal);
        let diff_mode = self.resolve_diff_mode(diff);
        let label = format!("browser_batch({}/{})", logs.len(), steps.len());
        let mut resp = self
            .format_action_response(
                &label,
                &initial_url,
                blocked_reason.as_deref(),
                DEFAULT_MAX_SNAPSHOT_CHARS,
                should_settle,
                page_reloaded,
                opts,
                diff_mode,
            )
            .map_err(|err| {
                format_batch_failure(
                    &logs,
                    mutated_dispatched,
                    steps.len(),
                    &format!("post-batch snapshot failed: {}", err),
                )
            })?;
        let mut batch_section = String::from("\n### Batch\n");
        for line in &logs {
            batch_section.push_str("- ");
            batch_section.push_str(line);
            batch_section.push('\n');
        }
        if let Some(reason) = stopped_early {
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
        Ok(resp)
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
                let prev_seq = self.cdp()?.current_load_seq(&sid);
                let _ = self.cdp()?.call(
                    "Page.navigateToHistoryEntry",
                    json!({ "entryId": entry_id }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                );
                let _ = self
                    .cdp()?
                    .wait_for_load_advance(&sid, prev_seq, DEFAULT_LOAD_TIMEOUT);
                navigated = true;
            }
        }
        if navigated {
            if let Some(tab) = self.tabs.get_mut(self.current_tab) {
                tab.ref_map.clear();
                tab.selector_ref_map.clear();
                tab.last_snapshot = None;
                tab.ref_registry.reset();
            }
        }
        let opts = self.resolve_snapshot_options(None, None);
        self.format_page_response(
            true,
            DEFAULT_MAX_SNAPSHOT_CHARS,
            navigated,
            opts,
            false,
            navigated,
        )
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
            tab.ref_map.clear();
            tab.selector_ref_map.clear();
            tab.last_snapshot = None;
            tab.ref_registry.reset();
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
        let expr = format!(
            r#"(() => {{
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
  const visibleText = (document.body && document.body.innerText) ? document.body.innerText : "";
  const ariaParts = [];
  if (document.body) {{
    const ariaNodes = document.body.querySelectorAll('[aria-label]');
    for (let i = 0; i < ariaNodes.length && i < 200; i++) {{
      const el = ariaNodes[i];
      if (!isNodeVisible(el)) continue;
      const al = el.getAttribute("aria-label");
      if (al) ariaParts.push(al);
    }}
  }}
  const bodyText = ariaParts.length ? (visibleText + "\n" + ariaParts.join("\n")) : visibleText;
  const needle = {needle_js};
  const gone = {gone_js};
  const branches = {branches_js};
  const hasPos = Boolean(needle || branches.length);
  let posReason = null;
  if (needle && bodyText.includes(needle)) {{
    posReason = "Found text '" + needle + "'.";
  }} else if (branches.length) {{
    for (const b of branches) {{
      if (bodyText.includes(b)) {{
        posReason = "Matched text: '" + b + "'.";
        break;
      }}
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
}})()"#,
            needle_js = needle_js,
            gone_js = gone_js,
            branches_js = branches_js
        );

        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(ev) = self.cdp()?.call(
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true }),
                Some(sid),
                Duration::from_secs(5),
            ) {
                if ev.pointer("/result/value/done").and_then(|v| v.as_bool()) == Some(true) {
                    let msg = ev
                        .pointer("/result/value/reason")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Condition satisfied.")
                        .to_string();
                    return Ok(msg);
                }
            }
            thread::sleep(Duration::from_millis(100));
        }

        Err(format!(
            "Timed out waiting for condition (text={:?}, textGone={:?}, anyText={:?})",
            needle, gone, branches
        ))
    }

    fn append_download_receipt_lines(out: &mut String, downloads: &[(PathBuf, u64)]) {
        if downloads.is_empty() {
            return;
        }
        let mut block = String::new();
        for (path, bytes) in downloads {
            block.push_str(&format!(
                "- Download Saved: {} ({} bytes)\n",
                path.display(),
                bytes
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
        &mut self,
        after_seq: u64,
        wait_in_progress: Duration,
    ) -> Vec<(PathBuf, u64)> {
        let mut out = Vec::new();
        let Ok((dl_dir, incoming_dir)) = ensure_downloads_incoming_dir(&self.cfg.output_dir) else {
            return out;
        };

        let mut events = self
            .cdp()
            .map(|c| c.collect_completed_downloads_since(after_seq))
            .unwrap_or_default();

        let needs_wait = !wait_in_progress.is_zero()
            && self.cdp().is_ok_and(|c| c.has_in_progress_downloads())
            && (events.is_empty() || events.iter().any(|e| e.file_path.is_none()));
        if needs_wait {
            if let Ok(c) = self.cdp() {
                let waited = c.wait_for_download_since(after_seq, wait_in_progress);
                if !waited.is_empty() {
                    events = waited;
                }
            }
        }

        let mut max_seq = self.last_observed_download_seq;
        for ev in events {
            if ev.completed_seq > max_seq {
                max_seq = ev.completed_seq;
            }
            if let Ok((saved_path, bytes)) = finalize_incoming_download(
                &dl_dir,
                &incoming_dir,
                ev.file_path.as_deref(),
                &ev.suggested_filename,
            ) {
                out.push((saved_path, bytes));
            }
        }
        self.last_observed_download_seq = max_seq;
        out
    }

    fn wait_for_downloads_impl(
        &mut self,
        timeout: Duration,
    ) -> Result<Vec<(PathBuf, u64)>, String> {
        let deadline = Instant::now() + timeout;
        loop {
            let after_seq = self.last_observed_download_seq;
            let got = self.harvest_downloads(after_seq, Duration::from_millis(200));
            if !got.is_empty() {
                return Ok(got);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(format!(
                    "Timed out waiting for completed download after {:.1}s",
                    timeout.as_secs_f64()
                ));
            }
            let slice = remaining.min(Duration::from_millis(120));
            if let Ok(c) = self.cdp() {
                let waited = c.wait_for_download_since(after_seq, slice);
                if !waited.is_empty() {
                    let final_got = self.harvest_downloads(after_seq, Duration::from_millis(200));
                    if !final_got.is_empty() {
                        return Ok(final_got);
                    }
                }
            } else {
                thread::sleep(slice);
            }
        }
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
            let files = self.wait_for_downloads_impl(Duration::from_secs_f64(wait_secs))?;
            let mut out = String::from("Waited for completed download:\n");
            for (path, bytes) in files {
                out.push_str(&format!(
                    "- Download Saved: {} ({} bytes)\n",
                    path.display(),
                    bytes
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
                self.poll_wait_condition(
                    &sid,
                    text,
                    text_gone,
                    any_text,
                    Duration::from_secs_f64(wait_secs),
                )?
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
        let init_script = self
            .contexts
            .get(&ctx_name)
            .and_then(|c| c.init_script_source.clone());
        let ctx_env = self.contexts.get(&ctx_name).map(|c| c.env.clone());

        struct ScoutCleanupGuard<'a> {
            cdp: &'a CdpPipeClient,
            targets: Vec<(String, String)>,
            dispose_ctx_id: Option<String>,
        }
        impl Drop for ScoutCleanupGuard<'_> {
            fn drop(&mut self) {
                for (tid, sid) in &self.targets {
                    let _ = self.cdp.call(
                        "Target.closeTarget",
                        json!({ "targetId": tid }),
                        None,
                        Duration::from_secs(5),
                    );
                    self.cdp.clear_session_state(sid);
                }
                if let Some(ref cid) = self.dispose_ctx_id {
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
        // Apply context emulation on BrowserManager before borrowing `self.cdp()` immutably for RAII guard.
        let mut raw_targets: Vec<(String, String)> = Vec::with_capacity(opts.urls.len());
        let setup_res: Result<(), String> = (|| {
            for _ in &opts.urls {
                let create_res = self.cdp()?.call(
                    "Target.createTarget",
                    json!({ "url": "about:blank", "browserContextId": &ctx_id }),
                    None,
                    DEFAULT_CDP_TIMEOUT,
                )?;
                let target_id = create_res
                    .get("targetId")
                    .and_then(|t| t.as_str())
                    .ok_or_else(|| "CDP Target.createTarget returned no targetId".to_string())?
                    .to_string();
                let att_res = match self.cdp()?.call(
                    "Target.attachToTarget",
                    json!({ "targetId": &target_id, "flatten": true }),
                    None,
                    DEFAULT_CDP_TIMEOUT,
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = self.cdp().map(|c| {
                            let _ = c.call(
                                "Target.closeTarget",
                                json!({ "targetId": &target_id }),
                                None,
                                Duration::from_secs(5),
                            );
                        });
                        return Err(e);
                    }
                };
                let session_id = match att_res
                    .get("sessionId")
                    .and_then(|s| s.as_str())
                    .map(ToString::to_string)
                {
                    Some(s) => s,
                    None => {
                        let _ = self.cdp().map(|c| {
                            let _ = c.call(
                                "Target.closeTarget",
                                json!({ "targetId": &target_id }),
                                None,
                                Duration::from_secs(5),
                            );
                        });
                        return Err("CDP Target.attachToTarget returned no sessionId".to_string());
                    }
                };
                raw_targets.push((target_id, session_id.clone()));
                for domain in ["Page.enable", "Runtime.enable"] {
                    let _ = self.cdp()?.call(
                        domain,
                        json!({}),
                        Some(&session_id),
                        Duration::from_secs(5),
                    );
                }
                // Deny automatic drive-by downloads inside read-only scout tabs!
                let _ = self.cdp()?.call(
                    "Page.setDownloadBehavior",
                    json!({ "behavior": "deny" }),
                    Some(&session_id),
                    Duration::from_secs(5),
                );
                if let Some(ref env) = ctx_env {
                    let _ = self.apply_context_emulation(&session_id, env);
                }
                if let Some(ref src) = init_script {
                    let _ = self.cdp()?.call(
                        "Page.addScriptToEvaluateOnNewDocument",
                        json!({ "source": src, "worldName": ISOLATED_WORLD_NAME }),
                        Some(&session_id),
                        Duration::from_secs(5),
                    );
                }
            }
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

        let start = Instant::now();
        let timeout = Duration::from_millis(opts.timeout_ms);
        let wait_until = opts.wait_until;
        let extract_mode = opts.extract;
        let max_chars = opts.max_chars_per_url;

        let sections: Vec<String> = {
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
                    let forms_js = forms_expr.as_str();
                    let md_js = md_expr.as_str();
                    handles.push(s.spawn(move || {
                        let clean_line = |raw: &str| sanitize_reason(Some(raw)).unwrap_or_default();
                        let item_start = Instant::now();
                        let prev_load = cdp_ref.current_load_seq(sid);
                        let prev_dom = cdp_ref.current_dom_seq(sid);
                        let nav_call = cdp_ref.call(
                            "Page.navigate",
                            json!({ "url": url }),
                            Some(sid),
                            timeout,
                        );
                        let mut nav_err: Option<String> = None;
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
                                if !partial_ok {
                                    nav_err = Some(e);
                                }
                            }
                        }
                        if let Some(err_msg) = nav_err {
                            return format!(
                                "#### [{}] {} ({}ms) — FAILED\n- Error: {}\n",
                                idx + 1,
                                sanitize_url_for_receipt(url),
                                item_start.elapsed().as_millis(),
                                clean_line(&err_msg)
                            );
                        }
                        let rem = timeout.saturating_sub(item_start.elapsed());
                        if !rem.is_zero() {
                            match wait_until {
                                NavigationWaitUntil::DomContentLoaded => {
                                    let _ = cdp_ref.wait_for_dom_advance(sid, prev_dom, rem);
                                }
                                NavigationWaitUntil::Load => {
                                    let _ = cdp_ref.wait_for_load_advance(sid, prev_load, rem);
                                }
                            }
                        }
                        let settle_ms = timeout
                            .saturating_sub(item_start.elapsed())
                            .min(Duration::from_millis(250));
                        if !settle_ms.is_zero() {
                            thread::sleep(settle_ms);
                        }

                        // Authoritative browser URL via Page.getFrameTree + Isolated World evaluation!
                        let (top_frame_id, raw_landed_url) = match Self::query_frame_tree_on_cdp(
                            cdp_ref,
                            sid,
                            Duration::from_secs(4),
                        ) {
                            Ok((top, _)) => (top.frame_id, top.url),
                            Err(e) => {
                                return format!(
                                    "#### [{}] {} ({}ms) — FAILED\n- Error: {}\n",
                                    idx + 1,
                                    sanitize_url_for_receipt(url),
                                    item_start.elapsed().as_millis(),
                                    clean_line(&e)
                                );
                            }
                        };
                        let safe_landed = sanitize_url_for_receipt(&raw_landed_url);
                        let raw_title = Self::eval_in_isolated_world_on_cdp(
                            cdp_ref,
                            sid,
                            &top_frame_id,
                            "String(document.title || '')",
                            Duration::from_secs(4),
                        )
                        .ok()
                        .and_then(|ev| {
                            ev.pointer("/result/value")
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

                        match extract_mode {
                            ScoutExtractMode::Forms => {
                                match Self::eval_in_isolated_world_on_cdp(
                                    cdp_ref,
                                    sid,
                                    &top_frame_id,
                                    forms_js,
                                    Duration::from_secs(5),
                                ) {
                                    Ok(ev) => {
                                        if let Some(val) = ev.pointer("/result/value") {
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
                                    }
                                    Err(e) => sec.push_str(&format!(
                                        "- Extract Hint: WARN ({})\n",
                                        clean_line(&e)
                                    )),
                                }
                            }
                            ScoutExtractMode::Summary => {
                                match Self::eval_in_isolated_world_on_cdp(
                                    cdp_ref,
                                    sid,
                                    &top_frame_id,
                                    forms_js,
                                    Duration::from_secs(5),
                                ) {
                                    Ok(ev) => {
                                        if let Some(val) = ev.pointer("/result/value") {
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
                                    }
                                    Err(e) => sec.push_str(&format!(
                                        "- Extract Hint: WARN ({})\n",
                                        clean_line(&e)
                                    )),
                                }
                            }
                            ScoutExtractMode::Markdown => {
                                match Self::eval_in_isolated_world_on_cdp(
                                    cdp_ref,
                                    sid,
                                    &top_frame_id,
                                    md_js,
                                    Duration::from_secs(5),
                                ) {
                                    Ok(ev) => {
                                        if let Some(val) = ev.pointer("/result/value") {
                                            if let Ok(md_resp) = format_markdown_response(
                                                &safe_landed,
                                                val,
                                                max_chars,
                                            ) {
                                                let body = md_resp
                                                    .lines()
                                                    .skip(3)
                                                    .collect::<Vec<_>>()
                                                    .join("\n");
                                                sec.push_str(body.trim_start());
                                                if !sec.ends_with('\n') {
                                                    sec.push('\n');
                                                }
                                            }
                                        }
                                    }
                                    Err(e) => sec.push_str(&format!(
                                        "- Extract Hint: WARN ({})\n",
                                        clean_line(&e)
                                    )),
                                }
                            }
                        }
                        sec
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| "#### Worker panicked\n".to_string())
                    })
                    .collect()
            })
        };

        if dispose_ephemeral_ctx {
            self.contexts.remove(&ctx_name);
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

            if is_obviously_binary_mime(&entry.mime_type) {
                if let Some(diag) = entry.login_wall_hint() {
                    out.push_str(&format!("- Diagnosis: {}\n", diag));
                }
                out.push_str(&format!(
                    "- Body Shape: skipped binary MIME '{}' (raw bytes omitted)\n",
                    entry.mime_type
                ));
            } else if entry
                .encoded_data_length
                .is_some_and(|n| n > (MAX_NETWORK_BODY_BYTES as u64).saturating_mul(2))
            {
                if let Some(diag) = entry.login_wall_hint() {
                    out.push_str(&format!("- Diagnosis: {}\n", diag));
                }
                out.push_str(&format!(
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
                            out.push_str(&format!("- Diagnosis: {}\n", diag));
                        }
                        if is_b64 {
                            out.push_str(&format!(
                                "- Body Shape: binary/base64 payload ({} encoded bytes; raw bytes omitted)\n",
                                body.len()
                            ));
                        } else if body.len() > MAX_NETWORK_BODY_BYTES {
                            out.push_str(&format!(
                                "- Body Shape: oversized payload ({} bytes > {}B cap; raw payload omitted)\n",
                                body.len(),
                                MAX_NETWORK_BODY_BYTES
                            ));
                        } else if let Ok(parsed) = serde_json::from_str::<Value>(body) {
                            let shape = infer_json_shape(
                                &parsed,
                                ShapeOptions {
                                    max_bytes: max_shape_bytes,
                                    ..ShapeOptions::default()
                                },
                            );
                            out.push_str(&format!(
                                "\n### JSON Shape ({}B body, zero raw values, budget <= {}B{})\n```text\n{}\n```",
                                body.len(),
                                max_shape_bytes,
                                if shape.truncated { ", truncated" } else { "" },
                                format_shape_lines(&shape)
                            ));
                        } else {
                            out.push_str(&format!(
                                "- Body Shape: non-JSON payload ({} bytes; raw text omitted to prevent credential/PII echo)\n",
                                body.len()
                            ));
                        }
                    }
                    Err(err) => {
                        if let Some(diag) = entry.login_wall_hint() {
                            out.push_str(&format!("- Diagnosis: {}\n", diag));
                        }
                        out.push_str(&format!(
                            "- Body Shape: unavailable ({})\n",
                            redact_text(&err, 200)
                        ));
                    }
                }
            }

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
        let start = total_matched.saturating_sub(max_entries);
        let shown = &matched[start..];

        let mut out = String::new();
        out.push_str(&format!(
            "### Network Requests (showing {}/{} matched, {} total captured, {} static hidden)\n",
            shown.len(),
            total_matched,
            entries.len(),
            hidden_static
        ));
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
        out.push_str("Tip: call browser_network(requestId=\"rN\") to inspect a JSON response's 2KB-budgeted structural shape (zero raw secret values).");
        if clear {
            let _ = self.cdp()?.clear_network_entries(&sid);
        }
        Ok(truncate_chars(&out, DEFAULT_MAX_SNAPSHOT_CHARS))
    }

    pub fn tool_take_screenshot(&mut self, filename: Option<&str>) -> Result<String, String> {
        self.ensure_started()?;
        if !self.cfg.enable_layout && self.cfg.cdp_url.is_none() {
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
        main_only: bool,
    ) -> Result<String, String> {
        self.ensure_started()?;
        let sid = self.current_session_id()?;
        let (top_frame, _) = self.query_frame_tree(&sid)?;
        let expr = build_markdown_extract_expression(selector, main_only)?;
        let ev = self.eval_in_isolated_world(&sid, &top_frame.frame_id, &expr)?;
        if let Some(exc) = ev.get("exceptionDetails") {
            return Err(format!("Markdown extraction JavaScript exception: {}", exc));
        }
        let val = ev
            .pointer("/result/value")
            .ok_or_else(|| "Markdown extractor returned no object payload".to_string())?;
        format_markdown_response(&top_frame.url, val, max_chars)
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
        let ax = self.cdp()?.call(
            "Accessibility.getFullAXTree",
            json!({}),
            Some(&sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        let nodes = ax
            .get("nodes")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let query = AxFindQuery {
            text,
            any_of,
            role,
            max_results: max_results.clamp(1, 30),
            context_siblings: context_siblings.min(6),
        };
        let mut fallback_reg = RefRegistry::new();
        let res = if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            let r = find_in_ax_tree(nodes, &query, &mut tab.ref_registry);
            for (k, v) in &r.ref_map {
                tab.ref_map.insert(k.clone(), *v);
            }
            r
        } else {
            find_in_ax_tree(nodes, &query, &mut fallback_reg)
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
        let selector_ref_map = tab.map(|t| &t.selector_ref_map);
        match Self::resolve_target_on_cdp(cdp, sid, ref_map, selector_ref_map, ref_id, selector) {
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
        let selector_ref_map = tab.map(|t| &t.selector_ref_map);
        let (ref_id, selector, label) = target;
        let obj_id = if ref_id.is_some() || selector.is_some() {
            match Self::resolve_target_on_cdp(cdp, sid, ref_map, selector_ref_map, ref_id, selector)
            {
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
            let expr = build_find_control_by_label_expression(lbl)?;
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
                canon,
                names,
            });
        }

        self.ensure_started()?;
        let sid = self.current_session_id()?;
        let mut results: Vec<(String, Value)> = Vec::with_capacity(resolved_fields.len());
        for (idx, rf) in resolved_fields.iter().enumerate() {
            let spec = json!({
                "mode": rf.mode.as_str(),
                "value": rf.value,
                "checked": rf.checked,
                "optionLabel": rf.option_label,
                "clear": rf.clear,
            });
            match self.execute_single_form_field(
                &sid,
                rf.ref_id.as_deref(),
                rf.selector.as_deref(),
                rf.label.as_deref(),
                &spec,
                idx > 0,
            ) {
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
                    Self::set_file_input_on_cdp(self.cdp()?, &sid, &obj_id, &item.canon).map(
                        |verified_raw| {
                            if verified_raw.is_empty() {
                                format!("{} file(s): {}", item.names.len(), item.names.join(", "))
                            } else {
                                format!(
                                    "{} file(s): {} (verified: {})",
                                    item.names.len(),
                                    item.names.join(", "),
                                    verified_raw
                                )
                            }
                        },
                    )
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

        let check_expr = build_post_fill_check_expression(
            scroll_to_submit && !submit,
            scope_form_selector.as_deref(),
        );
        let check_ev = self.cdp()?.call(
            "Runtime.evaluate",
            json!({ "expression": check_expr, "returnByValue": true }),
            Some(&sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        let post_check = check_ev
            .pointer("/result/value")
            .cloned()
            .unwrap_or_else(|| json!({}));

        let mut actually_submitted = false;
        if submit {
            let before_url = self
                .tabs
                .get(self.current_tab)
                .map(|t| t.url.clone())
                .unwrap_or_default();
            let prev_seq = self.cdp()?.current_load_seq(&sid);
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
                let _ = self.wait_after_interaction(&sid, &before_url, prev_seq, 400);
            }
        }

        Ok(format_fill_receipt_with_uploads(
            &results,
            &upload_results,
            &post_check,
            actually_submitted,
        ))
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

        if tool.requires_manual_confirmation() && !confirm {
            return Err(format!(
                "WebMCP tool '{}' is a declarative form without autosubmit and requires explicit confirmation. Review the arguments and re-call browser_webmcp_call with confirm=true.",
                tool.name
            ));
        }

        let nav_gen = self.cdp()?.current_webmcp_nav_gen(&sid);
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
                        return Err(
                            "CDP pipe closed while waiting for WebMCP form activation".to_string()
                        );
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
    }

    fn apply_handoff_prefill_and_uploads(
        ho: &ActiveHandoff,
        resolved_fields: &[ResolvedFormField],
        validated_uploads: &[(String, Vec<String>, Vec<String>)],
        scroll_to_submit: bool,
    ) -> Result<String, String> {
        let cdp = ho
            .cdp
            .as_ref()
            .filter(|c| !c.is_closed())
            .ok_or_else(|| "Handoff browser CDP connection is closed".to_string())?;
        let sid = ho.cdp_session_id.as_str();

        // Briefly wait up to 3s for SPA/CSR form controls to mount in the headed Chrome tab.
        let mount_probe_sel = resolved_fields
            .iter()
            .find_map(|rf| rf.selector.as_deref())
            .or_else(|| validated_uploads.first().map(|(sel, _, _)| sel.as_str()));
        if let Some(probe_sel) = mount_probe_sel {
            let probe_expr = format!(
                "Boolean(document.querySelector({}))",
                serde_json::to_string(probe_sel).unwrap_or_else(|_| "\"\"".to_string())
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
                match Self::resolve_target_on_cdp(cdp, sid, None, None, None, Some(sel.as_str())) {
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
        snapshot_opts: (Option<bool>, Option<bool>),
    ) -> Result<String, String> {
        let (compact, scope_modal) = snapshot_opts;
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
                    let eff_sel = item
                        .selector
                        .or_else(|| {
                            item.ref_id
                                .as_deref()
                                .and_then(|r| self.export_portable_selector_from_current_tab(&sid, r))
                        })
                        .unwrap_or_else(|| "input[type='file']".to_string());
                    validated_uploads.push((eff_sel, item.canon, item.names));
                }

                let (top_frame, _) = self.query_frame_tree(&sid)?;
                let start_url = validate_http_handoff_url(&top_frame.url)?;
                let start_host = origin_host(&start_url)
                    .ok_or_else(|| "Unable to determine active tab host".to_string())?;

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

                let cookies_resp = self.cdp()?.call(
                    "Storage.getCookies",
                    json!({ "browserContextId": &src_ctx_id }),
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
                let live_origin = crate::storage::normalize_origin(&start_url);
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
                                        origin: live_origin,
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
                    ) {
                        Ok(r) => Some(r),
                        Err(err) => Some(format!("Prefill warning (window kept open for manual retry via browser_handoff action=\"fill\"): {}", err)),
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
                let mut validated_uploads = Vec::with_capacity(parsed_uploads.len());
                for u in &parsed_uploads {
                    let (canon, names) = self.validate_upload_paths_against_roots(&u.paths)?;
                    let eff_sel = u
                        .selector
                        .clone()
                        .unwrap_or_else(|| "input[type='file']".to_string());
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
                let cur_cookies_resp = self.cdp()?.call(
                    "Storage.getCookies",
                    json!({ "browserContextId": &src_ctx_id }),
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
                Ok(format!(
                    "HANDOFF_COMPLETED id={} url={} restoredCookies={} restoredOrigins={} droppedForeignCookies={} persisted={}\n\n{}",
                    req_id,
                    sanitized_end,
                    collected.state.cookies.len(),
                    collected.state.origins.len(),
                    collected.dropped_foreign_cookies,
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

    pub fn tool_close(&mut self) -> Result<String, String> {
        if let Some(mut ho) = self.active_handoff.take() {
            ho.cleanup();
        }
        // When attached to an external browser (--cdp-url), dispose only the isolated
        // BrowserContexts we created so zero tabs/cookies leak inside the host browser.
        if self.cfg.cdp_url.is_some() {
            if let Some(ref cdp) = self.cdp {
                for ctx in self.contexts.values() {
                    let _ = cdp.call(
                        "Target.disposeBrowserContext",
                        json!({ "browserContextId": ctx.browser_context_id }),
                        None,
                        Duration::from_secs(3),
                    );
                }
            }
        }
        self.cdp.take();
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
        } else {
            Ok("Closed Moli browser session cleanly.".to_string())
        }
    }
}

impl Drop for BrowserManager {
    fn drop(&mut self) {
        if let Some(mut ho) = self.active_handoff.take() {
            ho.cleanup();
        }
        if self.cdp.is_some() {
            let _ = self.tool_close();
        }
    }
}

fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\n' | b'\r' | b' ' | b'\t' => continue,
            _ => return Err("Invalid base64 character in screenshot payload".to_string()),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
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
        path == *p || path.starts_with(&format!("{}/", p)) || path.starts_with(&format!("{}.", p))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
