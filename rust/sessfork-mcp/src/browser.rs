use crate::ax::{
    compute_snapshot_diff, format_ax_tree_with_options, format_snapshot_diff, AxSnapshot,
    RefRegistry, SnapshotEntry, SnapshotOptions,
};
use crate::cdp::{CdpPipeClient, WebMcpInvokeWait, WebMcpResponseWait};
use crate::handoff::{
    collect_handoff_state, find_headed_browser_binary, launch_handoff_window, parse_allow_domains,
    raw_cdp_cookie_unfiltered, sanitize_reason, sanitize_url_for_receipt, validate_http_handoff_url,
    ActiveHandoff, HandoffLaunchRequest, HANDOFF_START_COOLDOWN,
};
use crate::markdown::{
    build_markdown_extract_expression, format_markdown_response, truncate_chars,
};
use crate::native_host::{
    default_home_dir, host_matches_domain, load_existing_state_strict, origin_host,
    save_state_and_mirror, StateLockGuard,
};
use crate::profile::{
    load_named_profile, profile_hot_reload_mirror_path, GeoCoords, LoadedProfile,
};
use crate::proxy::{extract_country_from_preflight_body, ProxySpec, DEFAULT_PROXY_PROBE_TIMEOUT};
use crate::storage::{
    build_local_storage_init_script, build_single_origin_local_storage_sync_script,
    cookies_to_cdp_params, load_storage_state_file, normalize_origin, validate_allowed_path,
    validate_upload_path, OriginState, StorageState,
};
use crate::webmcp::{format_invocation_outcome, format_tool_catalog, select_tool, FrameOriginInfo};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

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

#[derive(Debug, Clone, PartialEq)]
pub enum BatchStep {
    Click {
        ref_id: Option<String>,
        selector: Option<String>,
    },
    Type {
        ref_id: Option<String>,
        selector: Option<String>,
        text: String,
        clear: bool,
        submit: bool,
    },
    PressKey {
        key: String,
    },
    WaitFor {
        text: Option<String>,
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
                if ref_id.is_none() && selector.is_none() {
                    return Err(format!(
                        "Batch step {} ('click') requires 'ref' or 'selector'",
                        step_no
                    ));
                }
                out.push(BatchStep::Click { ref_id, selector });
            }
            "type" => {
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
                if ref_id.is_none() && selector.is_none() {
                    return Err(format!(
                        "Batch step {} ('type') requires 'ref' or 'selector'",
                        step_no
                    ));
                }
                let Some(text) = obj.get("text").and_then(|v| v.as_str()) else {
                    return Err(format!(
                        "Batch step {} ('type') requires string 'text'",
                        step_no
                    ));
                };
                let clear = obj.get("clear").and_then(|v| v.as_bool()).unwrap_or(true);
                let submit = obj.get("submit").and_then(|v| v.as_bool()).unwrap_or(false);
                if submit && idx + 1 < arr.len() {
                    return Err(format!(
                        "Batch step {} ('type'): submit=true is only allowed on the final batch step",
                        step_no
                    ));
                }
                out.push(BatchStep::Type {
                    ref_id,
                    selector,
                    text: text.to_string(),
                    clear,
                    submit,
                });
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
                out.push(BatchStep::PressKey {
                    key: key.to_string(),
                });
            }
            "wait_for" => {
                let text = obj
                    .get("text")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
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
                if text.is_none() && seconds.is_none() {
                    return Err(format!(
                        "Batch step {} ('wait_for') requires 'text' or 'time'",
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
                out.push(BatchStep::WaitFor { text, seconds });
            }
            other => {
                return Err(format!(
                    "Unsupported batch action '{}' at step {} (allowed: click, type, press_key, wait_for)",
                    other, step_no
                ));
            }
        }
    }
    Ok(out)
}

/// Strip query strings, fragments, and embedded URL userinfo before returning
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
    let expected_json =
        serde_json::to_string(&norm).map_err(|e| format!("Failed to encode expectedOrigin: {e}"))?;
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
    last_activity: Option<Instant>,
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
            last_activity: None,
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
                    return Err(format!("PROXY_PREFLIGHT_FAILED: {}", scrub(err_text.to_string())));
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
                return Err("PROXY_PREFLIGHT_FAILED: empty response body from preflightUrl".to_string());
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
        let preloaded_state = if hydrate_profile_state && !self.contexts.contains_key(context_name) {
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
            ref_registry: RefRegistry::new(),
            last_snapshot: None,
            webmcp_error,
        });
        let idx = self.tabs.len() - 1;
        self.current_tab = idx;

        if created_new {
            if let Some(ref st) = preloaded_state {
                self.apply_storage_state_to_context(context_name, st)?;
            }
        }
        Ok(idx)
    }

    fn query_frame_tree(
        &self,
        sid: &str,
    ) -> Result<(FrameOriginInfo, HashMap<String, FrameOriginInfo>), String> {
        let resp = self.cdp()?.call(
            "Page.getFrameTree",
            json!({}),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        let mut map = HashMap::new();
        let top = resp
            .get("frameTree")
            .and_then(|ft| collect_frame_tree_node(ft, true, &mut map))
            .ok_or_else(|| "CDP Page.getFrameTree returned no top frame".to_string())?;
        Ok((top, map))
    }

    fn eval_in_isolated_world_strict(
        &self,
        sid: &str,
        frame_id: &str,
        expression: &str,
    ) -> Result<Value, String> {
        if frame_id.is_empty() {
            return Err("Missing frameId for isolated world execution".to_string());
        }
        let world = self.cdp()?.call(
            "Page.createIsolatedWorld",
            json!({
                "frameId": frame_id,
                "worldName": ISOLATED_WORLD_NAME,
            }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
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
        self.cdp()?.call(
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "contextId": ctx_id,
                "returnByValue": true,
            }),
            Some(sid),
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

    fn resolve_snapshot_options(
        &self,
        compact: Option<bool>,
        scope_modal: Option<bool>,
    ) -> SnapshotOptions {
        let interactive_only = compact.unwrap_or(self.cfg.default_compact);
        let scope = scope_modal.unwrap_or(interactive_only);
        SnapshotOptions {
            interactive_only,
            scope_modal: scope,
        }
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

    fn resolve_target_object_id(
        &self,
        sid: &str,
        ref_id: Option<&str>,
        selector: Option<&str>,
    ) -> Result<String, String> {
        if let Some(r) = ref_id.filter(|s| !s.is_empty()) {
            let bid = self
                .tabs
                .get(self.current_tab)
                .and_then(|t| t.ref_map.get(r).copied())
                .ok_or_else(|| {
                    format!(
                        "Element ref '{}' not found in current snapshot (run browser_snapshot first)",
                        r
                    )
                })?;
            let resolved = self.cdp()?.call(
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

        if let Some(sel) = selector.filter(|s| !s.is_empty()) {
            let expr = format!(
                "document.querySelector({})",
                serde_json::to_string(sel).unwrap_or_else(|_| "\"\"".to_string())
            );
            let ev = self.cdp()?.call(
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": false }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )?;
            return ev
                .pointer("/result/objectId")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| format!("No element matched CSS selector '{}'", sel));
        }

        Err("Either 'ref' or 'selector' is required".to_string())
    }

    pub fn tool_tabs(
        &mut self,
        action: &str,
        index: Option<usize>,
        isolated_context: Option<&str>,
        profile: Option<&str>,
    ) -> Result<String, String> {
        let loaded_profile = match (
            action,
            profile.map(str::trim).filter(|s| !s.is_empty()),
        ) {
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
        let sid = self.current_session_id()?;
        let prev_seq = self.cdp()?.current_load_seq(&sid);

        let nav_res = self.cdp()?.call(
            "Page.navigate",
            json!({ "url": trimmed }),
            Some(&sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        if let Some(err_text) = nav_res.get("errorText").and_then(|v| v.as_str()) {
            if !err_text.is_empty() {
                return Err(format!("Navigation failed: {}", err_text));
            }
        }
        let _ = self
            .cdp()?
            .wait_for_load_advance(&sid, prev_seq, DEFAULT_LOAD_TIMEOUT);

        if let Some(tab) = self.tabs.get_mut(self.current_tab) {
            tab.ref_map.clear();
            tab.last_snapshot = None;
            tab.ref_registry.reset();
        }
        let opts = self.resolve_snapshot_options(compact, scope_modal);
        self.format_page_response(include_snapshot, max_chars, true, opts, false, true)
    }

    pub fn tool_snapshot(
        &mut self,
        max_chars: usize,
        compact: Option<bool>,
        diff: Option<bool>,
        scope_modal: Option<bool>,
    ) -> Result<String, String> {
        self.ensure_started()?;
        let opts = self.resolve_snapshot_options(compact, scope_modal);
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
        let opts = self.resolve_snapshot_options(compact, scope_modal);
        let diff_mode = self.resolve_diff_mode(diff);
        let label = format!(
            "browser_click({}{})",
            ref_id.or(selector).unwrap_or("target"),
            if trusted { ", trusted=true" } else { "" }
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
        if self.cfg.upload_roots.is_empty() {
            return Err(
                "File upload is disabled: pass one or more --upload-root <DIR> flags to allow uploading files from specific directories"
                    .to_string(),
            );
        }
        let trimmed_ref = ref_id.map(str::trim).filter(|s| !s.is_empty());
        let trimmed_sel = selector.map(str::trim).filter(|s| !s.is_empty());
        if trimmed_ref.is_none() && trimmed_sel.is_none() {
            return Err("Either 'ref' or 'selector' is required".to_string());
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

        self.ensure_started()?;
        let sid = self.current_session_id()?;
        let before_url = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        let prev_seq = self.cdp()?.current_load_seq(&sid);
        let obj_id = self.resolve_target_object_id(&sid, trimmed_ref, trimmed_sel)?;

        if let Err(err) = self.cdp()?.call(
            "DOM.setFileInputFiles",
            json!({ "objectId": obj_id, "files": canonical_strings }),
            Some(&sid),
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

        let (should_settle, page_reloaded) =
            self.wait_after_interaction(&sid, &before_url, prev_seq, 150);
        let opts = self.resolve_snapshot_options(compact, scope_modal);
        let diff_mode = self.resolve_diff_mode(diff);
        let target_label = trimmed_ref.or(trimmed_sel).unwrap_or("target");
        let label = if basenames.is_empty() {
            format!("browser_file_upload({}, cleared)", target_label)
        } else {
            format!(
                "browser_file_upload({}, {} file(s): {})",
                target_label,
                basenames.len(),
                basenames.join(", ")
            )
        };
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
        let mut logs: Vec<String> = Vec::with_capacity(steps.len());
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

            let prev_seq = self.cdp()?.current_load_seq(&sid);
            match step {
                BatchStep::Click { ref_id, selector } => {
                    let target = ref_id
                        .as_deref()
                        .or(selector.as_deref())
                        .unwrap_or("target");
                    match self.execute_click_once(&sid, ref_id.as_deref(), selector.as_deref()) {
                        Ok(Some(reason)) => {
                            logs.push(format!(
                                "step {}: click({}) -> BLOCKED ({})",
                                step_no, target, reason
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
                            logs.push(format!(
                                "step {}: click({}) -> OK{}",
                                step_no,
                                target,
                                if navigated { " (navigated)" } else { "" }
                            ));
                            if navigated && !is_last {
                                stopped_early = Some(format!(
                                    "STOPPED_NAVIGATED after step {} (URL/page changed; remaining {} step(s) skipped to prevent blind clicks)",
                                    step_no,
                                    steps.len() - step_no
                                ));
                                break;
                            }
                        }
                        Err(err) => {
                            let prefix = if logs.is_empty() {
                                String::new()
                            } else {
                                format!("Completed before failure: [{}]. ", logs.join("; "))
                            };
                            return Err(format!(
                                "{}Batch step {} click({}) failed: {}",
                                prefix, step_no, target, err
                            ));
                        }
                    }
                }
                BatchStep::Type {
                    ref_id,
                    selector,
                    text,
                    clear,
                    submit,
                } => {
                    let target = ref_id
                        .as_deref()
                        .or(selector.as_deref())
                        .unwrap_or("target");
                    let char_len = text.chars().count();
                    match self.execute_type_once(
                        &sid,
                        ref_id.as_deref(),
                        selector.as_deref(),
                        text,
                        *clear,
                        *submit,
                    ) {
                        Ok(Some(reason)) => {
                            // Zero-echo: never include typed plaintext in receipts/logs.
                            logs.push(format!(
                                "step {}: type({}, {} chars) -> BLOCKED ({})",
                                step_no, target, char_len, reason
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
                            if *submit {
                                let (step_settle, step_reloaded) = self.wait_after_interaction(
                                    &sid,
                                    &last_step_url,
                                    prev_seq,
                                    300,
                                );
                                should_settle |= step_settle;
                                page_reloaded |= step_reloaded;
                            }
                            logs.push(format!(
                                "step {}: type({}, {} chars{}) -> OK",
                                step_no,
                                target,
                                char_len,
                                if *submit { ", submit=true" } else { "" }
                            ));
                        }
                        Err(err) => {
                            let prefix = if logs.is_empty() {
                                String::new()
                            } else {
                                format!("Completed before failure: [{}]. ", logs.join("; "))
                            };
                            return Err(format!(
                                "{}Batch step {} type({}, {} chars) failed: {}",
                                prefix, step_no, target, char_len, err
                            ));
                        }
                    }
                }
                BatchStep::PressKey { key } => {
                    for event_type in ["keyDown", "keyUp"] {
                        if let Err(err) = self.cdp()?.call(
                            "Input.dispatchKeyEvent",
                            json!({ "type": event_type, "key": key }),
                            Some(&sid),
                            DEFAULT_CDP_TIMEOUT,
                        ) {
                            let prefix = if logs.is_empty() {
                                String::new()
                            } else {
                                format!("Completed before failure: [{}]. ", logs.join("; "))
                            };
                            return Err(format!(
                                "{}Batch step {} press_key({}) failed: {}",
                                prefix, step_no, key, err
                            ));
                        }
                    }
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
                    logs.push(format!(
                        "step {}: press_key({}) -> OK{}",
                        step_no,
                        key,
                        if navigated { " (navigated)" } else { "" }
                    ));
                    if navigated && !is_last {
                        stopped_early = Some(format!(
                            "STOPPED_NAVIGATED after step {} (URL/page changed; remaining {} step(s) skipped)",
                            step_no,
                            steps.len() - step_no
                        ));
                        break;
                    }
                }
                BatchStep::WaitFor { text, seconds } => {
                    if let Some(needle) = text.as_deref() {
                        let cap_secs = seconds.unwrap_or(DEFAULT_BATCH_TEXT_WAIT_SECS);
                        let deadline = Instant::now() + Duration::from_secs_f64(cap_secs);
                        let expr = format!(
                            "(document.body && document.body.innerText || '').includes({})",
                            serde_json::to_string(needle).unwrap_or_else(|_| "\"\"".to_string())
                        );
                        let mut found = false;
                        while Instant::now() < deadline
                            && batch_start.elapsed() < MAX_BATCH_WALL_TIMEOUT
                        {
                            if let Ok(ev) = self.cdp()?.call(
                                "Runtime.evaluate",
                                json!({ "expression": expr, "returnByValue": true }),
                                Some(&sid),
                                Duration::from_secs(5),
                            ) {
                                if ev.pointer("/result/value").and_then(|v| v.as_bool())
                                    == Some(true)
                                {
                                    found = true;
                                    break;
                                }
                            }
                            thread::sleep(Duration::from_millis(100));
                        }
                        if !found {
                            let prefix = if logs.is_empty() {
                                String::new()
                            } else {
                                format!("Completed before failure: [{}]. ", logs.join("; "))
                            };
                            return Err(format!(
                                "{}Batch step {} wait_for(text='{}') timed out",
                                prefix, step_no, needle
                            ));
                        }
                        logs.push(format!("step {}: wait_for(text) -> OK", step_no));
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

        let opts = self.resolve_snapshot_options(compact, scope_modal);
        let diff_mode = self.resolve_diff_mode(diff);
        let label = format!("browser_batch({}/{})", logs.len(), steps.len());
        let mut resp = self.format_action_response(
            &label,
            &initial_url,
            blocked_reason.as_deref(),
            DEFAULT_MAX_SNAPSHOT_CHARS,
            should_settle,
            page_reloaded,
            opts,
            diff_mode,
        )?;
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

    pub fn tool_wait_for(
        &mut self,
        text: Option<&str>,
        seconds: Option<f64>,
    ) -> Result<String, String> {
        self.ensure_started()?;
        if let Some(sec) = seconds {
            let bounded = sec.clamp(0.0, 30.0);
            thread::sleep(Duration::from_secs_f64(bounded));
            return Ok(format!("Waited {:.2}s.", bounded));
        }
        if let Some(needle) = text.filter(|s| !s.is_empty()) {
            let sid = self.current_session_id()?;
            let deadline = Instant::now() + Duration::from_secs(15);
            let expr = format!(
                "(document.body && document.body.innerText || '').includes({})",
                serde_json::to_string(needle).unwrap_or_else(|_| "\"\"".to_string())
            );
            while Instant::now() < deadline {
                if let Ok(ev) = self.cdp()?.call(
                    "Runtime.evaluate",
                    json!({ "expression": expr, "returnByValue": true }),
                    Some(&sid),
                    Duration::from_secs(5),
                ) {
                    if ev.pointer("/result/value").and_then(|v| v.as_bool()) == Some(true) {
                        return Ok(format!("Found text '{}'.", needle));
                    }
                }
                thread::sleep(Duration::from_millis(100));
            }
            return Err(format!("Timed out waiting for text '{}'", needle));
        }
        Err("browser_wait_for requires either 'text' or 'time'".to_string())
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
    ) -> Result<String, String> {
        self.ensure_started()?;
        let sid = self.current_session_id()?;
        let (top_frame, _) = self.query_frame_tree(&sid)?;
        let expr = build_markdown_extract_expression(selector)?;
        let ev = self.eval_in_isolated_world(&sid, &top_frame.frame_id, &expr)?;
        if let Some(exc) = ev.get("exceptionDetails") {
            return Err(format!("Markdown extraction JavaScript exception: {}", exc));
        }
        let val = ev
            .pointer("/result/value")
            .ok_or_else(|| "Markdown extractor returned no object payload".to_string())?;
        format_markdown_response(&top_frame.url, val, max_chars)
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

    pub fn tool_handoff(
        &mut self,
        action: &str,
        handoff_id: Option<&str>,
        reason: Option<&str>,
        persist: bool,
        allow_domains_val: Option<&Value>,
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
                if let Some(ref existing) = self.active_handoff {
                    return Err(format!(
                        "A human handoff session is already active (id={}); check status, complete, or cancel it before starting another",
                        existing.handoff_id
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

                let ho = launch_handoff_window(HandoffLaunchRequest {
                    headed_bin: &headed_bin,
                    handoff_root: &handoff_root,
                    tab_target_id: &tab_target_id,
                    source_context_name: &src_context_name,
                    start_url: &start_url,
                    initial_state: &scoped_initial,
                    profile: profile_loaded.as_ref(),
                    timeout: self.cfg.handoff_timeout,
                })?;

                let id = ho.handoff_id.clone();
                let expires_secs = ho.remaining_secs(Instant::now());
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
                msg.push_str(&format!(
                    "\nAsk the user to complete manual verification/login in the opened isolated window, then call browser_handoff(action=\"complete\", handoffId=\"{}\").",
                    id
                ));
                Ok(msg)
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
                "Invalid browser_handoff action '{}': expected 'start', 'status', 'complete', or 'cancel'",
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

        let base = std::env::temp_dir().join(format!("sf_prof_upload_guard_{}", std::process::id()));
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
        assert!(validate_upload_path(&prof_json, &roots, &forbidden_dirs, &[], 1024 * 1024).is_err());
        assert!(validate_upload_path(&prof_state, &roots, &forbidden_dirs, &[], 1024 * 1024).is_err());
        assert!(validate_upload_path(&ok_file, &roots, &forbidden_dirs, &[], 1024 * 1024).is_ok());

        let _ = fs::remove_dir_all(&base);
    }
}
