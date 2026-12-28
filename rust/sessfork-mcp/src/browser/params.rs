use super::config::{DEFAULT_BATCH_TEXT_WAIT_SECS, DEFAULT_MAX_SNAPSHOT_CHARS, MAX_BATCH_STEPS, MAX_BATCH_STEP_WAIT_SECS, MAX_BATCH_TOTAL_WAIT_SECS, MAX_SCOUT_URLS, MAX_UPLOAD_FILES};
use crate::trace::{looks_like_secret_or_pii, sanitize_site_token, validate_param_key, validate_playbook_id};
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;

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

#[derive(Debug, Clone, Copy)]
pub struct ActionSnapshotOptions {
    pub compact: Option<bool>,
    pub diff: Option<bool>,
    pub scope_modal: Option<bool>,
    pub include_snapshot: bool,
}

impl Default for ActionSnapshotOptions {
    fn default() -> Self {
        Self {
            compact: None,
            diff: None,
            scope_modal: None,
            include_snapshot: true,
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
    pub recovered_from_reaped_tab: Option<String>,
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
            recovered_from_reaped_tab: None,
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
