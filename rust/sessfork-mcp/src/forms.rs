use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;

pub const MAX_FORM_FILL_FIELDS: usize = 40;
pub const MAX_HANDOFF_UPLOADS: usize = 8;
pub const MAX_FIELD_WAIT_AFTER_MS: u64 = 5_000;
const MAX_INSPECT_CHARS: usize = 32_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormFieldMode {
    Auto,
    Text,
    Select,
    Checkbox,
    Radio,
    Richtext,
    Combobox,
}

impl FormFieldMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Text => "text",
            Self::Select => "select",
            Self::Checkbox => "checkbox",
            Self::Radio => "radio",
            Self::Richtext => "richtext",
            Self::Combobox => "combobox",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "text" | "textbox" | "input" | "textarea" => Ok(Self::Text),
            "select" | "dropdown" => Ok(Self::Select),
            "checkbox" | "switch" => Ok(Self::Checkbox),
            "radio" => Ok(Self::Radio),
            "richtext" | "editor" | "contenteditable" | "codemirror" => Ok(Self::Richtext),
            "combobox" | "autocomplete" => Ok(Self::Combobox),
            other => Err(format!(
                "Unsupported field mode '{}' (allowed: auto, text, select, checkbox, radio, richtext, combobox)",
                other
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileValueSpec {
    pub path: PathBuf,
    pub json_pointer: Option<String>,
    pub markdown_section: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormFillField {
    pub ref_id: Option<String>,
    pub selector: Option<String>,
    pub label: Option<String>,
    pub mode: FormFieldMode,
    pub value: Option<String>,
    pub checked: Option<bool>,
    pub option_label: Option<String>,
    pub value_from_file: Option<FileValueSpec>,
    pub clear: bool,
    pub wait_after_ms: u64,
}

pub struct ResolvedFormField {
    pub display_target: String,
    pub ref_id: Option<String>,
    pub selector: Option<String>,
    pub label: Option<String>,
    pub mode: FormFieldMode,
    pub value: Option<String>,
    pub checked: Option<bool>,
    pub option_label: Option<String>,
    pub clear: bool,
    pub wait_after_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffUploadSpec {
    pub ref_id: Option<String>,
    pub selector: Option<String>,
    pub paths: Vec<PathBuf>,
}

pub fn parse_handoff_uploads(
    uploads_val: Option<&Value>,
) -> Result<Vec<HandoffUploadSpec>, String> {
    let Some(val) = uploads_val else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let Some(arr) = val.as_array() else {
        return Err("Parameter 'uploads' must be a JSON array".to_string());
    };
    if arr.len() > MAX_HANDOFF_UPLOADS {
        return Err(format!(
            "Parameter 'uploads' accepts at most {} entries per handoff (got {})",
            MAX_HANDOFF_UPLOADS,
            arr.len()
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let step_no = idx + 1;
        let Some(obj) = item.as_object() else {
            return Err(format!("Upload spec {} must be a JSON object", step_no));
        };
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
        let Some(paths_arr) = obj.get("paths").and_then(|v| v.as_array()) else {
            return Err(format!(
                "Upload spec {} requires a non-empty 'paths' string array",
                step_no
            ));
        };
        if paths_arr.is_empty() {
            return Err(format!(
                "Upload spec {} requires a non-empty 'paths' string array",
                step_no
            ));
        }
        let mut paths = Vec::with_capacity(paths_arr.len());
        for p in paths_arr {
            let Some(s) = p.as_str() else {
                return Err(format!(
                    "Upload spec {} 'paths' entries must be strings",
                    step_no
                ));
            };
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.contains('\0') {
                return Err(format!(
                    "Upload spec {} contains an empty or invalid path",
                    step_no
                ));
            }
            paths.push(PathBuf::from(trimmed));
        }
        out.push(HandoffUploadSpec {
            ref_id,
            selector,
            paths,
        });
    }
    Ok(out)
}

/// Async/sync JS helper called via `Runtime.callFunctionOn` on a resolved DOM node (`this`)
/// to compute a portable unique CSS selector for transferring element targets across browser windows.
pub fn unique_selector_for_object_js() -> &'static str {
    r##"function() {
  if (!this || this.nodeType !== 1) return null;
  const cssEscape = (v) => (typeof CSS !== "undefined" && typeof CSS.escape === "function")
    ? CSS.escape(v)
    : String(v).replace(/[^a-zA-Z0-9_-]/g, (c) => "\\" + c);
  const isUniq = (s) => { try { return document.querySelectorAll(s).length === 1; } catch (_) { return false; } };
  if (this.id) {
    const s = "#" + cssEscape(this.id);
    if (isUniq(s)) return s;
  }
  const nameAttr = this.getAttribute && this.getAttribute("name");
  const tag = String(this.tagName || "").toLowerCase();
  if (nameAttr) {
    const s = tag + '[name="' + String(nameAttr).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"]';
    if (isUniq(s)) return s;
  }
  const parts = [];
  let cur = this;
  while (cur && cur.nodeType === 1 && cur !== document.documentElement) {
    let seg = String(cur.tagName || "").toLowerCase();
    if (cur.id) {
      const anc = "#" + cssEscape(cur.id) + (parts.length ? (" > " + parts.join(" > ")) : "");
      if (isUniq(anc)) return anc;
    }
    if (cur.parentElement) {
      let idx = 1;
      let sib = cur.previousElementSibling;
      while (sib) {
        if (sib.tagName === cur.tagName) idx++;
        sib = sib.previousElementSibling;
      }
      seg += ":nth-of-type(" + idx + ")";
    }
    parts.unshift(seg);
    const cand = parts.join(" > ");
    if (isUniq(cand)) return cand;
    cur = cur.parentElement;
  }
  return parts.length ? parts.join(" > ") : null;
}"##
}

pub fn parse_form_fill_fields(fields_val: &Value) -> Result<Vec<FormFillField>, String> {
    let Some(arr) = fields_val.as_array() else {
        return Err("Parameter 'fields' must be a non-empty JSON array".to_string());
    };
    if arr.is_empty() {
        return Err("Parameter 'fields' must be a non-empty JSON array".to_string());
    }
    if arr.len() > MAX_FORM_FILL_FIELDS {
        return Err(format!(
            "Parameter 'fields' accepts at most {} entries per call (got {})",
            MAX_FORM_FILL_FIELDS,
            arr.len()
        ));
    }

    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let step_no = idx + 1;
        let Some(obj) = item.as_object() else {
            return Err(format!("Form field {} must be a JSON object", step_no));
        };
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
        let label = obj
            .get("label")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        if ref_id.is_none() && selector.is_none() && label.is_none() {
            return Err(format!(
                "Form field {} requires at least one of 'ref', 'selector', or 'label'",
                step_no
            ));
        }

        let mode = match obj.get("mode").and_then(|v| v.as_str()) {
            Some(raw) => {
                FormFieldMode::parse(raw).map_err(|e| format!("Form field {}: {}", step_no, e))?
            }
            None => FormFieldMode::Auto,
        };

        let value = match obj.get("value") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Number(n)) => Some(n.to_string()),
            Some(Value::Bool(b)) => Some(if *b { "true" } else { "false" }.to_string()),
            Some(_) => {
                return Err(format!(
                    "Form field {} 'value' must be a string, number, or boolean",
                    step_no
                ));
            }
        };

        let checked = match obj.get("checked") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(b)) => Some(*b),
            Some(_) => {
                return Err(format!(
                    "Form field {} 'checked' must be a boolean",
                    step_no
                ));
            }
        };

        let option_label = obj
            .get("optionLabel")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let value_from_file = match obj.get("valueFromFile") {
            None | Some(Value::Null) => None,
            Some(Value::String(raw_path)) => {
                let trimmed = raw_path.trim();
                if trimmed.is_empty() || trimmed.contains('\0') {
                    return Err(format!(
                        "Form field {} 'valueFromFile' must be a valid non-empty path",
                        step_no
                    ));
                }
                let json_pointer = obj
                    .get("jsonPointer")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                let markdown_section = obj
                    .get("markdownSection")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                if json_pointer.is_some() && markdown_section.is_some() {
                    return Err(format!(
                        "Form field {} cannot specify both 'jsonPointer' and 'markdownSection'",
                        step_no
                    ));
                }
                Some(FileValueSpec {
                    path: PathBuf::from(trimmed),
                    json_pointer,
                    markdown_section,
                })
            }
            Some(_) => {
                return Err(format!(
                    "Form field {} 'valueFromFile' must be a file path string",
                    step_no
                ));
            }
        };

        if value.is_some() && value_from_file.is_some() {
            return Err(format!(
                "Form field {} cannot specify both 'value' and 'valueFromFile'",
                step_no
            ));
        }

        if value.is_none()
            && value_from_file.is_none()
            && checked.is_none()
            && option_label.is_none()
        {
            return Err(format!(
                "Form field {} requires 'value', 'valueFromFile', 'checked', or 'optionLabel'",
                step_no
            ));
        }

        let clear = obj.get("clear").and_then(|v| v.as_bool()).unwrap_or(true);
        let wait_after_ms = match obj.get("waitAfterMs") {
            None | Some(Value::Null) => 0,
            Some(v) => {
                let Some(ms) = v.as_u64() else {
                    return Err(format!(
                        "Form field {} 'waitAfterMs' must be an integer between 0 and {}",
                        step_no, MAX_FIELD_WAIT_AFTER_MS
                    ));
                };
                if ms > MAX_FIELD_WAIT_AFTER_MS {
                    return Err(format!(
                        "Form field {} 'waitAfterMs' ({}) exceeds max {}ms",
                        step_no, ms, MAX_FIELD_WAIT_AFTER_MS
                    ));
                }
                ms
            }
        };
        out.push(FormFillField {
            ref_id,
            selector,
            label,
            mode,
            value,
            checked,
            option_label,
            value_from_file,
            clear,
            wait_after_ms,
        });
    }
    Ok(out)
}

/// Extract a scalar string (or number/bool converted to string) from JSON via RFC 6901 pointer.
pub fn extract_json_pointer(raw_json: &str, pointer: &str) -> Result<String, String> {
    let parsed: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("Invalid JSON file: {}", e))?;
    let trimmed = pointer.trim();
    let normalized = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{}", trimmed)
    };
    let Some(target) = parsed.pointer(&normalized) else {
        return Err(format!("JSON pointer '{}' not found in file", normalized));
    };
    match target {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(if *b { "true" } else { "false" }.to_string()),
        Value::Null => Err(format!("JSON pointer '{}' resolved to null", normalized)),
        Value::Array(_) | Value::Object(_) => Err(format!(
            "JSON pointer '{}' resolved to a non-scalar container; point directly to a string/number/boolean field",
            normalized
        )),
    }
}

/// Extract the body of the first ATX Markdown heading whose text matches `heading_query`
/// (case-insensitive substring), up to the next heading of equal or higher level.
pub fn extract_markdown_section(md: &str, heading_query: &str) -> Result<String, String> {
    let needle = heading_query.trim().to_lowercase();
    if needle.is_empty() {
        return Err("markdownSection cannot be empty".to_string());
    }
    let mut capturing_level: Option<usize> = None;
    let mut lines: Vec<&str> = Vec::new();
    let mut in_fence = false;

    for line in md.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            if capturing_level.is_some() {
                lines.push(line);
            }
            continue;
        }
        if !in_fence && trimmed.starts_with('#') {
            let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
            if (1..=6).contains(&hashes) {
                let rest = &trimmed[hashes..];
                if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                    let heading_text = rest.trim().to_lowercase();
                    if let Some(level) = capturing_level {
                        if hashes <= level {
                            break;
                        }
                    } else if heading_text.contains(&needle) {
                        capturing_level = Some(hashes);
                        continue;
                    }
                }
            }
        }
        if capturing_level.is_some() {
            lines.push(line);
        }
    }

    if capturing_level.is_none() {
        return Err(format!(
            "Markdown section matching '{}' not found in file",
            heading_query.trim()
        ));
    }
    Ok(lines.join("\n").trim().to_string())
}

/// Reject dangerous executable tags, entity-obfuscated dangerous URIs, and inline `on*` event
/// attributes before injecting HTML into rich-text editors.
pub fn contains_dangerous_html(html: &str) -> bool {
    let low = html.to_ascii_lowercase();
    for tag_pat in [
        "<script", "<iframe", "<object", "<embed", "<svg", "<math", "<style", "<base", "<meta",
        "<link", "<form",
    ] {
        if low.contains(tag_pat) {
            return true;
        }
    }

    // Check dangerous URI schemes and HTML entity obfuscation inside attribute contexts.
    let compact_ws: String = low
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .collect();
    if compact_ws.contains("srcdoc=")
        || compact_ws.contains("formaction=")
        || compact_ws.contains("xlink:href=")
    {
        return true;
    }
    for attr_prefix in ["href=", "src="] {
        let mut search_from = 0usize;
        while let Some(pos) = compact_ws[search_from..].find(attr_prefix) {
            let val_start = search_from + pos + attr_prefix.len();
            let raw_val = &compact_ws[val_start..];
            let unquoted = raw_val
                .strip_prefix('"')
                .or_else(|| raw_val.strip_prefix('\''))
                .unwrap_or(raw_val);
            if unquoted.starts_with("javascript:")
                || unquoted.starts_with("vbscript:")
                || unquoted.starts_with("data:text/html")
                || unquoted.starts_with("&#")
                || unquoted.contains("&colon;")
                || unquoted.contains("&tab;")
                || unquoted.contains("&newline;")
            {
                return true;
            }
            search_from = val_start;
        }
    }

    // Scan `<tag ...>` segments for `on[a-z]+=` attributes.
    let bytes = low.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let mut j = i + 1;
            let mut in_sq = false;
            let mut in_dq = false;
            while j < bytes.len() {
                let b = bytes[j];
                if b == b'\'' && !in_dq {
                    in_sq = !in_sq;
                } else if b == b'"' && !in_sq {
                    in_dq = !in_dq;
                } else if b == b'>' && !in_sq && !in_dq {
                    break;
                }
                j += 1;
            }
            let tag_slice = &low[i..j.min(low.len())];
            if has_inline_event_attr(tag_slice) {
                return true;
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    false
}

fn has_inline_event_attr(tag_slice: &str) -> bool {
    let b = tag_slice.as_bytes();
    let mut idx = 0usize;
    while idx + 3 < b.len() {
        if (idx == 0 || !b[idx - 1].is_ascii_alphanumeric())
            && b[idx] == b'o'
            && b[idx + 1] == b'n'
            && b[idx + 2].is_ascii_lowercase()
        {
            let mut k = idx + 2;
            while k < b.len() && b[k].is_ascii_lowercase() {
                k += 1;
            }
            let mut ws = k;
            while ws < b.len() && b[ws].is_ascii_whitespace() {
                ws += 1;
            }
            if ws < b.len() && b[ws] == b'=' {
                return true;
            }
        }
        idx += 1;
    }
    false
}

pub fn build_inspect_forms_expression(selector: Option<&str>) -> Result<String, String> {
    let sel_json = match selector.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => {
            serde_json::to_string(s).map_err(|e| format!("Invalid selector encoding: {}", e))?
        }
        None => "null".to_string(),
    };

    Ok(format!(
        r##"(() => {{
  const scopeSel = {sel_json};
  const root = scopeSel ? document.querySelector(scopeSel) : (document.body || document.documentElement);
  if (!root) {{
    return {{ ok: false, error: scopeSel ? ("No element matched CSS selector: " + scopeSel) : "Document has no body" }};
  }}

  function clean(s) {{
    return String(s || "").replace(/[\uE000-\uF8FF]/g, " ").replace(/\s+/g, " ").trim();
  }}

  function cssEscape(val) {{
    if (typeof CSS !== "undefined" && typeof CSS.escape === "function") return CSS.escape(val);
    return String(val).replace(/[^a-zA-Z0-9_-]/g, (c) => "\\" + c);
  }}

  function isUnique(sel) {{
    try {{ return document.querySelectorAll(sel).length === 1; }} catch (_) {{ return false; }}
  }}

  function buildUniqueSelector(el) {{
    if (!el || el.nodeType !== 1) return "";
    if (el.id) {{
      const s = "#" + cssEscape(el.id);
      if (isUnique(s)) return s;
    }}
    const nameAttr = el.getAttribute && el.getAttribute("name");
    const tag = String(el.tagName || "").toLowerCase();
    if (nameAttr) {{
      const s = tag + '[name="' + String(nameAttr).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"]';
      if (isUnique(s)) return s;
    }}
    const parts = [];
    let cur = el;
    while (cur && cur.nodeType === 1 && cur !== document.documentElement) {{
      let seg = String(cur.tagName || "").toLowerCase();
      if (cur.id) {{
        const anchored = "#" + cssEscape(cur.id) + (parts.length ? (" > " + parts.join(" > ")) : "");
        if (isUnique(anchored)) return anchored;
      }}
      if (cur.parentElement) {{
        let idx = 1;
        let sib = cur.previousElementSibling;
        while (sib) {{
          if (sib.tagName === cur.tagName) idx++;
          sib = sib.previousElementSibling;
        }}
        seg += ":nth-of-type(" + idx + ")";
      }}
      parts.unshift(seg);
      const cand = parts.join(" > ");
      if (isUnique(cand)) return cand;
      cur = cur.parentElement;
    }}
    return parts.join(" > ");
  }}

  function isHiddenEl(el) {{
    if (!el || el.nodeType !== 1) return true;
    let cur = el;
    while (cur && cur.nodeType === 1) {{
      if (cur.hidden) return true;
      const ariaHidden = cur.getAttribute && cur.getAttribute("aria-hidden");
      if (ariaHidden === "true") return true;
      const st = cur.style;
      if (st && (st.display === "none" || st.visibility === "hidden")) return true;
      if (cur === document.body) break;
      cur = cur.parentElement;
    }}
    return false;
  }}

  function findLabelText(el) {{
    if (el.id) {{
      try {{
        const lbl = document.querySelector('label[for="' + cssEscape(el.id) + '"]');
        if (lbl) {{
          const t = clean(lbl.innerText || lbl.textContent);
          if (t) return t;
        }}
      }} catch (_) {{}}
    }}
    const wrapLbl = el.closest && el.closest("label");
    if (wrapLbl) {{
      const clone = wrapLbl.cloneNode(true);
      clone.querySelectorAll("input,select,textarea,button").forEach((n) => n.remove());
      const t = clean(clone.innerText || clone.textContent);
      if (t) return t;
    }}
    const ariaLbl = clean(el.getAttribute && el.getAttribute("aria-label"));
    if (ariaLbl) return ariaLbl;
    const lby = el.getAttribute && el.getAttribute("aria-labelledby");
    if (lby) {{
      const txt = lby.split(/\s+/).map((id) => {{
        const refEl = document.getElementById(id);
        return refEl ? clean(refEl.innerText || refEl.textContent) : "";
      }}).filter(Boolean).join(" ");
      if (txt) return txt;
    }}
    return clean(
      (el.getAttribute && (el.getAttribute("placeholder") || el.getAttribute("title") || el.getAttribute("name")))
      || el.innerText || el.textContent || ""
    );
  }}

  function isSecretControl(el, ctrlType) {{
    if (ctrlType === "password") return true;
    const ac = String((el.getAttribute && el.getAttribute("autocomplete")) || "").toLowerCase();
    if (/password|cc-|one-time-code/.test(ac)) return true;
    const nm = String((el.getAttribute && el.getAttribute("name")) || "") + " " + String(el.id || "");
    return /(?:password|passwd|secret|token|csrf)/i.test(nm);
  }}

  function findNearbyError(el) {{
    const vm = typeof el.validationMessage === "string" ? clean(el.validationMessage) : "";
    if (vm) return vm;
    const dby = el.getAttribute && el.getAttribute("aria-describedby");
    if (el.getAttribute && el.getAttribute("aria-invalid") === "true" && dby) {{
      const msg = dby.split(/\s+/).map((id) => {{
        const n = document.getElementById(id);
        return n ? clean(n.innerText || n.textContent) : "";
      }}).filter(Boolean).join(" ");
      if (msg) return msg;
    }}
    const container = el.closest && el.closest(".el-form-item, .ant-form-item, .arco-form-item, .form-group, fieldset, form > div");
    if (container) {{
      const errNode = container.querySelector('.el-form-item__error, .ant-form-explain, .ant-form-item-explain-error, .arco-form-message, [role="alert"], .error-msg, .invalid-feedback');
      if (errNode) {{
        const t = clean(errNode.innerText || errNode.textContent);
        if (t) return t;
      }}
    }}
    return "";
  }}

  const CONTROL_SEL = [
    "input",
    "textarea",
    "select",
    "[contenteditable='true']",
    "[contenteditable='']",
    ".CodeMirror",
    "[role='combobox']",
    "[role='checkbox']",
    "[role='radio']",
    "[role='switch']",
    "button[type='submit']",
    "input[type='submit']",
    "form button"
  ].join(", ");

  function collectControls(container, ownerForm) {{
    const raw = Array.from(container.querySelectorAll(CONTROL_SEL));
    const seen = new Set();
    const out = [];
    for (const el of raw) {{
      if (seen.has(el)) continue;
      if (ownerForm === null && el.closest("form")) continue;
      const tag = String(el.tagName || "").toUpperCase();
      if (tag === "TEXTAREA" && el.closest(".CodeMirror")) continue;
      const parentCombo = el.closest && el.closest('[role="combobox"]');
      if (parentCombo && parentCombo !== el) continue;
      const rawType = tag === "INPUT" ? String(el.type || "text").toLowerCase() : "";
      if (tag === "INPUT" && rawType === "hidden") continue;
      const isFile = tag === "INPUT" && rawType === "file";
      if (!isFile && isHiddenEl(el)) {{
        const role = String((el.getAttribute && el.getAttribute("role")) || "").toLowerCase();
        const assocLbl = (el.id && document.querySelector('label[for="' + cssEscape(el.id) + '"]')) || el.closest("label");
        let hasVisLbl = Boolean(assocLbl && !isHiddenEl(assocLbl));
        if (!hasVisLbl) {{
          const lby = el.getAttribute && el.getAttribute("aria-labelledby");
          if (lby) {{
            hasVisLbl = lby.split(/\s+/).some((id) => {{
              const refEl = id ? document.getElementById(id) : null;
              return Boolean(refEl && !isHiddenEl(refEl));
            }});
          }}
        }}
        if (!((tag === "SELECT" || rawType === "checkbox" || rawType === "radio" || role === "checkbox" || role === "radio" || role === "switch") && hasVisLbl)) continue;
      }}
      seen.add(el);

      let ctrlType = tag.toLowerCase();
      if (el.classList && el.classList.contains("CodeMirror")) {{
        ctrlType = "richtext";
      }} else if (el.getAttribute && (el.getAttribute("contenteditable") === "true" || el.getAttribute("contenteditable") === "")) {{
        ctrlType = "richtext";
      }} else if (el.getAttribute && el.getAttribute("role") === "combobox") {{
        ctrlType = "combobox";
      }} else if (el.getAttribute && el.getAttribute("role") === "checkbox") {{
        ctrlType = "checkbox";
      }} else if (el.getAttribute && el.getAttribute("role") === "radio") {{
        ctrlType = "radio";
      }} else if (el.getAttribute && el.getAttribute("role") === "switch") {{
        ctrlType = "checkbox";
      }} else if (tag === "INPUT") {{
        ctrlType = rawType || "text";
      }} else if (tag === "BUTTON") {{
        ctrlType = "button";
      }}

      const sel = buildUniqueSelector(el);
      if (!sel) continue;

      const label = findLabelText(el).slice(0, 120);
      const name = clean(el.getAttribute && el.getAttribute("name")).slice(0, 80);
      const placeholder = clean(el.getAttribute && el.getAttribute("placeholder")).slice(0, 80);
      const required = Boolean(el.required || (el.getAttribute && el.getAttribute("aria-required") === "true"));
      const disabled = Boolean(el.disabled || (el.getAttribute && el.getAttribute("aria-disabled") === "true"));
      const readonly = Boolean(el.readOnly || (el.getAttribute && el.getAttribute("aria-readonly") === "true"));
      const checked = (ctrlType === "checkbox" || ctrlType === "radio")
        ? Boolean(el.checked || (el.getAttribute && el.getAttribute("aria-checked") === "true"))
        : null;
      const maxLen = (typeof el.maxLength === "number" && el.maxLength > 0 && el.maxLength < 1000000) ? el.maxLength : null;

      let options = undefined;
      if (tag === "SELECT") {{
        options = Array.from(el.options || []).slice(0, 40).map((o) => ({{
          value: String(o.value || ""),
          label: clean(o.textContent || o.label || "").slice(0, 80),
          selected: Boolean(o.selected)
        }}));
      }}

      let rawVal = "";
      if (el.classList && el.classList.contains("CodeMirror") && el.CodeMirror && typeof el.CodeMirror.getValue === "function") {{
        rawVal = String(el.CodeMirror.getValue() || "");
      }} else if (ctrlType === "richtext") {{
        rawVal = String(el.innerText || el.textContent || "");
      }} else if (ctrlType === "combobox") {{
        const innerInput = (tag !== "INPUT" && tag !== "TEXTAREA" && el.querySelector)
          ? el.querySelector("input, textarea")
          : null;
        rawVal = String((innerInput && innerInput.value) || el.value || el.innerText || el.textContent || "");
      }} else if (ctrlType === "file") {{
        rawVal = el.files && el.files.length ? Array.from(el.files).map((f) => f.name).join(", ") : "";
      }} else if (ctrlType !== "button") {{
        rawVal = String(el.value || "");
      }}

      const secret = isSecretControl(el, ctrlType);
      const cleanedVal = secret ? "" : clean(rawVal);
      const valLen = secret ? rawVal.length : Array.from(cleanedVal).length;
      const valuePreview = secret ? "" : Array.from(cleanedVal).slice(0, 80).join("");
      const error = findNearbyError(el).slice(0, 140);

      out.push({{
        selector: sel,
        type: ctrlType,
        label,
        name,
        placeholder,
        required,
        disabled,
        readonly,
        checked,
        maxLen,
        secret,
        valLen,
        valuePreview,
        options,
        error
      }});
      if (out.length >= 80) break;
    }}
    return out;
  }}

  const groups = [];
  const formEls = Array.from(root.querySelectorAll("form"));
  formEls.forEach((f, idx) => {{
    if (isHiddenEl(f)) return;
    const fields = collectControls(f, f);
    if (!fields.length) return;
    const title = clean(
      f.getAttribute("aria-label")
      || (f.querySelector("h1,h2,h3,legend") && f.querySelector("h1,h2,h3,legend").innerText)
      || f.id
      || f.getAttribute("name")
      || ("Form " + (idx + 1))
    ).slice(0, 80);
    groups.push({{ title, action: clean(f.getAttribute("action") || "").slice(0, 120), fields }});
  }});

  const standalone = collectControls(root, null);
  if (standalone.length) {{
    groups.push({{ title: "Standalone Controls", action: "", fields: standalone }});
  }}

  const directEmails = [];
  const seenEmails = new Set();
  const mailLinks = Array.from(root.querySelectorAll('a[href]'));
  for (const a of mailLinks) {{
    if (isHiddenEl(a)) continue;
    const rawAttr = String(a.getAttribute("href") || "").trim();
    if (!/^mailto:/i.test(rawAttr)) continue;
    let rawAddr = rawAttr.replace(/^mailto:/i, "").split("?")[0];
    try {{ rawAddr = decodeURIComponent(rawAddr); }} catch (_) {{}}
    const addr = clean(rawAddr).toLowerCase();
    if (addr && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(addr) && !seenEmails.has(addr)) {{
      seenEmails.add(addr);
      directEmails.push(addr.slice(0, 100));
      if (directEmails.length >= 5) break;
    }}
  }}

  const captchaProviders = [];
  const rcFrames = Array.from(root.querySelectorAll('iframe[src*="recaptcha"], .g-recaptcha'));
  const hasInteractiveRecaptcha = rcFrames.some((el) => {{
    if (isHiddenEl(el) || (el.closest && el.closest(".grecaptcha-badge"))) return false;
    const src = String((el.getAttribute && el.getAttribute("src")) || "");
    const size = String((el.getAttribute && el.getAttribute("data-size")) || "");
    return !src.includes("size=invisible") && size !== "invisible";
  }});
  if (hasInteractiveRecaptcha) {{
    captchaProviders.push("reCAPTCHA");
  }}
  if (root.querySelector('iframe[src*="hcaptcha"], .h-captcha')) {{
    captchaProviders.push("hCaptcha");
  }}
  if (root.querySelector('iframe[src*="challenges.cloudflare.com"], .cf-turnstile')) {{
    captchaProviders.push("Cloudflare Turnstile");
  }}

  return {{ ok: true, groups, directEmails, captchaProviders }};
}})()"##,
        sel_json = sel_json
    ))
}

fn escape_inline_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' | '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

pub fn format_inspect_forms_response(
    url: &str,
    parsed: &Value,
    selector_ref_map: &mut HashMap<String, String>,
) -> Result<String, String> {
    if !parsed.is_object() {
        return Err("Failed to parse form inspector output: expected JSON object".to_string());
    }
    if parsed.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        let msg = parsed
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown form inspection error");
        return Err(msg.to_string());
    }

    let groups = parsed
        .get("groups")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let direct_emails: Vec<String> = parsed
        .get("directEmails")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .map(escape_inline_quoted)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let captcha_providers: Vec<String> = parsed
        .get("captchaProviders")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .map(escape_inline_quoted)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let mut meta_lines = String::new();
    if !direct_emails.is_empty() {
        meta_lines.push_str(&format!("- Direct Emails: {}\n", direct_emails.join(", ")));
    }
    if !captcha_providers.is_empty() {
        meta_lines.push_str(&format!(
            "- CAPTCHA Hint: detected {} (do NOT bypass; prefer Direct Emails or browser_handoff)\n",
            captcha_providers.join(", ")
        ));
    }

    // Always clear stale f* refs on fresh inspection (even when groups is empty), keeping table t* refs intact.
    selector_ref_map.retain(|k, _| !k.starts_with('f'));

    if groups.is_empty() {
        return Ok(format!(
            "### Forms on {}\n{}(no visible forms or interactive controls found)\n",
            url, meta_lines
        ));
    }

    let mut out = format!(
        "### Forms on {} ({} group(s))\n{}",
        url,
        groups.len(),
        meta_lines
    );
    let mut next_idx = 1usize;
    let mut truncated = false;

    for g in groups {
        if truncated {
            break;
        }
        let title = g.get("title").and_then(|v| v.as_str()).unwrap_or("Form");
        let action = g.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let hdr = if action.is_empty() {
            format!("\n#### {}\n", title)
        } else {
            format!("\n#### {} (action={})\n", title, action)
        };
        if out.len() + hdr.len() > MAX_INSPECT_CHARS {
            truncated = true;
            break;
        }
        out.push_str(&hdr);

        let fields = g
            .get("fields")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for f in fields {
            let Some(sel) = f.get("selector").and_then(|v| v.as_str()) else {
                continue;
            };
            let ref_id = format!("f{}", next_idx);
            next_idx += 1;
            selector_ref_map.insert(ref_id.clone(), sel.to_string());

            let ftype = f.get("type").and_then(|v| v.as_str()).unwrap_or("text");
            let label = escape_inline_quoted(f.get("label").and_then(|v| v.as_str()).unwrap_or(""));
            let name = escape_inline_quoted(f.get("name").and_then(|v| v.as_str()).unwrap_or(""));
            let placeholder =
                escape_inline_quoted(f.get("placeholder").and_then(|v| v.as_str()).unwrap_or(""));
            let required = f.get("required").and_then(|v| v.as_bool()).unwrap_or(false);
            let disabled = f.get("disabled").and_then(|v| v.as_bool()).unwrap_or(false);
            let readonly = f.get("readonly").and_then(|v| v.as_bool()).unwrap_or(false);
            let secret = f.get("secret").and_then(|v| v.as_bool()).unwrap_or(false);
            let val_len = f.get("valLen").and_then(|v| v.as_u64()).unwrap_or(0);
            let preview =
                escape_inline_quoted(f.get("valuePreview").and_then(|v| v.as_str()).unwrap_or(""));
            let err = escape_inline_quoted(f.get("error").and_then(|v| v.as_str()).unwrap_or(""));

            let mut line = format!("- {} \"{}\"", ftype, label);
            if !name.is_empty() && name != label {
                line.push_str(&format!(" name=\"{}\"", name));
            }
            if !placeholder.is_empty() && placeholder != label {
                line.push_str(&format!(" placeholder=\"{}\"", placeholder));
            }
            if let Some(max_len) = f.get("maxLen").and_then(|v| v.as_u64()) {
                line.push_str(&format!(" maxLen={}", max_len));
            }
            if required {
                line.push_str(" [required]");
            }
            if disabled {
                line.push_str(" [disabled]");
            }
            if readonly {
                line.push_str(" [readonly]");
            }
            if let Some(chk) = f.get("checked").and_then(|v| v.as_bool()) {
                line.push_str(if chk { " [checked]" } else { " [unchecked]" });
            }
            if secret {
                line.push_str(&format!(" value=[REDACTED len={}]", val_len));
            } else if val_len > 0 {
                if val_len > 80 {
                    line.push_str(&format!(" value=\"{}...\" (len={})", preview, val_len));
                } else {
                    line.push_str(&format!(" value=\"{}\"", preview));
                }
            }
            if let Some(opts) = f.get("options").and_then(|v| v.as_array()) {
                let mut rendered_opts = Vec::with_capacity(opts.len().min(12));
                for o in opts.iter().take(12) {
                    let ov =
                        escape_inline_quoted(o.get("value").and_then(|v| v.as_str()).unwrap_or(""));
                    let ol =
                        escape_inline_quoted(o.get("label").and_then(|v| v.as_str()).unwrap_or(""));
                    let sel_mark = if o.get("selected").and_then(|v| v.as_bool()) == Some(true) {
                        "*"
                    } else {
                        ""
                    };
                    rendered_opts.push(format!("{}{}:{}", sel_mark, ov, ol));
                }
                if opts.len() > 12 {
                    rendered_opts.push(format!("...(+{} more)", opts.len() - 12));
                }
                line.push_str(&format!(" options=[{}]", rendered_opts.join(", ")));
            }
            if !err.is_empty() {
                line.push_str(&format!(" error=\"{}\"", err));
            }
            line.push_str(&format!(" [ref={}]\n", ref_id));

            if out.len() + line.len() > MAX_INSPECT_CHARS {
                truncated = true;
                break;
            }
            out.push_str(&line);
        }
    }

    if truncated {
        out.push_str("... (forms truncated)\n");
    }
    Ok(out)
}

const FILL_COMMON_HELPERS_JS: &str = r##"
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const clean = (s) => String(s || "").replace(/[\uE000-\uF8FF]/g, " ").replace(/\s+/g, " ").trim();
  const isVisible = (node) => {
    if (!node || node.nodeType !== 1) return false;
    let cur = node;
    while (cur && cur.nodeType === 1) {
      if (cur.hidden) return false;
      if (cur.getAttribute && cur.getAttribute("aria-hidden") === "true") return false;
      const st = cur.style;
      if (st && (st.display === "none" || st.visibility === "hidden")) return false;
      const cl = cur.classList;
      if (cl && (cl.contains("ant-select-dropdown-hidden") || cl.contains("hidden"))) return false;
      if (cur === document.body) break;
      cur = cur.parentElement;
    }
    return true;
  };
  const buildUniqueOwnerSelector = (el) => {
    if (!el || el.nodeType !== 1) return null;
    const doc = el.ownerDocument || document;
    const cssEscape = (v) => (typeof CSS !== "undefined" && typeof CSS.escape === "function")
      ? CSS.escape(v)
      : String(v).replace(/[^a-zA-Z0-9_-]/g, (c) => "\\" + c);
    const isUniq = (s) => { try { return doc.querySelectorAll(s).length === 1; } catch (_) { return false; } };
    if (el.id) {
      const s = "#" + cssEscape(el.id);
      if (isUniq(s)) return s;
    }
    const parts = [];
    let cur = el;
    while (cur && cur.nodeType === 1 && cur !== doc.documentElement) {
      let seg = String(cur.tagName || "").toLowerCase();
      if (cur.id) {
        const anchored = "#" + cssEscape(cur.id) + (parts.length ? (" > " + parts.join(" > ")) : "");
        if (isUniq(anchored)) return anchored;
      }
      if (cur.parentElement) {
        let idx = 1;
        let sib = cur.previousElementSibling;
        while (sib) {
          if (sib.tagName === cur.tagName) idx++;
          sib = sib.previousElementSibling;
        }
        seg += ":nth-of-type(" + idx + ")";
      }
      parts.unshift(seg);
      const cand = parts.join(" > ");
      if (isUniq(cand)) return cand;
      cur = cur.parentElement;
    }
    return parts.length ? parts.join(" > ") : null;
  };
  const setNativeVal = (el, nextVal) => {
    const ownerWin = (el.ownerDocument && el.ownerDocument.defaultView) || window;
    const EvCtor = (ownerWin && ownerWin.Event) || Event;
    const t = String(el.tagName || "").toUpperCase();
    const proto = t === "TEXTAREA"
      ? ((ownerWin && ownerWin.HTMLTextAreaElement) || window.HTMLTextAreaElement).prototype
      : (t === "SELECT"
        ? ((ownerWin && ownerWin.HTMLSelectElement) || window.HTMLSelectElement).prototype
        : ((ownerWin && ownerWin.HTMLInputElement) || window.HTMLInputElement).prototype);
    const desc = proto ? Object.getOwnPropertyDescriptor(proto, "value") : null;
    if (desc && typeof desc.set === "function") {
      desc.set.call(el, nextVal);
    } else {
      el.value = nextVal;
    }
    el.dispatchEvent(new EvCtor("input", { bubbles: true }));
    el.dispatchEvent(new EvCtor("change", { bubbles: true }));
  };
  const findAssociatedLabel = (el) => {
    const doc = (el && el.ownerDocument) || document;
    if (el.id) {
      try {
        const escaped = (typeof CSS !== "undefined" && CSS.escape) ? CSS.escape(el.id) : el.id;
        const lbl = doc.querySelector('label[for="' + escaped + '"]');
        if (lbl) return lbl;
      } catch (_) {}
    }
    return el.closest ? el.closest("label") : null;
  };
  const dispatchBlur = (el) => {
    if (!el) return;
    const doc = el.ownerDocument || document;
    const ownerWin = (doc && doc.defaultView) || window;
    const EvCtor = (ownerWin && ownerWin.Event) || Event;
    const FocusEvCtor = (ownerWin && ownerWin.FocusEvent) || (typeof FocusEvent !== "undefined" ? FocusEvent : EvCtor);
    try {
      if (typeof el.blur === "function" && doc.activeElement === el) {
        el.blur();
      }
    } catch (_) {}
    el.dispatchEvent(new EvCtor("blur", { bubbles: true }));
    try {
      el.dispatchEvent(new FocusEvCtor("focusout", { bubbles: true }));
    } catch (_) {
      el.dispatchEvent(new EvCtor("focusout", { bubbles: true }));
    }
  };
  const countOccurrences = (haystackLow, needleLow) => {
    if (!haystackLow || !needleLow) return 0;
    let count = 0;
    let pos = 0;
    while (true) {
      const idx = haystackLow.indexOf(needleLow, pos);
      if (idx === -1) break;
      count++;
      pos = idx + needleLow.length;
    }
    return count;
  };
  const readAutoCompleteGroupText = (el) => {
    const autoCompleteHost = el && el.closest && el.closest("auto-complete");
    if (!autoCompleteHost) return "";
    let scope = autoCompleteHost;
    for (let depth = 0; depth < 2; depth++) {
      const parent = scope.parentElement;
      if (!parent || parent.tagName === "FORM" || parent.tagName === "BODY") break;
      const visibleInputs = parent.querySelectorAll("input:not([type=hidden]), textarea, select").length;
      if (visibleInputs > 1) break;
      scope = parent;
    }
    if (typeof document.createTreeWalker === "function" && typeof NodeFilter !== "undefined") {
      const chunks = [];
      const walker = document.createTreeWalker(scope, NodeFilter.SHOW_TEXT);
      let node;
      while ((node = walker.nextNode())) {
        const txt = clean(node.nodeValue || "");
        if (!txt) continue;
        const parentEl = node.parentElement;
        if (!parentEl || !isVisible(parentEl)) continue;
        if (typeof window.getComputedStyle === "function") {
          const cs = window.getComputedStyle(parentEl);
          if (cs && (cs.display === "none" || cs.visibility === "hidden")) continue;
        }
        if (parentEl.closest && parentEl.closest('[role="listbox"], [role="option"], [role="menu"], [role="menuitem"], .el-select-dropdown, .ant-select-dropdown')) {
          continue;
        }
        chunks.push(txt);
      }
      return clean(chunks.join(" "));
    }
    return typeof scope.innerText === "string"
      ? clean(scope.innerText)
      : clean(scope.textContent || "");
  };
  const prepareControl = (el, spec) => {
    const ownerFormEl = el.form || (el.closest && el.closest("form, [role='form'], [role='dialog']")) || null;
    const formSelector = buildUniqueOwnerSelector(ownerFormEl);
    const isDisabled = Boolean(
      el.disabled
      || (typeof el.matches === "function" && el.matches(":disabled"))
      || (el.getAttribute && el.getAttribute("aria-disabled") === "true")
    );
    if (isDisabled) return { earlyError: { ok: false, verified: false, retried: false, blocked: "disabled", error: "Control is disabled" } };
    const isReadonly = Boolean(
      el.readOnly || (el.getAttribute && el.getAttribute("aria-readonly") === "true")
    );
    if (isReadonly) return { earlyError: { ok: false, verified: false, retried: false, blocked: "readonly", error: "Control is readonly" } };
    const tag = String(el.tagName || "").toUpperCase();
    const rawType = tag === "INPUT" ? String(el.type || "text").toLowerCase() : "";
    const roleAttr = el.getAttribute ? String(el.getAttribute("role") || "").toLowerCase() : "";
    let mode = (spec && spec.mode) || "auto";
    if (mode === "auto") {
      if (el.classList && el.classList.contains("CodeMirror")) mode = "richtext";
      else if (el.getAttribute && (el.getAttribute("contenteditable") === "true" || el.getAttribute("contenteditable") === "")) mode = "richtext";
      else if (roleAttr === "combobox") mode = "combobox";
      else if (tag === "SELECT") mode = "select";
      else if (rawType === "checkbox" || roleAttr === "checkbox" || roleAttr === "switch") mode = "checkbox";
      else if (rawType === "radio" || roleAttr === "radio") mode = "radio";
      else mode = "text";
    } else if (mode === "select" && tag !== "SELECT" && roleAttr === "combobox") {
      mode = "combobox";
    } else if (mode === "combobox" && tag === "SELECT" && roleAttr !== "combobox") {
      mode = "select";
    } else if (
      mode === "text"
      && tag !== "INPUT"
      && tag !== "TEXTAREA"
      && ((el.classList && el.classList.contains("CodeMirror"))
        || (el.getAttribute && (el.getAttribute("contenteditable") === "true" || el.getAttribute("contenteditable") === "")))
    ) {
      mode = "richtext";
    }
    const controlKey = buildUniqueOwnerSelector(el);
    return { formSelector, tag, mode, controlKey };
  };
  const applyOnceOn = async (el, tag, mode, spec) => {
    if (typeof el.scrollIntoView === "function") {
      try { el.scrollIntoView({ block: "center" }); } catch (_) {}
    }
    if (mode === "checkbox" || mode === "radio") {
      const want = spec.checked !== null && spec.checked !== undefined
        ? Boolean(spec.checked)
        : String(spec.value || "").toLowerCase() === "true";
      const cur = () => Boolean(el.checked || (el.getAttribute && el.getAttribute("aria-checked") === "true"));
      if (cur() !== want) {
        const st = window.getComputedStyle ? window.getComputedStyle(el) : el.style;
        const visuallyHidden = (st && (st.display === "none" || st.visibility === "hidden" || st.opacity === "0"))
          || (el.offsetWidth === 0 && el.offsetHeight === 0);
        const lbl = findAssociatedLabel(el);
        if (visuallyHidden && lbl) {
          lbl.click();
        } else {
          el.click();
        }
        await sleep(30);
        if (cur() !== want && lbl && !visuallyHidden) {
          lbl.click();
        }
      }
      return;
    }
    if (mode === "select") {
      const targetRaw = String(spec.optionLabel || spec.value || "");
      const targetLow = targetRaw.trim().toLowerCase();
      const opts = Array.from(el.options || []);
      let matched = opts.find((o) => String(o.value) === targetRaw)
        || opts.find((o) => clean(o.textContent || o.label || "").toLowerCase() === targetLow)
        || opts.find((o) => clean(o.textContent || o.label || "").toLowerCase().includes(targetLow));
      if (!matched) {
        return { applyError: "No <option> matched target value/label" };
      }
      el.focus && el.focus();
      matched.selected = true;
      setNativeVal(el, matched.value);
      dispatchBlur(el);
      return;
    }
    if (mode === "richtext") {
      const val = String(spec.value || "");
      const cmHost = (el.classList && el.classList.contains("CodeMirror"))
        ? el
        : (el.closest && el.closest(".CodeMirror")) || (el.querySelector && el.querySelector(".CodeMirror"));
      if (cmHost && cmHost.CodeMirror && typeof cmHost.CodeMirror.setValue === "function") {
        cmHost.CodeMirror.setValue(val);
        return;
      }
      el.focus && el.focus();
      const looksHtml = /<[a-z][\s\S]*>/i.test(val);
      if (looksHtml) {
        if (typeof DOMParser === "undefined") {
          return { applyError: "Refused HTML injection: DOMParser unavailable for sanitization" };
        }
        const parsedDoc = new DOMParser().parseFromString(val, "text/html");
        const ALLOWED_TAGS = new Set([
          "P", "BR", "HR", "H1", "H2", "H3", "H4", "H5", "H6",
          "UL", "OL", "LI", "PRE", "CODE", "BLOCKQUOTE",
          "STRONG", "B", "EM", "I", "U", "S", "DEL",
          "TABLE", "THEAD", "TBODY", "TR", "TH", "TD",
          "A", "IMG", "SPAN", "DIV"
        ]);
        const SAFE_PLAIN_ATTRS = new Set(["alt", "title", "colspan", "rowspan"]);
        const sanitizeNode = (srcNode) => {
          if (srcNode.nodeType === 3) {
            return document.createTextNode(srcNode.nodeValue || "");
          }
          if (srcNode.nodeType !== 1) return null;
          const tagName = String(srcNode.tagName || "").toUpperCase();
          if (!ALLOWED_TAGS.has(tagName)) {
            return { unsafe: true };
          }
          const cleanEl = document.createElement(tagName.toLowerCase());
          const attrs = srcNode.attributes || [];
          for (let i = 0; i < attrs.length; i++) {
            const attrName = String(attrs[i].name || "").toLowerCase();
            const attrVal = String(attrs[i].value || "");
            const compactAttrVal = attrVal.replace(/[\u0000-\u0020]+/g, "");
            if (/^on/.test(attrName) || attrName === "srcdoc" || attrName === "formaction" || attrName === "xlink:href") {
              return { unsafe: true };
            }
            if (tagName === "A" && attrName === "href") {
              if (!/^(https?:\/\/|mailto:|#)/i.test(compactAttrVal)) {
                return { unsafe: true };
              }
              cleanEl.setAttribute("href", attrVal.trim());
            } else if (tagName === "IMG" && attrName === "src") {
              if (!/^https?:\/\//i.test(compactAttrVal)) {
                return { unsafe: true };
              }
              cleanEl.setAttribute("src", attrVal.trim());
            } else if (SAFE_PLAIN_ATTRS.has(attrName)) {
              cleanEl.setAttribute(attrName, attrVal);
            }
          }
          const kids = srcNode.childNodes || [];
          for (let i = 0; i < kids.length; i++) {
            const cleanedChild = sanitizeNode(kids[i]);
            if (cleanedChild && cleanedChild.unsafe) return { unsafe: true };
            if (cleanedChild) cleanEl.appendChild(cleanedChild);
          }
          return cleanEl;
        };
        const frag = document.createDocumentFragment();
        const bodyKids = (parsedDoc && parsedDoc.body && parsedDoc.body.childNodes) ? parsedDoc.body.childNodes : [];
        for (let i = 0; i < bodyKids.length; i++) {
          const outNode = sanitizeNode(bodyKids[i]);
          if (outNode && outNode.unsafe) {
            return { applyError: "Refused dangerous HTML in contenteditable richtext field" };
          }
          if (outNode) frag.appendChild(outNode);
        }
        if (typeof el.replaceChildren === "function") {
          el.replaceChildren(frag);
        } else {
          while (el.firstChild) el.removeChild(el.firstChild);
          el.appendChild(frag);
        }
      } else {
        el.textContent = val;
      }
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
      dispatchBlur(el);
      return;
    }
    if (mode === "combobox") {
      const preAutoCompleteGroupText = readAutoCompleteGroupText(el);
      const filterText = spec.value !== null && spec.value !== undefined ? String(spec.value) : "";
      const wantText = clean(spec.optionLabel || filterText).toLowerCase();
      const aliasRaw = spec.aliasOptionLabel ? String(spec.aliasOptionLabel) : "";
      const aliasLow = clean(aliasRaw).toLowerCase();
      el.focus && el.focus();
      el.click && el.click();
      let inputEl = (tag === "INPUT" || tag === "TEXTAREA") ? el : (el.querySelector && el.querySelector("input"));
      if (inputEl && filterText) {
        setNativeVal(inputEl, filterText);
      }
      const pollOptions = async (needleLow, maxAttempts) => {
        const seenLabels = [];
        const seenSet = new Set();
        for (let attempt = 0; attempt < maxAttempts; attempt++) {
          await sleep(50);
          const candidates = Array.from(document.querySelectorAll('[role="option"], [role="listbox"] li, [role="menuitem"], .el-select-dropdown__item, .ant-select-item-option')).filter(isVisible);
          if (!candidates.length) continue;
          for (const c of candidates) {
            if (seenLabels.length >= 25) break;
            const lbl = clean(c.innerText || c.textContent).slice(0, 60);
            if (lbl && !seenSet.has(lbl)) {
              seenSet.add(lbl);
              seenLabels.push(lbl);
            }
          }
          const exact = candidates.find((c) => clean(c.innerText || c.textContent).toLowerCase() === needleLow);
          const partial = exact || candidates.find((c) => clean(c.innerText || c.textContent).toLowerCase().includes(needleLow));
          if (partial) {
            const matchedLabel = clean(partial.innerText || partial.textContent).slice(0, 64);
            partial.scrollIntoView && partial.scrollIntoView({ block: "nearest" });
            partial.click();
            await sleep(40);
            const optionGone = !partial.isConnected || !isVisible(partial);
            const expandedStillTrue = Boolean(
              (el.getAttribute && el.getAttribute("aria-expanded") === "true")
              || (inputEl && inputEl !== el && inputEl.getAttribute && inputEl.getAttribute("aria-expanded") === "true")
            );
            const popupClosed = Boolean(optionGone && !expandedStillTrue);
            dispatchBlur(inputEl || el);
            return { ok: true, available: seenLabels, matchedLabel, popupClosed };
          }
          // Static dropdown already rendered visible options without a match: fail fast if alias fallback is available.
          if (aliasLow && attempt >= 1 && seenLabels.length > 0 && !inputEl) {
            break;
          }
        }
        return { ok: false, available: seenLabels, matchedLabel: null, popupClosed: false };
      };
      let picked = await pollOptions(wantText, aliasLow ? 8 : 16);
      let usedAlias = false;
      if (!picked.ok && aliasLow) {
        if (inputEl) {
          setNativeVal(inputEl, aliasRaw);
        }
        const aliasPicked = await pollOptions(aliasLow, 10);
        if (aliasPicked.ok) {
          picked = aliasPicked;
          usedAlias = true;
        } else if (!picked.available.length && aliasPicked.available.length) {
          picked.available = aliasPicked.available;
        }
      }
      if (!picked.ok) {
        const activeTarget = document.activeElement || el;
        const escInit = { key: "Escape", code: "Escape", keyCode: 27, which: 27, bubbles: true, cancelable: true };
        try {
          activeTarget.dispatchEvent(new KeyboardEvent("keydown", escInit));
          activeTarget.dispatchEvent(new KeyboardEvent("keyup", escInit));
        } catch (_) {}
        const hint = picked.available.length
          ? ("; available options: [" + picked.available.join(" | ") + "]")
          : "";
        return { applyError: "No combobox option matched within 800ms" + hint };
      }
      return { matchedLabel: picked.matchedLabel, usedAlias, popupClosed: Boolean(picked.popupClosed), preAutoCompleteGroupText };
    }
    const rawVal = String(spec.value || "");
    const nextVal = spec.clear === false ? ((el.value || "") + rawVal) : rawVal;
    el.focus && el.focus();
    setNativeVal(el, nextVal);
    dispatchBlur(el);
  };
  const verifyOnceOn = (el, tag, mode, spec, applyMeta) => {
    if (mode === "checkbox" || mode === "radio") {
      const want = spec.checked !== null && spec.checked !== undefined
        ? Boolean(spec.checked)
        : String(spec.value || "").toLowerCase() === "true";
      const actual = Boolean(el.checked || (el.getAttribute && el.getAttribute("aria-checked") === "true"));
      return { ok: actual === want, actualLen: actual ? 1 : 0 };
    }
    if (mode === "select") {
      const wantLow = clean(spec.optionLabel || spec.value || "").toLowerCase();
      const selOpt = el.selectedOptions && el.selectedOptions[0];
      const ok = Boolean(selOpt && (
        String(selOpt.value).toLowerCase() === wantLow
        || clean(selOpt.textContent || selOpt.label || "").toLowerCase().includes(wantLow)
      ));
      return { ok, actualLen: selOpt ? String(selOpt.value || "").length : 0 };
    }
    if (mode === "richtext") {
      const cmHost = (el.classList && el.classList.contains("CodeMirror"))
        ? el
        : (el.closest && el.closest(".CodeMirror")) || (el.querySelector && el.querySelector(".CodeMirror"));
      if (cmHost && cmHost.CodeMirror && typeof cmHost.CodeMirror.getValue === "function") {
        const len = String(cmHost.CodeMirror.getValue() || "").length;
        return { ok: len > 0 || String(spec.value || "").length === 0, actualLen: len };
      }
      const len = (el.innerText || el.textContent || "").trim().length;
      const wantEmpty = String(spec.value || "").trim().length === 0;
      return { ok: wantEmpty || len > 0, actualLen: len };
    }
    if (mode === "combobox") {
      const wantLow = clean(spec.optionLabel || spec.value || "").toLowerCase();
      const aliasLow = clean(spec.aliasOptionLabel || "").toLowerCase();
      const innerInput = (tag !== "INPUT" && tag !== "TEXTAREA" && el.querySelector)
        ? el.querySelector("input, textarea")
        : null;
      const widgetRoot = (el.closest && el.closest(".ant-select, .el-select, .arco-select")) || el;
      const preAutoCompleteGroupText = clean((applyMeta && applyMeta.preAutoCompleteGroupText) || "");
      const postAutoCompleteGroupText = readAutoCompleteGroupText(el);
      const autoCompleteDeltaMatched = (needleLow) => {
        if (!needleLow || !postAutoCompleteGroupText) return false;
        const postCount = countOccurrences(postAutoCompleteGroupText.toLowerCase(), needleLow);
        if (postCount === 0) return false;
        const preCount = countOccurrences(preAutoCompleteGroupText.toLowerCase(), needleLow);
        return postCount > preCount;
      };
      const inputNode = innerInput || ((tag === "INPUT" || tag === "TEXTAREA") ? el : null);
      const rawInputVal = inputNode ? clean(inputNode.value || "") : null;
      const matchesTarget = (t) => {
        const low = t.toLowerCase();
        return Boolean((wantLow && low.includes(wantLow)) || (aliasLow && low.includes(aliasLow)));
      };
      const appliedLabel = clean((applyMeta && applyMeta.matchedLabel) || "");
      const popupClosed = Boolean(applyMeta && applyMeta.popupClosed);
      const candidateTexts = [
        innerInput ? innerInput.value : "",
        el.value || "",
        el.innerText || el.textContent || "",
        widgetRoot && widgetRoot !== el ? (widgetRoot.innerText || widgetRoot.textContent || "") : ""
      ].map((t) => clean(t)).filter(Boolean);
      if (autoCompleteDeltaMatched(wantLow)) {
        candidateTexts.push(
          (appliedLabel && appliedLabel.toLowerCase().includes(wantLow))
            ? appliedLabel
            : (clean(spec.optionLabel || spec.value || "") || postAutoCompleteGroupText)
        );
      } else if (autoCompleteDeltaMatched(aliasLow)) {
        candidateTexts.push(
          (appliedLabel && appliedLabel.toLowerCase().includes(aliasLow))
            ? appliedLabel
            : (clean(spec.aliasOptionLabel || "") || postAutoCompleteGroupText)
        );
      }
      if (appliedLabel && matchesTarget(appliedLabel) && inputNode !== null && rawInputVal === "" && popupClosed) {
        candidateTexts.push(appliedLabel);
      }
      const bestText = candidateTexts.find(matchesTarget) || candidateTexts[0] || "";
      const ok = (wantLow || aliasLow) ? matchesTarget(bestText) : true;
      const usedAlias = Boolean(ok && aliasLow && (!wantLow || !bestText.toLowerCase().includes(wantLow)) && bestText.toLowerCase().includes(aliasLow));
      return { ok, actualLen: Array.from(bestText).length, matchedLabel: ok ? bestText.slice(0, 64) : null, usedAlias };
    }
    const rawExpected = String(spec.value || "");
    const expected = tag === "INPUT" ? rawExpected.replace(/[\r\n]+/g, "") : rawExpected;
    const actual = String(el.value || "");
    const ok = spec.clear === false ? actual.endsWith(expected) : (actual === expected);
    return { ok, actualLen: actual.length };
  };
"##;

const FIND_CONTROL_BY_LABEL_HELPER_JS: &str = r##"
  const findControlByLabel = (rawLabel, preferMode) => {
    const needle = String(rawLabel || "").replace(/\s+/g, " ").trim().toLowerCase();
    if (!needle) return null;
    const candidates = Array.from(document.querySelectorAll("input:not([type=hidden]), textarea, select, [contenteditable='true'], [contenteditable=''], .CodeMirror, [role='combobox'], [role='checkbox'], [role='radio'], [role='switch']"));
    const hasVisibleLabel = (el) => {
      const assoc = findAssociatedLabel(el);
      if (assoc && isVisible(assoc)) return true;
      const lby = el.getAttribute && el.getAttribute("aria-labelledby");
      if (lby) {
        const anyVis = lby.split(/\s+/).some((id) => {
          const refEl = id ? document.getElementById(id) : null;
          return Boolean(refEl && isVisible(refEl));
        });
        if (anyVis) return true;
      }
      return false;
    };
    const isEffectivelyVisible = (el) => {
      if (isVisible(el)) return true;
      const t = String(el.tagName || "").toUpperCase();
      const rawType = t === "INPUT" ? String(el.type || "").toLowerCase() : "";
      const role = el.getAttribute ? String(el.getAttribute("role") || "").toLowerCase() : "";
      if (
        t === "SELECT"
        || rawType === "checkbox"
        || rawType === "radio"
        || role === "checkbox"
        || role === "radio"
        || role === "switch"
      ) {
        if (hasVisibleLabel(el)) return true;
      }
      return false;
    };
    const visibleCandidates = candidates.filter(isEffectivelyVisible);
    const labelOf = (el) => {
      if (el.id) {
        try {
          const esc = (typeof CSS !== "undefined" && CSS.escape) ? CSS.escape(el.id) : el.id;
          const l = document.querySelector('label[for="' + esc + '"]');
          if (l) { const t = clean(l.innerText || l.textContent).toLowerCase(); if (t) return t; }
        } catch (_) {}
      }
      const lby = el.getAttribute && el.getAttribute("aria-labelledby");
      if (lby) {
        const txt = lby.split(/\s+/).map((id) => {
          const refEl = id ? document.getElementById(id) : null;
          return refEl ? clean(refEl.innerText || refEl.textContent) : "";
        }).filter(Boolean).join(" ").toLowerCase();
        if (txt) return txt;
      }
      const wrap = el.closest && el.closest("label");
      if (wrap) {
        const c = wrap.cloneNode(true);
        c.querySelectorAll("input,select,textarea,button").forEach((n) => n.remove());
        const t = clean(c.innerText || c.textContent).toLowerCase();
        if (t) return t;
      }
      return clean(
        (el.getAttribute && (el.getAttribute("aria-label") || el.getAttribute("placeholder") || el.getAttribute("name") || el.getAttribute("title")))
        || ""
      ).toLowerCase();
    };
    const isComboboxLike = (el) => Boolean(
      (el.getAttribute && (el.getAttribute("role") === "combobox" || el.hasAttribute("aria-autocomplete")))
      || (el.closest && el.closest("auto-complete, .ant-select, .el-select, .arco-select"))
    );
    const findExact = (list) => list.find((el) => labelOf(el) === needle) || null;
    const findIncludes = (list) => list.find((el) => labelOf(el).includes(needle)) || null;
    const pool = visibleCandidates.length > 0 ? visibleCandidates : candidates;
    if (preferMode === "combobox") {
      const comboPool = pool.filter(isComboboxLike);
      return findExact(comboPool) || findExact(pool) || findIncludes(comboPool) || findIncludes(pool);
    }
    return findExact(pool) || findIncludes(pool);
  };
"##;

/// Async JS function invoked via `Runtime.callFunctionOn(..., awaitPromise: true)` on a single
/// resolved DOM control (`this`). Supports text/textarea, select, checkbox/radio (with `<label>`
/// fallback for hidden inputs), richtext (`CodeMirror` / `contenteditable`), and async searchable
/// `combobox`, plus a 50ms read-back verification and 1 automatic retry. Never echoes plaintext.
pub fn single_field_fill_function_decl() -> &'static str {
    static DECL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DECL.get_or_init(|| {
        format!(
            r##"async function(spec) {{
{helpers}
  const prep = prepareControl(this, spec);
  if (prep.earlyError) return prep.earlyError;
  const {{ formSelector, tag, mode, controlKey }} = prep;
  const r1 = await applyOnceOn(this, tag, mode, spec);
  if (r1 && r1.applyError) {{
    return {{ ok: false, verified: false, retried: false, actualLen: 0, formSelector, controlKey, mode, error: r1.applyError }};
  }}
  await sleep(50);
  let v = verifyOnceOn(this, tag, mode, spec, r1);
  let retried = false;
  let lastApply = r1;
  if (!v.ok) {{
    retried = true;
    const r2 = await applyOnceOn(this, tag, mode, spec);
    if (r2 && r2.applyError) {{
      return {{ ok: false, verified: false, retried: true, actualLen: 0, formSelector, controlKey, mode, error: r2.applyError }};
    }}
    lastApply = r2;
    await sleep(50);
    v = verifyOnceOn(this, tag, mode, spec, r2);
  }}
  const safeMatched = mode === "combobox" ? ((lastApply && lastApply.matchedLabel) || v.matchedLabel || null) : null;
  const usedAlias = mode === "combobox" ? Boolean((lastApply && lastApply.usedAlias) || v.usedAlias) : false;
  return {{
    ok: v.ok,
    verified: v.ok,
    retried,
    actualLen: v.actualLen,
    mode,
    formSelector,
    controlKey,
    matchedLabel: safeMatched,
    usedAlias,
    error: v.ok ? null : "Read-back mismatch after retry"
  }};
}}"##,
            helpers = FILL_COMMON_HELPERS_JS
        )
    })
    .as_str()
}

/// Async JS function for single-round-trip batched form filling + shared 50ms verification +
/// optional inline post-fill validity/submit-button check. Never echoes plaintext values.
pub fn batch_fill_form_function_decl() -> &'static str {
    static DECL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DECL.get_or_init(|| {
        format!(
            r##"async function(payload) {{
  const resolvedEls = Array.prototype.slice.call(arguments, 1);
{helpers}
{label_helper}
{find_submit_js}
  const items = (payload && Array.isArray(payload.items)) ? payload.items : [];
  const results = new Array(items.length);
  const pending = [];
  for (let i = 0; i < items.length; i++) {{
    const item = items[i] || {{}};
    if (item.kind === "error") {{
      results[i] = {{ ok: false, verified: false, retried: false, error: item.error || "Failed" }};
      continue;
    }}
    let el = null;
    if (item.kind === "arg") {{
      el = resolvedEls[item.argIndex || 0] || null;
      if (!el) {{
        results[i] = {{ ok: false, verified: false, retried: false, error: item.error || "Failed to resolve DOM node" }};
        continue;
      }}
    }} else if (item.kind === "selector") {{
      const sel = String(item.selector || "");
      try {{
        el = document.querySelector(sel);
      }} catch (e) {{
        const msg = String(e && e.message ? e.message : e);
        results[i] = {{ ok: false, verified: false, retried: false, error: "Invalid CSS selector '" + sel + "': " + msg }};
        continue;
      }}
      if (!el) {{
        results[i] = {{ ok: false, verified: false, retried: false, notFound: true, error: "No element matched CSS selector '" + sel + "'" }};
        continue;
      }}
    }} else if (item.kind === "label") {{
      const lbl = String(item.label || "");
      el = findControlByLabel(lbl, item.spec && item.spec.mode);
      if (!el) {{
        results[i] = {{ ok: false, verified: false, retried: false, error: "No form control matched label '" + lbl + "'" }};
        continue;
      }}
    }} else {{
      results[i] = {{ ok: false, verified: false, retried: false, error: "Control requires 'ref', 'selector', or 'label'" }};
      continue;
    }}
    const spec = item.spec || {{}};
    const prep = prepareControl(el, spec);
    if (prep.earlyError) {{
      results[i] = prep.earlyError;
      continue;
    }}
    const r1 = await applyOnceOn(el, prep.tag, prep.mode, spec);
    if (r1 && r1.applyError) {{
      results[i] = {{ ok: false, verified: false, retried: false, actualLen: 0, mode: prep.mode, formSelector: prep.formSelector, controlKey: prep.controlKey, error: r1.applyError }};
      continue;
    }}
    pending.push({{ idx: i, el, tag: prep.tag, mode: prep.mode, formSelector: prep.formSelector, controlKey: prep.controlKey, spec, applyMeta: r1 }});
  }}

  if (pending.length > 0) {{
    await sleep(50);
    const retryList = [];
    for (const p of pending) {{
      const v = verifyOnceOn(p.el, p.tag, p.mode, p.spec, p.applyMeta);
      if (v.ok) {{
        const safeMatched = p.mode === "combobox" ? ((p.applyMeta && p.applyMeta.matchedLabel) || v.matchedLabel || null) : null;
        const usedAlias = p.mode === "combobox" ? Boolean((p.applyMeta && p.applyMeta.usedAlias) || v.usedAlias) : false;
        results[p.idx] = {{
          ok: true,
          verified: true,
          retried: false,
          actualLen: v.actualLen,
          mode: p.mode,
          formSelector: p.formSelector,
          controlKey: p.controlKey,
          matchedLabel: safeMatched,
          usedAlias,
          error: null
        }};
      }} else {{
        retryList.push(p);
      }}
    }}
    if (retryList.length > 0) {{
      const verifySecond = [];
      for (const p of retryList) {{
        const r2 = await applyOnceOn(p.el, p.tag, p.mode, p.spec);
        if (r2 && r2.applyError) {{
          results[p.idx] = {{
            ok: false,
            verified: false,
            retried: true,
            actualLen: 0,
            mode: p.mode,
            formSelector: p.formSelector,
            controlKey: p.controlKey,
            error: r2.applyError
          }};
        }} else {{
          p.applyMeta = r2;
          verifySecond.push(p);
        }}
      }}
      if (verifySecond.length > 0) {{
        await sleep(50);
        for (const p of verifySecond) {{
          const v2 = verifyOnceOn(p.el, p.tag, p.mode, p.spec, p.applyMeta);
          const safeMatched = p.mode === "combobox" ? ((p.applyMeta && p.applyMeta.matchedLabel) || v2.matchedLabel || null) : null;
          const usedAlias = p.mode === "combobox" ? Boolean((p.applyMeta && p.applyMeta.usedAlias) || v2.usedAlias) : false;
          results[p.idx] = {{
            ok: v2.ok,
            verified: v2.ok,
            retried: true,
            actualLen: v2.actualLen,
            mode: p.mode,
            formSelector: p.formSelector,
            controlKey: p.controlKey,
            matchedLabel: safeMatched,
            usedAlias,
            error: v2.ok ? null : "Read-back mismatch after retry"
          }};
        }}
      }}
    }}
  }}

  let postCheck = null;
  if (payload && payload.includePostCheck) {{
    let formSel = null;
    for (let i = results.length - 1; i >= 0; i--) {{
      const fs = results[i] && results[i].formSelector;
      if (typeof fs === "string" && fs.trim()) {{
        formSel = fs.trim();
        break;
      }}
    }}
    const scopeDoc = (pending[0] && pending[0].el && pending[0].el.ownerDocument) || document;
    const explicitScope = formSel ? scopeDoc.querySelector(formSel) : null;
    const scopeEl = explicitScope || scopeDoc;
    const invalidFields = [];
    scopeEl.querySelectorAll("input, textarea, select").forEach((el) => {{
      if (el.disabled || el.type === "hidden") return;
      if (!explicitScope && el.closest && el.closest("form")) return;
      if (typeof el.checkValidity === "function" && !el.checkValidity()) {{
        const lbl = clean(el.getAttribute("aria-label") || el.getAttribute("name") || el.getAttribute("placeholder") || el.id || el.tagName);
        invalidFields.push(lbl + ": " + clean(el.validationMessage || "invalid"));
      }}
    }});
    const errNodes = Array.from(scopeEl.querySelectorAll('.el-form-item__error, .ant-form-explain, .ant-form-item-explain-error, .arco-form-message, [aria-invalid="true"], [role="alert"], .error-msg, .invalid-feedback'));
    if (explicitScope) {{
      scopeDoc.querySelectorAll('[role="alert"], .ant-message-error, .el-message--error').forEach((n) => {{
        if (!errNodes.includes(n)) errNodes.push(n);
      }});
    }}
    const visibleErrors = errNodes
      .map((n) => clean(n.innerText || n.textContent || n.getAttribute("aria-label") || ""))
      .filter(Boolean)
      .slice(0, 10);
    const submitBtn = findScopedSubmitButton(scopeEl, !explicitScope);
    if (payload.scrollToSubmit && submitBtn && typeof submitBtn.scrollIntoView === "function") {{
      try {{ submitBtn.scrollIntoView({{ block: "center" }}); }} catch (_) {{}}
    }}
    postCheck = {{
      invalidFields: invalidFields.slice(0, 10),
      visibleErrors,
      submitButtonFound: Boolean(submitBtn),
      submitButtonLabel: submitBtn ? btnText(submitBtn) : ""
    }};
  }}

  return {{ results, postCheck }};
}}"##,
            helpers = FILL_COMMON_HELPERS_JS,
            label_helper = FIND_CONTROL_BY_LABEL_HELPER_JS,
            find_submit_js = FIND_SUBMIT_BUTTON_JS
        )
    })
    .as_str()
}

/// Build a single `Runtime.evaluate` expression for batched form filling when no `backendNodeId`
/// `objectId` arguments are needed (all targets are CSS selectors, `selector_ref_map`, or labels).
pub fn build_batch_fill_evaluate_expression(payload: &Value) -> Result<String, String> {
    let payload_json = serde_json::to_string(payload)
        .map_err(|e| format!("Invalid batch payload encoding: {}", e))?;
    Ok(format!(
        "({})({})",
        batch_fill_form_function_decl(),
        payload_json
    ))
}

/// Resolve a control by label/name/placeholder when caller passes only `label` without `ref`/`selector`.
pub fn build_find_control_by_label_expression(
    label: &str,
    prefer_mode: Option<&str>,
) -> Result<String, String> {
    let label_json =
        serde_json::to_string(label).map_err(|e| format!("Invalid label encoding: {}", e))?;
    let mode_json =
        serde_json::to_string(&prefer_mode).map_err(|e| format!("Invalid mode encoding: {}", e))?;
    Ok(format!(
        r#"(() => {{
{common_helpers}
{label_helper}
  return findControlByLabel({label_json}, {mode_json});
}})()"#,
        common_helpers = FILL_COMMON_HELPERS_JS,
        label_helper = FIND_CONTROL_BY_LABEL_HELPER_JS,
        label_json = label_json,
        mode_json = mode_json,
    ))
}

const FIND_SUBMIT_BUTTON_JS: &str = r#"
  const NON_SUBMIT_RE = /\b(cancel|delete|remove|clear|reset|back|close|preview|discard)\b|取消|删除|移除|清空|重置|返回|关闭|预览|放弃/i;
  const SUBMIT_LABEL_RE = /^(submit|save|send|confirm|create|publish|apply|continue|next|ok|search)\b|提交|保存|发送|确认|创建|发布|下一步|确定|查询|搜索/i;
  const btnText = (b) => clean((b.innerText || b.value || (b.getAttribute && b.getAttribute("aria-label")) || ""));
  const isBtnHidden = (b) => {
    if (!b || b.disabled || b.hidden) return true;
    if (b.getAttribute && (b.getAttribute("aria-hidden") === "true" || b.getAttribute("aria-disabled") === "true")) return true;
    const st = b.style;
    if (st && (st.display === "none" || st.visibility === "hidden")) return true;
    return false;
  };
  const findScopedSubmitButton = (scopeEl, isStandalone) => {
    const rawBtns = Array.from(scopeEl.querySelectorAll('button, input[type="submit"], input[type="button"], [role="button"]'));
    const eligible = rawBtns.filter((b) => {
      if (isBtnHidden(b)) return false;
      if (isStandalone && b.closest && b.closest("form")) return false;
      const attrType = String((b.getAttribute && b.getAttribute("type")) || "").toLowerCase();
      if (attrType === "button" || attrType === "reset") return false;
      const txt = btnText(b);
      if (txt && NON_SUBMIT_RE.test(txt)) return false;
      return true;
    });
    const explicitSubmit = eligible.find((b) => String((b.getAttribute && b.getAttribute("type")) || "").toLowerCase() === "submit");
    if (explicitSubmit) return explicitSubmit;
    const labeledSubmit = eligible.find((b) => {
      const txt = btnText(b);
      return txt && SUBMIT_LABEL_RE.test(txt);
    });
    if (labeledSubmit) return labeledSubmit;
    if (!isStandalone && String(scopeEl.tagName || "").toUpperCase() === "FORM" && eligible.length === 1) {
      return eligible[0];
    }
    return null;
  };
"#;

pub fn build_post_fill_check_expression(
    scroll_to_submit: bool,
    form_selector: Option<&str>,
) -> String {
    let scroll_js = if scroll_to_submit { "true" } else { "false" };
    let form_sel_json = form_selector
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| serde_json::to_string(s).ok())
        .unwrap_or_else(|| "null".to_string());
    format!(
        r#"(() => {{
  const doScroll = {scroll_js};
  const formSel = {form_sel_json};
  const clean = (s) => String(s || "").replace(/\s+/g, " ").trim();
  const explicitScope = formSel ? document.querySelector(formSel) : null;
  const scopeEl = explicitScope || document;
  const invalidFields = [];
  scopeEl.querySelectorAll("input, textarea, select").forEach((el) => {{
    if (el.disabled || el.type === "hidden") return;
    if (!explicitScope && el.closest && el.closest("form")) return;
    if (typeof el.checkValidity === "function" && !el.checkValidity()) {{
      const lbl = clean(el.getAttribute("aria-label") || el.getAttribute("name") || el.getAttribute("placeholder") || el.id || el.tagName);
      invalidFields.push(lbl + ": " + clean(el.validationMessage || "invalid"));
    }}
  }});
  const errNodes = Array.from(scopeEl.querySelectorAll('.el-form-item__error, .ant-form-explain, .ant-form-item-explain-error, .arco-form-message, [aria-invalid="true"], [role="alert"], .error-msg, .invalid-feedback'));
  if (explicitScope) {{
    document.querySelectorAll('[role="alert"], .ant-message-error, .el-message--error').forEach((n) => {{
      if (!errNodes.includes(n)) errNodes.push(n);
    }});
  }}
  const visibleErrors = errNodes
    .map((n) => clean(n.innerText || n.textContent || n.getAttribute("aria-label") || ""))
    .filter(Boolean)
    .slice(0, 10);
  {find_submit_js}
  const submitBtn = findScopedSubmitButton(scopeEl, !explicitScope);
  if (doScroll && submitBtn && typeof submitBtn.scrollIntoView === "function") {{
    try {{ submitBtn.scrollIntoView({{ block: "center" }}); }} catch (_) {{}}
  }}
  return {{
    invalidFields: invalidFields.slice(0, 10),
    visibleErrors,
    submitButtonFound: Boolean(submitBtn),
    submitButtonLabel: submitBtn ? btnText(submitBtn) : ""
  }};
}})()"#,
        scroll_js = scroll_js,
        form_sel_json = form_sel_json,
        find_submit_js = FIND_SUBMIT_BUTTON_JS
    )
}

pub fn build_submit_form_expression(form_selector: Option<&str>) -> String {
    let form_sel_json = form_selector
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| serde_json::to_string(s).ok())
        .unwrap_or_else(|| "null".to_string());
    format!(
        r#"(() => {{
  const formSel = {form_sel_json};
  const clean = (s) => String(s || "").replace(/\s+/g, " ").trim();
  const explicitScope = formSel ? document.querySelector(formSel) : null;
  const scopeEl = explicitScope || document;
  {find_submit_js}
  const b = findScopedSubmitButton(scopeEl, !explicitScope);
  if (!b || b.disabled) return false;
  b.click();
  return true;
}})()"#,
        form_sel_json = form_sel_json,
        find_submit_js = FIND_SUBMIT_BUTTON_JS
    )
}

pub fn format_fill_receipt(
    results: &[(String, Value)],
    post_check: &Value,
    submitted: bool,
) -> String {
    format_fill_receipt_with_uploads(results, &[], post_check, submitted)
}

pub fn format_fill_receipt_with_uploads(
    results: &[(String, Value)],
    upload_results: &[(String, Result<String, String>)],
    post_check: &Value,
    submitted: bool,
) -> String {
    let mut ok_count = 0usize;
    let mut retried_count = 0usize;
    let mut failed_count = 0usize;
    let mut lines = Vec::with_capacity(results.len());

    for (target, res) in results {
        let ok = res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        let retried = res
            .get("retried")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let used_alias = res
            .get("usedAlias")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let actual_len = res.get("actualLen").and_then(|v| v.as_u64()).unwrap_or(0);
        let mode = res.get("mode").and_then(|v| v.as_str()).unwrap_or("auto");
        if ok {
            ok_count += 1;
            if retried {
                retried_count += 1;
            }
            lines.push(format!(
                "- {} [{}]: OK (verified, len={}{}{})",
                target,
                mode,
                actual_len,
                if retried { ", retried=1" } else { "" },
                if used_alias {
                    ", aliasApplied=true"
                } else {
                    ""
                }
            ));
        } else {
            failed_count += 1;
            let err = res
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("Failed");
            lines.push(format!("- {} [{}]: FAILED ({})", target, mode, err));
        }
    }

    let mut out = format!(
        "### Form Fill Receipt\n- Summary: {}/{} verified ({} retried, {} failed), submitted={}\n",
        ok_count,
        results.len(),
        retried_count,
        failed_count,
        submitted
    );
    if !upload_results.is_empty() {
        let u_ok = upload_results.iter().filter(|(_, r)| r.is_ok()).count();
        let u_fail = upload_results.len() - u_ok;
        out.push_str(&format!(
            "- Uploads: {}/{} attached ({} failed)\n",
            u_ok,
            upload_results.len(),
            u_fail
        ));
    }
    for l in lines {
        out.push_str(&l);
        out.push('\n');
    }
    if !upload_results.is_empty() {
        out.push_str("\n### File Uploads\n");
        for (target, res) in upload_results {
            match res {
                Ok(detail) => out.push_str(&format!("- {}: OK ({})\n", target, detail)),
                Err(err) => out.push_str(&format!("- {}: FAILED ({})\n", target, err)),
            }
        }
    }

    let invalid_fields = post_check
        .get("invalidFields")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let visible_errors = post_check
        .get("visibleErrors")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    if !invalid_fields.is_empty() || !visible_errors.is_empty() {
        out.push_str("\n### Validation Warnings\n");
        for inv in invalid_fields {
            if let Some(s) = inv.as_str() {
                out.push_str(&format!("- [invalid] {}\n", s));
            }
        }
        for ve in visible_errors {
            if let Some(s) = ve.as_str() {
                out.push_str(&format!("- [error] {}\n", s));
            }
        }
    }
    if post_check
        .get("submitButtonFound")
        .and_then(|v| v.as_bool())
        == Some(true)
    {
        let lbl = post_check
            .get("submitButtonLabel")
            .and_then(|v| v.as_str())
            .unwrap_or("Submit");
        out.push_str(&format!(
            "- Submit Button: \"{}\" ({})\n",
            lbl,
            if submitted {
                "clicked"
            } else {
                "scrolled into view; NOT clicked"
            }
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_form_fill_fields_and_rejects_invalid_inputs() {
        let valid = json!([
            { "ref": "f1", "value": "alice@example.com" },
            { "label": "Country", "mode": "select", "optionLabel": "Japan" },
            { "selector": "#agree", "mode": "checkbox", "checked": true },
            { "ref": "f4", "mode": "richtext", "valueFromFile": "/tmp/draft.md", "markdownSection": "Summary" }
        ]);
        let parsed = parse_form_fill_fields(&valid).expect("valid fields");
        assert_eq!(parsed.len(), 4);
        assert_eq!(parsed[1].mode, FormFieldMode::Select);
        assert_eq!(parsed[2].checked, Some(true));
        assert_eq!(
            parsed[3]
                .value_from_file
                .as_ref()
                .and_then(|f| f.markdown_section.as_deref()),
            Some("Summary")
        );

        assert!(parse_form_fill_fields(&json!([])).is_err());
        assert!(parse_form_fill_fields(&json!([{"value": "abc"}])).is_err());
        assert!(parse_form_fill_fields(&json!([{"ref": "f1"}])).is_err());
        assert!(parse_form_fill_fields(
            &json!([{"ref": "f1", "value": "a", "valueFromFile": "/tmp/b.md"}])
        )
        .is_err());
        assert!(parse_form_fill_fields(&json!([{
            "ref": "f1",
            "valueFromFile": "/tmp/a.json",
            "jsonPointer": "/title",
            "markdownSection": "Summary"
        }]))
        .is_err());
    }

    #[test]
    fn extracts_json_pointer_and_markdown_section_accurately() {
        let json_doc = r#"{"title":"Path Traversal","meta":{"count":3,"ok":true}}"#;
        assert_eq!(
            extract_json_pointer(json_doc, "/title").expect("title"),
            "Path Traversal"
        );
        assert_eq!(
            extract_json_pointer(json_doc, "meta/count").expect("count"),
            "3"
        );
        assert!(extract_json_pointer(json_doc, "/meta").is_err());
        assert!(extract_json_pointer(json_doc, "/missing").is_err());

        let md = "# Title\n\n## Summary\nLine 1\n```md\n## Not A Heading\n```\nLine 2\n\n## Impact\nHigh";
        let summary = extract_markdown_section(md, "summary").expect("summary");
        assert!(summary.contains("Line 1"));
        assert!(summary.contains("## Not A Heading"));
        assert!(!summary.contains("High"));
        assert!(extract_markdown_section(md, "nonexistent").is_err());
    }

    #[test]
    fn detects_dangerous_html_before_richtext_injection() {
        assert!(contains_dangerous_html(
            "<p>hi</p><script>alert(1)</script>"
        ));
        assert!(contains_dangerous_html("<img src=x onerror=alert(1)>"));
        assert!(contains_dangerous_html(
            "<a href=\"javascript:alert(1)\">x</a>"
        ));
        assert!(contains_dangerous_html(
            "<a href=\"&#106;avascript:alert(1)\">x</a>"
        ));
        assert!(contains_dangerous_html("<svg onload=\"alert(1)\"></svg>"));
        assert!(contains_dangerous_html(
            "<iframe src=\"https://evil.test\"></iframe>"
        ));
        assert!(contains_dangerous_html(
            "<form action=\"/x\"><button formaction=\"/y\">go</button></form>"
        ));
        assert!(!contains_dangerous_html(
            "<h2>Summary</h2><p>Normal <code>inline()</code> text and <a href=\"https://example.com\">link</a>.</p>"
        ));
    }

    #[test]
    fn escapes_quoted_inspect_fields_and_generates_scoped_submit_js() {
        let payload = json!({
            "ok": true,
            "groups": [{
                "title": "Submit Report",
                "action": "/submit",
                "fields": [
                    {
                        "selector": "#title",
                        "type": "text",
                        "label": "Title \"A\"\nLine2",
                        "name": "title",
                        "required": true,
                        "maxLen": 50,
                        "secret": false,
                        "valLen": 5,
                        "valuePreview": "a\"b\\c"
                    },
                    {
                        "selector": "#api-secret",
                        "type": "password",
                        "label": "API Key",
                        "name": "password",
                        "required": true,
                        "secret": true,
                        "valLen": 12,
                        "valuePreview": ""
                    }
                ]
            }]
        });
        let mut map = HashMap::new();
        map.insert("t1".to_string(), "#keep-table-ref".to_string());
        let out = format_inspect_forms_response("https://example.com/new", &payload, &mut map)
            .expect("format");
        assert!(out.contains(
            r#"text "Title \"A\" Line2" name="title" maxLen=50 [required] value="a\"b\\c" [ref=f1]"#
        ));
        assert!(out.contains(
            "password \"API Key\" name=\"password\" [required] value=[REDACTED len=12] [ref=f2]"
        ));
        assert_eq!(map.get("f1").map(String::as_str), Some("#title"));
        assert_eq!(map.get("f2").map(String::as_str), Some("#api-secret"));
        assert_eq!(map.get("t1").map(String::as_str), Some("#keep-table-ref"));

        let check_js = build_post_fill_check_expression(true, Some("#report-form"));
        assert!(check_js.contains(r##"const formSel = "#report-form";"##));
        assert!(check_js.contains("NON_SUBMIT_RE"));
        let submit_js = build_submit_form_expression(Some("#report-form"));
        assert!(submit_js.contains("findScopedSubmitButton"));
    }

    #[test]
    fn fill_receipt_never_echoes_plaintext_values() {
        let res = vec![(
            "f1".to_string(),
            json!({"ok": true, "verified": true, "retried": true, "actualLen": 17, "mode": "text"}),
        )];
        let post = json!({
            "invalidFields": [],
            "visibleErrors": [],
            "submitButtonFound": true,
            "submitButtonLabel": "Save changes"
        });
        let receipt = format_fill_receipt(&res, &post, false);
        assert!(receipt.contains("1/1 verified (1 retried, 0 failed), submitted=false"));
        assert!(receipt.contains("scrolled into view; NOT clicked"));
    }

    #[test]
    fn parses_and_bounds_wait_after_ms_on_cascade_fields() {
        let valid = parse_form_fill_fields(&json!([
            { "selector": "#npm-category", "mode": "combobox", "optionLabel": "Package vulnerability", "waitAfterMs": 200 },
            { "selector": "#title", "value": "hello" },
            { "selector": "#slow", "value": "ok", "waitAfterMs": 5000 }
        ]))
        .expect("valid waitAfterMs");
        assert_eq!(valid[0].wait_after_ms, 200);
        assert_eq!(valid[1].wait_after_ms, 0);
        assert_eq!(valid[2].wait_after_ms, 5000);

        for bad in [
            json!([{ "selector": "#a", "value": "x", "waitAfterMs": 5001 }]),
            json!([{ "selector": "#a", "value": "x", "waitAfterMs": -10 }]),
            json!([{ "selector": "#a", "value": "x", "waitAfterMs": "200" }]),
        ] {
            let err = parse_form_fill_fields(&bad).expect_err("must reject invalid waitAfterMs");
            assert!(err.contains("waitAfterMs"), "unexpected error: {}", err);
        }
    }

    #[test]
    fn inspect_forms_surfaces_direct_emails_captcha_hints_and_combobox_self_heal_js() {
        let payload = json!({
            "ok": true,
            "directEmails": ["info@deckstore.com", "sales@example.org"],
            "captchaProviders": ["hCaptcha", "Cloudflare Turnstile"],
            "groups": []
        });
        let mut map = HashMap::new();
        map.insert("f1".to_string(), "#stale-form-input".to_string());
        map.insert("t1".to_string(), "#keep-table-ref".to_string());
        let out = format_inspect_forms_response(
            "https://deckstore.com/pages/contact",
            &payload,
            &mut map,
        )
        .expect("empty groups with hints");
        assert!(
            !map.contains_key("f1"),
            "stale f* ref must be cleared even when groups is empty"
        );
        assert_eq!(map.get("t1").map(String::as_str), Some("#keep-table-ref"));
        assert!(out.contains("- Direct Emails: info@deckstore.com, sales@example.org"));
        assert!(out.contains("- CAPTCHA Hint: detected hCaptcha, Cloudflare Turnstile"));
        assert!(out.contains("do NOT bypass"));

        let fill_js = single_field_fill_function_decl();
        assert!(fill_js.contains("available options: ["));
        assert!(fill_js.contains("Escape"));
        assert!(fill_js.contains("dispatchBlur"));
        assert!(fill_js.contains("focusout"));
    }

    #[test]
    fn fill_receipt_with_uploads_formats_summary_and_never_leaks_paths() {
        let res = vec![(
            "f1".to_string(),
            json!({"ok": true, "verified": true, "retried": false, "actualLen": 12, "mode": "text"}),
        )];
        let uploads = vec![
            (
                "#icp_file".to_string(),
                Ok("1 file(s): icp.png (verified: icp.png (2048 bytes))".to_string()),
            ),
            (
                "#home_file".to_string(),
                Err("Element not found".to_string()),
            ),
        ];
        let post = json!({
            "invalidFields": [],
            "visibleErrors": [],
            "submitButtonFound": false
        });
        let receipt = format_fill_receipt_with_uploads(&res, &uploads, &post, false);
        assert!(receipt.contains("- Uploads: 1/2 attached (1 failed)"));
        assert!(receipt.contains("### File Uploads"));
        assert!(receipt
            .contains("- #icp_file: OK (1 file(s): icp.png (verified: icp.png (2048 bytes)))"));
        assert!(receipt.contains("- #home_file: FAILED (Element not found)"));
        assert!(!receipt.contains("/Users/"));
    }

    #[test]
    fn batch_fill_js_preserves_security_guards_and_builds_eval_expression() {
        let batch_js = batch_fill_form_function_decl();
        assert!(batch_js.contains("setNativeVal"));
        assert!(batch_js.contains("DOMParser"));
        assert!(batch_js.contains("findScopedSubmitButton"));
        assert!(batch_js.contains("findControlByLabel"));
        assert!(batch_js.contains("dispatchBlur"));
        assert!(batch_js.contains("notFound: true"));
        let payload = json!({
            "items": [
                {"kind": "selector", "selector": "#email", "spec": {"mode": "text", "value": "u@example.com"}}
            ],
            "includePostCheck": true,
            "scrollToSubmit": false
        });
        let expr = build_batch_fill_evaluate_expression(&payload).expect("batch eval expr");
        assert!(expr.starts_with("(async function(payload)"));
        assert!(expr.contains("\"#email\""));
    }

    #[test]
    fn fill_js_resolves_aria_labelledby_normalizes_custom_modes_and_emits_control_key() {
        let single_js = single_field_fill_function_decl();
        let batch_js = batch_fill_form_function_decl();
        assert!(batch_js.contains("aria-labelledby"));
        for js in [single_js, batch_js] {
            assert!(
                js.contains(r#"mode === "select" && tag !== "SELECT" && roleAttr === "combobox""#)
            );
            assert!(js.contains("mode = \"combobox\""));
            assert!(js.contains("mode = \"richtext\""));
            assert!(js.contains("controlKey"));
        }
    }

    #[test]
    fn combobox_verify_supports_auto_complete_chips_and_label_prefers_combobox_role() {
        let single_js = single_field_fill_function_decl();
        let batch_js = batch_fill_form_function_decl();
        for js in [single_js, batch_js] {
            assert!(js.contains("auto-complete"));
            assert!(js.contains("readAutoCompleteGroupText"));
            assert!(js.contains("preAutoCompleteGroupText"));
            assert!(js.contains("countOccurrences"));
            assert!(js.contains("autoCompleteDeltaMatched"));
            assert!(js.contains("verifyOnceOn("));
            assert!(js.contains("popupClosed"));
            assert!(js.contains(r#"inputNode !== null && rawInputVal === "" && popupClosed"#));
            let popup_idx = js
                .find("const popupClosed = Boolean(optionGone && !expandedStillTrue);")
                .expect("popupClosed check");
            let blur_idx = js
                .find("dispatchBlur(inputEl || el);")
                .expect("dispatchBlur call");
            assert!(
                popup_idx < blur_idx,
                "popupClosed must be measured before dispatchBlur"
            );
        }
        assert!(batch_js.contains("findControlByLabel(lbl, item.spec && item.spec.mode)"));
        assert!(batch_js.contains("isComboboxLike"));
        assert!(batch_js.contains("aria-autocomplete"));
        assert!(batch_js.contains("isEffectivelyVisible"));
        assert!(batch_js.contains("visibleCandidates.length > 0 ? visibleCandidates : candidates"));
    }

    #[test]
    fn label_matching_prioritizes_exact_over_includes_and_supports_hidden_select_with_visible_label(
    ) {
        let batch_js = batch_fill_form_function_decl();
        assert!(batch_js.contains(
            "findExact(comboPool) || findExact(pool) || findIncludes(comboPool) || findIncludes(pool)"
        ));
        assert!(batch_js.contains("hasVisibleLabel"));
        assert!(batch_js.contains(r#"t === "SELECT""#));
        assert!(batch_js
            .contains(r#"mode === "combobox" && tag === "SELECT" && roleAttr !== "combobox""#));

        let single_expr =
            build_find_control_by_label_expression("City", Some("combobox")).expect("single expr");
        assert!(single_expr.contains("findControlByLabel"));
        assert!(single_expr.contains("isEffectivelyVisible"));
        assert!(single_expr.contains(r#"findControlByLabel("City", "combobox")"#));

        let inspect_js = build_inspect_forms_expression(None).expect("inspect expr");
        assert!(inspect_js.contains(r#"tag === "SELECT""#));
        assert!(inspect_js.contains("hasVisLbl"));
    }
}
