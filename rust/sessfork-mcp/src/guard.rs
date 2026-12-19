use crate::forms::MAX_FORM_FILL_FIELDS;
use serde_json::Value;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const GUARD_EVAL_ISOLATED_WORLD_NAME: &str = "__sessfork_guard_eval";
pub const GUARD_DEFAULT_WINDOW_MS: u64 = 300;
const MAX_TARGET_SUMMARY_CHARS: usize = 80;
const MAX_SIGNAL_CHARS: usize = 120;

static TOKEN_FALLBACK_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardIntercept {
    pub layer: &'static str,
    pub kind: String,
    pub target_summary: String,
    pub signal: String,
    pub dirty_controls: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionBlock {
    DomState(String),
    Guarded(GuardIntercept),
}

pub fn parse_guard_destructive_env(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Ok(true),
        "0" | "false" | "off" | "no" => Ok(false),
        _ => Err(format!(
            "invalid --guard-destructive boolean '{}' (expected 1/true/on/yes or 0/false/off/no)",
            raw
        )),
    }
}

pub fn generate_guard_token() -> String {
    let mut raw = [0u8; 16];
    if crate::api_server::fill_csprng_bytes(&mut raw).is_err() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e37_79b9_7f4a_7c15);
        let seq = TOKEN_FALLBACK_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = u64::from(std::process::id());
        let stack_addr = (&raw as *const [u8; 16]) as usize as u64;
        let mut s0 = nanos ^ (pid.rotate_left(17)) ^ stack_addr;
        let mut s1 = seq.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ nanos.rotate_right(13);
        let splitmix = |x: &mut u64| -> u64 {
            *x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = *x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        raw[..8].copy_from_slice(&splitmix(&mut s0).to_le_bytes());
        raw[8..].copy_from_slice(&splitmix(&mut s1).to_le_bytes());
    }
    let mut out = String::with_capacity(32);
    for b in raw {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

pub fn is_activation_key(key: &str) -> bool {
    matches!(
        key,
        "Enter" | "Return" | "NumpadEnter" | " " | "Space" | "Spacebar"
    )
}

pub fn sanitize_guard_text(raw: &str, max_chars: usize) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(max_chars.saturating_mul(2)));
    let mut prev_space = true;
    for ch in raw.chars() {
        let mapped = if ch.is_control() { ' ' } else { ch };
        if mapped.is_whitespace() {
            if !prev_space {
                cleaned.push(' ');
                prev_space = true;
            }
        } else {
            cleaned.push(mapped);
            prev_space = false;
        }
    }
    let trimmed = cleaned.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        trimmed.chars().take(max_chars).collect()
    }
}

pub fn parse_guard_intercept_value(
    val: &Value,
    default_layer: &'static str,
) -> Option<GuardIntercept> {
    let obj = val.as_object()?;
    let layer = match obj.get("layer").and_then(Value::as_str) {
        Some("pre_gate") => "pre_gate",
        Some("runtime_fence") => "runtime_fence",
        _ => default_layer,
    };
    let kind_raw = obj
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("destructive");
    let kind_clean = sanitize_guard_text(kind_raw, 32);
    let kind = if kind_clean.is_empty() {
        "destructive".to_string()
    } else {
        kind_clean
    };

    let summary_raw = obj
        .get("targetSummary")
        .and_then(Value::as_str)
        .unwrap_or("target");
    let summary_clean = sanitize_guard_text(summary_raw, MAX_TARGET_SUMMARY_CHARS);
    let target_summary = if summary_clean.is_empty() {
        "target".to_string()
    } else {
        summary_clean
    };

    let signal_raw = obj
        .get("signal")
        .and_then(Value::as_str)
        .unwrap_or("guarded");
    let signal_clean = sanitize_guard_text(signal_raw, MAX_SIGNAL_CHARS);
    let signal = if signal_clean.is_empty() {
        "guarded".to_string()
    } else {
        signal_clean
    };

    let dirty_controls = obj
        .get("dirtyControls")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;

    Some(GuardIntercept {
        layer,
        kind,
        target_summary,
        signal,
        dirty_controls,
    })
}

pub fn format_guard_receipt(
    action_label: &str,
    intercept: &GuardIntercept,
    handoff_enabled: bool,
) -> String {
    let safe_label = sanitize_guard_text(action_label, 120);
    let safe_summary = sanitize_guard_text(&intercept.target_summary, MAX_TARGET_SUMMARY_CHARS);
    let safe_signal = sanitize_guard_text(&intercept.signal, MAX_SIGNAL_CHARS);
    let reason_preview = sanitize_guard_text(
        &format!("Review and manually confirm: {}", safe_summary),
        MAX_TARGET_SUMMARY_CHARS,
    );
    let reason_json =
        serde_json::to_string(&reason_preview).unwrap_or_else(|_| "\"Confirm action\"".to_string());
    let next_step = if handoff_enabled {
        format!(
            "Preserved {} dirty control(s) in the current tab. Call browser_handoff(action=\"start\", reason={}) so the user can review and confirm manually.",
            intercept.dirty_controls, reason_json
        )
    } else {
        format!(
            "Preserved {} dirty control(s) in the current tab. browser_handoff is disabled (--no-handoff); ask the user to perform this action manually.",
            intercept.dirty_controls
        )
    };
    format!(
        "BLOCKED: GUARDED_DESTRUCTIVE | {} intercepted by {} ({}: {}; signal={}; dirtyControls={}). Do NOT retry with trusted=true, browser_press_key, or browser_evaluate. {}",
        safe_label,
        intercept.layer,
        intercept.kind,
        safe_summary,
        safe_signal,
        intercept.dirty_controls,
        next_step
    )
}

fn token_halves(guard_token: &str) -> (&str, &str) {
    if guard_token.len() >= 32 {
        (&guard_token[..16], &guard_token[16..32])
    } else {
        (guard_token, guard_token)
    }
}

fn guard_symbol_expr(key_part: &str) -> String {
    let key_json = serde_json::to_string(&format!("__sf_gd_{}", key_part))
        .unwrap_or_else(|_| "\"__sf_gd_\"".to_string());
    format!("Symbol.for({})", key_json)
}

/// Shared pure-JS classifiers used by Layer 1 Pre-Gate, Layer 2 Runtime Fence,
/// and `GUARD_EVAL_ISOLATED_INIT_JS`. Zero layout dependency (`getBoundingClientRect` never called)
/// and zero input value reading.
const GUARD_CLASSIFY_HELPERS_JS: &str = r##"
  const cleanText = (s, maxLen = 80) => String(s || "")
    .replace(/[\uE000-\uF8FF\u0000-\u001F\u007F]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLen);

  const sanitizeUrlNoQuery = (raw) => {
    const s = String(raw || "");
    try {
      const u = new URL(s, (typeof location !== "undefined" && location.href) ? location.href : "http://localhost/");
      return (u.origin + u.pathname).slice(0, 120);
    } catch (_) {
      return s.split(/[?#]/)[0].slice(0, 120);
    }
  };

  const isHiddenEl = (el) => {
    let cur = el;
    while (cur && cur.nodeType === 1) {
      if (cur.hidden) return true;
      if (cur.tagName === "DIALOG" && !cur.open && !(cur.hasAttribute && cur.hasAttribute("open"))) return true;
      if (cur.getAttribute && cur.getAttribute("aria-hidden") === "true") return true;
      const st = cur.style;
      if (st && (st.display === "none" || st.visibility === "hidden")) return true;
      cur = cur.parentElement;
    }
    return false;
  };

  const isSecretControl = (el, ctrlType) => {
    if (ctrlType === "password") return true;
    const ac = String((el.getAttribute && el.getAttribute("autocomplete")) || "").toLowerCase();
    if (/password|cc-|one-time-code|transaction-amount/.test(ac)) return true;
    const nm = String((el.getAttribute && el.getAttribute("name")) || "")
      + " " + String(el.id || "")
      + " " + String((el.getAttribute && el.getAttribute("aria-label")) || "")
      + " " + String((el.getAttribute && el.getAttribute("placeholder")) || "");
    return /(?:password|passwd|passcode|secret|token|csrf|api[-_]?key|private[-_]?key|access[-_]?key|client[-_]?secret|\botp\b|one[-_]?time|\btotp\b|\b2fa\b|\bmfa\b|verif(?:y|ication)[-_ ]?code|auth[-_ ]?code|sms[-_ ]?code|security[-_ ]?code|\bcvv\b|\bcvc\b|\bcsc\b|card[-_ ]?num(?:ber)?|cc[-_ ]?num(?:ber)?|\biban\b|\bssn\b|\bpin\b|pin[-_ ]?code|密码|口令|验证码|动态码|安全码|卡号|私钥|密钥)/i.test(nm);
  };

  const isDisabledEl = (el) => Boolean(
    !el
    || el.disabled
    || (typeof el.matches === "function" && el.matches(":disabled"))
    || (el.getAttribute && el.getAttribute("aria-disabled") === "true")
  );

  const isReadOnlyEl = (el) => Boolean(
    el && (el.readOnly || (el.getAttribute && el.getAttribute("aria-readonly") === "true"))
  );

  const countDirtyControls = () => {
    if (typeof document === "undefined" || !document.querySelectorAll) return 0;
    const nodes = document.querySelectorAll("input, textarea, select, [contenteditable='true'], [contenteditable=''], .CodeMirror");
    let count = 0;
    for (const el of nodes) {
      if (isHiddenEl(el) || isDisabledEl(el) || isReadOnlyEl(el)) continue;
      const tag = String(el.tagName || "").toUpperCase();
      if (tag === "TEXTAREA" && el.closest && el.closest(".CodeMirror")) continue;
      if (tag === "INPUT") {
        const tp = String(el.type || "text").toLowerCase();
        if (tp === "hidden" || tp === "submit" || tp === "button" || tp === "reset" || tp === "image") continue;
        if (tp === "file") {
          if (el.files && el.files.length > 0) count++;
        } else if (tp === "checkbox" || tp === "radio") {
          if (Boolean(el.checked) !== Boolean(el.defaultChecked)) count++;
        } else if (String(el.value || "") !== String(el.defaultValue || "")) {
          count++;
        }
      } else if (tag === "TEXTAREA") {
        if (String(el.value || "") !== String(el.defaultValue || "")) count++;
      } else if (tag === "SELECT") {
        if (el.options && Array.from(el.options).some((o) => Boolean(o.selected) !== Boolean(o.defaultSelected))) count++;
      } else if (el.classList && el.classList.contains("CodeMirror")) {
        if (el.CodeMirror && typeof el.CodeMirror.getValue === "function" && String(el.CodeMirror.getValue() || "").length > 0) count++;
      } else {
        if (el.closest && el.closest(".CodeMirror")) continue;
        if (String(el.innerText || el.textContent || "").trim().length > 0) count++;
      }
    }
    return count;
  };

  const getControlLabel = (el) => {
    if (!el) return "";
    const ariaLbl = el.getAttribute && el.getAttribute("aria-label");
    if (ariaLbl) return cleanText(ariaLbl, 80);
    const lby = el.getAttribute && el.getAttribute("aria-labelledby");
    if (lby && typeof document !== "undefined") {
      const txt = lby.split(/\s+/).map((id) => {
        const ref = document.getElementById(id);
        return ref ? cleanText(ref.innerText || ref.textContent || "", 40) : "";
      }).filter(Boolean).join(" ");
      if (txt) return cleanText(txt, 80);
    }
    const title = el.getAttribute && el.getAttribute("title");
    if (title) return cleanText(title, 80);
    const tag = String(el.tagName || "").toUpperCase();
    if (tag === "INPUT") {
      const tp = String(el.type || "text").toLowerCase();
      if (tp === "submit" || tp === "button" || tp === "reset" || tp === "image") {
        return cleanText(el.value || el.getAttribute("alt") || "", 80);
      }
      return cleanText(el.getAttribute("placeholder") || el.getAttribute("name") || "", 80);
    }
    if (tag === "TEXTAREA" || tag === "SELECT") {
      return cleanText(el.getAttribute("placeholder") || el.getAttribute("name") || "", 80);
    }
    return cleanText(el.innerText || el.textContent || "", 80);
  };

  const summarizeControl = (el) => {
    if (!el) return "target";
    const tag = String(el.tagName || "el").toLowerCase();
    let head = tag;
    if (el.id) head += "#" + cleanText(String(el.id), 24);
    const role = el.getAttribute && el.getAttribute("role");
    if (role) head += "[role=" + cleanText(role, 16) + "]";
    const lbl = getControlLabel(el);
    return cleanText(lbl ? (head + " \"" + lbl + "\"") : head, 80);
  };

  const findOwningForm = (el) => {
    if (!el) return null;
    if (el.tagName === "FORM") return el;
    if (el.form) return el.form;
    const formAttr = el.getAttribute && el.getAttribute("form");
    if (formAttr && typeof document !== "undefined") {
      const byId = document.getElementById(formAttr);
      if (byId && byId.tagName === "FORM") return byId;
    }
    return (el.closest && el.closest("form")) || null;
  };

  const normalizeActionLabel = (s) => cleanText(s, 80).replace(/([\u4E00-\u9FFF])\s+(?=[\u4E00-\u9FFF])/g, "$1");
  const DESTRUCTIVE_WORDS_RE = /\b(?:delete|remove|destroy|revoke|merge|deploy|pay|checkout|purchase|transfer|withdraw|purge|wipe|drop|terminate|uninstall|deactivate|refund|charge)\b|(?:删除|移除|销毁|撤销|注销|合并|部署|支付|付款|下单|转账|购买|充值|提现|解绑|停用|禁用|清空|彻底删除|永久删除)/i;
  const SUBMIT_WORDS_RE = /\b(?:submit|publish|send|save|confirm|approve|authorize)\b|(?:提交|发布|发送|保存|确认|确定|同意|授权)/i;
  const SEARCH_SEMANTIC_RE = /\b(?:search|find|filter|query|lookup)\b|(?:搜索|检索|查询|筛选|查找)/i;
  const EXEMPT_NAV_WORDS_RE = /^(?:cancel|close|back|dismiss|preview|prev|previous|previous\s+page|next\s+page|取消|关闭|返回|上一步|上一页|下一页|预览)$/i;
  const EXEMPT_NAV_PREFIX_RE = /^\s*(?:cancel|close|back|dismiss|preview|previous\s+page|next\s+page|取消|关闭|返回|上一步|上一页|下一页|预览)(?:\b|$)/i;
  const DANGER_PATH_RE = /\/(?:delete|remove|revoke|destroy|logout|pay|checkout|transfer|merge|deploy)(?:\/|$)/i;

  const isReadOnlySearchForm = (elOrForm) => {
    if (!elOrForm) return false;
    const tag0 = String(elOrForm.tagName || "").toUpperCase();
    const role0 = String((elOrForm.getAttribute && elOrForm.getAttribute("role")) || "").toLowerCase();
    const type0 = tag0 === "INPUT" ? String(elOrForm.type || "text").toLowerCase() : "";
    const form = findOwningForm(elOrForm);
    if (!form) {
      return type0 === "search"
        || role0 === "searchbox"
        || role0 === "search"
        || Boolean(elOrForm.closest && elOrForm.closest('[role="search"]'));
    }
    const method = String((form.getAttribute && form.getAttribute("method")) || "get").trim().toLowerCase();
    if (method && method !== "get") return false;
    if (form.querySelector && form.querySelector('input[type="password"], input[type="file"], textarea')) return false;
    const actionRaw = form.getAttribute && form.getAttribute("action");
    if (actionRaw && DANGER_PATH_RE.test(sanitizeUrlNoQuery(actionRaw))) return false;
    const formRole = String((form.getAttribute && form.getAttribute("role")) || "").toLowerCase();
    const hasSearchRole = formRole === "search"
      || Boolean(form.closest && form.closest('[role="search"]'))
      || type0 === "search"
      || role0 === "searchbox"
      || Boolean(form.querySelector && form.querySelector('input[type="search"], [role="searchbox"]'));
    let submitBtnLabel = "";
    if (form.querySelectorAll) {
      const btns = form.querySelectorAll('button, input[type="submit"], input[type="image"]');
      for (const b of btns) {
        const bTxt = normalizeActionLabel(getControlLabel(b));
        if (bTxt && (DESTRUCTIVE_WORDS_RE.test(bTxt) || /\b(?:submit|publish|send|save|confirm|approve|authorize)\b|(?:发布|发送|保存|确认|确定|同意|授权)/i.test(bTxt))) {
          return false;
        }
        if (!submitBtnLabel && bTxt) submitBtnLabel = bTxt;
      }
    }
    if (hasSearchRole) return true;
    const metaText = [
      form.getAttribute && form.getAttribute("name"),
      form.id,
      form.getAttribute && form.getAttribute("aria-label"),
      actionRaw ? sanitizeUrlNoQuery(actionRaw) : "",
      elOrForm.getAttribute && elOrForm.getAttribute("name"),
      elOrForm.getAttribute && elOrForm.getAttribute("placeholder"),
      elOrForm.getAttribute && elOrForm.getAttribute("aria-label"),
      submitBtnLabel
    ].filter(Boolean).join(" ");
    return SEARCH_SEMANTIC_RE.test(metaText);
  };

  const findExplicitWriteAttr = (el) => {
    if (!el || !el.getAttribute) return null;
    for (const attr of ["hx-delete", "hx-post", "hx-put", "hx-patch"]) {
      if (el.hasAttribute && el.hasAttribute(attr)) return attr;
    }
    for (const dmAttr of ["data-method", "data-turbo-method"]) {
      const dm = String(el.getAttribute(dmAttr) || "").trim().toLowerCase();
      if (/^(?:delete|post|put|patch)$/.test(dm)) return dmAttr + "=" + dm;
    }
    for (const urlAttr of ["href", "formaction"]) {
      const raw = el.getAttribute(urlAttr);
      if (raw && !String(raw).trim().startsWith("#")) {
        const cleanPath = sanitizeUrlNoQuery(raw);
        if (/\/(?:delete|remove|revoke|destroy|logout)(?:\/|$)/i.test(cleanPath)) {
          return urlAttr + ":" + cleanPath.slice(0, 48);
        }
      }
    }
    return null;
  };

  const isLocalDialogOrMenuTrigger = (el, explicitType, tag, inputType) => {
    const canBeTrigger = (tag === "BUTTON" && explicitType === "button")
      || (tag === "INPUT" && inputType === "button")
      || (tag !== "BUTTON" && tag !== "INPUT");
    if (!canBeTrigger) return false;
    const hasPopup = String((el.getAttribute && el.getAttribute("aria-haspopup")) || "").trim().toLowerCase();
    if (/^(?:dialog|menu|listbox)$/.test(hasPopup)) return true;
    const showDlgId = String((el.getAttribute && el.getAttribute("data-show-dialog-id")) || "").trim();
    if (showDlgId) return true;
    const controls = String((el.getAttribute && el.getAttribute("aria-controls")) || "").trim();
    if (controls && typeof document !== "undefined") {
      for (const id of controls.split(/\s+/)) {
        if (!id) continue;
        const target = document.getElementById(id);
        if (!target) continue;
        const tTag = String(target.tagName || "").toUpperCase();
        const tRole = String((target.getAttribute && target.getAttribute("role")) || "").toLowerCase();
        if (tTag === "DIALOG" || /^(?:dialog|alertdialog|menu|listbox)$/.test(tRole)) {
          if (isHiddenEl(target) || (target.getAttribute && target.getAttribute("data-state") === "closed")) {
            return true;
          }
        }
      }
    }
    return false;
  };

  const classifyClickTarget = (rawEl) => {
    if (!rawEl || rawEl.nodeType !== 1) return null;
    const el = rawEl.closest
      ? (rawEl.closest('button, input, select, textarea, summary, a[href], [role="button"], [role="menuitem"], [role="option"], [role="tab"], [role="checkbox"], [role="radio"], [role="switch"], [role="combobox"]') || rawEl)
      : rawEl;
    const tag = String(el.tagName || "").toUpperCase();
    const role = String((el.getAttribute && el.getAttribute("role")) || "").toLowerCase();
    const explicitType = String((el.getAttribute && el.getAttribute("type")) || "").trim().toLowerCase();
    const inputType = tag === "INPUT" ? String(el.type || "text").toLowerCase() : "";
    const effectiveBtnType = tag === "BUTTON" ? (explicitType || "submit") : "";
    const ownerForm = findOwningForm(el);
    const writeAttr = findExplicitWriteAttr(el);
    const label = getControlLabel(el);
    const normLabel = normalizeActionLabel(label);
    const isNativeNonSearchSubmit = (
      (tag === "BUTTON" && effectiveBtnType === "submit")
      || (tag === "INPUT" && (inputType === "submit" || inputType === "image"))
    ) && Boolean(ownerForm) && !isReadOnlySearchForm(el);

    // 1. Fast exemptions (anti-false-positive)
    if (
      tag === "SELECT" || tag === "OPTION" || tag === "TEXTAREA" || tag === "SUMMARY"
      || /^(?:option|tab|checkbox|radio|switch|combobox)$/.test(role)
      || (tag === "INPUT" && !/^(?:submit|image|button|reset)$/.test(inputType))
    ) {
      return null;
    }
    if (!writeAttr && isLocalDialogOrMenuTrigger(el, explicitType, tag, inputType)) {
      return null;
    }
    if (!writeAttr && !isNativeNonSearchSubmit && normLabel && (EXEMPT_NAV_WORDS_RE.test(normLabel) || EXEMPT_NAV_PREFIX_RE.test(normLabel))) {
      return null;
    }
    if (!writeAttr && ownerForm && isReadOnlySearchForm(el)) {
      return null;
    }

    // 2. Pre-dispatch blocks
    if (isNativeNonSearchSubmit) {
      return {
        layer: "pre_gate",
        kind: "submit",
        targetSummary: summarizeControl(el),
        signal: "native_form_submit",
        dirtyControls: countDirtyControls()
      };
    }
    if (writeAttr) {
      return {
        layer: "pre_gate",
        kind: "destructive",
        targetSummary: summarizeControl(el),
        signal: "explicit_write_attr:" + writeAttr,
        dirtyControls: countDirtyControls()
      };
    }
    if (normLabel) {
      if (DESTRUCTIVE_WORDS_RE.test(normLabel)) {
        return {
          layer: "pre_gate",
          kind: "destructive",
          targetSummary: summarizeControl(el),
          signal: "action_label_match",
          dirtyControls: countDirtyControls()
        };
      }
      if (SUBMIT_WORDS_RE.test(normLabel)) {
        return {
          layer: "pre_gate",
          kind: "submit",
          targetSummary: summarizeControl(el),
          signal: "action_label_match",
          dirtyControls: countDirtyControls()
        };
      }
    }
    return null;
  };
"##;

pub fn build_click_function_decl(guard_token: &str, window_ms: u64) -> String {
    let (key_part, auth_part) = token_halves(guard_token);
    let sym_expr = guard_symbol_expr(key_part);
    let auth_json = serde_json::to_string(auth_part).unwrap_or_else(|_| "\"\"".to_string());
    let tpl = r##"function(){
  const isDisabled = Boolean(
    this.disabled
    || (typeof this.matches === 'function' && this.matches(':disabled'))
    || (this.getAttribute && this.getAttribute('aria-disabled') === 'true')
  );
  if (isDisabled) { return { blocked: 'disabled' }; }
__HELPERS__
  const hit = classifyClickTarget(this);
  if (hit) { return { guardBlocked: hit }; }
  try {
    const ctl = globalThis[__SYM__];
    if (ctl && typeof ctl.arm === "function") ctl.arm(__AUTH__, __WINDOW_MS__);
  } catch (_) {}
  if (typeof this.scrollIntoView === 'function'){ try{this.scrollIntoView({block:'center'});}catch(_){} }
  try {
    const evInit = { bubbles: true, cancelable: true, button: 0, buttons: 1 };
    if (typeof PointerEvent === 'function') this.dispatchEvent(new PointerEvent('pointerdown', evInit));
    this.dispatchEvent(new MouseEvent('mousedown', evInit));
  } catch (_) {}
  this.focus && this.focus();
  try {
    const upInit = { bubbles: true, cancelable: true, button: 0, buttons: 0 };
    if (typeof PointerEvent === 'function') this.dispatchEvent(new PointerEvent('pointerup', upInit));
    this.dispatchEvent(new MouseEvent('mouseup', upInit));
  } catch (_) {}
  this.click();
  return { blocked: null };
}"##;
    tpl.replace("__HELPERS__", GUARD_CLASSIFY_HELPERS_JS)
        .replace("__SYM__", &sym_expr)
        .replace("__AUTH__", &auth_json)
        .replace("__WINDOW_MS__", &window_ms.to_string())
}

pub const TRUSTED_CLICK_FAST_RECT_SNIPPET_JS: &str = r##"
  let rect = null;
  let hasTransform = false;
  let needsHover = false;
  const ownerWin = (this.ownerDocument && this.ownerDocument.defaultView) || window;
  let topWin = ownerWin;
  let inChildFrame = false;
  try {
    if (ownerWin && ownerWin.top && ownerWin !== ownerWin.top) {
      inChildFrame = true;
      topWin = ownerWin.top;
      let curWin = ownerWin;
      let fDepth = 0;
      while (curWin && curWin !== curWin.top && fDepth < 6) {
        const fe = curWin.frameElement;
        if (fe && typeof fe.scrollIntoView === 'function') {
          try { fe.scrollIntoView({ block: 'center', inline: 'center' }); } catch (_) {}
        }
        curWin = curWin.parent;
        fDepth++;
      }
    }
  } catch (_) {}
  try {
    if (inChildFrame) {
      // Fall back to CDP DOM.getBoxModel for exact top-viewport quad inside same-origin iframes.
      hasTransform = true;
    } else if (typeof this.getBoundingClientRect === 'function') {
      const r = this.getBoundingClientRect();
      if (r && Number.isFinite(r.left) && Number.isFinite(r.top) && r.width > 0 && r.height > 0) {
        rect = { x: Number(r.left), y: Number(r.top), w: Number(r.width), h: Number(r.height) };
      }
    }
    const getCS = (ownerWin && ownerWin.getComputedStyle) || (typeof getComputedStyle === 'function' ? getComputedStyle : null);
    if (!hasTransform && getCS) {
      let cur = this;
      let depth = 0;
      while (cur && cur.nodeType === 1 && depth < 6) {
        const cs = getCS(cur);
        if (cs && ((cs.transform && cs.transform !== 'none') || (cs.perspective && cs.perspective !== 'none'))) {
          hasTransform = true;
          break;
        }
        cur = cur.parentElement;
        depth++;
      }
    }
    const hasPopup = String((this.getAttribute && this.getAttribute('aria-haspopup')) || '').trim().toLowerCase();
    const role = String((this.getAttribute && this.getAttribute('role')) || '').trim().toLowerCase();
    needsHover = Boolean(
      (hasPopup && hasPopup !== 'false')
      || role === 'menuitem'
      || role === 'combobox'
      || (this.hasAttribute && (this.hasAttribute('onmouseenter') || this.hasAttribute('onmouseover') || this.hasAttribute('onpointerenter')))
    );
  } catch (_) {}
"##;

pub fn build_untrusted_free_trusted_click_prep_decl() -> String {
    let tpl = r##"function(){
  const isDisabled = Boolean(
    this.disabled
    || (typeof this.matches === 'function' && this.matches(':disabled'))
    || (this.getAttribute && this.getAttribute('aria-disabled') === 'true')
  );
  if (isDisabled) { return { blocked: 'disabled' }; }
  if (typeof this.scrollIntoView === 'function'){
    try { this.scrollIntoView({ block: 'center', inline: 'center' }); } catch(_) {}
  }
__FAST_RECT__
  return {
    blocked: null,
    vw: Number((topWin && topWin.innerWidth) || window.innerWidth || 0),
    vh: Number((topWin && topWin.innerHeight) || window.innerHeight || 0),
    rect,
    hasTransform,
    needsHover
  };
}"##;
    tpl.replace("__FAST_RECT__", TRUSTED_CLICK_FAST_RECT_SNIPPET_JS)
}

pub fn build_trusted_click_prep_decl(guard_token: &str, window_ms: u64) -> String {
    let (key_part, auth_part) = token_halves(guard_token);
    let sym_expr = guard_symbol_expr(key_part);
    let auth_json = serde_json::to_string(auth_part).unwrap_or_else(|_| "\"\"".to_string());
    // Add 60ms cushion to cover optional hover delay + pointer dispatch overhead.
    let eff_ms = window_ms.saturating_add(60);
    let tpl = r##"function(){
  const isDisabled = Boolean(
    this.disabled
    || (typeof this.matches === 'function' && this.matches(':disabled'))
    || (this.getAttribute && this.getAttribute('aria-disabled') === 'true')
  );
  if (isDisabled) { return { blocked: 'disabled' }; }
__HELPERS__
  const hit = classifyClickTarget(this);
  if (hit) { return { guardBlocked: hit }; }
  try {
    const ctl = globalThis[__SYM__];
    if (ctl && typeof ctl.arm === "function") ctl.arm(__AUTH__, __WINDOW_MS__);
  } catch (_) {}
  if (typeof this.scrollIntoView === 'function'){
    try { this.scrollIntoView({ block: 'center', inline: 'center' }); } catch(_) {}
  }
__FAST_RECT__
  return {
    blocked: null,
    vw: Number((topWin && topWin.innerWidth) || window.innerWidth || 0),
    vh: Number((topWin && topWin.innerHeight) || window.innerHeight || 0),
    rect,
    hasTransform,
    needsHover
  };
}"##;
    tpl.replace("__HELPERS__", GUARD_CLASSIFY_HELPERS_JS)
        .replace("__FAST_RECT__", TRUSTED_CLICK_FAST_RECT_SNIPPET_JS)
        .replace("__SYM__", &sym_expr)
        .replace("__AUTH__", &auth_json)
        .replace("__WINDOW_MS__", &eff_ms.to_string())
}

pub fn build_type_function_decl(guard_destructive: bool, guard_token: &str) -> String {
    if !guard_destructive {
        return r#"function(val, doClear, doSubmit) {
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
            const ownerWin = (this.ownerDocument && this.ownerDocument.defaultView) || window;
            const EvCtor = (ownerWin && ownerWin.Event) || Event;
            const KeyEvCtor = (ownerWin && ownerWin.KeyboardEvent) || KeyboardEvent;
            const isInput = this.tagName === 'INPUT';
            const isTextarea = this.tagName === 'TEXTAREA';
            const currentVal = (isInput || isTextarea || 'value' in this)
                ? (this.value || '')
                : (this.textContent || '');
            const nextVal = doClear ? val : (currentVal + val);
            if (isInput || isTextarea) {
                const proto = isTextarea
                    ? ((ownerWin && ownerWin.HTMLTextAreaElement) || HTMLTextAreaElement).prototype
                    : ((ownerWin && ownerWin.HTMLInputElement) || HTMLInputElement).prototype;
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
            this.dispatchEvent(new EvCtor('input', { bubbles: true }));
            this.dispatchEvent(new EvCtor('change', { bubbles: true }));
            if (doSubmit) {
                const kd = new KeyEvCtor('keydown', {
                    key: 'Enter',
                    code: 'Enter',
                    keyCode: 13,
                    bubbles: true,
                    cancelable: true
                });
                const allowDefault = this.dispatchEvent(kd);
                this.dispatchEvent(new KeyEvCtor('keyup', {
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
        }"#
        .to_string();
    }

    let (key_part, auth_part) = token_halves(guard_token);
    let sym_expr = guard_symbol_expr(key_part);
    let auth_json = serde_json::to_string(auth_part).unwrap_or_else(|_| "\"\"".to_string());
    let tpl = r##"function(val, doClear, doSubmit) {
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
__HELPERS__
  try {
    const ctl = globalThis[__SYM__];
    if (ctl && typeof ctl.disarm === "function") ctl.disarm(__AUTH__);
  } catch (_) {}
  this.focus && this.focus();
  const ownerWin = (this.ownerDocument && this.ownerDocument.defaultView) || window;
  const EvCtor = (ownerWin && ownerWin.Event) || Event;
  const KeyEvCtor = (ownerWin && ownerWin.KeyboardEvent) || KeyboardEvent;
  const isInput = this.tagName === 'INPUT';
  const isTextarea = this.tagName === 'TEXTAREA';
  const currentVal = (isInput || isTextarea || 'value' in this)
    ? (this.value || '')
    : (this.textContent || '');
  const nextVal = doClear ? val : (currentVal + val);
  if (isInput || isTextarea) {
    const proto = isTextarea
      ? ((ownerWin && ownerWin.HTMLTextAreaElement) || HTMLTextAreaElement).prototype
      : ((ownerWin && ownerWin.HTMLInputElement) || HTMLInputElement).prototype;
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
  this.dispatchEvent(new EvCtor('input', { bubbles: true }));
  this.dispatchEvent(new EvCtor('change', { bubbles: true }));
  if (doSubmit) {
    if (isReadOnlySearchForm(this)) {
      const kd = new KeyEvCtor('keydown', {
        key: 'Enter',
        code: 'Enter',
        keyCode: 13,
        bubbles: true,
        cancelable: true
      });
      const allowDefault = this.dispatchEvent(kd);
      this.dispatchEvent(new KeyEvCtor('keyup', {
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
      return { blocked: null };
    }
    const ownerForm = findOwningForm(this);
    let submitEl = null;
    if (ownerForm && ownerForm.querySelector) {
      submitEl = ownerForm.querySelector('button:not([type]), button[type="submit"], input[type="submit"], input[type="image"]');
    }
    if (submitEl && typeof submitEl.scrollIntoView === 'function') {
      try { submitEl.scrollIntoView({ block: 'center' }); } catch (_) {}
    }
    return {
      guardBlocked: {
        layer: 'pre_gate',
        kind: 'submit',
        targetSummary: summarizeControl(submitEl || ownerForm || this),
        signal: 'type_submit_guarded',
        dirtyControls: countDirtyControls()
      }
    };
  }
  return { blocked: null };
}"##;
    tpl.replace("__HELPERS__", GUARD_CLASSIFY_HELPERS_JS)
        .replace("__SYM__", &sym_expr)
        .replace("__AUTH__", &auth_json)
}

pub fn build_press_key_precheck_js(key: &str, guard_token: &str, window_ms: u64) -> String {
    let (key_part, auth_part) = token_halves(guard_token);
    let sym_expr = guard_symbol_expr(key_part);
    let auth_json = serde_json::to_string(auth_part).unwrap_or_else(|_| "\"\"".to_string());
    let key_json = serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_string());
    let tpl = r##"(() => {
__HELPERS__
  const key = __KEY__;
  let el = (typeof document !== "undefined") ? document.activeElement : null;
  while (el && el.shadowRoot && el.shadowRoot.activeElement) {
    el = el.shadowRoot.activeElement;
  }
  const armFence = () => {
    try {
      const ctl = globalThis[__SYM__];
      if (ctl && typeof ctl.arm === "function") ctl.arm(__AUTH__, __WINDOW_MS__);
    } catch (_) {}
  };
  if (key === " " || key === "Space" || key === "Spacebar") {
    if (!el || el === document.body || el === document.documentElement) {
      return { guardBlocked: null, armed: false };
    }
    const tag = String(el.tagName || "").toUpperCase();
    const role = String((el.getAttribute && el.getAttribute("role")) || "").toLowerCase();
    const tp = tag === "INPUT" ? String(el.type || "text").toLowerCase() : "";
    const isButtonLike = tag === "BUTTON"
      || (tag === "INPUT" && /^(?:button|submit|image|reset)$/.test(tp))
      || role === "button"
      || role === "menuitem";
    if (!isButtonLike) {
      return { guardBlocked: null, armed: false };
    }
    const hit = classifyClickTarget(el);
    if (hit) return { guardBlocked: hit, armed: false };
    armFence();
    return { guardBlocked: null, armed: true };
  }

  // Enter / Return / NumpadEnter
  if (!el || el === document.body || el === document.documentElement) {
    armFence();
    return { guardBlocked: null, armed: true };
  }
  const tag = String(el.tagName || "").toUpperCase();
  const role = String((el.getAttribute && el.getAttribute("role")) || "").toLowerCase();
  const tp = tag === "INPUT" ? String(el.type || "text").toLowerCase() : "";
  const ce = el.getAttribute && el.getAttribute("contenteditable");
  if (tag === "TEXTAREA" || el.isContentEditable || ce === "true" || ce === "" || (el.closest && el.closest(".CodeMirror"))) {
    return { guardBlocked: null, armed: false };
  }
  const isActivatable = tag === "BUTTON"
    || (tag === "A" && el.hasAttribute && el.hasAttribute("href"))
    || (tag === "INPUT" && /^(?:submit|image|button|reset)$/.test(tp))
    || role === "button"
    || role === "menuitem";
  if (isActivatable) {
    const hit = classifyClickTarget(el);
    if (hit) return { guardBlocked: hit, armed: false };
    armFence();
    return { guardBlocked: null, armed: true };
  }
  if (tag === "INPUT") {
    const form = findOwningForm(el);
    if (form) {
      if (isReadOnlySearchForm(el)) {
        return { guardBlocked: null, armed: false };
      }
      const defSubmit = form.querySelector
        ? form.querySelector('button:not([type]), button[type="submit"], input[type="submit"], input[type="image"]')
        : null;
      return {
        guardBlocked: {
          layer: "pre_gate",
          kind: "submit",
          targetSummary: summarizeControl(defSubmit || form),
          signal: "enter_form_submit",
          dirtyControls: countDirtyControls()
        },
        armed: false
      };
    }
    const dlg = el.closest && el.closest('dialog, [role="dialog"], [role="alertdialog"]');
    if (dlg && !isHiddenEl(dlg)) {
      const btns = dlg.querySelectorAll('button, input[type="submit"], input[type="button"], [role="button"]');
      for (const btn of btns) {
        if (isHiddenEl(btn) || isDisabledEl(btn)) continue;
        const hit = classifyClickTarget(btn);
        if (hit) {
          return {
            guardBlocked: {
              layer: "pre_gate",
              kind: hit.kind,
              targetSummary: hit.targetSummary,
              signal: "enter_dialog_confirm",
              dirtyControls: countDirtyControls()
            },
            armed: false
          };
        }
      }
    }
    if (isReadOnlySearchForm(el)) {
      return { guardBlocked: null, armed: false };
    }
    armFence();
    return { guardBlocked: null, armed: true };
  }
  armFence();
  return { guardBlocked: null, armed: true };
})()"##;
    tpl.replace("__HELPERS__", GUARD_CLASSIFY_HELPERS_JS)
        .replace("__KEY__", &key_json)
        .replace("__SYM__", &sym_expr)
        .replace("__AUTH__", &auth_json)
        .replace("__WINDOW_MS__", &window_ms.to_string())
}

pub fn build_form_submit_guard_check_js(form_selector: Option<&str>) -> String {
    let form_sel_json = form_selector
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| serde_json::to_string(s).ok())
        .unwrap_or_else(|| "null".to_string());
    let tpl = r##"(() => {
__HELPERS__
  const formSel = __FORM_SEL__;
  const explicitForm = formSel ? document.querySelector(formSel) : null;
  const targetForm = explicitForm || document.querySelector("form");
  if (targetForm && isReadOnlySearchForm(targetForm)) {
    return { isReadOnlySearch: true };
  }
  const scope = explicitForm || document;
  let submitEl = null;
  if (scope && scope.querySelectorAll) {
    const btns = scope.querySelectorAll('button[type="submit"], button:not([type]), input[type="submit"], input[type="image"], button');
    for (const b of btns) {
      if (isHiddenEl(b) || isDisabledEl(b)) continue;
      const bTag = String(b.tagName || "").toUpperCase();
      const bType = String((b.getAttribute && b.getAttribute("type")) || "").trim().toLowerCase();
      if (bTag === "BUTTON" && bType === "button" && !classifyClickTarget(b)) continue;
      submitEl = b;
      break;
    }
  }
  if (submitEl && typeof submitEl.scrollIntoView === "function") {
    try { submitEl.scrollIntoView({ block: "center" }); } catch (_) {}
  }
  return {
    isReadOnlySearch: false,
    targetSummary: summarizeControl(submitEl || targetForm || document.body),
    dirtyControls: countDirtyControls()
  };
})()"##;
    tpl.replace("__HELPERS__", GUARD_CLASSIFY_HELPERS_JS)
        .replace("__FORM_SEL__", &form_sel_json)
}

/// Layer 2 Action-Scoped Runtime Mutation Fence installed via `Page.addScriptToEvaluateOnNewDocument`
/// in the page's Main World BEFORE any site script runs.
pub fn build_runtime_fence_init_js(guard_token: &str) -> String {
    let (key_part, auth_part) = token_halves(guard_token);
    let sym_expr = guard_symbol_expr(key_part);
    let auth_json = serde_json::to_string(auth_part).unwrap_or_else(|_| "\"\"".to_string());
    let tpl = r##"(() => {
  const __sym = __SYM__;
  if (globalThis[__sym]) return;
  const __auth = __AUTH__;
  const _now = Date.now.bind(Date);
  const _fetch = typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : null;
  const _xhrOpen = typeof XMLHttpRequest !== "undefined" ? XMLHttpRequest.prototype.open : null;
  const _xhrSend = typeof XMLHttpRequest !== "undefined" ? XMLHttpRequest.prototype.send : null;
  const _sendBeacon = (typeof Navigator !== "undefined" && Navigator.prototype && typeof Navigator.prototype.sendBeacon === "function")
    ? Navigator.prototype.sendBeacon
    : null;
  const _formSubmit = typeof HTMLFormElement !== "undefined" ? HTMLFormElement.prototype.submit : null;
  const _formRequestSubmit = typeof HTMLFormElement !== "undefined" ? HTMLFormElement.prototype.requestSubmit : null;
  const _confirm = typeof globalThis.confirm === "function" ? globalThis.confirm.bind(globalThis) : null;
  const _setTimeout = typeof globalThis.setTimeout === "function" ? globalThis.setTimeout.bind(globalThis) : null;
  const _raf = typeof globalThis.requestAnimationFrame === "function" ? globalThis.requestAnimationFrame.bind(globalThis) : null;
  const xhrMeta = new WeakMap();

  let armedUntil = 0;
  let armedMaxTimerDue = 0;
  let intercepts = [];
  let drainWaiters = [];

__HELPERS__

  const makeAbortError = () => {
    try {
      return new DOMException("Blocked by sessfork --guard-destructive", "AbortError");
    } catch (_) {
      const e = new Error("Blocked by sessfork --guard-destructive");
      e.name = "AbortError";
      return e;
    }
  };

  const notifyDrainWaiters = () => {
    if (drainWaiters.length > 0) {
      const pending = drainWaiters.splice(0);
      for (let i = 0; i < pending.length; i++) {
        try { pending[i](); } catch (_) {}
      }
    }
  };

  const recordIntercept = (kind, targetSummary, signal) => {
    if (intercepts.length < 32) {
      intercepts.push({
        layer: "runtime_fence",
        kind,
        targetSummary: cleanText(targetSummary, 80),
        signal: cleanText(signal, 120),
        dirtyControls: countDirtyControls()
      });
    }
    notifyDrainWaiters();
  };

  const readBodyHead256 = (body) => {
    if (body === null || body === undefined) return "";
    try {
      if (typeof body === "string") return body.slice(0, 256);
      if (typeof URLSearchParams !== "undefined" && body instanceof URLSearchParams) {
        return body.toString().slice(0, 256);
      }
      if (typeof TextDecoder !== "undefined" && (body instanceof ArrayBuffer || ArrayBuffer.isView(body))) {
        const view = body instanceof ArrayBuffer ? new Uint8Array(body, 0, Math.min(256, body.byteLength)) : new Uint8Array(body.buffer, body.byteOffset, Math.min(256, body.byteLength));
        return new TextDecoder("utf-8", { fatal: false }).decode(view);
      }
    } catch (_) {}
    return "";
  };

  const isGraphqlMutation = (body) => {
    const head = readBodyHead256(body);
    if (!head) return false;
    return /(?:^|[\s{,])(?:["']?query["']?\s*:\s*["']\s*)?mutation(?:\s+[A-Za-z0-9_]+)?\s*[({]/.test(head);
  };

  const isTelemetryOrSearchPost = (rawUrl) => {
    let pathname = "";
    try {
      const u = new URL(String(rawUrl || ""), (typeof location !== "undefined" && location.href) ? location.href : "http://localhost/");
      pathname = u.pathname || "";
    } catch (_) {
      pathname = String(rawUrl || "").split(/[?#]/)[0];
    }
    if (/(?:^|\/)(?:telemetry|analytics|metrics|collect|rum|log|logs|beacon|events|ping|vitals)(?:\/|$)/i.test(pathname)) {
      return true;
    }
    if (/(?:^|\/)(?:search|autocomplete|suggest|suggestions|typeahead|lookup|filter)(?:\/|$)/i.test(pathname)
        && !/(?:delete|remove|destroy|revoke|create|update|save|submit|pay|checkout|transfer|merge|deploy)/i.test(pathname)) {
      return true;
    }
    return false;
  };

  const evaluateNetworkMutation = (methodRaw, rawUrl, body) => {
    const method = String(methodRaw || "GET").trim().toUpperCase();
    const safeUrl = sanitizeUrlNoQuery(rawUrl);
    if (method === "DELETE" || method === "PUT" || method === "PATCH") {
      return { kind: "network_mutation", summary: method + " " + safeUrl, signal: method + " " + safeUrl };
    }
    if (method === "POST") {
      if (isGraphqlMutation(body)) {
        return { kind: "network_mutation", summary: "POST " + safeUrl, signal: "POST_GRAPHQL_MUTATION " + safeUrl };
      }
      if (_now() <= armedUntil && !isTelemetryOrSearchPost(rawUrl)) {
        return { kind: "network_mutation", summary: "POST " + safeUrl, signal: "POST " + safeUrl };
      }
    }
    return null;
  };

  if (_fetch) {
    globalThis.fetch = function(input, init) {
      let rawUrl = "";
      let method = "GET";
      try {
        if (typeof Request !== "undefined" && input instanceof Request) {
          rawUrl = input.url || "";
          method = (init && init.method) ? init.method : (input.method || "GET");
        } else {
          rawUrl = String(input || "");
          method = (init && init.method) ? init.method : "GET";
        }
      } catch (_) {}
      const body = init && "body" in init ? init.body : null;
      const blocked = evaluateNetworkMutation(method, rawUrl, body);
      if (blocked) {
        recordIntercept(blocked.kind, blocked.summary, blocked.signal);
        return Promise.reject(makeAbortError());
      }
      return _fetch(input, init);
    };
  }

  if (_xhrOpen && _xhrSend && typeof XMLHttpRequest !== "undefined") {
    XMLHttpRequest.prototype.open = function(method, url) {
      xhrMeta.set(this, {
        method: String(method || "GET").trim().toUpperCase(),
        url: String(url || "")
      });
      return _xhrOpen.apply(this, arguments);
    };
    XMLHttpRequest.prototype.send = function(body) {
      const meta = xhrMeta.get(this) || { method: "GET", url: "" };
      const blocked = evaluateNetworkMutation(meta.method, meta.url, body);
      if (blocked) {
        recordIntercept(blocked.kind, blocked.summary, blocked.signal);
        throw makeAbortError();
      }
      return _xhrSend.apply(this, arguments);
    };
  }

  if (_sendBeacon && typeof Navigator !== "undefined") {
    Navigator.prototype.sendBeacon = function(url, data) {
      const safeUrl = sanitizeUrlNoQuery(url);
      if (isGraphqlMutation(data) || (_now() <= armedUntil && !isTelemetryOrSearchPost(url))) {
        recordIntercept("network_mutation", "BEACON " + safeUrl, "BEACON " + safeUrl);
        return false;
      }
      return _sendBeacon.apply(this, arguments);
    };
  }

  if (typeof globalThis.addEventListener === "function") {
    globalThis.addEventListener("submit", (ev) => {
      const target = ev && ev.target;
      if (target && target.tagName === "FORM" && !isReadOnlySearchForm(target)) {
        ev.preventDefault();
        if (typeof ev.stopImmediatePropagation === "function") ev.stopImmediatePropagation();
        recordIntercept("submit", summarizeControl(target), "form_submit_event");
      }
    }, true);
  }

  if (_formSubmit && typeof HTMLFormElement !== "undefined") {
    HTMLFormElement.prototype.submit = function() {
      if (!isReadOnlySearchForm(this)) {
        recordIntercept("submit", summarizeControl(this), "form_proto_submit");
        throw makeAbortError();
      }
      return _formSubmit.apply(this, arguments);
    };
  }

  if (_formRequestSubmit && typeof HTMLFormElement !== "undefined") {
    HTMLFormElement.prototype.requestSubmit = function(submitter) {
      if (!isReadOnlySearchForm(submitter || this)) {
        recordIntercept("submit", summarizeControl(submitter || this), "form_proto_requestSubmit");
        throw makeAbortError();
      }
      return _formRequestSubmit.apply(this, arguments);
    };
  }

  if (_confirm) {
    globalThis.confirm = function(message) {
      recordIntercept("confirm_dialog", cleanText(String(message || "confirm dialog"), 80), "window_confirm");
      return false;
    };
  }

  if (_setTimeout) {
    globalThis.setTimeout = function(cb, delay) {
      const now = _now();
      if (now <= armedUntil) {
        const d = Number(delay || 0);
        if (Number.isFinite(d) && d >= 0 && d <= 250) {
          const due = now + d + 15;
          if (due > armedMaxTimerDue) armedMaxTimerDue = due;
        }
      }
      return _setTimeout.apply(this, arguments);
    };
  }

  if (_raf) {
    globalThis.requestAnimationFrame = function(cb) {
      const now = _now();
      if (now <= armedUntil) {
        const due = now + 24;
        if (due > armedMaxTimerDue) armedMaxTimerDue = due;
      }
      return _raf.apply(this, arguments);
    };
  }

  const ctl = Object.freeze({
    arm(tok, ms) {
      if (tok !== __auth) return false;
      intercepts = [];
      armedMaxTimerDue = 0;
      const clamped = Math.max(0, Math.min(Number(ms || 300), 30000));
      armedUntil = _now() + clamped;
      return true;
    },
    disarm(tok) {
      if (tok !== __auth) return false;
      armedUntil = 0;
      armedMaxTimerDue = 0;
      return true;
    },
    drain(tok) {
      if (tok !== __auth) return null;
      return intercepts.splice(0);
    },
    waitDrain(tok, maxMs) {
      if (tok !== __auth) return Promise.resolve(null);
      if (intercepts.length > 0) return Promise.resolve(intercepts.splice(0));
      const budget = Math.max(0, Math.min(Number(maxMs || 0), 5000));
      if (budget <= 0 || !_setTimeout) return Promise.resolve(intercepts.splice(0));
      const startedAt = _now();
      const quietMs = Math.min(budget, 4);
      return new Promise((resolve) => {
        let settled = false;
        const finish = () => {
          if (settled) return;
          settled = true;
          const idx = drainWaiters.indexOf(finish);
          if (idx >= 0) drainWaiters.splice(idx, 1);
          resolve(intercepts.splice(0));
        };
        const checkOrExtend = () => {
          if (settled) return;
          if (intercepts.length > 0) {
            finish();
            return;
          }
          const now = _now();
          const remBudget = budget - (now - startedAt);
          const remTimer = armedMaxTimerDue - now;
          if (remBudget > 0 && remTimer > 0) {
            _setTimeout(checkOrExtend, Math.min(remBudget, remTimer));
            return;
          }
          finish();
        };
        drainWaiters.push(finish);
        _setTimeout(() => {
          if (settled) return;
          _setTimeout(checkOrExtend, quietMs);
        }, 0);
      });
    }
  });

  try {
    Object.defineProperty(globalThis, __sym, {
      value: ctl,
      enumerable: false,
      writable: false,
      configurable: false
    });
  } catch (_) {}
})()"##;
    tpl.replace("__HELPERS__", GUARD_CLASSIFY_HELPERS_JS)
        .replace("__SYM__", &sym_expr)
        .replace("__AUTH__", &auth_json)
}

pub fn build_guard_arm_js(guard_token: &str, window_ms: u64) -> String {
    let (key_part, auth_part) = token_halves(guard_token);
    let sym_expr = guard_symbol_expr(key_part);
    let auth_json = serde_json::to_string(auth_part).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        "(() => {{ try {{ const ctl = globalThis[{sym}]; if (ctl && typeof ctl.arm === 'function') return ctl.arm({auth}, {ms}); }} catch (_) {{}} return false; }})()",
        sym = sym_expr,
        auth = auth_json,
        ms = window_ms
    )
}

pub fn build_guard_disarm_js(guard_token: &str) -> String {
    let (key_part, auth_part) = token_halves(guard_token);
    let sym_expr = guard_symbol_expr(key_part);
    let auth_json = serde_json::to_string(auth_part).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        "(() => {{ try {{ const ctl = globalThis[{sym}]; if (ctl && typeof ctl.disarm === 'function') return ctl.disarm({auth}); }} catch (_) {{}} return false; }})()",
        sym = sym_expr,
        auth = auth_json
    )
}

pub fn build_guard_drain_js(guard_token: &str, wait_if_empty_ms: u64) -> String {
    let (key_part, auth_part) = token_halves(guard_token);
    let sym_expr = guard_symbol_expr(key_part);
    let auth_json = serde_json::to_string(auth_part).unwrap_or_else(|_| "\"\"".to_string());
    if wait_if_empty_ms == 0 {
        return format!(
            "(() => {{ try {{ const ctl = globalThis[{sym}]; if (!ctl || typeof ctl.drain !== 'function') return []; return ctl.drain({auth}) || []; }} catch (_) {{ return []; }} }})()",
            sym = sym_expr,
            auth = auth_json
        );
    }
    format!(
        "(async () => {{ try {{ const ctl = globalThis[{sym}]; if (!ctl || typeof ctl.drain !== 'function') return []; if (typeof ctl.waitDrain === 'function') return (await ctl.waitDrain({auth}, {wait_ms})) || []; const first = ctl.drain({auth}) || []; if (first.length > 0) return first; await new Promise((r) => setTimeout(r, {wait_ms})); return ctl.drain({auth}) || []; }} catch (_) {{ return []; }} }})()",
        sym = sym_expr,
        auth = auth_json,
        wait_ms = wait_if_empty_ms
    )
}

/// In-page sequential step runner for `browser_batch` fused segments.
/// Preserves per-step URL anti-blind-click checks (`STOPPED_NAVIGATED`), `disabled`/`readonly`
/// checks (`STOPPED_BLOCKED`), `--guard-destructive` pre-gate + runtime fence (`STOPPED_GUARDED`),
/// and strict zero plaintext echo (never returning typed input values).
pub fn build_fused_batch_runner_decl(
    guard_destructive: bool,
    guard_token: &str,
    window_ms: u64,
) -> String {
    let (key_part, auth_part) = token_halves(guard_token);
    let sym_expr = if guard_destructive {
        guard_symbol_expr(key_part)
    } else {
        "null".to_string()
    };
    let auth_json = if guard_destructive {
        serde_json::to_string(auth_part).unwrap_or_else(|_| "\"\"".to_string())
    } else {
        "\"\"".to_string()
    };
    let guard_bool = if guard_destructive { "true" } else { "false" };
    let tpl = r##"async function(plan) {
  const __guard = __GUARD_BOOL__;
  const __sym = __SYM__;
  const __auth = __AUTH__;
  const __winMs = __WINDOW_MS__;
__HELPERS__
  const getCtl = () => (__guard && __sym) ? globalThis[__sym] : null;
  const tickMs = (ms) => (typeof setTimeout === 'function') ? new Promise((r) => setTimeout(r, ms)) : Promise.resolve();
  const implicitRole = (el) => {
    const explicit = String((el.getAttribute && el.getAttribute('role')) || '').trim();
    if (explicit) return explicit;
    const tag = String(el.tagName || '').toUpperCase();
    if (tag === 'BUTTON') return 'button';
    if (tag === 'A' && el.hasAttribute && el.hasAttribute('href')) return 'link';
    if (tag === 'TEXTAREA') return 'textbox';
    if (tag === 'SELECT') return 'combobox';
    if (tag === 'OPTION') return 'option';
    if (tag === 'INPUT') {
      const tp = String(el.type || 'text').toLowerCase();
      if (tp === 'button' || tp === 'submit' || tp === 'reset' || tp === 'image') return 'button';
      if (tp === 'checkbox') return 'checkbox';
      if (tp === 'radio') return 'radio';
      if (tp === 'search') return 'searchbox';
      if (tp === 'number') return 'spinbutton';
      if (tp === 'range') return 'slider';
      return 'textbox';
    }
    return '';
  };
  const findActiveModalRoot = () => {
    if (typeof document === 'undefined' || !document.querySelectorAll) return null;
    const modals = document.querySelectorAll('dialog[open], [role="alertdialog"], [role="dialog"][aria-modal="true"]');
    for (let i = modals.length - 1; i >= 0; i--) {
      const m = modals[i];
      if (!isHiddenEl(m)) return m;
    }
    return null;
  };
  const resolveByRoleText = (roleWantRaw, textWantRaw, nthRaw) => {
    if (typeof document === 'undefined' || !document.querySelectorAll) return null;
    const roleWant = roleWantRaw ? String(roleWantRaw).trim().toLowerCase() : '';
    const textWant = textWantRaw ? String(textWantRaw).trim().toLowerCase() : '';
    const nth = Number(nthRaw || 0);
    const root = findActiveModalRoot() || document.body || document.documentElement;
    if (!root) return null;
    const all = root.querySelectorAll('button, a[href], input, textarea, select, option, summary, [role], [tabindex]');
    const cands = [];
    for (let i = 0; i < all.length; i++) {
      const el = all[i];
      if (isHiddenEl(el)) continue;
      const r = implicitRole(el).toLowerCase();
      if (roleWant && r !== roleWant) continue;
      const lbl = getControlLabel(el).toLowerCase();
      let exact = true;
      if (textWant) {
        if (lbl === textWant) exact = true;
        else if (lbl.includes(textWant)) exact = false;
        else continue;
      }
      const actionable = Boolean(r) || (typeof el.tabIndex === 'number' && el.tabIndex >= 0);
      const disabled = isDisabledEl(el);
      cands.push({ el, actionable, disabled, exact });
    }
    const tiers = [
      (c) => c.actionable && !c.disabled && c.exact,
      (c) => c.actionable && !c.disabled,
      (c) => c.actionable && c.exact,
      (c) => c.actionable,
      (_) => true,
    ];
    for (let t = 0; t < tiers.length; t++) {
      const filtered = cands.filter(tiers[t]);
      if (filtered.length > 0) {
        return nth < filtered.length ? filtered[nth].el : null;
      }
    }
    return null;
  };

  const results = [];
  let curHref = (typeof location !== 'undefined') ? String(location.href || '') : '';

  for (let i = 0; i < plan.length; i++) {
    const step = plan[i];
    const stepStartHref = (typeof location !== 'undefined') ? String(location.href || '') : curHref;
    let el = null;
    if (step.argIdx !== null && step.argIdx !== undefined) {
      const cand = arguments[step.argIdx];
      if (cand && cand.nodeType === 1 && cand.isConnected !== false) {
        el = cand;
      }
    }
    if (!el && step.selector) {
      try { el = document.querySelector(step.selector); } catch (e) {
        results.push({ status: 'error', dispatched: false, error: 'Invalid CSS selector: ' + String(step.selector) });
        break;
      }
      if (!el && !step.role && !step.text) {
        results.push({ status: 'error', dispatched: false, error: 'Selector not found: ' + String(step.selector) });
        break;
      }
    }
    const roleTextNeedle = (step.kind === 'type') ? step.textTarget : step.text;
    if (!el && (step.role || roleTextNeedle)) {
      el = resolveByRoleText(step.role, roleTextNeedle, step.nth || 0);
      if (!el) {
        results.push({ status: 'fallback_rust' });
        break;
      }
    }
    if (!el) {
      results.push({ status: 'fallback_rust' });
      break;
    }

    try {
      if (step.kind === 'type') {
        if (isDisabledEl(el)) {
          results.push({ status: 'blocked', reason: 'disabled' });
          break;
        }
        if (isReadOnlyEl(el)) {
          results.push({ status: 'blocked', reason: 'readonly' });
          break;
        }
        if (__guard) {
          try { const ctl = getCtl(); if (ctl && typeof ctl.disarm === 'function') ctl.disarm(__auth); } catch (_) {}
        }
        try { if (el.focus) el.focus(); } catch (_) {}
        const tag = String(el.tagName || '').toUpperCase();
        const isInput = tag === 'INPUT';
        const isTextarea = tag === 'TEXTAREA';
        const curVal = (isInput || isTextarea || ('value' in el)) ? String(el.value || '') : String(el.textContent || '');
        const nextVal = step.clear ? String(step.text || '') : (curVal + String(step.text || ''));
        if (isInput || isTextarea) {
          const proto = isTextarea ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
          const desc = Object.getOwnPropertyDescriptor(proto, 'value');
          if (desc && typeof desc.set === 'function') desc.set.call(el, nextVal);
          else el.value = nextVal;
        } else if ('value' in el) {
          el.value = nextVal;
        } else {
          el.textContent = nextVal;
        }
        el.dispatchEvent(new Event('input', { bubbles: true }));
        el.dispatchEvent(new Event('change', { bubbles: true }));
        const afterHref = (typeof location !== 'undefined') ? String(location.href || '') : stepStartHref;
        const navigated = afterHref !== stepStartHref;
        curHref = afterHref;
        results.push({ status: 'ok', navigated });
        if (navigated) break;
      } else if (step.kind === 'select') {
        const tag = String(el.tagName || '').toUpperCase();
        if (tag !== 'SELECT') {
          results.push({ status: 'fallback_rust' });
          break;
        }
        if (isDisabledEl(el)) {
          results.push({ status: 'error', dispatched: true, error: 'select control is disabled' });
          break;
        }
        const wantVal = (step.value !== null && step.value !== undefined) ? String(step.value) : null;
        const wantLbl = (step.optionLabel !== null && step.optionLabel !== undefined) ? String(step.optionLabel).trim().toLowerCase() : null;
        const opts = Array.from(el.options || []);
        let chosen = null;
        if (wantVal !== null) {
          chosen = opts.find((o) => String(o.value) === wantVal) || opts.find((o) => String(o.value).toLowerCase() === wantVal.toLowerCase());
        }
        if (!chosen && wantLbl !== null) {
          chosen = opts.find((o) => cleanText(o.textContent || o.label || '', 120).toLowerCase() === wantLbl)
            || opts.find((o) => cleanText(o.textContent || o.label || '', 120).toLowerCase().includes(wantLbl));
        }
        if (!chosen && wantVal !== null) {
          const wvLow = wantVal.trim().toLowerCase();
          chosen = opts.find((o) => cleanText(o.textContent || o.label || '', 120).toLowerCase() === wvLow);
        }
        if (!chosen || chosen.disabled) {
          results.push({ status: 'fallback_rust' });
          break;
        }
        const desc = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value');
        if (desc && typeof desc.set === 'function') desc.set.call(el, chosen.value);
        else el.value = chosen.value;
        chosen.selected = true;
        el.dispatchEvent(new Event('input', { bubbles: true }));
        el.dispatchEvent(new Event('change', { bubbles: true }));
        const afterHref = (typeof location !== 'undefined') ? String(location.href || '') : stepStartHref;
        const navigated = afterHref !== stepStartHref;
        curHref = afterHref;
        results.push({ status: 'ok', navigated });
        if (navigated) break;
      } else if (step.kind === 'check') {
        if (isDisabledEl(el) || isReadOnlyEl(el)) {
          results.push({ status: 'error', dispatched: true, error: 'checkbox/switch control is disabled or readonly' });
          break;
        }
        const tag = String(el.tagName || '').toUpperCase();
        const tp = tag === 'INPUT' ? String(el.type || '').toLowerCase() : '';
        const want = Boolean(step.checked);
        if (tag === 'INPUT' && (tp === 'checkbox' || tp === 'radio')) {
          if (Boolean(el.checked) !== want) {
            el.click();
            if (Boolean(el.checked) !== want) {
              const desc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'checked');
              if (desc && typeof desc.set === 'function') desc.set.call(el, want);
              else el.checked = want;
              el.dispatchEvent(new Event('input', { bubbles: true }));
              el.dispatchEvent(new Event('change', { bubbles: true }));
            }
          }
          if (Boolean(el.checked) !== want) {
            results.push({ status: 'fallback_rust' });
            break;
          }
        } else {
          const ariaCur = String((el.getAttribute && el.getAttribute('aria-checked')) || '').toLowerCase();
          if (ariaCur !== 'true' && ariaCur !== 'false') {
            results.push({ status: 'fallback_rust' });
            break;
          }
          if ((ariaCur === 'true') !== want) {
            el.click();
            await tickMs(0);
          }
          const ariaAfter = String((el.getAttribute && el.getAttribute('aria-checked')) || '').toLowerCase();
          if ((ariaAfter === 'true') !== want) {
            results.push({ status: 'fallback_rust' });
            break;
          }
        }
        const afterHref = (typeof location !== 'undefined') ? String(location.href || '') : stepStartHref;
        const navigated = afterHref !== stepStartHref;
        curHref = afterHref;
        results.push({ status: 'ok', navigated });
        if (navigated) break;
      } else if (step.kind === 'click') {
        if (isDisabledEl(el)) {
          results.push({ status: 'blocked', reason: 'disabled' });
          break;
        }
        if (__guard) {
          const hit = classifyClickTarget(el);
          if (hit) {
            results.push({ status: 'guarded', intercept: hit });
            break;
          }
          try {
            const ctl = getCtl();
            if (ctl && typeof ctl.arm === 'function') ctl.arm(__auth, __winMs);
          } catch (_) {}
        }
        if (typeof el.scrollIntoView === 'function') {
          try { el.scrollIntoView({ block: 'center' }); } catch (_) {}
        }
        try { if (el.focus) el.focus(); } catch (_) {}
        el.click();
        if (__guard) {
          try {
            const ctl = getCtl();
            if (ctl && typeof ctl.waitDrain === 'function') {
              const hits = await ctl.waitDrain(__auth, 55);
              if (hits && hits.length > 0) {
                results.push({ status: 'guarded', intercept: hits[0] });
                break;
              }
            } else if (ctl && typeof ctl.drain === 'function') {
              await tickMs(55);
              const hits = ctl.drain(__auth);
              if (hits && hits.length > 0) {
                results.push({ status: 'guarded', intercept: hits[0] });
                break;
              }
            }
          } catch (_) {}
        } else {
          await tickMs(0);
        }
        const afterHref = (typeof location !== 'undefined') ? String(location.href || '') : stepStartHref;
        const navigated = afterHref !== stepStartHref;
        curHref = afterHref;
        results.push({ status: 'ok', navigated });
        if (navigated) break;
      }
    } catch (dispatchErr) {
      results.push({ status: 'error', dispatched: true, error: cleanText(String((dispatchErr && dispatchErr.message) || dispatchErr || 'DOM dispatch error'), 120) });
      break;
    }
  }
  return { results, finalUrl: curHref };
}"##;
    tpl.replace("__HELPERS__", GUARD_CLASSIFY_HELPERS_JS)
        .replace("__GUARD_BOOL__", guard_bool)
        .replace("__SYM__", &sym_expr)
        .replace("__AUTH__", &auth_json)
        .replace("__WINDOW_MS__", &window_ms.to_string())
}

/// Read-only sandbox initialization script executed once inside the `__sessfork_guard_eval`
/// isolated world before any user `browser_evaluate` code runs.
pub fn guard_eval_isolated_init_js() -> &'static str {
    static INIT_JS: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    INIT_JS
        .get_or_init(|| {
            let tpl = r##"(() => {
  const __initSym = Symbol.for("__sf_guard_eval_init");
  if (globalThis[__initSym]) return true;
__HELPERS__

  const lockUndef = (obj, prop) => {
    if (!obj) return;
    try {
      Object.defineProperty(obj, prop, {
        value: undefined,
        writable: false,
        configurable: false,
        enumerable: false
      });
    } catch (_) {}
  };

  for (const name of ["fetch", "XMLHttpRequest", "WebSocket", "EventSource", "open"]) {
    lockUndef(globalThis, name);
    if (typeof Window !== "undefined" && Window.prototype) {
      lockUndef(Window.prototype, name);
    }
  }
  if (typeof Navigator !== "undefined" && Navigator.prototype) {
    lockUndef(Navigator.prototype, "sendBeacon");
  }
  if (typeof navigator !== "undefined") {
    lockUndef(navigator, "sendBeacon");
  }

  const blockError = (what) => new Error("Blocked by sessfork --guard-destructive: " + what + " is disabled in browser_evaluate");

  if (typeof HTMLFormElement !== "undefined" && HTMLFormElement.prototype) {
    for (const m of ["submit", "requestSubmit"]) {
      try {
        Object.defineProperty(HTMLFormElement.prototype, m, {
          value: function() { throw blockError("form." + m + "()"); },
          writable: false,
          configurable: false
        });
      } catch (_) {}
    }
  }

  if (typeof HTMLElement !== "undefined" && HTMLElement.prototype && typeof HTMLElement.prototype.click === "function") {
    const _click = HTMLElement.prototype.click;
    try {
      Object.defineProperty(HTMLElement.prototype, "click", {
        value: function() {
          const hit = classifyClickTarget(this);
          if (hit) throw blockError("click on " + hit.targetSummary);
          return _click.apply(this, arguments);
        },
        writable: false,
        configurable: false
      });
    } catch (_) {}
  }

  if (typeof EventTarget !== "undefined" && EventTarget.prototype && typeof EventTarget.prototype.dispatchEvent === "function") {
    const _dispatch = EventTarget.prototype.dispatchEvent;
    try {
      Object.defineProperty(EventTarget.prototype, "dispatchEvent", {
        value: function(ev) {
          const tp = ev && ev.type ? String(ev.type).toLowerCase() : "";
          if (tp === "submit") {
            throw blockError("dispatchEvent('submit')");
          }
          if (tp === "click" || tp === "mousedown" || tp === "mouseup" || tp === "pointerdown" || tp === "pointerup") {
            const hit = classifyClickTarget(this);
            if (hit) throw blockError("dispatchEvent('" + tp + "') on " + hit.targetSummary);
          }
          if ((tp === "keydown" || tp === "keypress" || tp === "keyup") && ev && (ev.key === "Enter" || ev.key === "Return" || ev.key === "NumpadEnter" || ev.key === " ")) {
            const hit = classifyClickTarget(this);
            if (hit) throw blockError("dispatchEvent('" + tp + "') on " + hit.targetSummary);
            if (this && this.tagName === "INPUT" && (ev.key === "Enter" || ev.key === "Return" || ev.key === "NumpadEnter") && !isReadOnlySearchForm(this)) {
              throw blockError("Enter dispatchEvent on non-search input");
            }
          }
          return _dispatch.apply(this, arguments);
        },
        writable: false,
        configurable: false
      });
    } catch (_) {}
  }

  const sealGetter = (proto, prop) => {
    if (!proto) return;
    try {
      Object.defineProperty(proto, prop, {
        get() { throw blockError("accessing " + prop); },
        configurable: false
      });
    } catch (_) {}
  };
  if (typeof HTMLIFrameElement !== "undefined" && HTMLIFrameElement.prototype) {
    sealGetter(HTMLIFrameElement.prototype, "contentWindow");
    sealGetter(HTMLIFrameElement.prototype, "contentDocument");
  }
  if (typeof HTMLFrameElement !== "undefined" && HTMLFrameElement.prototype) {
    sealGetter(HTMLFrameElement.prototype, "contentWindow");
  }
  if (typeof HTMLObjectElement !== "undefined" && HTMLObjectElement.prototype) {
    sealGetter(HTMLObjectElement.prototype, "contentWindow");
  }
  sealGetter(globalThis, "frames");
  sealGetter(globalThis, "opener");

  const containsScriptNode = (node) => {
    if (!node || node.nodeType !== 1) return false;
    if (String(node.tagName || "").toUpperCase() === "SCRIPT") return true;
    return Boolean(node.querySelector && node.querySelector("script"));
  };

  if (typeof Document !== "undefined" && Document.prototype) {
    for (const m of ["createElement", "createElementNS"]) {
      const orig = Document.prototype[m];
      if (typeof orig === "function") {
        try {
          Object.defineProperty(Document.prototype, m, {
            value: function() {
              const nameArg = m === "createElementNS" ? arguments[1] : arguments[0];
              if (String(nameArg || "").toLowerCase().includes("script")) {
                throw blockError(m + "('script')");
              }
              return orig.apply(this, arguments);
            },
            writable: false,
            configurable: false
          });
        } catch (_) {}
      }
    }
    for (const m of ["write", "writeln"]) {
      try {
        Object.defineProperty(Document.prototype, m, {
          value: function() { throw blockError("document." + m + "()"); },
          writable: false,
          configurable: false
        });
      } catch (_) {}
    }
  }

  if (typeof Node !== "undefined" && Node.prototype) {
    for (const m of ["appendChild", "insertBefore", "replaceChild"]) {
      const orig = Node.prototype[m];
      if (typeof orig === "function") {
        try {
          Object.defineProperty(Node.prototype, m, {
            value: function() {
              if (containsScriptNode(arguments[0])) {
                throw blockError("script DOM injection via " + m);
              }
              return orig.apply(this, arguments);
            },
            writable: false,
            configurable: false
          });
        } catch (_) {}
      }
    }
  }

  if (typeof Element !== "undefined" && Element.prototype) {
    for (const m of ["append", "prepend", "before", "after", "replaceWith"]) {
      const orig = Element.prototype[m];
      if (typeof orig === "function") {
        try {
          Object.defineProperty(Element.prototype, m, {
            value: function() {
              for (let k = 0; k < arguments.length; k++) {
                const arg = arguments[k];
                if (containsScriptNode(arg) || (typeof arg === "string" && /<script[\s>\/]/i.test(arg))) {
                  throw blockError("script DOM injection via " + m);
                }
              }
              return orig.apply(this, arguments);
            },
            writable: false,
            configurable: false
          });
        } catch (_) {}
      }
    }
    const origIae = Element.prototype.insertAdjacentElement;
    if (typeof origIae === "function") {
      try {
        Object.defineProperty(Element.prototype, "insertAdjacentElement", {
          value: function(pos, el) {
            if (containsScriptNode(el)) throw blockError("script DOM injection via insertAdjacentElement");
            return origIae.apply(this, arguments);
          },
          writable: false,
          configurable: false
        });
      } catch (_) {}
    }
    const origIah = Element.prototype.insertAdjacentHTML;
    if (typeof origIah === "function") {
      try {
        Object.defineProperty(Element.prototype, "insertAdjacentHTML", {
          value: function(pos, html) {
            if (/<script[\s>\/]/i.test(String(html || ""))) {
              throw blockError("innerHTML <script> injection");
            }
            return origIah.apply(this, arguments);
          },
          writable: false,
          configurable: false
        });
      } catch (_) {}
    }
  }

  for (const proto of [
    typeof Element !== "undefined" ? Element.prototype : null,
    typeof ShadowRoot !== "undefined" ? ShadowRoot.prototype : null,
  ]) {
    if (!proto) continue;
    for (const prop of ["innerHTML", "outerHTML"]) {
      const desc = Object.getOwnPropertyDescriptor(proto, prop);
      if (desc && typeof desc.set === "function") {
        try {
          Object.defineProperty(proto, prop, {
            get: desc.get,
            set(v) {
              if (/<script[\s>\/]/i.test(String(v || ""))) {
                throw blockError(prop + " <script> injection");
              }
              return desc.set.call(this, v);
            },
            configurable: false
          });
        } catch (_) {}
      }
    }
  }

  if (typeof Location !== "undefined" && Location.prototype) {
    for (const m of ["assign", "replace"]) {
      try {
        Object.defineProperty(Location.prototype, m, {
          value: function() { throw blockError("location." + m + "()"); },
          writable: false,
          configurable: false
        });
      } catch (_) {}
    }
  }

  try {
    Object.defineProperty(globalThis, __initSym, {
      value: true,
      writable: false,
      configurable: false,
      enumerable: false
    });
  } catch (_) {}
  return true;
})()"##;
            tpl.replace("__HELPERS__", GUARD_CLASSIFY_HELPERS_JS)
        })
        .as_str()
}

/// Collect up to `MAX_FORM_FILL_FIELDS` visible, enabled, non-readonly, non-secret dirty
/// form controls from the active headless tab so `browser_handoff` can transfer drafts
/// in Rust memory without echoing input values in MCP responses.
#[cfg(test)]
pub fn build_dirty_dom_collect_js() -> String {
    build_dirty_dom_collect_js_for_origin(None)
}

pub fn build_dirty_dom_collect_js_for_origin(expected_origin: Option<&str>) -> String {
    let origin_json = expected_origin
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| serde_json::to_string(s).ok())
        .unwrap_or_else(|| "null".to_string());
    let tpl = r##"(() => {
  const __expOrigin = __EXP_ORIGIN__;
  if (__expOrigin && (typeof location === "undefined" || String(location.origin || "").toLowerCase() !== String(__expOrigin).toLowerCase())) {
    return [];
  }
__HELPERS__
  const cssEscape = (v) => (typeof CSS !== "undefined" && typeof CSS.escape === "function")
    ? CSS.escape(v)
    : String(v).replace(/[^a-zA-Z0-9_-]/g, (c) => "\\" + c);
  const isUniq = (s) => { try { return document.querySelectorAll(s).length === 1; } catch (_) { return false; } };
  const uniqueSelector = (el) => {
    if (!el || el.nodeType !== 1) return null;
    if (el.id) {
      const s = "#" + cssEscape(el.id);
      if (isUniq(s)) return s;
    }
    const nameAttr = el.getAttribute && el.getAttribute("name");
    const tag = String(el.tagName || "").toLowerCase();
    if (nameAttr) {
      const s = tag + '[name="' + String(nameAttr).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"]';
      if (isUniq(s)) return s;
    }
    const parts = [];
    let cur = el;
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
  };

  const nodes = Array.from(document.querySelectorAll("input, textarea, select, [contenteditable='true'], [contenteditable=''], .CodeMirror"));
  const seenEls = new Set();
  const seenSels = new Set();
  const out = [];
  const maxFields = __MAX_FIELDS__;

  for (const el of nodes) {
    if (out.length >= maxFields) break;
    if (seenEls.has(el)) continue;
    seenEls.add(el);
    if (isHiddenEl(el) || isDisabledEl(el) || isReadOnlyEl(el)) continue;
    const tag = String(el.tagName || "").toUpperCase();
    if (tag === "TEXTAREA" && el.closest && el.closest(".CodeMirror")) continue;
    const ctrlType = tag === "INPUT" ? String(el.type || "text").toLowerCase() : "";
    if (tag === "INPUT" && (ctrlType === "password" || ctrlType === "file" || ctrlType === "hidden" || ctrlType === "submit" || ctrlType === "button" || ctrlType === "reset" || ctrlType === "image")) {
      continue;
    }
    if (isSecretControl(el, ctrlType)) continue;

    let entry = null;
    if (tag === "INPUT") {
      if (ctrlType === "checkbox") {
        if (Boolean(el.checked) !== Boolean(el.defaultChecked)) {
          entry = { mode: "checkbox", checked: Boolean(el.checked) };
        }
      } else if (ctrlType === "radio") {
        if (el.checked && !el.defaultChecked) {
          entry = { mode: "radio", checked: true };
        }
      } else if (String(el.value || "") !== String(el.defaultValue || "")) {
        entry = { mode: "text", value: String(el.value || ""), clear: true };
      }
    } else if (tag === "TEXTAREA") {
      if (String(el.value || "") !== String(el.defaultValue || "")) {
        entry = { mode: "text", value: String(el.value || ""), clear: true };
      }
    } else if (tag === "SELECT") {
      const dirty = el.options && Array.from(el.options).some((o) => Boolean(o.selected) !== Boolean(o.defaultSelected));
      if (dirty) {
        const selOpt = el.selectedOptions && el.selectedOptions[0];
        const optLbl = selOpt ? cleanText(selOpt.textContent || selOpt.label || "", 120) : "";
        entry = { mode: "select", value: String(el.value || ""), optionLabel: optLbl || null };
      }
    } else if (el.classList && el.classList.contains("CodeMirror")) {
      if (el.CodeMirror && typeof el.CodeMirror.getValue === "function") {
        const v = String(el.CodeMirror.getValue() || "");
        if (v.length > 0) entry = { mode: "richtext", value: v, clear: true };
      }
    } else {
      if (el.closest && el.closest(".CodeMirror")) continue;
      const txt = String(el.innerText || el.textContent || "");
      if (txt.trim().length > 0) {
        entry = { mode: "richtext", value: txt, clear: true };
      }
    }

    if (!entry) continue;
    const sel = uniqueSelector(el);
    if (!sel || seenSels.has(sel)) continue;
    seenSels.add(sel);
    entry.selector = sel;
    out.push(entry);
  }
  return out;
})()"##;
    tpl.replace("__HELPERS__", GUARD_CLASSIFY_HELPERS_JS)
        .replace("__MAX_FIELDS__", &MAX_FORM_FILL_FIELDS.to_string())
        .replace("__EXP_ORIGIN__", &origin_json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_guard_destructive_env_accepts_expected_booleans_and_rejects_invalid() {
        for truthy in ["1", "true", "TRUE", " on ", "Yes"] {
            assert_eq!(parse_guard_destructive_env(truthy), Ok(true));
        }
        for falsy in ["0", "false", "FALSE", " off ", "No"] {
            assert_eq!(parse_guard_destructive_env(falsy), Ok(false));
        }
        for bad in ["", "   ", "2", "maybe", "enabled", "none"] {
            assert!(
                parse_guard_destructive_env(bad).is_err(),
                "expected Err for {:?}",
                bad
            );
        }
    }

    #[test]
    fn generate_guard_token_returns_distinct_32_hex_chars() {
        let a = generate_guard_token();
        let b = generate_guard_token();
        assert_eq!(a.len(), 32);
        assert_eq!(b.len(), 32);
        assert!(a.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
        assert!(b.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
        assert_ne!(a, b);
    }

    #[test]
    fn is_activation_key_matches_only_enter_and_space_variants() {
        for k in ["Enter", "Return", "NumpadEnter", " ", "Space", "Spacebar"] {
            assert!(is_activation_key(k), "expected activation key for {:?}", k);
        }
        for k in ["Tab", "Escape", "ArrowDown", "a", "Backspace", ""] {
            assert!(
                !is_activation_key(k),
                "unexpected activation key for {:?}",
                k
            );
        }
    }

    #[test]
    fn parse_guard_intercept_value_sanitizes_and_bounds_summary() {
        let long_summary = format!("btn\n{}\r{}", "x".repeat(120), "\u{0007}tail");
        let parsed = parse_guard_intercept_value(
            &json!({
                "layer": "pre_gate",
                "kind": "destructive\n",
                "targetSummary": long_summary,
                "signal": "explicit_write_attr\t",
                "dirtyControls": 3
            }),
            "runtime_fence",
        )
        .expect("valid intercept");
        assert_eq!(parsed.layer, "pre_gate");
        assert_eq!(parsed.kind, "destructive");
        assert_eq!(parsed.target_summary.chars().count(), 80);
        assert!(!parsed.target_summary.contains('\n'));
        assert!(!parsed.target_summary.contains('\r'));
        assert!(!parsed.target_summary.contains('\u{0007}'));
        assert_eq!(parsed.signal, "explicit_write_attr");
        assert_eq!(parsed.dirty_controls, 3);
    }

    #[test]
    fn format_guard_receipt_includes_guidance_and_prohibitions() {
        let intercept = GuardIntercept {
            layer: "runtime_fence",
            kind: "network_mutation".to_string(),
            target_summary: "DELETE http://127.0.0.1/api/item".to_string(),
            signal: "DELETE http://127.0.0.1/api/item".to_string(),
            dirty_controls: 2,
        };
        let with_ho = format_guard_receipt("browser_click(e4)", &intercept, true);
        assert!(with_ho.contains("BLOCKED: GUARDED_DESTRUCTIVE"));
        assert!(with_ho.contains("runtime_fence"));
        assert!(with_ho.contains("dirtyControls=2"));
        assert!(with_ho
            .contains("Do NOT retry with trusted=true, browser_press_key, or browser_evaluate"));
        assert!(with_ho.contains("browser_handoff(action=\"start\""));

        let without_ho = format_guard_receipt("browser_click(e4)", &intercept, false);
        assert!(without_ho.contains("browser_handoff is disabled (--no-handoff)"));
        assert!(!without_ho.contains("browser_handoff(action=\"start\""));
    }

    #[test]
    fn js_generators_embed_expected_guards_and_placeholders_cleanly() {
        let tok = "0123456789abcdef0123456789abcdef";
        let fence = build_runtime_fence_init_js(tok);
        assert!(fence.contains("__sf_gd_0123456789abcdef"));
        assert!(fence.contains("0123456789abcdef"));
        assert!(!fence.contains("__HELPERS__"));
        assert!(!fence.contains("__SYM__"));

        let eval_init = guard_eval_isolated_init_js();
        assert!(
            eval_init.contains("__sessfork_guard_eval")
                || eval_init.contains("__sf_guard_eval_init")
        );
        assert!(eval_init.contains("contentWindow"));
        assert!(eval_init.contains("createElement"));
        assert!(eval_init.contains("innerHTML"));
        assert!(!eval_init.contains("__HELPERS__"));

        let arm_js = build_guard_arm_js(tok, 15_000);
        assert!(arm_js.contains("ctl.arm"));
        assert!(arm_js.contains("15000"));

        let click_fn = build_click_function_decl(tok, 300);
        assert!(click_fn.contains("classifyClickTarget"));
        assert!(click_fn.contains("normalizeActionLabel"));
        assert!(click_fn.contains("确定"));
        assert!(!click_fn.contains("__WINDOW_MS__"));

        let key_js = build_press_key_precheck_js("Enter", tok, 300);
        assert!(key_js.contains("shadowRoot"));
        assert!(key_js.contains("enter_dialog_confirm"));

        let collect_js = build_dirty_dom_collect_js();
        assert!(collect_js.contains("isSecretControl"));
        assert!(collect_js.contains("cvv"));
        assert!(collect_js.contains("验证码"));
        assert!(!collect_js.contains("__MAX_FIELDS__"));
        assert!(!collect_js.contains("__EXP_ORIGIN__"));

        let scoped_collect = build_dirty_dom_collect_js_for_origin(Some("https://app.example.com"));
        assert!(scoped_collect.contains("https://app.example.com"));

        let drain_js = build_guard_drain_js(tok, 55);
        assert!(drain_js.contains("ctl.waitDrain"));
        let trusted_prep = build_trusted_click_prep_decl(tok, 300);
        assert!(trusted_prep.contains("getBoundingClientRect"));
        assert!(trusted_prep.contains("needsHover"));
        assert!(fence.contains("armedMaxTimerDue"));
        assert!(fence.contains("checkOrExtend"));
        let fused_guarded = build_fused_batch_runner_decl(true, tok, 300);
        assert!(fused_guarded.contains("classifyClickTarget"));
        assert!(fused_guarded.contains("waitDrain(__auth, 55)"));
        assert!(!fused_guarded.contains("__HELPERS__"));
        assert!(!fused_guarded.contains("__GUARD_BOOL__"));
    }
}
