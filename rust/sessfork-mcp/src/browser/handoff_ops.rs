use super::BrowserManager;
use super::config::{DEFAULT_CDP_TIMEOUT, DEFAULT_MAX_SNAPSHOT_CHARS};
use super::state::TabState;
use crate::forms::{FormFieldMode, MAX_FORM_FILL_FIELDS, ResolvedFormField, build_post_fill_check_expression, contains_dangerous_html, format_fill_receipt, parse_form_fill_fields, parse_handoff_uploads};
use crate::guard::build_dirty_dom_collect_js_for_origin;
use crate::handoff::{ActiveHandoff, HANDOFF_START_COOLDOWN, HandoffLaunchRequest, check_handoff_start_host_allowed, collect_handoff_state, find_headed_browser_binary, launch_handoff_window, parse_allow_domains, raw_cdp_cookie_unfiltered, sanitize_reason, sanitize_url_for_receipt, validate_http_handoff_url};
use crate::native_host::{load_existing_state_strict, save_state_and_mirror};
use crate::primitives::{StateLockGuard, default_home_dir, host_matches_domain, origin_host};
use crate::profile::{load_named_profile, profile_hot_reload_mirror_path};
use crate::storage::{OriginState, StorageState, normalize_origin};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

/// Maximum number of concurrent isolated `browser_handoff` windows per MCP server instance.
pub const MAX_CONCURRENT_HANDOFFS: usize = 4;

pub(super) fn wait_handoff_start_cooldown(
    last_started: Option<Instant>,
    cooldown: Duration,
) -> Duration {
    let Some(last) = last_started else {
        return Duration::ZERO;
    };
    let elapsed = Instant::now().saturating_duration_since(last);
    if elapsed < cooldown {
        let rem = cooldown - elapsed;
        std::thread::sleep(rem);
        rem
    } else {
        Duration::ZERO
    }
}

/// Disjoint optional controller owning non-blocking 2-phase human handoff window state
/// and start-cooldown enforcement (mutually exclusive with idle browser reaping).
///
/// Supports up to `MAX_CONCURRENT_HANDOFFS` independent isolated windows so concurrent
/// conversations sharing one MCP server never kill each other's temporary popup windows.
#[derive(Default)]
pub struct HandoffController {
    pub(super) active_handoffs: BTreeMap<String, ActiveHandoff>,
    pub(super) last_handoff_started: Option<Instant>,
}

impl HandoffController {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn is_active(&self) -> bool {
        !self.active_handoffs.is_empty()
    }

    pub(super) fn active_count(&self) -> usize {
        self.active_handoffs.len()
    }

    pub(super) fn active_expires_at(&self) -> Option<Instant> {
        self.active_handoffs.values().map(|ho| ho.expires_at).min()
    }

    pub(super) fn take_if_expired(&mut self, now: Instant) -> bool {
        let expired_ids: Vec<String> = self
            .active_handoffs
            .iter()
            .filter(|(_, ho)| ho.is_expired(now))
            .map(|(id, _)| id.clone())
            .collect();
        if expired_ids.is_empty() {
            return false;
        }
        for id in expired_ids {
            if let Some(mut ho) = self.active_handoffs.remove(&id) {
                ho.cleanup();
            }
        }
        true
    }

    pub(super) fn prune_dead(&mut self) -> usize {
        let dead_ids: Vec<String> = self
            .active_handoffs
            .iter_mut()
            .filter_map(|(id, ho)| (!ho.is_window_alive()).then(|| id.clone()))
            .collect();
        let count = dead_ids.len();
        for id in dead_ids {
            if let Some(mut ho) = self.active_handoffs.remove(&id) {
                ho.cleanup();
            }
        }
        count
    }

    fn launch_window(
        &mut self,
        request: HandoffLaunchRequest<'_>,
        replace_existing: bool,
        replace_id: Option<&str>,
    ) -> Result<ActiveHandoff, String> {
        let window = launch_handoff_window(request)?;
        // Only a successfully launched window can retire a previous one.
        if let Some(id) = replace_id {
            self.cleanup_by_id(id);
        } else if replace_existing {
            self.cleanup_for_tab(&window.tab_target_id);
        }
        Ok(window)
    }

    pub(super) fn cleanup_by_id(&mut self, id: &str) -> bool {
        if let Some(mut ho) = self.active_handoffs.remove(id) {
            ho.cleanup();
            true
        } else {
            false
        }
    }

    pub(super) fn cleanup_for_tab(&mut self, tab_target_id: &str) -> usize {
        let ids: Vec<String> = self
            .active_handoffs
            .iter()
            .filter(|(_, ho)| ho.tab_target_id == tab_target_id)
            .map(|(id, _)| id.clone())
            .collect();
        let count = ids.len();
        for id in ids {
            if let Some(mut ho) = self.active_handoffs.remove(&id) {
                ho.cleanup();
            }
        }
        count
    }

    pub(super) fn active_ids_csv(&self) -> String {
        self.active_handoffs
            .keys()
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub(super) fn active_summaries(&self, now: Instant) -> Vec<String> {
        self.active_handoffs
            .values()
            .map(|ho| {
                let cur_url = ho
                    .query_current_url()
                    .unwrap_or_else(|| ho.start_url.clone());
                format!(
                    "id={} url={} expiresInSecs={}",
                    ho.handoff_id,
                    sanitize_url_for_receipt(&cur_url),
                    ho.remaining_secs(now)
                )
            })
            .collect()
    }

    pub(super) fn cleanup_active(&mut self) {
        let ids: Vec<String> = self.active_handoffs.keys().cloned().collect();
        for id in ids {
            if let Some(mut ho) = self.active_handoffs.remove(&id) {
                ho.cleanup();
            }
        }
    }
}

impl BrowserManager {
    fn handoff_source_index(&self, id: &str) -> Result<Option<usize>, String> {
        let Some(ho) = self.handoff.active_handoffs.get(id) else {
            if !self.handoff.is_active() {
                return Err("No active browser_handoff session".to_string());
            }
            return Err(format!("Handoff '{}' not found (active: {})", id, self.handoff.active_ids_csv()));
        };
        let index = self.core.tabs.iter().position(|tab| tab.target_id == ho.tab_target_id);
        if index.is_some_and(|i| self.core.tabs[i].context_name != ho.source_context_name) {
            return Err(format!("Handoff '{id}' source tab context changed; window kept open"));
        }
        if self.core.scoped_tab_active && index != Some(self.core.current_tab) {
            return Err(format!("tabId does not match the source tab of handoff '{id}'"));
        }
        Ok(index)
    }

    pub(super) fn resolve_handoff_upload_selector(
        &self,
        source: Option<&TabState>,
        explicit_selector: Option<&str>,
        ref_id: Option<&str>,
    ) -> Result<String, String> {
        if let Some(sel) = explicit_selector.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(sel.to_string());
        }
        if let Some(r) = ref_id.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(tab) = source {
                if let Some(mapped) = tab.ax.selector_ref_map.get(r) {
                    return Ok(mapped.clone());
                }
                if let Some(computed) = self.export_portable_selector_from_tab(tab, &tab.session_id, r) {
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

    pub(super) fn apply_handoff_prefill_and_uploads(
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
        self.handoff.take_if_expired(now);
        if !self.core.cfg.handoff_enabled {
            return Err("browser_handoff is disabled by --no-handoff configuration".to_string());
        }
        if !self.core.scoped_tab_active && self.core.isolated_tab_expired {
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

                self.handoff.prune_dead();
                let explicit_replace_id = handoff_id
                    .map(str::trim)
                    .filter(|s| replace_existing && !s.is_empty());
                if let Some(id) = explicit_replace_id {
                    if !self.handoff.active_handoffs.contains_key(id) {
                        return Err(format!("Handoff '{id}' not found; no window replaced"));
                    }
                }

                let extra_allow = parse_allow_domains(allow_domains_val)?;
                if self.core.cdp.as_ref().is_none_or(|c| c.is_closed()) || self.core.tabs.is_empty() {
                    return Err(
                        "browser_handoff requires an active http:// or https:// tab (run browser_navigate first)"
                            .to_string(),
                    );
                }

                let tab = self
                    .core.tabs
                    .get(self.core.current_tab)
                    .ok_or_else(|| "No active tab open".to_string())?;
                let tab_target_id = tab.target_id.clone();
                let sid = tab.session_id.clone();
                let src_context_name = tab.context_name.clone();

                // Reserve the replacement slot without closing the original during preflight.
                let replacing = explicit_replace_id.is_some() || (replace_existing
                    && self.handoff.active_handoffs.values().any(|ho| ho.tab_target_id == tab_target_id));
                if !replacing && self.handoff.active_count() >= MAX_CONCURRENT_HANDOFFS {
                    let active_list = self.handoff.active_summaries(now).join("; ");
                    return Err(format!(
                        "Maximum concurrent human handoff windows ({}) reached (active: {}); these windows may belong to other conversations, so wait and retry later, or complete/cancel only a handoffId that you started yourself (never cancel or replace another conversation's window)",
                        MAX_CONCURRENT_HANDOFFS, active_list
                    ));
                }

                let (top_frame, _) = self.query_frame_tree(&sid)?;
                let start_url = validate_http_handoff_url(&top_frame.url)?;
                check_handoff_start_host_allowed(&start_url)?;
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
                        Some(tab),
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
                        .core.tabs
                        .get(self.core.current_tab)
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
                    .core.contexts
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
                    "(() => {{ try {{ const __exp={live_origin_json}; if(!__exp||location.origin.toLowerCase()!==__exp) return '[]'; return JSON.stringify(Object.entries(window.localStorage || {{}}).filter(([k])=>k!=='{marker}')); }} catch (_) {{ return '[]'; }} }})()",
                    marker = crate::storage::LS_REV_MARKER_KEY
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

                let headed_bin = find_headed_browser_binary(self.core.cfg.headed_browser.as_deref())?;
                let profile_loaded = match src_env.profile_name {
                    Some(ref pname) => Some(load_named_profile(&self.core.cfg.profiles_dir, pname)?),
                    None => None,
                };
                let handoff_root = self
                    .core.cfg
                    .profiles_dir
                    .parent()
                    .unwrap_or(&self.core.cfg.output_dir)
                    .join("handoff");

                let has_prefill = !resolved_fields.is_empty() || !validated_uploads.is_empty();
                // Serialize rapid consecutive handoff launches internally (max 2s) after all
                // fail-fast preflight checks succeed, instead of failing the caller turn.
                let waited = wait_handoff_start_cooldown(
                    self.handoff.last_handoff_started,
                    HANDOFF_START_COOLDOWN,
                );
                if !waited.is_zero() {
                    self.handoff.prune_dead();
                }
                let ho = self.handoff.launch_window(HandoffLaunchRequest {
                    headed_bin: &headed_bin,
                    handoff_root: &handoff_root,
                    tab_target_id: &tab_target_id,
                    source_context_name: &src_context_name,
                    start_url: &start_url,
                    initial_state: &scoped_initial,
                    profile: profile_loaded.as_ref(),
                    timeout: self.core.cfg.handoff_timeout,
                    wait_for_load: has_prefill,
                }, replace_existing, explicit_replace_id)?;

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

                self.handoff.last_handoff_started = Some(Instant::now());
                self.handoff.active_handoffs.insert(id.clone(), ho);

                let sanitized_url = sanitize_url_for_receipt(&start_url);
                let mut msg = format!(
                    "HANDOFF_STARTED id={} url={} expiresInSecs={}",
                    id, sanitized_url, expires_secs
                );
                let active_total = self.handoff.active_count();
                if active_total > 1 {
                    msg.push_str(&format!(
                        " activeWindows={}/{}",
                        active_total, MAX_CONCURRENT_HANDOFFS
                    ));
                }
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
                let req_id = handoff_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "Missing required parameter 'handoffId'".to_string())?;
                let source_idx = self.handoff_source_index(req_id)?;
                let parsed_fields = match fields_val {
                    None | Some(Value::Null) => Vec::new(),
                    Some(v) => parse_form_fill_fields(v)?,
                };
                let parsed_uploads = parse_handoff_uploads(uploads_val)?;
                // Explicit selectors can still address the handoff window after its
                // source tab closes. Never resolve a ref against a different tab.
                if source_idx.is_none()
                    && (parsed_fields.iter().any(|f| f.ref_id.is_some() || f.selector.is_none())
                        || parsed_uploads.iter().any(|u| u.ref_id.is_some() || u.selector.is_none()))
                {
                    return Err(format!("Handoff '{req_id}' source tab no longer exists; pass explicit selectors without refs"));
                }
                let resolved_fields = if parsed_fields.is_empty() {
                    Vec::new()
                } else {
                    self.resolve_form_fields_from_config(&parsed_fields)?
                };
                if resolved_fields.is_empty() && parsed_uploads.is_empty() {
                    return Err("browser_handoff action='fill' requires non-empty 'fields' or 'uploads'".to_string());
                }
                let source = source_idx.map(|i| &self.core.tabs[i]);
                let mut validated_uploads = Vec::with_capacity(parsed_uploads.len());
                for u in &parsed_uploads {
                    let (canon, names) = self.validate_upload_paths_against_roots(&u.paths)?;
                    let eff_sel = self.resolve_handoff_upload_selector(
                        source,
                        u.selector.as_deref(),
                        u.ref_id.as_deref(),
                    )?;
                    validated_uploads.push((eff_sel, canon, names));
                }

                let ho = self.handoff.active_handoffs.get_mut(req_id)
                    .ok_or_else(|| "Handoff disappeared unexpectedly".to_string())?;
                if !ho.is_window_alive() {
                    self.handoff.cleanup_by_id(req_id);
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
                if source_idx.is_none() {
                    return Ok(format!(
                        "HANDOFF_FILLED id={} url={}\n\n{}\n\nSource tab closed. Review the temporary window manually. Completion cannot sync back to the closed tab.",
                        req_id, sanitized, receipt.trim_end()
                    ));
                }
                Ok(format!(
                    "HANDOFF_FILLED id={} url={}\n\n{}\n\nAsk the user to review and manually click Submit in the opened window, then call browser_handoff(action=\"complete\", handoffId=\"{}\").",
                    req_id, sanitized, receipt.trim_end(), req_id
                ))
            }
            "status" => {
                if let Some(req_id) = handoff_id.map(str::trim).filter(|s| !s.is_empty()) {
                    let Some(ho) = self.handoff.active_handoffs.get_mut(req_id) else {
                        if self.handoff.is_active() {
                            return Err(format!(
                                "Handoff '{}' not found (active: {})",
                                req_id,
                                self.handoff.active_ids_csv()
                            ));
                        }
                        return Err("No active browser_handoff session".to_string());
                    };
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
                } else {
                    self.handoff.prune_dead();
                    let count = self.handoff.active_count();
                    if count == 0 {
                        return Ok("HANDOFF_ACTIVE count=0".to_string());
                    }
                    let lines = self.handoff.active_summaries(Instant::now());
                    Ok(format!(
                        "HANDOFF_ACTIVE count={}/{}\n- {}",
                        count,
                        MAX_CONCURRENT_HANDOFFS,
                        lines.join("\n- ")
                    ))
                }
            }
            "cancel" => {
                let req_id = handoff_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "Missing required parameter 'handoffId'".to_string())?;
                if !self.handoff.cleanup_by_id(req_id) {
                    if self.handoff.is_active() {
                        return Err(format!(
                            "No active handoff matching '{}' (active: {})",
                            req_id,
                            self.handoff.active_ids_csv()
                        ));
                    }
                    return Err(format!("No active handoff matching '{}'", req_id));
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

                let source_idx = self.handoff_source_index(req_id)?
                    .ok_or_else(|| format!("Handoff '{req_id}' source tab no longer exists; window kept open"))?;
                self.require_tab_connection()?;
                let src_context_name = self.core.tabs[source_idx].context_name.clone();

                let (src_ctx_id, src_env, existing_origins) = self
                    .core.contexts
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
                        let loaded = load_named_profile(&self.core.cfg.profiles_dir, prof_name)?;
                        let mirror = profile_hot_reload_mirror_path(&self.core.cfg.output_dir, prof_name);
                        Some((loaded.state_path, Some(mirror)))
                    } else if src_context_name == "default" {
                        let st_path = self
                            .core.active_default_storage_state
                            .clone()
                            .unwrap_or_else(|| default_home_dir().join(".sessfork").join("state.json"));
                        let mirror = self.core.cfg.output_dir.join(".sessfork-state.json");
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
                        .handoff
                        .active_handoffs
                        .get(req_id)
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
                        self.core.active_default_storage_state = Some(state_path.clone());
                    }
                }

                // Keep completion pinned to the originating tab, even with learned profile routing.
                let restore = (!self.core.scoped_tab_active).then(|| self.activate_tab_scoped(source_idx));
                let nav_out = self.tool_navigate(
                    &collected.end_url,
                    true,
                    DEFAULT_MAX_SNAPSHOT_CHARS,
                    compact,
                    scope_modal,
                    None,
                );
                if let Some(previous) = restore {
                    // An implicit completion returns the source snapshot, so subsequent
                    // unscoped actions must stay on that tab. Roll back only on error.
                    self.restore_tab_after_scoped(if nav_out.is_ok() { None } else { previous });
                }
                let nav_out = nav_out?;
                self.handoff.cleanup_by_id(req_id);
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::config::BrowserConfig;

    fn test_browser_manager() -> BrowserManager {
        BrowserManager::new(BrowserConfig {
            moli_bin: Some(PathBuf::from("/nonexistent/moli")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: PathBuf::from("/tmp/sessfork-test-out"),
            profiles_dir: PathBuf::from("/tmp/sessfork-test-profiles"),
            default_profile: None,
            block_private_networks: true,
            upload_roots: Vec::new(),
            max_upload_bytes: 1024 * 1024,
            enable_layout: false,
            default_compact: true,
            default_diff: true,
            guard_destructive: false,
            idle_timeout: Some(Duration::from_secs(300)),
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: Duration::from_secs(600),
            trace_ring_steps: 16,
        })
    }

    fn manager_with_handoff() -> BrowserManager {
        let mut mgr = test_browser_manager();
        mgr.handoff.active_handoffs.insert(
            "original".into(),
            ActiveHandoff::new_for_test(
                "original", "A", "https://a.example/", Instant::now() + Duration::from_secs(60), true,
            ),
        );
        mgr
    }

    fn test_tab(id: &str) -> TabState {
        TabState {
            trace_tab: Default::default(),
            target_id: id.into(),
            session_id: format!("sid-{id}"),
            context_name: "default".into(),
            url: format!("https://{id}.example/"),
            title: id.into(),
            init_script_id: None,
            installed_init_origin: None,
            ax: Default::default(),
            fresh_meta: None,
            webmcp_error: None,
            staged_uploads: Vec::new(),
            last_hinted_host: None,
            pending_combobox_mismatch: None,
            consecutive_no_op: None,
            last_observed_popup_seq: 0,
            last_layout_blind_recorded_nav: None,
        }
    }

    #[test]
    fn rejected_replacement_keeps_original_window() {
        let mut mgr = manager_with_handoff();
        let replace = |mgr: &mut BrowserManager, id| {
            mgr.tool_handoff("start", Some(id), None, false, None, None, None,
                false, true, None, (None, None)).unwrap_err()
        };
        // Even with an active cooldown, fail-fast preflight errors must reject immediately
        // without sleeping or removing the original window.
        mgr.handoff.last_handoff_started = Some(Instant::now());
        let before = Instant::now();
        assert!(replace(&mut mgr, "original").contains("requires an active"));
        assert!(
            before.elapsed() < Duration::from_millis(500),
            "invalid preflight should fail fast without sleeping cooldown"
        );
        assert!(mgr.handoff.active_handoffs.contains_key("original"));
        mgr.handoff.last_handoff_started = None;
        assert!(replace(&mut mgr, "missing").contains("not found"));
        assert!(replace(&mut mgr, "").contains("requires an active"));
        assert!(replace(&mut mgr, "   ").contains("requires an active"));
        assert!(replace(&mut mgr, "original").contains("requires an active"));
        assert!(mgr.handoff.active_handoffs.contains_key("original"));
    }

    #[test]
    fn handoff_start_cooldown_waits_remaining_spacing() {
        let cooldown = Duration::from_millis(40);
        assert_eq!(wait_handoff_start_cooldown(None, cooldown), Duration::ZERO);
        let expired = Instant::now().checked_sub(Duration::from_millis(100));
        assert_eq!(wait_handoff_start_cooldown(expired, cooldown), Duration::ZERO);

        let started = Instant::now();
        let waited = wait_handoff_start_cooldown(Some(started), cooldown);
        assert!(waited > Duration::ZERO && waited <= cooldown);
        assert!(started.elapsed() >= cooldown);
    }

    #[test]
    fn failed_launch_keeps_original_window() {
        let mut mgr = manager_with_handoff();
        let root = std::env::temp_dir().join(format!("sessfork-launch-fail-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let error = mgr.handoff.launch_window(HandoffLaunchRequest {
            headed_bin: &root.join("nonexistent"),
            handoff_root: &root,
            tab_target_id: "A",
            source_context_name: "default",
            start_url: "https://a.example/",
            initial_state: &StorageState { cookies: vec![], origins: vec![] },
            profile: None,
            timeout: Duration::from_secs(60),
            wait_for_load: false,
        }, true, Some("original")).err().unwrap();
        std::fs::remove_dir(&root).unwrap();
        assert!(error.contains("Failed to launch handoff browser"), "{error}");
        assert!(mgr.handoff.active_handoffs.contains_key("original"));
    }

    #[test]
    fn complete_requires_the_original_tab_and_context() {
        let mut mgr = manager_with_handoff();
        mgr.core.tabs.push(test_tab("B"));
        let complete = |mgr: &mut BrowserManager| {
            mgr.tool_handoff("complete", Some("original"), None, false, None, None, None,
                false, false, None, (None, None)).unwrap_err()
        };
        assert!(complete(&mut mgr).contains("source tab"));
        mgr.core.tabs.push(test_tab("A"));
        mgr.core.tabs[1].context_name = "other".into();
        assert!(complete(&mut mgr).contains("source tab"));
        mgr.core.tabs[1].context_name = "default".into();
        mgr.core.scoped_tab_active = true;
        assert!(complete(&mut mgr).contains("tabId"));
        assert_eq!(mgr.core.current_tab, 0);
        assert!(mgr.handoff.active_handoffs.contains_key("original"));
    }

    #[test]
    fn detached_handoff_allows_only_explicit_selector_fill() {
        let mut mgr = manager_with_handoff();
        mgr.core.tabs.push(test_tab("B"));
        let fill = |mgr: &mut BrowserManager, fields: Value, uploads: Option<&Value>| {
            mgr.tool_handoff("fill", Some("original"), None, false, None, Some(&fields), uploads,
                false, false, None, (None, None)).unwrap_err()
        };
        let fields = json!([{"selector": "#answer", "value": "42"}]);
        // A selector is resolved in the handoff window, whose test double has no CDP.
        assert!(fill(&mut mgr, fields.clone(), None).contains("CDP connection is closed"));
        let uploads = json!([{"ref":"e7", "paths":["unused.txt"]}]);
        assert!(fill(&mut mgr, fields.clone(), Some(&uploads)).contains("source tab"));
        assert!(fill(&mut mgr, json!([{"ref":"e7","value":"42"}]), None).contains("source tab"));
        mgr.core.scoped_tab_active = true;
        assert!(fill(&mut mgr, fields, None).contains("source tab"));
        assert!(mgr.handoff.active_handoffs.contains_key("original"));
    }

    #[test]
    fn handoff_upload_refs_do_not_fall_back_to_current_tab() {
        let mut mgr = manager_with_handoff();
        mgr.core.tabs.extend([test_tab("A"), test_tab("B")]);
        mgr.core.current_tab = 1;
        mgr.core.tabs[1].ax.selector_ref_map.insert("e7".into(), "#cover".into());
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).canonicalize().unwrap();
        mgr.core.cfg.upload_roots.push(root.clone());
        let uploads = json!([{"ref": "e7", "paths": [root.join("Cargo.toml")]}]);
        let fill = |mgr: &mut BrowserManager| {
            mgr.tool_handoff("fill", Some("original"), None, false, None, None, Some(&uploads),
                false, false, None, (None, None)).unwrap_err()
        };
        let err = fill(&mut mgr);
        assert!(err.contains("could not be mapped"), "{err}");
        mgr.core.tabs[0].ax.selector_ref_map.insert("e7".into(), "#attachment".into());
        let source = mgr.handoff_source_index("original").unwrap().unwrap();
        assert_eq!(
            mgr.resolve_handoff_upload_selector(Some(&mgr.core.tabs[source]), None, Some("e7")).unwrap(),
            "#attachment"
        );
        // Only the correct map should get as far as the test window's absent CDP connection.
        assert!(fill(&mut mgr).contains("CDP connection is closed"));
        assert_eq!(mgr.core.current_tab, 1);
        mgr.core.scoped_tab_active = true;
        assert!(fill(&mut mgr).contains("tabId"));
    }

    #[test]
    fn concurrent_handoffs_expire_and_cleanup_independently() {
        let now = Instant::now();
        let soon = now + Duration::from_secs(30);
        let later = now + Duration::from_secs(300);

        let mut ctrl = HandoffController::new();
        ctrl.active_handoffs.insert(
            "ho_a".to_string(),
            ActiveHandoff::new_for_test("ho_a", "tab-1", "https://a.example.com/1", soon, true),
        );
        ctrl.active_handoffs.insert(
            "ho_b".to_string(),
            ActiveHandoff::new_for_test("ho_b", "tab-2", "https://b.example.com/2", later, true),
        );

        assert!(ctrl.is_active());
        assert_eq!(ctrl.active_count(), 2);
        assert_eq!(ctrl.active_expires_at(), Some(soon));

        // Expiring ho_a must NOT close ho_b.
        assert!(ctrl.take_if_expired(soon + Duration::from_secs(1)));
        assert_eq!(ctrl.active_count(), 1);
        assert!(ctrl.active_handoffs.contains_key("ho_b"));
        assert_eq!(ctrl.active_expires_at(), Some(later));

        // Cleanup for an unrelated tab must leave ho_b untouched.
        assert_eq!(ctrl.cleanup_for_tab("tab-1"), 0);
        assert_eq!(ctrl.active_count(), 1);

        // Cleanup for ho_b's tab closes it cleanly.
        assert_eq!(ctrl.cleanup_for_tab("tab-2"), 1);
        assert!(!ctrl.is_active());
    }

    #[test]
    fn prune_dead_reaps_only_closed_windows_and_preserves_live_ones() {
        let later = Instant::now() + Duration::from_secs(300);
        let mut ctrl = HandoffController::new();
        ctrl.active_handoffs.insert(
            "ho_dead".to_string(),
            ActiveHandoff::new_for_test("ho_dead", "tab-1", "https://dead.example.com", later, false),
        );
        ctrl.active_handoffs.insert(
            "ho_live".to_string(),
            ActiveHandoff::new_for_test("ho_live", "tab-2", "https://live.example.com", later, true),
        );

        assert_eq!(ctrl.prune_dead(), 1);
        assert_eq!(ctrl.active_count(), 1);
        assert!(ctrl.active_handoffs.contains_key("ho_live"));
        ctrl.cleanup_active();
    }

    #[test]
    fn status_list_cancel_and_tool_close_protect_sibling_handoff_windows() {
        let later = Instant::now() + Duration::from_secs(300);
        let mut mgr = test_browser_manager();
        mgr.handoff.active_handoffs.insert(
            "ho_1".to_string(),
            ActiveHandoff::new_for_test("ho_1", "tab-1", "https://one.example.com/step1?token=secret", later, true),
        );
        mgr.handoff.active_handoffs.insert(
            "ho_2".to_string(),
            ActiveHandoff::new_for_test("ho_2", "tab-2", "https://two.example.com/step2", later, true),
        );

        // Status with no handoffId lists all active windows without leaking query params.
        let list_out = mgr
            .tool_handoff("status", None, None, false, None, None, None, true, false, None, (None, None))
            .expect("list active handoffs");
        assert!(list_out.contains("HANDOFF_ACTIVE count=2/4"), "got: {list_out}");
        assert!(list_out.contains("ho_1") && list_out.contains("ho_2"), "got: {list_out}");
        assert!(!list_out.contains("secret"), "query secret leaked: {list_out}");

        // browser_close must refuse to tear down while another conversation's handoff is open.
        let close_err = mgr
            .tool_close()
            .expect_err("tool_close should refuse while handoffs are active");
        assert!(close_err.contains("Refusing browser_close"), "got: {close_err}");
        assert_eq!(mgr.handoff.active_count(), 2);

        // Cancelling ho_1 leaves ho_2 open and intact.
        let cancel_out = mgr
            .tool_handoff("cancel", Some("ho_1"), None, false, None, None, None, true, false, None, (None, None))
            .expect("cancel ho_1");
        assert!(cancel_out.contains("HANDOFF_CANCELLED id=ho_1"), "got: {cancel_out}");
        assert_eq!(mgr.handoff.active_count(), 1);
        assert!(mgr.handoff.active_handoffs.contains_key("ho_2"));

        // Cancelling ho_2 unblocks tool_close.
        mgr.tool_handoff("cancel", Some("ho_2"), None, false, None, None, None, true, false, None, (None, None))
            .expect("cancel ho_2");
        let empty_list = mgr
            .tool_handoff("status", None, None, false, None, None, None, true, false, None, (None, None))
            .expect("empty status");
        assert_eq!(empty_list, "HANDOFF_ACTIVE count=0");
        mgr.tool_close().expect("tool_close succeeds once no handoff is active");
    }
}
