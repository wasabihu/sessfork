use super::config::{
    DEFAULT_CDP_TIMEOUT, DEFAULT_MAX_SNAPSHOT_CHARS, MAX_UPLOAD_FILES, TRUSTED_CLICK_HOVER_DELAY,
};
use super::hooks::{ActionHook, ActionKind, ActionMeta, GuardHook, PreActionDecision};
use super::state::ActionEvidence;
use super::BrowserManager;
use crate::ax::{compute_snapshot_diff, format_snapshot_diff, SnapshotOptions};
use crate::cdp::{format_dialog_opened_error, ActiveJsDialog, CdpPipeClient};
use crate::guard::{
    build_click_function_decl, build_trusted_click_prep_decl, build_type_function_decl,
    build_untrusted_free_trusted_click_prep_decl, format_guard_receipt,
    parse_guard_intercept_value, ActionBlock, GuardIntercept, GUARD_DEFAULT_WINDOW_MS,
};
use crate::primitives::strip_windows_verbatim_prefix;
use crate::storage::{normalize_origin, validate_upload_path};
use serde_json::{Value, json};
use std::thread;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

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

impl BrowserManager {
    pub(super) fn execute_click_once(
        &self,
        sid: &str,
        ref_id: Option<&str>,
        selector: Option<&str>,
    ) -> Result<Option<ActionBlock>, String> {
        let obj_id = self.resolve_target_object_id(sid, ref_id, selector)?;
        self.execute_click_object(sid, &obj_id, None).map(|(block, _)| block)
    }

    pub(super) fn action_with_wait_probe(decl: &str, probe: &str) -> String {
        format!(
            r#"async function() {{
  const pending = () => {probe};
  const before = pending();
  const action = ({decl}).apply(this, arguments);
  // Sample after immediate UI callbacks, before async form read-back or network I/O.
  await 0;
  await 0;
  const remaining = before && (before & pending());
  const result = await action;
  result.waitPending = remaining;
  return result;
}}"#,
        )
    }

    pub(super) fn execute_click_object(
        &self,
        sid: &str,
        obj_id: &str,
        wait_probe: Option<&str>,
    ) -> Result<(Option<ActionBlock>, u64), String> {
        let decl = if self.core.cfg.guard_destructive {
            build_click_function_decl(self.guard.token(), GUARD_DEFAULT_WINDOW_MS)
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
        let decl = match wait_probe {
            Some(probe) => Self::action_with_wait_probe(&decl, probe),
            None => decl,
        };
        let click_res = self.cdp()?.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId": obj_id,
                "functionDeclaration": decl,
                "awaitPromise": wait_probe.is_some(),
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
                return Ok((Some(ActionBlock::Guarded(intercept)), 0));
            }
        }
        let blocked = click_res
            .pointer("/result/value/blocked")
            .and_then(|v| v.as_str())
            .map(|s| ActionBlock::DomState(s.to_string()));
        let pending = click_res.pointer("/result/value/waitPending").and_then(Value::as_u64).unwrap_or(0);
        Ok((blocked, pending))
    }

    pub(super) fn execute_trusted_click_once(
        &self,
        sid: &str,
        ref_id: Option<&str>,
        selector: Option<&str>,
    ) -> Result<Option<ActionBlock>, String> {
        let obj_id = self.resolve_target_object_id(sid, ref_id, selector)?;
        let decl = if self.core.cfg.guard_destructive {
            build_trusted_click_prep_decl(self.guard.token(), GUARD_DEFAULT_WINDOW_MS)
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

    #[cfg(test)]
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
        self.tool_click_with_settle(
            ref_id,
            selector,
            trusted,
            compact,
            diff,
            scope_modal,
            extract_markdown,
            0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tool_click_with_settle(
        &mut self,
        ref_id: Option<&str>,
        selector: Option<&str>,
        trusted: bool,
        compact: Option<bool>,
        diff: Option<bool>,
        scope_modal: Option<bool>,
        extract_markdown: bool,
        settle_ms: u64,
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
            .core.tabs
            .get(self.core.current_tab)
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
        let label = format!(
            "browser_click({}{})",
            ref_id.or(selector).unwrap_or("target"),
            if trusted { ", trusted=true" } else { "" }
        );
        let action_meta = ActionMeta {
            tool_name: "browser_click",
            action_label: &label,
            kind: ActionKind::Click { trusted },
            session_id: &sid,
            before_url: &before_url,
            prev_net_seq,
            prev_load_seqs: prev_seqs,
        };
        let mut blocked = match self.guard.before_action(&mut self.core, &action_meta)? {
            PreActionDecision::ShortCircuit(block) => Some(block),
            PreActionDecision::Continue => {
                if trusted {
                    self.execute_trusted_click_once(&sid, ref_id, selector)?
                } else {
                    self.execute_click_once(&sid, ref_id, selector)?
                }
            }
        };

        let dispatch_seq = self.cdp()?.last_network_seq(&sid);
        let (should_settle, page_reloaded) = if blocked.is_some() {
            (false, false)
        } else {
            self.wait_after_interaction(&sid, &before_url, prev_seqs, 300)
        };
        let eff_settle_ms = settle_ms.min(5_000);
        if blocked.is_none() && eff_settle_ms > 0 {
            self.settle_after_action(&sid, prev_net_seq, Duration::from_millis(eff_settle_ms));
        }
        let mut evidence = ActionEvidence {
            dispatch_seq: Some(dispatch_seq),
            ..Default::default()
        };
        self.guard.after_dispatch(
            &mut self.core,
            &action_meta,
            &mut blocked,
            &mut evidence,
            page_reloaded,
            should_settle,
        );
        let saved_downloads = if blocked.is_some() {
            Vec::new()
        } else {
            self.harvest_downloads(&sid, prev_dl_seq, Duration::from_millis(2_500), false, None)
        };
        evidence.download_saved = saved_downloads
            .iter()
            .any(|file| file.first_seen >= click_start);
        let opts = self.resolve_snapshot_options(compact, scope_modal);
        let diff_mode = self.resolve_diff_mode(diff);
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
            evidence,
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

    pub(super) fn execute_type_once(
        &self,
        sid: &str,
        ref_id: Option<&str>,
        selector: Option<&str>,
        text: &str,
        clear: bool,
        submit: bool,
    ) -> Result<Option<ActionBlock>, String> {
        let obj_id = self.resolve_target_object_id(sid, ref_id, selector)?;
        self.execute_type_object(sid, &obj_id, text, clear, submit, None).map(|(block, _)| block)
    }

    pub(super) fn execute_type_object(
        &self,
        sid: &str,
        obj_id: &str,
        text: &str,
        clear: bool,
        submit: bool,
        wait_probe: Option<&str>,
    ) -> Result<(Option<ActionBlock>, u64), String> {
        let func = build_type_function_decl(self.core.cfg.guard_destructive, self.guard.token());
        let func = match wait_probe {
            Some(probe) => Self::action_with_wait_probe(&func, probe),
            None => func,
        };

        let type_res = self.cdp()?.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId": obj_id,
                "functionDeclaration": func,
                "awaitPromise": wait_probe.is_some(),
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
                return Ok((Some(ActionBlock::Guarded(intercept)), 0));
            }
        }
        let blocked = type_res
            .pointer("/result/value/blocked")
            .and_then(|v| v.as_str())
            .map(|s| ActionBlock::DomState(s.to_string()));
        let pending = type_res.pointer("/result/value/waitPending").and_then(Value::as_u64).unwrap_or(0);
        Ok((blocked, pending))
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
            .core.tabs
            .get(self.core.current_tab)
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

    pub(super) fn validate_upload_paths_against_roots(
        &self,
        paths: &[PathBuf],
    ) -> Result<(Vec<String>, Vec<String>), String> {
        if self.core.cfg.upload_roots.is_empty() {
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

        let forbidden_dirs = [self.core.cfg.output_dir.clone(), self.core.cfg.profiles_dir.clone()];
        let mut forbidden_files: Vec<PathBuf> = Vec::new();
        if let Some(ref p) = self.core.cfg.initial_storage_state {
            forbidden_files.push(p.clone());
        }
        if let Some(ref p) = self.core.active_default_storage_state {
            if !forbidden_files.contains(p) {
                forbidden_files.push(p.clone());
            }
        }
        let mut canonical_strings = Vec::with_capacity(paths.len());
        let mut basenames = Vec::with_capacity(paths.len());
        for p in paths {
            let canon = validate_upload_path(
                p,
                &self.core.cfg.upload_roots,
                &forbidden_dirs,
                &forbidden_files,
                self.core.cfg.max_upload_bytes,
            )?;
            let cdp_path = strip_windows_verbatim_prefix(&canon);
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

    pub(super) const MOLI_SINGLE_REQUEST_UPLOAD_LIMIT_BYTES: u64 = 16 * 1024 * 1024;

    pub(super) fn annotate_upload_transport_error(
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

    pub(super) fn set_file_input_on_cdp(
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
            .core.tabs
            .get(self.core.current_tab)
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

    pub(super) fn resolve_dialog_key_decision(
        key: &str,
        dialog: &ActiveJsDialog,
        guard_destructive: bool,
    ) -> Result<bool, &'static str> {
        GuardHook::resolve_dialog_key_decision_for_mode(key, dialog, guard_destructive)
    }

    pub(super) fn format_dialog_guard_blocked_response(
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
        let receipt = format_guard_receipt(label, &intercept, self.core.cfg.handoff_enabled);
        let cur_title = self
            .core.tabs
            .get(self.core.current_tab)
            .map(|t| t.title.as_str())
            .unwrap_or("");
        let mut out = Self::format_page_header(before_url, cur_title, None);
        out.push_str("\n### Receipt\n");
        out.push_str(&receipt);
        out.push_str("\n- Dialog Hint: Dismiss safely with browser_press_key(key=\"Escape\").\n");
        out
    }

    pub(super) fn handle_active_js_dialog(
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
        let accept = match self.guard.resolve_dialog_key_decision(key, dialog) {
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
        if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
            tab.ax.ax_dirty_without_events = true;
            tab.ax.ax_cache = None;
        }

        let (should_settle, page_reloaded) =
            self.wait_after_interaction(sid, before_url, prev_seqs, 300);
        let opts = self.resolve_snapshot_options(compact, scope_modal);
        let diff_mode = self.resolve_diff_mode(diff);
        let prev = self
            .core.tabs
            .get_mut(self.core.current_tab)
            .and_then(|t| t.ax.last_snapshot.take());
        self.mark_current_tab_action_dispatched();
        let (url, title, mut snap) = self.capture_settled_snapshot(
            DEFAULT_MAX_SNAPSHOT_CHARS,
            opts,
            should_settle,
            page_reloaded,
            Some(before_url),
        )?;
        let prev_url = prev.as_ref().map(|p| p.url.as_str()).unwrap_or(before_url);
        let url_changed = url != prev_url;
        if url_changed && normalize_origin(&url) != normalize_origin(prev_url) {
            self.reconcile_tab_landed_origin(self.core.current_tab);
        }
        if url_changed || page_reloaded {
            if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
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
                self.publish_visible_refs(&mut snap, Some(&d), DEFAULT_MAX_SNAPSHOT_CHARS);
                if !d.is_empty() {
                    out.push_str("\n### Diff\n```diff\n");
                    out.push_str(&format_snapshot_diff(&d, DEFAULT_MAX_SNAPSHOT_CHARS));
                    out.push_str("```\n");
                }
            }
        } else {
            self.publish_visible_refs(&mut snap, None, DEFAULT_MAX_SNAPSHOT_CHARS);
            out.push_str("\n### Snapshot\n```yaml\n");
            out.push_str(&snap.yaml);
            out.push_str("```\n");
            Self::append_compact_static_text_note(&mut out, opts, snap.omitted_static_text_count);
        }
        if let Some(status_line) =
            Self::format_tab_status_line(self.core.tabs.len(), self.core.current_tab, &new_popups)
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
            && (self.core.cfg.default_diff
                || self.core.cfg.default_compact
                || diff.is_some()
                || compact.is_some()
                || scope_modal.is_some())
        {
            let pre_opts = self.resolve_snapshot_options(compact, scope_modal);
            self.ensure_baseline_snapshot(pre_opts);
        }
        let before_url = self
            .core.tabs
            .get(self.core.current_tab)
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
        let key_label = format!("browser_press_key({})", key);
        let action_meta = ActionMeta {
            tool_name: "browser_press_key",
            action_label: &key_label,
            kind: ActionKind::PressKey,
            session_id: &sid,
            before_url: &before_url,
            prev_net_seq,
            prev_load_seqs: prev_seqs,
        };
        self.guard.set_press_key(key);
        let mut blocked = match self.guard.before_action(&mut self.core, &action_meta)? {
            PreActionDecision::ShortCircuit(block) => Some(block),
            PreActionDecision::Continue => None,
        };
        let guard_armed = self.guard.was_armed_for_action();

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
            || (self.guard.enabled() && guard_armed)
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
        let mut evidence = ActionEvidence {
            dispatch_seq: Some(dispatch_seq),
            ..Default::default()
        };
        self.guard.after_dispatch(
            &mut self.core,
            &action_meta,
            &mut blocked,
            &mut evidence,
            page_reloaded,
            should_settle,
        );

        // Preserve legacy zero-snapshot fast response when no ergonomic flags are enabled AND not guarded.
        let ergonomic_active = self.core.cfg.default_diff
            || self.core.cfg.default_compact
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
                Self::format_tab_status_line(self.core.tabs.len(), self.core.current_tab, &new_popups)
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
}
