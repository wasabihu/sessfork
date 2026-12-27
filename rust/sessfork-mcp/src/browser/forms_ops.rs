use super::config::{DEFAULT_CDP_TIMEOUT, DEFAULT_MAX_SNAPSHOT_CHARS};
use super::hooks::{ActionHook, ActionKind, ActionMeta};
use super::state::{FormBatchOutcome, StagedUpload, TabState};
use super::BrowserManager;
use crate::cdp::CdpPipeClient;
use crate::forms::{FormFieldMode, FormFillField, HandoffUploadSpec, ResolvedFormField, batch_fill_form_function_decl, build_batch_fill_evaluate_expression, build_find_control_by_label_expression, build_inspect_forms_expression, build_post_fill_check_expression, build_post_submit_summary_expression, build_submit_form_expression, contains_dangerous_html, extract_json_pointer, extract_markdown_section, format_fill_receipt_with_uploads, format_inspect_forms_response, format_post_submit_summary, has_pending_script_only_captcha, single_field_fill_function_decl, site_memory_captcha_providers, unique_selector_for_object_js};
use crate::guard::{GuardIntercept, build_form_submit_guard_check_js, format_guard_receipt, sanitize_guard_text};
use crate::storage::{normalize_origin, read_form_value_file};
use crate::trace::{
    load_site_memory, record_combobox_alias, record_site_captcha, remove_combobox_alias,
    validate_site_host,
};
use serde_json::{Value, json};
use std::thread;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

impl BrowserManager {
    pub(super) fn record_staged_upload(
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
                self.core.tabs
                    .get(self.core.current_tab)
                    .map(|t| normalize_origin(&t.url))
                    .filter(|o| !o.is_empty())
            })
            .unwrap_or_default();

        if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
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

    pub(super) fn execute_form_spec_on_object(
        &self,
        sid: &str,
        obj_id: &str,
        spec: &Value,
        wait_probe: Option<&str>,
    ) -> Result<Value, String> {
        let decl = single_field_fill_function_decl();
        let probed = wait_probe.map(|probe| Self::action_with_wait_probe(decl, probe));
        let call_res = self.cdp()?.call(
            "Runtime.callFunctionOn",
            json!({
                "objectId": obj_id,
                "functionDeclaration": probed.as_deref().unwrap_or(decl),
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

    pub fn tool_inspect_forms(&mut self, selector: Option<&str>) -> Result<String, String> {
        self.ensure_started()?;
        let (url, _, _) = self.sync_current_page_meta()?;
        let sid = self.current_session_id()?;
        let expr = build_inspect_forms_expression(selector)?;
        let seq_before = self.cdp()?.current_mutation_seq(&sid);
        let mut ev = self.cdp()?.call(
            "Runtime.evaluate",
            json!({ "expression": expr, "returnByValue": true }),
            Some(&sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        if let Some(exc) = ev.get("exceptionDetails") {
            return Err(format!("Form inspector JavaScript exception: {}", exc));
        }
        let initial_val = ev
            .pointer("/result/value")
            .ok_or_else(|| "Form inspector returned no object payload".to_string())?;
        // Event-driven SPA hydration check: only when the document is still loading AND already
        // carries an unmounted `script_only` CAPTCHA signal. Zero delay on normal or loaded pages.
        let loading = matches!(
            initial_val.get("readyState").and_then(Value::as_str),
            Some("loading" | "interactive")
        );
        if loading
            && has_pending_script_only_captcha(initial_val)
            && self.cdp()?.wait_for_mutation_advance(
                &sid,
                seq_before,
                Duration::from_millis(200),
            )
        {
            if let Ok(re_ev) = self.cdp()?.call(
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true }),
                Some(&sid),
                DEFAULT_CDP_TIMEOUT,
            ) {
                if re_ev.get("exceptionDetails").is_none()
                    && re_ev.pointer("/result/value").is_some()
                {
                    ev = re_ev;
                }
            }
        }
        let val = ev
            .pointer("/result/value")
            .ok_or_else(|| "Form inspector returned no object payload".to_string())?;
        let (_, ctx_ephemeral, _) = self.current_context_trace_meta();
        if !ctx_ephemeral {
            let providers = site_memory_captcha_providers(val);
            if !providers.is_empty() {
                record_site_captcha(
                    self.trace.recorder.sessfork_root(),
                    &url,
                    ctx_ephemeral,
                    &providers,
                );
            }
        }
        if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
            format_inspect_forms_response(&url, val, &mut tab.ax.selector_ref_map)
        } else {
            let mut tmp = HashMap::new();
            format_inspect_forms_response(&url, val, &mut tmp)
        }
    }

    pub(super) fn resolve_form_target_object_id(
        &self,
        sid: &str,
        ref_id: Option<&str>,
        selector: Option<&str>,
        allow_mount_wait: bool,
    ) -> Result<String, String> {
        let cdp = self.cdp()?;
        let tab = self.core.tabs.get(self.core.current_tab);
        let ref_map = tab.map(|t| &t.ax.ref_map);
        let scope_ref_map = tab.map(|t| &t.ax.scope_ref_map);
        let selector_ref_map = tab.map(|t| &t.ax.selector_ref_map);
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

    pub(super) fn execute_single_form_field_on_cdp(
        cdp: &CdpPipeClient,
        sid: &str,
        tab: Option<&TabState>,
        target: (Option<&str>, Option<&str>, Option<&str>),
        spec: &Value,
        allow_mount_wait: bool,
    ) -> Result<Value, String> {
        let ref_map = tab.map(|t| &t.ax.ref_map);
        let scope_ref_map = tab.map(|t| &t.ax.scope_ref_map);
        let selector_ref_map = tab.map(|t| &t.ax.selector_ref_map);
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

    pub(super) fn execute_single_form_field(
        &self,
        sid: &str,
        ref_id: Option<&str>,
        selector: Option<&str>,
        label: Option<&str>,
        spec: &Value,
        allow_mount_wait: bool,
    ) -> Result<Value, String> {
        let tab = self.core.tabs.get(self.core.current_tab);
        Self::execute_single_form_field_on_cdp(
            self.cdp()?,
            sid,
            tab,
            (ref_id, selector, label),
            spec,
            allow_mount_wait,
        )
    }

    pub(super) fn resolve_form_fields_from_config(
        &self,
        fields: &[FormFillField],
    ) -> Result<Vec<ResolvedFormField>, String> {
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

        let mut resolved_fields: Vec<ResolvedFormField> = Vec::with_capacity(fields.len());
        for f in fields {
            let final_value = if let Some(ref file_spec) = f.value_from_file {
                let raw = read_form_value_file(
                    &file_spec.path,
                    &self.core.cfg.upload_roots,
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

    pub(super) fn execute_form_field_batch(
        &self,
        sid: &str,
        batch: &[ResolvedFormField],
        batch_start_idx: usize,
        include_post_check: bool,
        scroll_to_submit: bool,
        combobox_aliases: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<FormBatchOutcome, String> {
        let tab = self.core.tabs.get(self.core.current_tab);
        let ref_map = tab.map(|t| &t.ax.ref_map);
        let scope_ref_map = tab.map(|t| &t.ax.scope_ref_map);
        let selector_ref_map = tab.map(|t| &t.ax.selector_ref_map);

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

    #[cfg(test)]
    pub fn tool_fill_form(
        &mut self,
        fields: &[FormFillField],
        uploads: &[HandoffUploadSpec],
        submit: bool,
        scroll_to_submit: bool,
    ) -> Result<String, String> {
        self.tool_fill_form_with_settle(fields, uploads, submit, scroll_to_submit, None)
    }

    pub fn tool_fill_form_with_settle(
        &mut self,
        fields: &[FormFillField],
        uploads: &[HandoffUploadSpec],
        submit: bool,
        scroll_to_submit: bool,
        settle_ms: Option<u64>,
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
        let fill_meta = ActionMeta {
            tool_name: "browser_fill_form",
            action_label: "browser_fill_form",
            kind: ActionKind::FormFill { submit },
            session_id: &sid,
            before_url: "",
            prev_net_seq: 0,
            prev_load_seqs: (0, 0),
        };
        let _ = self.guard.before_action(&mut self.core, &fill_meta)?;
        let (_ctx_name, ctx_ephemeral, _) = self.current_context_trace_meta();
        let cur_url = self
            .core.tabs
            .get(self.core.current_tab)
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
            load_site_memory(self.trace.recorder.sessfork_root(), h)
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
            let tab_ref = self.core.tabs.get(self.core.current_tab);
            for (idx, rf) in resolved_fields.iter().enumerate() {
                let cur_frame = rf
                    .ref_id
                    .as_deref()
                    .and_then(|r| tab_ref.and_then(|t| t.ax.ref_frame_map.get(r).map(String::as_str)));
                let next_diff_frame = resolved_fields.get(idx + 1).is_some_and(|next_rf| {
                    let next_frame = next_rf.ref_id.as_deref().and_then(|r| {
                        tab_ref.and_then(|t| t.ax.ref_frame_map.get(r).map(String::as_str))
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
                    scroll_to_submit && (!submit || self.core.cfg.guard_destructive),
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
                    if let Some(mapped) = tab.and_then(|t| t.ax.selector_ref_map.get(r)) {
                        return mapped.clone();
                    }
                    return r.clone();
                }
                rf.label
                    .clone()
                    .unwrap_or_else(|| rf.display_target.clone())
            };
            let sess_root = self.trace.recorder.sessfork_root().to_path_buf();
            for (idx, (rf, (_, res))) in resolved_fields.iter().zip(results.iter()).enumerate() {
                let ok = res.get("ok").and_then(Value::as_bool).unwrap_or(false);
                let mode_str = res.get("mode").and_then(Value::as_str).unwrap_or("");
                let err_str = res.get("error").and_then(Value::as_str).unwrap_or("");
                let field_key = res
                    .get("controlKey")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| canonical_field_key(rf, self.core.tabs.get(self.core.current_tab)));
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
                        if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
                            tab.pending_combobox_mismatch =
                                Some((host.clone(), field_key, q.to_string()));
                        }
                    }
                } else if ok && mode_str == "combobox" {
                    if let Some(matched_lbl) = res.get("matchedLabel").and_then(Value::as_str) {
                        let pending_match = self
                            .core.tabs
                            .get(self.core.current_tab)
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
                            if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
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

        let eff_scroll = scroll_to_submit && (!submit || self.core.cfg.guard_destructive);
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
        let mut post_submit_summary: Option<String> = None;
        if submit {
            let mut allow_submit = true;
            if self.core.cfg.guard_destructive {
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
                        self.core.cfg.handoff_enabled,
                    ));
                }
            }
            if allow_submit {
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
                    let (_, page_reloaded) =
                        self.wait_after_interaction(&sid, &before_url, prev_seqs, 400);
                    let eff_settle_ms = settle_ms
                        .map(|v| v.min(5_000))
                        .unwrap_or(if page_reloaded { 0 } else { 600 });
                    if eff_settle_ms > 0 {
                        self.settle_after_action(
                            &sid,
                            prev_net_seq,
                            Duration::from_millis(eff_settle_ms),
                        );
                    }
                    let active_dialog = self.cdp().ok().and_then(|c| c.active_dialog(&sid));
                    let summary_val = if active_dialog.is_some() {
                        let (u, t, _) = self.sync_current_page_meta().unwrap_or_default();
                        json!({ "url": u, "title": t, "alerts": [], "statuses": [] })
                    } else {
                        let summary_expr = build_post_submit_summary_expression();
                        self.cdp()
                            .ok()
                            .and_then(|c| {
                                c.call(
                                    "Runtime.evaluate",
                                    json!({ "expression": summary_expr, "returnByValue": true }),
                                    Some(&sid),
                                    Duration::from_secs(3),
                                )
                                .ok()
                            })
                            .and_then(|ev| ev.pointer("/result/value").cloned())
                            .unwrap_or_else(|| {
                                let (u, t, _) = self.sync_current_page_meta().unwrap_or_default();
                                json!({ "url": u, "title": t, "alerts": [], "statuses": [] })
                            })
                    };
                    let mut rendered = format_post_submit_summary(&before_url, &summary_val);
                    if let Some(dlg) = active_dialog {
                        if rendered.is_empty() {
                            rendered.push_str("\n### Post-Submit\n");
                        }
                        let msg = crate::network::redact_text(&dlg.message, 160)
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ");
                        rendered.push_str(&format!(
                            "- Active Dialog: {} \"{}\"\n",
                            dlg.dialog_type, msg
                        ));
                    }
                    if !rendered.is_empty() {
                        post_submit_summary = Some(rendered);
                    }
                }
            }
        }

        // Sync diff baseline after form fill/upload so a subsequent inert click
        // accurately reports WARNING: NO_OP instead of diffing against pre-fill state.
        let prev_snap_opts = self
            .core.tabs
            .get(self.core.current_tab)
            .and_then(|t| t.ax.last_snapshot.as_ref())
            .map(|s| (s.url.clone(), s.opts));
        if let Some((prev_snap_url, snap_opts)) = prev_snap_opts {
            self.clear_current_tab_fresh_meta();
            let cur_url_now = self
                .sync_current_page_meta()
                .map(|(u, _, _)| u)
                .unwrap_or_default();
            if actually_submitted && !cur_url_now.is_empty() && cur_url_now != prev_snap_url {
                if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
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
        if let Some(summary) = post_submit_summary {
            out.push_str(&summary);
        }
        if let Some(guard_msg) = guarded_submit_receipt {
            out.push_str("\n### Receipt\n");
            out.push_str(&guard_msg);
            out.push('\n');
        }
        Ok(out)
    }
}
