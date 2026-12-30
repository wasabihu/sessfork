use super::BrowserManager;
use super::config::{DEFAULT_BATCH_TEXT_WAIT_SECS, DEFAULT_CDP_TIMEOUT, DEFAULT_MAX_SNAPSHOT_CHARS, MAX_BATCH_STEPS, MAX_BATCH_WALL_TIMEOUT};
use super::params::{BatchStep, BatchTarget, SavePlaybookSpec};
use super::state::{ActionEvidence, BatchOutcome};
use crate::cdp::format_dialog_opened_error;
use crate::guard::{ActionBlock, GUARD_DEFAULT_WINDOW_MS, build_fused_batch_runner_decl, build_press_key_precheck_js, is_activation_key, parse_guard_intercept_value};
use crate::network::format_batch_failure;
use crate::trace::{PlaybookStepTemplate, SitePlaybook, TargetAnchor, anchor_looks_sensitive, load_site_memory, looks_like_secret_or_pii, parse_role_and_name_from_ax_key, record_playbook_outcome, sanitize_habit_path, sanitize_site_token, upsert_site_playbook, validate_playbook_id, validate_site_host};
use serde_json::{Value, json};
use std::thread;
use std::collections::HashMap;
use std::time::{Duration, Instant};

impl BrowserManager {
    pub(super) fn snapshot_anchor_for_batch_target(
        &self,
        sid: &str,
        target: &BatchTarget,
    ) -> Option<TargetAnchor> {
        let mut role = target.role.clone();
        let mut name = target.text.clone();
        let mut selector = target.selector.clone();
        if let Some(ref r) = target.ref_id {
            if let Some(tab) = self.core.tabs.get(self.core.current_tab) {
                if role.is_none() || name.is_none() {
                    if let Some(ref snap) = tab.ax.last_snapshot {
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
                    selector = tab.ax.selector_ref_map.get(r).cloned();
                }
            }
            if selector.is_none() && role.is_none() && name.is_none() {
                selector = self.export_portable_selector_from_current_tab(sid, r);
            }
        }
        TargetAnchor::sanitized(None, role.as_deref(), name.as_deref(), selector.as_deref())
    }

    pub(super) fn build_playbook_from_batch_steps(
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

    pub(super) fn materialize_playbook_steps(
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
        snapshot_opts: crate::browser::ActionSnapshotOptions,
    ) -> Result<String, String> {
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
            let mem = load_site_memory(self.trace.recorder.sessfork_root(), &host)?
                .ok_or_else(|| format!("No site memory or playbooks found for host '{}'", host))?;
            let pb = mem
                .playbooks
                .iter()
                .find(|p| p.id == pb_id)
                .ok_or_else(|| format!("Playbook '{}' not found for host '{}'", pb_id, host))?
                .clone();
            let steps = Self::materialize_playbook_steps(&pb, params)?;
            let res = self.tool_batch(&steps, snapshot_opts);
            match res {
                Ok((mut resp, outcome)) => {
                    let stats = record_playbook_outcome(
                        self.trace.recorder.sessfork_root(),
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
                        self.trace.recorder.sessfork_root(),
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
                        .tool_snapshot(
                            8_000,
                            Some(true),
                            Some(false),
                            snapshot_opts.scope_modal,
                            None,
                        )
                        .unwrap_or_default();
                    Err(format!(
                        "Playbook '{}' failed and degraded gracefully{}: {}\nFallback: continue with live page controls below instead of retrying this playbook.\n\n{}",
                        pb_id, status_note, err_msg, snap_fallback
                    ))
                }
            }
        } else if let Some(steps) = steps_opt {
            if !self.core.scoped_tab_active && self.core.isolated_tab_expired {
                return Err(
                    "Isolated tab expired. Use browser_tabs to create or select a tab before continuing."
                        .to_string(),
                );
            }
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
            let start_url = if pending_pb.is_some() {
                // A page can redirect itself between calls. Use the same source as replay.
                self.sync_current_page_meta()?.0
            } else {
                self.core.tabs.get(self.core.current_tab).map(|t| t.url.clone()).unwrap_or_default()
            };
            let (mut resp, outcome) = self.tool_batch(steps, snapshot_opts)?;
            let clean_batch = outcome == BatchOutcome::Complete;
            if let Some(mut pb) = pending_pb {
                // Replay looks up the playbook on the page where its steps start.
                if clean_batch && (start_url.starts_with("http://") || start_url.starts_with("https://")) {
                    pb.route = Some(sanitize_habit_path(&start_url));
                    let pb_id = pb.id.clone();
                    let n_steps = pb.steps.len();
                    let pb_params = pb.params.clone();
                    upsert_site_playbook(
                        self.trace.recorder.sessfork_root(),
                        &start_url,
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
            } else if let Some(pb) = pending_auto_pb {
                if clean_batch
                    && Self::action_allows_learning(&resp)
                    && (start_url.starts_with("http://") || start_url.starts_with("https://"))
                {
                    if let Some(tab) = self.core.tabs.get(self.core.current_tab) {
                        let _ = self.trace.recorder.maybe_auto_promote_playbook(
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

    pub(super) fn batch_target_can_fuse(&self, target: &BatchTarget) -> bool {
        if let Some(ref r) = target.ref_id {
            if let Some(tab) = self.core.tabs.get(self.core.current_tab) {
                if tab.ax.ref_map.contains_key(r) || tab.ax.selector_ref_map.contains_key(r) {
                    return true;
                }
            }
            return target.selector.is_some() || target.role.is_some() || target.text.is_some();
        }
        target.selector.is_some() || target.role.is_some() || target.text.is_some()
    }

    pub(super) fn batch_target_frame_key<'a>(&'a self, target: &BatchTarget) -> Option<&'a str> {
        let r = target.ref_id.as_deref()?;
        self.core.tabs
            .get(self.core.current_tab)
            .and_then(|t| t.ax.ref_frame_map.get(r).map(String::as_str))
    }

    pub(super) fn compute_fusable_batch_end(&self, steps: &[BatchStep], start: usize) -> usize {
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

    fn eval_pending_waits(&self, sid: &str, expr: &str) -> u64 {
        let Ok(cdp) = self.cdp() else { return 0 };
        cdp.call(
            "Runtime.evaluate",
            json!({ "expression": expr, "returnByValue": true }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )
        .ok()
        .and_then(|v| v.pointer("/result/value").and_then(Value::as_u64))
        .unwrap_or(0)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_execute_fused_batch_segment(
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
        wait_probe: Option<&str>,
        wait_pending: &mut u64,
    ) -> Result<(usize, Option<String>), String> {
        if end <= start {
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
        if let Some(tab) = self.core.tabs.get(self.core.current_tab) {
            for (off, step) in steps[start..end].iter().enumerate() {
                let target = match step {
                    BatchStep::Type { target, .. }
                    | BatchStep::Select { target, .. }
                    | BatchStep::Check { target, .. }
                    | BatchStep::Click { target, .. } => target,
                    _ => break,
                };
                if let Some(ref r) = target.ref_id {
                    if let Some(&bid) = tab.ax.ref_map.get(r) {
                        ref_lookups.push((off, bid));
                    } else if let Some(sel) = tab.ax.selector_ref_map.get(r) {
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
            if end <= start {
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
            self.core.cfg.guard_destructive,
            self.guard.token(),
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
        } else if let Some(probe) = wait_probe {
            Self::action_with_wait_probe(&base_decl, probe)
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

        if wait_probe.is_some() {
            *wait_pending = ev.pointer("/result/value/waitPending").and_then(Value::as_u64).unwrap_or(0);
        }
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
                    if self.core.cfg.guard_destructive && !step_reloaded {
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
                        .core.tabs
                        .get(self.core.current_tab)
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

    pub(super) fn batch_outcome(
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
        let wait_only_noop = mutations == 0
            && (line.starts_with("WARNING: NO_OP |") || line.starts_with("DISPATCHED |"));
        // An explicit UI sequence can finish before an async job does.
        // The job itself remains unconfirmed and cannot drive auto-promotion.
        let ui_completed = mutations > 0 && line.starts_with("UI_CHANGED |");
        if !wait_only_noop && !ui_completed && !Self::action_allows_learning(response) {
            return BatchOutcome::Incomplete;
        }
        BatchOutcome::Complete
    }

    pub(super) fn tool_batch(
        &mut self,
        steps: &[BatchStep],
        snapshot_opts: crate::browser::ActionSnapshotOptions,
    ) -> Result<(String, BatchOutcome), String> {
        if steps.is_empty() || steps.len() > MAX_BATCH_STEPS {
            return Err(format!(
                "browser_batch requires 1..={} steps (got {})",
                MAX_BATCH_STEPS,
                steps.len()
            ));
        }
        self.ensure_started()?;
        let pre_opts =
            self.resolve_snapshot_options(snapshot_opts.compact, snapshot_opts.scope_modal);
        let has_mutation_step = steps
            .iter()
            .any(|s| !matches!(s, BatchStep::WaitFor { .. }));
        if has_mutation_step && snapshot_opts.include_snapshot {
            self.ensure_baseline_snapshot(pre_opts);
        }
        let sid = self.current_session_id()?;
        let initial_url = self
            .core.tabs
            .get(self.core.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();

        let mut wait_pending = 0u64;
        let batch_start = Instant::now();
        let mut download_start = batch_start;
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
        let mut fast_form_tail = None;
        while next_idx < steps.len() {
            if batch_start.elapsed() >= MAX_BATCH_WALL_TIMEOUT {
                stopped_early = Some(format!(
                    "STOPPED_TIMEOUT before step {} (wall timeout {}s exceeded)",
                    next_idx + 1,
                    MAX_BATCH_WALL_TIMEOUT.as_secs()
                ));
                break;
            }

            // A download arriving during initial waits cannot be the result
            // of a later action. Keep the wall-clock timeout anchored to batch_start.
            if next_idx > 0 && mutated_dispatched == 0
                && !matches!(steps[next_idx], BatchStep::WaitFor { .. })
            {
                download_start = Instant::now();
            }
            let mut fusable_end = self.compute_fusable_batch_end(steps, next_idx);
            let multi_step = fusable_end.saturating_sub(next_idx) >= 2;
            let mut wait_probe = None;
            let mut child_frame_post_probe: Option<String> = None;
            let mut no_writes_yet = true;
            if !matches!(steps[next_idx], BatchStep::WaitFor { .. }) {
                // A later step's text must not promote an earlier, unrelated write.
                wait_pending = 0;
                let end = fusable_end.max(next_idx + 1);
                if next_idx > 0 {
                    no_writes_yet = self.cdp().is_ok_and(|c| !c.has_write_since(&sid, batch_net_seq));
                }
                if no_writes_yet {
                    wait_probe = Self::pending_text_wait_js(steps, end);
                    if let Some(expr) = wait_probe.as_deref() {
                        let target_in_child_frame = match &steps[end - 1] {
                            BatchStep::Click { target, .. }
                            | BatchStep::Type { target, .. }
                            | BatchStep::Select { target, .. }
                            | BatchStep::Check { target, .. } => {
                                self.batch_target_frame_key(target).is_some()
                            }
                            _ => false,
                        };
                        if matches!(steps[end - 1], BatchStep::PressKey { .. }) {
                            wait_pending = self.eval_pending_waits(&sid, expr);
                        } else if multi_step {
                            // Check for earlier writes before attributing a wait to the last
                            // action. Keep already-fused controls on their fast path.
                            fusable_end -= 1;
                            if matches!(steps[fusable_end], BatchStep::Check { .. } | BatchStep::Select { .. }) {
                                fast_form_tail = Some(fusable_end);
                            }
                            wait_probe = None;
                        } else if target_in_child_frame {
                            // Child iframe actions run where `window !== window.top`, so
                            // probe the top-frame wait state directly around dispatch.
                            wait_pending = self.eval_pending_waits(&sid, expr);
                            child_frame_post_probe = Some(expr.to_string());
                            wait_probe = None;
                        }
                    }
                }
            }
            if multi_step || fast_form_tail == Some(next_idx) {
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
                    wait_probe.as_deref(),
                    &mut wait_pending,
                )?;
                if consumed > 0 {
                    if let Some(ref expr) = child_frame_post_probe {
                        if wait_pending != 0
                            && !self.cdp().is_ok_and(|c| c.has_write_since(&sid, batch_net_seq))
                        {
                            wait_pending &= self.eval_pending_waits(&sid, expr);
                        }
                    }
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
                    if mutated_dispatched > 0 && no_writes_yet {
                        evidence.pre_write_dom_sig = self.capture_dom_write_sig(&sid);
                    }
                    let target_lbl = target.display_label();
                    let mut step_dispatched = false;
                    let click_attempt =
                        self.resolve_batch_target_object_id(&sid, target)
                            .and_then(|obj_id| {
                                step_dispatched = true;
                                let (blocked, pending) =
                                    self.execute_click_object(&sid, &obj_id, wait_probe.as_deref())?;
                                if wait_probe.is_some() {
                                    wait_pending = pending;
                                }
                                Ok(blocked)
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
                            if self.core.cfg.guard_destructive && !step_reloaded {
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
                                .core.tabs
                                .get(self.core.current_tab)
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
                        Err(ref err)
                            if step_dispatched && Self::is_destroyed_during_exec_error(err) =>
                        {
                            let (step_settle, _) = self.wait_after_interaction(
                                &sid,
                                &last_step_url,
                                (prev_seq, prev_nav_seq),
                                200,
                            );
                            mutated_dispatched += 1;
                            should_settle |= step_settle;
                            page_reloaded = true;
                            let cur_url = self
                                .sync_current_page_meta()
                                .map(|(u, _, _)| u)
                                .unwrap_or_else(|_| last_step_url.clone());
                            last_step_url = cur_url;
                            self.on_batch_step_navigated(
                                &sid,
                                prev_seq,
                                true,
                                *allow_navigation,
                                &last_step_url,
                                batch_start,
                            );
                            logs.push(format!(
                                "step {}: click({}) -> OK (navigated)",
                                step_no, target_lbl
                            ));
                            if !is_last && !*allow_navigation {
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
                                let (blocked, pending) = self.execute_type_object(
                                    &sid, &obj_id, text, *clear, *submit, wait_probe.as_deref(),
                                )?;
                                if wait_probe.is_some() {
                                    wait_pending = pending;
                                }
                                Ok(blocked)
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
                                    .core.tabs
                                    .get(self.core.current_tab)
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
                        Err(ref err)
                            if step_dispatched && Self::is_destroyed_during_exec_error(err) =>
                        {
                            let (step_settle, _) = self.wait_after_interaction(
                                &sid,
                                &last_step_url,
                                (prev_seq, prev_nav_seq),
                                300,
                            );
                            mutated_dispatched += 1;
                            should_settle |= step_settle;
                            page_reloaded = true;
                            let cur_url = self
                                .sync_current_page_meta()
                                .map(|(u, _, _)| u)
                                .unwrap_or_else(|_| last_step_url.clone());
                            last_step_url = cur_url;
                            self.on_batch_step_navigated(
                                &sid,
                                prev_seq,
                                true,
                                *allow_navigation,
                                &last_step_url,
                                batch_start,
                            );
                            logs.push(format!(
                                "step {}: type({}, {} chars{}) -> OK (navigated)",
                                step_no,
                                target_lbl,
                                char_len,
                                if *submit { ", submit=true" } else { "" },
                            ));
                            if !is_last && !*allow_navigation {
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
                        self.execute_form_spec_on_object(&sid, &obj_id, &spec, wait_probe.as_deref())
                    });
                    match exec_res {
                        Ok(res) if res.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                            if wait_probe.is_some() {
                                wait_pending = res.get("waitPending").and_then(Value::as_u64).unwrap_or(0);
                            }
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
                        self.execute_form_spec_on_object(&sid, &obj_id, &spec, wait_probe.as_deref())
                    });
                    match exec_res {
                        Ok(res) if res.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                            if wait_probe.is_some() {
                                wait_pending = res.get("waitPending").and_then(Value::as_u64).unwrap_or(0);
                            }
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
                    if mutated_dispatched > 0 && no_writes_yet {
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
                            self.core.cfg.guard_destructive,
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
                    if self.core.cfg.guard_destructive && is_activation_key(key) {
                        let pre_js = build_press_key_precheck_js(
                            key,
                            self.guard.token(),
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
                        let params = json!({ "type": event_type, "key": key });
                        // Sample alongside dispatch. When keyDown started a write,
                        // don't let its fast response race ahead of a keyUp sample.
                        let probe = wait_probe.as_deref().filter(|_| {
                            wait_pending != 0 && (event_type == "keyDown" || !cdp.has_write_since(&sid, batch_net_seq))
                        });
                        let action = if let Some(expr) = probe {
                            let calls = [
                                ("Input.dispatchKeyEvent", params, Some(sid.as_str())),
                                ("Runtime.evaluate", json!({ "expression": expr, "returnByValue": true }), Some(sid.as_str())),
                            ];
                            cdp.call_pipelined(&calls, DEFAULT_CDP_TIMEOUT).and_then(|res| {
                                let mut replies = res.into_iter();
                                let key_reply = replies.next().ok_or("Missing key event response")?;
                                wait_pending &= replies.next().and_then(Result::ok)
                                    .and_then(|v| v.pointer("/result/value").and_then(Value::as_u64))
                                    .unwrap_or(0);
                                key_reply
                            })
                        } else {
                            cdp.call("Input.dispatchKeyEvent", params, Some(&sid), DEFAULT_CDP_TIMEOUT)
                        };
                        if let Err(err) = action {
                            return Err(format_batch_failure(
                                &logs,
                                mutated_dispatched + 1,
                                step_no,
                                &format!("press_key({}) failed: {}", key, err),
                            ));
                        }
                    }
                    let wait_ms = if matches!(key.as_str(), "Enter" | "Return" | "NumpadEnter")
                        || (self.core.cfg.guard_destructive && guard_armed)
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
                    if self.core.cfg.guard_destructive && guard_armed && !step_reloaded {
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
                        .core.tabs
                        .get(self.core.current_tab)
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
                        let batch = (mutated_dispatched > 0).then_some((batch_dl_seq, download_start));
                        match self.wait_for_downloads_impl(&sid, wait_cap, batch) {
                            Ok(files) => {
                                // Waiting may legitimately return an older download. Only a
                                // new one can corroborate actions dispatched by this batch.
                                let fresh = files.iter().any(|file| file.first_seen >= download_start);
                                evidence.download_saved |= mutated_dispatched > 0 && fresh;
                                let names: Vec<String> = files
                                    .iter()
                                    .map(|file| format!("{} ({} bytes)", file.path.display(), file.bytes))
                                    .collect();
                                if mutated_dispatched > 0 && !fresh {
                                    stopped_early = Some(format!(
                                        "step {}: wait_for(download=true) -> INCOMPLETE (download predates this batch's actions): {}",
                                        step_no, names.join(", ")
                                    ));
                                    break;
                                }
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
                            false,
                        ) {
                            Ok(msg) => {
                                if wait_pending & (1 << idx) != 0 {
                                    evidence.waited_through = Some(self.cdp()?.last_network_seq(&sid));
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
            if let Some(ref expr) = child_frame_post_probe {
                if wait_pending != 0
                    && !self.cdp().is_ok_and(|c| c.has_write_since(&sid, batch_net_seq))
                {
                    wait_pending &= self.eval_pending_waits(&sid, expr);
                }
            }
        }

        let saved_downloads =
            self.harvest_downloads(&sid, batch_dl_seq, Duration::from_millis(2_500), false, Some(download_start));
        let opts = self.resolve_snapshot_options(snapshot_opts.compact, snapshot_opts.scope_modal);
        let diff_mode = self.resolve_diff_mode(snapshot_opts.diff);
        evidence.download_saved = mutated_dispatched > 0
            && stopped_early.is_none()
            && logs.len() == steps.len()
            && (evidence.download_saved
                || saved_downloads.iter().any(|file| file.first_seen >= download_start));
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
                snapshot_opts.include_snapshot,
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
            for prefix in ["OK |", "DISPATCHED |"] {
                let needle = format!("\n### Receipt\n{prefix}");
                if let Some(pos) = resp.find(&needle) {
                    let start = pos + "\n### Receipt\n".len();
                    let status_len = prefix.len() - " |".len();
                    resp.replace_range(start..start + status_len, "INCOMPLETE");
                    break;
                }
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

    pub(super) fn on_batch_step_navigated(
        &mut self,
        sid: &str,
        prev_seq: u64,
        step_reloaded: bool,
        allow_navigation: bool,
        new_url: &str,
        batch_start: Instant,
    ) {
        if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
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
        self.reconcile_tab_landed_origin(self.core.current_tab);
    }
}
