//! Synchronous zero-overhead `ActionHook` cross-cutting boundary plus concrete
//! `GuardHook` and `TraceHook` implementations.
//!
//! Each hook owns its own state disjointly from `BrowserCore`, allowing `BrowserManager`
//! to split-borrow `&mut self.core` alongside `&mut self.guard` / `&mut self.trace` with
//! zero `RefCell`, zero `Mutex`, zero dynamic allocation, and compile-time static dispatch.

use super::config::DEFAULT_CDP_TIMEOUT;
use super::state::{ActionEvidence, BrowserCore, PreToolTraceSnapshot};
use super::BrowserManager;
use crate::cdp::ActiveJsDialog;
use crate::guard::{
    build_guard_arm_js, build_guard_disarm_js, build_guard_drain_js, build_press_key_precheck_js,
    build_runtime_fence_init_js, generate_guard_token, is_activation_key,
    parse_guard_intercept_value, ActionBlock, GuardIntercept, GUARD_DEFAULT_WINDOW_MS,
};
use crate::trace::{record_site_interaction_quirks, TraceRecorder, TraceTab};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    Navigate,
    Click { trusted: bool },
    Type { submit: bool },
    PressKey,
    FileUpload,
    FormFill { submit: bool },
    Batch,
    Evaluate { cross_origin: bool },
    WebMcpCall,
    Handoff,
    ReadOnly,
}

#[expect(
    dead_code,
    reason = "public ActionHook metadata contract fields preserved for cross-cutting hooks and Phase 2 extraction"
)]
pub struct ActionMeta<'a> {
    pub tool_name: &'a str,
    pub action_label: &'a str,
    pub kind: ActionKind,
    pub session_id: &'a str,
    pub before_url: &'a str,
    pub prev_net_seq: u64,
    pub prev_load_seqs: (u64, u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreActionDecision {
    Continue,
    /// Short-circuit without mutating the page (e.g., dialog guard or destructive pre-gate).
    ShortCircuit(ActionBlock),
}

/// Zero-overhead synchronous cross-cutting hook boundary.
/// Each hook owns its own state (`&mut self`) disjointly from `&mut BrowserCore`.
pub trait ActionHook {
    /// Invoked during `open_tab_in_context_with_profile` pipelined init (e.g., install guard fence).
    fn tab_init_commands(&self, _session_id: &str) -> Vec<(&'static str, Value)> {
        Vec::new()
    }

    /// Runs BEFORE mutating CDP calls (e.g., arm runtime fence, capture `PreToolTraceSnapshot`).
    fn before_action(
        &mut self,
        _core: &mut BrowserCore,
        _meta: &ActionMeta<'_>,
    ) -> Result<PreActionDecision, String> {
        Ok(PreActionDecision::Continue)
    }

    /// Runs AFTER CDP dispatch + settle, BEFORE final receipt formatting.
    /// Allows guard fence drain, download harvesting, and write-outcome enrichment.
    fn after_dispatch(
        &mut self,
        _core: &mut BrowserCore,
        _meta: &ActionMeta<'_>,
        _blocked: &mut Option<ActionBlock>,
        _evidence: &mut ActionEvidence,
        _page_reloaded: bool,
        _should_settle: bool,
    ) {
    }

    /// Runs AFTER final receipt text is built (e.g., trace ring commit + site quirk learning).
    fn after_receipt(
        &mut self,
        _core: &mut BrowserCore,
        _meta: &ActionMeta<'_>,
        _elapsed: Duration,
        _outcome: &Result<String, String>,
    ) {
    }

    /// Runs BEFORE idle reap or explicit `tool_close` (e.g., seal trace streams, purge ephemeral rings).
    fn on_teardown(&mut self, _core: &BrowserCore) {}
}

/// Static-dispatch combinator chaining two `ActionHook`s with short-circuiting `before_action`.
#[cfg(test)]
pub struct HookPair<A, B>(pub A, pub B);

#[cfg(test)]
impl<A: ActionHook, B: ActionHook> ActionHook for HookPair<A, B> {
    fn tab_init_commands(&self, session_id: &str) -> Vec<(&'static str, Value)> {
        let mut cmds = self.0.tab_init_commands(session_id);
        cmds.extend(self.1.tab_init_commands(session_id));
        cmds
    }

    fn before_action(
        &mut self,
        core: &mut BrowserCore,
        meta: &ActionMeta<'_>,
    ) -> Result<PreActionDecision, String> {
        if let PreActionDecision::ShortCircuit(block) = self.0.before_action(core, meta)? {
            return Ok(PreActionDecision::ShortCircuit(block));
        }
        self.1.before_action(core, meta)
    }

    fn after_dispatch(
        &mut self,
        core: &mut BrowserCore,
        meta: &ActionMeta<'_>,
        blocked: &mut Option<ActionBlock>,
        evidence: &mut ActionEvidence,
        page_reloaded: bool,
        should_settle: bool,
    ) {
        self.0
            .after_dispatch(core, meta, blocked, evidence, page_reloaded, should_settle);
        self.1
            .after_dispatch(core, meta, blocked, evidence, page_reloaded, should_settle);
    }

    fn after_receipt(
        &mut self,
        core: &mut BrowserCore,
        meta: &ActionMeta<'_>,
        elapsed: Duration,
        outcome: &Result<String, String>,
    ) {
        self.0.after_receipt(core, meta, elapsed, outcome);
        self.1.after_receipt(core, meta, elapsed, outcome);
    }

    fn on_teardown(&mut self, core: &BrowserCore) {
        self.0.on_teardown(core);
        self.1.on_teardown(core);
    }
}

/// Concrete `--guard-destructive` cross-cutting hook owning the runtime fence token,
/// activation-key pre-gate state, fence arm/disarm/drain, and JS dialog confirmation guard.
pub struct GuardHook {
    enabled: bool,
    guard_token: String,
    armed_for_action: bool,
    pending_arm_window_ms: Option<u64>,
    pending_press_key: Option<String>,
}

impl GuardHook {
    pub(super) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            guard_token: generate_guard_token(),
            armed_for_action: false,
            pending_arm_window_ms: None,
            pending_press_key: None,
        }
    }

    pub(super) fn enabled(&self) -> bool {
        self.enabled
    }

    pub(super) fn token(&self) -> &str {
        &self.guard_token
    }

    pub(super) fn set_arm_window_ms(&mut self, window_ms: u64) {
        self.pending_arm_window_ms = Some(window_ms);
    }

    pub(super) fn set_press_key(&mut self, key: &str) {
        self.pending_press_key = Some(key.to_string());
    }

    pub(super) fn was_armed_for_action(&self) -> bool {
        self.armed_for_action
    }

    pub(super) fn arm_fence(&self, core: &BrowserCore, sid: &str, window_ms: u64) {
        if !self.enabled {
            return;
        }
        if let Ok(cdp) = core.cdp() {
            let expr = build_guard_arm_js(&self.guard_token, window_ms);
            let _ = cdp.call(
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true }),
                Some(sid),
                Duration::from_secs(3),
            );
        }
    }

    pub(super) fn disarm_fence(&self, core: &BrowserCore, sid: &str) {
        if !self.enabled {
            return;
        }
        if let Ok(cdp) = core.cdp() {
            let expr = build_guard_disarm_js(&self.guard_token);
            let _ = cdp.call(
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true }),
                Some(sid),
                Duration::from_secs(3),
            );
        }
    }

    pub(super) fn drain_fence(
        &self,
        core: &BrowserCore,
        sid: &str,
        wait_if_empty_ms: u64,
    ) -> Option<GuardIntercept> {
        if !self.enabled {
            return None;
        }
        let cdp = core.cdp().ok()?;
        let expr = build_guard_drain_js(&self.guard_token, wait_if_empty_ms);
        let res = cdp
            .call(
                "Runtime.evaluate",
                json!({ "expression": expr, "awaitPromise": true, "returnByValue": true }),
                Some(sid),
                Duration::from_secs(3),
            )
            .ok()?;
        let arr = res.pointer("/result/value")?.as_array()?;
        arr.first()
            .and_then(|item| parse_guard_intercept_value(item, "runtime_fence"))
    }

    /// Enforce `--guard-destructive` confirmation policy on active JS modal dialogs:
    /// `Escape`/`Esc`/`Cancel` cancels (`Ok(false)`); activation keys (`Enter`, Space, etc.)
    /// confirm `alert` or unguarded dialogs (`Ok(true)`), return `Err("guard_blocked")` for
    /// `confirm`/`prompt`/`beforeunload` when guarded, and `Err("unsupported_key")` otherwise.
    pub(super) fn resolve_dialog_key_decision(
        &self,
        key: &str,
        dialog: &ActiveJsDialog,
    ) -> Result<bool, &'static str> {
        Self::resolve_dialog_key_decision_for_mode(key, dialog, self.enabled)
    }

    pub(super) fn resolve_dialog_key_decision_for_mode(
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
}

impl ActionHook for GuardHook {
    fn tab_init_commands(&self, _session_id: &str) -> Vec<(&'static str, Value)> {
        if !self.enabled {
            return Vec::new();
        }
        vec![(
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": build_runtime_fence_init_js(&self.guard_token) }),
        )]
    }

    fn before_action(
        &mut self,
        core: &mut BrowserCore,
        meta: &ActionMeta<'_>,
    ) -> Result<PreActionDecision, String> {
        self.armed_for_action = false;
        let window_override = self.pending_arm_window_ms.take();
        let key_override = self.pending_press_key.take();
        if !self.enabled {
            return Ok(PreActionDecision::Continue);
        }
        match meta.kind {
            ActionKind::Evaluate { .. } | ActionKind::WebMcpCall => {
                let window_ms = window_override.unwrap_or(15_000);
                self.arm_fence(core, meta.session_id, window_ms);
                self.armed_for_action = true;
                Ok(PreActionDecision::Continue)
            }
            ActionKind::PressKey => {
                if let Some(ref key) = key_override {
                    if is_activation_key(key) {
                        let pre_js = build_press_key_precheck_js(
                            key,
                            &self.guard_token,
                            GUARD_DEFAULT_WINDOW_MS,
                        );
                        let pre_res = core.cdp()?.call(
                            "Runtime.evaluate",
                            json!({ "expression": pre_js, "returnByValue": true }),
                            Some(meta.session_id),
                            DEFAULT_CDP_TIMEOUT,
                        )?;
                        if let Some(guard_val) = pre_res.pointer("/result/value/guardBlocked") {
                            if let Some(intercept) =
                                parse_guard_intercept_value(guard_val, "pre_gate")
                            {
                                return Ok(PreActionDecision::ShortCircuit(ActionBlock::Guarded(
                                    intercept,
                                )));
                            }
                        }
                        self.armed_for_action = pre_res
                            .pointer("/result/value/armed")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                    }
                }
                Ok(PreActionDecision::Continue)
            }
            ActionKind::FormFill { .. } => {
                self.disarm_fence(core, meta.session_id);
                Ok(PreActionDecision::Continue)
            }
            ActionKind::Click { .. }
            | ActionKind::Type { .. }
            | ActionKind::Batch
            | ActionKind::Navigate
            | ActionKind::FileUpload
            | ActionKind::Handoff
            | ActionKind::ReadOnly => Ok(PreActionDecision::Continue),
        }
    }

    fn after_dispatch(
        &mut self,
        core: &mut BrowserCore,
        meta: &ActionMeta<'_>,
        blocked: &mut Option<ActionBlock>,
        _evidence: &mut ActionEvidence,
        page_reloaded: bool,
        should_settle: bool,
    ) {
        let was_armed = std::mem::take(&mut self.armed_for_action);
        if !self.enabled {
            return;
        }
        match meta.kind {
            ActionKind::Click { .. } => {
                if blocked.is_none() && !page_reloaded {
                    let wait_ms = if should_settle { 0 } else { 55 };
                    if let Some(intercept) = self.drain_fence(core, meta.session_id, wait_ms) {
                        *blocked = Some(ActionBlock::Guarded(intercept));
                    }
                }
            }
            ActionKind::PressKey => {
                if blocked.is_none() && was_armed && !page_reloaded {
                    let drain_wait = if should_settle { 0 } else { 55 };
                    if let Some(intercept) = self.drain_fence(core, meta.session_id, drain_wait) {
                        *blocked = Some(ActionBlock::Guarded(intercept));
                    }
                }
            }
            ActionKind::Evaluate { .. } | ActionKind::WebMcpCall => {
                if was_armed {
                    self.disarm_fence(core, meta.session_id);
                    if blocked.is_none() {
                        if let Some(intercept) = self.drain_fence(core, meta.session_id, 0) {
                            *blocked = Some(ActionBlock::Guarded(intercept));
                        }
                    }
                }
            }
            ActionKind::Type { .. }
            | ActionKind::FileUpload
            | ActionKind::FormFill { .. }
            | ActionKind::Batch
            | ActionKind::Navigate
            | ActionKind::Handoff
            | ActionKind::ReadOnly => {}
        }
    }

    fn on_teardown(&mut self, _core: &BrowserCore) {
        self.armed_for_action = false;
        self.pending_arm_window_ms = None;
        self.pending_press_key = None;
    }
}

/// Concrete flight-recorder & site-memory cross-cutting hook owning `TraceRecorder`
/// and session-scoped `paused_waits` backoff state.
pub struct TraceHook {
    pub(super) recorder: TraceRecorder,
    // Session-only backoff for a mismatched path preset, scoped to one exact URL.
    pub(super) paused_waits: HashMap<u64, Instant>,
    pending_args: Option<Value>,
    pending_snapshot: Option<PreToolTraceSnapshot>,
}

impl TraceHook {
    pub(super) fn new(sessfork_root: PathBuf, ring_steps: usize) -> Self {
        Self {
            recorder: TraceRecorder::with_capacity(sessfork_root, ring_steps),
            paused_waits: HashMap::new(),
            pending_args: None,
            pending_snapshot: None,
        }
    }

    pub(super) fn ring_capacity(&self) -> usize {
        self.recorder.ring_capacity()
    }

    pub(super) fn new_tab(&mut self) -> TraceTab {
        self.recorder.new_tab()
    }

    pub(super) fn prepare_tool_call(&mut self, args: &Value) {
        self.pending_args = Some(args.clone());
    }

    pub(super) fn take_pending_snapshot(&mut self) -> Option<PreToolTraceSnapshot> {
        self.pending_snapshot.take()
    }

    pub(super) fn restore_pending(&mut self, snap: PreToolTraceSnapshot, args: &Value) {
        self.pending_snapshot = Some(snap);
        self.pending_args = Some(args.clone());
    }

    pub(super) fn begin_snapshot(
        &self,
        core: &BrowserCore,
        tool_name: &str,
        args: &Value,
    ) -> PreToolTraceSnapshot {
        let (context_name, ephemeral, _) = core.current_context_trace_meta();
        let url_before = core
            .tabs
            .get(core.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        let session_id = core
            .tabs
            .get(core.current_tab)
            .map(|t| t.session_id.clone());
        let net_seq_before = session_id
            .as_deref()
            .and_then(|sid| core.cdp.as_ref().map(|c| c.last_network_seq(sid)))
            .unwrap_or(0);
        let anchor = core.extract_dual_anchor_before_call(tool_name, args);
        PreToolTraceSnapshot {
            context_name,
            ephemeral,
            url_before,
            anchor,
            session_id,
            net_seq_before,
        }
    }

    pub(super) fn finish_snapshot(
        &mut self,
        core: &BrowserCore,
        snap: PreToolTraceSnapshot,
        tool_name: &str,
        args: &Value,
        elapsed: Duration,
        outcome: &Result<String, String>,
    ) {
        let (active_ctx, active_ephem, _) = core.current_context_trace_meta();
        let tabs_action = if tool_name == "browser_tabs" {
            args.get("action").and_then(Value::as_str)
        } else {
            None
        };
        let switched_ctx = active_ctx != snap.context_name;
        let (rec_ctx, rec_ephem, url_before_for_rec, url_after) = if (tool_name == "browser_tabs"
            && outcome.is_ok()
            && !matches!(tabs_action, Some("close")))
            || (tool_name == "browser_navigate" && switched_ctx)
        {
            let before = if switched_ctx {
                String::new()
            } else {
                snap.url_before.clone()
            };
            let after = core
                .tabs
                .get(core.current_tab)
                .map(|t| t.url.clone())
                .unwrap_or_default();
            (active_ctx, active_ephem, before, after)
        } else {
            let after = if switched_ctx {
                String::new()
            } else {
                core.tabs
                    .get(core.current_tab)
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
        let cur_sid = core
            .tabs
            .get(core.current_tab)
            .map(|t| t.session_id.clone());
        let same_session =
            snap.session_id.is_none() || snap.session_id.as_deref() == cur_sid.as_deref();
        let sid_for_net = cur_sid.or(snap.session_id);
        if same_session {
            if let (Some(ref cdp), Some(ref sid)) = (&core.cdp, &sid_for_net) {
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
        let trace_tab = core.tabs.get(core.current_tab).map(|tab| tab.trace_tab);
        self.recorder.record_tab_step(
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
        let is_clean_ok = outcome
            .as_ref()
            .is_ok_and(|txt| BrowserManager::action_allows_learning(txt));
        let trusted_click_ok = is_click && trusted_flag && is_clean_ok;
        let untrusted_click_noop = is_click && !trusted_flag && is_noop_ok;
        let site_url = if !url_after.is_empty() && url_after != "about:blank" {
            &url_after
        } else {
            &url_before_for_rec
        };
        record_site_interaction_quirks(
            self.recorder.sessfork_root(),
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
                let _ = self.recorder.maybe_auto_promote_playbook(
                    &rec_ctx, site_url, rec_ephem, tab, None,
                );
            }
        }
    }
}

impl ActionHook for TraceHook {
    fn before_action(
        &mut self,
        core: &mut BrowserCore,
        meta: &ActionMeta<'_>,
    ) -> Result<PreActionDecision, String> {
        let args = self.pending_args.clone().unwrap_or_else(|| json!({}));
        let snap = self.begin_snapshot(core, meta.tool_name, &args);
        self.pending_snapshot = Some(snap);
        Ok(PreActionDecision::Continue)
    }

    fn after_receipt(
        &mut self,
        core: &mut BrowserCore,
        meta: &ActionMeta<'_>,
        elapsed: Duration,
        outcome: &Result<String, String>,
    ) {
        let args = self.pending_args.take().unwrap_or_else(|| json!({}));
        if let Some(snap) = self.pending_snapshot.take() {
            self.finish_snapshot(core, snap, meta.tool_name, &args, elapsed, outcome);
        }
    }

    fn on_teardown(&mut self, _core: &BrowserCore) {
        self.pending_args = None;
        self.pending_snapshot = None;
        self.paused_waits.clear();
        self.recorder.seal_all_streams();
        self.recorder.purge_ephemeral_rings();
    }
}

pub(super) fn action_kind_for_tool(tool_name: &str, args: &Value) -> ActionKind {
    match tool_name {
        "browser_navigate" | "browser_navigate_back" => ActionKind::Navigate,
        "browser_click" => ActionKind::Click {
            trusted: args
                .get("trusted")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        },
        "browser_type" => ActionKind::Type {
            submit: args.get("submit").and_then(Value::as_bool).unwrap_or(false),
        },
        "browser_press_key" => ActionKind::PressKey,
        "browser_file_upload" => ActionKind::FileUpload,
        "browser_fill_form" => ActionKind::FormFill {
            submit: args.get("submit").and_then(Value::as_bool).unwrap_or(false),
        },
        "browser_batch" => ActionKind::Batch,
        "browser_evaluate" => ActionKind::Evaluate {
            cross_origin: args
                .get("allowCrossOrigin")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        },
        "browser_webmcp_call" => ActionKind::WebMcpCall,
        "browser_handoff" => ActionKind::Handoff,
        _ => ActionKind::ReadOnly,
    }
}

impl BrowserManager {
    pub(super) fn drain_guard_fence(
        &self,
        sid: &str,
        wait_if_empty_ms: u64,
    ) -> Option<GuardIntercept> {
        self.guard.drain_fence(&self.core, sid, wait_if_empty_ms)
    }
}
