use super::config::{DEFAULT_CDP_TIMEOUT, DEFAULT_MAX_SNAPSHOT_CHARS, EVAL_ISOLATED_WORLD_NAME};
use super::frames::{
    authorize_frame_evaluate, build_guarded_frame_eval_expression, sanitize_frame_url_for_display,
    validate_expected_origin,
};
use super::hooks::{ActionHook, ActionKind, ActionMeta};
use super::state::ActionEvidence;
use super::BrowserManager;
use crate::guard::{format_guard_receipt, ActionBlock};
use crate::markdown::truncate_chars;
use crate::storage::normalize_origin;
use crate::webmcp::FrameOriginInfo;
use serde_json::{json, Value};

impl BrowserManager {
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
        self.clear_current_tab_fresh_meta();
        self.mark_current_tab_action_dispatched();
        let sid = self.current_session_id()?;
        let trimmed = script.trim();
        let expr = format!(
            "(() => {{ const __r = ({}); return typeof __r === 'function' ? __r() : __r; }})()",
            trimmed
        );

        let before_url = self
            .core
            .tabs
            .get(self.core.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        let action_meta = ActionMeta {
            tool_name: "browser_evaluate",
            action_label: "browser_evaluate",
            kind: ActionKind::Evaluate {
                cross_origin: allow_cross_origin,
            },
            session_id: &sid,
            before_url: &before_url,
            prev_net_seq: 0,
            prev_load_seqs: (0, 0),
        };
        self.guard.set_arm_window_ms(15_000);
        let _ = self.guard.before_action(&mut self.core, &action_meta)?;
        let ev_res = if let Some(fid) = target_frame_id {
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
                if self.core.cfg.guard_destructive {
                    Self::eval_in_guarded_isolated_world_on_cdp(
                        self.cdp()?,
                        &sid,
                        &target.frame_id,
                        &top_expr,
                        DEFAULT_CDP_TIMEOUT,
                    )
                } else {
                    self.cdp()?.call(
                        "Runtime.evaluate",
                        json!({
                            "expression": top_expr,
                            "awaitPromise": true,
                            "returnByValue": true,
                        }),
                        Some(&sid),
                        DEFAULT_CDP_TIMEOUT,
                    )
                }
            } else {
                // Fail-closed: NEVER fall back to top-document Runtime.evaluate if creating
                // an isolated world in the requested child frame fails.
                // Defense-in-depth: enforce BOTH non-opaque origin and exact target origin
                // inside the isolated world right before execution to defeat mid-navigation TOCTOU.
                let expected_target = normalize_origin(&target.origin);
                let guarded_expr = build_guarded_frame_eval_expression(&expr, &expected_target)?;
                if self.core.cfg.guard_destructive {
                    Self::eval_in_guarded_isolated_world_on_cdp(
                        self.cdp()?,
                        &sid,
                        &target.frame_id,
                        &guarded_expr,
                        DEFAULT_CDP_TIMEOUT,
                    )
                } else {
                    Self::eval_in_isolated_world_named_on_cdp(
                        self.cdp()?,
                        &sid,
                        &target.frame_id,
                        EVAL_ISOLATED_WORLD_NAME,
                        &guarded_expr,
                        true,
                        DEFAULT_CDP_TIMEOUT,
                    )
                }
            }
        } else {
            let root_expr = if let Some(ref exp) = validated_expected {
                build_guarded_frame_eval_expression(&expr, exp)?
            } else {
                expr
            };
            if self.core.cfg.guard_destructive {
                let (top_frame, _) = self.query_frame_tree(&sid)?;
                Self::eval_in_guarded_isolated_world_on_cdp(
                    self.cdp()?,
                    &sid,
                    &top_frame.frame_id,
                    &root_expr,
                    DEFAULT_CDP_TIMEOUT,
                )
            } else {
                self.cdp()?.call(
                    "Runtime.evaluate",
                    json!({
                        "expression": root_expr,
                        "awaitPromise": true,
                        "returnByValue": true,
                    }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                )
            }
        };
        let mut blocked: Option<ActionBlock> = None;
        let mut evidence = ActionEvidence::default();
        self.guard.after_dispatch(
            &mut self.core,
            &action_meta,
            &mut blocked,
            &mut evidence,
            false,
            false,
        );
        if let Some(ActionBlock::Guarded(intercept)) = blocked {
            return Err(format_guard_receipt(
                "browser_evaluate",
                &intercept,
                self.core.cfg.handoff_enabled,
            ));
        }
        let ev = ev_res?;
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
}
