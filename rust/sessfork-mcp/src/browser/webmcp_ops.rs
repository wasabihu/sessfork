use super::config::DEFAULT_CDP_TIMEOUT;
use super::hooks::{ActionHook, ActionKind, ActionMeta};
use super::state::ActionEvidence;
use super::BrowserManager;
use crate::cdp::{WebMcpInvokeWait, WebMcpResponseWait};
use crate::guard::{format_guard_receipt, sanitize_guard_text, ActionBlock, GuardIntercept};
use crate::webmcp::{format_invocation_outcome, format_tool_catalog, select_tool};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

impl BrowserManager {
    pub(super) fn ensure_webmcp_supported(&self) -> Result<(), String> {
        if let Some(err) = self
            .core.tabs
            .get(self.core.current_tab)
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
        if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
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

    pub(super) fn confirm_declarative_webmcp_form(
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

    pub(super) fn cancel_webmcp_best_effort(&self, sid: &str, invocation_id: &str) {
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

        if self.core.cfg.guard_destructive {
            let is_read_only = !tool.is_declarative_form()
                && tool.raw_annotations.as_ref().is_some_and(|a| {
                    a.get("readOnlyHint").and_then(Value::as_bool) == Some(true)
                        || a.get("readOnly").and_then(Value::as_bool) == Some(true)
                });
            if tool.requires_manual_confirmation() || !is_read_only {
                let intercept = GuardIntercept {
                    layer: "pre_gate",
                    kind: if tool.is_declarative_form() {
                        "submit".to_string()
                    } else {
                        "destructive".to_string()
                    },
                    target_summary: sanitize_guard_text(&tool.name, 80),
                    signal: "webmcp_non_readonly".to_string(),
                    dirty_controls: 0,
                };
                return Ok(format!(
                    "### Receipt\n{}\n",
                    format_guard_receipt(
                        &format!("browser_webmcp_call({})", tool.name),
                        &intercept,
                        self.core.cfg.handoff_enabled,
                    )
                ));
            }
        }

        if tool.requires_manual_confirmation() && !confirm {
            return Err(format!(
                "WebMCP tool '{}' is a declarative form without autosubmit and requires explicit confirmation. Review the arguments and re-call browser_webmcp_call with confirm=true.",
                tool.name
            ));
        }

        let action_label = format!("browser_webmcp_call({})", tool.name);
        let action_meta = ActionMeta {
            tool_name: "browser_webmcp_call",
            action_label: &action_label,
            kind: ActionKind::WebMcpCall,
            session_id: &sid,
            before_url: &top_frame.url,
            prev_net_seq: 0,
            prev_load_seqs: (0, 0),
        };
        self.guard.set_arm_window_ms(timeout_ms.clamp(300, 30_000));
        let _ = self.guard.before_action(&mut self.core, &action_meta)?;

        self.clear_current_tab_fresh_meta();
        self.mark_current_tab_action_dispatched();
        let nav_gen = self.cdp()?.current_webmcp_nav_gen(&sid);
        let invoke_outcome: Result<String, String> = (|| {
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
                            return Err("CDP pipe closed while waiting for WebMCP form activation"
                                .to_string());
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
        })();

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
            return Ok(format!(
                "### Receipt\n{}\n",
                format_guard_receipt(&action_label, &intercept, self.core.cfg.handoff_enabled)
            ));
        }
        invoke_outcome
    }
}
