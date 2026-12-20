use super::hooks::{action_kind_for_tool, ActionHook, ActionMeta};
use super::state::PreToolTraceSnapshot;
use super::BrowserManager;
use crate::trace::{
    clear_site_memory, delete_site_playbook, format_site_hint_line_for_url, load_site_memory,
    update_site_memory, upsert_site_playbook, validate_site_host, KnownCaptcha, SiteWaitPreset,
    TraceAction,
};
use serde_json::Value;
use std::time::Duration;

impl BrowserManager {
    pub(super) fn maybe_site_hint_for_current_tab(&mut self, force: bool) -> Option<String> {
        let (_, ctx_ephemeral, _) = self.current_context_trace_meta();
        if ctx_ephemeral {
            return None;
        }
        let url = self
            .core.tabs
            .get(self.core.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return None;
        }
        let host = validate_site_host(&url).ok()?;
        if !force
            && self
                .core.tabs
                .get(self.core.current_tab)
                .and_then(|t| t.last_hinted_host.as_deref())
                == Some(host.as_str())
        {
            return None;
        }
        let mem = load_site_memory(self.trace.recorder.sessfork_root(), &host)
            .ok()
            .flatten()?;
        let line = format_site_hint_line_for_url(&mem, Some(&url))?;
        if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
            tab.last_hinted_host = Some(host);
        }
        Some(line)
    }

    pub(super) fn resolve_context_ephemeral_and_profile(
        &self,
        context_name: &str,
    ) -> (bool, Option<String>) {
        self.core.resolve_context_ephemeral_and_profile(context_name)
    }

    pub(super) fn current_context_trace_meta(&self) -> (String, bool, Option<String>) {
        self.core.current_context_trace_meta()
    }

    pub(crate) fn begin_tool_trace(
        &mut self,
        tool_name: &str,
        args: &Value,
    ) -> PreToolTraceSnapshot {
        let before_url = self
            .core
            .tabs
            .get(self.core.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        let session_id = self
            .core
            .tabs
            .get(self.core.current_tab)
            .map(|t| t.session_id.clone())
            .unwrap_or_default();
        let prev_net_seq = if session_id.is_empty() {
            0
        } else {
            self.core
                .cdp
                .as_ref()
                .map(|c| c.last_network_seq(&session_id))
                .unwrap_or(0)
        };
        let meta = ActionMeta {
            tool_name,
            action_label: tool_name,
            kind: action_kind_for_tool(tool_name, args),
            session_id: &session_id,
            before_url: &before_url,
            prev_net_seq,
            prev_load_seqs: (0, 0),
        };
        self.trace.prepare_tool_call(args);
        let _ = self.trace.before_action(&mut self.core, &meta);
        self.trace
            .take_pending_snapshot()
            .unwrap_or_else(|| self.trace.begin_snapshot(&self.core, tool_name, args))
    }

    pub(crate) fn finish_tool_trace(
        &mut self,
        snap: PreToolTraceSnapshot,
        tool_name: &str,
        args: &Value,
        elapsed: Duration,
        outcome: &Result<String, String>,
    ) {
        let before_url = snap.url_before.clone();
        let session_id = snap.session_id.clone().unwrap_or_default();
        let prev_net_seq = snap.net_seq_before;
        let meta = ActionMeta {
            tool_name,
            action_label: tool_name,
            kind: action_kind_for_tool(tool_name, args),
            session_id: &session_id,
            before_url: &before_url,
            prev_net_seq,
            prev_load_seqs: (0, 0),
        };
        self.trace.restore_pending(snap, args);
        self.trace
            .after_receipt(&mut self.core, &meta, elapsed, outcome);
    }

    pub fn tool_trace_with_args(
        &mut self,
        action: TraceAction,
        last: usize,
        args: &Value,
    ) -> Result<String, String> {
        let (ctx_name, ephemeral, _) = self.current_context_trace_meta();
        let cur_url = self
            .core.tabs
            .get(self.core.current_tab)
            .map(|t| t.url.clone())
            .filter(|u| !u.is_empty());
        match action {
            TraceAction::Summary => Ok(self.trace.recorder.format_summary(
                &ctx_name,
                ephemeral,
                last,
                cur_url.as_deref(),
            )),
            TraceAction::Save => self.trace.recorder.save_ring_to_disk(&ctx_name, ephemeral),
            TraceAction::Start => self.trace.recorder.start_stream(&ctx_name, ephemeral),
            TraceAction::Stop => Ok(self.trace.recorder.stop_stream(&ctx_name)),
            TraceAction::Clear => Ok(self.trace.recorder.clear_context(&ctx_name)),
            TraceAction::PromotePlaybook => {
                let target_url = args
                    .get("host")
                    .and_then(Value::as_str)
                    .map(|h| format!("https://{}/", h.trim()))
                    .or(cur_url)
                    .ok_or_else(|| {
                        "promote_playbook requires an active http(s) tab or 'host'".to_string()
                    })?;
                let pb_id = args
                    .get("playbookId")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "promote_playbook requires 'playbookId'".to_string())?;
                let pb_name = args
                    .get("playbookName")
                    .and_then(Value::as_str)
                    .unwrap_or(pb_id);
                let pb = self.trace.recorder.promote_playbook_from_ring(
                    &ctx_name,
                    self.core.tabs.get(self.core.current_tab).ok_or("No active tab open")?.trace_tab,
                    &target_url,
                    ephemeral,
                    pb_id,
                    pb_name,
                    last,
                )?;
                let n_steps = pb.steps.len();
                let params = pb.params.clone();
                let saved = upsert_site_playbook(
                    self.trace.recorder.sessfork_root(),
                    &target_url,
                    ephemeral,
                    pb,
                )?;
                Ok(format!(
                    "Promoted playbook '{}' for host '{}' ({} steps, params={:?}; {} total playbooks)",
                    pb_id,
                    saved.host,
                    n_steps,
                    params,
                    saved.playbooks.len()
                ))
            }
            TraceAction::SetSiteHint => {
                if ephemeral {
                    return Err("Refused set_site_hint in ephemeral (zero-disk) mode".to_string());
                }
                let target_host = args
                    .get("host")
                    .and_then(Value::as_str)
                    .map(validate_site_host)
                    .transpose()?
                    .or_else(|| cur_url.as_deref().and_then(|u| validate_site_host(u).ok()))
                    .ok_or_else(|| {
                        "set_site_hint requires an active http(s) tab or 'host'".to_string()
                    })?;

                let mut parsed_wait: Option<SiteWaitPreset> = None;
                if let Some(w_obj) = args.get("wait").and_then(Value::as_object) {
                    let wu = w_obj
                        .get("waitUntil")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_ascii_lowercase());
                    if let Some(ref wu_s) = wu {
                        if wu_s != "load" && wu_s != "domcontentloaded" {
                            return Err(format!(
                                "Unsupported wait.waitUntil '{}': expected 'load' or 'domcontentloaded'",
                                wu_s
                            ));
                        }
                    }
                    let any_text: Vec<String> = w_obj
                        .get("waitForAnyText")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(ToString::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let text_gone: Vec<String> = w_obj
                        .get("waitForTextGone")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(ToString::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let mut wp = SiteWaitPreset {
                        path: w_obj
                            .get("path")
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                        wait_until: wu,
                        wait_for_any_text: any_text,
                        wait_for_text_gone: text_gone,
                    };
                    wp.sanitize_in_place();
                    parsed_wait = Some(wp);
                }

                let parsed_captcha = match args.get("knownCaptcha").and_then(Value::as_str) {
                    Some(raw) => Some(KnownCaptcha::parse(raw).ok_or_else(|| {
                        format!(
                            "Unsupported knownCaptcha '{}': expected none, recaptcha, hcaptcha, or turnstile",
                            raw
                        )
                    })?),
                    None => None,
                };

                let mut parsed_aliases: Vec<(String, String)> = Vec::new();
                if let Some(alias_obj) = args.get("comboboxAliases").and_then(Value::as_object) {
                    for (k, v) in alias_obj {
                        let vs = v
                            .as_str()
                            .ok_or_else(|| "comboboxAliases values must be strings".to_string())?;
                        parsed_aliases.push(crate::trace::validate_combobox_alias(k, vs)?);
                    }
                }

                let updated = update_site_memory(
                    self.trace.recorder.sessfork_root(),
                    &target_host,
                    ephemeral,
                    |mem| {
                        if let Some(ref wp) = parsed_wait {
                            mem.upsert_wait_preset(wp.clone());
                        }
                        if let Some(cap) = parsed_captcha {
                            mem.known_captcha = cap;
                        }
                        for (k, v) in &parsed_aliases {
                            if mem.combobox_aliases.len() < 24
                                || mem.combobox_aliases.contains_key(k)
                            {
                                mem.combobox_aliases.insert(k.clone(), v.clone());
                            }
                        }
                        mem.sanitize_in_place();
                    },
                )?
                .ok_or_else(|| "Failed to update site memory".to_string())?;
                Ok(format!(
                    "Updated site hint for '{}': {}",
                    updated.host,
                    format_site_hint_line_for_url(&updated, cur_url.as_deref())
                        .unwrap_or_else(|| "(empty)".to_string())
                ))
            }
            TraceAction::DeletePlaybook => {
                let target_host = args
                    .get("host")
                    .and_then(Value::as_str)
                    .map(validate_site_host)
                    .transpose()?
                    .or_else(|| cur_url.as_deref().and_then(|u| validate_site_host(u).ok()))
                    .ok_or_else(|| {
                        "delete_playbook requires an active http(s) tab or 'host'".to_string()
                    })?;
                let pb_id = args
                    .get("playbookId")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "delete_playbook requires 'playbookId'".to_string())?;
                let removed = delete_site_playbook(
                    self.trace.recorder.sessfork_root(),
                    &target_host,
                    ephemeral,
                    pb_id,
                )?;
                Ok(if removed {
                    format!("Deleted playbook '{}' for host '{}'.", pb_id, target_host)
                } else {
                    format!("Playbook '{}' not found for host '{}'.", pb_id, target_host)
                })
            }
            TraceAction::ClearSiteHint => {
                let target_host = args
                    .get("host")
                    .and_then(Value::as_str)
                    .map(validate_site_host)
                    .transpose()?
                    .or_else(|| cur_url.as_deref().and_then(|u| validate_site_host(u).ok()))
                    .ok_or_else(|| {
                        "clear_site_hint requires an active http(s) tab or 'host'".to_string()
                    })?;
                let removed = clear_site_memory(
                    self.trace.recorder.sessfork_root(),
                    &target_host,
                    ephemeral,
                )?;
                Ok(if removed {
                    format!("Cleared site memory for host '{}'.", target_host)
                } else {
                    format!("No site memory file existed for host '{}'.", target_host)
                })
            }
        }
    }
}
