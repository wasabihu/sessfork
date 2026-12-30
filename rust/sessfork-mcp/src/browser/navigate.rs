use super::BrowserManager;
use super::config::{DEFAULT_CDP_TIMEOUT, DEFAULT_LOAD_TIMEOUT, DEFAULT_MAX_SNAPSHOT_CHARS};
use super::params::{NavigateCallOptions, NavigateExtractMode, NavigationWaitUntil};
use crate::markdown::{ReadStatus, truncate_chars};
use crate::network::redact_text;
use crate::primitives::origin_host;
use crate::profile::{LoadedProfile, load_named_profile};
use crate::trace::{load_site_memory, record_site_navigation, record_site_wait_success, sanitize_habit_path};
use serde_json::json;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::time::{Duration, Instant};

pub(super) fn navigation_error(message: &str) -> String {
    let lower = message.to_ascii_lowercase();
    let kind = if lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("timed_out")
    {
        "TIMEOUT"
    } else if lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| matches!(word, "tls" | "ssl"))
        || lower.contains("certificate")
        || lower.contains("err_cert_")
    {
        "TLS_ERROR"
    } else if lower.contains("dns") || lower.contains("name_not_resolved") {
        "DNS_ERROR"
    } else if lower.contains("net::err_")
        || lower.contains("network error")
        || lower.contains("connection refused")
    {
        "NETWORK_ERROR"
    } else {
        "NAVIGATION_ERROR"
    };
    format!("[{kind}] Navigation failed: {}", redact_text(message, 400))
}

pub(super) fn url_looks_like_auth_wall(url: &str) -> bool {
    let low = url.trim().to_ascii_lowercase();
    let host = origin_host(&low).unwrap_or_default();
    if crate::handoff::is_cdp_blocked_google_signin_host(&host)
        || matches!(host.as_str(), "login.microsoftonline.com" | "login.live.com")
    {
        return true;
    }
    let after_scheme = low
        .strip_prefix("https://")
        .or_else(|| low.strip_prefix("http://"))
        .unwrap_or(&low);
    let path_q = match after_scheme.find('/') {
        Some(idx) => &after_scheme[idx..],
        None => "/",
    };
    let path = path_q.split(['?', '#']).next().unwrap_or("/");
    [
        "/login", "/signin", "/sign-in", "/session", "/oauth", "/sso", "/auth",
    ]
    .iter()
    .any(|p| {
        path == *p
            || path.starts_with(&format!("{}/", p))
            || path.starts_with(&format!("{}.", p))
            || (*p != "/session" && path.ends_with(p))
    })
}

pub(super) fn auth_wall_redirect_hint(landed_url: &str) -> &'static str {
    if origin_host(landed_url)
        .is_some_and(|h| crate::handoff::is_cdp_blocked_google_signin_host(&h))
    {
        "redirected to Google Account sign-in (Google blocks CDP-attached browser_handoff windows; sign in via regular desktop Chrome and run `sessfork <domain>` instead)"
    } else {
        "redirected to login/auth page (run `sessfork <domain>` or `browser_handoff`)"
    }
}

impl BrowserManager {
    pub fn tool_navigate(
        &mut self,
        url: &str,
        include_snapshot: bool,
        max_chars: usize,
        compact: Option<bool>,
        scope_modal: Option<bool>,
        include_chrome: Option<bool>,
    ) -> Result<String, String> {
        let opts = NavigateCallOptions {
            include_snapshot,
            max_chars,
            compact,
            scope_modal,
            include_chrome,
            explicit_tab_id: self.core.scoped_tab_active,
            ..NavigateCallOptions::default()
        };
        self.tool_navigate_with_options(url, &opts)
    }

    pub(super) fn navigation_profile_tab(
        &mut self,
        profile: &LoadedProfile,
        new_tab: bool,
    ) -> Result<usize, String> {
        let ctx = format!("profile:{}", profile.config.name);
        if !new_tab {
            if let Some(idx) = self.core.tabs.iter().position(|tab| tab.context_name == ctx) {
                return Ok(idx);
            }
        }
        self.open_tab_in_context_with_profile(&ctx, Some(profile), true)
    }

    pub fn tool_navigate_with_options(
        &mut self,
        url: &str,
        nav_opts: &NavigateCallOptions,
    ) -> Result<String, String> {
        let trimmed = url.trim();
        let allowed_scheme = trimmed.starts_with("http://")
            || trimmed.starts_with("https://")
            || trimmed == "about:blank";
        if !allowed_scheme {
            return Err(format!(
                "Blocked URL '{}': only http://, https://, and about:blank are permitted",
                trimmed
            ));
        }
        if nav_opts.new_tab && nav_opts.explicit_tab_id {
            return Err("Parameters 'newTab' and 'tabId' cannot be combined".to_string());
        }
        let recovering_reaped_default = nav_opts.recovered_from_reaped_tab.is_some();
        // Do not respawn into default when the originating isolated tab went stale.
        if !nav_opts.explicit_tab_id
            && !recovering_reaped_default
            && self.core.isolated_tab_expired
        {
            return Err(
                "Isolated tab expired. Use browser_tabs to create or select a tab before navigating."
                    .to_string(),
            );
        }
        let had_live_tabs = self.core.cdp.as_ref().is_some_and(|c| !c.is_closed())
            && !self.core.tabs.is_empty();
        if !recovering_reaped_default
            && self
                .core
                .tabs
                .get(self.core.current_tab)
                .is_some_and(|t| t.context_name != "default")
        {
            self.require_tab_connection()?;
            self.core.last_activity = Some(Instant::now());
        } else {
            if recovering_reaped_default {
                self.ensure_started_allowing_expired()?;
            } else {
                self.ensure_started()?;
            }
            if recovering_reaped_default && had_live_tabs {
                self.open_tab_in_context("default")?;
            }
        }
        // Only the default context may opt into remembered profile routing.
        let (ctx_name_pre, ctx_ephemeral_pre, _) = self.current_context_trace_meta();
        let pre_mem = if !ctx_ephemeral_pre
            && nav_opts.use_site_hints
            && (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        {
            load_site_memory(self.trace.recorder.sessfork_root(), trimmed)
                .ok()
                .flatten()
        } else {
            None
        };
        let mut auto_routed_profile: Option<String> = None;
        if !nav_opts.explicit_tab_id
            && !recovering_reaped_default
            && ctx_name_pre == "default"
            && !ctx_ephemeral_pre
            && self.core.cfg.default_profile.is_none()
            && nav_opts.use_site_hints
            && (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        {
            if let Some(ref mem) = pre_mem {
                if mem.habits.auth_wall_on_default {
                    if let Some(ref pref_name) = mem.habits.preferred_profile {
                        if let Ok(loaded) = load_named_profile(&self.core.cfg.profiles_dir, pref_name) {
                            if loaded.config.launcher.is_none() && !loaded.config.ephemeral {
                                match self.navigation_profile_tab(&loaded, nav_opts.new_tab) {
                                    Ok(idx) => {
                                        self.core.current_tab = idx;
                                        auto_routed_profile = Some(loaded.config.name);
                                    }
                                    Err(err) if nav_opts.new_tab => return Err(err),
                                    Err(_) => {}
                                }
                            }
                        }
                    }
                }
            }
        }
        if nav_opts.new_tab && auto_routed_profile.is_none() {
            self.open_tab_in_context(&ctx_name_pre)?;
        }
        let reload_note = self.maybe_auto_reload_default_state();
        let target_route = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            Some(sanitize_habit_path(trimmed))
        } else {
            None
        };
        let effective_wait_until = if !nav_opts.wait_until_explicit
            && pre_mem
                .as_ref()
                .is_some_and(|m| m.prefers_dom_content_loaded(target_route.as_deref()))
        {
            NavigationWaitUntil::DomContentLoaded
        } else {
            nav_opts.wait_until
        };
        let has_caller_wait_cond = nav_opts
            .wait_for_text
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || nav_opts
                .wait_for_text_gone
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || nav_opts
                .wait_for_any_text
                .iter()
                .any(|s| !s.trim().is_empty());
        let preset_wait = if !has_caller_wait_cond && nav_opts.use_site_hints {
            pre_mem
                .as_ref()
                .and_then(|m| m.wait_for_route(target_route.as_deref()))
        } else {
            None
        };
        let wait_key = preset_wait
            .filter(|w| nav_opts.extract == NavigateExtractMode::Markdown && w.path.is_some())
            .filter(|w| !w.wait_for_any_text.is_empty() || !w.wait_for_text_gone.is_empty())
            .map(|w| {
                let mut hasher = DefaultHasher::new();
                (
                    &ctx_name_pre,
                    trimmed,
                    &w.wait_for_any_text,
                    &w.wait_for_text_gone,
                )
                    .hash(&mut hasher);
                hasher.finish()
            });
        let paused = wait_key.is_some_and(|key| {
            self.trace.paused_waits
                .get(&key)
                .is_some_and(|until| *until > Instant::now())
        });
        let preset_wait = preset_wait.filter(|_| !paused);
        let eff_wait_for_text = nav_opts.wait_for_text.clone();
        let eff_wait_for_text_gone = nav_opts
            .wait_for_text_gone
            .clone()
            .or_else(|| preset_wait.and_then(|w| w.wait_for_text_gone.first().cloned()));
        let eff_wait_for_any_text = if !nav_opts.wait_for_any_text.is_empty() {
            nav_opts.wait_for_any_text.clone()
        } else {
            preset_wait
                .map(|w| w.wait_for_any_text.clone())
                .unwrap_or_default()
        };

        let sid = self.current_session_id()?;
        let prev_url = self
            .core.tabs
            .get(self.core.current_tab)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        let prev_load_seq = self.cdp()?.current_load_seq(&sid);
        let prev_dom_seq = self.cdp()?.current_dom_seq(&sid);
        let nav_timeout = Duration::from_millis(nav_opts.timeout_ms.clamp(1_000, 30_000));
        let nav_deadline = Instant::now() + nav_timeout;
        self.clear_current_tab_fresh_meta();
        self.cdp()?.clear_cached_top_frame(&sid);
        self.prepare_tab_init_script_for_origin(self.core.current_tab, trimmed)?;

        let is_markdown = nav_opts.extract == NavigateExtractMode::Markdown;
        let net_before = if is_markdown {
            self.cdp()?.last_network_seq(&sid)
        } else {
            0
        };
        let mut subresource_timeout_note = false;
        let page_started = Instant::now();
        match self.cdp()?.call(
            "Page.navigate",
            json!({ "url": trimmed }),
            Some(&sid),
            nav_timeout,
        ) {
            Ok(nav_res) => {
                if let Some(err_text) = nav_res.get("errorText").and_then(|v| v.as_str()) {
                    if !err_text.is_empty() {
                        return Err(navigation_error(err_text));
                    }
                }
            }
            Err(err) => {
                let dom_advanced = effective_wait_until == NavigationWaitUntil::DomContentLoaded
                    && err.contains("timed out")
                    && self.cdp()?.current_dom_seq(&sid) > prev_dom_seq;
                let landed_valid_http = dom_advanced
                    && self.query_frame_tree(&sid).is_ok_and(|(top, _)| {
                        (top.url.starts_with("http://") || top.url.starts_with("https://"))
                            && top.url != prev_url
                    });
                if landed_valid_http {
                    subresource_timeout_note = true;
                } else {
                    return Err(navigation_error(&err));
                }
            }
        }

        if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
            tab.trace_tab.begin_visit();
        }

        // Share the navigation budget across Markdown readiness phases. Leave
        // the independent form / snapshot wait timeouts unchanged.
        let cap_wait = |duration: Duration| {
            if is_markdown {
                duration.min(nav_deadline.saturating_duration_since(Instant::now()))
            } else {
                duration
            }
        };
        // Independent reads already have a page deadline. A streamed document
        // may still be arriving after the interactive load wait has expired.
        let isolated_read = is_markdown && std::env::var_os("SESSFORK_READ_TIMING").is_some();
        let load_wait =
            if isolated_read && effective_wait_until == NavigationWaitUntil::DomContentLoaded {
                // Leave time to classify a response (including a slow HTTP
                // error) and send it before the reader closes its pipe.
                cap_wait(nav_timeout).saturating_sub(Duration::from_millis(250))
            } else {
                cap_wait(nav_timeout.min(DEFAULT_LOAD_TIMEOUT))
            };
        let mut event_seen = true;
        if !subresource_timeout_note {
            match effective_wait_until {
                NavigationWaitUntil::DomContentLoaded => {
                    event_seen = self
                        .cdp()?
                        .wait_for_dom_advance(&sid, prev_dom_seq, load_wait);
                }
                NavigationWaitUntil::Load => {
                    let loaded = self
                        .cdp()?
                        .wait_for_load_advance(&sid, prev_load_seq, load_wait);
                    if !loaded && self.cdp()?.current_dom_seq(&sid) > prev_dom_seq {
                        subresource_timeout_note = true;
                    }
                    event_seen = loaded || subresource_timeout_note;
                }
            }
        }
        self.reconcile_tab_landed_origin(self.core.current_tab);
        let nav_load_elapsed = page_started.elapsed();

        let has_wait_cond = eff_wait_for_text
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || eff_wait_for_text_gone
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || eff_wait_for_any_text.iter().any(|s| !s.trim().is_empty());
        let mut wait_succeeded = false;
        let wait_started = Instant::now();
        let wait_note = if paused {
            Some("Site preset paused for this URL after a previous miss. Checking the page directly.".to_string())
        } else if has_wait_cond {
            let safe_wt = if nav_opts.wait_timeout_secs.is_finite() {
                let base = nav_opts.wait_timeout_secs.clamp(0.5, 25.0);
                if has_caller_wait_cond {
                    base
                } else {
                    base.min(8.0)
                }
            } else {
                8.0
            };
            let w_dur = cap_wait(Duration::from_secs_f64(safe_wt));
            match self.poll_wait_condition(
                &sid,
                eff_wait_for_text.as_deref(),
                eff_wait_for_text_gone.as_deref(),
                &eff_wait_for_any_text,
                w_dur,
                !has_caller_wait_cond,
            ) {
                Ok(msg) => {
                    wait_succeeded = true;
                    Some(msg)
                }
                Err(msg) if !has_caller_wait_cond => {
                    Some(format!("WARN: site preset not met ({msg})"))
                }
                Err(msg) => Some(format!("WARN: {msg}")),
            }
        } else {
            None
        };
        let wait_elapsed = if has_wait_cond && !paused {
            wait_started.elapsed()
        } else {
            Duration::ZERO
        };

        if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
            tab.clear_snapshot_state();
            tab.staged_uploads.clear();
            tab.last_hinted_host = None;
            tab.pending_combobox_mismatch = None;
        }
        // Skip readyState=='complete' 2.5s settle when caller or preset opted into DomContentLoaded.
        let settle = !has_wait_cond
            && !is_markdown
            && effective_wait_until == NavigationWaitUntil::Load
            && !subresource_timeout_note;
        let has_extract = nav_opts.extract != NavigateExtractMode::None;
        let snap_budget = if has_extract && nav_opts.include_snapshot {
            (nav_opts.max_chars / 2).max(512)
        } else {
            nav_opts.max_chars
        };
        let extract_budget = if has_extract && nav_opts.include_snapshot {
            nav_opts.max_chars.saturating_sub(snap_budget).max(512)
        } else {
            nav_opts.max_chars
        };
        // Settle the requested content first so a returned snapshot is not the old shell.
        let condition_met = event_seen && (!has_wait_cond || wait_succeeded);
        let extract_started = Instant::now();
        let markdown = is_markdown.then(|| {
            self.read_markdown(
                None,
                extract_budget,
                None,
                Some((nav_deadline, net_before)),
                condition_met,
                None,
            )
        });
        let extract_elapsed = extract_started.elapsed();
        if let Some(key) = wait_key {
            // Never weaken an explicit caller wait, and never treat an HTTP
            // failure, an empty response or a redirect as evidence of a stale preset.
            if !paused
                && event_seen
                && !wait_succeeded
                && self
                    .core.tabs
                    .get(self.core.current_tab)
                    .is_some_and(|t| t.url == trimmed)
                && matches!(&markdown, Some(Ok((ReadStatus::Partial, _))))
            {
                self.trace.paused_waits.retain(|_, until| *until > Instant::now());
                if self.trace.paused_waits.len() < 64 {
                    self.trace.paused_waits
                        .insert(key, Instant::now() + Duration::from_secs(300));
                }
            }
        }
        let learn = condition_met
            && markdown
                .as_ref()
                .is_none_or(|r| r.as_ref().is_ok_and(|(status, _)| status.usable()));
        let opts = self.resolve_snapshot_options_with_chrome(
            nav_opts.compact,
            nav_opts.scope_modal,
            nav_opts.include_chrome,
        );
        let mut out = self.format_page_response(
            nav_opts.include_snapshot,
            snap_budget,
            settle,
            opts,
            false,
            true,
        )?;

        let mut extra_headers = String::new();
        if let Some(tid) = self
            .core.tabs
            .get(self.core.current_tab)
            .map(|t| t.target_id.as_str())
            .filter(|s| !s.is_empty())
        {
            extra_headers.push_str(&format!("- Tab ID: {}\n", tid));
        }
        if isolated_read {
            extra_headers.push_str(&format!(
                "- Read timing ms: {} {}\n",
                extract_started.duration_since(page_started).as_millis(),
                extract_elapsed.as_millis()
            ));
        }
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            let landed_url = self
                .core.tabs
                .get(self.core.current_tab)
                .map(|t| t.url.clone())
                .unwrap_or_else(|| trimmed.to_string());
            let cookie_cnt = self.count_default_cookies_for_url(&landed_url);
            let req_is_auth = url_looks_like_auth_wall(trimmed);
            let landed_is_auth = url_looks_like_auth_wall(&landed_url);
            let mut hint_parts = Vec::new();
            if let Some(note) = reload_note {
                hint_parts.push(note);
            }
            hint_parts.push(format!("{} cookie(s) for host", cookie_cnt));
            if let Some(ref prof_name) = auto_routed_profile {
                hint_parts.push(format!(
                    "auto-routed to profile '{}' (site memory)",
                    prof_name
                ));
            }
            if !req_is_auth && landed_is_auth {
                hint_parts.push(auth_wall_redirect_hint(&landed_url).to_string());
            }
            if subresource_timeout_note {
                hint_parts.push("DOMContentLoaded ready (slow subresources skipped)".to_string());
            } else if effective_wait_until == NavigationWaitUntil::DomContentLoaded
                && !nav_opts.wait_until_explicit
            {
                hint_parts.push("site waitUntil=domcontentloaded preset applied".to_string());
            }
            extra_headers.push_str(&format!("- Auth Hint: {}\n", hint_parts.join("; ")));
            let (_ctx_name, ctx_ephemeral, ctx_profile) = self.current_context_trace_meta();
            if learn || (!req_is_auth && landed_is_auth) {
                record_site_navigation(
                    self.trace.recorder.sessfork_root(),
                    &landed_url,
                    ctx_ephemeral,
                    ctx_profile.as_deref(),
                    learn
                        && (subresource_timeout_note
                            || effective_wait_until == NavigationWaitUntil::DomContentLoaded),
                    !req_is_auth && landed_is_auth,
                );
            }
            if learn && has_caller_wait_cond && wait_succeeded {
                let wu_str = if effective_wait_until == NavigationWaitUntil::DomContentLoaded {
                    Some("domcontentloaded")
                } else {
                    None
                };
                record_site_wait_success(
                    self.trace.recorder.sessfork_root(),
                    &landed_url,
                    ctx_ephemeral,
                    wu_str,
                    nav_opts.wait_for_text.as_deref(),
                    nav_opts.wait_for_text_gone.as_deref(),
                    &nav_opts.wait_for_any_text,
                );
            }
            let layout_hint = self.detect_zero_layout_virtual_list_hint(nav_opts.use_site_hints);
            if nav_opts.use_site_hints {
                if let Some(site_hint_line) = self.maybe_site_hint_for_current_tab(true) {
                    extra_headers.push_str(&site_hint_line);
                    extra_headers.push('\n');
                }
            }
            if let Some(lh) = layout_hint {
                extra_headers.push_str(&lh);
            }
        }
        if let Some(ref old_tid) = nav_opts.recovered_from_reaped_tab {
            extra_headers.push_str(&format!(
                "- Tab Note: previous tabId '{}' expired after idle timeout; navigated in new tab\n",
                old_tid
            ));
        }
        if !event_seen {
            extra_headers.push_str("- Wait Hint: WARN: navigation event deadline reached\n");
        }
        if let Some(wn) = wait_note {
            extra_headers.push_str(&format!("- Wait Hint: {}\n", wn));
        }
        let total_nav_elapsed = page_started.elapsed();
        if total_nav_elapsed >= Duration::from_secs(5) {
            extra_headers.push_str(&format!(
                "- Nav Timing: total={:.1}s (nav={:.1}s, wait={:.1}s)\n",
                total_nav_elapsed.as_secs_f64(),
                nav_load_elapsed.as_secs_f64(),
                wait_elapsed.as_secs_f64()
            ));
        }
        if !extra_headers.is_empty() {
            if let Some(pos) = out.find("\n\n") {
                out.insert_str(pos + 1, &extra_headers);
            } else {
                out.push_str(&extra_headers);
            }
        }

        match nav_opts.extract {
            NavigateExtractMode::None => {}
            NavigateExtractMode::Markdown => {
                Self::strip_compact_static_text_note(&mut out);
                out.push('\n');
                match markdown.expect("Markdown extraction requested") {
                    Ok((_, section)) => out.push_str(&section),
                    Err(e) => out.push_str(&format!(
                        "- Read Status: ERROR\n- Extract Hint: WARN ({e})\n"
                    )),
                }
            }
            NavigateExtractMode::Forms => match self.tool_inspect_forms(None) {
                Ok(forms_resp) => {
                    out.push('\n');
                    out.push_str(&truncate_chars(&forms_resp, extract_budget));
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                }
                Err(e) => out.push_str(&format!("\n- Extract Hint: WARN ({})\n", e)),
            },
            NavigateExtractMode::Table => {
                match self.tool_extract_table(None, 0, None, 30, extract_budget) {
                    Ok(tbl_resp) => {
                        out.push('\n');
                        out.push_str(&tbl_resp);
                    }
                    Err(e) => out.push_str(&format!("\n- Extract Hint: WARN ({})\n", e)),
                }
            }
        }
        Ok(out)
    }

    pub fn tool_navigate_back(&mut self) -> Result<String, String> {
        self.ensure_started()?;
        let sid = self.current_session_id()?;
        let hist = self.cdp()?.call(
            "Page.getNavigationHistory",
            json!({}),
            Some(&sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        let cur = hist
            .get("currentIndex")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let mut navigated = false;
        if cur > 0 {
            if let Some(entry_id) = hist
                .pointer(&format!("/entries/{}/id", cur - 1))
                .and_then(|v| v.as_i64())
            {
                if let Some(target_hist_url) = hist
                    .pointer(&format!("/entries/{}/url", cur - 1))
                    .and_then(|v| v.as_str())
                {
                    let _ =
                        self.prepare_tab_init_script_for_origin(self.core.current_tab, target_hist_url);
                }
                let prev_seq = self.cdp()?.current_load_seq(&sid);
                self.clear_current_tab_fresh_meta();
                self.cdp()?.clear_cached_top_frame(&sid);
                let _ = self.cdp()?.call(
                    "Page.navigateToHistoryEntry",
                    json!({ "entryId": entry_id }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                );
                let _ = self
                    .cdp()?
                    .wait_for_load_advance(&sid, prev_seq, DEFAULT_LOAD_TIMEOUT);
                self.reconcile_tab_landed_origin(self.core.current_tab);
                navigated = true;
            }
        }
        if navigated {
            if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
                tab.clear_snapshot_state();
                tab.staged_uploads.clear();
            }
        }
        let opts = self.resolve_snapshot_options(None, None);
        let mut out = self.format_page_response(
            true,
            DEFAULT_MAX_SNAPSHOT_CHARS,
            navigated,
            opts,
            false,
            navigated,
        )?;
        if navigated {
            if let Some(hint) = self.maybe_site_hint_for_current_tab(false) {
                let line = format!("{}\n", hint);
                if let Some(pos) = out.find("\n\n") {
                    out.insert_str(pos + 1, &line);
                } else {
                    out.push_str(&line);
                }
            }
        }
        Ok(out)
    }
}
