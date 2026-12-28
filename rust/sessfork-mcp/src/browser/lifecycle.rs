use super::BrowserManager;
use super::config::{BrowserConfig, DEFAULT_CDP_TIMEOUT, DEFAULT_LOAD_TIMEOUT};
use super::handoff_ops::HandoffController;
use super::hooks::{ActionHook, GuardHook, TraceHook};
use super::state::{BrowserCore, ContextEnv, ContextState, TabAxState, TabState};
use crate::cdp::{CdpPipeClient, DiscoveredPageTarget};
use crate::downloads::ensure_downloads_incoming_dir;
use crate::launcher::launch_profile_session;
use crate::network::{MAX_NETWORK_BODY_BYTES, MAX_NETWORK_TOTAL_BUFFER_BYTES};
use crate::profile::{load_named_profile, EmulationMode, LoadedProfile};
use crate::proxy::{extract_country_from_preflight_body, ProxySpec, DEFAULT_PROXY_PROBE_TIMEOUT};
use crate::storage::{load_storage_state_file, OriginScriptIndex};
use crate::trace::resolve_sessfork_root;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::time::{Duration, Instant};

impl BrowserManager {
    #[cfg(test)]
    pub fn new(cfg: BrowserConfig) -> Self {
        Self::new_with_default_profile(cfg, None)
    }

    pub fn new_with_default_profile(
        cfg: BrowserConfig,
        preloaded_default: Option<LoadedProfile>,
    ) -> Self {
        let sessfork_root = resolve_sessfork_root(&cfg.profiles_dir, &cfg.output_dir);
        let active_default_storage_state = cfg.initial_storage_state.clone();
        let trace_ring_steps = cfg.trace_ring_steps;
        let resolved_preloaded = preloaded_default.or_else(|| {
            cfg.default_profile
                .as_deref()
                .and_then(|name| load_named_profile(&cfg.profiles_dir, name).ok())
        });
        let default_profile_has_launcher = resolved_preloaded
            .as_ref()
            .is_some_and(|p| p.config.launcher.is_some());
        let default_profile_ephemeral = match (&cfg.default_profile, &resolved_preloaded) {
            (None, _) => false,
            (Some(_), Some(p)) => p.config.ephemeral,
            (Some(_), None) => true,
        };
        let guard_destructive = cfg.guard_destructive;
        Self {
            core: BrowserCore {
                cfg,
                cdp: None,
                active_launched: None,
                default_profile_has_launcher,
                default_profile_ephemeral,
                preloaded_default_profile: resolved_preloaded,
                contexts: HashMap::new(),
                tabs: Vec::new(),
                current_tab: 0,
                scoped_tab_active: false,
                isolated_tab_expired: false,
                reaped_default_tab_ids: HashSet::new(),
                active_default_storage_state,
                default_state_fingerprint: None,
                default_state_host_cookies: HashMap::new(),
                last_activity: None,
            },
            guard: GuardHook::new(guard_destructive),
            trace: TraceHook::new(sessfork_root, trace_ring_steps),
            handoff: HandoffController::new(),
        }
    }

    pub(super) fn default_profile_uses_launcher(&self) -> bool {
        self.core.active_launched.is_some() || self.core.default_profile_has_launcher
    }

    pub fn trace_ring_capacity(&self) -> usize {
        self.trace.ring_capacity()
    }

    pub fn handoff_enabled(&self) -> bool {
        self.core.cfg.handoff_enabled
    }

    pub fn has_storage_state(&self) -> bool {
        self.core.cfg.initial_storage_state.is_some() || self.core.active_default_storage_state.is_some()
    }

    pub(super) fn list_registered_profile_names(&self) -> Vec<String> {
        let dir = &self.core.cfg.profiles_dir;
        let Ok(meta) = fs::symlink_metadata(dir) else {
            return Vec::new();
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Vec::new();
        }
        let Ok(rd) = fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut names = Vec::new();
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(em) = fs::symlink_metadata(&p) else {
                continue;
            };
            if em.file_type().is_symlink() || !em.is_dir() {
                continue;
            }
            if !p.join("profile.json").is_file() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str() {
                if crate::profile::validate_profile_name(name).is_ok() {
                    names.push(name.to_string());
                }
            }
        }
        names.sort();
        names.truncate(16);
        names
    }

    pub fn touch_activity(&mut self) {
        if self.core.cdp.as_ref().is_some_and(|c| !c.is_closed()) {
            self.core.last_activity = Some(Instant::now());
        }
    }

    pub fn next_idle_deadline(&self) -> Option<Instant> {
        if let Some(expires_at) = self.handoff.active_expires_at() {
            return Some(expires_at);
        }
        if self.core.cfg.cdp_url.is_some()
            || self
                .core.active_launched
                .as_ref()
                .is_some_and(|s| !s.reap_on_idle)
        {
            return None;
        }
        let timeout = self.core.cfg.idle_timeout?;
        let cdp = self.core.cdp.as_ref()?;
        if cdp.is_closed() {
            return None;
        }
        self.core.last_activity.map(|last| last + timeout)
    }

    pub fn reap_if_idle(&mut self, now: Instant) -> bool {
        if self.handoff.take_if_expired(now) {
            if self.core.cdp.as_ref().is_some_and(|c| !c.is_closed()) {
                self.core.last_activity = Some(now);
            }
            return true;
        }
        if self.handoff.is_active() {
            return false;
        }
        let Some(deadline) = self.next_idle_deadline() else {
            return false;
        };
        if now < deadline {
            return false;
        }
        // Auto-seal any open streaming trace files and reset cross-cutting hooks before idle teardown.
        self.guard.on_teardown(&self.core);
        self.trace.on_teardown(&self.core);
        // Close managed browser cleanly while preserving `active_default_storage_state`
        // so the next tool call transparently respawns with the active auth state.
        let owned_spawn = self
            .core.active_launched
            .as_ref()
            .is_some_and(|l| l.reap_on_idle);
        if owned_spawn {
            if let Some(ref cdp) = self.core.cdp {
                if !cdp.is_closed() {
                    let _ = cdp.call(
                        "Browser.close",
                        json!({}),
                        None,
                        Duration::from_millis(1500),
                    );
                }
            }
        }
        self.core.cdp.take();
        if let Some(mut launched) = self.core.active_launched.take() {
            if owned_spawn {
                launched.cleanup_after_cdp_close(Duration::from_millis(1500));
            } else {
                launched.cleanup();
            }
        }
        for tab in &self.core.tabs {
            if tab.context_name == "default" {
                if self.core.reaped_default_tab_ids.len() >= 64 {
                    self.core.reaped_default_tab_ids.clear();
                }
                self.core
                    .reaped_default_tab_ids
                    .insert(tab.target_id.clone());
            }
        }
        self.clear_disconnected_tabs();
        true
    }

    pub(super) fn clear_disconnected_tabs(&mut self) {
        // Listing tabs after a restart may create a default tab. It does not
        // explicitly select a replacement for the expired isolated context.
        self.core.isolated_tab_expired |= self
            .core.tabs
            .get(self.core.current_tab)
            .is_some_and(|t| t.context_name != "default");
        self.core.contexts.clear();
        self.core.tabs.clear();
        self.core.current_tab = 0;
        self.core.last_activity = None;
    }

    pub(super) fn ensure_started(&mut self) -> Result<(), String> {
        self.ensure_started_inner(true, false)
    }

    pub(super) fn ensure_started_with_state_hydration(
        &mut self,
        hydrate_default_state: bool,
    ) -> Result<(), String> {
        self.ensure_started_inner(hydrate_default_state, false)
    }

    pub(super) fn ensure_started_allowing_expired(&mut self) -> Result<(), String> {
        self.ensure_started_inner(true, true)
    }

    pub(super) fn ensure_started_inner(
        &mut self,
        hydrate_default_state: bool,
        allow_expired_isolated: bool,
    ) -> Result<(), String> {
        // Never respawn into a blank default tab after resolving an explicit target.
        if self.core.scoped_tab_active {
            return self.require_tab_connection();
        }
        if let Some(ref cdp) = self.core.cdp {
            if !cdp.is_closed() {
                if !allow_expired_isolated && self.core.isolated_tab_expired {
                    return Err(
                        "Isolated tab expired. Use browser_tabs to create or select a tab before continuing."
                            .to_string(),
                    );
                }
                self.core.last_activity = Some(Instant::now());
                return Ok(());
            }
            // Managed child exited/crashed or external CDP closed: clear stale handles
            // before respawning while preserving `active_default_storage_state`.
            self.core.cdp.take();
            if let Some(mut launched) = self.core.active_launched.take() {
                launched.cleanup();
            }
            self.clear_disconnected_tabs();
        }
        if !allow_expired_isolated && self.core.isolated_tab_expired {
            return Err(
                "Isolated tab expired. Use browser_tabs to create or select a tab before continuing."
                    .to_string(),
            );
        }
        let default_profile_loaded = if let Some(ref prof_name) = self.core.cfg.default_profile {
            let loaded = match self.core.preloaded_default_profile.take() {
                Some(p) => p,
                None => load_named_profile(&self.core.cfg.profiles_dir, prof_name)?,
            };
            self.core.default_profile_has_launcher = loaded.config.launcher.is_some();
            self.core.default_profile_ephemeral = loaded.config.ephemeral;
            Some(loaded)
        } else {
            None
        };
        let client = if let Some(ref cdp_url) = self.core.cfg.cdp_url {
            CdpPipeClient::connect_external_cdp(cdp_url)?
        } else if let Some(prof) = default_profile_loaded
            .as_ref()
            .filter(|p| p.config.launcher.is_some())
        {
            let sessions_dir = self
                .trace.recorder
                .sessfork_root()
                .join("launcher-sessions");
            let mut launched = launch_profile_session(prof, &sessions_dir)?;
            match CdpPipeClient::connect_external_cdp_addr(launched.cdp_addr, &launched.ws_path) {
                Ok(c) => {
                    self.core.active_launched = Some(launched);
                    c
                }
                Err(err) => {
                    launched.cleanup();
                    return Err(err);
                }
            }
        } else {
            let moli_bin = self
                .core.cfg
                .moli_bin
                .as_deref()
                .ok_or_else(|| "Neither --moli nor --cdp-url is configured".to_string())?;
            CdpPipeClient::spawn_moli_with_options(
                moli_bin,
                self.core.cfg.enable_layout,
                self.core.cfg.block_private_networks,
            )?
        };
        self.core.cdp = Some(client);

        // Best-effort target discovery so page-initiated popups (target="_blank" / window.open)
        // surface in compact Tab Status hints; unsupported CDP backends continue cleanly.
        if let Ok(c) = self.cdp() {
            if let Err(_unsupported) = c.call(
                "Target.setDiscoverTargets",
                json!({ "discover": true }),
                None,
                Duration::from_secs(2),
            ) {
                // Intentionally ignored: some minimal CDP targets omit Target.setDiscoverTargets.
            }
        }

        let init_res: Result<(), String> = (|| {
            let explicit_state = self.core.active_default_storage_state.clone();
            // Create default isolated context + initial blank tab (index 0).
            let _ = self.open_tab_in_context_with_profile(
                "default",
                default_profile_loaded.as_ref(),
                hydrate_default_state && explicit_state.is_none(),
            )?;

            // Auto-load initial --storage-state or most recent hot-reloaded default state.
            let is_ephemeral = default_profile_loaded
                .as_ref()
                .is_some_and(|p| p.config.ephemeral);
            if hydrate_default_state && !is_ephemeral {
                if let Some(ref state_path) = explicit_state {
                    if state_path.is_file() {
                        let st = load_storage_state_file(state_path)?;
                        self.record_default_state_meta(state_path, &st);
                        let summary = self.apply_storage_state_to_context("default", &st)?;
                        if summary.dropped_invalid_cookies > 0 {
                            eprintln!(
                                "sessfork-mcp: dropped {} invalid cookie(s) while hydrating context 'default'",
                                summary.dropped_invalid_cookies
                            );
                        }
                    }
                }
            }
            Ok(())
        })();

        if let Err(err) = init_res {
            // Roll back partial initialization so `self.core.cdp` never remains wedged without a tab
            // or missing auth state on the next tool call.
            self.core.cdp.take();
            if let Some(mut launched) = self.core.active_launched.take() {
                launched.cleanup();
            }
            self.core.contexts.clear();
            self.core.tabs.clear();
            self.core.current_tab = 0;
            self.core.last_activity = None;
            return Err(err);
        }

        self.core.last_activity = Some(Instant::now());
        Ok(())
    }

    pub(super) fn cdp(&self) -> Result<&CdpPipeClient, String> {
        self.core.cdp()
    }

    pub(super) fn current_context_name(&self) -> &str {
        self.core.current_context_name()
    }

    pub(super) fn verify_context_preflight(
        &self,
        ctx_id: &str,
        preflight_url: &str,
        expected_country: Option<&str>,
        proxy: Option<&ProxySpec>,
    ) -> Result<(), String> {
        let scrub = |msg: String| -> String {
            match proxy {
                Some(p) => p.redact_secrets_in_text(&msg),
                None => msg,
            }
        };
        let create_params = if ctx_id.is_empty() {
            json!({ "url": "about:blank" })
        } else {
            json!({ "url": "about:blank", "browserContextId": ctx_id })
        };
        let tgt = self
            .cdp()?
            .call(
                "Target.createTarget",
                create_params,
                None,
                DEFAULT_CDP_TIMEOUT,
            )
            .map_err(&scrub)?;
        let Some(target_id) = tgt
            .get("targetId")
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
        else {
            return Err("PROXY_PREFLIGHT_FAILED: failed to allocate probe tab".to_string());
        };

        let mut session_id_opt: Option<String> = None;
        let check_res: Result<(), String> = (|| {
            let att = self
                .cdp()?
                .call(
                    "Target.attachToTarget",
                    json!({ "targetId": &target_id, "flatten": true }),
                    None,
                    DEFAULT_CDP_TIMEOUT,
                )
                .map_err(&scrub)?;
            let sid = att
                .get("sessionId")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "PROXY_PREFLIGHT_FAILED: missing CDP sessionId".to_string())?
                .to_string();
            session_id_opt = Some(sid.clone());

            let _ = self
                .cdp()?
                .call("Page.enable", json!({}), Some(&sid), DEFAULT_CDP_TIMEOUT);
            let prev_seq = self.cdp()?.current_load_seq(&sid);
            let nav = self
                .cdp()?
                .call(
                    "Page.navigate",
                    json!({ "url": preflight_url }),
                    Some(&sid),
                    DEFAULT_LOAD_TIMEOUT,
                )
                .map_err(|e| format!("PROXY_PREFLIGHT_FAILED: {}", scrub(e)))?;
            if let Some(err_text) = nav.get("errorText").and_then(|v| v.as_str()) {
                if !err_text.is_empty() {
                    return Err(format!(
                        "PROXY_PREFLIGHT_FAILED: {}",
                        scrub(err_text.to_string())
                    ));
                }
            }
            let _ = self
                .cdp()?
                .wait_for_load_advance(&sid, prev_seq, DEFAULT_LOAD_TIMEOUT);

            let (top_frame, _) = self
                .query_frame_tree(&sid)
                .map_err(|e| format!("PROXY_PREFLIGHT_FAILED: {}", scrub(e)))?;
            let ev = self
                .eval_in_isolated_world(
                    &sid,
                    &top_frame.frame_id,
                    "String((document.body && document.body.innerText) || '')",
                )
                .map_err(|e| format!("PROXY_PREFLIGHT_FAILED: {}", scrub(e)))?;
            let body = ev
                .pointer("/result/value")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if body.trim().is_empty() {
                return Err(
                    "PROXY_PREFLIGHT_FAILED: empty response body from preflightUrl".to_string(),
                );
            }
            if let Some(want_cc) = expected_country {
                let got_cc = extract_country_from_preflight_body(body).ok_or_else(|| {
                    "PROXY_PREFLIGHT_FAILED: could not extract 2-letter country code from preflightUrl response"
                        .to_string()
                })?;
                if got_cc != want_cc {
                    return Err(format!(
                        "PROXY_COUNTRY_MISMATCH: expected exit country {}, got {}",
                        want_cc, got_cc
                    ));
                }
            }
            Ok(())
        })();

        let _ = self.cdp().map(|c| {
            let _ = c.call(
                "Target.closeTarget",
                json!({ "targetId": target_id }),
                None,
                DEFAULT_CDP_TIMEOUT,
            );
            if let Some(ref sid) = session_id_opt {
                c.clear_session_state(sid);
            }
        });
        check_res
    }

    pub(super) fn build_context_emulation_calls(&self, env: &ContextEnv) -> Vec<(&'static str, Value)> {
        if env.emulation == EmulationMode::Passthrough {
            return Vec::new();
        }
        let mut calls = Vec::new();
        if let Some(ref tz) = env.timezone {
            calls.push(("Emulation.setTimezoneOverride", json!({ "timezoneId": tz })));
        }
        if let Some(ref loc) = env.locale {
            calls.push(("Emulation.setLocaleOverride", json!({ "locale": loc })));
        }
        if let Some(ref lang) = env.accept_language {
            let ua = self
                .cdp()
                .ok()
                .and_then(|c| {
                    c.call("Browser.getVersion", json!({}), None, DEFAULT_CDP_TIMEOUT)
                        .ok()
                })
                .and_then(|v| {
                    v.get("userAgent")
                        .and_then(|u| u.as_str())
                        .map(ToString::to_string)
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Mozilla/5.0".to_string());
            calls.push((
                "Emulation.setUserAgentOverride",
                json!({ "userAgent": ua, "acceptLanguage": lang }),
            ));
        }
        if let Some(ref geo) = env.geolocation {
            calls.push((
                "Emulation.setGeolocationOverride",
                json!({
                    "latitude": geo.latitude,
                    "longitude": geo.longitude,
                    "accuracy": geo.accuracy.unwrap_or(50.0),
                }),
            ));
        }
        calls
    }

    pub(super) fn ensure_context(&mut self, context_name: &str) -> Result<String, String> {
        let (ctx_id, _) = self.ensure_context_with_profile(context_name, None)?;
        Ok(ctx_id)
    }

    pub(super) fn ensure_context_with_profile(
        &mut self,
        context_name: &str,
        profile: Option<&LoadedProfile>,
    ) -> Result<(String, bool), String> {
        if let Some(ctx) = self.core.contexts.get(context_name) {
            if let Some(p) = profile {
                if ctx.env.profile_name.as_deref() != Some(p.config.name.as_str()) {
                    return Err(format!(
                        "Context '{}' already exists with a different profile configuration",
                        context_name
                    ));
                }
            }
            return Ok((ctx.browser_context_id.clone(), false));
        }

        if let Some(p) = profile {
            if let Some(ref proxy) = p.proxy {
                if p.config.require_proxy {
                    proxy.probe_tcp_reachability(DEFAULT_PROXY_PROBE_TIMEOUT)?;
                }
            }
        }

        // Dedicated launcher profiles run in their own isolated vendor/fingerprint browser process.
        // Using the primary non-incognito browser context (`ctx_id == ""`) preserves nurtured
        // cookies, extensions, IndexedDB, and ServiceWorkers unless proxy auth forces an incognito
        // `Target.createBrowserContext` override.
        let use_primary_ctx = context_name == "default"
            && self.core.active_launched.is_some()
            && !profile
                .and_then(|p| p.proxy.as_ref())
                .is_some_and(ProxySpec::has_auth);

        let ctx_id = if use_primary_ctx {
            String::new()
        } else {
            let mut create_params = json!({});
            if let Some(p) = profile {
                if let Some(ref proxy) = p.proxy {
                    if let Some(obj) = create_params.as_object_mut() {
                        obj.insert(
                            "proxyServer".to_string(),
                            Value::String(proxy.cdp_proxy_server_internal()),
                        );
                        if let Some(bypass) = proxy.bypass_list() {
                            obj.insert(
                                "proxyBypassList".to_string(),
                                Value::String(bypass.to_string()),
                            );
                        }
                    }
                }
            }

            let res = self
                .cdp()?
                .call(
                    "Target.createBrowserContext",
                    create_params,
                    None,
                    DEFAULT_CDP_TIMEOUT,
                )
                .map_err(|err| {
                    if let Some(proxy) = profile.and_then(|p| p.proxy.as_ref()) {
                        proxy.redact_secrets_in_text(&err)
                    } else {
                        err
                    }
                })?;
            res.get("browserContextId")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    "CDP Target.createBrowserContext returned no browserContextId".to_string()
                })?
                .to_string()
        };

        if let Some(p) = profile {
            if let Some(ref preflight_url) = p.config.preflight_url {
                if let Err(err) = self.verify_context_preflight(
                    &ctx_id,
                    preflight_url,
                    p.config.expected_country.as_deref(),
                    p.proxy.as_ref(),
                ) {
                    if !ctx_id.is_empty() {
                        let _ = self.cdp().map(|c| {
                            let _ = c.call(
                                "Target.disposeBrowserContext",
                                json!({ "browserContextId": &ctx_id }),
                                None,
                                DEFAULT_CDP_TIMEOUT,
                            );
                        });
                    }
                    return Err(err);
                }
            }
        }

        if let Ok((_dl_dir, incoming_dir)) = ensure_downloads_incoming_dir(&self.core.cfg.output_dir) {
            // Keep the native file keyed by GUID until its owning tab claims it.
            let dl_params = if ctx_id.is_empty() {
                json!({
                    "behavior": "allowAndName",
                    "downloadPath": incoming_dir.display().to_string(),
                    "eventsEnabled": true,
                })
            } else {
                json!({
                    "behavior": "allowAndName",
                    "browserContextId": &ctx_id,
                    "downloadPath": incoming_dir.display().to_string(),
                    "eventsEnabled": true,
                })
            };
            let _ = self.cdp()?.call(
                "Browser.setDownloadBehavior",
                dl_params,
                None,
                DEFAULT_CDP_TIMEOUT,
            );
        }

        let env = profile.map(ContextEnv::from_profile).unwrap_or_default();
        self.core.contexts.insert(
            context_name.to_string(),
            ContextState {
                browser_context_id: ctx_id.clone(),
                cookies_fp: None,
                last_cookie_counts: (0, 0),
                origin_index: OriginScriptIndex::default(),
                ever_hydrated_origins: std::collections::HashSet::new(),
                removed_origins_rev: HashMap::new(),
                state_rev: 0,
                env,
                origins_cache: Vec::new(),
            },
        );
        Ok((ctx_id, true))
    }

    pub(super) fn open_tab_in_context(&mut self, context_name: &str) -> Result<usize, String> {
        self.open_tab_in_context_with_profile(context_name, None, true)
    }

    pub(super) fn open_tab_in_context_with_profile(
        &mut self,
        context_name: &str,
        profile: Option<&LoadedProfile>,
        hydrate_profile_state: bool,
    ) -> Result<usize, String> {
        // Parse & validate profile state.json upfront BEFORE allocating any CDP context/tab
        // so corrupt state files fail closed cleanly with zero leaked targets.
        let preloaded_state = if hydrate_profile_state && !self.core.contexts.contains_key(context_name)
        {
            if let Some(p) = profile {
                if !p.config.ephemeral && p.state_path.is_file() {
                    Some(load_storage_state_file(&p.state_path)?)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let (ctx_id, created_new) = self.ensure_context_with_profile(context_name, profile)?;
        let mut existing_blank_tid: Option<String> = None;
        if ctx_id.is_empty()
            && created_new
            && !self.core.tabs.iter().any(|t| t.context_name == context_name)
        {
            if let Ok(resp) =
                self.cdp()?
                    .call("Target.getTargets", json!({}), None, DEFAULT_CDP_TIMEOUT)
            {
                if let Some(infos) = resp.get("targetInfos").and_then(|v| v.as_array()) {
                    for info in infos {
                        let is_page = info.get("type").and_then(|v| v.as_str()) == Some("page");
                        let is_blank =
                            info.get("url").and_then(|v| v.as_str()) == Some("about:blank");
                        let is_primary = info
                            .get("browserContextId")
                            .and_then(|v| v.as_str())
                            .is_none_or(str::is_empty);
                        if is_page && is_blank && is_primary {
                            if let Some(tid) = info.get("targetId").and_then(|v| v.as_str()) {
                                existing_blank_tid = Some(tid.to_string());
                                break;
                            }
                        }
                    }
                }
            }
        }
        let target_id = if let Some(tid) = existing_blank_tid {
            tid
        } else {
            let create_params = if ctx_id.is_empty() {
                json!({ "url": "about:blank" })
            } else {
                json!({ "url": "about:blank", "browserContextId": ctx_id })
            };
            let tgt = self.cdp()?.call(
                "Target.createTarget",
                create_params,
                None,
                DEFAULT_CDP_TIMEOUT,
            )?;
            tgt.get("targetId")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "CDP Target.createTarget returned no targetId".to_string())?
                .to_string()
        };

        let att = self.cdp()?.call(
            "Target.attachToTarget",
            json!({ "targetId": target_id, "flatten": true }),
            None,
            DEFAULT_CDP_TIMEOUT,
        )?;
        let session_id = att
            .get("sessionId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "CDP Target.attachToTarget returned no sessionId".to_string())?
            .to_string();

        enum TabInitOp {
            BestEffort,
            NetworkEnable,
            WebMcpEnable,
            Emulation,
            GuardFence,
        }

        let emu_calls = self
            .core.contexts
            .get(context_name)
            .map(|c| self.build_context_emulation_calls(&c.env))
            .unwrap_or_default();
        let dl_incoming_dir = ensure_downloads_incoming_dir(&self.core.cfg.output_dir)
            .ok()
            .map(|(_dl_dir, incoming_dir)| incoming_dir);

        let mut init_calls: Vec<(&str, Value, Option<&str>)> =
            Vec::with_capacity(8 + emu_calls.len());
        let mut init_tags: Vec<TabInitOp> = Vec::with_capacity(8 + emu_calls.len());
        let sid_opt = Some(session_id.as_str());

        for domain in [
            "Page.enable",
            "DOM.enable",
            "Runtime.enable",
            "Accessibility.enable",
        ] {
            init_calls.push((domain, json!({}), sid_opt));
            init_tags.push(TabInitOp::BestEffort);
        }
        init_calls.push((
            "Network.enable",
            json!({
                "maxTotalBufferSize": MAX_NETWORK_TOTAL_BUFFER_BYTES,
                "maxResourceBufferSize": MAX_NETWORK_BODY_BYTES,
            }),
            sid_opt,
        ));
        init_tags.push(TabInitOp::NetworkEnable);

        init_calls.push(("WebMCP.enable", json!({}), sid_opt));
        init_tags.push(TabInitOp::WebMcpEnable);

        for (em_method, em_params) in emu_calls {
            init_calls.push((em_method, em_params, sid_opt));
            init_tags.push(TabInitOp::Emulation);
        }

        if let Some(ref incoming_dir) = dl_incoming_dir {
            init_calls.push((
                "Page.setDownloadBehavior",
                json!({
                    "behavior": "allowAndName",
                    "downloadPath": incoming_dir.display().to_string(),
                }),
                sid_opt,
            ));
            init_tags.push(TabInitOp::BestEffort);
        }

        for (method, params) in self.guard.tab_init_commands(&session_id) {
            init_calls.push((method, params, sid_opt));
            init_tags.push(TabInitOp::GuardFence);
        }

        let init_results = match self.cdp()?.call_pipelined(&init_calls, DEFAULT_CDP_TIMEOUT) {
            Ok(r) => r,
            Err(err) => {
                let _ = self.cdp().map(|c| {
                    let _ = c.call(
                        "Target.closeTarget",
                        json!({ "targetId": &target_id }),
                        None,
                        DEFAULT_CDP_TIMEOUT,
                    );
                    c.clear_session_state(&session_id);
                });
                return Err(err);
            }
        };

        let mut need_plain_network_fallback = false;
        let mut webmcp_error: Option<String> = None;
        let mut emulation_err: Option<String> = None;
        let mut guard_fence_err: Option<String> = None;

        for (tag, res) in init_tags.into_iter().zip(init_results) {
            match tag {
                TabInitOp::BestEffort => {}
                TabInitOp::NetworkEnable => {
                    if res.is_err() {
                        need_plain_network_fallback = true;
                    }
                }
                TabInitOp::WebMcpEnable => {
                    webmcp_error = res.err();
                }
                TabInitOp::Emulation => {
                    if let Err(err) = res {
                        if emulation_err.is_none() {
                            emulation_err = Some(err);
                        }
                    }
                }
                TabInitOp::GuardFence => {
                    if let Err(err) = res {
                        if guard_fence_err.is_none() {
                            guard_fence_err = Some(format!(
                                "Failed to install --guard-destructive runtime fence: {}",
                                err
                            ));
                        }
                    }
                }
            }
        }

        if let Some(err) = emulation_err.or(guard_fence_err) {
            let _ = self.cdp().map(|c| {
                let _ = c.call(
                    "Target.closeTarget",
                    json!({ "targetId": &target_id }),
                    None,
                    DEFAULT_CDP_TIMEOUT,
                );
                c.clear_session_state(&session_id);
            });
            return Err(err);
        }

        if need_plain_network_fallback {
            let _ = self.cdp()?.call(
                "Network.enable",
                json!({}),
                Some(&session_id),
                DEFAULT_CDP_TIMEOUT,
            );
        }

        self.core.tabs.push(TabState {
            trace_tab: self.trace.new_tab(),
            target_id,
            session_id,
            context_name: context_name.to_string(),
            url: "about:blank".to_string(),
            title: String::new(),
            init_script_id: None,
            installed_init_origin: None,
            ax: TabAxState::default(),
            fresh_meta: None,
            webmcp_error,
            staged_uploads: Vec::new(),
            last_hinted_host: None,
            pending_combobox_mismatch: None,
            consecutive_no_op: None,
            last_observed_popup_seq: 0,
            last_layout_blind_recorded_nav: None,
        });
        let idx = self.core.tabs.len() - 1;
        self.core.current_tab = idx;

        if created_new {
            if let Some(ref st) = preloaded_state {
                if context_name == "default" {
                    if let Some(p) = self.core.cfg.initial_storage_state.clone() {
                        self.record_default_state_meta(&p, st);
                    }
                }
                let summary = self.apply_storage_state_to_context(context_name, st)?;
                if summary.dropped_invalid_cookies > 0 {
                    eprintln!(
                        "sessfork-mcp: dropped {} invalid cookie(s) while hydrating context '{}'",
                        summary.dropped_invalid_cookies, context_name
                    );
                }
            }
        }
        Ok(idx)
    }

    pub(super) fn current_session_id(&self) -> Result<String, String> {
        self.core.tabs
            .get(self.core.current_tab)
            .map(|t| t.session_id.clone())
            .ok_or_else(|| "No active tab open".to_string())
    }

    pub(super) fn require_tab_connection(&self) -> Result<(), String> {
        if self.core.cdp.as_ref().is_none_or(CdpPipeClient::is_closed) {
            return Err("Tab connection lost; call browser_tabs list to refresh tab IDs".to_string());
        }
        Ok(())
    }

    pub(crate) fn take_reaped_default_tab_id(&mut self, tab_id: &str) -> bool {
        self.core.reaped_default_tab_ids.remove(tab_id)
    }

    #[cfg(test)]
    pub(crate) fn record_reaped_default_tab_id_for_test(&mut self, tab_id: &str) {
        self.core.reaped_default_tab_ids.insert(tab_id.to_string());
    }

    #[cfg(test)]
    pub(crate) fn set_isolated_tab_expired_for_test(&mut self, expired: bool) {
        self.core.isolated_tab_expired = expired;
    }

    pub(crate) fn current_tab_target_id(&self) -> Option<String> {
        self.core
            .tabs
            .get(self.core.current_tab)
            .map(|t| t.target_id.clone())
    }

    pub(crate) fn activate_tab_by_id_scoped(
        &mut self,
        tab_id: &str,
    ) -> Result<Option<String>, String> {
        let Some(target_idx) = self.core.tabs.iter().position(|t| t.target_id == tab_id) else {
            return Err(format!(
                "Unknown tabId '{}' (open tabs: {}; call browser_tabs to inspect active tab IDs)",
                tab_id,
                self.core.tabs.len()
            ));
        };
        self.require_tab_connection()?;
        Ok(self.activate_tab_scoped(target_idx))
    }

    pub(super) fn activate_tab_scoped(&mut self, target_idx: usize) -> Option<String> {
        let prev_target_id = self.core.tabs.get(self.core.current_tab).map(|t| t.target_id.clone());
        self.core.current_tab = target_idx;
        self.core.scoped_tab_active = true;
        prev_target_id
    }

    pub(crate) fn restore_tab_after_scoped(&mut self, prev_target_id: Option<String>) {
        self.core.scoped_tab_active = false;
        if self.core.tabs.is_empty() {
            self.core.current_tab = 0;
            return;
        }
        if let Some(prev) = prev_target_id {
            if let Some(idx) = self.core.tabs.iter().position(|t| t.target_id == prev) {
                self.core.current_tab = idx;
                return;
            }
        }
        if self.core.current_tab >= self.core.tabs.len() {
            self.core.current_tab = self.core.tabs.len() - 1;
        }
    }

    pub(super) fn resolve_tab_index_for_action(
        &self,
        action: &str,
        index: Option<usize>,
        tab_id: Option<&str>,
        default_to_current: bool,
    ) -> Result<usize, String> {
        match (tab_id, index) {
            (Some(tid), Some(idx)) => {
                let Some(found) = self.core.tabs.iter().position(|t| t.target_id == tid) else {
                    return Err(format!(
                        "Unknown tabId '{}' (open tabs: {}; call browser_tabs to inspect active tab IDs)",
                        tid,
                        self.core.tabs.len()
                    ));
                };
                if found != idx {
                    return Err(format!(
                        "Conflicting 'tabId' ('{}', index {}) and 'index' ({}) for browser_tabs action='{}'",
                        tid, found, idx, action
                    ));
                }
                Ok(found)
            }
            (Some(tid), None) => self
                .core.tabs
                .iter()
                .position(|t| t.target_id == tid)
                .ok_or_else(|| {
                    format!(
                        "Unknown tabId '{}' (open tabs: {}; call browser_tabs to inspect active tab IDs)",
                        tid,
                        self.core.tabs.len()
                    )
                }),
            (None, Some(idx)) => {
                if idx >= self.core.tabs.len() {
                    return Err(format!(
                        "Tab index {} out of range (open tabs: {})",
                        idx,
                        self.core.tabs.len()
                    ));
                }
                Ok(idx)
            }
            (None, None) => {
                if default_to_current {
                    if self.core.isolated_tab_expired {
                        return Err(
                            "Isolated tab expired. Use browser_tabs to create or select a tab before continuing."
                                .to_string(),
                        );
                    }
                    if self.core.current_tab >= self.core.tabs.len() {
                        return Err(format!(
                            "Tab index {} out of range (open tabs: {})",
                            self.core.current_tab,
                            self.core.tabs.len()
                        ));
                    }
                    Ok(self.core.current_tab)
                } else {
                    Err(format!(
                        "browser_tabs action='{}' requires 'tabId' or 'index'",
                        action
                    ))
                }
            }
        }
    }

    pub(super) fn format_open_tabs(&self) -> String {
        let mut out = String::from("### Open tabs\n");
        for (i, t) in self.core.tabs.iter().enumerate() {
            let marker = if i == self.core.current_tab && !self.core.isolated_tab_expired {
                "(current) "
            } else {
                ""
            };
            let title = if !t.title.is_empty() {
                &t.title
            } else if t.url.is_empty() || t.url == "about:blank" {
                "about:blank"
            } else {
                "(untitled)"
            };
            let env_suffix = self
                .core.contexts
                .get(&t.context_name)
                .map(|c| c.env.redacted_suffix())
                .unwrap_or_default();
            let id_suffix = if t.target_id.is_empty() {
                String::new()
            } else {
                format!(" [tabId={}]", t.target_id)
            };
            out.push_str(&format!(
                "- {}: {}[{}]({}){}{}\n",
                i, marker, title, t.url, env_suffix, id_suffix
            ));
        }
        if self.core.isolated_tab_expired {
            out.push_str("- Status: (expired isolated session; select or create a tab)\n");
        }
        let avail_profiles = self.list_registered_profile_names();
        if !avail_profiles.is_empty() {
            out.push_str(&format!(
                "- Available profiles: {}\n",
                avail_profiles.join(", ")
            ));
        }
        if !self.core.isolated_tab_expired {
            if let Some(status_line) =
                Self::format_tab_status_line(self.core.tabs.len(), self.core.current_tab, &[])
            {
                out.push_str(&status_line);
            }
        }
        out
    }

    pub(super) fn collect_new_popups_for_current_tab(&mut self) -> Vec<DiscoveredPageTarget> {
        let Some(cur_tab) = self.core.tabs.get(self.core.current_tab) else {
            return Vec::new();
        };
        if cur_tab.target_id.is_empty() {
            return Vec::new();
        }
        let Ok(cdp) = self.cdp() else {
            return Vec::new();
        };
        // Fast-path atomic watermark check: zero heap allocation and zero mutex lock
        // when no new page targets have been discovered since this tab last checked.
        let cur_seq = cdp.current_target_seq();
        let after_seq = cur_tab.last_observed_popup_seq;
        if cur_seq <= after_seq {
            return Vec::new();
        }
        let cur_target_id = cur_tab.target_id.clone();
        let known_ids: Vec<&str> = self.core.tabs.iter().map(|t| t.target_id.as_str()).collect();
        let popups = cdp.popups_for_opener_since(after_seq, &cur_target_id, &known_ids);
        if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
            tab.last_observed_popup_seq = cur_seq;
        }
        popups
    }

    /// Compact single-line status footer surfaced only when a page-initiated popup
    /// appeared or open tabs reached the memory-reuse threshold (0 bytes in normal 1..4 tab flows).
    pub(super) fn format_tab_status_line(
        open_tabs: usize,
        current_tab: usize,
        new_popups: &[DiscoveredPageTarget],
    ) -> Option<String> {
        const TAB_REUSE_HINT_THRESHOLD: usize = 5;
        const MAX_POPUP_HINTS_PER_LINE: usize = 3;

        if new_popups.is_empty() && open_tabs < TAB_REUSE_HINT_THRESHOLD {
            return None;
        }
        let mut parts: Vec<String> = Vec::with_capacity(3);
        parts.push(format!(
            "tabs: {} open (current: {})",
            open_tabs, current_tab
        ));
        if !new_popups.is_empty() {
            let shown: Vec<String> = new_popups
                .iter()
                .take(MAX_POPUP_HINTS_PER_LINE)
                .map(|p| match (p.title.is_empty(), p.url.is_empty()) {
                    (false, false) => format!("{:?} ({})", p.title, p.url),
                    (false, true) => format!("{:?}", p.title),
                    (true, false) => p.url.clone(),
                    (true, true) => "about:blank".to_string(),
                })
                .collect();
            let extra = new_popups.len().saturating_sub(MAX_POPUP_HINTS_PER_LINE);
            let suffix = if extra > 0 {
                format!(" (+{} more)", extra)
            } else {
                String::new()
            };
            parts.push(format!(
                "new popup from tab {}: {}{}",
                current_tab,
                shown.join(", "),
                suffix
            ));
        }
        if open_tabs >= TAB_REUSE_HINT_THRESHOLD {
            parts.push(
                "consider reusing a tab via browser_navigate or closing unused tabs via browser_tabs(action=\"close\") to save RAM"
                    .to_string(),
            );
        }
        Some(format!("- Tab Status: [{}]\n", parts.join(" | ")))
    }

    pub(super) fn clear_current_tab_fresh_meta(&mut self) {
        if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
            tab.fresh_meta = None;
        }
    }

    pub(super) fn mark_current_tab_action_dispatched(&mut self) {
        if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
            tab.ax.ax_dirty_without_events = true;
            // Chromium's Accessibility.getFullAXTree does not register subtree nodes in
            // InspectorAccessibilityAgent's nodes_requested_ set, so DOM mutations inside
            // subtrees (modals, filtered rows, input values) may only emit a RootWebArea
            // nodesUpdated or none at all. Drop ax_cache on mutating actions so the next
            // snapshot always observes post-action state while keeping 0-RTT intra-turn
            // snapshot -> find cache reuse before mutations.
            tab.ax.ax_cache = None;
        }
    }

    pub(super) fn store_current_tab_meta(
        &mut self,
        seqs: (u64, u64),
        url: &str,
        title: &str,
        ready_state: &str,
    ) {
        if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
            if !url.is_empty() {
                tab.url = url.to_string();
            }
            tab.title = title.to_string();
            tab.fresh_meta = Some((
                seqs,
                url.to_string(),
                title.to_string(),
                ready_state.to_string(),
            ));
        }
    }

    pub(super) fn sync_current_page_meta(&mut self) -> Result<(String, String, String), String> {
        let sid = self.current_session_id()?;
        // Fast path: when browser-authoritative top-frame metadata is cached from
        // Page.frameNavigated / Page.navigatedWithinDocument / Page.getFrameTree,
        // verify isolated-world location.href matches cached_url in 1 CDP round-trip.
        if let Some((top_fid, cached_url)) = self.cdp()?.cached_top_frame(&sid) {
            if let Ok(ev) = self.eval_in_isolated_world(
                &sid,
                &top_fid,
                "({href: String(location.href || ''), title: String(document.title || ''), readyState: String(document.readyState || '')})",
            ) {
                if ev.get("exceptionDetails").is_none() {
                    if let Some(parsed) = ev.pointer("/result/value") {
                        let href = parsed.get("href").and_then(|v| v.as_str()).unwrap_or("");
                        if href == cached_url {
                            let title = parsed
                                .get("title")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let ready_state = parsed
                                .get("readyState")
                                .and_then(|v| v.as_str())
                                .unwrap_or("complete")
                                .to_string();
                            let seqs = (
                                self.cdp()?.current_load_seq(&sid),
                                self.cdp()?.current_mutation_seq(&sid),
                            );
                            self.store_current_tab_meta(seqs, &cached_url, &title, &ready_state);
                            return Ok((cached_url, title, ready_state));
                        }
                    }
                }
            }
        }

        // Fallback: obtain authoritative URL from browser-side CDP FrameTree (never trust main-world JS).
        let (top_frame, _) = self.query_frame_tree(&sid)?;
        let url = top_frame.url;
        let ev = self.eval_in_isolated_world(
            &sid,
            &top_frame.frame_id,
            "({title: String(document.title || ''), readyState: String(document.readyState || '')})",
        )?;
        let parsed = ev
            .pointer("/result/value")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let title = parsed
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let ready_state = parsed
            .get("readyState")
            .and_then(|v| v.as_str())
            .unwrap_or("complete")
            .to_string();
        let seqs = (
            self.cdp()?.current_load_seq(&sid),
            self.cdp()?.current_mutation_seq(&sid),
        );
        self.store_current_tab_meta(seqs, &url, &title, &ready_state);
        Ok((url, title, ready_state))
    }

    pub fn tool_tabs(
        &mut self,
        action: &str,
        index: Option<usize>,
        tab_id: Option<&str>,
        isolated_context: Option<&str>,
        profile: Option<&str>,
    ) -> Result<String, String> {
        let trimmed_tab_id = tab_id.map(str::trim).filter(|s| !s.is_empty());
        if trimmed_tab_id.is_some() && !matches!(action, "select" | "close") {
            return Err(
                "Parameter 'tabId' is only supported with browser_tabs action='select' or 'close'"
                    .to_string(),
            );
        }
        let loaded_profile = match (action, profile.map(str::trim).filter(|s| !s.is_empty())) {
            ("new", Some(prof_name)) => Some(
                load_named_profile(&self.core.cfg.profiles_dir, prof_name).map_err(|e| {
                    let avail = self.list_registered_profile_names();
                    if !avail.is_empty() && e.contains("not found") {
                        format!("{} (available local profiles: {})", e, avail.join(", "))
                    } else {
                        e
                    }
                })?,
            ),
            (_, Some(_)) => {
                return Err(
                    "Parameter 'profile' is only supported with browser_tabs action='new'"
                        .to_string(),
                );
            }
            _ => None,
        };
        if matches!(action, "select" | "close") {
            self.require_tab_connection()?;
        } else if matches!(action, "list" | "new") {
            self.ensure_started_allowing_expired()?;
        } else {
            return Err(format!(
                "Unsupported browser_tabs action '{}'; expected list, new, select, or close",
                action
            ));
        }
        match action {
            "list" => Ok(self.format_open_tabs()),
            "new" => {
                if let Some(ref loaded) = loaded_profile {
                    let ctx_name = isolated_context
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .unwrap_or_else(|| format!("profile:{}", loaded.config.name));
                    let _ = self.open_tab_in_context_with_profile(&ctx_name, Some(loaded), true)?;
                } else {
                    let ctx_name = isolated_context
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("default");
                    let _ = self.open_tab_in_context(ctx_name)?;
                }
                self.core.isolated_tab_expired = false;
        self.core.reaped_default_tab_ids.clear();
                Ok(self.format_open_tabs())
            }
            "select" => {
                let idx = self.resolve_tab_index_for_action(
                    "select",
                    index,
                    trimmed_tab_id,
                    false,
                )?;
                self.core.current_tab = idx;
                self.core.isolated_tab_expired = false;
        self.core.reaped_default_tab_ids.clear();
                let mut out = self.format_open_tabs();
                if let Some(hint) = self.maybe_site_hint_for_current_tab(false) {
                    out.push_str(&hint);
                    out.push('\n');
                }
                Ok(out)
            }
            "close" => {
                let idx =
                    self.resolve_tab_index_for_action("close", index, trimmed_tab_id, true)?;
                let removed = self.core.tabs.remove(idx);
                let _ = self.cdp()?.call(
                    "Target.closeTarget",
                    json!({ "targetId": removed.target_id }),
                    None,
                    DEFAULT_CDP_TIMEOUT,
                );
                // Clear session buffers AFTER Target.closeTarget finishes so trailing
                // teardown events cannot re-populate a permanently orphaned entry.
                self.cdp()?.clear_session_state(&removed.session_id);
                if removed.context_name != "default"
                    && !self
                        .core.tabs
                        .iter()
                        .any(|t| t.context_name == removed.context_name)
                {
                    let (was_ephem, _) =
                        self.resolve_context_ephemeral_and_profile(&removed.context_name);
                    if was_ephem {
                        let _ = self.trace.recorder.clear_context(&removed.context_name);
                    } else {
                        let _ = self.trace.recorder.stop_stream(&removed.context_name);
                    }
                }
                if self.core.tabs.is_empty() {
                    let _ = self.open_tab_in_context("default")?;
                } else if idx < self.core.current_tab {
                    self.core.current_tab -= 1;
                } else if self.core.current_tab >= self.core.tabs.len() {
                    self.core.current_tab = self.core.tabs.len() - 1;
                }
                Ok(self.format_open_tabs())
            }
            other => Err(format!(
                "Unsupported browser_tabs action '{}'; expected list, new, select, or close",
                other
            )),
        }
    }

    pub fn tool_close(&mut self) -> Result<String, String> {
        let now = Instant::now();
        self.handoff.take_if_expired(now);
        self.handoff.prune_dead();
        if self.handoff.is_active() {
            return Err(format!(
                "Refusing browser_close while {} browser_handoff window(s) are still open (active: {}); they may belong to other conversations, so leave the browser running and retry later, or complete/cancel only a handoffId that you started yourself (never cancel another conversation's window)",
                self.handoff.active_count(),
                self.handoff.active_ids_csv()
            ));
        }
        self.core.isolated_tab_expired = false;
        self.core.reaped_default_tab_ids.clear();
        self.guard.on_teardown(&self.core);
        self.trace.on_teardown(&self.core);
        self.handoff.cleanup_active();
        let is_attached_external = self.core.cfg.cdp_url.is_some()
            || self
                .core.active_launched
                .as_ref()
                .is_some_and(|l| !l.reap_on_idle);
        // When attached to an external browser (--cdp-url or attach/persistent vendor browser),
        // dispose only the isolated non-primary BrowserContexts we created so zero tabs/cookies leak.
        if is_attached_external {
            if let Some(ref cdp) = self.core.cdp {
                for ctx in self.core.contexts.values() {
                    if !ctx.browser_context_id.is_empty() {
                        let _ = cdp.call(
                            "Target.disposeBrowserContext",
                            json!({ "browserContextId": ctx.browser_context_id }),
                            None,
                            Duration::from_secs(3),
                        );
                    }
                }
            }
        }
        let owned_spawn = !is_attached_external
            && self
                .core.active_launched
                .as_ref()
                .is_some_and(|l| l.reap_on_idle);
        if owned_spawn {
            if let Some(ref cdp) = self.core.cdp {
                if !cdp.is_closed() {
                    let _ = cdp.call(
                        "Browser.close",
                        json!({}),
                        None,
                        Duration::from_millis(1500),
                    );
                }
            }
        }
        self.core.cdp.take();
        let closed_launcher_driver = self.core.active_launched.take().map(|mut l| {
            let d = l.driver;
            if owned_spawn {
                l.cleanup_after_cdp_close(Duration::from_millis(1500));
            } else {
                l.cleanup();
            }
            d
        });
        self.core.contexts.clear();
        self.core.tabs.clear();
        self.core.current_tab = 0;
        self.core.last_activity = None;
        self.core.active_default_storage_state = self.core.cfg.initial_storage_state.clone();
        if self.core.cfg.cdp_url.is_some() {
            Ok(
                "Detached from external CDP browser cleanly (created contexts disposed)."
                    .to_string(),
            )
        } else if let Some(driver) = closed_launcher_driver {
            Ok(format!(
                "Closed '{}' launcher browser session cleanly.",
                driver
            ))
        } else {
            Ok("Closed Moli browser session cleanly.".to_string())
        }
    }
}

impl Drop for BrowserManager {
    fn drop(&mut self) {
        self.guard.on_teardown(&self.core);
        self.trace.on_teardown(&self.core);
        self.handoff.cleanup_active();
        if self.core.cdp.is_some() || self.core.active_launched.is_some() {
            let _ = self.tool_close();
        }
    }
}
