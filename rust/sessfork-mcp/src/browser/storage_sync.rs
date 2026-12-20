use super::BrowserManager;
use super::config::{DEFAULT_CDP_TIMEOUT, ISOLATED_WORLD_NAME};
use super::state::StorageApplySummary;
use crate::primitives::{host_matches_domain, origin_host};
use crate::storage::{StorageState, build_origin_script_index_incremental, build_single_origin_local_storage_script, compute_cookies_fingerprint, cookies_to_cdp_params_with_stats, file_mtime_fingerprint, load_storage_state_file, normalize_origin, validate_allowed_path};
use serde_json::json;
use std::collections::HashMap;
use std::path::Path;

impl BrowserManager {
    pub(super) fn apply_storage_state_to_context(
        &mut self,
        context_name: &str,
        state: &StorageState,
    ) -> Result<StorageApplySummary, String> {
        let ctx_id = self.ensure_context(context_name)?;
        let new_cookies_fp = compute_cookies_fingerprint(&state.cookies);
        let cookies_unchanged =
            self.core.contexts.get(context_name).and_then(|c| c.cookies_fp) == Some(new_cookies_fp);

        let (applied_cookies, dropped_invalid_cookies) = if !cookies_unchanged {
            let cookie_batch = cookies_to_cdp_params_with_stats(&state.cookies);
            let applied = cookie_batch.cookies.len();
            let dropped = cookie_batch.dropped_invalid;
            // Never wipe cookies on the primary non-incognito browser context (`ctx_id.is_empty()`),
            // so nurtured cookies inside a fingerprint/vendor profile's user-data-dir survive.
            if !ctx_id.is_empty() {
                self.cdp()?.call(
                    "Storage.clearCookies",
                    json!({ "browserContextId": &ctx_id }),
                    None,
                    DEFAULT_CDP_TIMEOUT,
                )?;
            }

            if !cookie_batch.cookies.is_empty() {
                let set_params = if ctx_id.is_empty() {
                    json!({ "cookies": cookie_batch.cookies })
                } else {
                    json!({
                        "browserContextId": &ctx_id,
                        "cookies": cookie_batch.cookies,
                    })
                };
                self.cdp()?
                    .call("Storage.setCookies", set_params, None, DEFAULT_CDP_TIMEOUT)?;
            }
            if let Some(ctx) = self.core.contexts.get_mut(context_name) {
                ctx.cookies_fp = Some(new_cookies_fp);
                ctx.last_cookie_counts = (applied, dropped);
            }
            (applied, dropped)
        } else {
            self.core.contexts
                .get(context_name)
                .map(|c| c.last_cookie_counts)
                .unwrap_or((new_cookies_fp.0, 0))
        };
        if let Some(ctx) = self.core.contexts.get_mut(context_name) {
            ctx.state_rev += 1;
            let next_rev = ctx.state_rev;
            let origin_index = build_origin_script_index_incremental(
                &state.origins,
                next_rev,
                Some(&ctx.origin_index),
            );
            for orig in origin_index.by_origin.keys() {
                ctx.ever_hydrated_origins.insert(orig.clone());
                ctx.removed_origins_rev.remove(orig);
            }
            let removed_now: Vec<String> = ctx
                .ever_hydrated_origins
                .iter()
                .filter(|o| !origin_index.by_origin.contains_key(*o))
                .cloned()
                .collect();
            for orig in removed_now {
                ctx.removed_origins_rev.entry(orig).or_insert(next_rev);
            }
            ctx.origin_index = origin_index;
            ctx.origins_cache = state.origins.clone();
        }

        let tab_indices: Vec<usize> = self
            .core.tabs
            .iter()
            .enumerate()
            .filter(|(_, t)| t.context_name == context_name)
            .map(|(i, _)| i)
            .collect();

        for idx in tab_indices {
            let sid = self.core.tabs[idx].session_id.clone();
            // Use browser-authoritative CDP FrameTree origin (never untrusted JS location.href)
            // and differentially update ONLY tabs whose origin revision actually changed.
            if let Ok((top_frame, _)) = self.query_frame_tree(&sid) {
                if !top_frame.url.is_empty() {
                    self.core.tabs[idx].url = top_frame.url.clone();
                }
                if top_frame.url.starts_with("http://") || top_frame.url.starts_with("https://") {
                    let cur_origin = normalize_origin(&top_frame.origin);
                    let desired_live: Option<(u64, String)> =
                        self.core.contexts.get(context_name).and_then(|c| {
                            if let Some(prebuilt) = c.origin_index.by_origin.get(&cur_origin) {
                                Some((prebuilt.rev, prebuilt.sync_source.clone()))
                            } else if let Some(&wipe_rev) = c.removed_origins_rev.get(&cur_origin) {
                                Some((
                                    wipe_rev,
                                    build_single_origin_local_storage_script(
                                        &cur_origin,
                                        &[],
                                        wipe_rev,
                                    ),
                                ))
                            } else {
                                None
                            }
                        });
                    let already_synced = match desired_live.as_ref() {
                        Some((target_rev, _)) => {
                            self.core.tabs[idx].init_script_id.is_some()
                                && self.core.tabs[idx].installed_init_origin.as_ref().is_some_and(
                                    |(orig, r)| orig == &cur_origin && *r == *target_rev,
                                )
                        }
                        None => {
                            self.core.tabs[idx].init_script_id.is_none()
                                && self.core.tabs[idx].installed_init_origin.is_none()
                        }
                    };
                    if !already_synced {
                        let _ = self.prepare_tab_init_script_for_origin(idx, &cur_origin);
                        if let Some((_, live_src)) = desired_live {
                            let _ = self.eval_in_isolated_world_strict(
                                &sid,
                                &top_frame.frame_id,
                                &live_src,
                            );
                        }
                    }
                } else {
                    let _ = self.prepare_tab_init_script_for_origin(idx, "about:blank");
                }
            } else {
                let _ = self.prepare_tab_init_script_for_origin(idx, "about:blank");
            }
        }

        Ok(StorageApplySummary {
            applied_cookies,
            dropped_invalid_cookies,
            origins: state.origins.len(),
        })
    }

    pub(super) fn prepare_tab_init_script_for_origin(
        &mut self,
        tab_idx: usize,
        target_url_or_origin: &str,
    ) -> Result<(), String> {
        let Some(tab) = self.core.tabs.get(tab_idx) else {
            return Ok(());
        };
        let sid = tab.session_id.clone();
        let ctx_name = tab.context_name.clone();
        let prev_installed = tab.installed_init_origin.clone();
        let has_prev_id = tab.init_script_id.is_some();

        let trimmed = target_url_or_origin.trim();
        let wanted_origin = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            normalize_origin(trimmed)
        } else {
            String::new()
        };

        let (rev, desired_src) = match self.core.contexts.get(&ctx_name) {
            Some(ctx) if ctx.state_rev > 0 && !wanted_origin.is_empty() => {
                if let Some(prebuilt) = ctx.origin_index.by_origin.get(&wanted_origin) {
                    (prebuilt.rev, Some(prebuilt.init_source.clone()))
                } else if let Some(&wipe_rev) = ctx.removed_origins_rev.get(&wanted_origin) {
                    (
                        wipe_rev,
                        Some(build_single_origin_local_storage_script(
                            &wanted_origin,
                            &[],
                            wipe_rev,
                        )),
                    )
                } else {
                    (ctx.state_rev, None)
                }
            }
            Some(ctx) => (ctx.state_rev, None),
            None => (0, None),
        };

        let desired_marker = desired_src.as_ref().map(|_| (wanted_origin, rev));
        if prev_installed == desired_marker
            && ((desired_marker.is_some() && has_prev_id)
                || (desired_marker.is_none() && !has_prev_id))
        {
            return Ok(());
        }

        if let Some(old_id) = self.core.tabs[tab_idx].init_script_id.take() {
            let _ = self.cdp()?.call(
                "Page.removeScriptToEvaluateOnNewDocument",
                json!({ "identifier": old_id }),
                Some(&sid),
                DEFAULT_CDP_TIMEOUT,
            );
        }
        self.core.tabs[tab_idx].installed_init_origin = None;

        if let Some(src) = desired_src {
            if let Ok(r) = self.cdp()?.call(
                "Page.addScriptToEvaluateOnNewDocument",
                json!({ "source": src, "worldName": ISOLATED_WORLD_NAME }),
                Some(&sid),
                DEFAULT_CDP_TIMEOUT,
            ) {
                self.core.tabs[tab_idx].init_script_id = r
                    .get("identifier")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string);
                if self.core.tabs[tab_idx].init_script_id.is_some() {
                    self.core.tabs[tab_idx].installed_init_origin = desired_marker;
                }
            }
        }
        Ok(())
    }

    pub(super) fn reconcile_tab_landed_origin(&mut self, tab_idx: usize) {
        let Some(tab) = self.core.tabs.get(tab_idx) else {
            return;
        };
        let sid = tab.session_id.clone();
        let ctx_name = tab.context_name.clone();

        let Ok((top_frame, _)) = self.query_frame_tree(&sid) else {
            return;
        };
        if !top_frame.url.is_empty() {
            if let Some(t) = self.core.tabs.get_mut(tab_idx) {
                t.url = top_frame.url.clone();
            }
        }
        if !(top_frame.url.starts_with("http://") || top_frame.url.starts_with("https://")) {
            let _ = self.prepare_tab_init_script_for_origin(tab_idx, "about:blank");
            return;
        }

        let landed_origin = normalize_origin(&top_frame.origin);
        if landed_origin.is_empty() {
            return;
        }

        let (rev, sync_opt) = match self.core.contexts.get(&ctx_name) {
            Some(ctx) if ctx.state_rev > 0 => {
                if let Some(prebuilt) = ctx.origin_index.by_origin.get(&landed_origin) {
                    (prebuilt.rev, Some(prebuilt.sync_source.clone()))
                } else if let Some(&wipe_rev) = ctx.removed_origins_rev.get(&landed_origin) {
                    (
                        wipe_rev,
                        Some(build_single_origin_local_storage_script(
                            &landed_origin,
                            &[],
                            wipe_rev,
                        )),
                    )
                } else {
                    (ctx.state_rev, None)
                }
            }
            _ => return,
        };

        let was_already_installed = self.core.tabs.get(tab_idx).is_some_and(|t| {
            t.init_script_id.is_some()
                && t.installed_init_origin
                    .as_ref()
                    .is_some_and(|(orig, r)| orig == &landed_origin && *r == rev)
        });

        let _ = self.prepare_tab_init_script_for_origin(tab_idx, &landed_origin);

        if !was_already_installed {
            if let Some(sync_src) = sync_opt {
                let _ = self.eval_in_isolated_world_strict(&sid, &top_frame.frame_id, &sync_src);
            }
        }
    }

    pub(super) fn record_default_state_meta(&mut self, state_path: &Path, state: &StorageState) {
        self.core.default_state_fingerprint = file_mtime_fingerprint(state_path);
        let mut counts: HashMap<String, usize> = HashMap::new();
        for c in &state.cookies {
            let dom = c.domain.trim().trim_start_matches('.').to_ascii_lowercase();
            if !dom.is_empty() {
                *counts.entry(dom).or_insert(0) += 1;
            }
        }
        self.core.default_state_host_cookies = counts;
    }

    pub(super) fn count_default_cookies_for_url(&self, url: &str) -> usize {
        let Some(host) = origin_host(url) else {
            return 0;
        };
        if host.is_empty() {
            return 0;
        }
        let mut total = 0usize;
        for (dom, cnt) in &self.core.default_state_host_cookies {
            if host_matches_domain(&host, dom) {
                total += cnt;
            }
        }
        total
    }

    pub(super) fn maybe_auto_reload_default_state(&mut self) -> Option<String> {
        let is_default = self
            .core.tabs
            .get(self.core.current_tab)
            .map(|t| t.context_name == "default")
            .unwrap_or(true);
        if !is_default {
            return None;
        }
        let state_path = self.core.active_default_storage_state.clone()?;
        let cur_fp = file_mtime_fingerprint(&state_path)?;
        if self.core.default_state_fingerprint == Some(cur_fp) {
            return None;
        }
        match load_storage_state_file(&state_path) {
            Ok(st) => {
                self.record_default_state_meta(&state_path, &st);
                match self.apply_storage_state_to_context("default", &st) {
                    Ok(summary) => {
                        if summary.dropped_invalid_cookies > 0 {
                            Some(format!(
                                "auto-reloaded {} cookie(s) from updated state file (droppedInvalidCookies={})",
                                summary.applied_cookies, summary.dropped_invalid_cookies
                            ))
                        } else {
                            Some(format!(
                                "auto-reloaded {} cookie(s) from updated state file",
                                summary.applied_cookies
                            ))
                        }
                    }
                    Err(_) => None,
                }
            }
            Err(_) => None,
        }
    }

    pub fn tool_set_storage_state(&mut self, filename: &str) -> Result<String, String> {
        let validated = validate_allowed_path(
            Path::new(filename),
            std::slice::from_ref(&self.core.cfg.output_dir),
            self.core.cfg.initial_storage_state.as_slice(),
        )?;
        let st = load_storage_state_file(&validated)?;
        self.ensure_started_with_state_hydration(false)?;
        let ctx_name = self
            .core.tabs
            .get(self.core.current_tab)
            .map(|t| t.context_name.clone())
            .unwrap_or_else(|| "default".to_string());
        let summary = self.apply_storage_state_to_context(&ctx_name, &st)?;
        if ctx_name == "default" {
            self.record_default_state_meta(&validated, &st);
            self.core.active_default_storage_state = Some(validated);
        }
        if summary.dropped_invalid_cookies > 0 {
            Ok(format!(
                "Loaded storage state into context '{}': {} cookie(s), {} origin(s) (droppedInvalidCookies={}).",
                ctx_name, summary.applied_cookies, summary.origins, summary.dropped_invalid_cookies
            ))
        } else {
            Ok(format!(
                "Loaded storage state into context '{}': {} cookie(s), {} origin(s).",
                ctx_name, summary.applied_cookies, summary.origins
            ))
        }
    }
}
