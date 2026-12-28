use super::BrowserManager;
use super::config::{DEFAULT_CDP_TIMEOUT, DEFAULT_MAX_SNAPSHOT_CHARS, ISOLATED_WORLD_NAME, SPA_HYDRATION_SETTLE_TIMEOUT};
use super::frames::{FrameTreeEntry, MAX_IFRAME_DEPTH, MAX_SAME_ORIGIN_IFRAMES, collect_frame_tree_hierarchy, iframe_describe_is_sandboxed_opaque, is_same_origin_http_iframe};
use super::params::BatchTarget;
use super::state::LastSnapshotState;
use crate::ax::{AxFindQuery, AxSnapshot, CachedAxTree, ChildFrameAxAttachment, ChildFrameAxKind, RefRegistry, SnapshotDiff, SnapshotEntry, SnapshotOptions, SubtreeSnapshotError, ax_nodes_contain_iframe, compute_snapshot_diff, find_in_ax_tree, format_ax_subtree_with_options, format_ax_tree_with_options, format_snapshot_diff, merge_iframe_ax_nodes, resolve_ax_target_backend_id};
use crate::cdp::{AxDeltaDrain, CdpPipeClient};
use crate::forms::unique_selector_for_object_js;
use serde_json::{Value, json};
use std::thread;
use std::collections::HashMap;
use std::time::{Duration, Instant};

impl super::state::TabAxState {
    fn publish_full_refs(&mut self, snap: &mut AxSnapshot) {
        self.ref_map = std::mem::take(&mut snap.ref_map);
        self.scope_ref_map = std::mem::take(&mut snap.scope_ref_map);
        self.ref_frame_map = std::mem::take(&mut snap.ref_frame_map);
        self.private_baseline = false;
    }
}

impl BrowserManager {
    pub(super) fn resolve_snapshot_options_with_chrome(
        &self,
        compact: Option<bool>,
        scope_modal: Option<bool>,
        include_chrome: Option<bool>,
    ) -> SnapshotOptions {
        let interactive_only = compact.unwrap_or(self.core.cfg.default_compact);
        let scope = scope_modal.unwrap_or(interactive_only);
        let collapse_chrome = interactive_only && !include_chrome.unwrap_or(false);
        SnapshotOptions {
            interactive_only,
            scope_modal: scope,
            collapse_chrome,
        }
    }

    pub(super) fn resolve_snapshot_options(
        &self,
        compact: Option<bool>,
        scope_modal: Option<bool>,
    ) -> SnapshotOptions {
        self.resolve_snapshot_options_with_chrome(compact, scope_modal, None)
    }

    pub(super) fn resolve_diff_mode(&self, diff: Option<bool>) -> bool {
        diff.unwrap_or(self.core.cfg.default_diff)
    }

    pub(super) fn enrich_ax_nodes_with_same_origin_iframes(
        &self,
        sid: &str,
        top_nodes: Vec<Value>,
    ) -> (Vec<Value>, bool) {
        if !ax_nodes_contain_iframe(&top_nodes) {
            return (top_nodes, false);
        }
        let Ok(cdp) = self.cdp() else {
            return (top_nodes, false);
        };
        let Ok(resp) = cdp.call(
            "Page.getFrameTree",
            json!({}),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        ) else {
            return (top_nodes, false);
        };
        let Some(root) = resp
            .get("frameTree")
            .and_then(|ft| collect_frame_tree_hierarchy(ft, true))
        else {
            return (top_nodes, false);
        };
        if root.children.is_empty() {
            return (top_nodes, false);
        }

        let top_frame = root.info.clone();
        let mut attachments: Vec<ChildFrameAxAttachment> = Vec::new();
        let mut same_origin_fetched: usize = 0;
        let mut current_level: Vec<&FrameTreeEntry> = root.children.iter().collect();

        for depth in 0..=MAX_IFRAME_DEPTH {
            if current_level.is_empty() {
                break;
            }
            let owner_calls: Vec<(&str, Value, Option<&str>)> = current_level
                .iter()
                .map(|entry| {
                    (
                        "DOM.getFrameOwner",
                        json!({ "frameId": entry.info.frame_id }),
                        Some(sid),
                    )
                })
                .collect();
            let Ok(owner_results) = cdp.call_pipelined(&owner_calls, DEFAULT_CDP_TIMEOUT) else {
                break;
            };

            let mut sandbox_candidates: Vec<(&FrameTreeEntry, i64)> = Vec::new();
            for (entry, owner_res) in current_level.iter().zip(owner_results) {
                let Some(owner_bid) = owner_res
                    .ok()
                    .and_then(|v| v.get("backendNodeId").and_then(Value::as_i64))
                else {
                    continue;
                };

                if !is_same_origin_http_iframe(&top_frame, &entry.info) {
                    // Fail-closed: NEVER call Accessibility.getFullAXTree or descend into
                    // cross-origin, opaque, or non-http(s) child frames.
                    let (boundary_label, sanitized_origin) = if entry.info.origin.is_empty()
                        || entry.info.origin == "null"
                        || !(entry.info.url.starts_with("http://")
                            || entry.info.url.starts_with("https://"))
                    {
                        ("opaque/sandboxed".to_string(), None)
                    } else {
                        ("cross-origin".to_string(), Some(entry.info.origin.clone()))
                    };
                    attachments.push(ChildFrameAxAttachment {
                        frame_id: entry.info.frame_id.clone(),
                        owner_backend_node_id: owner_bid,
                        kind: ChildFrameAxKind::IsolatedBoundary {
                            boundary_label,
                            sanitized_origin,
                        },
                    });
                    continue;
                }

                if depth >= MAX_IFRAME_DEPTH || same_origin_fetched >= MAX_SAME_ORIGIN_IFRAMES {
                    attachments.push(ChildFrameAxAttachment {
                        frame_id: entry.info.frame_id.clone(),
                        owner_backend_node_id: owner_bid,
                        kind: ChildFrameAxKind::IsolatedBoundary {
                            boundary_label: "iframe limit reached".to_string(),
                            sanitized_origin: None,
                        },
                    });
                    continue;
                }

                sandbox_candidates.push((entry, owner_bid));
            }

            if sandbox_candidates.is_empty() {
                break;
            }

            // Defense-in-depth: inspect owner <iframe> attributes via DOM.describeNode to block
            // sandboxed iframes without `allow-same-origin` even if engine frameTree omitted null origin.
            let desc_calls: Vec<(&str, Value, Option<&str>)> = sandbox_candidates
                .iter()
                .map(|&(_, bid)| {
                    (
                        "DOM.describeNode",
                        json!({ "backendNodeId": bid, "depth": 0 }),
                        Some(sid),
                    )
                })
                .collect();
            let Ok(desc_results) = cdp.call_pipelined(&desc_calls, DEFAULT_CDP_TIMEOUT) else {
                break;
            };

            let mut verified_same_origin: Vec<(&FrameTreeEntry, i64)> = Vec::new();
            for ((entry, owner_bid), desc_res) in sandbox_candidates.into_iter().zip(desc_results) {
                match desc_res {
                    Ok(desc_val) if iframe_describe_is_sandboxed_opaque(&desc_val) => {
                        attachments.push(ChildFrameAxAttachment {
                            frame_id: entry.info.frame_id.clone(),
                            owner_backend_node_id: owner_bid,
                            kind: ChildFrameAxKind::IsolatedBoundary {
                                boundary_label: "opaque/sandboxed".to_string(),
                                sanitized_origin: None,
                            },
                        });
                    }
                    Ok(_) => {
                        if same_origin_fetched < MAX_SAME_ORIGIN_IFRAMES {
                            same_origin_fetched += 1;
                            verified_same_origin.push((entry, owner_bid));
                        } else {
                            attachments.push(ChildFrameAxAttachment {
                                frame_id: entry.info.frame_id.clone(),
                                owner_backend_node_id: owner_bid,
                                kind: ChildFrameAxKind::IsolatedBoundary {
                                    boundary_label: "iframe limit reached".to_string(),
                                    sanitized_origin: None,
                                },
                            });
                        }
                    }
                    Err(_) => {
                        // Fail-closed if owner element cannot be inspected (e.g. detached mid-flight).
                    }
                }
            }

            if verified_same_origin.is_empty() {
                break;
            }

            let ax_calls: Vec<(&str, Value, Option<&str>)> = verified_same_origin
                .iter()
                .map(|&(entry, _)| {
                    (
                        "Accessibility.getFullAXTree",
                        json!({ "frameId": entry.info.frame_id }),
                        Some(sid),
                    )
                })
                .collect();
            let Ok(ax_results) = cdp.call_pipelined(&ax_calls, DEFAULT_CDP_TIMEOUT) else {
                break;
            };

            let mut next_level: Vec<&FrameTreeEntry> = Vec::new();
            for ((entry, owner_bid), ax_res) in verified_same_origin.into_iter().zip(ax_results) {
                if let Ok(ax_val) = ax_res {
                    if let Some(nodes) = ax_val.get("nodes").and_then(Value::as_array) {
                        if !nodes.is_empty() {
                            attachments.push(ChildFrameAxAttachment {
                                frame_id: entry.info.frame_id.clone(),
                                owner_backend_node_id: owner_bid,
                                kind: ChildFrameAxKind::SameOrigin {
                                    nodes: nodes.clone(),
                                },
                            });
                            next_level.extend(entry.children.iter());
                        }
                    }
                }
            }
            current_level = next_level;
        }

        let merged = merge_iframe_ax_nodes(top_nodes, &attachments);
        (merged, true)
    }

    pub(super) fn format_ax_nodes(
        &mut self,
        ax: &Value,
        max_chars: usize,
        opts: SnapshotOptions,
        reset_refs: bool,
    ) -> AxSnapshot {
        let nodes = ax
            .get("nodes")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let cur_nav_seq = self
            .current_session_id()
            .ok()
            .and_then(|sid| self.cdp().ok().map(|c| c.current_nav_start_seq(&sid)))
            .unwrap_or(0);
        let mut fallback_reg = RefRegistry::new();
        if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
            if reset_refs {
                tab.ax.ref_registry.reset();
            }
            let mut s = format_ax_tree_with_options(nodes, max_chars, opts, &mut tab.ax.ref_registry);
            if !tab.ax.private_baseline {
                tab.ax.publish_full_refs(&mut s);
            }
            tab.ax.ref_top_nav_seq = cur_nav_seq;
            s
        } else {
            format_ax_tree_with_options(nodes, max_chars, opts, &mut fallback_reg)
        }
    }

    pub(super) fn store_ax_nodes_in_cache(
        &mut self,
        nodes: Vec<Value>,
        ax_seq: u64,
        load_seq: u64,
        mut_seq: u64,
        has_child_frames: bool,
    ) -> Option<Value> {
        // Bound Rust wrapper RAM across many open tabs (e.g. 24-48+ heavy-DOM contexts) by
        // retaining the raw CachedAxTree only on the active tab while keeping lightweight
        // ref_map/last_snapshot state on background tabs.
        let active_idx = self.core.current_tab;
        for (idx, tab) in self.core.tabs.iter_mut().enumerate() {
            if idx != active_idx {
                tab.ax.ax_cache = None;
            }
        }
        let Some(tab) = self.core.tabs.get_mut(active_idx) else {
            return Some(json!({ "nodes": nodes }));
        };
        tab.ax.ax_dirty_without_events = false;
        tab.ax.has_child_frames = has_child_frames;
        if nodes.is_empty() {
            tab.ax.ax_cache = None;
            return Some(json!({ "nodes": [] }));
        }
        if !has_child_frames {
            match CachedAxTree::try_from_full_nodes(nodes, ax_seq, load_seq, mut_seq) {
                Ok(c) => {
                    tab.ax.ax_cache = Some(c);
                    return None;
                }
                Err(orig_nodes) => {
                    tab.ax.ax_cache = None;
                    return Some(json!({ "nodes": orig_nodes }));
                }
            }
        }
        tab.ax.ax_cache = None;
        Some(json!({ "nodes": nodes }))
    }

    pub(super) fn can_reuse_or_patch_ax_cache(&self, sid: &str) -> bool {
        let Ok(cdp) = self.cdp() else {
            return false;
        };
        let Some(tab) = self.core.tabs.get(self.core.current_tab) else {
            return false;
        };
        if tab.ax.has_child_frames {
            return false;
        }
        let Some(ref cache) = tab.ax.ax_cache else {
            return false;
        };
        if cdp.ax_events_supported(sid) {
            cdp.can_sync_ax_incrementally(sid, cache.ax_seq)
        } else {
            !tab.ax.ax_dirty_without_events
                && cache.load_seq == cdp.current_load_seq(sid)
                && cache.mutation_seq == cdp.current_mutation_seq(sid)
        }
    }

    /// Synchronize `tab.ax.ax_cache` via incremental `Accessibility.nodesUpdated` deltas (or 0-RTT
    /// sequence check when clean), falling back to `Accessibility.getFullAXTree` only on cold start,
    /// top-level navigation, child-frame presence, delta queue overflow, or oversized (>16,384-node) trees.
    /// Returns `Ok(None)` when `tab.ax.ax_cache` holds the authoritative tree, or `Ok(Some(ax))` when
    /// an oversized or iframe-merged tree is returned directly.
    pub(super) fn ensure_synced_ax_cache(&mut self, sid: &str) -> Result<Option<Value>, String> {
        let has_child_frames = self
            .core.tabs
            .get(self.core.current_tab)
            .is_some_and(|t| t.ax.has_child_frames);
        let (load_seq, mut_seq, ax_supported) = {
            let c = self.cdp()?;
            (
                c.current_load_seq(sid),
                c.current_mutation_seq(sid),
                c.ax_events_supported(sid),
            )
        };

        if !has_child_frames {
            if ax_supported {
                if let Some(cached_seq) = self
                    .core.tabs
                    .get(self.core.current_tab)
                    .and_then(|t| t.ax.ax_cache.as_ref().map(|c| c.ax_seq))
                {
                    let drain = self.cdp()?.drain_ax_deltas(sid, cached_seq);
                    match drain {
                        AxDeltaDrain::UpToDate(_) => {
                            if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
                                tab.ax.ax_dirty_without_events = false;
                                if let Some(ref mut c) = tab.ax.ax_cache {
                                    c.mark_observed(load_seq, mut_seq);
                                }
                            }
                            return Ok(None);
                        }
                        AxDeltaDrain::Deltas { patches, seq } => {
                            let patched_ok = self
                                .core.tabs
                                .get_mut(self.core.current_tab)
                                .and_then(|t| {
                                    t.ax.ax_dirty_without_events = false;
                                    t.ax.ax_cache.as_mut().map(|c| {
                                        c.apply_nodes_updated(&patches, seq, load_seq, mut_seq)
                                    })
                                })
                                .unwrap_or(false);
                            if patched_ok {
                                let now_has_iframe = self
                                    .core.tabs
                                    .get(self.core.current_tab)
                                    .and_then(|t| t.ax.ax_cache.as_ref())
                                    .is_some_and(|c| ax_nodes_contain_iframe(c.nodes()));
                                if !now_has_iframe {
                                    return Ok(None);
                                }
                            }
                        }
                        AxDeltaDrain::NeedsFullReload { .. } => {}
                    }
                }
            } else if let Some(tab) = self.core.tabs.get(self.core.current_tab) {
                if !tab.ax.ax_dirty_without_events {
                    if let Some(ref cache) = tab.ax.ax_cache {
                        if cache.load_seq == load_seq && cache.mutation_seq == mut_seq {
                            return Ok(None);
                        }
                    }
                }
            }
        }

        let (sync_seq, ax, f_load, f_mut) = {
            let c = self.cdp()?;
            let s_seq = c.begin_ax_full_tree_sync(sid);
            let val = c.call(
                "Accessibility.getFullAXTree",
                json!({}),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )?;
            (
                s_seq,
                val,
                c.current_load_seq(sid),
                c.current_mutation_seq(sid),
            )
        };
        let top_nodes = ax
            .get("nodes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let (merged_nodes, found_child_frames) =
            self.enrich_ax_nodes_with_same_origin_iframes(sid, top_nodes);
        Ok(self.store_ax_nodes_in_cache(merged_nodes, sync_seq, f_load, f_mut, found_child_frames))
    }

    pub(super) fn format_cached_or_overflow_ax(
        &mut self,
        overflow_ax: Option<&Value>,
        max_chars: usize,
        opts: SnapshotOptions,
        reset_refs: bool,
    ) -> AxSnapshot {
        if let Some(ax) = overflow_ax {
            return self.format_ax_nodes(ax, max_chars, opts, reset_refs);
        }
        let cur_nav_seq = self
            .current_session_id()
            .ok()
            .and_then(|sid| self.cdp().ok().map(|c| c.current_nav_start_seq(&sid)))
            .unwrap_or(0);
        let mut fallback_reg = RefRegistry::new();
        if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
            if reset_refs {
                tab.ax.ref_registry.reset();
            }
            let nodes: &[Value] = tab.ax.ax_cache.as_ref().map_or(&[], CachedAxTree::nodes);
            let mut s = format_ax_tree_with_options(nodes, max_chars, opts, &mut tab.ax.ref_registry);
            if !tab.ax.private_baseline {
                tab.ax.publish_full_refs(&mut s);
            }
            tab.ax.ref_top_nav_seq = cur_nav_seq;
            s
        } else {
            format_ax_tree_with_options(&[], max_chars, opts, &mut fallback_reg)
        }
    }

    pub(super) fn capture_snapshot(
        &mut self,
        max_chars: usize,
        opts: SnapshotOptions,
        reset_refs: bool,
    ) -> Result<AxSnapshot, String> {
        let sid = self.current_session_id()?;
        let overflow_ax = self.ensure_synced_ax_cache(&sid)?;
        Ok(self.format_cached_or_overflow_ax(overflow_ax.as_ref(), max_chars, opts, reset_refs))
    }

    pub(super) fn capture_settled_snapshot(
        &mut self,
        max_chars: usize,
        opts: SnapshotOptions,
        settle_spa: bool,
        force_reset_refs: bool,
        reset_if_url_ne: Option<&str>,
    ) -> Result<(String, String, AxSnapshot), String> {
        let sid = self.current_session_id()?;
        let cur_seqs = (
            self.cdp()?.current_load_seq(&sid),
            self.cdp()?.current_mutation_seq(&sid),
        );
        let taken_fresh = self
            .core.tabs
            .get_mut(self.core.current_tab)
            .and_then(|t| t.fresh_meta.take())
            .filter(|(seqs, _, _, _)| *seqs == cur_seqs);

        let (mut url, mut title, mut ready_state, mut snap) = if let Some((_, u, t, rs)) =
            taken_fresh
        {
            let reset_refs = force_reset_refs || reset_if_url_ne.is_some_and(|prev| prev != u);
            let s = self.capture_snapshot(max_chars, opts, reset_refs)?;
            (u, t, rs, s)
        } else {
            let warm_handles = {
                let cdp = self.cdp()?;
                cdp.cached_top_frame(&sid).and_then(|(fid, curl)| {
                    cdp.get_isolated_world(&sid, &fid, ISOLATED_WORLD_NAME)
                        .map(|cid| (fid, curl, cid))
                })
            };
            if let Some((top_fid, cached_url, ctx_id)) = warm_handles {
                let can_skip_full_ax = self.can_reuse_or_patch_ax_cache(&sid);
                let meta_eval_params = json!({
                    "expression": "({href: String(location.href || ''), title: String(document.title || ''), readyState: String(document.readyState || '')})",
                    "contextId": ctx_id,
                    "returnByValue": true,
                });

                let (ev_res, ax_opt_with_seq) = if can_skip_full_ax {
                    let ev = self.cdp()?.call(
                        "Runtime.evaluate",
                        meta_eval_params,
                        Some(sid.as_str()),
                        DEFAULT_CDP_TIMEOUT,
                    );
                    (ev, None)
                } else {
                    let sync_seq = self.cdp()?.begin_ax_full_tree_sync(&sid);
                    let batch = [
                        ("Runtime.evaluate", meta_eval_params, Some(sid.as_str())),
                        ("Accessibility.getFullAXTree", json!({}), Some(sid.as_str())),
                    ];
                    let mut res_iter = self
                        .cdp()?
                        .call_pipelined(&batch, DEFAULT_CDP_TIMEOUT)?
                        .into_iter();
                    let ev_r = res_iter
                        .next()
                        .unwrap_or_else(|| Err("missing pipelined meta response".to_string()));
                    let ax_r = res_iter
                        .next()
                        .unwrap_or_else(|| Err("missing pipelined AXTree response".to_string()));
                    (ev_r, Some((sync_seq, ax_r)))
                };

                if let Err(ref e) = ev_res {
                    if Self::is_missing_context_before_exec_error(e)
                        || Self::is_destroyed_during_exec_error(e)
                    {
                        if let Ok(c) = self.cdp() {
                            c.invalidate_isolated_world(
                                &sid,
                                &top_fid,
                                ISOLATED_WORLD_NAME,
                                ctx_id,
                            );
                        }
                    }
                }

                let fast_meta = ev_res.ok().and_then(|ev| {
                    if ev.get("exceptionDetails").is_some() {
                        return None;
                    }
                    let val = ev.pointer("/result/value")?;
                    let href = val.get("href").and_then(|v| v.as_str()).unwrap_or("");
                    if href != cached_url {
                        return None;
                    }
                    let t = val
                        .get("title")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let rs = val
                        .get("readyState")
                        .and_then(|v| v.as_str())
                        .unwrap_or("complete")
                        .to_string();
                    Some((cached_url, t, rs))
                });

                let (u, t, rs) = if let Some((u, t, rs)) = fast_meta {
                    if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
                        if !u.is_empty() {
                            tab.url = u.clone();
                        }
                        tab.title = t.clone();
                    }
                    (u, t, rs)
                } else {
                    let synced = self.sync_current_page_meta()?;
                    self.clear_current_tab_fresh_meta();
                    synced
                };

                let reset_refs = force_reset_refs || reset_if_url_ne.is_some_and(|prev| prev != u);
                let s = match ax_opt_with_seq {
                    Some((sync_seq, Ok(ax_val))) => {
                        let (f_load, f_mut) = self
                            .cdp()
                            .map(|c| (c.current_load_seq(&sid), c.current_mutation_seq(&sid)))
                            .unwrap_or(cur_seqs);
                        let top_nodes = ax_val
                            .get("nodes")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        let (merged_nodes, found_child_frames) =
                            self.enrich_ax_nodes_with_same_origin_iframes(&sid, top_nodes);
                        let overflow = self.store_ax_nodes_in_cache(
                            merged_nodes,
                            sync_seq,
                            f_load,
                            f_mut,
                            found_child_frames,
                        );
                        self.format_cached_or_overflow_ax(
                            overflow.as_ref(),
                            max_chars,
                            opts,
                            reset_refs,
                        )
                    }
                    _ => self.capture_snapshot(max_chars, opts, reset_refs)?,
                };
                (u, t, rs, s)
            } else {
                let (u, t, rs) = self.sync_current_page_meta()?;
                self.clear_current_tab_fresh_meta();
                let reset_refs = force_reset_refs || reset_if_url_ne.is_some_and(|prev| prev != u);
                let s = self.capture_snapshot(max_chars, opts, reset_refs)?;
                (u, t, rs, s)
            }
        };

        let is_http = url.starts_with("http://") || url.starts_with("https://");
        if settle_spa && is_http && (snap.looks_like_loading_shell || ready_state != "complete") {
            let deadline = Instant::now() + SPA_HYDRATION_SETTLE_TIMEOUT;
            let mut last_mut_seq = self
                .cdp()
                .map(|c| c.current_mutation_seq(&sid))
                .unwrap_or(0);
            let mut last_load_seq = self.cdp().map(|c| c.current_load_seq(&sid)).unwrap_or(0);
            while Instant::now() < deadline
                && (snap.looks_like_loading_shell || ready_state != "complete")
            {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                let step_wait = rem.min(Duration::from_millis(120));
                let advanced = if let Ok(c) = self.cdp() {
                    let adv = c.wait_for_mutation_advance(&sid, last_mut_seq, step_wait);
                    if adv {
                        // Coalesce hydration bursts within a 12ms quiet window (capped at 24ms).
                        let coalesce_cap = Instant::now() + Duration::from_millis(24).min(rem);
                        while Instant::now() < coalesce_cap {
                            let cur_m = c.current_mutation_seq(&sid);
                            let q_wait = coalesce_cap
                                .saturating_duration_since(Instant::now())
                                .min(Duration::from_millis(12));
                            if q_wait.is_zero() || !c.wait_for_mutation_advance(&sid, cur_m, q_wait)
                            {
                                break;
                            }
                        }
                    }
                    adv
                } else {
                    thread::sleep(step_wait);
                    false
                };
                let cur_load_seq = self
                    .cdp()
                    .map(|c| c.current_load_seq(&sid))
                    .unwrap_or(last_load_seq);
                last_mut_seq = self
                    .cdp()
                    .map(|c| c.current_mutation_seq(&sid))
                    .unwrap_or(last_mut_seq);
                let load_advanced = cur_load_seq != last_load_seq;
                last_load_seq = cur_load_seq;

                let prev_ready_state = ready_state.clone();
                if let Ok((u, t, rs)) = self.sync_current_page_meta() {
                    self.clear_current_tab_fresh_meta();
                    url = u;
                    title = t;
                    ready_state = rs;
                }
                // If we already rendered real content (not a loading shell) and are only waiting
                // for subresources (`readyState != "complete"`), skip redundant full-DOM AX grabs
                // on quiet ticks where neither mutations/load events nor readyState changed.
                // Conversely, when `looks_like_loading_shell` is true (<=2 content nodes), always
                // poll `getFullAXTree` on the 120ms cadence because Chromium does not emit
                // `Accessibility.nodesUpdated` or `DOM.*` events for nested subtree hydration.
                if !snap.looks_like_loading_shell
                    && !advanced
                    && !load_advanced
                    && ready_state == prev_ready_state
                    && ready_state != "complete"
                {
                    continue;
                }
                if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
                    tab.ax.ax_dirty_without_events = true;
                    tab.ax.ax_cache = None;
                }
                if let Ok(next_snap) = self.capture_snapshot(max_chars, opts, false) {
                    let improved = next_snap.content_lines > snap.content_lines
                        || !next_snap.looks_like_loading_shell;
                    snap = next_snap;
                    if improved && !snap.looks_like_loading_shell && ready_state == "complete" {
                        break;
                    }
                }
            }
        }
        Ok((url, title, snap))
    }

    pub(super) fn append_compact_static_text_note(out: &mut String, opts: SnapshotOptions, omitted: usize) {
        if opts.interactive_only && omitted >= 3 {
            out.push_str(&format!(
                "_Note: compact snapshot omitted {} static text block(s); pass extract=\"markdown\" on navigate/click or call browser_extract_markdown / browser_snapshot(compact=false) to read full card/body text._\n",
                omitted
            ));
        }
    }

    pub(super) fn strip_compact_static_text_note(out: &mut String) {
        if let Some(pos) = out.find("_Note: compact snapshot omitted ") {
            let end = out[pos..]
                .find('\n')
                .map(|off| pos + off + 1)
                .unwrap_or(out.len());
            out.replace_range(pos..end, "");
        }
    }

    pub(super) fn looks_like_playwright_pseudo_selector(sel: &str) -> bool {
        sel.contains(":has-text(")
            || sel.contains(":text(")
            || sel.contains(":text-is(")
            || sel.starts_with("text=")
            || sel.starts_with("xpath=")
            || sel.contains(">>")
    }

    pub(super) fn format_page_header(url: &str, title: &str, snap: Option<&AxSnapshot>) -> String {
        let mut out = format!("### Page\n- Page URL: {}\n- Page Title: {}\n", url, title);
        if let Some(s) = snap {
            if let Some(ref root_lbl) = s.scoped_root_label {
                out.push_str(&format!("- Scoped Subtree: {}\n", root_lbl));
            } else if s.modal_scoped {
                if let Some(ref m) = s.active_modal {
                    out.push_str(&format!(
                        "- Active Modal: \"{}\" (scoped; {} background control(s) suppressed)\n",
                        m, s.obscured_interactive_count
                    ));
                }
            }
            if s.same_origin_iframe_count > 0 || s.isolated_iframe_count > 0 {
                out.push_str(&format!(
                    "- Iframes: {} same-origin traversed, {} isolated\n",
                    s.same_origin_iframe_count, s.isolated_iframe_count
                ));
            }
        }
        out
    }

    pub(super) fn record_last_snapshot(
        &mut self,
        url: String,
        title: String,
        entries: Vec<SnapshotEntry>,
        active_modal: Option<String>,
        opts: SnapshotOptions,
        truncated: bool,
    ) {
        if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
            tab.ax.last_snapshot = Some(LastSnapshotState {
                url,
                title,
                entries,
                active_modal,
                opts,
                truncated,
            });
        }
    }

    // Populate a diff baseline after navigate(snapshot=false) so the first action
    // still detects UI changes and in-flight no-op writes consistently.
    pub(super) fn ensure_baseline_snapshot(&mut self, opts: SnapshotOptions) {
        let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) else {
            return;
        };
        if tab.ax.last_snapshot.is_some() {
            return;
        }
        // Keep comparison data separate from handles issued to the caller.
        tab.ax.private_baseline = true;
        if let Ok((url, title, snap)) = self.capture_settled_snapshot(
            DEFAULT_MAX_SNAPSHOT_CHARS,
            opts,
            false,
            false,
            None,
        ) {
            self.record_last_snapshot(
                url,
                title,
                snap.entries,
                snap.active_modal,
                opts,
                snap.truncated,
            );
        }
    }

    // A diff after snapshot=false must not expose the entire internal AX map.
    // Only a full public snapshot ends this restriction. Normal snapshots keep
    // the existing O(1) map swap and never need to inspect the diff here.
    pub(super) fn publish_visible_refs(
        &mut self,
        snap: &mut AxSnapshot,
        diff: Option<&SnapshotDiff>,
        max_chars: usize,
    ) {
        let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) else {
            return;
        };
        let ax = &mut tab.ax;
        if !ax.private_baseline {
            return;
        }
        let Some(diff) = diff else {
            ax.publish_full_refs(snap);
            return;
        };
        ax.ref_map.retain(|k, v| snap.ref_map.get(k) == Some(v));
        ax.scope_ref_map.retain(|k, v| snap.scope_ref_map.get(k) == Some(v));
        ax.ref_frame_map.retain(|k, v| snap.ref_frame_map.get(k) == Some(v));
        let mut used = 0;
        for entry in &diff.added {
            used += 3 + entry.rendered.len(); // Same budget as format_snapshot_diff.
            if used > max_chars {
                break;
            }
            // Only read the generated suffix, never ref-like text in a control label.
            let suffix = &entry.rendered[entry.key_len as usize..];
            if let Some(id) = suffix.strip_prefix(" [ref=").and_then(|s| s.strip_suffix(']')) {
                if let Some((k, v)) = snap.ref_map.remove_entry(id) {
                    ax.ref_map.insert(k, v);
                }
                if let Some((k, v)) = snap.scope_ref_map.remove_entry(id) {
                    ax.scope_ref_map.insert(k, v);
                }
                if let Some((k, v)) = snap.ref_frame_map.remove_entry(id) {
                    ax.ref_frame_map.insert(k, v);
                }
            } else if let Some(id) = entry
                .rendered
                .strip_suffix(" controls collapsed; pass includeChrome=true or use browser_find)")
                .and_then(|s| s.rsplit_once(" [ref="))
                .and_then(|(_, tail)| tail.split_once("] ("))
                .filter(|(_, count)| !count.is_empty() && count.bytes().all(|b| b.is_ascii_digit()))
                .map(|(id, _)| id)
            {
                // Collapsed landmarks can only expose their own scope ref, never actionable refs.
                if let Some((k, v)) = snap.scope_ref_map.remove_entry(id) {
                    ax.scope_ref_map.insert(k, v);
                    if let Some((fk, fv)) = snap.ref_frame_map.remove_entry(id) {
                        ax.ref_frame_map.insert(fk, fv);
                    }
                }
            }
        }
    }

    pub(super) fn resolve_target_on_cdp(
        cdp: &CdpPipeClient,
        sid: &str,
        ref_map: Option<&HashMap<String, i64>>,
        scope_ref_map: Option<&HashMap<String, i64>>,
        selector_ref_map: Option<&HashMap<String, String>>,
        ref_id: Option<&str>,
        selector: Option<&str>,
    ) -> Result<String, String> {
        if let Some(r) = ref_id.filter(|s| !s.is_empty()) {
            if let Some(bid) = ref_map.and_then(|m| m.get(r).copied()) {
                let resolved = cdp.call(
                    "DOM.resolveNode",
                    json!({ "backendNodeId": bid }),
                    Some(sid),
                    DEFAULT_CDP_TIMEOUT,
                )?;
                return resolved
                    .pointer("/object/objectId")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .ok_or_else(|| format!("Failed to resolve DOM node for ref '{}'", r));
            }

            if scope_ref_map.is_some_and(|m| m.contains_key(r)) {
                return Err(format!(
                    "Element ref '{}' is a structural container ref for browser_snapshot(ref=...), not an interactive control; snapshot it to obtain clickable [ref=eN] handles",
                    r
                ));
            }

            if let Some(mapped_sel) = selector_ref_map.and_then(|m| m.get(r).cloned()) {
                let expr = format!(
                    "document.querySelector({})",
                    serde_json::to_string(&mapped_sel).unwrap_or_else(|_| "\"\"".to_string())
                );
                let ev = cdp.call(
                    "Runtime.evaluate",
                    json!({ "expression": expr, "returnByValue": false }),
                    Some(sid),
                    DEFAULT_CDP_TIMEOUT,
                )?;
                return ev
                    .pointer("/result/objectId")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .ok_or_else(|| {
                        format!(
                            "Failed to resolve DOM node for ref '{}' (page may have updated)",
                            r
                        )
                    });
            }

            return Err(format!(
                "Element ref '{}' not found in current snapshot (run browser_snapshot, browser_inspect_forms, or browser_extract_table first)",
                r
            ));
        }

        if let Some(sel) = selector.filter(|s| !s.is_empty()) {
            let expr = format!(
                "document.querySelector({})",
                serde_json::to_string(sel).unwrap_or_else(|_| "\"\"".to_string())
            );
            let ev = cdp.call(
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": false }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )?;
            if let Some(exc) = ev.get("exceptionDetails") {
                if Self::looks_like_playwright_pseudo_selector(sel) {
                    return Err(format!(
                        "Invalid CSS selector '{}': Playwright pseudo-selectors (:has-text, text=, xpath=, >>) are not valid CSS. Use [ref=eN] from snapshot or locate the control with browser_find.",
                        sel
                    ));
                }
                return Err(format!("Invalid CSS selector '{}': {}", sel, exc));
            }
            return ev
                .pointer("/result/objectId")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| {
                    if Self::looks_like_playwright_pseudo_selector(sel) {
                        format!(
                            "No element matched '{}': Playwright pseudo-selectors (:has-text, text=, xpath=, >>) are not valid CSS. Use [ref=eN] from snapshot or locate the control with browser_find.",
                            sel
                        )
                    } else {
                        format!("No element matched CSS selector '{}'", sel)
                    }
                });
        }

        Err("Either 'ref' or 'selector' is required".to_string())
    }

    pub(super) fn resolve_target_object_id(
        &self,
        sid: &str,
        ref_id: Option<&str>,
        selector: Option<&str>,
    ) -> Result<String, String> {
        let tab = self.core.tabs.get(self.core.current_tab);
        Self::resolve_target_on_cdp(
            self.cdp()?,
            sid,
            tab.map(|t| &t.ax.ref_map),
            tab.map(|t| &t.ax.scope_ref_map),
            tab.map(|t| &t.ax.selector_ref_map),
            ref_id,
            selector,
        )
    }

    pub(super) fn resolve_batch_target_object_id(
        &self,
        sid: &str,
        target: &BatchTarget,
    ) -> Result<String, String> {
        if target.ref_id.is_some() {
            return self.resolve_target_object_id(
                sid,
                target.ref_id.as_deref(),
                target.selector.as_deref(),
            );
        }
        if let Some(ref sel) = target.selector {
            match self.resolve_target_object_id(sid, None, Some(sel.as_str())) {
                Ok(oid) => return Ok(oid),
                Err(sel_err) => {
                    if target.role.is_none() && target.text.is_none() {
                        return Err(sel_err);
                    }
                }
            }
        }
        let cdp = self.cdp()?;

        // 1. Zero-RTT resolution from fresh per-tab CachedAxTree when up-to-date.
        let mut cached_root_bid: Option<i64> = None;
        let mut no_active_modal = true;
        if let Some(tab) = self.core.tabs.get(self.core.current_tab) {
            no_active_modal = tab
                .ax.last_snapshot
                .as_ref()
                .is_none_or(|s| s.active_modal.is_none());
            if let Some(ref cache) = tab.ax.ax_cache {
                cached_root_bid = cache.root_backend_node_id();
                let cache_fresh = if cdp.ax_events_supported(sid) {
                    cdp.is_ax_cache_up_to_date(sid, cache.ax_seq)
                } else {
                    !tab.ax.ax_dirty_without_events
                        && cache.load_seq == cdp.current_load_seq(sid)
                        && cache.mutation_seq == cdp.current_mutation_seq(sid)
                };
                if cache_fresh {
                    if let Some(bid) = resolve_ax_target_backend_id(
                        cache.nodes(),
                        target.role.as_deref(),
                        target.text.as_deref(),
                        target.nth,
                    ) {
                        let resolved = cdp.call(
                            "DOM.resolveNode",
                            json!({ "backendNodeId": bid }),
                            Some(sid),
                            DEFAULT_CDP_TIMEOUT,
                        )?;
                        if let Some(oid) =
                            resolved.pointer("/object/objectId").and_then(Value::as_str)
                        {
                            return Ok(oid.to_string());
                        }
                    }
                }
            }
        }

        // 2. Targeted Accessibility.queryAXTree (<1 KB vs 1.07 MB) when no modal scopes the page.
        if no_active_modal {
            if let Some(root_bid) = cached_root_bid {
                let mut q_params = json!({ "backendNodeId": root_bid });
                if let Some(ref r) = target.role {
                    q_params["role"] = Value::String(r.clone());
                }
                if let Some(ref t) = target.text {
                    q_params["accessibleName"] = Value::String(t.clone());
                }
                if let Ok(q_res) = cdp.call(
                    "Accessibility.queryAXTree",
                    q_params,
                    Some(sid),
                    DEFAULT_CDP_TIMEOUT,
                ) {
                    let q_nodes = q_res
                        .get("nodes")
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    if let Some(bid) = resolve_ax_target_backend_id(
                        q_nodes,
                        target.role.as_deref(),
                        target.text.as_deref(),
                        target.nth,
                    ) {
                        let resolved = cdp.call(
                            "DOM.resolveNode",
                            json!({ "backendNodeId": bid }),
                            Some(sid),
                            DEFAULT_CDP_TIMEOUT,
                        )?;
                        if let Some(oid) =
                            resolved.pointer("/object/objectId").and_then(Value::as_str)
                        {
                            return Ok(oid.to_string());
                        }
                    }
                }
            }
        }

        // 3. Authoritative fallback to Accessibility.getFullAXTree.
        let ax = cdp.call(
            "Accessibility.getFullAXTree",
            json!({}),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        let nodes = ax
            .get("nodes")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let bid = resolve_ax_target_backend_id(
            nodes,
            target.role.as_deref(),
            target.text.as_deref(),
            target.nth,
        )
        .ok_or_else(|| format!("No visible element matched {}", target.display_label()))?;
        let resolved = cdp.call(
            "DOM.resolveNode",
            json!({ "backendNodeId": bid }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        resolved
            .pointer("/object/objectId")
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
            .ok_or_else(|| format!("Failed to resolve DOM node for {}", target.display_label()))
    }

    pub(super) fn export_portable_selector_from_current_tab(&self, sid: &str, ref_id: &str) -> Option<String> {
        let tab = self.core.tabs.get(self.core.current_tab)?;
        self.export_portable_selector_from_tab(tab, sid, ref_id)
    }

    pub(super) fn export_portable_selector_from_tab(
        &self,
        tab: &super::state::TabState,
        sid: &str,
        ref_id: &str,
    ) -> Option<String> {
        if tab.ax.ref_frame_map.contains_key(ref_id) {
            return None;
        }
        if let Some(mapped) = tab.ax.selector_ref_map.get(ref_id) {
            return Some(mapped.clone());
        }
        let bid = tab.ax.ref_map.get(ref_id).copied()?;
        let cdp = self.cdp().ok()?;
        let resolved = cdp
            .call(
                "DOM.resolveNode",
                json!({ "backendNodeId": bid }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )
            .ok()?;
        let obj_id = resolved.pointer("/object/objectId")?.as_str()?;
        let sel_res = cdp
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
        sel_res
            .pointer("/result/value")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    }

    pub fn tool_snapshot(
        &mut self,
        max_chars: usize,
        compact: Option<bool>,
        diff: Option<bool>,
        scope_modal: Option<bool>,
        include_chrome: Option<bool>,
    ) -> Result<String, String> {
        self.tool_snapshot_with_ref(max_chars, compact, diff, scope_modal, include_chrome, None)
    }

    pub fn tool_snapshot_with_ref(
        &mut self,
        max_chars: usize,
        compact: Option<bool>,
        diff: Option<bool>,
        scope_modal: Option<bool>,
        include_chrome: Option<bool>,
        root_ref: Option<&str>,
    ) -> Result<String, String> {
        self.ensure_started()?;
        self.clear_current_tab_fresh_meta();
        let opts = self.resolve_snapshot_options_with_chrome(compact, scope_modal, include_chrome);
        // Explicit `browser_snapshot` defaults to full view unless `diff=true` is explicitly passed.
        let diff_mode = diff.unwrap_or(false);
        let Some(raw_ref) = root_ref else {
            let mut out =
                self.format_page_response(true, max_chars, false, opts, diff_mode, false)?;
            if let Some(lh) = self.detect_zero_layout_virtual_list_hint(true) {
                Self::insert_header_lines(&mut out, &lh);
            }
            return Ok(out);
        };

        let r = raw_ref.trim();
        if r.is_empty() {
            return Err(
                "Parameter 'ref' must be a non-empty snapshot element ref (e.g. 'e1' or 'c1')"
                    .to_string(),
            );
        }

        let sid = self.current_session_id()?;
        let (url, title, _) = self.sync_current_page_meta()?;
        let cur_nav_seq = self.cdp()?.current_nav_start_seq(&sid);

        enum SubtreeRefSource {
            BackendId(i64),
            Selector(String),
        }

        let source = {
            let Some(tab) = self.core.tabs.get(self.core.current_tab) else {
                return Err(format!(
                    "Unknown or stale snapshot ref '{}': no active tab (run browser_snapshot without 'ref' first)",
                    r
                ));
            };
            let known_bid = tab
                .ax.ref_map
                .get(r)
                .copied()
                .or_else(|| tab.ax.scope_ref_map.get(r).copied());
            let known_sel = tab.ax.selector_ref_map.get(r).cloned();
            if known_bid.is_none() && known_sel.is_none() {
                return Err(format!(
                    "Unknown or stale snapshot ref '{}': not found in current tab (run browser_snapshot without 'ref' first)",
                    r
                ));
            }
            if cur_nav_seq != tab.ax.ref_top_nav_seq {
                return Err(format!(
                    "Stale snapshot ref '{}': page navigated since ref was captured (run browser_snapshot without 'ref' to refresh)",
                    r
                ));
            }
            if let Some(bid) = known_bid {
                SubtreeRefSource::BackendId(bid)
            } else if let Some(sel) = known_sel {
                SubtreeRefSource::Selector(sel)
            } else {
                return Err(format!(
                    "Unknown or stale snapshot ref '{}': not found in current tab (run browser_snapshot without 'ref' first)",
                    r
                ));
            }
        };

        let target_backend_id = match source {
            SubtreeRefSource::BackendId(bid) => {
                // Verify live DOM attachment (fail closed if node was removed/detached).
                let resolved = self.cdp()?.call(
                    "DOM.resolveNode",
                    json!({ "backendNodeId": bid }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                );
                let live_oid = resolved.ok().and_then(|v| {
                    v.pointer("/object/objectId")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                });
                let Some(oid) = live_oid else {
                    return Err(format!(
                        "Stale or detached snapshot ref '{}': DOM node no longer exists (run browser_snapshot without 'ref' to refresh)",
                        r
                    ));
                };
                if let Ok(conn_res) = self.cdp()?.call(
                    "Runtime.callFunctionOn",
                    json!({
                        "objectId": oid,
                        "functionDeclaration": "function(){ return Boolean(this && this.isConnected !== false); }",
                        "returnByValue": true,
                    }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                ) {
                    if conn_res.pointer("/result/value").and_then(Value::as_bool) == Some(false) {
                        return Err(format!(
                            "Stale or detached snapshot ref '{}': element is detached from the live DOM (run browser_snapshot without 'ref' to refresh)",
                            r
                        ));
                    }
                }
                bid
            }
            SubtreeRefSource::Selector(sel) => {
                let expr = format!(
                    "document.querySelector({})",
                    serde_json::to_string(&sel).unwrap_or_else(|_| "\"\"".to_string())
                );
                let ev = self.cdp()?.call(
                    "Runtime.evaluate",
                    json!({ "expression": expr, "returnByValue": false }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                )?;
                let Some(oid) = ev.pointer("/result/objectId").and_then(Value::as_str) else {
                    return Err(format!(
                        "Stale or detached snapshot ref '{}': selector target no longer exists in DOM (run browser_snapshot without 'ref' to refresh)",
                        r
                    ));
                };
                let desc = self.cdp()?.call(
                    "DOM.describeNode",
                    json!({ "objectId": oid, "depth": 0 }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                )?;
                let Some(bid) = desc.pointer("/node/backendNodeId").and_then(Value::as_i64) else {
                    return Err(format!(
                        "Stale or detached snapshot ref '{}': failed to inspect DOM node (run browser_snapshot without 'ref' to refresh)",
                        r
                    ));
                };
                bid
            }
        };

        // Force a fresh live AX read for subtree scoping so detached/hidden/mutated subtrees
        // never silently return stale cached nodes.
        if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
            tab.ax.ax_dirty_without_events = true;
            tab.ax.ax_cache = None;
        }
        let overflow_ax = self.ensure_synced_ax_cache(&sid)?;

        let prev_subtree = self
            .core.tabs
            .get_mut(self.core.current_tab)
            .and_then(|t| t.ax.last_subtree_snapshot.take());

        let snap_res = {
            let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) else {
                return Err(format!(
                    "Unknown or stale snapshot ref '{}': no active tab",
                    r
                ));
            };
            let nodes: &[Value] = if let Some(ref ax_val) = overflow_ax {
                ax_val
                    .get("nodes")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or(&[])
            } else {
                tab.ax.ax_cache.as_ref().map_or(&[], CachedAxTree::nodes)
            };
            let res = format_ax_subtree_with_options(
                nodes,
                target_backend_id,
                max_chars,
                opts,
                &mut tab.ax.ref_registry,
            );
            if let Ok(ref s) = res {
                // Merge subtree refs without wiping unrelated live refs on the same page.
                for (k, &v) in &s.ref_map {
                    tab.ax.ref_map.insert(k.clone(), v);
                }
                for (k, &v) in &s.scope_ref_map {
                    tab.ax.scope_ref_map.insert(k.clone(), v);
                }
                for (k, v) in &s.ref_frame_map {
                    tab.ax.ref_frame_map.insert(k.clone(), v.clone());
                }
            }
            res
        };

        let snap = snap_res.map_err(|err| match err {
            SubtreeSnapshotError::NotFound => format!(
                "Stale or detached snapshot ref '{}': element is no longer present in the current accessibility tree (run browser_snapshot without 'ref' to refresh)",
                r
            ),
            SubtreeSnapshotError::Hidden => format!(
                "Stale or hidden snapshot ref '{}': element is hidden in the current accessibility tree (run browser_snapshot without 'ref' to refresh)",
                r
            ),
            SubtreeSnapshotError::Isolated => format!(
                "Blocked snapshot ref '{}': target belongs to an isolated cross-origin or opaque iframe (not traversed without explicit allowCrossOrigin authorization)",
                r
            ),
        })?;

        let mut out = Self::format_page_header(&url, &title, Some(&snap));
        let can_diff = diff_mode
            && prev_subtree.as_ref().is_some_and(|(prev_bid, p)| {
                *prev_bid == target_backend_id
                    && p.url == url
                    && p.opts == opts
                    && !p.truncated
                    && !snap.truncated
            });
        if can_diff {
            if let Some((_, ref p)) = prev_subtree {
                let diff = compute_snapshot_diff(&p.entries, &snap.entries);
                if diff.is_empty() && p.title == title {
                    out.push_str("\n### Diff\n(no changes since previous subtree snapshot)\n");
                } else if diff.is_empty() {
                    out.push_str(&format!("\n### Diff\nTitle changed: \"{}\"\n", title));
                } else {
                    out.push_str("\n### Diff\n```diff\n");
                    out.push_str(&format_snapshot_diff(&diff, max_chars));
                    out.push_str("```\n");
                }
            }
        } else {
            out.push_str("\n### Snapshot\n```yaml\n");
            out.push_str(&snap.yaml);
            out.push_str("```\n");
            Self::append_compact_static_text_note(&mut out, opts, snap.omitted_static_text_count);
        }

        if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
            tab.ax.last_subtree_snapshot = Some((
                target_backend_id,
                LastSnapshotState {
                    url,
                    title,
                    entries: snap.entries,
                    active_modal: snap.active_modal,
                    opts,
                    truncated: snap.truncated,
                },
            ));
        }
        Ok(out)
    }

    pub fn tool_find(
        &mut self,
        text: Option<&str>,
        any_of: &[String],
        role: Option<&str>,
        max_results: usize,
        context_siblings: usize,
    ) -> Result<String, String> {
        let has_text = text.is_some_and(|s| !s.trim().is_empty());
        let has_any = any_of.iter().any(|s| !s.trim().is_empty());
        let has_role = role.is_some_and(|s| !s.trim().is_empty());
        if !has_text && !has_any && !has_role {
            return Err(
                "browser_find requires at least one of 'text', 'anyOf', or 'role'".to_string(),
            );
        }
        self.ensure_started()?;
        let (url, title, _) = self.sync_current_page_meta()?;
        let sid = self.current_session_id()?;
        let overflow_ax = self.ensure_synced_ax_cache(&sid)?;

        let query = AxFindQuery {
            text,
            any_of,
            role,
            max_results: max_results.clamp(1, 30),
            context_siblings: context_siblings.min(6),
        };
        let cur_nav_seq = self
            .cdp()
            .map(|c| c.current_nav_start_seq(&sid))
            .unwrap_or(0);
        let mut fallback_reg = RefRegistry::new();
        let res = if let Some(ref ax_val) = overflow_ax {
            let nodes = ax_val
                .get("nodes")
                .and_then(|v| v.as_array())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
                let r = find_in_ax_tree(nodes, &query, &mut tab.ax.ref_registry);
                for (k, v) in &r.ref_map {
                    tab.ax.ref_map.insert(k.clone(), *v);
                }
                for (k, v) in &r.scope_ref_map {
                    tab.ax.scope_ref_map.insert(k.clone(), *v);
                }
                for (k, v) in &r.ref_frame_map {
                    tab.ax.ref_frame_map.insert(k.clone(), v.clone());
                }
                tab.ax.ref_top_nav_seq = cur_nav_seq;
                r
            } else {
                find_in_ax_tree(nodes, &query, &mut fallback_reg)
            }
        } else if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
            let nodes: &[Value] = tab.ax.ax_cache.as_ref().map_or(&[], CachedAxTree::nodes);
            let r = find_in_ax_tree(nodes, &query, &mut tab.ax.ref_registry);
            for (k, v) in &r.ref_map {
                tab.ax.ref_map.insert(k.clone(), *v);
            }
            for (k, v) in &r.scope_ref_map {
                tab.ax.scope_ref_map.insert(k.clone(), *v);
            }
            for (k, v) in &r.ref_frame_map {
                tab.ax.ref_frame_map.insert(k.clone(), v.clone());
            }
            tab.ax.ref_top_nav_seq = cur_nav_seq;
            r
        } else {
            find_in_ax_tree(&[], &query, &mut fallback_reg)
        };

        Ok(format!(
            "### Page\n- Page URL: {}\n- Page Title: {}\n- Matches: {} shown / {} total\n\n{}",
            url, title, res.match_count, res.total_matches, res.formatted
        ))
    }
}
