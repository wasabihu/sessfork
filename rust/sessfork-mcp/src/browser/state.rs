use super::config::BrowserConfig;
use crate::ax::{CachedAxTree, RefRegistry, SnapshotEntry, SnapshotOptions};
use crate::cdp::CdpPipeClient;
use crate::launcher::LaunchedSession;
use crate::profile::{load_named_profile, EmulationMode, GeoCoords, LoadedProfile};
use crate::proxy::ProxySpec;
use crate::storage::{ContentFingerprint128, OriginScriptIndex, OriginState};
use crate::trace::{parse_role_and_name_from_ax_key, TargetAnchor, TraceTab};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Instant, SystemTime};

#[derive(Debug, Clone, Default)]
pub(super) struct ContextEnv {
    pub(super) profile_name: Option<String>,
    pub(super) proxy_redacted: Option<String>,
    pub(super) timezone: Option<String>,
    pub(super) locale: Option<String>,
    pub(super) accept_language: Option<String>,
    pub(super) geolocation: Option<GeoCoords>,
    pub(super) emulation: EmulationMode,
    pub(super) ephemeral: bool,
}

impl ContextEnv {
    pub(super) fn from_profile(p: &LoadedProfile) -> Self {
        Self {
            profile_name: Some(p.config.name.clone()),
            proxy_redacted: p.proxy.as_ref().map(ProxySpec::redacted_url),
            timezone: p.config.timezone.clone(),
            locale: p.config.locale.clone(),
            accept_language: p.config.accept_language.clone(),
            geolocation: p.config.geolocation.clone(),
            emulation: p.config.emulation,
            ephemeral: p.config.ephemeral,
        }
    }

    pub(super) fn redacted_suffix(&self) -> String {
        let mut parts = Vec::new();
        if let Some(ref name) = self.profile_name {
            parts.push(format!("profile={}", name));
        }
        if let Some(ref proxy) = self.proxy_redacted {
            parts.push(format!("proxy={}", proxy));
        }
        if let Some(ref tz) = self.timezone {
            parts.push(format!("tz={}", tz));
        }
        if let Some(ref loc) = self.locale {
            parts.push(format!("locale={}", loc));
        }
        if self.emulation == EmulationMode::Passthrough {
            parts.push("passthrough".to_string());
        }
        if self.ephemeral {
            parts.push("ephemeral".to_string());
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!(" [{}]", parts.join(" "))
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct StorageApplySummary {
    pub(super) applied_cookies: usize,
    pub(super) dropped_invalid_cookies: usize,
    pub(super) origins: usize,
}

pub(super) struct ContextState {
    pub(super) browser_context_id: String,
    pub(super) cookies_fp: Option<ContentFingerprint128>,
    pub(super) last_cookie_counts: (usize, usize),
    pub(super) origin_index: OriginScriptIndex,
    pub(super) ever_hydrated_origins: std::collections::HashSet<String>,
    pub(super) removed_origins_rev: HashMap<String, u64>,
    pub(super) state_rev: u64,
    pub(super) env: ContextEnv,
    pub(super) origins_cache: Vec<OriginState>,
}

pub(super) struct LastSnapshotState {
    pub(super) url: String,
    pub(super) title: String,
    pub(super) entries: Vec<SnapshotEntry>,
    pub(super) active_modal: Option<String>,
    pub(super) opts: SnapshotOptions,
    pub(super) truncated: bool,
}

#[derive(Debug, Clone)]
pub(super) struct StagedUpload {
    pub(super) origin: String,
    pub(super) selector: String,
    pub(super) paths: Vec<PathBuf>,
}

pub(super) struct SavedDownload {
    pub(super) path: PathBuf,
    pub(super) bytes: u64,
    pub(super) first_seen: Instant,
}

/// Cohesive per-tab Accessibility snapshot, ref resolution, and incremental delta cache state.
#[derive(Default)]
pub(super) struct TabAxState {
    pub(super) ref_map: HashMap<String, i64>,
    pub(super) scope_ref_map: HashMap<String, i64>,
    pub(super) ref_frame_map: HashMap<String, String>,
    pub(super) ref_top_nav_seq: u64,
    pub(super) has_child_frames: bool,
    pub(super) selector_ref_map: HashMap<String, String>,
    pub(super) ref_registry: RefRegistry,
    pub(super) private_baseline: bool,
    pub(super) last_snapshot: Option<LastSnapshotState>,
    pub(super) last_subtree_snapshot: Option<(i64, LastSnapshotState)>,
    pub(super) ax_cache: Option<CachedAxTree>,
    pub(super) ax_dirty_without_events: bool,
}

impl TabAxState {
    pub(super) fn clear(&mut self) {
        self.ref_map.clear();
        self.scope_ref_map.clear();
        self.ref_frame_map.clear();
        self.selector_ref_map.clear();
        self.last_snapshot = None;
        self.last_subtree_snapshot = None;
        self.ax_cache = None;
        self.ax_dirty_without_events = false;
        self.has_child_frames = false;
        self.ref_registry.reset();
        self.private_baseline = false;
    }
}

pub(super) struct TabState {
    pub(super) trace_tab: TraceTab,
    pub(super) target_id: String,
    pub(super) session_id: String,
    pub(super) context_name: String,
    pub(super) url: String,
    pub(super) title: String,
    pub(super) init_script_id: Option<String>,
    pub(super) installed_init_origin: Option<(String, u64)>,
    pub(super) ax: TabAxState,
    pub(super) fresh_meta: Option<((u64, u64), String, String, String)>,
    pub(super) webmcp_error: Option<String>,
    pub(super) staged_uploads: Vec<StagedUpload>,
    pub(super) last_hinted_host: Option<String>,
    pub(super) pending_combobox_mismatch: Option<(String, String, String)>,
    pub(super) consecutive_no_op: Option<(String, u32)>,
    pub(super) last_observed_popup_seq: u64,
    pub(super) last_layout_blind_recorded_nav: Option<(u64, String)>,
}

impl TabState {
    pub(super) fn clear_snapshot_state(&mut self) {
        self.ax.clear();
    }
}

/// Disjoint kernel state owned by `BrowserManager` so cross-cutting `ActionHook`s
/// (`GuardHook`, `TraceHook`) and optional controllers (`HandoffController`) can borrow
/// `&mut self` alongside `&mut BrowserCore` with zero `RefCell`, zero `Mutex`, and static dispatch.
pub struct BrowserCore {
    pub(super) cfg: BrowserConfig,
    pub(super) cdp: Option<CdpPipeClient>,
    pub(super) active_launched: Option<LaunchedSession>,
    pub(super) default_profile_has_launcher: bool,
    pub(super) default_profile_ephemeral: bool,
    pub(super) preloaded_default_profile: Option<LoadedProfile>,
    pub(super) contexts: HashMap<String, ContextState>,
    pub(super) tabs: Vec<TabState>,
    pub(super) current_tab: usize,
    pub(super) scoped_tab_active: bool,
    pub(super) isolated_tab_expired: bool,
    pub(super) reaped_default_tab_ids: HashSet<String>,
    pub(super) active_default_storage_state: Option<PathBuf>,
    pub(super) default_state_fingerprint: Option<(SystemTime, u64)>,
    pub(super) default_state_host_cookies: HashMap<String, usize>,
    pub(super) last_activity: Option<Instant>,
}

impl BrowserCore {
    pub(super) fn cdp(&self) -> Result<&CdpPipeClient, String> {
        self.cdp
            .as_ref()
            .ok_or_else(|| "Browser engine is not started".to_string())
    }

    pub(super) fn current_context_name(&self) -> &str {
        self.tabs
            .get(self.current_tab)
            .map(|t| t.context_name.as_str())
            .unwrap_or("default")
    }

    pub(super) fn resolve_context_ephemeral_and_profile(
        &self,
        context_name: &str,
    ) -> (bool, Option<String>) {
        if let Some(ctx) = self.contexts.get(context_name) {
            return (ctx.env.ephemeral, ctx.env.profile_name.clone());
        }
        if context_name == "default" {
            if let Some(ref prof_name) = self.cfg.default_profile {
                return (self.default_profile_ephemeral, Some(prof_name.clone()));
            }
            return (false, None);
        }
        if let Some(prof_name) = context_name.strip_prefix("profile:") {
            let ephem = load_named_profile(&self.cfg.profiles_dir, prof_name)
                .map(|p| p.config.ephemeral)
                .unwrap_or(true);
            return (ephem, Some(prof_name.to_string()));
        }
        (false, None)
    }

    pub(super) fn current_context_trace_meta(&self) -> (String, bool, Option<String>) {
        let ctx_name = self
            .tabs
            .get(self.current_tab)
            .map(|t| t.context_name.clone())
            .unwrap_or_else(|| "default".to_string());
        let (ephem, prof) = self.resolve_context_ephemeral_and_profile(&ctx_name);
        (ctx_name, ephem, prof)
    }

    pub(super) fn extract_dual_anchor_before_call(
        &self,
        tool_name: &str,
        args: &Value,
    ) -> Option<TargetAnchor> {
        let target_obj = match tool_name {
            "browser_click" | "browser_type" | "browser_file_upload" => args.as_object(),
            "browser_batch" => args
                .get("steps")
                .and_then(Value::as_array)
                .and_then(|arr| {
                    arr.iter().find(|st| {
                        st.get("ref").is_some()
                            || st.get("selector").is_some()
                            || st.get("role").is_some()
                    })
                })
                .and_then(Value::as_object),
            "browser_fill_form" => args
                .get("fields")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_object),
            _ => return None,
        }?;

        let ref_id = target_obj
            .get("ref")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let explicit_sel = target_obj
            .get("selector")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let explicit_role = target_obj
            .get("role")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let explicit_name = target_obj
            .get("element")
            .or_else(|| target_obj.get("label"))
            .or_else(|| target_obj.get("targetText"))
            .or_else(|| target_obj.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut resolved_role: Option<String> = explicit_role.map(ToString::to_string);
        let mut resolved_name: Option<String> = explicit_name.map(ToString::to_string);
        let mut resolved_sel: Option<String> = explicit_sel.map(ToString::to_string);

        if let Some(r) = ref_id {
            if let Some(tab) = self.tabs.get(self.current_tab) {
                if resolved_role.is_none() || resolved_name.is_none() {
                    if let Some(ref snap) = tab.ax.last_snapshot {
                        let suffix = format!(" [ref={}]", r);
                        if let Some(entry) =
                            snap.entries.iter().find(|e| e.rendered.ends_with(&suffix))
                        {
                            let (ax_role, ax_name) = parse_role_and_name_from_ax_key(entry.key());
                            if resolved_role.is_none() {
                                resolved_role = ax_role;
                            }
                            if resolved_name.is_none() {
                                resolved_name = ax_name;
                            }
                        }
                    }
                }
                if resolved_sel.is_none() {
                    resolved_sel = tab.ax.selector_ref_map.get(r).cloned();
                }
            }
        }

        TargetAnchor::sanitized(
            ref_id,
            resolved_role.as_deref(),
            resolved_name.as_deref(),
            resolved_sel.as_deref(),
        )
    }
}

pub(crate) struct PreToolTraceSnapshot {
    pub(super) context_name: String,
    pub(super) ephemeral: bool,
    pub(super) url_before: String,
    pub(super) anchor: Option<TargetAnchor>,
    pub(super) session_id: Option<String>,
    pub(super) net_seq_before: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum BatchOutcome {
    Complete,
    Incomplete,
    Guarded,
}

#[derive(Default)]
pub struct ActionEvidence {
    // Last request observed when the input command returned, before settling.
    pub(super) dispatch_seq: Option<u64>,
    pub(super) file_selected: bool,
    pub(super) download_saved: bool,
    // A later request cannot be corroborated by an earlier text wait.
    pub(super) waited_through: Option<u64>,
    // Post-fill, pre-submit DOM signature so earlier batch input edits do not mask a submit error.
    pub(super) pre_write_dom_sig: Option<String>,
}

pub(super) struct FormBatchOutcome {
    pub(super) results: Vec<(String, Value)>,
    pub(super) inline_post_check: Option<Value>,
    pub(super) need_fresh_post_check: bool,
    pub(super) tried_aliases: Vec<Option<String>>,
}
