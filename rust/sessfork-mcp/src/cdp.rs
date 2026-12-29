use crate::downloads::MAX_TRACKED_DOWNLOADS;
use crate::markdown::truncate_chars;
use crate::network::{
    extract_request_header_hints, extract_safe_response_headers, merge_hints_into,
    merge_request_header_hints, redact_text, redact_url, sanitize_inline, sanitize_inline_cow,
    NetworkEntry, RequestHeaderHints, MAX_NETWORK_ENTRIES_PER_SESSION,
};
use crate::webmcp::WebMcpTool;
#[cfg(unix)]
use crate::ws_cdp::spawn_stderr_tail_drain;
#[cfg(windows)]
use crate::ws_cdp::Win32JobGuard;
use crate::ws_cdp::{
    connect_loopback_ws_addr, parse_loopback_cdp_endpoint,
    read_moli_bound_port_from_stderr_with_tail, read_next_ws_message_into, resolve_loopback_cdp_ws,
    wait_for_ws_debugger_path, StderrTailBuffer, WsFrameWriter,
};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
#[cfg(unix)]
use std::fs::File;
use std::io::BufReader;
#[cfg(unix)]
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::io::{FromRawFd, RawFd};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;

const MAX_CONSOLE_ENTRIES_PER_SESSION: usize = 200;
const MAX_CONSOLE_LINE_CHARS: usize = 4_096;
const MAX_WEBMCP_TOOLS_PER_SESSION: usize = 128;
const MAX_WEBMCP_INVOKED_PER_SESSION: usize = 64;
const MAX_WEBMCP_RESPONSES_PER_SESSION: usize = 64;
const MAX_CDP_FRAME_BYTES: usize = 64 * 1024 * 1024;
const MAX_DIALOG_MESSAGE_CHARS: usize = 300;
const MAX_TRACKED_PAGE_TARGETS: usize = 128;
const MAX_POPUP_TITLE_CHARS: usize = 80;
const MAX_POPUP_URL_CHARS: usize = 160;
const SYNTHETIC_DIALOG_ERROR_CODE: i64 = -32099;
pub const MAX_AX_DELTA_QUEUE_NODES: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveJsDialog {
    pub seq: u64,
    pub dialog_type: String,
    pub message: String,
    pub default_prompt: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredPageTarget {
    pub target_id: String,
    pub opener_id: Option<String>,
    pub url: String,
    pub title: String,
    pub created_seq: u64,
}

#[derive(Default)]
struct TargetTracker {
    next_seq: u64,
    entries: HashMap<String, DiscoveredPageTarget>,
    order: VecDeque<String>,
}

struct PendingCall {
    tx: mpsc::Sender<Value>,
    session_id: Option<String>,
    method: String,
    dialog_safe: bool,
}

/// Returns true for browser-process-level or dialog-control CDP methods that
/// Chromium can answer even while a modal JavaScript dialog suspends the page renderer.
pub fn is_dialog_safe_cdp_method(method: &str) -> bool {
    method.starts_with("Target.")
        || method.starts_with("Browser.")
        || method.starts_with("Storage.")
        || method == "Page.handleJavaScriptDialog"
        || method == "Page.setDownloadBehavior"
}

pub fn format_dialog_opened_error(method: &str, dialog: &ActiveJsDialog) -> String {
    let kind = if dialog.dialog_type.is_empty() {
        "dialog"
    } else {
        dialog.dialog_type.as_str()
    };
    let msg_part = if dialog.message.is_empty() {
        String::new()
    } else {
        format!(" ({:?})", dialog.message)
    };
    let prompt_part = if kind == "prompt" && !dialog.default_prompt.is_empty() {
        format!(" [default={:?}]", dialog.default_prompt)
    } else {
        String::new()
    };
    let recovery = if kind == "alert" {
        "Dismiss with browser_press_key(key=\"Escape\") or browser_press_key(key=\"Enter\")."
    } else {
        "Dismiss with browser_press_key(key=\"Escape\") or accept with browser_press_key(key=\"Enter\")."
    };
    format!(
        "PAGE_DIALOG_OPENED: JavaScript {} dialog{}{} is blocking {}. {}",
        kind, msg_part, prompt_part, method, recovery
    )
}

#[derive(Debug, Clone, PartialEq)]
pub enum AxDeltaDrain {
    UpToDate(u64),
    Deltas { patches: Vec<Vec<Value>>, seq: u64 },
    NeedsFullReload { seq: u64 },
}

#[derive(Default)]
struct AxSyncState {
    supported: bool,
    dirty_full: bool,
    base_seq: u64,
    ax_seq: u64,
    queued_nodes: usize,
    patches: VecDeque<Vec<Value>>,
}

#[derive(Default)]
struct WebMcpSessionState {
    tools: HashMap<(String, String), WebMcpTool>,
    invoked: HashSet<String>,
    invoked_order: VecDeque<String>,
    responses: HashMap<String, Value>,
    response_order: VecDeque<String>,
    nav_gen: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DownloadEvent {
    pub guid: String,
    pub session_id: String,
    pub url: String,
    pub suggested_filename: String,
    pub state: String,
    pub received_bytes: u64,
    pub total_bytes: u64,
    pub file_path: Option<std::path::PathBuf>,
    // First notification for this GUID, not the later file completion.
    pub first_seen: Instant,
    pub completed_seq: u64,
    consumed: bool,
}

#[derive(Default)]
struct DownloadTracker {
    entries: HashMap<String, DownloadEvent>,
    order: VecDeque<String>,
    completed_seq: u64,
    // Browser.downloadWillBegin has a frameId but no sessionId. Unlike the
    // URL cache, frame ownership survives a navigation that becomes a download.
    frame_sessions: HashMap<String, String>,
}

impl DownloadTracker {
    fn ready(
        &self,
        session_id: &str,
        after_seq: u64,
        allow_missing_path: bool,
        started_since: Option<Instant>,
    ) -> Vec<DownloadEvent> {
        let mut events: Vec<_> = self
            .entries
            .values()
            .filter(|e| {
                e.session_id == session_id
                    && !e.consumed
                    && e.completed_seq > after_seq
                    && started_since.is_none_or(|start| e.first_seen >= start)
                    && e.state == "completed"
                    && (allow_missing_path || e.file_path.is_some())
                    && !self.entries.values().any(|other| {
                        // Moli can overwrite a pending file with another export to
                        // the same path. Never let the old receipt claim its bytes.
                        let pending_elsewhere =
                            other.state == "inProgress" && other.session_id != session_id;
                        if other.completed_seq <= e.completed_seq && !pending_elsewhere {
                            return false;
                        }
                        match (&e.file_path, &other.file_path) {
                            (Some(a), Some(b)) => a == b,
                            // A GUID-backed result cannot collide with an export still in flight.
                            (Some(a), None) if a.file_name() == Some(e.guid.as_ref()) => false,
                            _ => {
                                !e.suggested_filename.is_empty()
                                    && e.suggested_filename == other.suggested_filename
                            }
                        }
                    })
            })
            .cloned()
            .collect();
        events.sort_by_key(|e| e.completed_seq);
        events
    }
}

#[derive(Debug, PartialEq)]
pub enum WebMcpInvokeWait {
    Responded(Value),
    Invoked,
    Navigated,
    TimedOut,
    Closed,
}

#[derive(Debug, PartialEq)]
pub enum WebMcpResponseWait {
    Responded(Value),
    Navigated,
    TimedOut,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavProbeOutcome {
    Loaded,
    NavStarted,
    Idle,
}

#[derive(Default, Clone, Copy)]
struct LoadNavSeq {
    load: u64,
    nav_start: u64,
}

#[derive(Default, Clone, Copy)]
struct DomMutSeq {
    dom: u64,
    mutation: u64,
}

const MAX_PENDING_AUTH_IDS: usize = 64;

#[derive(Default)]
struct NetworkSessionState {
    next_seq: u64,
    entries: HashMap<Arc<str>, NetworkEntry>,
    order: VecDeque<Arc<str>>,
    pending_auth_hints: VecDeque<(Arc<str>, RequestHeaderHints)>,
    inflight_ids: HashSet<Arc<str>>,
}

impl NetworkSessionState {
    fn take_pending_hints(&mut self, request_id: &str) -> Option<RequestHeaderHints> {
        if let Some(pos) = self
            .pending_auth_hints
            .iter()
            .position(|(id, _)| id.as_ref() == request_id)
        {
            self.pending_auth_hints.remove(pos).map(|(_, hints)| hints)
        } else {
            None
        }
    }

    fn push_pending_hints(&mut self, request_id: &str, hints: RequestHeaderHints) {
        if let Some((_, existing)) = self
            .pending_auth_hints
            .iter_mut()
            .find(|(id, _)| id.as_ref() == request_id)
        {
            merge_hints_into(existing, &hints);
        } else {
            while self.pending_auth_hints.len() >= MAX_PENDING_AUTH_IDS {
                self.pending_auth_hints.pop_front();
            }
            self.pending_auth_hints
                .push_back((Arc::from(request_id), hints));
        }
    }

    /// Evict the oldest lowest-priority entry when the per-session ring buffer is full.
    /// Keeps write methods (`POST`/`PUT`/`PATCH`/`DELETE`), 4xx/5xx failures, and in-flight
    /// requests ahead of static/media/script GET noise, while preserving FIFO within each tier.
    fn evict_for_insert(&mut self) {
        while self.order.len() >= MAX_NETWORK_ENTRIES_PER_SESSION {
            let mut victim_pos = 0usize;
            let mut victim_prio = u8::MAX;
            for (idx, id) in self.order.iter().enumerate() {
                let is_inflight = self.inflight_ids.contains(id);
                let prio = self
                    .entries
                    .get(id)
                    .map(|e| e.eviction_priority(is_inflight))
                    .unwrap_or(0);
                if prio < victim_prio {
                    victim_prio = prio;
                    victim_pos = idx;
                    if prio == 0 {
                        break;
                    }
                }
            }
            if let Some(old) = self.order.remove(victim_pos) {
                self.inflight_ids.remove(&old);
                self.entries.remove(&old);
            } else {
                break;
            }
        }
    }
}

struct NetworkResponseUpdate<'a> {
    request_id: &'a str,
    raw_url: &'a str,
    resource_type: &'a str,
    status: Option<u16>,
    mime_type: &'a str,
    safe_headers: Vec<(String, String)>,
}

type IsolatedWorldMap = HashMap<String, HashMap<(String, String), i64>>;

struct SharedState {
    pending: Mutex<HashMap<u64, PendingCall>>,
    load_seq: Mutex<HashMap<String, LoadNavSeq>>,
    load_cv: Condvar,
    dom_seq: Mutex<HashMap<String, DomMutSeq>>,
    dom_cv: Condvar,
    ax_sync: Mutex<HashMap<String, AxSyncState>>,
    isolated_worlds: Mutex<IsolatedWorldMap>,
    top_frames: Mutex<HashMap<String, (String, String)>>,
    console_logs: Mutex<HashMap<String, VecDeque<String>>>,
    network_logs: Mutex<HashMap<String, NetworkSessionState>>,
    network_cv: Condvar,
    webmcp: Mutex<HashMap<String, WebMcpSessionState>>,
    webmcp_cv: Condvar,
    downloads: Mutex<DownloadTracker>,
    download_cv: Condvar,
    active_dialogs: Mutex<HashMap<String, ActiveJsDialog>>,
    dialog_open_count: AtomicU64,
    dialog_seq: AtomicU64,
    discovered_targets: Mutex<TargetTracker>,
    target_seq: AtomicU64,
    closed: AtomicBool,
}

impl SharedState {
    fn new() -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
            load_seq: Mutex::new(HashMap::new()),
            load_cv: Condvar::new(),
            dom_seq: Mutex::new(HashMap::new()),
            dom_cv: Condvar::new(),
            ax_sync: Mutex::new(HashMap::new()),
            isolated_worlds: Mutex::new(HashMap::new()),
            top_frames: Mutex::new(HashMap::new()),
            console_logs: Mutex::new(HashMap::new()),
            network_logs: Mutex::new(HashMap::new()),
            network_cv: Condvar::new(),
            webmcp: Mutex::new(HashMap::new()),
            webmcp_cv: Condvar::new(),
            downloads: Mutex::new(DownloadTracker::default()),
            download_cv: Condvar::new(),
            active_dialogs: Mutex::new(HashMap::new()),
            dialog_open_count: AtomicU64::new(0),
            dialog_seq: AtomicU64::new(0),
            discovered_targets: Mutex::new(TargetTracker::default()),
            target_seq: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(mut pending) = self.pending.lock() {
            pending.clear();
        }
        if let Ok(mut dialogs) = self.active_dialogs.lock() {
            dialogs.clear();
            self.dialog_open_count.store(0, Ordering::Release);
        }
        // Acquire each condvar's mutex briefly before notifying so a waiter
        // cannot observe closed==false and then miss the wakeup before wait_timeout.
        if let Ok(_guard) = self.load_seq.lock() {
            self.load_cv.notify_all();
        }
        if let Ok(_guard) = self.dom_seq.lock() {
            self.dom_cv.notify_all();
        }
        if let Ok(_guard) = self.webmcp.lock() {
            self.webmcp_cv.notify_all();
        }
        if let Ok(_guard) = self.downloads.lock() {
            self.download_cv.notify_all();
        }
        if let Ok(_guard) = self.network_logs.lock() {
            self.network_cv.notify_all();
        }
    }

    fn bump_load(&self, session_id: &str) {
        if let Ok(mut map) = self.load_seq.lock() {
            let entry = map.entry(session_id.to_string()).or_default();
            entry.load = entry.load.saturating_add(1);
            self.load_cv.notify_all();
        }
    }

    fn bump_nav_start(&self, session_id: &str) {
        if let Ok(mut map) = self.load_seq.lock() {
            let entry = map.entry(session_id.to_string()).or_default();
            entry.nav_start = entry.nav_start.saturating_add(1);
            self.load_cv.notify_all();
        }
    }

    fn bump_dom(&self, session_id: &str) {
        if let Ok(mut map) = self.dom_seq.lock() {
            let entry = map.entry(session_id.to_string()).or_default();
            entry.dom = entry.dom.saturating_add(1);
            entry.mutation = entry.mutation.saturating_add(1);
            self.dom_cv.notify_all();
        }
    }

    fn bump_mutation(&self, session_id: &str) {
        if let Ok(mut map) = self.dom_seq.lock() {
            let entry = map.entry(session_id.to_string()).or_default();
            entry.mutation = entry.mutation.saturating_add(1);
            self.dom_cv.notify_all();
        }
    }

    fn current_load_seq(&self, session_id: &str) -> u64 {
        self.load_seq
            .lock()
            .ok()
            .and_then(|m| m.get(session_id).map(|s| s.load))
            .unwrap_or(0)
    }

    fn current_nav_start_seq(&self, session_id: &str) -> u64 {
        self.load_seq
            .lock()
            .ok()
            .and_then(|m| m.get(session_id).map(|s| s.nav_start))
            .unwrap_or(0)
    }

    fn current_dom_seq(&self, session_id: &str) -> u64 {
        self.dom_seq
            .lock()
            .ok()
            .and_then(|m| m.get(session_id).map(|s| s.dom))
            .unwrap_or(0)
    }

    fn current_mutation_seq(&self, session_id: &str) -> u64 {
        self.dom_seq
            .lock()
            .ok()
            .and_then(|m| m.get(session_id).map(|s| s.mutation))
            .unwrap_or(0)
    }

    fn mark_ax_events_supported(&self, session_id: &str, supported: bool) {
        if session_id.is_empty() {
            return;
        }
        if let Ok(mut map) = self.ax_sync.lock() {
            let st = map.entry(session_id.to_string()).or_default();
            st.supported = supported;
            if supported && st.ax_seq == 0 {
                st.dirty_full = true;
            }
        }
    }

    fn ax_events_supported(&self, session_id: &str) -> bool {
        self.ax_sync
            .lock()
            .ok()
            .and_then(|m| m.get(session_id).map(|s| s.supported))
            .unwrap_or(false)
    }

    fn mark_ax_dirty_full(&self, session_id: &str) {
        if session_id.is_empty() {
            return;
        }
        if let Ok(mut map) = self.ax_sync.lock() {
            let st = map.entry(session_id.to_string()).or_default();
            st.dirty_full = true;
            st.patches.clear();
            st.queued_nodes = 0;
            st.ax_seq = st.ax_seq.saturating_add(1);
            st.base_seq = st.ax_seq;
        }
    }

    fn record_ax_nodes_updated(&self, session_id: &str, nodes: Vec<Value>) {
        if session_id.is_empty() {
            return;
        }
        if let Ok(mut map) = self.ax_sync.lock() {
            let st = map.entry(session_id.to_string()).or_default();
            st.supported = true;
            st.ax_seq = st.ax_seq.saturating_add(1);
            if !st.dirty_full {
                if nodes.is_empty() {
                    if st.patches.is_empty() {
                        st.base_seq = st.ax_seq;
                    }
                } else if st.queued_nodes.saturating_add(nodes.len()) <= MAX_AX_DELTA_QUEUE_NODES {
                    st.queued_nodes += nodes.len();
                    st.patches.push_back(nodes);
                } else {
                    st.dirty_full = true;
                    st.patches.clear();
                    st.queued_nodes = 0;
                    st.base_seq = st.ax_seq;
                }
            }
        }
    }

    fn begin_ax_full_tree_sync(&self, session_id: &str) -> u64 {
        if session_id.is_empty() {
            return 0;
        }
        if let Ok(mut map) = self.ax_sync.lock() {
            let st = map.entry(session_id.to_string()).or_default();
            st.dirty_full = false;
            st.patches.clear();
            st.queued_nodes = 0;
            st.base_seq = st.ax_seq;
            return st.ax_seq;
        }
        0
    }

    fn can_sync_ax_incrementally(&self, session_id: &str, cached_seq: u64) -> bool {
        let Ok(map) = self.ax_sync.lock() else {
            return false;
        };
        let Some(st) = map.get(session_id) else {
            return false;
        };
        if !st.supported || st.dirty_full {
            return false;
        }
        (cached_seq == st.ax_seq && st.patches.is_empty())
            || (cached_seq == st.base_seq && !st.patches.is_empty())
    }

    fn is_ax_cache_up_to_date(&self, session_id: &str, cached_seq: u64) -> bool {
        let Ok(map) = self.ax_sync.lock() else {
            return false;
        };
        let Some(st) = map.get(session_id) else {
            return false;
        };
        st.supported && !st.dirty_full && cached_seq == st.ax_seq && st.patches.is_empty()
    }

    fn drain_ax_deltas(&self, session_id: &str, cached_seq: u64) -> AxDeltaDrain {
        let Ok(mut map) = self.ax_sync.lock() else {
            return AxDeltaDrain::NeedsFullReload { seq: 0 };
        };
        let Some(st) = map.get_mut(session_id) else {
            return AxDeltaDrain::NeedsFullReload { seq: 0 };
        };
        if st.dirty_full {
            return AxDeltaDrain::NeedsFullReload { seq: st.ax_seq };
        }
        if cached_seq == st.ax_seq && st.patches.is_empty() {
            return AxDeltaDrain::UpToDate(st.ax_seq);
        }
        if cached_seq != st.base_seq || st.patches.is_empty() {
            st.dirty_full = true;
            st.patches.clear();
            st.queued_nodes = 0;
            st.base_seq = st.ax_seq;
            return AxDeltaDrain::NeedsFullReload { seq: st.ax_seq };
        }
        let patches: Vec<Vec<Value>> = st.patches.drain(..).collect();
        st.queued_nodes = 0;
        st.base_seq = st.ax_seq;
        AxDeltaDrain::Deltas {
            patches,
            seq: st.ax_seq,
        }
    }

    fn track_download_frame(&self, session_id: &str, frame_id: &str, top_navigation: bool) {
        if session_id.is_empty() || frame_id.is_empty() {
            return;
        }
        if let Ok(mut dt) = self.downloads.lock() {
            if top_navigation {
                dt.frame_sessions.retain(|_, sid| sid != session_id);
            }
            dt.frame_sessions
                .insert(frame_id.to_owned(), session_id.to_owned());
        }
    }

    fn record_download_begin(
        &self,
        session_id: &str,
        frame_id: &str,
        guid: String,
        url: String,
        suggested_filename: String,
    ) {
        if guid.is_empty() {
            return;
        }
        if let Ok(mut dt) = self.downloads.lock() {
            let owner = if session_id.is_empty() {
                dt.frame_sessions.get(frame_id).cloned().unwrap_or_default()
            } else {
                session_id.to_owned()
            };
            if !dt.entries.contains_key(&guid) {
                while dt.order.len() >= MAX_TRACKED_DOWNLOADS {
                    if let Some(old) = dt.order.pop_front() {
                        dt.entries.remove(&old);
                    }
                }
                dt.order.push_back(guid.clone());
            }
            let entry = dt
                .entries
                .entry(guid.clone())
                .or_insert_with(|| DownloadEvent {
                    guid,
                    session_id: String::new(),
                    url: String::new(),
                    suggested_filename: String::new(),
                    state: "inProgress".to_string(),
                    received_bytes: 0,
                    total_bytes: 0,
                    file_path: None,
                    first_seen: Instant::now(),
                    completed_seq: 0,
                    consumed: false,
                });
            if entry.session_id.is_empty() {
                entry.session_id = owner;
            }
            if !url.is_empty() {
                entry.url = url;
            }
            if !suggested_filename.is_empty() {
                entry.suggested_filename = suggested_filename;
            }
            if entry.state.is_empty() {
                entry.state = "inProgress".to_string();
            }
            self.download_cv.notify_all();
        }
    }

    fn record_download_progress(
        &self,
        session_id: &str,
        guid: String,
        state: String,
        received_bytes: u64,
        total_bytes: u64,
        file_path: Option<std::path::PathBuf>,
    ) {
        if guid.is_empty() {
            return;
        }
        if let Ok(mut dt) = self.downloads.lock() {
            if !dt.entries.contains_key(&guid) {
                while dt.order.len() >= MAX_TRACKED_DOWNLOADS {
                    if let Some(old) = dt.order.pop_front() {
                        dt.entries.remove(&old);
                    }
                }
                dt.order.push_back(guid.clone());
            }
            let prev_done = dt.entries.get(&guid).map(|e| e.completed_seq).unwrap_or(0);
            let new_completed_seq = if state == "completed" && prev_done == 0 {
                dt.completed_seq += 1;
                dt.completed_seq
            } else {
                prev_done
            };
            let entry = dt
                .entries
                .entry(guid.clone())
                .or_insert_with(|| DownloadEvent {
                    guid,
                    session_id: session_id.to_string(),
                    url: String::new(),
                    suggested_filename: String::new(),
                    state: state.clone(),
                    received_bytes,
                    total_bytes,
                    file_path: None,
                    first_seen: Instant::now(),
                    completed_seq: new_completed_seq,
                    consumed: false,
                });
            if !session_id.is_empty() && entry.session_id.is_empty() {
                entry.session_id = session_id.to_string();
            }
            if !state.is_empty() {
                entry.state = state;
            }
            entry.received_bytes = received_bytes;
            entry.total_bytes = total_bytes;
            if let Some(fp) = file_path {
                entry.file_path = Some(fp);
            }
            if entry.completed_seq == 0 && new_completed_seq > 0 {
                entry.completed_seq = new_completed_seq;
            }
            self.download_cv.notify_all();
        }
    }

    fn current_download_seq(&self) -> u64 {
        self.downloads
            .lock()
            .ok()
            .map(|dt| dt.completed_seq)
            .unwrap_or(0)
    }

    // The global sequence is only a click/batch time fence. Consume individual
    // GUIDs so waiting in one tab cannot move another tab's cursor. Retain the
    // bounded entry for duplicate Page/Browser completion notifications.
    fn take_downloads(
        &self,
        session_id: &str,
        after_seq: u64,
        timeout: Duration,
        wait_for_start: bool,
        started_since: Option<Instant>,
    ) -> Vec<DownloadEvent> {
        let deadline = Instant::now() + timeout;
        let Ok(mut dt) = self.downloads.lock() else {
            return Vec::new();
        };
        if session_id.is_empty() || (!wait_for_start && dt.entries.is_empty()) {
            return Vec::new();
        }
        let mut path_deadline = deadline;
        loop {
            let now = Instant::now();
            let expired = self.is_closed() || now >= path_deadline;
            let ready = dt.ready(session_id, after_seq, expired, started_since);
            if !ready.is_empty() || expired {
                for event in &ready {
                    if let Some(entry) = dt.entries.get_mut(&event.guid) {
                        entry.consumed = true;
                    }
                }
                return ready;
            }
            let mut in_progress = false;
            for e in dt
                .entries
                .values()
                .filter(|e| e.session_id == session_id && !e.consumed)
                .filter(|e| started_since.is_none_or(|start| e.first_seen >= start))
            {
                if e.state == "inProgress" {
                    in_progress = true;
                } else if e.state == "completed"
                    && e.completed_seq > after_seq
                    && e.file_path.is_none()
                {
                    in_progress = true;
                    if wait_for_start {
                        // Give Browser.downloadProgress time to supply filePath
                        // after Page.downloadProgress reported completion.
                        path_deadline = path_deadline.min(now + Duration::from_millis(200));
                    }
                }
            }
            if !wait_for_start && !in_progress {
                return Vec::new();
            }
            match self
                .download_cv
                .wait_timeout(dt, path_deadline.saturating_duration_since(now))
            {
                Ok((guard, _)) => dt = guard,
                Err(_) => return Vec::new(),
            }
        }
    }

    fn wait_for_load_advance(&self, session_id: &str, after_seq: u64, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let Ok(mut map) = self.load_seq.lock() else {
            return false;
        };
        loop {
            if map.get(session_id).map(|s| s.load).unwrap_or(0) > after_seq {
                return true;
            }
            if self.is_closed() || self.has_active_dialog(session_id) {
                return false;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let wait_for = deadline.saturating_duration_since(now);
            match self.load_cv.wait_timeout(map, wait_for) {
                Ok((guard, _)) => map = guard,
                Err(_) => return false,
            }
        }
    }

    fn wait_for_nav_or_load(
        &self,
        session_id: &str,
        after_load_seq: u64,
        after_nav_start_seq: u64,
        timeout: Duration,
    ) -> NavProbeOutcome {
        let deadline = Instant::now() + timeout;
        let Ok(mut map) = self.load_seq.lock() else {
            return NavProbeOutcome::Idle;
        };
        loop {
            let (cur_load, cur_nav) = map
                .get(session_id)
                .map(|s| (s.load, s.nav_start))
                .unwrap_or((0, 0));
            if cur_load > after_load_seq {
                return NavProbeOutcome::Loaded;
            }
            if cur_nav > after_nav_start_seq {
                return NavProbeOutcome::NavStarted;
            }
            if self.is_closed() || self.has_active_dialog(session_id) {
                return NavProbeOutcome::Idle;
            }
            let now = Instant::now();
            if now >= deadline {
                return NavProbeOutcome::Idle;
            }
            let wait_for = deadline.saturating_duration_since(now);
            match self.load_cv.wait_timeout(map, wait_for) {
                Ok((guard, _)) => map = guard,
                Err(_) => return NavProbeOutcome::Idle,
            }
        }
    }

    fn wait_for_dom_advance(&self, session_id: &str, after_seq: u64, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let Ok(mut map) = self.dom_seq.lock() else {
            return false;
        };
        loop {
            if map.get(session_id).map(|s| s.dom).unwrap_or(0) > after_seq {
                return true;
            }
            if self.is_closed() || self.has_active_dialog(session_id) {
                return false;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let wait_for = deadline.saturating_duration_since(now);
            match self.dom_cv.wait_timeout(map, wait_for) {
                Ok((guard, _)) => map = guard,
                Err(_) => return false,
            }
        }
    }

    fn wait_for_mutation_advance(
        &self,
        session_id: &str,
        after_seq: u64,
        timeout: Duration,
    ) -> bool {
        let deadline = Instant::now() + timeout;
        let Ok(mut map) = self.dom_seq.lock() else {
            return false;
        };
        loop {
            if map.get(session_id).map(|s| s.mutation).unwrap_or(0) > after_seq {
                return true;
            }
            if self.is_closed() || self.has_active_dialog(session_id) {
                return false;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let wait_for = deadline.saturating_duration_since(now);
            match self.dom_cv.wait_timeout(map, wait_for) {
                Ok((guard, _)) => map = guard,
                Err(_) => return false,
            }
        }
    }

    fn get_isolated_world(
        &self,
        session_id: &str,
        frame_id: &str,
        world_name: &str,
    ) -> Option<i64> {
        let map = self.isolated_worlds.lock().ok()?;
        let sess = map.get(session_id)?;
        sess.get(&(frame_id.to_string(), world_name.to_string()))
            .copied()
    }

    fn set_isolated_world(&self, session_id: &str, frame_id: &str, world_name: &str, ctx_id: i64) {
        if session_id.is_empty() || frame_id.is_empty() || world_name.is_empty() {
            return;
        }
        if let Ok(mut map) = self.isolated_worlds.lock() {
            let sess = map.entry(session_id.to_string()).or_default();
            if sess.len() >= 64
                && !sess.contains_key(&(frame_id.to_string(), world_name.to_string()))
            {
                sess.clear();
            }
            sess.insert((frame_id.to_string(), world_name.to_string()), ctx_id);
        }
    }

    fn invalidate_isolated_world(
        &self,
        session_id: &str,
        frame_id: &str,
        world_name: &str,
        stale_ctx_id: i64,
    ) {
        if let Ok(mut map) = self.isolated_worlds.lock() {
            if let Some(sess) = map.get_mut(session_id) {
                let key = (frame_id.to_string(), world_name.to_string());
                if sess.get(&key).copied() == Some(stale_ctx_id) {
                    sess.remove(&key);
                }
            }
        }
    }

    fn clear_isolated_worlds_for_frame(
        &self,
        session_id: &str,
        frame_id: &str,
        is_top_level: bool,
    ) {
        if let Ok(mut map) = self.isolated_worlds.lock() {
            if is_top_level {
                map.remove(session_id);
            } else if let Some(sess) = map.get_mut(session_id) {
                sess.retain(|(fid, _), _| fid != frame_id);
            }
        }
    }

    fn remove_isolated_world_by_ctx_id(&self, session_id: &str, ctx_id: i64) {
        if let Ok(mut map) = self.isolated_worlds.lock() {
            if let Some(sess) = map.get_mut(session_id) {
                sess.retain(|_, v| *v != ctx_id);
            }
        }
    }

    fn clear_all_isolated_worlds(&self, session_id: &str) {
        if let Ok(mut map) = self.isolated_worlds.lock() {
            map.remove(session_id);
        }
    }

    fn get_top_frame(&self, session_id: &str) -> Option<(String, String)> {
        self.top_frames
            .lock()
            .ok()
            .and_then(|m| m.get(session_id).cloned())
    }

    fn set_top_frame(&self, session_id: &str, frame_id: &str, url: &str) {
        if session_id.is_empty() || frame_id.is_empty() {
            return;
        }
        if let Ok(mut map) = self.top_frames.lock() {
            map.insert(
                session_id.to_string(),
                (frame_id.to_string(), url.to_string()),
            );
        }
    }

    fn update_top_frame_url_if_matches(&self, session_id: &str, frame_id: &str, url: &str) {
        if let Ok(mut map) = self.top_frames.lock() {
            if let Some(entry) = map.get_mut(session_id) {
                if entry.0 == frame_id {
                    entry.1 = url.to_string();
                }
            }
        }
    }

    fn is_top_or_unknown_frame(&self, session_id: &str, frame_id: &str) -> bool {
        if frame_id.is_empty() {
            return true;
        }
        self.top_frames
            .lock()
            .ok()
            .and_then(|m| m.get(session_id).map(|(top_fid, _)| top_fid == frame_id))
            .unwrap_or(true)
    }

    fn clear_top_frame(&self, session_id: &str) {
        if let Ok(mut map) = self.top_frames.lock() {
            map.remove(session_id);
        }
    }

    fn push_console(&self, session_id: &str, line: String) {
        let bounded = truncate_chars(&line, MAX_CONSOLE_LINE_CHARS);
        if let Ok(mut map) = self.console_logs.lock() {
            let q = map.entry(session_id.to_string()).or_default();
            if q.len() >= MAX_CONSOLE_ENTRIES_PER_SESSION {
                q.pop_front();
            }
            q.push_back(bounded);
        }
    }

    fn get_console(&self, session_id: &str) -> Vec<String> {
        self.console_logs
            .lock()
            .ok()
            .and_then(|m| m.get(session_id).map(|q| q.iter().cloned().collect()))
            .unwrap_or_default()
    }

    fn webmcp_add_tools(&self, session_id: &str, tools: Vec<WebMcpTool>) {
        if tools.is_empty() {
            return;
        }
        if let Ok(mut map) = self.webmcp.lock() {
            let st = map.entry(session_id.to_string()).or_default();
            for tool in tools {
                let key = (tool.frame_id.clone(), tool.name.clone());
                if st.tools.contains_key(&key) || st.tools.len() < MAX_WEBMCP_TOOLS_PER_SESSION {
                    st.tools.insert(key, tool);
                }
            }
            self.webmcp_cv.notify_all();
        }
    }

    fn webmcp_remove_tools(&self, session_id: &str, keys: Vec<(String, String)>) {
        if keys.is_empty() {
            return;
        }
        if let Ok(mut map) = self.webmcp.lock() {
            if let Some(st) = map.get_mut(session_id) {
                for key in keys {
                    st.tools.remove(&key);
                }
            }
            self.webmcp_cv.notify_all();
        }
    }

    fn webmcp_clear_frame(&self, session_id: &str, frame_id: &str, is_top_level: bool) {
        if let Ok(mut map) = self.webmcp.lock() {
            let st = map.entry(session_id.to_string()).or_default();
            if is_top_level {
                st.tools.clear();
                st.invoked.clear();
                st.invoked_order.clear();
                st.responses.clear();
                st.response_order.clear();
                st.nav_gen = st.nav_gen.wrapping_add(1);
            } else {
                st.tools.retain(|(fid, _), _| fid != frame_id);
            }
            self.webmcp_cv.notify_all();
        }
    }

    fn current_webmcp_nav_gen(&self, session_id: &str) -> u64 {
        self.webmcp
            .lock()
            .ok()
            .and_then(|m| m.get(session_id).map(|st| st.nav_gen))
            .unwrap_or(0)
    }

    fn webmcp_mark_invoked(&self, session_id: &str, invocation_id: String) {
        if let Ok(mut map) = self.webmcp.lock() {
            let st = map.entry(session_id.to_string()).or_default();
            if st.invoked.insert(invocation_id.clone()) {
                if st.invoked_order.len() >= MAX_WEBMCP_INVOKED_PER_SESSION {
                    if let Some(oldest) = st.invoked_order.pop_front() {
                        st.invoked.remove(&oldest);
                    }
                }
                st.invoked_order.push_back(invocation_id);
            }
            self.webmcp_cv.notify_all();
        }
    }

    fn webmcp_record_response(&self, session_id: &str, invocation_id: String, params: Value) {
        if let Ok(mut map) = self.webmcp.lock() {
            let st = map.entry(session_id.to_string()).or_default();
            if st.invoked.remove(&invocation_id) {
                st.invoked_order.retain(|id| id != &invocation_id);
            }
            if !st.responses.contains_key(&invocation_id) {
                if st.response_order.len() >= MAX_WEBMCP_RESPONSES_PER_SESSION {
                    if let Some(oldest) = st.response_order.pop_front() {
                        st.responses.remove(&oldest);
                    }
                }
                st.response_order.push_back(invocation_id.clone());
            }
            st.responses.insert(invocation_id, params);
            self.webmcp_cv.notify_all();
        }
    }

    fn take_webmcp_response(&self, session_id: &str, invocation_id: &str) -> Option<Value> {
        let mut map = self.webmcp.lock().ok()?;
        let st = map.get_mut(session_id)?;
        let resp = st.responses.remove(invocation_id)?;
        st.response_order.retain(|id| id != invocation_id);
        if st.invoked.remove(invocation_id) {
            st.invoked_order.retain(|id| id != invocation_id);
        }
        Some(resp)
    }

    fn snapshot_webmcp_tools(
        map: &HashMap<String, WebMcpSessionState>,
        session_id: &str,
        frame_filter: Option<&str>,
    ) -> Vec<WebMcpTool> {
        let filter = frame_filter.map(str::trim).filter(|s| !s.is_empty());
        let mut out: Vec<WebMcpTool> = map
            .get(session_id)
            .map(|st| {
                st.tools
                    .values()
                    .filter(|t| filter.is_none_or(|fid| t.frame_id == fid))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        out.sort_by(|a, b| (&a.frame_id, &a.name).cmp(&(&b.frame_id, &b.name)));
        out
    }

    fn wait_for_webmcp_tools(
        &self,
        session_id: &str,
        frame_filter: Option<&str>,
        timeout: Duration,
    ) -> Vec<WebMcpTool> {
        let deadline = Instant::now() + timeout;
        let Ok(mut map) = self.webmcp.lock() else {
            return Vec::new();
        };
        loop {
            let found = Self::snapshot_webmcp_tools(&map, session_id, frame_filter);
            if !found.is_empty() || timeout.is_zero() {
                return found;
            }
            if self.is_closed() {
                return Vec::new();
            }
            let now = Instant::now();
            if now >= deadline {
                return Vec::new();
            }
            let wait_for = deadline.saturating_duration_since(now);
            match self.webmcp_cv.wait_timeout(map, wait_for) {
                Ok((guard, _)) => map = guard,
                Err(_) => return Vec::new(),
            }
        }
    }

    fn wait_for_webmcp_invoked_or_responded(
        &self,
        session_id: &str,
        invocation_id: &str,
        expected_nav_gen: u64,
        timeout: Duration,
    ) -> WebMcpInvokeWait {
        let deadline = Instant::now() + timeout;
        let Ok(mut map) = self.webmcp.lock() else {
            return WebMcpInvokeWait::Closed;
        };
        loop {
            if let Some(st) = map.get_mut(session_id) {
                if let Some(resp) = st.responses.remove(invocation_id) {
                    st.response_order.retain(|id| id != invocation_id);
                    if st.invoked.remove(invocation_id) {
                        st.invoked_order.retain(|id| id != invocation_id);
                    }
                    return WebMcpInvokeWait::Responded(resp);
                }
                if st.nav_gen != expected_nav_gen {
                    return WebMcpInvokeWait::Navigated;
                }
                if st.invoked.contains(invocation_id) {
                    return WebMcpInvokeWait::Invoked;
                }
            }
            if self.is_closed() {
                return WebMcpInvokeWait::Closed;
            }
            let now = Instant::now();
            if now >= deadline {
                return WebMcpInvokeWait::TimedOut;
            }
            let wait_for = deadline.saturating_duration_since(now);
            match self.webmcp_cv.wait_timeout(map, wait_for) {
                Ok((guard, _)) => map = guard,
                Err(_) => return WebMcpInvokeWait::Closed,
            }
        }
    }

    fn wait_for_webmcp_response(
        &self,
        session_id: &str,
        invocation_id: &str,
        expected_nav_gen: u64,
        timeout: Duration,
    ) -> WebMcpResponseWait {
        let deadline = Instant::now() + timeout;
        let Ok(mut map) = self.webmcp.lock() else {
            return WebMcpResponseWait::Closed;
        };
        loop {
            if let Some(st) = map.get_mut(session_id) {
                if let Some(resp) = st.responses.remove(invocation_id) {
                    st.response_order.retain(|id| id != invocation_id);
                    if st.invoked.remove(invocation_id) {
                        st.invoked_order.retain(|id| id != invocation_id);
                    }
                    return WebMcpResponseWait::Responded(resp);
                }
                if st.nav_gen != expected_nav_gen {
                    return WebMcpResponseWait::Navigated;
                }
            }
            if self.is_closed() {
                return WebMcpResponseWait::Closed;
            }
            let now = Instant::now();
            if now >= deadline {
                return WebMcpResponseWait::TimedOut;
            }
            let wait_for = deadline.saturating_duration_since(now);
            match self.webmcp_cv.wait_timeout(map, wait_for) {
                Ok((guard, _)) => map = guard,
                Err(_) => return WebMcpResponseWait::Closed,
            }
        }
    }

    fn record_network_request(
        &self,
        session_id: &str,
        request_id: &str,
        params: &Value,
        resource_type: &str,
    ) {
        if session_id.is_empty() || request_id.is_empty() {
            return;
        }
        let request = &params["request"];
        let method = request["method"].as_str().unwrap_or("GET");
        let raw_url = request["url"].as_str().unwrap_or("");
        let hints = request["headers"]
            .as_object()
            .map(extract_request_header_hints)
            .unwrap_or_default();
        let redacted_url = redact_url(raw_url);
        let clean_method = if method.is_empty() {
            "GET".to_string()
        } else {
            sanitize_inline(method, 16).to_ascii_uppercase()
        };
        let clean_type = if resource_type.is_empty() {
            "Other".to_string()
        } else {
            sanitize_inline(resource_type, 32)
        };
        let clean_id = sanitize_inline_cow(request_id, 128);
        if let Ok(mut map) = self.network_logs.lock() {
            let st = if let Some(existing) = map.get_mut(session_id) {
                existing
            } else {
                map.entry(session_id.to_string()).or_default()
            };
            let early_hints = st.take_pending_hints(clean_id.as_ref());
            let track_inflight = matches!(clean_type.as_str(), "Fetch" | "XHR" | "Document")
                || !matches!(clean_method.as_str(), "GET" | "HEAD" | "OPTIONS");
            if let Some(entry) = st.entries.get_mut(clean_id.as_ref()) {
                if params.get("redirectResponse").is_some() || entry.method != clean_method {
                    let status = params["redirectResponse"]["status"].as_f64().map(|n| n as u16);
                    entry.remember_write_redirect(status.or(entry.status));
                    entry.status = None;
                    entry.finished = false;
                    entry.encoded_data_length = None;
                    entry.failed = false;
                    entry.error_text = None;
                    entry.safe_response_headers.clear();
                    entry.mime_type.clear();
                }
                if !method.is_empty() {
                    entry.method = clean_method;
                }
                if !redacted_url.is_empty() {
                    entry.url = redacted_url;
                }
                if !resource_type.is_empty() {
                    entry.resource_type = clean_type;
                }
                merge_request_header_hints(entry, &hints);
                if let Some(ref early) = early_hints {
                    merge_request_header_hints(entry, early);
                }
                if (track_inflight || entry.involves_write()) && !entry.failed && !entry.finished {
                    st.inflight_ids.insert(Arc::clone(&entry.request_id));
                }
            } else {
                st.evict_for_insert();
                st.next_seq = st.next_seq.saturating_add(1);
                let seq = st.next_seq;
                let req_key: Arc<str> = Arc::from(clean_id.as_ref());
                if track_inflight {
                    st.inflight_ids.insert(Arc::clone(&req_key));
                }
                st.order.push_back(Arc::clone(&req_key));
                let mut entry = NetworkEntry {
                    seq,
                    request_id: Arc::clone(&req_key),
                    method: clean_method,
                    redirected_write: None,
                    finished: false,
                    url: redacted_url,
                    resource_type: clean_type,
                    status: None,
                    mime_type: String::new(),
                    failed: false,
                    error_text: None,
                    encoded_data_length: None,
                    request_had_auth: false,
                    request_auth_header_names: Vec::new(),
                    request_auth_scheme: None,
                    request_custom_header_names: Vec::new(),
                    request_content_type: None,
                    safe_response_headers: Vec::new(),
                };
                merge_request_header_hints(&mut entry, &hints);
                if let Some(ref early) = early_hints {
                    merge_request_header_hints(&mut entry, early);
                }
                st.entries.insert(req_key, entry);
            }
        }
    }

    fn record_network_request_hints(
        &self,
        session_id: &str,
        request_id: &str,
        hints: RequestHeaderHints,
    ) {
        if session_id.is_empty() || request_id.is_empty() {
            return;
        }
        let clean_id = sanitize_inline_cow(request_id, 128);
        if let Ok(mut map) = self.network_logs.lock() {
            let st = if let Some(existing) = map.get_mut(session_id) {
                existing
            } else {
                map.entry(session_id.to_string()).or_default()
            };
            if let Some(entry) = st.entries.get_mut(clean_id.as_ref()) {
                merge_request_header_hints(entry, &hints);
            } else {
                st.push_pending_hints(clean_id.as_ref(), hints);
            }
        }
    }

    fn record_network_response(&self, session_id: &str, update: NetworkResponseUpdate<'_>) {
        if session_id.is_empty() || update.request_id.is_empty() {
            return;
        }
        let redacted_url = redact_url(update.raw_url);
        let clean_type = sanitize_inline(update.resource_type, 32);
        let clean_mime = sanitize_inline(update.mime_type, 128);
        let clean_id = sanitize_inline_cow(update.request_id, 128);
        if let Ok(mut map) = self.network_logs.lock() {
            let st = if let Some(existing) = map.get_mut(session_id) {
                existing
            } else {
                map.entry(session_id.to_string()).or_default()
            };
            let early_hints = st.take_pending_hints(clean_id.as_ref());
            if let Some(entry) = st.entries.get_mut(clean_id.as_ref()) {
                if !redacted_url.is_empty() {
                    entry.url = redacted_url;
                }
                if !clean_type.is_empty() {
                    entry.resource_type = clean_type;
                }
                if update.status.is_some() {
                    entry.status = update.status;
                }
                if !clean_mime.is_empty() {
                    entry.mime_type = clean_mime;
                }
                if !update.safe_headers.is_empty() {
                    entry.safe_response_headers = update.safe_headers;
                }
                if let Some(ref early) = early_hints {
                    merge_request_header_hints(entry, early);
                }
            } else {
                st.evict_for_insert();
                st.next_seq = st.next_seq.saturating_add(1);
                let seq = st.next_seq;
                let req_key: Arc<str> = Arc::from(clean_id.as_ref());
                st.order.push_back(Arc::clone(&req_key));
                let mut entry = NetworkEntry {
                    seq,
                    request_id: Arc::clone(&req_key),
                    method: "GET".to_string(),
                    redirected_write: None,
                    finished: false,
                    url: redacted_url,
                    resource_type: if clean_type.is_empty() {
                        "Other".to_string()
                    } else {
                        clean_type
                    },
                    status: update.status,
                    mime_type: clean_mime,
                    failed: false,
                    error_text: None,
                    encoded_data_length: None,
                    request_had_auth: false,
                    request_auth_header_names: Vec::new(),
                    request_auth_scheme: None,
                    request_custom_header_names: Vec::new(),
                    request_content_type: None,
                    safe_response_headers: update.safe_headers,
                };
                if let Some(ref early) = early_hints {
                    merge_request_header_hints(&mut entry, early);
                }
                st.entries.insert(req_key, entry);
            }
        }
    }

    fn record_network_finished(
        &self,
        session_id: &str,
        request_id: &str,
        encoded_data_length: Option<u64>,
    ) {
        if session_id.is_empty() || request_id.is_empty() {
            return;
        }
        let clean_id = sanitize_inline_cow(request_id, 128);
        if let Ok(mut map) = self.network_logs.lock() {
            if let Some(st) = map.get_mut(session_id) {
                st.inflight_ids.remove(clean_id.as_ref());
                if let Some(entry) = st.entries.get_mut(clean_id.as_ref()) {
                    entry.finished = true;
                    if encoded_data_length.is_some() {
                        entry.encoded_data_length = encoded_data_length;
                    }
                    if entry.involves_write() {
                        self.network_cv.notify_all();
                    }
                }
            }
        }
    }

    fn record_network_failed(&self, session_id: &str, request_id: &str, raw_error: &str) {
        if session_id.is_empty() || request_id.is_empty() {
            return;
        }
        let clean_id = sanitize_inline_cow(request_id, 128);
        let clean_err = redact_text(raw_error, 256);
        if let Ok(mut map) = self.network_logs.lock() {
            if let Some(st) = map.get_mut(session_id) {
                st.inflight_ids.remove(clean_id.as_ref());
                if let Some(entry) = st.entries.get_mut(clean_id.as_ref()) {
                    entry.failed = true;
                    if !clean_err.is_empty() {
                        entry.error_text = Some(clean_err);
                    }
                    if entry.involves_write() {
                        self.network_cv.notify_all();
                    }
                }
            }
        }
    }

    fn has_inflight_network(&self, session_id: &str) -> bool {
        self.network_logs
            .lock()
            .ok()
            .and_then(|m| m.get(session_id).map(|st| !st.inflight_ids.is_empty()))
            .unwrap_or(false)
    }

    fn wait_for_writes_since(&self, session_id: &str, after_seq: u64, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let Ok(mut map) = self.network_logs.lock() else {
            return false;
        };
        loop {
            let inflight = map.get(session_id).is_some_and(|st| {
                st.inflight_ids.iter().any(|id| {
                    st.entries.get(id).is_some_and(|e| e.seq > after_seq && e.involves_write())
                })
            });
            if !inflight {
                return true;
            }
            if self.is_closed() {
                return false;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let wait_for = deadline.saturating_duration_since(now);
            match self.network_cv.wait_timeout(map, wait_for) {
                Ok((guard, _)) => map = guard,
                Err(_) => return false,
            }
        }
    }

    fn last_network_seq(&self, session_id: &str) -> u64 {
        self.network_logs
            .lock()
            .ok()
            .and_then(|m| m.get(session_id).map(|st| st.next_seq))
            .unwrap_or(0)
    }

    fn get_network_entries(&self, session_id: &str) -> Vec<NetworkEntry> {
        let Ok(map) = self.network_logs.lock() else {
            return Vec::new();
        };
        let Some(st) = map.get(session_id) else {
            return Vec::new();
        };
        st.order
            .iter()
            .filter_map(|id| st.entries.get(id).cloned())
            .collect()
    }

    fn get_network_entries_since(&self, session_id: &str, after_seq: u64) -> Vec<NetworkEntry> {
        let Ok(map) = self.network_logs.lock() else {
            return Vec::new();
        };
        let Some(st) = map.get(session_id) else {
            return Vec::new();
        };
        st.order
            .iter()
            .filter_map(|id| st.entries.get(id))
            .filter(|e| e.seq > after_seq)
            .cloned()
            .collect()
    }

    fn clear_network_entries(&self, session_id: &str) -> usize {
        let Ok(mut map) = self.network_logs.lock() else {
            return 0;
        };
        if let Some(st) = map.get_mut(session_id) {
            let count = st.entries.len();
            st.entries.clear();
            st.order.clear();
            st.pending_auth_hints.clear();
            st.inflight_ids.clear();
            count
        } else {
            0
        }
    }

    #[inline]
    fn has_active_dialog(&self, session_id: &str) -> bool {
        if self.dialog_open_count.load(Ordering::Acquire) == 0 || session_id.is_empty() {
            return false;
        }
        self.active_dialogs
            .lock()
            .ok()
            .is_some_and(|m| m.contains_key(session_id))
    }

    fn active_dialog(&self, session_id: &str) -> Option<ActiveJsDialog> {
        if self.dialog_open_count.load(Ordering::Acquire) == 0 || session_id.is_empty() {
            return None;
        }
        self.active_dialogs
            .lock()
            .ok()
            .and_then(|m| m.get(session_id).cloned())
    }

    fn record_dialog_opening(&self, session_id: &str, mut dialog: ActiveJsDialog) {
        if session_id.is_empty() {
            return;
        }
        dialog.seq = self.dialog_seq.fetch_add(1, Ordering::AcqRel) + 1;
        // INVARIANT: Never hold two mutexes simultaneously; drop `active_dialogs`
        // before draining `pending` or notifying condvars to prevent lock-order cycles.
        if let Ok(mut dialogs) = self.active_dialogs.lock() {
            let prev = dialogs.insert(session_id.to_string(), dialog.clone());
            if prev.is_none() {
                self.dialog_open_count.fetch_add(1, Ordering::Release);
            }
        }
        let blocked_calls: Vec<PendingCall> = if let Ok(mut pending) = self.pending.lock() {
            let doomed_ids: Vec<u64> = pending
                .iter()
                .filter_map(|(&id, call)| {
                    if !call.dialog_safe && call.session_id.as_deref() == Some(session_id) {
                        Some(id)
                    } else {
                        None
                    }
                })
                .collect();
            doomed_ids
                .into_iter()
                .filter_map(|id| pending.remove(&id))
                .collect()
        } else {
            Vec::new()
        };
        for call in blocked_calls {
            let err_msg = format_dialog_opened_error(&call.method, &dialog);
            let _ = call.tx.send(json!({
                "error": {
                    "code": SYNTHETIC_DIALOG_ERROR_CODE,
                    "message": err_msg,
                }
            }));
        }
        if let Ok(_guard) = self.load_seq.lock() {
            self.load_cv.notify_all();
        }
        if let Ok(_guard) = self.dom_seq.lock() {
            self.dom_cv.notify_all();
        }
    }

    fn clear_dialog(&self, session_id: &str) {
        if session_id.is_empty() {
            return;
        }
        if let Ok(mut dialogs) = self.active_dialogs.lock() {
            if dialogs.remove(session_id).is_some() {
                let len = dialogs.len() as u64;
                self.dialog_open_count.store(len, Ordering::Release);
            }
        }
    }

    fn clear_dialog_if_seq(&self, session_id: &str, expected_seq: u64) {
        if session_id.is_empty() {
            return;
        }
        if let Ok(mut dialogs) = self.active_dialogs.lock() {
            if dialogs
                .get(session_id)
                .is_some_and(|d| d.seq == expected_seq)
            {
                dialogs.remove(session_id);
                let len = dialogs.len() as u64;
                self.dialog_open_count.store(len, Ordering::Release);
            }
        }
    }

    fn record_target_created_or_updated(
        &self,
        target_id: &str,
        opener_id: Option<&str>,
        raw_url: &str,
        raw_title: &str,
        is_created: bool,
    ) {
        let tid = target_id.trim();
        if tid.is_empty() {
            return;
        }
        let safe_url = if raw_url.trim().is_empty() {
            String::new()
        } else {
            let redacted = redact_url(raw_url);
            sanitize_inline(&redacted, MAX_POPUP_URL_CHARS)
        };
        let safe_title = sanitize_inline(
            &redact_text(raw_title, MAX_POPUP_TITLE_CHARS * 2),
            MAX_POPUP_TITLE_CHARS,
        );
        let opener = opener_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let Ok(mut tracker) = self.discovered_targets.lock() else {
            return;
        };
        if let Some(existing) = tracker.entries.get_mut(tid) {
            if !safe_url.is_empty() {
                existing.url = safe_url;
            }
            if !safe_title.is_empty() {
                existing.title = safe_title;
            }
            if existing.opener_id.is_none() && opener.is_some() {
                existing.opener_id = opener;
            }
            return;
        }
        if !is_created {
            // Only insert fresh entries on targetCreated or when opener metadata is present;
            // infoChanged for an unseen target with an opener is still tracked safely.
            if opener.is_none() {
                return;
            }
        }
        while tracker.entries.len() >= MAX_TRACKED_PAGE_TARGETS {
            if let Some(oldest) = tracker.order.pop_front() {
                tracker.entries.remove(&oldest);
            } else {
                break;
            }
        }
        tracker.next_seq = tracker.next_seq.saturating_add(1);
        let seq = tracker.next_seq;
        self.target_seq.store(seq, Ordering::Release);
        tracker.order.push_back(tid.to_string());
        tracker.entries.insert(
            tid.to_string(),
            DiscoveredPageTarget {
                target_id: tid.to_string(),
                opener_id: opener,
                url: safe_url,
                title: safe_title,
                created_seq: seq,
            },
        );
    }

    fn record_target_destroyed(&self, target_id: &str) {
        let tid = target_id.trim();
        if tid.is_empty() {
            return;
        }
        if let Ok(mut tracker) = self.discovered_targets.lock() {
            if tracker.entries.remove(tid).is_some() {
                tracker.order.retain(|id| id != tid);
            }
        }
    }

    #[inline]
    fn current_target_seq(&self) -> u64 {
        self.target_seq.load(Ordering::Acquire)
    }

    fn popups_for_opener_since(
        &self,
        after_seq: u64,
        opener_target_id: &str,
        exclude_target_ids: &[&str],
    ) -> Vec<DiscoveredPageTarget> {
        if opener_target_id.is_empty() || self.target_seq.load(Ordering::Acquire) <= after_seq {
            return Vec::new();
        }
        let Ok(tracker) = self.discovered_targets.lock() else {
            return Vec::new();
        };
        let mut out: Vec<DiscoveredPageTarget> = tracker
            .entries
            .values()
            .filter(|t| {
                t.created_seq > after_seq
                    && t.opener_id.as_deref() == Some(opener_target_id)
                    && !exclude_target_ids.contains(&t.target_id.as_str())
            })
            .cloned()
            .collect();
        out.sort_by_key(|t| t.created_seq);
        out
    }

    fn clear_session(&self, session_id: &str) {
        if let Ok(mut dt) = self.downloads.lock() {
            dt.frame_sessions.retain(|_, sid| sid != session_id);
        }
        if let Ok(mut map) = self.load_seq.lock() {
            map.remove(session_id);
        }
        if let Ok(mut map) = self.dom_seq.lock() {
            map.remove(session_id);
        }
        if let Ok(mut map) = self.ax_sync.lock() {
            map.remove(session_id);
        }
        if let Ok(mut map) = self.isolated_worlds.lock() {
            map.remove(session_id);
        }
        if let Ok(mut map) = self.top_frames.lock() {
            map.remove(session_id);
        }
        if let Ok(mut map) = self.console_logs.lock() {
            map.remove(session_id);
        }
        if let Ok(mut map) = self.network_logs.lock() {
            map.remove(session_id);
        }
        if let Ok(mut map) = self.webmcp.lock() {
            map.remove(session_id);
        }
        self.clear_dialog(session_id);
    }
}

enum CdpWriter {
    #[cfg(unix)]
    Pipe(File),
    WebSocket(WsFrameWriter),
}

impl CdpWriter {
    fn send_json(&mut self, json_bytes: &[u8]) -> Result<(), String> {
        match self {
            #[cfg(unix)]
            Self::Pipe(f) => {
                let mut framed = Vec::with_capacity(json_bytes.len() + 1);
                framed.extend_from_slice(json_bytes);
                framed.push(0);
                f.write_all(&framed)
                    .map_err(|e| format!("CDP pipe write failed: {e}"))
            }
            Self::WebSocket(ws) => ws.send_text(json_bytes),
        }
    }

    fn send_json_batch(&mut self, frames: &[Vec<u8>]) -> Result<(), String> {
        if frames.is_empty() {
            return Ok(());
        }
        match self {
            #[cfg(unix)]
            Self::Pipe(f) => {
                let total: usize = frames.iter().map(|b| b.len() + 1).sum();
                let mut framed = Vec::with_capacity(total);
                for b in frames {
                    framed.extend_from_slice(b);
                    framed.push(0);
                }
                f.write_all(&framed)
                    .map_err(|e| format!("CDP pipe batch write failed: {e}"))
            }
            Self::WebSocket(ws) => ws.send_text_batch(frames),
        }
    }

    fn send_pong(&mut self, payload: &[u8]) {
        match self {
            #[cfg(unix)]
            Self::Pipe(_) => {}
            Self::WebSocket(ws) => {
                let _ = ws.send_pong(payload);
            }
        }
    }

    fn close_graceful(&mut self) {
        match self {
            #[cfg(unix)]
            Self::Pipe(_) => {}
            Self::WebSocket(ws) => ws.send_close(),
        }
    }
}

#[derive(serde::Serialize)]
struct OutboundCdpCommand<'a> {
    id: u64,
    method: &'a str,
    params: &'a Value,
    #[serde(rename = "sessionId", skip_serializing_if = "Option::is_none")]
    session_id: Option<&'a str>,
}

#[inline]
fn encode_cdp_command(
    id: u64,
    method: &str,
    params: &Value,
    session_id: Option<&str>,
) -> Result<Vec<u8>, String> {
    let cmd = OutboundCdpCommand {
        id,
        method,
        params,
        session_id,
    };
    let mut buf = Vec::with_capacity(96 + method.len());
    serde_json::to_writer(&mut buf, &cmd).map_err(|e| format!("CDP encode error: {}", e))?;
    Ok(buf)
}

pub struct CdpPipeClient {
    child: Mutex<Option<Child>>,
    #[cfg(windows)]
    _job: Option<Win32JobGuard>,
    writer: Arc<Mutex<Option<CdpWriter>>>,
    next_id: AtomicU64,
    shared: Arc<SharedState>,
    stderr_tail: Option<Arc<StderrTailBuffer>>,
    reader_thread: Option<JoinHandle<()>>,
}

#[cfg(unix)]
fn create_cloexec_pipe() -> Result<(RawFd, RawFd), String> {
    let mut fds = [0 as RawFd; 2];
    let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
    if rc != 0 {
        return Err(format!(
            "pipe() failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    for &fd in &fds {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        }
    }
    Ok((fds[0], fds[1]))
}

/// Best-effort async-signal-safe `RLIMIT_NOFILE` soft-limit lift for spawned `moli` children.
/// macOS shells default to `ulimit -n 256`, which exhausts FDs around 14 concurrent Moli
/// contexts even though the kernel hard limit is much higher (`>= 10240`).
///
/// # Safety
/// Must only be called in a `CommandExt::pre_exec` hook (or single-threaded child context)
/// where async-signal-safe syscalls (`getrlimit`/`setrlimit`) are permitted.
#[cfg(unix)]
pub(crate) unsafe fn raise_child_nofile_soft_limit() {
    // Keep below macOS OPEN_MAX (10240) so setrlimit never fails with EINVAL when rlim_max is RLIM_INFINITY,
    // while giving managed moli children headroom past 256 concurrent contexts (~4,138 FDs).
    const TARGET_NOFILE: libc::rlim_t = 8192;
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit`/`setrlimit` are direct syscalls with no heap allocation or locks.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 && rl.rlim_cur < TARGET_NOFILE
    {
        let desired = if rl.rlim_max == libc::RLIM_INFINITY || rl.rlim_max >= TARGET_NOFILE {
            TARGET_NOFILE
        } else {
            rl.rlim_max
        };
        if desired > rl.rlim_cur {
            rl.rlim_cur = desired;
            // SAFETY: `rl` is a valid stack `libc::rlimit` with `rlim_cur <= rlim_max`, and
            // `setrlimit` is an async-signal-safe direct syscall.
            let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) };
        }
    }
}

#[cfg(unix)]
fn close_fd_quiet(fd: RawFd) {
    let _ = unsafe { libc::close(fd) };
}

impl CdpPipeClient {
    #[cfg(all(unix, test))]
    pub fn spawn_moli(moli_bin: &Path, enable_layout: bool) -> Result<Self, String> {
        Self::spawn_moli_with_options(moli_bin, enable_layout, false)
    }

    #[cfg(unix)]
    pub fn spawn_moli_with_options(
        moli_bin: &Path,
        enable_layout: bool,
        block_private_networks: bool,
    ) -> Result<Self, String> {
        let (r_in, w_in) = create_cloexec_pipe()?;
        let (r_out, w_out) = match create_cloexec_pipe() {
            Ok(pair) => pair,
            Err(e) => {
                close_fd_quiet(r_in);
                close_fd_quiet(w_in);
                return Err(e);
            }
        };

        let mut cmd = Command::new(moli_bin);
        cmd.arg("serve").arg("--remote-debugging-pipe");
        if enable_layout {
            cmd.arg("--layout");
        }
        if block_private_networks {
            cmd.arg("--block-private-networks")
                .arg("--block-host-file-access");
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        // Move pipe ends safely onto FD 3 (read by moli) and FD 4 (written by moli).
        // First relocate above FD 4 if either happened to land on 3 or 4, avoiding dup2 clobbering.
        // Also place the child into its own process group so timeout teardown reaps grandchildren.
        unsafe {
            cmd.pre_exec(move || {
                // SAFETY: `setpgid(0, 0)` is async-signal-safe per POSIX.1-2008 and pins the
                // child as process-group leader (`pgid == pid`) before exec.
                if libc::setpgid(0, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                raise_child_nofile_soft_limit();

                let mut src_in = r_in;
                let mut src_out = w_out;

                if src_in == 3 || src_in == 4 {
                    let moved = libc::fcntl(src_in, libc::F_DUPFD_CLOEXEC, 5);
                    if moved < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    src_in = moved;
                }
                if src_out == 3 || src_out == 4 {
                    let moved = libc::fcntl(src_out, libc::F_DUPFD_CLOEXEC, 5);
                    if moved < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    src_out = moved;
                }

                if libc::dup2(src_in, 3) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::dup2(src_out, 4) < 0 {
                    return Err(std::io::Error::last_os_error());
                }

                // Ensure FD_CLOEXEC is explicitly cleared on inherited FDs 3 and 4.
                for target_fd in [3, 4] {
                    let flags = libc::fcntl(target_fd, libc::F_GETFD);
                    if flags >= 0 {
                        let _ = libc::fcntl(target_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                    }
                }
                Ok(())
            });
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                close_fd_quiet(r_in);
                close_fd_quiet(w_in);
                close_fd_quiet(r_out);
                close_fd_quiet(w_out);
                return Err(format!(
                    "Failed to spawn moli ({}): {}",
                    moli_bin.display(),
                    e
                ));
            }
        };

        // Close child-side ends in parent.
        close_fd_quiet(r_in);
        close_fd_quiet(w_out);

        let stderr_tail = Arc::new(StderrTailBuffer::new());
        if let Some(stderr) = child.stderr.take() {
            spawn_stderr_tail_drain(stderr, Arc::clone(&stderr_tail));
        }

        let write_file = unsafe { File::from_raw_fd(w_in) };
        let read_file = unsafe { File::from_raw_fd(r_out) };
        let shared = Arc::new(SharedState::new());
        let reader_shared = Arc::clone(&shared);

        let reader_thread = thread::spawn(move || {
            reader_loop(read_file, reader_shared);
        });

        let client = Self {
            child: Mutex::new(Some(child)),
            writer: Arc::new(Mutex::new(Some(CdpWriter::Pipe(write_file)))),
            next_id: AtomicU64::new(1),
            shared,
            stderr_tail: Some(stderr_tail),
            reader_thread: Some(reader_thread),
        };

        // Verify CDP pipe handshake immediately.
        let _ = client.call(
            "Browser.getVersion",
            json!({}),
            None,
            Duration::from_secs(10),
        )?;
        Ok(client)
    }

    #[cfg(not(unix))]
    pub fn spawn_moli_with_options(
        moli_bin: &Path,
        enable_layout: bool,
        block_private_networks: bool,
    ) -> Result<Self, String> {
        Self::spawn_moli_ws_with_options(moli_bin, enable_layout, block_private_networks)
    }

    /// Spawn `moli serve --host 127.0.0.1 --port 0` (kernel-assigned port reported directly on
    /// child stderr — eliminating bind-then-close port TOCTOU) and connect via loopback RFC 6455
    /// WebSocket CDP (default transport on Windows with Win32 Job Object orphan-reaping, and
    /// testable cross-platform against real `moli` on macOS/Linux as well).
    #[cfg(test)]
    pub fn spawn_moli_ws(moli_bin: &Path, enable_layout: bool) -> Result<Self, String> {
        Self::spawn_moli_ws_with_options(moli_bin, enable_layout, false)
    }

    #[cfg_attr(unix, allow(dead_code))]
    pub fn spawn_moli_ws_with_options(
        moli_bin: &Path,
        enable_layout: bool,
        block_private_networks: bool,
    ) -> Result<Self, String> {
        let mut cmd = Command::new(moli_bin);
        cmd.arg("serve")
            .arg("--host")
            .arg("127.0.0.1")
            .arg("--port")
            .arg("0");
        if enable_layout {
            cmd.arg("--layout");
        }
        if block_private_networks {
            cmd.arg("--block-private-networks")
                .arg("--block-host-file-access");
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        {
            // CREATE_NO_WINDOW prevents flashing a console window when GUI IDEs launch sessfork-mcp.
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        #[cfg(unix)]
        unsafe {
            cmd.pre_exec(|| {
                // SAFETY: `setpgid(0, 0)` is async-signal-safe per POSIX.1-2008.
                if libc::setpgid(0, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                raise_child_nofile_soft_limit();
                Ok(())
            });
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to spawn moli ({}): {}", moli_bin.display(), e))?;

        #[cfg(windows)]
        let job = match Win32JobGuard::bind_child(&child) {
            Ok(j) => Some(j),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Failed to bind Windows Job Object for moli: {e}"));
            }
        };

        let stderr = match child.stderr.take() {
            Some(s) => s,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("Failed to capture moli stderr for port discovery".to_string());
            }
        };

        let stderr_tail = Arc::new(StderrTailBuffer::new());
        let port = match read_moli_bound_port_from_stderr_with_tail(
            stderr,
            &mut child,
            Duration::from_secs(10),
            Some(Arc::clone(&stderr_tail)),
        ) {
            Ok(p) => p,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };

        let ws_path = match wait_for_ws_debugger_path(port, &mut child, Duration::from_secs(10)) {
            Ok(p) => p,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };

        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let (ws_reader, ws_writer) = match connect_loopback_ws_addr(addr, &ws_path) {
            Ok(pair) => pair,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };

        let shared = Arc::new(SharedState::new());
        let writer = Arc::new(Mutex::new(Some(CdpWriter::WebSocket(ws_writer))));
        let reader_shared = Arc::clone(&shared);
        let reader_writer = Arc::clone(&writer);

        let reader_thread = thread::spawn(move || {
            ws_reader_loop(ws_reader, reader_shared, reader_writer);
        });

        let client = Self {
            child: Mutex::new(Some(child)),
            #[cfg(windows)]
            _job: job,
            writer,
            next_id: AtomicU64::new(1),
            shared,
            stderr_tail: Some(stderr_tail),
            reader_thread: Some(reader_thread),
        };

        // Verify CDP WebSocket handshake immediately.
        let _ = client.call(
            "Browser.getVersion",
            json!({}),
            None,
            Duration::from_secs(10),
        )?;
        Ok(client)
    }

    /// Attach directly to an externally managed loopback CDP server (Chromium, chrome-headless-shell,
    /// CEF / Owl Browser, or `moli serve`) over pure-std RFC 6455 WebSocket without spawning or
    /// terminating the host browser process.
    pub fn connect_external_cdp(cdp_url: &str) -> Result<Self, String> {
        let endpoint = parse_loopback_cdp_endpoint(cdp_url)?;
        let (port, ws_path) = resolve_loopback_cdp_ws(&endpoint, Duration::from_secs(10))?;
        Self::connect_external_cdp_ws(port, &ws_path)
    }

    pub fn connect_external_cdp_ws(port: u16, ws_path: &str) -> Result<Self, String> {
        let addr: SocketAddr = ([127, 0, 0, 1], port).into();
        Self::connect_external_cdp_addr(addr, ws_path)
    }

    /// Attach directly to a pre-resolved loopback CDP WebSocket `(addr, ws_path)` without
    /// sending `Browser.close` when the CDP pipe client drops.
    pub fn connect_external_cdp_addr(addr: SocketAddr, ws_path: &str) -> Result<Self, String> {
        let (ws_reader, ws_writer) = connect_loopback_ws_addr(addr, ws_path)?;

        let shared = Arc::new(SharedState::new());
        let writer = Arc::new(Mutex::new(Some(CdpWriter::WebSocket(ws_writer))));
        let reader_shared = Arc::clone(&shared);
        let reader_writer = Arc::clone(&writer);

        let reader_thread = thread::spawn(move || {
            ws_reader_loop(ws_reader, reader_shared, reader_writer);
        });

        let client = Self {
            child: Mutex::new(None),
            #[cfg(windows)]
            _job: None,
            writer,
            next_id: AtomicU64::new(1),
            shared,
            stderr_tail: None,
            reader_thread: Some(reader_thread),
        };

        let _ = client.call(
            "Browser.getVersion",
            json!({}),
            None,
            Duration::from_secs(10),
        )?;
        Ok(client)
    }

    pub fn is_managed_child(&self) -> bool {
        self.stderr_tail.is_some()
    }

    fn poll_child_exit_label(&self) -> Option<String> {
        // Brief non-blocking + bounded 30ms grace so a child that just closed FD 4 on exit
        // surfaces its exit code/signal cleanly instead of racing ahead of `try_wait()`.
        for attempt in 0..4 {
            let status_opt = {
                let Ok(mut guard) = self.child.lock() else {
                    return None;
                };
                let child = guard.as_mut()?;
                match child.try_wait() {
                    Ok(Some(st)) => Some(st),
                    Ok(None) => None,
                    Err(_) => return None,
                }
            };
            if let Some(status) = status_opt {
                return Some(format_exit_status_label(status));
            }
            if attempt < 3 {
                thread::sleep(Duration::from_millis(10));
            }
        }
        None
    }

    fn format_closed_error(&self, base: &str) -> String {
        let mut parts: Vec<String> = Vec::with_capacity(2);
        if let Some(exit_label) = self.poll_child_exit_label() {
            parts.push(format!("moli {}", exit_label));
        }
        if let Some(ref tail) = self.stderr_tail {
            if let Some(summary) = tail.snapshot_summary(4, 360) {
                parts.push(format!("stderr: {}", summary));
            }
        }
        if parts.is_empty() {
            base.to_string()
        } else {
            format!("{} ({})", base, parts.join("; "))
        }
    }

    pub fn call(
        &self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
        timeout: Duration,
    ) -> Result<Value, String> {
        self.call_ref(method, &params, session_id, timeout)
    }

    pub fn call_ref(
        &self,
        method: &str,
        params: &Value,
        session_id: Option<&str>,
        timeout: Duration,
    ) -> Result<Value, String> {
        let dialog_safe = session_id.is_none() || is_dialog_safe_cdp_method(method);
        if !dialog_safe {
            if let Some(sid) = session_id {
                if let Some(dlg) = self.shared.active_dialog(sid) {
                    return Err(format_dialog_opened_error(method, &dlg));
                }
            }
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let encoded = encode_cdp_command(id, method, params, session_id)?;
        let (tx, rx) = mpsc::channel();
        {
            let mut pending = self
                .shared
                .pending
                .lock()
                .map_err(|_| "CDP pending map poisoned".to_string())?;
            if self.shared.is_closed() {
                drop(pending);
                return Err(self.format_closed_error("CDP pipe is closed"));
            }
            pending.insert(
                id,
                PendingCall {
                    tx,
                    session_id: if dialog_safe {
                        None
                    } else {
                        session_id.map(ToString::to_string)
                    },
                    method: if dialog_safe {
                        String::new()
                    } else {
                        method.to_string()
                    },
                    dialog_safe,
                },
            );
        }
        // Store-before-load barrier paired with `record_dialog_opening`: if a modal
        // dialog opened concurrently before `pending.insert`, catch it here so the
        // command is never written to a suspended renderer.
        if !dialog_safe {
            if let Some(sid) = session_id {
                if let Some(dlg) = self.shared.active_dialog(sid) {
                    if let Ok(mut pending) = self.shared.pending.lock() {
                        pending.remove(&id);
                    }
                    return Err(format_dialog_opened_error(method, &dlg));
                }
            }
        }

        {
            let mut guard = self
                .writer
                .lock()
                .map_err(|_| "CDP writer lock poisoned".to_string())?;
            let Some(ref mut w) = *guard else {
                drop(guard);
                if let Ok(mut pending) = self.shared.pending.lock() {
                    pending.remove(&id);
                }
                return Err(self.format_closed_error("CDP transport is closed"));
            };
            if let Err(e) = w.send_json(&encoded) {
                if let Ok(mut pending) = self.shared.pending.lock() {
                    pending.remove(&id);
                }
                return Err(format!("CDP write failed for {}: {}", method, e));
            }
        }

        match rx.recv_timeout(timeout) {
            Ok(msg) => {
                if let Some(err) = msg.get("error") {
                    let err_msg = err
                        .get("message")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown CDP error");
                    if err_msg.starts_with("PAGE_DIALOG_OPENED:") {
                        return Err(err_msg.to_string());
                    }
                    return Err(format!("CDP {} error: {}", method, err_msg));
                }
                Ok(msg.get("result").cloned().unwrap_or(Value::Null))
            }
            // mark_closed drops the pending senders. A local disconnect
            // is not evidence that the remote page timed out.
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(self.format_closed_error("CDP transport is closed"))
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Ok(mut pending) = self.shared.pending.lock() {
                    pending.remove(&id);
                }
                Err(format!(
                    "CDP {} timed out after {}ms",
                    method,
                    timeout.as_millis()
                ))
            }
        }
    }

    /// Serialize and transmit multiple independent CDP commands in a single pipe/WebSocket write
    /// batch, then collect each command's CDP response (preserving per-command CDP protocol errors
    /// inside `Ok(Vec<Result<Value, String>>)` while failing fast on transport/timeout errors).
    pub fn call_pipelined(
        &self,
        calls: &[(&str, Value, Option<&str>)],
        timeout: Duration,
    ) -> Result<Vec<Result<Value, String>>, String> {
        if calls.is_empty() {
            return Ok(Vec::new());
        }
        if calls.len() == 1 {
            let (method, ref params, sid) = calls[0];
            return match self.call_ref(method, params, sid, timeout) {
                Err(e) if e.starts_with("PAGE_DIALOG_OPENED:") => Err(e),
                other => Ok(vec![other]),
            };
        }

        for &(method, _, session_id) in calls {
            if let Some(sid) = session_id {
                if !is_dialog_safe_cdp_method(method) {
                    if let Some(dlg) = self.shared.active_dialog(sid) {
                        return Err(format_dialog_opened_error(method, &dlg));
                    }
                }
            }
        }

        let mut ids = Vec::with_capacity(calls.len());
        let mut rxs = Vec::with_capacity(calls.len());
        let mut txs = Vec::with_capacity(calls.len());
        let mut encoded_frames = Vec::with_capacity(calls.len());

        for &(method, ref params, session_id) in calls {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = mpsc::channel();
            let enc = encode_cdp_command(id, method, params, session_id)?;
            let dialog_safe = session_id.is_none() || is_dialog_safe_cdp_method(method);
            ids.push(id);
            txs.push((
                id,
                PendingCall {
                    tx,
                    session_id: if dialog_safe {
                        None
                    } else {
                        session_id.map(ToString::to_string)
                    },
                    method: if dialog_safe {
                        String::new()
                    } else {
                        method.to_string()
                    },
                    dialog_safe,
                },
            ));
            rxs.push((id, method, rx));
            encoded_frames.push(enc);
        }

        {
            let mut pending = self
                .shared
                .pending
                .lock()
                .map_err(|_| "CDP pending map poisoned".to_string())?;
            if self.shared.is_closed() {
                drop(pending);
                return Err(self.format_closed_error("CDP pipe is closed"));
            }
            for (id, call) in txs {
                pending.insert(id, call);
            }
        }
        for &(method, _, session_id) in calls {
            if let Some(sid) = session_id {
                if !is_dialog_safe_cdp_method(method) {
                    if let Some(dlg) = self.shared.active_dialog(sid) {
                        if let Ok(mut pending) = self.shared.pending.lock() {
                            for id in &ids {
                                pending.remove(id);
                            }
                        }
                        return Err(format_dialog_opened_error(method, &dlg));
                    }
                }
            }
        }

        {
            let mut guard = self
                .writer
                .lock()
                .map_err(|_| "CDP writer lock poisoned".to_string())?;
            let Some(ref mut w) = *guard else {
                drop(guard);
                if let Ok(mut pending) = self.shared.pending.lock() {
                    for id in &ids {
                        pending.remove(id);
                    }
                }
                return Err(self.format_closed_error("CDP transport is closed"));
            };
            if let Err(e) = w.send_json_batch(&encoded_frames) {
                if let Ok(mut pending) = self.shared.pending.lock() {
                    for id in &ids {
                        pending.remove(id);
                    }
                }
                return Err(format!("CDP batch write failed: {}", e));
            }
        }

        let deadline = Instant::now() + timeout;
        let mut out = Vec::with_capacity(rxs.len());
        for (idx, (_id, method, rx)) in rxs.iter().enumerate() {
            let rem = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(rem) {
                Ok(msg) => {
                    if let Some(err) = msg.get("error") {
                        let err_msg = err
                            .get("message")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown CDP error");
                        if err_msg.starts_with("PAGE_DIALOG_OPENED:") {
                            if let Ok(mut pending) = self.shared.pending.lock() {
                                for &(rem_id, _, _) in &rxs[idx..] {
                                    pending.remove(&rem_id);
                                }
                            }
                            return Err(err_msg.to_string());
                        }
                        out.push(Err(format!("CDP {} error: {}", method, err_msg)));
                    } else {
                        out.push(Ok(msg.get("result").cloned().unwrap_or(Value::Null)));
                    }
                }
                Err(err) => {
                    if let Ok(mut pending) = self.shared.pending.lock() {
                        for &(rem_id, _, _) in &rxs[idx..] {
                            pending.remove(&rem_id);
                        }
                    }
                    if err == mpsc::RecvTimeoutError::Disconnected {
                        return Err(self.format_closed_error("CDP transport is closed"));
                    }
                    return Err(format!(
                        "CDP {} timed out after {}ms",
                        method,
                        timeout.as_millis()
                    ));
                }
            }
        }
        Ok(out)
    }

    #[cfg(all(unix, test))]
    pub(crate) fn from_pipe_files_for_test(read_file: File, write_file: File) -> Self {
        let shared = Arc::new(SharedState::new());
        let reader_shared = Arc::clone(&shared);
        let reader_thread = thread::spawn(move || {
            reader_loop(read_file, reader_shared);
        });
        Self {
            child: Mutex::new(None),
            writer: Arc::new(Mutex::new(Some(CdpWriter::Pipe(write_file)))),
            next_id: AtomicU64::new(1),
            shared,
            stderr_tail: None,
            reader_thread: Some(reader_thread),
        }
    }

    pub fn current_load_seq(&self, session_id: &str) -> u64 {
        self.shared.current_load_seq(session_id)
    }

    pub fn current_nav_start_seq(&self, session_id: &str) -> u64 {
        self.shared.current_nav_start_seq(session_id)
    }

    pub fn wait_for_load_advance(
        &self,
        session_id: &str,
        after_seq: u64,
        timeout: Duration,
    ) -> bool {
        self.shared
            .wait_for_load_advance(session_id, after_seq, timeout)
    }

    pub fn wait_for_nav_or_load(
        &self,
        session_id: &str,
        after_load_seq: u64,
        after_nav_start_seq: u64,
        timeout: Duration,
    ) -> NavProbeOutcome {
        self.shared
            .wait_for_nav_or_load(session_id, after_load_seq, after_nav_start_seq, timeout)
    }

    pub fn current_dom_seq(&self, session_id: &str) -> u64 {
        self.shared.current_dom_seq(session_id)
    }

    pub fn wait_for_dom_advance(
        &self,
        session_id: &str,
        after_seq: u64,
        timeout: Duration,
    ) -> bool {
        self.shared
            .wait_for_dom_advance(session_id, after_seq, timeout)
    }

    pub fn current_mutation_seq(&self, session_id: &str) -> u64 {
        self.shared.current_mutation_seq(session_id)
    }

    pub fn wait_for_mutation_advance(
        &self,
        session_id: &str,
        after_seq: u64,
        timeout: Duration,
    ) -> bool {
        self.shared
            .wait_for_mutation_advance(session_id, after_seq, timeout)
    }

    pub fn ax_events_supported(&self, session_id: &str) -> bool {
        self.shared.ax_events_supported(session_id)
    }

    pub fn begin_ax_full_tree_sync(&self, session_id: &str) -> u64 {
        self.shared.begin_ax_full_tree_sync(session_id)
    }

    pub fn can_sync_ax_incrementally(&self, session_id: &str, cached_seq: u64) -> bool {
        self.shared
            .can_sync_ax_incrementally(session_id, cached_seq)
    }

    pub fn is_ax_cache_up_to_date(&self, session_id: &str, cached_seq: u64) -> bool {
        self.shared.is_ax_cache_up_to_date(session_id, cached_seq)
    }

    pub fn drain_ax_deltas(&self, session_id: &str, cached_seq: u64) -> AxDeltaDrain {
        self.shared.drain_ax_deltas(session_id, cached_seq)
    }

    pub fn has_inflight_network(&self, session_id: &str) -> bool {
        self.shared.has_inflight_network(session_id)
    }

    pub fn wait_for_writes_since(&self, session_id: &str, after_seq: u64, timeout: Duration) -> bool {
        self.shared.wait_for_writes_since(session_id, after_seq, timeout)
    }

    pub fn get_isolated_world(
        &self,
        session_id: &str,
        frame_id: &str,
        world_name: &str,
    ) -> Option<i64> {
        self.shared
            .get_isolated_world(session_id, frame_id, world_name)
    }

    pub fn set_isolated_world(
        &self,
        session_id: &str,
        frame_id: &str,
        world_name: &str,
        ctx_id: i64,
    ) {
        self.shared
            .set_isolated_world(session_id, frame_id, world_name, ctx_id);
    }

    pub fn invalidate_isolated_world(
        &self,
        session_id: &str,
        frame_id: &str,
        world_name: &str,
        stale_ctx_id: i64,
    ) {
        self.shared
            .invalidate_isolated_world(session_id, frame_id, world_name, stale_ctx_id);
    }

    pub fn cached_top_frame(&self, session_id: &str) -> Option<(String, String)> {
        self.shared.get_top_frame(session_id)
    }

    pub fn cache_top_frame(&self, session_id: &str, frame_id: &str, url: &str) {
        self.shared.set_top_frame(session_id, frame_id, url);
        self.shared
            .track_download_frame(session_id, frame_id, false);
    }

    pub fn clear_cached_top_frame(&self, session_id: &str) {
        self.shared.clear_top_frame(session_id);
    }

    pub fn console_logs(&self, session_id: &str) -> Vec<String> {
        self.shared.get_console(session_id)
    }

    pub fn last_network_seq(&self, session_id: &str) -> u64 {
        self.shared.last_network_seq(session_id)
    }

    // Avoid cloning every intervening GET (including its headers) at each batch step.
    pub fn has_write_since(&self, session_id: &str, after_seq: u64) -> bool {
        let Ok(logs) = self.shared.network_logs.lock() else {
            return true;
        };
        logs.get(session_id).is_some_and(|log| {
            log.next_seq > after_seq
                && log.entries.values().any(|e| e.seq > after_seq && e.involves_write())
        })
    }

    pub fn network_entries(&self, session_id: &str) -> Vec<NetworkEntry> {
        self.shared.get_network_entries(session_id)
    }

    pub fn network_entries_since(&self, session_id: &str, after_seq: u64) -> Vec<NetworkEntry> {
        self.shared.get_network_entries_since(session_id, after_seq)
    }

    pub fn clear_network_entries(&self, session_id: &str) -> usize {
        self.shared.clear_network_entries(session_id)
    }

    pub fn is_closed(&self) -> bool {
        self.shared.is_closed()
    }

    pub fn current_webmcp_nav_gen(&self, session_id: &str) -> u64 {
        self.shared.current_webmcp_nav_gen(session_id)
    }

    pub fn webmcp_tools(
        &self,
        session_id: &str,
        frame_filter: Option<&str>,
        wait: Duration,
    ) -> Vec<WebMcpTool> {
        self.shared
            .wait_for_webmcp_tools(session_id, frame_filter, wait)
    }

    pub fn take_webmcp_response(&self, session_id: &str, invocation_id: &str) -> Option<Value> {
        self.shared.take_webmcp_response(session_id, invocation_id)
    }

    pub fn wait_for_webmcp_invoked_or_responded(
        &self,
        session_id: &str,
        invocation_id: &str,
        expected_nav_gen: u64,
        timeout: Duration,
    ) -> WebMcpInvokeWait {
        self.shared.wait_for_webmcp_invoked_or_responded(
            session_id,
            invocation_id,
            expected_nav_gen,
            timeout,
        )
    }

    pub fn wait_for_webmcp_response(
        &self,
        session_id: &str,
        invocation_id: &str,
        expected_nav_gen: u64,
        timeout: Duration,
    ) -> WebMcpResponseWait {
        self.shared
            .wait_for_webmcp_response(session_id, invocation_id, expected_nav_gen, timeout)
    }

    pub fn clear_session_state(&self, session_id: &str) {
        self.shared.clear_session(session_id);
    }

    pub fn current_download_seq(&self) -> u64 {
        self.shared.current_download_seq()
    }

    pub fn take_downloads(
        &self,
        session_id: &str,
        after_seq: u64,
        timeout: Duration,
        wait_for_start: bool,
        started_since: Option<Instant>,
    ) -> Vec<DownloadEvent> {
        self.shared
            .take_downloads(session_id, after_seq, timeout, wait_for_start, started_since)
    }

    pub fn active_dialog(&self, session_id: &str) -> Option<ActiveJsDialog> {
        self.shared.active_dialog(session_id)
    }

    pub fn clear_active_dialog_if_seq(&self, session_id: &str, expected_seq: u64) {
        self.shared.clear_dialog_if_seq(session_id, expected_seq);
    }

    pub fn current_target_seq(&self) -> u64 {
        self.shared.current_target_seq()
    }

    pub fn popups_for_opener_since(
        &self,
        after_seq: u64,
        opener_target_id: &str,
        exclude_target_ids: &[&str],
    ) -> Vec<DiscoveredPageTarget> {
        self.shared
            .popups_for_opener_since(after_seq, opener_target_id, exclude_target_ids)
    }
}

const FRAME_BUF_INIT_CAP: usize = 64 * 1024;
const FRAME_BUF_SHRINK_CAP: usize = 4 * 1024 * 1024;

#[inline]
fn reset_frame_buf(buf: &mut Vec<u8>) {
    buf.clear();
    if buf.capacity() > FRAME_BUF_SHRINK_CAP {
        buf.shrink_to(FRAME_BUF_SHRINK_CAP);
    }
}

#[cfg(unix)]
fn reader_loop(mut reader: File, shared: Arc<SharedState>) {
    let mut buf = Vec::<u8>::with_capacity(FRAME_BUF_INIT_CAP);
    let mut chunk = [0u8; 65536];
    let mut dropping_oversized = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let slice = &chunk[..n];
                let mut offset = 0usize;
                while offset < slice.len() {
                    if dropping_oversized {
                        if let Some(rel) = slice[offset..].iter().position(|&b| b == 0) {
                            dropping_oversized = false;
                            offset += rel + 1;
                            continue;
                        }
                        break;
                    }
                    if let Some(rel) = slice[offset..].iter().position(|&b| b == 0) {
                        let end = offset + rel;
                        if buf.is_empty() {
                            // Zero-copy fast path for frames contained within a single read chunk.
                            let frame = &slice[offset..end];
                            if !frame.is_empty() && frame.len() <= MAX_CDP_FRAME_BYTES {
                                if let Ok(msg) = serde_json::from_slice::<Value>(frame) {
                                    dispatch_cdp_message(msg, &shared);
                                }
                            }
                        } else if buf.len().saturating_add(end - offset) <= MAX_CDP_FRAME_BYTES {
                            buf.extend_from_slice(&slice[offset..end]);
                            if !buf.is_empty() {
                                if let Ok(msg) = serde_json::from_slice::<Value>(&buf) {
                                    dispatch_cdp_message(msg, &shared);
                                }
                                reset_frame_buf(&mut buf);
                            }
                        } else {
                            reset_frame_buf(&mut buf);
                        }
                        offset = end + 1;
                    } else {
                        let remaining = &slice[offset..];
                        if buf.len().saturating_add(remaining.len()) > MAX_CDP_FRAME_BYTES {
                            reset_frame_buf(&mut buf);
                            dropping_oversized = true;
                        } else {
                            buf.extend_from_slice(remaining);
                        }
                        break;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    shared.mark_closed();
}

fn ws_reader_loop(
    mut reader: BufReader<TcpStream>,
    shared: Arc<SharedState>,
    writer: Arc<Mutex<Option<CdpWriter>>>,
) {
    let mut ws_buf = Vec::<u8>::with_capacity(FRAME_BUF_INIT_CAP);
    loop {
        let next = read_next_ws_message_into(
            &mut reader,
            MAX_CDP_FRAME_BYTES,
            &mut ws_buf,
            |ping_payload| {
                if let Ok(mut guard) = writer.lock() {
                    if let Some(ref mut w) = *guard {
                        w.send_pong(ping_payload);
                    }
                }
            },
        );
        match next {
            Ok(true) => {
                if let Ok(msg) = serde_json::from_slice::<Value>(&ws_buf) {
                    dispatch_cdp_message(msg, &shared);
                }
                reset_frame_buf(&mut ws_buf);
            }
            Ok(false) | Err(_) => break,
        }
    }
    shared.mark_closed();
}

fn dispatch_cdp_message(msg: Value, shared: &Arc<SharedState>) {
    if let Some(id) = msg.get("id").and_then(|v| v.as_u64()) {
        if let Ok(mut pending) = shared.pending.lock() {
            if let Some(call) = pending.remove(&id) {
                let _ = call.tx.send(msg);
            }
        }
        return;
    }

    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let session_id = msg.get("sessionId").and_then(|v| v.as_str()).unwrap_or("");
    match method {
        "Page.frameStartedLoading" if !session_id.is_empty() => {
            let fid = msg
                .pointer("/params/frameId")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if shared.is_top_or_unknown_frame(session_id, fid) {
                shared.clear_top_frame(session_id);
                shared.mark_ax_dirty_full(session_id);
                shared.bump_nav_start(session_id);
            }
        }
        "Page.navigatedWithinDocument" if !session_id.is_empty() => {
            let fid = msg
                .pointer("/params/frameId")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let url = msg
                .pointer("/params/url")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !fid.is_empty() && !url.is_empty() {
                shared.update_top_frame_url_if_matches(session_id, fid, url);
            }
            shared.bump_mutation(session_id);
        }
        "Page.domContentEventFired" if !session_id.is_empty() => {
            shared.bump_dom(session_id);
        }
        "Page.loadEventFired" if !session_id.is_empty() => {
            shared.bump_dom(session_id);
            shared.bump_load(session_id);
        }
        "Page.frameStoppedLoading" if !session_id.is_empty() => {
            shared.bump_load(session_id);
        }
        "Accessibility.nodesUpdated" if !session_id.is_empty() => {
            let nodes = msg
                .pointer("/params/nodes")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            shared.record_ax_nodes_updated(session_id, nodes);
            shared.bump_mutation(session_id);
        }
        "Accessibility.loadComplete" if !session_id.is_empty() => {
            shared.mark_ax_events_supported(session_id, true);
            shared.mark_ax_dirty_full(session_id);
            shared.bump_mutation(session_id);
        }
        "DOM.documentUpdated" if !session_id.is_empty() => {
            shared.mark_ax_dirty_full(session_id);
            shared.bump_mutation(session_id);
        }
        "DOM.childNodeCountUpdated"
        | "DOM.childNodeInserted"
        | "DOM.childNodeRemoved"
        | "DOM.attributeModified"
        | "DOM.characterDataModified"
            if !session_id.is_empty() =>
        {
            shared.bump_mutation(session_id);
        }
        "Runtime.executionContextsCleared" if !session_id.is_empty() => {
            shared.clear_all_isolated_worlds(session_id);
        }
        "Runtime.executionContextDestroyed" if !session_id.is_empty() => {
            if let Some(ctx_id) = msg
                .pointer("/params/executionContextId")
                .and_then(|v| v.as_i64())
            {
                shared.remove_isolated_world_by_ctx_id(session_id, ctx_id);
            }
        }
        "Runtime.consoleAPICalled" if !session_id.is_empty() => {
            let level = msg
                .pointer("/params/type")
                .and_then(|v| v.as_str())
                .unwrap_or("log");
            let text = msg
                .pointer("/params/args")
                .and_then(|v| v.as_array())
                .map(|args| {
                    args.iter()
                        .map(|a| {
                            a.get("value")
                                .map(|v| match v {
                                    Value::String(s) => s.clone(),
                                    other => other.to_string(),
                                })
                                .or_else(|| {
                                    a.get("description")
                                        .and_then(|d| d.as_str())
                                        .map(|s| s.to_string())
                                })
                                .unwrap_or_default()
                        })
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            shared.push_console(session_id, format!("[{}] {}", level, text));
        }
        "WebMCP.toolsAdded" if !session_id.is_empty() => {
            if let Some(arr) = msg.pointer("/params/tools").and_then(|v| v.as_array()) {
                let parsed: Vec<WebMcpTool> =
                    arr.iter().filter_map(WebMcpTool::from_cdp_value).collect();
                shared.webmcp_add_tools(session_id, parsed);
            }
        }
        "WebMCP.toolsRemoved" if !session_id.is_empty() => {
            if let Some(arr) = msg.pointer("/params/tools").and_then(|v| v.as_array()) {
                let keys: Vec<(String, String)> = arr
                    .iter()
                    .filter_map(|t| {
                        let fid = t.get("frameId")?.as_str()?.trim();
                        let name = t.get("name")?.as_str()?.trim();
                        if fid.is_empty() || name.is_empty() {
                            return None;
                        }
                        Some((fid.to_string(), name.to_string()))
                    })
                    .collect();
                shared.webmcp_remove_tools(session_id, keys);
            }
        }
        "WebMCP.toolInvoked" if !session_id.is_empty() => {
            if let Some(inv_id) = msg.pointer("/params/invocationId").and_then(|v| v.as_str()) {
                shared.webmcp_mark_invoked(session_id, inv_id.to_string());
            }
        }
        "WebMCP.toolResponded" if !session_id.is_empty() => {
            if let Some(params) = msg.get("params").cloned() {
                if let Some(inv_id) = params.get("invocationId").and_then(|v| v.as_str()) {
                    let id_owned = inv_id.to_string();
                    shared.webmcp_record_response(session_id, id_owned, params);
                }
            }
        }
        "Page.frameAttached" if !session_id.is_empty() => {
            if let Some(fid) = msg.pointer("/params/frameId").and_then(Value::as_str) {
                shared.track_download_frame(session_id, fid, false);
            }
            shared.mark_ax_dirty_full(session_id);
            shared.bump_mutation(session_id);
        }
        "Page.frameNavigated" if !session_id.is_empty() => {
            if let Some(frame) = msg.pointer("/params/frame") {
                if let Some(fid) = frame.get("id").and_then(|v| v.as_str()) {
                    let is_top_level = frame
                        .get("parentId")
                        .and_then(|v| v.as_str())
                        .is_none_or(str::is_empty);
                    shared.track_download_frame(session_id, fid, is_top_level);
                    shared.webmcp_clear_frame(session_id, fid, is_top_level);
                    shared.clear_isolated_worlds_for_frame(session_id, fid, is_top_level);
                    if is_top_level {
                        if let Some(url) = frame.get("url").and_then(|v| v.as_str()) {
                            shared.set_top_frame(session_id, fid, url);
                        }
                        shared.mark_ax_dirty_full(session_id);
                        shared.bump_nav_start(session_id);
                        shared.bump_mutation(session_id);
                    } else {
                        shared.mark_ax_dirty_full(session_id);
                        shared.bump_mutation(session_id);
                    }
                }
            }
        }
        "Page.frameDetached" if !session_id.is_empty() => {
            if let Some(fid) = msg.pointer("/params/frameId").and_then(|v| v.as_str()) {
                if let Ok(mut dt) = shared.downloads.lock() {
                    if dt
                        .frame_sessions
                        .get(fid)
                        .is_some_and(|sid| sid == session_id)
                    {
                        dt.frame_sessions.remove(fid);
                    }
                }
                shared.webmcp_clear_frame(session_id, fid, false);
                shared.clear_isolated_worlds_for_frame(session_id, fid, false);
                shared.mark_ax_dirty_full(session_id);
                shared.bump_mutation(session_id);
            }
        }
        "Page.downloadWillBegin" | "Browser.downloadWillBegin" => {
            let guid = msg
                .pointer("/params/guid")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let url = msg
                .pointer("/params/url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let suggested = msg
                .pointer("/params/suggestedFilename")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let frame_id = msg
                .pointer("/params/frameId")
                .and_then(Value::as_str)
                .unwrap_or("");
            shared.record_download_begin(session_id, frame_id, guid, url, suggested);
        }
        "Page.downloadProgress" | "Browser.downloadProgress" => {
            let guid = msg
                .pointer("/params/guid")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let state = msg
                .pointer("/params/state")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let received = msg
                .pointer("/params/receivedBytes")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let total = msg
                .pointer("/params/totalBytes")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let fp = msg
                .pointer("/params/filePath")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from);
            shared.record_download_progress(session_id, guid, state, received, total, fp);
        }
        "Network.requestWillBeSent" if !session_id.is_empty() => {
            let request_id = msg
                .pointer("/params/requestId")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !request_id.is_empty() {
                let resource_type = msg
                    .pointer("/params/type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Other");
                if resource_type.eq_ignore_ascii_case("Document") {
                    let fid = msg
                        .pointer("/params/frameId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if shared.is_top_or_unknown_frame(session_id, fid) {
                        shared.clear_top_frame(session_id);
                        shared.bump_nav_start(session_id);
                    }
                }
                shared.record_network_request(session_id, request_id, &msg["params"], resource_type);
            }
        }
        "Network.requestWillBeSentExtraInfo" if !session_id.is_empty() => {
            let request_id = msg
                .pointer("/params/requestId")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !request_id.is_empty() {
                let hints = msg
                    .pointer("/params/headers")
                    .and_then(|v| v.as_object())
                    .map(extract_request_header_hints)
                    .unwrap_or_default();
                if hints.had_auth
                    || !hints.custom_header_names.is_empty()
                    || hints.content_type.is_some()
                {
                    shared.record_network_request_hints(session_id, request_id, hints);
                }
            }
        }
        "Network.responseReceived" if !session_id.is_empty() => {
            let request_id = msg
                .pointer("/params/requestId")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !request_id.is_empty() {
                let raw_url = msg
                    .pointer("/params/response/url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let resource_type = msg
                    .pointer("/params/type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let status = msg
                    .pointer("/params/response/status")
                    .and_then(|v| v.as_u64())
                    .and_then(|n| u16::try_from(n).ok());
                let mime_type = msg
                    .pointer("/params/response/mimeType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let safe_headers = msg
                    .pointer("/params/response/headers")
                    .and_then(|v| v.as_object())
                    .map(extract_safe_response_headers)
                    .unwrap_or_default();
                shared.record_network_response(
                    session_id,
                    NetworkResponseUpdate {
                        request_id,
                        raw_url,
                        resource_type,
                        status,
                        mime_type,
                        safe_headers,
                    },
                );
            }
        }
        "Network.loadingFinished" if !session_id.is_empty() => {
            let request_id = msg
                .pointer("/params/requestId")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let encoded = msg
                .pointer("/params/encodedDataLength")
                .and_then(|v| v.as_f64())
                .filter(|v| v.is_finite() && *v >= 0.0)
                .map(|v| v as u64);
            shared.record_network_finished(session_id, request_id, encoded);
            shared.bump_mutation(session_id);
        }
        "Network.loadingFailed" if !session_id.is_empty() => {
            let request_id = msg
                .pointer("/params/requestId")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let err_text = msg
                .pointer("/params/errorText")
                .and_then(|v| v.as_str())
                .unwrap_or("request failed");
            shared.record_network_failed(session_id, request_id, err_text);
            shared.bump_mutation(session_id);
        }
        "Page.javascriptDialogOpening" if !session_id.is_empty() => {
            let raw_type = msg
                .pointer("/params/type")
                .and_then(|v| v.as_str())
                .unwrap_or("alert");
            let dialog_type = {
                let cleaned = sanitize_inline(raw_type, 32).trim().to_ascii_lowercase();
                if cleaned.is_empty() {
                    "alert".to_string()
                } else {
                    cleaned
                }
            };
            let raw_message = msg
                .pointer("/params/message")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let raw_default = msg
                .pointer("/params/defaultPrompt")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let safe_message = sanitize_inline(
                &redact_text(raw_message, MAX_DIALOG_MESSAGE_CHARS * 2),
                MAX_DIALOG_MESSAGE_CHARS,
            );
            let safe_default = sanitize_inline(
                &redact_text(raw_default, MAX_DIALOG_MESSAGE_CHARS * 2),
                MAX_DIALOG_MESSAGE_CHARS,
            );
            shared.record_dialog_opening(
                session_id,
                ActiveJsDialog {
                    seq: 0,
                    dialog_type,
                    message: safe_message,
                    default_prompt: safe_default,
                },
            );
        }
        "Page.javascriptDialogClosed" if !session_id.is_empty() => {
            shared.clear_dialog(session_id);
            shared.mark_ax_dirty_full(session_id);
            shared.bump_mutation(session_id);
        }
        "Target.detachedFromTarget" => {
            if let Some(detached_sid) = msg.pointer("/params/sessionId").and_then(|v| v.as_str()) {
                shared.clear_dialog(detached_sid);
            }
        }
        "Inspector.targetCrashed" if !session_id.is_empty() => {
            shared.clear_dialog(session_id);
        }
        "Target.targetCreated" | "Target.targetInfoChanged" => {
            if let Some(info) = msg.pointer("/params/targetInfo") {
                if info.get("type").and_then(|v| v.as_str()) == Some("page") {
                    let target_id = info.get("targetId").and_then(|v| v.as_str()).unwrap_or("");
                    let opener_id = info.get("openerId").and_then(|v| v.as_str());
                    let raw_url = info.get("url").and_then(|v| v.as_str()).unwrap_or("");
                    let raw_title = info.get("title").and_then(|v| v.as_str()).unwrap_or("");
                    shared.record_target_created_or_updated(
                        target_id,
                        opener_id,
                        raw_url,
                        raw_title,
                        method == "Target.targetCreated",
                    );
                }
            }
        }
        "Target.targetDestroyed" => {
            if let Some(tid) = msg.pointer("/params/targetId").and_then(|v| v.as_str()) {
                shared.record_target_destroyed(tid);
            }
        }
        _ => {}
    }
}

#[cfg(unix)]
fn terminate_child_process_group_with_eof(
    child: &mut Child,
    term_grace: Duration,
    pipe_closed: Option<&AtomicBool>,
) {
    let pgid = child.id() as libc::pid_t;
    if pgid > 0 {
        // SAFETY: Caller verified `child` is still unreaped, so its PID/PGID is pinned by
        // the kernel and cannot have been recycled.
        let _ = unsafe { libc::killpg(pgid, libc::SIGTERM) };
        let term_deadline = Instant::now() + term_grace;
        while Instant::now() < term_deadline {
            let eof_ready = pipe_closed.is_none_or(|flag| flag.load(Ordering::Acquire));
            if eof_ready {
                match child.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        // SAFETY: `child` is still unreaped (still pinned as process-group leader); escalate
        // to SIGKILL across the entire group before reaping so grandchildren cannot survive.
        let _ = unsafe { libc::killpg(pgid, libc::SIGKILL) };
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(unix)]
#[cfg(test)]
fn terminate_child_process_group(child: &mut Child, term_grace: Duration) {
    terminate_child_process_group_with_eof(child, term_grace, None);
}

fn format_exit_status_label(status: std::process::ExitStatus) -> String {
    if let Some(code) = status.code() {
        return format!("exited with code {}", code);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return format!("terminated by signal {}", sig);
        }
    }
    format!("exited ({})", status)
}

impl Drop for CdpPipeClient {
    fn drop(&mut self) {
        // When attached to an external browser (`child: None`), NEVER send `Browser.close` — only
        // close our WebSocket cleanly so the externally managed Chromium/CEF/Moli stays alive.
        let owned_child = self
            .child
            .lock()
            .ok()
            .is_some_and(|g| g.is_some());
        let is_ws = self
            .writer
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|w| matches!(w, CdpWriter::WebSocket(_))))
            .unwrap_or(false);
        if owned_child && is_ws {
            let _ = self.call("Browser.close", json!({}), None, Duration::from_millis(400));
        }
        if let Ok(mut guard) = self.writer.lock() {
            if let Some(mut w) = guard.take() {
                w.close_graceful();
            }
        }
        let child_opt = self.child.lock().ok().and_then(|mut g| g.take());
        if let Some(mut child) = child_opt {
            // Wait for FD 4 EOF (all processes in the child group closed FD 4) before reaping the
            // leader; keeping the leader unreaped until EOF pins its PGID so timeout teardown can
            // safely `killpg` any surviving grandchildren.
            let deadline = Instant::now() + Duration::from_millis(1500);
            loop {
                if self.shared.is_closed() {
                    match child.try_wait() {
                        Ok(Some(_)) => break,
                        Ok(None) if Instant::now() < deadline => {
                            thread::sleep(Duration::from_millis(15));
                            continue;
                        }
                        _ => {}
                    }
                } else if Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(15));
                    continue;
                }
                #[cfg(unix)]
                terminate_child_process_group_with_eof(
                    &mut child,
                    Duration::from_millis(200),
                    Some(&self.shared.closed),
                );
                #[cfg(not(unix))]
                {
                    // Close Win32 Job Object BEFORE waiting so `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
                    // terminates both `moli.exe` and any grandchildren holding inherited sockets.
                    #[cfg(windows)]
                    {
                        let _ = self._job.take();
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                }
                break;
            }
        }
        if let Some(handle) = self.reader_thread.take() {
            let join_deadline = Instant::now() + Duration::from_millis(500);
            while !self.shared.is_closed() && Instant::now() < join_deadline {
                thread::sleep(Duration::from_millis(10));
            }
            if self.shared.is_closed() {
                let _ = handle.join();
            }
        }
    }
}

pub(crate) fn find_or_create_target(
    cdp: &CdpPipeClient,
    browser_context_id: Option<&str>,
) -> Result<(String, String), String> {
    const TARGET_IO_TIMEOUT: Duration = Duration::from_secs(15);
    let mut existing_target: Option<String> = None;
    if browser_context_id.is_none() {
        if let Ok(resp) = cdp.call("Target.getTargets", json!({}), None, TARGET_IO_TIMEOUT) {
            if let Some(infos) = resp.get("targetInfos").and_then(|v| v.as_array()) {
                for info in infos {
                    if info.get("type").and_then(|v| v.as_str()) == Some("page") {
                        if let Some(tid) = info.get("targetId").and_then(|v| v.as_str()) {
                            existing_target = Some(tid.to_string());
                            break;
                        }
                    }
                }
            }
        }
    }

    let target_id = if let Some(tid) = existing_target {
        tid
    } else {
        let mut create_params = json!({ "url": "about:blank" });
        if let Some(ctx_id) = browser_context_id {
            if let Some(obj) = create_params.as_object_mut() {
                obj.insert(
                    "browserContextId".to_string(),
                    Value::String(ctx_id.to_string()),
                );
            }
        }
        let tgt = cdp.call("Target.createTarget", create_params, None, TARGET_IO_TIMEOUT)?;
        tgt.get("targetId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "CDP Target.createTarget returned no targetId".to_string())?
            .to_string()
    };

    let att = cdp.call(
        "Target.attachToTarget",
        json!({ "targetId": &target_id, "flatten": true }),
        None,
        TARGET_IO_TIMEOUT,
    )?;
    let session_id = att
        .get("sessionId")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "CDP Target.attachToTarget returned no sessionId".to_string())?
        .to_string();

    let _ = cdp.call_pipelined(
        &[
            ("Page.enable", json!({}), Some(&session_id)),
            ("Runtime.enable", json!({}), Some(&session_id)),
        ],
        TARGET_IO_TIMEOUT,
    );
    Ok((target_id, session_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn downloads_resolve_browser_frame_without_recent_url_or_active_tab_fallback() {
        let shared = Arc::new(SharedState::new());
        let emit = |event| dispatch_cdp_message(event, &shared);
        emit(json!({"method":"Page.frameNavigated","sessionId":"A",
                    "params":{"frame":{"id":"top","url":"about:blank"}}}));
        emit(json!({"method":"Page.frameAttached","sessionId":"A","params":{"frameId":"child"}}));
        emit(
            json!({"method":"Page.frameStartedLoading","sessionId":"A","params":{"frameId":"top"}}),
        );
        let download = |frame: &str, guid: &str| {
            emit(json!({"method":"Browser.downloadWillBegin",
                        "params":{"frameId":frame,"guid":guid,"suggestedFilename":guid}}));
            emit(json!({"method":"Browser.downloadProgress",
                        "params":{"guid":guid,"state":"completed","filePath":guid}}));
        };
        download("top", "first");
        download("child", "second");
        download("unknown", "unowned");
        emit(json!({"method":"Page.frameDetached","sessionId":"A","params":{"frameId":"child"}}));
        download("child", "detached");
        assert!(shared
            .take_downloads("B", 0, Duration::ZERO, true, None)
            .is_empty());
        assert!(shared
            .take_downloads("", 0, Duration::ZERO, true, None)
            .is_empty());
        let receipts = shared.take_downloads("A", 0, Duration::ZERO, true, None);
        assert_eq!(
            receipts.iter().map(|e| e.guid.as_str()).collect::<Vec<_>>(),
            ["first", "second"]
        );
        shared.clear_session("A");
        download("top", "closed");
        assert!(shared
            .take_downloads("A", 0, Duration::ZERO, true, None)
            .is_empty());
    }

    #[test]
    fn downloads_merge_page_and_browser_events_and_consume_only_selected_guids() {
        let shared = SharedState::new();
        let begin = |sid: &str, guid: &str| {
            shared.record_download_begin(sid, "", guid.into(), String::new(), guid.into());
        };
        let finish = |guid: &str| {
            shared.record_download_progress(
                "",
                guid.into(),
                "completed".into(),
                7,
                7,
                Some(guid.into()),
            );
        };
        begin("A", "older");
        begin("", "older");
        shared.record_download_progress("A", "older".into(), "completed".into(), 7, 7, None);
        finish("older");
        let fence = shared.current_download_seq();
        assert_eq!(fence, 1);
        begin("B", "other");
        finish("other");
        begin("A", "newer");
        finish("newer");
        let click = shared.take_downloads("A", fence, Duration::ZERO, false, None);
        assert_eq!(click.len(), 1);
        assert_eq!(click[0].guid, "newer");
        let batch = shared.take_downloads("B", 0, Duration::ZERO, true, None);
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].guid, "other");
        finish("other");
        assert!(shared
            .take_downloads("B", 0, Duration::ZERO, true, None)
            .is_empty());
        let wait = shared.take_downloads("A", 0, Duration::ZERO, true, None);
        assert_eq!(wait.len(), 1);
        assert_eq!(wait[0].file_path.as_deref(), Some(Path::new("older")));
        assert!(shared
            .take_downloads("A", 0, Duration::ZERO, true, None)
            .is_empty());
    }

    #[test]
    fn downloads_do_not_let_stale_receipt_claim_an_overwritten_path() {
        let shared = SharedState::new();
        for sid in ["A", "B"] {
            shared.record_download_begin(sid, "", sid.into(), String::new(), "report.csv".into());
            if sid == "B" {
                assert!(shared
                    .take_downloads("A", 0, Duration::ZERO, true, None)
                    .is_empty());
            }
            shared.record_download_progress(
                "",
                sid.into(),
                "completed".into(),
                1,
                1,
                Some("report.csv".into()),
            );
        }
        assert!(shared
            .take_downloads("A", 0, Duration::ZERO, true, None)
            .is_empty());
        assert_eq!(shared.take_downloads("B", 0, Duration::ZERO, true, None).len(), 1);
        assert!(shared
            .take_downloads("A", 0, Duration::ZERO, true, None)
            .is_empty());
    }

    #[test]
    fn completed_guid_does_not_wait_for_another_tabs_same_named_download() {
        let shared = SharedState::new();
        for sid in ["a", "b"] {
            shared.record_download_begin(sid, "", sid.into(), String::new(), "export.csv".into());
        }
        shared.record_download_progress("", "b".into(), "completed".into(), 3, 3, Some("b".into()));
        let fast = shared.take_downloads("b", 0, Duration::ZERO, true, None);
        assert_eq!(fast.len(), 1);
        assert_eq!(fast[0].guid, "b");
        shared.record_download_progress("", "a".into(), "completed".into(), 3, 3, Some("a".into()));
        assert_eq!(shared.take_downloads("a", 0, Duration::ZERO, true, None).len(), 1);
        assert!(shared.take_downloads("b", 0, Duration::ZERO, true, None).is_empty());
    }

    #[test]
    fn downloads_without_file_path_only_fall_back_for_owner() {
        let shared = SharedState::new();
        shared.record_download_begin("A", "", "g".into(), String::new(), "export.txt".into());
        shared.record_download_progress("", "g".into(), "completed".into(), 1, 1, None);
        assert!(shared
            .take_downloads("B", 0, Duration::ZERO, false, None)
            .is_empty());
        let events = shared.take_downloads("A", 0, Duration::ZERO, true, None);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].suggested_filename, "export.txt");
    }

    #[test]
    fn webmcp_cdp_events_track_lifecycle_trim_removal_nav_and_early_responses() {
        let shared = Arc::new(SharedState::new());
        let sid = "SID-1";
        let other_sid = "SID-2";

        dispatch_cdp_message(
            json!({
                "sessionId": sid,
                "method": "WebMCP.toolsAdded",
                "params": {
                    "tools": [
                        { "name": " main_tool ", "frameId": " F-MAIN ", "description": "Main" },
                        { "name": "child_tool", "frameId": "F-CHILD", "description": "Child" },
                        { "name": "temp_tool", "frameId": "F-MAIN", "description": "Temp" }
                    ]
                }
            }),
            &shared,
        );
        dispatch_cdp_message(
            json!({
                "sessionId": other_sid,
                "method": "WebMCP.toolsAdded",
                "params": {
                    "tools": [{ "name": "other_tool", "frameId": "F-OTHER" }]
                }
            }),
            &shared,
        );
        assert_eq!(
            shared
                .wait_for_webmcp_tools(sid, None, Duration::ZERO)
                .len(),
            3
        );
        assert_eq!(
            shared
                .wait_for_webmcp_tools(other_sid, None, Duration::ZERO)
                .len(),
            1
        );

        // WebMCP.toolsRemoved normalizes whitespace just like toolsAdded.
        dispatch_cdp_message(
            json!({
                "sessionId": sid,
                "method": "WebMCP.toolsRemoved",
                "params": {
                    "tools": [{ "name": " temp_tool ", "frameId": " F-MAIN " }]
                }
            }),
            &shared,
        );
        assert_eq!(
            shared
                .wait_for_webmcp_tools(sid, None, Duration::ZERO)
                .len(),
            2
        );

        // Child-frame navigation clears only child-frame tools and does NOT bump top-level nav_gen.
        let nav_gen0 = shared.current_webmcp_nav_gen(sid);
        dispatch_cdp_message(
            json!({
                "sessionId": sid,
                "method": "Page.frameNavigated",
                "params": { "frame": { "id": "F-CHILD", "parentId": "F-MAIN", "url": "https://example.com/sub" } }
            }),
            &shared,
        );
        assert_eq!(shared.current_webmcp_nav_gen(sid), nav_gen0);
        let after_child_nav = shared.wait_for_webmcp_tools(sid, None, Duration::ZERO);
        assert_eq!(after_child_nav.len(), 1);
        assert_eq!(after_child_nav[0].name, "main_tool");

        // Early WebMCP.toolResponded arriving before wait is still delivered cleanly.
        dispatch_cdp_message(
            json!({
                "sessionId": sid,
                "method": "WebMCP.toolResponded",
                "params": { "invocationId": "inv-1", "status": "Completed", "output": { "ok": true } }
            }),
            &shared,
        );
        match shared.wait_for_webmcp_response(sid, "inv-1", nav_gen0, Duration::from_millis(50)) {
            WebMcpResponseWait::Responded(resp) => assert_eq!(resp["output"]["ok"], true),
            other => panic!("expected Responded, got {:?}", other),
        }

        // Top-level navigation clears stale tools & responses AND bumps nav_gen to abort pending waits.
        dispatch_cdp_message(
            json!({
                "sessionId": sid,
                "method": "WebMCP.toolResponded",
                "params": { "invocationId": "stale-inv", "status": "Completed", "output": {} }
            }),
            &shared,
        );
        dispatch_cdp_message(
            json!({
                "sessionId": sid,
                "method": "Page.frameNavigated",
                "params": { "frame": { "id": "F-MAIN", "url": "https://example.com/next" } }
            }),
            &shared,
        );
        assert!(shared
            .wait_for_webmcp_tools(sid, None, Duration::ZERO)
            .is_empty());
        assert!(shared.take_webmcp_response(sid, "stale-inv").is_none());
        assert_eq!(
            shared.wait_for_webmcp_response(sid, "pending", nav_gen0, Duration::from_millis(50)),
            WebMcpResponseWait::Navigated
        );
        // Other session stays isolated.
        assert_eq!(
            shared
                .wait_for_webmcp_tools(other_sid, None, Duration::ZERO)
                .len(),
            1
        );
        shared.clear_session(other_sid);
        assert!(shared
            .wait_for_webmcp_tools(other_sid, None, Duration::ZERO)
            .is_empty());
    }

    #[test]
    fn webmcp_waiters_handle_invoked_timeout_closed_eviction_and_async_tool_arrival() {
        let shared = Arc::new(SharedState::new());
        let sid = "SID-WAIT";
        let gen0 = shared.current_webmcp_nav_gen(sid);

        // Blocking wait_for_webmcp_tools wakes up when another thread delivers toolsAdded.
        let s_bg = Arc::clone(&shared);
        let producer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            dispatch_cdp_message(
                json!({
                    "sessionId": sid,
                    "method": "WebMCP.toolsAdded",
                    "params": { "tools": [{ "name": "late_tool", "frameId": "F1" }] }
                }),
                &s_bg,
            );
        });
        let found = shared.wait_for_webmcp_tools(sid, None, Duration::from_millis(500));
        producer.join().expect("producer join");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "late_tool");

        // Invoked vs TimedOut vs Responded states.
        assert_eq!(
            shared.wait_for_webmcp_invoked_or_responded(
                sid,
                "inv-x",
                gen0,
                Duration::from_millis(15)
            ),
            WebMcpInvokeWait::TimedOut
        );
        dispatch_cdp_message(
            json!({
                "sessionId": sid,
                "method": "WebMCP.toolInvoked",
                "params": { "invocationId": "inv-x" }
            }),
            &shared,
        );
        assert_eq!(
            shared.wait_for_webmcp_invoked_or_responded(
                sid,
                "inv-x",
                gen0,
                Duration::from_millis(50)
            ),
            WebMcpInvokeWait::Invoked
        );
        assert_eq!(
            shared.wait_for_webmcp_response(sid, "inv-x", gen0, Duration::from_millis(15)),
            WebMcpResponseWait::TimedOut
        );

        // FIFO eviction caps responses at MAX_WEBMCP_RESPONSES_PER_SESSION.
        for i in 0..(MAX_WEBMCP_RESPONSES_PER_SESSION + 5) {
            dispatch_cdp_message(
                json!({
                    "sessionId": sid,
                    "method": "WebMCP.toolResponded",
                    "params": { "invocationId": format!("evict-{}", i), "status": "Completed" }
                }),
                &shared,
            );
        }
        assert!(shared.take_webmcp_response(sid, "evict-0").is_none());
        assert!(shared
            .take_webmcp_response(
                sid,
                &format!("evict-{}", MAX_WEBMCP_RESPONSES_PER_SESSION + 4)
            )
            .is_some());

        // mark_closed wakes blocked waiters immediately without waiting for timeout.
        let s_close = Arc::clone(&shared);
        let closer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            s_close.mark_closed();
        });
        let t0 = Instant::now();
        let res = shared.wait_for_webmcp_response(sid, "never", gen0, Duration::from_secs(5));
        closer.join().expect("closer join");
        assert_eq!(res, WebMcpResponseWait::Closed);
        assert!(t0.elapsed() < Duration::from_secs(1));
        assert_eq!(
            shared.wait_for_webmcp_invoked_or_responded(sid, "never", gen0, Duration::from_secs(1)),
            WebMcpInvokeWait::Closed
        );
    }

    #[cfg(unix)]
    #[test]
    fn terminate_child_process_group_reaps_leader_and_grandchild() {
        use std::io::BufRead;

        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("sleep 30 & echo $!; trap '' TERM; sleep 30")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().expect("spawn shell test group");
        let stdout = child.stdout.take().expect("stdout pipe");
        let mut line = String::new();
        std::io::BufReader::new(stdout)
            .read_line(&mut line)
            .expect("read grandchild pid");
        let grandchild_pid: libc::pid_t = line.trim().parse().expect("valid grandchild pid");
        assert!(grandchild_pid > 0);
        // Verify grandchild is alive before teardown.
        assert_eq!(unsafe { libc::kill(grandchild_pid, 0) }, 0);

        terminate_child_process_group(&mut child, Duration::from_millis(80));

        // Give the kernel a brief window to reap the killed grandchild.
        let wait_dead = Instant::now() + Duration::from_millis(500);
        let mut grandchild_alive = true;
        while Instant::now() < wait_dead {
            if unsafe { libc::kill(grandchild_pid, 0) } != 0 {
                grandchild_alive = false;
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        assert!(
            !grandchild_alive,
            "grandchild process {grandchild_pid} leaked after process-group teardown"
        );
    }

    #[test]
    fn bounds_console_line_length_and_webmcp_tool_count() {
        let shared = Arc::new(SharedState::new());
        let huge_line = "x".repeat(12_000);
        shared.push_console("SID-B", huge_line);
        let logs = shared.get_console("SID-B");
        assert_eq!(logs.len(), 1);
        assert!(logs[0].contains("[truncated at 4096 chars"));

        let many: Vec<WebMcpTool> = (0..200)
            .filter_map(|i| {
                WebMcpTool::from_cdp_value(&json!({
                    "name": format!("tool_{}", i),
                    "frameId": "F1",
                    "description": "d"
                }))
            })
            .collect();
        shared.webmcp_add_tools("SID-B", many);
        let stored = shared.wait_for_webmcp_tools("SID-B", None, Duration::ZERO);
        assert_eq!(stored.len(), MAX_WEBMCP_TOOLS_PER_SESSION);
    }

    #[cfg(unix)]
    #[test]
    fn reader_loop_handles_split_chunks_and_recovers_after_oversized_frame() {
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: `pipe()` succeeded and returned two owned, distinct file descriptors.
        let reader = unsafe { File::from_raw_fd(fds[0]) };
        let mut writer = unsafe { File::from_raw_fd(fds[1]) };

        let shared = Arc::new(SharedState::new());
        let shared_bg = Arc::clone(&shared);
        let handle = thread::spawn(move || reader_loop(reader, shared_bg));

        // 1. Split a valid CDP console event across two writes.
        let msg1 = br#"{"method":"Runtime.consoleAPICalled","sessionId":"S1","params":{"type":"log","args":[{"value":"split_ok"}]}}"#;
        writer.write_all(&msg1[..20]).expect("write part 1");
        writer.flush().expect("flush part 1");
        thread::sleep(Duration::from_millis(10));
        writer.write_all(&msg1[20..]).expect("write part 2");
        writer.write_all(&[0]).expect("write nul 1");

        // 2. Write a frame larger than MAX_CDP_FRAME_BYTES (64 MiB + 1 KiB) followed by NUL,
        //    then a valid second message; reader_loop must drop the giant frame and dispatch msg2.
        let zeros = vec![b'a'; 1024 * 1024];
        for _ in 0..65 {
            writer.write_all(&zeros).expect("write oversized chunk");
        }
        writer.write_all(&[0]).expect("terminate oversized");

        let msg2 = br#"{"method":"Runtime.consoleAPICalled","sessionId":"S1","params":{"type":"log","args":[{"value":"after_giant_ok"}]}}"#;
        writer.write_all(msg2).expect("write msg2");
        writer.write_all(&[0]).expect("write nul 2");
        drop(writer);

        handle.join().expect("reader thread join");
        let logs = shared.get_console("S1");
        assert_eq!(logs, vec!["[log] split_ok", "[log] after_giant_ok"]);
    }

    #[cfg(unix)]
    #[test]
    fn reset_frame_buf_reuses_multi_mb_capacity_up_to_cap_and_shrinks_above() {
        let mut buf = Vec::with_capacity(2 * 1024 * 1024);
        buf.extend_from_slice(b"hello");
        reset_frame_buf(&mut buf);
        assert!(buf.is_empty());
        assert!(
            buf.capacity() >= 2 * 1024 * 1024,
            "2 MiB buffer should be retained without shrinking"
        );

        let mut giant = Vec::with_capacity(8 * 1024 * 1024);
        giant.extend_from_slice(b"world");
        reset_frame_buf(&mut giant);
        assert!(giant.is_empty());
        assert!(
            giant.capacity() <= FRAME_BUF_SHRINK_CAP + 4096,
            "oversized buffer capacity {} should shrink down near 4 MiB cap",
            giant.capacity()
        );

        // Pipe multi-frame >1 MiB flow verification
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: `pipe()` returned two owned file descriptors.
        let reader = unsafe { File::from_raw_fd(fds[0]) };
        let mut writer = unsafe { File::from_raw_fd(fds[1]) };
        let shared = Arc::new(SharedState::new());
        let shared_bg = Arc::clone(&shared);
        let handle = thread::spawn(move || reader_loop(reader, shared_bg));

        let big_pad = "x".repeat(1_200_000);
        for tag in ["big_1", "big_2"] {
            let payload = serde_json::to_vec(&json!({
                "method": "Runtime.consoleAPICalled",
                "sessionId": "BIG",
                "params": { "type": "log", "args": [{ "value": format!("{tag}:{big_pad}") }] }
            }))
            .expect("encode big frame");
            writer.write_all(&payload).expect("write big");
            writer.write_all(&[0]).expect("write nul");
        }
        drop(writer);
        handle.join().expect("join big reader");
        let big_logs = shared.get_console("BIG");
        assert_eq!(big_logs.len(), 2);
        assert!(big_logs[0].starts_with("[log] big_1:"));
        assert!(big_logs[1].starts_with("[log] big_2:"));
    }

    #[test]
    fn network_events_record_redacted_entries_and_clear_with_session() {
        let shared = Arc::new(SharedState::new());
        dispatch_cdp_message(
            json!({
                "method": "Network.requestWillBeSent",
                "sessionId": "NET1",
                "params": {
                    "requestId": "req-1",
                    "type": "Fetch",
                    "request": {
                        "method": "post",
                        "url": "https://user:pw@api.example.com/v1/feed?api_key=sec123&page=1",
                        "headers": {
                            "Authorization": "Bearer super_secret_token",
                            "Accept": "application/json"
                        }
                    }
                }
            }),
            &shared,
        );
        dispatch_cdp_message(
            json!({
                "method": "Network.responseReceived",
                "sessionId": "NET1",
                "params": {
                    "requestId": "req-1",
                    "type": "Fetch",
                    "response": {
                        "url": "https://api.example.com/v1/feed?api_key=sec123&page=1",
                        "status": 200,
                        "mimeType": "text/html",
                        "headers": {
                            "Set-Cookie": "sid=topsecret; HttpOnly",
                            "Content-Type": "text/html; charset=utf-8",
                            "X-RateLimit-Remaining": "9"
                        }
                    }
                }
            }),
            &shared,
        );
        dispatch_cdp_message(
            json!({
                "method": "Network.loadingFinished",
                "sessionId": "NET1",
                "params": {
                    "requestId": "req-1",
                    "encodedDataLength": 4096.0
                }
            }),
            &shared,
        );
        dispatch_cdp_message(
            json!({
                "method": "Network.requestWillBeSent",
                "sessionId": "NET1",
                "params": {
                    "requestId": "req-2",
                    "type": "XHR",
                    "request": {
                        "method": "GET",
                        "url": "https://api.example.com/v1/fail",
                        "headers": {}
                    }
                }
            }),
            &shared,
        );
        dispatch_cdp_message(
            json!({
                "method": "Network.loadingFailed",
                "sessionId": "NET1",
                "params": {
                    "requestId": "req-2",
                    "errorText": "net::ERR_ABORTED Bearer leaking_token_xyz"
                }
            }),
            &shared,
        );

        let entries = shared.get_network_entries("NET1");
        assert_eq!(entries.len(), 2);
        let first = &entries[0];
        assert_eq!(first.handle(), "r1");
        assert_eq!(first.method, "POST");
        assert_eq!(first.status, Some(200));
        assert_eq!(first.encoded_data_length, Some(4096));
        assert!(first.request_had_auth);
        assert!(first.url.contains("api_key=[REDACTED]"));
        assert!(!first.url.contains("sec123"));
        assert!(!first.url.contains("user:pw"));
        assert!(first.login_wall_hint().is_some());
        assert!(first
            .safe_response_headers
            .iter()
            .all(|(k, v)| k != "set-cookie" && !v.contains("topsecret")));
        assert!(first
            .safe_response_headers
            .iter()
            .any(|(k, v)| k == "x-ratelimit-remaining" && v == "9"));

        let second = &entries[1];
        assert!(second.failed);
        let err = second.error_text.as_deref().unwrap_or("");
        assert!(err.contains("Bearer [REDACTED]"));
        assert!(!err.contains("leaking_token_xyz"));

        assert_eq!(shared.clear_network_entries("NET1"), 2);
        assert!(shared.get_network_entries("NET1").is_empty());

        shared.clear_session("NET1");
        assert!(shared.get_network_entries("NET1").is_empty());

        // Redirect reuse of same requestId + ExtraInfo auth flag + out-of-order response + ring cap
        dispatch_cdp_message(
            json!({
                "method": "Network.requestWillBeSent",
                "sessionId": "NET2",
                "params": {
                    "requestId": "redir-1",
                    "type": "Document",
                    "request": { "method": "GET", "url": "https://example.com/start", "headers": {} }
                }
            }),
            &shared,
        );
        dispatch_cdp_message(
            json!({
                "method": "Network.requestWillBeSentExtraInfo",
                "sessionId": "NET2",
                "params": {
                    "requestId": "redir-1",
                    "headers": { "Cookie": "sid=never_echo" }
                }
            }),
            &shared,
        );
        dispatch_cdp_message(
            json!({
                "method": "Network.requestWillBeSent",
                "sessionId": "NET2",
                "params": {
                    "requestId": "redir-1",
                    "type": "Document",
                    "request": { "method": "GET", "url": "https://example.com/final?token=hide", "headers": {} }
                }
            }),
            &shared,
        );
        dispatch_cdp_message(
            json!({
                "method": "Network.responseReceived",
                "sessionId": "NET2",
                "params": {
                    "requestId": "out-of-order",
                    "type": "XHR",
                    "response": { "url": "https://api.example.com/late", "status": 401, "mimeType": "application/json", "headers": {} }
                }
            }),
            &shared,
        );
        let net2 = shared.get_network_entries("NET2");
        assert_eq!(net2.len(), 2);
        assert!(net2[0].request_had_auth);
        assert_eq!(net2[0].url, "https://example.com/final?token=[REDACTED]");
        assert_eq!(net2[1].status, Some(401));
        assert!(net2[1].login_wall_hint().is_some());

        // Ring buffer stays strictly <= MAX_NETWORK_ENTRIES_PER_SESSION
        for idx in 0..(MAX_NETWORK_ENTRIES_PER_SESSION + 25) {
            dispatch_cdp_message(
                json!({
                    "method": "Network.requestWillBeSent",
                    "sessionId": "NET_RING",
                    "params": {
                        "requestId": format!("ring-{}", idx),
                        "type": "Fetch",
                        "request": { "method": "GET", "url": format!("https://example.com/{}", idx), "headers": {} }
                    }
                }),
                &shared,
            );
        }
        let ringed = shared.get_network_entries("NET_RING");
        assert_eq!(ringed.len(), MAX_NETWORK_ENTRIES_PER_SESSION);
        assert_eq!(
            ringed.first().map(|e| e.request_id.as_ref()),
            Some("ring-25")
        );

        // Out-of-order ExtraInfo arriving BEFORE and AFTER requestWillBeSent on a brand-new session
        dispatch_cdp_message(
            json!({
                "method": "Network.requestWillBeSentExtraInfo",
                "sessionId": "NET_EARLY_AUTH",
                "params": {
                    "requestId": "early-1",
                    "headers": {
                        "Cookie": "sid=never_echo_early",
                        "X-CSRF-Token": "csrf_never_echo"
                    }
                }
            }),
            &shared,
        );
        dispatch_cdp_message(
            json!({
                "method": "Network.requestWillBeSent",
                "sessionId": "NET_EARLY_AUTH",
                "params": {
                    "requestId": "early-1",
                    "type": "XHR",
                    "request": {
                        "method": "GET",
                        "url": "https://api.example.com/me",
                        "headers": {
                            "Accept": "application/json",
                            "X-Requested-With": "XMLHttpRequest"
                        }
                    }
                }
            }),
            &shared,
        );
        dispatch_cdp_message(
            json!({
                "method": "Network.requestWillBeSentExtraInfo",
                "sessionId": "NET_EARLY_AUTH",
                "params": {
                    "requestId": "early-1",
                    "headers": {
                        "Authorization": "Bearer super_secret_late_jwt"
                    }
                }
            }),
            &shared,
        );
        let early = shared.get_network_entries("NET_EARLY_AUTH");
        assert_eq!(early.len(), 1);
        assert!(early[0].request_had_auth);
        assert_eq!(early[0].request_auth_scheme.as_deref(), Some("Bearer"));
        assert_eq!(
            early[0].request_auth_header_names,
            vec![
                "authorization".to_string(),
                "cookie".to_string(),
                "x-csrf-token".to_string(),
            ]
        );
        assert_eq!(
            early[0].request_custom_header_names,
            vec!["x-requested-with".to_string()]
        );
        let early_dbg = format!("{:?}", early[0]);
        assert!(!early_dbg.contains("never_echo_early"));
        assert!(!early_dbg.contains("csrf_never_echo"));
        assert!(!early_dbg.contains("super_secret_late_jwt"));

        // Incremental sequence queries return only entries newer than after_seq and stay monotonic across clear.
        assert_eq!(shared.last_network_seq("MISSING_SESSION"), 0);
        let baseline_seq = shared.last_network_seq("NET_EARLY_AUTH");
        assert_eq!(baseline_seq, 1);
        assert!(shared
            .get_network_entries_since("NET_EARLY_AUTH", baseline_seq)
            .is_empty());

        dispatch_cdp_message(
            json!({
                "method": "Network.requestWillBeSent",
                "sessionId": "NET_EARLY_AUTH",
                "params": {
                    "requestId": "early-2",
                    "type": "XHR",
                    "request": { "method": "POST", "url": "https://api.example.com/save", "headers": {} }
                }
            }),
            &shared,
        );
        let since_first = shared.get_network_entries_since("NET_EARLY_AUTH", baseline_seq);
        assert_eq!(since_first.len(), 1);
        assert_eq!(since_first[0].request_id.as_ref(), "early-2");
        assert!(shared.last_network_seq("NET_EARLY_AUTH") > baseline_seq);

        let cleared_cnt = shared.clear_network_entries("NET_EARLY_AUTH");
        assert_eq!(cleared_cnt, 2);
        let seq_after_clear = shared.last_network_seq("NET_EARLY_AUTH");
        assert_eq!(seq_after_clear, 2);
        dispatch_cdp_message(
            json!({
                "method": "Network.requestWillBeSent",
                "sessionId": "NET_EARLY_AUTH",
                "params": {
                    "requestId": "after-clear-3",
                    "type": "XHR",
                    "request": { "method": "GET", "url": "https://api.example.com/status", "headers": {} }
                }
            }),
            &shared,
        );
        let since_clear = shared.get_network_entries_since("NET_EARLY_AUTH", seq_after_clear);
        assert_eq!(since_clear.len(), 1);
        assert_eq!(since_clear[0].seq, 3);
    }

    #[test]
    fn ws_transport_round_trips_and_compares_latency_against_real_moli_if_installed() {
        let mut candidates = Vec::new();
        if let Ok(p) = std::env::var("SESSFORK_MOLI_PATH") {
            candidates.push(std::path::PathBuf::from(p));
        }
        let bin = if cfg!(windows) { "moli.exe" } else { "moli" };
        candidates.push(
            crate::primitives::default_home_dir()
                .join(".local")
                .join("bin")
                .join(bin),
        );
        #[cfg(target_os = "macos")]
        if let Ok(u) = std::env::var("USER") {
            candidates.push(Path::new("/Users").join(u).join(".local/bin/moli"));
        }
        let Some(moli_bin) = candidates.into_iter().find(|p| p.is_file()) else {
            return;
        };

        let t_ws_spawn = Instant::now();
        let ws_client = CdpPipeClient::spawn_moli_ws(&moli_bin, false).expect("spawn_moli_ws");
        let ws_spawn_ms = t_ws_spawn.elapsed().as_secs_f64() * 1000.0;

        let t_ws_calls = Instant::now();
        for _ in 0..50 {
            let v = ws_client
                .call(
                    "Browser.getVersion",
                    json!({}),
                    None,
                    Duration::from_secs(5),
                )
                .expect("ws getVersion");
            assert!(v.get("protocolVersion").is_some());
        }
        let ws_50_ms = t_ws_calls.elapsed().as_secs_f64() * 1000.0;
        drop(ws_client);

        #[cfg(unix)]
        {
            let t_pipe_spawn = Instant::now();
            let pipe_client = CdpPipeClient::spawn_moli(&moli_bin, false).expect("spawn_moli");
            let pipe_spawn_ms = t_pipe_spawn.elapsed().as_secs_f64() * 1000.0;

            let t_pipe_calls = Instant::now();
            for _ in 0..50 {
                let v = pipe_client
                    .call(
                        "Browser.getVersion",
                        json!({}),
                        None,
                        Duration::from_secs(5),
                    )
                    .expect("pipe getVersion");
                assert!(v.get("protocolVersion").is_some());
            }
            let pipe_50_ms = t_pipe_calls.elapsed().as_secs_f64() * 1000.0;
            drop(pipe_client);

            eprintln!(
                "[LIVE MOLI BENCH] pipe: spawn={pipe_spawn_ms:.1}ms, 50_calls={pipe_50_ms:.2}ms ({:.3}ms/call) | ws(win): spawn={ws_spawn_ms:.1}ms, 50_calls={ws_50_ms:.2}ms ({:.3}ms/call)",
                pipe_50_ms / 50.0,
                ws_50_ms / 50.0
            );
        }
        #[cfg(not(unix))]
        {
            eprintln!(
                "[LIVE MOLI BENCH] ws(win): spawn={ws_spawn_ms:.1}ms, 50_calls={ws_50_ms:.2}ms ({:.3}ms/call)",
                ws_50_ms / 50.0
            );
        }
    }

    #[test]
    fn tracks_isolated_world_cache_invalidation_nav_probe_and_inflight_network() {
        let shared = Arc::new(SharedState::new());
        let sid = "S_CACHE";

        shared.set_isolated_world(sid, "F_TOP", "__sessfork_ls_isolated", 41);
        shared.set_isolated_world(sid, "F_SUB", "__sessfork_ls_isolated", 42);
        assert_eq!(
            shared.get_isolated_world(sid, "F_TOP", "__sessfork_ls_isolated"),
            Some(41)
        );

        // Child-frame navigation invalidates only F_SUB, keeping F_TOP intact.
        dispatch_cdp_message(
            json!({
                "sessionId": sid,
                "method": "Page.frameNavigated",
                "params": { "frame": { "id": "F_SUB", "parentId": "F_TOP", "url": "https://sub.example/" } }
            }),
            &shared,
        );
        assert_eq!(
            shared.get_isolated_world(sid, "F_SUB", "__sessfork_ls_isolated"),
            None
        );
        assert_eq!(
            shared.get_isolated_world(sid, "F_TOP", "__sessfork_ls_isolated"),
            Some(41)
        );

        // Runtime.executionContextDestroyed removes matching context ID cleanly.
        shared.set_isolated_world(sid, "F_SUB", "__sessfork_ls_isolated", 43);
        dispatch_cdp_message(
            json!({
                "sessionId": sid,
                "method": "Runtime.executionContextDestroyed",
                "params": { "executionContextId": 43 }
            }),
            &shared,
        );
        assert_eq!(
            shared.get_isolated_world(sid, "F_SUB", "__sessfork_ls_isolated"),
            None
        );

        // Top-level frameNavigated caches authoritative top frame URL and clears all worlds.
        let load0 = shared.current_load_seq(sid);
        let nav0 = shared.current_nav_start_seq(sid);
        dispatch_cdp_message(
            json!({
                "sessionId": sid,
                "method": "Page.frameNavigated",
                "params": { "frame": { "id": "F_TOP", "url": "https://app.example/home" } }
            }),
            &shared,
        );
        assert_eq!(
            shared.get_isolated_world(sid, "F_TOP", "__sessfork_ls_isolated"),
            None
        );
        assert_eq!(
            shared.get_top_frame(sid),
            Some(("F_TOP".to_string(), "https://app.example/home".to_string()))
        );
        assert_eq!(
            shared.wait_for_nav_or_load(sid, load0, nav0, Duration::from_millis(10)),
            NavProbeOutcome::NavStarted
        );

        // Same-document SPA pushState updates top frame URL and bumps mutation_seq without clearing world!
        shared.set_isolated_world(sid, "F_TOP", "__sessfork_ls_isolated", 55);
        let mut0 = shared.current_mutation_seq(sid);
        dispatch_cdp_message(
            json!({
                "sessionId": sid,
                "method": "Page.navigatedWithinDocument",
                "params": { "frameId": "F_TOP", "url": "https://app.example/orders" }
            }),
            &shared,
        );
        assert_eq!(
            shared.get_top_frame(sid),
            Some((
                "F_TOP".to_string(),
                "https://app.example/orders".to_string()
            ))
        );
        assert_eq!(
            shared.get_isolated_world(sid, "F_TOP", "__sessfork_ls_isolated"),
            Some(55)
        );
        assert!(shared.wait_for_mutation_advance(sid, mut0, Duration::ZERO));

        // Inflight Fetch tracking wakes mutation waiter upon Network.loadingFinished.
        assert!(!shared.has_inflight_network(sid));
        dispatch_cdp_message(
            json!({
                "sessionId": sid,
                "method": "Network.requestWillBeSent",
                "params": {
                    "requestId": "xhr-1",
                    "type": "Fetch",
                    "request": { "method": "GET", "url": "https://app.example/api/orders", "headers": {} }
                }
            }),
            &shared,
        );
        assert!(shared.has_inflight_network(sid));
        let mut1 = shared.current_mutation_seq(sid);
        dispatch_cdp_message(
            json!({
                "sessionId": sid,
                "method": "Network.loadingFinished",
                "params": { "requestId": "xhr-1", "encodedDataLength": 128.0 }
            }),
            &shared,
        );
        assert!(!shared.has_inflight_network(sid));
        assert!(shared.wait_for_mutation_advance(sid, mut1, Duration::ZERO));
    }

    #[cfg(unix)]
    #[test]
    fn closed_command_channel_is_not_a_navigation_timeout() {
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;

        for batched in [false, true] {
            let (client, mut peer) = UnixStream::pair().unwrap();
            let cdp = CdpPipeClient::from_pipe_files_for_test(
                File::from(OwnedFd::from(client.try_clone().unwrap())),
                File::from(OwnedFd::from(client)),
            );
            let timeout = Duration::from_secs(2);
            let server = thread::spawn(move || {
                let mut bytes = [0; 1024];
                assert!(peer.read(&mut bytes).unwrap() > 0);
            });
            let error = if batched {
                let calls = [
                    ("Page.enable", json!({}), None),
                    ("DOM.enable", json!({}), None),
                ];
                cdp.call_pipelined(&calls, timeout).unwrap_err()
            } else {
                cdp.call("Page.navigate", json!({}), None, timeout)
                    .unwrap_err()
            };
            server.join().unwrap();
            assert_eq!(error, "CDP transport is closed");
            assert!(cdp.shared.pending.lock().unwrap().is_empty());
        }
    }

    #[cfg(unix)]
    #[test]
    fn closed_transport_surfaces_stderr_tail_and_preserves_prefix() {
        let mut c2s = [0 as libc::c_int; 2];
        let mut s2c = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(c2s.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc::pipe(s2c.as_mut_ptr()) }, 0);

        // The request fits in the pipe. EOF may be observed before any write,
        // so keep the read end open without ever blocking on a peer read.
        let _peer = unsafe { File::from_raw_fd(c2s[0]) };
        let cli_write = unsafe { File::from_raw_fd(c2s[1]) };
        let cli_read = unsafe { File::from_raw_fd(s2c[0]) };
        drop(unsafe { File::from_raw_fd(s2c[1]) });

        let mut cdp = CdpPipeClient::from_pipe_files_for_test(cli_read, cli_write);
        let tail = Arc::new(StderrTailBuffer::new());
        tail.push_raw_line("\x1b[31mERROR\x1b[0m upload frame too large\n");
        cdp.stderr_tail = Some(tail);

        let err = cdp
            .call("DOM.setFileInputFiles", json!({}), None, Duration::from_secs(2))
            .expect_err("closed pipe must error");
        assert!(
            err.starts_with("CDP pipe is closed") || err.starts_with("CDP transport is closed"),
            "unexpected prefix: {err}"
        );
        assert!(
            err.contains("stderr: ERROR upload frame too large"),
            "expected stderr tail in diagnostic error: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn call_pipelined_batches_commands_and_collects_out_of_order_results() {
        let mut c2s = [0 as libc::c_int; 2];
        let mut s2c = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(c2s.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc::pipe(s2c.as_mut_ptr()) }, 0);

        // SAFETY: Both `pipe()` calls succeeded and returned distinct owned descriptors.
        let srv_read = unsafe { File::from_raw_fd(c2s[0]) };
        let cli_write = unsafe { File::from_raw_fd(c2s[1]) };
        let cli_read = unsafe { File::from_raw_fd(s2c[0]) };
        let mut srv_write = unsafe { File::from_raw_fd(s2c[1]) };

        let srv = thread::spawn(move || {
            let mut r = srv_read;
            let mut all = Vec::new();
            let mut buf = [0u8; 4096];
            while all.iter().filter(|&&b| b == 0).count() < 3 {
                let n = r.read(&mut buf).expect("srv read");
                if n == 0 {
                    break;
                }
                all.extend_from_slice(&buf[..n]);
            }
            let msgs: Vec<Value> = all
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| serde_json::from_slice(s).expect("json"))
                .collect();
            assert_eq!(msgs.len(), 3);
            // Reply out of order (3, 1, 2) with 1 intentional CDP error on #2!
            let id1 = msgs[0]["id"].as_u64().expect("id1");
            let id2 = msgs[1]["id"].as_u64().expect("id2");
            let id3 = msgs[2]["id"].as_u64().expect("id3");
            for resp in [
                json!({ "id": id3, "result": { "identifier": "scr-1" } }),
                json!({ "id": id1, "result": {} }),
                json!({ "id": id2, "error": { "message": "WebMCP not supported" } }),
            ] {
                let bytes = serde_json::to_vec(&resp).expect("enc");
                srv_write.write_all(&bytes).expect("write");
                srv_write.write_all(&[0]).expect("nul");
            }
            srv_write.flush().expect("flush");
        });

        let client = CdpPipeClient::from_pipe_files_for_test(cli_read, cli_write);
        let results = client
            .call_pipelined(
                &[
                    ("Page.enable", json!({}), Some("S1")),
                    ("WebMCP.enable", json!({}), Some("S1")),
                    (
                        "Page.addScriptToEvaluateOnNewDocument",
                        json!({ "source": "1" }),
                        Some("S1"),
                    ),
                ],
                Duration::from_secs(2),
            )
            .expect("pipelined batch");
        assert_eq!(results.len(), 3);
        assert!(results[0].is_ok());
        assert!(results[1]
            .as_ref()
            .err()
            .is_some_and(|e| e.contains("WebMCP not supported")));
        assert_eq!(
            results[2].as_ref().expect("r3")["identifier"].as_str(),
            Some("scr-1")
        );
        drop(client);
        srv.join().expect("srv join");
    }

    #[test]
    fn ax_delta_queue_tracks_incremental_patches_overflow_and_navigation_invalidation() {
        let shared = Arc::new(SharedState::new());
        let sid = "S_AX";
        shared.mark_ax_events_supported(sid, true);
        assert!(shared.ax_events_supported(sid));
        assert!(matches!(
            shared.drain_ax_deltas(sid, 0),
            AxDeltaDrain::NeedsFullReload { .. }
        ));

        let base_seq = shared.begin_ax_full_tree_sync(sid);
        assert_eq!(
            shared.drain_ax_deltas(sid, base_seq),
            AxDeltaDrain::UpToDate(base_seq)
        );

        let mut0 = shared.current_mutation_seq(sid);
        dispatch_cdp_message(
            json!({
                "sessionId": sid,
                "method": "Accessibility.nodesUpdated",
                "params": {
                    "nodes": [
                        { "nodeId": "10", "role": { "value": "button" }, "name": { "value": "Save" } }
                    ]
                }
            }),
            &shared,
        );
        assert!(shared.wait_for_mutation_advance(sid, mut0, Duration::ZERO));

        let next_seq = match shared.drain_ax_deltas(sid, base_seq) {
            AxDeltaDrain::Deltas { patches, seq } => {
                assert_eq!(patches.len(), 1);
                assert_eq!(patches[0].len(), 1);
                seq
            }
            other => panic!("expected Deltas, got {:?}", other),
        };
        assert_eq!(
            shared.drain_ax_deltas(sid, next_seq),
            AxDeltaDrain::UpToDate(next_seq)
        );

        // Overflowing MAX_AX_DELTA_QUEUE_NODES degrades cleanly to NeedsFullReload.
        let huge: Vec<Value> = (0..=MAX_AX_DELTA_QUEUE_NODES)
            .map(|i| json!({ "nodeId": i.to_string() }))
            .collect();
        dispatch_cdp_message(
            json!({
                "sessionId": sid,
                "method": "Accessibility.nodesUpdated",
                "params": { "nodes": huge }
            }),
            &shared,
        );
        assert!(matches!(
            shared.drain_ax_deltas(sid, next_seq),
            AxDeltaDrain::NeedsFullReload { .. }
        ));

        let synced = shared.begin_ax_full_tree_sync(sid);
        dispatch_cdp_message(
            json!({
                "sessionId": sid,
                "method": "Accessibility.loadComplete",
                "params": { "root": { "nodeId": "0" } }
            }),
            &shared,
        );
        assert!(matches!(
            shared.drain_ax_deltas(sid, synced),
            AxDeltaDrain::NeedsFullReload { .. }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn dialog_opening_fails_inflight_and_subsequent_calls_while_allowing_safe_methods() {
        let mut c2s = [0 as libc::c_int; 2];
        let mut s2c = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(c2s.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc::pipe(s2c.as_mut_ptr()) }, 0);

        // SAFETY: Both `pipe()` calls succeeded and returned distinct owned descriptors.
        let mut srv_read = unsafe { File::from_raw_fd(c2s[0]) };
        let cli_write = unsafe { File::from_raw_fd(c2s[1]) };
        let cli_read = unsafe { File::from_raw_fd(s2c[0]) };
        let mut srv_write = unsafe { File::from_raw_fd(s2c[1]) };

        let srv = thread::spawn(move || {
            let mut acc = Vec::new();
            let mut buf = [0u8; 4096];
            let mut read_one = |r: &mut File, acc: &mut Vec<u8>| -> Value {
                loop {
                    if let Some(pos) = acc.iter().position(|&b| b == 0) {
                        let frame: Vec<u8> = acc.drain(..=pos).collect();
                        return serde_json::from_slice(&frame[..frame.len() - 1]).expect("json");
                    }
                    let n = r.read(&mut buf).expect("read");
                    assert!(n > 0, "unexpected EOF on mock server");
                    acc.extend_from_slice(&buf[..n]);
                }
            };
            let send = |w: &mut File, val: &Value| {
                let bytes = serde_json::to_vec(val).expect("enc");
                w.write_all(&bytes).expect("write");
                w.write_all(&[0]).expect("nul");
                w.flush().expect("flush");
            };

            // 1) Receive renderer-bound call on S1 and reply ONLY with Page.javascriptDialogOpening
            // (simulating Chromium suspending Runtime.callFunctionOn while confirm() is open).
            let req1 = read_one(&mut srv_read, &mut acc);
            assert_eq!(req1["method"], "Runtime.callFunctionOn");
            assert_eq!(req1["sessionId"], "S1");
            send(
                &mut srv_write,
                &json!({
                    "sessionId": "S1",
                    "method": "Page.javascriptDialogOpening",
                    "params": {
                        "type": "confirm",
                        "message": "Delete item? Authorization: Bearer tok-fixture-98765432109876543210\nnext",
                        "defaultPrompt": ""
                    }
                }),
            );

            // 2) Isolation negative control: renderer call on S2 MUST still reach server and succeed.
            let req_s2 = read_one(&mut srv_read, &mut acc);
            assert_eq!(req_s2["method"], "Accessibility.getFullAXTree");
            assert_eq!(req_s2["sessionId"], "S2");
            send(
                &mut srv_write,
                &json!({ "id": req_s2["id"], "result": { "nodes": [] } }),
            );

            // 3) Dialog-safe method Page.handleJavaScriptDialog MUST reach server on S1.
            let req_handle = read_one(&mut srv_read, &mut acc);
            assert_eq!(req_handle["method"], "Page.handleJavaScriptDialog");
            assert_eq!(req_handle["sessionId"], "S1");
            assert_eq!(req_handle["params"]["accept"], false);
            send(
                &mut srv_write,
                &json!({
                    "sessionId": "S1",
                    "method": "Page.javascriptDialogClosed",
                    "params": { "result": false, "userInput": "" }
                }),
            );
            send(
                &mut srv_write,
                &json!({ "id": req_handle["id"], "result": {} }),
            );
            // Also send late reply to original req1 to confirm ignored cleanly without desync.
            send(&mut srv_write, &json!({ "id": req1["id"], "result": {} }));

            // 4) Subsequent renderer call on S1 succeeds normally after dialog closes.
            let req_after = read_one(&mut srv_read, &mut acc);
            assert_eq!(req_after["method"], "Accessibility.getFullAXTree");
            assert_eq!(req_after["sessionId"], "S1");
            send(
                &mut srv_write,
                &json!({ "id": req_after["id"], "result": { "nodes": [{ "nodeId": "1" }] } }),
            );
        });

        let client = CdpPipeClient::from_pipe_files_for_test(cli_read, cli_write);
        let t0 = Instant::now();
        let err1 = client
            .call(
                "Runtime.callFunctionOn",
                json!({}),
                Some("S1"),
                Duration::from_secs(5),
            )
            .expect_err("in-flight renderer call must fail fast on dialog opening");
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "expected fast fail, took {:?}",
            t0.elapsed()
        );
        assert!(err1.starts_with("PAGE_DIALOG_OPENED:"), "got: {}", err1);
        assert!(err1.contains("confirm"), "got: {}", err1);
        assert!(err1.contains("Runtime.callFunctionOn"), "got: {}", err1);
        assert!(
            !err1.contains("tok-fixture-9876543210"),
            "secret leaked: {}",
            err1
        );
        assert!(err1.contains("Bearer [REDACTED]"), "got: {}", err1);
        assert!(!err1.contains('\n'), "newline not sanitized: {}", err1);

        // Subsequent renderer-bound call & pipelined batch on S1 fail fast without hitting wire.
        let t1 = Instant::now();
        let err2 = client
            .call(
                "Accessibility.getFullAXTree",
                json!({}),
                Some("S1"),
                Duration::from_secs(5),
            )
            .expect_err("subsequent renderer call must fail fast");
        assert!(t1.elapsed() < Duration::from_millis(200));
        assert!(err2.starts_with("PAGE_DIALOG_OPENED:"), "got: {}", err2);
        assert!(
            err2.contains("Accessibility.getFullAXTree"),
            "got: {}",
            err2
        );

        let pipe1_err = client
            .call_pipelined(
                &[("DOM.getDocument", json!({}), Some("S1"))],
                Duration::from_secs(5),
            )
            .expect_err("1-item pipelined renderer call must match multi-item top-level Err");
        assert!(
            pipe1_err.starts_with("PAGE_DIALOG_OPENED:"),
            "got: {}",
            pipe1_err
        );

        let pipe_err = client
            .call_pipelined(
                &[
                    ("DOM.getDocument", json!({}), Some("S1")),
                    ("Accessibility.getFullAXTree", json!({}), Some("S1")),
                ],
                Duration::from_secs(5),
            )
            .expect_err("pipelined renderer calls must fail fast");
        assert!(
            pipe_err.starts_with("PAGE_DIALOG_OPENED:"),
            "got: {}",
            pipe_err
        );

        // Wait loops return early instead of burning timeout while a modal dialog blocks S1.
        let tw = Instant::now();
        assert!(!client.wait_for_mutation_advance("S1", 0, Duration::from_secs(3)));
        assert!(!client.wait_for_load_advance("S1", 0, Duration::from_secs(3)));
        assert!(!client.wait_for_dom_advance("S1", 0, Duration::from_secs(3)));
        assert_eq!(
            client.wait_for_nav_or_load("S1", 0, 0, Duration::from_secs(3)),
            NavProbeOutcome::Idle
        );
        assert!(tw.elapsed() < Duration::from_millis(200));

        // Isolation control: S2 is unaffected by S1's dialog.
        let s2_res = client
            .call(
                "Accessibility.getFullAXTree",
                json!({}),
                Some("S2"),
                Duration::from_secs(2),
            )
            .expect("S2 must not be blocked by S1 dialog");
        assert!(s2_res.get("nodes").is_some());

        // Dialog-safe method dismisses dialog and restores S1.
        let dlg1_seq = client.active_dialog("S1").expect("active dialog").seq;
        client
            .call(
                "Page.handleJavaScriptDialog",
                json!({ "accept": false }),
                Some("S1"),
                Duration::from_secs(2),
            )
            .expect("handleJavaScriptDialog must pass through");
        client.clear_active_dialog_if_seq("S1", dlg1_seq);
        assert!(client.active_dialog("S1").is_none());

        // Chained dialog protection: clearing with a stale seq must NOT wipe a newer dialog.
        dispatch_cdp_message(
            json!({
                "sessionId": "S1",
                "method": "Page.javascriptDialogOpening",
                "params": { "type": "alert", "message": "Second chained alert" }
            }),
            &client.shared,
        );
        let dlg2_seq = client.active_dialog("S1").expect("chained dialog").seq;
        assert!(dlg2_seq > dlg1_seq);
        client.clear_active_dialog_if_seq("S1", dlg1_seq);
        assert_eq!(
            client.active_dialog("S1").map(|d| d.message),
            Some("Second chained alert".to_string())
        );
        client.clear_active_dialog_if_seq("S1", dlg2_seq);
        assert!(client.active_dialog("S1").is_none());

        // Detached target clears stale dialog state even without Page.javascriptDialogClosed.
        dispatch_cdp_message(
            json!({
                "sessionId": "S_DETACH",
                "method": "Page.javascriptDialogOpening",
                "params": { "type": "beforeunload\n", "message": "Leave?" }
            }),
            &client.shared,
        );
        assert_eq!(
            client.active_dialog("S_DETACH").map(|d| d.dialog_type),
            Some("beforeunload".to_string())
        );
        dispatch_cdp_message(
            json!({
                "method": "Target.detachedFromTarget",
                "params": { "sessionId": "S_DETACH" }
            }),
            &client.shared,
        );
        assert!(client.active_dialog("S_DETACH").is_none());

        let after_res = client
            .call(
                "Accessibility.getFullAXTree",
                json!({}),
                Some("S1"),
                Duration::from_secs(2),
            )
            .expect("S1 must recover after dialog closes");
        assert_eq!(after_res["nodes"][0]["nodeId"], "1");

        drop(client);
        srv.join().expect("mock server thread");
    }

    #[test]
    fn discovered_page_targets_track_opener_redaction_updates_and_destruction() {
        let shared = Arc::new(SharedState::new());
        let seq0 = shared.current_target_seq();

        // Non-page targets (e.g. service_worker) must be ignored.
        dispatch_cdp_message(
            json!({
                "method": "Target.targetCreated",
                "params": {
                    "targetInfo": {
                        "targetId": "W1",
                        "type": "service_worker",
                        "openerId": "T0",
                        "url": "https://example.com/sw.js",
                        "title": "SW"
                    }
                }
            }),
            &shared,
        );
        assert!(shared.popups_for_opener_since(seq0, "T0", &[]).is_empty());

        // Agent-created tab without openerId must NOT be reported as a popup of T0.
        dispatch_cdp_message(
            json!({
                "method": "Target.targetCreated",
                "params": {
                    "targetInfo": {
                        "targetId": "T_AGENT",
                        "type": "page",
                        "url": "about:blank",
                        "title": ""
                    }
                }
            }),
            &shared,
        );
        assert!(shared.popups_for_opener_since(seq0, "T0", &[]).is_empty());

        // Real popup from T0 starts blank, then navigates with secret query params & newline title.
        dispatch_cdp_message(
            json!({
                "method": "Target.targetCreated",
                "params": {
                    "targetInfo": {
                        "targetId": "P1",
                        "type": "page",
                        "openerId": "T0",
                        "url": "about:blank",
                        "title": ""
                    }
                }
            }),
            &shared,
        );
        dispatch_cdp_message(
            json!({
                "method": "Target.targetInfoChanged",
                "params": {
                    "targetInfo": {
                        "targetId": "P1",
                        "type": "page",
                        "openerId": "T0",
                        "url": "https://example.com/receipt?token=supersecret123&id=42",
                        "title": "Receipt\nInjected"
                    }
                }
            }),
            &shared,
        );

        let popups = shared.popups_for_opener_since(seq0, "T0", &[]);
        assert_eq!(popups.len(), 1);
        assert_eq!(popups[0].target_id, "P1");
        assert_eq!(popups[0].title, "Receipt Injected");
        assert!(
            !popups[0].url.contains("supersecret123"),
            "url leaked secret: {}",
            popups[0].url
        );
        assert!(popups[0].url.starts_with("https://example.com/receipt"));

        // Excluding already-tracked target IDs suppresses it cleanly.
        assert!(shared
            .popups_for_opener_since(seq0, "T0", &["P1"])
            .is_empty());

        // Advancing watermark suppresses repeat reporting.
        let seq1 = shared.current_target_seq();
        assert!(shared.popups_for_opener_since(seq1, "T0", &[]).is_empty());

        // Destroying the popup removes it from tracker.
        dispatch_cdp_message(
            json!({
                "method": "Target.targetDestroyed",
                "params": { "targetId": "P1" }
            }),
            &shared,
        );
        assert!(shared.popups_for_opener_since(seq0, "T0", &[]).is_empty());
    }

    #[test]
    fn child_frame_navigation_and_detachment_invalidate_ax_cache_without_bumping_top_nav_seq() {
        let shared = Arc::new(SharedState::new());
        let sid = "S_FRAME_AX";
        shared.mark_ax_events_supported(sid, true);
        let sync_seq = shared.begin_ax_full_tree_sync(sid);
        let nav0 = shared.current_nav_start_seq(sid);
        let mut0 = shared.current_mutation_seq(sid);

        // Child-frame navigation marks AX dirty and bumps mutation_seq, but preserves top nav_start_seq.
        dispatch_cdp_message(
            json!({
                "sessionId": sid,
                "method": "Page.frameNavigated",
                "params": {
                    "frame": { "id": "F_CHILD", "parentId": "F_TOP", "url": "http://127.0.0.1/inner2" }
                }
            }),
            &shared,
        );
        assert_eq!(shared.current_nav_start_seq(sid), nav0);
        assert!(shared.current_mutation_seq(sid) > mut0);
        assert!(matches!(
            shared.drain_ax_deltas(sid, sync_seq),
            AxDeltaDrain::NeedsFullReload { .. }
        ));

        let sync_seq2 = shared.begin_ax_full_tree_sync(sid);
        let mut1 = shared.current_mutation_seq(sid);
        dispatch_cdp_message(
            json!({
                "sessionId": sid,
                "method": "Page.frameDetached",
                "params": { "frameId": "F_CHILD" }
            }),
            &shared,
        );
        assert_eq!(shared.current_nav_start_seq(sid), nav0);
        assert!(shared.current_mutation_seq(sid) > mut1);
        assert!(matches!(
            shared.drain_ax_deltas(sid, sync_seq2),
            AxDeltaDrain::NeedsFullReload { .. }
        ));
    }

    #[test]
    fn network_ring_evicts_static_noise_before_writes_errors_and_inflight() {
        let shared = Arc::new(SharedState::new());
        let sid = "NET_TIER";

        // 1. Write request (POST 200)
        dispatch_cdp_message(
            json!({
                "method": "Network.requestWillBeSent",
                "sessionId": sid,
                "params": {
                    "requestId": "post-submit",
                    "type": "Fetch",
                    "request": { "method": "POST", "url": "https://example.com/api/submit", "headers": {} }
                }
            }),
            &shared,
        );
        dispatch_cdp_message(
            json!({
                "method": "Network.responseReceived",
                "sessionId": sid,
                "params": {
                    "requestId": "post-submit",
                    "type": "Fetch",
                    "response": { "url": "https://example.com/api/submit", "status": 200, "mimeType": "application/json" }
                }
            }),
            &shared,
        );
        dispatch_cdp_message(
            json!({
                "method": "Network.loadingFinished",
                "sessionId": sid,
                "params": { "requestId": "post-submit", "encodedDataLength": 128 }
            }),
            &shared,
        );

        // 2. 500 error GET
        dispatch_cdp_message(
            json!({
                "method": "Network.requestWillBeSent",
                "sessionId": sid,
                "params": {
                    "requestId": "get-500",
                    "type": "XHR",
                    "request": { "method": "GET", "url": "https://example.com/api/fail", "headers": {} }
                }
            }),
            &shared,
        );
        dispatch_cdp_message(
            json!({
                "method": "Network.responseReceived",
                "sessionId": sid,
                "params": {
                    "requestId": "get-500",
                    "type": "XHR",
                    "response": { "url": "https://example.com/api/fail", "status": 500, "mimeType": "application/json" }
                }
            }),
            &shared,
        );
        dispatch_cdp_message(
            json!({
                "method": "Network.loadingFinished",
                "sessionId": sid,
                "params": { "requestId": "get-500", "encodedDataLength": 64 }
            }),
            &shared,
        );

        // 3. Inflight Fetch GET
        dispatch_cdp_message(
            json!({
                "method": "Network.requestWillBeSent",
                "sessionId": sid,
                "params": {
                    "requestId": "inflight-1",
                    "type": "Fetch",
                    "request": { "method": "GET", "url": "https://example.com/api/stream", "headers": {} }
                }
            }),
            &shared,
        );

        // Flood more than MAX_NETWORK_ENTRIES_PER_SESSION static Image GET requests
        for idx in 0..(MAX_NETWORK_ENTRIES_PER_SESSION + 60) {
            let rid = format!("img-{}", idx);
            dispatch_cdp_message(
                json!({
                    "method": "Network.requestWillBeSent",
                    "sessionId": sid,
                    "params": {
                        "requestId": rid,
                        "type": "Image",
                        "request": { "method": "GET", "url": format!("https://cdn.example.com/{}.png", idx), "headers": {} }
                    }
                }),
                &shared,
            );
            dispatch_cdp_message(
                json!({
                    "method": "Network.loadingFinished",
                    "sessionId": sid,
                    "params": { "requestId": format!("img-{}", idx), "encodedDataLength": 1024 }
                }),
                &shared,
            );
        }

        let entries = shared.get_network_entries(sid);
        assert_eq!(entries.len(), MAX_NETWORK_ENTRIES_PER_SESSION);
        let ids: HashSet<&str> = entries.iter().map(|e| e.request_id.as_ref()).collect();
        assert!(
            ids.contains("post-submit"),
            "POST write must survive static flood"
        );
        assert!(
            ids.contains("get-500"),
            "5xx error must survive static flood"
        );
        assert!(
            ids.contains("inflight-1"),
            "inflight request must survive static flood"
        );
        assert!(
            !ids.contains("img-0"),
            "oldest static asset should be evicted first"
        );
    }

    #[test]
    fn wait_for_writes_ignores_polling_and_preserves_redirects_until_finished() {
        let shared = Arc::new(SharedState::new());
        let sid = "NET_WAIT";
        assert!(shared.wait_for_writes_since(sid, 0, Duration::from_millis(50)));
        shared.record_network_request(sid, "poll", &json!({"request":{"method":"GET"}}), "Fetch");
        let before = shared.last_network_seq(sid);

        dispatch_cdp_message(
            json!({
                "method": "Network.requestWillBeSent",
                "sessionId": sid,
                "params": {
                    "requestId": "post-1",
                    "type": "Other",
                    "request": { "method": "POST", "url": "https://example.com/api/post", "headers": {} }
                }
            }),
            &shared,
        );
        assert!(shared.has_inflight_network(sid));
        shared.record_network_request(
            sid, "post-1",
            &json!({"request":{"method":"GET","url":"https://example.com/done"},
                "redirectResponse":{"status":303}}), "Fetch",
        );
        let writes = shared.get_network_entries_since(sid, before);
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].method, "GET");
        assert!(writes[0].involves_write());
        assert!(writes[0].format_compact_trigger_summary().contains("POST https://example.com/api/post -> 303 -> GET"));
        assert!(!shared.wait_for_writes_since(sid, before, Duration::from_millis(25)));
        assert!(shared.wait_for_writes_since(sid, writes[0].seq, Duration::ZERO));

        let shared_bg = Arc::clone(&shared);
        let h = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            dispatch_cdp_message(
                json!({
                    "method": "Network.loadingFinished",
                    "sessionId": sid,
                    "params": { "requestId": "post-1" }
                }),
                &shared_bg,
            );
        });
        assert!(shared.wait_for_writes_since(sid, before, Duration::from_millis(500)));
        h.join().expect("join network finish thread");
        assert!(shared.get_network_entries_since(sid, before)[0].finished);
        assert!(shared.has_inflight_network(sid));
        shared.record_network_finished(sid, "poll", Some(16));
        assert!(!shared.has_inflight_network(sid));
    }

    #[cfg(unix)]
    #[test]
    fn raise_child_nofile_soft_limit_lifts_child_fd_limit() {
        use std::os::unix::process::CommandExt;

        let mut parent_rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `parent_rl` is a valid stack-allocated `libc::rlimit` passed to `getrlimit`.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut parent_rl) },
            0,
            "getrlimit(RLIMIT_NOFILE) must succeed"
        );
        let expected_floor: libc::rlim_t = if parent_rl.rlim_max == libc::RLIM_INFINITY {
            8192
        } else {
            parent_rl.rlim_max.min(8192)
        };

        // Artificially simulate macOS's default `ulimit -n 256` inside the child before calling
        // `raise_child_nofile_soft_limit()` so this test proves the lift even in tuned shells.
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "ulimit -n"]);
        // SAFETY: The `pre_exec` closure only invokes async-signal-safe `getrlimit`/`setrlimit`
        // syscalls and `raise_child_nofile_soft_limit()` with no heap allocation or locks.
        unsafe {
            cmd.pre_exec(|| {
                let mut rl = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0
                    && rl.rlim_cur > 256
                    && (rl.rlim_max == libc::RLIM_INFINITY || rl.rlim_max >= 256)
                {
                    rl.rlim_cur = 256;
                    let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
                }
                raise_child_nofile_soft_limit();
                Ok(())
            });
        }
        let output = cmd.output().expect("spawn /bin/sh -c 'ulimit -n'");
        assert!(output.status.success(), "ulimit -n exited non-zero");
        let raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let child_nofile: libc::rlim_t = if raw.eq_ignore_ascii_case("unlimited") {
            libc::rlim_t::MAX
        } else {
            raw.parse::<libc::rlim_t>()
                .unwrap_or_else(|e| panic!("unexpected ulimit -n output {:?}: {}", raw, e))
        };
        assert!(
            child_nofile >= expected_floor,
            "expected child RLIMIT_NOFILE >= {} (parent max={}), got {} ({:?})",
            expected_floor,
            parent_rl.rlim_max,
            child_nofile,
            raw
        );
    }
}
