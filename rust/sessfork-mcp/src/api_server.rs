//! Pure-std loopback HTTP/1.1 REST API (`sessfork-mcp serve-api`) for programmatic
//! isolated profile & CDP session lifecycle management (zero external crates).

use crate::browser::parse_idle_timeout_secs;
use crate::cdp::CdpPipeClient;
use crate::find_moli_binary;
use crate::launcher::{launch_profile_session, terminate_process_group, LaunchedSession};
use crate::native_host::{
    default_home_dir, ensure_dir_no_symlink, host_matches_domain, load_existing_state_strict,
    normalize_same_site, sanitize_cookie_domain, save_state_and_mirror, write_file_atomic,
    StateLockGuard,
};
use crate::profile::{
    delete_named_profile, list_profiles_redacted, load_named_profile,
    profile_hot_reload_mirror_path, resolve_profiles_dir, save_named_profile_from_json,
    summarize_default_profile, summarize_named_profile, validate_profile_name, EmulationMode,
    LoadedProfile,
};
use crate::proxy::{extract_country_from_preflight_body, ProxySpec, DEFAULT_PROXY_PROBE_TIMEOUT};
use crate::storage::{
    build_local_storage_init_script, cookies_to_cdp_params_with_stats, filter_origins_for_domains,
    load_storage_state_file, PlaywrightCookie, StorageState,
};
#[cfg(windows)]
use crate::ws_cdp::Win32JobGuard;
use crate::ws_cdp::{
    parse_loopback_cdp_endpoint, read_moli_bound_port_from_stderr, resolve_loopback_cdp_ws,
    wait_for_ws_debugger_path,
};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;

const DEFAULT_MAX_SESSIONS: usize = 16;
const MAX_CONFIGURABLE_SESSIONS: usize = 64;
pub const MAX_WARM_POOL_SIZE: usize = 4;
const MAX_CONCURRENT_HTTP_HANDLERS: usize = 16;
const MAX_KEEPALIVE_REQUESTS_PER_CONN: usize = 64;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(5);
const CDP_IO_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_API_IDLE_SECS: u64 = 300;
const ISOLATED_WORLD_NAME: &str = "__sessfork_ls_isolated";
#[cfg(unix)]
const ACCEPT_POLL_TIMEOUT_MS: libc::c_int = 250;

static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);
static WARM_SEQ: AtomicU64 = AtomicU64::new(1);
#[cfg(unix)]
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::Release);
}

#[cfg(unix)]
fn install_shutdown_signal_handlers() {
    STOP_REQUESTED.store(false, Ordering::Release);
    // SAFETY: `handle_shutdown_signal` only stores to an `AtomicBool`, which is async-signal-safe.
    unsafe {
        let _ = libc::signal(
            libc::SIGINT,
            handle_shutdown_signal as *const () as libc::sighandler_t,
        );
        let _ = libc::signal(
            libc::SIGTERM,
            handle_shutdown_signal as *const () as libc::sighandler_t,
        );
    }
}

#[cfg(unix)]
fn shutdown_requested() -> bool {
    STOP_REQUESTED.load(Ordering::Acquire)
}

#[cfg(not(unix))]
fn install_shutdown_signal_handlers() {}

#[cfg(not(unix))]
fn shutdown_requested() -> bool {
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiEngine {
    Moli,
    Chrome,
}

impl ApiEngine {
    fn as_str(self) -> &'static str {
        match self {
            Self::Moli => "moli",
            Self::Chrome => "chrome",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "moli" => Ok(Self::Moli),
            "chrome" => Ok(Self::Chrome),
            other => Err(format!(
                "Invalid --engine '{}': expected 'moli' or 'chrome'",
                other
            )),
        }
    }
}

pub struct ServeApiConfig {
    pub port: u16,
    pub default_engine: ApiEngine,
    pub moli_bin: Option<PathBuf>,
    pub chrome_bin: Option<PathBuf>,
    pub root_state_path: PathBuf,
    pub profiles_dir: PathBuf,
    pub output_dir: PathBuf,
    pub sessions_dir: PathBuf,
    pub token_file: PathBuf,
    pub max_sessions: usize,
    pub warm_pool_size: usize,
    pub idle_timeout: Option<Duration>,
    pub block_private_networks: bool,
}

struct ManagedApiSession {
    session_id: String,
    profile_name: String,
    engine_label: String,
    cdp_http_url: String,
    cdp_ws_url: String,
    cdp: Option<CdpPipeClient>,
    cdp_session_id: String,
    browser_context_id: Option<String>,
    target_id: String,
    proxy_redacted: Option<String>,
    timezone: Option<String>,
    locale: Option<String>,
    ephemeral: bool,
    domains: Vec<String>,
    state_path: PathBuf,
    hot_reload_mirror: Option<PathBuf>,
    temp_user_data_dir: Option<PathBuf>,
    child: Option<Child>,
    launched: Option<LaunchedSession>,
    reaped: bool,
    terminated: bool,
    #[cfg(windows)]
    _job: Option<Win32JobGuard>,
    started_epoch_secs: u64,
    last_activity: Instant,
    last_load_seq: u64,
}

impl ManagedApiSession {
    fn terminate_and_cleanup(&mut self) {
        if self.terminated {
            return;
        }
        self.terminated = true;
        let owned_spawn = self.launched.as_ref().is_some_and(|l| l.reap_on_idle);
        if owned_spawn {
            if let Some(ref cdp) = self.cdp {
                if !cdp.is_closed() {
                    let _ = cdp.call("Browser.close", json!({}), None, Duration::from_millis(1500));
                }
            }
        }
        drop(self.cdp.take());
        if let Some(mut launched) = self.launched.take() {
            if owned_spawn {
                launched.cleanup_after_cdp_close(Duration::from_millis(1500));
            } else {
                launched.cleanup();
            }
        }
        if !self.reaped {
            if let Some(ref mut child) = self.child {
                terminate_process_group(child, Duration::ZERO);
            }
            self.reaped = true;
        }
        if let Some(ref dir) = self.temp_user_data_dir {
            let _ = fs::remove_dir_all(dir);
        }
    }

    fn touch_activity(&mut self) {
        self.last_activity = Instant::now();
        if let Some(ref cdp) = self.cdp {
            self.last_load_seq = cdp.current_load_seq(&self.cdp_session_id);
        }
    }

    fn summary_json(&self) -> Value {
        json!({
            "sessionId": self.session_id,
            "profile": self.profile_name,
            "engine": self.engine_label,
            "cdpHttpUrl": self.cdp_http_url,
            "cdpWsUrl": self.cdp_ws_url,
            "browserContextId": self.browser_context_id,
            "targetId": self.target_id,
            "proxyRedacted": self.proxy_redacted,
            "timezone": self.timezone,
            "locale": self.locale,
            "ephemeral": self.ephemeral,
            "startedAtSecs": self.started_epoch_secs,
            "idleSecs": self.last_activity.elapsed().as_secs(),
        })
    }
}

impl Drop for ManagedApiSession {
    fn drop(&mut self) {
        self.terminate_and_cleanup();
    }
}

struct ExtractedWarmParts {
    cdp: CdpPipeClient,
    child: Child,
    job: Option<Win32JobGuardPlaceholder>,
    temp_user_data_dir: Option<PathBuf>,
    cdp_http_url: String,
    cdp_ws_url: String,
    target_id: String,
    cdp_session_id: String,
}

struct WarmStandbyWorker {
    engine: ApiEngine,
    block_private: bool,
    cdp_http_url: String,
    cdp_ws_url: String,
    cdp: Option<CdpPipeClient>,
    cdp_session_id: String,
    target_id: String,
    temp_user_data_dir: Option<PathBuf>,
    child: Option<Child>,
    reaped: bool,
    terminated: bool,
    job: Option<Win32JobGuardPlaceholder>,
    spawned_at: Instant,
}

impl WarmStandbyWorker {
    fn is_alive(&mut self, idle_timeout: Option<Duration>, now: Instant) -> bool {
        if self.terminated {
            return false;
        }
        let Some(ref mut child) = self.child else {
            return false;
        };
        if let Ok(Some(_)) = child.try_wait() {
            self.reaped = true;
            return false;
        }
        if self.cdp.as_ref().is_none_or(CdpPipeClient::is_closed) {
            return false;
        }
        if let Some(timeout) = idle_timeout {
            if now.duration_since(self.spawned_at) >= timeout {
                return false;
            }
        }
        true
    }

    fn terminate_and_cleanup(&mut self) {
        if self.terminated {
            return;
        }
        self.terminated = true;
        drop(self.cdp.take());
        if let Some(mut child) = self.child.take() {
            if !self.reaped {
                #[cfg(unix)]
                {
                    let pid = child.id() as libc::pid_t;
                    if pid > 0 {
                        unsafe {
                            let _ = libc::killpg(pid, libc::SIGKILL);
                        }
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                self.reaped = true;
            }
        }
        let _ = self.job.take();
        if let Some(dir) = self.temp_user_data_dir.take() {
            let _ = fs::remove_dir_all(&dir);
        }
    }

    fn into_parts(mut self) -> Option<ExtractedWarmParts> {
        let cdp = self.cdp.take()?;
        let child = self.child.take()?;
        self.terminated = true;
        Some(ExtractedWarmParts {
            cdp,
            child,
            job: self.job.take(),
            temp_user_data_dir: self.temp_user_data_dir.take(),
            cdp_http_url: std::mem::take(&mut self.cdp_http_url),
            cdp_ws_url: std::mem::take(&mut self.cdp_ws_url),
            target_id: std::mem::take(&mut self.target_id),
            cdp_session_id: std::mem::take(&mut self.cdp_session_id),
        })
    }
}

impl Drop for WarmStandbyWorker {
    fn drop(&mut self) {
        self.terminate_and_cleanup();
    }
}

struct SessionRegistry {
    cfg: ServeApiConfig,
    sessions: HashMap<String, ManagedApiSession>,
    active_by_profile: HashMap<String, String>,
    starting_profiles: HashSet<String>,
    warm_standby: Vec<WarmStandbyWorker>,
    inflight_warm_spawns: usize,
    shutting_down: bool,
}

impl SessionRegistry {
    fn new(cfg: ServeApiConfig) -> Self {
        Self {
            cfg,
            sessions: HashMap::new(),
            active_by_profile: HashMap::new(),
            starting_profiles: HashSet::new(),
            warm_standby: Vec::new(),
            inflight_warm_spawns: 0,
            shutting_down: false,
        }
    }

    fn pop_compatible_warm_worker(
        &mut self,
        engine: ApiEngine,
        block_private: bool,
    ) -> Option<WarmStandbyWorker> {
        let now = Instant::now();
        let idle_timeout = self.cfg.idle_timeout;
        while let Some(mut worker) = self.warm_standby.pop() {
            if worker.engine == engine
                && worker.block_private == block_private
                && worker.is_alive(idle_timeout, now)
            {
                return Some(worker);
            }
            worker.terminate_and_cleanup();
        }
        None
    }

    fn reap_dead_and_idle(&mut self) {
        let mut to_remove = Vec::new();
        let now = Instant::now();
        for (sid, sess) in &mut self.sessions {
            let child_exited = sess
                .child
                .as_mut()
                .is_some_and(|c| matches!(c.try_wait(), Ok(Some(_))));
            let launched_exited = sess
                .launched
                .as_mut()
                .is_some_and(LaunchedSession::has_exited);
            if child_exited || launched_exited {
                sess.reaped = true;
                to_remove.push(sid.clone());
                continue;
            }
            if let Some(ref cdp) = sess.cdp {
                if !cdp.is_closed() {
                    let seq = cdp.current_load_seq(&sess.cdp_session_id);
                    if seq != sess.last_load_seq {
                        sess.last_load_seq = seq;
                        sess.last_activity = now;
                    }
                }
            }
            let allow_idle_reap = sess.launched.as_ref().is_none_or(|l| l.reap_on_idle);
            if allow_idle_reap {
                if let Some(timeout) = self.cfg.idle_timeout {
                    if now.duration_since(sess.last_activity) >= timeout {
                        to_remove.push(sid.clone());
                    }
                }
            }
        }
        for sid in to_remove {
            if let Some(mut removed) = self.sessions.remove(&sid) {
                self.active_by_profile.remove(&removed.profile_name);
                removed.terminate_and_cleanup();
            }
        }
        let idle_timeout = self.cfg.idle_timeout;
        let mut idx = 0;
        while idx < self.warm_standby.len() {
            if self.warm_standby[idx].is_alive(idle_timeout, now) {
                idx += 1;
            } else {
                let mut dead = self.warm_standby.swap_remove(idx);
                dead.terminate_and_cleanup();
            }
        }
    }

    fn terminate_all(&mut self) {
        let keys: Vec<String> = self.sessions.keys().cloned().collect();
        for sid in keys {
            if let Some(mut sess) = self.sessions.remove(&sid) {
                self.active_by_profile.remove(&sess.profile_name);
                sess.terminate_and_cleanup();
            }
        }
        for mut warm in self.warm_standby.drain(..) {
            warm.terminate_and_cleanup();
        }
    }
}

impl Drop for SessionRegistry {
    fn drop(&mut self) {
        self.terminate_all();
    }
}

#[derive(Debug)]
struct ApiError {
    status: u16,
    reason: &'static str,
    message: String,
    extra: Option<Value>,
}

impl ApiError {
    fn new(status: u16, reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            reason,
            message: message.into(),
            extra: None,
        }
    }

    fn conflict_active(message: impl Into<String>, active_session_id: &str) -> Self {
        Self {
            status: 409,
            reason: "Conflict",
            message: message.into(),
            extra: Some(json!({ "activeSessionId": active_session_id })),
        }
    }
}

fn epoch_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn fill_csprng_bytes(buf: &mut [u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        let mut f = fs::File::open("/dev/urandom")
            .map_err(|e| format!("Failed to open /dev/urandom for API token generation: {e}"))?;
        f.read_exact(buf)
            .map_err(|e| format!("Failed to read random bytes from /dev/urandom: {e}"))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        #[link(name = "advapi32")]
        extern "system" {
            fn SystemFunction036(random_buffer: *mut u8, random_buffer_length: u32) -> u8;
        }
        let len_u32 = u32::try_from(buf.len())
            .map_err(|_| "CSPRNG buffer length exceeds u32::MAX".to_string())?;
        // SAFETY: `buf.as_mut_ptr()` points to `len_u32` writable bytes owned by `buf`.
        let ok = unsafe { SystemFunction036(buf.as_mut_ptr(), len_u32) };
        if ok == 0 {
            return Err("SystemFunction036 failed to generate CSPRNG bytes".to_string());
        }
        Ok(())
    }
}

fn generate_hex_token(prefix: &str) -> Result<String, String> {
    let mut raw = [0u8; 32];
    fill_csprng_bytes(&mut raw)?;
    let mut out = String::with_capacity(prefix.len() + 64);
    out.push_str(prefix);
    for b in raw {
        use std::fmt::Write as _;
        let _ = write!(out, "{:02x}", b);
    }
    Ok(out)
}

fn constant_time_eq(presented: &[u8], expected: &[u8]) -> bool {
    if expected.is_empty() {
        return presented.is_empty();
    }
    let mut diff: u8 = if presented.len() == expected.len() {
        0
    } else {
        1
    };
    for (i, &eb) in expected.iter().enumerate() {
        let pb = presented.get(i).copied().unwrap_or(0);
        diff |= pb ^ eb;
    }
    diff == 0
}

pub(crate) fn find_headless_chrome_binary(explicit: Option<&str>) -> Result<PathBuf, String> {
    if let Some(raw) = explicit {
        let pb = PathBuf::from(raw.trim());
        if pb.is_file() {
            return Ok(pb);
        }
        return Err(format!(
            "Specified --chrome binary not found: {}",
            pb.display()
        ));
    }
    if let Ok(env_p) = env::var("SESSFORK_BROWSER_EXECUTABLE_PATH") {
        let trimmed = env_p.trim();
        if !trimmed.is_empty()
            && !trimmed.eq_ignore_ascii_case("system")
            && !trimmed.eq_ignore_ascii_case("none")
        {
            let pb = PathBuf::from(trimmed);
            if pb.is_file() {
                return Ok(pb);
            }
        }
    }

    let home = default_home_dir();
    let mut pw_cache_candidates = Vec::with_capacity(2);
    pw_cache_candidates.push(if cfg!(target_os = "macos") {
        home.join("Library").join("Caches").join("ms-playwright")
    } else if cfg!(windows) {
        env::var("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.join("AppData").join("Local"))
            .join("ms-playwright")
    } else {
        home.join(".cache").join("ms-playwright")
    });
    #[cfg(unix)]
    if let Some(user) = env::var("USER")
        .ok()
        .or_else(|| env::var("LOGNAME").ok())
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty() && !u.contains('/') && !u.contains('\\') && u != "..")
    {
        let real_cache = if cfg!(target_os = "macos") {
            PathBuf::from("/Users")
                .join(&user)
                .join("Library")
                .join("Caches")
                .join("ms-playwright")
        } else {
            PathBuf::from("/home")
                .join(&user)
                .join(".cache")
                .join("ms-playwright")
        };
        if !pw_cache_candidates.contains(&real_cache) {
            pw_cache_candidates.push(real_cache);
        }
    }

    let mut best: Option<(u64, PathBuf)> = None;
    for pw_cache in pw_cache_candidates {
        if !pw_cache.is_dir() {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&pw_cache) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if let Some(rev_str) = name.strip_prefix("chromium_headless_shell-") {
                    if let Ok(rev) = rev_str.parse::<u64>() {
                        let base = entry.path();
                        let candidates = [
                            base.join("chrome-headless-shell-mac-arm64/chrome-headless-shell"),
                            base.join("chrome-headless-shell-mac-x64/chrome-headless-shell"),
                            base.join("chrome-headless-shell-linux64/chrome-headless-shell"),
                            base.join("chrome-headless-shell-linux-arm64/chrome-headless-shell"),
                            base.join("chrome-headless-shell-win64/chrome-headless-shell.exe"),
                        ];
                        for c in candidates {
                            if c.is_file()
                                && !fs::symlink_metadata(&c)
                                    .map(|m| m.file_type().is_symlink())
                                    .unwrap_or(true)
                                && best.as_ref().is_none_or(|(r, _)| rev > *r)
                            {
                                best = Some((rev, c));
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some((_, p)) = best {
        return Ok(p);
    }

    #[cfg(target_os = "macos")]
    let sys_candidates = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    ];
    #[cfg(all(unix, not(target_os = "macos")))]
    let sys_candidates = [
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome",
    ];
    #[cfg(windows)]
    let sys_candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    ];

    for c in sys_candidates {
        let p = PathBuf::from(c);
        if p.is_file() {
            return Ok(p);
        }
    }
    Err("Could not locate headless Chrome/Chromium executable (pass --chrome <PATH>)".to_string())
}

pub(crate) fn parse_warm_pool_size(raw: &str) -> Result<usize, String> {
    let trimmed = raw.trim();
    let n = trimmed.parse::<usize>().map_err(|_| {
        format!(
            "invalid --warm-pool '{}': expected integer in 0..={}",
            trimmed, MAX_WARM_POOL_SIZE
        )
    })?;
    if n > MAX_WARM_POOL_SIZE {
        return Err(format!(
            "--warm-pool must be in 0..={} (got {})",
            MAX_WARM_POOL_SIZE, n
        ));
    }
    Ok(n)
}

fn print_serve_api_help() {
    println!(
        "sessfork-mcp serve-api {} — Pure-Rust Loopback CDP Lifecycle REST API\n\n\
         USAGE:\n\
           sessfork-mcp serve-api [OPTIONS]\n\n\
         OPTIONS:\n\
           --port <PORT>               Loopback port on 127.0.0.1 (default: 0, OS-assigned)\n\
           --engine <moli|chrome>      Default browser engine (default: moli)\n\
           --moli <PATH>               Explicit path to moli binary\n\
           --chrome <PATH>             Explicit path to chrome-headless-shell / Chromium\n\
           --state-file <PATH>         Root default state.json (default: ~/.sessfork/state.json)\n\
           --profiles-dir <PATH>       Named profile vault root (default: sibling profiles/)\n\
           --output-dir <PATH>         Hot-reload sandbox root (default: sibling playwright-output/)\n\
           --token-file <PATH>         Bearer token output file (0600; default: sibling api-token)\n\
           --max-sessions <1..64>      Max concurrent isolated sessions (default: 16)\n\
           --warm-pool <0..4>          Opt-in pre-warmed isolated standby workers (default: 0)\n\
           --idle-timeout-secs <N>     Reap idle sessions after N seconds (default: 300, 0 disables)\n\
           --block-private-networks    Forward --block-private-networks & --block-host-file-access to moli\n\
           -h, --help                  Print help",
        env!("CARGO_PKG_VERSION")
    );
}

pub fn parse_serve_api_args(args: &[String]) -> Result<ServeApiConfig, i32> {
    let mut port: u16 = 0;
    let mut default_engine = ApiEngine::Moli;
    let mut moli_arg: Option<String> = None;
    let mut chrome_arg: Option<String> = None;
    let mut state_file: Option<PathBuf> = None;
    let mut profiles_dir_arg: Option<PathBuf> = None;
    let mut output_dir_arg: Option<PathBuf> = None;
    let mut token_file_arg: Option<PathBuf> = None;
    let mut max_sessions: usize = DEFAULT_MAX_SESSIONS;
    let mut warm_pool_size: usize = match env::var("SESSFORK_API_WARM_POOL") {
        Ok(raw) if !raw.trim().is_empty() => parse_warm_pool_size(&raw).map_err(|e| {
            eprintln!("sessfork-mcp serve-api: {}", e);
            2
        })?,
        _ => 0,
    };
    let mut idle_timeout: Option<Duration> = Some(Duration::from_secs(DEFAULT_API_IDLE_SECS));
    let mut block_private_networks = false;

    let require_non_empty_arg = |flag: &str, val: &str| -> Result<String, i32> {
        if val.trim().is_empty() {
            eprintln!(
                "sessfork-mcp serve-api: {} requires a non-empty value",
                flag
            );
            Err(2)
        } else {
            Ok(val.to_string())
        }
    };

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-h" || a == "--help" {
            print_serve_api_help();
            return Err(0);
        } else if a == "--block-private-networks" {
            block_private_networks = true;
        } else if let Some(val) = a.strip_prefix("--port=") {
            port = val.trim().parse::<u16>().map_err(|_| {
                eprintln!("sessfork-mcp serve-api: invalid --port '{}'", val);
                2
            })?;
        } else if a == "--port" && i + 1 < args.len() {
            i += 1;
            port = args[i].trim().parse::<u16>().map_err(|_| {
                eprintln!("sessfork-mcp serve-api: invalid --port '{}'", args[i]);
                2
            })?;
        } else if let Some(val) = a.strip_prefix("--engine=") {
            default_engine = ApiEngine::parse(val).map_err(|e| {
                eprintln!("sessfork-mcp serve-api: {}", e);
                2
            })?;
        } else if a == "--engine" && i + 1 < args.len() {
            i += 1;
            default_engine = ApiEngine::parse(&args[i]).map_err(|e| {
                eprintln!("sessfork-mcp serve-api: {}", e);
                2
            })?;
        } else if let Some(val) = a.strip_prefix("--moli=") {
            moli_arg = Some(require_non_empty_arg("--moli", val)?);
        } else if a == "--moli" && i + 1 < args.len() {
            i += 1;
            moli_arg = Some(require_non_empty_arg("--moli", &args[i])?);
        } else if let Some(val) = a.strip_prefix("--chrome=") {
            chrome_arg = Some(require_non_empty_arg("--chrome", val)?);
        } else if a == "--chrome" && i + 1 < args.len() {
            i += 1;
            chrome_arg = Some(require_non_empty_arg("--chrome", &args[i])?);
        } else if let Some(val) = a.strip_prefix("--state-file=") {
            state_file = Some(PathBuf::from(require_non_empty_arg("--state-file", val)?));
        } else if a == "--state-file" && i + 1 < args.len() {
            i += 1;
            state_file = Some(PathBuf::from(require_non_empty_arg(
                "--state-file",
                &args[i],
            )?));
        } else if let Some(val) = a.strip_prefix("--profiles-dir=") {
            profiles_dir_arg = Some(PathBuf::from(require_non_empty_arg("--profiles-dir", val)?));
        } else if a == "--profiles-dir" && i + 1 < args.len() {
            i += 1;
            profiles_dir_arg = Some(PathBuf::from(require_non_empty_arg(
                "--profiles-dir",
                &args[i],
            )?));
        } else if let Some(val) = a.strip_prefix("--output-dir=") {
            output_dir_arg = Some(PathBuf::from(require_non_empty_arg("--output-dir", val)?));
        } else if a == "--output-dir" && i + 1 < args.len() {
            i += 1;
            output_dir_arg = Some(PathBuf::from(require_non_empty_arg(
                "--output-dir",
                &args[i],
            )?));
        } else if let Some(val) = a.strip_prefix("--token-file=") {
            token_file_arg = Some(PathBuf::from(require_non_empty_arg("--token-file", val)?));
        } else if a == "--token-file" && i + 1 < args.len() {
            i += 1;
            token_file_arg = Some(PathBuf::from(require_non_empty_arg(
                "--token-file",
                &args[i],
            )?));
        } else if let Some(val) = a.strip_prefix("--max-sessions=") {
            max_sessions = val.trim().parse::<usize>().map_err(|_| {
                eprintln!("sessfork-mcp serve-api: invalid --max-sessions '{}'", val);
                2
            })?;
        } else if a == "--max-sessions" && i + 1 < args.len() {
            i += 1;
            max_sessions = args[i].trim().parse::<usize>().map_err(|_| {
                eprintln!(
                    "sessfork-mcp serve-api: invalid --max-sessions '{}'",
                    args[i]
                );
                2
            })?;
        } else if let Some(val) = a.strip_prefix("--warm-pool=") {
            warm_pool_size = parse_warm_pool_size(val).map_err(|e| {
                eprintln!("sessfork-mcp serve-api: {}", e);
                2
            })?;
        } else if a == "--warm-pool" && i + 1 < args.len() {
            i += 1;
            warm_pool_size = parse_warm_pool_size(&args[i]).map_err(|e| {
                eprintln!("sessfork-mcp serve-api: {}", e);
                2
            })?;
        } else if let Some(val) = a.strip_prefix("--idle-timeout-secs=") {
            idle_timeout = parse_idle_timeout_secs(val).map_err(|e| {
                eprintln!("sessfork-mcp serve-api: {}", e);
                2
            })?;
        } else if a == "--idle-timeout-secs" && i + 1 < args.len() {
            i += 1;
            idle_timeout = parse_idle_timeout_secs(&args[i]).map_err(|e| {
                eprintln!("sessfork-mcp serve-api: {}", e);
                2
            })?;
        } else {
            eprintln!(
                "sessfork-mcp serve-api: unknown or incomplete argument '{}'",
                a
            );
            return Err(2);
        }
        i += 1;
    }

    if !(1..=MAX_CONFIGURABLE_SESSIONS).contains(&max_sessions) {
        eprintln!(
            "sessfork-mcp serve-api: --max-sessions must be in 1..={}",
            MAX_CONFIGURABLE_SESSIONS
        );
        return Err(2);
    }

    let home = default_home_dir();
    let sessfork_base = home.join(".sessfork");
    let root_state_path = state_file.unwrap_or_else(|| sessfork_base.join("state.json"));
    let state_parent = root_state_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(&sessfork_base);
    let output_dir = output_dir_arg.unwrap_or_else(|| state_parent.join("playwright-output"));
    let profiles_dir = resolve_profiles_dir(profiles_dir_arg, &output_dir, &home);
    let sessions_dir = state_parent.join("api-sessions");
    let token_file = token_file_arg.unwrap_or_else(|| state_parent.join("api-token"));

    let moli_bin = match find_moli_binary(moli_arg.as_deref()) {
        Ok(p) => Some(p),
        Err(e) if default_engine == ApiEngine::Moli => {
            eprintln!("sessfork-mcp serve-api error: {}", e);
            return Err(1);
        }
        Err(_) => None,
    };

    let chrome_bin = match find_headless_chrome_binary(chrome_arg.as_deref()) {
        Ok(p) => Some(p),
        Err(e) if default_engine == ApiEngine::Chrome => {
            eprintln!("sessfork-mcp serve-api error: {}", e);
            return Err(1);
        }
        Err(_) => None,
    };

    Ok(ServeApiConfig {
        port,
        default_engine,
        moli_bin,
        chrome_bin,
        root_state_path,
        profiles_dir,
        output_dir,
        sessions_dir,
        token_file,
        max_sessions,
        warm_pool_size,
        idle_timeout,
        block_private_networks,
    })
}

fn spawn_moli_loopback_process(
    moli_bin: &Path,
    layout: bool,
    block_private: bool,
    accept_lang: Option<&str>,
    proxy: Option<&ProxySpec>,
) -> Result<(Child, Option<Win32JobGuardPlaceholder>, u16, String), String> {
    let mut cmd = Command::new(moli_bin);
    cmd.arg("serve")
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg("0");
    if layout {
        cmd.arg("--layout");
    }
    if block_private {
        cmd.arg("--block-private-networks")
            .arg("--block-host-file-access");
    }
    if let Some(lang) = accept_lang {
        cmd.arg("--accept-lang").arg(lang);
    }
    if let Some(p) = proxy {
        if p.has_auth() {
            // Never place `user:pass` in OS process argv; fail-close the default context so only
            // the CDP-created authenticated BrowserContext can reach external targets.
            cmd.arg("--http-proxy").arg("http://127.0.0.1:1");
        } else {
            cmd.arg("--http-proxy").arg(p.redacted_url());
            if let Some(bypass) = p.bypass_list() {
                cmd.arg("--http-no-proxy").arg(bypass);
            }
        }
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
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
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn moli ({}): {}", moli_bin.display(), e))?;
    let job = bind_job_guard(&child).inspect_err(|_| {
        let _ = child.kill();
        let _ = child.wait();
    })?;

    let Some(stderr) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Failed to capture moli stderr for port discovery".to_string());
    };
    let port = match read_moli_bound_port_from_stderr(stderr, &mut child, Duration::from_secs(10)) {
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
    Ok((child, job, port, ws_path))
}

#[cfg(windows)]
type Win32JobGuardPlaceholder = Win32JobGuard;
#[cfg(not(windows))]
type Win32JobGuardPlaceholder = ();

#[cfg(windows)]
fn bind_job_guard(child: &Child) -> Result<Option<Win32JobGuardPlaceholder>, String> {
    Win32JobGuard::bind_child(child).map(Some)
}

#[cfg(not(windows))]
fn bind_job_guard(_child: &Child) -> Result<Option<Win32JobGuardPlaceholder>, String> {
    Ok(None)
}

fn spawn_chrome_loopback_process(
    chrome_bin: &Path,
    user_data_dir: &Path,
    lang: Option<&str>,
    proxy: Option<&ProxySpec>,
) -> Result<(Child, Option<Win32JobGuardPlaceholder>, u16, String), String> {
    ensure_dir_no_symlink(user_data_dir, true)?;

    let mut cmd = Command::new(chrome_bin);
    cmd.arg("--headless=new")
        .arg("--remote-debugging-address=127.0.0.1")
        .arg("--remote-debugging-port=0")
        .arg(format!("--user-data-dir={}", user_data_dir.display()))
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--disable-background-networking");
    if let Some(l) = lang.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.arg(format!("--lang={}", l));
    }
    cmd.arg("about:blank");

    if let Some(p) = proxy {
        if p.has_auth() {
            cmd.arg("--proxy-server=http://127.0.0.1:1");
        } else {
            cmd.arg(format!("--proxy-server={}", p.redacted_url()));
            if let Some(bypass) = p.bypass_list() {
                cmd.arg(format!("--proxy-bypass-list={}", bypass));
            }
        }
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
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
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn Chrome ({}): {}", chrome_bin.display(), e))?;
    let job = bind_job_guard(&child).inspect_err(|_| {
        let _ = child.kill();
        let _ = child.wait();
    })?;

    let active_port_file = user_data_dir.join("DevToolsActivePort");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut discovered_port: Option<u16> = None;
    let mut discovered_ws_path: Option<String> = None;

    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!(
                "Chrome exited prematurely with status {} before opening CDP",
                status
            ));
        }
        if let Ok(raw) = fs::read_to_string(&active_port_file) {
            let mut lines = raw.lines();
            if let (Some(p_line), Some(ws_line)) = (lines.next(), lines.next()) {
                if let Ok(p) = p_line.trim().parse::<u16>() {
                    if p > 0 && ws_line.trim().starts_with('/') {
                        discovered_port = Some(p);
                        discovered_ws_path = Some(ws_line.trim().to_string());
                        break;
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(5));
    }

    let port = match discovered_port {
        Some(p) => p,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Timed out waiting for Chrome DevToolsActivePort".to_string());
        }
    };

    if let Some(ws) = discovered_ws_path
        .as_deref()
        .filter(|s| s.starts_with("/devtools/"))
    {
        return Ok((child, job, port, ws.to_string()));
    }

    let endpoint = parse_loopback_cdp_endpoint(&format!("http://127.0.0.1:{}", port))?;
    let (resolved_port, resolved_ws) = resolve_loopback_cdp_ws(&endpoint, Duration::from_secs(5))
        .unwrap_or_else(|_| {
            (
                port,
                discovered_ws_path.unwrap_or_else(|| "/devtools/browser".to_string()),
            )
        });
    Ok((child, job, resolved_port, resolved_ws))
}

pub(crate) fn find_or_create_target(
    cdp: &CdpPipeClient,
    browser_context_id: Option<&str>,
) -> Result<(String, String), String> {
    let mut existing_target: Option<String> = None;
    if browser_context_id.is_none() {
        if let Ok(resp) = cdp.call("Target.getTargets", json!({}), None, CDP_IO_TIMEOUT) {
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
        let tgt = cdp.call("Target.createTarget", create_params, None, CDP_IO_TIMEOUT)?;
        tgt.get("targetId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "CDP Target.createTarget returned no targetId".to_string())?
            .to_string()
    };

    let att = cdp.call(
        "Target.attachToTarget",
        json!({ "targetId": &target_id, "flatten": true }),
        None,
        CDP_IO_TIMEOUT,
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
        CDP_IO_TIMEOUT,
    );
    Ok((target_id, session_id))
}

fn hydrate_and_emulate_session(
    cdp: &CdpPipeClient,
    session_id: &str,
    browser_context_id: Option<&str>,
    state: Option<&StorageState>,
    profile: Option<&LoadedProfile>,
) -> Result<(), String> {
    let resolved_ua = if profile.is_some_and(|p| {
        p.config.emulation == EmulationMode::Standard && p.config.accept_language.is_some()
    }) {
        Some(
            cdp.call("Browser.getVersion", json!({}), None, CDP_IO_TIMEOUT)
                .ok()
                .and_then(|v| {
                    v.get("userAgent")
                        .and_then(|u| u.as_str())
                        .map(ToString::to_string)
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Mozilla/5.0".to_string()),
        )
    } else {
        None
    };

    let mut batch: Vec<(&str, Value, Option<&str>)> = Vec::with_capacity(6);
    let mut must_succeed: Vec<bool> = Vec::with_capacity(6);

    if let Some(st) = state {
        let cookie_batch = cookies_to_cdp_params_with_stats(&st.cookies);
        if cookie_batch.dropped_invalid > 0 {
            eprintln!(
                "sessfork-mcp serve-api: dropped {} invalid cookie(s) during session hydration",
                cookie_batch.dropped_invalid
            );
        }
        let cdp_cookies = cookie_batch.cookies;
        if !cdp_cookies.is_empty() {
            let mut params = json!({ "cookies": cdp_cookies });
            if let Some(ctx_id) = browser_context_id {
                if let Some(obj) = params.as_object_mut() {
                    obj.insert(
                        "browserContextId".to_string(),
                        Value::String(ctx_id.to_string()),
                    );
                }
            }
            batch.push(("Storage.setCookies", params, None));
            must_succeed.push(true);
        }
        if !st.origins.is_empty() {
            let scoped_origins = match profile {
                Some(p) if !p.config.domains.is_empty() => {
                    filter_origins_for_domains(&st.origins, &p.config.domains)
                }
                _ => st.origins.clone(),
            };
            if !scoped_origins.is_empty() {
                let init_src = build_local_storage_init_script(&scoped_origins, 1);
                batch.push((
                    "Page.addScriptToEvaluateOnNewDocument",
                    json!({ "source": init_src, "worldName": ISOLATED_WORLD_NAME }),
                    Some(session_id),
                ));
                must_succeed.push(false);
            }
        }
    }

    if let Some(p) = profile {
        if p.config.emulation == EmulationMode::Standard {
            if let Some(ref tz) = p.config.timezone {
                batch.push((
                    "Emulation.setTimezoneOverride",
                    json!({ "timezoneId": tz }),
                    Some(session_id),
                ));
                must_succeed.push(true);
            }
            if let Some(ref loc) = p.config.locale {
                batch.push((
                    "Emulation.setLocaleOverride",
                    json!({ "locale": loc }),
                    Some(session_id),
                ));
                must_succeed.push(true);
            }
            if let (Some(ref lang), Some(ua)) = (&p.config.accept_language, resolved_ua) {
                batch.push((
                    "Emulation.setUserAgentOverride",
                    json!({ "userAgent": ua, "acceptLanguage": lang }),
                    Some(session_id),
                ));
                must_succeed.push(true);
            }
            if let Some(ref geo) = p.config.geolocation {
                batch.push((
                    "Emulation.setGeolocationOverride",
                    json!({
                        "latitude": geo.latitude,
                        "longitude": geo.longitude,
                        "accuracy": geo.accuracy.unwrap_or(50.0),
                    }),
                    Some(session_id),
                ));
                must_succeed.push(true);
            }
        }
    }

    if !batch.is_empty() {
        let results = cdp.call_pipelined(&batch, CDP_IO_TIMEOUT)?;
        for (res, required) in results.into_iter().zip(must_succeed) {
            if required {
                res?;
            }
        }
    }
    Ok(())
}

fn run_preflight_on_cdp(
    cdp: &CdpPipeClient,
    browser_context_id: Option<&str>,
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
    let mut create_params = json!({ "url": "about:blank" });
    if let Some(ctx_id) = browser_context_id {
        if let Some(obj) = create_params.as_object_mut() {
            obj.insert(
                "browserContextId".to_string(),
                Value::String(ctx_id.to_string()),
            );
        }
    }
    let tgt = cdp
        .call("Target.createTarget", create_params, None, CDP_IO_TIMEOUT)
        .map_err(|e| format!("PROXY_PREFLIGHT_FAILED: {}", scrub(e)))?;
    let Some(tid) = tgt
        .get("targetId")
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
    else {
        return Err("PROXY_PREFLIGHT_FAILED: failed to allocate probe tab".to_string());
    };

    let check_res: Result<(), String> = (|| {
        let att = cdp
            .call(
                "Target.attachToTarget",
                json!({ "targetId": &tid, "flatten": true }),
                None,
                CDP_IO_TIMEOUT,
            )
            .map_err(|e| format!("PROXY_PREFLIGHT_FAILED: {}", scrub(e)))?;
        let sid = att
            .get("sessionId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "PROXY_PREFLIGHT_FAILED: missing sessionId".to_string())?
            .to_string();
        let _ = cdp.call_pipelined(
            &[
                ("Page.enable", json!({}), Some(&sid)),
                ("Runtime.enable", json!({}), Some(&sid)),
            ],
            CDP_IO_TIMEOUT,
        );
        let prev_seq = cdp.current_load_seq(&sid);
        let nav = cdp
            .call(
                "Page.navigate",
                json!({ "url": preflight_url }),
                Some(&sid),
                CDP_IO_TIMEOUT,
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
        let _ = cdp.wait_for_load_advance(&sid, prev_seq, CDP_IO_TIMEOUT);

        let ev = cdp
            .call(
                "Runtime.evaluate",
                json!({
                    "expression": "String((document.body && document.body.innerText) || '')",
                    "returnByValue": true
                }),
                Some(&sid),
                CDP_IO_TIMEOUT,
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
                "PROXY_PREFLIGHT_FAILED: could not parse 2-letter country code from preflightUrl"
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

    let _ = cdp.call(
        "Target.closeTarget",
        json!({ "targetId": tid }),
        None,
        CDP_IO_TIMEOUT,
    );
    check_res
}

pub(crate) fn cdp_cookie_to_playwright(
    raw: &Value,
    allowed_domains: &[String],
) -> Option<PlaywrightCookie> {
    let name = raw.get("name").and_then(|v| v.as_str())?.trim();
    let value = raw.get("value").and_then(|v| v.as_str())?;
    let dom_raw = raw.get("domain").and_then(|v| v.as_str())?;
    let domain = sanitize_cookie_domain(dom_raw)?;
    if !allowed_domains
        .iter()
        .any(|d| host_matches_domain(&domain, d))
    {
        return None;
    }
    let path = raw
        .get("path")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("/")
        .to_string();
    let expires = raw
        .get("expires")
        .and_then(|v| v.as_f64())
        .filter(|e| e.is_finite() && *e > 0.0);
    let http_only = raw
        .get("httpOnly")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let secure = raw.get("secure").and_then(|v| v.as_bool()).unwrap_or(false);
    let same_site = normalize_same_site(raw.get("sameSite").and_then(|v| v.as_str()));
    Some(PlaywrightCookie {
        name: name.to_string(),
        value: value.to_string(),
        domain,
        path,
        expires,
        http_only,
        secure,
        same_site,
    })
}

fn persist_session_cookies(sess: &ManagedApiSession) -> Result<(usize, usize), ApiError> {
    if sess.ephemeral {
        return Err(ApiError::new(
            400,
            "Bad Request",
            "Refusing saveState=true on an ephemeral profile",
        ));
    }
    if sess.domains.is_empty() {
        return Err(ApiError::new(
            400,
            "Bad Request",
            "Refusing saveState=true: profile has no configured domain allowlist",
        ));
    }

    let owned_cdp;
    let cdp_ref: &CdpPipeClient = match sess.cdp.as_ref().filter(|c| !c.is_closed()) {
        Some(existing) => existing,
        None => {
            owned_cdp = CdpPipeClient::connect_external_cdp(&sess.cdp_ws_url).map_err(|e| {
                ApiError::new(
                    502,
                    "Bad Gateway",
                    format!("Failed to reconnect session CDP for saveState: {}", e),
                )
            })?;
            &owned_cdp
        }
    };
    let mut params = json!({});
    if let Some(ref ctx_id) = sess.browser_context_id {
        if let Some(obj) = params.as_object_mut() {
            obj.insert(
                "browserContextId".to_string(),
                Value::String(ctx_id.clone()),
            );
        }
    }
    let resp = cdp_ref
        .call("Storage.getCookies", params, None, CDP_IO_TIMEOUT)
        .map_err(|e| {
            ApiError::new(
                502,
                "Bad Gateway",
                format!("Failed to read cookies from session: {}", e),
            )
        })?;

    let raw_cookies = resp
        .get("cookies")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let _lock = StateLockGuard::acquire(&sess.state_path)
        .map_err(|e| ApiError::new(500, "Internal Server Error", e))?;
    let mut st = load_existing_state_strict(&sess.state_path)
        .map_err(|e| ApiError::new(500, "Internal Server Error", e))?;

    // Replace cookies within the profile's domain allowlist while preserving others.
    st.cookies.retain(|c| {
        !sess
            .domains
            .iter()
            .any(|d| host_matches_domain(&c.domain, d))
    });
    let mut saved_count = 0usize;
    for rc in raw_cookies {
        if let Some(c) = cdp_cookie_to_playwright(rc, &sess.domains) {
            st.cookies.push(c);
            saved_count += 1;
        }
    }
    save_state_and_mirror(&st, &sess.state_path, sess.hot_reload_mirror.as_deref())
        .map_err(|e| ApiError::new(500, "Internal Server Error", e))?;
    Ok((saved_count, st.origins.len()))
}

struct StartingProfileGuard {
    profile_name: Option<String>,
    registry: Arc<Mutex<SessionRegistry>>,
}

impl StartingProfileGuard {
    fn disarm(&mut self) {
        if let Some(name) = self.profile_name.take() {
            if let Ok(mut reg) = self.registry.lock() {
                reg.starting_profiles.remove(&name);
            }
        }
    }
}

impl Drop for StartingProfileGuard {
    fn drop(&mut self) {
        self.disarm();
    }
}

fn spawn_unhydrated_warm_worker(
    engine: ApiEngine,
    block_private: bool,
    moli_opt: Option<PathBuf>,
    chrome_opt: Option<PathBuf>,
    sessions_dir: &Path,
) -> Result<WarmStandbyWorker, String> {
    let wseq = WARM_SEQ.fetch_add(1, Ordering::Relaxed);
    let warm_tag = format!("sfw_{}_{}", std::process::id(), wseq);
    let (mut child, job, bound_port, ws_path, temp_user_data_dir) = match engine {
        ApiEngine::Moli => {
            let moli_bin = moli_opt
                .or_else(|| find_moli_binary(None).ok())
                .ok_or_else(|| "Moli binary is not configured or found".to_string())?;
            let (c, j, p, ws) =
                spawn_moli_loopback_process(&moli_bin, false, block_private, None, None)?;
            (c, j, p, ws, None)
        }
        ApiEngine::Chrome => {
            let chrome_bin = chrome_opt
                .or_else(|| find_headless_chrome_binary(None).ok())
                .ok_or_else(|| "Chrome headless binary is not configured or found".to_string())?;
            ensure_dir_no_symlink(sessions_dir, true)?;
            let tmp_dir = sessions_dir.join(&warm_tag);
            let (c, j, p, ws) = spawn_chrome_loopback_process(&chrome_bin, &tmp_dir, None, None)?;
            (c, j, p, ws, Some(tmp_dir))
        }
    };

    let cdp_http_url = format!("http://127.0.0.1:{}", bound_port);
    let cdp_ws_url = format!("ws://127.0.0.1:{}{}", bound_port, ws_path);

    let setup: Result<(CdpPipeClient, String, String), String> = (|| {
        let cdp = CdpPipeClient::connect_external_cdp_ws(bound_port, &ws_path)?;
        let (target_id, session_id_cdp) = find_or_create_target(&cdp, None)?;
        Ok((cdp, target_id, session_id_cdp))
    })();

    match setup {
        Ok((cdp, target_id, cdp_session_id)) => Ok(WarmStandbyWorker {
            engine,
            block_private,
            cdp_http_url,
            cdp_ws_url,
            cdp: Some(cdp),
            cdp_session_id,
            target_id,
            temp_user_data_dir,
            child: Some(child),
            reaped: false,
            terminated: false,
            job,
            spawned_at: Instant::now(),
        }),
        Err(err) => {
            #[cfg(unix)]
            {
                let pid = child.id() as libc::pid_t;
                if pid > 0 {
                    unsafe {
                        let _ = libc::killpg(pid, libc::SIGKILL);
                    }
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            let _ = job;
            if let Some(ref dir) = temp_user_data_dir {
                let _ = fs::remove_dir_all(dir);
            }
            Err(err)
        }
    }
}

fn maybe_trigger_warm_refill(registry: &Arc<Mutex<SessionRegistry>>) {
    let (
        needed,
        engine,
        block_private,
        moli_bin,
        chrome_bin,
        sessions_dir,
    ) = {
        let Ok(mut reg) = registry.lock() else {
            return;
        };
        if reg.shutting_down || reg.cfg.warm_pool_size == 0 {
            return;
        }
        let active_or_starting = reg.sessions.len() + reg.starting_profiles.len();
        let avail_cap = reg.cfg.max_sessions.saturating_sub(active_or_starting);
        let target_warm = reg.cfg.warm_pool_size.min(avail_cap);
        let current_warm = reg.warm_standby.len() + reg.inflight_warm_spawns;
        if current_warm >= target_warm {
            return;
        }
        let needed = target_warm - current_warm;
        reg.inflight_warm_spawns += needed;
        (
            needed,
            reg.cfg.default_engine,
            reg.cfg.block_private_networks,
            reg.cfg.moli_bin.clone(),
            reg.cfg.chrome_bin.clone(),
            reg.cfg.sessions_dir.clone(),
        )
    };

    for _ in 0..needed {
        let reg_bg = Arc::clone(registry);
        let moli_c = moli_bin.clone();
        let chrome_c = chrome_bin.clone();
        let sdir_c = sessions_dir.clone();
        thread::spawn(move || {
            let spawned =
                spawn_unhydrated_warm_worker(engine, block_private, moli_c, chrome_c, &sdir_c);
            if let Ok(mut reg) = reg_bg.lock() {
                reg.inflight_warm_spawns = reg.inflight_warm_spawns.saturating_sub(1);
                if let Ok(mut worker) = spawned {
                    let cap_left = reg
                        .cfg
                        .max_sessions
                        .saturating_sub(reg.sessions.len() + reg.starting_profiles.len());
                    let want = reg.cfg.warm_pool_size.min(cap_left);
                    if !reg.shutting_down && reg.warm_standby.len() < want {
                        reg.warm_standby.push(worker);
                    } else {
                        worker.terminate_and_cleanup();
                    }
                }
            } else if let Ok(mut orphan) = spawned {
                orphan.terminate_and_cleanup();
            }
        });
    }
}

fn terminate_raw_child(
    mut child: Child,
    job: Option<Win32JobGuardPlaceholder>,
    temp_user_data_dir: Option<PathBuf>,
) {
    #[cfg(unix)]
    {
        let pid = child.id() as libc::pid_t;
        if pid > 0 {
            unsafe {
                let _ = libc::killpg(pid, libc::SIGKILL);
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = job;
    if let Some(ref dir) = temp_user_data_dir {
        let _ = fs::remove_dir_all(dir);
    }
}

fn start_profile_session(
    registry: &Arc<Mutex<SessionRegistry>>,
    raw_profile: &str,
    body: &Value,
) -> Result<Value, ApiError> {
    let is_default = raw_profile == "default";
    let profile_name = if is_default {
        "default".to_string()
    } else {
        validate_profile_name(raw_profile).map_err(|e| ApiError::new(400, "Bad Request", e))?
    };

    let req_obj = body.as_object();
    let req_engine = match req_obj
        .and_then(|o| o.get("engine"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(ApiEngine::parse(raw).map_err(|e| ApiError::new(400, "Bad Request", e))?),
        None => None,
    };
    let layout = req_obj
        .and_then(|o| o.get("layout"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let req_block_private = req_obj
        .and_then(|o| o.get("blockPrivateNetworks"))
        .and_then(|v| v.as_bool());

    // Phase 1: check capacity, single-owner lease lock, load profile & reserve startup slot.
    let (
        cfg_snapshot,
        loaded_opt,
        state_path,
        hot_reload_mirror,
        initial_state,
        chosen_engine,
        block_private,
        ephemeral,
        warm_candidate,
        mut starting_guard,
    ) = {
        let mut reg = registry
            .lock()
            .map_err(|_| ApiError::new(500, "Internal Server Error", "Session lock poisoned"))?;
        reg.reap_dead_and_idle();

        if reg.sessions.len() + reg.starting_profiles.len() >= reg.cfg.max_sessions {
            return Err(ApiError::new(
                429,
                "Too Many Requests",
                format!(
                    "Max concurrent API sessions ({}) reached",
                    reg.cfg.max_sessions
                ),
            ));
        }

        let loaded = if is_default {
            None
        } else {
            Some(
                load_named_profile(&reg.cfg.profiles_dir, &profile_name)
                    .map_err(|e| ApiError::new(404, "Not Found", e))?,
            )
        };
        let ephemeral = loaded.as_ref().is_some_and(|p| p.config.ephemeral);

        let guard = if !ephemeral {
            if let Some(existing_sid) = reg.active_by_profile.get(&profile_name) {
                return Err(ApiError::conflict_active(
                    format!("Profile '{}' already has an active session", profile_name),
                    existing_sid,
                ));
            }
            if reg.starting_profiles.contains(&profile_name) {
                return Err(ApiError::new(
                    409,
                    "Conflict",
                    format!(
                        "Profile '{}' already has a session startup in progress",
                        profile_name
                    ),
                ));
            }
            reg.starting_profiles.insert(profile_name.clone());
            Some(StartingProfileGuard {
                profile_name: Some(profile_name.clone()),
                registry: Arc::clone(registry),
            })
        } else {
            None
        };

        let state_path = loaded
            .as_ref()
            .map(|p| p.state_path.clone())
            .unwrap_or_else(|| reg.cfg.root_state_path.clone());
        let hot_reload_mirror = if ephemeral {
            None
        } else if is_default {
            Some(reg.cfg.output_dir.join(".sessfork-state.json"))
        } else {
            Some(profile_hot_reload_mirror_path(
                &reg.cfg.output_dir,
                &profile_name,
            ))
        };

        let initial_state = if !ephemeral && state_path.is_file() {
            Some(
                load_storage_state_file(&state_path)
                    .map_err(|e| ApiError::new(400, "Bad Request", e))?,
            )
        } else {
            None
        };

        let chosen_engine: Option<ApiEngine> = match req_engine {
            Some(e) => Some(e),
            None if loaded.as_ref().is_some_and(|p| p.config.launcher.is_some()) => None,
            None => match loaded.as_ref().and_then(|p| p.config.engine.as_deref()) {
                Some(raw) => {
                    Some(ApiEngine::parse(raw).map_err(|e| ApiError::new(400, "Bad Request", e))?)
                }
                None => Some(reg.cfg.default_engine),
            },
        };
        let block_private = req_block_private.unwrap_or(reg.cfg.block_private_networks);
        let has_proxy = loaded.as_ref().is_some_and(|p| p.proxy.is_some());
        let has_lang = loaded
            .as_ref()
            .is_some_and(|p| p.config.locale.is_some() || p.config.accept_language.is_some());
        let has_launcher = loaded.as_ref().is_some_and(|p| p.config.launcher.is_some());
        let warm_worker = if !layout && !has_proxy && !has_lang && !has_launcher {
            chosen_engine.and_then(|eng| reg.pop_compatible_warm_worker(eng, block_private))
        } else {
            None
        };

        (
            (
                reg.cfg.moli_bin.clone(),
                reg.cfg.chrome_bin.clone(),
                reg.cfg.sessions_dir.clone(),
                reg.cfg.max_sessions,
            ),
            loaded,
            state_path,
            hot_reload_mirror,
            initial_state,
            chosen_engine,
            block_private,
            ephemeral,
            warm_worker,
            guard,
        )
    };

    if warm_candidate.is_some() {
        maybe_trigger_warm_refill(registry);
    }

    let (moli_opt, chrome_opt, sessions_dir, max_sessions) = cfg_snapshot;
    let proxy_ref = loaded_opt.as_ref().and_then(|p| p.proxy.as_ref());

    if let Some(ref p_loaded) = loaded_opt {
        if let Some(ref proxy) = p_loaded.proxy {
            if p_loaded.config.require_proxy {
                proxy
                    .probe_tcp_reachability(DEFAULT_PROXY_PROBE_TIMEOUT)
                    .map_err(|e| ApiError::new(502, "Bad Gateway", e))?;
            }
        }
    }

    let seq = SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
    let session_id = format!("sfs_{}_{}", std::process::id(), seq);

    let moli_accept_lang = loaded_opt.as_ref().and_then(|p| {
        p.config
            .accept_language
            .as_deref()
            .or(p.config.locale.as_deref())
    });
    let chrome_lang = loaded_opt.as_ref().and_then(|p| {
        p.config.locale.as_deref().or_else(|| {
            p.config
                .accept_language
                .as_deref()
                .and_then(|s| s.split([',', ';']).next())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
    });

    struct ReadyApiSessionParts {
        child: Option<Child>,
        launched: Option<LaunchedSession>,
        job: Option<Win32JobGuardPlaceholder>,
        temp_user_data_dir: Option<PathBuf>,
        cdp_http_url: String,
        cdp_ws_url: String,
        cdp: CdpPipeClient,
        browser_context_id: Option<String>,
        target_id: String,
        cdp_session_id: String,
        engine_label: String,
    }

    // Fast Path: hydrate an isolated pre-warmed standby worker (1-process-per-session preserved).
    let mut warm_hydrated: Option<ReadyApiSessionParts> = None;

    if let Some(parts) = warm_candidate.and_then(WarmStandbyWorker::into_parts) {
        let ExtractedWarmParts {
            cdp,
            child,
            job,
            temp_user_data_dir,
            cdp_http_url,
            cdp_ws_url,
            target_id,
            cdp_session_id,
        } = parts;

        let warm_res: Result<(), ApiError> = (|| {
            hydrate_and_emulate_session(
                &cdp,
                &cdp_session_id,
                None,
                initial_state.as_ref(),
                loaded_opt.as_ref(),
            )
            .map_err(|e| ApiError::new(502, "Bad Gateway", e))?;
            if let Some(ref p_loaded) = loaded_opt {
                if let Some(ref pre_url) = p_loaded.config.preflight_url {
                    run_preflight_on_cdp(
                        &cdp,
                        None,
                        pre_url,
                        p_loaded.config.expected_country.as_deref(),
                        proxy_ref,
                    )
                    .map_err(|e| ApiError::new(502, "Bad Gateway", e))?;
                }
            }
            Ok(())
        })();

        match warm_res {
            Ok(()) => {
                let eng_lbl = chosen_engine
                    .map(ApiEngine::as_str)
                    .unwrap_or("moli")
                    .to_string();
                warm_hydrated = Some(ReadyApiSessionParts {
                    child: Some(child),
                    launched: None,
                    job,
                    temp_user_data_dir,
                    cdp_http_url,
                    cdp_ws_url,
                    cdp,
                    browser_context_id: None,
                    target_id,
                    cdp_session_id,
                    engine_label: eng_lbl,
                });
            }
            Err(err) => {
                let transport_died = cdp.is_closed();
                drop(cdp);
                terminate_raw_child(child, job, temp_user_data_dir);
                if !transport_died {
                    return Err(err);
                }
            }
        }
    }

    const HTTP_SCHEME: &str = "http";
    const WS_SCHEME: &str = "ws";

    struct BackendHandles {
        child: Option<Child>,
        job: Option<Win32JobGuardPlaceholder>,
        cdp_http_url: String,
        cdp_ws_url: String,
        cdp_addr: SocketAddr,
        ws_path: String,
        temp_user_data_dir: Option<PathBuf>,
        launched: Option<LaunchedSession>,
        engine_label: String,
    }

    let ReadyApiSessionParts {
        child: child_opt,
        launched: launched_opt,
        job,
        temp_user_data_dir,
        cdp_http_url,
        cdp_ws_url,
        cdp: cdp_client,
        browser_context_id,
        target_id,
        cdp_session_id,
        engine_label,
    } = if let Some(ready) = warm_hydrated {
        ready
    } else {
        // Phase 2: spawn or launch isolated browser process outside the registry lock.
        let BackendHandles {
            child: mut child_opt,
            job,
            cdp_http_url,
            cdp_ws_url,
            cdp_addr,
            ws_path,
            temp_user_data_dir,
            launched: mut launched_opt,
            engine_label,
        } = match chosen_engine {
            Some(ApiEngine::Moli) => {
                let moli_bin = moli_opt
                    .or_else(|| find_moli_binary(None).ok())
                    .ok_or_else(|| {
                        ApiError::new(
                            500,
                            "Internal Server Error",
                            "Moli binary is not configured or found",
                        )
                    })?;
                let (child, job, port, ws_path) = spawn_moli_loopback_process(
                    &moli_bin,
                    layout,
                    block_private,
                    moli_accept_lang,
                    proxy_ref,
                )
                .map_err(|e| ApiError::new(502, "Bad Gateway", e))?;
                BackendHandles {
                    child: Some(child),
                    job,
                    cdp_http_url: format!("{HTTP_SCHEME}://127.0.0.1:{port}"),
                    cdp_ws_url: format!("{WS_SCHEME}://127.0.0.1:{port}{ws_path}"),
                    cdp_addr: SocketAddr::from(([127, 0, 0, 1], port)),
                    ws_path,
                    temp_user_data_dir: None,
                    launched: None,
                    engine_label: ApiEngine::Moli.as_str().to_string(),
                }
            }
            Some(ApiEngine::Chrome) => {
                let chrome_bin = chrome_opt
                    .or_else(|| find_headless_chrome_binary(None).ok())
                    .ok_or_else(|| {
                        ApiError::new(
                            500,
                            "Internal Server Error",
                            "Chrome headless binary is not configured or found",
                        )
                    })?;
                ensure_dir_no_symlink(&sessions_dir, true)
                    .map_err(|e| ApiError::new(500, "Internal Server Error", e))?;
                let tmp_dir = sessions_dir.join(&session_id);
                let (child, job, port, ws_path) =
                    spawn_chrome_loopback_process(&chrome_bin, &tmp_dir, chrome_lang, proxy_ref)
                        .map_err(|e| ApiError::new(502, "Bad Gateway", e))?;
                BackendHandles {
                    child: Some(child),
                    job,
                    cdp_http_url: format!("{HTTP_SCHEME}://127.0.0.1:{port}"),
                    cdp_ws_url: format!("{WS_SCHEME}://127.0.0.1:{port}{ws_path}"),
                    cdp_addr: SocketAddr::from(([127, 0, 0, 1], port)),
                    ws_path,
                    temp_user_data_dir: Some(tmp_dir),
                    launched: None,
                    engine_label: ApiEngine::Chrome.as_str().to_string(),
                }
            }
            None => {
                let loaded_prof = loaded_opt.as_ref().ok_or_else(|| {
                    ApiError::new(
                        500,
                        "Internal Server Error",
                        "Missing profile metadata for launcher startup",
                    )
                })?;
                let launched = launch_profile_session(loaded_prof, &sessions_dir)
                    .map_err(|e| ApiError::new(502, "Bad Gateway", e))?;
                let cdp_addr = launched.cdp_addr;
                let ws_path = launched.ws_path.clone();
                let cdp_http_url = launched.http_url.clone();
                let cdp_ws_url = launched.ws_url.clone();
                let engine_label = launched.driver.to_string();
                BackendHandles {
                    child: None,
                    job: None,
                    cdp_http_url,
                    cdp_ws_url,
                    cdp_addr,
                    ws_path,
                    temp_user_data_dir: None,
                    launched: Some(launched),
                    engine_label,
                }
            }
        };

        // Phase 3: hydrate cookies/LocalStorage, apply Emulation, and run optional preflight over
        // internal loopback CDP, keeping `cdp` alive inside ManagedApiSession so target-scoped
        // Emulation overrides and Page.addScriptToEvaluateOnNewDocument persist for external clients.
        let setup_res: Result<(CdpPipeClient, Option<String>, String, String), ApiError> = (|| {
            let cdp = CdpPipeClient::connect_external_cdp_addr(cdp_addr, &ws_path).map_err(|e| {
                ApiError::new(
                    502,
                    "Bad Gateway",
                    format!("Failed to connect internal CDP setup client: {}", e),
                )
            })?;

            let browser_context_id = if let Some(proxy) = proxy_ref.filter(|p| p.has_auth()) {
                let mut params = json!({
                    "proxyServer": proxy.cdp_proxy_server_internal()
                });
                if let Some(bypass) = proxy.bypass_list() {
                    if let Some(obj) = params.as_object_mut() {
                        obj.insert(
                            "proxyBypassList".to_string(),
                            Value::String(bypass.to_string()),
                        );
                    }
                }
                let ctx_res = cdp
                    .call("Target.createBrowserContext", params, None, CDP_IO_TIMEOUT)
                    .map_err(|e| {
                        ApiError::new(502, "Bad Gateway", proxy.redact_secrets_in_text(&e))
                    })?;
                let ctx_id = ctx_res
                    .get("browserContextId")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        ApiError::new(
                            502,
                            "Bad Gateway",
                            "CDP Target.createBrowserContext returned no browserContextId",
                        )
                    })?
                    .to_string();
                Some(ctx_id)
            } else {
                None
            };

            let (target_id, session_id_cdp) =
                find_or_create_target(&cdp, browser_context_id.as_deref())
                    .map_err(|e| ApiError::new(502, "Bad Gateway", e))?;

            hydrate_and_emulate_session(
                &cdp,
                &session_id_cdp,
                browser_context_id.as_deref(),
                initial_state.as_ref(),
                loaded_opt.as_ref(),
            )
            .map_err(|e| ApiError::new(502, "Bad Gateway", e))?;

            if let Some(ref p_loaded) = loaded_opt {
                if let Some(ref pre_url) = p_loaded.config.preflight_url {
                    run_preflight_on_cdp(
                        &cdp,
                        browser_context_id.as_deref(),
                        pre_url,
                        p_loaded.config.expected_country.as_deref(),
                        proxy_ref,
                    )
                    .map_err(|e| ApiError::new(502, "Bad Gateway", e))?;
                }
            }
            Ok((cdp, browser_context_id, target_id, session_id_cdp))
        })();

        match setup_res {
            Ok((cdp, ctx_id, tid, sid_cdp)) => ReadyApiSessionParts {
                child: child_opt,
                launched: launched_opt,
                job,
                temp_user_data_dir,
                cdp_http_url,
                cdp_ws_url,
                cdp,
                browser_context_id: ctx_id,
                target_id: tid,
                cdp_session_id: sid_cdp,
                engine_label,
            },
            Err(err) => {
                if let Some(mut launched) = launched_opt.take() {
                    launched.cleanup();
                }
                if let Some(ref mut child) = child_opt {
                    terminate_process_group(child, Duration::ZERO);
                }
                let _ = job;
                if let Some(ref dir) = temp_user_data_dir {
                    let _ = fs::remove_dir_all(dir);
                }
                return Err(err);
            }
        }
    };
    #[cfg(not(windows))]
    let _ = &job;

    let last_load_seq = cdp_client.current_load_seq(&cdp_session_id);
    let mut session = ManagedApiSession {
        session_id: session_id.clone(),
        profile_name: profile_name.clone(),
        engine_label,
        cdp_http_url: cdp_http_url.clone(),
        cdp_ws_url: cdp_ws_url.clone(),
        cdp: Some(cdp_client),
        cdp_session_id,
        browser_context_id: browser_context_id.clone(),
        target_id: target_id.clone(),
        proxy_redacted: proxy_ref.map(ProxySpec::redacted_url),
        timezone: loaded_opt.as_ref().and_then(|p| p.config.timezone.clone()),
        locale: loaded_opt.as_ref().and_then(|p| p.config.locale.clone()),
        ephemeral,
        domains: loaded_opt
            .as_ref()
            .map(|p| p.config.domains.clone())
            .unwrap_or_default(),
        state_path,
        hot_reload_mirror,
        temp_user_data_dir,
        child: child_opt,
        launched: launched_opt,
        reaped: false,
        terminated: false,
        #[cfg(windows)]
        _job: job,
        started_epoch_secs: epoch_now_secs(),
        last_activity: Instant::now(),
        last_load_seq,
    };

    // Phase 4: re-check lock & capacity atomically before committing session into registry.
    let mut reg = registry
        .lock()
        .map_err(|_| ApiError::new(500, "Internal Server Error", "Session lock poisoned"))?;
    reg.reap_dead_and_idle();
    if reg.sessions.len() >= max_sessions {
        session.terminate_and_cleanup();
        return Err(ApiError::new(
            429,
            "Too Many Requests",
            format!("Max concurrent API sessions ({}) reached", max_sessions),
        ));
    }
    if !ephemeral {
        if let Some(existing_sid) = reg.active_by_profile.get(&profile_name) {
            session.terminate_and_cleanup();
            return Err(ApiError::conflict_active(
                format!("Profile '{}' already has an active session", profile_name),
                existing_sid,
            ));
        }
        reg.active_by_profile
            .insert(profile_name.clone(), session_id.clone());
        reg.starting_profiles.remove(&profile_name);
    }
    if let Some(ref mut g) = starting_guard {
        g.profile_name = None;
    }

    let resp = json!({
        "ok": true,
        "sessionId": session.session_id,
        "profile": session.profile_name,
        "engine": session.engine_label,
        "cdpHttpUrl": session.cdp_http_url,
        "cdpWsUrl": session.cdp_ws_url,
        "browserContextId": session.browser_context_id,
        "targetId": session.target_id,
        "proxyRedacted": session.proxy_redacted,
        "timezone": session.timezone,
        "locale": session.locale,
        "ephemeral": session.ephemeral,
    });
    reg.sessions.insert(session_id, session);
    Ok(resp)
}

fn stop_session_by_id(
    registry: &Arc<Mutex<SessionRegistry>>,
    session_id: &str,
    save_state: bool,
) -> Result<Value, ApiError> {
    let mut sess = {
        let mut reg = registry
            .lock()
            .map_err(|_| ApiError::new(500, "Internal Server Error", "Session lock poisoned"))?;
        let Some(s) = reg.sessions.remove(session_id) else {
            return Err(ApiError::new(
                404,
                "Not Found",
                format!("Session '{}' not found", session_id),
            ));
        };
        reg.active_by_profile.remove(&s.profile_name);
        s
    };

    let (saved_cookies, saved_origins) = if save_state {
        match persist_session_cookies(&sess) {
            Ok(counts) => counts,
            Err(err) => {
                // Re-insert or terminate? Fail closed cleanly: terminate session so no leak, OR
                // return error after clean teardown? Returning error while still cleaning up leaves
                // caller sure nothing persisted and no orphan remains.
                sess.terminate_and_cleanup();
                return Err(err);
            }
        }
    } else {
        (0, 0)
    };

    let sid = sess.session_id.clone();
    let prof = sess.profile_name.clone();
    sess.terminate_and_cleanup();
    maybe_trigger_warm_refill(registry);
    Ok(json!({
        "ok": true,
        "sessionId": sid,
        "profile": prof,
        "savedCookies": saved_cookies,
        "savedOrigins": saved_origins,
    }))
}

fn stop_session_by_profile(
    registry: &Arc<Mutex<SessionRegistry>>,
    raw_profile: &str,
    save_state: bool,
) -> Result<Value, ApiError> {
    let profile_name = if raw_profile == "default" {
        "default".to_string()
    } else {
        validate_profile_name(raw_profile).map_err(|e| ApiError::new(400, "Bad Request", e))?
    };
    let sid = {
        let reg = registry
            .lock()
            .map_err(|_| ApiError::new(500, "Internal Server Error", "Session lock poisoned"))?;
        reg.active_by_profile
            .get(&profile_name)
            .cloned()
            .ok_or_else(|| {
                ApiError::new(
                    404,
                    "Not Found",
                    format!("No active session for profile '{}'", profile_name),
                )
            })?
    };
    stop_session_by_id(registry, &sid, save_state)
}

fn handle_api_route(
    registry: &Arc<Mutex<SessionRegistry>>,
    method: &str,
    target: &str,
    body_bytes: &[u8],
) -> Result<Value, ApiError> {
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };

    let parse_json_body = || -> Result<Value, ApiError> {
        if body_bytes.is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_slice::<Value>(body_bytes)
            .map_err(|_| ApiError::new(400, "Bad Request", "Invalid JSON request body"))
    };

    match (method, path) {
        ("GET", "/v1/health") => {
            let mut reg = registry.lock().map_err(|_| {
                ApiError::new(500, "Internal Server Error", "Session lock poisoned")
            })?;
            reg.reap_dead_and_idle();
            Ok(json!({
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
                "activeSessions": reg.sessions.len(),
                "maxSessions": reg.cfg.max_sessions,
            }))
        }
        ("GET", "/v1/profiles") => {
            let mut reg = registry.lock().map_err(|_| {
                ApiError::new(500, "Internal Server Error", "Session lock poisoned")
            })?;
            reg.reap_dead_and_idle();
            let profiles = list_profiles_redacted(
                &reg.cfg.profiles_dir,
                &reg.cfg.root_state_path,
                &reg.cfg.output_dir,
                &reg.active_by_profile,
            )
            .map_err(|e| ApiError::new(500, "Internal Server Error", e))?;
            Ok(json!({ "ok": true, "profiles": profiles }))
        }
        ("POST", "/v1/profiles") => {
            let body = parse_json_body()?;
            let mut reg = registry.lock().map_err(|_| {
                ApiError::new(500, "Internal Server Error", "Session lock poisoned")
            })?;
            reg.reap_dead_and_idle();
            if let Some(raw_name) = body.get("name").and_then(|v| v.as_str()) {
                if let Ok(target_name) = validate_profile_name(raw_name) {
                    if let Some(sid) = reg.active_by_profile.get(&target_name) {
                        return Err(ApiError::conflict_active(
                            format!(
                                "Profile '{}' has an active session; stop it before updating profile config",
                                target_name
                            ),
                            sid,
                        ));
                    }
                    if reg.starting_profiles.contains(&target_name) {
                        return Err(ApiError::new(
                            409,
                            "Conflict",
                            format!(
                                "Profile '{}' has a session startup in progress",
                                target_name
                            ),
                        ));
                    }
                }
            }
            let loaded =
                save_named_profile_from_json(&reg.cfg.profiles_dir, &reg.cfg.output_dir, &body)
                    .map_err(|e| ApiError::new(400, "Bad Request", e))?;
            let active_sid = reg
                .active_by_profile
                .get(&loaded.config.name)
                .map(String::as_str);
            let summary = summarize_named_profile(&loaded, &reg.cfg.output_dir, active_sid);
            Ok(json!({ "ok": true, "profile": summary }))
        }
        ("GET", "/v1/sessions") => {
            let mut reg = registry.lock().map_err(|_| {
                ApiError::new(500, "Internal Server Error", "Session lock poisoned")
            })?;
            reg.reap_dead_and_idle();
            let mut list: Vec<Value> = reg.sessions.values().map(|s| s.summary_json()).collect();
            list.sort_by(|a, b| {
                a.get("sessionId")
                    .and_then(|v| v.as_str())
                    .cmp(&b.get("sessionId").and_then(|v| v.as_str()))
            });
            Ok(json!({ "ok": true, "sessions": list }))
        }
        _ => {
            if let Some(rest) = path.strip_prefix("/v1/profiles/") {
                if let Some(raw_name) = rest.strip_suffix("/start") {
                    if method == "POST" {
                        let body = parse_json_body()?;
                        return start_profile_session(registry, raw_name, &body);
                    }
                } else if let Some(raw_name) = rest.strip_suffix("/stop") {
                    if method == "POST" {
                        let body = parse_json_body()?;
                        let save_state = body
                            .get("saveState")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        return stop_session_by_profile(registry, raw_name, save_state);
                    }
                } else if !rest.contains('/') {
                    let raw_name = rest;
                    if method == "GET" {
                        let mut reg = registry.lock().map_err(|_| {
                            ApiError::new(500, "Internal Server Error", "Session lock poisoned")
                        })?;
                        reg.reap_dead_and_idle();
                        if raw_name == "default" {
                            let summary = summarize_default_profile(
                                &reg.cfg.root_state_path,
                                &reg.cfg.output_dir,
                                reg.active_by_profile.get("default").map(String::as_str),
                            );
                            return Ok(json!({ "ok": true, "profile": summary }));
                        }
                        let name = validate_profile_name(raw_name)
                            .map_err(|e| ApiError::new(400, "Bad Request", e))?;
                        let loaded = load_named_profile(&reg.cfg.profiles_dir, &name)
                            .map_err(|e| ApiError::new(404, "Not Found", e))?;
                        let summary = summarize_named_profile(
                            &loaded,
                            &reg.cfg.output_dir,
                            reg.active_by_profile.get(&name).map(String::as_str),
                        );
                        return Ok(json!({ "ok": true, "profile": summary }));
                    } else if method == "DELETE" {
                        let force = query
                            .split('&')
                            .any(|kv| kv == "force=true" || kv == "force=1");
                        let name = validate_profile_name(raw_name)
                            .map_err(|e| ApiError::new(400, "Bad Request", e))?;
                        let mut active_to_stop: Option<String> = None;
                        {
                            let mut reg = registry.lock().map_err(|_| {
                                ApiError::new(500, "Internal Server Error", "Session lock poisoned")
                            })?;
                            reg.reap_dead_and_idle();
                            if reg.starting_profiles.contains(&name) {
                                return Err(ApiError::new(
                                    409,
                                    "Conflict",
                                    format!("Profile '{}' has a session startup in progress", name),
                                ));
                            }
                            if let Some(sid) = reg.active_by_profile.get(&name) {
                                if !force {
                                    return Err(ApiError::conflict_active(
                                        format!(
                                            "Profile '{}' has an active session (pass ?force=true to stop and delete)",
                                            name
                                        ),
                                        sid,
                                    ));
                                }
                                active_to_stop = Some(sid.clone());
                            }
                        }
                        if let Some(sid) = active_to_stop {
                            let _ = stop_session_by_id(registry, &sid, false)?;
                        }
                        let reg = registry.lock().map_err(|_| {
                            ApiError::new(500, "Internal Server Error", "Session lock poisoned")
                        })?;
                        let deleted =
                            delete_named_profile(&reg.cfg.profiles_dir, &reg.cfg.output_dir, &name)
                                .map_err(|e| ApiError::new(400, "Bad Request", e))?;
                        if !deleted {
                            return Err(ApiError::new(
                                404,
                                "Not Found",
                                format!("Profile '{}' not found", name),
                            ));
                        }
                        return Ok(json!({ "ok": true, "deleted": name }));
                    }
                }
            } else if let Some(rest) = path.strip_prefix("/v1/sessions/") {
                if let Some(sid) = rest.strip_suffix("/stop") {
                    if method == "POST" && !sid.is_empty() && !sid.contains('/') {
                        let body = parse_json_body()?;
                        let save_state = body
                            .get("saveState")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        return stop_session_by_id(registry, sid, save_state);
                    }
                } else if let Some(sid) = rest.strip_suffix("/touch") {
                    if method == "POST" && !sid.is_empty() && !sid.contains('/') {
                        let mut reg = registry.lock().map_err(|_| {
                            ApiError::new(500, "Internal Server Error", "Session lock poisoned")
                        })?;
                        reg.reap_dead_and_idle();
                        let Some(sess) = reg.sessions.get_mut(sid) else {
                            return Err(ApiError::new(
                                404,
                                "Not Found",
                                format!("Session '{}' not found", sid),
                            ));
                        };
                        sess.touch_activity();
                        return Ok(json!({
                            "ok": true,
                            "sessionId": sid,
                            "idleSecs": 0,
                        }));
                    }
                }
            }
            Err(ApiError::new(
                404,
                "Not Found",
                format!("Unknown API route: {} {}", method, path),
            ))
        }
    }
}

fn write_http_json_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &Value,
    keep_alive: bool,
) -> bool {
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    let conn_hdr = if keep_alive {
        format!(
            "Connection: keep-alive\r\nKeep-Alive: timeout={}, max={}\r\n\r\n",
            HTTP_IO_TIMEOUT.as_secs(),
            MAX_KEEPALIVE_REQUESTS_PER_CONN
        )
    } else {
        "Connection: close\r\n\r\n".to_string()
    };
    let header = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n{}",
        status,
        reason,
        payload.len(),
        conn_hdr
    );
    let mut frame = Vec::with_capacity(header.len() + payload.len());
    frame.extend_from_slice(header.as_bytes());
    frame.extend_from_slice(&payload);
    let ok = stream
        .write_all(&frame)
        .and_then(|()| stream.flush())
        .is_ok();
    if !keep_alive || !ok {
        let _ = stream.shutdown(Shutdown::Both);
        return false;
    }
    true
}

fn send_api_error(stream: &mut TcpStream, err: &ApiError, keep_alive: bool) -> bool {
    let mut obj = serde_json::Map::new();
    obj.insert("ok".to_string(), Value::Bool(false));
    obj.insert("error".to_string(), Value::String(err.message.clone()));
    if let Some(Value::Object(extra_map)) = &err.extra {
        for (k, v) in extra_map {
            obj.insert(k.clone(), v.clone());
        }
    }
    write_http_json_response(
        stream,
        err.status,
        err.reason,
        &Value::Object(obj),
        keep_alive,
    )
}

fn connection_header_allows_keep_alive(proto: &str, connection_hdr: Option<&str>) -> bool {
    let mut saw_close = false;
    let mut saw_keep_alive = false;
    if let Some(raw) = connection_hdr {
        for tok in raw.split(',') {
            let t = tok.trim();
            if t.eq_ignore_ascii_case("close") {
                saw_close = true;
            } else if t.eq_ignore_ascii_case("keep-alive") {
                saw_keep_alive = true;
            }
        }
    }
    if saw_close {
        false
    } else if proto.eq_ignore_ascii_case("HTTP/1.1") {
        true
    } else {
        saw_keep_alive
    }
}

#[cfg(unix)]
fn wait_listener_readable(
    listener: &TcpListener,
    timeout_ms: libc::c_int,
) -> std::io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `pfd` is a valid stack `pollfd` borrowing the live `TcpListener` descriptor.
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if rc > 0 {
        Ok(true)
    } else if rc == 0 {
        Ok(false)
    } else {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            Ok(false)
        } else {
            Err(err)
        }
    }
}

fn handle_http_connection(
    mut stream: TcpStream,
    bound_port: u16,
    expected_token: &str,
    registry: &Arc<Mutex<SessionRegistry>>,
) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(HTTP_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_IO_TIMEOUT));

    let cloned = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(cloned);
    let expected_ip_host = format!("127.0.0.1:{}", bound_port);
    let expected_lh_host = format!("localhost:{}", bound_port);

    for req_idx in 0..MAX_KEEPALIVE_REQUESTS_PER_CONN {
        if shutdown_requested() {
            break;
        }
        let mut req_line = String::new();
        match reader
            .by_ref()
            .take((MAX_HTTP_HEADER_BYTES + 1) as u64)
            .read_line(&mut req_line)
        {
            Ok(0) | Err(_) => break,
            Ok(n) if n > MAX_HTTP_HEADER_BYTES => {
                let _ = send_api_error(
                    &mut stream,
                    &ApiError::new(
                        431,
                        "Request Header Fields Too Large",
                        "Request line too large",
                    ),
                    false,
                );
                return;
            }
            Ok(_) => {}
        }

        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_ascii_uppercase();
        let target = parts.next().unwrap_or("").to_string();
        let proto = parts.next().unwrap_or("");
        if method.is_empty()
            || target.is_empty()
            || !(proto.eq_ignore_ascii_case("HTTP/1.1") || proto.eq_ignore_ascii_case("HTTP/1.0"))
        {
            let _ = send_api_error(
                &mut stream,
                &ApiError::new(400, "Bad Request", "Malformed HTTP request line"),
                false,
            );
            return;
        }

        let mut total_hdr_bytes = req_line.len();
        let mut host_hdr: Option<String> = None;
        let mut origin_hdr: Option<String> = None;
        let mut sec_fetch_site: Option<String> = None;
        let mut auth_hdr: Option<String> = None;
        let mut connection_hdr: Option<String> = None;
        let mut content_length: usize = 0;
        let mut has_chunked = false;

        loop {
            let mut line = String::new();
            match reader
                .by_ref()
                .take((MAX_HTTP_HEADER_BYTES + 1) as u64)
                .read_line(&mut line)
            {
                Ok(0) | Err(_) => {
                    let _ = send_api_error(
                        &mut stream,
                        &ApiError::new(400, "Bad Request", "Unexpected EOF reading headers"),
                        false,
                    );
                    return;
                }
                Ok(n) => {
                    total_hdr_bytes += n;
                    if total_hdr_bytes > MAX_HTTP_HEADER_BYTES {
                        let _ = send_api_error(
                            &mut stream,
                            &ApiError::new(
                                431,
                                "Request Header Fields Too Large",
                                "HTTP headers exceed 16 KiB limit",
                            ),
                            false,
                        );
                        return;
                    }
                }
            }
            if line == "\r\n" || line == "\n" {
                break;
            }
            let Some((k, v)) = line.split_once(':') else {
                let _ = send_api_error(
                    &mut stream,
                    &ApiError::new(400, "Bad Request", "Malformed HTTP header"),
                    false,
                );
                return;
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            match key.as_str() {
                "host" => host_hdr = Some(val),
                "origin" => origin_hdr = Some(val),
                "sec-fetch-site" => sec_fetch_site = Some(val),
                "authorization" => auth_hdr = Some(val),
                "connection" => {
                    if let Some(ref mut existing) = connection_hdr {
                        existing.push(',');
                        existing.push_str(&val);
                    } else {
                        connection_hdr = Some(val);
                    }
                }
                "content-length" => {
                    let parsed = match val.parse::<usize>() {
                        Ok(n) => n,
                        Err(_) => {
                            let _ = send_api_error(
                                &mut stream,
                                &ApiError::new(400, "Bad Request", "Invalid Content-Length header"),
                                false,
                            );
                            return;
                        }
                    };
                    if parsed > MAX_HTTP_BODY_BYTES {
                        let _ = send_api_error(
                            &mut stream,
                            &ApiError::new(
                                413,
                                "Payload Too Large",
                                format!("Request body exceeds {} byte limit", MAX_HTTP_BODY_BYTES),
                            ),
                            false,
                        );
                        return;
                    }
                    content_length = parsed;
                }
                "transfer-encoding" if val.to_ascii_lowercase().contains("chunked") => {
                    has_chunked = true;
                }
                _ => {}
            }
        }

        if has_chunked {
            let _ = send_api_error(
                &mut stream,
                &ApiError::new(
                    411,
                    "Length Required",
                    "Chunked transfer-encoding is not supported; send Content-Length",
                ),
                false,
            );
            return;
        }

        // 1. Strict Host header anti-DNS-rebinding check
        let host_ok = host_hdr.as_deref().is_some_and(|h| {
            h.eq_ignore_ascii_case(&expected_ip_host) || h.eq_ignore_ascii_case(&expected_lh_host)
        });
        if !host_ok {
            let _ = send_api_error(
                &mut stream,
                &ApiError::new(
                    403,
                    "Forbidden",
                    "Host header rejected (DNS rebinding guard)",
                ),
                false,
            );
            return;
        }

        // 2. Strict cross-site / browser-CORS rejection
        if origin_hdr.is_some() {
            let _ = send_api_error(
                &mut stream,
                &ApiError::new(403, "Forbidden", "Browser Origin header is not permitted"),
                false,
            );
            return;
        }
        if let Some(ref sfs) = sec_fetch_site {
            if !sfs.eq_ignore_ascii_case("none") && !sfs.eq_ignore_ascii_case("same-origin") {
                let _ = send_api_error(
                    &mut stream,
                    &ApiError::new(403, "Forbidden", "Cross-site request blocked"),
                    false,
                );
                return;
            }
        }

        // 3. Constant-time Bearer token authentication
        let presented = auth_hdr
            .as_deref()
            .and_then(|h| {
                let (scheme, tok) = h.split_once(' ')?;
                if scheme.eq_ignore_ascii_case("bearer") {
                    Some(tok.trim())
                } else {
                    None
                }
            })
            .unwrap_or("");
        if !constant_time_eq(presented.as_bytes(), expected_token.as_bytes()) {
            let _ = send_api_error(
                &mut stream,
                &ApiError::new(401, "Unauthorized", "Missing or invalid Bearer token"),
                false,
            );
            return;
        }

        let mut body = vec![0u8; content_length];
        if content_length > 0 && reader.read_exact(&mut body).is_err() {
            let _ = send_api_error(
                &mut stream,
                &ApiError::new(400, "Bad Request", "Truncated HTTP request body"),
                false,
            );
            return;
        }

        let keep_alive = connection_header_allows_keep_alive(proto, connection_hdr.as_deref())
            && (req_idx + 1 < MAX_KEEPALIVE_REQUESTS_PER_CONN)
            && !shutdown_requested();

        let keep_open = match handle_api_route(registry, &method, &target, &body) {
            Ok(payload) => write_http_json_response(&mut stream, 200, "OK", &payload, keep_alive),
            Err(err) => send_api_error(&mut stream, &err, keep_alive),
        };
        if !keep_open {
            return;
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
}

pub fn run_serve_api(args: &[String]) -> i32 {
    let cfg = match parse_serve_api_args(args) {
        Ok(c) => c,
        Err(code) => return code,
    };

    let token = match generate_hex_token("sfk_") {
        Ok(t) => t,
        Err(e) => {
            eprintln!("sessfork-mcp serve-api error: {}", e);
            return 1;
        }
    };
    if let Err(e) = write_file_atomic(&cfg.token_file, token.as_bytes(), true) {
        eprintln!("sessfork-mcp serve-api error: {}", e);
        return 1;
    }

    let listener = match TcpListener::bind(("127.0.0.1", cfg.port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "sessfork-mcp serve-api error: failed to bind 127.0.0.1:{}: {}",
                cfg.port, e
            );
            return 1;
        }
    };
    let bound_port = match listener.local_addr() {
        Ok(addr) => addr.port(),
        Err(e) => {
            eprintln!("sessfork-mcp serve-api error: {}", e);
            return 1;
        }
    };

    let readiness = json!({
        "ready": true,
        "baseUrl": format!("http://127.0.0.1:{}", bound_port),
        "port": bound_port,
        "tokenFile": cfg.token_file.display().to_string(),
    });
    eprintln!("{}", readiness);

    if let Err(e) = listener.set_nonblocking(true) {
        eprintln!(
            "sessfork-mcp serve-api error: failed to configure listener nonblocking: {}",
            e
        );
        return 1;
    }
    install_shutdown_signal_handlers();

    let registry = Arc::new(Mutex::new(SessionRegistry::new(cfg)));
    maybe_trigger_warm_refill(&registry);
    let shutdown = Arc::new(AtomicBool::new(false));
    let active_handlers = Arc::new(AtomicUsize::new(0));

    let reaper_reg = Arc::clone(&registry);
    let reaper_stop = Arc::clone(&shutdown);
    let reaper_thread = thread::spawn(move || {
        while !reaper_stop.load(Ordering::Acquire) {
            thread::sleep(Duration::from_secs(1));
            if let Ok(mut reg) = reaper_reg.lock() {
                reg.reap_dead_and_idle();
            }
            maybe_trigger_warm_refill(&reaper_reg);
        }
    });

    let token_arc = Arc::new(token);
    loop {
        if shutdown_requested() {
            break;
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_nodelay(true);
                if active_handlers.load(Ordering::Acquire) >= MAX_CONCURRENT_HTTP_HANDLERS {
                    let _ = send_api_error(
                        &mut stream,
                        &ApiError::new(
                            503,
                            "Service Unavailable",
                            "Too many concurrent API connections",
                        ),
                        false,
                    );
                    continue;
                }
                active_handlers.fetch_add(1, Ordering::AcqRel);
                let tok = Arc::clone(&token_arc);
                let reg = Arc::clone(&registry);
                let counter = Arc::clone(&active_handlers);
                thread::spawn(move || {
                    handle_http_connection(stream, bound_port, &tok, &reg);
                    counter.fetch_sub(1, Ordering::AcqRel);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                #[cfg(unix)]
                {
                    if wait_listener_readable(&listener, ACCEPT_POLL_TIMEOUT_MS).is_err() {
                        break;
                    }
                }
                #[cfg(not(unix))]
                {
                    thread::sleep(Duration::from_millis(10));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    shutdown.store(true, Ordering::Release);
    if let Ok(mut reg) = registry.lock() {
        reg.shutting_down = true;
        reg.terminate_all();
    }
    let _ = reaper_thread.join();
    let drain_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let inflight = registry
            .lock()
            .map(|r| r.inflight_warm_spawns)
            .unwrap_or(0);
        if inflight == 0 || Instant::now() >= drain_deadline {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    if let Ok(mut reg) = registry.lock() {
        reg.terminate_all();
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_handles_equal_mismatch_and_lengths() {
        assert!(constant_time_eq(b"sfk_abcdef123", b"sfk_abcdef123"));
        assert!(!constant_time_eq(b"sfk_abcdef123", b"sfk_abcdef124"));
        assert!(!constant_time_eq(b"sfk_abcdef", b"sfk_abcdef123"));
        assert!(!constant_time_eq(b"", b"a"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn parse_serve_api_args_enforces_bounds_and_help() {
        assert_eq!(parse_serve_api_args(&["--help".to_string()]).err(), Some(0));
        assert_eq!(
            parse_serve_api_args(&["--max-sessions=0".to_string()]).err(),
            Some(2)
        );
        assert_eq!(
            parse_serve_api_args(&["--max-sessions=65".to_string()]).err(),
            Some(2)
        );
        assert_eq!(
            parse_serve_api_args(&["--engine=phantom".to_string()]).err(),
            Some(2)
        );
        assert_eq!(
            parse_serve_api_args(&["--host=0.0.0.0".to_string()]).err(),
            Some(2)
        );
        assert_eq!(
            parse_serve_api_args(&["--warm-pool=5".to_string()]).err(),
            Some(2)
        );
        assert_eq!(
            parse_serve_api_args(&["--warm-pool=-1".to_string()]).err(),
            Some(2)
        );
        assert_eq!(parse_warm_pool_size("0").ok(), Some(0));
        assert_eq!(parse_warm_pool_size("4").ok(), Some(4));
        assert!(parse_warm_pool_size("5").is_err());
        for empty_flag in [
            "--moli=",
            "--chrome=",
            "--state-file=",
            "--profiles-dir=",
            "--output-dir=",
            "--token-file=",
            "--warm-pool=",
        ] {
            assert_eq!(
                parse_serve_api_args(&[empty_flag.to_string()]).err(),
                Some(2),
                "expected {} to fail with exit code 2",
                empty_flag
            );
        }

        let fake_moli = env::temp_dir().join("sessfork_api_test_moli_dummy");
        let _ = fs::write(&fake_moli, b"dummy");
        let cfg = parse_serve_api_args(&[
            format!("--moli={}", fake_moli.display()),
            "--port=0".to_string(),
            "--max-sessions=4".to_string(),
            "--warm-pool=2".to_string(),
            "--idle-timeout-secs=60".to_string(),
            "--block-private-networks".to_string(),
        ])
        .expect("valid serve-api args");
        assert_eq!(cfg.max_sessions, 4);
        assert_eq!(cfg.warm_pool_size, 2);
        assert_eq!(cfg.idle_timeout, Some(Duration::from_secs(60)));
        assert!(cfg.block_private_networks);
        let _ = fs::remove_file(&fake_moli);
    }

    #[test]
    fn cdp_cookie_conversion_enforces_domain_allowlist() {
        let allowed = vec!["example.com".to_string()];
        let good = json!({
            "name": "sid",
            "value": "SECRET_A",
            "domain": ".app.example.com",
            "path": "/",
            "httpOnly": true,
            "secure": true,
            "sameSite": "lax"
        });
        let foreign = json!({
            "name": "evil",
            "value": "SECRET_B",
            "domain": ".attacker.com",
            "path": "/"
        });
        let c1 = cdp_cookie_to_playwright(&good, &allowed).expect("allowed domain");
        assert_eq!(c1.domain, ".app.example.com");
        assert_eq!(c1.same_site.as_deref(), Some("Lax"));
        assert!(cdp_cookie_to_playwright(&foreign, &allowed).is_none());
    }

    #[test]
    fn connection_header_keep_alive_semantics_match_rfc9112() {
        assert!(connection_header_allows_keep_alive("HTTP/1.1", None));
        assert!(connection_header_allows_keep_alive(
            "HTTP/1.1",
            Some("keep-alive")
        ));
        assert!(!connection_header_allows_keep_alive(
            "HTTP/1.1",
            Some("close")
        ));
        assert!(!connection_header_allows_keep_alive(
            "HTTP/1.1",
            Some("keep-alive, Close")
        ));
        assert!(!connection_header_allows_keep_alive("HTTP/1.0", None));
        assert!(connection_header_allows_keep_alive(
            "HTTP/1.0",
            Some("Keep-Alive")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn http_keep_alive_reuses_single_stream_and_closes_on_close_or_unauth() {
        use std::os::unix::io::FromRawFd;

        let base = env::temp_dir().join(format!("sf_api_ka_{}", std::process::id()));
        let _ = fs::create_dir_all(&base);
        let cfg = ServeApiConfig {
            port: 18999,
            default_engine: ApiEngine::Moli,
            moli_bin: None,
            chrome_bin: None,
            root_state_path: base.join("state.json"),
            profiles_dir: base.join("profiles"),
            output_dir: base.join("out"),
            sessions_dir: base.join("sessions"),
            token_file: base.join("token"),
            max_sessions: 4,
            warm_pool_size: 0,
            idle_timeout: None,
            block_private_networks: false,
        };
        let reg = Arc::new(Mutex::new(SessionRegistry::new(cfg)));

        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) },
            0
        );
        // SAFETY: `socketpair` returned two owned stream descriptors.
        let srv_stream = unsafe { TcpStream::from_raw_fd(fds[0]) };
        let mut cli_stream = unsafe { TcpStream::from_raw_fd(fds[1]) };

        let reg_bg = Arc::clone(&reg);
        let srv = thread::spawn(move || {
            handle_http_connection(srv_stream, 18999, "sfk_test_token", &reg_bg);
        });

        // Pipeline 2 authenticated HTTP/1.1 requests over 1 connection (2nd asks to close).
        let reqs = concat!(
            "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1:18999\r\nAuthorization: Bearer sfk_test_token\r\n\r\n",
            "GET /v1/sessions HTTP/1.1\r\nHost: 127.0.0.1:18999\r\nAuthorization: Bearer sfk_test_token\r\nConnection: close\r\n\r\n"
        );
        cli_stream
            .write_all(reqs.as_bytes())
            .expect("write pipelined reqs");
        let mut raw_resp = String::new();
        cli_stream
            .read_to_string(&mut raw_resp)
            .expect("read responses until close");
        srv.join().expect("join server handler");

        assert!(
            raw_resp.contains("Connection: keep-alive"),
            "resp={raw_resp}"
        );
        assert!(raw_resp.contains("Connection: close"), "resp={raw_resp}");
        assert!(raw_resp.contains("\"activeSessions\":0"), "resp={raw_resp}");
        assert!(raw_resp.contains("\"sessions\":[]"), "resp={raw_resp}");

        let _ = fs::remove_dir_all(&base);
    }
}
