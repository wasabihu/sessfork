//! Pure-std 2-phase non-blocking human takeover (`browser_handoff`) engine.
//!
//! Spawns a temporary isolated Chromium window bound to a fresh `0700` `--user-data-dir`,
//! hydrates only the domain-scoped state for the current tab, lets the user complete manual
//! verification/login without blocking MCP tool timeouts, and pulls back strictly domain-scoped
//! cookies + isolated-world `localStorage` with zero credential echo.

use crate::api_server::{
    cdp_cookie_to_playwright, fill_csprng_bytes, find_headless_chrome_binary, find_or_create_target,
};
use crate::cdp::CdpPipeClient;
use crate::native_host::{
    ensure_dir_no_symlink, host_matches_domain, normalize_same_site, origin_host,
    sanitize_cookie_domain, validate_domain,
};
use crate::profile::LoadedProfile;
use crate::storage::{
    build_local_storage_init_script, cookies_to_cdp_params_with_stats, normalize_origin,
    LocalStorageItem, OriginState, PlaywrightCookie, StorageState,
};
#[cfg(windows)]
use crate::ws_cdp::Win32JobGuard;
use crate::ws_cdp::{parse_loopback_cdp_endpoint, resolve_loopback_cdp_ws};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;

pub const DEFAULT_HANDOFF_TIMEOUT_SECS: u64 = 600;
pub const MIN_HANDOFF_TIMEOUT_SECS: u64 = 60;
pub const MAX_HANDOFF_TIMEOUT_SECS: u64 = 3_600;
pub const HANDOFF_START_COOLDOWN: Duration = Duration::from_secs(2);
pub const MAX_ALLOW_DOMAINS: usize = 16;

const HANDOFF_CDP_TIMEOUT: Duration = Duration::from_secs(15);
const HANDOFF_ISOLATED_WORLD: &str = "__sessfork_handoff_isolated";

pub fn parse_handoff_timeout_secs(raw: &str) -> Result<Duration, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "handoff timeout must not be empty (expected {}..={})",
            MIN_HANDOFF_TIMEOUT_SECS, MAX_HANDOFF_TIMEOUT_SECS
        ));
    }
    let secs: u64 = trimmed.parse().map_err(|_| {
        format!(
            "invalid --handoff-timeout-secs '{}': expected integer in {}..={}",
            trimmed, MIN_HANDOFF_TIMEOUT_SECS, MAX_HANDOFF_TIMEOUT_SECS
        )
    })?;
    if !(MIN_HANDOFF_TIMEOUT_SECS..=MAX_HANDOFF_TIMEOUT_SECS).contains(&secs) {
        return Err(format!(
            "--handoff-timeout-secs {} out of range (expected {}..={})",
            secs, MIN_HANDOFF_TIMEOUT_SECS, MAX_HANDOFF_TIMEOUT_SECS
        ));
    }
    Ok(Duration::from_secs(secs))
}

pub fn validate_http_handoff_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(
            "browser_handoff requires an active http:// or https:// tab URL (none loaded)"
                .to_string(),
        );
    }
    let rest = if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else {
        return Err(format!(
            "Refusing browser_handoff on unsupported URL scheme '{}': only http:// and https:// pages are permitted",
            sanitize_url_for_receipt(trimmed)
        ));
    };
    let authority = rest.split(&['/', '?', '#'][..]).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || origin_host(trimmed).is_none() {
        return Err("Refusing browser_handoff on invalid or userinfo-bearing URL".to_string());
    }
    Ok(trimmed.to_string())
}

pub fn sanitize_url_for_receipt(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_q_f = match trimmed.find(&['?', '#'][..]) {
        Some(idx) => &trimmed[..idx],
        None => trimmed,
    };
    if let Some((scheme, rest)) = without_q_f.split_once("://") {
        let (auth, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        let clean_auth = auth.rsplit('@').next().unwrap_or(auth);
        format!("{}://{}{}", scheme, clean_auth, path)
    } else {
        without_q_f.to_string()
    }
}

pub fn sanitize_reason(raw: Option<&str>) -> Option<String> {
    let text = raw?.trim();
    if text.is_empty() {
        return None;
    }
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(240)
        .collect();
    let final_s = cleaned.trim().to_string();
    if final_s.is_empty() {
        None
    } else {
        Some(final_s)
    }
}

pub fn validated_handoff_end_host(end_url: &str) -> Option<String> {
    let host = origin_host(end_url)?;
    validate_domain(&host).ok()
}

pub fn parse_allow_domains(raw: Option<&Value>) -> Result<Vec<String>, String> {
    let Some(val) = raw else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let arr = val
        .as_array()
        .ok_or_else(|| "Parameter 'allowDomains' must be an array of domain strings".to_string())?;
    if arr.len() > MAX_ALLOW_DOMAINS {
        return Err(format!(
            "Parameter 'allowDomains' exceeds max {} entries",
            MAX_ALLOW_DOMAINS
        ));
    }
    let mut set = BTreeSet::new();
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| "Each entry in 'allowDomains' must be a string".to_string())?;
        let valid = validate_domain(s)?;
        set.insert(valid);
    }
    Ok(set.into_iter().collect())
}

pub fn raw_cdp_cookie_unfiltered(raw: &Value) -> Option<PlaywrightCookie> {
    let name = raw.get("name").and_then(|v| v.as_str())?.trim();
    if name.is_empty() {
        return None;
    }
    let value = raw.get("value").and_then(|v| v.as_str())?;
    let dom_raw = raw.get("domain").and_then(|v| v.as_str())?;
    let domain = sanitize_cookie_domain(dom_raw)?;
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

pub fn find_headed_browser_binary(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(format!(
            "Specified --headed-browser binary not found: {}",
            p.display()
        ));
    }
    if let Ok(env_p) = env::var("SESSFORK_HEADED_BROWSER_PATH") {
        let trimmed = env_p.trim();
        if !trimmed.is_empty()
            && !trimmed.eq_ignore_ascii_case("none")
            && !trimmed.eq_ignore_ascii_case("system")
        {
            let pb = PathBuf::from(trimmed);
            if pb.is_file() {
                return Ok(pb);
            }
            return Err(format!(
                "Specified SESSFORK_HEADED_BROWSER_PATH binary not found: {}",
                pb.display()
            ));
        }
    }
    if env::var("SESSFORK_HANDOFF_HEADLESS").as_deref() == Ok("1") {
        return find_headless_chrome_binary(None);
    }

    #[cfg(target_os = "macos")]
    let sys_candidates: Vec<PathBuf> = vec![
        PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        PathBuf::from("/Applications/Chromium.app/Contents/MacOS/Chromium"),
        PathBuf::from("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
        PathBuf::from("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
    ];
    #[cfg(all(unix, not(target_os = "macos")))]
    let sys_candidates: Vec<PathBuf> = vec![
        PathBuf::from("/usr/bin/google-chrome"),
        PathBuf::from("/usr/bin/chromium"),
        PathBuf::from("/usr/bin/chromium-browser"),
        PathBuf::from("/usr/bin/microsoft-edge"),
        PathBuf::from("/usr/bin/brave-browser"),
    ];
    #[cfg(windows)]
    let sys_candidates: Vec<PathBuf> = {
        let mut cands = vec![
            PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            PathBuf::from(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
            PathBuf::from(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
            PathBuf::from(r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"),
        ];
        if let Ok(local_app) = env::var("LOCALAPPDATA") {
            let t = local_app.trim();
            if !t.is_empty() {
                cands.push(Path::new(t).join(r"Google\Chrome\Application\chrome.exe"));
                cands.push(Path::new(t).join(r"Chromium\Application\chrome.exe"));
            }
        }
        cands
    };

    for cand in sys_candidates {
        if cand.is_file() {
            return Ok(cand);
        }
    }
    Err(
        "Could not locate a headed desktop Chromium/Chrome/Edge/Brave binary for browser_handoff (pass --headed-browser <PATH> or set SESSFORK_HEADED_BROWSER_PATH)"
            .to_string(),
    )
}

pub struct ActiveHandoff {
    pub handoff_id: String,
    pub tab_target_id: String,
    pub source_context_name: String,
    pub start_url: String,
    pub cdp: Option<CdpPipeClient>,
    pub cdp_session_id: String,
    pub temp_dir: PathBuf,
    pub child: Child,
    reaped: bool,
    terminated: bool,
    #[cfg(windows)]
    _job: Option<Win32JobGuard>,
    pub expires_at: Instant,
}

pub struct HandoffLaunchRequest<'a> {
    pub headed_bin: &'a Path,
    pub handoff_root: &'a Path,
    pub tab_target_id: &'a str,
    pub source_context_name: &'a str,
    pub start_url: &'a str,
    pub initial_state: &'a StorageState,
    pub profile: Option<&'a LoadedProfile>,
    pub timeout: Duration,
    pub wait_for_load: bool,
}

impl ActiveHandoff {
    pub fn is_expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }

    pub fn remaining_secs(&self, now: Instant) -> u64 {
        self.expires_at.saturating_duration_since(now).as_secs()
    }

    pub fn is_window_alive(&mut self) -> bool {
        if self.reaped {
            return false;
        }
        match self.child.try_wait() {
            Ok(None) => true,
            Ok(Some(_)) => {
                self.reaped = true;
                false
            }
            Err(_) => false,
        }
    }

    pub fn query_current_url(&self) -> Option<String> {
        let cdp = self.cdp.as_ref()?;
        if cdp.is_closed() {
            return None;
        }
        let tree = cdp
            .call(
                "Page.getFrameTree",
                json!({}),
                Some(&self.cdp_session_id),
                HANDOFF_CDP_TIMEOUT,
            )
            .ok()?;
        tree.pointer("/frameTree/frame/url")
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
    }

    pub fn cleanup(&mut self) {
        if self.terminated {
            return;
        }
        self.terminated = true;
        drop(self.cdp.take());
        if !self.reaped {
            #[cfg(unix)]
            {
                let pid = self.child.id() as libc::pid_t;
                if pid > 0 {
                    // SAFETY: The spawned handoff browser is placed in its own process group (`setpgid(0, 0)`)
                    // and has not yet been reaped (`!self.reaped`), pinning `pid` in the kernel.
                    unsafe {
                        let _ = libc::killpg(pid, libc::SIGKILL);
                    }
                }
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.reaped = true;
        }
        if !self.temp_dir.as_os_str().is_empty() {
            let _ = fs::remove_dir_all(&self.temp_dir);
        }
    }
}

impl Drop for ActiveHandoff {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn generate_handoff_id() -> Result<String, String> {
    let mut raw = [0u8; 8];
    fill_csprng_bytes(&mut raw)?;
    let mut out = String::from("ho_");
    for b in raw {
        use std::fmt::Write as _;
        let _ = write!(out, "{:02x}", b);
    }
    Ok(out)
}

#[cfg(windows)]
type HandoffJobGuard = Win32JobGuard;
#[cfg(not(windows))]
type HandoffJobGuard = ();

#[cfg(windows)]
fn bind_handoff_job(child: &Child) -> Result<Option<HandoffJobGuard>, String> {
    Win32JobGuard::bind_child(child).map(Some)
}

#[cfg(not(windows))]
fn bind_handoff_job(_child: &Child) -> Result<Option<HandoffJobGuard>, String> {
    Ok(None)
}

pub fn launch_handoff_window(req: HandoffLaunchRequest<'_>) -> Result<ActiveHandoff, String> {
    let validated_url = validate_http_handoff_url(req.start_url)?;
    let proxy_ref = req.profile.and_then(|p| p.proxy.as_ref());
    if proxy_ref.is_some_and(|p| p.has_auth()) {
        return Err(
            "browser_handoff currently refuses proxies with embedded username/password credentials to avoid OS process argv exposure"
                .to_string(),
        );
    }

    ensure_dir_no_symlink(req.handoff_root, true)?;
    let handoff_id = generate_handoff_id()?;
    let temp_dir = req.handoff_root.join(&handoff_id);
    ensure_dir_no_symlink(&temp_dir, true)?;

    let headless_test_mode = env::var("SESSFORK_HANDOFF_HEADLESS").as_deref() == Ok("1");
    let mut cmd = Command::new(req.headed_bin);
    cmd.arg(format!("--user-data-dir={}", temp_dir.display()))
        .arg("--remote-debugging-address=127.0.0.1")
        .arg("--remote-debugging-port=0")
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--disable-background-networking");

    if headless_test_mode {
        cmd.arg("--headless=new");
    } else {
        cmd.arg("--new-window");
    }

    if let Some(p) = req.profile {
        let lang = p.config.locale.as_deref().or_else(|| {
            p.config
                .accept_language
                .as_deref()
                .and_then(|s| s.split([',', ';']).next())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
        if let Some(l) = lang {
            cmd.arg(format!("--lang={}", l));
        }
    }
    if let Some(p) = proxy_ref {
        cmd.arg(format!("--proxy-server={}", p.redacted_url()));
        if let Some(bypass) = p.bypass_list() {
            cmd.arg(format!("--proxy-bypass-list={}", bypass));
        }
    }
    cmd.arg("about:blank")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    if headless_test_mode {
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

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_dir_all(&temp_dir);
            return Err(format!(
                "Failed to launch handoff browser ({}): {}",
                req.headed_bin.display(),
                e
            ));
        }
    };

    let cleanup_failed_spawn = |child: &mut Child, dir: &Path| {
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
        let _ = fs::remove_dir_all(dir);
    };

    let _job = match bind_handoff_job(&child) {
        Ok(j) => j,
        Err(e) => {
            cleanup_failed_spawn(&mut child, &temp_dir);
            return Err(e);
        }
    };

    let active_port_file = temp_dir.join("DevToolsActivePort");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut discovered_port: Option<u16> = None;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            cleanup_failed_spawn(&mut child, &temp_dir);
            return Err(format!(
                "Handoff browser exited prematurely with status {} before opening DevToolsActivePort",
                status
            ));
        }
        if let Ok(raw) = fs::read_to_string(&active_port_file) {
            let mut lines = raw.lines();
            if let (Some(p_line), Some(ws_line)) = (lines.next(), lines.next()) {
                if let Ok(p) = p_line.trim().parse::<u16>() {
                    if p > 0 && ws_line.trim().starts_with('/') {
                        discovered_port = Some(p);
                        break;
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(30));
    }

    let Some(port) = discovered_port else {
        cleanup_failed_spawn(&mut child, &temp_dir);
        return Err("Timed out waiting for handoff browser DevToolsActivePort".to_string());
    };

    let cdp_http_url = format!("http://127.0.0.1:{}", port);
    let setup_res: Result<(CdpPipeClient, String), String> = (|| {
        let ep = parse_loopback_cdp_endpoint(&cdp_http_url)?;
        let _ = resolve_loopback_cdp_ws(&ep, Duration::from_secs(5))?;
        let cdp = CdpPipeClient::connect_external_cdp(&cdp_http_url)?;
        let (_target_id, session_id) = find_or_create_target(&cdp, None)?;
        for domain in ["Page.enable", "DOM.enable", "Runtime.enable"] {
            let _ = cdp.call(domain, json!({}), Some(&session_id), HANDOFF_CDP_TIMEOUT);
        }

        let cookie_batch = cookies_to_cdp_params_with_stats(&req.initial_state.cookies);
        if cookie_batch.dropped_invalid > 0 {
            eprintln!(
                "sessfork-mcp handoff: dropped {} invalid cookie(s) before Storage.setCookies",
                cookie_batch.dropped_invalid
            );
        }
        let cdp_cookies = cookie_batch.cookies;
        if !cdp_cookies.is_empty() {
            cdp.call(
                "Storage.setCookies",
                json!({ "cookies": cdp_cookies }),
                None,
                HANDOFF_CDP_TIMEOUT,
            )?;
        }
        if !req.initial_state.origins.is_empty() {
            let init_src = build_local_storage_init_script(&req.initial_state.origins, 1);
            let _ = cdp.call(
                "Page.addScriptToEvaluateOnNewDocument",
                json!({ "source": init_src, "worldName": HANDOFF_ISOLATED_WORLD }),
                Some(&session_id),
                HANDOFF_CDP_TIMEOUT,
            );
        }

        if let Some(p) = req.profile {
            if let Some(ref tz) = p.config.timezone {
                cdp.call(
                    "Emulation.setTimezoneOverride",
                    json!({ "timezoneId": tz }),
                    Some(&session_id),
                    HANDOFF_CDP_TIMEOUT,
                )?;
            }
            if let Some(ref loc) = p.config.locale {
                cdp.call(
                    "Emulation.setLocaleOverride",
                    json!({ "locale": loc }),
                    Some(&session_id),
                    HANDOFF_CDP_TIMEOUT,
                )?;
            }
            if let Some(ref lang) = p.config.accept_language {
                let ua = cdp
                    .call("Browser.getVersion", json!({}), None, HANDOFF_CDP_TIMEOUT)
                    .ok()
                    .and_then(|v| {
                        v.get("userAgent")
                            .and_then(|u| u.as_str())
                            .map(ToString::to_string)
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "Mozilla/5.0".to_string());
                cdp.call(
                    "Emulation.setUserAgentOverride",
                    json!({ "userAgent": ua, "acceptLanguage": lang }),
                    Some(&session_id),
                    HANDOFF_CDP_TIMEOUT,
                )?;
            }
            if let Some(ref geo) = p.config.geolocation {
                cdp.call(
                    "Emulation.setGeolocationOverride",
                    json!({
                        "latitude": geo.latitude,
                        "longitude": geo.longitude,
                        "accuracy": geo.accuracy.unwrap_or(50.0),
                    }),
                    Some(&session_id),
                    HANDOFF_CDP_TIMEOUT,
                )?;
            }
        }

        let prev_seq = cdp.current_load_seq(&session_id);
        let _ = cdp.call(
            "Page.navigate",
            json!({ "url": &validated_url }),
            Some(&session_id),
            HANDOFF_CDP_TIMEOUT,
        )?;
        if req.wait_for_load {
            let _ = cdp.wait_for_load_advance(&session_id, prev_seq, Duration::from_secs(8));
            let ready_deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < ready_deadline {
                let st = cdp
                    .call(
                        "Runtime.evaluate",
                        json!({
                            "expression": "document.readyState",
                            "returnByValue": true,
                        }),
                        Some(&session_id),
                        Duration::from_secs(2),
                    )
                    .ok()
                    .and_then(|v| {
                        v.pointer("/result/value")
                            .and_then(|s| s.as_str())
                            .map(ToString::to_string)
                    })
                    .unwrap_or_default();
                if matches!(st.as_str(), "interactive" | "complete") {
                    break;
                }
                thread::sleep(Duration::from_millis(80));
            }
        }
        Ok((cdp, session_id))
    })();

    let (cdp, cdp_session_id) = match setup_res {
        Ok(pair) => pair,
        Err(e) => {
            cleanup_failed_spawn(&mut child, &temp_dir);
            return Err(format!(
                "Failed to initialize handoff browser window: {}",
                e
            ));
        }
    };

    let now = Instant::now();
    Ok(ActiveHandoff {
        handoff_id,
        tab_target_id: req.tab_target_id.to_string(),
        source_context_name: req.source_context_name.to_string(),
        start_url: validated_url,
        cdp: Some(cdp),
        cdp_session_id,
        temp_dir,
        child,
        reaped: false,
        terminated: false,
        #[cfg(windows)]
        _job,
        expires_at: now + req.timeout,
    })
}

pub struct HandoffCollectedState {
    pub end_url: String,
    pub allowed_domains: Vec<String>,
    pub state: StorageState,
    pub dropped_foreign_cookies: usize,
}

pub fn collect_handoff_state(
    ho: &ActiveHandoff,
    extra_allow_domains: &[String],
) -> Result<HandoffCollectedState, String> {
    let cdp = ho
        .cdp
        .as_ref()
        .filter(|c| !c.is_closed())
        .ok_or_else(|| "Handoff browser CDP connection is closed".to_string())?;

    let tree = cdp.call(
        "Page.getFrameTree",
        json!({}),
        Some(&ho.cdp_session_id),
        HANDOFF_CDP_TIMEOUT,
    )?;
    let frame_id = tree
        .pointer("/frameTree/frame/id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let raw_end_url = tree
        .pointer("/frameTree/frame/url")
        .and_then(|v| v.as_str())
        .unwrap_or(&ho.start_url)
        .to_string();
    let end_url = validate_http_handoff_url(&raw_end_url).unwrap_or_else(|_| ho.start_url.clone());

    let mut allowed_set = BTreeSet::new();
    if let Some(h) = origin_host(&ho.start_url) {
        allowed_set.insert(h);
    }
    if let Some(h) = validated_handoff_end_host(&end_url) {
        allowed_set.insert(h);
    }
    for d in extra_allow_domains {
        allowed_set.insert(d.clone());
    }
    let allowed_domains: Vec<String> = allowed_set.into_iter().collect();

    let cookies_resp = cdp.call("Storage.getCookies", json!({}), None, HANDOFF_CDP_TIMEOUT)?;
    let raw_cookies = cookies_resp
        .get("cookies")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let mut kept_cookies = Vec::new();
    let mut dropped_foreign_cookies = 0usize;
    for rc in raw_cookies {
        if let Some(c) = cdp_cookie_to_playwright(rc, &allowed_domains) {
            kept_cookies.push(c);
        } else if rc
            .get("name")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty())
        {
            dropped_foreign_cookies += 1;
        }
    }

    let mut origins = Vec::new();
    if !frame_id.is_empty() {
        if let Some(end_host) = origin_host(&end_url) {
            if allowed_domains
                .iter()
                .any(|d| host_matches_domain(&end_host, d))
            {
                if let Some(items) = read_isolated_local_storage(cdp, &ho.cdp_session_id, &frame_id)
                {
                    if !items.is_empty() {
                        origins.push(OriginState {
                            origin: normalize_origin(&end_url),
                            local_storage: items,
                        });
                    }
                }
            }
        }
    }

    Ok(HandoffCollectedState {
        end_url,
        allowed_domains,
        state: StorageState {
            cookies: kept_cookies,
            origins,
        },
        dropped_foreign_cookies,
    })
}

fn read_isolated_local_storage(
    cdp: &CdpPipeClient,
    session_id: &str,
    frame_id: &str,
) -> Option<Vec<LocalStorageItem>> {
    let world = cdp
        .call(
            "Page.createIsolatedWorld",
            json!({
                "frameId": frame_id,
                "worldName": HANDOFF_ISOLATED_WORLD,
            }),
            Some(session_id),
            HANDOFF_CDP_TIMEOUT,
        )
        .ok()?;
    let ctx_id = world.get("executionContextId").and_then(|v| v.as_i64())?;
    let eval = cdp
        .call(
            "Runtime.evaluate",
            json!({
                "expression": "JSON.stringify(Object.entries(window.localStorage || {}))",
                "contextId": ctx_id,
                "returnByValue": true,
            }),
            Some(session_id),
            HANDOFF_CDP_TIMEOUT,
        )
        .ok()?;
    let raw_json = eval.pointer("/result/value").and_then(|v| v.as_str())?;
    let pairs: Vec<(String, String)> = serde_json::from_str(raw_json).ok()?;
    Some(
        pairs
            .into_iter()
            .filter(|(k, _)| !k.is_empty())
            .map(|(name, value)| LocalStorageItem { name, value })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_handoff_timeout_enforces_range() {
        assert_eq!(
            parse_handoff_timeout_secs("600").expect("default 600"),
            Duration::from_secs(600)
        );
        assert_eq!(
            parse_handoff_timeout_secs(" 60 ").expect("min 60"),
            Duration::from_secs(60)
        );
        assert_eq!(
            parse_handoff_timeout_secs("3600").expect("max 3600"),
            Duration::from_secs(3600)
        );
        for bad in ["", "0", "59", "3601", "-1", "abc"] {
            assert!(
                parse_handoff_timeout_secs(bad).is_err(),
                "expected '{}' to fail",
                bad
            );
        }
    }

    #[test]
    fn validate_http_handoff_url_rejects_unsafe_schemes_and_userinfo() {
        assert!(validate_http_handoff_url("https://example.com/login?next=1").is_ok());
        assert!(validate_http_handoff_url("http://127.0.0.1:8080/challenge").is_ok());

        for bad in [
            "",
            "about:blank",
            "file:///etc/passwd",
            "chrome://settings",
            "javascript:alert(1)",
            "data:text/html,hi",
            "https://user:pass@example.com/login",
            "http://",
        ] {
            assert!(
                validate_http_handoff_url(bad).is_err(),
                "expected '{}' to fail",
                bad
            );
        }
    }

    #[test]
    fn sanitize_url_for_receipt_strips_query_fragment_and_userinfo() {
        assert_eq!(
            sanitize_url_for_receipt("https://alice:SECRET@app.example.com:8443/cb?code=XYZ#tok"),
            "https://app.example.com:8443/cb"
        );
        assert_eq!(
            sanitize_url_for_receipt("http://127.0.0.1:9000/challenge?q=1"),
            "http://127.0.0.1:9000/challenge"
        );
    }

    #[test]
    fn parse_allow_domains_blocks_public_suffixes_and_bad_types() {
        let ok = parse_allow_domains(Some(&json!(["auth.example.com", "sso.example.com"])))
            .expect("valid domains");
        assert_eq!(ok, vec!["auth.example.com", "sso.example.com"]);

        for bad in [
            json!("example.com"),
            json!(["co.uk"]),
            json!(["com"]),
            json!([123]),
            json!(["user:pass@example.com"]),
        ] {
            assert!(
                parse_allow_domains(Some(&bad)).is_err(),
                "expected {:?} to fail",
                bad
            );
        }
    }

    #[test]
    fn validated_handoff_end_host_rejects_public_suffixes() {
        assert_eq!(
            validated_handoff_end_host("https://app.example.com/done").as_deref(),
            Some("app.example.com")
        );
        assert_eq!(validated_handoff_end_host("https://github.io/"), None);
        assert_eq!(validated_handoff_end_host("https://co.uk/login"), None);
    }
}
