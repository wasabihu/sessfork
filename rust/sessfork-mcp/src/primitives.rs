//! Zero-upward-dependency foundational primitives shared across `sessfork-mcp` modules.
//!
//! Hosts CSPRNG, safe 0700/0600 symlink-rejecting filesystem helpers, origin/domain validation,
//! loopback URL/authority validation, base64 decoding, idle-timeout parsing, and binary discovery
//! so sibling modules form a clean acyclic DAG without inverted or circular edges.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::io::Read;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;

pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 300;
pub const MAX_IDLE_TIMEOUT_SECS: u64 = 86_400;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
pub(crate) fn next_tmp_seq() -> u64 {
    TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// CSPRNG
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Idle timeout parsing
// ---------------------------------------------------------------------------

/// Parse `--idle-timeout-secs` / `SESSFORK_MOLI_IDLE_TIMEOUT_SECS` (`0` disables idle reaping;
/// `1..=86400` sets the inactivity window). Fails closed on empty, negative, or oversized values.
pub fn parse_idle_timeout_secs(raw: &str) -> Result<Option<Duration>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("idle timeout must not be empty (use 0 to disable, or 1..=86400)".to_string());
    }
    let secs: u64 = trimmed.parse().map_err(|_| {
        format!(
            "invalid idle timeout '{}': expected an integer in 0..={}",
            trimmed, MAX_IDLE_TIMEOUT_SECS
        )
    })?;
    if secs == 0 {
        return Ok(None);
    }
    if secs > MAX_IDLE_TIMEOUT_SECS {
        return Err(format!(
            "idle timeout {} exceeds maximum {} seconds (24h)",
            secs, MAX_IDLE_TIMEOUT_SECS
        ));
    }
    Ok(Some(Duration::from_secs(secs)))
}

// ---------------------------------------------------------------------------
// Home directory, path normalization, and browser binary discovery
// ---------------------------------------------------------------------------

pub(crate) fn default_home_dir() -> PathBuf {
    if let Ok(override_home) = env::var("SESSFORK_HOME") {
        let trimmed = override_home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    #[cfg(windows)]
    {
        if let Ok(h) = env::var("USERPROFILE") {
            let trimmed = h.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        if let Ok(h) = env::var("HOME") {
            let trimmed = h.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(h) = env::var("HOME") {
            let trimmed = h.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        if let Ok(h) = env::var("USERPROFILE") {
            let trimmed = h.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
    }
    PathBuf::from(".")
}

/// Strip Windows extended-length verbatim path prefixes (`\\?\` / `\\?\UNC\`) produced by
/// `fs::canonicalize`, which break Chrome Native Messaging manifests and Node/Electron MCP configs.
pub(crate) fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{unc}"));
        }
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(stripped);
        }
    }
    path.to_path_buf()
}

#[cfg(any(windows, test))]
pub(crate) fn local_app_data_moli_candidates(local_app_data: &Path) -> Vec<PathBuf> {
    vec![
        // Official `moli-installer.ps1` default location: `%LOCALAPPDATA%\Moli\bin\moli.exe`
        local_app_data.join("Moli").join("bin").join("moli.exe"),
        local_app_data.join("moli").join("moli.exe"),
        local_app_data
            .join("Programs")
            .join("Moli")
            .join("bin")
            .join("moli.exe"),
        local_app_data
            .join("Programs")
            .join("moli")
            .join("moli.exe"),
    ]
}

pub(crate) fn find_moli_binary(explicit: Option<&str>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Ok(pb);
        }
        return Err(format!(
            "Specified --moli binary not found: {}",
            pb.display()
        ));
    }
    if let Ok(env_p) = env::var("SESSFORK_MOLI_PATH") {
        let pb = PathBuf::from(env_p.trim());
        if pb.is_file() {
            return Ok(pb);
        }
    }
    let bin_name = if cfg!(windows) { "moli.exe" } else { "moli" };
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(bin_name);
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    let home = default_home_dir();
    let mut candidates = vec![
        home.join(".local").join("bin").join(bin_name),
        home.join(".cargo").join("bin").join(bin_name),
    ];
    #[cfg(unix)]
    {
        candidates.push(PathBuf::from("/opt/homebrew/bin/moli"));
        candidates.push(PathBuf::from("/usr/local/bin/moli"));
        // Handle profile-isolated HOME on macOS by also probing /Users/<USER>/.local/bin/moli.
        if let Ok(user) = env::var("USER") {
            let trimmed = user.trim();
            if !trimmed.is_empty()
                && !trimmed.contains("..")
                && trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                candidates.push(Path::new("/Users").join(trimmed).join(".local/bin/moli"));
            }
        }
    }
    #[cfg(windows)]
    {
        if let Ok(local_app) = env::var("LOCALAPPDATA") {
            let trimmed = local_app.trim();
            if !trimmed.is_empty() {
                candidates.extend(local_app_data_moli_candidates(Path::new(trimmed)));
            }
        }
    }
    for cand in candidates {
        if cand.is_file() {
            return Ok(cand);
        }
    }
    if cfg!(windows) {
        Err("Could not locate `moli.exe`. Install via PowerShell:\n  powershell -ExecutionPolicy ByPass -c \"irm https://github.com/lexmount/moli/releases/latest/download/moli-installer.ps1 | iex\"\nor pass --moli <path>.".to_string())
    } else {
        Err("Could not locate `moli` binary. Install via `curl -fsSL https://github.com/lexmount/moli/releases/latest/download/moli-installer.sh | sh` or pass --moli <path>.".to_string())
    }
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

// ---------------------------------------------------------------------------
// Origin / domain normalization & allowlist matching
// ---------------------------------------------------------------------------

const UNSAFE_PUBLIC_SUFFIXES: &[&str] = &[
    // Multi-label country/registry eTLDs (aligned with src/sessfork/chrome.py & extension/popup.js)
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.cn",
    "net.cn",
    "org.cn",
    "gov.cn",
    "edu.cn",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "gov.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "ac.jp",
    "go.jp",
    "co.kr",
    "com.br",
    "com.hk",
    "com.tw",
    "com.sg",
    "gov.sg",
    "co.in",
    "co.nz",
    "co.za",
    "co.id",
    "co.il",
    "com.mx",
    "com.ar",
    "com.my",
    "com.tr",
    "com.vn",
    // Multi-tenant shared hosting & cloud public suffixes
    "github.io",
    "gitlab.io",
    "vercel.app",
    "netlify.app",
    "pages.dev",
    "workers.dev",
    "web.app",
    "firebaseapp.com",
    "herokuapp.com",
    "onrender.com",
    "fly.dev",
    "railway.app",
    "appspot.com",
    "run.app",
    "azurewebsites.net",
    "cloudfront.net",
    "amazonaws.com",
    "s3.amazonaws.com",
    "googleusercontent.com",
    "myshopify.com",
    "notion.site",
    "hf.space",
    "streamlit.app",
    "supabase.co",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "deno.dev",
    "replit.app",
    "replit.dev",
    "glitch.me",
    "surge.sh",
    "bitbucket.io",
    "azurestaticapps.net",
];

const GENERIC_SECOND_LEVEL_PREFIXES: &[&str] = &[
    "co", "com", "net", "org", "gov", "edu", "ac", "go", "or", "ne", "mil", "sch", "ltd", "plc",
    "me",
];

fn is_generic_second_level_cctld(host: &str) -> bool {
    let Some((first, second)) = host.split_once('.') else {
        return false;
    };
    !second.contains('.')
        && second.len() == 2
        && second.bytes().all(|b| b.is_ascii_lowercase())
        && GENERIC_SECOND_LEVEL_PREFIXES.contains(&first)
}

pub(crate) fn is_unsafe_public_suffix(host: &str) -> bool {
    UNSAFE_PUBLIC_SUFFIXES.contains(&host) || is_generic_second_level_cctld(host)
}

pub fn normalize_origin(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        let scheme_l = scheme.to_ascii_lowercase();
        let authority = rest
            .split(&['/', '?', '#'][..])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !authority.is_empty() {
            let clean_auth = match scheme_l.as_str() {
                "http" => authority.strip_suffix(":80").unwrap_or(&authority),
                "https" => authority.strip_suffix(":443").unwrap_or(&authority),
                _ => &authority,
            };
            return format!("{}://{}", scheme_l, clean_auth);
        }
    }
    trimmed.to_ascii_lowercase()
}

fn is_valid_rfc1123_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host == "localhost" || host.parse::<IpAddr>().is_ok() {
        return true;
    }
    if !host.contains('.') {
        return false;
    }
    host.split('.').all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
            && lbl
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

pub(crate) fn validate_domain(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err("Domain must be non-empty without whitespace or control chars".to_string());
    }
    let mut host = trimmed.to_ascii_lowercase();
    if let Some((scheme, rest)) = host.split_once("://") {
        if scheme != "http" && scheme != "https" {
            return Err(format!("Unsupported URL scheme '{scheme}'"));
        }
        host = rest.to_string();
    }
    let authority = host.split(&['/', '?', '#'][..]).next().unwrap_or("");
    if authority.contains('@') {
        return Err("Refusing domain/URL containing userinfo '@'".to_string());
    }
    let clean = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((inner, after)) = bracketed.split_once(']') else {
            return Err(format!("Invalid bracketed IPv6 domain '{authority}'"));
        };
        if !(after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok_and(|n| n > 0)))
        {
            return Err(format!("Invalid domain format '{authority}'"));
        }
        inner.to_string()
    } else if authority.parse::<IpAddr>().is_ok() {
        authority.to_string()
    } else {
        authority
            .split(':')
            .next()
            .unwrap_or("")
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_string()
    };

    if !is_valid_rfc1123_hostname(&clean) {
        return Err(format!("Invalid domain format '{clean}'"));
    }
    if clean != "localhost" && clean.parse::<IpAddr>().is_err() && is_unsafe_public_suffix(&clean) {
        return Err(format!(
            "Refusing overly broad public suffix '{clean}'; specify a concrete site domain"
        ));
    }
    Ok(clean)
}

pub(crate) fn sanitize_cookie_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F)
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed.contains("..")
        || trimmed.ends_with('.')
    {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let (leading_dot, bare) = if let Some(rest) = lower.strip_prefix('.') {
        (true, rest)
    } else {
        (false, lower.as_str())
    };
    if !is_valid_rfc1123_hostname(bare) {
        return None;
    }
    if leading_dot && (bare == "localhost" || bare.parse::<IpAddr>().is_ok()) {
        return None;
    }
    Some(if leading_dot {
        format!(".{bare}")
    } else {
        bare.to_string()
    })
}

pub(crate) fn host_matches_domain(host: &str, domain: &str) -> bool {
    let h = host
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let d = domain
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty() || d.is_empty() {
        return false;
    }
    // Never allow suffix matching on IP literals or localhost (e.g. `evil.127.0.0.1`).
    if d == "localhost" || d.parse::<IpAddr>().is_ok() {
        return h == d;
    }
    h == d || h.ends_with(&format!(".{d}"))
}

pub(crate) fn origin_host(origin: &str) -> Option<String> {
    let trimmed = origin.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return None;
    }
    let norm = normalize_origin(trimmed);
    let rest = norm
        .strip_prefix("https://")
        .or_else(|| norm.strip_prefix("http://"))?;
    let authority = rest.split(&['/', '?', '#'][..]).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let (inner, after) = bracketed.split_once(']')?;
        if !(after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok_and(|n| n > 0)))
        {
            return None;
        }
        inner
    } else if authority.parse::<IpAddr>().is_ok() {
        authority
    } else if let Some((h, p)) = authority.split_once(':') {
        if !p.parse::<u16>().is_ok_and(|n| n > 0) {
            return None;
        }
        h
    } else {
        authority
    };
    let lower = host.to_ascii_lowercase();
    if is_valid_rfc1123_hostname(&lower) {
        Some(lower)
    } else {
        None
    }
}

pub(crate) fn normalize_same_site(raw: Option<&str>) -> Option<String> {
    match raw?.trim().to_ascii_lowercase().as_str() {
        "strict" => Some("Strict".to_string()),
        "lax" => Some("Lax".to_string()),
        "none" | "no_restriction" => Some("None".to_string()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Safe symlink-rejecting filesystem primitives & state lock
// ---------------------------------------------------------------------------

pub(crate) fn normalize_parent_dir(target: &Path) -> &Path {
    match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

pub(crate) fn ensure_dir_no_symlink(dir: &Path, enforce_private: bool) -> Result<(), String> {
    if fs::symlink_metadata(dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(format!("Refusing symlinked directory '{}'", dir.display()));
    }
    #[cfg(unix)]
    {
        if !dir.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            if enforce_private {
                builder.mode(0o700);
            }
            builder
                .create(dir)
                .map_err(|e| format!("Failed to create '{}': {e}", dir.display()))?;
        }
        let meta = fs::symlink_metadata(dir)
            .map_err(|e| format!("Failed to stat '{}': {e}", dir.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "Path '{}' is not a regular directory",
                dir.display()
            ));
        }
        if enforce_private {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("Failed to enforce 0700 on '{}': {e}", dir.display()))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = enforce_private;
        fs::create_dir_all(dir)
            .map_err(|e| format!("Failed to create '{}': {e}", dir.display()))?;
    }
    Ok(())
}

/// Atomically write `target` using an unpredictable `create_new(true)` sibling temp file.
/// When `enforce_private` is true (session credential files), locks directory to `0700` and
/// file to `0600` on Unix; when false (public config files like `mcp.json` or Native Messaging
/// manifests), preserves existing target permissions without mutating parent directory modes.
pub(crate) fn write_file_atomic(
    target: &Path,
    content: &[u8],
    enforce_private: bool,
) -> Result<(), String> {
    let parent = normalize_parent_dir(target);
    ensure_dir_no_symlink(parent, enforce_private)?;

    if fs::symlink_metadata(target)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(format!(
            "Refusing to overwrite symlink '{}'",
            target.display()
        ));
    }
    let existing_perms = if enforce_private {
        None
    } else {
        fs::metadata(target).ok().map(|m| m.permissions())
    };

    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("state.json");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp.{}.{nanos}.{seq}",
        std::process::id()
    ));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        if enforce_private {
            opts.mode(0o600);
        }
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("Failed to create temp file '{}': {e}", tmp_path.display()))?;
    #[cfg(unix)]
    if enforce_private {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to enforce 0600 on '{}': {e}", tmp_path.display()))?;
    }
    if let Some(perms) = existing_perms {
        let _ = file.set_permissions(perms);
    }
    if let Err(e) = file.write_all(content).and_then(|()| file.flush()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to write '{}': {e}", tmp_path.display()));
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed to atomically replace '{}': {e}",
            target.display()
        ));
    }
    Ok(())
}

pub(crate) struct StateLockGuard {
    #[cfg(unix)]
    file: fs::File,
}

impl StateLockGuard {
    pub(crate) fn acquire(state_path: &Path) -> Result<Self, String> {
        let parent = normalize_parent_dir(state_path);
        ensure_dir_no_symlink(parent, true)?;
        #[cfg(unix)]
        {
            let fname = state_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("state.json");
            let lock_path = parent.join(format!(".{fname}.lock"));
            if fs::symlink_metadata(&lock_path)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return Err(format!(
                    "Refusing symlinked lock file '{}'",
                    lock_path.display()
                ));
            }
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&lock_path)
                .map_err(|e| format!("Failed to open state lock '{}': {e}", lock_path.display()))?;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
            // SAFETY: `file.as_raw_fd()` is a valid open descriptor owned by `file`.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
                return Err(format!(
                    "Failed to acquire state lock: {}",
                    io::Error::last_os_error()
                ));
            }
            Ok(Self { file })
        }
        #[cfg(not(unix))]
        {
            let _ = io::ErrorKind::Other;
            Ok(Self {})
        }
    }
}

#[cfg(unix)]
impl Drop for StateLockGuard {
    fn drop(&mut self) {
        // SAFETY: Unlocking the open file descriptor owned by `self.file` before closing.
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

// ---------------------------------------------------------------------------
// Strict loopback HTTP & attach endpoint validation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopbackHost {
    V4Loopback,
    V6Loopback,
    Localhost,
}

impl LoopbackHost {
    pub(crate) fn format_authority(self, port: u16) -> String {
        match self {
            Self::V4Loopback => format!("127.0.0.1:{port}"),
            Self::V6Loopback => format!("[::1]:{port}"),
            Self::Localhost => format!("localhost:{port}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackHttpUrl {
    pub host: LoopbackHost,
    pub port: u16,
    pub path_and_query: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopbackAttachTarget {
    HttpDiscovery {
        host: LoopbackHost,
        port: u16,
    },
    DirectWs {
        host: LoopbackHost,
        port: u16,
        path: String,
    },
}

pub(crate) const HTTP_SCHEME: &str = "http";
pub(crate) const WS_SCHEME: &str = "ws";

fn parse_loopback_authority(authority: &str) -> Result<(LoopbackHost, u16), String> {
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.bytes().any(|b| !b.is_ascii_graphic())
    {
        return Err(format!(
            "Refusing malformed or userinfo-bearing authority '{authority}'"
        ));
    }

    if let Some(rest) = authority.strip_prefix('[') {
        let (inside, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("Malformed IPv6 authority '{authority}'"))?;
        if inside != "::1" && inside != "0:0:0:0:0:0:0:1" {
            return Err(format!(
                "Refusing non-loopback IPv6 host '[{inside}]' (only [::1] is permitted)"
            ));
        }
        let port_str = after.strip_prefix(':').ok_or_else(|| {
            format!("Refusing loopback endpoint without explicit :port ('{authority}')")
        })?;
        let port = port_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| format!("Refusing invalid loopback port '{port_str}'"))?;
        return Ok((LoopbackHost::V6Loopback, port));
    }

    let (host_raw, port_str) = authority.rsplit_once(':').ok_or_else(|| {
        format!("Refusing loopback endpoint without explicit :port ('{authority}')")
    })?;
    if host_raw.contains(':') {
        return Err(format!(
            "IPv6 host must be enclosed in brackets ('{authority}')"
        ));
    }
    let host = if host_raw == "127.0.0.1" {
        LoopbackHost::V4Loopback
    } else if host_raw.eq_ignore_ascii_case("localhost") {
        LoopbackHost::Localhost
    } else {
        return Err(format!(
            "Refusing non-loopback host '{host_raw}' (only 127.0.0.1, localhost, or [::1] are permitted)"
        ));
    };
    let port = port_str
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| format!("Refusing invalid loopback port '{port_str}'"))?;
    Ok((host, port))
}

/// Validate a strict loopback HTTP URL (`127.0.0.1:<port>`, `localhost:<port>`, or `[::1]:<port>`)
/// with zero userinfo, fragments, or control characters.
pub fn validate_loopback_http_url(raw: &str) -> Result<LoopbackHttpUrl, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.bytes().any(|b| !b.is_ascii_graphic() || b == b'#')
    {
        return Err("URL must be printable ASCII without whitespace or '#' fragment".to_string());
    }
    let http_prefix = format!("{HTTP_SCHEME}://");
    let rest = trimmed
        .strip_prefix(&http_prefix)
        .ok_or_else(|| "Only loopback HTTP URLs are permitted".to_string())?;
    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let auth = &rest[..idx];
            let tail = &rest[idx..];
            let pq = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            };
            (auth, pq)
        }
        None => (rest, "/".to_string()),
    };
    let (host, port) = parse_loopback_authority(authority)?;
    Ok(LoopbackHttpUrl {
        host,
        port,
        path_and_query,
    })
}

/// Validate an `attach` endpoint (`127.0.0.1:<port>` HTTP discovery or `/devtools/...` WebSocket).
pub fn validate_loopback_attach_url(raw: &str) -> Result<LoopbackAttachTarget, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.bytes().any(|b| !b.is_ascii_graphic() || b == b'#')
    {
        return Err(
            "CDP endpoint must be printable ASCII without whitespace or '#' fragment".to_string(),
        );
    }
    let http_prefix = format!("{HTTP_SCHEME}://");
    let ws_prefix = format!("{WS_SCHEME}://");
    if let Some(rest) = trimmed.strip_prefix(&http_prefix) {
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if let Some((auth, path_tail)) = authority.split_once('/') {
            if !path_tail.eq_ignore_ascii_case("json/version") {
                return Err(format!(
                    "HTTP attach URL must not include arbitrary path '/{path_tail}'"
                ));
            }
            let (host, port) = parse_loopback_authority(auth)?;
            return Ok(LoopbackAttachTarget::HttpDiscovery { host, port });
        }
        let (host, port) = parse_loopback_authority(authority)?;
        return Ok(LoopbackAttachTarget::HttpDiscovery { host, port });
    }
    if let Some(rest) = trimmed.strip_prefix(&ws_prefix) {
        let (authority, path_rest) = rest
            .split_once('/')
            .ok_or_else(|| "Direct WebSocket endpoint must include a non-empty path".to_string())?;
        if path_rest.is_empty() {
            return Err("Direct WebSocket endpoint path must not be empty".to_string());
        }
        let (host, port) = parse_loopback_authority(authority)?;
        return Ok(LoopbackAttachTarget::DirectWs {
            host,
            port,
            path: format!("/{path_rest}"),
        });
    }
    Err("Only loopback HTTP or WebSocket CDP URLs are permitted".to_string())
}

/// Resolve a `LoopbackHost` to candidate `SocketAddr`s and fail-closed if DNS/`/etc/hosts` maps
/// `localhost` to ANY non-loopback IP address.
pub fn resolve_verified_loopback_addrs(
    host: LoopbackHost,
    port: u16,
) -> Result<Vec<SocketAddr>, String> {
    if port == 0 {
        return Err("Refusing port 0 in loopback connection".to_string());
    }
    match host {
        LoopbackHost::V4Loopback => Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]),
        LoopbackHost::V6Loopback => Ok(vec![SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port))]),
        LoopbackHost::Localhost => {
            let resolved: Vec<SocketAddr> = ("localhost", port)
                .to_socket_addrs()
                .map_err(|e| format!("Failed to resolve 'localhost:{port}': {e}"))?
                .collect();
            if resolved.is_empty() {
                return Err(format!("'localhost:{port}' resolved to zero addresses"));
            }
            for addr in &resolved {
                if !addr.ip().is_loopback() {
                    return Err(format!(
                        "Loopback guard blocked: 'localhost' resolved to non-loopback IP {}",
                        addr.ip()
                    ));
                }
            }
            let mut ordered: Vec<SocketAddr> = resolved
                .iter()
                .copied()
                .filter(SocketAddr::is_ipv4)
                .collect();
            ordered.extend(resolved.into_iter().filter(SocketAddr::is_ipv6));
            Ok(ordered)
        }
    }
}

// ---------------------------------------------------------------------------
// Base64 decoding (lookup table, zero external dependencies)
// ---------------------------------------------------------------------------

const BASE64_SKIP: u8 = 0xFE;
const BASE64_INVALID: u8 = 0xFF;

const fn build_base64_lut() -> [u8; 256] {
    let mut lut = [BASE64_INVALID; 256];
    let mut i = 0usize;
    while i < 26 {
        lut[b'A' as usize + i] = i as u8;
        lut[b'a' as usize + i] = (26 + i) as u8;
        i += 1;
    }
    let mut d = 0usize;
    while d < 10 {
        lut[b'0' as usize + d] = (52 + d) as u8;
        d += 1;
    }
    lut[b'+' as usize] = 62;
    lut[b'/' as usize] = 63;
    lut[b'=' as usize] = BASE64_SKIP;
    lut[b'\n' as usize] = BASE64_SKIP;
    lut[b'\r' as usize] = BASE64_SKIP;
    lut[b' ' as usize] = BASE64_SKIP;
    lut[b'\t' as usize] = BASE64_SKIP;
    lut
}

static BASE64_LUT: [u8; 256] = build_base64_lut();

pub(crate) fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity((bytes.len() / 4).saturating_mul(3));
    let mut idx = 0usize;

    // Fast path: process 4-byte base64 quanta without whitespace/padding in one shot.
    while idx + 4 <= bytes.len() {
        let a = BASE64_LUT[usize::from(bytes[idx])];
        let b = BASE64_LUT[usize::from(bytes[idx + 1])];
        let c = BASE64_LUT[usize::from(bytes[idx + 2])];
        let d = BASE64_LUT[usize::from(bytes[idx + 3])];
        if (a | b | c | d) < 64 {
            let word =
                (u32::from(a) << 18) | (u32::from(b) << 12) | (u32::from(c) << 6) | u32::from(d);
            out.push((word >> 16) as u8);
            out.push((word >> 8) as u8);
            out.push(word as u8);
            idx += 4;
        } else {
            break;
        }
    }

    // Tail / whitespace / padding fallback from `idx`.
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &raw in &bytes[idx..] {
        let val = BASE64_LUT[usize::from(raw)];
        if val < 64 {
            buf = (buf << 6) | u32::from(val);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(((buf >> bits) & 0xFF) as u8);
            }
        } else if val == BASE64_SKIP {
            continue;
        } else {
            return Err("Invalid base64 character in screenshot payload".to_string());
        }
    }
    Ok(out)
}
