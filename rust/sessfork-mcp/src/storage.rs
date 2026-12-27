pub use crate::primitives::normalize_origin;
use crate::primitives::{
    host_matches_domain, normalize_same_site, origin_host, sanitize_cookie_domain,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Hydration marker key. Kept in BOTH `sessionStorage` (per tab: an app `localStorage.clear()`
/// on logout must not trigger re-hydration in that tab) and `localStorage` (shared by every tab
/// of the browser context: a newly opened same-origin tab must not `localStorage.clear()` keys
/// the app wrote in another tab).
pub const LS_REV_MARKER_KEY: &str = "__sessfork_ls_rev";

/// Marker value for `rev`. Prefixed with a per-process nonce so a restarted server (whose `rev`
/// counter restarts at 1) still re-hydrates instead of matching a marker left in a persistent
/// profile by the previous process.
fn ls_rev_token_json(rev: u64) -> String {
    static NONCE: OnceLock<String> = OnceLock::new();
    let nonce = NONCE.get_or_init(|| {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("{:x}{:x}", std::process::id(), nanos)
    });
    serde_json::to_string(&format!("{nonce}:{rev}")).unwrap_or_else(|_| "\"\"".to_string())
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct StorageState {
    #[serde(default)]
    pub cookies: Vec<PlaywrightCookie>,
    #[serde(default)]
    pub origins: Vec<OriginState>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaywrightCookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    #[serde(default = "default_path")]
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<f64>,
    #[serde(default)]
    pub http_only: bool,
    #[serde(default)]
    pub secure: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_site: Option<String>,
}

fn default_path() -> String {
    "/".to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OriginState {
    pub origin: String,
    #[serde(default)]
    pub local_storage: Vec<LocalStorageItem>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LocalStorageItem {
    pub name: String,
    pub value: String,
}

const MAX_STORAGE_STATE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TTL_SIDECAR_BYTES: u64 = 256 * 1024;
pub const DEFAULT_MAX_UPLOAD_MB: u64 = 100;
pub const MAX_CONFIGURABLE_UPLOAD_MB: u64 = 10_240;
pub const DEFAULT_MAX_UPLOAD_BYTES: u64 = DEFAULT_MAX_UPLOAD_MB * 1024 * 1024;
pub const MAX_FORM_FILE_BYTES: u64 = 1024 * 1024;
const ACCESS_DENIED_MSG: &str = "Access denied: path is outside allowed roots (--output-dir)";

/// Parse `--max-upload-mb` value (`1..=10240` MiB) into validated `(mb, bytes)`.
pub fn parse_max_upload_mb(raw: &str) -> Result<(u64, u64), String> {
    let trimmed = raw.trim();
    let mb = trimmed.parse::<u64>().map_err(|_| {
        format!(
            "Invalid --max-upload-mb '{}': expected integer between 1 and {}",
            raw, MAX_CONFIGURABLE_UPLOAD_MB
        )
    })?;
    if !(1..=MAX_CONFIGURABLE_UPLOAD_MB).contains(&mb) {
        return Err(format!(
            "Invalid --max-upload-mb {}: must be between 1 and {} MiB",
            mb, MAX_CONFIGURABLE_UPLOAD_MB
        ));
    }
    Ok((mb, mb * 1024 * 1024))
}
const UPLOAD_DISABLED_MSG: &str = "File upload is disabled: pass one or more --upload-root <DIR> flags to allow uploading files from specific directories";
const UPLOAD_ACCESS_DENIED_MSG: &str =
    "Access denied: upload path is outside allowed --upload-root directories";

fn is_sessfork_component(comp: std::path::Component<'_>) -> bool {
    match comp {
        std::path::Component::Normal(s) => {
            if cfg!(any(windows, target_os = "macos")) {
                s.to_string_lossy().eq_ignore_ascii_case(".sessfork")
            } else {
                s == ".sessfork"
            }
        }
        _ => false,
    }
}

/// Strictly verify `requested` resolves inside an explicit `upload_roots` directory,
/// failing closed when `upload_roots` is empty and unconditionally blocking `--output-dir`,
/// `--storage-state`, or any `.sessfork` directory even if nested under an allowed root.
pub fn validate_upload_path(
    requested: &Path,
    upload_roots: &[PathBuf],
    forbidden_dirs: &[PathBuf],
    forbidden_files: &[PathBuf],
    max_upload_bytes: u64,
) -> Result<PathBuf, String> {
    if upload_roots.is_empty() {
        return Err(UPLOAD_DISABLED_MSG.to_string());
    }
    let canonical =
        fs::canonicalize(requested).map_err(|_| UPLOAD_ACCESS_DENIED_MSG.to_string())?;
    let meta = fs::metadata(&canonical).map_err(|_| UPLOAD_ACCESS_DENIED_MSG.to_string())?;
    if !meta.is_file() {
        return Err(UPLOAD_ACCESS_DENIED_MSG.to_string());
    }

    if canonical.components().any(is_sessfork_component) {
        return Err(UPLOAD_ACCESS_DENIED_MSG.to_string());
    }
    if is_sensitive_secret_path(&canonical) {
        return Err("Access denied: sensitive file cannot be uploaded or read".to_string());
    }
    for dir in forbidden_dirs {
        if let Ok(canon_dir) = fs::canonicalize(dir) {
            if canonical.starts_with(&canon_dir) {
                return Err(UPLOAD_ACCESS_DENIED_MSG.to_string());
            }
        }
    }
    for file in forbidden_files {
        if let Ok(canon_file) = fs::canonicalize(file) {
            if canonical == canon_file {
                return Err(UPLOAD_ACCESS_DENIED_MSG.to_string());
            }
        }
    }

    for root in upload_roots {
        if let Ok(canon_root) = fs::canonicalize(root) {
            if canon_root.is_dir() && canonical.starts_with(&canon_root) {
                if meta.len() > max_upload_bytes {
                    return Err(format!(
                        "Upload file exceeds {} MiB limit (override with --max-upload-mb <MB>)",
                        max_upload_bytes / (1024 * 1024)
                    ));
                }
                return Ok(canonical);
            }
        }
    }

    Err(UPLOAD_ACCESS_DENIED_MSG.to_string())
}

/// Strictly verify `requested` resolves inside one of `allowed_dirs` or matches an `allowed_file`.
/// Rejects path traversal (`..`) and symlinks escaping allowed boundaries without leaking
/// whether arbitrary outside paths exist or what file type they are.
pub fn validate_allowed_path(
    requested: &Path,
    allowed_dirs: &[PathBuf],
    allowed_files: &[PathBuf],
) -> Result<PathBuf, String> {
    let canonical = fs::canonicalize(requested).map_err(|_| ACCESS_DENIED_MSG.to_string())?;
    if !canonical.is_file() {
        return Err(ACCESS_DENIED_MSG.to_string());
    }

    for dir in allowed_dirs {
        if let Ok(canon_dir) = fs::canonicalize(dir) {
            if canonical.starts_with(&canon_dir) {
                return Ok(canonical);
            }
        }
    }
    for file in allowed_files {
        if let Ok(canon_file) = fs::canonicalize(file) {
            if canonical == canon_file {
                return Ok(canonical);
            }
        }
    }

    Err(ACCESS_DENIED_MSG.to_string())
}

/// Reject known credential/secret directories and filenames so `--upload-root`
/// directories containing project checkouts never leak `.env` or private keys into form fields.
pub fn is_sensitive_secret_path(path: &Path) -> bool {
    for comp in path.components() {
        if let std::path::Component::Normal(seg) = comp {
            let low = seg.to_string_lossy().to_ascii_lowercase();
            if matches!(
                low.as_str(),
                ".git" | ".ssh" | ".aws" | ".gnupg" | ".sessfork" | ".docker" | ".kube"
            ) {
                return true;
            }
        }
    }
    let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let low = fname.to_ascii_lowercase();
    low == ".env"
        || low.starts_with(".env.")
        || low == ".dev.vars"
        || low.starts_with(".dev.vars.")
        || matches!(
            low.as_str(),
            "secrets.env"
                | "credentials.json"
                | "auth.json"
                | "cookies.txt"
                | "kubeconfig"
                | ".npmrc"
                | ".netrc"
                | ".pypirc"
        )
        || low.starts_with("id_rsa")
        || low.starts_with("id_ed25519")
        || low.starts_with("id_ecdsa")
        || low.starts_with("id_dsa")
        || low.ends_with(".pem")
        || low.ends_with(".key")
        || low.ends_with(".p12")
        || low.ends_with(".pfx")
        || low.ends_with(".kdbx")
        || low.ends_with(".jks")
        || low.ends_with(".keystore")
        || low.ends_with(".sqlite")
        || low.ends_with(".sqlite3")
        || low.ends_with(".sqlite-wal")
        || low.ends_with(".sqlite-shm")
        || low.ends_with(".db")
}

/// Strictly validate `requested` against `--upload-root` and read up to `MAX_FORM_FILE_BYTES`
/// using `O_NOFOLLOW` while blocking known secret files/directories.
pub fn read_form_value_file(
    requested: &Path,
    upload_roots: &[PathBuf],
    forbidden_dirs: &[PathBuf],
    forbidden_files: &[PathBuf],
) -> Result<String, String> {
    let canonical = validate_upload_path(
        requested,
        upload_roots,
        forbidden_dirs,
        forbidden_files,
        MAX_FORM_FILE_BYTES,
    )?;
    if is_sensitive_secret_path(&canonical) {
        return Err("Access denied: sensitive file cannot be read into form fields".to_string());
    }
    read_regular_file_bounded_nofollow(&canonical, MAX_FORM_FILE_BYTES, "form value")?.ok_or_else(
        || "Access denied: upload path is outside allowed --upload-root directories".to_string(),
    )
}

/// Return `(modified_time, byte_len)` when `path` exists as a regular file.
pub fn file_mtime_fingerprint(path: &Path) -> Option<(SystemTime, u64)> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    Some((meta.modified().ok()?, meta.len()))
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
struct TtlSidecarDoc {
    #[serde(default)]
    domains: BTreeMap<String, u64>,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn ttl_sidecar_path(state_path: &Path) -> PathBuf {
    let parent = match state_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let is_dot_mirror = state_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == ".sessfork-state.json");
    if is_dot_mirror {
        parent.join(".sessfork-ttl.json")
    } else {
        parent.join("ttl.json")
    }
}

fn read_regular_file_bounded_nofollow(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<Option<String>, String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(pmeta) = fs::symlink_metadata(parent) {
            if pmeta.file_type().is_symlink() {
                return Err(format!(
                    "Refusing to read {} under symlinked directory",
                    label
                ));
            }
        }
    }

    #[cfg(not(unix))]
    {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(format!("Failed to read {} file", label)),
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!("Refusing to read symlinked {} file", label));
                }
            }
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);

    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            #[cfg(unix)]
            if e.raw_os_error() == Some(libc::ELOOP) {
                return Err(format!("Refusing to read symlinked {} file", label));
            }
            let _ = e;
            return Err(format!("Failed to read {} file", label));
        }
    };

    let meta = file
        .metadata()
        .map_err(|_| format!("Failed to read {} file", label))?;
    if !meta.is_file() {
        return Err(format!("{} path is not a regular file", label));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "{} file exceeds {} byte safety limit",
            label, max_bytes
        ));
    }

    let mut buf = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|_| format!("Failed to read {} file", label))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "{} file exceeds {} byte safety limit",
            label, max_bytes
        ));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| format!("Failed to read {} file", label))
}

pub fn load_ttl_sidecar(ttl_path: &Path) -> Result<BTreeMap<String, u64>, String> {
    let Some(raw) =
        read_regular_file_bounded_nofollow(ttl_path, MAX_TTL_SIDECAR_BYTES, "TTL sidecar")?
    else {
        return Ok(BTreeMap::new());
    };
    let doc = serde_json::from_str::<TtlSidecarDoc>(&raw).map_err(|e| {
        format!(
            "Invalid TTL sidecar JSON ({:?} at line {}, column {})",
            e.classify(),
            e.line(),
            e.column()
        )
    })?;
    let mut clean = BTreeMap::new();
    for (dom, exp) in doc.domains {
        let trimmed = dom.trim().trim_start_matches('.').to_ascii_lowercase();
        if !trimmed.is_empty() && exp > 0 {
            clean.insert(trimmed, exp);
        }
    }
    Ok(clean)
}

pub fn prune_expired_state_with_ttls(
    state: &mut StorageState,
    ttls: &mut BTreeMap<String, u64>,
    now_epoch: u64,
) -> bool {
    let expired: Vec<String> = ttls
        .iter()
        .filter(|(_, &exp)| exp <= now_epoch)
        .map(|(dom, _)| dom.clone())
        .collect();
    if expired.is_empty() {
        return false;
    }

    let before_c = state.cookies.len();
    let before_o = state.origins.len();
    state.cookies.retain(|c| {
        !expired
            .iter()
            .any(|d| host_matches_domain(&c.domain, d))
    });
    state.origins.retain(|o| {
        origin_host(&o.origin)
            .map(|h| !expired.iter().any(|d| host_matches_domain(&h, d)))
            .unwrap_or(true)
    });
    for dom in &expired {
        ttls.remove(dom);
    }
    state.cookies.len() != before_c || state.origins.len() != before_o || !expired.is_empty()
}

pub fn load_storage_state_file(path: &Path) -> Result<StorageState, String> {
    let raw =
        match read_regular_file_bounded_nofollow(path, MAX_STORAGE_STATE_BYTES, "Storage state")? {
            Some(text) => text,
            None => return Err("Failed to read storage state file".to_string()),
        };
    // Sanitize serde_json errors so unexpected string field values are never echoed to the LLM.
    let mut state = serde_json::from_str::<StorageState>(&raw).map_err(|e| {
        format!(
            "Invalid storage state JSON ({:?} at line {}, column {})",
            e.classify(),
            e.line(),
            e.column()
        )
    })?;
    let ttl_path = ttl_sidecar_path(path);
    let mut ttls = load_ttl_sidecar(&ttl_path)?;
    if !ttls.is_empty() {
        let _ = prune_expired_state_with_ttls(&mut state, &mut ttls, now_unix_secs());
    }
    Ok(state)
}

fn is_valid_cookie_hostname(host: &str) -> bool {
    !host.is_empty()
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && !host.bytes().any(|b| {
            b <= 0x20
                || b == 0x7F
                || matches!(
                    b,
                    b'/' | b'?'
                        | b'#'
                        | b'@'
                        | b':'
                        | b'\\'
                        | b'['
                        | b']'
                        | b';'
                        | b'"'
                        | b'\''
                        | b'<'
                        | b'>'
                )
        })
}

fn parse_cookie_ipv6_host(domain: &str) -> Option<&str> {
    let has_open = domain.starts_with('[');
    let has_close = domain.ends_with(']');
    if has_open != has_close {
        return None;
    }
    let inner = if has_open {
        &domain[1..domain.len() - 1]
    } else {
        domain
    };
    if inner.parse::<std::net::Ipv6Addr>().is_ok() {
        Some(inner)
    } else {
        None
    }
}

#[derive(Debug, Clone, Default)]
pub struct CdpCookieBatch {
    pub cookies: Vec<Value>,
    pub dropped_invalid: usize,
}

pub fn cookies_to_cdp_params_with_stats(cookies: &[PlaywrightCookie]) -> CdpCookieBatch {
    let mut out = Vec::with_capacity(cookies.len());
    let mut dropped_invalid = 0usize;
    for c in cookies {
        let name = c.name.trim();
        let domain = c.domain.trim();
        if name.is_empty()
            || domain.is_empty()
            || name
                .bytes()
                .any(|b| b <= 0x1F || b == 0x7F || b == b';' || b == b'=')
            || c.value
                .bytes()
                .any(|b| (b <= 0x1F && b != b'\t') || b == 0x7F)
        {
            dropped_invalid += 1;
            continue;
        }
        let path = if c.path.is_empty() {
            "/"
        } else {
            c.path.as_str()
        };
        if !path.starts_with('/') || path.bytes().any(|b| b <= 0x1F || b == 0x7F || b == b';') {
            dropped_invalid += 1;
            continue;
        }
        // Enforce RFC 6265bis prefix & SameSite=None invariants fail-closed so one malformed cookie
        // cannot abort a whole CDP `Storage.setCookies` batch with `-32602 Invalid cookie fields`.
        let is_host_prefix = name
            .as_bytes()
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"__host-"));
        if is_host_prefix && (domain.starts_with('.') || !c.secure || path != "/") {
            dropped_invalid += 1;
            continue;
        }
        let is_secure_prefix = name
            .as_bytes()
            .get(..9)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"__secure-"));
        if is_secure_prefix && !c.secure {
            dropped_invalid += 1;
            continue;
        }
        // Unlike Python chrome.py:_convert_samesite (which downgrades insecure SameSite=None to Lax
        // during Chrome SQLite export), Rust drops it fail-closed here so invalid third-party state
        // files never silently alter cross-site semantics or abort a CDP batch with -32602.
        if c.same_site.as_deref() == Some("None") && !c.secure {
            dropped_invalid += 1;
            continue;
        }

        let mut obj = serde_json::Map::new();
        obj.insert("name".to_string(), json!(name));
        obj.insert("value".to_string(), json!(c.value));
        if let Some(bare) = domain.strip_prefix('.') {
            if !is_valid_cookie_hostname(bare) {
                dropped_invalid += 1;
                continue;
            }
            obj.insert("domain".to_string(), json!(domain));
        } else {
            let scheme = if c.secure { "https" } else { "http" };
            let url = if domain.contains(':') || domain.contains('[') || domain.contains(']') {
                let Some(ip_str) = parse_cookie_ipv6_host(domain) else {
                    dropped_invalid += 1;
                    continue;
                };
                format!("{scheme}://[{ip_str}]/")
            } else {
                if !is_valid_cookie_hostname(domain) {
                    dropped_invalid += 1;
                    continue;
                }
                format!("{scheme}://{domain}/")
            };
            // Emit `url` without `domain` for host-only cookies: Moli coerces any cookie carrying
            // `domain` (even without a leading dot) into a `.domain` cookie and silently drops
            // `__Host-` cookies, whereas `url` preserves exact host-only semantics in both Moli
            // and Chromium.
            obj.insert("url".to_string(), json!(url));
        }
        obj.insert("path".to_string(), json!(path));
        obj.insert("httpOnly".to_string(), json!(c.http_only));
        obj.insert("secure".to_string(), json!(c.secure));
        if let Some(exp) = c.expires {
            if exp.is_finite() && exp > 0.0 {
                obj.insert("expires".to_string(), json!(exp));
            }
        }
        if let Some(ref ss) = c.same_site {
            match ss.as_str() {
                "Strict" | "Lax" | "None" => {
                    obj.insert("sameSite".to_string(), json!(ss));
                }
                _ => {}
            }
        }
        out.push(Value::Object(obj));
    }
    CdpCookieBatch {
        cookies: out,
        dropped_invalid,
    }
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

/// Build an init script injected via `Page.addScriptToEvaluateOnNewDocument` inside an isolated
/// world (`worldName`) that hydrates `window.localStorage` once per storage-state revision (`rev`):
/// - Uses `Map` instead of a plain `{}` object so `Object.prototype` is never consulted even as
///   defense-in-depth if a browser engine ignores `worldName`.
/// - On a new revision (including hot-reload), clears stale keys from prior revisions before
///   writing the exact new origin entries (so deleted/logged-out tokens never linger).
/// - On subsequent in-session navigations at the same revision, preserves app-written keys.
pub fn build_local_storage_init_script(origins: &[OriginState], rev: u64) -> String {
    let mut map: HashMap<String, Vec<(&str, &str)>> = HashMap::new();
    for o in origins {
        if o.origin.is_empty() {
            continue;
        }
        let normalized = normalize_origin(&o.origin);
        let entries = map.entry(normalized).or_default();
        for item in &o.local_storage {
            entries.push((&item.name, &item.value));
        }
    }
    let pairs: Vec<(String, Vec<(&str, &str)>)> = map.into_iter().collect();
    let serialized = serde_json::to_string(&pairs).unwrap_or_else(|_| "[]".to_string());
    format!(
        "(()=>{{try{{const __rev={rev};const __k='{marker}';if(sessionStorage.getItem(__k)===__rev||localStorage.getItem(__k)===__rev)return;const __m=new Map({pairs});localStorage.clear();const __e=__m.get(location.origin.toLowerCase());if(__e){{for(const [k,v] of __e){{localStorage.setItem(k,v);}}}}localStorage.setItem(__k,__rev);sessionStorage.setItem(__k,__rev);}}catch(_){{}}}})();",
        rev = ls_rev_token_json(rev),
        marker = LS_REV_MARKER_KEY,
        pairs = serialized,
    )
}

pub type ContentFingerprint128 = (usize, u64, u64);

#[inline]
fn mix_dual_hash(h1: &mut u64, h2: &mut u64, bytes: &[u8]) {
    let len_bytes = (bytes.len() as u64).to_le_bytes();
    for &b in len_bytes.iter().chain(bytes.iter()) {
        *h1 ^= u64::from(b);
        *h1 = h1.wrapping_mul(0x100_0000_01b3);
        *h2 = h2
            .wrapping_add(u64::from(b))
            .wrapping_mul(0x9e37_79b9_7f4a_7c15);
        *h2 ^= *h2 >> 30;
    }
}

/// Compute a deterministic 128-bit content fingerprint over `cookies` so unchanged cookie
/// jars skip `Storage.clearCookies` + `Storage.setCookies` CDP round-trips during hot-reload.
pub fn compute_cookies_fingerprint(cookies: &[PlaywrightCookie]) -> ContentFingerprint128 {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    let mut valid_count = 0usize;
    for c in cookies {
        if c.name.is_empty() || c.domain.is_empty() {
            continue;
        }
        valid_count += 1;
        mix_dual_hash(&mut h1, &mut h2, c.name.as_bytes());
        mix_dual_hash(&mut h1, &mut h2, c.value.as_bytes());
        mix_dual_hash(&mut h1, &mut h2, c.domain.as_bytes());
        let path = if c.path.is_empty() { "/" } else { &c.path };
        mix_dual_hash(&mut h1, &mut h2, path.as_bytes());
        let flags = [u8::from(c.http_only), u8::from(c.secure)];
        mix_dual_hash(&mut h1, &mut h2, &flags);
        let exp_bits: u64 = match c.expires {
            Some(e) if e.is_finite() && e > 0.0 => e.to_bits(),
            _ => 0,
        };
        mix_dual_hash(&mut h1, &mut h2, &exp_bits.to_le_bytes());
        let ss = match c.same_site.as_deref() {
            Some("Strict") => "Strict",
            Some("Lax") => "Lax",
            Some("None") => "None",
            _ => "",
        };
        mix_dual_hash(&mut h1, &mut h2, ss.as_bytes());
    }
    (valid_count, h1, h2)
}

fn compute_origin_entries_fingerprint(
    normalized_origin: &str,
    entries: &[(&str, &str)],
) -> ContentFingerprint128 {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    mix_dual_hash(&mut h1, &mut h2, normalized_origin.as_bytes());
    for &(k, v) in entries {
        mix_dual_hash(&mut h1, &mut h2, k.as_bytes());
        mix_dual_hash(&mut h1, &mut h2, v.as_bytes());
    }
    (entries.len(), h1, h2)
}

#[derive(Debug, Clone)]
pub struct PrebuiltOriginScript {
    pub rev: u64,
    pub content_fp: ContentFingerprint128,
    pub init_source: String,
    pub sync_source: String,
}

#[derive(Debug, Clone, Default)]
pub struct OriginScriptIndex {
    #[cfg_attr(not(test), allow(dead_code))]
    pub rev: u64,
    pub by_origin: HashMap<String, PrebuiltOriginScript>,
}

/// Build an isolated-world single-origin LocalStorage hydration script containing ONLY the
/// entries for `target_origin`, guarded at runtime by `location.origin.toLowerCase() === expected`
/// and tracked via `LS_REV_MARKER_KEY` in both `sessionStorage` and `localStorage`.
pub fn build_single_origin_local_storage_script(
    target_origin: &str,
    entries: &[(&str, &str)],
    rev: u64,
) -> String {
    let wanted = normalize_origin(target_origin);
    let expected_json = serde_json::to_string(&wanted).unwrap_or_else(|_| "\"\"".to_string());
    let serialized = serde_json::to_string(entries).unwrap_or_else(|_| "[]".to_string());
    format!(
        "(()=>{{try{{const __expected={expected};if(!__expected||location.origin.toLowerCase()!==__expected)return;const __rev={rev};const __k='{marker}';if(sessionStorage.getItem(__k)===__rev||localStorage.getItem(__k)===__rev)return;const __e={entries};localStorage.clear();for(const [k,v] of __e){{localStorage.setItem(k,v);}}localStorage.setItem(__k,__rev);sessionStorage.setItem(__k,__rev);}}catch(_){{}}}})();",
        expected = expected_json,
        rev = ls_rev_token_json(rev),
        marker = LS_REV_MARKER_KEY,
        entries = serialized,
    )
}

/// Prebuild an `O(1)` per-origin LocalStorage script index (`HashMap<normalized_origin, PrebuiltOriginScript>`)
/// so navigating to `origin_A` never injects `origin_B`'s LocalStorage payload into the renderer.
#[cfg(test)]
pub fn build_origin_script_index(origins: &[OriginState], rev: u64) -> OriginScriptIndex {
    build_origin_script_index_incremental(origins, rev, None)
}

/// Incrementally rebuild `OriginScriptIndex`: unchanged origins retain their previous
/// `PrebuiltOriginScript` (`rev`, `content_fp`, and prebuilt JS strings) so open tabs on
/// unchanged origins incur zero CDP script replacement or `localStorage.clear()` disruption.
pub fn build_origin_script_index_incremental(
    origins: &[OriginState],
    next_rev: u64,
    prev: Option<&OriginScriptIndex>,
) -> OriginScriptIndex {
    let mut grouped: HashMap<String, Vec<(&str, &str)>> = HashMap::new();
    for o in origins {
        if o.origin.is_empty() {
            continue;
        }
        let norm = normalize_origin(&o.origin);
        if norm.is_empty() {
            continue;
        }
        let bucket = grouped.entry(norm).or_default();
        for item in &o.local_storage {
            bucket.push((&item.name, &item.value));
        }
    }
    let mut by_origin = HashMap::with_capacity(grouped.len());
    for (norm, entries) in grouped {
        let content_fp = compute_origin_entries_fingerprint(&norm, &entries);
        if let Some(existing) = prev.and_then(|p| p.by_origin.get(&norm)) {
            if existing.content_fp == content_fp {
                by_origin.insert(norm, existing.clone());
                continue;
            }
        }
        let src = build_single_origin_local_storage_script(&norm, &entries, next_rev);
        by_origin.insert(
            norm,
            PrebuiltOriginScript {
                rev: next_rev,
                content_fp,
                init_source: src.clone(),
                sync_source: src,
            },
        );
    }
    OriginScriptIndex {
        rev: next_rev,
        by_origin,
    }
}

/// Filter `origins` down to entries matching `allowed_domains` (returns all when `allowed_domains` is empty).
pub fn filter_origins_for_domains(
    origins: &[OriginState],
    allowed_domains: &[String],
) -> Vec<OriginState> {
    if allowed_domains.is_empty() {
        return origins.to_vec();
    }
    origins
        .iter()
        .filter(|o| {
            origin_host(&o.origin).is_some_and(|h| {
                allowed_domains
                    .iter()
                    .any(|d| host_matches_domain(&h, d))
            })
        })
        .cloned()
        .collect()
}

/// Build a single-origin live sync script containing ONLY the entries for `target_origin`,
/// guarded at execution time by an explicit `location.origin` check so navigation TOCTOU
/// between `Page.getFrameTree` and `Runtime.evaluate` can never write secrets to another origin.
#[cfg(test)]
pub fn build_single_origin_local_storage_sync_script(
    target_origin: &str,
    origins: &[OriginState],
    rev: u64,
) -> String {
    let wanted = normalize_origin(target_origin);
    let mut entries: Vec<(&str, &str)> = Vec::new();
    if !wanted.is_empty() {
        for o in origins {
            if normalize_origin(&o.origin) == wanted {
                for item in &o.local_storage {
                    entries.push((&item.name, &item.value));
                }
            }
        }
    }
    build_single_origin_local_storage_script(&wanted, &entries, rev)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("sessfork_mcp_test_{}_{}", tag, nanos));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn rejects_path_outside_allowed_root() {
        let allowed = unique_tmp_dir("allowed");
        let outside = unique_tmp_dir("outside");
        let inside_file = allowed.join("ok.json");
        let outside_file = outside.join("secret.json");
        fs::write(&inside_file, "{}").ok();
        fs::write(&outside_file, "{}").ok();

        assert!(validate_allowed_path(&inside_file, std::slice::from_ref(&allowed), &[]).is_ok());
        let err = validate_allowed_path(&outside_file, std::slice::from_ref(&allowed), &[]);
        assert!(err.is_err());
        assert!(err
            .err()
            .unwrap_or_default()
            .contains("outside allowed roots"));

        let _ = fs::remove_dir_all(&allowed);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn normalizes_cookies_and_builds_origin_script() {
        let raw = r#"{
            "cookies": [
                {"name":"sid","value":"abc","domain":"127.0.0.1","path":"/","expires":-1,"httpOnly":true,"secure":false,"sameSite":"Lax"}
            ],
            "origins": [
                {"origin":"http://127.0.0.1:8080/","localStorage":[{"name":"tok","value":"v1"}]}
            ]
        }"#;
        let st: StorageState = serde_json::from_str(raw).expect("valid json");
        let batch = cookies_to_cdp_params_with_stats(&st.cookies);
        assert_eq!(batch.dropped_invalid, 0);
        let cdp_cookies = batch.cookies;
        assert_eq!(cdp_cookies.len(), 1);
        assert!(cdp_cookies[0].get("expires").is_none());
        assert_eq!(cdp_cookies[0]["sameSite"], "Lax");

        let script = build_local_storage_init_script(&st.origins, 1);
        assert!(script.contains("http://127.0.0.1:8080"));
        assert!(script.contains("new Map("));
        assert!(script.contains("localStorage.clear()"));
        assert!(script.contains("localStorage.setItem"));

        // Single-origin live sync must never include other origins' secrets.
        let untrusted =
            build_single_origin_local_storage_sync_script("https://evil.example", &st.origins, 2);
        assert!(!untrusted.contains("v1"));
        assert!(!untrusted.contains("127.0.0.1:8080"));
        assert!(untrusted.contains("const __e=[];"));

        let trusted =
            build_single_origin_local_storage_sync_script("http://127.0.0.1:8080", &st.origins, 2);
        assert!(trusted.contains("v1"));
    }

    #[test]
    fn cookies_to_cdp_params_preserves_host_only_and_prefix_cookies() {
        let cookies = vec![
            PlaywrightCookie {
                name: "__Host-user_session_same_site".to_string(),
                value: "strict_tok".to_string(),
                domain: "github.com".to_string(),
                path: "/".to_string(),
                expires: Some(1800000000.0),
                http_only: true,
                secure: true,
                same_site: Some("Strict".to_string()),
            },
            PlaywrightCookie {
                name: "_gh_sess".to_string(),
                value: "sess_tok".to_string(),
                domain: "github.com".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: true,
                same_site: Some("Lax".to_string()),
            },
            PlaywrightCookie {
                name: "__Secure-sub".to_string(),
                value: "sub_tok".to_string(),
                domain: "example.com".to_string(),
                path: "/admin".to_string(),
                expires: None,
                http_only: true,
                secure: true,
                same_site: Some("Lax".to_string()),
            },
            PlaywrightCookie {
                name: "dotcom_user".to_string(),
                value: "wasabihu".to_string(),
                domain: ".github.com".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: true,
                same_site: Some("Lax".to_string()),
            },
            PlaywrightCookie {
                name: "local_v4".to_string(),
                value: "v4".to_string(),
                domain: "127.0.0.1".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: false,
                same_site: Some("Lax".to_string()),
            },
            PlaywrightCookie {
                name: "local_v6_bare".to_string(),
                value: "v6a".to_string(),
                domain: "::1".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: false,
                same_site: Some("Lax".to_string()),
            },
            PlaywrightCookie {
                name: "local_v6_bracket".to_string(),
                value: "v6b".to_string(),
                domain: "[::1]".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: false,
                same_site: Some("Lax".to_string()),
            },
            PlaywrightCookie {
                name: "user[id]".to_string(),
                value: "42".to_string(),
                domain: "app.example.com".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: true,
                same_site: Some("None".to_string()),
            },
            // Negative controls: malformed prefix / URL-injection / SameSite=None+!secure / host:port
            // cookies must be dropped fail-closed.
            PlaywrightCookie {
                name: "__Host-dot".to_string(),
                value: "bad1".to_string(),
                domain: ".github.com".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: true,
                same_site: None,
            },
            PlaywrightCookie {
                name: "__Host-insec".to_string(),
                value: "bad2".to_string(),
                domain: "github.com".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: false,
                same_site: None,
            },
            PlaywrightCookie {
                name: "__Host-badpath".to_string(),
                value: "bad3".to_string(),
                domain: "github.com".to_string(),
                path: "/sub".to_string(),
                expires: None,
                http_only: true,
                secure: true,
                same_site: None,
            },
            PlaywrightCookie {
                name: "__Secure-insec".to_string(),
                value: "bad4".to_string(),
                domain: "github.com".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: false,
                same_site: None,
            },
            PlaywrightCookie {
                name: "evil_inject".to_string(),
                value: "bad5".to_string(),
                domain: "github.com/evil".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: true,
                same_site: None,
            },
            PlaywrightCookie {
                name: "host_port_1".to_string(),
                value: "bad6".to_string(),
                domain: "localhost:3000".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: false,
                same_site: None,
            },
            PlaywrightCookie {
                name: "host_port_2".to_string(),
                value: "bad7".to_string(),
                domain: "127.0.0.1:8080".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: false,
                same_site: None,
            },
            PlaywrightCookie {
                name: "bad_bracket_v6".to_string(),
                value: "bad8".to_string(),
                domain: "[not-an-ipv6]".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: false,
                same_site: None,
            },
            PlaywrightCookie {
                name: "unbalanced_bracket".to_string(),
                value: "bad9".to_string(),
                domain: "[::1".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: false,
                same_site: None,
            },
            PlaywrightCookie {
                name: "dot_inject".to_string(),
                value: "bad10".to_string(),
                domain: ".github.com/evil".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: true,
                same_site: None,
            },
            PlaywrightCookie {
                name: "lone_dot".to_string(),
                value: "bad11".to_string(),
                domain: ".".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: true,
                same_site: None,
            },
            PlaywrightCookie {
                name: "double_dot".to_string(),
                value: "bad12".to_string(),
                domain: "..github.com".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: true,
                same_site: None,
            },
            PlaywrightCookie {
                name: "rel_path".to_string(),
                value: "bad13".to_string(),
                domain: "github.com".to_string(),
                path: "admin".to_string(),
                expires: None,
                http_only: true,
                secure: true,
                same_site: None,
            },
            PlaywrightCookie {
                name: "ctl_path".to_string(),
                value: "bad14".to_string(),
                domain: "github.com".to_string(),
                path: "/ok\nevil".to_string(),
                expires: None,
                http_only: true,
                secure: true,
                same_site: None,
            },
            PlaywrightCookie {
                name: "none_insec".to_string(),
                value: "bad15".to_string(),
                domain: "github.com".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: false,
                same_site: Some("None".to_string()),
            },
            PlaywrightCookie {
                name: "__host-lower".to_string(),
                value: "bad16".to_string(),
                domain: "github.com".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: false,
                same_site: None,
            },
            PlaywrightCookie {
                name: "bad=name".to_string(),
                value: "bad17".to_string(),
                domain: "github.com".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: true,
                same_site: None,
            },
            PlaywrightCookie {
                name: "bad_ctl_val".to_string(),
                value: "bad\r\nval".to_string(),
                domain: "github.com".to_string(),
                path: "/".to_string(),
                expires: None,
                http_only: true,
                secure: true,
                same_site: None,
            },
        ];

        let batch = cookies_to_cdp_params_with_stats(&cookies);
        assert_eq!(batch.dropped_invalid, 18);
        assert_eq!(batch.cookies.len() + batch.dropped_invalid, cookies.len());
        let out = batch.cookies;
        let names: Vec<&str> = out
            .iter()
            .filter_map(|v| v.get("name").and_then(Value::as_str))
            .collect();
        assert_eq!(
            names,
            vec![
                "__Host-user_session_same_site",
                "_gh_sess",
                "__Secure-sub",
                "dotcom_user",
                "local_v4",
                "local_v6_bare",
                "local_v6_bracket",
                "user[id]",
            ]
        );

        assert_eq!(out[0]["url"], "https://github.com/");
        assert!(out[0].get("domain").is_none());
        assert_eq!(out[0]["path"], "/");
        assert_eq!(out[0]["sameSite"], "Strict");

        assert_eq!(out[1]["url"], "https://github.com/");
        assert!(out[1].get("domain").is_none());

        assert_eq!(out[2]["url"], "https://example.com/");
        assert_eq!(out[2]["path"], "/admin");
        assert!(out[2].get("domain").is_none());

        assert_eq!(out[3]["domain"], ".github.com");
        assert!(out[3].get("url").is_none());

        assert_eq!(out[4]["url"], "http://127.0.0.1/");
        assert!(out[4].get("domain").is_none());

        assert_eq!(out[5]["url"], "http://[::1]/");
        assert!(out[5].get("domain").is_none());

        assert_eq!(out[6]["url"], "http://[::1]/");
        assert!(out[6].get("domain").is_none());

        assert_eq!(out[7]["url"], "https://app.example.com/");
        assert_eq!(out[7]["sameSite"], "None");
        assert!(out[7].get("domain").is_none());
    }

    #[test]
    fn hides_path_existence_oracle_and_sanitizes_json_parse_errors() {
        let allowed = unique_tmp_dir("oracle_ok");
        let outside = unique_tmp_dir("oracle_out");
        let existing_out = outside.join("exists.json");
        let missing_out = outside.join("does_not_exist.json");
        fs::write(&existing_out, "{}").ok();

        let err_exists = validate_allowed_path(&existing_out, std::slice::from_ref(&allowed), &[])
            .expect_err("outside existing");
        let err_missing = validate_allowed_path(&missing_out, std::slice::from_ref(&allowed), &[])
            .expect_err("outside missing");
        let err_dir = validate_allowed_path(&outside, std::slice::from_ref(&allowed), &[])
            .expect_err("outside dir");
        assert_eq!(err_exists, err_missing);
        assert_eq!(err_exists, err_dir);

        // Secret string value inside malformed JSON must NOT be echoed back in error text.
        let bad_file = allowed.join("bad.json");
        fs::write(&bad_file, r#"{"cookies": "SUPER_SECRET_RAW_TOKEN_XYZ"}"#).ok();
        let parse_err = load_storage_state_file(&bad_file).expect_err("type mismatch");
        assert!(!parse_err.contains("SUPER_SECRET_RAW_TOKEN_XYZ"));
        assert!(parse_err.contains("Invalid storage state JSON"));

        let _ = fs::remove_dir_all(&allowed);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn validate_upload_path_enforces_fail_closed_roots_and_blocks_session_secrets() {
        let root = unique_tmp_dir("upload_root");
        let outside = unique_tmp_dir("upload_outside");
        let nested_out_dir = root.join("playwright-output");
        let nested_sessfork = root.join(".sessfork");
        let nested_sub = root.join("evidence");
        fs::create_dir_all(&nested_out_dir).ok();
        fs::create_dir_all(&nested_sessfork).ok();
        fs::create_dir_all(&nested_sub).ok();

        let valid_file = nested_sub.join("poc.zip");
        let outside_file = outside.join("secret.txt");
        let forbidden_dir_file = nested_out_dir.join(".sessfork-state.json");
        let forbidden_sessfork_file = nested_sessfork.join("state.json");
        let forbidden_explicit_file = root.join("custom-state.json");
        for f in [
            &valid_file,
            &outside_file,
            &forbidden_dir_file,
            &forbidden_sessfork_file,
            &forbidden_explicit_file,
        ] {
            fs::write(f, "data").ok();
        }

        // Empty upload_roots fails closed with explicit disabled message.
        let disabled = validate_upload_path(&valid_file, &[], &[], &[], DEFAULT_MAX_UPLOAD_BYTES)
            .expect_err("empty upload_roots must disable uploads");
        assert!(disabled.contains("disabled"));

        let roots = vec![root.clone()];
        let fdirs = vec![nested_out_dir.clone()];
        let ffiles = vec![forbidden_explicit_file.clone()];

        // Positive: regular file inside upload_root allowed.
        let ok = validate_upload_path(
            &valid_file,
            &roots,
            &fdirs,
            &ffiles,
            DEFAULT_MAX_UPLOAD_BYTES,
        )
        .expect("valid upload file allowed");
        assert_eq!(ok, fs::canonicalize(&valid_file).expect("canon"));

        // Negative controls: outside file, directory, forbidden output_dir, .sessfork, forbidden explicit file.
        let err_outside = validate_upload_path(
            &outside_file,
            &roots,
            &fdirs,
            &ffiles,
            DEFAULT_MAX_UPLOAD_BYTES,
        )
        .expect_err("outside");
        let err_missing = validate_upload_path(
            &outside.join("missing.txt"),
            &roots,
            &fdirs,
            &ffiles,
            DEFAULT_MAX_UPLOAD_BYTES,
        )
        .expect_err("missing");
        assert_eq!(err_outside, err_missing);
        assert!(validate_upload_path(
            &nested_sub,
            &roots,
            &fdirs,
            &ffiles,
            DEFAULT_MAX_UPLOAD_BYTES
        )
        .is_err());
        assert!(validate_upload_path(
            &forbidden_dir_file,
            &roots,
            &fdirs,
            &ffiles,
            DEFAULT_MAX_UPLOAD_BYTES
        )
        .is_err());
        assert!(validate_upload_path(
            &forbidden_sessfork_file,
            &roots,
            &fdirs,
            &ffiles,
            DEFAULT_MAX_UPLOAD_BYTES
        )
        .is_err());
        assert!(validate_upload_path(
            &forbidden_explicit_file,
            &roots,
            &fdirs,
            &ffiles,
            DEFAULT_MAX_UPLOAD_BYTES
        )
        .is_err());

        #[cfg(unix)]
        {
            let link_escape = nested_sub.join("escape.txt");
            if std::os::unix::fs::symlink(&outside_file, &link_escape).is_ok() {
                assert!(
                    validate_upload_path(
                        &link_escape,
                        &roots,
                        &fdirs,
                        &ffiles,
                        DEFAULT_MAX_UPLOAD_BYTES
                    )
                    .is_err(),
                    "symlink escaping upload root must be rejected"
                );
            }
            let link_sessfork = nested_sub.join("link_state.json");
            if std::os::unix::fs::symlink(&forbidden_sessfork_file, &link_sessfork).is_ok() {
                assert!(
                    validate_upload_path(
                        &link_sessfork,
                        &roots,
                        &fdirs,
                        &ffiles,
                        DEFAULT_MAX_UPLOAD_BYTES
                    )
                    .is_err(),
                    "symlink pointing into .sessfork must be rejected"
                );
            }
        }

        // `..` traversal escaping upload_root must be rejected.
        let traversal = nested_sub
            .join("..")
            .join("..")
            .join(outside.file_name().expect("outside name"))
            .join("secret.txt");
        assert!(validate_upload_path(
            &traversal,
            &roots,
            &fdirs,
            &ffiles,
            DEFAULT_MAX_UPLOAD_BYTES
        )
        .is_err());

        // Oversized file (> default 100 MiB) rejected; custom smaller limit (2 MiB) enforced on 3 MiB file.
        let big_file = nested_sub.join("oversized.bin");
        let f_big = fs::File::create(&big_file).expect("create oversized.bin");
        f_big
            .set_len(DEFAULT_MAX_UPLOAD_BYTES + 1)
            .expect("set_len >100 MiB");
        let big_err =
            validate_upload_path(&big_file, &roots, &fdirs, &ffiles, DEFAULT_MAX_UPLOAD_BYTES)
                .expect_err("oversized");
        assert!(big_err.contains("100 MiB limit"));

        let medium_file = nested_sub.join("medium.bin");
        let f_med = fs::File::create(&medium_file).expect("create medium.bin");
        f_med.set_len(3 * 1024 * 1024).expect("set_len 3 MiB");
        assert!(validate_upload_path(
            &medium_file,
            &roots,
            &fdirs,
            &ffiles,
            DEFAULT_MAX_UPLOAD_BYTES
        )
        .is_ok());
        let custom_err =
            validate_upload_path(&medium_file, &roots, &fdirs, &ffiles, 2 * 1024 * 1024)
                .expect_err("custom 2 MiB limit");
        assert!(custom_err.contains("2 MiB limit"));
        assert!(validate_upload_path(&valid_file, &roots, &fdirs, &ffiles, 0).is_err());

        assert_eq!(
            parse_max_upload_mb("500").expect("valid"),
            (500, 500 * 1024 * 1024)
        );
        assert!(parse_max_upload_mb("0").is_err());
        assert!(parse_max_upload_mb("99999").is_err());
        assert!(parse_max_upload_mb("abc").is_err());

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn normalizes_default_ports_and_guards_sync_script_origin() {
        assert_eq!(
            normalize_origin("http://example.com:80/"),
            "http://example.com"
        );
        assert_eq!(
            normalize_origin("https://example.com:443/app"),
            "https://example.com"
        );
        assert_eq!(normalize_origin("http://[::1]:80/"), "http://[::1]");
        assert_eq!(
            normalize_origin("http://127.0.0.1:8080/"),
            "http://127.0.0.1:8080"
        );

        let origins = vec![OriginState {
            origin: "https://app.example.com:443".to_string(),
            local_storage: vec![LocalStorageItem {
                name: "jwt".to_string(),
                value: "tok_secret_123".to_string(),
            }],
        }];
        let script =
            build_single_origin_local_storage_sync_script("https://app.example.com", &origins, 7);
        assert!(script.contains("location.origin.toLowerCase()!==__expected"));
        assert!(script.contains("\"https://app.example.com\""));
        assert!(script.contains("tok_secret_123"));
    }

    #[cfg(unix)]
    #[test]
    fn load_storage_state_file_rejects_symlinks_and_prunes_expired_ttl_sidecar() {
        use std::os::unix::fs::symlink;

        let dir = unique_tmp_dir("ttl_and_sym");
        let real_state = dir.join("real_state.json");
        let sym_state = dir.join("state.json");
        fs::write(
            &real_state,
            r#"{"cookies":[{"name":"c1","value":"v1","domain":".example.com","path":"/"}],"origins":[]}"#,
        )
        .expect("write real");
        symlink(&real_state, &sym_state).expect("symlink");
        let err = load_storage_state_file(&sym_state).expect_err("must reject symlink");
        assert!(err.contains("symlink"));

        let active_state = dir.join("active.json");
        fs::write(
            &active_state,
            r#"{
                "cookies":[
                    {"name":"exp_ck","value":"v1","domain":".expired.example","path":"/"},
                    {"name":"live_ck","value":"v2","domain":".keep.example","path":"/"}
                ],
                "origins":[
                    {"origin":"https://app.expired.example","localStorage":[{"name":"k","value":"secret_ls"}]},
                    {"origin":"https://app.keep.example","localStorage":[{"name":"k","value":"live_ls"}]}
                ]
            }"#,
        )
        .expect("write active");
        fs::write(
            ttl_sidecar_path(&active_state),
            r#"{"domains":{"expired.example":1,"keep.example":4102444800}}"#,
        )
        .expect("write ttl");

        let loaded = load_storage_state_file(&active_state).expect("load state");
        assert_eq!(loaded.cookies.len(), 1);
        assert_eq!(loaded.cookies[0].domain, ".keep.example");
        assert_eq!(loaded.origins.len(), 1);
        assert_eq!(loaded.origins[0].origin, "https://app.keep.example");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_form_value_file_blocks_sensitive_files_and_reads_valid_utf8() {
        let root = unique_tmp_dir("form_file_root");
        let allowed = root.join("drafts");
        let git_dir = allowed.join(".git");
        fs::create_dir_all(&git_dir).expect("mkdir .git");

        let ok_file = allowed.join("submission_form.json");
        fs::write(&ok_file, r#"{"title":"Hello"}"#).expect("write ok");
        let draft_md = allowed.join("draft.md");
        fs::write(&draft_md, "# Report\n\nBody").expect("write md");

        let dot_env = allowed.join(".env");
        fs::write(&dot_env, "API_KEY=secret").expect("write .env");
        let dot_env_local = allowed.join(".env.local");
        fs::write(&dot_env_local, "TOKEN=secret").expect("write .env.local");
        let secrets_env = allowed.join("secrets.env");
        fs::write(&secrets_env, "SECRET=1").expect("write secrets.env");
        let pem_file = allowed.join("private.pem");
        fs::write(&pem_file, "-----BEGIN KEY-----").expect("write pem");
        let git_cfg = git_dir.join("config");
        fs::write(&git_cfg, "[core]").expect("write git config");

        assert!(is_sensitive_secret_path(&dot_env));
        assert!(is_sensitive_secret_path(&dot_env_local));
        assert!(is_sensitive_secret_path(&secrets_env));
        assert!(is_sensitive_secret_path(&pem_file));
        assert!(is_sensitive_secret_path(&git_cfg));
        assert!(!is_sensitive_secret_path(&ok_file));
        assert!(!is_sensitive_secret_path(&draft_md));

        let roots = vec![allowed.clone()];
        assert_eq!(
            read_form_value_file(&ok_file, &roots, &[], &[]).expect("read json"),
            r#"{"title":"Hello"}"#
        );
        for blocked in [&dot_env, &dot_env_local, &secrets_env, &pem_file, &git_cfg] {
            let err = read_form_value_file(blocked, &roots, &[], &[])
                .expect_err("sensitive file must be rejected");
            assert!(err.contains("sensitive file"));
            let up_err = validate_upload_path(blocked, &roots, &[], &[], DEFAULT_MAX_UPLOAD_BYTES)
                .expect_err("validate_upload_path must also reject sensitive file");
            assert!(up_err.contains("sensitive file"));
        }

        let dev_vars = allowed.join(".dev.vars");
        let dev_vars_prod = allowed.join(".dev.vars.production");
        let sqlite_db = allowed.join("app.sqlite3");
        let ecdsa_key = allowed.join("id_ecdsa");
        let docker_dir = allowed.join(".docker");
        fs::create_dir_all(&docker_dir).expect("mkdir .docker");
        let docker_cfg = docker_dir.join("config.json");
        for extra in [
            &dev_vars,
            &dev_vars_prod,
            &sqlite_db,
            &ecdsa_key,
            &docker_cfg,
        ] {
            fs::write(extra, "secret-data").expect("write extra sensitive");
            let err = validate_upload_path(extra, &roots, &[], &[], DEFAULT_MAX_UPLOAD_BYTES)
                .expect_err("expanded sensitive pattern must be blocked");
            assert!(err.contains("sensitive file"));
        }

        let too_big = allowed.join("oversized.txt");
        let f_big = fs::File::create(&too_big).expect("create big");
        f_big.set_len(MAX_FORM_FILE_BYTES + 1).expect("set len");
        let big_err = read_form_value_file(&too_big, &roots, &[], &[]).expect_err("too big");
        assert!(big_err.contains("exceeds"));

        let fp = file_mtime_fingerprint(&ok_file).expect("fingerprint");
        assert_eq!(fp.1, 17);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn origin_script_index_isolates_per_origin_entries_and_filters_domains() {
        let orig_a = format!("{}://alpha.test.local:443/", "https");
        let orig_b = format!("{}://beta.other.local", "https");
        let orig_c = format!("{}://gamma.untrusted.local", "https");
        let key_a = format!("{}://alpha.test.local", "https");
        let origins = vec![
            OriginState {
                origin: orig_a.clone(),
                local_storage: vec![LocalStorageItem {
                    name: "ui_mode".to_string(),
                    value: "alpha_dark".to_string(),
                }],
            },
            OriginState {
                origin: orig_b.clone(),
                local_storage: vec![LocalStorageItem {
                    name: "ui_mode".to_string(),
                    value: "beta_light".to_string(),
                }],
            },
        ];
        let idx = build_origin_script_index(&origins, 3);
        assert_eq!(idx.rev, 3);
        assert_eq!(idx.by_origin.len(), 2);

        let alpha = idx.by_origin.get(&key_a).expect("alpha indexed");
        assert!(alpha.init_source.contains("alpha_dark"));
        assert!(!alpha.init_source.contains("beta_light"));
        assert!(!alpha.init_source.contains("beta.other.local"));

        let beta = idx.by_origin.get(&orig_b).expect("beta indexed");
        assert!(beta.init_source.contains("beta_light"));
        assert!(!beta.init_source.contains("alpha_dark"));
        assert!(!beta.init_source.contains("alpha.test.local"));

        assert!(!idx.by_origin.contains_key(&orig_c));

        let filtered = filter_origins_for_domains(&origins, &["test.local".to_string()]);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].origin, orig_a);

        // Incremental hot-reload: mutating beta preserves alpha's rev=3 while bumping beta to rev=4.
        let updated = vec![
            origins[0].clone(),
            OriginState {
                origin: orig_b.clone(),
                local_storage: vec![LocalStorageItem {
                    name: "ui_mode".to_string(),
                    value: "beta_high_contrast".to_string(),
                }],
            },
        ];
        let idx2 = build_origin_script_index_incremental(&updated, 4, Some(&idx));
        assert_eq!(idx2.rev, 4);
        assert_eq!(idx2.by_origin.get(&key_a).expect("alpha").rev, 3);
        assert_eq!(idx2.by_origin.get(&orig_b).expect("beta").rev, 4);
        assert!(idx2
            .by_origin
            .get(&orig_b)
            .expect("beta")
            .init_source
            .contains("beta_high_contrast"));
    }
}
