//! Named Profile Vault loader & strict path/slug/symlink guards shared across
//! `sessfork` (Python CLI) and `sessfork-mcp` (native Rust CDP MCP).

use crate::launcher::{validate_loopback_attach_url, validate_loopback_http_url};
use crate::native_host::{ensure_dir_no_symlink, validate_domain, write_file_atomic};
use crate::proxy::{
    validate_country_code, validate_preflight_url, validate_proxy_bypass_list, ProxySpec,
};
use crate::storage::load_storage_state_file;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const PROFILE_SCHEMA_VERSION: u32 = 1;
const MAX_PROFILE_NAME_LEN: usize = 48;
const MAX_PROFILE_JSON_BYTES: u64 = 256 * 1024;
pub const MAX_FINGERPRINT_SEED: u32 = i32::MAX as u32;

fn default_schema_version() -> u32 {
    PROFILE_SCHEMA_VERSION
}

fn default_true() -> bool {
    true
}

fn default_encryption() -> String {
    "none".to_string()
}

fn default_http_method() -> String {
    "GET".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EmulationMode {
    #[default]
    Standard,
    Passthrough,
}

impl EmulationMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Passthrough => "passthrough",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "standard" => Ok(Self::Standard),
            "passthrough" => Ok(Self::Passthrough),
            other => Err(format!(
                "Invalid emulation mode '{}': expected 'standard' or 'passthrough'",
                other
            )),
        }
    }
}

fn is_valid_http_header_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 {
        return false;
    }
    name.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    })
}

fn is_forbidden_override_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("connection")
}

pub(crate) fn contains_ascii_case_insensitive(haystack: &str, needle_lower: &[u8]) -> bool {
    !needle_lower.is_empty()
        && haystack
            .as_bytes()
            .windows(needle_lower.len())
            .any(|w| w.eq_ignore_ascii_case(needle_lower))
}

fn is_secret_header_name(name: &str) -> bool {
    let trimmed = name.trim();
    [
        b"auth".as_slice(),
        b"token",
        b"key",
        b"secret",
        b"cookie",
        b"password",
    ]
    .into_iter()
    .any(|tok| contains_ascii_case_insensitive(trimmed, tok))
}

struct BoundedByteCounter {
    written: usize,
    limit: usize,
    exceeded: bool,
}

impl std::io::Write for BoundedByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let next = self.written.saturating_add(buf.len());
        if next > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::other("byte limit exceeded"));
        }
        self.written = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

const MAX_HTTP_STEP_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpStep {
    #[serde(default = "default_http_method")]
    pub method: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub headers: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
}

impl HttpStep {
    fn validate_head(&self, label: &str) -> Result<(), String> {
        let method = self.method.trim().to_ascii_uppercase();
        if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "DELETE" | "PATCH") {
            return Err(format!(
                "Invalid HTTP method '{}' in {}: expected GET, POST, PUT, DELETE, or PATCH",
                self.method, label
            ));
        }
        validate_loopback_http_url(&self.url)
            .map_err(|e| format!("Invalid loopback URL in {}: {}", label, e))?;
        if self.headers.len() > 32 {
            return Err(format!("Too many HTTP headers in {} (max 32)", label));
        }
        for (k, v) in &self.headers {
            let kt = k.trim();
            if !is_valid_http_header_name(kt) {
                return Err(format!("Invalid HTTP header name '{}' in {}", k, label));
            }
            if is_forbidden_override_header(kt) {
                return Err(format!(
                    "Refusing framing/host header override '{}' in {}",
                    kt, label
                ));
            }
            if v.len() > 4096
                || v.bytes()
                    .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t'))
            {
                return Err(format!(
                    "HTTP header '{}' in {} contains control/CRLF bytes or exceeds 4096 bytes",
                    kt, label
                ));
            }
        }
        Ok(())
    }

    pub fn validate(&self, label: &str) -> Result<(), String> {
        self.validate_head(label)?;
        if let Some(ref b) = self.body {
            let mut counter = BoundedByteCounter {
                written: 0,
                limit: MAX_HTTP_STEP_BODY_BYTES,
                exceeded: false,
            };
            if serde_json::to_writer(&mut counter, b).is_err() {
                if counter.exceeded {
                    return Err(format!("HTTP body in {} exceeds 64 KiB limit", label));
                }
                return Err(format!("Failed to encode HTTP body in {}", label));
            }
        }
        Ok(())
    }

    pub fn validate_and_encode_body(&self, label: &str) -> Result<Option<Vec<u8>>, String> {
        self.validate_head(label)?;
        match self.body {
            Some(ref b) => {
                let encoded = serde_json::to_vec(b)
                    .map_err(|_| format!("Failed to encode HTTP body in {}", label))?;
                if encoded.len() > MAX_HTTP_STEP_BODY_BYTES {
                    return Err(format!("HTTP body in {} exceeds 64 KiB limit", label));
                }
                Ok(Some(encoded))
            }
            None => Ok(None),
        }
    }

    pub fn has_secret_headers(&self) -> bool {
        self.headers.keys().any(|k| is_secret_header_name(k))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "driver", rename_all = "lowercase")]
pub enum LauncherConfig {
    #[serde(rename_all = "camelCase")]
    Attach { cdp_url: String },
    #[serde(rename_all = "camelCase")]
    Spawn {
        executable: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "HashMap::is_empty")]
        env: HashMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seed: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user_data_dir: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    Http {
        start: HttpStep,
        ws_pointer: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stop: Option<HttpStep>,
        #[serde(default = "default_true")]
        close_on_exit: bool,
    },
}

fn is_restricted_spawn_env_key(key: &str) -> bool {
    let up = key.to_ascii_uppercase();
    up.ends_with("_PRELOAD")
        || up.contains("INSERT_LIBRARIES")
        || up.ends_with("_LIBRARY_PATH")
        || matches!(up.as_str(), "NODE_OPTIONS" | "PYTHONSTARTUP")
}

impl LauncherConfig {
    pub fn driver_name(&self) -> &'static str {
        match self {
            Self::Attach { .. } => "attach",
            Self::Spawn { .. } => "spawn",
            Self::Http { .. } => "http",
        }
    }

    pub fn has_auth(&self) -> bool {
        match self {
            Self::Attach { .. } | Self::Spawn { .. } => false,
            Self::Http { start, stop, .. } => {
                start.has_secret_headers()
                    || stop.as_ref().is_some_and(HttpStep::has_secret_headers)
            }
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Attach { cdp_url } => {
                validate_loopback_attach_url(cdp_url)
                    .map_err(|e| format!("Invalid attach.cdpUrl: {}", e))?;
                Ok(())
            }
            Self::Spawn {
                executable,
                args,
                env,
                seed,
                user_data_dir,
            } => {
                let exe = executable.trim();
                if exe.is_empty()
                    || exe.len() > 1024
                    || exe.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n'))
                {
                    return Err(
                        "launcher.executable must be a non-empty path without NUL/CRLF (<= 1024 bytes)"
                            .to_string(),
                    );
                }
                if args.len() > 128 {
                    return Err("launcher.args exceeds 128 arguments limit".to_string());
                }
                for a in args {
                    if a.len() > 2048 || a.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
                        return Err(
                            "launcher.args entry contains NUL/CRLF or exceeds 2048 bytes"
                                .to_string(),
                        );
                    }
                    if a.contains("{seed}") && seed.is_none() {
                        return Err(
                            "launcher.args references '{seed}' but launcher.seed is not set"
                                .to_string(),
                        );
                    }
                }
                if env.len() > 64 {
                    return Err("launcher.env exceeds 64 variables limit".to_string());
                }
                for (k, v) in env {
                    let kt = k.trim();
                    if kt.is_empty()
                        || kt.len() > 64
                        || !matches!(kt.as_bytes()[0], b'A'..=b'Z' | b'a'..=b'z' | b'_')
                        || !kt.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        return Err(format!("Invalid launcher.env variable name '{}'", k));
                    }
                    if is_restricted_spawn_env_key(kt) {
                        return Err(format!(
                            "Refusing restricted environment variable '{}' in launcher.env",
                            kt
                        ));
                    }
                    if v.len() > 2048 || v.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
                        return Err(format!(
                            "launcher.env['{}'] contains NUL/CRLF or exceeds 2048 bytes",
                            kt
                        ));
                    }
                }
                if let Some(s) = *seed {
                    if s == 0 || s > MAX_FINGERPRINT_SEED {
                        return Err(format!(
                            "launcher.seed must be in 1..={} (32-bit positive integer)",
                            MAX_FINGERPRINT_SEED
                        ));
                    }
                }
                if let Some(ref udir) = user_data_dir {
                    let trimmed = udir.trim();
                    if trimmed.is_empty()
                        || trimmed.len() > 1024
                        || trimmed.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n'))
                    {
                        return Err(
                            "launcher.userDataDir must be a non-empty path without NUL/CRLF"
                                .to_string(),
                        );
                    }
                }
                Ok(())
            }
            Self::Http {
                start,
                ws_pointer,
                stop,
                ..
            } => {
                start.validate("launcher.start")?;
                let ptr = ws_pointer.trim();
                if ptr.is_empty()
                    || ptr.len() > 256
                    || !ptr.starts_with('/')
                    || ptr.bytes().any(|b| b < 0x20 || b == 0x7F)
                {
                    return Err(
                        "launcher.wsPointer must be a valid RFC 6901 JSON Pointer starting with '/'"
                            .to_string(),
                    );
                }
                if let Some(ref stop_step) = stop {
                    stop_step.validate("launcher.stop")?;
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeoCoords {
    pub latitude: f64,
    pub longitude: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accuracy: Option<f64>,
}

impl GeoCoords {
    pub fn validate(&self) -> Result<(), String> {
        if !self.latitude.is_finite() || !(-90.0..=90.0).contains(&self.latitude) {
            return Err("geolocation.latitude must be a finite number in -90..=90".to_string());
        }
        if !self.longitude.is_finite() || !(-180.0..=180.0).contains(&self.longitude) {
            return Err("geolocation.longitude must be a finite number in -180..=180".to_string());
        }
        if let Some(acc) = self.accuracy {
            if !acc.is_finite() || acc <= 0.0 || acc > 100_000.0 {
                return Err(
                    "geolocation.accuracy must be a finite number in (0, 100000]".to_string(),
                );
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub name: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_bypass_list: Option<String>,
    #[serde(default = "default_true")]
    pub require_proxy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preflight_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geolocation: Option<GeoCoords>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    #[serde(default)]
    pub emulation: EmulationMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher: Option<LauncherConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default)]
    pub ephemeral: bool,
    #[serde(default = "default_encryption")]
    pub encryption: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LoadedProfile {
    pub config: ProfileConfig,
    pub proxy: Option<ProxySpec>,
    pub state_path: PathBuf,
}

impl LoadedProfile {
    pub fn profile_dir(&self) -> PathBuf {
        self.state_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    pub fn default_user_data_dir(&self) -> PathBuf {
        self.profile_dir().join("user-data")
    }

    /// Human-readable, strictly redacted summary tag for tab listings and receipts.
    #[cfg(test)]
    pub fn redacted_tag(&self) -> String {
        let mut parts = vec![format!("profile={}", self.config.name)];
        if let Some(ref launcher) = self.config.launcher {
            parts.push(format!("driver={}", launcher.driver_name()));
        }
        if let Some(ref p) = self.proxy {
            parts.push(format!("proxy={}", p.redacted_url()));
        }
        if let Some(ref tz) = self.config.timezone {
            parts.push(format!("tz={}", tz));
        }
        if let Some(ref loc) = self.config.locale {
            parts.push(format!("locale={}", loc));
        }
        if self.config.emulation == EmulationMode::Passthrough {
            parts.push("passthrough".to_string());
        }
        if self.config.ephemeral {
            parts.push("ephemeral".to_string());
        }
        parts.join(" ")
    }
}

/// Validate a named profile slug: `^[a-z0-9][a-z0-9_-]{0,47}$`, excluding reserved `"default"`.
pub fn validate_profile_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PROFILE_NAME_LEN {
        return Err(format!(
            "Invalid profile name: must be 1..={} characters matching ^[a-z0-9][a-z0-9_-]*$",
            MAX_PROFILE_NAME_LEN
        ));
    }
    if trimmed == "default" {
        return Err(
            "Invalid profile name 'default': reserved for the implicit root state.json".to_string(),
        );
    }
    let bytes = trimmed.as_bytes();
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "Invalid profile name '{}': must start with a lowercase letter or digit",
            trimmed
        ));
    }
    if !bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
    {
        return Err(format!(
            "Invalid profile name '{}': only lowercase letters, digits, '-' and '_' are allowed",
            trimmed
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_timezone(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.contains("..") {
        return Err(format!("Invalid timezone '{}'", trimmed));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+' | b'.'))
    {
        return Err(format!("Invalid timezone '{}'", trimmed));
    }
    Ok(trimmed.to_string())
}

pub fn validate_locale(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 || trimmed.len() > 32 {
        return Err(format!("Invalid locale '{}'", trimmed));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(format!("Invalid locale '{}'", trimmed));
    }
    Ok(trimmed.to_string())
}

pub fn validate_accept_language(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 || trimmed.len() > 128 {
        return Err(format!("Invalid acceptLanguage '{}'", trimmed));
    }
    if !trimmed.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b',' | b';' | b'=' | b'.' | b' ' | b'*')
    }) {
        return Err(format!("Invalid acceptLanguage '{}'", trimmed));
    }
    Ok(trimmed.to_string())
}

pub fn validate_vendor_slug(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 32 || trimmed.contains("..") {
        return Err("Invalid vendor slug: must be 1..=32 characters".to_string());
    }
    if !matches!(trimmed.as_bytes()[0], b'a'..=b'z' | b'0'..=b'9')
        || !trimmed
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_'))
    {
        return Err(format!("Invalid vendor slug '{}'", raw));
    }
    Ok(trimmed)
}

pub fn validate_external_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("Invalid externalId: must be 1..=128 characters".to_string());
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err("Invalid externalId: contains control characters".to_string());
    }
    Ok(trimmed.to_string())
}

fn validate_engine_and_launcher(
    profile_name: &str,
    raw_engine: Option<&str>,
    launcher: Option<&LauncherConfig>,
) -> Result<Option<String>, String> {
    if let Some(l) = launcher {
        l.validate()?;
    }
    let Some(eng_raw) = raw_engine.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let eng = eng_raw.to_ascii_lowercase();
    match eng.as_str() {
        "moli" | "chrome" => Ok(Some(eng)),
        "attach" | "spawn" | "http" => {
            let Some(l) = launcher else {
                return Err(format!(
                    "Profile '{}' sets engine='{}' without a matching 'launcher' configuration",
                    profile_name, eng
                ));
            };
            if l.driver_name() != eng {
                return Err(format!(
                    "Profile '{}' engine '{}' conflicts with launcher.driver '{}'",
                    profile_name,
                    eng,
                    l.driver_name()
                ));
            }
            Ok(Some(eng))
        }
        _ => Err(format!(
            "Profile '{}' has invalid engine '{}' (expected 'moli', 'chrome', 'attach', 'spawn', or 'http')",
            profile_name, eng_raw
        )),
    }
}

pub(crate) fn reject_symlink_if_exists(path: &Path, label: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("Refusing symlinked {}: {}", label, path.display()));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "Cannot inspect {} ({}): {}",
            label,
            path.display(),
            e
        )),
    }
}

/// Resolve the default `profiles` root directory:
/// 1. Explicit `--profiles-dir` if passed;
/// 2. If `--output-dir` ends with `playwright-output`, use its sibling `profiles` dir
///    (keeps custom/test sandboxes cleanly isolated from real `~/.sessfork`);
/// 3. Fallback to `<home>/.sessfork/profiles`.
pub fn resolve_profiles_dir(
    explicit: Option<PathBuf>,
    output_dir: &Path,
    default_home: &Path,
) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    if output_dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "playwright-output")
    {
        if let Some(parent) = output_dir.parent() {
            return parent.join("profiles");
        }
    }
    default_home.join(".sessfork").join("profiles")
}

/// Load and strictly validate a named Profile from `<profiles_dir>/<name>/profile.json`.
/// Rejects symlinks BEFORE resolving paths, checks file size bounds, verifies slug consistency,
/// and parses proxy/emulation specs upfront (`Parse, don't validate`).
pub fn load_named_profile(profiles_dir: &Path, raw_name: &str) -> Result<LoadedProfile, String> {
    let name = validate_profile_name(raw_name)?;

    reject_symlink_if_exists(profiles_dir, "profiles directory")?;
    let pdir = profiles_dir.join(&name);
    reject_symlink_if_exists(&pdir, "profile directory")?;
    let pdir_meta = fs::symlink_metadata(&pdir)
        .map_err(|_| format!("Profile '{}' not found in {}", name, profiles_dir.display()))?;
    if !pdir_meta.is_dir() {
        return Err(format!("Profile '{}' path is not a directory", name));
    }

    let cfg_path = pdir.join("profile.json");
    reject_symlink_if_exists(&cfg_path, "profile.json")?;
    let cfg_meta = fs::symlink_metadata(&cfg_path)
        .map_err(|_| format!("Profile '{}' is missing profile.json", name))?;
    if !cfg_meta.is_file() {
        return Err(format!(
            "Profile '{}' profile.json is not a regular file",
            name
        ));
    }
    if cfg_meta.len() > MAX_PROFILE_JSON_BYTES {
        return Err(format!(
            "Profile '{}' profile.json exceeds {} bytes limit",
            name, MAX_PROFILE_JSON_BYTES
        ));
    }

    let raw_json = fs::read_to_string(&cfg_path)
        .map_err(|e| format!("Failed to read profile '{}': {}", name, e))?;
    let mut cfg: ProfileConfig = serde_json::from_str(&raw_json)
        .map_err(|_| format!("Profile '{}' contains invalid profile.json", name))?;

    if cfg.schema_version != PROFILE_SCHEMA_VERSION {
        return Err(format!(
            "Profile '{}' uses unsupported schemaVersion {} (expected {})",
            name, cfg.schema_version, PROFILE_SCHEMA_VERSION
        ));
    }
    if cfg.name != name {
        return Err(format!(
            "Profile '{}' metadata mismatch (profile.json declares '{}')",
            name, cfg.name
        ));
    }
    if cfg.encryption != "none" {
        return Err(format!(
            "Profile '{}' uses unsupported encryption mode '{}'",
            name, cfg.encryption
        ));
    }
    let raw_eng = cfg.engine.take();
    cfg.engine = validate_engine_and_launcher(&name, raw_eng.as_deref(), cfg.launcher.as_ref())?;
    if let Some(ref v) = cfg.vendor {
        cfg.vendor = Some(validate_vendor_slug(v)?);
    }
    if let Some(ref ext) = cfg.external_id {
        cfg.external_id = Some(validate_external_id(ext)?);
    }
    if cfg.domains.len() > 64 {
        return Err(format!(
            "Profile '{}' defines too many domains (max 64)",
            name
        ));
    }
    if !cfg.domains.is_empty() {
        let mut clean_domains = Vec::with_capacity(cfg.domains.len());
        for raw_dom in &cfg.domains {
            let norm = validate_domain(raw_dom)?;
            if !clean_domains.contains(&norm) {
                clean_domains.push(norm);
            }
        }
        cfg.domains = clean_domains;
    }

    let proxy = match cfg
        .proxy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw_proxy) => {
            let bypass = cfg
                .proxy_bypass_list
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            Some(ProxySpec::parse(raw_proxy, bypass)?)
        }
        None => {
            if let Some(ref bypass) = cfg.proxy_bypass_list {
                if !bypass.trim().is_empty() {
                    let _ = validate_proxy_bypass_list(bypass)?;
                }
            }
            None
        }
    };

    if let Some(ref pre) = cfg.preflight_url {
        cfg.preflight_url = Some(validate_preflight_url(pre)?);
    }
    if let Some(ref cc) = cfg.expected_country {
        cfg.expected_country = Some(validate_country_code(cc)?);
    }
    if let Some(ref tz) = cfg.timezone {
        cfg.timezone = Some(validate_timezone(tz)?);
    }
    if let Some(ref loc) = cfg.locale {
        cfg.locale = Some(validate_locale(loc)?);
    }
    if let Some(ref lang) = cfg.accept_language {
        cfg.accept_language = Some(validate_accept_language(lang)?);
    }
    if let Some(ref geo) = cfg.geolocation {
        geo.validate()?;
    }

    let state_path = pdir.join("state.json");
    reject_symlink_if_exists(&state_path, "profile state.json")?;
    let udir_path = pdir.join("user-data");
    reject_symlink_if_exists(&udir_path, "profile user-data directory")?;
    if !cfg.ephemeral && state_path.exists() {
        let st_meta = fs::symlink_metadata(&state_path)
            .map_err(|e| format!("Cannot inspect profile '{}' state.json: {}", name, e))?;
        if !st_meta.is_file() {
            return Err(format!(
                "Profile '{}' state.json is not a regular file",
                name
            ));
        }
    }

    Ok(LoadedProfile {
        config: cfg,
        proxy,
        state_path,
    })
}

pub fn profile_hot_reload_mirror_path(output_dir: &Path, name: &str) -> PathBuf {
    output_dir.join(format!(".sessfork-profile-{}.json", name))
}

fn state_counts(state_path: &Path) -> (usize, usize) {
    if !state_path.is_file() {
        return (0, 0);
    }
    match load_storage_state_file(state_path) {
        Ok(st) => (st.cookies.len(), st.origins.len()),
        Err(_) => (0, 0),
    }
}

pub fn summarize_named_profile(
    loaded: &LoadedProfile,
    output_dir: &Path,
    active_session_id: Option<&str>,
) -> Value {
    let (cookie_count, origin_count) = if loaded.config.ephemeral {
        (0, 0)
    } else {
        state_counts(&loaded.state_path)
    };
    let mirror = if loaded.config.ephemeral {
        Value::Null
    } else {
        Value::String(
            profile_hot_reload_mirror_path(output_dir, &loaded.config.name)
                .display()
                .to_string(),
        )
    };
    let state_file = if loaded.config.ephemeral {
        Value::Null
    } else {
        Value::String(loaded.state_path.display().to_string())
    };
    json!({
        "name": loaded.config.name,
        "domains": loaded.config.domains,
        "cookieCount": cookie_count,
        "originCount": origin_count,
        "proxyRedacted": loaded.proxy.as_ref().map(ProxySpec::redacted_url),
        "hasProxyAuth": loaded.proxy.as_ref().is_some_and(ProxySpec::has_auth),
        "proxyBypassList": loaded.config.proxy_bypass_list,
        "requireProxy": loaded.config.require_proxy,
        "preflightUrl": loaded.config.preflight_url,
        "expectedCountry": loaded.config.expected_country,
        "timezone": loaded.config.timezone,
        "locale": loaded.config.locale,
        "acceptLanguage": loaded.config.accept_language,
        "engine": loaded.config.engine,
        "emulation": loaded.config.emulation.as_str(),
        "vendor": loaded.config.vendor,
        "externalId": loaded.config.external_id,
        "launcherDriver": loaded.config.launcher.as_ref().map(LauncherConfig::driver_name),
        "hasLauncherAuth": loaded.config.launcher.as_ref().is_some_and(LauncherConfig::has_auth),
        "ephemeral": loaded.config.ephemeral,
        "encryption": loaded.config.encryption,
        "stateFile": state_file,
        "hotReloadStateFile": mirror,
        "activeSessionId": active_session_id,
    })
}

pub fn summarize_default_profile(
    root_state_path: &Path,
    output_dir: &Path,
    active_session_id: Option<&str>,
) -> Value {
    let (cookie_count, origin_count) = state_counts(root_state_path);
    json!({
        "name": "default",
        "domains": [],
        "cookieCount": cookie_count,
        "originCount": origin_count,
        "proxyRedacted": Value::Null,
        "hasProxyAuth": false,
        "proxyBypassList": Value::Null,
        "requireProxy": false,
        "preflightUrl": Value::Null,
        "expectedCountry": Value::Null,
        "timezone": Value::Null,
        "locale": Value::Null,
        "acceptLanguage": Value::Null,
        "engine": Value::Null,
        "emulation": "standard",
        "vendor": Value::Null,
        "externalId": Value::Null,
        "launcherDriver": Value::Null,
        "hasLauncherAuth": false,
        "ephemeral": false,
        "encryption": "none",
        "stateFile": root_state_path.display().to_string(),
        "hotReloadStateFile": output_dir.join(".sessfork-state.json").display().to_string(),
        "activeSessionId": active_session_id,
    })
}

pub fn list_profiles_redacted(
    profiles_dir: &Path,
    root_state_path: &Path,
    output_dir: &Path,
    active_by_profile: &HashMap<String, String>,
) -> Result<Vec<Value>, String> {
    reject_symlink_if_exists(profiles_dir, "profiles directory")?;
    let mut out = vec![summarize_default_profile(
        root_state_path,
        output_dir,
        active_by_profile.get("default").map(String::as_str),
    )];

    if !profiles_dir.exists() {
        return Ok(out);
    }
    let dir_meta = fs::symlink_metadata(profiles_dir)
        .map_err(|e| format!("Cannot inspect profiles directory: {}", e))?;
    if !dir_meta.is_dir() {
        return Err("Profiles path is not a regular directory".to_string());
    }

    let mut names = Vec::new();
    let entries = fs::read_dir(profiles_dir)
        .map_err(|e| format!("Failed to read profiles directory: {}", e))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if let Some(raw_name) = entry.file_name().to_str() {
            if validate_profile_name(raw_name).is_ok() {
                names.push(raw_name.to_string());
            }
        }
    }
    names.sort();

    for name in names {
        if let Ok(loaded) = load_named_profile(profiles_dir, &name) {
            out.push(summarize_named_profile(
                &loaded,
                output_dir,
                active_by_profile.get(&name).map(String::as_str),
            ));
        }
    }
    Ok(out)
}

fn format_utc_iso8601(secs: u64) -> String {
    let sec_of_day = (secs % 86_400) as u32;
    let hour = sec_of_day / 3_600;
    let minute = (sec_of_day % 3_600) / 60;
    let second = sec_of_day % 60;
    // Howard Hinnant's civil-from-days algorithm in pure std.
    let z = (secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, m, d, hour, minute, second
    )
}

fn epoch_timestamp_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_utc_iso8601(secs)
}

pub fn save_named_profile_from_json(
    profiles_dir: &Path,
    output_dir: &Path,
    body: &Value,
) -> Result<LoadedProfile, String> {
    let obj = body
        .as_object()
        .ok_or_else(|| "Request body must be a JSON object".to_string())?;
    let raw_name = obj
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing required field 'name'".to_string())?;
    let name = validate_profile_name(raw_name)?;

    ensure_dir_no_symlink(profiles_dir, true)?;
    let pdir = profiles_dir.join(&name);
    ensure_dir_no_symlink(&pdir, true)?;
    let cfg_path = pdir.join("profile.json");
    reject_symlink_if_exists(&cfg_path, "profile.json")?;

    let existing_created = if cfg_path.exists() {
        load_named_profile(profiles_dir, &name)
            .ok()
            .and_then(|p| p.config.created_at)
    } else {
        None
    };

    let mut domains = Vec::new();
    if let Some(arr) = obj.get("domains").and_then(|v| v.as_array()) {
        for item in arr {
            let Some(raw_d) = item.as_str() else {
                return Err("Profile 'domains' must contain strings only".to_string());
            };
            let clean = validate_domain(raw_d)?;
            if !domains.contains(&clean) {
                domains.push(clean);
            }
        }
    }

    let proxy = obj
        .get("proxy")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let proxy_bypass_list = obj
        .get("proxyBypassList")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_proxy_bypass_list)
        .transpose()?;

    if let Some(ref p) = proxy {
        let _ = ProxySpec::parse(p, proxy_bypass_list.as_deref())?;
    }

    let require_proxy = obj
        .get("requireProxy")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let preflight_url = obj
        .get("preflightUrl")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_preflight_url)
        .transpose()?;
    let expected_country = obj
        .get("expectedCountry")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_country_code)
        .transpose()?;
    let timezone = obj
        .get("timezone")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_timezone)
        .transpose()?;
    let locale = obj
        .get("locale")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_locale)
        .transpose()?;
    let accept_language = obj
        .get("acceptLanguage")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_accept_language)
        .transpose()?;
    let geolocation = match obj.get("geolocation") {
        Some(v) if !v.is_null() => {
            let geo: GeoCoords = serde_json::from_value(v.clone())
                .map_err(|_| "Invalid 'geolocation' object".to_string())?;
            geo.validate()?;
            Some(geo)
        }
        _ => None,
    };
    let emulation = match obj.get("emulation") {
        Some(v) if !v.is_null() => {
            let raw = v
                .as_str()
                .ok_or_else(|| "Profile 'emulation' must be a string".to_string())?;
            EmulationMode::parse(raw)?
        }
        _ => EmulationMode::Standard,
    };
    let launcher = match obj.get("launcher") {
        Some(v) if !v.is_null() => {
            let parsed: LauncherConfig = serde_json::from_value(v.clone())
                .map_err(|e| format!("Invalid 'launcher' object: {}", e))?;
            parsed.validate()?;
            Some(parsed)
        }
        _ => None,
    };
    let raw_engine = obj.get("engine").and_then(|v| v.as_str());
    let engine = validate_engine_and_launcher(&name, raw_engine, launcher.as_ref())?;
    let vendor = obj
        .get("vendor")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_vendor_slug)
        .transpose()?;
    let external_id = obj
        .get("externalId")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_external_id)
        .transpose()?;
    let ephemeral = obj
        .get("ephemeral")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let encryption = obj
        .get("encryption")
        .and_then(|v| v.as_str())
        .unwrap_or("none")
        .to_string();
    if encryption != "none" {
        return Err(format!(
            "Unsupported encryption mode '{}': only 'none' is supported",
            encryption
        ));
    }

    if ephemeral {
        let st_path = pdir.join("state.json");
        reject_symlink_if_exists(&st_path, "profile state.json")?;
        if st_path.exists() {
            let _ = fs::remove_file(&st_path);
        }
        let mirror = profile_hot_reload_mirror_path(output_dir, &name);
        reject_symlink_if_exists(&mirror, "profile hot-reload mirror")?;
        if mirror.exists() {
            let _ = fs::remove_file(&mirror);
        }
    }

    let now_ts = epoch_timestamp_iso();
    let cfg = ProfileConfig {
        schema_version: PROFILE_SCHEMA_VERSION,
        name: name.clone(),
        domains,
        proxy,
        proxy_bypass_list,
        require_proxy,
        preflight_url,
        expected_country,
        timezone,
        locale,
        accept_language,
        geolocation,
        engine,
        emulation,
        launcher,
        vendor,
        external_id,
        ephemeral,
        encryption,
        created_at: Some(existing_created.unwrap_or_else(|| now_ts.clone())),
        updated_at: Some(now_ts),
    };

    let encoded = serde_json::to_vec_pretty(&cfg)
        .map_err(|e| format!("Failed to serialize profile.json: {}", e))?;
    write_file_atomic(&cfg_path, &encoded, true)?;
    load_named_profile(profiles_dir, &name)
}

const CHROMIUM_USER_DATA_SENTINELS: &[&str] = &[
    "RunningChromeVersion",
    "SingletonLock",
    "SingletonCookie",
    "SingletonSocket",
];

fn resolve_in_vault_user_data_dirs(pdir: &Path) -> Vec<PathBuf> {
    let mut udirs = vec![pdir.join("user-data")];
    let cfg_path = pdir.join("profile.json");
    let Ok(meta) = fs::symlink_metadata(&cfg_path) else {
        return udirs;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_PROFILE_JSON_BYTES {
        return udirs;
    }
    let Ok(raw) = fs::read_to_string(&cfg_path) else {
        return udirs;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return udirs;
    };
    let Some(launcher) = val.get("launcher").and_then(|v| v.as_object()) else {
        return udirs;
    };
    let Some(raw_udir) = launcher
        .get("userDataDir")
        .or_else(|| launcher.get("user_data_dir"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return udirs;
    };
    let expanded = raw_udir.replace("{profile_dir}", &pdir.to_string_lossy());
    let Ok(rel) = Path::new(&expanded).strip_prefix(pdir) else {
        return udirs;
    };
    let mut has_normal = false;
    let mut cur = pdir.to_path_buf();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => {
                has_normal = true;
                cur.push(seg);
                if fs::symlink_metadata(&cur)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    return udirs;
                }
            }
            _ => return udirs,
        }
    }
    if has_normal && !udirs.contains(&cur) {
        udirs.push(cur);
    }
    udirs
}

fn assert_chromium_user_data_not_running(udir: &Path, profile_name: &str) -> Result<(), String> {
    let Ok(meta) = fs::symlink_metadata(udir) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        let lock_path = udir.join("SingletonLock");
        if fs::symlink_metadata(&lock_path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            if let Ok(target) = fs::read_link(&lock_path) {
                let raw = target.to_string_lossy();
                if !raw.is_empty() && !raw.contains('/') && !raw.contains('\\') {
                    if let Some((host_part, pid_str)) = raw.rsplit_once('-') {
                        if !host_part.trim().is_empty()
                            && !pid_str.is_empty()
                            && pid_str.bytes().all(|b| b.is_ascii_digit())
                        {
                            if let Ok(pid) = pid_str.parse::<libc::pid_t>() {
                                if pid > 0 {
                                    let mut host_buf = [0u8; 256];
                                    // SAFETY: `host_buf` is valid writable memory of 256 bytes;
                                    // we force a trailing NUL byte before reading it with `CStr`.
                                    let host_rc = unsafe {
                                        libc::gethostname(
                                            host_buf.as_mut_ptr().cast::<libc::c_char>(),
                                            host_buf.len() - 1,
                                        )
                                    };
                                    if host_rc == 0 {
                                        host_buf[255] = 0;
                                        // SAFETY: `host_buf` is guaranteed NUL-terminated.
                                        let local_host = unsafe {
                                            std::ffi::CStr::from_ptr(host_buf.as_ptr().cast())
                                        }
                                        .to_string_lossy()
                                        .trim()
                                        .to_ascii_lowercase();
                                        let short_host =
                                            local_host.split('.').next().unwrap_or("");
                                        let lock_host = host_part.trim().to_ascii_lowercase();
                                        if !local_host.is_empty()
                                            && (lock_host == local_host || lock_host == short_host)
                                        {
                                            // SAFETY: `kill(pid, 0)` sends signal 0 (no signal delivered)
                                            // to probe process existence on POSIX.
                                            let rc = unsafe { libc::kill(pid, 0) };
                                            let alive = rc == 0
                                                || std::io::Error::last_os_error().raw_os_error()
                                                    == Some(libc::EPERM);
                                            if alive {
                                                return Err(format!(
                                                    "Refusing to delete profile '{}': browser process (PID {}) is still running in '{}'. Close the browser first.",
                                                    profile_name,
                                                    pid,
                                                    udir.display()
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let win_lock = udir.join("lockfile");
        if fs::symlink_metadata(&win_lock)
            .map(|m| !m.file_type().is_symlink() && m.is_file())
            .unwrap_or(false)
        {
            if fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&win_lock)
                .is_err()
            {
                return Err(format!(
                    "Refusing to delete profile '{}': browser process holds active lockfile in '{}'. Close the browser first.",
                    profile_name,
                    udir.display()
                ));
            }
        }
    }
    Ok(())
}

fn reject_symlinks_recursive_allowing_sentinels(
    dir: &Path,
    label: &str,
    allowed_sentinel_dirs: &[PathBuf],
) -> Result<(), String> {
    reject_symlink_if_exists(dir, label)?;
    let in_sentinel_dir = allowed_sentinel_dirs.iter().any(|d| d == dir);
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("Cannot list {} ({}): {}", label, dir.display(), e))?;
    for entry in entries.flatten() {
        let ep = entry.path();
        let meta = fs::symlink_metadata(&ep)
            .map_err(|e| format!("Cannot inspect {} ({}): {}", label, ep.display(), e))?;
        if meta.file_type().is_symlink() {
            let is_sentinel = in_sentinel_dir
                && ep
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| CHROMIUM_USER_DATA_SENTINELS.contains(&n));
            if is_sentinel {
                continue;
            }
            return Err(format!("Refusing symlinked {}: {}", label, ep.display()));
        }
        if meta.is_dir() {
            reject_symlinks_recursive_allowing_sentinels(&ep, label, allowed_sentinel_dirs)?;
        }
    }
    Ok(())
}

pub fn delete_named_profile(
    profiles_dir: &Path,
    output_dir: &Path,
    raw_name: &str,
) -> Result<bool, String> {
    let name = validate_profile_name(raw_name)?;
    reject_symlink_if_exists(profiles_dir, "profiles directory")?;
    let pdir = profiles_dir.join(&name);
    reject_symlink_if_exists(&pdir, "profile directory")?;
    if !pdir.exists() {
        return Ok(false);
    }
    let dir_meta = fs::symlink_metadata(&pdir)
        .map_err(|e| format!("Cannot inspect profile '{}': {}", name, e))?;
    if !dir_meta.is_dir() {
        return Err(format!("Profile '{}' is not a regular directory", name));
    }
    let allowed_udirs = resolve_in_vault_user_data_dirs(&pdir);
    for udir in &allowed_udirs {
        assert_chromium_user_data_not_running(udir, &name)?;
    }
    reject_symlinks_recursive_allowing_sentinels(&pdir, "profile entry", &allowed_udirs)?;
    for udir in &allowed_udirs {
        for sentinel in CHROMIUM_USER_DATA_SENTINELS {
            let cand = udir.join(sentinel);
            if fs::symlink_metadata(&cand)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                let _ = fs::remove_file(&cand);
            }
        }
    }
    fs::remove_dir_all(&pdir).map_err(|e| format!("Failed to remove profile '{}': {}", name, e))?;

    let mirror = profile_hot_reload_mirror_path(output_dir, &name);
    if fs::symlink_metadata(&mirror)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
    {
        let _ = fs::remove_file(&mirror);
    }
    Ok(true)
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
        let dir = std::env::temp_dir().join(format!(
            "sessfork_profile_test_{}_{}_{}",
            tag,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn validates_profile_slugs_strictly() {
        for good in ["a", "us-qa", "work_01", "prod-eu-2"] {
            assert_eq!(validate_profile_name(good).expect("valid slug"), good);
        }
        for bad in [
            "",
            "default",
            "../pwn",
            "..\\pwn",
            ".hidden",
            "-leading",
            "_leading",
            "UpperCase",
            "has space",
            "a/b",
            "a.b",
            &"a".repeat(49),
        ] {
            assert!(
                validate_profile_name(bad).is_err(),
                "expected slug '{}' to fail",
                bad
            );
        }
    }

    #[test]
    fn loads_valid_profile_and_redacts_proxy_auth() {
        let root = unique_tmp_dir("valid");
        let pdir = root.join("us-qa");
        fs::create_dir_all(&pdir).expect("mkdir");
        fs::write(
            pdir.join("profile.json"),
            r#"{
              "schemaVersion": 1,
              "name": "us-qa",
              "domains": ["example.com"],
              "proxy": "socks5h://u1:PASS_SENTINEL@127.0.0.1:1080",
              "requireProxy": true,
              "timezone": "America/New_York",
              "locale": "en-US",
              "ephemeral": false
            }"#,
        )
        .expect("write profile.json");

        let loaded = load_named_profile(&root, "us-qa").expect("load valid profile");
        assert_eq!(loaded.config.name, "us-qa");
        assert_eq!(loaded.config.timezone.as_deref(), Some("America/New_York"));
        assert_eq!(loaded.config.locale.as_deref(), Some("en-US"));
        let tag = loaded.redacted_tag();
        assert!(tag.contains("profile=us-qa"));
        assert!(tag.contains("proxy=socks5h://127.0.0.1:1080"));
        assert!(!tag.contains("PASS_SENTINEL"));

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_profile_config_and_state() {
        use std::os::unix::fs::symlink;

        let root = unique_tmp_dir("symlink");
        let outside = unique_tmp_dir("outside");
        let victim_cfg = outside.join("victim.json");
        fs::write(&victim_cfg, r#"{"name":"evil"}"#).expect("write victim");

        // 1. Symlinked profile.json
        let p1 = root.join("evil");
        fs::create_dir_all(&p1).expect("mkdir p1");
        symlink(&victim_cfg, p1.join("profile.json")).expect("symlink cfg");
        let err1 =
            load_named_profile(&root, "evil").expect_err("must reject symlinked profile.json");
        assert!(err1.contains("symlink"));

        // 2. Symlinked state.json
        let p2 = root.join("stlink");
        fs::create_dir_all(&p2).expect("mkdir p2");
        fs::write(p2.join("profile.json"), r#"{"name":"stlink"}"#).expect("write p2 cfg");
        symlink(&victim_cfg, p2.join("state.json")).expect("symlink state");
        let err2 =
            load_named_profile(&root, "stlink").expect_err("must reject symlinked state.json");
        assert!(err2.contains("symlink"));

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn formats_utc_iso8601_timestamps() {
        assert_eq!(format_utc_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc_iso8601(951_782_400), "2000-02-29T00:00:00Z");
        let now = epoch_timestamp_iso();
        assert_eq!(now.len(), 20);
        assert!(now.ends_with('Z'));
        assert_eq!(&now[10..11], "T");
    }

    #[test]
    fn load_named_profile_rejects_public_suffix_and_bad_schema() {
        let root = unique_tmp_dir("bad_disk");
        for (pname, body) in [
            (
                "bad-dom",
                r#"{"schemaVersion":1,"name":"bad-dom","domains":["com"]}"#,
            ),
            (
                "bad-etld",
                r#"{"schemaVersion":1,"name":"bad-etld","domains":["co.uk"]}"#,
            ),
            (
                "bad-ver",
                r#"{"schemaVersion":99,"name":"bad-ver","domains":["example.com"]}"#,
            ),
            (
                "bad-eng",
                r#"{"schemaVersion":1,"name":"bad-eng","engine":"firefox"}"#,
            ),
        ] {
            let pdir = root.join(pname);
            fs::create_dir_all(&pdir).expect("mkdir");
            fs::write(pdir.join("profile.json"), body).expect("write");
            assert!(
                load_named_profile(&root, pname).is_err(),
                "must reject tampered profile '{}'",
                pname
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn loads_launcher_profiles_redacts_headers_and_validates_bounds() {
        let root = unique_tmp_dir("launcher");
        let out = root.join("out");
        let loopback_start = format!("{}://127.0.0.1:40325/profiles/prof_99/start", "http");
        let loopback_stop = format!("{}://127.0.0.1:40325/profiles/prof_99/stop", "http");
        let saved = save_named_profile_from_json(
            &root,
            &out,
            &json!({
                "name": "shard-us-01",
                "emulation": "passthrough",
                "engine": "http",
                "vendor": "shardbrowser",
                "externalId": "prof_99",
                "launcher": {
                    "driver": "http",
                    "start": {
                        "method": "POST",
                        "url": loopback_start,
                        "headers": {
                            "Authorization": "sample-redacted-val-1",
                            "X-API-Key": "sample-redacted-val-2"
                        }
                    },
                    "wsPointer": "/cdp/web_socket_debugger_url",
                    "stop": {
                        "method": "POST",
                        "url": loopback_stop,
                        "headers": {
                            "Authorization": "sample-redacted-val-1"
                        }
                    },
                    "closeOnExit": true
                }
            }),
        )
        .expect("save shardbrowser profile");

        assert_eq!(saved.config.emulation, EmulationMode::Passthrough);
        assert_eq!(saved.config.vendor.as_deref(), Some("shardbrowser"));
        assert_eq!(saved.config.external_id.as_deref(), Some("prof_99"));

        let summary = summarize_named_profile(&saved, &out, None);
        let serialized = serde_json::to_string(&summary).expect("serialize summary");
        assert_eq!(summary["emulation"], "passthrough");
        assert_eq!(summary["launcherDriver"], "http");
        assert_eq!(summary["hasLauncherAuth"], true);
        assert!(!serialized.contains("sample-redacted-val-1"));
        assert!(!serialized.contains("sample-redacted-val-2"));
        assert!(!saved.redacted_tag().contains("sample-redacted-val-1"));

        let bad_hdr_val = format!("line1{}line2", '\n');
        let non_loopback_url = format!("{}://198.51.100.10:8080/status", "http");
        let ok_loopback_url = format!("{}://127.0.0.1:50325/api/v1/browser/start", "http");
        for bad in [
            json!({
                "name": "bad-non-loopback",
                "launcher": {
                    "driver": "http",
                    "start": { "method": "GET", "url": non_loopback_url },
                    "wsPointer": "/data/ws"
                }
            }),
            json!({
                "name": "bad-header-ctl",
                "launcher": {
                    "driver": "http",
                    "start": {
                        "method": "GET",
                        "url": ok_loopback_url,
                        "headers": { "X-Custom": bad_hdr_val }
                    },
                    "wsPointer": "/data/ws/puppeteer"
                }
            }),
            json!({
                "name": "bad-env-key",
                "launcher": {
                    "driver": "spawn",
                    "executable": "/usr/bin/chromium",
                    "env": { "NODE_OPTIONS": "--inspect" }
                }
            }),
            json!({
                "name": "bad-seed",
                "launcher": {
                    "driver": "spawn",
                    "executable": "/usr/bin/chromium",
                    "seed": 0
                }
            }),
            json!({
                "name": "bad-seed-overflow",
                "launcher": {
                    "driver": "spawn",
                    "executable": "/usr/bin/chromium",
                    "seed": 3_000_000_000u64
                }
            }),
            json!({
                "name": "bad-engine-mismatch",
                "engine": "attach",
                "launcher": {
                    "driver": "spawn",
                    "executable": "/usr/bin/chromium"
                }
            }),
            json!({
                "name": "bad-vendor-dotdot",
                "vendor": "bad..vendor"
            }),
            json!({
                "name": "bad-body-oversize",
                "launcher": {
                    "driver": "http",
                    "start": {
                        "method": "POST",
                        "url": ok_loopback_url,
                        "body": { "pad": "x".repeat(70_000) }
                    },
                    "wsPointer": "/data/ws"
                }
            }),
        ] {
            assert!(
                save_named_profile_from_json(&root, &out, &bad).is_err(),
                "expected invalid launcher payload to fail: {bad}"
            );
        }

        assert_eq!(
            validate_vendor_slug("custom.vendor-1").as_deref(),
            Ok("custom.vendor-1")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn delete_named_profile_blocks_live_singleton_lock_and_cleans_stale_sentinels_including_custom_udir(
    ) {
        let root = unique_tmp_dir("delete_lock");
        let profiles = root.join("profiles");
        let out = root.join("out");
        let pdir = profiles.join("live-custom");
        let udir = pdir.join("custom-udir");
        fs::create_dir_all(udir.join("Default")).expect("mkdir custom udir");
        fs::write(
            pdir.join("profile.json"),
            r#"{
              "schemaVersion": 1,
              "name": "live-custom",
              "requireProxy": false,
              "launcher": {
                "driver": "spawn",
                "executable": "/usr/bin/chromium",
                "userDataDir": "{profile_dir}/custom-udir"
              }
            }"#,
        )
        .expect("write profile");
        let cookies = udir.join("Default").join("Cookies");
        fs::write(&cookies, "keep").expect("write cookies");

        let mut host_buf = [0u8; 256];
        // SAFETY: valid 256-byte buffer with trailing NUL termination.
        assert_eq!(
            unsafe {
                libc::gethostname(
                    host_buf.as_mut_ptr().cast::<libc::c_char>(),
                    host_buf.len() - 1,
                )
            },
            0
        );
        host_buf[255] = 0;
        // SAFETY: `host_buf` is NUL-terminated.
        let local_host = unsafe { std::ffi::CStr::from_ptr(host_buf.as_ptr().cast()) }
            .to_string_lossy()
            .trim()
            .to_string();

        let lock_path = udir.join("SingletonLock");
        std::os::unix::fs::symlink(format!("{}-{}", local_host, std::process::id()), &lock_path)
            .expect("create live SingletonLock");
        let err = delete_named_profile(&profiles, &out, "live-custom")
            .expect_err("live browser SingletonLock must refuse delete");
        assert!(err.contains("still running"), "unexpected error: {}", err);
        assert!(cookies.is_file());

        // Replace with stale/foreign SingletonLock + sentinel + evil symlink checks.
        fs::remove_file(&lock_path).expect("unlink live lock");
        let outside = root.join("outside.txt");
        fs::write(&outside, "untouched").expect("write outside");
        std::os::unix::fs::symlink(&outside, udir.join("evil_link")).expect("evil link");
        assert!(delete_named_profile(&profiles, &out, "live-custom").is_err());
        assert_eq!(fs::read_to_string(&outside).expect("read outside"), "untouched");
        fs::remove_file(udir.join("evil_link")).expect("remove evil link");

        // Nested sentinel symlink under subdirectory must still fail closed.
        std::os::unix::fs::symlink(&outside, udir.join("Default").join("SingletonLock"))
            .expect("nested sentinel");
        assert!(delete_named_profile(&profiles, &out, "live-custom").is_err());
        fs::remove_file(udir.join("Default").join("SingletonLock")).expect("remove nested");

        // Top-level stale SingletonLock + RunningChromeVersion inside custom-udir succeed cleanly.
        std::os::unix::fs::symlink("other-host-999999", &lock_path).expect("stale lock");
        std::os::unix::fs::symlink(&outside, udir.join("RunningChromeVersion"))
            .expect("sentinel version");
        assert!(
            delete_named_profile(&profiles, &out, "live-custom").expect("delete stale custom")
        );
        assert!(!pdir.exists());
        assert_eq!(fs::read_to_string(&outside).expect("outside intact"), "untouched");

        let _ = fs::remove_dir_all(&root);
    }
}
