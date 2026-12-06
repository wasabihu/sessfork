//! Named Profile Vault loader & strict path/slug/symlink guards shared across
//! `sessfork` (Python CLI) and `sessfork-mcp` (native Rust CDP MCP).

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

fn default_schema_version() -> u32 {
    PROFILE_SCHEMA_VERSION
}

fn default_true() -> bool {
    true
}

fn default_encryption() -> String {
    "none".to_string()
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
    /// Human-readable, strictly redacted summary tag for tab listings and receipts.
    #[cfg(test)]
    pub fn redacted_tag(&self) -> String {
        let mut parts = vec![format!("profile={}", self.config.name)];
        if let Some(ref p) = self.proxy {
            parts.push(format!("proxy={}", p.redacted_url()));
        }
        if let Some(ref tz) = self.config.timezone {
            parts.push(format!("tz={}", tz));
        }
        if let Some(ref loc) = self.config.locale {
            parts.push(format!("locale={}", loc));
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

fn reject_symlink_if_exists(path: &Path, label: &str) -> Result<(), String> {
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
    if let Some(raw_eng) = cfg.engine.take() {
        let eng = raw_eng.trim().to_ascii_lowercase();
        if !eng.is_empty() {
            if eng != "moli" && eng != "chrome" {
                return Err(format!(
                    "Profile '{}' has invalid engine '{}' (expected 'moli' or 'chrome')",
                    name, raw_eng
                ));
            }
            cfg.engine = Some(eng);
        }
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
    let engine = match obj
        .get("engine")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some("moli") => Some("moli".to_string()),
        Some("chrome") => Some("chrome".to_string()),
        Some(other) => {
            return Err(format!(
                "Invalid profile engine '{}': expected 'moli' or 'chrome'",
                other
            ));
        }
        None => None,
    };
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
    let entries = fs::read_dir(&pdir)
        .map_err(|e| format!("Cannot list profile '{}' entries: {}", name, e))?;
    for entry in entries.flatten() {
        let ep = entry.path();
        reject_symlink_if_exists(&ep, "profile entry")?;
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
}
