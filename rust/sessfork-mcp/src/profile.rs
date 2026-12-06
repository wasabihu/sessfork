//! Named Profile Vault loader & strict path/slug/symlink guards shared across
//! `sessfork` (Python CLI) and `sessfork-mcp` (native Rust CDP MCP).

use crate::proxy::{
    validate_country_code, validate_preflight_url, validate_proxy_bypass_list, ProxySpec,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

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
    if !trimmed.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+' | b'.')
    }) {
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
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b',' | b';' | b'=' | b'.' | b' ' | b'*')
    }) {
        return Err(format!("Invalid acceptLanguage '{}'", trimmed));
    }
    Ok(trimmed.to_string())
}

fn reject_symlink_if_exists(path: &Path, label: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Refusing symlinked {}: {}",
                    label,
                    path.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Cannot inspect {} ({}): {}", label, path.display(), e)),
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
        return Err(format!("Profile '{}' profile.json is not a regular file", name));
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

    let proxy = match cfg.proxy.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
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
        let err1 = load_named_profile(&root, "evil").expect_err("must reject symlinked profile.json");
        assert!(err1.contains("symlink"));

        // 2. Symlinked state.json
        let p2 = root.join("stlink");
        fs::create_dir_all(&p2).expect("mkdir p2");
        fs::write(p2.join("profile.json"), r#"{"name":"stlink"}"#).expect("write p2 cfg");
        symlink(&victim_cfg, p2.join("state.json")).expect("symlink state");
        let err2 = load_named_profile(&root, "stlink").expect_err("must reject symlinked state.json");
        assert!(err2.contains("symlink"));

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }
}
