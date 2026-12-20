//! Built-in Chrome/Edge/Brave Native Messaging host + host registrar + MCP setup helper.
//!
//! Enables zero-Python, zero-injection, user-consented session syncing on Windows (solving
//! Chrome 127+ `v20` App-Bound Encryption and SQLite file locking cleanly via Chrome's own
//! `chrome.cookies` + `chrome.scripting` APIs), as well as an optional zero-Keychain-prompt
//! workflow on macOS and Linux.

#[cfg(test)]
use crate::primitives::next_tmp_seq;
use crate::primitives::{
    default_home_dir, host_matches_domain, normalize_origin, normalize_parent_dir,
    normalize_same_site, origin_host, sanitize_cookie_domain, strip_windows_verbatim_prefix,
    validate_domain, write_file_atomic, StateLockGuard,
};
use crate::storage::{
    load_storage_state_file, load_ttl_sidecar, now_unix_secs, prune_expired_state_with_ttls,
    ttl_sidecar_path, LocalStorageItem, OriginState, PlaywrightCookie, StorageState,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(all(unix, test))]
use std::os::unix::fs::PermissionsExt;

pub(crate) const NATIVE_HOST_NAME: &str = "com.wasabihu.sessfork";
/// Deterministic Chrome/Edge extension ID derived from the public RSA key in `extension/manifest.json`.
pub(crate) const DEFAULT_EXTENSION_ID: &str = "eipgnmlpcpmadpbignmifidnbjfmlphm";
/// Permanent CRX ID assigned by the Microsoft Edge Add-ons Store (`0RDCKDW6WFH7`).
pub(crate) const EDGE_STORE_EXTENSION_ID: &str = "gfjpmefbcbenccjlmakaalgnmkpbageo";
const MAX_INBOUND_MSG_BYTES: usize = 8 * 1024 * 1024;
const MAX_OUTBOUND_MSG_BYTES: usize = 512 * 1024;
const MAX_COOKIES_PER_SYNC: usize = 2_000;
const MAX_LS_ITEMS_PER_ORIGIN: usize = 500;
const MAX_ORIGINS_PER_SYNC: usize = 32;
const MAX_TTL_SECS: u64 = 7 * 24 * 3600;
const MAX_PROVENANCE_BYTES: u64 = 1024 * 1024;
const PROVENANCE_SCHEMA_VERSION: u32 = 1;
const DEFAULT_NATIVE_SOURCE_LABEL: &str = "chrome-mv3-extension";

fn canonicalize_clean(path: &Path) -> PathBuf {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    strip_windows_verbatim_prefix(&resolved)
}

pub(crate) fn default_state_paths() -> (PathBuf, PathBuf) {
    let base = default_home_dir().join(".sessfork");
    let state_path = base.join("state.json");
    let hot_reload_path = base.join("playwright-output").join(".sessfork-state.json");
    (state_path, hot_reload_path)
}

/// Strictly load existing `state.json`: returns empty state ONLY when the file does not exist
/// (`NotFound`). Propagates I/O or JSON parse errors so a transient read failure never silently
/// overwrites and wipes other synced domains!
pub(crate) fn load_existing_state_strict(state_path: &Path) -> Result<StorageState, String> {
    match fs::symlink_metadata(state_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(StorageState::default()),
        Err(e) => Err(format!("Cannot inspect existing state file: {e}")),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Refusing to read symlinked state file '{}'",
                    state_path.display()
                ));
            }
            load_storage_state_file(state_path)
        }
    }
}

pub(crate) fn save_state_and_mirror(
    state: &StorageState,
    state_path: &Path,
    hot_reload_path: Option<&Path>,
) -> Result<(), String> {
    let encoded = serde_json::to_vec_pretty(state)
        .map_err(|e| format!("Failed to serialize storage state: {e}"))?;
    write_file_atomic(state_path, &encoded, true)?;
    if let Some(mirror) = hot_reload_path {
        if mirror != state_path {
            write_file_atomic(mirror, &encoded, true)?;
        }
    }
    Ok(())
}

fn remove_non_symlink_if_exists(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Cannot inspect '{}': {e}", path.display())),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("Refusing to remove symlink '{}'", path.display()));
            }
            fs::remove_file(path).map_err(|e| format!("Failed to remove '{}': {e}", path.display()))
        }
    }
}

pub(crate) fn save_ttl_and_mirror(
    ttls: &BTreeMap<String, u64>,
    state_path: &Path,
    hot_reload_path: Option<&Path>,
) -> Result<(), String> {
    let primary_ttl = ttl_sidecar_path(state_path);
    if ttls.is_empty() {
        remove_non_symlink_if_exists(&primary_ttl)?;
        if let Some(mirror) = hot_reload_path {
            let mirror_ttl = ttl_sidecar_path(mirror);
            if mirror_ttl != primary_ttl {
                remove_non_symlink_if_exists(&mirror_ttl)?;
            }
        }
        return Ok(());
    }
    let encoded = serde_json::to_vec_pretty(&json!({ "domains": ttls }))
        .map_err(|e| format!("Failed to serialize TTL sidecar: {e}"))?;
    write_file_atomic(&primary_ttl, &encoded, true)?;
    if let Some(mirror) = hot_reload_path {
        let mirror_ttl = ttl_sidecar_path(mirror);
        if mirror_ttl != primary_ttl {
            write_file_atomic(&mirror_ttl, &encoded, true)?;
        }
    }
    Ok(())
}

/// Path to the vault-local `provenance.json` sidecar (sibling of `state.json` / `ttl.json`).
pub(crate) fn provenance_sidecar_path(state_path: &Path) -> PathBuf {
    normalize_parent_dir(state_path).join("provenance.json")
}

/// Zero-secret domain provenance metadata entry aligned with RFC-001 §2.2.5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NativeProvenanceEntry {
    pub provider: String,
    pub provider_version: String,
    pub method: String,
    pub source_label: String,
    pub synced_at: u64,
    pub ttl_expires_at: Option<u64>,
    pub cookies: usize,
    pub http_only_cookies: usize,
    pub origins: usize,
    pub local_storage_keys: usize,
    pub dropped_foreign_cookies: usize,
    pub dropped_foreign_origins: usize,
}

fn sanitize_source_label(raw: Option<&str>) -> String {
    let Some(val) = raw else {
        return DEFAULT_NATIVE_SOURCE_LABEL.to_string();
    };
    let trimmed = val.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.starts_with("eyJ")
        || !trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_' | b'/' | b'.')
        })
    {
        return DEFAULT_NATIVE_SOURCE_LABEL.to_string();
    }
    trimmed.to_string()
}

/// Strictly load `provenance.json` with `O_NOFOLLOW`, rejecting symlinks and oversized/corrupt files
/// while preserving unknown sibling-domain fields written by other providers.
pub(crate) fn load_provenance_sidecar(path: &Path) -> Result<BTreeMap<String, Value>, String> {
    let parent = normalize_parent_dir(path);
    if let Ok(pmeta) = fs::symlink_metadata(parent) {
        if pmeta.file_type().is_symlink() {
            return Err(format!(
                "Refusing to read provenance under symlinked directory '{}'",
                parent.display()
            ));
        }
    }
    #[cfg(not(unix))]
    {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => return Err(format!("Cannot inspect provenance file '{}': {e}", path.display())),
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "Refusing to read symlinked provenance file '{}'",
                        path.display()
                    ));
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
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => {
            #[cfg(unix)]
            if e.raw_os_error() == Some(libc::ELOOP) {
                return Err(format!(
                    "Refusing to read symlinked provenance file '{}'",
                    path.display()
                ));
            }
            return Err(format!(
                "Failed to read provenance file '{}': {e}",
                path.display()
            ));
        }
    };

    let meta = file
        .metadata()
        .map_err(|e| format!("Failed to stat provenance file '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "Provenance path '{}' is not a regular file",
            path.display()
        ));
    }
    if meta.len() > MAX_PROVENANCE_BYTES {
        return Err(format!(
            "Provenance file '{}' exceeds {} byte limit",
            path.display(),
            MAX_PROVENANCE_BYTES
        ));
    }

    let mut raw = Vec::new();
    file.take(MAX_PROVENANCE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("Failed to read provenance file '{}': {e}", path.display()))?;
    if raw.len() as u64 > MAX_PROVENANCE_BYTES {
        return Err(format!(
            "Provenance file '{}' exceeds {} byte limit",
            path.display(),
            MAX_PROVENANCE_BYTES
        ));
    }
    if raw.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(BTreeMap::new());
    }

    let doc: Value = serde_json::from_slice(&raw)
        .map_err(|e| format!("Invalid JSON in provenance file '{}': {e}", path.display()))?;
    let Some(obj) = doc.as_object() else {
        return Err(format!(
            "Invalid provenance file '{}': top-level JSON must be an object",
            path.display()
        ));
    };
    let mut domains = BTreeMap::new();
    if let Some(domains_val) = obj.get("domains") {
        let Some(map) = domains_val.as_object() else {
            return Err(format!(
                "Invalid provenance file '{}': 'domains' must be an object",
                path.display()
            ));
        };
        for (k, v) in map {
            domains.insert(k.clone(), v.clone());
        }
    }
    Ok(domains)
}

pub(crate) fn save_provenance_sidecar(
    domains: &BTreeMap<String, Value>,
    state_path: &Path,
) -> Result<(), String> {
    let prov_path = provenance_sidecar_path(state_path);
    if domains.is_empty() {
        remove_non_symlink_if_exists(&prov_path)?;
        return Ok(());
    }
    let encoded = serde_json::to_vec_pretty(&json!({
        "schemaVersion": PROVENANCE_SCHEMA_VERSION,
        "domains": domains,
    }))
    .map_err(|e| format!("Failed to serialize provenance sidecar: {e}"))?;
    write_file_atomic(&prov_path, &encoded, true)?;
    Ok(())
}

fn summarize_domains(state: &StorageState) -> Vec<String> {
    let mut set = BTreeSet::new();
    for c in &state.cookies {
        let d = c.domain.trim().trim_start_matches('.').to_ascii_lowercase();
        if !d.is_empty() {
            set.insert(d);
        }
    }
    for o in &state.origins {
        if let Some(h) = origin_host(&o.origin) {
            set.insert(h);
        }
    }
    set.into_iter().collect()
}

fn summarize_domain_stats(state: &StorageState) -> Vec<Value> {
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct Counts {
        cookies: usize,
        http_only: usize,
        origins: usize,
        ls_keys: usize,
    }

    let mut map: BTreeMap<String, Counts> = BTreeMap::new();
    for c in &state.cookies {
        let d = c.domain.trim().trim_start_matches('.').to_ascii_lowercase();
        if !d.is_empty() {
            let entry = map.entry(d).or_default();
            entry.cookies += 1;
            if c.http_only {
                entry.http_only += 1;
            }
        }
    }
    for o in &state.origins {
        if let Some(h) = origin_host(&o.origin) {
            let entry = map.entry(h).or_default();
            entry.origins += 1;
            entry.ls_keys += o.local_storage.len();
        }
    }

    map.into_iter()
        .map(|(domain, c)| {
            json!({
                "domain": domain,
                "cookies": c.cookies,
                "httpOnlyCookies": c.http_only,
                "origins": c.origins,
                "localStorageKeys": c.ls_keys,
            })
        })
        .collect()
}

/// Handle one decoded Chrome Native Messaging request JSON without ever echoing secret values.
pub(crate) fn handle_native_message(
    msg: &Value,
    state_path: &Path,
    hot_reload_path: Option<&Path>,
) -> Value {
    let action = msg.get("action").and_then(Value::as_str).unwrap_or("");
    match action {
        "ping" => json!({
            "ok": true,
            "host": NATIVE_HOST_NAME,
            "version": env!("CARGO_PKG_VERSION"),
            "statePath": state_path.display().to_string(),
            "hotReloadPath": hot_reload_path.map(|p| p.display().to_string()),
        }),
        "status" => {
            let now_epoch = now_unix_secs();
            let ttl_path = ttl_sidecar_path(state_path);
            let mut ttls = match load_ttl_sidecar(&ttl_path) {
                Ok(t) => t,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let has_expired = ttls.values().any(|&exp| exp <= now_epoch);
            let state = if has_expired {
                let _lock = match StateLockGuard::acquire(state_path) {
                    Ok(g) => g,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };
                let mut disk_state = match load_existing_state_strict(state_path) {
                    Ok(s) => s,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };
                ttls = match load_ttl_sidecar(&ttl_path) {
                    Ok(t) => t,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };
                let expired_domains: Vec<String> = ttls
                    .iter()
                    .filter(|&(_, &exp)| exp <= now_epoch)
                    .map(|(d, _)| d.clone())
                    .collect();
                if prune_expired_state_with_ttls(&mut disk_state, &mut ttls, now_epoch) {
                    let prov_path = provenance_sidecar_path(state_path);
                    let mut provenance = match load_provenance_sidecar(&prov_path) {
                        Ok(p) => p,
                        Err(e) => return json!({ "ok": false, "error": e }),
                    };
                    if let Err(e) = save_state_and_mirror(&disk_state, state_path, hot_reload_path)
                    {
                        return json!({ "ok": false, "error": e });
                    }
                    if let Err(e) = save_ttl_and_mirror(&ttls, state_path, hot_reload_path) {
                        return json!({ "ok": false, "error": e });
                    }
                    if !expired_domains.is_empty() && !provenance.is_empty() {
                        provenance.retain(|d, _| {
                            !expired_domains.iter().any(|ex| host_matches_domain(d, ex))
                        });
                        if let Err(e) = save_provenance_sidecar(&provenance, state_path) {
                            return json!({ "ok": false, "error": e });
                        }
                    }
                }
                disk_state
            } else {
                match load_existing_state_strict(state_path) {
                    Ok(s) => s,
                    Err(e) => return json!({ "ok": false, "error": e }),
                }
            };
            let domains = summarize_domains(&state);
            let domain_stats = summarize_domain_stats(&state);
            json!({
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
                "cookieCount": state.cookies.len(),
                "originCount": state.origins.len(),
                "domains": domains,
                "domainStats": domain_stats,
                "domainTtls": ttls,
                "statePath": state_path.display().to_string(),
            })
        }
        "sync" => {
            let raw_domain = msg.get("domain").and_then(Value::as_str).unwrap_or("");
            let domain = match validate_domain(raw_domain) {
                Ok(d) => d,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let ttl_secs: u64 = match msg.get("ttlSecs") {
                None | Some(Value::Null) => 0,
                Some(v) => match v.as_u64() {
                    Some(n) if n <= MAX_TTL_SECS => n,
                    _ => {
                        return json!({
                            "ok": false,
                            "error": format!("Invalid ttlSecs: expected integer in 0..={MAX_TTL_SECS}")
                        });
                    }
                },
            };

            let mut incoming_cookies: Vec<PlaywrightCookie> = Vec::new();
            let mut dropped_foreign_cookies: usize = 0;
            if let Some(arr) = msg.get("cookies").and_then(Value::as_array) {
                for item in arr.iter().take(MAX_COOKIES_PER_SYNC) {
                    let name = item
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    let value = item.get("value").and_then(Value::as_str).unwrap_or("");
                    let Some(clean_cookie_domain) = item
                        .get("domain")
                        .and_then(Value::as_str)
                        .and_then(sanitize_cookie_domain)
                    else {
                        dropped_foreign_cookies += 1;
                        continue;
                    };
                    if !host_matches_domain(&clean_cookie_domain, &domain) {
                        dropped_foreign_cookies += 1;
                        continue;
                    }
                    if name.is_empty() {
                        continue;
                    }
                    let path = item
                        .get("path")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty() && s.starts_with('/'))
                        .unwrap_or("/")
                        .to_string();
                    let expires = item
                        .get("expires")
                        .or_else(|| item.get("expirationDate"))
                        .and_then(Value::as_f64)
                        .filter(|v| v.is_finite() && *v > 0.0);
                    let http_only = item
                        .get("httpOnly")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let secure = item.get("secure").and_then(Value::as_bool).unwrap_or(false);
                    let same_site =
                        normalize_same_site(item.get("sameSite").and_then(Value::as_str));

                    incoming_cookies.push(PlaywrightCookie {
                        name: name.to_string(),
                        value: value.to_string(),
                        domain: clean_cookie_domain,
                        path,
                        expires,
                        http_only,
                        secure,
                        same_site,
                    });
                }
            }

            let mut incoming_origins: Vec<OriginState> = Vec::new();
            let mut incoming_origin_set: HashSet<String> = HashSet::new();
            let mut dropped_foreign_origins: usize = 0;
            if let Some(arr) = msg.get("origins").and_then(Value::as_array) {
                for item in arr.iter().take(MAX_ORIGINS_PER_SYNC) {
                    let raw_origin = item.get("origin").and_then(Value::as_str).unwrap_or("");
                    let Some(host) = origin_host(raw_origin) else {
                        dropped_foreign_origins += 1;
                        continue;
                    };
                    if !host_matches_domain(&host, &domain) {
                        dropped_foreign_origins += 1;
                        continue;
                    }
                    let norm_origin = normalize_origin(raw_origin);
                    let mut ls_items = Vec::new();
                    if let Some(entries) = item.get("localStorage").and_then(Value::as_array) {
                        for kv in entries.iter().take(MAX_LS_ITEMS_PER_ORIGIN) {
                            let Some(k) = kv.get("name").and_then(Value::as_str) else {
                                continue;
                            };
                            let Some(v) = kv.get("value").and_then(Value::as_str) else {
                                continue;
                            };
                            if !k.is_empty() {
                                ls_items.push(LocalStorageItem {
                                    name: k.to_string(),
                                    value: v.to_string(),
                                });
                            }
                        }
                    }
                    incoming_origin_set.insert(norm_origin.clone());
                    if !ls_items.is_empty() {
                        incoming_origins.push(OriginState {
                            origin: norm_origin,
                            local_storage: ls_items,
                        });
                    }
                }
            }

            let cookies_synced = incoming_cookies.len();
            let http_only_cookies = incoming_cookies.iter().filter(|c| c.http_only).count();
            let origins_synced = incoming_origins.len();
            let ls_keys_synced: usize =
                incoming_origins.iter().map(|o| o.local_storage.len()).sum();
            let source_label =
                sanitize_source_label(msg.get("sourceLabel").and_then(Value::as_str));

            let _lock = match StateLockGuard::acquire(state_path) {
                Ok(g) => g,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let mut merged = match load_existing_state_strict(state_path) {
                Ok(s) => s,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let ttl_path = ttl_sidecar_path(state_path);
            let mut ttls = match load_ttl_sidecar(&ttl_path) {
                Ok(t) => t,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let prov_path = provenance_sidecar_path(state_path);
            let mut provenance = match load_provenance_sidecar(&prov_path) {
                Ok(p) => p,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let now_epoch = now_unix_secs();
            let expired_domains: Vec<String> = ttls
                .iter()
                .filter(|&(_, &exp)| exp <= now_epoch)
                .map(|(d, _)| d.clone())
                .collect();
            if prune_expired_state_with_ttls(&mut merged, &mut ttls, now_epoch)
                && !expired_domains.is_empty()
            {
                provenance.retain(|d, _| {
                    !expired_domains.iter().any(|ex| host_matches_domain(d, ex))
                });
            }

            if ttl_secs > 0 {
                let deadline = now_epoch.saturating_add(ttl_secs);
                let deadline_f64 = deadline as f64;
                for c in &mut incoming_cookies {
                    c.expires = Some(match c.expires {
                        Some(existing) if existing.is_finite() && existing < deadline_f64 => {
                            existing
                        }
                        _ => deadline_f64,
                    });
                }
                ttls.insert(domain.clone(), deadline);
            } else {
                ttls.remove(&domain);
            }

            // Replace targeted domain's cookies, and replace ONLY the exact incoming origin(s)'
            // localStorage entries so sibling subdomains' saved localStorage are never wiped.
            merged
                .cookies
                .retain(|c| !host_matches_domain(&c.domain, &domain));
            merged.cookies.extend(incoming_cookies);
            if !incoming_origin_set.is_empty() {
                merged
                    .origins
                    .retain(|o| !incoming_origin_set.contains(&normalize_origin(&o.origin)));
                merged.origins.extend(incoming_origins);
            }

            let prov_entry = NativeProvenanceEntry {
                provider: "native-host".to_string(),
                provider_version: env!("CARGO_PKG_VERSION").to_string(),
                method: "chrome-mv3-extension".to_string(),
                source_label,
                synced_at: now_epoch,
                ttl_expires_at: ttls.get(&domain).copied(),
                cookies: cookies_synced,
                http_only_cookies,
                origins: origins_synced,
                local_storage_keys: ls_keys_synced,
                dropped_foreign_cookies,
                dropped_foreign_origins,
            };
            let prov_entry_val = match serde_json::to_value(&prov_entry) {
                Ok(v) => v,
                Err(e) => {
                    return json!({
                        "ok": false,
                        "error": format!("Failed to encode provenance entry: {e}")
                    });
                }
            };
            provenance.insert(domain.clone(), prov_entry_val);

            if let Err(e) = save_state_and_mirror(&merged, state_path, hot_reload_path) {
                return json!({ "ok": false, "error": e });
            }
            if let Err(e) = save_ttl_and_mirror(&ttls, state_path, hot_reload_path) {
                return json!({ "ok": false, "error": e });
            }
            if let Err(e) = save_provenance_sidecar(&provenance, state_path) {
                return json!({ "ok": false, "error": e });
            }

            json!({
                "ok": true,
                "domain": domain,
                "cookiesSynced": cookies_synced,
                "originsSynced": origins_synced,
                "localStorageKeysSynced": ls_keys_synced,
                "totalCookies": merged.cookies.len(),
                "totalOrigins": merged.origins.len(),
                "ttlExpiresAt": ttls.get(&domain),
                "hotReloadPath": hot_reload_path.map(|p| p.display().to_string()),
            })
        }
        "clear" => {
            let clear_all = msg.get("all").and_then(Value::as_bool).unwrap_or(false);
            let target_domain = if clear_all {
                None
            } else {
                let raw_domain = msg.get("domain").and_then(Value::as_str).unwrap_or("");
                match validate_domain(raw_domain) {
                    Ok(d) => Some(d),
                    Err(e) => return json!({ "ok": false, "error": e }),
                }
            };

            let _lock = match StateLockGuard::acquire(state_path) {
                Ok(g) => g,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let mut state = match load_existing_state_strict(state_path) {
                Ok(s) => s,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let ttl_path = ttl_sidecar_path(state_path);
            let mut ttls = match load_ttl_sidecar(&ttl_path) {
                Ok(t) => t,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let prov_path = provenance_sidecar_path(state_path);
            let mut provenance = match load_provenance_sidecar(&prov_path) {
                Ok(p) => p,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let now_epoch = now_unix_secs();
            let expired_domains: Vec<String> = ttls
                .iter()
                .filter(|&(_, &exp)| exp <= now_epoch)
                .map(|(d, _)| d.clone())
                .collect();
            if prune_expired_state_with_ttls(&mut state, &mut ttls, now_epoch)
                && !expired_domains.is_empty()
            {
                provenance.retain(|d, _| {
                    !expired_domains.iter().any(|ex| host_matches_domain(d, ex))
                });
            }

            if let Some(domain) = target_domain {
                state
                    .cookies
                    .retain(|c| !host_matches_domain(&c.domain, &domain));
                state.origins.retain(|o| {
                    origin_host(&o.origin)
                        .map(|h| !host_matches_domain(&h, &domain))
                        .unwrap_or(true)
                });
                ttls.retain(|d, _| !host_matches_domain(d, &domain));
                provenance.retain(|d, _| !host_matches_domain(d, &domain));
            } else {
                state.cookies.clear();
                state.origins.clear();
                ttls.clear();
                provenance.clear();
            }
            if let Err(e) = save_state_and_mirror(&state, state_path, hot_reload_path) {
                return json!({ "ok": false, "error": e });
            }
            if let Err(e) = save_ttl_and_mirror(&ttls, state_path, hot_reload_path) {
                return json!({ "ok": false, "error": e });
            }
            if let Err(e) = save_provenance_sidecar(&provenance, state_path) {
                return json!({ "ok": false, "error": e });
            }
            json!({
                "ok": true,
                "totalCookies": state.cookies.len(),
                "totalOrigins": state.origins.len(),
            })
        }
        other => json!({
            "ok": false,
            "error": format!("Unsupported native-host action '{other}'")
        }),
    }
}

pub(crate) fn read_native_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_ne_bytes(len_buf) as usize;
    if len == 0 || len > MAX_INBOUND_MSG_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("Native Messaging frame length {len} out of bounds"),
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

pub(crate) fn write_native_frame<W: Write>(writer: &mut W, resp: &Value) -> io::Result<()> {
    let encoded = serde_json::to_vec(resp).map_err(|e| {
        io::Error::new(
            ErrorKind::InvalidData,
            format!("Failed to encode native reply: {e}"),
        )
    })?;
    if encoded.len() > MAX_OUTBOUND_MSG_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "Native Messaging reply exceeded 512 KiB cap",
        ));
    }
    let len_bytes = (encoded.len() as u32).to_ne_bytes();
    writer.write_all(&len_bytes)?;
    writer.write_all(&encoded)?;
    writer.flush()
}

pub(crate) fn serve_native_io<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    state_path: &Path,
    hot_reload_path: Option<&Path>,
) {
    loop {
        match read_native_frame(reader) {
            Ok(Some(payload)) => {
                let resp = match serde_json::from_slice::<Value>(&payload) {
                    Ok(v) => handle_native_message(&v, state_path, hot_reload_path),
                    Err(e) => json!({ "ok": false, "error": format!("Invalid JSON: {e}") }),
                };
                if write_native_frame(writer, &resp).is_err() {
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                let _ = write_native_frame(
                    writer,
                    &json!({ "ok": false, "error": format!("Native framing error: {e}") }),
                );
                break;
            }
        }
    }
}

pub(crate) fn run_stdio_native_host(args: &[String]) -> i32 {
    let (mut state_path, mut hot_reload_path) = default_state_paths();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-h" || a == "--help" {
            println!(
                "USAGE:\n  sessfork-mcp native-host [--state-path <PATH>] [--output-dir <PATH>]\n\n\
                 Speaks Chrome/Edge Native Messaging (4-byte native-endian length-prefixed JSON on stdin/stdout).\n\
                 Auto-activated when launched by Chrome/Edge with a `chrome-extension://<id>/` argument."
            );
            return 0;
        } else if let Some(val) = a.strip_prefix("--state-path=") {
            state_path = PathBuf::from(val);
        } else if a == "--state-path" && i + 1 < args.len() {
            i += 1;
            state_path = PathBuf::from(&args[i]);
        } else if let Some(val) = a.strip_prefix("--output-dir=") {
            hot_reload_path = PathBuf::from(val).join(".sessfork-state.json");
        } else if a == "--output-dir" && i + 1 < args.len() {
            i += 1;
            hot_reload_path = PathBuf::from(&args[i]).join(".sessfork-state.json");
        }
        i += 1;
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    serve_native_io(
        &mut reader,
        &mut writer,
        &state_path,
        Some(&hot_reload_path),
    );
    0
}

pub(crate) fn validate_chrome_extension_id(raw: &str) -> Result<String, String> {
    let id = raw.trim().to_ascii_lowercase();
    if id.len() != 32 || !id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
        return Err(format!(
            "Invalid Chrome extension ID '{raw}': expected 32 lowercase letters in 'a'..'p'"
        ));
    }
    Ok(id)
}

pub(crate) fn build_native_host_manifest_for_ids(host_bin: &Path, extension_ids: &[&str]) -> Value {
    let origins: Vec<String> = extension_ids
        .iter()
        .map(|id| format!("chrome-extension://{id}/"))
        .collect();
    json!({
        "name": NATIVE_HOST_NAME,
        "description": "sessfork native session bridge (user-consented Cookie + LocalStorage sync for headless AI agents)",
        "path": host_bin.display().to_string(),
        "type": "stdio",
        "allowed_origins": origins
    })
}

#[cfg(test)]
pub(crate) fn build_native_host_manifest(host_bin: &Path, extension_id: &str) -> Value {
    build_native_host_manifest_for_ids(host_bin, &[extension_id])
}

pub(crate) fn run_register_host(args: &[String]) -> i32 {
    let mut ext_id: Option<String> = None;
    let mut browser = "all".to_string();
    let mut host_bin_arg: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-h" || a == "--help" {
            println!(
                "USAGE:\n  sessfork-mcp register-host [--extension-id <32-CHAR-ID>] [--browser chrome|edge|brave|chromium|all] [--host-bin <PATH>]\n\n\
                 Defaults to pre-authorizing both official sessfork companion extension IDs:\n\
                 - Unpacked GitHub build: {DEFAULT_EXTENSION_ID}\n\
                 - Microsoft Edge Add-ons Store: {EDGE_STORE_EXTENSION_ID}"
            );
            return 0;
        } else if let Some(val) = a.strip_prefix("--extension-id=") {
            ext_id = Some(val.to_string());
        } else if a == "--extension-id" && i + 1 < args.len() {
            i += 1;
            ext_id = Some(args[i].clone());
        } else if let Some(val) = a.strip_prefix("--browser=") {
            browser = val.to_ascii_lowercase();
        } else if a == "--browser" && i + 1 < args.len() {
            i += 1;
            browser = args[i].to_ascii_lowercase();
        } else if let Some(val) = a.strip_prefix("--host-bin=") {
            host_bin_arg = Some(PathBuf::from(val));
        } else if a == "--host-bin" && i + 1 < args.len() {
            i += 1;
            host_bin_arg = Some(PathBuf::from(&args[i]));
        } else {
            eprintln!("sessfork-mcp register-host: unknown argument '{a}'");
            return 2;
        }
        i += 1;
    }

    let validated_ids: Vec<String> = match ext_id {
        Some(raw_id) => match validate_chrome_extension_id(&raw_id) {
            Ok(id) => vec![id],
            Err(e) => {
                eprintln!("sessfork-mcp register-host error: {e}");
                return 2;
            }
        },
        None => vec![
            DEFAULT_EXTENSION_ID.to_string(),
            EDGE_STORE_EXTENSION_ID.to_string(),
        ],
    };

    let host_bin = match host_bin_arg.or_else(|| env::current_exe().ok()) {
        Some(p) => canonicalize_clean(&p),
        None => {
            eprintln!("sessfork-mcp register-host: could not resolve host executable path");
            return 1;
        }
    };
    let id_refs: Vec<&str> = validated_ids.iter().map(String::as_str).collect();
    let manifest = build_native_host_manifest_for_ids(&host_bin, &id_refs);
    let rendered = match serde_json::to_string_pretty(&manifest) {
        Ok(s) => format!("{s}\n"),
        Err(e) => {
            eprintln!("Failed to serialize manifest: {e}");
            return 1;
        }
    };

    match register_manifest_for_os(&browser, &rendered) {
        Ok(targets) => {
            for t in targets {
                println!("Registered {NATIVE_HOST_NAME} -> {t}");
            }
            0
        }
        Err(e) => {
            eprintln!("sessfork-mcp register-host error: {e}");
            1
        }
    }
}

#[cfg(target_os = "macos")]
fn register_manifest_for_os(browser: &str, rendered: &str) -> Result<Vec<String>, String> {
    let app_support = default_home_dir()
        .join("Library")
        .join("Application Support");
    let candidates: &[(&str, PathBuf)] = &[
        (
            "chrome",
            app_support.join("Google/Chrome/NativeMessagingHosts"),
        ),
        (
            "edge",
            app_support.join("Microsoft Edge/NativeMessagingHosts"),
        ),
        (
            "brave",
            app_support.join("BraveSoftware/Brave-Browser/NativeMessagingHosts"),
        ),
        (
            "chromium",
            app_support.join("Chromium/NativeMessagingHosts"),
        ),
    ];
    write_unix_manifests(browser, candidates, rendered)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn register_manifest_for_os(browser: &str, rendered: &str) -> Result<Vec<String>, String> {
    let cfg = env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| default_home_dir().join(".config"));
    let candidates: &[(&str, PathBuf)] = &[
        ("chrome", cfg.join("google-chrome/NativeMessagingHosts")),
        ("edge", cfg.join("microsoft-edge/NativeMessagingHosts")),
        (
            "brave",
            cfg.join("BraveSoftware/Brave-Browser/NativeMessagingHosts"),
        ),
        ("chromium", cfg.join("chromium/NativeMessagingHosts")),
    ];
    write_unix_manifests(browser, candidates, rendered)
}

#[cfg(unix)]
fn write_unix_manifests(
    browser: &str,
    candidates: &[(&str, PathBuf)],
    rendered: &str,
) -> Result<Vec<String>, String> {
    let mut written = Vec::new();
    for (name, dir) in candidates {
        let selected = if browser == "all" {
            *name == "chrome" || dir.parent().is_some_and(Path::is_dir)
        } else {
            *name == browser
        };
        if !selected {
            continue;
        }
        let target = dir.join(format!("{NATIVE_HOST_NAME}.json"));
        write_file_atomic(&target, rendered.as_bytes(), false)?;
        written.push(target.display().to_string());
    }
    if written.is_empty() {
        return Err(format!(
            "Unknown browser '{browser}' (expected chrome, edge, brave, chromium, or all)"
        ));
    }
    Ok(written)
}

#[cfg(windows)]
fn register_manifest_for_os(browser: &str, rendered: &str) -> Result<Vec<String>, String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    let manifest_dir = default_home_dir().join(".sessfork").join("native-host");
    let manifest_path = manifest_dir.join(format!("{NATIVE_HOST_NAME}.json"));
    write_file_atomic(&manifest_path, rendered.as_bytes(), false)?;
    let clean_manifest = canonicalize_clean(&manifest_path);
    let manifest_str = clean_manifest.display().to_string();

    // Always invoke qualified `%SystemRoot%\System32\reg.exe` so PATH/CWD cannot hijack reg.exe.
    let system_root = env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Windows".to_string());
    let reg_exe = Path::new(&system_root).join("System32").join("reg.exe");

    let reg_keys: &[(&str, &str)] = &[
        (
            "chrome",
            r"HKCU\Software\Google\Chrome\NativeMessagingHosts\com.wasabihu.sessfork",
        ),
        (
            "edge",
            r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts\com.wasabihu.sessfork",
        ),
        (
            "brave",
            r"HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\com.wasabihu.sessfork",
        ),
        (
            "chromium",
            r"HKCU\Software\Chromium\NativeMessagingHosts\com.wasabihu.sessfork",
        ),
    ];

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut written = Vec::new();
    for (name, key) in reg_keys {
        if browser != "all" && *name != browser {
            continue;
        }
        let output = Command::new(&reg_exe)
            .args(["add", key, "/ve", "/t", "REG_SZ", "/d", &manifest_str, "/f"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed to run {} for {name}: {e}", reg_exe.display()))?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "reg.exe failed for {key} with status {} ({})",
                output.status,
                detail.trim()
            ));
        }
        written.push(format!("{key} -> {manifest_str}"));
    }
    if written.is_empty() {
        return Err(format!(
            "Unknown browser '{browser}' (expected chrome, edge, brave, chromium, or all)"
        ));
    }
    Ok(written)
}

const OPENCODE_SCHEMA_URL: &str = "https://opencode.ai/config.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum McpConfigFormat {
    Standard,
    OpenCode,
}

impl McpConfigFormat {
    fn resolve(raw: &str, target_file: &Path) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => {
                let is_opencode = target_file
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| {
                        let low = n.to_ascii_lowercase();
                        low == "opencode.json" || low == "opencode.jsonc"
                    })
                    .unwrap_or(false);
                Ok(if is_opencode {
                    Self::OpenCode
                } else {
                    Self::Standard
                })
            }
            "standard" => Ok(Self::Standard),
            "opencode" => Ok(Self::OpenCode),
            other => Err(format!(
                "unsupported --format '{other}' (expected auto, standard, or opencode)"
            )),
        }
    }
}

#[derive(Default)]
struct ExistingMcpCustomizations {
    upload_roots: Vec<PathBuf>,
    max_upload_mb: Option<u64>,
    guard_destructive: Option<bool>,
    explicit_no_guard: bool,
    extra_args: Vec<String>,
    env_map: serde_json::Map<String, Value>,
}

fn extract_existing_mcp_customizations(
    root: &Value,
    cfg_format: McpConfigFormat,
    server_name: &str,
) -> ExistingMcpCustomizations {
    let mut out = ExistingMcpCustomizations::default();
    let entry_opt = match cfg_format {
        McpConfigFormat::Standard => root
            .get("mcpServers")
            .and_then(|s| s.get(server_name))
            .and_then(Value::as_object),
        McpConfigFormat::OpenCode => root
            .get("mcp")
            .and_then(|s| s.get(server_name))
            .and_then(Value::as_object),
    };
    let Some(entry) = entry_opt else {
        return out;
    };

    let env_key = match cfg_format {
        McpConfigFormat::Standard => "env",
        McpConfigFormat::OpenCode => "environment",
    };
    if let Some(env_obj) = entry.get(env_key).and_then(Value::as_object) {
        out.env_map = env_obj.clone();
        if let Some(raw_guard) = env_obj
            .get("SESSFORK_GUARD_DESTRUCTIVE")
            .and_then(Value::as_str)
        {
            if let Ok(b) = crate::guard::parse_guard_destructive_env(raw_guard) {
                out.guard_destructive = Some(b);
            }
        }
    }

    let raw_args: Vec<String> = match cfg_format {
        McpConfigFormat::Standard => entry
            .get("args")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default(),
        McpConfigFormat::OpenCode => entry
            .get("command")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .skip(1)
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default(),
    };

    let mut i = 0usize;
    while i < raw_args.len() {
        let a = raw_args[i].as_str();
        if matches!(a, "--moli" | "--storage-state" | "--output-dir") {
            i += 2;
            continue;
        }
        if a.starts_with("--moli=")
            || a.starts_with("--storage-state=")
            || a.starts_with("--output-dir=")
            || matches!(a, "--compact" | "--diff")
        {
            i += 1;
            continue;
        }
        if let Some(val) = a.strip_prefix("--upload-root=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                out.upload_roots.push(PathBuf::from(trimmed));
            }
            i += 1;
            continue;
        }
        if a == "--upload-root" && i + 1 < raw_args.len() {
            let trimmed = raw_args[i + 1].trim();
            if !trimmed.is_empty() {
                out.upload_roots.push(PathBuf::from(trimmed));
            }
            i += 2;
            continue;
        }
        if let Some(val) = a.strip_prefix("--max-upload-mb=") {
            if let Ok((mb, _)) = crate::storage::parse_max_upload_mb(val) {
                out.max_upload_mb = Some(mb);
            }
            i += 1;
            continue;
        }
        if a == "--max-upload-mb" && i + 1 < raw_args.len() {
            if let Ok((mb, _)) = crate::storage::parse_max_upload_mb(&raw_args[i + 1]) {
                out.max_upload_mb = Some(mb);
            }
            i += 2;
            continue;
        }
        if a == "--guard-destructive" {
            out.guard_destructive = Some(true);
            out.explicit_no_guard = false;
            i += 1;
            continue;
        }
        if a == "--no-guard-destructive" {
            out.guard_destructive = Some(false);
            out.explicit_no_guard = true;
            i += 1;
            continue;
        }
        if let Some(val) = a.strip_prefix("--guard-destructive=") {
            if let Ok(b) = crate::guard::parse_guard_destructive_env(val) {
                out.guard_destructive = Some(b);
                out.explicit_no_guard = !b;
            }
            i += 1;
            continue;
        }
        if matches!(
            a,
            "--trace-steps"
                | "--idle-timeout-secs"
                | "--handoff-timeout-secs"
                | "--headed-browser"
                | "--profile"
                | "--profiles-dir"
                | "--cdp-url"
                | "--toolset"
                | "--packs"
                | "--deny-packs"
                | "--schema-style"
        ) && i + 1 < raw_args.len()
        {
            out.extra_args.push(raw_args[i].clone());
            out.extra_args.push(raw_args[i + 1].clone());
            i += 2;
            continue;
        }
        out.extra_args.push(raw_args[i].clone());
        i += 1;
    }

    out
}

fn strip_cli_value_flag(args: &mut Vec<String>, flag: &str) {
    let prefix = format!("{flag}=");
    let mut idx = 0;
    while idx < args.len() {
        if args[idx] == flag {
            args.remove(idx);
            if idx < args.len() {
                args.remove(idx);
            }
        } else if args[idx].starts_with(&prefix) {
            args.remove(idx);
        } else {
            idx += 1;
        }
    }
}

fn strip_cli_bool_flag(args: &mut Vec<String>, pos_flag: &str, neg_flag: &str) {
    let prefix = format!("{pos_flag}=");
    args.retain(|a| a != pos_flag && a != neg_flag && !a.starts_with(&prefix));
}

fn existing_packs_include_guard(
    extra_args: &[String],
    env_map: &serde_json::Map<String, Value>,
) -> bool {
    let mut i = 0;
    while i < extra_args.len() {
        let a = extra_args[i].as_str();
        if let Some(val) = a.strip_prefix("--packs=") {
            if crate::packs::parse_packs_spec(val).is_ok_and(|p| p.guard_policy) {
                return true;
            }
        } else if a == "--packs" && i + 1 < extra_args.len() {
            if crate::packs::parse_packs_spec(&extra_args[i + 1]).is_ok_and(|p| p.guard_policy) {
                return true;
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    env_map
        .get("SESSFORK_MCP_PACKS")
        .and_then(Value::as_str)
        .is_some_and(|raw| crate::packs::parse_packs_spec(raw).is_ok_and(|p| p.guard_policy))
}

/// Zero-Python MCP client wiring helper (`sessfork-mcp setup --mcp-file <PATH> [--name sessfork-moli] [--format auto|standard|opencode]`).
pub(crate) fn run_setup_mcp(args: &[String]) -> i32 {
    let mut mcp_file: Option<PathBuf> = None;
    let mut server_name = "sessfork-moli".to_string();
    let mut format_arg = "auto".to_string();
    let mut moli_arg: Option<PathBuf> = None;
    let (mut state_path, _) = default_state_paths();
    let mut output_dir = default_home_dir()
        .join(".sessfork")
        .join("playwright-output");
    let mut upload_roots: Vec<PathBuf> = Vec::new();
    let mut max_upload_mb: Option<u64> = None;
    let mut guard_cli: Option<bool> = None;
    let mut toolset_cli: Option<String> = None;
    let mut packs_cli: Option<String> = None;
    let mut packs_cli_guard = false;
    let mut deny_packs_cli: Option<String> = None;
    let mut dynamic_packs_cli: Option<bool> = None;

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-h" || a == "--help" {
            println!(
                "USAGE:\n  sessfork-mcp setup --mcp-file <PATH> [--name sessfork-moli] [--format auto|standard|opencode] [--moli <PATH>] [--storage-state <PATH>] [--output-dir <PATH>] [--upload-root <PATH>] [--max-upload-mb <MB>] [--guard-destructive] [--toolset core|full | --packs <CSV|PRESET>] [--deny-packs <CSV>] [--dynamic-packs]"
            );
            return 0;
        } else if let Some(val) = a.strip_prefix("--toolset=") {
            let low = val.trim().to_ascii_lowercase();
            if low != "core" && low != "full" {
                eprintln!("sessfork-mcp setup: invalid --toolset '{val}' (expected 'core' or 'full')");
                return 2;
            }
            toolset_cli = Some(low);
        } else if a == "--toolset" {
            if i + 1 >= args.len() {
                eprintln!("sessfork-mcp setup: --toolset requires a value ('core' or 'full')");
                return 2;
            }
            i += 1;
            let low = args[i].trim().to_ascii_lowercase();
            if low != "core" && low != "full" {
                eprintln!(
                    "sessfork-mcp setup: invalid --toolset '{}' (expected 'core' or 'full')",
                    args[i]
                );
                return 2;
            }
            toolset_cli = Some(low);
        } else if let Some(val) = a.strip_prefix("--packs=") {
            match crate::packs::parse_packs_spec(val) {
                Ok(parsed) => {
                    packs_cli_guard = parsed.guard_policy;
                    packs_cli = Some(val.trim().to_string());
                }
                Err(e) => {
                    eprintln!("sessfork-mcp setup: {e}");
                    return 2;
                }
            }
        } else if a == "--packs" {
            if i + 1 >= args.len() {
                eprintln!("sessfork-mcp setup: --packs requires a value");
                return 2;
            }
            i += 1;
            match crate::packs::parse_packs_spec(&args[i]) {
                Ok(parsed) => {
                    packs_cli_guard = parsed.guard_policy;
                    packs_cli = Some(args[i].trim().to_string());
                }
                Err(e) => {
                    eprintln!("sessfork-mcp setup: {e}");
                    return 2;
                }
            }
        } else if let Some(val) = a.strip_prefix("--deny-packs=") {
            let trimmed = val.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
                deny_packs_cli = Some(String::new());
            } else {
                if let Err(e) = crate::packs::parse_deny_packs_spec(trimmed) {
                    eprintln!("sessfork-mcp setup: {e}");
                    return 2;
                }
                deny_packs_cli = Some(trimmed.to_string());
            }
        } else if a == "--deny-packs" {
            if i + 1 >= args.len() {
                eprintln!("sessfork-mcp setup: --deny-packs requires a value");
                return 2;
            }
            i += 1;
            let trimmed = args[i].trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
                deny_packs_cli = Some(String::new());
            } else {
                if let Err(e) = crate::packs::parse_deny_packs_spec(trimmed) {
                    eprintln!("sessfork-mcp setup: {e}");
                    return 2;
                }
                deny_packs_cli = Some(trimmed.to_string());
            }
        } else if a == "--dynamic-packs" {
            dynamic_packs_cli = Some(true);
        } else if a == "--no-dynamic-packs" {
            dynamic_packs_cli = Some(false);
        } else if let Some(val) = a.strip_prefix("--dynamic-packs=") {
            dynamic_packs_cli = match crate::packs::parse_bool_flag(val, "--dynamic-packs") {
                Ok(b) => Some(b),
                Err(e) => {
                    eprintln!("sessfork-mcp setup: {e}");
                    return 2;
                }
            };
        } else if a == "--guard-destructive" {
            guard_cli = Some(true);
        } else if a == "--no-guard-destructive" {
            guard_cli = Some(false);
        } else if let Some(val) = a.strip_prefix("--guard-destructive=") {
            guard_cli = match crate::guard::parse_guard_destructive_env(val) {
                Ok(b) => Some(b),
                Err(e) => {
                    eprintln!("sessfork-mcp error: {e}");
                    return 2;
                }
            };
        } else if let Some(val) = a.strip_prefix("--mcp-file=") {
            mcp_file = Some(PathBuf::from(val));
        } else if a == "--mcp-file" && i + 1 < args.len() {
            i += 1;
            mcp_file = Some(PathBuf::from(&args[i]));
        } else if let Some(val) = a.strip_prefix("--name=") {
            server_name = val.to_string();
        } else if a == "--name" && i + 1 < args.len() {
            i += 1;
            server_name = args[i].clone();
        } else if let Some(val) = a.strip_prefix("--format=") {
            format_arg = val.to_string();
        } else if a == "--format" && i + 1 < args.len() {
            i += 1;
            format_arg = args[i].clone();
        } else if let Some(val) = a.strip_prefix("--moli=") {
            moli_arg = Some(PathBuf::from(val));
        } else if a == "--moli" && i + 1 < args.len() {
            i += 1;
            moli_arg = Some(PathBuf::from(&args[i]));
        } else if let Some(val) = a.strip_prefix("--storage-state=") {
            state_path = PathBuf::from(val);
        } else if a == "--storage-state" && i + 1 < args.len() {
            i += 1;
            state_path = PathBuf::from(&args[i]);
        } else if let Some(val) = a.strip_prefix("--output-dir=") {
            output_dir = PathBuf::from(val);
        } else if a == "--output-dir" && i + 1 < args.len() {
            i += 1;
            output_dir = PathBuf::from(&args[i]);
        } else if let Some(val) = a.strip_prefix("--upload-root=") {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                eprintln!("sessfork-mcp setup: --upload-root requires a non-empty path");
                return 2;
            }
            upload_roots.push(PathBuf::from(trimmed));
        } else if a == "--upload-root" && i + 1 < args.len() {
            i += 1;
            let trimmed = args[i].trim();
            if trimmed.is_empty() {
                eprintln!("sessfork-mcp setup: --upload-root requires a non-empty path");
                return 2;
            }
            upload_roots.push(PathBuf::from(trimmed));
        } else if let Some(val) = a.strip_prefix("--max-upload-mb=") {
            match crate::storage::parse_max_upload_mb(val) {
                Ok((mb, _)) => max_upload_mb = Some(mb),
                Err(e) => {
                    eprintln!("sessfork-mcp setup: {e}");
                    return 2;
                }
            }
        } else if a == "--max-upload-mb" && i + 1 < args.len() {
            i += 1;
            match crate::storage::parse_max_upload_mb(&args[i]) {
                Ok((mb, _)) => max_upload_mb = Some(mb),
                Err(e) => {
                    eprintln!("sessfork-mcp setup: {e}");
                    return 2;
                }
            }
        } else {
            eprintln!("sessfork-mcp setup: unknown argument '{a}'");
            return 2;
        }
        i += 1;
    }

    if packs_cli.is_some() && toolset_cli.is_some() {
        eprintln!("sessfork-mcp setup: --packs and --toolset cannot be combined");
        return 2;
    }
    if packs_cli_guard && guard_cli == Some(false) {
        eprintln!(
            "sessfork-mcp setup: cannot combine --packs containing 'guard' with --no-guard-destructive"
        );
        return 2;
    }

    let Some(target_file) = mcp_file else {
        eprintln!("sessfork-mcp setup: missing required --mcp-file <PATH>");
        return 2;
    };
    let cfg_format = match McpConfigFormat::resolve(&format_arg, &target_file) {
        Ok(fmt) => fmt,
        Err(e) => {
            eprintln!("sessfork-mcp setup: {e}");
            return 2;
        }
    };
    let self_bin = env::current_exe()
        .ok()
        .map(|p| canonicalize_clean(&p))
        .unwrap_or_else(|| PathBuf::from("sessfork-mcp"));

    let mut root: Value = if target_file.is_file() {
        match fs::read_to_string(&target_file)
            .map_err(|e| format!("Failed to read '{}': {e}", target_file.display()))
            .and_then(|s| {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    Ok(json!({}))
                } else {
                    serde_json::from_str(trimmed)
                        .map_err(|e| format!("Invalid JSON in '{}': {e}", target_file.display()))
                }
            }) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("sessfork-mcp setup error: {e}");
                return 1;
            }
        }
    } else {
        json!({})
    };

    let mut existing = extract_existing_mcp_customizations(&root, cfg_format, &server_name);
    let mut merged_roots: Vec<PathBuf> = Vec::new();
    for r in existing.upload_roots.into_iter().chain(upload_roots) {
        let canon = canonicalize_clean(&r);
        if !merged_roots.contains(&canon) {
            merged_roots.push(canon);
        }
    }
    if packs_cli.is_none()
        && toolset_cli.is_none()
        && guard_cli == Some(false)
        && existing_packs_include_guard(&existing.extra_args, &existing.env_map)
    {
        eprintln!(
            "sessfork-mcp setup: existing config enables 'guard' via --packs; pass --packs without 'guard' or --toolset alongside --no-guard-destructive"
        );
        return 2;
    }
    let eff_max_upload_mb = max_upload_mb.or(existing.max_upload_mb);
    let eff_guard = guard_cli.unwrap_or_else(|| existing.guard_destructive.unwrap_or(false));
    let eff_no_guard = if packs_cli_guard {
        false
    } else {
        guard_cli == Some(false) || (guard_cli.is_none() && existing.explicit_no_guard)
    };
    if eff_no_guard || packs_cli_guard {
        existing.env_map.remove("SESSFORK_GUARD_DESTRUCTIVE");
    }

    let mut srv_args = vec![
        "--compact".to_string(),
        "--diff".to_string(),
        format!("--storage-state={}", state_path.display()),
        format!("--output-dir={}", output_dir.display()),
    ];
    for root_dir in merged_roots {
        srv_args.push(format!("--upload-root={}", root_dir.display()));
    }
    if let Some(mb) = eff_max_upload_mb {
        srv_args.push(format!("--max-upload-mb={mb}"));
    }
    if eff_guard {
        srv_args.push("--guard-destructive".to_string());
    } else if eff_no_guard {
        srv_args.push("--no-guard-destructive".to_string());
    }
    if toolset_cli.is_some() || packs_cli.is_some() {
        existing.env_map.remove("SESSFORK_MCP_TOOLSET");
        existing.env_map.remove("SESSFORK_MCP_PACKS");
        strip_cli_value_flag(&mut existing.extra_args, "--toolset");
        strip_cli_value_flag(&mut existing.extra_args, "--packs");
    }
    if deny_packs_cli.is_some() {
        existing.env_map.remove("SESSFORK_MCP_DENY_PACKS");
        strip_cli_value_flag(&mut existing.extra_args, "--deny-packs");
    }
    if dynamic_packs_cli.is_some() {
        existing.env_map.remove("SESSFORK_MCP_DYNAMIC_PACKS");
        strip_cli_bool_flag(
            &mut existing.extra_args,
            "--dynamic-packs",
            "--no-dynamic-packs",
        );
    }

    srv_args.extend(existing.extra_args);

    if let Some(ref ts) = toolset_cli {
        if ts == "core" {
            srv_args.push("--toolset=core".to_string());
        }
    }
    if let Some(ref p) = packs_cli {
        srv_args.push(format!("--packs={p}"));
    }
    if let Some(ref d) = deny_packs_cli {
        if !d.is_empty() {
            srv_args.push(format!("--deny-packs={d}"));
        }
    }
    if dynamic_packs_cli == Some(true) {
        srv_args.push("--dynamic-packs".to_string());
    }
    if let Some(moli) = moli_arg {
        srv_args.insert(0, format!("--moli={}", canonicalize_clean(&moli).display()));
    }

    let Some(obj) = root.as_object_mut() else {
        eprintln!(
            "sessfork-mcp setup error: expected JSON object in '{}'",
            target_file.display()
        );
        return 1;
    };
    match cfg_format {
        McpConfigFormat::Standard => {
            let servers = obj.entry("mcpServers").or_insert_with(|| json!({}));
            let Some(srv_map) = servers.as_object_mut() else {
                eprintln!("sessfork-mcp setup error: 'mcpServers' is not an object");
                return 1;
            };
            let mut new_entry = json!({
                "command": self_bin.display().to_string(),
                "args": srv_args,
            });
            if !existing.env_map.is_empty() {
                if let Some(m) = new_entry.as_object_mut() {
                    m.insert("env".to_string(), Value::Object(existing.env_map));
                }
            }
            srv_map.insert(server_name.clone(), new_entry);
        }
        McpConfigFormat::OpenCode => {
            obj.entry("$schema")
                .or_insert_with(|| Value::String(OPENCODE_SCHEMA_URL.to_string()));
            let servers = obj.entry("mcp").or_insert_with(|| json!({}));
            let Some(srv_map) = servers.as_object_mut() else {
                eprintln!("sessfork-mcp setup error: 'mcp' is not an object");
                return 1;
            };
            let mut full_cmd = Vec::with_capacity(1 + srv_args.len());
            full_cmd.push(self_bin.display().to_string());
            full_cmd.extend(srv_args);
            let mut new_entry = json!({
                "type": "local",
                "command": full_cmd,
                "enabled": true,
            });
            if !existing.env_map.is_empty() {
                if let Some(m) = new_entry.as_object_mut() {
                    m.insert("environment".to_string(), Value::Object(existing.env_map));
                }
            }
            srv_map.insert(server_name.clone(), new_entry);
        }
    }

    let rendered = match serde_json::to_string_pretty(&root) {
        Ok(s) => format!("{s}\n"),
        Err(e) => {
            eprintln!("sessfork-mcp setup error: {e}");
            return 1;
        }
    };
    if let Err(e) = write_file_atomic(&target_file, rendered.as_bytes(), false) {
        eprintln!("sessfork-mcp setup error: {e}");
        return 1;
    }
    println!(
        "Wired MCP server '{server_name}' -> {}",
        target_file.display()
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = env::temp_dir().join(format!("sessfork_nh_test_{tag}_{nanos}"));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn validates_domains_userinfo_public_suffixes_and_ip_isolation() {
        assert_eq!(
            validate_domain("https://github.com/wasabihu").unwrap(),
            "github.com"
        );
        assert_eq!(validate_domain("localhost").unwrap(), "localhost");
        assert_eq!(validate_domain("127.0.0.1").unwrap(), "127.0.0.1");
        assert!(validate_domain("com.cn").is_err());
        assert!(validate_domain("co.nz").is_err());
        assert!(validate_domain("co.za").is_err());
        assert!(validate_domain("gov.au").is_err());
        assert!(validate_domain("github.io").is_err());
        assert!(validate_domain("*.github.com").is_err());
        assert!(validate_domain("intranet").is_err());
        assert!(validate_domain("https://github.com@evil.com").is_err());

        // Origin userinfo confusion & IP suffix bypass must be rejected.
        assert_eq!(origin_host("https://github.com:443@evil.com"), None);
        assert_eq!(origin_host("https://evil.com@sub.github.com"), None);
        assert_eq!(
            origin_host("https://app.github.com:8443"),
            Some("app.github.com".to_string())
        );
        assert!(!host_matches_domain("evil.127.0.0.1", "127.0.0.1"));
        assert!(host_matches_domain("127.0.0.1", "127.0.0.1"));
        assert!(!host_matches_domain("evil.localhost", "localhost"));

        // Cookie domain sanitizer rejects malformed injection strings.
        assert_eq!(
            sanitize_cookie_domain(".GitHub.COM"),
            Some(".github.com".to_string())
        );
        assert_eq!(sanitize_cookie_domain("evil.com/.github.com"), None);
        assert_eq!(sanitize_cookie_domain("a\r\n.github.com"), None);
        assert_eq!(sanitize_cookie_domain("..github.com"), None);
    }

    #[test]
    fn validates_chrome_extension_ids_strictly() {
        assert!(validate_chrome_extension_id(DEFAULT_EXTENSION_ID).is_ok());
        assert!(validate_chrome_extension_id(EDGE_STORE_EXTENSION_ID).is_ok());
        assert!(validate_chrome_extension_id("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_ok());
        assert!(validate_chrome_extension_id("abcdefghijklmnopabcdefghijklmnop").is_ok());
        assert!(validate_chrome_extension_id("short").is_err());
        assert!(validate_chrome_extension_id("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz").is_err());

        let dual_manifest = build_native_host_manifest_for_ids(
            Path::new("/usr/local/bin/sessfork-mcp"),
            &[DEFAULT_EXTENSION_ID, EDGE_STORE_EXTENSION_ID],
        );
        let origins = dual_manifest["allowed_origins"]
            .as_array()
            .expect("allowed_origins array");
        assert_eq!(origins.len(), 2);
        assert_eq!(
            origins[0],
            format!("chrome-extension://{DEFAULT_EXTENSION_ID}/")
        );
        assert_eq!(
            origins[1],
            format!("chrome-extension://{EDGE_STORE_EXTENSION_ID}/")
        );

        let single_manifest = build_native_host_manifest(
            Path::new("/usr/local/bin/sessfork-mcp"),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        );
        assert_eq!(
            single_manifest["allowed_origins"]
                .as_array()
                .expect("single origin")
                .len(),
            1
        );
    }

    #[test]
    fn native_messaging_sync_preserves_sibling_subdomains_rejects_corrupt_state_and_mirrors() {
        let dir = tmp_dir("sync");
        let state_path = dir.join("state.json");
        let mirror_path = dir.join("playwright-output").join(".sessfork-state.json");

        // 1. Sync app.github.com + github.com (includes malicious foreign cookie & userinfo origin!).
        let req1 = json!({
            "action": "sync",
            "domain": "github.com",
            "cookies": [
                { "name": "user_session", "value": "gh_tok", "domain": ".github.com", "httpOnly": true, "secure": true, "sameSite": "lax" },
                { "name": "stolen", "value": "bad", "domain": ".evil.com" },
                { "name": "injected", "value": "bad", "domain": "evil.com/.github.com" }
            ],
            "origins": [
                { "origin": "https://app.github.com", "localStorage": [{ "name": "app_jwt", "value": "secret_app" }] },
                { "origin": "https://github.com:443@evil.com", "localStorage": [{ "name": "spoof", "value": "bad" }] }
            ]
        });
        // 2. Re-sync github.com from https://www.github.com -> MUST preserve https://app.github.com localStorage!
        let req2 = json!({
            "action": "sync",
            "domain": "github.com",
            "cookies": [
                { "name": "user_session", "value": "gh_tok_v2", "domain": ".github.com", "sameSite": "no_restriction" }
            ],
            "origins": [
                { "origin": "https://www.github.com", "localStorage": [{ "name": "theme", "value": "dark" }] }
            ]
        });
        let req3 = json!({ "action": "status" });

        let mut wire = Vec::new();
        for r in [&req1, &req2, &req3] {
            write_native_frame(&mut wire, r).expect("encode req");
        }
        let mut reader = Cursor::new(wire);
        let mut out_buf = Vec::new();
        serve_native_io(&mut reader, &mut out_buf, &state_path, Some(&mirror_path));

        let mut resp_reader = Cursor::new(out_buf);
        let r1: Value =
            serde_json::from_slice(&read_native_frame(&mut resp_reader).unwrap().unwrap()).unwrap();
        let r2: Value =
            serde_json::from_slice(&read_native_frame(&mut resp_reader).unwrap().unwrap()).unwrap();
        let r3: Value =
            serde_json::from_slice(&read_native_frame(&mut resp_reader).unwrap().unwrap()).unwrap();

        assert_eq!(r1["ok"], true);
        assert_eq!(r1["cookiesSynced"], 1);
        assert_eq!(r1["originsSynced"], 1);
        assert!(!r1.to_string().contains("gh_tok"));

        assert_eq!(r2["ok"], true);
        assert_eq!(r2["totalCookies"], 1);
        assert_eq!(r2["totalOrigins"], 2); // BOTH app.github.com and www.github.com preserved!

        assert_eq!(r3["ok"], true);
        assert_eq!(r3["originCount"], 2);
        assert_eq!(r3["version"], env!("CARGO_PKG_VERSION"));
        assert!(!r3.to_string().contains("gh_tok"));
        assert!(!r3.to_string().contains("secret_app"));
        let stats = r3["domainStats"]
            .as_array()
            .expect("domainStats array present");
        let gh_stat = stats
            .iter()
            .find(|s| s["domain"] == "github.com")
            .expect("github.com stats present");
        assert_eq!(gh_stat["cookies"], 1);
        let app_stat = stats
            .iter()
            .find(|s| s["domain"] == "app.github.com")
            .expect("app.github.com stats present");
        assert_eq!(app_stat["origins"], 1);
        assert_eq!(app_stat["localStorageKeys"], 1);

        let saved = load_storage_state_file(&state_path).expect("load state");
        let mirrored = load_storage_state_file(&mirror_path).expect("load mirror");
        assert_eq!(saved.cookies[0].same_site.as_deref(), Some("None"));
        assert_eq!(mirrored.origins.len(), 2);

        // 3. Corrupt state.json MUST fail closed instead of silently wiping existing data!
        fs::write(&state_path, "{corrupt json").expect("corrupt write");
        let err_resp = handle_native_message(&req2, &state_path, Some(&mirror_path));
        assert_eq!(err_resp["ok"], false);
        assert_eq!(fs::read_to_string(&state_path).unwrap(), "{corrupt json");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_host_help_exits_zero_without_blocking_on_stdin() {
        assert_eq!(run_stdio_native_host(&["--help".to_string()]), 0);
        assert_eq!(run_stdio_native_host(&["-h".to_string()]), 0);
    }

    #[test]
    fn setup_wires_standard_and_opencode_configs_and_fails_closed() {
        let dir = tmp_dir("setup_opencode");
        let state_path = dir.join("state.json");
        let output_dir = dir.join("playwright-output");

        // 1. Standard mcpServers JSON preserves existing servers
        let std_cfg = dir.join("mcp.json");
        let upload_dir = dir.join("uploads");
        fs::create_dir_all(&upload_dir).ok();
        fs::write(
            &std_cfg,
            r#"{"mcpServers":{"other":{"command":"echo","args":["hi"]}}}"#,
        )
        .unwrap();
        let rc_std = run_setup_mcp(&[
            "--mcp-file".into(),
            std_cfg.display().to_string(),
            "--storage-state".into(),
            state_path.display().to_string(),
            "--output-dir".into(),
            output_dir.display().to_string(),
            "--upload-root".into(),
            upload_dir.display().to_string(),
            "--max-upload-mb".into(),
            "250".into(),
            "--guard-destructive".into(),
        ]);
        assert_eq!(rc_std, 0);
        let std_doc: Value = serde_json::from_str(&fs::read_to_string(&std_cfg).unwrap()).unwrap();
        assert!(std_doc["mcpServers"]["other"].is_object());
        assert!(std_doc["mcpServers"]["sessfork-moli"]["command"].is_string());
        let std_args = std_doc["mcpServers"]["sessfork-moli"]["args"]
            .as_array()
            .expect("args array");
        assert!(std_args.iter().any(|v| v.as_str() == Some("--compact")));
        assert!(std_args.iter().any(|v| v.as_str() == Some("--diff")));
        assert!(std_args
            .iter()
            .any(|v| v.as_str() == Some("--guard-destructive")));
        assert!(std_args
            .iter()
            .any(|v| v.as_str().unwrap_or("").starts_with("--upload-root=")));
        assert!(std_args
            .iter()
            .any(|v| v.as_str() == Some("--max-upload-mb=250")));
        assert!(std_doc.get("mcp").is_none());

        // 1b. Re-running setup preserves existing guard/upload flags and user extra args + env!
        let mut seeded_doc = std_doc.clone();
        seeded_doc["mcpServers"]["sessfork-moli"]["args"]
            .as_array_mut()
            .unwrap()
            .extend([
                json!("--trace-steps"),
                json!("256"),
                json!("--block-private-networks"),
            ]);
        seeded_doc["mcpServers"]["sessfork-moli"]["env"] = json!({
            "CUSTOM_USER_VAR": "kept_ok"
        });
        fs::write(&std_cfg, serde_json::to_string_pretty(&seeded_doc).unwrap()).unwrap();
        let rc_rerun = run_setup_mcp(&[
            "--mcp-file".into(),
            std_cfg.display().to_string(),
            "--storage-state".into(),
            state_path.display().to_string(),
            "--output-dir".into(),
            output_dir.display().to_string(),
        ]);
        assert_eq!(rc_rerun, 0);
        let rerun_doc: Value =
            serde_json::from_str(&fs::read_to_string(&std_cfg).unwrap()).unwrap();
        let rerun_args = rerun_doc["mcpServers"]["sessfork-moli"]["args"]
            .as_array()
            .expect("rerun args");
        assert!(rerun_args
            .iter()
            .any(|v| v.as_str() == Some("--guard-destructive")));
        assert!(rerun_args
            .iter()
            .any(|v| v.as_str() == Some("--max-upload-mb=250")));
        assert!(rerun_args
            .iter()
            .any(|v| v.as_str() == Some("--block-private-networks")));
        assert!(rerun_args
            .windows(2)
            .any(|w| { w[0].as_str() == Some("--trace-steps") && w[1].as_str() == Some("256") }));
        assert_eq!(
            rerun_doc["mcpServers"]["sessfork-moli"]["env"]["CUSTOM_USER_VAR"],
            "kept_ok"
        );

        // 2. Auto-detected OpenCode config (`opencode.json`) writes `mcp` + `type: "local"` + `command` array
        let oc_cfg = dir.join("opencode.json");
        fs::write(
            &oc_cfg,
            r#"{"model":"anthropic/claude-sonnet-4","mcp":{"existing":{"type":"local","command":["echo"]}}}"#,
        )
        .unwrap();
        let rc_oc = run_setup_mcp(&[
            "--mcp-file".into(),
            oc_cfg.display().to_string(),
            "--storage-state".into(),
            state_path.display().to_string(),
            "--output-dir".into(),
            output_dir.display().to_string(),
            "--guard-destructive=yes".into(),
        ]);
        assert_eq!(rc_oc, 0);
        let oc_doc: Value = serde_json::from_str(&fs::read_to_string(&oc_cfg).unwrap()).unwrap();
        assert_eq!(oc_doc["$schema"], "https://opencode.ai/config.json");
        assert_eq!(oc_doc["model"], "anthropic/claude-sonnet-4");
        assert!(oc_doc["mcp"]["existing"].is_object());
        assert!(oc_doc.get("mcpServers").is_none());
        let entry = &oc_doc["mcp"]["sessfork-moli"];
        assert_eq!(entry["type"], "local");
        assert_eq!(entry["enabled"], true);
        let cmd_arr = entry["command"].as_array().expect("OpenCode command array");
        assert!(cmd_arr.len() >= 5);
        assert!(cmd_arr.iter().any(|v| v.as_str() == Some("--compact")));
        assert!(cmd_arr.iter().any(|v| v.as_str() == Some("--diff")));
        assert!(cmd_arr
            .iter()
            .any(|v| v.as_str() == Some("--guard-destructive")));
        assert!(cmd_arr
            .iter()
            .any(|v| v.as_str().unwrap_or("").starts_with("--storage-state=")));
        assert!(cmd_arr
            .iter()
            .any(|v| v.as_str().unwrap_or("").starts_with("--output-dir=")));

        // 3. Explicit --format opencode on arbitrary filename
        let custom_oc = dir.join("custom-agent.json");
        let rc_explicit = run_setup_mcp(&[
            "--mcp-file".into(),
            custom_oc.display().to_string(),
            "--format".into(),
            "opencode".into(),
            "--storage-state".into(),
            state_path.display().to_string(),
            "--output-dir".into(),
            output_dir.display().to_string(),
        ]);
        assert_eq!(rc_explicit, 0);
        let custom_doc: Value =
            serde_json::from_str(&fs::read_to_string(&custom_oc).unwrap()).unwrap();
        assert_eq!(custom_doc["mcp"]["sessfork-moli"]["type"], "local");

        // 4. Fail-closed on invalid --format, invalid --guard-destructive, non-object `mcp`, and JSONC comments
        assert_eq!(
            run_setup_mcp(&[
                "--mcp-file".into(),
                custom_oc.display().to_string(),
                "--guard-destructive=invalid".into(),
            ]),
            2
        );
        assert_eq!(
            run_setup_mcp(&[
                "--mcp-file".into(),
                custom_oc.display().to_string(),
                "--format".into(),
                "invalid".into(),
            ]),
            2
        );
        let bad_mcp = dir.join("bad_opencode.json");
        fs::write(&bad_mcp, r#"{"mcp":[]}"#).unwrap();
        assert_eq!(
            run_setup_mcp(&[
                "--mcp-file".into(),
                bad_mcp.display().to_string(),
                "--format".into(),
                "opencode".into(),
            ]),
            1
        );
        assert_eq!(fs::read_to_string(&bad_mcp).unwrap(), r#"{"mcp":[]}"#);

        let jsonc_cfg = dir.join("opencode.jsonc");
        fs::write(&jsonc_cfg, "{\n  // user comment\n  \"mcp\": {}\n}\n").unwrap();
        assert_eq!(
            run_setup_mcp(&["--mcp-file".into(), jsonc_cfg.display().to_string()]),
            1
        );
        assert!(fs::read_to_string(&jsonc_cfg)
            .unwrap()
            .contains("// user comment"));

        let ts_cfg = dir.join("toolset_cfg.json");
        assert_eq!(
            run_setup_mcp(&[
                "--mcp-file".into(),
                ts_cfg.display().to_string(),
                "--toolset".into(),
                "core".into(),
            ]),
            0
        );
        let ts_doc: Value = serde_json::from_str(&fs::read_to_string(&ts_cfg).unwrap()).unwrap();
        let ts_args = ts_doc["mcpServers"]["sessfork-moli"]["args"]
            .as_array()
            .unwrap();
        assert!(ts_args.iter().any(|v| v.as_str() == Some("--toolset=core")));
        assert_eq!(
            run_setup_mcp(&["--mcp-file".into(), ts_cfg.display().to_string()]),
            0
        );
        let ts_doc2: Value = serde_json::from_str(&fs::read_to_string(&ts_cfg).unwrap()).unwrap();
        assert!(ts_doc2["mcpServers"]["sessfork-moli"]["args"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("--toolset=core")));
        assert_eq!(
            run_setup_mcp(&[
                "--mcp-file".into(),
                ts_cfg.display().to_string(),
                "--toolset=full".into(),
            ]),
            0
        );
        let ts_doc3: Value = serde_json::from_str(&fs::read_to_string(&ts_cfg).unwrap()).unwrap();
        assert!(!ts_doc3["mcpServers"]["sessfork-moli"]["args"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s.starts_with("--toolset"))));
        assert_eq!(
            run_setup_mcp(&[
                "--mcp-file".into(),
                ts_cfg.display().to_string(),
                "--toolset=unknown".into(),
            ]),
            2
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn origin_host_rejects_malformed_ipv6_suffix_and_ttl_sidecar_prunes_disk_state() {
        assert_eq!(origin_host("https://[127.0.0.1]evil.com"), None);
        assert_eq!(
            origin_host("https://[::1]:8443/app").as_deref(),
            Some("::1")
        );
        assert_eq!(origin_host("https://example.com:badport"), None);

        let dir = env::temp_dir().join(format!(
            "sessfork_nh_ttl_{}_{}",
            std::process::id(),
            next_tmp_seq()
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        let state_path = dir.join("state.json");
        let mirror_path = dir.join("playwright-output").join(".sessfork-state.json");

        let sync_resp = handle_native_message(
            &json!({
                "action": "sync",
                "domain": "ttl.example",
                "ttlSecs": 60,
                "cookies": [{
                    "name": "sid",
                    "value": "s_val",
                    "domain": ".ttl.example",
                    "path": "/",
                    "httpOnly": true,
                    "secure": true
                }],
                "origins": [{
                    "origin": "https://app.ttl.example",
                    "localStorage": [{"name": "jwt", "value": "ls_secret"}]
                }]
            }),
            &state_path,
            Some(&mirror_path),
        );
        assert_eq!(sync_resp["ok"], true);
        assert!(sync_resp["ttlExpiresAt"].as_u64().unwrap_or(0) > 0);
        assert!(ttl_sidecar_path(&state_path).is_file());
        assert!(ttl_sidecar_path(&mirror_path).is_file());

        // Force TTL deadline into the past and verify status + load_storage_state_file prune it.
        save_ttl_and_mirror(
            &std::collections::BTreeMap::from([("ttl.example".to_string(), 1u64)]),
            &state_path,
            Some(&mirror_path),
        )
        .expect("write expired ttl");
        let loaded = load_storage_state_file(&state_path).expect("filtered load");
        assert!(loaded.cookies.is_empty());
        assert!(loaded.origins.is_empty());

        let status_resp = handle_native_message(
            &json!({"action": "status"}),
            &state_path,
            Some(&mirror_path),
        );
        assert_eq!(status_resp["ok"], true);
        assert_eq!(status_resp["cookieCount"], 0);
        assert_eq!(status_resp["originCount"], 0);
        assert!(!ttl_sidecar_path(&state_path).exists());
        assert!(!ttl_sidecar_path(&mirror_path).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn setup_passes_through_packs_deny_dynamic_and_rejects_toolset_conflict() {
        let dir = tmp_dir("setup_packs");
        let cfg_path = dir.join("mcp.json");

        // 1. Write --packs, --deny-packs, --dynamic-packs cleanly.
        let rc = run_setup_mcp(&[
            "--mcp-file".into(),
            cfg_path.display().to_string(),
            "--packs".into(),
            "triage".into(),
            "--deny-packs=eval".into(),
            "--dynamic-packs".into(),
        ]);
        assert_eq!(rc, 0);
        let doc: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        let args = doc["mcpServers"]["sessfork-moli"]["args"]
            .as_array()
            .expect("args array");
        assert!(args.iter().any(|v| v.as_str() == Some("--packs=triage")));
        assert!(args.iter().any(|v| v.as_str() == Some("--deny-packs=eval")));
        assert!(args.iter().any(|v| v.as_str() == Some("--dynamic-packs")));

        // 2. Re-running without pack flags preserves them.
        assert_eq!(
            run_setup_mcp(&["--mcp-file".into(), cfg_path.display().to_string()]),
            0
        );
        let doc2: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        let args2 = doc2["mcpServers"]["sessfork-moli"]["args"]
            .as_array()
            .expect("args2");
        assert!(args2.iter().any(|v| v.as_str() == Some("--packs=triage")));
        assert!(args2.iter().any(|v| v.as_str() == Some("--deny-packs=eval")));
        assert!(args2.iter().any(|v| v.as_str() == Some("--dynamic-packs")));

        // 3. Switching to --toolset core strips --packs so resulting config never conflicts!
        assert_eq!(
            run_setup_mcp(&[
                "--mcp-file".into(),
                cfg_path.display().to_string(),
                "--toolset=core".into(),
                "--no-dynamic-packs".into(),
            ]),
            0
        );
        let doc3: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        let args3 = doc3["mcpServers"]["sessfork-moli"]["args"]
            .as_array()
            .expect("args3");
        assert!(args3.iter().any(|v| v.as_str() == Some("--toolset=core")));
        assert!(!args3
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s.starts_with("--packs"))));
        assert!(!args3
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s.starts_with("--dynamic-packs"))));
        // 3b. Clearing inherited --deny-packs=eval with --deny-packs=none removes the flag cleanly.
        assert_eq!(
            run_setup_mcp(&[
                "--mcp-file".into(),
                cfg_path.display().to_string(),
                "--deny-packs=none".into(),
            ]),
            0
        );
        let doc3b: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        let args3b = doc3b["mcpServers"]["sessfork-moli"]["args"]
            .as_array()
            .expect("args3b");
        assert!(!args3b
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s.starts_with("--deny-packs"))));

        // 4. Fail-closed exit 2 on --packs + --toolset conflict, --deny-packs core, unknown pack.
        for bad_args in [
            vec![
                "--mcp-file".into(),
                cfg_path.display().to_string(),
                "--packs=core".into(),
                "--toolset=core".into(),
            ],
            vec![
                "--mcp-file".into(),
                cfg_path.display().to_string(),
                "--deny-packs=core".into(),
            ],
            vec![
                "--mcp-file".into(),
                cfg_path.display().to_string(),
                "--packs=unknown_pack".into(),
            ],
            vec![
                "--mcp-file".into(),
                cfg_path.display().to_string(),
                "--dynamic-packs=invalid".into(),
            ],
            vec![
                "--mcp-file".into(),
                cfg_path.display().to_string(),
                "--packs=triage".into(),
                "--no-guard-destructive".into(),
            ],
            vec![
                "--mcp-file".into(),
                cfg_path.display().to_string(),
                "--packs=core,guard".into(),
                "--guard-destructive=false".into(),
            ],
        ] {
            assert_eq!(run_setup_mcp(&bad_args), 2, "expected exit 2 for {:?}", bad_args);
        }

        // 5. Upgrading a config with inherited `--no-guard-destructive` to `--packs triage`
        //    clears `--no-guard-destructive` so the generated config boots cleanly; and running
        //    `--no-guard-destructive` against an existing `--packs=triage` config fails closed (exit 2).
        let upgrade_cfg = dir.join("upgrade_guard.json");
        assert_eq!(
            run_setup_mcp(&[
                "--mcp-file".into(),
                upgrade_cfg.display().to_string(),
                "--no-guard-destructive".into(),
            ]),
            0
        );
        let before_doc: Value =
            serde_json::from_str(&fs::read_to_string(&upgrade_cfg).unwrap()).unwrap();
        assert!(before_doc["mcpServers"]["sessfork-moli"]["args"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("--no-guard-destructive")));

        assert_eq!(
            run_setup_mcp(&[
                "--mcp-file".into(),
                upgrade_cfg.display().to_string(),
                "--packs=triage".into(),
            ]),
            0
        );
        let upgraded_doc: Value =
            serde_json::from_str(&fs::read_to_string(&upgrade_cfg).unwrap()).unwrap();
        let upgraded_args = upgraded_doc["mcpServers"]["sessfork-moli"]["args"]
            .as_array()
            .unwrap();
        assert!(upgraded_args
            .iter()
            .any(|v| v.as_str() == Some("--packs=triage")));
        assert!(
            !upgraded_args
                .iter()
                .any(|v| v.as_str() == Some("--no-guard-destructive")),
            "upgrading to --packs=triage must clear inherited --no-guard-destructive: {:?}",
            upgraded_args
        );

        assert_eq!(
            run_setup_mcp(&[
                "--mcp-file".into(),
                upgrade_cfg.display().to_string(),
                "--no-guard-destructive".into(),
            ]),
            2,
            "adding --no-guard-destructive onto existing --packs=triage must fail closed"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn provenance_sidecar_writes_0600_clears_preserves_siblings_and_rejects_symlinks() {
        let dir = tmp_dir("provenance");
        let state_path = dir.join("state.json");
        let mirror_path = dir.join("playwright-output").join(".sessfork-state.json");
        let prov_path = provenance_sidecar_path(&state_path);

        // Pre-seed provenance with a sibling domain written by Python chrome-local provider.
        write_file_atomic(
            &prov_path,
            br#"{
              "schemaVersion": 1,
              "domains": {
                "linear.app": {
                  "provider": "chrome-local",
                  "providerVersion": "0.8.0",
                  "method": "sqlite-keychain",
                  "sourceLabel": "Chrome/Profile 1",
                  "syncedAt": 1700000000,
                  "ttlExpiresAt": null,
                  "cookies": 5,
                  "httpOnlyCookies": 2,
                  "origins": 1,
                  "localStorageKeys": 3,
                  "droppedForeignCookies": 0,
                  "droppedForeignOrigins": 0,
                  "customExtra": "preserved"
                }
              }
            }"#,
            true,
        )
        .expect("seed sibling provenance");

        // 1. Sync github.com with 1 valid HttpOnly cookie, 2 foreign cookies, 1 valid origin, 1 foreign origin.
        let sync_resp = handle_native_message(
            &json!({
                "action": "sync",
                "domain": "github.com",
                "ttlSecs": 300,
                "sourceLabel": "Chrome/Default",
                "cookies": [
                    { "name": "user_session", "value": "TOP_SECRET_COOKIE_123456", "domain": ".github.com", "httpOnly": true, "secure": true },
                    { "name": "foreign1", "value": "bad", "domain": ".evil.com" },
                    { "name": "foreign2", "value": "bad", "domain": "evil.com/.github.com" }
                ],
                "origins": [
                    { "origin": "https://github.com", "localStorage": [{ "name": "jwt", "value": "eyJhbGciOiJIUzI1NiJ9.secret.sig" }] },
                    { "origin": "https://evil.com", "localStorage": [{ "name": "x", "value": "y" }] }
                ]
            }),
            &state_path,
            Some(&mirror_path),
        );
        assert_eq!(sync_resp["ok"], true);
        assert!(prov_path.is_file());

        #[cfg(unix)]
        {
            let mode = fs::symlink_metadata(&prov_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "provenance.json must be 0600, got {:o}", mode);
        }

        let raw_prov = fs::read_to_string(&prov_path).expect("read provenance.json");
        assert!(
            !raw_prov.contains("TOP_SECRET_COOKIE_123456"),
            "cookie secret leaked into provenance.json"
        );
        assert!(
            !raw_prov.contains("eyJhbGciOiJIUzI1NiJ9"),
            "localStorage JWT leaked into provenance.json"
        );

        let prov_doc: Value = serde_json::from_str(&raw_prov).expect("parse provenance.json");
        assert_eq!(prov_doc["schemaVersion"], 1);
        assert_eq!(prov_doc["domains"]["linear.app"]["provider"], "chrome-local");
        assert_eq!(prov_doc["domains"]["linear.app"]["customExtra"], "preserved");

        let gh = &prov_doc["domains"]["github.com"];
        assert_eq!(gh["provider"], "native-host");
        assert_eq!(gh["providerVersion"], env!("CARGO_PKG_VERSION"));
        assert_eq!(gh["method"], "chrome-mv3-extension");
        assert_eq!(gh["sourceLabel"], "Chrome/Default");
        assert!(gh["syncedAt"].as_u64().unwrap_or(0) > 0);
        assert_eq!(gh["ttlExpiresAt"], sync_resp["ttlExpiresAt"]);
        assert_eq!(gh["cookies"], 1);
        assert_eq!(gh["httpOnlyCookies"], 1);
        assert_eq!(gh["origins"], 1);
        assert_eq!(gh["localStorageKeys"], 1);
        assert_eq!(gh["droppedForeignCookies"], 2);
        assert_eq!(gh["droppedForeignOrigins"], 1);

        // 2. Clear github.com removes ONLY github.com from provenance.json and preserves linear.app.
        let clr_gh = handle_native_message(
            &json!({ "action": "clear", "domain": "github.com" }),
            &state_path,
            Some(&mirror_path),
        );
        assert_eq!(clr_gh["ok"], true);
        let prov_after_gh: Value =
            serde_json::from_str(&fs::read_to_string(&prov_path).unwrap()).unwrap();
        assert!(prov_after_gh["domains"].get("github.com").is_none());
        assert!(prov_after_gh["domains"].get("linear.app").is_some());

        // 3. Clear all removes provenance.json completely.
        let clr_all = handle_native_message(
            &json!({ "action": "clear", "all": true }),
            &state_path,
            Some(&mirror_path),
        );
        assert_eq!(clr_all["ok"], true);
        assert!(!prov_path.exists());

        // 4. Symlinked provenance.json must be rejected fail-closed on sync & clear!
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let decoy = dir.join("decoy.txt");
            fs::write(&decoy, "DO_NOT_OVERWRITE").unwrap();
            symlink(&decoy, &prov_path).expect("create provenance symlink");

            let sym_sync = handle_native_message(
                &json!({
                    "action": "sync",
                    "domain": "example.com",
                    "cookies": [{ "name": "s", "value": "v", "domain": ".example.com" }],
                    "origins": []
                }),
                &state_path,
                Some(&mirror_path),
            );
            assert_eq!(sym_sync["ok"], false);
            assert!(
                sym_sync["error"]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains("symlink"),
                "expected symlink error, got: {}",
                sym_sync
            );
            assert_eq!(fs::read_to_string(&decoy).unwrap(), "DO_NOT_OVERWRITE");

            let sym_clear = handle_native_message(
                &json!({ "action": "clear", "all": true }),
                &state_path,
                Some(&mirror_path),
            );
            assert_eq!(sym_clear["ok"], false);
            assert_eq!(fs::read_to_string(&decoy).unwrap(), "DO_NOT_OVERWRITE");
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
