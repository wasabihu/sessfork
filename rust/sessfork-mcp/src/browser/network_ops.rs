use super::BrowserManager;
use super::config::{DEFAULT_CDP_TIMEOUT, DEFAULT_MAX_SNAPSHOT_CHARS};
use crate::markdown::truncate_chars;
use crate::network::{CliProjectionHint, MAX_NETWORK_BODY_BYTES, ShapeOptions, detect_login_wall, format_shape_lines, infer_json_shape, is_obviously_binary_mime, is_static_resource, parse_network_handle_seq, redact_text, sanitize_inline, select_network_entries_for_display, shell_quote_if_needed, shell_single_quote, suggest_cli_projection, url_looks_like_readonly_query_post};
use crate::primitives::{host_matches_domain, origin_host};
use crate::profile::load_named_profile;
use crate::storage::{StorageState, load_storage_state_file};
use serde_json::{Value, json};

impl BrowserManager {
    pub(super) fn collect_vault_auth_key_names(&self, redacted_url: &str) -> (Vec<String>, Vec<String>) {
        let Some(host) = origin_host(redacted_url) else {
            return (Vec::new(), Vec::new());
        };
        let ctx_name = self.current_context_name();
        let state_opt: Option<StorageState> = if ctx_name == "default" {
            self.core.active_default_storage_state
                .as_ref()
                .filter(|p| p.is_file())
                .and_then(|p| load_storage_state_file(p).ok())
        } else if let Ok(prof) = load_named_profile(&self.core.cfg.profiles_dir, ctx_name) {
            if !prof.config.ephemeral && prof.state_path.is_file() {
                load_storage_state_file(&prof.state_path).ok()
            } else {
                None
            }
        } else {
            None
        };
        let Some(state) = state_opt else {
            return (Vec::new(), Vec::new());
        };
        const KEY_NEEDLES: &[&str] = &[
            "csrf", "xsrf", "token", "auth", "jwt", "session", "key", "bearer", "sid",
        ];
        let matches_auth_key = |raw_name: &str| -> Option<String> {
            let clean = sanitize_inline(raw_name.trim(), 64);
            if clean.is_empty() {
                return None;
            }
            let lower = clean.to_ascii_lowercase();
            if KEY_NEEDLES.iter().any(|n| lower.contains(n)) {
                Some(clean)
            } else {
                None
            }
        };
        let mut cookie_keys: Vec<String> = Vec::new();
        for c in &state.cookies {
            if !host_matches_domain(&host, &c.domain) {
                continue;
            }
            if let Some(clean) = matches_auth_key(&c.name) {
                if !cookie_keys.contains(&clean) {
                    cookie_keys.push(clean);
                }
            }
        }
        cookie_keys.sort();
        cookie_keys.truncate(8);

        let mut ls_keys: Vec<String> = Vec::new();
        for orig in &state.origins {
            let Some(ohost) = origin_host(&orig.origin) else {
                continue;
            };
            if ohost != host {
                continue;
            }
            for item in &orig.local_storage {
                if let Some(clean) = matches_auth_key(&item.name) {
                    if !ls_keys.contains(&clean) {
                        ls_keys.push(clean);
                    }
                }
            }
        }
        ls_keys.sort();
        ls_keys.truncate(8);
        (cookie_keys, ls_keys)
    }

    pub(super) fn format_cli_replay_hint(
        &self,
        entry: &crate::network::NetworkEntry,
        cookie_candidates: &[String],
        ls_candidates: &[String],
        proj_hint: Option<&CliProjectionHint>,
    ) -> Option<String> {
        let is_get =
            entry.method.eq_ignore_ascii_case("GET") || entry.method.eq_ignore_ascii_case("HEAD");
        let is_json_post = entry.method.eq_ignore_ascii_case("POST")
            && entry
                .request_content_type
                .as_deref()
                .is_some_and(|ct| ct.to_ascii_lowercase().contains("json"))
            && url_looks_like_readonly_query_post(&entry.url);
        let status_ok = entry.status.is_some_and(|s| (200..300).contains(&s));
        let mime_low = entry.mime_type.to_ascii_lowercase();
        if (!is_get && !is_json_post) || !status_ok || !mime_low.contains("json") {
            return None;
        }
        let clean_url = sanitize_inline(&entry.url, 240);
        if clean_url.is_empty() || clean_url.ends_with("...") {
            return None;
        }
        let quoted_url = shell_single_quote(&clean_url);
        let mut cmd = if is_get {
            format!("sessfork api get {}", quoted_url)
        } else {
            format!(
                "sessfork api request -X POST {} --json-body '{{}}'",
                quoted_url
            )
        };
        let ctx_name = self.current_context_name();
        if ctx_name != "default" {
            cmd.push_str(&format!(
                " --vault {}",
                shell_quote_if_needed(&sanitize_inline(ctx_name, 64))
            ));
        } else if let Some(ref prof_name) = self.core.cfg.default_profile {
            if prof_name != "default" {
                cmd.push_str(&format!(
                    " --vault {}",
                    shell_quote_if_needed(&sanitize_inline(prof_name, 64))
                ));
            }
        }
        for hdr in &entry.request_auth_header_names {
            if hdr == "cookie" {
                continue;
            }
            if hdr == "authorization" {
                let scheme = entry.request_auth_scheme.as_deref().unwrap_or("Bearer");
                let ls_key = ls_candidates
                    .first()
                    .map(|s| s.as_str())
                    .unwrap_or("<ls_key>");
                let mapping = shell_single_quote(&format!("authorization={}:{}", scheme, ls_key));
                cmd.push_str(&format!(" --header-from-ls {}", mapping));
            } else if hdr.contains("csrf") || hdr.contains("xsrf") {
                let ck_key = cookie_candidates
                    .iter()
                    .find(|k| {
                        let low = k.to_ascii_lowercase();
                        low.contains("csrf") || low.contains("xsrf")
                    })
                    .or_else(|| cookie_candidates.first())
                    .map(|s| s.as_str())
                    .unwrap_or("<cookie_name>");
                let mapping = shell_single_quote(&format!("{}={}", hdr, ck_key));
                cmd.push_str(&format!(" --header-from-cookie {}", mapping));
            } else {
                let ls_key = ls_candidates
                    .first()
                    .map(|s| s.as_str())
                    .unwrap_or("<ls_key>");
                let mapping = shell_single_quote(&format!("{}={}", hdr, ls_key));
                cmd.push_str(&format!(" --header-from-ls {}", mapping));
            }
        }
        if let Some(proj) = proj_hint {
            if let Some(ref root) = proj.root {
                cmd.push_str(&format!(" --root {}", shell_quote_if_needed(root)));
            }
            if !proj.pick.is_empty() {
                cmd.push_str(&format!(
                    " --pick {} --format tsv",
                    shell_quote_if_needed(&proj.pick.join(","))
                ));
            } else {
                cmd.push_str(&format!(" --pick {}", shell_single_quote("<fields>")));
            }
        } else {
            cmd.push_str(&format!(" --pick {}", shell_single_quote("<fields>")));
        }
        Some(cmd)
    }

    pub fn tool_console_messages(&mut self) -> Result<String, String> {
        self.ensure_started()?;
        let sid = self.current_session_id()?;
        let logs = self.cdp()?.console_logs(&sid);
        if logs.is_empty() {
            Ok("(no console messages)".to_string())
        } else {
            Ok(truncate_chars(&logs.join("\n"), DEFAULT_MAX_SNAPSHOT_CHARS))
        }
    }

    pub fn tool_network(
        &mut self,
        include_static: bool,
        filter: Option<&str>,
        request_id: Option<&str>,
        max_entries: usize,
        max_shape_bytes: usize,
        clear: bool,
    ) -> Result<String, String> {
        self.ensure_started()?;
        let sid = self.current_session_id()?;
        let req_key = request_id.map(str::trim).filter(|s| !s.is_empty());
        let filter_trimmed = filter.map(str::trim).filter(|s| !s.is_empty());

        if clear && req_key.is_none() && filter_trimmed.is_none() {
            let cleared = self.cdp()?.clear_network_entries(&sid);
            return Ok(format!(
                "Cleared {} captured network entry(s) for current tab.",
                cleared
            ));
        }

        let entries = self.cdp()?.network_entries(&sid);
        if let Some(key) = req_key {
            let parsed_seq = parse_network_handle_seq(key);
            let Some(entry) = entries
                .iter()
                .find(|e| parsed_seq.is_some_and(|s| e.seq == s) || e.request_id.as_ref() == key)
            else {
                return Err(format!(
                    "Network request '{}' not found in current tab buffer ({} captured). Call browser_network without requestId first to list handles (e.g. r1, r2).",
                    key,
                    entries.len()
                ));
            };

            let mut out = String::new();
            out.push_str(&format!("### Network Request [{}]\n", entry.handle()));
            out.push_str(&format!("- Method: {}\n", entry.method));
            out.push_str(&format!("- URL: {}\n", entry.url));
            out.push_str(&format!("- Type: {}\n", entry.resource_type));
            if let Some(code) = entry.status {
                out.push_str(&format!("- Status: {}\n", code));
            } else if entry.failed {
                out.push_str("- Status: FAILED\n");
            } else {
                out.push_str("- Status: pending\n");
            }
            if !entry.mime_type.is_empty() {
                out.push_str(&format!("- MIME: {}\n", entry.mime_type));
            }
            if let Some(sz) = entry.encoded_data_length {
                out.push_str(&format!("- Encoded Size: {} bytes\n", sz));
            }
            out.push_str(&format!(
                "- Request Auth Header Present: {}\n",
                if entry.request_had_auth { "yes" } else { "no" }
            ));
            let auth_names_line = if entry.request_auth_header_names.is_empty() {
                "none".to_string()
            } else {
                entry
                    .request_auth_header_names
                    .iter()
                    .map(|name| {
                        if name == "authorization" {
                            if let Some(ref scheme) = entry.request_auth_scheme {
                                format!("authorization ({})", scheme)
                            } else {
                                name.clone()
                            }
                        } else {
                            name.clone()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            out.push_str(&format!(
                "- Request Auth Headers (names only): {}\n",
                auth_names_line
            ));
            if !entry.request_custom_header_names.is_empty() {
                out.push_str(&format!(
                    "- Request Custom Headers (names only): {}\n",
                    entry.request_custom_header_names.join(", ")
                ));
            }
            if let Some(ref ct) = entry.request_content_type {
                out.push_str(&format!("- Request Content-Type: {}\n", ct));
            }
            let has_non_cookie_auth = entry
                .request_auth_header_names
                .iter()
                .any(|h| h != "cookie");
            let (cookie_candidates, ls_candidates) = self.collect_vault_auth_key_names(&entry.url);
            if has_non_cookie_auth && (!cookie_candidates.is_empty() || !ls_candidates.is_empty()) {
                let mut key_parts = Vec::new();
                if !cookie_candidates.is_empty() {
                    key_parts.push(format!("cookies=[{}]", cookie_candidates.join(", ")));
                }
                if !ls_candidates.is_empty() {
                    key_parts.push(format!("localStorage=[{}]", ls_candidates.join(", ")));
                }
                out.push_str(&format!(
                    "- Vault Candidate Keys (names only, zero values): {}\n",
                    key_parts.join("; ")
                ));
            }
            if let Some(ref err_txt) = entry.error_text {
                out.push_str(&format!("- Error: {}\n", err_txt));
            }
            if !entry.safe_response_headers.is_empty() {
                let hdrs: Vec<String> = entry
                    .safe_response_headers
                    .iter()
                    .map(|(k, v)| format!("{}={}", k, v))
                    .collect();
                out.push_str(&format!("- Safe Response Headers: {}\n", hdrs.join("; ")));
            }

            let mut body_section = String::new();
            let mut proj_hint: Option<CliProjectionHint> = None;

            if is_obviously_binary_mime(&entry.mime_type) {
                if let Some(diag) = entry.login_wall_hint() {
                    body_section.push_str(&format!("- Diagnosis: {}\n", diag));
                }
                body_section.push_str(&format!(
                    "- Body Shape: skipped binary MIME '{}' (raw bytes omitted)\n",
                    entry.mime_type
                ));
            } else if entry
                .encoded_data_length
                .is_some_and(|n| n > (MAX_NETWORK_BODY_BYTES as u64).saturating_mul(2))
            {
                if let Some(diag) = entry.login_wall_hint() {
                    body_section.push_str(&format!("- Diagnosis: {}\n", diag));
                }
                body_section.push_str(&format!(
                    "- Body Shape: skipped oversized transfer ({} bytes > {}B cap; raw payload omitted)\n",
                    entry.encoded_data_length.unwrap_or(0),
                    MAX_NETWORK_BODY_BYTES
                ));
            } else {
                let body_res = self.cdp()?.call(
                    "Network.getResponseBody",
                    json!({ "requestId": entry.request_id.as_ref() }),
                    Some(&sid),
                    DEFAULT_CDP_TIMEOUT,
                );
                match body_res {
                    Ok(res) => {
                        let is_b64 = res
                            .get("base64Encoded")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let body = res.get("body").and_then(|v| v.as_str()).unwrap_or("");
                        if let Some(diag) = detect_login_wall(
                            entry.status,
                            &entry.mime_type,
                            &entry.resource_type,
                            if is_b64 { None } else { Some(body) },
                        ) {
                            body_section.push_str(&format!("- Diagnosis: {}\n", diag));
                        }
                        if is_b64 {
                            body_section.push_str(&format!(
                                "- Body Shape: binary/base64 payload ({} encoded bytes; raw bytes omitted)\n",
                                body.len()
                            ));
                        } else if body.len() > MAX_NETWORK_BODY_BYTES {
                            body_section.push_str(&format!(
                                "- Body Shape: oversized payload ({} bytes > {}B cap; raw payload omitted)\n",
                                body.len(),
                                MAX_NETWORK_BODY_BYTES
                            ));
                        } else if let Ok(parsed) = serde_json::from_str::<Value>(body) {
                            proj_hint = Some(suggest_cli_projection(&parsed));
                            let shape = infer_json_shape(
                                &parsed,
                                ShapeOptions {
                                    max_bytes: max_shape_bytes,
                                    ..ShapeOptions::default()
                                },
                            );
                            body_section.push_str(&format!(
                                "\n### JSON Shape ({}B body, zero raw values, budget <= {}B{})\n```text\n{}\n```",
                                body.len(),
                                max_shape_bytes,
                                if shape.truncated { ", truncated" } else { "" },
                                format_shape_lines(&shape)
                            ));
                        } else {
                            body_section.push_str(&format!(
                                "- Body Shape: non-JSON payload ({} bytes; raw text omitted to prevent credential/PII echo)\n",
                                body.len()
                            ));
                        }
                    }
                    Err(err) => {
                        if let Some(diag) = entry.login_wall_hint() {
                            body_section.push_str(&format!("- Diagnosis: {}\n", diag));
                        }
                        body_section.push_str(&format!(
                            "- Body Shape: unavailable ({})\n",
                            redact_text(&err, 200)
                        ));
                    }
                }
            }

            if let Some(hint_cmd) = self.format_cli_replay_hint(
                entry,
                &cookie_candidates,
                &ls_candidates,
                proj_hint.as_ref(),
            ) {
                out.push_str(&format!("- CLI Replay Hint: {}\n", hint_cmd));
            }
            out.push_str(&body_section);

            if clear {
                let _ = self.cdp()?.clear_network_entries(&sid);
            }
            return Ok(truncate_chars(&out, DEFAULT_MAX_SNAPSHOT_CHARS));
        }

        if entries.is_empty() {
            if clear {
                let _ = self.cdp()?.clear_network_entries(&sid);
            }
            return Ok("(no network requests captured for current tab)".to_string());
        }

        let needle_low = filter_trimmed.map(|s| s.to_ascii_lowercase());
        let mut hidden_static = 0usize;
        let mut matched: Vec<&crate::network::NetworkEntry> = Vec::new();
        for e in &entries {
            if !include_static && is_static_resource(&e.resource_type, &e.url) {
                hidden_static += 1;
                continue;
            }
            if let Some(ref q) = needle_low {
                let status_str = e.status.map(|c| c.to_string()).unwrap_or_else(|| {
                    if e.failed {
                        "failed".to_string()
                    } else {
                        "pending".to_string()
                    }
                });
                let hit = e.url.to_ascii_lowercase().contains(q)
                    || e.method.to_ascii_lowercase().contains(q)
                    || e.resource_type.to_ascii_lowercase().contains(q)
                    || e.mime_type.to_ascii_lowercase().contains(q)
                    || status_str.contains(q);
                if !hit {
                    continue;
                }
            }
            matched.push(e);
        }

        let total_matched = matched.len();
        let (shown, hidden_scripts) = select_network_entries_for_display(
            &matched,
            max_entries,
            include_static,
            needle_low.is_some(),
        );

        let mut out = String::new();
        if hidden_scripts > 0 {
            let api_matched = total_matched.saturating_sub(hidden_scripts);
            out.push_str(&format!(
                "### Network Requests (showing {}/{} API/doc matched, {} total captured, {} static + {} script hidden)\n",
                shown.len(),
                api_matched,
                entries.len(),
                hidden_static,
                hidden_scripts
            ));
        } else {
            out.push_str(&format!(
                "### Network Requests (showing {}/{} matched, {} total captured, {} static hidden)\n",
                shown.len(),
                total_matched,
                entries.len(),
                hidden_static
            ));
        }
        if shown.is_empty() {
            out.push_str("(no matching requests; pass includeStatic=true or broaden filter)\n");
            if clear {
                let _ = self.cdp()?.clear_network_entries(&sid);
            }
            return Ok(out);
        }
        for e in shown {
            let status_str = match e.status {
                Some(code) => code.to_string(),
                None if e.failed => "ERR".to_string(),
                None => "...".to_string(),
            };
            let mime = if e.mime_type.is_empty() {
                "-"
            } else {
                e.mime_type.as_str()
            };
            let size_str = e
                .encoded_data_length
                .map(|n| format!(" ({}B)", n))
                .unwrap_or_default();
            let auth_tag = if e.request_had_auth { " [AUTH]" } else { "" };
            let wall_tag = e
                .login_wall_hint()
                .map(|h| format!(" [{}]", h))
                .unwrap_or_default();
            let err_tag = e
                .error_text
                .as_deref()
                .map(|m| format!(" [err: {}]", m))
                .unwrap_or_default();
            out.push_str(&format!(
                "- [{}] {} {} {} {} {}{}{}{}{}\n",
                e.handle(),
                e.method,
                status_str,
                e.resource_type,
                mime,
                e.url,
                size_str,
                auth_tag,
                wall_tag,
                err_tag
            ));
        }
        if hidden_scripts > 0 {
            out.push_str(
                "Tip: call browser_network(requestId=\"rN\") to inspect a JSON response's 2KB-budgeted structural shape (zero raw secret values); pass includeStatic=true or filter=\"script\" to inspect hidden JS bundles.",
            );
        } else {
            out.push_str("Tip: call browser_network(requestId=\"rN\") to inspect a JSON response's 2KB-budgeted structural shape (zero raw secret values).");
        }
        if clear {
            let _ = self.cdp()?.clear_network_entries(&sid);
        }
        Ok(truncate_chars(&out, DEFAULT_MAX_SNAPSHOT_CHARS))
    }
}
