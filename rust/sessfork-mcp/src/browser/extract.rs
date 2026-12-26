use super::BrowserManager;
use super::config::{DEFAULT_CDP_TIMEOUT, ISOLATED_WORLD_NAME, SPA_HYDRATION_SETTLE_TIMEOUT};
use super::navigate::{navigation_error, url_looks_like_auth_wall};
use super::params::{NavigationWaitUntil, ScoutCallOptions, ScoutExtractMode};
use crate::cdp::CdpPipeClient;
use crate::forms::{
    build_inspect_forms_expression, format_captcha_hint_line, format_inspect_forms_response,
    has_pending_script_only_captcha, site_memory_captcha_providers,
};
use crate::handoff::{sanitize_reason, sanitize_url_for_receipt};
use crate::markdown::{MarkdownPage, ReadStatus, build_markdown_extract_expression, build_site_markdown_expression, format_markdown_response, pending_markdown, truncate_chars};
use crate::primitives::decode_base64;
use crate::storage::normalize_origin;
use crate::table::{build_extract_table_expression, format_extract_table_response};
use crate::trace::{format_site_hint_line_for_url, load_site_memory, record_site_captcha, record_site_markdown_view, record_site_navigation};
use serde_json::{Value, json};
use std::thread;
use std::collections::HashMap;
use std::fs::{OpenOptions, self};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

// Read-only rechecks on the current document. No navigation, clicks or request replay.
// Some engines emit no mutation events, so back off to a bounded periodic check.
pub(super) fn settle_markdown(
    cdp: &CdpPipeClient,
    sid: &str,
    deadline: Instant,
    path: &str,
    mut evaluate: impl FnMut() -> Result<Value, String>,
) -> Result<Value, String> {
    let deadline = deadline.min(Instant::now() + SPA_HYDRATION_SETTLE_TIMEOUT);
    let nav_seq = cdp.current_nav_start_seq(sid);
    let mut result = evaluate()?;
    if !result.pointer(path).is_some_and(pending_markdown) {
        return Ok(result);
    }
    let mut delay = Duration::from_millis(35);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let seq = cdp.current_mutation_seq(sid);
        let started = Instant::now();
        if cdp.wait_for_mutation_advance(sid, seq, delay.min(remaining)) {
            // Coalesce rapid mutations instead of repeatedly rendering the entire DOM.
            thread::sleep(
                Duration::from_millis(20)
                    .saturating_sub(started.elapsed())
                    .min(remaining),
            );
        }
        if cdp.is_closed() || cdp.current_nav_start_seq(sid) != nav_seq {
            return Err(
                "Page changed while waiting for Markdown; read the current page again".into(),
            );
        }
        result = evaluate()?;
        if !result.pointer(path).is_some_and(pending_markdown) {
            break;
        }
        delay = (delay * 2).min(Duration::from_millis(180));
    }
    Ok(result)
}

// Only attribute an observed HTTP failure to the landed document. Failed assets
// or an unrelated iframe must not invalidate an otherwise usable article.
pub(super) fn markdown_http_error(
    cdp: &CdpPipeClient,
    sid: &str,
    since: u64,
    landed: &str,
) -> Option<(ReadStatus, String)> {
    let url = crate::network::redact_url(landed.split('#').next()?);
    let code = cdp
        .network_entries_since(sid, since)
        .into_iter()
        .rev()
        .find(|e| e.resource_type == "Document" && e.url.split('#').next() == Some(url.as_str()))?
        .status
        .filter(|code| *code >= 400)?;
    let status = ReadStatus::HttpError;
    Some((
        status,
        format!(
            "- Read Status: {}\n- HTTP Status: {code}\n\n### Markdown\n",
            status.label()
        ),
    ))
}

pub(super) fn validate_screenshot_filename(filename: Option<&str>) -> Result<String, String> {
    let Some(raw) = filename.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok("screenshot.png".to_string());
    };
    if raw.contains('/')
        || raw.contains('\\')
        || raw.contains("..")
        || raw.contains('\0')
        || raw.starts_with('.')
    {
        return Err(format!(
            "Invalid screenshot filename '{}': must be a plain non-hidden .png filename inside --output-dir",
            raw
        ));
    }
    if !raw.to_ascii_lowercase().ends_with(".png") || raw.len() <= 4 {
        return Err(format!(
            "Invalid screenshot filename '{}': must end with .png",
            raw
        ));
    }
    Ok(raw.to_string())
}

pub(super) fn write_private_screenshot_file(
    output_dir: &Path,
    filename: &str,
    bytes: &[u8],
) -> Result<PathBuf, String> {
    if fs::symlink_metadata(output_dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err("Refusing to write screenshot into symlinked --output-dir".to_string());
    }
    #[cfg(unix)]
    {
        if !output_dir.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(output_dir)
                .map_err(|e| format!("Failed to create output dir: {}", e))?;
        }
        fs::set_permissions(output_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Failed to enforce 0700 on output dir: {}", e))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(output_dir)
            .map_err(|e| format!("Failed to create output dir: {}", e))?;
    }

    let canon_dir =
        fs::canonicalize(output_dir).map_err(|e| format!("Failed to resolve output dir: {}", e))?;
    let out_path = canon_dir.join(filename);
    if fs::symlink_metadata(&out_path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(format!(
            "Refusing to overwrite symlinked screenshot target '{}'",
            out_path.display()
        ));
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&out_path).map_err(|e| {
        format!(
            "Failed to open screenshot target '{}': {}",
            out_path.display(),
            e
        )
    })?;
    #[cfg(unix)]
    {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                format!(
                    "Failed to enforce 0600 on screenshot '{}': {}",
                    out_path.display(),
                    e
                )
            })?;
    }
    file.write_all(bytes)
        .map_err(|e| format!("Failed to save screenshot '{}': {}", out_path.display(), e))?;
    Ok(out_path)
}

impl BrowserManager {
    pub fn tool_scout(&mut self, opts: &ScoutCallOptions) -> Result<String, String> {
        // Build extractor JS upfront BEFORE allocating any CDP context/targets.
        let forms_expr = build_inspect_forms_expression(None)?;
        let md_expr = build_markdown_extract_expression(None, true)?;

        self.ensure_started()?;
        let _ = self.maybe_auto_reload_default_state();
        let ctx_name = opts
            .isolated_context
            .as_deref()
            .unwrap_or("default")
            .to_string();
        let (ctx_id, created_new_ctx) = self.ensure_context_with_profile(&ctx_name, None)?;
        let per_url_init_scripts: Vec<Option<String>> = self
            .core.contexts
            .get(&ctx_name)
            .map(|c| {
                opts.urls
                    .iter()
                    .map(|u| {
                        let norm = normalize_origin(u);
                        c.origin_index
                            .by_origin
                            .get(&norm)
                            .map(|p| p.init_source.clone())
                    })
                    .collect()
            })
            .unwrap_or_else(|| vec![None; opts.urls.len()]);
        let ctx_env = self.core.contexts.get(&ctx_name).map(|c| c.env.clone());

        struct ScoutCleanupGuard<'a> {
            cdp: &'a CdpPipeClient,
            targets: Vec<(String, String)>,
            dispose_ctx_id: Option<String>,
        }
        impl Drop for ScoutCleanupGuard<'_> {
            fn drop(&mut self) {
                if !self.targets.is_empty() {
                    let close_calls: Vec<(&str, Value, Option<&str>)> = self
                        .targets
                        .iter()
                        .map(|(tid, _)| ("Target.closeTarget", json!({ "targetId": tid }), None))
                        .collect();
                    let _ = self
                        .cdp
                        .call_pipelined(&close_calls, Duration::from_secs(3));
                    for (_tid, sid) in &self.targets {
                        if !sid.is_empty() {
                            self.cdp.clear_session_state(sid);
                        }
                    }
                }
                if let Some(cid) = self.dispose_ctx_id.as_deref().filter(|s| !s.is_empty()) {
                    let _ = self.cdp.call(
                        "Target.disposeBrowserContext",
                        json!({ "browserContextId": cid }),
                        None,
                        Duration::from_secs(5),
                    );
                }
            }
        }

        let dispose_ephemeral_ctx = created_new_ctx && ctx_name != "default";
        let emu_calls = if let Some(ref env) = ctx_env {
            self.build_context_emulation_calls(env)
        } else {
            Vec::new()
        };
        let mut raw_targets: Vec<(String, String)> = Vec::with_capacity(opts.urls.len());
        let setup_res: Result<(), String> = (|| {
            // 1. Pipeline all Target.createTarget calls in 1 RTT batch.
            let create_batch: Vec<(&str, Value, Option<&str>)> = opts
                .urls
                .iter()
                .map(|_| {
                    let params = if ctx_id.is_empty() {
                        json!({ "url": "about:blank" })
                    } else {
                        json!({ "url": "about:blank", "browserContextId": &ctx_id })
                    };
                    ("Target.createTarget", params, None)
                })
                .collect();
            let create_results = self
                .cdp()?
                .call_pipelined(&create_batch, DEFAULT_CDP_TIMEOUT)?;
            let mut created_tids = Vec::with_capacity(create_results.len());
            let mut first_create_err: Option<String> = None;
            for res in create_results {
                match res {
                    Ok(v) => {
                        if let Some(tid) = v.get("targetId").and_then(|t| t.as_str()) {
                            created_tids.push(tid.to_string());
                        } else if first_create_err.is_none() {
                            first_create_err =
                                Some("CDP Target.createTarget returned no targetId".to_string());
                        }
                    }
                    Err(e) if first_create_err.is_none() => first_create_err = Some(e),
                    Err(_) => {}
                }
            }
            if let Some(err) = first_create_err {
                for tid in created_tids {
                    raw_targets.push((tid, String::new()));
                }
                return Err(err);
            }

            // 2. Pipeline all Target.attachToTarget calls in 1 RTT batch.
            let attach_batch: Vec<(&str, Value, Option<&str>)> = created_tids
                .iter()
                .map(|tid| {
                    (
                        "Target.attachToTarget",
                        json!({ "targetId": tid, "flatten": true }),
                        None,
                    )
                })
                .collect();
            let attach_results = match self
                .cdp()?
                .call_pipelined(&attach_batch, DEFAULT_CDP_TIMEOUT)
            {
                Ok(r) => r,
                Err(e) => {
                    for tid in created_tids {
                        raw_targets.push((tid, String::new()));
                    }
                    return Err(e);
                }
            };
            let mut first_attach_err: Option<String> = None;
            for (tid, res) in created_tids.into_iter().zip(attach_results) {
                match res {
                    Ok(v) => {
                        if let Some(sid) = v.get("sessionId").and_then(|s| s.as_str()) {
                            raw_targets.push((tid, sid.to_string()));
                        } else {
                            raw_targets.push((tid, String::new()));
                            if first_attach_err.is_none() {
                                first_attach_err = Some(
                                    "CDP Target.attachToTarget returned no sessionId".to_string(),
                                );
                            }
                        }
                    }
                    Err(e) => {
                        raw_targets.push((tid, String::new()));
                        if first_attach_err.is_none() {
                            first_attach_err = Some(e);
                        }
                    }
                }
            }
            if let Some(err) = first_attach_err {
                return Err(err);
            }

            // 3. Pipeline Page.enable, download deny, emulation & initScript across all scout tabs in 1 RTT batch.
            let mut cfg_batch: Vec<(&str, Value, Option<&str>)> =
                Vec::with_capacity(raw_targets.len() * (3 + emu_calls.len()));
            for ((_tid, sid), init_opt) in raw_targets.iter().zip(per_url_init_scripts.iter()) {
                let s = Some(sid.as_str());
                cfg_batch.push(("Page.enable", json!({}), s));
                if opts.extract == ScoutExtractMode::Markdown {
                    cfg_batch.push(("Network.enable", json!({}), s));
                }
                cfg_batch.push(("Page.setDownloadBehavior", json!({ "behavior": "deny" }), s));
                for (em_method, em_params) in &emu_calls {
                    cfg_batch.push((*em_method, em_params.clone(), s));
                }
                if let Some(ref src) = init_opt {
                    cfg_batch.push((
                        "Page.addScriptToEvaluateOnNewDocument",
                        json!({ "source": src, "worldName": ISOLATED_WORLD_NAME }),
                        s,
                    ));
                }
            }
            let _ = self
                .cdp()?
                .call_pipelined(&cfg_batch, Duration::from_secs(5))?;
            Ok(())
        })();

        if let Err(setup_err) = setup_res {
            if let Ok(c) = self.cdp() {
                let _guard = ScoutCleanupGuard {
                    cdp: c,
                    targets: raw_targets,
                    dispose_ctx_id: if dispose_ephemeral_ctx {
                        Some(ctx_id.clone())
                    } else {
                        None
                    },
                };
            }
            if dispose_ephemeral_ctx {
                self.core.contexts.remove(&ctx_name);
            }
            return Err(setup_err);
        }

        let active_extract_js = match opts.extract {
            ScoutExtractMode::Forms | ScoutExtractMode::Summary => forms_expr.as_str(),
            ScoutExtractMode::Markdown => md_expr.as_str(),
        };
        let combined_scout_expr = format!(
            "(() => {{ const __t = String(document.title || ''); const __rs = String(document.readyState || ''); const __bl = (document.body && document.body.innerText) ? document.body.innerText.trim().length : 0; let __ex = null, __err = null; try {{ __ex = ({}); }} catch (e) {{ __err = String(e && e.message ? e.message : e); }} return {{ title: __t, readyState: __rs, bodyLen: __bl, extract: __ex, error: __err }}; }})()",
            active_extract_js
        );

        let start = Instant::now();
        let timeout = Duration::from_millis(opts.timeout_ms);
        let wait_until = opts.wait_until;
        let extract_mode = opts.extract;
        let max_chars = opts.max_chars_per_url;
        let sessfork_root_for_scout = self.trace.recorder.sessfork_root().to_path_buf();
        let (_, scout_ephemeral, _) = self.current_context_trace_meta();

        struct ScoutSiteObservation {
            landed_url: String,
            dom_fallback: bool,
            auth_wall: bool,
            captchas: Vec<String>,
        }

        let results: Vec<(String, Option<ScoutSiteObservation>)> = {
            let cdp_ref = self.cdp()?;
            let guard = ScoutCleanupGuard {
                cdp: cdp_ref,
                targets: raw_targets,
                dispose_ctx_id: if dispose_ephemeral_ctx {
                    Some(ctx_id.clone())
                } else {
                    None
                },
            };
            thread::scope(|s| {
                let mut handles = Vec::with_capacity(opts.urls.len());
                for (idx, ((_tid, sid), url)) in
                    guard.targets.iter().zip(opts.urls.iter()).enumerate()
                {
                    let combined_js = combined_scout_expr.as_str();
                    let root_ref = sessfork_root_for_scout.as_path();
                    handles.push(s.spawn(move || {
                        let clean_line = |raw: &str| sanitize_reason(Some(raw)).unwrap_or_default();
                        let item_start = Instant::now();
                        let item_deadline = item_start + timeout;
                        cdp_ref.clear_cached_top_frame(sid);
                        let prev_load = cdp_ref.current_load_seq(sid);
                        let prev_dom = cdp_ref.current_dom_seq(sid);
                        let nav_call = cdp_ref.call(
                            "Page.navigate",
                            json!({ "url": url }),
                            Some(sid),
                            timeout,
                        );
                        let mut nav_err: Option<String> = None;
                        let mut dom_fallback = wait_until == NavigationWaitUntil::DomContentLoaded;
                        match nav_call {
                            Ok(v) => {
                                if let Some(et) = v.get("errorText").and_then(|x| x.as_str()) {
                                    if !et.is_empty() {
                                        nav_err = Some(et.to_string());
                                    }
                                }
                            }
                            Err(e) => {
                                let partial_ok = wait_until
                                    == NavigationWaitUntil::DomContentLoaded
                                    && e.contains("timed out")
                                    && cdp_ref.current_dom_seq(sid) > prev_dom
                                    && Self::query_frame_tree_on_cdp(
                                        cdp_ref,
                                        sid,
                                        Duration::from_secs(3),
                                    )
                                    .is_ok_and(|(top, _)| {
                                        top.url.starts_with("http://")
                                            || top.url.starts_with("https://")
                                    });
                                if partial_ok {
                                    dom_fallback = true;
                                } else {
                                    nav_err = Some(e);
                                }
                            }
                        }
                        if let Some(err_msg) = nav_err {
                            return (
                                format!(
                                    "#### [{}] {} ({}ms) — FAILED\n- Error: {}\n",
                                    idx + 1,
                                    sanitize_url_for_receipt(url),
                                    item_start.elapsed().as_millis(),
                                    clean_line(&navigation_error(&err_msg))
                                ),
                                None,
                            );
                        }
                        let rem = timeout.saturating_sub(item_start.elapsed());
                        let event_seen = match wait_until {
                            NavigationWaitUntil::DomContentLoaded => {
                                cdp_ref.wait_for_dom_advance(sid, prev_dom, rem)
                            }
                            NavigationWaitUntil::Load => {
                                let loaded = cdp_ref.wait_for_load_advance(sid, prev_load, rem);
                                dom_fallback = !loaded && cdp_ref.current_dom_seq(sid) > prev_dom;
                                loaded || dom_fallback
                            }
                        };

                        // Authoritative browser URL via Page.frameNavigated event cache or Page.getFrameTree.
                        let (top_frame_id, raw_landed_url) =
                            if let Some(cached) = cdp_ref.cached_top_frame(sid) {
                                cached
                            } else {
                                let ft_budget = item_deadline
                                    .saturating_duration_since(Instant::now())
                                    .clamp(Duration::from_secs(1), Duration::from_secs(4));
                                match Self::query_frame_tree_on_cdp(
                                    cdp_ref,
                                    sid,
                                    ft_budget,
                                ) {
                                    Ok((top, _)) => (top.frame_id, top.url),
                                    Err(e) => {
                                        return (
                                            format!(
                                                "#### [{}] {} ({}ms) — FAILED\n- Error: {}\n",
                                                idx + 1,
                                                sanitize_url_for_receipt(url),
                                                item_start.elapsed().as_millis(),
                                                clean_line(&e)
                                            ),
                                            None,
                                        );
                                    }
                                }
                            };
                        let safe_landed = sanitize_url_for_receipt(&raw_landed_url);
                        if extract_mode == ScoutExtractMode::Markdown {
                            // Each scout session is freshly created for a single document.
                            if let Some((_, section)) = markdown_http_error(cdp_ref, sid, 0, &raw_landed_url) {
                                return (format!(
                                    "#### [{}] {} ({}ms) — FAILED\n{}",
                                    idx + 1, safe_landed, item_start.elapsed().as_millis(), section
                                ), None);
                            }
                        }

                        // Markdown shares the single-page readiness check. Keep the
                        // original one-shot shell retry for form and summary mode.
                        let evaluate = || {
                            let eval_budget = item_deadline
                                .saturating_duration_since(Instant::now())
                                .clamp(Duration::from_secs(1), Duration::from_secs(5));
                            Self::eval_in_isolated_world_on_cdp(
                                cdp_ref,
                                sid,
                                &top_frame_id,
                                combined_js,
                                eval_budget,
                            )
                        };
                        let eval_res = if extract_mode == ScoutExtractMode::Markdown {
                            settle_markdown(cdp_ref, sid, item_start + timeout, "/result/value/extract", evaluate)
                        } else {
                            let seq_before = cdp_ref.current_mutation_seq(sid);
                            let initial = evaluate();
                            if let Ok(ref ev) = initial {
                                let loading = matches!(
                                    ev.pointer("/result/value/readyState").and_then(Value::as_str),
                                    Some("loading" | "interactive")
                                );
                                let empty_body = ev.pointer("/result/value/bodyLen") == Some(&json!(0));
                                let pending_captcha = ev
                                    .pointer("/result/value/extract")
                                    .is_some_and(has_pending_script_only_captcha);
                                if loading && (empty_body || pending_captcha) {
                                    let max_wait = if empty_body {
                                        Duration::from_millis(120)
                                    } else {
                                        Duration::from_millis(200)
                                    };
                                    let cap = timeout.saturating_sub(item_start.elapsed()).min(max_wait);
                                    if !cap.is_zero() {
                                        let advanced = cdp_ref.wait_for_mutation_advance(sid, seq_before, cap);
                                        if advanced || empty_body {
                                            evaluate()
                                        } else {
                                            initial
                                        }
                                    } else {
                                        initial
                                    }
                                } else {
                                    initial
                                }
                            } else {
                                initial
                            }
                        };

                        let raw_title = eval_res
                            .as_ref()
                            .ok()
                            .and_then(|ev| {
                                ev.pointer("/result/value/title")
                                    .and_then(|v| v.as_str())
                                    .map(ToString::to_string)
                            })
                            .unwrap_or_default();
                        let safe_title = clean_line(&raw_title);

                        let auth_wall = !url_looks_like_auth_wall(url)
                            && url_looks_like_auth_wall(&raw_landed_url);
                        let mut sec = format!(
                            "#### [{}] {} ({}ms)\n- Landed URL: {}\n- Title: {}\n",
                            idx + 1,
                            sanitize_url_for_receipt(url),
                            item_start.elapsed().as_millis(),
                            safe_landed,
                            safe_title
                        );
                        if auth_wall {
                            sec.push_str("- Auth Hint: redirected to login/auth page\n");
                        }
                        if !scout_ephemeral {
                            if let Ok(Some(mem)) = load_site_memory(root_ref, &raw_landed_url) {
                                if let Some(hint) =
                                    format_site_hint_line_for_url(&mem, Some(&raw_landed_url))
                                {
                                    sec.push_str(&hint);
                                    sec.push('\n');
                                }
                            }
                        }

                        let mut observed_captchas: Vec<String> = Vec::new();
                        let mut learn = extract_mode != ScoutExtractMode::Markdown;
                        match eval_res {
                            Ok(ev) => {
                                if let Some(js_err) = ev
                                    .pointer("/result/value/error")
                                    .and_then(|v| v.as_str())
                                    .filter(|s| !s.is_empty())
                                {
                                    sec.push_str(&format!(
                                        "- Extract Hint: WARN ({})\n",
                                        clean_line(js_err)
                                    ));
                                } else if let Some(val) =
                                    ev.pointer("/result/value/extract").filter(|v| !v.is_null())
                                {
                                    observed_captchas = site_memory_captcha_providers(val);
                                    match extract_mode {
                                        ScoutExtractMode::Forms => {
                                            let mut dummy_refs = HashMap::new();
                                            if let Ok(formatted) = format_inspect_forms_response(
                                                &safe_landed,
                                                val,
                                                &mut dummy_refs,
                                            ) {
                                                let body = formatted
                                                    .lines()
                                                    .skip(1)
                                                    .collect::<Vec<_>>()
                                                    .join("\n");
                                                sec.push_str(&truncate_chars(&body, max_chars));
                                                if !sec.ends_with('\n') {
                                                    sec.push('\n');
                                                }
                                            }
                                        }
                                        ScoutExtractMode::Summary => {
                                            let groups = val
                                                .get("groups")
                                                .and_then(|v| v.as_array())
                                                .map(Vec::as_slice)
                                                .unwrap_or(&[]);
                                            let total_fields: usize = groups
                                                .iter()
                                                .map(|g| {
                                                    g.get("fields")
                                                        .and_then(|f| f.as_array())
                                                        .map_or(0, Vec::len)
                                                })
                                                .sum();
                                            let emails: Vec<&str> = val
                                                .get("directEmails")
                                                .and_then(|v| v.as_array())
                                                .map(|a| {
                                                    a.iter().filter_map(|x| x.as_str()).collect()
                                                })
                                                .unwrap_or_default();
                                            sec.push_str(&format!(
                                                "- Forms Summary: {} group(s), {} control(s)\n",
                                                groups.len(),
                                                total_fields
                                            ));
                                            if !emails.is_empty() {
                                                sec.push_str(&format!(
                                                    "- Direct Emails: {}\n",
                                                    emails.join(", ")
                                                ));
                                            }
                                            if let Some(hint_line) = format_captcha_hint_line(val) {
                                                sec.push_str(&hint_line);
                                            }
                                        }
                                        ScoutExtractMode::Markdown => {
                                            match format_markdown_response(None, val, max_chars, event_seen, None) {
                                                Ok((status, section)) => {
                                                    learn = status.usable();
                                                    sec.push_str(&section);
                                                }
                                                Err(err) => sec.push_str(&format!("- Read Status: ERROR\n- Extract Hint: WARN ({})\n", clean_line(&err))),
                                            }
                                        }
                                    }
                                }
                            }
                            Err(e) => sec
                                .push_str(&format!("- Extract Hint: WARN ({})\n", clean_line(&e))),
                        }
                        (
                            sec,
                            (learn || auth_wall).then_some(ScoutSiteObservation {
                                landed_url: raw_landed_url,
                                dom_fallback: dom_fallback && learn,
                                auth_wall,
                                captchas: observed_captchas,
                            }),
                        )
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| ("#### Worker panicked\n".to_string(), None))
                    })
                    .collect()
            })
        };

        if dispose_ephemeral_ctx {
            self.core.contexts.remove(&ctx_name);
        }

        let mut sections = Vec::with_capacity(results.len());
        for (sec, obs_opt) in results {
            sections.push(sec);
            if !scout_ephemeral {
                if let Some(obs) = obs_opt {
                    record_site_navigation(
                        self.trace.recorder.sessfork_root(),
                        &obs.landed_url,
                        scout_ephemeral,
                        None,
                        obs.dom_fallback,
                        obs.auth_wall,
                    );
                    if !obs.captchas.is_empty() {
                        record_site_captcha(
                            self.trace.recorder.sessfork_root(),
                            &obs.landed_url,
                            scout_ephemeral,
                            &obs.captchas,
                        );
                    }
                }
            }
        }

        let mut out = format!(
            "### Scout Results ({} URL(s), parallel elapsed {}ms)\n\n",
            opts.urls.len(),
            start.elapsed().as_millis()
        );
        for sec in sections {
            out.push_str(&sec);
            if !out.ends_with("\n\n") {
                out.push('\n');
            }
        }
        Ok(out)
    }

    pub fn tool_take_screenshot(&mut self, filename: Option<&str>) -> Result<String, String> {
        self.ensure_started()?;
        if !self.core.cfg.enable_layout
            && self.core.cfg.cdp_url.is_none()
            && !self.default_profile_uses_launcher()
        {
            return Err(
                "Screenshots require layout rendering. Restart sessfork-mcp with --layout (or attach to Chromium via --cdp-url)."
                    .to_string(),
            );
        }
        let safe_name = validate_screenshot_filename(filename)?;
        let sid = self.current_session_id()?;
        let res = self.cdp()?.call(
            "Page.captureScreenshot",
            json!({ "format": "png" }),
            Some(&sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        let b64 = res
            .get("data")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Page.captureScreenshot returned no image data".to_string())?;
        let bytes = decode_base64(b64)?;

        let out_path = write_private_screenshot_file(&self.core.cfg.output_dir, &safe_name, &bytes)?;
        Ok(format!(
            "Saved screenshot ({} bytes) -> {}",
            bytes.len(),
            out_path.display()
        ))
    }

    pub fn tool_extract_markdown(
        &mut self,
        selector: Option<&str>,
        max_chars: usize,
        main_only_opt: Option<bool>,
        cursor: Option<&str>,
    ) -> Result<String, String> {
        self.ensure_started()?;
        let mut text = self
            .read_markdown(selector, max_chars, main_only_opt, None, true, cursor)
            .map(|(_, text)| text)?;
        if selector.is_none() && cursor.is_none() {
            if let Some(lh) = self.detect_zero_layout_virtual_list_hint(true) {
                Self::insert_header_lines(&mut text, &lh);
            }
        }
        Ok(text)
    }

    pub(super) fn read_markdown(
        &mut self,
        selector: Option<&str>,
        max_chars: usize,
        main_only_opt: Option<bool>,
        navigation: Option<(Instant, u64)>,
        condition_met: bool,
        cursor: Option<&str>,
    ) -> Result<(ReadStatus, String), String> {
        let sid = self.current_session_id()?;
        let (top_frame, _) = self.query_frame_tree(&sid)?;
        let since = navigation.map_or(0, |(_, seq)| seq);
        if let Some((status, mut section)) =
            markdown_http_error(self.cdp()?, &sid, since, &top_frame.url)
        {
            if navigation.is_none() {
                section.insert_str(
                    0,
                    &format!(
                        "### Page\n- Page URL: {}\n",
                        sanitize_url_for_receipt(&top_frame.url)
                    ),
                );
            }
            return Ok((status, section));
        }
        let (_, ctx_ephemeral, _) = self.current_context_trace_meta();
        let mut scope = Some(main_only_opt.unwrap_or(true));
        if main_only_opt.is_none()
            && selector.is_none()
            && !ctx_ephemeral
            && (top_frame.url.starts_with("http://") || top_frame.url.starts_with("https://"))
            && load_site_memory(self.trace.recorder.sessfork_root(), &top_frame.url)
                .ok()
                .flatten()
                .is_some_and(|m| !m.habits.prefer_main_only && m.habits.main_only_fallbacks > 0)
        {
            scope = None; // Honor a learned body preference only when no main region exists.
        }
        let expr = build_site_markdown_expression(selector, scope)?;
        let now = Instant::now();
        let deadline = if selector.is_none() && condition_met && top_frame.url.starts_with("http") {
            navigation.map_or(now + SPA_HYDRATION_SETTLE_TIMEOUT, |(deadline, _)| deadline)
        } else {
            now
        };
        let ev = settle_markdown(self.cdp()?, &sid, deadline, "/result/value", || {
            self.eval_in_isolated_world(&sid, &top_frame.frame_id, &expr)
        })?;
        if let Some(exc) = ev.get("exceptionDetails") {
            return Err(format!("Markdown extraction JavaScript exception: {}", exc));
        }
        let val = ev
            .pointer("/result/value")
            .ok_or_else(|| "Markdown extractor returned no object payload".to_string())?;
        let fell_back = val
            .get("fellBackToBody")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let response = format_markdown_response(
            navigation.is_none().then_some(top_frame.url.as_str()),
            val,
            max_chars,
            condition_met,
            Some(MarkdownPage {
                session: &sid,
                url: &top_frame.url,
                navigation: self.cdp()?.current_nav_start_seq(&sid),
                cursor,
            }),
        )?;
        if selector.is_none()
            && cursor.is_none()
            && main_only_opt != Some(false)
            && response.0.usable()
            && val["navigationFallback"] != true
        {
            record_site_markdown_view(
                self.trace.recorder.sessfork_root(),
                &top_frame.url,
                ctx_ephemeral,
                val["usedMainOnly"] == true,
                fell_back,
            );
        }
        Ok(response)
    }

    pub fn tool_extract_table(
        &mut self,
        selector: Option<&str>,
        table_index: usize,
        filter_text: Option<&str>,
        max_rows: usize,
        max_chars: usize,
    ) -> Result<String, String> {
        self.ensure_started()?;
        let (url, _, _) = self.sync_current_page_meta()?;
        let sid = self.current_session_id()?;
        let expr = build_extract_table_expression(
            selector,
            table_index,
            filter_text,
            max_rows.clamp(1, 200),
        )?;
        let ev = self.cdp()?.call(
            "Runtime.evaluate",
            json!({ "expression": expr, "returnByValue": true }),
            Some(&sid),
            DEFAULT_CDP_TIMEOUT,
        )?;
        if let Some(exc) = ev.get("exceptionDetails") {
            return Err(format!("Table extractor JavaScript exception: {}", exc));
        }
        let val = ev
            .pointer("/result/value")
            .ok_or_else(|| "Table extractor returned no object payload".to_string())?;
        if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
            format_extract_table_response(&url, val, max_chars, &mut tab.ax.selector_ref_map)
        } else {
            let mut tmp = HashMap::new();
            format_extract_table_response(&url, val, max_chars, &mut tmp)
        }
    }
}
