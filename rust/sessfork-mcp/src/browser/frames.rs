use super::BrowserManager;
use super::config::{DEFAULT_CDP_TIMEOUT, ISOLATED_WORLD_NAME};
use crate::cdp::CdpPipeClient;
use crate::guard::{GUARD_EVAL_ISOLATED_WORLD_NAME, guard_eval_isolated_init_js};
use crate::storage::normalize_origin;
use crate::webmcp::FrameOriginInfo;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::Duration;

/// Strip query strings, fragments, and embedded URL userinfo before returning
/// frame URLs to callers (defense-in-depth against OAuth/session query token leakage).
/// frame URLs to the model (prevents leaking OAuth codes/tokens/state).
pub fn sanitize_frame_url_for_display(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed == "about:blank" {
        return "about:blank".to_string();
    }
    let scheme_prefix = if trimmed.starts_with("https://") {
        "https://"
    } else if trimmed.starts_with("http://") {
        "http://"
    } else {
        let scheme = trimmed.split_once(':').map(|(s, _)| s).unwrap_or("unknown");
        return format!("{}:[redacted]", scheme);
    };

    let rest = &trimmed[scheme_prefix.len()..];
    let without_frag = rest.split_once('#').map(|(a, _)| a).unwrap_or(rest);
    let without_query = without_frag
        .split_once('?')
        .map(|(a, _)| a)
        .unwrap_or(without_frag);
    let (authority, path) = match without_query.find('/') {
        Some(idx) => (&without_query[..idx], &without_query[idx..]),
        None => (without_query, ""),
    };
    let clean_authority = match authority.rsplit_once('@') {
        Some((_, host_port)) => host_port,
        None => authority,
    };
    format!("{}{}{}", scheme_prefix, clean_authority, path)
}

/// Validate `expectedOrigin` before launching/querying the browser (fail-closed).
pub fn validate_expected_origin(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return Err(
            "Parameter 'expectedOrigin' must be an exact http:// or https:// origin".to_string(),
        );
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or("");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(
            "Parameter 'expectedOrigin' must be a plain origin without userinfo".to_string(),
        );
    }
    let normalized = normalize_origin(trimmed);
    if normalized.is_empty() {
        return Err(
            "Parameter 'expectedOrigin' must be an exact http:// or https:// origin".to_string(),
        );
    }
    Ok(normalized)
}

pub(crate) fn build_guarded_frame_eval_expression(
    expr: &str,
    expected_origin: &str,
) -> Result<String, String> {
    let norm = validate_expected_origin(expected_origin)?;
    let expected_json = serde_json::to_string(&norm)
        .map_err(|e| format!("Failed to encode expectedOrigin: {e}"))?;
    Ok(format!(
        "(() => {{ if (typeof window !== 'undefined' && window.origin === 'null') {{ throw new Error('Blocked opaque sandboxed frame origin'); }} const __exp = {expected}; if (typeof location !== 'undefined' && location.origin && location.origin.toLowerCase() !== __exp) {{ throw new Error('Blocked frame evaluation: frame origin changed before execution'); }} return {inner}; }})()",
        expected = expected_json,
        inner = expr,
    ))
}

/// Authorize `browser_evaluate` against a specific `frameId` using browser-authoritative
/// `Page.getFrameTree` metadata. Same-origin frames are allowed by default; cross-origin
/// frames fail closed unless both `allowCrossOrigin=true` and an exact `expectedOrigin`
/// match are provided. Opaque (`null`) and non-http(s) frames are always rejected.
pub fn authorize_frame_evaluate<'a>(
    frame_id: &str,
    top_frame: &FrameOriginInfo,
    frame_map: &'a HashMap<String, FrameOriginInfo>,
    allow_cross_origin: bool,
    expected_origin: Option<&str>,
) -> Result<&'a FrameOriginInfo, String> {
    let fid = frame_id.trim();
    if fid.is_empty() {
        return Err("Parameter 'frameId' must be non-empty when specified".to_string());
    }
    let target = frame_map.get(fid).ok_or_else(|| {
        format!(
            "Frame '{}' not found in current page (call browser_frames first)",
            fid
        )
    })?;
    let is_http_url = target.url.starts_with("http://") || target.url.starts_with("https://");
    if !is_http_url || target.origin.is_empty() || target.origin == "null" {
        return Err(format!(
            "Blocked frame evaluation for '{}': non-http(s) or opaque sandboxed frame origin is not permitted",
            fid
        ));
    }

    let same_origin =
        target.is_top || crate::webmcp::is_same_origin_frame(Some(target), &top_frame.origin);
    if same_origin {
        if let Some(exp_raw) = expected_origin.map(str::trim).filter(|s| !s.is_empty()) {
            let exp = validate_expected_origin(exp_raw)?;
            let target_norm = normalize_origin(&target.origin);
            if exp != target_norm {
                return Err(format!(
                    "Blocked frame evaluation for '{}': expectedOrigin '{}' does not match frame origin '{}'",
                    fid, exp, target_norm
                ));
            }
        }
        return Ok(target);
    }

    if !allow_cross_origin {
        return Err(format!(
            "Blocked cross-origin frame evaluation for '{}' (frame origin '{}' != top origin '{}'). Pass allowCrossOrigin=true AND expectedOrigin='{}' explicitly if intended.",
            fid, target.origin, top_frame.origin, target.origin
        ));
    }
    let exp_raw = expected_origin
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "Cross-origin frame evaluation requires explicit 'expectedOrigin' matching the target frame origin".to_string()
        })?;
    let exp = validate_expected_origin(exp_raw)?;
    let target_norm = normalize_origin(&target.origin);
    if exp != target_norm {
        return Err(format!(
            "Blocked cross-origin frame evaluation for '{}': expectedOrigin '{}' does not match browser-authoritative origin '{}'",
            fid, exp, target_norm
        ));
    }
    Ok(target)
}

pub(super) fn origin_from_url(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        normalize_origin(trimmed)
    } else {
        String::new()
    }
}

pub(super) const MAX_SAME_ORIGIN_IFRAMES: usize = 16;
pub(super) const MAX_IFRAME_DEPTH: usize = 4;

#[derive(Debug, Clone)]
pub(super) struct FrameTreeEntry {
    pub(super) info: FrameOriginInfo,
    pub(super) children: Vec<FrameTreeEntry>,
}

pub(super) fn parse_frame_origin_info(frame: &Value, is_top: bool) -> Option<FrameOriginInfo> {
    let fid = frame.get("id")?.as_str()?.trim().to_string();
    if fid.is_empty() {
        return None;
    }
    let url = frame
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let raw_origin = frame
        .get("securityOrigin")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let origin = if raw_origin == "null" || raw_origin == "://" {
        // Explicit opaque securityOrigin (e.g. sandboxed iframe without allow-same-origin)
        // must stay opaque and NEVER inherit the URL's origin.
        "null".to_string()
    } else if !raw_origin.is_empty() {
        normalize_origin(raw_origin)
    } else {
        origin_from_url(&url)
    };
    Some(FrameOriginInfo {
        frame_id: fid,
        url,
        origin,
        is_top,
    })
}

pub(super) fn collect_frame_tree_node(
    node: &Value,
    is_top: bool,
    out: &mut HashMap<String, FrameOriginInfo>,
) -> Option<FrameOriginInfo> {
    let frame = node.get("frame")?;
    let info = parse_frame_origin_info(frame, is_top)?;
    out.insert(info.frame_id.clone(), info.clone());
    if let Some(children) = node.get("childFrames").and_then(|v| v.as_array()) {
        for child in children {
            let _ = collect_frame_tree_node(child, false, out);
        }
    }
    Some(info)
}

pub(super) fn collect_frame_tree_hierarchy(node: &Value, is_top: bool) -> Option<FrameTreeEntry> {
    let frame = node.get("frame")?;
    let info = parse_frame_origin_info(frame, is_top)?;
    let mut children = Vec::new();
    if let Some(raw_children) = node.get("childFrames").and_then(|v| v.as_array()) {
        for child in raw_children {
            if let Some(entry) = collect_frame_tree_hierarchy(child, false) {
                children.push(entry);
            }
        }
    }
    Some(FrameTreeEntry { info, children })
}

/// Fail-closed check deciding whether a child iframe is eligible for automatic same-origin
/// accessibility traversal (preserving `allowCrossOrigin` strict isolation for cross-origin
/// and opaque/non-http(s) frames).
pub(super) fn is_same_origin_http_iframe(top: &FrameOriginInfo, child: &FrameOriginInfo) -> bool {
    let top_http = top.url.starts_with("http://") || top.url.starts_with("https://");
    let child_http = child.url.starts_with("http://") || child.url.starts_with("https://");
    if !top_http || !child_http {
        return false;
    }
    if top.origin.is_empty() || top.origin == "null" {
        return false;
    }
    if child.origin.is_empty() || child.origin == "null" {
        return false;
    }
    crate::webmcp::is_same_origin_frame(Some(child), &top.origin)
}

/// Defense-in-depth HTML `sandbox` attribute check on an `<iframe>` owner from `DOM.describeNode`.
/// Per HTML Standard, any `sandbox` attribute without `allow-same-origin` forces an opaque origin.
pub(super) fn iframe_describe_is_sandboxed_opaque(desc: &Value) -> bool {
    let Some(attrs) = desc.pointer("/node/attributes").and_then(Value::as_array) else {
        return false;
    };
    for pair in attrs.as_chunks::<2>().0 {
        let name = pair[0].as_str().unwrap_or("");
        if name.eq_ignore_ascii_case("sandbox") {
            let val = pair[1].as_str().unwrap_or("");
            let allows_same_origin = val
                .split_ascii_whitespace()
                .any(|tok| tok.eq_ignore_ascii_case("allow-same-origin"));
            return !allows_same_origin;
        }
    }
    false
}

impl BrowserManager {
    pub(super) fn query_frame_tree_on_cdp(
        cdp: &CdpPipeClient,
        sid: &str,
        timeout: Duration,
    ) -> Result<(FrameOriginInfo, HashMap<String, FrameOriginInfo>), String> {
        let resp = cdp.call("Page.getFrameTree", json!({}), Some(sid), timeout)?;
        let mut map = HashMap::new();
        let top = resp
            .get("frameTree")
            .and_then(|ft| collect_frame_tree_node(ft, true, &mut map))
            .ok_or_else(|| "CDP Page.getFrameTree returned no top frame".to_string())?;
        cdp.cache_top_frame(sid, &top.frame_id, &top.url);
        Ok((top, map))
    }

    pub(super) fn is_missing_context_before_exec_error(err: &str) -> bool {
        let low = err.to_ascii_lowercase();
        low.contains("cannot find context")
            || low.contains("frame with the given id")
            || low.contains("no frame for given id")
    }

    pub(super) fn is_destroyed_during_exec_error(err: &str) -> bool {
        let low = err.to_ascii_lowercase();
        low.contains("execution context was destroyed")
            || low.contains("inspected target navigated")
            || (low.contains("execution context") && !low.contains("cannot find context"))
    }

    pub(super) fn eval_in_isolated_world_named_on_cdp(
        cdp: &CdpPipeClient,
        sid: &str,
        frame_id: &str,
        world_name: &str,
        expression: &str,
        await_promise: bool,
        timeout: Duration,
    ) -> Result<Value, String> {
        if frame_id.is_empty() {
            return Err("Missing frameId for isolated world execution".to_string());
        }
        let build_eval_params = |cid: i64| -> Value {
            if await_promise {
                json!({
                    "expression": expression,
                    "contextId": cid,
                    "awaitPromise": true,
                    "returnByValue": true,
                })
            } else {
                json!({
                    "expression": expression,
                    "contextId": cid,
                    "returnByValue": true,
                })
            }
        };

        if let Some(cached_ctx_id) = cdp.get_isolated_world(sid, frame_id, world_name) {
            match cdp.call(
                "Runtime.evaluate",
                build_eval_params(cached_ctx_id),
                Some(sid),
                timeout,
            ) {
                Ok(val) => return Ok(val),
                Err(err) if Self::is_missing_context_before_exec_error(&err) => {
                    cdp.invalidate_isolated_world(sid, frame_id, world_name, cached_ctx_id);
                }
                Err(err) if Self::is_destroyed_during_exec_error(&err) => {
                    cdp.invalidate_isolated_world(sid, frame_id, world_name, cached_ctx_id);
                    return Err(err);
                }
                Err(err) => return Err(err),
            }
        }

        let world = cdp.call(
            "Page.createIsolatedWorld",
            json!({
                "frameId": frame_id,
                "worldName": world_name,
            }),
            Some(sid),
            timeout,
        )?;
        let ctx_id = world
            .get("executionContextId")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| {
                format!(
                    "Failed to create isolated execution world for frame '{}'",
                    frame_id
                )
            })?;
        cdp.set_isolated_world(sid, frame_id, world_name, ctx_id);
        cdp.call(
            "Runtime.evaluate",
            build_eval_params(ctx_id),
            Some(sid),
            timeout,
        )
    }

    pub(super) fn eval_in_isolated_world_on_cdp(
        cdp: &CdpPipeClient,
        sid: &str,
        frame_id: &str,
        expression: &str,
        timeout: Duration,
    ) -> Result<Value, String> {
        Self::eval_in_isolated_world_named_on_cdp(
            cdp,
            sid,
            frame_id,
            ISOLATED_WORLD_NAME,
            expression,
            false,
            timeout,
        )
    }

    pub(super) fn eval_in_guarded_isolated_world_on_cdp(
        cdp: &CdpPipeClient,
        sid: &str,
        frame_id: &str,
        expression: &str,
        timeout: Duration,
    ) -> Result<Value, String> {
        if let Some(cached_ctx_id) =
            cdp.get_isolated_world(sid, frame_id, GUARD_EVAL_ISOLATED_WORLD_NAME)
        {
            match cdp.call(
                "Runtime.evaluate",
                json!({
                    "expression": expression,
                    "contextId": cached_ctx_id,
                    "awaitPromise": true,
                    "returnByValue": true,
                }),
                Some(sid),
                timeout,
            ) {
                Ok(val) => return Ok(val),
                Err(err) if Self::is_missing_context_before_exec_error(&err) => {
                    cdp.invalidate_isolated_world(
                        sid,
                        frame_id,
                        GUARD_EVAL_ISOLATED_WORLD_NAME,
                        cached_ctx_id,
                    );
                }
                Err(err) if Self::is_destroyed_during_exec_error(&err) => {
                    cdp.invalidate_isolated_world(
                        sid,
                        frame_id,
                        GUARD_EVAL_ISOLATED_WORLD_NAME,
                        cached_ctx_id,
                    );
                    return Err(err);
                }
                Err(err) => return Err(err),
            }
        }

        let world = cdp.call(
            "Page.createIsolatedWorld",
            json!({
                "frameId": frame_id,
                "worldName": GUARD_EVAL_ISOLATED_WORLD_NAME,
            }),
            Some(sid),
            timeout,
        )?;
        let ctx_id = world
            .get("executionContextId")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| {
                format!(
                    "Failed to create guarded isolated evaluation world for frame '{}'",
                    frame_id
                )
            })?;

        let init_res = cdp.call(
            "Runtime.evaluate",
            json!({
                "expression": guard_eval_isolated_init_js(),
                "contextId": ctx_id,
                "returnByValue": true,
            }),
            Some(sid),
            timeout,
        )?;
        if let Some(exc) = init_res.get("exceptionDetails") {
            return Err(format!(
                "Failed to initialize guarded isolated evaluation world: {}",
                exc
            ));
        }

        cdp.set_isolated_world(sid, frame_id, GUARD_EVAL_ISOLATED_WORLD_NAME, ctx_id);
        cdp.call(
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "contextId": ctx_id,
                "awaitPromise": true,
                "returnByValue": true,
            }),
            Some(sid),
            timeout,
        )
    }

    pub(super) fn query_frame_tree(
        &self,
        sid: &str,
    ) -> Result<(FrameOriginInfo, HashMap<String, FrameOriginInfo>), String> {
        Self::query_frame_tree_on_cdp(self.cdp()?, sid, DEFAULT_CDP_TIMEOUT)
    }

    pub(super) fn eval_in_isolated_world_strict(
        &self,
        sid: &str,
        frame_id: &str,
        expression: &str,
    ) -> Result<Value, String> {
        Self::eval_in_isolated_world_on_cdp(
            self.cdp()?,
            sid,
            frame_id,
            expression,
            DEFAULT_CDP_TIMEOUT,
        )
    }

    pub(super) fn is_isolated_world_unsupported_error(err: &str) -> bool {
        if err.starts_with("Failed to create isolated execution world") {
            return true;
        }
        if !err.starts_with("CDP Page.createIsolatedWorld error:") {
            return false;
        }
        let low = err.to_ascii_lowercase();
        (low.contains("page.createisolatedworld")
            && (low.contains("not found") || low.contains("wasn't found")))
            || low.contains("method not found")
            || low.contains("unknown method")
            || low.contains("not supported")
            || low.contains("unsupported")
            || low.contains("not implemented")
    }

    pub(super) fn eval_in_isolated_world(
        &self,
        sid: &str,
        frame_id: &str,
        expression: &str,
    ) -> Result<Value, String> {
        if !frame_id.is_empty() {
            match Self::eval_in_isolated_world_on_cdp(
                self.cdp()?,
                sid,
                frame_id,
                expression,
                DEFAULT_CDP_TIMEOUT,
            ) {
                Ok(val) => return Ok(val),
                Err(err) if Self::is_isolated_world_unsupported_error(&err) => {}
                Err(err) => return Err(err),
            }
        }
        self.cdp()?.call(
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "returnByValue": true,
            }),
            Some(sid),
            DEFAULT_CDP_TIMEOUT,
        )
    }
}
