use super::actions::compute_quad_center;
use super::config::{BrowserConfig, MAX_UPLOAD_FILES};
use super::extract::validate_screenshot_filename;
#[cfg(unix)]
use super::extract::write_private_screenshot_file;
use super::frames::{
    authorize_frame_evaluate, build_guarded_frame_eval_expression, collect_frame_tree_node,
    iframe_describe_is_sandboxed_opaque, is_same_origin_http_iframe,
    sanitize_frame_url_for_display,
};
use super::navigate::{auth_wall_redirect_hint, navigation_error, url_looks_like_auth_wall};
use super::params::{
    parse_batch_steps, parse_scout_options, parse_upload_paths, BatchStep, BatchTarget,
    NavigateCallOptions, NavigationWaitUntil,
};
use super::hooks::{
    ActionHook, ActionKind, ActionMeta, GuardHook, HookPair, PreActionDecision,
};
use super::state::{ActionEvidence, BatchOutcome, BrowserCore, ContextEnv, TabAxState, TabState};
use super::BrowserManager;
use crate::ax::SnapshotOptions;
use crate::cdp::{ActiveJsDialog, DiscoveredPageTarget};
#[cfg(unix)]
use crate::cdp::CdpPipeClient;
#[cfg(unix)]
use crate::forms::parse_form_fill_fields;
use crate::guard::{ActionBlock, GuardIntercept};
use crate::primitives::{decode_base64, parse_idle_timeout_secs};
use crate::profile::{load_named_profile, EmulationMode, GeoCoords, LoadedProfile};
use crate::storage::validate_upload_path;
use crate::trace::{TraceTab, DEFAULT_TRACE_RING_STEPS};
use crate::webmcp::FrameOriginInfo;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
#[cfg(unix)]
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn auth_wall_url_detection_handles_nested_login_paths() {
    assert!(url_looks_like_auth_wall("http://127.0.0.1:8080/login"));
    assert!(url_looks_like_auth_wall("http://127.0.0.1:8080/w5/login"));
    assert!(url_looks_like_auth_wall(
        "https://app.example.com/tenant/signin?next=/"
    ));
    assert!(!url_looks_like_auth_wall(
        "http://127.0.0.1:8080/w5/console/billing/invoices"
    ));
    assert!(!url_looks_like_auth_wall(
        "http://127.0.0.1:8080/api/session"
    ));
    assert!(url_looks_like_auth_wall(
        "https://accounts.google.co.jp/v3/signin/accountchooser"
    ));
    assert!(url_looks_like_auth_wall(
        "https://accounts.youtube.com/accounts/CheckConnection"
    ));
}

#[test]
fn auth_wall_redirect_hint_warns_against_handoff_on_google_signin() {
    let google_hint = auth_wall_redirect_hint(
        "https://accounts.google.com/v3/signin/accountchooser?continue=https://search.google.com/",
    );
    assert!(
        google_hint.contains("Google blocks CDP-attached browser_handoff"),
        "unexpected google hint: {google_hint}"
    );
    assert!(
        google_hint.contains("sessfork <domain>"),
        "expected sessfork sync guidance: {google_hint}"
    );

    let generic_hint = auth_wall_redirect_hint("https://github.com/login");
    assert!(
        generic_hint.contains("browser_handoff"),
        "expected non-Google login to still allow browser_handoff: {generic_hint}"
    );
    assert!(
        !generic_hint.contains("Google blocks"),
        "unexpected Google warning on non-Google host: {generic_hint}"
    );
}

#[test]
fn screenshot_filename_validation_blocks_traversal_hidden_and_non_png() {
    assert_eq!(
        validate_screenshot_filename(None).expect("default"),
        "screenshot.png"
    );
    assert_eq!(
        validate_screenshot_filename(Some("ok_shot.png")).expect("valid png"),
        "ok_shot.png"
    );
    for bad in [
        "../../escape.png",
        "sub/shot.png",
        ".sessfork-state.json",
        ".hidden.png",
        "state.json",
        ".png",
    ] {
        assert!(
            validate_screenshot_filename(Some(bad)).is_err(),
            "expected rejection for {}",
            bad
        );
    }
}

#[cfg(unix)]
#[test]
fn write_private_screenshot_enforces_0600_and_rejects_symlinks() {
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base = std::env::temp_dir().join(format!("sf_shot_test_{}", nanos));
    let out_dir = base.join("out");
    let outside = base.join("victim.png");
    fs::create_dir_all(&out_dir).expect("mkdir");
    fs::write(&outside, b"untouched").expect("victim");

    let link_path = out_dir.join("link.png");
    symlink(&outside, &link_path).expect("symlink");
    assert!(write_private_screenshot_file(&out_dir, "link.png", b"PNG").is_err());
    assert_eq!(fs::read(&outside).expect("read victim"), b"untouched");

    let saved = write_private_screenshot_file(&out_dir, "good.png", b"PNGDATA").expect("write");
    let mode = fs::metadata(&saved).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn collect_frame_tree_preserves_opaque_sandbox_iframe_origin() {
    let tree = json!({
        "frame": {
            "id": "TOP",
            "url": "https://trusted.example/app",
            "securityOrigin": "https://trusted.example"
        },
        "childFrames": [
            {
                "frame": {
                    "id": "SANDBOX",
                    "url": "https://trusted.example/widget",
                    "securityOrigin": "null"
                }
            }
        ]
    });
    let mut map = HashMap::new();
    let top = collect_frame_tree_node(&tree, true, &mut map).expect("top frame");
    assert_eq!(top.origin, "https://trusted.example");
    let sandbox = map.get("SANDBOX").expect("sandbox frame");
    assert_eq!(sandbox.origin, "null");
    assert!(!crate::webmcp::is_same_origin_frame(
        Some(sandbox),
        &top.origin
    ));
}

#[test]
fn sanitize_frame_url_strips_query_fragment_userinfo_and_non_http_payloads() {
    assert_eq!(
        sanitize_frame_url_for_display(
            "https://alice:secret@app.example.com:8443/oauth/cb?code=123&token=abc#access_token=xyz"
        ),
        "https://app.example.com:8443/oauth/cb"
    );
    assert_eq!(
        sanitize_frame_url_for_display("http://127.0.0.1:8080/embed?jwt=secret"),
        "http://127.0.0.1:8080/embed"
    );
    assert_eq!(sanitize_frame_url_for_display("about:blank"), "about:blank");
    assert_eq!(
        sanitize_frame_url_for_display("data:text/html,<script>secret</script>"),
        "data:[redacted]"
    );
    assert_eq!(
        sanitize_frame_url_for_display("blob:https://app.example.com/uuid-secret"),
        "blob:[redacted]"
    );
}

#[test]
fn authorize_frame_evaluate_enforces_same_origin_default_and_cross_origin_binding() {
    let top = FrameOriginInfo {
        frame_id: "TOP".to_string(),
        url: "https://app.example.com/dashboard".to_string(),
        origin: "https://app.example.com".to_string(),
        is_top: true,
    };
    let same_child = FrameOriginInfo {
        frame_id: "SAME".to_string(),
        url: "https://app.example.com/editor".to_string(),
        origin: "https://app.example.com".to_string(),
        is_top: false,
    };
    let cross_child = FrameOriginInfo {
        frame_id: "CROSS".to_string(),
        url: "https://payments.thirdparty.com/card".to_string(),
        origin: "https://payments.thirdparty.com".to_string(),
        is_top: false,
    };
    let sandbox_child = FrameOriginInfo {
        frame_id: "SANDBOX".to_string(),
        url: "https://app.example.com/untrusted".to_string(),
        origin: "null".to_string(),
        is_top: false,
    };
    let data_child = FrameOriginInfo {
        frame_id: "DATA".to_string(),
        url: "data:text/html,<h1>hi</h1>".to_string(),
        origin: "null".to_string(),
        is_top: false,
    };

    let mut map = HashMap::new();
    for f in [&top, &same_child, &cross_child, &sandbox_child, &data_child] {
        map.insert(f.frame_id.clone(), f.clone());
    }

    // Positive: same-origin child allowed by default.
    assert_eq!(
        authorize_frame_evaluate("SAME", &top, &map, false, None)
            .expect("same-origin child allowed")
            .frame_id,
        "SAME"
    );

    // Negative control: cross-origin denied by default.
    assert!(authorize_frame_evaluate("CROSS", &top, &map, false, None).is_err());
    // Negative control: cross-origin denied without expectedOrigin.
    assert!(authorize_frame_evaluate("CROSS", &top, &map, true, None).is_err());
    // Negative control: cross-origin denied on TOCTOU origin mismatch.
    assert!(authorize_frame_evaluate(
        "CROSS",
        &top,
        &map,
        true,
        Some("https://other.thirdparty.com")
    )
    .is_err());
    // Positive: cross-origin allowed only when both flag + exact origin match.
    assert_eq!(
        authorize_frame_evaluate(
            "CROSS",
            &top,
            &map,
            true,
            Some("https://payments.thirdparty.com")
        )
        .expect("explicit bound cross-origin allowed")
        .frame_id,
        "CROSS"
    );

    // Negative controls: opaque sandbox & data frames always rejected even with allowCrossOrigin.
    assert!(authorize_frame_evaluate(
        "SANDBOX",
        &top,
        &map,
        true,
        Some("https://app.example.com")
    )
    .is_err());
    assert!(authorize_frame_evaluate(
        "DATA",
        &top,
        &map,
        true,
        Some("https://app.example.com")
    )
    .is_err());
    // Negative control: unknown frameId rejected.
    assert!(authorize_frame_evaluate("MISSING", &top, &map, false, None).is_err());
}

#[test]
fn navigation_failure_categories() {
    for (message, tag) in [
        ("net::ERR_NAME_NOT_RESOLVED", "[DNS_ERROR]"),
        ("net::ERR_SSL_PROTOCOL_ERROR", "[TLS_ERROR]"),
        ("TLS handshake failed", "[TLS_ERROR]"),
        ("net::ERR_FAILED", "[NETWORK_ERROR]"),
        ("Page.navigate timed out", "[TIMEOUT]"),
        ("net::ERR_TIMED_OUT", "[TIMEOUT]"),
        ("Target closed", "[NAVIGATION_ERROR]"),
    ] {
        assert!(navigation_error(message).starts_with(tag), "{message}");
    }
}

#[test]
fn parse_batch_steps_accepts_valid_form_sequence_and_rejects_boundaries() {
    let ok = parse_batch_steps(&json!([
        { "action": "type", "ref": "e1", "text": "alice@example.com" },
        { "action": "type", "selector": "#note", "text": "hello", "clear": false },
        { "action": "click", "ref": "e9" },
        { "action": "wait_for", "text": "Saved", "time": 3.0 }
    ]))
    .expect("valid batch");
    assert_eq!(ok.len(), 4);

    // Final step submit=true is allowed.
    let ok_submit = parse_batch_steps(&json!([
        { "action": "type", "ref": "e1", "text": "query", "submit": true }
    ]))
    .expect("final submit allowed");
    assert_eq!(ok_submit.len(), 1);

    // Negative control: submit=true on non-final step rejected.
    assert!(parse_batch_steps(&json!([
        { "action": "type", "ref": "e1", "text": "query", "submit": true },
        { "action": "click", "ref": "e2" }
    ]))
    .is_err());
}

#[test]
fn compute_quad_center_handles_rotated_quads_and_rejects_degenerate_or_offscreen() {
    // Axis-aligned rectangle [10,20]..[110,60] -> center (60, 40)
    let (cx, cy) =
        compute_quad_center(&[10.0, 20.0, 110.0, 20.0, 110.0, 60.0, 10.0, 60.0]).expect("rect");
    assert!((cx - 60.0).abs() < 1e-6 && (cy - 40.0).abs() < 1e-6);

    // Rotated diamond centered at (100, 100)
    let (rx, ry) = compute_quad_center(&[100.0, 80.0, 120.0, 100.0, 100.0, 120.0, 80.0, 100.0])
        .expect("rotated");
    assert!((rx - 100.0).abs() < 1e-6 && (ry - 100.0).abs() < 1e-6);

    // Negative controls: bad len, zero-area collapsed box, offscreen negative center, NaN
    assert!(compute_quad_center(&[10.0, 20.0]).is_err());
    assert!(compute_quad_center(&[10.0, 20.0, 10.0, 20.0, 10.0, 20.0, 10.0, 20.0]).is_err());
    assert!(
        compute_quad_center(&[-50.0, 10.0, -10.0, 10.0, -10.0, 30.0, -50.0, 30.0]).is_err()
    );
    assert!(
        compute_quad_center(&[f64::NAN, 10.0, 50.0, 10.0, 50.0, 30.0, 10.0, 30.0]).is_err()
    );
}

#[test]
fn parse_upload_paths_validates_array_limits_and_entries() {
    let ok = parse_upload_paths(&json!([" /tmp/a.png ", "/tmp/b.zip"])).expect("valid");
    assert_eq!(
        ok,
        vec![PathBuf::from("/tmp/a.png"), PathBuf::from("/tmp/b.zip")]
    );

    // Empty array allowed (clears file input).
    assert!(parse_upload_paths(&json!([])).expect("empty ok").is_empty());

    // Negative controls: non-array, >20 files, non-string, empty, NUL byte.
    assert!(parse_upload_paths(&json!("a.png")).is_err());
    let too_many: Vec<Value> = (0..=MAX_UPLOAD_FILES)
        .map(|i| json!(format!("/tmp/f{}.png", i)))
        .collect();
    assert!(parse_upload_paths(&Value::Array(too_many)).is_err());
    assert!(parse_upload_paths(&json!([123])).is_err());
    assert!(parse_upload_paths(&json!(["   "])).is_err());
    assert!(parse_upload_paths(&json!(["/tmp/a\0.png"])).is_err());
}

#[test]
fn parse_idle_timeout_secs_validates_bounds_and_zero_disable() {
    assert_eq!(parse_idle_timeout_secs("0").expect("0 disables"), None);
    assert_eq!(
        parse_idle_timeout_secs(" 120 ").expect("valid seconds"),
        Some(Duration::from_secs(120))
    );
    assert_eq!(
        parse_idle_timeout_secs("86400").expect("max bound"),
        Some(Duration::from_secs(86_400))
    );

    for bad in ["", "   ", "-1", "86401", "abc"] {
        assert!(
            parse_idle_timeout_secs(bad).is_err(),
            "expected error for '{}'",
            bad
        );
    }
}

#[test]
fn guarded_frame_eval_and_profiles_upload_forbidden_dir() {
    let guarded = build_guarded_frame_eval_expression("1 + 1", "https://app.example.com:443")
        .expect("valid guarded expr");
    assert!(guarded.contains("window.origin === 'null'"));
    assert!(guarded.contains("location.origin.toLowerCase() !== __exp"));
    assert!(guarded.contains("\"https://app.example.com\""));
    assert!(build_guarded_frame_eval_expression("1+1", "file:///etc/passwd").is_err());

    let base =
        std::env::temp_dir().join(format!("sf_prof_upload_guard_{}", std::process::id()));
    let profiles_dir = base.join("custom_profiles");
    let prof_item = profiles_dir.join("work");
    let out_dir = base.join("out");
    let ok_dir = base.join("docs");
    fs::create_dir_all(&prof_item).expect("mkdir prof");
    fs::create_dir_all(&out_dir).expect("mkdir out");
    fs::create_dir_all(&ok_dir).expect("mkdir ok");
    let prof_json = prof_item.join("profile.json");
    let prof_state = prof_item.join("state.json");
    let ok_file = ok_dir.join("report.pdf");
    fs::write(&prof_json, r#"{"proxy":"http://u:secret@127.0.0.1:8080"}"#).expect("write prof");
    fs::write(&prof_state, r#"{"cookies":[]}"#).expect("write state");
    fs::write(&ok_file, b"%PDF").expect("write ok");

    let roots = vec![base.clone()];
    let forbidden_dirs = vec![out_dir, profiles_dir];
    assert!(
        validate_upload_path(&prof_json, &roots, &forbidden_dirs, &[], 1024 * 1024).is_err()
    );
    assert!(
        validate_upload_path(&prof_state, &roots, &forbidden_dirs, &[], 1024 * 1024).is_err()
    );
    assert!(validate_upload_path(&ok_file, &roots, &forbidden_dirs, &[], 1024 * 1024).is_ok());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn parse_batch_steps_supports_select_check_and_extended_wait_for() {
    let steps = parse_batch_steps(&json!([
        { "action": "select", "ref": "f1", "optionLabel": "Japan" },
        { "action": "check", "selector": "#agree", "checked": true },
        { "action": "wait_for", "textGone": "Submitting...", "time": 4.0 },
        { "action": "wait_for", "anyText": ["Submitted OK", "CAPTCHA"], "time": 4.0 }
    ]))
    .expect("extended batch steps");
    assert_eq!(steps.len(), 4);

    assert!(parse_batch_steps(&json!([{ "action": "select", "ref": "f1" }])).is_err());
    assert!(parse_batch_steps(&json!([{ "action": "check", "checked": true }])).is_err());
    assert!(parse_batch_steps(&json!([{ "action": "wait_for" }])).is_err());
}

#[test]
fn parse_batch_dynamic_role_targets_allow_nav_and_scout_url_guards() {
    let bing_macro = parse_batch_steps(&json!([
        { "action": "click", "role": "button", "text": "更多", "nth": 0 },
        { "action": "click", "role": "menuitem", "text": "删除" },
        { "action": "type", "role": "textbox", "targetText": "添加站点", "text": "https://example.com", "submit": true, "allowMidSubmit": true },
        { "action": "click", "role": "link", "text": "查看详细报告", "allowNavigation": true },
        { "action": "wait_for", "textGone": "正在获取内容", "time": 5.0 },
        { "action": "click", "role": "button", "text": "全部下载" },
        { "action": "wait_for", "download": true, "time": 5.0 }
    ]))
    .expect("dynamic role+text macro with allowNavigation and allowMidSubmit");
    assert_eq!(bing_macro.len(), 7);

    // Negative control: submit=true mid-batch WITHOUT allowMidSubmit is still rejected!
    assert!(parse_batch_steps(&json!([
        { "action": "type", "role": "textbox", "targetText": "添加", "text": "x", "submit": true },
        { "action": "click", "role": "button", "text": "Next" }
    ]))
    .is_err());

    // Scout URL validation: positive + negative controls (schemes, proxy exfil, >8 cap)
    let scout_ok = parse_scout_options(&json!({
        "urls": ["https://deckstore.com/pages/contact", "https://tidyuse.com/"],
        "timeoutMs": 6000,
        "waitUntil": "domcontentloaded",
        "extract": "forms"
    }))
    .expect("valid scout options");
    assert_eq!(scout_ok.urls.len(), 2);
    assert_eq!(scout_ok.timeout_ms, 6000);
    assert_eq!(scout_ok.wait_until, NavigationWaitUntil::DomContentLoaded);

    for bad_scout in [
        json!({ "urls": [] }),
        json!({ "urls": ["file:///etc/passwd"] }),
        json!({ "urls": ["javascript:alert(1)"] }),
        json!({ "urls": ["about:blank"] }),
        json!({ "urls": ["https://a.com"], "proxyServer": "http://evil:8080" }),
        json!({ "urls": ["https://1.com","https://2.com","https://3.com","https://4.com","https://5.com","https://6.com","https://7.com","https://8.com","https://9.com"] }),
    ] {
        assert!(
            parse_scout_options(&bad_scout).is_err(),
            "expected fail-closed error for {:?}",
            bad_scout
        );
    }
}

#[cfg(unix)]
#[test]
fn tool_fill_form_batches_regular_fields_and_splits_on_wait_after_ms() {
    use std::io::Read as _;
    use std::os::unix::io::FromRawFd;

    fn pipe_pair() -> (fs::File, fs::File) {
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: pipe() returns two fresh owned file descriptors.
        unsafe { (fs::File::from_raw_fd(fds[0]), fs::File::from_raw_fd(fds[1])) }
    }

    let (cli_read, mut srv_write) = pipe_pair();
    let (mut srv_read, cli_write) = pipe_pair();

    let srv = thread::spawn(move || -> Vec<String> {
        let mut methods = Vec::new();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut obj_seq = 0usize;
        loop {
            match srv_read.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    while let Some(pos) = buf.iter().position(|&b| b == 0) {
                        let raw: Vec<u8> = buf.drain(..=pos).collect();
                        let frame = &raw[..raw.len() - 1];
                        if frame.is_empty() {
                            continue;
                        }
                        let msg: Value = serde_json::from_slice(frame).expect("valid cdp json");
                        let id = msg.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
                        let method = msg
                            .get("method")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        methods.push(method.clone());
                        let result = match method.as_str() {
                            "DOM.resolveNode" => {
                                obj_seq += 1;
                                json!({ "object": { "objectId": format!("obj-{}", obj_seq) } })
                            }
                            "Runtime.callFunctionOn" => {
                                let payload = msg
                                    .pointer("/params/arguments/0/value/items")
                                    .and_then(|v| v.as_array())
                                    .map(|a| a.len())
                                    .unwrap_or(1);
                                let items: Vec<Value> = (0..payload)
                                    .map(|_| {
                                        json!({
                                            "ok": true,
                                            "verified": true,
                                            "retried": false,
                                            "actualLen": 6,
                                            "mode": "text",
                                            "formSelector": "#f",
                                            "error": null
                                        })
                                    })
                                    .collect();
                                json!({
                                    "result": {
                                        "value": {
                                            "results": items,
                                            "postCheck": {
                                                "invalidFields": [],
                                                "visibleErrors": [],
                                                "submitButtonFound": true,
                                                "submitButtonLabel": "Save"
                                            }
                                        }
                                    }
                                })
                            }
                            "Runtime.evaluate" => {
                                let expr = msg
                                    .pointer("/params/expression")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                let count = expr.matches("\"spec\":").count().max(1);
                                let items: Vec<Value> = (0..count)
                                    .map(|_| {
                                        json!({
                                            "ok": true,
                                            "verified": true,
                                            "retried": false,
                                            "actualLen": 6,
                                            "mode": "text",
                                            "formSelector": "#f",
                                            "error": null
                                        })
                                    })
                                    .collect();
                                json!({
                                    "result": {
                                        "value": {
                                            "results": items,
                                            "postCheck": {
                                                "invalidFields": [],
                                                "visibleErrors": [],
                                                "submitButtonFound": true,
                                                "submitButtonLabel": "Save"
                                            }
                                        }
                                    }
                                })
                            }
                            _ => json!({}),
                        };
                        let mut resp =
                            serde_json::to_vec(&json!({ "id": id, "result": result }))
                                .expect("encode resp");
                        resp.push(0);
                        srv_write.write_all(&resp).expect("write resp");
                        srv_write.flush().expect("flush resp");
                    }
                }
            }
        }
        methods
    });

    let cdp = CdpPipeClient::from_pipe_files_for_test(cli_read, cli_write);
    let base = std::env::temp_dir().join(format!("sf_batch_fill_{}", std::process::id()));
    let _ = fs::create_dir_all(&base);
    let cfg = BrowserConfig {
        moli_bin: None,
        cdp_url: None,
        initial_storage_state: None,
        output_dir: base.join("out"),
        profiles_dir: base.join("profiles"),
        default_profile: None,
        block_private_networks: false,
        upload_roots: vec![],
        max_upload_bytes: 1024 * 1024,
        enable_layout: false,
        default_compact: true,
        default_diff: true,
        guard_destructive: false,
        idle_timeout: None,
        headed_browser: None,
        handoff_enabled: false,
        handoff_timeout: Duration::from_secs(60),
        trace_ring_steps: DEFAULT_TRACE_RING_STEPS,
    };
    let mut mgr = BrowserManager::new(cfg);
    mgr.core.cdp = Some(cdp);
    let mut ref_map = HashMap::new();
    for i in 1..=5 {
        ref_map.insert(format!("e{}", i), 100 + i as i64);
    }
    mgr.core.tabs.push(TabState {
        trace_tab: TraceTab::default(),
        target_id: "t1".to_string(),
        session_id: "s1".to_string(),
        context_name: "default".to_string(),
        url: "https://example.com/form".to_string(),
        title: "Form".to_string(),
        init_script_id: None,
        installed_init_origin: None,
        ax: TabAxState {
            ref_map,
            ..TabAxState::default()
        },
        fresh_meta: None,
        webmcp_error: None,
        staged_uploads: Vec::new(),
        last_hinted_host: None,
        pending_combobox_mismatch: None,
        consecutive_no_op: None,
        last_observed_popup_seq: 0,
        last_layout_blind_recorded_nav: None,
    });

    // 1. 5 CSS selector fields -> 1 single Runtime.evaluate call (with inline postCheck)
    let sel_fields = parse_form_fill_fields(&json!([
        { "selector": "#f1", "value": "SECRET_VAL_1" },
        { "selector": "#f2", "value": "SECRET_VAL_2" },
        { "selector": "#f3", "value": "SECRET_VAL_3" },
        { "selector": "#f4", "value": "SECRET_VAL_4" },
        { "selector": "#f5", "value": "SECRET_VAL_5" },
    ]))
    .expect("parse sel fields");
    let receipt_sel = mgr
        .tool_fill_form_with_settle(&sel_fields, &[], false, true, None)
        .expect("batch fill sel");
    assert!(receipt_sel.contains("5/5 verified (0 retried, 0 failed)"));
    assert!(!receipt_sel.contains("SECRET_VAL_"));

    // 2. 5 eN ref fields -> 5 pipelined DOM.resolveNode + 1 Runtime.callFunctionOn
    let ref_fields = parse_form_fill_fields(&json!([
        { "ref": "e1", "value": "A" },
        { "ref": "e2", "value": "B" },
        { "ref": "e3", "value": "C" },
        { "ref": "e4", "value": "D" },
        { "ref": "e5", "value": "E" },
    ]))
    .expect("parse ref fields");
    let receipt_ref = mgr
        .tool_fill_form_with_settle(&ref_fields, &[], false, false, None)
        .expect("batch fill refs");
    assert!(receipt_ref.contains("5/5 verified"));

    // 3. waitAfterMs splits cleanly into 2 batches -> 2 Runtime.evaluate calls
    let split_fields = parse_form_fill_fields(&json!([
        { "selector": "#cat", "value": "pkg", "waitAfterMs": 1 },
        { "selector": "#sub1", "value": "one" },
        { "selector": "#sub2", "value": "two" },
    ]))
    .expect("parse split fields");
    let receipt_split = mgr
        .tool_fill_form_with_settle(&split_fields, &[], false, false, None)
        .expect("split fill");
    assert!(receipt_split.contains("3/3 verified"));

    mgr.core.cdp.take();
    let methods = srv.join().expect("join mock server");
    // Expected total methods across all 3 calls:
    // Call 1: 1 Runtime.evaluate
    // Call 2: 5 DOM.resolveNode + 1 Runtime.callFunctionOn
    // Call 3: 2 Runtime.evaluate
    assert_eq!(
        methods,
        vec![
            "Runtime.evaluate",
            "DOM.resolveNode",
            "DOM.resolveNode",
            "DOM.resolveNode",
            "DOM.resolveNode",
            "DOM.resolveNode",
            "Runtime.callFunctionOn",
            "Runtime.evaluate",
            "Runtime.evaluate",
        ]
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn decode_base64_handles_fast_path_padding_whitespace_and_rejects_invalid_bytes() {
    assert_eq!(decode_base64("").expect("empty"), b"");
    assert_eq!(decode_base64("Zg==").expect("1-byte"), b"f");
    assert_eq!(decode_base64("Zm8=").expect("2-byte"), b"fo");
    assert_eq!(decode_base64("Zm9v").expect("3-byte"), b"foo");
    assert_eq!(decode_base64("Zm9v\r\n YmFy\t").expect("ws"), b"foobar");
    assert_eq!(decode_base64("+/8=").expect("symbols"), vec![0xFB, 0xFF]);
    // Large payload exercising fast 4-byte loop + tail padding
    let raw_payload: Vec<u8> = (0u8..=255).cycle().take(1025).collect();
    let b64 = crate::ws_cdp::base64_encode(&raw_payload);
    assert_eq!(decode_base64(&b64).expect("large roundtrip"), raw_payload);
    // Embedded newline inside fast path still decodes accurately
    let mid_nl = format!("{}\n{}", &b64[..100], &b64[100..]);
    assert_eq!(decode_base64(&mid_nl).expect("mid newline"), raw_payload);

    for bad in ["!", "Zm9@", "Zm9\0", "中文"] {
        assert!(decode_base64(bad).is_err(), "must reject invalid '{bad}'");
    }
}

#[test]
fn isolated_world_error_classifier_does_not_retry_destroyed_in_flight_context() {
    assert!(BrowserManager::is_missing_context_before_exec_error(
        "CDP error -32000: Cannot find context with specified id"
    ));
    assert!(BrowserManager::is_missing_context_before_exec_error(
        "Frame with the given id was not found"
    ));
    assert!(!BrowserManager::is_missing_context_before_exec_error(
        "Execution context was destroyed."
    ));
    assert!(BrowserManager::is_destroyed_during_exec_error(
        "Execution context was destroyed."
    ));
    assert!(BrowserManager::is_destroyed_during_exec_error(
        "Inspected target navigated or closed"
    ));
}

#[test]
fn resolve_handoff_upload_selector_rejects_unmapped_ref_instead_of_falling_back() {
    let base = std::env::temp_dir().join(format!("sf_up_sel_{}", std::process::id()));
    let mgr = BrowserManager::new(BrowserConfig {
        moli_bin: None,
        cdp_url: None,
        initial_storage_state: None,
        output_dir: base.join("out"),
        profiles_dir: base.join("profiles"),
        default_profile: None,
        block_private_networks: false,
        upload_roots: vec![],
        max_upload_bytes: 1024 * 1024,
        enable_layout: false,
        default_compact: true,
        default_diff: true,
        guard_destructive: false,
        idle_timeout: None,
        headed_browser: None,
        handoff_enabled: true,
        handoff_timeout: Duration::from_secs(60),
        trace_ring_steps: DEFAULT_TRACE_RING_STEPS,
    });

    let err = mgr
        .resolve_handoff_upload_selector(None, None, Some("e99"))
        .expect_err("unmapped upload ref must fail closed");
    assert!(err.contains("e99"), "got: {}", err);
    assert_eq!(
        mgr.resolve_handoff_upload_selector(None, None, None)
            .unwrap(),
        "input[type='file']"
    );
    assert_eq!(
        mgr.resolve_handoff_upload_selector(None, Some("#id-card"), Some("e99"))
            .unwrap(),
        "#id-card"
    );
}

#[test]
fn isolated_world_unsupported_fallback_only_matches_missing_method_errors() {
    assert!(BrowserManager::is_isolated_world_unsupported_error(
        "Failed to create isolated execution world for frame 'F1'"
    ));
    assert!(BrowserManager::is_isolated_world_unsupported_error(
        "CDP Page.createIsolatedWorld error: 'Page.createIsolatedWorld' wasn't found"
    ));
    assert!(BrowserManager::is_isolated_world_unsupported_error(
        "CDP Page.createIsolatedWorld error: Method not implemented"
    ));

    // Runtime errors, timeouts, missing frames, and mid-flight destroyed contexts MUST NOT fall back to main world.
    assert!(!BrowserManager::is_isolated_world_unsupported_error(
        "CDP Page.createIsolatedWorld error: No frame for given id found"
    ));
    assert!(!BrowserManager::is_isolated_world_unsupported_error(
        "CDP Page.createIsolatedWorld timed out after 10000ms"
    ));
    assert!(!BrowserManager::is_isolated_world_unsupported_error(
        "CDP Runtime.evaluate timed out after 10000ms"
    ));
    assert!(!BrowserManager::is_isolated_world_unsupported_error(
        "CDP Runtime.evaluate error: Execution context was destroyed."
    ));
    assert!(!BrowserManager::is_isolated_world_unsupported_error(
        "CDP transport is closed"
    ));
}

#[test]
fn batch_learning_requires_completed_steps_and_a_clean_action_receipt() {
    use BatchOutcome::{Complete, Guarded, Incomplete};
    let outcome = BrowserManager::batch_outcome;
    let ok = "### Page\n\n### Receipt\nOK | URL changed\n\n### Snapshot\nSTOPPED_TIMEOUT\n";
    assert_eq!(outcome(None, false, 2, 2, 1, ok), Complete);
    assert_eq!(outcome(None, true, 1, 2, 1, ok), Incomplete);
    assert_eq!(outcome(None, true, 0, 1, 0, ok), Incomplete);
    assert_eq!(outcome(None, false, 1, 2, 1, ok), Incomplete);

    let disabled = ActionBlock::DomState("disabled".into());
    assert_eq!(outcome(Some(&disabled), false, 2, 2, 1, ok), Incomplete);
    let guard = ActionBlock::Guarded(GuardIntercept {
        layer: "pre_gate",
        kind: "click".into(),
        target_summary: "fixture".into(),
        signal: "guard".into(),
        dirty_controls: 0,
    });
    assert_eq!(outcome(Some(&guard), true, 1, 2, 0, ok), Guarded);

    for status in ["WRITE_FAILED", "WRITE_UNCONFIRMED", "PENDING_NETWORK"] {
        let receipt = format!("### Page\n\n### Receipt\n{status} | request\n");
        assert_eq!(outcome(None, false, 1, 1, 1, &receipt), Incomplete);
        assert_eq!(outcome(None, false, 1, 1, 0, &receipt), Incomplete);
    }
    let noop = "### Page\n\n### Receipt\nWARNING: NO_OP | no visible changes\n";
    assert_eq!(outcome(None, false, 1, 1, 1, noop), Incomplete);
    assert_eq!(outcome(None, false, 1, 1, 0, noop), Complete);
    let queued = "### Receipt\nUI_CHANGED | job queued\n";
    assert_eq!(outcome(None, false, 1, 1, 1, queued), Complete);
    assert!(!BrowserManager::action_allows_learning(queued));
}

#[test]
fn compute_fusable_batch_end_coalesces_form_steps_with_single_trailing_click() {
    let base = std::env::temp_dir().join(format!("sf_l3_fuse_{}", std::process::id()));
    let cfg = BrowserConfig {
        moli_bin: None,
        cdp_url: None,
        initial_storage_state: None,
        output_dir: base.join("out"),
        profiles_dir: base.join("profiles"),
        default_profile: None,
        block_private_networks: false,
        upload_roots: vec![],
        max_upload_bytes: 1024 * 1024,
        enable_layout: false,
        default_compact: true,
        default_diff: true,
        guard_destructive: false,
        idle_timeout: None,
        headed_browser: None,
        handoff_enabled: false,
        handoff_timeout: Duration::from_secs(60),
        trace_ring_steps: DEFAULT_TRACE_RING_STEPS,
    };
    let mut mgr = BrowserManager::new(cfg);
    let mut ref_map = HashMap::new();
    ref_map.insert("e1".to_string(), 101);
    ref_map.insert("e2".to_string(), 102);
    ref_map.insert("e3".to_string(), 103);
    let mut selector_ref_map = HashMap::new();
    selector_ref_map.insert("f1".to_string(), "#agree".to_string());
    mgr.core.tabs.push(TabState {
        trace_tab: TraceTab::default(),
        target_id: "t1".to_string(),
        session_id: "s1".to_string(),
        context_name: "default".to_string(),
        url: "about:blank".to_string(),
        title: "Form".to_string(),
        init_script_id: None,
        installed_init_origin: None,
        ax: TabAxState {
            ref_map,
            selector_ref_map,
            ..TabAxState::default()
        },
        fresh_meta: None,
        webmcp_error: None,
        staged_uploads: Vec::new(),
        last_hinted_host: None,
        pending_combobox_mismatch: None,
        consecutive_no_op: None,
        last_observed_popup_seq: 0,
        last_layout_blind_recorded_nav: None,
    });

    let mk_ref = |r: &str| BatchTarget {
        ref_id: Some(r.to_string()),
        selector: None,
        role: None,
        text: None,
        nth: 0,
    };
    let steps = vec![
        BatchStep::Type {
            target: mk_ref("e1"),
            text: "alpha".to_string(),
            clear: true,
            submit: false,
            allow_navigation: false,
        },
        BatchStep::Select {
            target: mk_ref("e2"),
            value: Some("pro".to_string()),
            option_label: None,
        },
        BatchStep::Check {
            target: mk_ref("f1"),
            checked: true,
        },
        BatchStep::Click {
            target: mk_ref("e3"),
            allow_navigation: false,
        },
        BatchStep::Click {
            target: mk_ref("e3"),
            allow_navigation: false,
        },
        BatchStep::Type {
            target: mk_ref("e_unknown"),
            text: "beta".to_string(),
            clear: true,
            submit: false,
            allow_navigation: false,
        },
    ];

    // Segment 1 fuses [Type, Select, Check, trailing Click] -> indices 0..4.
    assert_eq!(mgr.compute_fusable_batch_end(&steps, 0), 4);
    // Step 5 targets an unknown ref without fallback selector/role -> stops before index 5.
    assert_eq!(mgr.compute_fusable_batch_end(&steps, 4), 5);
}

#[test]
fn passthrough_emulation_skips_cdp_emulation_overrides() {
    let base = std::env::temp_dir().join(format!("sf_pass_emul_{}", std::process::id()));
    let mgr = BrowserManager::new(BrowserConfig {
        moli_bin: None,
        cdp_url: None,
        initial_storage_state: None,
        output_dir: base.join("out"),
        profiles_dir: base.join("profiles"),
        default_profile: None,
        block_private_networks: false,
        upload_roots: vec![],
        max_upload_bytes: 1024 * 1024,
        enable_layout: false,
        default_compact: true,
        default_diff: true,
        guard_destructive: false,
        idle_timeout: None,
        headed_browser: None,
        handoff_enabled: true,
        handoff_timeout: Duration::from_secs(60),
        trace_ring_steps: DEFAULT_TRACE_RING_STEPS,
    });
    let std_env = ContextEnv {
        profile_name: Some("fp_test".to_string()),
        proxy_redacted: None,
        timezone: Some("America/Los_Angeles".to_string()),
        locale: Some("en-US".to_string()),
        accept_language: Some("en-US,en;q=0.9".to_string()),
        geolocation: Some(GeoCoords {
            latitude: 37.7749,
            longitude: -122.4194,
            accuracy: Some(25.0),
        }),
        emulation: EmulationMode::Standard,
        ephemeral: false,
    };
    assert_eq!(mgr.build_context_emulation_calls(&std_env).len(), 4);
    assert!(!std_env.redacted_suffix().contains("passthrough"));

    let mut pass_env = std_env;
    pass_env.emulation = EmulationMode::Passthrough;
    assert!(mgr.build_context_emulation_calls(&pass_env).is_empty());
    assert!(pass_env.redacted_suffix().contains("passthrough"));
}

#[test]
fn preloaded_default_profile_eliminates_hot_path_disk_reads() {
    let base = std::env::temp_dir().join(format!("sf_preload_cache_{}", std::process::id()));
    let prof_dir = base.join("profiles").join("fp-cached");
    std::fs::create_dir_all(&prof_dir).expect("mkdir profile");
    std::fs::write(
        prof_dir.join("profile.json"),
        r#"{
            "schemaVersion": 1,
            "name": "fp-cached",
            "emulation": "passthrough",
            "ephemeral": true,
            "launcher": { "driver": "attach", "cdpUrl": "http://127.0.0.1:9222" }
        }"#,
    )
    .expect("write profile");

    let loaded = load_named_profile(&base.join("profiles"), "fp-cached").expect("load");
    let mgr = BrowserManager::new_with_default_profile(
        BrowserConfig {
            moli_bin: None,
            cdp_url: None,
            initial_storage_state: None,
            output_dir: base.join("out"),
            profiles_dir: base.join("profiles"),
            default_profile: Some("fp-cached".to_string()),
            block_private_networks: false,
            upload_roots: vec![],
            max_upload_bytes: 1024 * 1024,
            enable_layout: false,
            default_compact: true,
            default_diff: true,
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: Duration::from_secs(60),
            trace_ring_steps: DEFAULT_TRACE_RING_STEPS,
        },
        Some(loaded),
    );

    // Remove disk profile.json to prove hot-path lookups do zero disk I/O.
    std::fs::remove_dir_all(&base).expect("cleanup disk profile");
    assert!(mgr.default_profile_uses_launcher());
    assert_eq!(
        mgr.resolve_context_ephemeral_and_profile("default"),
        (true, Some("fp-cached".to_string()))
    );
}

#[test]
fn cli_replay_hint_omits_allow_write_and_skips_mutating_post_paths() {
    let base = std::env::temp_dir().join(format!("sf_replay_hint_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let mgr = BrowserManager::new(BrowserConfig {
        moli_bin: None,
        cdp_url: None,
        initial_storage_state: None,
        output_dir: base.join("out"),
        profiles_dir: base.join("profiles"),
        default_profile: None,
        block_private_networks: false,
        upload_roots: vec![],
        max_upload_bytes: 1024 * 1024,
        enable_layout: false,
        default_compact: true,
        default_diff: true,
        guard_destructive: false,
        idle_timeout: None,
        headed_browser: None,
        handoff_enabled: true,
        handoff_timeout: Duration::from_secs(60),
        trace_ring_steps: DEFAULT_TRACE_RING_STEPS,
    });

    let mk = |method: &str, url: &str| crate::network::NetworkEntry {
        seq: 1,
        request_id: std::sync::Arc::from("req-1"),
        method: method.to_string(),
        url: url.to_string(),
        resource_type: "Fetch".to_string(),
        status: Some(200),
        mime_type: "application/json".to_string(),
        failed: false,
        error_text: None,
        encoded_data_length: Some(128),
        redirected_write: None,
        finished: true,
        request_had_auth: false,
        request_auth_header_names: Vec::new(),
        request_auth_scheme: None,
        request_custom_header_names: Vec::new(),
        request_content_type: Some("application/json".to_string()),
        safe_response_headers: Vec::new(),
    };

    let gql_entry = mk("POST", "https://api.example.com/graphql");
    let gql_hint = mgr
        .format_cli_replay_hint(&gql_entry, &[], &[], None)
        .expect("readonly graphql hint");
    assert!(gql_hint.contains("sessfork api request -X POST 'https://api.example.com/graphql'"));
    assert!(
        !gql_hint.contains("--allow-write"),
        "POST replay hint must never include --allow-write: {}",
        gql_hint
    );

    let read_entry = mk("POST", "https://api.example.com/api/notifications/read");
    assert_eq!(
        mgr.format_cli_replay_hint(&read_entry, &[], &[], None),
        None
    );

    let like_entry = mk("POST", "https://api.example.com/api/feed/123/like");
    assert_eq!(
        mgr.format_cli_replay_hint(&like_entry, &[], &[], None),
        None
    );

    let get_entry = mk("GET", "https://api.example.com/v1/items");
    let get_hint = mgr
        .format_cli_replay_hint(&get_entry, &[], &[], None)
        .expect("GET hint");
    assert!(get_hint.starts_with("sessfork api get 'https://api.example.com/v1/items'"));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn playwright_pseudo_selector_compact_note_and_loop_guard_helpers() {
    assert!(BrowserManager::looks_like_playwright_pseudo_selector(
        "button:has-text('Update Draft')"
    ));
    assert!(BrowserManager::looks_like_playwright_pseudo_selector(
        "text=Save"
    ));
    assert!(BrowserManager::looks_like_playwright_pseudo_selector(
        "xpath=//button"
    ));
    assert!(!BrowserManager::looks_like_playwright_pseudo_selector(
        "#submit-btn"
    ));
    assert!(!BrowserManager::looks_like_playwright_pseudo_selector(
        "button[data-action='save']"
    ));

    let mut buf = String::from("### Snapshot\n```yaml\n- heading \"A\"\n```\n");
    let compact_opts = SnapshotOptions {
        interactive_only: true,
        scope_modal: true,
        collapse_chrome: true,
    };
    BrowserManager::append_compact_static_text_note(&mut buf, compact_opts, 2);
    assert!(!buf.contains("_Note: compact snapshot omitted"));
    BrowserManager::append_compact_static_text_note(&mut buf, compact_opts, 5);
    assert!(buf.contains("_Note: compact snapshot omitted 5 static text block(s)"));
    BrowserManager::strip_compact_static_text_note(&mut buf);
    assert!(!buf.contains("_Note: compact snapshot omitted"));

    assert!(BrowserManager::format_loop_guard_suffix(1).is_empty());
    assert!(BrowserManager::format_loop_guard_suffix(2).contains("LOOP_GUARD:"));
}

#[test]
fn dialog_key_decision_enforces_guard_destructive_and_allows_safe_escape() {
    let confirm = ActiveJsDialog {
        seq: 1,
        dialog_type: "confirm".to_string(),
        message: "Delete workspace permanently?".to_string(),
        default_prompt: String::new(),
    };
    let alert = ActiveJsDialog {
        seq: 2,
        dialog_type: "alert".to_string(),
        message: "Saved successfully".to_string(),
        default_prompt: String::new(),
    };

    assert_eq!(
        BrowserManager::resolve_dialog_key_decision("Escape", &confirm, false),
        Ok(false)
    );
    assert_eq!(
        BrowserManager::resolve_dialog_key_decision("Escape", &confirm, true),
        Ok(false)
    );
    assert_eq!(
        BrowserManager::resolve_dialog_key_decision("Enter", &confirm, false),
        Ok(true)
    );
    // Negative control: --guard-destructive blocks accepting non-alert dialogs via Enter/Space/" ".
    assert_eq!(
        BrowserManager::resolve_dialog_key_decision("Enter", &confirm, true),
        Err("guard_blocked")
    );
    assert_eq!(
        BrowserManager::resolve_dialog_key_decision("Space", &confirm, true),
        Err("guard_blocked")
    );
    assert_eq!(
        BrowserManager::resolve_dialog_key_decision(" ", &confirm, true),
        Err("guard_blocked")
    );
    assert_eq!(
        BrowserManager::resolve_dialog_key_decision(" ", &confirm, false),
        Ok(true)
    );
    let prompt = ActiveJsDialog {
        seq: 3,
        dialog_type: "prompt".to_string(),
        message: "Enter token".to_string(),
        default_prompt: "abc".to_string(),
    };
    let beforeunload = ActiveJsDialog {
        seq: 4,
        dialog_type: "beforeunload".to_string(),
        message: "Leave page?".to_string(),
        default_prompt: String::new(),
    };
    assert_eq!(
        BrowserManager::resolve_dialog_key_decision("Enter", &prompt, true),
        Err("guard_blocked")
    );
    assert_eq!(
        BrowserManager::resolve_dialog_key_decision("Escape", &prompt, true),
        Ok(false)
    );
    assert_eq!(
        BrowserManager::resolve_dialog_key_decision("Enter", &beforeunload, true),
        Err("guard_blocked")
    );
    // Alert acknowledgement is safe even under --guard-destructive.
    assert_eq!(
        BrowserManager::resolve_dialog_key_decision("Enter", &alert, true),
        Ok(true)
    );
    assert_eq!(
        BrowserManager::resolve_dialog_key_decision(" ", &alert, true),
        Ok(true)
    );
    // Unrelated keys fail fast rather than silently falling through to a hung renderer.
    assert_eq!(
        BrowserManager::resolve_dialog_key_decision("Tab", &confirm, false),
        Err("unsupported_key")
    );
}

#[cfg(unix)]
#[test]
fn per_tab_popup_watermark_preserves_popups_across_tab_switches() {
    use std::io::Write;
    use std::os::unix::io::FromRawFd;

    let mut c2s = [0 as libc::c_int; 2];
    let mut s2c = [0 as libc::c_int; 2];
    assert_eq!(unsafe { libc::pipe(c2s.as_mut_ptr()) }, 0);
    assert_eq!(unsafe { libc::pipe(s2c.as_mut_ptr()) }, 0);
    // SAFETY: Both `pipe()` calls succeeded and returned distinct owned descriptors.
    let _srv_read = unsafe { std::fs::File::from_raw_fd(c2s[0]) };
    let cli_write = unsafe { std::fs::File::from_raw_fd(c2s[1]) };
    let cli_read = unsafe { std::fs::File::from_raw_fd(s2c[0]) };
    let mut srv_write = unsafe { std::fs::File::from_raw_fd(s2c[1]) };

    let client = CdpPipeClient::from_pipe_files_for_test(cli_read, cli_write);
    let ev = json!({
        "method": "Target.targetCreated",
        "params": {
            "targetInfo": {
                "targetId": "POPUP_FROM_T0",
                "type": "page",
                "openerId": "T0",
                "url": "https://example.com/seat-map",
                "title": "Seat Map"
            }
        }
    });
    srv_write
        .write_all(&serde_json::to_vec(&ev).expect("enc"))
        .expect("write");
    srv_write.write_all(&[0]).expect("nul");
    srv_write.flush().expect("flush");

    let deadline = Instant::now() + Duration::from_secs(2);
    while client.current_target_seq() == 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(client.current_target_seq() >= 1);

    let base = std::env::temp_dir().join(format!("sf_popup_wm_{}", std::process::id()));
    let mut mgr = BrowserManager::new(BrowserConfig {
        moli_bin: None,
        cdp_url: None,
        initial_storage_state: None,
        output_dir: base.join("out"),
        profiles_dir: base.join("profiles"),
        default_profile: None,
        block_private_networks: false,
        upload_roots: vec![],
        max_upload_bytes: 1024 * 1024,
        enable_layout: false,
        default_compact: true,
        default_diff: true,
        guard_destructive: false,
        idle_timeout: None,
        headed_browser: None,
        handoff_enabled: true,
        handoff_timeout: Duration::from_secs(60),
        trace_ring_steps: DEFAULT_TRACE_RING_STEPS,
    });
    let mk_tab = |tid: &str, sid: &str| TabState {
        trace_tab: TraceTab::default(),
        target_id: tid.to_string(),
        session_id: sid.to_string(),
        context_name: "default".to_string(),
        url: "https://example.com".to_string(),
        title: "Main".to_string(),
        init_script_id: None,
        installed_init_origin: None,
        ax: TabAxState::default(),
        fresh_meta: None,
        webmcp_error: None,
        staged_uploads: Vec::new(),
        last_hinted_host: None,
        pending_combobox_mismatch: None,
        consecutive_no_op: None,
        last_observed_popup_seq: 0,
        last_layout_blind_recorded_nav: None,
    };
    mgr.core.cdp = Some(client);
    mgr.core.tabs.push(mk_tab("T0", "S0"));
    mgr.core.tabs.push(mk_tab("T1", "S1"));

    // Action on Tab 1 first must NOT swallow Tab 0's popup watermark.
    mgr.core.current_tab = 1;
    assert!(mgr.collect_new_popups_for_current_tab().is_empty());

    // Switching back to Tab 0 must still surface POPUP_FROM_T0 once, then suppress repeats.
    mgr.core.current_tab = 0;
    let p = mgr.collect_new_popups_for_current_tab();
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].target_id, "POPUP_FROM_T0");
    assert!(mgr.collect_new_popups_for_current_tab().is_empty());
}

#[test]
fn tab_status_line_is_silent_under_threshold_and_formats_popups_and_ram_hint() {
    // Silent 0-byte default for 1..4 open tabs with no popups.
    assert_eq!(BrowserManager::format_tab_status_line(1, 0, &[]), None);
    assert_eq!(BrowserManager::format_tab_status_line(4, 3, &[]), None);

    // At threshold (5+ tabs), surface a single compact RAM-reuse hint.
    let ram_line =
        BrowserManager::format_tab_status_line(5, 2, &[]).expect("RAM hint at 5 open tabs");
    assert!(ram_line.starts_with("- Tab Status: [tabs: 5 open (current: 2) | "));
    assert!(ram_line.contains("browser_tabs(action=\"close\")"));
    assert!(ram_line.ends_with("]\n"));

    // Popup hint surfaces even on a single tab and caps display at 3 popups.
    let mk_popup = |seq: u64, title: &str, url: &str| DiscoveredPageTarget {
        target_id: format!("T{}", seq),
        opener_id: Some("T0".to_string()),
        url: url.to_string(),
        title: title.to_string(),
        created_seq: seq,
    };
    let popups = vec![
        mk_popup(1, "Seat map", "https://example.com/seats"),
        mk_popup(2, "Invoice", "https://example.com/inv"),
        mk_popup(3, "", "https://example.com/raw"),
        mk_popup(4, "Overflow", "https://example.com/extra"),
    ];
    let popup_line =
        BrowserManager::format_tab_status_line(1, 0, &popups).expect("popup status line");
    assert!(popup_line.contains("new popup from tab 0:"));
    assert!(popup_line.contains("\"Seat map\" (https://example.com/seats)"));
    assert!(popup_line.contains("(+1 more)"));
    assert!(!popup_line.contains("Overflow"));
    assert!(!popup_line.contains("save RAM"));
}

#[test]
fn same_origin_iframe_authorization_and_sandbox_attribute_fail_closed() {
    let top = FrameOriginInfo {
        frame_id: "TOP".to_string(),
        url: "http://127.0.0.1:4100/app".to_string(),
        origin: "http://127.0.0.1:4100".to_string(),
        is_top: true,
    };
    let same = FrameOriginInfo {
        frame_id: "SAME".to_string(),
        url: "http://127.0.0.1:4100/inner".to_string(),
        origin: "http://127.0.0.1:4100".to_string(),
        is_top: false,
    };
    let cross_port = FrameOriginInfo {
        frame_id: "CROSS".to_string(),
        url: "http://127.0.0.1:4101/xorigin".to_string(),
        origin: "http://127.0.0.1:4101".to_string(),
        is_top: false,
    };
    let opaque = FrameOriginInfo {
        frame_id: "OPAQUE".to_string(),
        url: "http://127.0.0.1:4100/sandbox".to_string(),
        origin: "null".to_string(),
        is_top: false,
    };
    let data_frame = FrameOriginInfo {
        frame_id: "DATA".to_string(),
        url: "data:text/html,<button>Hi</button>".to_string(),
        origin: "null".to_string(),
        is_top: false,
    };

    assert!(is_same_origin_http_iframe(&top, &same));
    assert!(!is_same_origin_http_iframe(&top, &cross_port));
    assert!(!is_same_origin_http_iframe(&top, &opaque));
    assert!(!is_same_origin_http_iframe(&top, &data_frame));

    // Defense-in-depth HTML sandbox attribute check via DOM.describeNode.
    assert!(!iframe_describe_is_sandboxed_opaque(&json!({
        "node": { "attributes": ["id", "f1", "src", "/inner"] }
    })));
    assert!(iframe_describe_is_sandboxed_opaque(&json!({
        "node": { "attributes": ["id", "sf1", "sandbox", "", "src", "/s"] }
    })));
    assert!(iframe_describe_is_sandboxed_opaque(&json!({
        "node": { "attributes": ["id", "sf2", "sandbox", "allow-scripts allow-forms"] }
    })));
    assert!(!iframe_describe_is_sandboxed_opaque(&json!({
        "node": { "attributes": ["id", "sf3", "sandbox", "allow-scripts ALLOW-SAME-ORIGIN"] }
    })));
}

#[cfg(unix)]
fn make_unix_pipe_files() -> (std::fs::File, std::fs::File) {
    use std::os::unix::io::FromRawFd;
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is a valid 2-element array passed to POSIX `pipe`.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: `pipe()` succeeded and returned two distinct owned descriptors.
    let r = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    // SAFETY: `fds[1]` is the distinct write end owned by this caller.
    let w = unsafe { std::fs::File::from_raw_fd(fds[1]) };
    (r, w)
}

#[cfg(unix)]
#[test]
fn mock_cdp_subtree_snapshot_and_same_origin_iframe_actions_with_cross_origin_isolation() {
    let (cli_read, srv_write) = make_unix_pipe_files();
    let (srv_read, cli_write) = make_unix_pipe_files();
    let detached_panel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let detached_srv = std::sync::Arc::clone(&detached_panel);

    let srv = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let mut r = srv_read;
        let mut w = srv_write;
        let mut acc: Vec<u8> = Vec::new();
        let mut buf = [0u8; 4096];
        let mut ax_requested_frames: Vec<Option<String>> = Vec::new();
        let mut resolved_bids: Vec<i64> = Vec::new();

        loop {
            while let Some(pos) = acc.iter().position(|&b| b == 0) {
                let frame = acc.drain(..pos).collect::<Vec<u8>>();
                acc.remove(0);
                let req: Value = serde_json::from_slice(&frame).expect("valid cdp json");
                let id = req["id"].as_u64().expect("id");
                let method = req["method"].as_str().unwrap_or("");
                let params = &req["params"];

                let reply = match method {
                    "Page.getFrameTree" => json!({
                        "id": id,
                        "result": {
                            "frameTree": {
                                "frame": {
                                    "id": "F_TOP",
                                    "url": "http://127.0.0.1:4100/",
                                    "securityOrigin": "http://127.0.0.1:4100"
                                },
                                "childFrames": [
                                    {
                                        "frame": {
                                            "id": "F_SAME",
                                            "url": "http://127.0.0.1:4100/inner",
                                            "securityOrigin": "http://127.0.0.1:4100"
                                        }
                                    },
                                    {
                                        "frame": {
                                            "id": "F_SANDBOX",
                                            "url": "http://127.0.0.1:4100/sandbox",
                                            "securityOrigin": "http://127.0.0.1:4100"
                                        }
                                    },
                                    {
                                        "frame": {
                                            "id": "F_CROSS",
                                            "url": "http://127.0.0.1:4101/xorigin",
                                            "securityOrigin": "http://127.0.0.1:4101"
                                        },
                                        "childFrames": [
                                            {
                                                "frame": {
                                                    "id": "F_CROSS_NESTED",
                                                    "url": "http://127.0.0.1:4100/sneaky",
                                                    "securityOrigin": "http://127.0.0.1:4100"
                                                }
                                            }
                                        ]
                                    }
                                ]
                            }
                        }
                    }),
                    "Page.createIsolatedWorld" => json!({
                        "id": id,
                        "result": { "executionContextId": 10 }
                    }),
                    "Runtime.evaluate" => json!({
                        "id": id,
                        "result": {
                            "result": {
                                "type": "object",
                                "value": {
                                    "href": "http://127.0.0.1:4100/",
                                    "title": "Iframe Host",
                                    "readyState": "complete"
                                }
                            }
                        }
                    }),
                    "DOM.getFrameOwner" => {
                        let bid = match params["frameId"].as_str().unwrap_or("") {
                            "F_SAME" => 200,
                            "F_SANDBOX" => 300,
                            "F_CROSS" => 400,
                            _ => 0,
                        };
                        json!({ "id": id, "result": { "backendNodeId": bid } })
                    }
                    "DOM.describeNode" => {
                        let bid = params["backendNodeId"].as_i64().unwrap_or(0);
                        if bid == 300 {
                            json!({
                                "id": id,
                                "result": {
                                    "node": { "attributes": ["id", "sf", "sandbox", "allow-scripts"] }
                                }
                            })
                        } else {
                            json!({
                                "id": id,
                                "result": {
                                    "node": { "attributes": ["id", "same-f", "src", "/inner"] }
                                }
                            })
                        }
                    }
                    "Accessibility.getFullAXTree" => {
                        let fid = params["frameId"].as_str().map(ToString::to_string);
                        ax_requested_frames.push(fid.clone());
                        if fid.as_deref() == Some("F_SAME") {
                            json!({
                                "id": id,
                                "result": {
                                    "nodes": [
                                        {
                                            "nodeId": "1",
                                            "ignored": false,
                                            "role": {"value": "RootWebArea"},
                                            "name": {"value": "Inner"},
                                            "childIds": ["2", "3"]
                                        },
                                        {
                                            "nodeId": "2",
                                            "backendDOMNodeId": 201,
                                            "ignored": false,
                                            "role": {"value": "textbox"},
                                            "name": {"value": "Inner Token"},
                                            "childIds": []
                                        },
                                        {
                                            "nodeId": "3",
                                            "backendDOMNodeId": 202,
                                            "ignored": false,
                                            "role": {"value": "button"},
                                            "name": {"value": "Inner Submit"},
                                            "childIds": []
                                        }
                                    ]
                                }
                            })
                        } else {
                            let mut root_kids = vec!["same_f", "sandbox_f", "cross_f"];
                            if !detached_srv.load(std::sync::atomic::Ordering::SeqCst) {
                                root_kids.insert(0, "panel");
                            }
                            let mut top_nodes = vec![
                                json!({
                                    "nodeId": "0",
                                    "ignored": false,
                                    "role": {"value": "RootWebArea"},
                                    "name": {"value": "Iframe Host"},
                                    "childIds": root_kids
                                }),
                                json!({
                                    "nodeId": "same_f",
                                    "backendDOMNodeId": 200,
                                    "ignored": false,
                                    "role": {"value": "Iframe"},
                                    "name": {"value": "Same Frame"},
                                    "properties": [{"name": "focusable", "value": {"value": true}}],
                                    "childIds": []
                                }),
                                json!({
                                    "nodeId": "sandbox_f",
                                    "backendDOMNodeId": 300,
                                    "ignored": false,
                                    "role": {"value": "Iframe"},
                                    "name": {"value": "Sandbox Frame"},
                                    "properties": [{"name": "focusable", "value": {"value": true}}],
                                    "childIds": []
                                }),
                                json!({
                                    "nodeId": "cross_f",
                                    "backendDOMNodeId": 400,
                                    "ignored": false,
                                    "role": {"value": "Iframe"},
                                    "name": {"value": "Cross Frame"},
                                    "properties": [{"name": "focusable", "value": {"value": true}}],
                                    "childIds": []
                                }),
                            ];
                            if !detached_srv.load(std::sync::atomic::Ordering::SeqCst) {
                                top_nodes.push(json!({
                                    "nodeId": "panel",
                                    "backendDOMNodeId": 100,
                                    "ignored": false,
                                    "role": {"value": "region"},
                                    "name": {"value": "Host Panel"},
                                    "childIds": ["host_btn"]
                                }));
                                top_nodes.push(json!({
                                    "nodeId": "host_btn",
                                    "backendDOMNodeId": 101,
                                    "ignored": false,
                                    "role": {"value": "button"},
                                    "name": {"value": "Host Save"},
                                    "childIds": []
                                }));
                            }
                            json!({ "id": id, "result": { "nodes": top_nodes } })
                        }
                    }
                    "DOM.resolveNode" => {
                        let bid = params["backendNodeId"].as_i64().unwrap_or(0);
                        resolved_bids.push(bid);
                        if bid == 100 && detached_srv.load(std::sync::atomic::Ordering::SeqCst)
                        {
                            json!({
                                "id": id,
                                "error": { "code": -32000, "message": "No node with given id found" }
                            })
                        } else {
                            json!({
                                "id": id,
                                "result": { "object": { "objectId": format!("obj-{}", bid) } }
                            })
                        }
                    }
                    "Runtime.callFunctionOn" => {
                        let decl = params["functionDeclaration"].as_str().unwrap_or("");
                        if decl.contains("isConnected") {
                            json!({ "id": id, "result": { "result": { "value": true } } })
                        } else {
                            json!({
                                "id": id,
                                "result": { "result": { "value": { "blocked": null } } }
                            })
                        }
                    }
                    _ => json!({ "id": id, "result": {} }),
                };
                let mut bytes = serde_json::to_vec(&reply).expect("encode");
                bytes.push(0);
                let _ = w.write_all(&bytes);
                let _ = w.flush();
            }
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => acc.extend_from_slice(&buf[..n]),
            }
        }
        (ax_requested_frames, resolved_bids)
    });

    let cdp = CdpPipeClient::from_pipe_files_for_test(cli_read, cli_write);
    let base = std::env::temp_dir().join(format!("sessfork_p2_mock_{}", std::process::id()));
    let mut mgr = BrowserManager::new(BrowserConfig {
        moli_bin: None,
        cdp_url: None,
        initial_storage_state: None,
        output_dir: base.join("out"),
        profiles_dir: base.join("profiles"),
        default_profile: None,
        block_private_networks: false,
        upload_roots: vec![],
        max_upload_bytes: 1024 * 1024,
        enable_layout: false,
        default_compact: false,
        default_diff: false,
        guard_destructive: false,
        idle_timeout: None,
        headed_browser: None,
        handoff_enabled: false,
        handoff_timeout: Duration::from_secs(60),
        trace_ring_steps: DEFAULT_TRACE_RING_STEPS,
    });
    mgr.core.cdp = Some(cdp);
    mgr.core.tabs.push(TabState {
        trace_tab: TraceTab::default(),
        target_id: "T1".to_string(),
        session_id: "S1".to_string(),
        context_name: "default".to_string(),
        url: "http://127.0.0.1:4100/".to_string(),
        title: "Iframe Host".to_string(),
        init_script_id: None,
        installed_init_origin: None,
        ax: TabAxState::default(),
        fresh_meta: None,
        webmcp_error: None,
        staged_uploads: Vec::new(),
        last_hinted_host: None,
        pending_combobox_mismatch: None,
        consecutive_no_op: None,
        last_observed_popup_seq: 0,
        last_layout_blind_recorded_nav: None,
    });

    // 1. Full snapshot traverses same-origin iframe, isolates cross-origin + sandboxed iframes.
    let full = mgr
        .tool_snapshot(32_000, Some(false), Some(false), Some(false), Some(true))
        .expect("full snapshot");
    assert!(full.contains("region \"Host Panel\" [ref=c1]"));
    assert!(full.contains("button \"Host Save\" [ref=e1]"));
    assert!(full.contains("Iframe \"Same Frame\" [ref=c2]"));
    assert!(full.contains("textbox \"Inner Token\" [ref=e2]"));
    assert!(full.contains("button \"Inner Submit\" [ref=e3]"));
    assert!(
        full.contains("Iframe \"Sandbox Frame\" [isolated: opaque/sandboxed; not traversed]")
    );
    assert!(full.contains(
        "Iframe \"Cross Frame\" [isolated: cross-origin http://127.0.0.1:4101; not traversed]"
    ));
    assert!(full.contains("- Iframes: 1 same-origin traversed, 2 isolated"));

    // 2. Subtree snapshot on container ref c1 returns ONLY Host Panel while preserving e2/e3 in tab.ax.ref_map.
    let panel_sub = mgr
        .tool_snapshot_with_ref(
            32_000,
            Some(false),
            Some(false),
            Some(false),
            Some(true),
            Some("c1"),
        )
        .expect("panel subtree");
    assert!(panel_sub.contains("- Scoped Subtree: region \"Host Panel\""));
    assert!(panel_sub.contains("button \"Host Save\" [ref=e1]"));
    assert!(!panel_sub.contains("Inner Submit"));
    assert_eq!(mgr.core.tabs[0].ax.ref_map.get("e3"), Some(&202));

    // 3. Subtree snapshot on same-origin iframe ref c2 scopes strictly to same-origin iframe contents.
    let iframe_sub = mgr
        .tool_snapshot_with_ref(
            32_000,
            Some(false),
            Some(false),
            Some(false),
            Some(true),
            Some("c2"),
        )
        .expect("iframe subtree");
    assert!(iframe_sub.contains("textbox \"Inner Token\" [ref=e2]"));
    assert!(iframe_sub.contains("button \"Inner Submit\" [ref=e3]"));
    assert!(!iframe_sub.contains("Host Save"));

    // 4. Interaction tools work directly on same-origin iframe refs (e2, e3).
    let type_out = mgr
        .tool_type(
            Some("e2"),
            None,
            "tok-fixture-iframe-001",
            true,
            false,
            crate::browser::ActionSnapshotOptions {
                compact: Some(false),
                diff: Some(false),
                scope_modal: Some(false),
                include_snapshot: true,
            },
        )
        .expect("type into same-origin iframe input");
    assert!(type_out.contains("### Receipt"));
    let click_out = mgr
        .tool_click_with_settle(
            Some("e3"),
            None,
            false,
            crate::browser::ActionSnapshotOptions {
                compact: Some(false),
                diff: Some(false),
                scope_modal: Some(false),
                include_snapshot: true,
            },
            false,
            0,
        )
        .expect("click same-origin iframe button");
    assert!(click_out.contains("### Receipt"));

    // 5. Clicking a structural container ref fails closed with actionable guidance.
    let click_container_err = mgr
        .tool_click_with_settle(
            Some("c1"),
            None,
            false,
            crate::browser::ActionSnapshotOptions::default(),
            false,
            0,
        )
        .expect_err("container ref cannot be clicked");
    assert!(click_container_err.contains("structural container ref"));

    // 6. Unknown ref fails closed.
    let unknown_err = mgr
        .tool_snapshot_with_ref(32_000, None, None, None, None, Some("e999"))
        .expect_err("unknown ref must fail closed");
    assert!(unknown_err.contains("Unknown or stale snapshot ref 'e999'"));

    // 7. Detached ref fails closed cleanly.
    detached_panel.store(true, std::sync::atomic::Ordering::SeqCst);
    let detached_err = mgr
        .tool_snapshot_with_ref(32_000, None, None, None, None, Some("c1"))
        .expect_err("detached ref must fail closed");
    assert!(detached_err.contains("Stale or detached snapshot ref 'c1'"));

    drop(mgr);
    let (ax_frames, resolved_bids) = srv.join().expect("join mock server");
    assert!(ax_frames.iter().any(|f| f.as_deref() == Some("F_SAME")));
    assert!(
        !ax_frames.iter().any(|f| f.as_deref() == Some("F_CROSS")),
        "NEVER fetch AX tree of cross-origin iframe: {:?}",
        ax_frames
    );
    assert!(
        !ax_frames
            .iter()
            .any(|f| f.as_deref() == Some("F_CROSS_NESTED")),
        "NEVER descend through cross-origin iframe into nested frame: {:?}",
        ax_frames
    );
    assert!(
        !ax_frames.iter().any(|f| f.as_deref() == Some("F_SANDBOX")),
        "NEVER fetch AX tree of opaque sandboxed iframe: {:?}",
        ax_frames
    );
    assert!(resolved_bids.contains(&201));
    assert!(resolved_bids.contains(&202));
}

#[cfg(unix)]
#[test]
fn frame_aware_batch_and_fill_form_isolate_distinct_js_worlds() {
    let (cli_read, srv_write) = make_unix_pipe_files();
    let (srv_read, cli_write) = make_unix_pipe_files();
    let srv = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let mut r = srv_read;
        let mut w = srv_write;
        let mut acc: Vec<u8> = Vec::new();
        let mut buf = [0u8; 4096];
        let mut call_arg_oid_groups: Vec<Vec<String>> = Vec::new();
        loop {
            while let Some(pos) = acc.iter().position(|&b| b == 0) {
                let frame = acc.drain(..pos).collect::<Vec<u8>>();
                acc.remove(0);
                let req: Value = serde_json::from_slice(&frame).expect("cdp req");
                let id = req["id"].as_u64().expect("id");
                let method = req["method"].as_str().unwrap_or("");
                let reply = match method {
                    "DOM.resolveNode" => {
                        let bid = req["params"]["backendNodeId"].as_i64().unwrap_or(0);
                        json!({ "id": id, "result": { "object": { "objectId": format!("oid-{}", bid) } } })
                    }
                    "Runtime.callFunctionOn" => {
                        let oids: Vec<String> = req["params"]["arguments"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(|a| a.get("objectId").and_then(Value::as_str))
                            .map(ToString::to_string)
                            .collect();
                        call_arg_oid_groups.push(oids);
                        let n = req["params"]["arguments"][0]["value"]["items"]
                            .as_array()
                            .map_or(0, Vec::len);
                        let res: Vec<Value> = (0..n)
                            .map(|_| json!({ "ok": true, "verified": true, "retried": false, "actualLen": 4, "mode": "text" }))
                            .collect();
                        json!({
                            "id": id,
                            "result": { "result": { "value": { "results": res, "postCheck": { "invalidFields": [], "visibleErrors": [] } } } }
                        })
                    }
                    _ => json!({ "id": id, "result": {} }),
                };
                let mut bytes = serde_json::to_vec(&reply).expect("encode");
                bytes.push(0);
                let _ = w.write_all(&bytes);
                let _ = w.flush();
            }
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => acc.extend_from_slice(&buf[..n]),
            }
        }
        call_arg_oid_groups
    });

    let cdp = CdpPipeClient::from_pipe_files_for_test(cli_read, cli_write);
    let base = std::env::temp_dir().join(format!("sessfork_p2_world_{}", std::process::id()));
    let mut mgr = BrowserManager::new(BrowserConfig {
        moli_bin: None,
        cdp_url: None,
        initial_storage_state: None,
        output_dir: base.join("out"),
        profiles_dir: base.join("profiles"),
        default_profile: None,
        block_private_networks: false,
        upload_roots: vec![],
        max_upload_bytes: 1024 * 1024,
        enable_layout: false,
        default_compact: true,
        default_diff: true,
        guard_destructive: false,
        idle_timeout: None,
        headed_browser: None,
        handoff_enabled: false,
        handoff_timeout: Duration::from_secs(60),
        trace_ring_steps: DEFAULT_TRACE_RING_STEPS,
    });
    mgr.core.cdp = Some(cdp);

    let mut ref_map = HashMap::new();
    ref_map.insert("e1".to_string(), 101); // top frame
    ref_map.insert("e2".to_string(), 201); // F_SAME
    ref_map.insert("e3".to_string(), 202); // F_SAME
    let mut ref_frame_map = HashMap::new();
    ref_frame_map.insert("e2".to_string(), "F_SAME".to_string());
    ref_frame_map.insert("e3".to_string(), "F_SAME".to_string());

    mgr.core.tabs.push(TabState {
        trace_tab: TraceTab::default(),
        target_id: "T1".to_string(),
        session_id: "S1".to_string(),
        context_name: "default".to_string(),
        url: "http://127.0.0.1:4100/".to_string(),
        title: "Form".to_string(),
        init_script_id: None,
        installed_init_origin: None,
        ax: TabAxState {
            ref_map,
            ref_frame_map,
            has_child_frames: true,
            ..TabAxState::default()
        },
        fresh_meta: None,
        webmcp_error: None,
        staged_uploads: Vec::new(),
        last_hinted_host: None,
        pending_combobox_mismatch: None,
        consecutive_no_op: None,
        last_observed_popup_seq: 0,
        last_layout_blind_recorded_nav: None,
    });

    // 1. Batch fusion breaks cleanly between top-frame e1 and child-frame e2, while fusing e2+e3 inside F_SAME.
    let mk_type = |r: &str| BatchStep::Type {
        target: BatchTarget {
            ref_id: Some(r.to_string()),
            selector: None,
            role: None,
            text: None,
            nth: 0,
        },
        text: "val".to_string(),
        clear: true,
        submit: false,
        allow_navigation: false,
    };
    let steps = vec![mk_type("e1"), mk_type("e2"), mk_type("e3")];
    assert_eq!(mgr.compute_fusable_batch_end(&steps, 0), 1);
    assert_eq!(mgr.compute_fusable_batch_end(&steps, 1), 3);

    // 2. tool_fill_form splits e1 (top) and [e2, e3] (F_SAME) into 2 separate Runtime.callFunctionOn batches.
    let fields = parse_form_fill_fields(&json!([
        { "ref": "e1", "value": "host-val" },
        { "ref": "e2", "value": "inner-a" },
        { "ref": "e3", "value": "inner-b" }
    ]))
    .expect("parse fields");
    let receipt = mgr
        .tool_fill_form_with_settle(&fields, &[], false, false, None)
        .expect("fill form across host + same-origin iframe");
    assert!(receipt.contains("3/3"));

    drop(mgr);
    let oid_groups = srv.join().expect("join mock server");
    assert_eq!(
        oid_groups,
        vec![
            vec!["oid-101".to_string()],
            vec!["oid-201".to_string(), "oid-202".to_string()],
        ]
    );
}

#[test]
fn loop_guard_and_compact_api_receipt_respect_layout_mode() {
    let with_layout = BrowserManager::format_loop_guard_suffix_for_mode(2, true);
    assert!(with_layout.contains("LOOP_GUARD:"));
    assert!(with_layout.contains("trusted=true"));

    let zero_layout = BrowserManager::format_loop_guard_suffix_for_mode(2, false);
    assert!(zero_layout.contains("LOOP_GUARD:"));
    assert!(
        !zero_layout.contains("trusted=true"),
        "zero-layout loop guard must not suggest trusted=true: {}",
        zero_layout
    );
    assert!(zero_layout.contains("browser_network"));

    let mk_entry = |seq: u64, method: &str, url: &str, status: Option<u16>, failed: bool| {
        crate::network::NetworkEntry {
            seq,
            request_id: std::sync::Arc::from(format!("req-{}", seq)),
            method: method.to_string(),
            url: url.to_string(),
            resource_type: "Fetch".to_string(),
            status,
            mime_type: "application/json".to_string(),
            failed,
            error_text: None,
            encoded_data_length: status.map(|_| 42),
            redirected_write: None,
            finished: status.is_some(),
            request_had_auth: false,
            request_auth_header_names: Vec::new(),
            request_auth_scheme: None,
            request_custom_header_names: Vec::new(),
            request_content_type: None,
            safe_response_headers: Vec::new(),
        }
    };
    let e1 = mk_entry(
        10,
        "POST",
        "https://example.com/api/submit",
        Some(200),
        false,
    );
    let e2 = mk_entry(11, "POST", "https://example.com/api/audit", None, false);
    let e3 = mk_entry(12, "DELETE", "https://example.com/api/draft", None, true);
    let mut headers_only = e1.clone();
    headers_only.finished = false;
    let http_error = mk_entry(15, "POST", "https://example.com/status", Some(500), false);
    assert_eq!(BrowserManager::write_status(&[&e1], false), "WRITE_UNCONFIRMED");
    assert_eq!(BrowserManager::write_status(&[&e1], true), "UI_CHANGED");
    assert_eq!(BrowserManager::write_status(&[&headers_only], true), "PENDING_NETWORK");
    assert_eq!(BrowserManager::write_status(&[&http_error], true), "WRITE_FAILED");
    assert_eq!(BrowserManager::write_status(&[&e3], true), "WRITE_UNCONFIRMED");
    assert_eq!(BrowserManager::write_status(&[&e3, &http_error], false), "WRITE_UNCONFIRMED");
    let mut confirmation = http_error.clone();
    confirmation.remember_write_redirect(Some(303));
    confirmation.method = "GET".into();
    assert_eq!(BrowserManager::write_status(&[&confirmation], false), "WRITE_UNCONFIRMED");
    for mixed in [[&e2, &e3], [&e1, &http_error], [&http_error, &e1], [&e3, &e1]] {
        for changed in [true, false] {
            assert_eq!(BrowserManager::write_status(&mixed, changed), "WRITE_UNCONFIRMED");
        }
    }
    let refs = vec![&e1, &e2, &e3];
    let summary = BrowserManager::format_compact_api_list(&refs, 2);
    assert!(summary.contains("POST https://example.com/api/submit -> 200 [r10]"));
    assert!(summary.contains("POST https://example.com/api/audit -> inflight [r11]"));
    assert!(summary.contains("+1 more"));
    assert!(e3
        .format_compact_trigger_summary()
        .contains("DELETE https://example.com/api/draft -> FAILED [r12]"));

    // Background GET polling must never count as write progress (keeps NO_OP / LOOP_GUARD intact).
    let poll = mk_entry(13, "GET", "https://example.com/api/poll", None, false);
    assert!(!poll.is_write_method());
    assert!(BrowserManager::entry_still_inflight(&poll));
    assert!(e1.is_write_method() && !BrowserManager::entry_still_inflight(&e1));
    assert!(!BrowserManager::entry_still_inflight(&e3));

    // Aborted / 404 static assets stay in the lowest eviction tier; failed API calls are kept.
    let mut aborted_img = mk_entry(14, "GET", "https://cdn.example.com/a.png", None, true);
    aborted_img.resource_type = "Image".to_string();
    assert_eq!(aborted_img.eviction_priority(false), 0);
    let mut img_404 = mk_entry(15, "GET", "https://cdn.example.com/b.png", Some(404), false);
    img_404.resource_type = "Image".to_string();
    assert_eq!(img_404.eviction_priority(false), 0);
    let mut xhr_fail = mk_entry(16, "GET", "https://example.com/api/x", None, true);
    xhr_fail.resource_type = "XHR".to_string();
    assert_eq!(xhr_fail.eviction_priority(false), 2);
    assert_eq!(poll.eviction_priority(false), 1);
    assert_eq!(aborted_img.eviction_priority(true), 2);
}

#[test]
fn tab_id_scoped_activation_restore_and_open_tabs_format() {
    let mut mgr = BrowserManager::new(BrowserConfig {
        moli_bin: Some(PathBuf::from("moli")),
        cdp_url: None,
        initial_storage_state: None,
        output_dir: std::env::temp_dir(),
        profiles_dir: std::env::temp_dir().join("sessfork_test_profiles_tab_scope"),
        default_profile: None,
        block_private_networks: false,
        upload_roots: Vec::new(),
        max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
        enable_layout: false,
        default_compact: false,
        default_diff: false,
        guard_destructive: false,
        idle_timeout: None,
        headed_browser: None,
        handoff_enabled: false,
        handoff_timeout: Duration::from_secs(600),
        trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
    });

    let mk_tab = |tid: &str, sid: &str, url: &str, title: &str| TabState {
        trace_tab: TraceTab::default(),
        target_id: tid.to_string(),
        session_id: sid.to_string(),
        context_name: "default".to_string(),
        url: url.to_string(),
        title: title.to_string(),
        init_script_id: None,
        installed_init_origin: None,
        ax: TabAxState::default(),
        fresh_meta: None,
        webmcp_error: None,
        staged_uploads: Vec::new(),
        last_hinted_host: None,
        pending_combobox_mismatch: None,
        consecutive_no_op: None,
        last_observed_popup_seq: 0,
        last_layout_blind_recorded_nav: None,
    };

    mgr.core.tabs.push(mk_tab("TGT_A", "SID_A", "https://a.example/", "Site A"));
    mgr.core.tabs.push(mk_tab("TGT_B", "SID_B", "https://b.example/", "Site B"));
    mgr.core.current_tab = 1;

    let open_list = mgr.format_open_tabs();
    assert!(open_list.contains("- 0: [Site A](https://a.example/) [tabId=TGT_A]"));
    assert!(open_list.contains("- 1: (current) [Site B](https://b.example/) [tabId=TGT_B]"));
    mgr.core.tabs[0].title.clear();
    assert!(mgr.format_open_tabs().contains("[(untitled)](https://a.example/)"));

    // A stale ID cannot trigger a respawn or redirect the operation to the default tab.
    let stale = mgr.activate_tab_by_id_scoped("TGT_A").unwrap_err();
    assert!(stale.contains("Tab connection lost"));
    assert_eq!(mgr.core.current_tab, 1);
    assert!(!mgr.core.scoped_tab_active);

    // Simulate losing the connection after selecting TGT_A, before dispatch.
    let prev = mgr.activate_tab_scoped(0);
    assert_eq!(prev.as_deref(), Some("TGT_B"));
    assert_eq!(mgr.core.current_tab, 0);
    assert_eq!(mgr.current_session_id().as_deref(), Ok("SID_A"));
    assert_eq!(mgr.ensure_started(), Err(stale));

    // Even if tab 0 shifts after inserting before TGT_B, restore follows target_id.
    mgr.core.tabs.insert(
        0,
        mk_tab("TGT_PRE", "SID_PRE", "https://pre.example/", "Pre"),
    );
    mgr.restore_tab_after_scoped(prev);
    assert!(!mgr.core.scoped_tab_active);
    assert_eq!(mgr.core.current_tab, 2);
    assert_eq!(mgr.current_session_id().as_deref(), Ok("SID_B"));

    // Negative control: unknown tabId fails closed without mutating current_tab.
    let err = mgr
        .activate_tab_by_id_scoped("TGT_GONE")
        .expect_err("unknown tabId must fail closed");
    assert!(err.contains("Unknown tabId 'TGT_GONE'"));
    assert_eq!(mgr.core.current_tab, 2);

    // Action index resolution: by tabId, by index, consistent pair, conflicting pair, missing.
    assert_eq!(
        mgr.resolve_tab_index_for_action("select", None, Some("TGT_A"), false),
        Ok(1)
    );
    assert_eq!(
        mgr.resolve_tab_index_for_action("select", Some(1), Some("TGT_A"), false),
        Ok(1)
    );
    let conflict = mgr
        .resolve_tab_index_for_action("select", Some(0), Some("TGT_A"), false)
        .expect_err("conflicting tabId and index must error");
    assert!(conflict.contains("Conflicting"));
    let missing_select = mgr
        .resolve_tab_index_for_action("select", None, None, false)
        .expect_err("select without tabId or index must error");
    assert!(missing_select.contains("requires 'tabId' or 'index'"));
    assert_eq!(
        mgr.resolve_tab_index_for_action("close", None, None, true),
        Ok(2)
    );
    assert!(mgr
        .resolve_tab_index_for_action("close", None, Some("TGT_GONE"), true)
        .is_err());

    // Normal navigation can reuse a remembered profile tab. A new tab needs
    // a fresh CDP target and must fail here rather than returning the old index.
    mgr.core.tabs[1].context_name = "profile:demo".to_string();
    let profile = LoadedProfile {
        config: serde_json::from_value(json!({"name":"demo"})).unwrap(),
        proxy: None,
        state_path: PathBuf::new(),
    };
    assert_eq!(mgr.navigation_profile_tab(&profile, false), Ok(1));
    assert!(mgr.navigation_profile_tab(&profile, true).is_err());
    assert_eq!(mgr.core.tabs[1].url, "https://a.example/");
    assert_eq!(mgr.core.current_tab, 2);

    mgr.core.tabs[2].context_name = "isolated-B".to_string();
    let opts = NavigateCallOptions { new_tab: true, ..Default::default() };
    let err = mgr.tool_navigate_with_options("about:blank", &opts).unwrap_err();
    assert!(err.contains("Tab connection lost"));
    assert_eq!(mgr.current_session_id().as_deref(), Ok("SID_B"));
}

#[test]
fn zero_layout_virtual_list_probe_parsing_and_header_insertion() {
    assert_eq!(
        BrowserManager::parse_virtual_list_blind_probe(&json!({ "blind": false, "reason": "" })),
        None
    );
    assert_eq!(
        BrowserManager::parse_virtual_list_blind_probe(&json!({
            "blind": true,
            "reason": "timeline/virtual-list skeleton rendered 0 items"
        })),
        Some("timeline/virtual-list skeleton rendered 0 items".to_string())
    );

    let hint1 = BrowserManager::format_zero_layout_virtual_list_hint(
        "timeline/virtual-list skeleton rendered 0 items",
        false,
    );
    assert!(hint1.starts_with("- Layout Hint: WARN:"));
    assert!(hint1.contains("sessfork-browser"));
    assert!(hint1.contains("--layout"));
    assert!(!hint1.contains("needsLayout=true"));

    let hint2 = BrowserManager::format_zero_layout_virtual_list_hint(
        "virtualized list container rendered 0 items",
        true,
    );
    assert!(hint2.contains("needsLayout=true"));

    let mut page =
        "### Page\n- Page URL: https://x.com/wasabi1029\n- Page Title: X\n\n### Snapshot\n```yaml\n- heading \"X\"\n```\n"
            .to_string();
    BrowserManager::insert_header_lines(&mut page, &hint1);
    assert!(page.contains("- Page Title: X\n- Layout Hint: WARN:"));
    assert!(page.contains("\n\n### Snapshot\n"));
}

#[test]
fn upload_transport_closed_annotation_only_triggers_for_large_files_on_moli() {
    let base = "CDP transport is closed (moli exited with code 0)".to_string();
    // Positive: managed Moli + >=16 MiB file + CDP transport closed adds actionable hint.
    let large_moli =
        BrowserManager::annotate_upload_transport_error(base.clone(), 16 * 1024 * 1024, true);
    assert!(large_moli.starts_with(&base));
    assert!(large_moli.contains(">=16 MiB"));
    assert!(large_moli.contains("sessfork-browser"));

    // Negative controls: <16 MiB, external Chromium (--cdp-url), or unrelated errors stay unchanged.
    assert_eq!(
        BrowserManager::annotate_upload_transport_error(
            base.clone(),
            16 * 1024 * 1024 - 1,
            true
        ),
        base
    );
    assert_eq!(
        BrowserManager::annotate_upload_transport_error(base.clone(), 50 * 1024 * 1024, false),
        base
    );
    let other = "CDP DOM.setFileInputFiles error: Node not found".to_string();
    assert_eq!(
        BrowserManager::annotate_upload_transport_error(other.clone(), 50 * 1024 * 1024, true),
        other
    );
}

fn make_hook_test_manager(guard_destructive: bool, ephemeral_default: bool) -> BrowserManager {
    let base = std::env::temp_dir().join(format!(
        "sessfork_hook_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let mut mgr = BrowserManager::new(BrowserConfig {
        moli_bin: Some(PathBuf::from("nonexistent_moli_for_hook_test")),
        cdp_url: None,
        initial_storage_state: None,
        output_dir: base.join("out"),
        profiles_dir: base.join("profiles"),
        default_profile: ephemeral_default.then(|| "ephem".to_string()),
        block_private_networks: false,
        upload_roots: Vec::new(),
        max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
        enable_layout: false,
        default_compact: false,
        default_diff: false,
        guard_destructive,
        idle_timeout: None,
        headed_browser: None,
        handoff_enabled: false,
        handoff_timeout: Duration::from_secs(600),
        trace_ring_steps: DEFAULT_TRACE_RING_STEPS,
    });
    mgr.core.default_profile_ephemeral = ephemeral_default;
    mgr.core.tabs.push(TabState {
        trace_tab: mgr.trace.new_tab(),
        target_id: "T_HOOK".to_string(),
        session_id: "S_HOOK".to_string(),
        context_name: "default".to_string(),
        url: "https://hook.example/settings".to_string(),
        title: "Settings".to_string(),
        init_script_id: None,
        installed_init_origin: None,
        ax: TabAxState::default(),
        fresh_meta: None,
        webmcp_error: None,
        staged_uploads: Vec::new(),
        last_hinted_host: None,
        pending_combobox_mismatch: None,
        consecutive_no_op: None,
        last_observed_popup_seq: 0,
        last_layout_blind_recorded_nav: None,
    });
    mgr
}

#[test]
fn action_hook_guard_hook_tab_init_dialog_policy_and_teardown() {
    let disabled = GuardHook::new(false);
    assert!(!disabled.enabled());
    assert!(disabled.tab_init_commands("S1").is_empty());

    let mut enabled = GuardHook::new(true);
    assert!(enabled.enabled());
    let init_cmds = enabled.tab_init_commands("S1");
    assert_eq!(init_cmds.len(), 1);
    assert_eq!(init_cmds[0].0, "Page.addScriptToEvaluateOnNewDocument");
    let src = init_cmds[0].1["source"].as_str().expect("fence source");
    assert_eq!(
        src,
        crate::guard::build_runtime_fence_init_js(enabled.token()),
        "runtime fence init script must match GuardHook's CSPRNG token"
    );
    let enabled_other = GuardHook::new(true);
    assert_ne!(
        enabled.token(),
        enabled_other.token(),
        "distinct GuardHook instances must generate unique CSPRNG tokens"
    );

    let confirm_dlg = ActiveJsDialog {
        seq: 1,
        dialog_type: "confirm".to_string(),
        message: "Delete workspace permanently?".to_string(),
        default_prompt: String::new(),
    };
    let alert_dlg = ActiveJsDialog {
        seq: 2,
        dialog_type: "alert".to_string(),
        message: "Saved".to_string(),
        default_prompt: String::new(),
    };
    // Guarded: non-alert confirmation is blocked; Escape cancel & alert confirm remain allowed.
    assert_eq!(
        enabled.resolve_dialog_key_decision("Enter", &confirm_dlg),
        Err("guard_blocked")
    );
    assert_eq!(
        enabled.resolve_dialog_key_decision(" ", &confirm_dlg),
        Err("guard_blocked")
    );
    assert_eq!(
        enabled.resolve_dialog_key_decision("Escape", &confirm_dlg),
        Ok(false)
    );
    assert_eq!(
        enabled.resolve_dialog_key_decision("Enter", &alert_dlg),
        Ok(true)
    );
    assert_eq!(
        enabled.resolve_dialog_key_decision("Tab", &confirm_dlg),
        Err("unsupported_key")
    );
    // Unguarded: Enter confirms confirm dialogs cleanly.
    assert_eq!(
        disabled.resolve_dialog_key_decision("Enter", &confirm_dlg),
        Ok(true)
    );

    // Teardown resets pending armed state cleanly.
    let mgr = make_hook_test_manager(true, false);
    enabled.set_arm_window_ms(5_000);
    enabled.set_press_key("Enter");
    enabled.on_teardown(&mgr.core);
    assert!(!enabled.was_armed_for_action());
}

#[cfg(unix)]
#[test]
fn action_hook_guard_hook_short_circuits_pre_gate_and_drains_runtime_fence() {
    use std::io::Read;
    use std::os::unix::io::FromRawFd;

    fn pipe_pair() -> (fs::File, fs::File) {
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: pipe() returns two fresh owned file descriptors.
        unsafe { (fs::File::from_raw_fd(fds[0]), fs::File::from_raw_fd(fds[1])) }
    }

    let (cli_read, mut srv_write) = pipe_pair();
    let (mut srv_read, cli_write) = pipe_pair();

    let srv = thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut eval_count = 0usize;
        loop {
            match srv_read.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    while let Some(pos) = buf.iter().position(|&b| b == 0) {
                        let raw: Vec<u8> = buf.drain(..=pos).collect();
                        let frame = &raw[..raw.len() - 1];
                        if frame.is_empty() {
                            continue;
                        }
                        let msg: Value = serde_json::from_slice(frame).expect("cdp json");
                        let id = msg.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
                        eval_count += 1;
                        let result = match eval_count {
                            // 1st call: PressKey pre_gate returns guardBlocked -> must short-circuit.
                            1 => json!({
                                "result": {
                                    "value": {
                                        "guardBlocked": {
                                            "kind": "destructive",
                                            "targetSummary": "Delete Account",
                                            "signal": "button_text_delete",
                                            "dirtyControls": 0
                                        }
                                    }
                                }
                            }),
                            // 2nd call: PressKey pre_gate arms runtime fence without pre-gate block.
                            2 => json!({ "result": { "value": { "armed": true } } }),
                            // 3rd call: after_dispatch drains runtime fence intercept.
                            _ => json!({
                                "result": {
                                    "value": [{
                                        "kind": "destructive_fetch",
                                        "targetSummary": "DELETE /api/account",
                                        "signal": "fetch_delete_blocked",
                                        "dirtyControls": 1
                                    }]
                                }
                            }),
                        };
                        let mut resp =
                            serde_json::to_vec(&json!({ "id": id, "result": result }))
                                .expect("serialize");
                        resp.push(0);
                        srv_write.write_all(&resp).expect("write");
                        srv_write.flush().expect("flush");
                    }
                }
            }
        }
    });

    let mut mgr = make_hook_test_manager(true, false);
    mgr.core.cdp = Some(CdpPipeClient::from_pipe_files_for_test(cli_read, cli_write));

    let meta = ActionMeta {
        tool_name: "browser_press_key",
        action_label: "browser_press_key(Enter)",
        kind: ActionKind::PressKey,
        session_id: "S_HOOK",
        before_url: "https://hook.example/settings",
        prev_net_seq: 0,
        prev_load_seqs: (0, 0),
    };

    // Pass 1: Pre-gate short-circuits without dispatching key events.
    mgr.guard.set_press_key("Enter");
    let decision = mgr
        .guard
        .before_action(&mut mgr.core, &meta)
        .expect("pre_gate decision");
    match decision {
        PreActionDecision::ShortCircuit(ActionBlock::Guarded(intercept)) => {
            assert_eq!(intercept.layer, "pre_gate");
            assert_eq!(intercept.signal, "button_text_delete");
        }
        other => panic!("expected pre_gate ShortCircuit, got {:?}", other),
    }

    // Pass 2: Pre-gate arms fence, then after_dispatch drains runtime_fence intercept into `blocked`.
    mgr.guard.set_press_key("Enter");
    let decision2 = mgr
        .guard
        .before_action(&mut mgr.core, &meta)
        .expect("arm decision");
    assert_eq!(decision2, PreActionDecision::Continue);
    assert!(mgr.guard.was_armed_for_action());

    let mut blocked: Option<ActionBlock> = None;
    let mut evidence = ActionEvidence::default();
    mgr.guard.after_dispatch(
        &mut mgr.core,
        &meta,
        &mut blocked,
        &mut evidence,
        false,
        true,
    );
    match blocked {
        Some(ActionBlock::Guarded(intercept)) => {
            assert_eq!(intercept.layer, "runtime_fence");
            assert_eq!(intercept.signal, "fetch_delete_blocked");
        }
        other => panic!("expected runtime_fence intercept, got {:?}", other),
    }

    mgr.core.cdp.take();
    let _ = srv.join();
}

#[test]
fn action_hook_trace_hook_records_step_and_purges_ephemeral_on_teardown() {
    let mut mgr = make_hook_test_manager(false, true);
    mgr.trace
        .paused_waits
        .insert(42, Instant::now() + Duration::from_secs(60));

    let meta = ActionMeta {
        tool_name: "browser_click",
        action_label: "browser_click(e1)",
        kind: ActionKind::Click { trusted: false },
        session_id: "S_HOOK",
        before_url: "https://hook.example/settings",
        prev_net_seq: 0,
        prev_load_seqs: (0, 0),
    };
    mgr.trace.prepare_tool_call(&json!({ "ref": "e1" }));
    assert_eq!(
        mgr.trace
            .before_action(&mut mgr.core, &meta)
            .expect("trace before_action"),
        PreActionDecision::Continue
    );
    let ok_receipt = Ok("### Page\n- Page URL: https://hook.example/settings\n".to_string());
    mgr.trace.after_receipt(
        &mut mgr.core,
        &meta,
        Duration::from_millis(12),
        &ok_receipt,
    );

    let summary_before = mgr
        .trace
        .recorder
        .format_summary("default", true, 10, Some("https://hook.example/settings"));
    assert!(
        summary_before.contains("browser_click"),
        "expected recorded click step in ephemeral ring, got: {}",
        summary_before
    );
    assert!(!mgr.trace.paused_waits.is_empty());

    // Teardown must clear paused_waits and purge ephemeral rings (Invariant #10).
    mgr.trace.on_teardown(&mgr.core);
    assert!(mgr.trace.paused_waits.is_empty());
    let summary_after = mgr
        .trace
        .recorder
        .format_summary("default", true, 10, Some("https://hook.example/settings"));
    assert!(
        !summary_after.contains("browser_click"),
        "ephemeral ring must be purged on teardown, got: {}",
        summary_after
    );
}

#[test]
fn action_hook_pipeline_preserves_order_and_short_circuits_downstream_hooks() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockActionHook<'a> {
        tag: &'static str,
        seq: &'a AtomicUsize,
        events: Vec<(usize, &'static str)>,
        short_circuit: bool,
        init_cmd: Option<&'static str>,
    }

    impl<'a> MockActionHook<'a> {
        fn new(
            tag: &'static str,
            seq: &'a AtomicUsize,
            short_circuit: bool,
            init_cmd: Option<&'static str>,
        ) -> Self {
            Self {
                tag,
                seq,
                events: Vec::new(),
                short_circuit,
                init_cmd,
            }
        }

        fn push(&mut self, stage: &'static str) {
            let n = self.seq.fetch_add(1, Ordering::Relaxed);
            self.events.push((n, stage));
        }
    }

    impl ActionHook for MockActionHook<'_> {
        fn tab_init_commands(&self, _session_id: &str) -> Vec<(&'static str, Value)> {
            self.init_cmd
                .map(|m| vec![(m, json!({ "hook": self.tag }))])
                .unwrap_or_default()
        }

        fn before_action(
            &mut self,
            _core: &mut BrowserCore,
            _meta: &ActionMeta<'_>,
        ) -> Result<PreActionDecision, String> {
            self.push("before");
            if self.short_circuit {
                Ok(PreActionDecision::ShortCircuit(ActionBlock::DomState(
                    format!("blocked_by_{}", self.tag),
                )))
            } else {
                Ok(PreActionDecision::Continue)
            }
        }

        fn after_dispatch(
            &mut self,
            _core: &mut BrowserCore,
            _meta: &ActionMeta<'_>,
            _blocked: &mut Option<ActionBlock>,
            _evidence: &mut ActionEvidence,
            _page_reloaded: bool,
            _should_settle: bool,
        ) {
            self.push("after_dispatch");
        }

        fn after_receipt(
            &mut self,
            _core: &mut BrowserCore,
            _meta: &ActionMeta<'_>,
            _elapsed: Duration,
            _outcome: &Result<String, String>,
        ) {
            self.push("after_receipt");
        }

        fn on_teardown(&mut self, _core: &BrowserCore) {
            self.push("teardown");
        }
    }

    let mut mgr = make_hook_test_manager(false, false);
    let meta = ActionMeta {
        tool_name: "browser_click",
        action_label: "browser_click(e1)",
        kind: ActionKind::Click { trusted: false },
        session_id: "S_HOOK",
        before_url: "https://hook.example/settings",
        prev_net_seq: 1,
        prev_load_seqs: (2, 3),
    };

    // 1. Pass-through pipeline: verify strict hook ordering across all 5 lifecycle stages.
    let clock = AtomicUsize::new(0);
    let mut pair = HookPair(
        MockActionHook::new("first", &clock, false, Some("Custom.initA")),
        MockActionHook::new("second", &clock, false, Some("Custom.initB")),
    );
    let init_cmds = pair.tab_init_commands("S_HOOK");
    assert_eq!(init_cmds.len(), 2);
    assert_eq!(init_cmds[0].0, "Custom.initA");
    assert_eq!(init_cmds[1].0, "Custom.initB");

    assert_eq!(
        pair.before_action(&mut mgr.core, &meta).expect("before"),
        PreActionDecision::Continue
    );
    let mut blocked = None;
    let mut evidence = ActionEvidence::default();
    pair.after_dispatch(&mut mgr.core, &meta, &mut blocked, &mut evidence, false, false);
    pair.after_receipt(
        &mut mgr.core,
        &meta,
        Duration::from_millis(5),
        &Ok("ok".to_string()),
    );
    pair.on_teardown(&mgr.core);

    assert_eq!(
        pair.0.events,
        vec![
            (0, "before"),
            (2, "after_dispatch"),
            (4, "after_receipt"),
            (6, "teardown")
        ]
    );
    assert_eq!(
        pair.1.events,
        vec![
            (1, "before"),
            (3, "after_dispatch"),
            (5, "after_receipt"),
            (7, "teardown")
        ]
    );

    // 2. Short-circuit semantics: when first hook returns ShortCircuit, second hook never runs.
    let sc_clock = AtomicUsize::new(0);
    let mut sc_pair = HookPair(
        MockActionHook::new("gate", &sc_clock, true, None),
        MockActionHook::new("downstream", &sc_clock, false, None),
    );
    let sc_decision = sc_pair
        .before_action(&mut mgr.core, &meta)
        .expect("short-circuit decision");
    assert_eq!(
        sc_decision,
        PreActionDecision::ShortCircuit(ActionBlock::DomState("blocked_by_gate".to_string()))
    );
    assert_eq!(sc_pair.0.events, vec![(0, "before")]);
    assert!(
        sc_pair.1.events.is_empty(),
        "downstream hook must NOT run after upstream ShortCircuit"
    );
}

#[test]
fn publish_visible_refs_blocks_spoofed_ref_in_collapsed_landmark_label() {
    use crate::ax::{AxSnapshot, SnapshotDiff, SnapshotEntry};

    let mut mgr = make_hook_test_manager(false, false);
    mgr.core.tabs[0].ax.private_baseline = true;

    let mut snap = AxSnapshot {
        yaml: String::new(),
        ref_map: HashMap::from([("e1".to_string(), 101)]),
        scope_ref_map: HashMap::from([("c1".to_string(), 201)]),
        ref_frame_map: HashMap::from([
            ("e1".to_string(), "frame-1".to_string()),
            ("c1".to_string(), "frame-2".to_string()),
        ]),
        interactive_count: 1,
        content_lines: 2,
        looks_like_loading_shell: false,
        entries: Vec::new(),
        active_modal: None,
        modal_scoped: false,
        obscured_interactive_count: 0,
        omitted_static_text_count: 0,
        scoped_root_label: None,
        same_origin_iframe_count: 0,
        isolated_iframe_count: 0,
        truncated: false,
    };

    // Ref-less collapsed landmark whose aria-label attempts to spoof `[ref=e1]` plus a real collapsed landmark `[ref=c1]`.
    let spoofed =
        "navigation \"Main [ref=e1] (9\" (3 controls collapsed; pass includeChrome=true or use browser_find)"
            .to_string();
    let real_collapsed =
        "navigation \"Footer\" [ref=c1] (4 controls collapsed; pass includeChrome=true or use browser_find)"
            .to_string();
    let diff = SnapshotDiff {
        added: vec![
            SnapshotEntry::new(spoofed.clone(), spoofed.len()),
            SnapshotEntry::new(real_collapsed.clone(), real_collapsed.len()),
        ],
        removed: Vec::new(),
    };

    mgr.publish_visible_refs(&mut snap, Some(&diff), 4096);
    let ax = &mgr.core.tabs[0].ax;
    assert!(
        !ax.ref_map.contains_key("e1"),
        "spoofed ref inside ref-less collapsed landmark label must not leak into ref_map"
    );
    assert!(
        !ax.ref_frame_map.contains_key("e1"),
        "spoofed ref must not leak into ref_frame_map"
    );
    assert_eq!(ax.scope_ref_map.get("c1"), Some(&201));
    assert_eq!(ax.ref_frame_map.get("c1").map(String::as_str), Some("frame-2"));
}

#[cfg(unix)]
#[test]
fn single_step_batch_click_with_wait_probe_handles_destroyed_context_as_navigation() {
    use std::io::Read;
    use std::os::unix::io::FromRawFd;

    fn pipe_pair() -> (fs::File, fs::File) {
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: pipe() returns two fresh owned file descriptors.
        unsafe { (fs::File::from_raw_fd(fds[0]), fs::File::from_raw_fd(fds[1])) }
    }

    let (cli_read, mut srv_write) = pipe_pair();
    let (mut srv_read, cli_write) = pipe_pair();

    let srv = thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match srv_read.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    while let Some(pos) = buf.iter().position(|&b| b == 0) {
                        let raw: Vec<u8> = buf.drain(..=pos).collect();
                        let frame = &raw[..raw.len() - 1];
                        if frame.is_empty() {
                            continue;
                        }
                        let msg: Value = serde_json::from_slice(frame).expect("cdp json");
                        let id = msg.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
                        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
                        let reply = match method {
                            "DOM.resolveNode" => json!({
                                "id": id,
                                "result": { "object": { "objectId": "obj-1" } }
                            }),
                            "Runtime.callFunctionOn" => json!({
                                "id": id,
                                "error": {
                                    "code": -32000,
                                    "message": "Execution context was destroyed."
                                }
                            }),
                            "Runtime.evaluate" => {
                                let expr = msg
                                    .pointer("/params/expression")
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                if expr.contains("document.title") {
                                    json!({
                                        "id": id,
                                        "result": {
                                            "result": {
                                                "value": {
                                                    "url": "https://hook.example/dashboard",
                                                    "title": "Dashboard",
                                                    "readyState": "complete"
                                                }
                                            }
                                        }
                                    })
                                } else {
                                    json!({
                                        "id": id,
                                        "result": {
                                            "result": {
                                                "value": {
                                                    "done": true,
                                                    "reason": "Text appeared: 'Dashboard ready'."
                                                }
                                            }
                                        }
                                    })
                                }
                            }
                            "Page.getFrameTree" => json!({
                                "id": id,
                                "result": {
                                    "frameTree": {
                                        "frame": {
                                            "id": "top-frame",
                                            "url": "https://hook.example/dashboard"
                                        }
                                    }
                                }
                            }),
                            "Accessibility.getFullAXTree" => json!({
                                "id": id,
                                "result": {
                                    "nodes": [
                                        { "nodeId": "1", "role": { "value": "RootWebArea" }, "childIds": ["2"] },
                                        { "nodeId": "2", "role": { "value": "StaticText" }, "name": { "value": "Dashboard ready" } }
                                    ]
                                }
                            }),
                            _ => json!({ "id": id, "result": {} }),
                        };
                        let mut out = serde_json::to_vec(&reply).expect("serialize");
                        out.push(0);
                        srv_write.write_all(&out).expect("write");
                        srv_write.flush().expect("flush");
                    }
                }
            }
        }
    });

    let mut mgr = make_hook_test_manager(false, false);
    mgr.core.tabs[0].ax.ref_map.insert("e1".to_string(), 42);
    mgr.core.cdp = Some(CdpPipeClient::from_pipe_files_for_test(cli_read, cli_write));

    let steps = vec![
        BatchStep::Click {
            target: BatchTarget {
                ref_id: Some("e1".to_string()),
                selector: None,
                role: None,
                text: None,
                nth: 0,
            },
            allow_navigation: true,
        },
        BatchStep::WaitFor {
            text: Some("Dashboard ready".to_string()),
            text_gone: None,
            any_text: Vec::new(),
            download: false,
            seconds: Some(1.0),
        },
    ];
    let (resp, outcome) = mgr
        .tool_batch(
            &steps,
            crate::browser::ActionSnapshotOptions {
                compact: Some(true),
                diff: Some(false),
                scope_modal: None,
                include_snapshot: true,
            },
        )
        .expect("destroyed context during awaited click must be treated as navigation");
    assert_eq!(outcome, BatchOutcome::Complete);
    assert!(resp.contains("click(e1) -> OK (navigated)"), "{resp}");
    assert!(resp.contains("Dashboard ready"), "{resp}");

    mgr.core.cdp = None;
    let _ = srv.join();
}

#[cfg(unix)]
#[test]
fn action_snapshot_false_skips_ax_tree_and_returns_receipt_only() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::fd::OwnedFd;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    let (srv_read, cli_write) = std::io::pipe().expect("pipe1");
    let (cli_read, mut srv_write) = std::io::pipe().expect("pipe2");
    let cli_read_file = fs::File::from(OwnedFd::from(cli_read));
    let cli_write_file = fs::File::from(OwnedFd::from(cli_write));
    let ax_calls = Arc::new(AtomicUsize::new(0));
    let ax_calls_srv = Arc::clone(&ax_calls);

    let srv = std::thread::spawn(move || {
        let mut reader = BufReader::new(srv_read);
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match reader.read_until(0, &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if buf.last() == Some(&0) {
                        buf.pop();
                    }
                    if let Ok(req) = serde_json::from_slice::<Value>(&buf) {
                        let id = req.get("id").and_then(Value::as_u64).unwrap_or(0);
                        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                        let reply = match method {
                            "Accessibility.getFullAXTree" => {
                                ax_calls_srv.fetch_add(1, Ordering::SeqCst);
                                json!({
                                    "id": id,
                                    "result": {
                                        "nodes": [
                                            { "nodeId": "1", "role": { "value": "RootWebArea" }, "childIds": ["2"] },
                                            { "nodeId": "2", "role": { "value": "button" }, "name": { "value": "Like" } }
                                        ]
                                    }
                                })
                            }
                            "Runtime.evaluate" => {
                                let expr = req
                                    .pointer("/params/expression")
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                if expr.contains("document.readyState") {
                                    json!({
                                        "id": id,
                                        "result": {
                                            "result": {
                                                "value": {
                                                    "url": "https://x.com/wasabi1029/status/123",
                                                    "title": "Post / X",
                                                    "readyState": "complete"
                                                }
                                            }
                                        }
                                    })
                                } else if expr.contains("querySelector") {
                                    json!({
                                        "id": id,
                                        "result": { "result": { "objectId": "obj-like" } }
                                    })
                                } else {
                                    json!({
                                        "id": id,
                                        "result": { "result": { "value": "ok" } }
                                    })
                                }
                            }
                            "Page.getFrameTree" => json!({
                                "id": id,
                                "result": {
                                    "frameTree": {
                                        "frame": {
                                            "id": "frame-top",
                                            "url": "https://x.com/wasabi1029/status/123"
                                        }
                                    }
                                }
                            }),
                            "DOM.getDocument" => json!({
                                "id": id,
                                "result": { "root": { "nodeId": 1 } }
                            }),
                            "DOM.querySelector" => json!({
                                "id": id,
                                "result": { "nodeId": 7 }
                            }),
                            "DOM.resolveNode" => json!({
                                "id": id,
                                "result": { "object": { "objectId": "obj-like" } }
                            }),
                            "Runtime.callFunctionOn" => json!({
                                "id": id,
                                "result": { "result": { "value": { "blocked": null } } }
                            }),
                            _ => json!({ "id": id, "result": {} }),
                        };
                        let mut out = serde_json::to_vec(&reply).expect("serialize");
                        out.push(0);
                        srv_write.write_all(&out).expect("write");
                        srv_write.flush().expect("flush");
                    }
                }
            }
        }
    });

    let mut mgr = make_hook_test_manager(false, false);
    mgr.core.cdp = Some(CdpPipeClient::from_pipe_files_for_test(
        cli_read_file,
        cli_write_file,
    ));

    // 1. snapshot=false on browser_click skips Accessibility.getFullAXTree completely.
    // Here the initial tab URL ("https://hook.example/settings") changes to x.com,
    // so observable navigation yields OK | URL changed: ... | snapshot omitted.
    let click_resp = mgr
        .tool_click_with_settle(
            None,
            Some("[data-testid='like']"),
            false,
            crate::browser::ActionSnapshotOptions {
                compact: Some(true),
                diff: Some(true),
                scope_modal: None,
                include_snapshot: false,
            },
            false,
            0,
        )
        .expect("click with snapshot=false");
    assert_eq!(
        ax_calls.load(Ordering::SeqCst),
        0,
        "snapshot=false must not fetch AXTree"
    );
    assert!(click_resp.contains("### Page"), "{click_resp}");
    assert!(click_resp.contains("### Receipt\nOK | URL changed:"), "{click_resp}");
    assert!(click_resp.contains("snapshot omitted"), "{click_resp}");
    assert!(!click_resp.contains("### Snapshot"), "{click_resp}");
    assert!(!click_resp.contains("### Diff"), "{click_resp}");

    // 1b. snapshot=false on browser_type (same URL, 0 observable changes) skips AXTree
    // and emits DISPATCHED (not OK) so unverified actions never pollute learning/playbooks.
    let type_resp = mgr
        .tool_type(
            None,
            Some("[data-testid='tweetTextarea_0']"),
            "hello world",
            true,
            false,
            crate::browser::ActionSnapshotOptions {
                compact: Some(true),
                diff: Some(true),
                scope_modal: None,
                include_snapshot: false,
            },
        )
        .expect("type with snapshot=false");
    assert_eq!(
        ax_calls.load(Ordering::SeqCst),
        0,
        "type snapshot=false must not fetch AXTree"
    );
    assert!(
        type_resp.contains("### Receipt\nDISPATCHED |"),
        "same-page zero-change snapshot=false must emit DISPATCHED: {type_resp}"
    );
    assert!(!BrowserManager::action_allows_learning(&type_resp));
    assert!(type_resp.contains("snapshot omitted"), "{type_resp}");
    assert!(!type_resp.contains("### Snapshot"), "{type_resp}");
    assert!(!type_resp.contains("### Diff"), "{type_resp}");

    // 2. snapshot=false on browser_batch (same URL, 0 observable changes) also skips AXTree,
    // emits DISPATCHED, and reports BatchOutcome::Incomplete so savePlaybook/ok_count stay clean.
    let batch_steps = vec![BatchStep::Click {
        target: BatchTarget {
            ref_id: None,
            selector: Some("[data-testid='like']".to_string()),
            role: None,
            text: None,
            nth: 0,
        },
        allow_navigation: false,
    }];
    let (batch_resp, outcome) = mgr
        .tool_batch(
            &batch_steps,
            crate::browser::ActionSnapshotOptions {
                compact: Some(true),
                diff: Some(true),
                scope_modal: None,
                include_snapshot: false,
            },
        )
        .expect("batch with snapshot=false");
    assert_eq!(outcome, BatchOutcome::Incomplete);
    assert_eq!(
        ax_calls.load(Ordering::SeqCst),
        0,
        "batch snapshot=false must not fetch AXTree"
    );
    assert!(batch_resp.contains("### Batch"), "{batch_resp}");
    assert!(
        batch_resp.contains("### Receipt\nDISPATCHED |"),
        "unverified batch snapshot=false must emit DISPATCHED: {batch_resp}"
    );
    assert!(!BrowserManager::action_allows_learning(&batch_resp));
    assert!(batch_resp.contains("snapshot omitted"), "{batch_resp}");
    assert!(!batch_resp.contains("### Snapshot"), "{batch_resp}");
    assert!(!batch_resp.contains("### Diff"), "{batch_resp}");

    // 3. Control: default snapshot=true still fetches AXTree and returns snapshot.
    let default_resp = mgr
        .tool_click_with_settle(
            None,
            Some("[data-testid='like']"),
            false,
            crate::browser::ActionSnapshotOptions::default(),
            false,
            0,
        )
        .expect("click with default snapshot=true");
    assert!(
        ax_calls.load(Ordering::SeqCst) > 0,
        "default snapshot=true must still fetch AXTree"
    );
    assert!(default_resp.contains("### Snapshot"), "{default_resp}");

    mgr.core.cdp = None;
    let _ = srv.join();
}

#[cfg(unix)]
#[test]
fn action_snapshot_false_p1_p2_invariants() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::fd::OwnedFd;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    let (srv_read, cli_write) = std::io::pipe().expect("pipe1");
    let (cli_read, mut srv_write) = std::io::pipe().expect("pipe2");
    let cli_read_file = fs::File::from(OwnedFd::from(cli_read));
    let cli_write_file = fs::File::from(OwnedFd::from(cli_write));
    // Phase 0: same-page https://app.example/a (no network error)
    // Phase 1: navigate to https://app.example/b (no network error)
    // Phase 2: navigate to https://app.example/c + background POST 500 after dispatch
    // Phase 3: stay on https://app.example/c + direct POST 500 (0 UI progress -> WRITE_FAILED)
    let phase = Arc::new(AtomicUsize::new(0));
    let phase_srv = Arc::clone(&phase);

    let srv = std::thread::spawn(move || {
        let mut reader = BufReader::new(srv_read);
        let mut buf = Vec::new();
        let mut net_req_id = 0usize;
        let send_msg = |writer: &mut std::io::PipeWriter, msg: &Value| {
            let mut out = serde_json::to_vec(msg).expect("serialize");
            out.push(0);
            writer.write_all(&out).expect("write");
            writer.flush().expect("flush");
        };
        loop {
            buf.clear();
            match reader.read_until(0, &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if buf.last() == Some(&0) {
                        buf.pop();
                    }
                    if let Ok(req) = serde_json::from_slice::<Value>(&buf) {
                        let id = req.get("id").and_then(Value::as_u64).unwrap_or(0);
                        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                        let cur_phase = phase_srv.load(Ordering::SeqCst);
                        let cur_url = match cur_phase {
                            0 => "https://app.example/a",
                            1 => "https://app.example/b",
                            _ => "https://app.example/c",
                        };
                        let reply = match method {
                            "Runtime.evaluate" => {
                                let expr = req
                                    .pointer("/params/expression")
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                if expr.contains("document.readyState") {
                                    if cur_phase == 2 || cur_phase == 3 {
                                        net_req_id += 1;
                                        let rid = format!("bg-err-{net_req_id}");
                                        send_msg(
                                            &mut srv_write,
                                            &json!({
                                                "method": "Network.requestWillBeSent",
                                                "sessionId": "S_HOOK",
                                                "params": {
                                                    "requestId": rid,
                                                    "type": "Fetch",
                                                    "request": {
                                                        "method": "POST",
                                                        "url": "https://app.example/api/telemetry"
                                                    }
                                                }
                                            }),
                                        );
                                        send_msg(
                                            &mut srv_write,
                                            &json!({
                                                "method": "Network.responseReceived",
                                                "sessionId": "S_HOOK",
                                                "params": {
                                                    "requestId": rid,
                                                    "type": "Fetch",
                                                    "response": {
                                                        "url": "https://app.example/api/telemetry",
                                                        "status": 500,
                                                        "mimeType": "application/json",
                                                        "headers": {}
                                                    }
                                                }
                                            }),
                                        );
                                        send_msg(
                                            &mut srv_write,
                                            &json!({
                                                "method": "Network.loadingFinished",
                                                "sessionId": "S_HOOK",
                                                "params": {
                                                    "requestId": rid,
                                                    "encodedDataLength": 64.0
                                                }
                                            }),
                                        );
                                    }
                                    json!({
                                        "id": id,
                                        "result": {
                                            "result": {
                                                "value": {
                                                    "url": cur_url,
                                                    "title": "App",
                                                    "readyState": "complete"
                                                }
                                            }
                                        }
                                    })
                                } else if expr.contains("querySelector") {
                                    json!({
                                        "id": id,
                                        "result": { "result": { "objectId": "obj-btn" } }
                                    })
                                } else {
                                    json!({
                                        "id": id,
                                        "result": { "result": { "value": "ok" } }
                                    })
                                }
                            }
                            "Page.getFrameTree" => json!({
                                "id": id,
                                "result": {
                                    "frameTree": {
                                        "frame": {
                                            "id": "frame-top",
                                            "url": cur_url
                                        }
                                    }
                                }
                            }),
                            "DOM.getDocument" => json!({
                                "id": id,
                                "result": { "root": { "nodeId": 1 } }
                            }),
                            "DOM.querySelector" => json!({
                                "id": id,
                                "result": { "nodeId": 7 }
                            }),
                            "DOM.resolveNode" => json!({
                                "id": id,
                                "result": { "object": { "objectId": "obj-btn" } }
                            }),
                            "Runtime.callFunctionOn" => json!({
                                "id": id,
                                "result": { "result": { "value": { "blocked": null } } }
                            }),
                            _ => json!({ "id": id, "result": {} }),
                        };
                        send_msg(&mut srv_write, &reply);
                    }
                }
            }
        }
    });

    let mut mgr = make_hook_test_manager(false, false);
    mgr.core.cdp = Some(CdpPipeClient::from_pipe_files_for_test(
        cli_read_file,
        cli_write_file,
    ));
    mgr.core.tabs[0].url = "https://app.example/a".to_string();
    mgr.core.tabs[0].title = "App".to_string();
    mgr.core.tabs[0]
        .ax
        .selector_ref_map
        .insert("f1".to_string(), "button[type='submit']".to_string());
    mgr.core.tabs[0].consecutive_no_op = Some(("browser_click(e1)".to_string(), 2));

    let no_snap = crate::browser::ActionSnapshotOptions {
        compact: Some(true),
        diff: Some(true),
        scope_modal: None,
        include_snapshot: false,
    };

    // P2-4 + P1-2 (same-page): resets consecutive_no_op, retains selector_ref_map, emits DISPATCHED.
    let same_page_resp = mgr
        .tool_click_with_settle(None, Some("button.same"), false, no_snap, false, 0)
        .expect("same-page snapshot=false click");
    assert!(
        same_page_resp.contains("### Receipt\nDISPATCHED |"),
        "{same_page_resp}"
    );
    assert!(!BrowserManager::action_allows_learning(&same_page_resp));
    assert!(
        mgr.core.tabs[0].consecutive_no_op.is_none(),
        "same-page snapshot=false action must reset consecutive_no_op streak"
    );
    assert!(
        mgr.core.tabs[0].ax.selector_ref_map.contains_key("f1"),
        "same-page snapshot=false action must keep selector_ref_map intact"
    );

    // P1-1 (stopped_early on DISPATCHED): batch stopped_early must rewrite DISPATCHED -> INCOMPLETE.
    let early_steps = vec![
        BatchStep::Click {
            target: BatchTarget {
                ref_id: None,
                selector: Some("button.same".to_string()),
                role: None,
                text: None,
                nth: 0,
            },
            allow_navigation: false,
        },
        BatchStep::WaitFor {
            text: None,
            text_gone: None,
            any_text: Vec::new(),
            download: false,
            seconds: Some(100.0),
        },
    ];
    let (early_resp, early_outcome) = mgr
        .tool_batch(&early_steps, no_snap)
        .expect("stopped_early batch with snapshot=false");
    assert_eq!(early_outcome, BatchOutcome::Incomplete);
    assert!(
        early_resp.contains("### Receipt\nINCOMPLETE |"),
        "stopped_early must replace DISPATCHED with INCOMPLETE: {early_resp}"
    );
    assert!(early_resp.contains("STOPPED_TIMEOUT"), "{early_resp}");

    // P1-2 (cross-page): navigation under snapshot=false clears selector_ref_map so stale f1 fails closed.
    phase.store(1, Ordering::SeqCst);
    let nav_resp = mgr
        .tool_click_with_settle(None, Some("a.next"), false, no_snap, false, 0)
        .expect("navigating snapshot=false click");
    assert!(nav_resp.contains("### Receipt\nOK | URL changed:"), "{nav_resp}");
    assert!(
        mgr.core.tabs[0].ax.selector_ref_map.is_empty(),
        "navigation under snapshot=false must call clear_snapshot_state() to clear stale selector_ref_map"
    );
    let stale_ref_err = mgr
        .tool_click_with_settle(Some("f1"), None, false, no_snap, false, 0)
        .expect_err("stale cross-page f1 must fail closed after snapshot=false navigation");
    assert!(stale_ref_err.contains("not found in current snapshot"), "{stale_ref_err}");

    // P1-3 (downgrade): URL change + background POST 500 after dispatch -> WRITE_UNCONFIRMED (not WRITE_FAILED).
    phase.store(2, Ordering::SeqCst);
    let bg_err_resp = mgr
        .tool_click_with_settle(None, Some("a.checkout"), false, no_snap, false, 0)
        .expect("navigating click with background POST 500");
    assert!(
        bg_err_resp.contains("### Receipt\nWRITE_UNCONFIRMED |"),
        "UI progress + post-dispatch background POST 500 must downgrade to WRITE_UNCONFIRMED: {bg_err_resp}"
    );
    assert!(
        bg_err_resp.contains("HTTP error observed; link to this action uncertain"),
        "{bg_err_resp}"
    );

    // P1-3 (negative control): 0 UI progress + POST 500 must remain WRITE_FAILED.
    phase.store(3, Ordering::SeqCst);
    let direct_err_resp = mgr
        .tool_click_with_settle(None, Some("button.save"), false, no_snap, false, 0)
        .expect("same-page click with POST 500");
    assert!(
        direct_err_resp.contains("### Receipt\nWRITE_FAILED |"),
        "0 UI progress + POST 500 must stay WRITE_FAILED: {direct_err_resp}"
    );

    mgr.core.cdp = None;
    let _ = srv.join();
}

#[cfg(unix)]
#[test]
fn mutating_action_forces_full_ax_reload_even_after_root_only_nodes_updated() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::fd::OwnedFd;
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    };

    let (srv_read, cli_write) = std::io::pipe().expect("pipe1");
    let (cli_read, mut srv_write) = std::io::pipe().expect("pipe2");
    let cli_read_file = fs::File::from(OwnedFd::from(cli_read));
    let cli_write_file = fs::File::from(OwnedFd::from(cli_write));
    let ax_calls = Arc::new(AtomicUsize::new(0));
    let ax_calls_srv = Arc::clone(&ax_calls);
    let clicked = Arc::new(AtomicBool::new(false));
    let clicked_srv = Arc::clone(&clicked);

    let srv = std::thread::spawn(move || {
        let mut reader = BufReader::new(srv_read);
        let mut buf = Vec::new();
        let mut sent_load_complete = false;
        let send_frame = |w: &mut std::io::PipeWriter, val: &Value| {
            let mut out = serde_json::to_vec(val).expect("serialize");
            out.push(0);
            w.write_all(&out).expect("write");
            w.flush().expect("flush");
        };
        loop {
            buf.clear();
            match reader.read_until(0, &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if buf.last() == Some(&0) {
                        buf.pop();
                    }
                    if let Ok(req) = serde_json::from_slice::<Value>(&buf) {
                        let id = req.get("id").and_then(Value::as_u64).unwrap_or(0);
                        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                        if !sent_load_complete && method == "Accessibility.getFullAXTree" {
                            // Mimic Chromium advertising Accessibility event support via loadComplete.
                            send_frame(
                                &mut srv_write,
                                &json!({
                                    "method": "Accessibility.loadComplete",
                                    "sessionId": "S_HOOK",
                                    "params": {
                                        "root": {
                                            "nodeId": "1",
                                            "role": { "value": "RootWebArea" },
                                            "backendDOMNodeId": 1,
                                            "childIds": ["2"]
                                        }
                                    }
                                }),
                            );
                            sent_load_complete = true;
                        }
                        let reply = match method {
                            "Accessibility.getFullAXTree" => {
                                ax_calls_srv.fetch_add(1, Ordering::SeqCst);
                                if clicked_srv.load(Ordering::SeqCst) {
                                    json!({
                                        "id": id,
                                        "result": {
                                            "nodes": [
                                                { "nodeId": "1", "role": { "value": "RootWebArea" }, "backendDOMNodeId": 1, "childIds": ["2", "3"] },
                                                { "nodeId": "2", "role": { "value": "button" }, "name": { "value": "Open Modal" }, "backendDOMNodeId": 10 },
                                                { "nodeId": "3", "role": { "value": "dialog" }, "name": { "value": "Confirm Action" }, "backendDOMNodeId": 19, "properties": [{ "name": "modal", "value": { "value": true } }], "childIds": ["4"] },
                                                { "nodeId": "4", "role": { "value": "button" }, "name": { "value": "Confirm Modal" }, "backendDOMNodeId": 20 }
                                            ]
                                        }
                                    })
                                } else {
                                    json!({
                                        "id": id,
                                        "result": {
                                            "nodes": [
                                                { "nodeId": "1", "role": { "value": "RootWebArea" }, "backendDOMNodeId": 1, "childIds": ["2"] },
                                                { "nodeId": "2", "role": { "value": "button" }, "name": { "value": "Open Modal" }, "backendDOMNodeId": 10 }
                                            ]
                                        }
                                    })
                                }
                            }
                            "Runtime.evaluate" => {
                                let expr = req
                                    .pointer("/params/expression")
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                if expr.contains("querySelector") {
                                    json!({
                                        "id": id,
                                        "result": { "result": { "objectId": "obj-modal" } }
                                    })
                                } else {
                                    json!({
                                        "id": id,
                                        "result": {
                                            "result": {
                                                "value": {
                                                    "href": "https://hook.example/settings",
                                                    "url": "https://hook.example/settings",
                                                    "title": "Settings",
                                                    "readyState": "complete"
                                                }
                                            }
                                        }
                                    })
                                }
                            }
                            "Page.getFrameTree" => json!({
                                "id": id,
                                "result": {
                                    "frameTree": {
                                        "frame": {
                                            "id": "frame-top",
                                            "url": "https://hook.example/settings"
                                        }
                                    }
                                }
                            }),
                            "DOM.getDocument" => json!({
                                "id": id,
                                "result": { "root": { "nodeId": 1 } }
                            }),
                            "DOM.querySelector" => json!({
                                "id": id,
                                "result": { "nodeId": 10 }
                            }),
                            "DOM.resolveNode" => json!({
                                "id": id,
                                "result": { "object": { "objectId": "obj-modal" } }
                            }),
                            "Runtime.callFunctionOn" => {
                                clicked_srv.store(true, Ordering::SeqCst);
                                // Mimic Chromium 160: emit a RootWebArea-only nodesUpdated delta
                                // that omits newly inserted modal subtree nodes.
                                send_frame(
                                    &mut srv_write,
                                    &json!({
                                        "method": "Accessibility.nodesUpdated",
                                        "sessionId": "S_HOOK",
                                        "params": {
                                            "nodes": [
                                                { "nodeId": "1", "role": { "value": "RootWebArea" }, "backendDOMNodeId": 1, "childIds": ["2"] }
                                            ]
                                        }
                                    }),
                                );
                                json!({
                                    "id": id,
                                    "result": { "result": { "value": { "blocked": null } } }
                                })
                            }
                            _ => json!({ "id": id, "result": {} }),
                        };
                        send_frame(&mut srv_write, &reply);
                    }
                }
            }
        }
    });

    let mut mgr = make_hook_test_manager(false, false);
    mgr.core.cdp = Some(CdpPipeClient::from_pipe_files_for_test(
        cli_read_file,
        cli_write_file,
    ));

    let init_snap = mgr
        .tool_snapshot(32_000, Some(true), Some(false), None, None)
        .expect("initial snapshot");
    assert!(init_snap.contains("Open Modal"), "{init_snap}");
    assert_eq!(ax_calls.load(Ordering::SeqCst), 1);
    assert!(mgr.core.tabs[0].ax.ax_cache.is_some());
    assert!(
        mgr.core
            .cdp
            .as_ref()
            .expect("cdp")
            .ax_events_supported("S_HOOK"),
        "loadComplete must enable ax_events_supported on session"
    );

    let click_resp = mgr
        .tool_click_with_settle(
            None,
            Some("#open-modal"),
            false,
            crate::browser::ActionSnapshotOptions {
                compact: Some(true),
                diff: Some(true),
                scope_modal: None,
                include_snapshot: true,
            },
            false,
            0,
        )
        .expect("click must reload full AX tree after RootWebArea-only nodesUpdated");
    let calls_after_click = ax_calls.load(Ordering::SeqCst);
    assert!(
        calls_after_click >= 2,
        "mutating click must force fresh Accessibility.getFullAXTree, got {} calls",
        calls_after_click
    );
    assert!(
        click_resp.contains("Confirm Modal"),
        "post-click snapshot must include newly opened modal button: {click_resp}"
    );
    assert!(
        !click_resp.contains("WARNING: NO_OP"),
        "post-click modal open must not be misclassified as NO_OP: {click_resp}"
    );

    // Intra-turn read after snapshot (with no intervening mutating action) still hits 0-RTT ax_cache.
    let find_resp = mgr
        .tool_find(Some("Confirm Modal"), &[], Some("button"), 5, 0)
        .expect("intra-turn find");
    assert!(find_resp.contains("Confirm Modal"), "{find_resp}");
    assert_eq!(
        ax_calls.load(Ordering::SeqCst),
        calls_after_click,
        "intra-turn browser_find must reuse fresh ax_cache with 0 extra getFullAXTree calls"
    );

    mgr.core.cdp = None;
    let _ = srv.join();
}

#[test]
fn store_ax_nodes_in_cache_evicts_inactive_tabs_and_preserves_active_tab() {
    let mut mgr = make_hook_test_manager(false, false);
    mgr.core.tabs.push(TabState {
        trace_tab: mgr.trace.new_tab(),
        target_id: "T_SECOND".to_string(),
        session_id: "S_SECOND".to_string(),
        context_name: "default".to_string(),
        url: "https://hook.example/tab2".to_string(),
        title: "Tab 2".to_string(),
        init_script_id: None,
        installed_init_origin: None,
        ax: TabAxState::default(),
        fresh_meta: None,
        webmcp_error: None,
        staged_uploads: Vec::new(),
        last_hinted_host: None,
        pending_combobox_mismatch: None,
        consecutive_no_op: None,
        last_observed_popup_seq: 0,
        last_layout_blind_recorded_nav: None,
    });

    let nodes_tab0 = vec![
        json!({ "nodeId": "1", "role": { "value": "RootWebArea" }, "childIds": ["2"] }),
        json!({ "nodeId": "2", "role": { "value": "button" }, "name": { "value": "Tab0Btn" } }),
    ];
    mgr.core.current_tab = 0;
    assert!(
        mgr.store_ax_nodes_in_cache(nodes_tab0, 1, 1, 1, false).is_none(),
        "valid top-frame AX nodes must move into active tab ax_cache without overflow clone"
    );
    assert!(mgr.core.tabs[0].ax.ax_cache.is_some());
    assert!(mgr.core.tabs[1].ax.ax_cache.is_none());
    mgr.core.tabs[0].ax.ref_map.insert("e1".to_string(), 101);

    let nodes_tab1 = vec![
        json!({ "nodeId": "1", "role": { "value": "RootWebArea" }, "childIds": ["2"] }),
        json!({ "nodeId": "2", "role": { "value": "button" }, "name": { "value": "Tab1Btn" } }),
    ];
    mgr.core.current_tab = 1;
    assert!(mgr.store_ax_nodes_in_cache(nodes_tab1, 2, 1, 1, false).is_none());
    assert!(
        mgr.core.tabs[1].ax.ax_cache.is_some(),
        "active tab must retain CachedAxTree"
    );
    assert!(
        mgr.core.tabs[0].ax.ax_cache.is_none(),
        "inactive background tab must evict heavy raw CachedAxTree to bound wrapper RSS"
    );
    assert_eq!(
        mgr.core.tabs[0].ax.ref_map.get("e1"),
        Some(&101),
        "evicting raw ax_cache must preserve lightweight ref_map on background tab"
    );

    // Overflow / child-frame fallback returns original moved nodes and clears ax_cache.
    let child_frame_nodes = vec![
        json!({ "nodeId": "1", "role": { "value": "RootWebArea" }, "childIds": [] }),
    ];
    let overflow = mgr
        .store_ax_nodes_in_cache(child_frame_nodes, 3, 1, 1, true)
        .expect("has_child_frames must bypass ax_cache and return moved nodes");
    assert_eq!(
        overflow.get("nodes").and_then(Value::as_array).map(Vec::len),
        Some(1)
    );
    assert!(mgr.core.tabs[1].ax.ax_cache.is_none());
}

#[test]
fn wait_diagnostic_hints_detect_locale_mismatch_and_auth_walls_without_false_positives() {
    use super::wait::format_wait_diagnostic_hints;

    // Locale mismatch via explicit <html lang="zh-CN"> when waiting for ASCII English UI text.
    let zh_hint = format_wait_diagnostic_hints(
        "https://x.com/home",
        "首页 探索 通知 私信 发布你的回复 关注 推荐",
        "zh-CN",
        false,
        Some("Post your reply"),
        &[],
    )
    .expect("zh locale mismatch hint");
    assert!(zh_hint.contains("zh-CN"), "{zh_hint}");
    assert!(zh_hint.contains("UI locale mismatch"), "{zh_hint}");
    assert!(!zh_hint.contains("login/auth wall"), "{zh_hint}");

    // Locale mismatch via predominantly non-ASCII preview even when lang is empty.
    let cjk_preview_hint = format_wait_diagnostic_hints(
        "https://x.com/home",
        "发布你的回复 首页 探索 通知 私信 推荐 正在关注 趋势",
        "",
        false,
        None,
        &["Post your reply".to_string(), "Reply".to_string()],
    )
    .expect("cjk preview locale mismatch hint");
    assert!(cjk_preview_hint.contains("non-English"), "{cjk_preview_hint}");

    // Auth wall via URL or password input.
    let auth_hint = format_wait_diagnostic_hints(
        "https://example.com/login?next=/dashboard",
        "Sign in to your account",
        "en",
        true,
        Some("Dashboard"),
        &[],
    )
    .expect("auth wall hint");
    assert!(auth_hint.contains("login/auth wall"), "{auth_hint}");
    assert!(!auth_hint.contains("locale mismatch"), "{auth_hint}");

    // Negative control 1: ASCII wait on normal English page yields no false hint.
    assert!(
        format_wait_diagnostic_hints(
            "https://example.com/articles/1",
            "Welcome to the documentation portal for developers.",
            "en-US",
            false,
            Some("Getting Started"),
            &[],
        )
        .is_none()
    );

    // Negative control 2: Chinese wait on Chinese page yields no locale mismatch hint.
    assert!(
        format_wait_diagnostic_hints(
            "https://x.com/home",
            "首页 探索 通知 私信 推荐 正在关注",
            "zh-CN",
            false,
            Some("发布你的回复"),
            &[],
        )
        .is_none()
    );

    // Negative control 3: explicit lang="en" page with CJK-heavy user content while waiting for
    // ASCII text must not trigger the preview-based "non-English UI" heuristic.
    assert!(
        format_wait_diagnostic_hints(
            "https://example.com/forum/thread/1",
            "发布你的回复 首页 探索 通知 私信 推荐 正在关注 趋势 中文用户评论内容",
            "en",
            false,
            Some("Post your reply"),
            &[],
        )
        .is_none()
    );
}
