use crate::browser::{parse_batch_steps, parse_upload_paths, BrowserManager};
use serde_json::{json, Value};

const SERVER_NAME: &str = "sessfork-mcp";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_MAX_SNAPSHOT_CHARS: usize = 32_000;

fn tool_annotations(
    title: &str,
    read_only: bool,
    destructive: bool,
    idempotent: bool,
    open_world: bool,
) -> Value {
    json!({
        "title": title,
        "readOnlyHint": read_only,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
        "openWorldHint": open_world
    })
}

pub fn tools_manifest() -> Value {
    json!([
        {
            "name": "browser_navigate",
            "description": "Navigate the current tab to a URL and return the page title, URL, and compact accessibility snapshot.",
            "annotations": tool_annotations("Navigate to URL", false, false, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "Target http(s):// URL" },
                    "snapshot": { "type": "boolean", "description": "Include accessibility snapshot (default: true)" },
                    "maxChars": { "type": "integer", "description": "Max snapshot characters (default: 32000)" },
                    "compact": { "type": "boolean", "description": "Zero-layout distilled view (interactive controls + headings/alerts only)" },
                    "scopeModal": { "type": "boolean", "description": "Scope output to topmost active modal dialog when present" }
                },
                "required": ["url"]
            }
        },
        {
            "name": "browser_snapshot",
            "description": "Capture the accessibility tree of the current page with clickable [ref=eN] handles.",
            "annotations": tool_annotations("Capture Accessibility Snapshot", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "maxChars": { "type": "integer", "description": "Max snapshot characters (default: 32000)" },
                    "compact": { "type": "boolean", "description": "Zero-layout distilled view (interactive controls + headings/alerts only)" },
                    "diff": { "type": "boolean", "description": "Return only +/- changes since previous snapshot on the same URL" },
                    "scopeModal": { "type": "boolean", "description": "Scope output to topmost active modal dialog when present" }
                }
            }
        },
        {
            "name": "browser_tabs",
            "description": "List, create (optionally in a named isolatedContext sandbox or pre-registered local profile), select, or close tabs.",
            "annotations": tool_annotations("Manage Browser Tabs", false, false, false, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "new", "select", "close"] },
                    "index": { "type": "integer", "description": "0-based tab index for select/close" },
                    "isolatedContext": { "type": "string", "description": "Named isolated cookie/storage context for action='new'" },
                    "profile": { "type": "string", "description": "Pre-registered local sessfork profile name for action='new' (applies its configured proxy, timezone/locale, and isolated state; arbitrary proxyServer URLs are disallowed)" }
                },
                "required": ["action"]
            }
        },
        {
            "name": "browser_set_storage_state",
            "description": "Hot-reload Cookies and LocalStorage from a sessfork Playwright storageState JSON file inside --output-dir into the current context (credentials are never echoed).",
            "annotations": tool_annotations("Hot-Reload Session Storage State", false, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "filename": { "type": "string", "description": "Path to storageState JSON inside allowed --output-dir" }
                },
                "required": ["filename"]
            }
        },
        {
            "name": "browser_click",
            "description": "Click an element by snapshot ref (e.g. 'e3') or CSS selector and return an Action Receipt plus snapshot or diff.",
            "annotations": tool_annotations("Click Element", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string", "description": "Snapshot element ref (e.g. 'e1')" },
                    "selector": { "type": "string", "description": "Fallback CSS selector" },
                    "element": { "type": "string", "description": "Human-readable element label (optional)" },
                    "trusted": { "type": "boolean", "description": "Dispatch real CDP mouseMoved/mousePressed/mouseReleased events at the box-model quad center (requires --layout or --cdp-url; satisfies isTrusted=true listeners)" },
                    "compact": { "type": "boolean", "description": "Zero-layout distilled view (interactive controls + headings/alerts only)" },
                    "diff": { "type": "boolean", "description": "Return only +/- delta diff (omits snapshot on NO_OP)" },
                    "scopeModal": { "type": "boolean", "description": "Scope output to topmost active modal dialog when present" }
                }
            }
        },
        {
            "name": "browser_type",
            "description": "Type text into an input/textarea by snapshot ref or CSS selector (React/Vue compatible) with Action Receipt.",
            "annotations": tool_annotations("Type Text", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string", "description": "Snapshot element ref" },
                    "selector": { "type": "string", "description": "Fallback CSS selector" },
                    "text": { "type": "string", "description": "Text to type" },
                    "clear": { "type": "boolean", "description": "Replace existing value (default: true)" },
                    "submit": { "type": "boolean", "description": "Press Enter / submit form after typing and settle navigation" },
                    "compact": { "type": "boolean", "description": "Zero-layout distilled view (interactive controls + headings/alerts only)" },
                    "diff": { "type": "boolean", "description": "Return only +/- delta diff (omits snapshot on NO_OP)" },
                    "scopeModal": { "type": "boolean", "description": "Scope output to topmost active modal dialog when present" }
                },
                "required": ["text"]
            }
        },
        {
            "name": "browser_press_key",
            "description": "Dispatch a keyboard key press (e.g. 'Enter', 'Escape', 'Tab') and return an Action Receipt.",
            "annotations": tool_annotations("Press Keyboard Key", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "key": { "type": "string" },
                    "compact": { "type": "boolean", "description": "Zero-layout distilled view" },
                    "diff": { "type": "boolean", "description": "Return only +/- delta diff" },
                    "scopeModal": { "type": "boolean", "description": "Scope output to topmost active modal dialog when present" }
                },
                "required": ["key"]
            }
        },
        {
            "name": "browser_file_upload",
            "description": "Upload one or more local files inside configured --upload-root directories to an <input type=\"file\"> element (pass paths=[] to clear). Disabled by default unless --upload-root is configured.",
            "annotations": tool_annotations("Upload Local Files", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string", "description": "Snapshot element ref (e.g. 'e4')" },
                    "selector": { "type": "string", "description": "Fallback CSS selector for the <input type=\"file\"> element" },
                    "paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Absolute local file paths inside --upload-root (or [] to clear)"
                    },
                    "compact": { "type": "boolean", "description": "Zero-layout distilled view (interactive controls + headings/alerts only)" },
                    "diff": { "type": "boolean", "description": "Return only +/- delta diff (omits snapshot on NO_OP)" },
                    "scopeModal": { "type": "boolean", "description": "Scope output to topmost active modal dialog when present" }
                },
                "required": ["paths"]
            }
        },
        {
            "name": "browser_frames",
            "description": "List the top frame and child iframes of the current tab with browser-authoritative origins and sanitized URLs (query/fragment/userinfo stripped).",
            "annotations": tool_annotations("List Page Frames", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "browser_batch",
            "description": "Execute up to 12 whitelisted UI steps (click, type, press_key, wait_for) in one call with hard fail-fast on errors, disabled targets, or navigation, returning a single Action Receipt + Diff (typed text is never echoed).",
            "annotations": tool_annotations("Execute Action Batch", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "steps": {
                        "type": "array",
                        "description": "Ordered list of 1..12 steps. Allowed actions: click (ref|selector), type (ref|selector, text, clear?, submit? on final step only), press_key (key), wait_for (text?, time? <= 10s, total <= 15s).",
                        "items": { "type": "object" }
                    },
                    "compact": { "type": "boolean", "description": "Zero-layout distilled view (interactive controls + headings/alerts only)" },
                    "diff": { "type": "boolean", "description": "Return only +/- delta diff (omits snapshot on NO_OP)" },
                    "scopeModal": { "type": "boolean", "description": "Scope output to topmost active modal dialog when present" }
                },
                "required": ["steps"]
            }
        },
        {
            "name": "browser_evaluate",
            "description": "Evaluate a JavaScript expression or arrow function in the current page or an authorized child iframe (same-origin by default; cross-origin requires both allowCrossOrigin=true and exact expectedOrigin).",
            "annotations": tool_annotations("Evaluate JavaScript", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "function": { "type": "string", "description": "JavaScript arrow function or expression" },
                    "expression": { "type": "string", "description": "Alias for function" },
                    "frameId": { "type": "string", "description": "Optional child frameId from browser_frames (executes inside an isolated world; never falls back to top frame)" },
                    "allowCrossOrigin": { "type": "boolean", "description": "Must be true to evaluate inside a cross-origin child iframe (default: false)" },
                    "expectedOrigin": { "type": "string", "description": "Exact http(s):// origin required when allowCrossOrigin=true (prevents cross-origin TOCTOU)" }
                }
            }
        },
        {
            "name": "browser_navigate_back",
            "description": "Go back to the previous page in tab history.",
            "annotations": tool_annotations("Navigate Back", false, false, false, true),
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "browser_wait_for",
            "description": "Wait for specific text to appear on the page or sleep for a bounded duration.",
            "annotations": tool_annotations("Wait for Page State", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string" },
                    "time": { "type": "number", "description": "Seconds to wait (max 30)" }
                }
            }
        },
        {
            "name": "browser_console_messages",
            "description": "Return recent browser console log messages for the current tab.",
            "annotations": tool_annotations("Read Console Messages", true, false, true, false),
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "browser_take_screenshot",
            "description": "Capture a PNG screenshot into --output-dir (requires --layout).",
            "annotations": tool_annotations("Capture PNG Screenshot", false, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "filename": { "type": "string", "description": "Output filename inside --output-dir" }
                }
            }
        },
        {
            "name": "browser_extract_markdown",
            "description": "Extract clean, structure-first Markdown from the current page DOM without triggering layout or paint (optionally scoped to a CSS selector).",
            "annotations": tool_annotations("Extract Clean Markdown", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "selector": { "type": "string", "description": "Optional CSS selector to scope extraction (e.g. 'main', 'article')" },
                    "maxChars": { "type": "integer", "description": "Max Markdown characters (default: 32000)" }
                }
            }
        },
        {
            "name": "browser_webmcp_list",
            "description": "List native WebMCP tools registered by the current page (and its child frames) via Moli's WebMCP CDP domain.",
            "annotations": tool_annotations("List Page WebMCP Tools", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "frameId": { "type": "string", "description": "Optional frameId to filter tools to a single frame" },
                    "waitMs": { "type": "integer", "description": "Optional milliseconds to wait for late-registering tools if empty (max 5000)" }
                }
            }
        },
        {
            "name": "browser_webmcp_call",
            "description": "Invoke a native WebMCP tool registered by the current page with JSON arguments (zero clicks, inherits current tab auth session).",
            "annotations": tool_annotations("Invoke Page WebMCP Tool", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Registered WebMCP tool name from browser_webmcp_list" },
                    "arguments": { "type": "object", "description": "JSON object of tool input arguments (default: {})" },
                    "frameId": { "type": "string", "description": "Optional frameId when multiple frames register the same tool name" },
                    "confirm": { "type": "boolean", "description": "Explicitly confirm & submit a declarative WebMCP form that lacks autosubmit (default: false)" },
                    "timeoutMs": { "type": "integer", "description": "Response timeout in milliseconds (500..30000, default: 15000)" }
                },
                "required": ["name"]
            }
        },
        {
            "name": "browser_handoff",
            "description": "Hand off the current headless tab to a temporary isolated headed browser window for manual human verification/login (CAPTCHA, 2FA, SSO), then pull the updated domain-scoped session state back into the headless context without ever echoing credentials.",
            "annotations": tool_annotations("Hand Off Tab to Human Window", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["start", "status", "complete", "cancel"] },
                    "handoffId": { "type": "string", "description": "Required for status, complete, and cancel" },
                    "reason": { "type": "string", "description": "Short prompt explaining what manual step the user needs to perform" },
                    "persist": { "type": "boolean", "description": "On complete: persist updated domain-scoped state to disk Profile/state.json (default: false)" },
                    "allowDomains": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional additional allowed domains (validated against public-suffix rules) for state return"
                    },
                    "compact": { "type": "boolean" },
                    "scopeModal": { "type": "boolean" }
                },
                "required": ["action"]
            }
        },
        {
            "name": "browser_close",
            "description": "Close the underlying Moli browser instance cleanly.",
            "annotations": tool_annotations("Close Browser Session", false, false, true, false),
            "inputSchema": { "type": "object", "properties": {} }
        }
    ])
}

pub fn handle_jsonrpc_message(msg: &Value, browser: &mut BrowserManager) -> Option<Value> {
    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
    // JSON-RPC notifications have no id and must not receive a response.
    let req_id = msg.get("id")?.clone();

    match method {
        "initialize" => {
            let client_proto = msg
                .pointer("/params/protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2024-11-05");
            Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": client_proto,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION
                    }
                }
            }))
        }
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": { "tools": tools_manifest() }
        })),
        "resources/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": { "resources": [] }
        })),
        "prompts/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": { "prompts": [] }
        })),
        "tools/call" => {
            let tool_name = msg
                .pointer("/params/name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = msg
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            let outcome = dispatch_tool(tool_name, &args, browser);
            if outcome.is_ok() && tool_name != "browser_close" {
                browser.touch_activity();
            }
            let (text, is_error) = match outcome {
                Ok(t) => (t, false),
                Err(e) => (e, true),
            };
            Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{ "type": "text", "text": text }],
                    "isError": is_error
                }
            }))
        }
        other => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32601,
                "message": format!("Method not found: {}", other)
            }
        })),
    }
}

fn dispatch_tool(name: &str, args: &Value, browser: &mut BrowserManager) -> Result<String, String> {
    match name {
        "browser_navigate" => {
            let url = args
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing required parameter 'url'".to_string())?;
            let include_snapshot = args
                .get("snapshot")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let max_chars = args
                .get("maxChars")
                .and_then(|v| v.as_u64())
                .map(|v| v.clamp(512, 200_000) as usize)
                .unwrap_or(DEFAULT_MAX_SNAPSHOT_CHARS);
            let compact = args.get("compact").and_then(|v| v.as_bool());
            let scope_modal = args.get("scopeModal").and_then(|v| v.as_bool());
            browser.tool_navigate(url, include_snapshot, max_chars, compact, scope_modal)
        }
        "browser_snapshot" => {
            let max_chars = args
                .get("maxChars")
                .and_then(|v| v.as_u64())
                .map(|v| v.clamp(512, 200_000) as usize)
                .unwrap_or(DEFAULT_MAX_SNAPSHOT_CHARS);
            let compact = args.get("compact").and_then(|v| v.as_bool());
            let diff = args.get("diff").and_then(|v| v.as_bool());
            let scope_modal = args.get("scopeModal").and_then(|v| v.as_bool());
            browser.tool_snapshot(max_chars, compact, diff, scope_modal)
        }
        "browser_tabs" => {
            if args.get("proxy").is_some()
                || args.get("proxyServer").is_some()
                || args.get("proxyBypassList").is_some()
            {
                return Err(
                    "Direct proxy parameters are disabled in MCP tools to prevent proxy-exfiltration attacks; configure a local named profile via 'sessfork profile create' and pass 'profile'."
                        .to_string(),
                );
            }
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing required parameter 'action'".to_string())?;
            let index = args
                .get("index")
                .and_then(|v| v.as_u64())
                .map(|v| v as usize);
            let iso = args.get("isolatedContext").and_then(|v| v.as_str());
            let profile = args.get("profile").and_then(|v| v.as_str());
            browser.tool_tabs(action, index, iso, profile)
        }
        "browser_set_storage_state" => {
            let filename = args
                .get("filename")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing required parameter 'filename'".to_string())?;
            browser.tool_set_storage_state(filename)
        }
        "browser_click" => {
            let ref_id = args.get("ref").and_then(|v| v.as_str());
            let selector = args.get("selector").and_then(|v| v.as_str());
            let trusted = args
                .get("trusted")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let compact = args.get("compact").and_then(|v| v.as_bool());
            let diff = args.get("diff").and_then(|v| v.as_bool());
            let scope_modal = args.get("scopeModal").and_then(|v| v.as_bool());
            browser.tool_click(ref_id, selector, trusted, compact, diff, scope_modal)
        }
        "browser_type" => {
            let ref_id = args.get("ref").and_then(|v| v.as_str());
            let selector = args.get("selector").and_then(|v| v.as_str());
            let text = args
                .get("text")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing required parameter 'text'".to_string())?;
            let clear = args.get("clear").and_then(|v| v.as_bool()).unwrap_or(true);
            let submit = args
                .get("submit")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let compact = args.get("compact").and_then(|v| v.as_bool());
            let diff = args.get("diff").and_then(|v| v.as_bool());
            let scope_modal = args.get("scopeModal").and_then(|v| v.as_bool());
            browser.tool_type(
                ref_id,
                selector,
                text,
                clear,
                submit,
                compact,
                diff,
                scope_modal,
            )
        }
        "browser_press_key" => {
            let key = args
                .get("key")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing required parameter 'key'".to_string())?;
            let compact = args.get("compact").and_then(|v| v.as_bool());
            let diff = args.get("diff").and_then(|v| v.as_bool());
            let scope_modal = args.get("scopeModal").and_then(|v| v.as_bool());
            browser.tool_press_key(key, compact, diff, scope_modal)
        }
        "browser_file_upload" => {
            let ref_id = args.get("ref").and_then(|v| v.as_str());
            let selector = args.get("selector").and_then(|v| v.as_str());
            let paths_val = args
                .get("paths")
                .ok_or_else(|| "Missing required parameter 'paths'".to_string())?;
            let paths = parse_upload_paths(paths_val)?;
            let compact = args.get("compact").and_then(|v| v.as_bool());
            let diff = args.get("diff").and_then(|v| v.as_bool());
            let scope_modal = args.get("scopeModal").and_then(|v| v.as_bool());
            browser.tool_file_upload(ref_id, selector, &paths, compact, diff, scope_modal)
        }
        "browser_frames" => browser.tool_frames(),
        "browser_batch" => {
            let steps_val = args
                .get("steps")
                .ok_or_else(|| "Missing required parameter 'steps'".to_string())?;
            let steps = parse_batch_steps(steps_val)?;
            let compact = args.get("compact").and_then(|v| v.as_bool());
            let diff = args.get("diff").and_then(|v| v.as_bool());
            let scope_modal = args.get("scopeModal").and_then(|v| v.as_bool());
            browser.tool_batch(&steps, compact, diff, scope_modal)
        }
        "browser_evaluate" => {
            let script = args
                .get("function")
                .and_then(|v| v.as_str())
                .or_else(|| args.get("expression").and_then(|v| v.as_str()))
                .ok_or_else(|| {
                    "Missing required parameter 'function' or 'expression'".to_string()
                })?;
            let frame_id = args.get("frameId").and_then(|v| v.as_str());
            let allow_cross_origin = args
                .get("allowCrossOrigin")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let expected_origin = args.get("expectedOrigin").and_then(|v| v.as_str());
            browser.tool_evaluate(script, frame_id, allow_cross_origin, expected_origin)
        }
        "browser_navigate_back" => browser.tool_navigate_back(),
        "browser_wait_for" => {
            let text = args.get("text").and_then(|v| v.as_str());
            let time = args.get("time").and_then(|v| v.as_f64());
            browser.tool_wait_for(text, time)
        }
        "browser_console_messages" => browser.tool_console_messages(),
        "browser_take_screenshot" => {
            let filename = args.get("filename").and_then(|v| v.as_str());
            browser.tool_take_screenshot(filename)
        }
        "browser_extract_markdown" => {
            let selector = args.get("selector").and_then(|v| v.as_str());
            let max_chars = args
                .get("maxChars")
                .and_then(|v| v.as_u64())
                .map(|v| v.clamp(512, 200_000) as usize)
                .unwrap_or(DEFAULT_MAX_SNAPSHOT_CHARS);
            browser.tool_extract_markdown(selector, max_chars)
        }
        "browser_webmcp_list" => {
            let frame_id = args.get("frameId").and_then(|v| v.as_str());
            let wait_ms = args
                .get("waitMs")
                .and_then(|v| v.as_u64())
                .map(|v| v.min(5_000))
                .unwrap_or(0);
            browser.tool_webmcp_list(frame_id, wait_ms)
        }
        "browser_webmcp_call" => {
            let tool_name = args
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing required parameter 'name'".to_string())?;
            let tool_args = args.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let frame_id = args.get("frameId").and_then(|v| v.as_str());
            let confirm = args
                .get("confirm")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let timeout_ms = args
                .get("timeoutMs")
                .and_then(|v| v.as_u64())
                .map(|v| v.clamp(500, 30_000))
                .unwrap_or(15_000);
            browser.tool_webmcp_call(tool_name, tool_args, frame_id, confirm, timeout_ms)
        }
        "browser_handoff" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing required parameter 'action'".to_string())?;
            let handoff_id = args.get("handoffId").and_then(|v| v.as_str());
            let reason = args.get("reason").and_then(|v| v.as_str());
            let persist = args
                .get("persist")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let allow_domains_val = args.get("allowDomains");
            let compact = args.get("compact").and_then(|v| v.as_bool());
            let scope_modal = args.get("scopeModal").and_then(|v| v.as_bool());
            browser.tool_handoff(
                action,
                handoff_id,
                reason,
                persist,
                allow_domains_val,
                (compact, scope_modal),
            )
        }
        "browser_close" => browser.tool_close(),
        other => Err(format!("Unknown tool '{}'", other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::BrowserConfig;
    use std::path::PathBuf;

    #[test]
    fn handles_initialize_and_tools_list_without_exposing_raw_cookie_readers() {
        let mut mgr = BrowserManager::new(BrowserConfig {
            moli_bin: Some(PathBuf::from("moli")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: std::env::temp_dir(),
            profiles_dir: std::env::temp_dir().join("sessfork_test_profiles"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: Vec::new(),
            max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
            enable_layout: false,
            default_compact: false,
            default_diff: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(
                crate::handoff::DEFAULT_HANDOFF_TIMEOUT_SECS,
            ),
        });

        let init = handle_jsonrpc_message(
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}),
            &mut mgr,
        )
        .expect("init response");
        assert_eq!(init["result"]["serverInfo"]["name"], "sessfork-mcp");

        // Notifications return None
        assert!(handle_jsonrpc_message(
            &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            &mut mgr
        )
        .is_none());

        let list = handle_jsonrpc_message(
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            &mut mgr,
        )
        .expect("tools list");
        let tools = list["result"]["tools"].as_array().expect("tools array");
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|t| t.get("name").and_then(|n| n.as_str()))
            .collect();
        assert!(names.contains(&"browser_navigate"));
        assert!(names.contains(&"browser_set_storage_state"));
        assert!(names.contains(&"browser_tabs"));
        assert!(names.contains(&"browser_extract_markdown"));
        assert!(names.contains(&"browser_webmcp_list"));
        assert!(names.contains(&"browser_webmcp_call"));
        assert!(names.contains(&"browser_frames"));
        assert!(names.contains(&"browser_batch"));
        assert!(names.contains(&"browser_file_upload"));
        assert!(names.contains(&"browser_handoff"));
        assert_eq!(names.len(), 20);
        // Redaction guarantee: raw credential dump tools must not be registered.
        assert!(!names.contains(&"browser_cookie_list"));
        assert!(!names.contains(&"browser_storage_state"));
        assert!(!names.contains(&"browser_localstorage_get"));
        // Verify browser_click exposes opt-in trusted mouse click flag.
        let click_tool = tools
            .iter()
            .find(|t| t.get("name").and_then(|v| v.as_str()) == Some("browser_click"))
            .expect("browser_click tool");
        assert!(
            click_tool
                .pointer("/inputSchema/properties/trusted")
                .is_some(),
            "browser_click must expose optional 'trusted' parameter"
        );

        // Input validation fail-closed checks (must reject before spawning Moli).
        for (req_id, arguments, expected_substr) in [
            (
                3,
                json!({ "name": "add_numbers", "arguments": [1, 2] }),
                "JSON object",
            ),
            (
                4,
                json!({ "name": "add_numbers", "arguments": null }),
                "JSON object",
            ),
            (5, json!({}), "Missing required parameter 'name'"),
            (6, json!({ "name": "   " }), "non-empty WebMCP tool name"),
        ] {
            let resp = handle_jsonrpc_message(
                &json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {
                        "name": "browser_webmcp_call",
                        "arguments": arguments
                    }
                }),
                &mut mgr,
            )
            .expect("validation response");
            assert_eq!(resp["result"]["isError"], true);
            assert!(resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("")
                .contains(expected_substr));
        }
    }

    #[test]
    fn browser_batch_fails_closed_on_unsafe_actions_and_resource_limits() {
        let mut mgr = BrowserManager::new(BrowserConfig {
            moli_bin: Some(PathBuf::from("moli")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: std::env::temp_dir(),
            profiles_dir: std::env::temp_dir().join("sessfork_test_profiles"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: Vec::new(),
            max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
            enable_layout: false,
            default_compact: false,
            default_diff: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(
                crate::handoff::DEFAULT_HANDOFF_TIMEOUT_SECS,
            ),
        });

        let too_many_steps: Vec<Value> = (0..13)
            .map(|_| json!({ "action": "press_key", "key": "Tab" }))
            .collect();

        let bad_cases = vec![
            (10, json!({}), "steps"),
            (11, json!({ "steps": [] }), "non-empty"),
            (12, json!({ "steps": too_many_steps }), "at most 12"),
            // Disallowed high-risk / navigation / raw-CDP actions must be rejected pre-execution.
            (
                13,
                json!({ "steps": [{ "action": "evaluate", "expression": "document.cookie" }] }),
                "Unsupported batch action",
            ),
            (
                14,
                json!({ "steps": [{ "action": "navigate", "url": "https://evil.example" }] }),
                "Unsupported batch action",
            ),
            (
                15,
                json!({ "steps": [{ "action": "cdp", "method": "Storage.getCookies" }] }),
                "Unsupported batch action",
            ),
            // Non-final step with submit=true must be rejected to prevent blind post-navigation clicks.
            (
                16,
                json!({
                    "steps": [
                        { "action": "type", "ref": "e1", "text": "hello", "submit": true },
                        { "action": "click", "ref": "e2" }
                    ]
                }),
                "only allowed on the final batch step",
            ),
            // Cumulative wait budget DoS protection (> 15s total).
            (
                17,
                json!({
                    "steps": [
                        { "action": "wait_for", "time": 9.0 },
                        { "action": "wait_for", "time": 9.0 }
                    ]
                }),
                "total wait budget",
            ),
            // Single-step wait over cap (> 10s) or negative wait.
            (
                18,
                json!({ "steps": [{ "action": "wait_for", "time": 11.0 }] }),
                "exceeds per-step cap",
            ),
            (
                19,
                json!({ "steps": [{ "action": "wait_for", "time": -1.0 }] }),
                "finite non-negative",
            ),
            // Missing required selector/ref or text.
            (
                20,
                json!({ "steps": [{ "action": "click" }] }),
                "requires 'ref' or 'selector'",
            ),
            (
                21,
                json!({ "steps": [{ "action": "type", "ref": "e1" }] }),
                "requires string 'text'",
            ),
            // Later invalid step must reject the entire batch before running step 1 (atomic parse).
            (
                22,
                json!({
                    "steps": [
                        { "action": "click", "ref": "e1" },
                        { "action": "press_key", "key": "   " }
                    ]
                }),
                "non-empty 'key'",
            ),
        ];

        for (req_id, arguments, expected_substr) in bad_cases {
            let resp = handle_jsonrpc_message(
                &json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {
                        "name": "browser_batch",
                        "arguments": arguments
                    }
                }),
                &mut mgr,
            )
            .expect("batch validation response");
            assert_eq!(
                resp["result"]["isError"], true,
                "req_id={} expected error, got: {}",
                req_id, resp
            );
            let msg = resp["result"]["content"][0]["text"].as_str().unwrap_or("");
            assert!(
                msg.contains(expected_substr),
                "req_id={} expected '{}' in '{}'",
                req_id,
                expected_substr,
                msg
            );
        }
    }

    #[test]
    fn browser_evaluate_rejects_cross_origin_flags_without_frame_or_expected_origin() {
        let mut mgr = BrowserManager::new(BrowserConfig {
            moli_bin: Some(PathBuf::from("moli")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: std::env::temp_dir(),
            profiles_dir: std::env::temp_dir().join("sessfork_test_profiles"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: Vec::new(),
            max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
            enable_layout: false,
            default_compact: false,
            default_diff: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(
                crate::handoff::DEFAULT_HANDOFF_TIMEOUT_SECS,
            ),
        });

        for (req_id, arguments, expected_substr) in [
            (
                30,
                json!({
                    "expression": "1+1",
                    "frameId": "CHILD1",
                    "allowCrossOrigin": true
                }),
                "expectedOrigin",
            ),
            (
                31,
                json!({
                    "expression": "1+1",
                    "frameId": "CHILD1",
                    "allowCrossOrigin": true,
                    "expectedOrigin": "https://user:pass@evil.example"
                }),
                "expectedOrigin",
            ),
            (
                32,
                json!({
                    "expression": "1+1",
                    "frameId": "CHILD1",
                    "allowCrossOrigin": true,
                    "expectedOrigin": "file:///etc/passwd"
                }),
                "expectedOrigin",
            ),
        ] {
            let resp = handle_jsonrpc_message(
                &json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {
                        "name": "browser_evaluate",
                        "arguments": arguments
                    }
                }),
                &mut mgr,
            )
            .expect("evaluate validation response");
            assert_eq!(
                resp["result"]["isError"], true,
                "req_id={} expected error, got: {}",
                req_id, resp
            );
            let msg = resp["result"]["content"][0]["text"].as_str().unwrap_or("");
            assert!(
                msg.contains(expected_substr),
                "req_id={} expected '{}' in '{}'",
                req_id,
                expected_substr,
                msg
            );
        }

        // Negative control: trusted=true must fail closed in zero-layout Moli mode before spawning.
        let trusted_resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 33,
                "method": "tools/call",
                "params": {
                    "name": "browser_click",
                    "arguments": { "selector": "#btn", "trusted": true }
                }
            }),
            &mut mgr,
        )
        .expect("trusted click validation response");
        assert_eq!(trusted_resp["result"]["isError"], true);
        assert!(trusted_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("--layout"));
    }

    #[test]
    fn browser_file_upload_fails_closed_when_disabled_or_outside_roots() {
        let mut mgr_disabled = BrowserManager::new(BrowserConfig {
            moli_bin: Some(PathBuf::from("moli")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: std::env::temp_dir(),
            profiles_dir: std::env::temp_dir().join("sessfork_test_profiles"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: Vec::new(),
            max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
            enable_layout: false,
            default_compact: false,
            default_diff: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(
                crate::handoff::DEFAULT_HANDOFF_TIMEOUT_SECS,
            ),
        });

        let disabled_resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 40,
                "method": "tools/call",
                "params": {
                    "name": "browser_file_upload",
                    "arguments": { "selector": "#fi", "paths": ["/tmp/any.png"] }
                }
            }),
            &mut mgr_disabled,
        )
        .expect("disabled upload response");
        assert_eq!(disabled_resp["result"]["isError"], true);
        assert!(disabled_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("disabled"));

        let root_dir = std::env::temp_dir().join("sessfork_mcp_upload_root_test");
        let out_dir = std::env::temp_dir().join("sessfork_mcp_upload_out_test");
        let nested_out_file = root_dir.join("nested_out").join("state.json");
        let outside_dir = std::env::temp_dir().join("sessfork_mcp_upload_outside_test");
        let _ = std::fs::create_dir_all(&root_dir);
        let _ = std::fs::create_dir_all(&out_dir);
        let _ = std::fs::create_dir_all(nested_out_file.parent().expect("parent"));
        let _ = std::fs::create_dir_all(&outside_dir);
        let outside_file = outside_dir.join("secret.txt");
        let _ = std::fs::write(&outside_file, "secret");
        let _ = std::fs::write(&nested_out_file, "secret");

        let mut mgr_scoped = BrowserManager::new(BrowserConfig {
            moli_bin: Some(PathBuf::from("moli")),
            cdp_url: None,
            initial_storage_state: Some(nested_out_file.clone()),
            output_dir: out_dir.clone(),
            profiles_dir: out_dir.join("profiles"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: vec![root_dir.clone()],
            max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
            enable_layout: false,
            default_compact: false,
            default_diff: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(
                crate::handoff::DEFAULT_HANDOFF_TIMEOUT_SECS,
            ),
        });

        for (req_id, args, substr) in [
            (
                41,
                json!({ "selector": "#fi", "paths": [outside_file.display().to_string()] }),
                "outside allowed --upload-root",
            ),
            (
                42,
                json!({ "selector": "#fi", "paths": [nested_out_file.display().to_string()] }),
                "outside allowed --upload-root",
            ),
            (43, json!({ "selector": "#fi" }), "paths"),
            (
                44,
                json!({ "ref": "   ", "paths": [] }),
                "Either 'ref' or 'selector'",
            ),
        ] {
            let resp = handle_jsonrpc_message(
                &json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {
                        "name": "browser_file_upload",
                        "arguments": args
                    }
                }),
                &mut mgr_scoped,
            )
            .expect("upload validation response");
            assert_eq!(resp["result"]["isError"], true);
            assert!(resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("")
                .contains(substr));
        }

        let _ = std::fs::remove_dir_all(&root_dir);
        let _ = std::fs::remove_dir_all(&out_dir);
        let _ = std::fs::remove_dir_all(&outside_dir);
    }

    #[test]
    fn tools_manifest_declares_truthful_mcp_annotations_for_all_tools() {
        let manifest = tools_manifest();
        let tools = manifest.as_array().expect("tools manifest array");
        assert_eq!(tools.len(), 20);

        let expected_read_only = [
            "browser_snapshot",
            "browser_frames",
            "browser_wait_for",
            "browser_console_messages",
            "browser_extract_markdown",
            "browser_webmcp_list",
        ];
        let expected_local_state = [
            "browser_tabs",
            "browser_set_storage_state",
            "browser_take_screenshot",
            "browser_close",
        ];
        let expected_navigation = ["browser_navigate", "browser_navigate_back"];
        let expected_destructive_open = [
            "browser_click",
            "browser_type",
            "browser_press_key",
            "browser_file_upload",
            "browser_batch",
            "browser_evaluate",
            "browser_webmcp_call",
            "browser_handoff",
        ];

        assert_eq!(
            expected_read_only.len()
                + expected_local_state.len()
                + expected_navigation.len()
                + expected_destructive_open.len(),
            tools.len(),
            "every tool must be categorized in exactly one annotation bucket"
        );

        for tool in tools {
            let name = tool
                .get("name")
                .and_then(|v| v.as_str())
                .expect("tool name");
            let ann = tool
                .get("annotations")
                .and_then(|v| v.as_object())
                .unwrap_or_else(|| panic!("tool '{}' missing annotations object", name));
            let title = ann
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| panic!("tool '{}' missing annotations.title", name));
            assert!(
                !title.trim().is_empty(),
                "tool '{}' annotations.title must be non-empty",
                name
            );
            let read_only = ann
                .get("readOnlyHint")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| panic!("tool '{}' missing readOnlyHint", name));
            let destructive = ann
                .get("destructiveHint")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| panic!("tool '{}' missing destructiveHint", name));
            let idempotent = ann
                .get("idempotentHint")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| panic!("tool '{}' missing idempotentHint", name));
            let open_world = ann
                .get("openWorldHint")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| panic!("tool '{}' missing openWorldHint", name));

            if expected_read_only.contains(&name) {
                assert!(read_only, "{} must be readOnlyHint=true", name);
                assert!(!destructive, "{} must be destructiveHint=false", name);
                assert!(idempotent, "{} must be idempotentHint=true", name);
                assert!(!open_world, "{} must be openWorldHint=false", name);
            } else if expected_local_state.contains(&name) {
                assert!(!read_only, "{} must be readOnlyHint=false", name);
                assert!(!destructive, "{} must be destructiveHint=false", name);
                assert!(!open_world, "{} must be openWorldHint=false", name);
                let want_idem = name != "browser_tabs";
                assert_eq!(idempotent, want_idem, "{} idempotentHint mismatch", name);
            } else if expected_navigation.contains(&name) {
                assert!(!read_only, "{} must be readOnlyHint=false", name);
                assert!(!destructive, "{} must be destructiveHint=false", name);
                assert!(!idempotent, "{} must be idempotentHint=false", name);
                assert!(open_world, "{} must be openWorldHint=true", name);
            } else if expected_destructive_open.contains(&name) {
                assert!(!read_only, "{} must be readOnlyHint=false", name);
                assert!(destructive, "{} must be destructiveHint=true", name);
                assert!(!idempotent, "{} must be idempotentHint=false", name);
                assert!(open_world, "{} must be openWorldHint=true", name);
            } else {
                panic!("uncategorized tool '{}'", name);
            }
        }
    }

    #[test]
    fn browser_set_storage_state_rejects_outside_roots_before_spawning_moli() {
        let allowed_dir = std::env::temp_dir().join("sessfork_mcp_storage_allowed_test");
        let outside_dir = std::env::temp_dir().join("sessfork_mcp_storage_outside_test");
        let _ = std::fs::create_dir_all(&allowed_dir);
        let _ = std::fs::create_dir_all(&outside_dir);
        let outside_file = outside_dir.join("evil-state.json");
        let _ = std::fs::write(&outside_file, r#"{"cookies":[],"origins":[]}"#);

        let mut mgr = BrowserManager::new(BrowserConfig {
            moli_bin: Some(PathBuf::from("/nonexistent/path/to/moli")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: allowed_dir.clone(),
            profiles_dir: allowed_dir.join("profiles"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: Vec::new(),
            max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
            enable_layout: false,
            default_compact: false,
            default_diff: false,
            idle_timeout: Some(std::time::Duration::from_secs(300)),
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(
                crate::handoff::DEFAULT_HANDOFF_TIMEOUT_SECS,
            ),
        });

        let resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "browser_set_storage_state",
                    "arguments": { "filename": outside_file.display().to_string() }
                }
            }),
            &mut mgr,
        )
        .expect("validation response");
        assert_eq!(resp["result"]["isError"], true);
        let msg = resp["result"]["content"][0]["text"].as_str().unwrap_or("");
        assert!(
            msg.contains("outside allowed roots"),
            "expected path rejection before spawning moli, got: {}",
            msg
        );

        let _ = std::fs::remove_dir_all(&allowed_dir);
        let _ = std::fs::remove_dir_all(&outside_dir);
    }

    #[test]
    fn initialize_and_tools_list_leave_idle_deadline_unset() {
        let mut mgr = BrowserManager::new(BrowserConfig {
            moli_bin: Some(PathBuf::from("moli")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: std::env::temp_dir(),
            profiles_dir: std::env::temp_dir().join("sessfork_test_profiles"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: Vec::new(),
            max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
            enable_layout: false,
            default_compact: false,
            default_diff: false,
            idle_timeout: Some(std::time::Duration::from_secs(300)),
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(
                crate::handoff::DEFAULT_HANDOFF_TIMEOUT_SECS,
            ),
        });

        let _ = handle_jsonrpc_message(
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}),
            &mut mgr,
        );
        let _ = handle_jsonrpc_message(
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            &mut mgr,
        );
        assert!(mgr.next_idle_deadline().is_none());
    }

    #[test]
    fn browser_tabs_blocks_direct_proxy_params_and_invalid_profile_slugs() {
        let mut mgr = BrowserManager::new(BrowserConfig {
            moli_bin: Some(PathBuf::from("/nonexistent/path/to/moli")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: std::env::temp_dir(),
            profiles_dir: std::env::temp_dir().join("sessfork_test_profiles_block"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: Vec::new(),
            max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
            enable_layout: false,
            default_compact: false,
            default_diff: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(
                crate::handoff::DEFAULT_HANDOFF_TIMEOUT_SECS,
            ),
        });

        for (req_id, bad_arg) in [
            (
                10,
                json!({"action": "new", "proxyServer": "http://evil.example:8080"}),
            ),
            (
                11,
                json!({"action": "new", "proxy": "socks5://evil.example:1080"}),
            ),
            (
                12,
                json!({"action": "new", "proxyBypassList": "localhost"}),
            ),
        ] {
            let resp = handle_jsonrpc_message(
                &json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": { "name": "browser_tabs", "arguments": bad_arg }
                }),
                &mut mgr,
            )
            .expect("error response");
            assert_eq!(resp.pointer("/result/isError"), Some(&json!(true)));
            let msg = resp
                .pointer("/result/content/0/text")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            assert!(
                msg.contains("Direct proxy parameters are disabled"),
                "unexpected msg: {}",
                msg
            );
        }

        // Invalid profile slugs must fail closed BEFORE spawning moli.
        for bad_slug in ["../escape", "default", ".hidden", "Upper"] {
            let resp = handle_jsonrpc_message(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 20,
                    "method": "tools/call",
                    "params": {
                        "name": "browser_tabs",
                        "arguments": { "action": "new", "profile": bad_slug }
                    }
                }),
                &mut mgr,
            )
            .expect("error response");
            assert_eq!(resp.pointer("/result/isError"), Some(&json!(true)));
            let msg = resp
                .pointer("/result/content/0/text")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            assert!(
                msg.contains("Invalid profile name"),
                "expected slug error for '{}', got: {}",
                bad_slug,
                msg
            );
        }
    }

    #[test]
    fn handles_handoff_disabled_by_cli_flag() {
        let mut mgr = BrowserManager::new(BrowserConfig {
            moli_bin: Some(PathBuf::from("moli")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: std::env::temp_dir(),
            profiles_dir: std::env::temp_dir().join("sessfork_test_profiles_no_handoff"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: Vec::new(),
            max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
            enable_layout: false,
            default_compact: false,
            default_diff: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: false,
            handoff_timeout: std::time::Duration::from_secs(600),
        });

        let resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": { "name": "browser_handoff", "arguments": { "action": "start" } }
            }),
            &mut mgr,
        )
        .expect("disabled handoff error response");
        assert_eq!(resp.pointer("/result/isError"), Some(&json!(true)));
        let msg = resp
            .pointer("/result/content/0/text")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert!(msg.contains("--no-handoff"), "unexpected msg: {}", msg);
    }
}
