use crate::browser::{
    parse_batch_params, parse_batch_steps, parse_save_playbook_spec, parse_scout_options,
    parse_upload_paths, ActionSnapshotOptions, BrowserManager, NavigateCallOptions,
    NavigateExtractMode, NavigationWaitUntil,
};
use crate::forms::{parse_form_fill_fields, parse_handoff_uploads};
use crate::packs::{tool_pack, McpSession, PackId, PackSet, SchemaStyle, ToolsetMode};
use crate::trace::parse_trace_call_args_with_max;
use serde_json::{json, Value};
use std::time::Instant;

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
    let tools = vec![
        json!({
            "name": "browser_navigate",
            "description": "Navigate the current tab to a URL, optionally waiting for DOMContentLoaded/SPA text conditions and extracting Markdown/forms/tables in one call.",
            "annotations": tool_annotations("Navigate to URL", false, false, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "Target http(s):// URL" },
                    "snapshot": { "type": "boolean", "description": "Include accessibility snapshot (default: true)" },
                    "maxChars": { "type": "integer", "description": "Max snapshot/extracted characters (default: 32000)" },
                    "compact": { "type": "boolean", "description": "Zero-layout distilled view (interactive controls + headings/alerts only)" },
                    "scopeModal": { "type": "boolean", "description": "Scope output to topmost active modal dialog when present" },
                    "includeChrome": { "type": "boolean", "description": "Include full header/nav/footer/sidebar chrome in compact mode instead of collapsing landmarks" },
                    "waitUntil": { "type": "string", "enum": ["load", "domcontentloaded"], "description": "Page readiness event to wait for (default: 'load'; use 'domcontentloaded' on slow ad/image-heavy sites)" },
                    "timeoutMs": { "type": "integer", "description": "Navigation timeout in milliseconds (1000..30000, default: 20000)" },
                    "waitForText": { "type": "string", "description": "Optional SPA text to wait for before taking snapshot" },
                    "waitForTextGone": { "type": "string", "description": "Optional loading/skeleton text to wait to disappear before snapshot" },
                    "waitForAnyText": { "type": "array", "items": { "type": "string" }, "description": "Optional race-wait text branches (e.g. bilingual labels + login indicators) before snapshot" },
                    "waitTimeoutSecs": { "type": "number", "description": "Timeout in seconds for waitFor* condition (0.5..25, default: 10)" },
                    "extract": { "type": "string", "enum": ["markdown", "forms", "table"], "description": "Optionally extract clean Markdown, structured forms, or the first table in the same single turn" },
                    "useSiteHints": { "type": "boolean", "description": "Apply local host site wait presets and inject - Site Hint header (default: true)" },
                    "newTab": { "type": "boolean", "description": "Open a new tab (returns - Tab ID; exclusive with tabId)" }
                },
                "required": ["url"]
            }
        }),
        json!({
            "name": "browser_snapshot",
            "description": "Capture the accessibility tree of the current page (including same-origin iframes; cross-origin iframes stay isolated) with clickable [ref=eN] and container [ref=cN] handles. Pass optional 'ref' to scope the snapshot to a specific subtree.",
            "annotations": tool_annotations("Capture Accessibility Snapshot", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string", "description": "Optional snapshot ref (e.g. 'e3' or 'c2') from a prior snapshot to capture only that element's subtree; fails closed if unknown, stale, or detached" },
                    "maxChars": { "type": "integer", "description": "Max snapshot characters (default: 32000)" },
                    "compact": { "type": "boolean", "description": "Zero-layout distilled view (interactive controls + headings/alerts only)" },
                    "diff": { "type": "boolean", "description": "Return only +/- changes since previous snapshot on the same URL" },
                    "scopeModal": { "type": "boolean", "description": "Scope output to topmost active modal dialog when present" },
                    "includeChrome": { "type": "boolean", "description": "Include full header/nav/footer/sidebar chrome in compact mode instead of collapsing landmarks" }
                }
            }
        }),
        json!({
            "name": "browser_find",
            "description": "Search the current page accessibility tree (including collapsed navigation/chrome) by text, multi-branch anyOf, and/or ARIA role; returns compact snippets with ancestor path and [ref=eN].",
            "annotations": tool_annotations("Find Page Elements", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string", "description": "Case-insensitive substring to search for" },
                    "anyOf": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Match nodes containing any of these case-insensitive substrings"
                    },
                    "role": { "type": "string", "description": "Optional ARIA role filter (e.g. 'button', 'link', 'textbox')" },
                    "maxResults": { "type": "integer", "description": "Maximum matches to return (1..30, default: 8)" },
                    "contextSiblings": { "type": "integer", "description": "Surrounding AX items to show around each match (0..6, default: 2)" }
                }
            }
        }),
        json!({
            "name": "browser_inspect_forms",
            "description": "Inspect visible forms and controls on the current page, returning structured schema (labels, types, required/disabled, <select> options, validation errors, redacted secret fields) with stable [ref=fN] handles.",
            "annotations": tool_annotations("Inspect Page Forms", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "selector": { "type": "string", "description": "Optional CSS selector to scope inspection to a specific form or container" }
                }
            }
        }),
        json!({
            "name": "browser_fill_form",
            "description": "Atomically fill 1..40 form fields (text, select, checkbox/radio with hidden <label> fallback, richtext/CodeMirror/contenteditable, async searchable combobox) and/or attach --upload-root validated files via optional 'uploads', dispatching blur/focusout validation events, optionally reading values from --upload-root files (valueFromFile + jsonPointer/markdownSection), with 50ms read-back verification + 1 retry and zero plaintext echo. Never auto-clicks submit unless submit=true.",
            "annotations": tool_annotations("Fill Structured Form", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "fields": {
                        "type": "array",
                        "description": "Ordered list of 1..40 field specs: { ref|selector|label, mode?: auto|text|select|checkbox|radio|richtext|combobox, value?, checked?, optionLabel?, valueFromFile?, jsonPointer?, markdownSection?, clear?, waitAfterMs? }",
                        "items": { "type": "object" }
                    },
                    "uploads": {
                        "type": "array",
                        "description": "Optional 1..10 file uploads [{ ref?, selector?, paths: [...] }] validated against --upload-root and attached atomically after 'fields' before post-fill validation/submit",
                        "items": { "type": "object" }
                    },
                    "submit": { "type": "boolean", "description": "Click submit after filling (default: false); returns post-submit URL/alerts" },
                    "settleMs": { "type": "integer", "description": "Post-submit settle wait in ms (0..5000)" },
                    "scrollToSubmit": { "type": "boolean", "description": "Scroll submit into view when submit=false (default: true)" }
                }
            }
        }),
        json!({
            "name": "browser_extract_table",
            "description": "Extract visible <table> / [role=table] / [role=grid] into a compact Markdown table with inline [Label ref=tN] action handles, pagination links, and optional row filtering.",
            "annotations": tool_annotations("Extract Structured Table", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "selector": { "type": "string", "description": "Optional CSS selector scoping to a table or container" },
                    "tableIndex": { "type": "integer", "description": "0-based table index when multiple tables exist (default: 0)" },
                    "filterText": { "type": "string", "description": "Case-insensitive substring filter across row text" },
                    "maxRows": { "type": "integer", "description": "Maximum rows to return (1..200, default: 50)" },
                    "maxChars": { "type": "integer", "description": "Max Markdown characters (default: 32000)" }
                }
            }
        }),
        json!({
            "name": "browser_scout",
            "description": "Open 1..8 http(s):// URLs concurrently across temporary tabs (with domcontentloaded + bounded timeoutMs) and return forms/mailto/CAPTCHA hints or clean Markdown in a single turn.",
            "annotations": tool_annotations("Scout Multiple URLs", false, false, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "urls": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "1..8 http(s):// URLs to scout concurrently"
                    },
                    "timeoutMs": { "type": "integer", "description": "Per-URL timeout in milliseconds (1000..25000, default: 8000)" },
                    "waitUntil": { "type": "string", "enum": ["domcontentloaded", "load"], "description": "Readiness event per URL (default: 'domcontentloaded')" },
                    "extract": { "type": "string", "enum": ["forms", "markdown", "summary"], "description": "What to extract from each page (default: 'forms' with Direct Emails & CAPTCHA Hint)" },
                    "maxCharsPerUrl": { "type": "integer", "description": "Max output characters per URL (500..16000, default: 3000)" },
                    "isolatedContext": { "type": "string", "description": "Optional context name (default: 'default')" }
                },
                "required": ["urls"]
            }
        }),
        json!({
            "name": "browser_tabs",
            "description": "List (default), create (optionally in a named isolatedContext sandbox or pre-registered local profile), select, or close tabs.",
            "annotations": tool_annotations("Manage Browser Tabs", false, false, false, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "new", "select", "close"], "default": "list" },
                    "index": { "type": "integer", "minimum": 0, "description": "0-based tab index for select/close" },
                    "tabId": { "type": "string", "description": "Stable tabId for select/close" },
                    "isolatedContext": { "type": "string", "description": "Named isolated cookie/storage context for action='new'" },
                    "profile": { "type": "string", "description": "Pre-registered local sessfork profile name for action='new' (applies its configured proxy, timezone/locale, and isolated state; arbitrary proxyServer URLs are disallowed)" }
                }
            }
        }),
        json!({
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
        }),
        json!({
            "name": "browser_click",
            "description": "Click an element by ref or CSS selector and return an Action Receipt plus snapshot/diff.",
            "annotations": tool_annotations("Click Element", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string", "description": "Snapshot element ref (e.g. 'e1')" },
                    "selector": { "type": "string", "description": "Fallback CSS selector" },
                    "element": { "type": "string", "description": "Human-readable element label (optional)" },
                    "trusted": { "type": "boolean", "description": "Real CDP mouse events (requires --layout/--cdp-url; isTrusted=true)" },
                    "settleMs": { "type": "integer", "description": "Event-driven SPA write/DOM wait in ms (0..5000)" },
                    "snapshot": { "type": "boolean" },
                    "compact": { "type": "boolean" },
                    "diff": { "type": "boolean" },
                    "scopeModal": { "type": "boolean" },
                    "extract": { "type": "string", "enum": ["markdown"], "description": "Append 'markdown' body text" }
                }
            }
        }),
        json!({
            "name": "browser_type",
            "description": "Type text into an input/textarea by ref or CSS selector (React/Vue compatible) with Action Receipt.",
            "annotations": tool_annotations("Type Text", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string", "description": "Snapshot element ref" },
                    "selector": { "type": "string", "description": "Fallback CSS selector" },
                    "text": { "type": "string", "description": "Text to type" },
                    "clear": { "type": "boolean", "description": "Replace existing value (default: true)" },
                    "submit": { "type": "boolean", "description": "Press Enter / submit form after typing and settle navigation" },
                    "snapshot": { "type": "boolean" },
                    "compact": { "type": "boolean" },
                    "diff": { "type": "boolean" },
                    "scopeModal": { "type": "boolean" }
                },
                "required": ["text"]
            }
        }),
        json!({
            "name": "browser_press_key",
            "description": "Dispatch a keyboard key press (e.g. 'Enter', 'Escape', 'Tab') and return an Action Receipt.",
            "annotations": tool_annotations("Press Keyboard Key", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "key": { "type": "string" },
                    "compact": { "type": "boolean" },
                    "diff": { "type": "boolean" },
                    "scopeModal": { "type": "boolean" }
                },
                "required": ["key"]
            }
        }),
        json!({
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
                    "compact": { "type": "boolean" },
                    "diff": { "type": "boolean" },
                    "scopeModal": { "type": "boolean" }
                },
                "required": ["paths"]
            }
        }),
        json!({
            "name": "browser_frames",
            "description": "List the top frame and child iframes of the current tab with browser-authoritative origins and sanitized URLs (query/fragment/userinfo stripped).",
            "annotations": tool_annotations("List Page Frames", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "browser_batch",
            "description": "Run up to 12 UI steps (or replay a same-origin SitePlaybook) in one call with runtime role+text resolution, optional savePlaybook, and Action Receipt + Diff (typed text never echoed).",
            "annotations": tool_annotations("Execute Action Batch", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "steps": {
                        "type": "array",
                        "description": "1..12 steps. Targets accept ref, selector, or runtime { role?, text?|targetText?|name?, nth? }. Actions: click (allowNavigation?), type (text, clear?, submit?, allowMidSubmit?, allowNavigation?), select (value?|optionLabel?), check (checked?), press_key (key, allowNavigation?), wait_for (text?, textGone?, anyText?, download?, time? <= 10s, total <= 15s).",
                        "items": { "type": "object" }
                    },
                    "playbook": { "type": "string", "description": "Saved same-origin SitePlaybook ID to replay instead of 'steps'" },
                    "params": { "type": "object", "description": "Runtime parameter values for {{param}} placeholders inside 'playbook'" },
                    "savePlaybook": { "type": "object", "description": "Persist successful 'steps' as a parameterized same-origin playbook: { id, name?, paramKeys? }" },
                    "snapshot": { "type": "boolean" },
                    "compact": { "type": "boolean" },
                    "diff": { "type": "boolean" },
                    "scopeModal": { "type": "boolean" }
                }
            }
        }),
        json!({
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
        }),
        json!({
            "name": "browser_navigate_back",
            "description": "Go back to the previous page in tab history.",
            "annotations": tool_annotations("Navigate Back", false, false, false, true),
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "browser_wait_for",
            "description": "Wait for text to appear, text to disappear (textGone), any of multiple branch texts (anyText), a completed file download (download=true), or sleep for a bounded duration.",
            "annotations": tool_annotations("Wait for Page State", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string", "description": "Wait until this text appears in page text" },
                    "textGone": { "type": "string", "description": "Wait until this loading/progress text disappears" },
                    "anyText": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Wait until any branch string appears (race wait)"
                    },
                    "download": { "type": "boolean", "description": "Wait until a file download finishes saving into --output-dir/downloads" },
                    "time": { "type": "number", "description": "Seconds to wait or condition timeout (max 30)" },
                    "snapshot": { "type": "boolean", "description": "Include fresh compact accessibility snapshot with [ref=eN] handles after wait succeeds (default: false)" }
                }
            }
        }),
        json!({
            "name": "browser_console_messages",
            "description": "Return recent browser console log messages for the current tab.",
            "annotations": tool_annotations("Read Console Messages", true, false, true, false),
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "browser_network",
            "description": "Inspect redacted network requests captured on the current tab (hides static assets by default; never echoes cookies, auth headers, query tokens, or raw response strings) and inspect any JSON response's 2KB-budgeted structural shape, redacted request auth header names, and zero-secret CLI replay hint via requestId.",
            "annotations": tool_annotations("Inspect Redacted Network & JSON Shapes", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "includeStatic": { "type": "boolean", "description": "Include static assets like images, CSS, fonts, media (default: false)" },
                    "filter": { "type": "string", "description": "Optional case-insensitive substring filter against redacted URL, method, type, MIME, or status" },
                    "requestId": { "type": "string", "description": "Optional request handle (e.g. 'r1') from list output to inspect its JSON structural shape and login-wall/WAF diagnosis without echoing raw values" },
                    "maxEntries": { "type": "integer", "description": "Max list entries to return (1..200, default: 40)" },
                    "maxShapeBytes": { "type": "integer", "description": "Byte budget for JSON shape output when requestId is set (256..8192, default: 2048)" },
                    "clear": { "type": "boolean", "description": "Clear the current tab's in-memory network observation buffer after returning (does not modify page or site state; default: false)" }
                }
            }
        }),
        json!({
            "name": "browser_take_screenshot",
            "description": "Capture a PNG screenshot into --output-dir (requires --layout).",
            "annotations": tool_annotations("Capture PNG Screenshot", false, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "filename": { "type": "string", "description": "Output filename inside --output-dir" }
                }
            }
        }),
        json!({
            "name": "browser_extract_markdown",
            "description": "Extract clean, structure-first Markdown from the current page DOM without triggering layout or paint (defaults to main/article content while stripping nav/footer chrome).",
            "annotations": tool_annotations("Extract Clean Markdown", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "selector": { "type": "string", "description": "Optional CSS selector to scope extraction (e.g. 'main', 'article')" },
                    "mainOnly": { "type": "boolean", "description": "Focus on <main>/<article> and skip <nav>/<footer>/<aside> when selector is omitted (default: true)" },
                    "cursor": { "type": "string", "description": "Continue a truncated Markdown read on the same page using Next cursor. Keep the same selector and mainOnly. Append only Segment chars characters of each Markdown body." },
                    "maxChars": { "type": "integer", "description": "Max Markdown characters (default: 32000)" }
                }
            }
        }),
        json!({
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
        }),
        json!({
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
        }),
        json!({
            "name": "browser_handoff",
            "description": "Hand off the current headless tab to a temporary isolated headed Chrome window for manual verification/login or human-in-the-loop prefilled form review & submission (never auto-clicks Submit), then pull updated domain-scoped session state back without echoing credentials.",
            "annotations": tool_annotations("Hand Off Tab to Human Window", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["start", "fill", "status", "complete", "cancel"] },
                    "handoffId": { "type": "string", "description": "Required for fill, complete, and cancel; optional for status (lists all active handoffs when omitted) and start (paired with replaceExisting=true to replace one specific window)" },
                    "reason": { "type": "string", "description": "Short prompt explaining what manual step the user needs to perform" },
                    "persist": { "type": "boolean", "description": "On complete: persist updated domain-scoped state to disk Profile/state.json (default: false)" },
                    "allowDomains": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional additional allowed domains (validated against public-suffix rules) for state return"
                    },
                    "fields": {
                        "type": "array",
                        "description": "Optional form fields (same schema as browser_fill_form) to prefill in the isolated headed window for human review before manual Submit",
                        "items": { "type": "object" }
                    },
                    "uploads": {
                        "type": "array",
                        "description": "Optional file uploads [{ ref?, selector?, paths: [...] }] validated against --upload-root and attached inside the headed window",
                        "items": {
                            "type": "object",
                            "properties": {
                                "ref": { "type": "string" },
                                "selector": { "type": "string" },
                                "paths": { "type": "array", "items": { "type": "string" } }
                            },
                            "required": ["paths"]
                        }
                    },
                    "scrollToSubmit": { "type": "boolean", "description": "Scroll target form Submit button into view after prefill (default: true; never clicks Submit)" },
                    "replaceExisting": { "type": "boolean", "description": "On start: optional; when handoffId is provided, cleanly close and replace only that handoff window (otherwise closes only handoffs bound to the same tab). Up to 4 concurrent handoff windows are supported without replaceExisting (default: false; closed windows are reaped automatically)" },
                    "carryDomState": { "type": "boolean", "description": "On start: automatically carry visible non-secret dirty form fields and staged uploads from the headless tab into the headed window in memory (default: true when 'fields' is omitted or empty; never copies passwords or echoes values)" },
                    "compact": { "type": "boolean" },
                    "scopeModal": { "type": "boolean" }
                },
                "required": ["action"]
            }
        }),
        json!({
            "name": "browser_trace",
            "description": "Inspect the always-on in-memory redacted flight recorder (default 128 steps) and same-origin site memory, flush/stream redacted .jsonl traces, or promote/manage same-origin SitePlaybooks and site hints (zero raw passwords, cookies, typed plaintext, or arbitrary path reads).",
            "annotations": tool_annotations("Inspect or Save Session Trace", false, false, false, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["summary", "save", "start", "stop", "clear", "promote_playbook", "set_site_hint", "delete_playbook", "clear_site_hint"],
                        "description": "Operation: 'summary' (default), 'save', 'start', 'stop', 'clear', 'promote_playbook', 'set_site_hint', 'delete_playbook', or 'clear_site_hint'"
                    },
                    "last": {
                        "type": "integer",
                        "description": "Recent step count for 'summary' or 'promote_playbook' (1..=ring size, default: 20)"
                    },
                    "playbookId": { "type": "string", "description": "Playbook ID for promote_playbook / delete_playbook" },
                    "playbookName": { "type": "string", "description": "Short human label for promote_playbook" },
                    "host": { "type": "string", "description": "Optional explicit host for site-memory actions (defaults to current tab host)" },
                    "wait": { "type": "object", "description": "Wait preset { waitUntil?, waitForAnyText?, waitForTextGone? } for set_site_hint" },
                    "comboboxAliases": { "type": "object", "description": "Map of { queryLabel: canonicalOption } for set_site_hint" },
                    "knownCaptcha": { "type": "string", "enum": ["none", "recaptcha", "hcaptcha", "turnstile"], "description": "CAPTCHA hint enum for set_site_hint" }
                }
            }
        }),
        json!({
            "name": "browser_close",
            "description": "Close the underlying Moli browser instance cleanly.",
            "annotations": tool_annotations("Close Browser Session", false, false, true, false),
            "inputSchema": { "type": "object", "properties": {} }
        }),
    ];
    let mut manifest = Value::Array(tools);
    inject_optional_tab_id_schema(&mut manifest, false);
    manifest
}

fn tool_supports_scoped_tab_id(name: &str) -> bool {
    matches!(
        name,
        "browser_navigate"
            | "browser_snapshot"
            | "browser_find"
            | "browser_inspect_forms"
            | "browser_fill_form"
            | "browser_extract_table"
            | "browser_set_storage_state"
            | "browser_click"
            | "browser_type"
            | "browser_press_key"
            | "browser_file_upload"
            | "browser_frames"
            | "browser_batch"
            | "browser_evaluate"
            | "browser_navigate_back"
            | "browser_wait_for"
            | "browser_console_messages"
            | "browser_network"
            | "browser_take_screenshot"
            | "browser_extract_markdown"
            | "browser_webmcp_list"
            | "browser_webmcp_call"
            | "browser_handoff"
            | "browser_trace"
    )
}

fn inject_optional_tab_id_schema(manifest: &mut Value, compact: bool) {
    let Some(arr) = manifest.as_array_mut() else {
        return;
    };
    let short_schema = json!({ "type": "string" });
    let nav_schema = json!({
        "type": "string",
        "description": "Optional stable tabId to target without changing the active tab"
    });
    for tool in arr.iter_mut() {
        let Some(name) = tool.get("name").and_then(Value::as_str) else {
            continue;
        };
        if !tool_supports_scoped_tab_id(name) {
            continue;
        }
        let schema = if !compact && name == "browser_navigate" {
            &nav_schema
        } else {
            &short_schema
        };
        if let Some(props) = tool
            .pointer_mut("/inputSchema/properties")
            .and_then(Value::as_object_mut)
        {
            props
                .entry("tabId".to_string())
                .or_insert_with(|| schema.clone());
        }
    }
}

fn parse_optional_tab_id(args: &Value) -> Result<Option<&str>, String> {
    match args.get("tabId") {
        None => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err("Parameter 'tabId' must be a non-empty tab ID string".to_string());
            }
            Ok(Some(trimmed))
        }
        Some(_) => Err("Parameter 'tabId' must be a string".to_string()),
    }
}

#[cfg(test)]
pub const CORE_TOOLSET_NAMES: &[&str] = &[
    "browser_navigate",
    "browser_snapshot",
    "browser_find",
    "browser_click",
    "browser_type",
    "browser_fill_form",
    "browser_batch",
    "browser_network",
    "browser_tabs",
];

/// Compact 9-tool orthogonal manifest (`--toolset core`) cutting per-turn LLM schema tax by ~5x
/// while `dispatch_tool` continues accepting all 27 tools.
pub fn core_tools_manifest() -> Value {
    let mut manifest = Value::Array(vec![
        json!({
            "name": "browser_navigate",
            "description": "Navigate to http(s) URL; optional wait/extract (markdown|forms|table) or newTab.",
            "annotations": tool_annotations("Navigate to URL", false, false, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string" },
                    "snapshot": { "type": "boolean" },
                    "compact": { "type": "boolean" },
                    "waitUntil": { "type": "string", "enum": ["load", "domcontentloaded"] },
                    "timeoutMs": { "type": "integer" },
                    "waitForText": { "type": "string" },
                    "waitForTextGone": { "type": "string" },
                    "waitForAnyText": { "type": "array", "items": { "type": "string" } },
                    "extract": { "type": "string", "enum": ["markdown", "forms", "table"] },
                    "newTab": { "type": "boolean" }
                },
                "required": ["url"]
            }
        }),
        json!({
            "name": "browser_snapshot",
            "description": "Capture accessibility snapshot (including same-origin iframes) with [ref=eN]/[ref=cN] handles; pass optional 'ref' to scope to a subtree.",
            "annotations": tool_annotations("Capture Accessibility Snapshot", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string" },
                    "maxChars": { "type": "integer" },
                    "compact": { "type": "boolean" },
                    "diff": { "type": "boolean" },
                    "scopeModal": { "type": "boolean" },
                    "includeChrome": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "browser_find",
            "description": "Find AX elements by text, anyOf, or ARIA role with [ref=eN].",
            "annotations": tool_annotations("Find Page Elements", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string" },
                    "anyOf": { "type": "array", "items": { "type": "string" } },
                    "role": { "type": "string" },
                    "maxResults": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "browser_click",
            "description": "Click ref/selector; returns receipt + diff/snapshot (settleMs, extract='markdown').",
            "annotations": tool_annotations("Click Element", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string" },
                    "selector": { "type": "string" },
                    "trusted": { "type": "boolean" },
                    "settleMs": { "type": "integer" },
                    "snapshot": { "type": "boolean" },
                    "compact": { "type": "boolean" },
                    "diff": { "type": "boolean" },
                    "extract": { "type": "string", "enum": ["markdown"] }
                }
            }
        }),
        json!({
            "name": "browser_type",
            "description": "Type text into input/textarea by ref/selector with Action Receipt.",
            "annotations": tool_annotations("Type Text", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string" },
                    "selector": { "type": "string" },
                    "text": { "type": "string" },
                    "clear": { "type": "boolean" },
                    "submit": { "type": "boolean" },
                    "snapshot": { "type": "boolean" },
                    "compact": { "type": "boolean" },
                    "diff": { "type": "boolean" }
                },
                "required": ["text"]
            }
        }),
        json!({
            "name": "browser_fill_form",
            "description": "Atomically fill 1..40 fields ([{ref|selector|label, value?, valueFromFile?, checked?, optionLabel?, mode?}]) and optional uploads ([{ref?, selector?, paths:[...]}]).",
            "annotations": tool_annotations("Fill Structured Form", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "fields": { "type": "array", "items": { "type": "object" } },
                    "uploads": { "type": "array", "items": { "type": "object" } },
                    "submit": { "type": "boolean" },
                    "settleMs": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "browser_batch",
            "description": "Run 1..12 UI steps ([{action: click|type|select|check|press_key|wait_for, ref|selector?, text?, optionLabel?, checked?, waitForText?}]) or saved playbook in one call.",
            "annotations": tool_annotations("Execute Action Batch", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "steps": { "type": "array", "items": { "type": "object" } },
                    "playbook": { "type": "string" },
                    "params": { "type": "object" },
                    "snapshot": { "type": "boolean" },
                    "compact": { "type": "boolean" },
                    "diff": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "browser_network",
            "description": "Inspect redacted XHR/Fetch requests and 2KB JSON response shapes via requestId.",
            "annotations": tool_annotations("Inspect Redacted Network & JSON Shapes", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "filter": { "type": "string" },
                    "requestId": { "type": "string" },
                    "includeStatic": { "type": "boolean" },
                    "maxEntries": { "type": "integer" },
                    "clear": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "browser_tabs",
            "description": "Manage tabs (list [default]|new|select|close) with optional isolatedContext or local profile.",
            "annotations": tool_annotations("Manage Browser Tabs", false, false, false, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "new", "select", "close"], "default": "list" },
                    "index": { "type": "integer", "minimum": 0 },
                    "tabId": { "type": "string" },
                    "isolatedContext": { "type": "string" },
                    "profile": { "type": "string" }
                }
            }
        }),
    ]);
    inject_optional_tab_id_schema(&mut manifest, true);
    manifest
}

/// Compact schemas for all 27 browser tools (stripping verbose per-property descriptions and
/// low-frequency optional flags while preserving primary parameters, types, enums, required keys,
/// and truthful MCP annotations; pass `--schema-style full` to advertise every optional parameter).
pub fn compact_tools_manifest() -> Value {
    let mut manifest = Value::Array(vec![
        json!({
            "name": "browser_navigate",
            "description": "Navigate to http(s) URL; optional wait/extract (markdown|forms|table) or newTab.",
            "annotations": tool_annotations("Navigate to URL", false, false, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string" },
                    "snapshot": { "type": "boolean" },
                    "compact": { "type": "boolean" },
                    "waitUntil": { "type": "string", "enum": ["load", "domcontentloaded"] },
                    "timeoutMs": { "type": "integer" },
                    "waitForText": { "type": "string" },
                    "waitForTextGone": { "type": "string" },
                    "waitForAnyText": { "type": "array", "items": { "type": "string" } },
                    "extract": { "type": "string", "enum": ["markdown", "forms", "table"] },
                    "newTab": { "type": "boolean" }
                },
                "required": ["url"]
            }
        }),
        json!({
            "name": "browser_snapshot",
            "description": "Capture accessibility snapshot (including same-origin iframes) with [ref=eN]/[ref=cN] handles; pass optional 'ref' to scope to a subtree.",
            "annotations": tool_annotations("Capture Accessibility Snapshot", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string" },
                    "maxChars": { "type": "integer" },
                    "compact": { "type": "boolean" },
                    "diff": { "type": "boolean" },
                    "scopeModal": { "type": "boolean" },
                    "includeChrome": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "browser_find",
            "description": "Find AX elements by text, anyOf, or ARIA role with [ref=eN].",
            "annotations": tool_annotations("Find Page Elements", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string" },
                    "anyOf": { "type": "array", "items": { "type": "string" } },
                    "role": { "type": "string" },
                    "maxResults": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "browser_inspect_forms",
            "description": "Inspect visible forms/controls with labels, options, validation errors, and [ref=fN] handles.",
            "annotations": tool_annotations("Inspect Page Forms", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "selector": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "browser_fill_form",
            "description": "Atomically fill 1..40 fields ([{ref|selector|label, value?, valueFromFile?, checked?, optionLabel?, mode?}]) and optional uploads ([{ref?, selector?, paths:[...]}]).",
            "annotations": tool_annotations("Fill Structured Form", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "fields": { "type": "array", "items": { "type": "object" } },
                    "uploads": { "type": "array", "items": { "type": "object" } },
                    "submit": { "type": "boolean" },
                    "settleMs": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "browser_extract_table",
            "description": "Extract visible table/grid as Markdown with [Label ref=tN] handles and optional row filtering.",
            "annotations": tool_annotations("Extract Structured Table", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "selector": { "type": "string" },
                    "tableIndex": { "type": "integer" },
                    "filterText": { "type": "string" },
                    "maxRows": { "type": "integer" },
                    "maxChars": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "browser_scout",
            "description": "Scout 1..8 http(s) URLs concurrently and extract forms/emails/CAPTCHA hints or Markdown in one turn.",
            "annotations": tool_annotations("Scout Multiple URLs", false, false, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "urls": { "type": "array", "items": { "type": "string" } },
                    "timeoutMs": { "type": "integer" },
                    "waitUntil": { "type": "string", "enum": ["domcontentloaded", "load"] },
                    "extract": { "type": "string", "enum": ["forms", "markdown", "summary"] },
                    "maxCharsPerUrl": { "type": "integer" },
                    "isolatedContext": { "type": "string" }
                },
                "required": ["urls"]
            }
        }),
        json!({
            "name": "browser_tabs",
            "description": "Manage tabs (list [default]|new|select|close) with optional isolatedContext or local profile.",
            "annotations": tool_annotations("Manage Browser Tabs", false, false, false, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "new", "select", "close"], "default": "list" },
                    "index": { "type": "integer", "minimum": 0 },
                    "tabId": { "type": "string" },
                    "isolatedContext": { "type": "string" },
                    "profile": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "browser_set_storage_state",
            "description": "Hot-reload Cookies/LocalStorage from a storageState JSON file inside --output-dir (zero credential echo).",
            "annotations": tool_annotations("Hot-Reload Session Storage State", false, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "filename": { "type": "string" }
                },
                "required": ["filename"]
            }
        }),
        json!({
            "name": "browser_click",
            "description": "Click ref/selector; returns receipt + diff/snapshot (settleMs, extract='markdown').",
            "annotations": tool_annotations("Click Element", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string" },
                    "selector": { "type": "string" },
                    "trusted": { "type": "boolean" },
                    "settleMs": { "type": "integer" },
                    "snapshot": { "type": "boolean" },
                    "compact": { "type": "boolean" },
                    "diff": { "type": "boolean" },
                    "extract": { "type": "string", "enum": ["markdown"] }
                }
            }
        }),
        json!({
            "name": "browser_type",
            "description": "Type text into input/textarea by ref/selector with Action Receipt.",
            "annotations": tool_annotations("Type Text", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string" },
                    "selector": { "type": "string" },
                    "text": { "type": "string" },
                    "clear": { "type": "boolean" },
                    "submit": { "type": "boolean" },
                    "snapshot": { "type": "boolean" },
                    "compact": { "type": "boolean" },
                    "diff": { "type": "boolean" }
                },
                "required": ["text"]
            }
        }),
        json!({
            "name": "browser_press_key",
            "description": "Dispatch a keyboard key press (e.g. 'Enter', 'Escape', 'Tab') and return an Action Receipt.",
            "annotations": tool_annotations("Press Keyboard Key", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "key": { "type": "string" },
                    "compact": { "type": "boolean" },
                    "diff": { "type": "boolean" },
                    "scopeModal": { "type": "boolean" }
                },
                "required": ["key"]
            }
        }),
        json!({
            "name": "browser_file_upload",
            "description": "Upload local files inside --upload-root to <input type=\"file\"> (paths=[] to clear).",
            "annotations": tool_annotations("Upload Local Files", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string" },
                    "selector": { "type": "string" },
                    "paths": { "type": "array", "items": { "type": "string" } },
                    "compact": { "type": "boolean" },
                    "diff": { "type": "boolean" },
                    "scopeModal": { "type": "boolean" }
                },
                "required": ["paths"]
            }
        }),
        json!({
            "name": "browser_frames",
            "description": "List top frame and child iframes with authoritative origins and sanitized URLs.",
            "annotations": tool_annotations("List Page Frames", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "browser_batch",
            "description": "Run 1..12 UI steps ([{action: click|type|select|check|press_key|wait_for, ref|selector?, text?, optionLabel?, checked?, waitForText?}]) or saved playbook in one call.",
            "annotations": tool_annotations("Execute Action Batch", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "steps": { "type": "array", "items": { "type": "object" } },
                    "playbook": { "type": "string" },
                    "params": { "type": "object" },
                    "snapshot": { "type": "boolean" },
                    "compact": { "type": "boolean" },
                    "diff": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "browser_evaluate",
            "description": "Evaluate JS expression/arrow function in current page or authorized child iframe.",
            "annotations": tool_annotations("Evaluate JavaScript", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "function": { "type": "string" },
                    "expression": { "type": "string" },
                    "frameId": { "type": "string" },
                    "allowCrossOrigin": { "type": "boolean" },
                    "expectedOrigin": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "browser_navigate_back",
            "description": "Go back to the previous page in tab history.",
            "annotations": tool_annotations("Navigate Back", false, false, false, true),
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "browser_wait_for",
            "description": "Wait for text, textGone, anyText, completed download, or bounded sleep (optional snapshot).",
            "annotations": tool_annotations("Wait for Page State", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string" },
                    "textGone": { "type": "string" },
                    "anyText": { "type": "array", "items": { "type": "string" } },
                    "download": { "type": "boolean" },
                    "time": { "type": "number" },
                    "snapshot": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "browser_console_messages",
            "description": "Return recent browser console log messages for the current tab.",
            "annotations": tool_annotations("Read Console Messages", true, false, true, false),
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "browser_network",
            "description": "Inspect redacted XHR/Fetch requests and 2KB JSON response shapes via requestId.",
            "annotations": tool_annotations("Inspect Redacted Network & JSON Shapes", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "filter": { "type": "string" },
                    "requestId": { "type": "string" },
                    "includeStatic": { "type": "boolean" },
                    "maxEntries": { "type": "integer" },
                    "clear": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "browser_take_screenshot",
            "description": "Capture a PNG screenshot into --output-dir (requires --layout).",
            "annotations": tool_annotations("Capture PNG Screenshot", false, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "filename": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "browser_extract_markdown",
            "description": "Extract clean structure-first Markdown from current DOM without layout (defaults to main/article).",
            "annotations": tool_annotations("Extract Clean Markdown", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "selector": { "type": "string" },
                    "mainOnly": { "type": "boolean" },
                    "cursor": { "type": "string" },
                    "maxChars": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "browser_webmcp_list",
            "description": "List native WebMCP tools registered by the current page and child frames.",
            "annotations": tool_annotations("List Page WebMCP Tools", true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "frameId": { "type": "string" },
                    "waitMs": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "browser_webmcp_call",
            "description": "Invoke a page-registered WebMCP tool with JSON arguments (zero clicks, inherits auth).",
            "annotations": tool_annotations("Invoke Page WebMCP Tool", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "arguments": { "type": "object" },
                    "frameId": { "type": "string" },
                    "confirm": { "type": "boolean" },
                    "timeoutMs": { "type": "integer" }
                },
                "required": ["name"]
            }
        }),
        json!({
            "name": "browser_handoff",
            "description": "Hand off tab to human verification/login window with optional zero-echo prefill fields ([{ref|selector|label, value?|valueFromFile?}]) and uploads ([{ref?, selector?, paths:[...]}]), then pull updated session state back.",
            "annotations": tool_annotations("Hand Off Tab to Human Window", false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["start", "fill", "status", "complete", "cancel"] },
                    "handoffId": { "type": "string" },
                    "reason": { "type": "string" },
                    "persist": { "type": "boolean" },
                    "fields": { "type": "array", "items": { "type": "object" } },
                    "uploads": { "type": "array", "items": { "type": "object" } }
                },
                "required": ["action"]
            }
        }),
        json!({
            "name": "browser_trace",
            "description": "Inspect/save redacted flight recorder (128 steps) and manage same-origin SitePlaybooks/hints.",
            "annotations": tool_annotations("Inspect or Save Session Trace", false, false, false, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["summary", "save", "start", "stop", "clear", "promote_playbook", "set_site_hint", "delete_playbook", "clear_site_hint"]
                    },
                    "last": { "type": "integer" },
                    "playbookId": { "type": "string" },
                    "playbookName": { "type": "string" },
                    "host": { "type": "string" },
                    "wait": { "type": "object" },
                    "comboboxAliases": { "type": "object" },
                    "knownCaptcha": { "type": "string", "enum": ["none", "recaptcha", "hcaptcha", "turnstile"] }
                }
            }
        }),
        json!({
            "name": "browser_close",
            "description": "Close the underlying Moli browser instance cleanly.",
            "annotations": tool_annotations("Close Browser Session", false, false, true, false),
            "inputSchema": { "type": "object", "properties": {} }
        }),
    ]);
    inject_optional_tab_id_schema(&mut manifest, true);
    manifest
}

/// Lightweight dynamic capability-pack management & static-client proxy meta-tool
/// (`<= 860 B`, keeping `--packs core --dynamic-packs` under `5,280 B` and strictly `>5x` smaller than `full`).
/// The pack->tool map uses exact `browser_<suffix>` names; `take_screenshot` is only listed when
/// layout is supported (`--layout` / `--cdp-url` / launcher profile), mirroring tools/list filtering.
pub fn load_pack_tool_schema(layout_supported: bool) -> Value {
    let extract = if layout_supported {
        "extract(extract_markdown/extract_table/scout/take_screenshot)"
    } else {
        "extract(extract_markdown/extract_table/scout)"
    };
    json!({
        "name": "browser_load_pack",
        "description": format!("action=call if hidden; browser_*: {extract},forms(inspect_forms/fill_form/file_upload),batch(batch/wait_for),network(network/console_messages),eval(frames/evaluate),handoff(handoff/set_storage_state),trace,webmcp(webmcp_list/webmcp_call)"),
        "annotations": tool_annotations("Packs", false, true, false, true),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": { "type": "string", "enum": ["list", "enable", "disable", "call"], "default": "enable" },
                "packs": {
                    "type": "array",
                    "items": {
                        "type": "string",
                        "enum": ["extract", "forms", "batch", "network", "eval", "handoff", "trace", "webmcp"]
                    }
                },
                "includeSchemas": { "type": "boolean" },
                "tool": { "type": "string" },
                "arguments": { "type": "object" }
            }
        }
    })
}

pub fn tools_manifest_for_session(browser: &BrowserManager, session: &McpSession) -> Value {
    let denied = session.pack_state.denied_packs();
    let mut tools = if session.pack_state.uses_legacy_core_manifest() {
        let base_legacy = match tools_manifest_for_browser(browser, ToolsetMode::Core) {
            Value::Array(arr) => arr,
            _ => Vec::new(),
        };
        let selected = if session.pack_state.schema_style() == SchemaStyle::Full {
            let legacy_names: Vec<String> = base_legacy
                .iter()
                .filter_map(|t| t.get("name").and_then(Value::as_str).map(ToString::to_string))
                .collect();
            match tools_manifest() {
                Value::Array(full_arr) => full_arr
                    .into_iter()
                    .filter(|t| {
                        t.get("name")
                            .and_then(Value::as_str)
                            .is_some_and(|n| legacy_names.iter().any(|ln| ln == n))
                    })
                    .collect(),
                _ => Vec::new(),
            }
        } else {
            base_legacy
        };
        if denied.is_empty() {
            selected
        } else {
            selected
                .into_iter()
                .filter(|t| {
                    t.get("name")
                        .and_then(Value::as_str)
                        .and_then(tool_pack)
                        .is_none_or(|p| !denied.contains(p))
                })
                .collect()
        }
    } else {
        let active = session.pack_state.active_packs();
        let source = if session.pack_state.use_compact_schemas() {
            compact_tools_manifest()
        } else {
            tools_manifest()
        };
        let mut combined: Vec<Value> = Vec::new();
        let mut seen_names: Vec<String> = Vec::new();
        // When a session started from `--toolset core --dynamic-packs`, additive dynamic enables
        // preserve the previously advertised legacy core tools (including conditional
        // `browser_handoff` / `browser_set_storage_state` and legacy core members) unless denied
        // or explicitly disabled.
        if session.pack_state.started_from_legacy_core() {
            let legacy_disabled = session.pack_state.disabled_legacy_packs();
            let base_legacy = match tools_manifest_for_browser(browser, ToolsetMode::Core) {
                Value::Array(arr) => arr,
                _ => Vec::new(),
            };
            let legacy_tools: Vec<Value> = if session.pack_state.schema_style() == SchemaStyle::Full
            {
                let legacy_names: Vec<String> = base_legacy
                    .iter()
                    .filter_map(|t| t.get("name").and_then(Value::as_str).map(ToString::to_string))
                    .collect();
                match tools_manifest() {
                    Value::Array(full_arr) => full_arr
                        .into_iter()
                        .filter(|t| {
                            t.get("name")
                                .and_then(Value::as_str)
                                .is_some_and(|n| legacy_names.iter().any(|ln| ln == n))
                        })
                        .collect(),
                    _ => Vec::new(),
                }
            } else {
                base_legacy
            };
            for tool in legacy_tools {
                let Some(name) = tool.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if let Some(pack) = tool_pack(name) {
                    if denied.contains(pack) || legacy_disabled.contains(pack) {
                        continue;
                    }
                }
                seen_names.push(name.to_string());
                combined.push(tool);
            }
        }
        if let Value::Array(arr) = source {
            for tool in arr {
                let Some(name) = tool.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if seen_names.iter().any(|existing| existing == name) {
                    continue;
                }
                if tool_pack(name).is_some_and(|p| active.contains(p) && !denied.contains(p)) {
                    seen_names.push(name.to_string());
                    combined.push(tool);
                }
            }
        }
        combined
    };

    if session.pack_state.dynamic_packs() {
        tools.push(load_pack_tool_schema(browser.trusted_click_supported()));
    }
    filter_tool_schemas_for_browser(&mut tools, browser);
    Value::Array(tools)
}

fn filter_tool_schemas_for_browser(tools: &mut Vec<Value>, browser: &BrowserManager) {
    if browser.trusted_click_supported() {
        return;
    }
    tools.retain(|tool| {
        tool.get("name").and_then(Value::as_str) != Some("browser_take_screenshot")
    });
    for tool in tools.iter_mut() {
        if tool.get("name").and_then(Value::as_str) == Some("browser_click") {
            if let Some(props) = tool
                .pointer_mut("/inputSchema/properties")
                .and_then(Value::as_object_mut)
            {
                props.remove("trusted");
            }
        }
    }
}

#[cfg(test)]
pub fn tools_manifest_for_mode(mode: ToolsetMode) -> Value {
    match mode {
        ToolsetMode::Full => tools_manifest(),
        ToolsetMode::Core => core_tools_manifest(),
    }
}

pub fn tools_manifest_for_browser(browser: &BrowserManager, mode: ToolsetMode) -> Value {
    let mut manifest = match mode {
        ToolsetMode::Full => tools_manifest(),
        ToolsetMode::Core => {
            let mut tools = match core_tools_manifest() {
                Value::Array(arr) => arr,
                _ => Vec::new(),
            };
            if browser.has_storage_state() {
                tools.push(json!({
                    "name": "browser_set_storage_state",
                    "description": "Hot-reload Cookies/LocalStorage from a storageState JSON file inside --output-dir (zero credential echo).",
                    "annotations": tool_annotations("Hot-Reload Session Storage State", false, false, true, false),
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "filename": { "type": "string" }
                        },
                        "required": ["filename"]
                    }
                }));
            }
            if browser.handoff_enabled() {
                tools.push(json!({
                    "name": "browser_handoff",
                    "description": "Hand off tab to human verification/login window with optional zero-echo prefill fields ([{ref|selector|label, value?|valueFromFile?}]) and uploads ([{ref?, selector?, paths:[...]}]), then pull updated session state back.",
                    "annotations": tool_annotations("Hand Off Tab to Human Window", false, true, false, true),
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "action": { "type": "string", "enum": ["start", "fill", "status", "complete", "cancel"] },
                            "handoffId": { "type": "string" },
                            "reason": { "type": "string" },
                            "persist": { "type": "boolean" },
                            "fields": { "type": "array", "items": { "type": "object" } },
                            "uploads": { "type": "array", "items": { "type": "object" } }
                        },
                        "required": ["action"]
                    }
                }));
            }
            let mut manifest = Value::Array(tools);
            inject_optional_tab_id_schema(&mut manifest, true);
            manifest
        }
    };
    if let Value::Array(ref mut arr) = manifest {
        filter_tool_schemas_for_browser(arr, browser);
    }
    manifest
}

fn tool_call_jsonrpc_response(req_id: Value, text: String, is_error: bool) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "content": [{ "type": "text", "text": text }],
            "isError": is_error
        }
    })
}

fn execute_regular_tool_call(
    tool_name: &str,
    args: &Value,
    browser: &mut BrowserManager,
    session: &McpSession,
) -> (String, bool) {
    // Fail-closed before tab scoping or tracing so denied tools cannot probe browser state.
    if let Err(denied_err) = session.pack_state.check_tool_allowed(tool_name) {
        return (denied_err, true);
    }

    let requested_tab_id = match parse_optional_tab_id(args) {
        Ok(v) => v.map(ToString::to_string),
        Err(e) => return (e, true),
    };
    if requested_tab_id.is_some() {
        if tool_name == "browser_close" {
            return (
                "Parameter 'tabId' is not supported by 'browser_close' (use browser_tabs action='close' with tabId to close a single tab)".to_string(),
                true,
            );
        }
        if tool_name == "browser_scout" {
            return (
                "Parameter 'tabId' is not supported by 'browser_scout'".to_string(),
                true,
            );
        }
        if tool_name == "browser_navigate"
            && args.get("newTab").and_then(Value::as_bool) == Some(true)
        {
            return (
                "Parameters 'newTab' and 'tabId' cannot be combined".to_string(),
                true,
            );
        }
    }
    let mut recovered_reaped_tab: Option<String> = None;
    let scoped_prev_tab = if let Some(ref tid) = requested_tab_id {
        if tool_supports_scoped_tab_id(tool_name) {
            match browser.activate_tab_by_id_scoped(tid) {
                Ok(prev) => Some(prev),
                Err(e) => {
                    if tool_name == "browser_navigate" && browser.take_reaped_default_tab_id(tid) {
                        recovered_reaped_tab = Some(tid.clone());
                        browser.current_tab_target_id().map(Some)
                    } else {
                        return (e, true);
                    }
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    let trace_snap = if tool_name != "browser_trace" {
        Some(browser.begin_tool_trace(tool_name, args))
    } else {
        None
    };
    let started = Instant::now();
    let outcome = dispatch_tool_with_context(
        tool_name,
        args,
        browser,
        session.pack_state.denied_packs(),
        recovered_reaped_tab.as_deref(),
    );
    if let Some(snap) = trace_snap {
        browser.finish_tool_trace(snap, tool_name, args, started.elapsed(), &outcome);
    }
    if let Some(prev_tab) = scoped_prev_tab {
        browser.restore_tab_after_scoped(prev_tab);
    }
    if outcome.is_ok() && !matches!(tool_name, "browser_close" | "browser_trace") {
        browser.touch_activity();
    }
    match outcome {
        Ok(t) => {
            let failed_write = matches!(
                tool_name,
                "browser_click"
                    | "browser_type"
                    | "browser_press_key"
                    | "browser_batch"
                    | "browser_file_upload"
            ) && crate::trace::receipt_line(&t)
                .is_some_and(|line| line.starts_with("WRITE_FAILED |"));
            (t, failed_write)
        }
        Err(e) => (e, true),
    }
}

fn handle_browser_load_pack(
    args: &Value,
    browser: &mut BrowserManager,
    session: &mut McpSession,
) -> (String, bool, Vec<Value>) {
    if !session.pack_state.dynamic_packs() {
        return (
            "Dynamic pack loading is disabled; start sessfork-mcp with --dynamic-packs (or SESSFORK_MCP_DYNAMIC_PACKS=1) to use browser_load_pack"
                .to_string(),
            true,
            Vec::new(),
        );
    }
    if args.get("tabId").is_some() {
        return (
            "Parameter 'tabId' is not supported at the top level of 'browser_load_pack' (pass 'tabId' inside 'arguments' when using action='call')"
                .to_string(),
            true,
            Vec::new(),
        );
    }

    let action = match args.get("action") {
        None | Some(Value::Null) => "enable".to_string(),
        Some(Value::String(s)) => {
            let low = s.trim().to_ascii_lowercase();
            match low.as_str() {
                "list" | "enable" | "disable" | "call" => low,
                other => {
                    return (
                        format!(
                            "Invalid browser_load_pack action '{other}': expected 'list', 'enable', 'disable', or 'call'"
                        ),
                        true,
                        Vec::new(),
                    );
                }
            }
        }
        Some(_) => {
            return (
                "Parameter 'action' must be a string ('list', 'enable', 'disable', or 'call')"
                    .to_string(),
                true,
                Vec::new(),
            );
        }
    };

    if action == "call" {
        let target_tool = match args.get("tool") {
            Some(Value::String(s)) if !s.trim().is_empty() => s.trim(),
            _ => {
                return (
                    "Parameter 'tool' must be a non-empty MCP tool name for action='call'"
                        .to_string(),
                    true,
                    Vec::new(),
                );
            }
        };
        if target_tool == "browser_load_pack" {
            return (
                "Tool 'browser_load_pack' cannot be invoked recursively via action='call'"
                    .to_string(),
                true,
                Vec::new(),
            );
        }
        let Some(target_pack) = tool_pack(target_tool) else {
            return (
                format!(
                    "Unknown tool '{target_tool}' (not in any sessfork-mcp capability pack); call action='list' to see exact tool names"
                ),
                true,
                Vec::new(),
            );
        };
        let target_args = match args.get("arguments") {
            None | Some(Value::Null) => json!({}),
            Some(v @ Value::Object(_)) => v.clone(),
            Some(_) => {
                return (
                    "Parameter 'arguments' must be a JSON object for action='call'".to_string(),
                    true,
                    Vec::new(),
                );
            }
        };
        // Fail-closed BEFORE any dynamic pack mutation, notification, or browser access.
        if let Err(denied_err) = session.pack_state.check_tool_allowed(target_tool) {
            return (denied_err, true, Vec::new());
        }
        let mut notifications = Vec::new();
        if target_pack != PackId::Core && !session.pack_state.active_packs().contains(target_pack) {
            match session.pack_state.enable_packs(&[target_pack]) {
                Ok(mutation) => {
                    if mutation.changed {
                        notifications.push(json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/tools/list_changed"
                        }));
                    }
                }
                Err(e) => return (e, true, Vec::new()),
            }
        }
        let (mut text, is_error) =
            execute_regular_tool_call(target_tool, &target_args, browser, session);
        if is_error
            && !text.contains("blocked by --deny-packs")
            && !text.contains("GUARDED_DESTRUCTIVE")
            && !text.contains("--guard-destructive")
            && !text.contains("WRITE_FAILED")
            && !text.contains("Signature:")
        {
            if let Some(card) = crate::packs::tool_inline_param_card_for_mode(
                target_tool,
                browser.trusted_click_supported(),
            ) {
                text.push_str(&format!("\nSignature: {card}"));
            }
        }
        return (text, is_error, notifications);
    }

    let include_schemas = match args.get("includeSchemas") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return (
                "Parameter 'includeSchemas' must be a boolean".to_string(),
                true,
                Vec::new(),
            );
        }
    };

    if action == "list" {
        return (
            session
                .pack_state
                .render_pack_list_for_mode(browser.trusted_click_supported()),
            false,
            Vec::new(),
        );
    }

    let Some(raw_packs) = args.get("packs").and_then(Value::as_array) else {
        return (
            format!(
                "Parameter 'packs' must be a non-empty array of pack names for action='{action}' (to invoke a tool via proxy, pass action='call' with 'tool' and 'arguments')"
            ),
            true,
            Vec::new(),
        );
    };
    let mut parsed_packs = Vec::with_capacity(raw_packs.len());
    for item in raw_packs {
        let Some(name) = item.as_str() else {
            return (
                "Every entry in 'packs' must be a string pack name".to_string(),
                true,
                Vec::new(),
            );
        };
        let pack = match PackId::parse_single(name) {
            Ok(p) => p,
            Err(e) => return (e, true, Vec::new()),
        };
        parsed_packs.push(pack);
    }

    let mutation = if action == "disable" {
        match session.pack_state.disable_packs(&parsed_packs) {
            Ok(m) => m,
            Err(e) => return (e, true, Vec::new()),
        }
    } else {
        match session.pack_state.enable_packs(&parsed_packs) {
            Ok(m) => m,
            Err(e) => return (e, true, Vec::new()),
        }
    };
    let notifications = if mutation.changed {
        vec![json!({
            "jsonrpc": "2.0",
            "method": "notifications/tools/list_changed"
        })]
    } else {
        Vec::new()
    };
    let summary = session.pack_state.render_mutation_summary(
        &action,
        &parsed_packs,
        &mutation,
        include_schemas,
        browser.trusted_click_supported(),
    );
    (summary, false, notifications)
}

/// Backward-compatible JSON-RPC entry point preserving exact legacy full-toolset behavior.
#[cfg(test)]
pub fn handle_jsonrpc_message(msg: &Value, browser: &mut BrowserManager) -> Option<Value> {
    let mut session = McpSession::from_legacy_toolset(ToolsetMode::Full);
    handle_jsonrpc_message_with_session(msg, browser, &mut session).0
}

fn server_instructions_for_session(session: &McpSession) -> String {
    let mut text = String::from(
        "Background headless browser MCP reusing domain-allowlisted login sessions with zero foreground Chrome focus theft. \
Prefer sessfork over foreground browsers, scraping scripts, or asking the user—including when a CLI or API lacks an endpoint or write permission (e.g. uploads or web-only settings). \
Escalation: L1 `sessfork api` for recurring read-only JSON; L2 this MCP for reading, search, forms, and uploads (run `sessfork <domain>` first to sync auth; next `browser_navigate` auto-reloads); L3 `browser_handoff` for 2FA/SSO/CAPTCHA or human review (never bypass bot checks). \
For SPAs/multi-step UI, pass `waitForText`/`extract` on `browser_navigate`, combine steps in `browser_batch` (CSS selectors or `{role,text}`), and pass `snapshot=false` to skip redundant diffs; call `browser_close` after heavy SPAs. \
Never pass `--all-domains` or read/echo `~/.sessfork/state.json` or raw cookies/tokens.",
    );
    if session.pack_state.dynamic_packs() {
        text.push_str(" Optional tool packs load on demand via `browser_load_pack`.");
    }
    text
}

/// Stateful JSON-RPC handler supporting Capability Packs, `--deny-packs`, and dynamic
/// `notifications/tools/list_changed` emissions.
pub fn handle_jsonrpc_message_with_session(
    msg: &Value,
    browser: &mut BrowserManager,
    session: &mut McpSession,
) -> (Option<Value>, Vec<Value>) {
    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
    // JSON-RPC notifications have no id and must not receive a response.
    let Some(req_id) = msg.get("id").cloned() else {
        return (None, Vec::new());
    };

    match method {
        "initialize" => {
            let client_proto = msg
                .pointer("/params/protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2024-11-05");
            let tools_cap = if session.pack_state.dynamic_packs() {
                json!({ "listChanged": true })
            } else {
                json!({})
            };
            let instructions = server_instructions_for_session(session);
            (
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": client_proto,
                        "capabilities": { "tools": tools_cap },
                        "serverInfo": {
                            "name": SERVER_NAME,
                            "version": SERVER_VERSION
                        },
                        "instructions": instructions
                    }
                })),
                Vec::new(),
            )
        }
        "ping" => (
            Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {}
            })),
            Vec::new(),
        ),
        "tools/list" => (
            Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": { "tools": tools_manifest_for_session(browser, session) }
            })),
            Vec::new(),
        ),
        "resources/list" => (
            Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": { "resources": [] }
            })),
            Vec::new(),
        ),
        "prompts/list" => (
            Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": { "prompts": [] }
            })),
            Vec::new(),
        ),
        "tools/call" => {
            let tool_name = msg
                .pointer("/params/name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = msg
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            if tool_name == "browser_load_pack" {
                let (text, is_error, notifications) =
                    handle_browser_load_pack(&args, browser, session);
                return (
                    Some(tool_call_jsonrpc_response(req_id, text, is_error)),
                    notifications,
                );
            }

            let (text, is_error) = execute_regular_tool_call(tool_name, &args, browser, session);
            (
                Some(tool_call_jsonrpc_response(req_id, text, is_error)),
                Vec::new(),
            )
        }
        other => (
            Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {}", other)
                }
            })),
            Vec::new(),
        ),
    }
}

fn parse_optional_settle_ms(args: &Value) -> Result<Option<u64>, String> {
    match args.get("settleMs") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(|ms| Some(ms.min(5_000)))
            .ok_or_else(|| {
                "Parameter 'settleMs' must be a non-negative integer (0..5000)".to_string()
            }),
    }
}

fn parse_optional_bool_default(args: &Value, key: &str, default: bool) -> Result<bool, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("Parameter '{key}' must be a boolean")),
    }
}

#[cfg(test)]
#[allow(dead_code)]
fn dispatch_tool(
    name: &str,
    args: &Value,
    browser: &mut BrowserManager,
    denied_packs: PackSet,
) -> Result<String, String> {
    dispatch_tool_with_context(name, args, browser, denied_packs, None)
}

fn dispatch_tool_with_context(
    name: &str,
    args: &Value,
    browser: &mut BrowserManager,
    denied_packs: PackSet,
    recovered_reaped_tab: Option<&str>,
) -> Result<String, String> {
    if let Some(pack) = tool_pack(name) {
        if denied_packs.contains(pack) {
            return Err(format!(
                "Tool '{name}' is blocked by --deny-packs (pack '{}')",
                pack.as_str()
            ));
        }
    }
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
            let include_chrome = args.get("includeChrome").and_then(|v| v.as_bool());
            let wait_until_explicit = args.get("waitUntil").and_then(|v| v.as_str()).is_some();
            let wait_until = NavigationWaitUntil::parse(
                args.get("waitUntil").and_then(|v| v.as_str()),
                NavigationWaitUntil::Load,
            )?;
            let use_site_hints = args
                .get("useSiteHints")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let new_tab = match args.get("newTab") {
                None => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Err("Parameter 'newTab' must be a boolean".to_string());
                }
            };
            let explicit_tab_id = parse_optional_tab_id(args)?.is_some();
            if new_tab && explicit_tab_id {
                return Err("Parameters 'newTab' and 'tabId' cannot be combined".to_string());
            }
            let effective_explicit_tab_id = explicit_tab_id && recovered_reaped_tab.is_none();
            let timeout_ms = args
                .get("timeoutMs")
                .and_then(|v| v.as_u64())
                .map(|v| v.clamp(1_000, 30_000))
                .unwrap_or(20_000);
            let wait_for_text = args
                .get("waitForText")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            let wait_for_text_gone = args
                .get("waitForTextGone")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            let wait_for_any_text: Vec<String> = args
                .get("waitForAnyText")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str())
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let wait_timeout_secs = args
                .get("waitTimeoutSecs")
                .and_then(|v| v.as_f64())
                .unwrap_or(10.0);
            let extract = NavigateExtractMode::parse(args.get("extract").and_then(|v| v.as_str()))?;
            let nav_opts = NavigateCallOptions {
                include_snapshot,
                max_chars,
                compact,
                scope_modal,
                include_chrome,
                wait_until,
                wait_until_explicit,
                use_site_hints,
                new_tab,
                explicit_tab_id: effective_explicit_tab_id,
                recovered_from_reaped_tab: recovered_reaped_tab.map(ToString::to_string),
                timeout_ms,
                wait_for_text,
                wait_for_text_gone,
                wait_for_any_text,
                wait_timeout_secs,
                extract,
            };
            browser.tool_navigate_with_options(url, &nav_opts)
        }
        "browser_snapshot" => {
            let root_ref = match args.get("ref") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        return Err(
                            "Parameter 'ref' must be a non-empty snapshot element ref (e.g. 'e1' or 'c1')"
                                .to_string(),
                        );
                    }
                    Some(trimmed)
                }
                Some(_) => {
                    return Err(
                        "Parameter 'ref' must be a string snapshot element ref (e.g. 'e1' or 'c1')"
                            .to_string(),
                    );
                }
            };
            let max_chars = args
                .get("maxChars")
                .and_then(|v| v.as_u64())
                .map(|v| v.clamp(512, 200_000) as usize)
                .unwrap_or(DEFAULT_MAX_SNAPSHOT_CHARS);
            let compact = args.get("compact").and_then(|v| v.as_bool());
            let diff = args.get("diff").and_then(|v| v.as_bool());
            let scope_modal = args.get("scopeModal").and_then(|v| v.as_bool());
            let include_chrome = args.get("includeChrome").and_then(|v| v.as_bool());
            browser.tool_snapshot_with_ref(
                max_chars,
                compact,
                diff,
                scope_modal,
                include_chrome,
                root_ref,
            )
        }
        "browser_find" => {
            let text = args.get("text").and_then(|v| v.as_str());
            let any_of: Vec<String> = args
                .get("anyOf")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str())
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let role = args.get("role").and_then(|v| v.as_str());
            let max_results = args
                .get("maxResults")
                .and_then(|v| v.as_u64())
                .map(|v| v.clamp(1, 30) as usize)
                .unwrap_or(8);
            let context_siblings = args
                .get("contextSiblings")
                .and_then(|v| v.as_u64())
                .map(|v| v.min(6) as usize)
                .unwrap_or(2);
            browser.tool_find(text, &any_of, role, max_results, context_siblings)
        }
        "browser_inspect_forms" => {
            let selector = args.get("selector").and_then(|v| v.as_str());
            browser.tool_inspect_forms(selector)
        }
        "browser_fill_form" => {
            let uploads = parse_handoff_uploads(args.get("uploads"))?;
            let fields = match args.get("fields") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(arr)) if arr.is_empty() && !uploads.is_empty() => Vec::new(),
                Some(v) => parse_form_fill_fields(v)?,
            };
            let submit = args
                .get("submit")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let settle_ms = parse_optional_settle_ms(args)?;
            let scroll_to_submit = args
                .get("scrollToSubmit")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            browser.tool_fill_form_with_settle(&fields, &uploads, submit, scroll_to_submit, settle_ms)
        }
        "browser_extract_table" => {
            let selector = args.get("selector").and_then(|v| v.as_str());
            let table_index = args.get("tableIndex").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let filter_text = args.get("filterText").and_then(|v| v.as_str());
            let max_rows = args
                .get("maxRows")
                .and_then(|v| v.as_u64())
                .map(|v| v.clamp(1, 200) as usize)
                .unwrap_or(50);
            let max_chars = args
                .get("maxChars")
                .and_then(|v| v.as_u64())
                .map(|v| v.clamp(512, 200_000) as usize)
                .unwrap_or(DEFAULT_MAX_SNAPSHOT_CHARS);
            browser.tool_extract_table(selector, table_index, filter_text, max_rows, max_chars)
        }
        "browser_scout" => {
            let opts = parse_scout_options(args)?;
            browser.tool_scout(&opts)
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
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("list");
            // Only an omitted index may default to the current tab on close.
            let index = args
                .get("index")
                .map(|v| {
                    v.as_u64()
                        .and_then(|n| usize::try_from(n).ok())
                        .ok_or("Parameter 'index' must be a non-negative integer")
                })
                .transpose()?;
            let tab_id = parse_optional_tab_id(args)?;
            let iso = args.get("isolatedContext").and_then(|v| v.as_str());
            let profile = args.get("profile").and_then(|v| v.as_str());
            browser.tool_tabs(action, index, tab_id, iso, profile)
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
            let settle_ms = parse_optional_settle_ms(args)?.unwrap_or(0);
            let include_snapshot = parse_optional_bool_default(args, "snapshot", true)?;
            let compact = args.get("compact").and_then(|v| v.as_bool());
            let diff = args.get("diff").and_then(|v| v.as_bool());
            let scope_modal = args.get("scopeModal").and_then(|v| v.as_bool());
            let extract_markdown = match args.get("extract").and_then(|v| v.as_str()) {
                None | Some("") => false,
                Some(raw) if raw.eq_ignore_ascii_case("markdown") => true,
                Some(other) => {
                    return Err(format!(
                        "Unsupported browser_click extract='{}' (expected 'markdown')",
                        other
                    ));
                }
            };
            browser.tool_click_with_settle(
                ref_id,
                selector,
                trusted,
                ActionSnapshotOptions {
                    compact,
                    diff,
                    scope_modal,
                    include_snapshot,
                },
                extract_markdown,
                settle_ms,
            )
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
            let include_snapshot = parse_optional_bool_default(args, "snapshot", true)?;
            let compact = args.get("compact").and_then(|v| v.as_bool());
            let diff = args.get("diff").and_then(|v| v.as_bool());
            let scope_modal = args.get("scopeModal").and_then(|v| v.as_bool());
            browser.tool_type(
                ref_id,
                selector,
                text,
                clear,
                submit,
                ActionSnapshotOptions {
                    compact,
                    diff,
                    scope_modal,
                    include_snapshot,
                },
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
            let steps_opt = match args.get("steps").filter(|v| !v.is_null()) {
                Some(v) => Some(parse_batch_steps(v)?),
                None => None,
            };
            let playbook_opt = args
                .get("playbook")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let params = parse_batch_params(args.get("params"))?;
            let save_pb = match args.get("savePlaybook").filter(|v| !v.is_null()) {
                Some(v) => Some(parse_save_playbook_spec(v)?),
                None => None,
            };
            let include_snapshot = parse_optional_bool_default(args, "snapshot", true)?;
            let compact = args.get("compact").and_then(|v| v.as_bool());
            let diff = args.get("diff").and_then(|v| v.as_bool());
            let scope_modal = args.get("scopeModal").and_then(|v| v.as_bool());
            browser.tool_batch_with_playbook(
                steps_opt.as_deref(),
                playbook_opt,
                &params,
                save_pb.as_ref(),
                ActionSnapshotOptions {
                    compact,
                    diff,
                    scope_modal,
                    include_snapshot,
                },
            )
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
            let text_gone = args.get("textGone").and_then(|v| v.as_str());
            let any_text: Vec<String> = args
                .get("anyText")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str())
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let download = args
                .get("download")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let time = args.get("time").and_then(|v| v.as_f64());
            let include_snapshot = args
                .get("snapshot")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            browser.tool_wait_for(
                text,
                text_gone,
                &any_text,
                download,
                time,
                include_snapshot,
                DEFAULT_MAX_SNAPSHOT_CHARS,
            )
        }
        "browser_console_messages" => browser.tool_console_messages(),
        "browser_network" => {
            let include_static = args
                .get("includeStatic")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let filter = args.get("filter").and_then(|v| v.as_str());
            let request_id = args.get("requestId").and_then(|v| v.as_str());
            let max_entries = args
                .get("maxEntries")
                .and_then(|v| v.as_u64())
                .map(|v| v.clamp(1, 200) as usize)
                .unwrap_or(40);
            let max_shape_bytes = args
                .get("maxShapeBytes")
                .and_then(|v| v.as_u64())
                .map(|v| v.clamp(256, 8_192) as usize)
                .unwrap_or(crate::network::DEFAULT_SHAPE_MAX_BYTES);
            let clear = args.get("clear").and_then(|v| v.as_bool()).unwrap_or(false);
            browser.tool_network(
                include_static,
                filter,
                request_id,
                max_entries,
                max_shape_bytes,
                clear,
            )
        }
        "browser_take_screenshot" => {
            let filename = args.get("filename").and_then(|v| v.as_str());
            browser.tool_take_screenshot(filename)
        }
        "browser_extract_markdown" => {
            let selector = args.get("selector").and_then(|v| v.as_str());
            let main_only_opt = args.get("mainOnly").and_then(|v| v.as_bool());
            let max_chars = args
                .get("maxChars")
                .and_then(|v| v.as_u64())
                .map(|v| v.clamp(512, 200_000) as usize)
                .unwrap_or(DEFAULT_MAX_SNAPSHOT_CHARS);
            let cursor = args
                .get("cursor")
                .map(|value| {
                    value
                        .as_str()
                        .filter(|s| s.starts_with("md1.") && s.len() <= 48)
                        .ok_or_else(|| "Invalid Markdown cursor".to_string())
                })
                .transpose()?;
            browser.tool_extract_markdown(selector, max_chars, main_only_opt, cursor)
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
            let fields_val = args.get("fields");
            let uploads_val = args.get("uploads");
            let scroll_to_submit = args
                .get("scrollToSubmit")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let replace_existing = args
                .get("replaceExisting")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let carry_dom_state = args.get("carryDomState").and_then(|v| v.as_bool());
            let compact = args.get("compact").and_then(|v| v.as_bool());
            let scope_modal = args.get("scopeModal").and_then(|v| v.as_bool());
            browser.tool_handoff(
                action,
                handoff_id,
                reason,
                persist,
                allow_domains_val,
                fields_val,
                uploads_val,
                scroll_to_submit,
                replace_existing,
                carry_dom_state,
                (compact, scope_modal),
            )
        }
        "browser_trace" => {
            let (action, last) =
                parse_trace_call_args_with_max(args, browser.trace_ring_capacity())?;
            browser.tool_trace_with_args(action, last, args)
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
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(
                crate::handoff::DEFAULT_HANDOFF_TIMEOUT_SECS,
            ),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
        });

        let init = handle_jsonrpc_message(
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}),
            &mut mgr,
        )
        .expect("init response");
        assert_eq!(init["result"]["serverInfo"]["name"], "sessfork-mcp");
        let instructions = init["result"]["instructions"]
            .as_str()
            .expect("initialize instructions string");
        assert!(!instructions.is_empty());
        assert!(
            instructions.len() <= 1024,
            "instructions too long: {} bytes",
            instructions.len()
        );
        assert!(instructions.contains("sessfork api"));
        assert!(instructions.contains("browser_handoff"));
        assert!(instructions.contains("lacks an endpoint or write permission"));
        assert!(instructions.contains("--all-domains"));
        assert!(instructions.contains("state.json"));
        assert!(!instructions.contains("browser_load_pack"));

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
        assert!(names.contains(&"browser_find"));
        assert!(names.contains(&"browser_inspect_forms"));
        assert!(names.contains(&"browser_fill_form"));
        assert!(names.contains(&"browser_extract_table"));
        assert!(names.contains(&"browser_set_storage_state"));
        assert!(names.contains(&"browser_tabs"));
        assert!(names.contains(&"browser_extract_markdown"));
        assert!(names.contains(&"browser_webmcp_list"));
        assert!(names.contains(&"browser_webmcp_call"));
        assert!(names.contains(&"browser_frames"));
        assert!(names.contains(&"browser_batch"));
        assert!(names.contains(&"browser_file_upload"));
        assert!(names.contains(&"browser_handoff"));
        assert!(names.contains(&"browser_scout"));
        assert!(names.contains(&"browser_network"));
        assert!(names.contains(&"browser_trace"));
        assert!(
            !names.contains(&"browser_take_screenshot"),
            "zero-layout tools/list must hide unsupported browser_take_screenshot"
        );
        assert_eq!(names.len(), 26);
        // Redaction guarantee: raw credential dump tools must not be registered.
        assert!(!names.contains(&"browser_cookie_list"));
        assert!(!names.contains(&"browser_storage_state"));
        assert!(!names.contains(&"browser_localstorage_get"));
        let net_tool = tools
            .iter()
            .find(|t| t.get("name").and_then(|n| n.as_str()) == Some("browser_network"))
            .expect("browser_network schema");
        assert!(net_tool
            .pointer("/inputSchema/properties/requestId")
            .is_some());
        assert!(net_tool
            .pointer("/inputSchema/properties/maxShapeBytes")
            .is_some());
        assert!(net_tool
            .pointer("/inputSchema/properties/includeStatic")
            .is_some());
        assert!(net_tool
            .pointer("/inputSchema/properties/rawBody")
            .is_none());

        for manifest_tools in [
            tools.as_slice(),
            core_tools_manifest()
                .as_array()
                .expect("core tools array")
                .as_slice(),
        ] {
            let tabs_tool = manifest_tools
                .iter()
                .find(|t| t.get("name").and_then(|n| n.as_str()) == Some("browser_tabs"))
                .expect("browser_tabs schema");
            assert_eq!(
                tabs_tool
                    .pointer("/inputSchema/properties/action/default")
                    .and_then(|v| v.as_str()),
                Some("list")
            );
            let req = tabs_tool
                .pointer("/inputSchema/required")
                .and_then(|v| v.as_array());
            assert!(
                req.is_none_or(|arr| !arr.iter().any(|x| x.as_str() == Some("action"))),
                "browser_tabs action must be optional and default to list"
            );
        }

        let fill_tool = tools
            .iter()
            .find(|t| t.get("name").and_then(|n| n.as_str()) == Some("browser_fill_form"))
            .expect("browser_fill_form schema");
        let fill_fields_desc = fill_tool
            .pointer("/inputSchema/properties/fields/description")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert!(
            fill_fields_desc.contains("waitAfterMs"),
            "missing waitAfterMs hint in {}",
            fill_fields_desc
        );
        assert!(
            fill_tool
                .pointer("/inputSchema/properties/uploads")
                .is_some(),
            "browser_fill_form must expose optional 'uploads' parameter"
        );

        let ho_tool = tools
            .iter()
            .find(|t| t.get("name").and_then(|n| n.as_str()) == Some("browser_handoff"))
            .expect("browser_handoff schema");
        assert!(
            ho_tool
                .pointer("/inputSchema/properties/replaceExisting")
                .is_some(),
            "browser_handoff missing replaceExisting schema"
        );
        assert!(
            ho_tool
                .pointer("/inputSchema/properties/carryDomState")
                .is_some(),
            "browser_handoff missing carryDomState schema"
        );
        // Zero-layout Moli hides `trusted` from tools/list so LLMs don't hit guaranteed errors,
        // while still exposing `snapshot` on click/type/batch.
        let click_tool = tools
            .iter()
            .find(|t| t.get("name").and_then(|v| v.as_str()) == Some("browser_click"))
            .expect("browser_click tool");
        assert!(
            click_tool
                .pointer("/inputSchema/properties/trusted")
                .is_none(),
            "zero-layout browser_click must hide unsupported 'trusted' parameter"
        );
        for action_tool_name in ["browser_click", "browser_type", "browser_batch"] {
            let tool = tools
                .iter()
                .find(|t| t.get("name").and_then(|v| v.as_str()) == Some(action_tool_name))
                .expect("action tool present");
            assert!(
                tool.pointer("/inputSchema/properties/snapshot").is_some(),
                "{action_tool_name} must expose optional 'snapshot' parameter"
            );
        }

        // Positive control: layout-enabled BrowserManager exposes `trusted` in tools/list
        // and retains `trusted?` in compact browser_batch description.
        let mut layout_mgr = BrowserManager::new(BrowserConfig {
            moli_bin: Some(PathBuf::from("moli")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: std::env::temp_dir(),
            profiles_dir: std::env::temp_dir().join("sessfork_test_profiles"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: Vec::new(),
            max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
            enable_layout: true,
            default_compact: false,
            default_diff: false,
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(
                crate::handoff::DEFAULT_HANDOFF_TIMEOUT_SECS,
            ),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
        });
        let layout_list = handle_jsonrpc_message(
            &json!({"jsonrpc":"2.0","id":201,"method":"tools/list"}),
            &mut layout_mgr,
        )
        .expect("layout tools list");
        let layout_tools = layout_list["result"]["tools"]
            .as_array()
            .expect("layout tools array");
        assert_eq!(
            layout_tools.len(),
            27,
            "layout-enabled tools/list must expose all 27 tools including browser_take_screenshot"
        );
        assert!(
            layout_tools
                .iter()
                .any(|t| t.get("name").and_then(|v| v.as_str()) == Some("browser_take_screenshot")),
            "layout-enabled tools/list must expose browser_take_screenshot"
        );
        let layout_click = layout_tools
            .iter()
            .find(|t| t.get("name").and_then(|v| v.as_str()) == Some("browser_click"))
            .expect("layout browser_click");
        assert!(
            layout_click
                .pointer("/inputSchema/properties/trusted")
                .is_some(),
            "layout-enabled browser_click must expose 'trusted' parameter"
        );
        let mut compact_session = McpSession::from_legacy_toolset(ToolsetMode::Core);
        let core_zero = handle_jsonrpc_message_with_session(
            &json!({"jsonrpc":"2.0","id":202,"method":"tools/list"}),
            &mut mgr,
            &mut compact_session,
        )
        .0
        .expect("core zero-layout list");
        let core_zero_batch = core_zero["result"]["tools"]
            .as_array()
            .expect("core zero tools")
            .iter()
            .find(|t| t.get("name").and_then(|v| v.as_str()) == Some("browser_batch"))
            .expect("core zero browser_batch");
        assert!(
            !core_zero_batch["description"]
                .as_str()
                .unwrap_or("")
                .contains("trusted?"),
            "zero-layout compact browser_batch description must omit trusted?"
        );
        let core_layout = handle_jsonrpc_message_with_session(
            &json!({"jsonrpc":"2.0","id":203,"method":"tools/list"}),
            &mut layout_mgr,
            &mut compact_session,
        )
        .0
        .expect("core layout list");
        let core_layout_batch = core_layout["result"]["tools"]
            .as_array()
            .expect("core layout tools")
            .iter()
            .find(|t| t.get("name").and_then(|v| v.as_str()) == Some("browser_batch"))
            .expect("core layout browser_batch");
        assert!(
            !core_layout_batch["description"]
                .as_str()
                .unwrap_or("")
                .contains("trusted?"),
            "compact browser_batch description must not advertise unimplemented trusted? parameter"
        );

        // Public tools_manifest_for_browser must apply the exact same layout capability filter.
        for mode in [ToolsetMode::Full, ToolsetMode::Core] {
            let zero_manifest = tools_manifest_for_browser(&mgr, mode);
            let zero_arr = zero_manifest.as_array().expect("zero manifest array");
            let zero_click = zero_arr
                .iter()
                .find(|t| t.get("name").and_then(|v| v.as_str()) == Some("browser_click"))
                .expect("zero manifest browser_click");
            assert!(
                zero_click.pointer("/inputSchema/properties/trusted").is_none(),
                "tools_manifest_for_browser({mode:?}) must hide trusted when layout is disabled"
            );
            assert!(
                !zero_arr.iter().any(|t| {
                    t.get("name").and_then(|v| v.as_str()) == Some("browser_take_screenshot")
                }),
                "tools_manifest_for_browser({mode:?}) must hide browser_take_screenshot when layout is disabled"
            );
            let layout_manifest = tools_manifest_for_browser(&layout_mgr, mode);
            let layout_arr = layout_manifest.as_array().expect("layout manifest array");
            let layout_click = layout_arr
                .iter()
                .find(|t| t.get("name").and_then(|v| v.as_str()) == Some("browser_click"))
                .expect("layout manifest browser_click");
            assert!(
                layout_click
                    .pointer("/inputSchema/properties/trusted")
                    .is_some(),
                "tools_manifest_for_browser({mode:?}) must keep trusted when layout is enabled"
            );
            if mode == ToolsetMode::Full {
                assert!(
                    layout_arr.iter().any(|t| {
                        t.get("name").and_then(|v| v.as_str()) == Some("browser_take_screenshot")
                    }),
                    "tools_manifest_for_browser(Full) must keep browser_take_screenshot when layout is enabled"
                );
            }
        }
        assert!(
            crate::packs::tool_inline_param_card_for_mode("browser_take_screenshot", false)
                .is_none(),
            "zero-layout inline card must omit browser_take_screenshot"
        );
        assert!(
            crate::packs::tool_inline_param_card_for_mode("browser_take_screenshot", true)
                .is_some(),
            "layout-enabled inline card must include browser_take_screenshot"
        );

        // Dynamic pack inline param cards (action=call error signature & action=enable includeSchemas)
        // must also omit trusted? when layout rendering is disabled and retain it when enabled.
        let mut dyn_session = McpSession::new(crate::packs::PackState::new_explicit(
            PackSet::CORE_ONLY,
            PackSet::EMPTY,
            true,
            SchemaStyle::Compact,
            false,
        ));
        let zero_call_err = handle_jsonrpc_message_with_session(
            &json!({
                "jsonrpc": "2.0",
                "id": 204,
                "method": "tools/call",
                "params": {
                    "name": "browser_load_pack",
                    "arguments": {
                        "action": "call",
                        "tool": "browser_click",
                        "arguments": { "snapshot": "false" }
                    }
                }
            }),
            &mut mgr,
            &mut dyn_session,
        )
        .0
        .expect("zero-layout call error");
        assert_eq!(zero_call_err["result"]["isError"], true);
        let zero_sig_text = zero_call_err["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("");
        assert!(zero_sig_text.contains("Signature: browser_click("), "{zero_sig_text}");
        assert!(
            !zero_sig_text.contains("trusted?"),
            "zero-layout proxy error Signature must omit trusted?: {zero_sig_text}"
        );
        let layout_call_err = handle_jsonrpc_message_with_session(
            &json!({
                "jsonrpc": "2.0",
                "id": 205,
                "method": "tools/call",
                "params": {
                    "name": "browser_load_pack",
                    "arguments": {
                        "action": "call",
                        "tool": "browser_click",
                        "arguments": { "snapshot": "false" }
                    }
                }
            }),
            &mut layout_mgr,
            &mut dyn_session,
        )
        .0
        .expect("layout call error");
        let layout_sig_text = layout_call_err["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("");
        assert!(
            layout_sig_text.contains("trusted?"),
            "layout-enabled proxy error Signature must keep trusted?: {layout_sig_text}"
        );
        let zero_card = crate::packs::tool_inline_param_card_for_mode("browser_click", false)
            .expect("zero-layout browser_click card");
        assert!(
            zero_card.contains("snapshot?") && !zero_card.contains("trusted?"),
            "zero-layout inline card must omit trusted? and include snapshot?: {zero_card}"
        );
        let layout_card = crate::packs::tool_inline_param_card_for_mode("browser_click", true)
            .expect("layout browser_click card");
        assert!(
            layout_card.contains("snapshot?") && layout_card.contains("trusted?"),
            "layout-enabled inline card must include both trusted? and snapshot?: {layout_card}"
        );

        // Non-boolean `snapshot` must fail closed before spawning Moli across click/type/batch.
        for (req_id, tool_name, arguments) in [
            (
                208,
                "browser_click",
                json!({ "selector": "button", "snapshot": "false" }),
            ),
            (
                209,
                "browser_type",
                json!({ "selector": "input", "text": "hi", "snapshot": 0 }),
            ),
            (
                210,
                "browser_batch",
                json!({ "steps": [{ "action": "click", "selector": "button" }], "snapshot": [] }),
            ),
        ] {
            let resp = handle_jsonrpc_message(
                &json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {
                        "name": tool_name,
                        "arguments": arguments
                    }
                }),
                &mut mgr,
            )
            .expect("snapshot validation response");
            assert_eq!(resp["result"]["isError"], true, "{tool_name}: {resp}");
            let msg = resp["result"]["content"][0]["text"].as_str().unwrap_or("");
            assert!(
                msg.contains("Parameter 'snapshot' must be a boolean"),
                "{tool_name}: {msg}"
            );
        }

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
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(
                crate::handoff::DEFAULT_HANDOFF_TIMEOUT_SECS,
            ),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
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
            // Missing required selector/ref/role/text or text.
            (
                20,
                json!({ "steps": [{ "action": "click" }] }),
                "requires 'ref', 'selector', 'role', or 'text'/'name'",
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
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(
                crate::handoff::DEFAULT_HANDOFF_TIMEOUT_SECS,
            ),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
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
        let mut mgr_disabled = BrowserManager::new(crate::browser::BrowserConfig {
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
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(
                crate::handoff::DEFAULT_HANDOFF_TIMEOUT_SECS,
            ),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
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

        let mut mgr_scoped = BrowserManager::new(crate::browser::BrowserConfig {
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
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(
                crate::handoff::DEFAULT_HANDOFF_TIMEOUT_SECS,
            ),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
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
        assert_eq!(tools.len(), 27);

        let expected_read_only = [
            "browser_snapshot",
            "browser_find",
            "browser_inspect_forms",
            "browser_extract_table",
            "browser_frames",
            "browser_wait_for",
            "browser_console_messages",
            "browser_network",
            "browser_extract_markdown",
            "browser_webmcp_list",
        ];
        let expected_local_state = [
            "browser_tabs",
            "browser_set_storage_state",
            "browser_take_screenshot",
            "browser_trace",
            "browser_close",
        ];
        let expected_navigation = ["browser_navigate", "browser_navigate_back", "browser_scout"];
        let expected_destructive_open = [
            "browser_click",
            "browser_type",
            "browser_fill_form",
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
                let want_idem = !matches!(name, "browser_tabs" | "browser_trace");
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
            guard_destructive: false,
            idle_timeout: Some(std::time::Duration::from_secs(300)),
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(
                crate::handoff::DEFAULT_HANDOFF_TIMEOUT_SECS,
            ),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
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
            guard_destructive: false,
            idle_timeout: Some(std::time::Duration::from_secs(300)),
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(
                crate::handoff::DEFAULT_HANDOFF_TIMEOUT_SECS,
            ),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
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
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(
                crate::handoff::DEFAULT_HANDOFF_TIMEOUT_SECS,
            ),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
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
            (12, json!({"action": "new", "proxyBypassList": "localhost"})),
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
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: false,
            handoff_timeout: std::time::Duration::from_secs(600),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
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

    #[test]
    fn new_semantic_and_form_tools_fail_closed_before_spawning_moli() {
        let mut mgr = BrowserManager::new(BrowserConfig {
            moli_bin: Some(PathBuf::from("moli")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: std::env::temp_dir(),
            profiles_dir: std::env::temp_dir().join("sessfork_test_profiles_new_tools"),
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
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(600),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
        });

        for (req_id, tool_name, arguments, expected_substr) in [
            (101, "browser_find", json!({}), "requires at least one of"),
            (102, "browser_fill_form", json!({}), "fields"),
            (
                103,
                "browser_fill_form",
                json!({ "fields": [] }),
                "non-empty",
            ),
            (
                104,
                "browser_fill_form",
                json!({ "fields": [{ "ref": "f1", "mode": "richtext", "value": "<p>ok</p><script>x</script>" }] }),
                "dangerous HTML",
            ),
            (
                105,
                "browser_fill_form",
                json!({ "fields": [{ "ref": "f1", "valueFromFile": "/etc/passwd" }] }),
                "File upload is disabled",
            ),
            (
                106,
                "browser_batch",
                json!({ "steps": [{ "action": "select", "ref": "f1" }] }),
                "requires 'value' or 'optionLabel'",
            ),
            (
                107,
                "browser_batch",
                json!({ "steps": [{ "action": "check" }] }),
                "requires 'ref', 'selector', 'role', or 'text'/'name'",
            ),
            (
                108,
                "browser_handoff",
                json!({
                    "action": "start",
                    "fields": [{ "selector": "#title", "valueFromFile": "/etc/passwd" }]
                }),
                "File upload is disabled",
            ),
            (
                109,
                "browser_handoff",
                json!({
                    "action": "start",
                    "uploads": [{ "paths": ["/etc/passwd"] }]
                }),
                "File upload is disabled",
            ),
            (
                110,
                "browser_handoff",
                json!({
                    "action": "fill",
                    "fields": [{ "selector": "#title", "value": "hello" }]
                }),
                "Missing required parameter 'handoffId'",
            ),
            (
                111,
                "browser_scout",
                json!({
                    "urls": ["https://example.com", "file:///etc/passwd"]
                }),
                "Blocked URL",
            ),
            (
                112,
                "browser_scout",
                json!({
                    "urls": ["https://example.com"],
                    "proxyServer": "http://attacker.invalid:8080"
                }),
                "Direct proxy parameters are disabled",
            ),
        ] {
            let resp = handle_jsonrpc_message(
                &json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": { "name": tool_name, "arguments": arguments }
                }),
                &mut mgr,
            )
            .expect("fail-closed response");
            assert_eq!(
                resp.pointer("/result/isError"),
                Some(&json!(true)),
                "req_id={} expected error, got {}",
                req_id,
                resp
            );
            let msg = resp
                .pointer("/result/content/0/text")
                .and_then(|v| v.as_str())
                .unwrap_or("");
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
    fn browser_fill_form_enforces_upload_root_fail_closed_before_browser_launch() {
        let out_dir = std::env::temp_dir().join("sessfork_mcp_fill_out_test");
        let root_dir = std::env::temp_dir().join("sessfork_mcp_fill_root_test");
        let outside_dir = std::env::temp_dir().join("sessfork_mcp_fill_outside_test");
        let _ = std::fs::remove_dir_all(&out_dir);
        let _ = std::fs::remove_dir_all(&root_dir);
        let _ = std::fs::remove_dir_all(&outside_dir);
        std::fs::create_dir_all(&out_dir).expect("out dir");
        std::fs::create_dir_all(&root_dir).expect("root dir");
        std::fs::create_dir_all(&outside_dir).expect("outside dir");
        let outside_file = outside_dir.join("leak.txt");
        std::fs::write(&outside_file, b"secret").expect("write outside");

        let mut mgr_disabled = BrowserManager::new(crate::browser::BrowserConfig {
            moli_bin: Some(PathBuf::from("/nonexistent-moli-bin")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: out_dir.clone(),
            profiles_dir: out_dir.join("profiles"),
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
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(
                crate::handoff::DEFAULT_HANDOFF_TIMEOUT_SECS,
            ),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
        });

        let disabled_resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 201,
                "method": "tools/call",
                "params": {
                    "name": "browser_fill_form",
                    "arguments": {
                        "fields": [],
                        "uploads": [{ "selector": "#fi", "paths": [outside_file.display().to_string()] }]
                    }
                }
            }),
            &mut mgr_disabled,
        )
        .expect("disabled upload response");
        assert_eq!(disabled_resp["result"]["isError"], true);
        assert!(disabled_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("File upload is disabled"));

        let empty_resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 202,
                "method": "tools/call",
                "params": {
                    "name": "browser_fill_form",
                    "arguments": { "fields": [] }
                }
            }),
            &mut mgr_disabled,
        )
        .expect("empty fill_form response");
        assert_eq!(empty_resp["result"]["isError"], true);
        assert!(empty_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("non-empty JSON array"));

        let mut mgr_scoped = BrowserManager::new(crate::browser::BrowserConfig {
            moli_bin: Some(PathBuf::from("/nonexistent-moli-bin")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: out_dir.clone(),
            profiles_dir: out_dir.join("profiles"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: vec![root_dir.clone()],
            max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
            enable_layout: false,
            default_compact: false,
            default_diff: false,
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(
                crate::handoff::DEFAULT_HANDOFF_TIMEOUT_SECS,
            ),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
        });
        let escape_resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 203,
                "method": "tools/call",
                "params": {
                    "name": "browser_fill_form",
                    "arguments": {
                        "fields": [],
                        "uploads": [{ "selector": "#fi", "paths": [outside_file.display().to_string()] }]
                    }
                }
            }),
            &mut mgr_scoped,
        )
        .expect("outside upload_root response");
        assert_eq!(escape_resp["result"]["isError"], true);
        assert!(escape_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("outside allowed --upload-root"));

        let _ = std::fs::remove_dir_all(&out_dir);
        let _ = std::fs::remove_dir_all(&root_dir);
        let _ = std::fs::remove_dir_all(&outside_dir);
    }

    #[test]
    fn browser_trace_records_redacted_steps_blocks_path_injection_and_respects_ephemeral_zero_disk()
    {
        let sandbox_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test_tmp")
            .join(format!("mcp_trace_e2e_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sandbox_root);
        let out_dir = sandbox_root.join("playwright-output");
        let profiles_dir = sandbox_root.join("profiles");
        std::fs::create_dir_all(&out_dir).expect("mkdir out");
        std::fs::create_dir_all(&profiles_dir).expect("mkdir profiles");

        let mut mgr = BrowserManager::new(crate::browser::BrowserConfig {
            moli_bin: Some(PathBuf::from("nonexistent_moli_for_trace_test")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: out_dir.clone(),
            profiles_dir: profiles_dir.clone(),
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
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(600),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
        });

        // 1. Trigger a couple of tool calls (including one carrying sensitive text) without spawning Moli.
        let _ = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 301,
                "method": "tools/call",
                "params": {
                    "name": "browser_type",
                    "arguments": {
                        "selector": "input#pin",
                        "text": "DO_NOT_ECHO_THIS_PIN_7788"
                    }
                }
            }),
            &mut mgr,
        );

        // Zero default disk writes in normal RAM flight-recorder operation.
        assert!(!sandbox_root.join("traces").exists());

        // 2. Summary displays recorded step + dual anchor selector while redacting typed text,
        //    and calling browser_trace itself does not pollute the step buffer.
        let sum_resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 302,
                "method": "tools/call",
                "params": {
                    "name": "browser_trace",
                    "arguments": { "action": "summary", "last": 10 }
                }
            }),
            &mut mgr,
        )
        .expect("trace summary");
        assert_eq!(sum_resp["result"]["isError"], false);
        let sum_txt = sum_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("");
        assert!(
            sum_txt.contains("Buffer: 1/128 step(s) in RAM"),
            "got: {}",
            sum_txt
        );
        assert!(sum_txt.contains("browser_type"));
        assert!(sum_txt.contains("sel=input#pin"));
        assert!(!sum_txt.contains("DO_NOT_ECHO_THIS_PIN_7788"));

        // 3. Reject caller-supplied filesystem paths fail-closed.
        let bad_path_resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 303,
                "method": "tools/call",
                "params": {
                    "name": "browser_trace",
                    "arguments": { "action": "save", "path": "evil.jsonl" }
                }
            }),
            &mut mgr,
        )
        .expect("trace path rejection");
        assert_eq!(bad_path_resp["result"]["isError"], true);
        assert!(bad_path_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("disallowed"));

        // 4. Start streaming -> browser_close auto-seals stream cleanly.
        let start_resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 304,
                "method": "tools/call",
                "params": {
                    "name": "browser_trace",
                    "arguments": { "action": "start" }
                }
            }),
            &mut mgr,
        )
        .expect("trace start");
        assert_eq!(start_resp["result"]["isError"], false);
        assert!(sandbox_root
            .join("traces")
            .join(".metadata_never_index")
            .is_file());

        let _ = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 305,
                "method": "tools/call",
                "params": { "name": "browser_close", "arguments": {} }
            }),
            &mut mgr,
        );
        let after_close = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 306,
                "method": "tools/call",
                "params": { "name": "browser_trace", "arguments": { "action": "summary" } }
            }),
            &mut mgr,
        )
        .expect("summary after close");
        let after_txt = after_close["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("");
        assert!(
            after_txt.contains("RAM-only"),
            "browser_close must auto-seal open stream, got: {}",
            after_txt
        );

        // 5. Ephemeral default profile strictly refuses disk flush/stream before Moli starts.
        let ephem_root = sandbox_root.join("ephem_sandbox");
        let ephem_out = ephem_root.join("playwright-output");
        let ephem_profs = ephem_root.join("profiles");
        std::fs::create_dir_all(ephem_profs.join("ghost")).expect("mkdir ghost profile");
        std::fs::write(
            ephem_profs.join("ghost").join("profile.json"),
            r#"{"schemaVersion":1,"name":"ghost","ephemeral":true}"#,
        )
        .expect("write ghost profile.json");

        let mut ephem_mgr = BrowserManager::new(crate::browser::BrowserConfig {
            moli_bin: Some(PathBuf::from("nonexistent_moli_for_trace_test")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: ephem_out,
            profiles_dir: ephem_profs,
            default_profile: Some("ghost".to_string()),
            block_private_networks: false,
            upload_roots: Vec::new(),
            max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
            enable_layout: false,
            default_compact: false,
            default_diff: false,
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(600),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
        });

        for act in ["save", "start"] {
            let r = handle_jsonrpc_message(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 310,
                    "method": "tools/call",
                    "params": {
                        "name": "browser_trace",
                        "arguments": { "action": act }
                    }
                }),
                &mut ephem_mgr,
            )
            .expect("ephemeral refusal");
            assert_eq!(r["result"]["isError"], true);
            assert!(r["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("")
                .contains("ephemeral"));
        }
        assert!(!ephem_root.join("traces").exists());

        // 6. Configurable trace ring size (e.g. 16 steps) enforces custom summary & `last` bounds.
        let mut custom_mgr = BrowserManager::new(crate::browser::BrowserConfig {
            moli_bin: Some(PathBuf::from("nonexistent_moli_for_trace_test")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: out_dir,
            profiles_dir,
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
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(600),
            trace_ring_steps: 16,
        });
        let _ = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 320,
                "method": "tools/call",
                "params": { "name": "browser_click", "arguments": { "selector": "#ok" } }
            }),
            &mut custom_mgr,
        );
        let custom_sum = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 321,
                "method": "tools/call",
                "params": { "name": "browser_trace", "arguments": { "action": "summary", "last": 16 } }
            }),
            &mut custom_mgr,
        )
        .expect("custom summary 16");
        assert_eq!(custom_sum["result"]["isError"], false);
        assert!(custom_sum["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("Buffer: 1/16 step(s) in RAM"));
        let custom_over = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 322,
                "method": "tools/call",
                "params": { "name": "browser_trace", "arguments": { "action": "summary", "last": 17 } }
            }),
            &mut custom_mgr,
        )
        .expect("custom over bound");
        assert_eq!(custom_over["result"]["isError"], true);

        let _ = std::fs::remove_dir_all(&sandbox_root);
    }

    #[test]
    fn v15_v2_schema_preserves_tool_count_and_enforces_site_hint_contracts() {
        let tools = tools_manifest();
        let arr = tools.as_array().expect("tools array");
        assert_eq!(
            arr.len(),
            27,
            "must preserve existing 27 MCP tools without adding a 28th"
        );
        let schema_json = serde_json::to_string(&json!({ "tools": tools })).unwrap();
        let approx_tokens = schema_json.len().div_ceil(4);
        assert!(
            approx_tokens < 6700,
            "tools/list schema tax grew too large: {} tokens",
            approx_tokens
        );

        let sandbox_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test_tmp")
            .join(format!("mcp_v2_contracts_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sandbox_root);
        let out_dir = sandbox_root.join("playwright-output");
        let profiles_dir = sandbox_root.join("profiles");
        std::fs::create_dir_all(&out_dir).expect("mkdir out");
        std::fs::create_dir_all(&profiles_dir).expect("mkdir profiles");

        let mut mgr = BrowserManager::new(crate::browser::BrowserConfig {
            moli_bin: Some(PathBuf::from("nonexistent_moli_for_v2_test")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: out_dir,
            profiles_dir,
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
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(600),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
        });

        // Empty browser_batch and both-set browser_batch must fail closed.
        let empty_batch = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 401,
                "method": "tools/call",
                "params": { "name": "browser_batch", "arguments": {} }
            }),
            &mut mgr,
        )
        .unwrap();
        assert_eq!(empty_batch["result"]["isError"], true);

        let both_batch = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 402,
                "method": "tools/call",
                "params": {
                    "name": "browser_batch",
                    "arguments": {
                        "steps": [{ "action": "wait_for", "time": 0.1 }],
                        "playbook": "export_csv"
                    }
                }
            }),
            &mut mgr,
        )
        .unwrap();
        assert_eq!(both_batch["result"]["isError"], true);

        // set_site_hint -> verify persisted -> reject traversal/public suffix -> clear_site_hint.
        let set_resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 403,
                "method": "tools/call",
                "params": {
                    "name": "browser_trace",
                    "arguments": {
                        "action": "set_site_hint",
                        "host": "console.example.com",
                        "wait": { "waitUntil": "domcontentloaded", "waitForAnyText": ["Overview"] },
                        "knownCaptcha": "turnstile",
                        "comboboxAliases": { "Missing Auth": "Bypass Vulnerability" }
                    }
                }
            }),
            &mut mgr,
        )
        .unwrap();
        assert_eq!(set_resp["result"]["isError"], false);
        let set_txt = set_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("");
        assert!(
            set_txt.contains("knownCaptcha=turnstile"),
            "got: {}",
            set_txt
        );

        for bad_host in ["../etc/passwd", "co.uk", "*.example.com"] {
            let bad = handle_jsonrpc_message(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 404,
                    "method": "tools/call",
                    "params": {
                        "name": "browser_trace",
                        "arguments": { "action": "set_site_hint", "host": bad_host }
                    }
                }),
                &mut mgr,
            )
            .unwrap();
            assert_eq!(bad["result"]["isError"], true, "must reject {}", bad_host);
        }

        let clr = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 405,
                "method": "tools/call",
                "params": {
                    "name": "browser_trace",
                    "arguments": { "action": "clear_site_hint", "host": "console.example.com" }
                }
            }),
            &mut mgr,
        )
        .unwrap();
        assert_eq!(clr["result"]["isError"], false);
        assert!(!sandbox_root
            .join("sites")
            .join("console.example.com.json")
            .exists());

        let _ = std::fs::remove_dir_all(&sandbox_root);
    }

    #[test]
    fn core_toolset_mode_reduces_schema_tokens_and_preserves_full_dispatch() {
        let full_json =
            serde_json::to_string(&json!({ "tools": tools_manifest_for_mode(ToolsetMode::Full) }))
                .unwrap();
        let core_val = tools_manifest_for_mode(ToolsetMode::Core);
        let core_arr = core_val.as_array().expect("core tools array");
        assert_eq!(core_arr.len(), CORE_TOOLSET_NAMES.len());
        let core_json = serde_json::to_string(&json!({ "tools": core_val })).unwrap();
        assert!(
            core_json.len() * 4 < full_json.len(),
            "expected >4x schema byte reduction, got core={} vs full={}",
            core_json.len(),
            full_json.len()
        );

        let mut mgr = BrowserManager::new(BrowserConfig {
            moli_bin: Some(PathBuf::from("nonexistent_moli_for_core_test")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: std::env::temp_dir(),
            profiles_dir: std::env::temp_dir().join("sessfork_test_profiles_core"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: Vec::new(),
            max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
            enable_layout: false,
            default_compact: true,
            default_diff: true,
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: false,
            handoff_timeout: std::time::Duration::from_secs(600),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
        });

        let mut core_session = McpSession::from_legacy_toolset(ToolsetMode::Core);
        let list = handle_jsonrpc_message_with_session(
            &json!({"jsonrpc":"2.0","id":501,"method":"tools/list"}),
            &mut mgr,
            &mut core_session,
        )
        .0
        .expect("core tools/list");
        assert_eq!(
            list["result"]["tools"].as_array().map(Vec::len),
            Some(CORE_TOOLSET_NAMES.len())
        );

        // Non-listed tools (e.g. browser_trace) remain 100% callable via tools/call.
        let trace_resp = handle_jsonrpc_message_with_session(
            &json!({
                "jsonrpc": "2.0",
                "id": 502,
                "method": "tools/call",
                "params": { "name": "browser_trace", "arguments": { "action": "summary" } }
            }),
            &mut mgr,
            &mut core_session,
        )
        .0
        .expect("trace call in core mode");
        assert_eq!(trace_resp["result"]["isError"], false);

        // When handoff and initial storage state are explicitly armed in Core mode,
        // compact browser_set_storage_state + browser_handoff schemas surface in tools/list.
        let mut armed_mgr = BrowserManager::new(BrowserConfig {
            moli_bin: Some(PathBuf::from("nonexistent_moli_for_core_armed")),
            cdp_url: None,
            initial_storage_state: Some(std::env::temp_dir().join("sessfork_dummy_state.json")),
            output_dir: std::env::temp_dir(),
            profiles_dir: std::env::temp_dir().join("sessfork_test_profiles_core_armed"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: Vec::new(),
            max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(600),
            enable_layout: false,
            default_compact: false,
            default_diff: false,
            guard_destructive: false,
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
        });
        let mut armed_core_session = McpSession::from_legacy_toolset(ToolsetMode::Core);
        let armed_list = handle_jsonrpc_message_with_session(
            &json!({"jsonrpc":"2.0","id":503,"method":"tools/list"}),
            &mut armed_mgr,
            &mut armed_core_session,
        )
        .0
        .expect("armed core tools/list");
        let armed_names: Vec<&str> = armed_list["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(armed_names.len(), CORE_TOOLSET_NAMES.len() + 2);
        assert!(armed_names.contains(&"browser_set_storage_state"));
        assert!(armed_names.contains(&"browser_handoff"));
    }

    #[test]
    fn browser_snapshot_exposes_ref_param_and_preserves_27_full_and_9_core_tool_counts() {
        let full = tools_manifest();
        let full_arr = full.as_array().expect("full manifest array");
        assert_eq!(full_arr.len(), 27);
        let full_snap = full_arr
            .iter()
            .find(|t| t["name"] == "browser_snapshot")
            .expect("full browser_snapshot");
        assert_eq!(
            full_snap["inputSchema"]["properties"]["ref"]["type"],
            json!("string")
        );

        let core = core_tools_manifest();
        let core_arr = core.as_array().expect("core manifest array");
        assert_eq!(core_arr.len(), 9);
        assert_eq!(core_arr.len(), CORE_TOOLSET_NAMES.len());
        let core_snap = core_arr
            .iter()
            .find(|t| t["name"] == "browser_snapshot")
            .expect("core browser_snapshot");
        assert_eq!(
            core_snap["inputSchema"]["properties"]["ref"]["type"],
            json!("string")
        );

        // Negative controls: blank or non-string `ref` fails closed before launching any browser.
        let mut mgr = BrowserManager::new(BrowserConfig {
            moli_bin: Some(PathBuf::from("nonexistent_moli_for_snapshot_ref_test")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: std::env::temp_dir(),
            profiles_dir: std::env::temp_dir().join("sessfork_test_profiles_snap_ref"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: Vec::new(),
            max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: false,
            handoff_timeout: std::time::Duration::from_secs(600),
            enable_layout: false,
            default_compact: false,
            default_diff: false,
            guard_destructive: false,
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
        });

        for (id, bad_args) in [
            (701, json!({ "ref": "" })),
            (702, json!({ "ref": "   " })),
            (703, json!({ "ref": 42 })),
        ] {
            let resp = handle_jsonrpc_message(
                &json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": "browser_snapshot", "arguments": bad_args }
                }),
                &mut mgr,
            )
            .expect("jsonrpc error response");
            assert_eq!(resp["result"]["isError"], true);
            let txt = resp["result"]["content"][0]["text"].as_str().unwrap_or("");
            assert!(
                txt.contains("Parameter 'ref'"),
                "expected clear ref validation error, got: {}",
                txt
            );
        }
    }

    #[test]
    fn tab_id_and_new_tab_schema_and_fail_closed_validation() {
        for (label, manifest) in [
            ("full", tools_manifest()),
            ("core", core_tools_manifest()),
        ] {
            let arr = manifest.as_array().expect("manifest array");
            let nav = arr
                .iter()
                .find(|t| t["name"] == "browser_navigate")
                .expect("browser_navigate");
            assert_eq!(
                nav["inputSchema"]["properties"]["newTab"]["type"],
                json!("boolean"),
                "{label} browser_navigate missing newTab"
            );
            assert_eq!(
                nav["inputSchema"]["properties"]["tabId"]["type"],
                json!("string"),
                "{label} browser_navigate missing tabId"
            );
            let tabs = arr
                .iter()
                .find(|t| t["name"] == "browser_tabs")
                .expect("browser_tabs");
            assert_eq!(
                tabs["inputSchema"]["properties"]["tabId"]["type"],
                json!("string"),
                "{label} browser_tabs missing tabId"
            );
            assert_eq!(tabs["inputSchema"]["properties"]["index"]["minimum"], 0);
            for tool in arr {
                let name = tool["name"].as_str().unwrap_or("");
                let has_tab_id = tool.pointer("/inputSchema/properties/tabId").is_some();
                if matches!(name, "browser_scout" | "browser_close") {
                    assert!(
                        !has_tab_id,
                        "{label} tool {name} must not expose tabId"
                    );
                } else {
                    assert!(has_tab_id, "{label} tool {name} must expose tabId");
                }
            }
        }

        let mut mgr = BrowserManager::new(BrowserConfig {
            moli_bin: Some(PathBuf::from("nonexistent_moli_for_tab_id_test")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: std::env::temp_dir(),
            profiles_dir: std::env::temp_dir().join("sessfork_test_profiles_tab_id"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: Vec::new(),
            max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: false,
            handoff_timeout: std::time::Duration::from_secs(600),
            enable_layout: false,
            default_compact: false,
            default_diff: false,
            guard_destructive: false,
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
        });

        let cases = [
            (
                801,
                "browser_snapshot",
                json!({ "tabId": "" }),
                "Parameter 'tabId'",
            ),
            (
                802,
                "browser_snapshot",
                json!({ "tabId": 123 }),
                "Parameter 'tabId'",
            ),
            (
                803,
                "browser_snapshot",
                json!({ "tabId": "NONEXISTENT_TAB" }),
                "Unknown tabId 'NONEXISTENT_TAB'",
            ),
            (
                804,
                "browser_close",
                json!({ "tabId": "T1" }),
                "not supported by 'browser_close'",
            ),
            (
                805,
                "browser_scout",
                json!({ "urls": ["https://example.com"], "tabId": "T1" }),
                "not supported by 'browser_scout'",
            ),
            (
                806,
                "browser_navigate",
                json!({ "url": "https://example.com", "newTab": true, "tabId": "T1" }),
                "cannot be combined",
            ),
            (
                807,
                "browser_navigate",
                json!({ "url": "https://example.com", "newTab": "yes" }),
                "Parameter 'newTab' must be a boolean",
            ),
            (
                808,
                "browser_tabs",
                json!({ "action": "new", "tabId": "T1" }),
                "only supported with browser_tabs action='select' or 'close'",
            ),
            (
                809,
                "browser_tabs",
                json!({ "action": "list", "tabId": "T1" }),
                "only supported with browser_tabs action='select' or 'close'",
            ),
            (810, "browser_tabs", json!({"action":"close","index":-1}), "Parameter 'index'"),
            (811, "browser_tabs", json!({"action":"close","index":null}), "Parameter 'index'"),
            (812, "browser_tabs", json!({"action":"close","index":"0"}), "Parameter 'index'"),
            (813, "browser_tabs", json!({"action":"close","tabId":null}), "Parameter 'tabId'"),
            (814, "browser_tabs", json!({"action":"select","index":1.5}), "Parameter 'index'"),
        ];
        for (id, tool_name, arguments, expected_substr) in cases {
            let resp = handle_jsonrpc_message(
                &json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": tool_name, "arguments": arguments }
                }),
                &mut mgr,
            )
            .expect("jsonrpc error response");
            assert_eq!(resp["result"]["isError"], true, "case {id} must error");
            let txt = resp["result"]["content"][0]["text"].as_str().unwrap_or("");
            assert!(
                txt.contains(expected_substr),
                "case {id} expected '{}', got: {}",
                expected_substr,
                txt
            );
        }
    }

    fn make_test_browser_manager(_toolset: ToolsetMode) -> BrowserManager {
        make_test_browser_manager_with_layout(false)
    }

    fn make_test_browser_manager_with_layout(enable_layout: bool) -> BrowserManager {
        BrowserManager::new(BrowserConfig {
            moli_bin: Some(PathBuf::from("nonexistent_moli_for_packs_test")),
            cdp_url: None,
            initial_storage_state: None,
            output_dir: std::env::temp_dir(),
            profiles_dir: std::env::temp_dir().join("sessfork_test_profiles_packs"),
            default_profile: None,
            block_private_networks: false,
            upload_roots: Vec::new(),
            max_upload_bytes: crate::storage::DEFAULT_MAX_UPLOAD_BYTES,
            enable_layout,
            default_compact: false,
            default_diff: false,
            guard_destructive: false,
            idle_timeout: None,
            headed_browser: None,
            handoff_enabled: false,
            handoff_timeout: std::time::Duration::from_secs(600),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
        })
    }

    #[test]
    fn compact_manifest_matches_full_annotations_and_meets_rfc_byte_budgets() {
        let full = tools_manifest();
        let compact = compact_tools_manifest();
        let full_arr = full.as_array().expect("full array");
        let compact_arr = compact.as_array().expect("compact array");
        assert_eq!(full_arr.len(), 27);
        assert_eq!(compact_arr.len(), 27);

        for (f, c) in full_arr.iter().zip(compact_arr.iter()) {
            assert_eq!(f["name"], c["name"], "tool order/name mismatch");
            assert_eq!(
                f["annotations"], c["annotations"],
                "annotations mismatch for {}",
                f["name"]
            );
            assert_eq!(
                f["inputSchema"].get("required"),
                c["inputSchema"].get("required"),
                "required fields mismatch for {}",
                f["name"]
            );
        }

        for layout in [false, true] {
            let lp = load_pack_tool_schema(layout);
            let lp_bytes = serde_json::to_string(&lp).unwrap().len();
            assert!(lp_bytes <= 860, "browser_load_pack must be <= 860 B, got {lp_bytes} B");
            let desc = lp["description"].as_str().unwrap_or("");
            let optional = PackId::ALL_TOOL_PACKS.iter().filter(|p| **p != PackId::Core);
            for t in optional.flat_map(|p| p.tools().iter()) {
                let suffix = t.trim_start_matches("browser_");
                let expect = layout || *t != "browser_take_screenshot";
                let listed = desc.contains(&format!("({suffix}"))
                    || desc.contains(&format!("/{suffix}/"))
                    || desc.contains(&format!("/{suffix})"))
                    || desc.contains(&format!(",{suffix},"));
                assert_eq!(listed, expect, "layout={layout}: tool suffix '{suffix}' in: {desc}");
            }
        }
        let load_pack = load_pack_tool_schema(false);
        assert!(
            load_pack.pointer("/inputSchema/properties/tabId").is_none(),
            "browser_load_pack must not expose tabId"
        );
        assert_eq!(
            load_pack["annotations"]["destructiveHint"],
            json!(true),
            "browser_load_pack proxies destructive tools via action=call and must declare destructiveHint=true"
        );
        assert_eq!(load_pack["annotations"]["readOnlyHint"], json!(false));
        assert_eq!(load_pack["annotations"]["openWorldHint"], json!(true));
        assert!(
            load_pack["description"]
                .as_str()
                .is_some_and(|d| d.contains("forms(") && d.contains("handoff(") && d.contains("action=call")),
            "browser_load_pack description must carry compact pack->tool map and action=call guidance"
        );

        let mut mgr = make_test_browser_manager(ToolsetMode::Full);
        let mut full_session = McpSession::from_legacy_toolset(ToolsetMode::Full);
        let (full_resp, full_notifs) = handle_jsonrpc_message_with_session(
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
            &mut mgr,
            &mut full_session,
        );
        assert!(full_notifs.is_empty());
        let full_payload = serde_json::to_string(&json!({
            "tools": full_resp.unwrap()["result"]["tools"]
        }))
        .unwrap();

        let mut core_session = McpSession::new(crate::packs::PackState::new_explicit(
            PackSet::CORE_ONLY,
            PackSet::EMPTY,
            false,
            SchemaStyle::Auto,
            false,
        ));
        let (core_resp, _) = handle_jsonrpc_message_with_session(
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            &mut mgr,
            &mut core_session,
        );
        let core_tools = core_resp.unwrap()["result"]["tools"].clone();
        assert_eq!(core_tools.as_array().map(Vec::len), Some(9));
        let core_payload = serde_json::to_string(&json!({ "tools": core_tools })).unwrap();
        assert!(
            core_payload.len() <= 4_600,
            "--packs core must be <= 4,600 B, got {} B",
            core_payload.len()
        );
        assert!(
            core_payload.len() * 5 < full_payload.len(),
            "expected >5x reduction, got core={} B vs full={} B",
            core_payload.len(),
            full_payload.len()
        );

        let mut dyn_session = McpSession::new(crate::packs::PackState::new_explicit(
            PackSet::CORE_ONLY,
            PackSet::EMPTY,
            true,
            SchemaStyle::Auto,
            false,
        ));
        let (dyn_resp, _) = handle_jsonrpc_message_with_session(
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}),
            &mut mgr,
            &mut dyn_session,
        );
        let dyn_tools = dyn_resp.unwrap()["result"]["tools"].clone();
        assert_eq!(dyn_tools.as_array().map(Vec::len), Some(10));
        let dyn_payload = serde_json::to_string(&json!({ "tools": dyn_tools })).unwrap();
        assert!(
            dyn_payload.len() <= 5_280,
            "--packs core --dynamic-packs must be <= 5,280 B, got {} B",
            dyn_payload.len()
        );
        assert!(
            dyn_payload.len() * 5 < full_payload.len(),
            "expected >5x reduction with dynamic packs, got dyn={} B vs full={} B",
            dyn_payload.len(),
            full_payload.len()
        );

        // Layout mode (`--layout` / `--cdp-url`) lists take_screenshot in browser_load_pack and
        // must still meet the same budgets against its 27-tool full manifest.
        let mut layout_mgr = make_test_browser_manager_with_layout(true);
        let measure = |mgr: &mut BrowserManager, session: &mut McpSession| {
            let (resp, _) = handle_jsonrpc_message_with_session(
                &json!({"jsonrpc":"2.0","id":9,"method":"tools/list"}),
                mgr,
                session,
            );
            let tools = resp.unwrap()["result"]["tools"].clone();
            let n = tools.as_array().map(Vec::len).unwrap_or(0);
            (n, serde_json::to_string(&json!({ "tools": tools })).unwrap().len())
        };
        let (lf_n, lf_bytes) = measure(
            &mut layout_mgr,
            &mut McpSession::from_legacy_toolset(ToolsetMode::Full),
        );
        let (ld_n, ld_bytes) = measure(&mut layout_mgr, &mut dyn_session);
        assert_eq!((lf_n, ld_n), (27, 10));
        assert!(ld_bytes <= 5_280, "layout dyn must be <= 5,280 B, got {ld_bytes} B");
        assert!(ld_bytes * 5 < lf_bytes, "layout dyn={ld_bytes} B vs full={lf_bytes} B");
    }

    #[test]
    fn dynamic_packs_lifecycle_emits_list_changed_and_enforces_denied_packs_fail_closed() {
        let mut mgr = make_test_browser_manager(ToolsetMode::Full);
        let denied = crate::packs::parse_deny_packs_spec("eval").unwrap();

        // 1. Dynamic disabled: capabilities.tools == {}, browser_load_pack rejected.
        let mut static_session = McpSession::new(crate::packs::PackState::new_explicit(
            PackSet::CORE_ONLY,
            denied,
            false,
            SchemaStyle::Auto,
            true,
        ));
        let (init_static, notifs) = handle_jsonrpc_message_with_session(
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}),
            &mut mgr,
            &mut static_session,
        );
        assert!(notifs.is_empty());
        let init_static_val = init_static.unwrap();
        assert_eq!(init_static_val["result"]["capabilities"]["tools"], json!({}));
        assert!(
            !init_static_val["result"]["instructions"]
                .as_str()
                .expect("static instructions")
                .contains("browser_load_pack")
        );
        let (load_err, notifs) = handle_jsonrpc_message_with_session(
            &json!({
                "jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{"name":"browser_load_pack","arguments":{"action":"list"}}
            }),
            &mut mgr,
            &mut static_session,
        );
        assert!(notifs.is_empty());
        assert_eq!(load_err.unwrap()["result"]["isError"], true);

        // 2. Dynamic enabled: capabilities.tools.listChanged == true.
        let mut session = McpSession::new(crate::packs::PackState::new_explicit(
            PackSet::CORE_ONLY,
            denied,
            true,
            SchemaStyle::Auto,
            true,
        ));
        let (init_dyn, _) = handle_jsonrpc_message_with_session(
            &json!({"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}),
            &mut mgr,
            &mut session,
        );
        let init_dyn_val = init_dyn.unwrap();
        assert_eq!(
            init_dyn_val["result"]["capabilities"]["tools"],
            json!({ "listChanged": true })
        );
        let dyn_instructions = init_dyn_val["result"]["instructions"]
            .as_str()
            .expect("dynamic instructions");
        assert!(dyn_instructions.contains("browser_load_pack"));
        assert!(
            dyn_instructions.len() <= 1024,
            "dynamic instructions too long: {} bytes",
            dyn_instructions.len()
        );

        // 3. List action emits no notification and shows denied eval + guard immutable.
        let (list_resp, list_notifs) = handle_jsonrpc_message_with_session(
            &json!({
                "jsonrpc":"2.0","id":4,"method":"tools/call",
                "params":{"name":"browser_load_pack","arguments":{"action":"list"}}
            }),
            &mut mgr,
            &mut session,
        );
        assert!(list_notifs.is_empty());
        let list_resp = list_resp.unwrap();
        assert_eq!(list_resp["result"]["isError"], false);
        let list_txt = list_resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(list_txt.contains("eval [denied]"));
        assert!(
            !list_txt.contains("browser_take_screenshot"),
            "zero-layout pack list must omit browser_take_screenshot: {list_txt}"
        );
        assert!(list_txt.contains("Tip: for strict clients, pin --packs core,guard"));

        // 4. Enable extract + handoff emits list_changed once, includes Tier 2 cards & Tier 3 hint.
        let (en_resp, en_notifs) = handle_jsonrpc_message_with_session(
            &json!({
                "jsonrpc":"2.0","id":5,"method":"tools/call",
                "params":{"name":"browser_load_pack","arguments":{"action":"enable","packs":["extract","handoff"]}}
            }),
            &mut mgr,
            &mut session,
        );
        let en_resp = en_resp.unwrap();
        assert_eq!(en_resp["result"]["isError"], false);
        assert_eq!(
            en_notifs,
            vec![json!({"jsonrpc":"2.0","method":"notifications/tools/list_changed"})]
        );
        let en_txt = en_resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(en_txt.contains("browser_extract_table("));
        assert!(
            !en_txt.contains("browser_take_screenshot("),
            "zero-layout enable summary must omit browser_take_screenshot card: {en_txt}"
        );
        assert!(en_txt.contains("browser_handoff("));
        assert!(en_txt.contains("--packs core,extract,handoff,guard"));

        // tools/list now returns 9 (core) + 3 (extract without screenshot) + 2 (handoff) + 1 (browser_load_pack) = 15.
        let (tl_after, _) = handle_jsonrpc_message_with_session(
            &json!({"jsonrpc":"2.0","id":6,"method":"tools/list"}),
            &mut mgr,
            &mut session,
        );
        assert_eq!(
            tl_after.unwrap()["result"]["tools"].as_array().map(Vec::len),
            Some(15)
        );

        // 5. Idempotent re-enable emits ZERO notifications; includeSchemas=false hides param cards.
        let (en_again, again_notifs) = handle_jsonrpc_message_with_session(
            &json!({
                "jsonrpc":"2.0","id":7,"method":"tools/call",
                "params":{"name":"browser_load_pack","arguments":{"action":"enable","packs":["extract"],"includeSchemas":false}}
            }),
            &mut mgr,
            &mut session,
        );
        let en_again = en_again.unwrap();
        assert_eq!(en_again["result"]["isError"], false);
        assert!(again_notifs.is_empty(), "idempotent enable must not emit list_changed");
        let again_txt = en_again["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!again_txt.contains("browser_extract_table("));

        // 6. Hard-reject core, guard, and denied packs (atomic: mixed with valid pack must not mutate).
        for bad_packs in [
            json!(["core"]),
            json!(["guard"]),
            json!(["eval"]),
            json!(["trace", "eval"]),
        ] {
            let (err_resp, err_notifs) = handle_jsonrpc_message_with_session(
                &json!({
                    "jsonrpc":"2.0","id":8,"method":"tools/call",
                    "params":{"name":"browser_load_pack","arguments":{"action":"enable","packs": bad_packs}}
                }),
                &mut mgr,
                &mut session,
            );
            assert!(err_notifs.is_empty());
            assert_eq!(err_resp.unwrap()["result"]["isError"], true);
        }
        assert!(
            !session.pack_state.active_packs().contains(PackId::Trace),
            "rejected batch must not partially enable trace"
        );

        // 7. Disable emits list_changed once, then idempotent disable emits 0 notifications.
        let (dis_resp, dis_notifs) = handle_jsonrpc_message_with_session(
            &json!({
                "jsonrpc":"2.0","id":9,"method":"tools/call",
                "params":{"name":"browser_load_pack","arguments":{"action":"disable","packs":["extract"]}}
            }),
            &mut mgr,
            &mut session,
        );
        assert_eq!(dis_resp.unwrap()["result"]["isError"], false);
        assert_eq!(dis_notifs.len(), 1);
        let (dis2_resp, dis2_notifs) = handle_jsonrpc_message_with_session(
            &json!({
                "jsonrpc":"2.0","id":10,"method":"tools/call",
                "params":{"name":"browser_load_pack","arguments":{"action":"disable","packs":["extract"]}}
            }),
            &mut mgr,
            &mut session,
        );
        assert_eq!(dis2_resp.unwrap()["result"]["isError"], false);
        assert!(dis2_notifs.is_empty());

        // 8. Fail-closed denied_packs rejection on dispatch_tool BEFORE tab probing.
        let (eval_denied, _) = handle_jsonrpc_message_with_session(
            &json!({
                "jsonrpc":"2.0","id":11,"method":"tools/call",
                "params":{"name":"browser_evaluate","arguments":{"expression":"1+1","tabId":"NONEXISTENT_TAB"}}
            }),
            &mut mgr,
            &mut session,
        );
        let eval_denied = eval_denied.unwrap();
        assert_eq!(eval_denied["result"]["isError"], true);
        let denied_txt = eval_denied["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            denied_txt.contains("browser_evaluate") && denied_txt.contains("eval"),
            "expected tool & pack in deny error, got: {denied_txt}"
        );

        // 9. Non-denied unlisted tool (browser_trace) remains callable for Tier 2 compatibility.
        let (trace_ok, _) = handle_jsonrpc_message_with_session(
            &json!({
                "jsonrpc":"2.0","id":12,"method":"tools/call",
                "params":{"name":"browser_trace","arguments":{"action":"summary"}}
            }),
            &mut mgr,
            &mut session,
        );
        assert_eq!(trace_ok.unwrap()["result"]["isError"], false);

        // 10. Regression: no-op disable under `--toolset core --dynamic-packs` must emit 0
        //     notifications and preserve exact legacy CORE_TOOLSET_NAMES in tools/list.
        let mut core_mgr = make_test_browser_manager(ToolsetMode::Core);
        let mut legacy_dyn = McpSession::new(crate::packs::PackState::new_legacy(
            ToolsetMode::Core,
            PackSet::EMPTY,
            true,
            SchemaStyle::Auto,
            false,
        ));
        let (noop_resp, noop_notifs) = handle_jsonrpc_message_with_session(
            &json!({
                "jsonrpc":"2.0","id":13,"method":"tools/call",
                "params":{"name":"browser_load_pack","arguments":{"action":"disable","packs":["extract"]}}
            }),
            &mut core_mgr,
            &mut legacy_dyn,
        );
        assert_eq!(noop_resp.unwrap()["result"]["isError"], false);
        assert!(
            noop_notifs.is_empty(),
            "no-op disable under --toolset core --dynamic-packs must not emit list_changed"
        );
        let (legacy_list, _) = handle_jsonrpc_message_with_session(
            &json!({"jsonrpc":"2.0","id":14,"method":"tools/list"}),
            &mut core_mgr,
            &mut legacy_dyn,
        );
        let legacy_list = legacy_list.unwrap();
        let legacy_names: Vec<&str> = legacy_list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        for expected_core_tool in CORE_TOOLSET_NAMES {
            assert!(
                legacy_names.contains(expected_core_tool),
                "legacy core tool '{expected_core_tool}' vanished after no-op disable: {:?}",
                legacy_names
            );
        }
        assert!(legacy_names.contains(&"browser_load_pack"));

        // 11. Regression: additive dynamic enable under `--toolset core --dynamic-packs` must
        //     preserve previously advertised legacy tools (including `browser_handoff`,
        //     `browser_set_storage_state`, and legacy core members) while appending the newly enabled pack.
        let mut handoff_core_mgr = BrowserManager::new(BrowserConfig {
            moli_bin: Some(PathBuf::from("nonexistent_moli_for_packs_test")),
            cdp_url: None,
            initial_storage_state: Some(std::env::temp_dir().join("sessfork_legacy_core_state.json")),
            output_dir: std::env::temp_dir(),
            profiles_dir: std::env::temp_dir().join("sessfork_test_profiles_packs"),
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
            handoff_enabled: true,
            handoff_timeout: std::time::Duration::from_secs(600),
            trace_ring_steps: crate::trace::DEFAULT_TRACE_RING_STEPS,
        });
        let (en_leg, en_leg_notifs) = handle_jsonrpc_message_with_session(
            &json!({
                "jsonrpc":"2.0","id":15,"method":"tools/call",
                "params":{"name":"browser_load_pack","arguments":{"action":"enable","packs":["extract"]}}
            }),
            &mut handoff_core_mgr,
            &mut legacy_dyn,
        );
        assert_eq!(en_leg.unwrap()["result"]["isError"], false);
        assert_eq!(en_leg_notifs.len(), 1);
        let (legacy_after, _) = handle_jsonrpc_message_with_session(
            &json!({"jsonrpc":"2.0","id":16,"method":"tools/list"}),
            &mut handoff_core_mgr,
            &mut legacy_dyn,
        );
        let legacy_after = legacy_after.unwrap();
        let legacy_after_names: Vec<&str> = legacy_after["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        for expected_core_tool in CORE_TOOLSET_NAMES {
            assert!(
                legacy_after_names.contains(expected_core_tool),
                "legacy core tool '{expected_core_tool}' vanished after additive enable: {:?}",
                legacy_after_names
            );
        }
        assert!(
            legacy_after_names.contains(&"browser_handoff"),
            "browser_handoff vanished after additive enable under --toolset core --dynamic-packs: {:?}",
            legacy_after_names
        );
        assert!(
            legacy_after_names.contains(&"browser_set_storage_state"),
            "browser_set_storage_state vanished after additive enable under --toolset core --dynamic-packs: {:?}",
            legacy_after_names
        );
        assert!(legacy_after_names.contains(&"browser_extract_table"));
        assert!(legacy_after_names.contains(&"browser_load_pack"));
    }

    #[test]
    fn load_pack_action_call_proxies_tools_and_enforces_fail_closed_security_guards() {
        let mut mgr = make_test_browser_manager(ToolsetMode::Full);
        let denied = crate::packs::parse_deny_packs_spec("eval").unwrap();

        // 1. Static session (--dynamic-packs off): action='call' must be hard-rejected.
        let mut static_session = McpSession::new(crate::packs::PackState::new_explicit(
            PackSet::CORE_ONLY,
            denied,
            false,
            SchemaStyle::Auto,
            true,
        ));
        let (static_resp, static_notifs) = handle_jsonrpc_message_with_session(
            &json!({
                "jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":"browser_load_pack","arguments":{"action":"call","tool":"browser_trace","arguments":{"action":"summary"}}}
            }),
            &mut mgr,
            &mut static_session,
        );
        assert!(static_notifs.is_empty());
        assert_eq!(static_resp.unwrap()["result"]["isError"], true);

        // 2. Dynamic session with --deny-packs eval:
        let mut session = McpSession::new(crate::packs::PackState::new_explicit(
            PackSet::CORE_ONLY,
            denied,
            true,
            SchemaStyle::Auto,
            true,
        ));

        // 2a. Denied pack tool blocked BEFORE any state mutation, notification, or tab probing.
        let (eval_resp, eval_notifs) = handle_jsonrpc_message_with_session(
            &json!({
                "jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{"name":"browser_load_pack","arguments":{"action":"call","tool":"browser_evaluate","arguments":{"expression":"1+1","tabId":"NONEXISTENT_TAB"}}}
            }),
            &mut mgr,
            &mut session,
        );
        assert!(eval_notifs.is_empty());
        let eval_resp = eval_resp.unwrap();
        assert_eq!(eval_resp["result"]["isError"], true);
        let eval_txt = eval_resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            eval_txt.contains("blocked by --deny-packs") && eval_txt.contains("eval"),
            "unexpected denied call error: {eval_txt}"
        );
        assert!(!session.pack_state.active_packs().contains(PackId::Eval));

        // 2b. Recursive browser_load_pack, unknown tool, secret-reader name, and non-object arguments all fail closed.
        for (id, bad_args) in [
            (3, json!({"action":"call","tool":"browser_load_pack","arguments":{"action":"list"}})),
            (4, json!({"action":"call","tool":"browser_cookie_list","arguments":{}})),
            (5, json!({"action":"call","tool":"","arguments":{}})),
            (6, json!({"action":"call","tool":"browser_trace","arguments":"not-an-object"})),
            (7, json!({"action":"call","tool":"browser_trace","arguments":[1,2,3]})),
            (12, json!({"action":"call","tool":"browser_trace","arguments":42})),
            (13, json!({"action":"call","tool":"browser_trace","arguments":true})),
            (14, json!({"action":"call","tool":"browser_trace","arguments":{"action":"summary"},"tabId":"t1"})),
        ] {
            let (resp, notifs) = handle_jsonrpc_message_with_session(
                &json!({
                    "jsonrpc":"2.0","id":id,"method":"tools/call",
                    "params":{"name":"browser_load_pack","arguments":bad_args}
                }),
                &mut mgr,
                &mut session,
            );
            assert!(notifs.is_empty(), "id={id} must emit 0 notifications");
            let resp = resp.unwrap();
            assert_eq!(resp["result"]["isError"], true, "id={id} must fail closed");
            if id == 4 {
                let txt = resp["result"]["content"][0]["text"].as_str().unwrap();
                assert!(
                    txt.contains("call action='list' to see exact tool names"),
                    "unknown tool error must guide model to action='list', got: {txt}"
                );
            }
        }
        assert!(
            !session.pack_state.active_packs().contains(PackId::Trace),
            "malformed arguments/top-level tabId must not mutate active_packs"
        );

        // 2c. Valid optional tool (browser_trace) auto-activates pack, emits list_changed once, and executes cleanly.
        let (ok1, notifs1) = handle_jsonrpc_message_with_session(
            &json!({
                "jsonrpc":"2.0","id":8,"method":"tools/call",
                "params":{"name":"browser_load_pack","arguments":{"action":"call","tool":"browser_trace","arguments":{"action":"summary"}}}
            }),
            &mut mgr,
            &mut session,
        );
        let ok1 = ok1.unwrap();
        assert_eq!(ok1["result"]["isError"], false, "proxy trace call failed: {ok1}");
        assert_eq!(
            notifs1,
            vec![json!({"jsonrpc":"2.0","method":"notifications/tools/list_changed"})]
        );
        assert!(session.pack_state.active_packs().contains(PackId::Trace));

        // 2d. Subsequent proxy call on already-active pack emits 0 notifications.
        let (ok2, notifs2) = handle_jsonrpc_message_with_session(
            &json!({
                "jsonrpc":"2.0","id":9,"method":"tools/call",
                "params":{"name":"browser_load_pack","arguments":{"action":"call","tool":"browser_trace","arguments":{"action":"summary"}}}
            }),
            &mut mgr,
            &mut session,
        );
        assert_eq!(ok2.unwrap()["result"]["isError"], false);
        assert!(notifs2.is_empty());

        // 2e. Parameter error on proxied tool returns helpful inline Signature hint (without touching guard/deny errors).
        let (param_err, _) = handle_jsonrpc_message_with_session(
            &json!({
                "jsonrpc":"2.0","id":10,"method":"tools/call",
                "params":{"name":"browser_load_pack","arguments":{"action":"call","tool":"browser_fill_form","arguments":{"fields":"bad"}}}
            }),
            &mut mgr,
            &mut session,
        );
        let param_err = param_err.unwrap();
        assert_eq!(param_err["result"]["isError"], true);
        let param_txt = param_err["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            param_txt.contains("Signature: browser_fill_form("),
            "expected inline Signature hint on parameter error, got: {param_txt}"
        );

        // 2f. Core tool via action='call' works without failing dynamic core-mutation checks (e.g. missing url -> param error + Signature).
        let (core_err, core_notifs) = handle_jsonrpc_message_with_session(
            &json!({
                "jsonrpc":"2.0","id":11,"method":"tools/call",
                "params":{"name":"browser_load_pack","arguments":{"action":"call","tool":"browser_navigate","arguments":{}}}
            }),
            &mut mgr,
            &mut session,
        );
        assert!(core_notifs.is_empty());
        let core_err = core_err.unwrap();
        assert_eq!(core_err["result"]["isError"], true);
        let core_txt = core_err["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            core_txt.contains("Missing required parameter 'url'") && core_txt.contains("Signature: browser_navigate("),
            "unexpected core proxy error: {core_txt}"
        );
    }

    #[test]
    fn settle_ms_parsing_clamps_and_rejects_invalid_values() {
        assert_eq!(parse_optional_settle_ms(&json!({})).unwrap(), None);
        assert_eq!(parse_optional_settle_ms(&json!({"settleMs": null})).unwrap(), None);
        assert_eq!(parse_optional_settle_ms(&json!({"settleMs": 0})).unwrap(), Some(0));
        assert_eq!(parse_optional_settle_ms(&json!({"settleMs": 1500})).unwrap(), Some(1500));
        assert_eq!(parse_optional_settle_ms(&json!({"settleMs": 99_999})).unwrap(), Some(5_000));
        for bad in [json!(-1), json!("1500"), json!(1.5), json!(true)] {
            let err = parse_optional_settle_ms(&json!({"settleMs": bad})).unwrap_err();
            assert!(err.contains("settleMs"), "unexpected error: {err}");
        }
    }

    #[test]
    fn reaped_default_tab_id_recovers_only_on_navigate_and_fails_closed_elsewhere() {
        let mut mgr = make_test_browser_manager(ToolsetMode::Full);
        mgr.record_reaped_default_tab_id_for_test("REAPED_DEFAULT_1");

        // Negative control 1: browser_snapshot with reaped tabId MUST still fail closed.
        let snap_resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 901,
                "method": "tools/call",
                "params": { "name": "browser_snapshot", "arguments": { "tabId": "REAPED_DEFAULT_1" } }
            }),
            &mut mgr,
        )
        .expect("snapshot error");
        assert_eq!(snap_resp["result"]["isError"], true);
        let snap_txt = snap_resp["result"]["content"][0]["text"].as_str().unwrap_or("");
        assert!(snap_txt.contains("Unknown tabId 'REAPED_DEFAULT_1'"), "{snap_txt}");

        // Negative control 2: newTab + reaped tabId MUST still fail closed.
        let combo_resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 902,
                "method": "tools/call",
                "params": { "name": "browser_navigate", "arguments": { "url": "https://example.com", "newTab": true, "tabId": "REAPED_DEFAULT_1" } }
            }),
            &mut mgr,
        )
        .expect("combo error");
        assert_eq!(combo_resp["result"]["isError"], true);
        let combo_txt = combo_resp["result"]["content"][0]["text"].as_str().unwrap_or("");
        assert!(combo_txt.contains("cannot be combined"), "{combo_txt}");

        // Negative control 3: unknown non-reaped tabId on browser_navigate MUST still fail closed.
        let unknown_resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 903,
                "method": "tools/call",
                "params": { "name": "browser_navigate", "arguments": { "url": "https://example.com", "tabId": "NEVER_EXISTED" } }
            }),
            &mut mgr,
        )
        .expect("unknown error");
        assert_eq!(unknown_resp["result"]["isError"], true);
        let unknown_txt = unknown_resp["result"]["content"][0]["text"].as_str().unwrap_or("");
        assert!(unknown_txt.contains("Unknown tabId 'NEVER_EXISTED'"), "{unknown_txt}");

        // Positive control: browser_navigate with a recorded reaped default tabId bypasses
        // Unknown tabId and enters navigate validation (blocking file:// proves dispatch ran).
        let nav_resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 904,
                "method": "tools/call",
                "params": { "name": "browser_navigate", "arguments": { "url": "file:///etc/passwd", "tabId": "REAPED_DEFAULT_1" } }
            }),
            &mut mgr,
        )
        .expect("recovered navigate response");
        assert_eq!(nav_resp["result"]["isError"], true);
        let nav_txt = nav_resp["result"]["content"][0]["text"].as_str().unwrap_or("");
        assert!(
            nav_txt.contains("Blocked URL"),
            "expected recovered navigate to reach URL validation instead of Unknown tabId, got: {nav_txt}"
        );
        // One-shot consumption: a second reuse of the consumed reaped ID fails closed.
        let reuse_resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 905,
                "method": "tools/call",
                "params": { "name": "browser_navigate", "arguments": { "url": "https://example.com", "tabId": "REAPED_DEFAULT_1" } }
            }),
            &mut mgr,
        )
        .expect("reuse error");
        assert_eq!(reuse_resp["result"]["isError"], true);
        let reuse_txt = reuse_resp["result"]["content"][0]["text"].as_str().unwrap_or("");
        assert!(reuse_txt.contains("Unknown tabId 'REAPED_DEFAULT_1'"), "{reuse_txt}");

        // Cross-path regression: when isolated_tab_expired=true alongside a reaped default tab,
        // recovering the reaped default tab MUST bypass isolated_tab_expired (reaching engine start)
        // while an unqualified navigate (no tabId) MUST still fail closed with Isolated tab expired.
        mgr.set_isolated_tab_expired_for_test(true);
        mgr.record_reaped_default_tab_id_for_test("REAPED_DEFAULT_WITH_ISO");
        let unqual_resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 906,
                "method": "tools/call",
                "params": { "name": "browser_navigate", "arguments": { "url": "https://example.com" } }
            }),
            &mut mgr,
        )
        .expect("unqualified isolated expired error");
        assert_eq!(unqual_resp["result"]["isError"], true);
        let unqual_txt = unqual_resp["result"]["content"][0]["text"].as_str().unwrap_or("");
        assert!(unqual_txt.contains("Isolated tab expired"), "{unqual_txt}");

        let rec_iso_resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 907,
                "method": "tools/call",
                "params": { "name": "browser_navigate", "arguments": { "url": "https://example.com", "tabId": "REAPED_DEFAULT_WITH_ISO" } }
            }),
            &mut mgr,
        )
        .expect("recovered default tab with isolated expired");
        let rec_iso_txt = rec_iso_resp["result"]["content"][0]["text"].as_str().unwrap_or("");
        assert!(
            !rec_iso_txt.contains("Isolated tab expired") && !rec_iso_txt.contains("Unknown tabId"),
            "recovered default tab should reach engine start instead of failing isolated_tab_expired/Unknown tabId, got: {rec_iso_txt}"
        );
    }
}
