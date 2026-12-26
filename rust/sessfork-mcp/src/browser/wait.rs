use super::BrowserManager;
use super::config::{WAIT_TIMEOUT_PREVIEW_MAX_CHARS, WAIT_TIMEOUT_PREVIEW_TIMEOUT};
use super::state::SavedDownload;
use crate::downloads::{ensure_downloads_incoming_dir, finalize_incoming_download};
use crate::handoff::{sanitize_reason, sanitize_url_for_receipt};
use crate::trace::record_site_wait_success;
use serde_json::{Value, json};
use std::thread;
use std::time::{Duration, Instant};

impl BrowserManager {
    pub(super) fn poll_wait_condition(
        &self,
        sid: &str,
        text: Option<&str>,
        text_gone: Option<&str>,
        any_text: &[String],
        timeout: Duration,
    ) -> Result<String, String> {
        let needle = text.map(str::trim).filter(|s| !s.is_empty());
        let gone = text_gone.map(str::trim).filter(|s| !s.is_empty());
        let branches: Vec<String> = any_text
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let needle_js = serde_json::to_string(&needle).unwrap_or_else(|_| "null".to_string());
        let gone_js = serde_json::to_string(&gone).unwrap_or_else(|_| "null".to_string());
        let branches_js = serde_json::to_string(&branches).unwrap_or_else(|_| "[]".to_string());

        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            let slice_ms = (rem.as_millis() as u64).clamp(1, 15_000);
            let expr = format!(
                r#"(async () => {{
  const needle = {needle_js};
  const gone = {gone_js};
  const branches = {branches_js};
  const hasPos = Boolean(needle || branches.length);
  const isNodeVisible = (node) => {{
    let cur = node;
    while (cur && cur.nodeType === 1) {{
      if (cur.hidden) return false;
      if (cur.getAttribute && cur.getAttribute("aria-hidden") === "true") return false;
      const st = cur.style;
      if (st && (st.display === "none" || st.visibility === "hidden")) return false;
      const cl = cur.classList;
      if (cl && (cl.contains("ant-select-dropdown-hidden") || cl.contains("hidden"))) return false;
      if (cur === document.body) break;
      cur = cur.parentElement;
    }}
    return true;
  }};
  const isComputedVisible = (el) => {{
    if (!isNodeVisible(el)) return false;
    if (typeof getComputedStyle === "function") {{
      try {{
        const cs = getComputedStyle(el);
        if (cs && (cs.display === "none" || cs.visibility === "hidden")) return false;
      }} catch (_) {{}}
    }}
    return true;
  }};
  const collectVisibleDomText = (root) => {{
    if (!root) return "";
    const out = [];
    const stack = [root];
    let visited = 0;
    while (stack.length > 0 && visited < 4000) {{
      const node = stack.pop();
      visited++;
      if (!node) continue;
      if (node.nodeType === 3) {{
        const v = node.nodeValue;
        if (v && v.trim()) out.push(v);
        continue;
      }}
      if (node.nodeType !== 1) continue;
      const tag = String(node.tagName || "").toUpperCase();
      if (tag === "SCRIPT" || tag === "STYLE" || tag === "NOSCRIPT" || tag === "TEMPLATE") continue;
      if (!isComputedVisible(node)) continue;
      const kids = node.childNodes;
      if (kids && kids.length) {{
        for (let i = kids.length - 1; i >= 0; i--) {{
          stack.push(kids[i]);
        }}
      }}
    }}
    return out.join("\n");
  }};
  const matchPositive = (hay) => {{
    if (needle && hay.includes(needle)) return "Found text '" + needle + "'.";
    if (branches.length) {{
      for (let i = 0; i < branches.length; i++) {{
        if (hay.includes(branches[i])) return "Matched text: '" + branches[i] + "'.";
      }}
    }}
    return null;
  }};
  const checkNow = () => {{
    const visibleText = (document.body && document.body.innerText) ? document.body.innerText : "";
    let posReason = hasPos ? matchPositive(visibleText) : null;
    if (!gone && posReason) {{
      return {{ done: true, reason: posReason }};
    }}
    let bodyText = visibleText;
    if (document.body && (gone || (hasPos && !posReason))) {{
      const domVisible = collectVisibleDomText(document.body);
      if (domVisible) {{
        bodyText = bodyText ? (bodyText + "\n" + domVisible) : domVisible;
        if (hasPos && !posReason) posReason = matchPositive(bodyText);
        if (!gone && posReason) {{
          return {{ done: true, reason: posReason }};
        }}
      }}
      const ariaParts = [];
      const ariaNodes = document.body.querySelectorAll('[aria-label]');
      for (let i = 0; i < ariaNodes.length && i < 200; i++) {{
        const el = ariaNodes[i];
        if (!isNodeVisible(el)) continue;
        const al = el.getAttribute("aria-label");
        if (al) ariaParts.push(al);
      }}
      if (ariaParts.length) {{
        bodyText = bodyText + "\n" + ariaParts.join("\n");
        if (hasPos && !posReason) posReason = matchPositive(bodyText);
      }}
    }}
    const goneOk = gone ? (!bodyText.includes(gone)) : true;
    if (gone && hasPos) {{
      if (goneOk && posReason) {{
        return {{ done: true, reason: "Text disappeared: '" + gone + "'; " + posReason }};
      }}
      return {{ done: false }};
    }}
    if (posReason) return {{ done: true, reason: posReason }};
    if (gone && goneOk) return {{ done: true, reason: "Text disappeared: '" + gone + "'." }};
    return {{ done: false }};
  }};

  const immediate = checkNow();
  if (immediate.done) return immediate;
  if (typeof setTimeout !== "function") return {{ done: false, noAsync: true }};

  const budgetMs = {slice_ms};
  return await new Promise((resolve) => {{
    let settled = false;
    let debounceTimer = null;
    let fallbackInterval = null;
    let deadlineTimer = null;
    let observer = null;
    const cleanup = () => {{
      if (observer) {{ try {{ observer.disconnect(); }} catch (_) {{}} observer = null; }}
      if (debounceTimer !== null) {{ clearTimeout(debounceTimer); debounceTimer = null; }}
      if (fallbackInterval !== null) {{ clearInterval(fallbackInterval); fallbackInterval = null; }}
      if (deadlineTimer !== null) {{ clearTimeout(deadlineTimer); deadlineTimer = null; }}
    }};
    const finish = (res) => {{
      if (settled) return;
      settled = true;
      cleanup();
      resolve(res);
    }};
    const runCheck = () => {{
      debounceTimer = null;
      if (settled) return;
      const res = checkNow();
      if (res.done) finish(res);
    }};
    const scheduleCheck = () => {{
      if (settled || debounceTimer !== null) return;
      debounceTimer = setTimeout(runCheck, 16);
    }};
    const root = (typeof document !== "undefined") ? (document.documentElement || document.body) : null;
    if (typeof MutationObserver === "function" && root) {{
      try {{
        observer = new MutationObserver(scheduleCheck);
        observer.observe(root, {{
          childList: true,
          subtree: true,
          characterData: true,
          attributes: true,
          attributeFilter: ["aria-label", "aria-hidden", "class", "style", "hidden", "open", "disabled"]
        }});
      }} catch (_) {{ observer = null; }}
    }}
    if (typeof addEventListener === "function") {{
      try {{ addEventListener("load", scheduleCheck, {{ once: true }}); }} catch (_) {{}}
    }}
    if (typeof setInterval === "function") {{
      fallbackInterval = setInterval(runCheck, observer ? 200 : 25);
    }}
    deadlineTimer = setTimeout(() => finish(checkNow()), budgetMs);
  }});
}})()"#,
                needle_js = needle_js,
                gone_js = gone_js,
                branches_js = branches_js,
                slice_ms = slice_ms
            );

            let cdp = self.cdp()?;
            let prev_mut = cdp.current_mutation_seq(sid);
            let prev_dom = cdp.current_dom_seq(sid);
            let call_timeout = Duration::from_millis(slice_ms.saturating_add(2_000));
            match cdp.call(
                "Runtime.evaluate",
                json!({
                    "expression": expr,
                    "awaitPromise": true,
                    "returnByValue": true,
                }),
                Some(sid),
                call_timeout,
            ) {
                Ok(ev) => {
                    if ev.pointer("/result/value/done").and_then(Value::as_bool) == Some(true) {
                        let msg = ev
                            .pointer("/result/value/reason")
                            .and_then(Value::as_str)
                            .unwrap_or("Condition satisfied.")
                            .to_string();
                        return Ok(msg);
                    }
                    if Instant::now() < deadline {
                        let wait_rem = deadline
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(50));
                        let _ = cdp.wait_for_mutation_advance(sid, prev_mut, wait_rem);
                    }
                }
                Err(_) => {
                    if Instant::now() < deadline {
                        let wait_rem = deadline
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(80));
                        let _ = cdp.wait_for_dom_advance(sid, prev_dom, wait_rem);
                    }
                }
            }
        }

        let mut msg = format!(
            "Timed out waiting for condition (text={:?}, textGone={:?}, anyText={:?})",
            needle, gone, branches
        );
        if let Some(diag) = self.capture_wait_timeout_summary(sid) {
            msg.push_str(&diag);
        }
        Err(msg)
    }

    pub(super) fn capture_wait_timeout_summary(&self, sid: &str) -> Option<String> {
        let cdp = self.cdp().ok()?;
        let expr = format!(
            r#"(() => {{
  const title = String(document.title || '').replace(/\s+/g, ' ').trim().slice(0, 120);
  const text = String((document.body && document.body.innerText) || '').replace(/\s+/g, ' ').trim().slice(0, {});
  return {{ url: String(location.href || ''), title, text }};
}})()"#,
            WAIT_TIMEOUT_PREVIEW_MAX_CHARS
        );
        let ev = cdp
            .call(
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true }),
                Some(sid),
                WAIT_TIMEOUT_PREVIEW_TIMEOUT,
            )
            .ok()?;
        let url_raw = ev
            .pointer("/result/value/url")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let url = sanitize_url_for_receipt(url_raw);
        let title = sanitize_reason(ev.pointer("/result/value/title").and_then(Value::as_str))
            .unwrap_or_default();
        let preview = sanitize_reason(ev.pointer("/result/value/text").and_then(Value::as_str))
            .unwrap_or_default();
        if url.is_empty() && title.is_empty() && preview.is_empty() {
            return None;
        }
        let mut out = String::new();
        if !title.is_empty() || !url.is_empty() {
            out.push_str(&format!(" | Current Page: \"{}\" ({})", title, url));
        }
        if !preview.is_empty() {
            out.push_str(&format!(" | Preview: {}", preview));
        }
        Some(out)
    }

    pub(super) fn append_download_receipt_lines(out: &mut String, downloads: &[SavedDownload]) {
        if downloads.is_empty() {
            return;
        }
        let mut block = String::new();
        for file in downloads {
            block.push_str(&format!(
                "- Download Saved: {} ({} bytes)\n",
                file.path.display(),
                file.bytes
            ));
        }
        if let Some(pos) = out
            .find("\n### Diff\n")
            .or_else(|| out.find("\n### Snapshot\n"))
        {
            out.insert_str(pos, &format!("\n{}", block.trim_end()));
        } else {
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&block);
        }
    }

    pub(super) fn harvest_downloads(
        &self,
        session_id: &str,
        after_seq: u64,
        timeout: Duration,
        wait_for_start: bool,
        started_since: Option<Instant>,
    ) -> Vec<SavedDownload> {
        let mut out = Vec::new();
        let Ok((dl_dir, incoming_dir)) = ensure_downloads_incoming_dir(&self.core.cfg.output_dir) else {
            return out;
        };
        let Ok(cdp) = self.cdp() else {
            return out;
        };
        for ev in cdp.take_downloads(session_id, after_seq, timeout, wait_for_start, started_since) {
            if let Ok((saved_path, bytes)) = finalize_incoming_download(
                &dl_dir,
                &incoming_dir,
                &ev.guid,
                &ev.suggested_filename,
            ) {
                out.push(SavedDownload {
                    path: saved_path,
                    bytes,
                    first_seen: ev.first_seen,
                });
            }
        }
        out
    }

    pub(super) fn wait_for_downloads_impl(
        &self,
        session_id: &str,
        timeout: Duration,
        batch: Option<(u64, Instant)>,
    ) -> Result<Vec<SavedDownload>, String> {
        let (after_seq, started_since) = batch.map_or((0, None), |(seq, start)| (seq, Some(start)));
        let mut files = self.harvest_downloads(session_id, after_seq, timeout, true, started_since);
        if files.is_empty() && batch.is_some() {
            // A previous download is still retrievable, but only after giving the
            // current batch its requested time to produce a new one.
            files = self.harvest_downloads(session_id, 0, Duration::ZERO, true, None);
        }
        if files.is_empty() {
            return Err(format!(
                "Timed out waiting for completed download after {:.1}s",
                timeout.as_secs_f64()
            ));
        }
        Ok(files)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tool_wait_for(
        &mut self,
        text: Option<&str>,
        text_gone: Option<&str>,
        any_text: &[String],
        download: bool,
        seconds: Option<f64>,
        include_snapshot: bool,
        max_chars: usize,
    ) -> Result<String, String> {
        if let Some(sec) = seconds {
            if !sec.is_finite() || sec < 0.0 {
                return Err("Parameter 'time' must be a finite non-negative number".to_string());
            }
        }
        self.ensure_started()?;
        let mut msg = if download {
            let wait_secs = seconds.unwrap_or(15.0).clamp(0.5, 30.0);
            let sid = self.current_session_id()?;
            let files = self.wait_for_downloads_impl(&sid, Duration::from_secs_f64(wait_secs), None)?;
            let mut out = String::from("Waited for completed download:\n");
            for file in files {
                out.push_str(&format!(
                    "- Download Saved: {} ({} bytes)\n",
                    file.path.display(),
                    file.bytes
                ));
            }
            out
        } else {
            let has_cond = text.is_some_and(|s| !s.trim().is_empty())
                || text_gone.is_some_and(|s| !s.trim().is_empty())
                || any_text.iter().any(|s| !s.trim().is_empty());
            if has_cond {
                let sid = self.current_session_id()?;
                let wait_secs = seconds.unwrap_or(15.0).clamp(0.5, 30.0);
                let out = self.poll_wait_condition(
                    &sid,
                    text,
                    text_gone,
                    any_text,
                    Duration::from_secs_f64(wait_secs),
                )?;
                self.mark_current_tab_action_dispatched();
                let (_, ctx_ephemeral, _) = self.current_context_trace_meta();
                if let Some(cur_url) = self
                    .core.tabs
                    .get(self.core.current_tab)
                    .map(|t| t.url.clone())
                    .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
                {
                    record_site_wait_success(
                        self.trace.recorder.sessfork_root(),
                        &cur_url,
                        ctx_ephemeral,
                        None,
                        text,
                        text_gone,
                        any_text,
                    );
                }
                out
            } else if let Some(sec) = seconds {
                let bounded = sec.clamp(0.0, 30.0);
                thread::sleep(Duration::from_secs_f64(bounded));
                format!("Waited {:.2}s.", bounded)
            } else {
                return Err(
                    "browser_wait_for requires 'text', 'textGone', 'anyText', 'download', or 'time'"
                        .to_string(),
                );
            }
        };
        if include_snapshot {
            let snap = self.tool_snapshot(max_chars, None, Some(false), None, None)?;
            if !msg.ends_with('\n') {
                msg.push_str("\n\n");
            } else {
                msg.push('\n');
            }
            msg.push_str(&snap);
        }
        Ok(msg)
    }
}
