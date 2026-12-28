use super::BrowserManager;
use super::config::{DEFAULT_CDP_TIMEOUT, NAV_START_PROBE_WINDOW, NO_OP_IDLE_RECHECK_DELAY, NO_OP_NETWORK_RECHECK_DELAY, NO_OP_RECHECK_DELAY};
use super::navigate::url_looks_like_auth_wall;
use super::params::BatchStep;
use super::state::ActionEvidence;
use crate::ax::{SnapshotOptions, compute_snapshot_diff, format_snapshot_diff};
use crate::cdp::{CdpPipeClient, NavProbeOutcome};
use crate::guard::{ActionBlock, format_guard_receipt};
use crate::storage::normalize_origin;
use crate::trace::record_site_layout_blind_hit;
use serde_json::{Value, json};
use std::thread;
use std::time::{Duration, Instant};

impl BrowserManager {
    pub(super) fn dom_write_signature_js() -> &'static str {
        r#"(() => {
  let win = globalThis;
  try { if (win.top && win.top.document) win = win.top; } catch (_) {}
  const doc = win.document || ((typeof document !== 'undefined') ? document : null);
  if (!doc) return '';
  const docs = [doc];
  try {
    const frames = doc.querySelectorAll ? doc.querySelectorAll('iframe, frame') : [];
    for (let f = 0; f < frames.length && docs.length < 6; f++) {
      try { if (frames[f].contentDocument) docs.push(frames[f].contentDocument); } catch (_) {}
    }
  } catch (_) {}
  const parts = [
    (win.location) ? String(win.location.href || '') : '',
    String(doc.title || ''),
  ];
  let budget = 2500;
  for (let d = 0; d < docs.length && budget > 0; d++) {
    const root = docs[d].body || docs[d].documentElement;
    if (!root || !root.querySelectorAll) continue;
    const walk = root.querySelectorAll('*');
    parts.push(String(walk.length));
    for (let i = 0; i < walk.length && budget > 0; i++, budget--) {
      const el = walk[i];
      const tag = String(el.tagName || '');
      if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT') continue;
      const st = el.style;
      const disp = st ? (st.display + '/' + st.visibility) : '';
      const val = ('value' in el && (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT')) ? String(el.value || '') : '';
      const chk = ('checked' in el && tag === 'INPUT') ? (el.checked ? '1' : '0') : '';
      const opn = ('open' in el) ? (el.open ? '1' : '0') : '';
      const attrs = (el.hidden ? 'H' : '') + (el.disabled ? 'D' : '')
        + (el.getAttribute ? [
            el.getAttribute('role') || '',
            el.getAttribute('aria-hidden') || '',
            el.getAttribute('aria-expanded') || '',
            el.getAttribute('aria-checked') || '',
            el.getAttribute('aria-selected') || '',
            el.getAttribute('aria-invalid') || '',
            el.getAttribute('aria-busy') || '',
            el.getAttribute('aria-disabled') || '',
          ].join(',') : '');
      let directTxt = '';
      for (let c = el.firstChild; c; c = c.nextSibling) {
        if (c.nodeType === 3 && c.nodeValue) directTxt += c.nodeValue;
      }
      parts.push(tag + ':' + disp + ':' + opn + ':' + attrs + ':' + chk + ':' + val + ':' + directTxt.trim());
    }
  }
  return parts.join('\n');
})()"#
    }

    pub(super) fn capture_dom_write_sig(&self, sid: &str) -> Option<String> {
        let c = self.cdp().ok()?;
        let res = c
            .call(
                "Runtime.evaluate",
                json!({
                    "expression": Self::dom_write_signature_js(),
                    "returnByValue": true,
                }),
                Some(sid),
                DEFAULT_CDP_TIMEOUT,
            )
            .ok()?;
        res.pointer("/result/value")
            .and_then(Value::as_str)
            .map(ToString::to_string)
    }

    // One bit per batch step (MAX_BATCH_STEPS = 12). A wait already satisfied
    // before dispatch or by the immediate UI update is not evidence of a response.
    pub(super) fn pending_text_wait_js(steps: &[BatchStep], start: usize) -> Option<String> {
        let mut checks = Vec::new();
        for (idx, step) in steps.iter().enumerate().skip(start) {
            let BatchStep::WaitFor { text, text_gone, any_text, download, .. } = step else {
                break;
            };
            let text = text.as_deref().map(str::trim).filter(|s| !s.is_empty());
            let text_gone = text_gone.as_deref().map(str::trim).filter(|s| !s.is_empty());
            if !download && (text.is_some() || text_gone.is_some() || !any_text.is_empty()) {
                checks.push((idx, text, text_gone, any_text));
            }
        }
        if checks.is_empty() {
            return None;
        }
        let checks = serde_json::to_string(&checks).ok()?;
        let expr = format!(
            r#"(() => {{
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
  const collectVisibleDomText = (root, stopOnMatch) => {{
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
        if (v && v.trim()) {{
          out.push(v);
          if (stopOnMatch && stopOnMatch(v)) break;
        }}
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
  const visibleText = (document.body && document.body.innerText) || "";
  const checks = {checks};
  let fullText = null, rawText = null, labels = "";
  let pending = 0;
  for (const [idx, needle, gone, branches] of checks) {{
    const match = hay => (!needle && !branches.length) || (needle && hay.includes(needle))
        || branches.some(b => hay.includes(b));
    if (!gone && match(visibleText)) continue;
    if (gone && visibleText.includes(gone)) {{ pending |= (1 << idx); continue; }}
    if (rawText === null) {{
      const nodes = document.body ? document.body.querySelectorAll('[aria-label]') : [];
      for (let i = 0; i < nodes.length && i < 200; i++) {{
        if (isNodeVisible(nodes[i])) labels += "\n" + nodes[i].getAttribute("aria-label");
      }}
      rawText = visibleText + "\n" + ((document.body && document.body.textContent) || "") + labels;
    }}
    // A single-line match must occur in one text node, innerText or an ARIA label.
    // Raw DOM can rule out a match, but hidden text must never prove one.
    if (fullText === null && !(needle || "").includes("\n") && !branches.some(b => b.includes("\n"))
        && !match(rawText)) {{
      pending |= (1 << idx);
      continue;
    }}
    if (fullText === null) {{
      // Only the final positive wait can finish on one visible node. Earlier
      // waits and absence checks must leave the complete text available.
      const stop = !gone && idx === checks[checks.length - 1][0] ? match : null;
      fullText = visibleText + "\n" + collectVisibleDomText(document.body, stop) + labels;
    }}
    if (!match(fullText) || (gone && fullText.includes(gone))) pending |= (1 << idx);
  }}
  return pending;
}})()"#
        );
        Some(format!("(() => {{ try {{ return window === window.top ? {expr} : 0; }} catch (_) {{ return 0; }} }})()"))
    }

    pub(super) fn format_page_response(
        &mut self,
        include_snapshot: bool,
        max_chars: usize,
        settle_spa: bool,
        opts: SnapshotOptions,
        diff_mode: bool,
        reset_refs: bool,
    ) -> Result<String, String> {
        if !include_snapshot {
            let (url, title, _) = self.sync_current_page_meta()?;
            return Ok(Self::format_page_header(&url, &title, None));
        }

        let prev = if reset_refs {
            None
        } else {
            self.core.tabs
                .get_mut(self.core.current_tab)
                .and_then(|t| t.ax.last_snapshot.take())
        };

        let (url, title, mut snap) =
            self.capture_settled_snapshot(max_chars, opts, settle_spa, reset_refs, None)?;
        let mut out = Self::format_page_header(&url, &title, Some(&snap));

        let can_diff = diff_mode
            && prev.as_ref().is_some_and(|p| {
                p.url == url
                    && p.opts == opts
                    && p.active_modal == snap.active_modal
                    && !p.truncated
                    && !snap.truncated
            });

        if can_diff {
            if let Some(ref p) = prev {
                let diff = compute_snapshot_diff(&p.entries, &snap.entries);
                self.publish_visible_refs(&mut snap, Some(&diff), max_chars);
                if diff.is_empty() && p.title == title {
                    out.push_str("\n### Diff\n(no changes since previous snapshot)\n");
                } else if diff.is_empty() {
                    out.push_str(&format!("\n### Diff\nTitle changed: \"{}\"\n", title));
                } else {
                    out.push_str("\n### Diff\n```diff\n");
                    out.push_str(&format_snapshot_diff(&diff, max_chars));
                    out.push_str("```\n");
                }
            }
        } else {
            self.publish_visible_refs(&mut snap, None, max_chars);
            out.push_str("\n### Snapshot\n```yaml\n");
            out.push_str(&snap.yaml);
            out.push_str("```\n");
            Self::append_compact_static_text_note(&mut out, opts, snap.omitted_static_text_count);
        }

        self.record_last_snapshot(
            url,
            title,
            snap.entries,
            snap.active_modal,
            opts,
            snap.truncated,
        );
        Ok(out)
    }

    pub(super) fn wait_after_interaction(
        &mut self,
        sid: &str,
        before_url: &str,
        prev_seqs: (u64, u64),
        wait_load_ms: u64,
    ) -> (bool, bool) {
        let (prev_load_seq, prev_nav_seq) = prev_seqs;
        let probe_dur = Duration::from_millis(wait_load_ms).min(NAV_START_PROBE_WINDOW);
        let mut nav_started = false;
        let mut loaded = if !probe_dur.is_zero() {
            match self
                .cdp()
                .map(|c| c.wait_for_nav_or_load(sid, prev_load_seq, prev_nav_seq, probe_dur))
            {
                Ok(NavProbeOutcome::Loaded) => true,
                Ok(NavProbeOutcome::NavStarted) => {
                    nav_started = true;
                    false
                }
                Ok(NavProbeOutcome::Idle) | Err(_) => false,
            }
        } else {
            false
        };
        if nav_started && !loaded {
            if let Ok(cdp) = self.cdp() {
                if cdp.wait_for_load_advance(sid, prev_load_seq, Duration::from_secs(8)) {
                    loaded = true;
                }
            }
            self.clear_current_tab_fresh_meta();
        }
        let mut should_settle = loaded || nav_started;
        if let Ok((after_url, _, ready_state)) = self.sync_current_page_meta() {
            if after_url != before_url || ready_state != "complete" {
                should_settle = true;
                if !loaded && ready_state != "complete" {
                    if let Ok(cdp) = self.cdp() {
                        if cdp.wait_for_load_advance(sid, prev_load_seq, Duration::from_secs(8)) {
                            loaded = true;
                        }
                    }
                    self.clear_current_tab_fresh_meta();
                    let _ = self.sync_current_page_meta();
                }
            }
        }
        (should_settle, loaded)
    }

    /// Event-driven bounded post-action settle for async SPA writes and DOM updates.
    pub(super) fn settle_after_action(
        &mut self,
        sid: &str,
        prev_net_seq: u64,
        budget: Duration,
    ) {
        if budget.is_zero() {
            return;
        }
        let deadline = Instant::now() + budget;
        let Ok(cdp) = self.cdp() else {
            return;
        };
        let prev_mut_seq = cdp.current_mutation_seq(sid);
        let has_writes = !Self::collect_triggered_writes(cdp, sid, prev_net_seq).is_empty();
        if has_writes {
            let rem = deadline.saturating_duration_since(Instant::now());
            if !rem.is_zero() {
                cdp.wait_for_writes_since(sid, prev_net_seq, rem);
            }
            let post_mut_seq = cdp.current_mutation_seq(sid);
            let dom_grace = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(250));
            if !dom_grace.is_zero() {
                let _ = cdp.wait_for_mutation_advance(sid, post_mut_seq, dom_grace);
            }
        } else {
            let kickoff = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(300));
            if !kickoff.is_zero() {
                let _ = cdp.wait_for_mutation_advance(sid, prev_mut_seq, kickoff);
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if !rem.is_zero()
                && !Self::collect_triggered_writes(cdp, sid, prev_net_seq).is_empty()
            {
                cdp.wait_for_writes_since(sid, prev_net_seq, rem);
                let post_mut_seq = cdp.current_mutation_seq(sid);
                let dom_grace = deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(250));
                if !dom_grace.is_zero() {
                    let _ = cdp.wait_for_mutation_advance(sid, post_mut_seq, dom_grace);
                }
            }
        }
        self.clear_current_tab_fresh_meta();
    }

    pub(super) fn track_no_op_streak(&mut self, action_label: &str, is_no_op: bool) -> u32 {
        let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) else {
            return 0;
        };
        if !is_no_op {
            tab.consecutive_no_op = None;
            return 0;
        }
        match tab.consecutive_no_op.as_mut() {
            Some((prev_label, count)) if prev_label == action_label => {
                *count = count.saturating_add(1);
                *count
            }
            _ => {
                tab.consecutive_no_op = Some((action_label.to_string(), 1));
                1
            }
        }
    }

    pub fn trusted_click_supported(&self) -> bool {
        self.core.cfg.enable_layout || self.core.cfg.cdp_url.is_some() || self.default_profile_uses_launcher()
    }

    pub(super) fn parse_virtual_list_blind_probe(val: &Value) -> Option<String> {
        let blind = val.get("blind").and_then(Value::as_bool).unwrap_or(false);
        if !blind {
            return None;
        }
        let reason = val
            .get("reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("virtualized list container rendered 0 items");
        Some(reason.to_string())
    }

    pub(super) fn format_zero_layout_virtual_list_hint(reason: &str, promoted_needs_layout: bool) -> String {
        let route_note = if promoted_needs_layout {
            " (route marked needsLayout=true)"
        } else {
            ""
        };
        format!(
            "- Layout Hint: WARN: zero-layout mode may omit virtualized list items ({}); re-verify with sessfork-browser or restart sessfork-mcp with --layout before assuming items are absent{}\n",
            reason, route_note
        )
    }

    pub(super) fn insert_header_lines(out: &mut String, header_lines: &str) {
        if header_lines.is_empty() {
            return;
        }
        if let Some(pos) = out.find("\n\n") {
            out.insert_str(pos + 1, header_lines);
        } else {
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(header_lines);
        }
    }

    pub(super) fn detect_zero_layout_virtual_list_hint(&mut self, record_memory: bool) -> Option<String> {
        // Zero overhead when real layout rendering is already enabled (--layout / --cdp-url / launcher).
        if self.trusted_click_supported() {
            return None;
        }
        let (sid, url) = {
            let tab = self.core.tabs.get(self.core.current_tab)?;
            (tab.session_id.clone(), tab.url.clone())
        };
        if !(url.starts_with("http://") || url.starts_with("https://"))
            || url_looks_like_auth_wall(&url)
        {
            return None;
        }
        const VIRTUAL_LIST_BLIND_PROBE_JS: &str = r#"(() => {
  try {
    if (document.querySelector(
      '[role="dialog"][aria-modal="true"], article, [role="article"], ' +
      '[data-testid="tweet"], [data-testid="cellInnerDiv"], ' +
      '[data-testid="emptyState"], [data-testid="loginButton"]'
    )) {
      return { blind: false, reason: '' };
    }
    // Read the whole page only for a potential warning. Always inspect the live DOM.
    function checkPageText(reason) {
      const bodyText = ((document.body && document.body.innerText) || '').trim();
      if (
        bodyText.length < 40 ||
        /(no posts yet|nothing to see here|hasn't posted|还没有发帖|还没有帖子|暂无内容|暂时没有)/i.test(bodyText)
      ) {
        return { blind: false, reason: '' };
      }
      return { blind: true, reason };
    }
    const primaryCol = document.querySelector('[data-testid="primaryColumn"]');
    if (primaryCol) {
      const timeline = primaryCol.querySelector(
        'section[role="region"], [aria-label*="timeline" i], [aria-label*="时间线"], [aria-label*="時間軸"]'
      );
      if (timeline) {
        const tlText = (timeline.innerText || '').trim();
        if (tlText.length < 160) {
          return checkPageText('timeline/virtual-list skeleton rendered 0 items');
        }
      }
    }
    const virtNodes = document.querySelectorAll(
      '.ReactVirtualized__Grid, .ReactVirtualized__List, [data-virtualized], [data-testid*="virtual" i], .vue-recycle-scroller, cdk-virtual-scroll-viewport, [role="feed"]'
    );
    for (const el of virtNodes) {
      const role = (el.getAttribute('role') || '').toLowerCase();
      const isGenericFeed = role === 'feed' && !el.matches(
        '.ReactVirtualized__Grid, .ReactVirtualized__List, [data-virtualized], [data-testid*="virtual" i], .vue-recycle-scroller, cdk-virtual-scroll-viewport'
      );
      if (isGenericFeed) {
        const styleAttr = (el.getAttribute('style') || '').toLowerCase();
        const firstStyle = (el.firstElementChild && el.firstElementChild.getAttribute('style') || '').toLowerCase();
        const hasVirtStyle = /min-height|height:|position:\s*relative|transform:/i.test(styleAttr + ' ' + firstStyle);
        if (!hasVirtStyle) continue;
      }
      const hasItems = !!el.querySelector('article, [role="article"], [role="listitem"], [role="row"], li, [data-index]');
      if (!hasItems && (el.innerText || '').trim().length < 80) {
        return checkPageText('virtualized list container rendered 0 items');
      }
    }
    return { blind: false, reason: '' };
  } catch (_) {
    return { blind: false, reason: '' };
  }
})()"#;
        let eval_res = self
            .cdp()
            .ok()?
            .call(
                "Runtime.evaluate",
                json!({
                    "expression": VIRTUAL_LIST_BLIND_PROBE_JS,
                    "returnByValue": true,
                }),
                Some(&sid),
                Duration::from_secs(2),
            )
            .ok()?;
        let val = eval_res.pointer("/result/value")?;
        let reason = Self::parse_virtual_list_blind_probe(val)?;

        let mut promoted = false;
        let (_ctx_name, ctx_ephemeral, _ctx_prof) = self.current_context_trace_meta();
        if record_memory && !ctx_ephemeral {
            let nav_seq = self.cdp().ok().map_or(0, |c| c.current_nav_start_seq(&sid));
            let already_recorded = self
                .core.tabs
                .get(self.core.current_tab)
                .and_then(|t| t.last_layout_blind_recorded_nav.as_ref())
                .is_some_and(|(s, u)| *s == nav_seq && *u == url);
            if !already_recorded {
                promoted = record_site_layout_blind_hit(
                    self.trace.recorder.sessfork_root(),
                    &url,
                    ctx_ephemeral,
                );
                if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
                    tab.last_layout_blind_recorded_nav = Some((nav_seq, url));
                }
            }
        }
        Some(Self::format_zero_layout_virtual_list_hint(&reason, promoted))
    }

    #[cfg(test)]
    pub(super) fn format_loop_guard_suffix(streak: u32) -> String {
        Self::format_loop_guard_suffix_for_mode(streak, true)
    }

    pub(super) fn format_loop_guard_suffix_for_mode(streak: u32, trusted_supported: bool) -> String {
        if streak >= 2 {
            if trusted_supported {
                format!(
                    "\nLOOP_GUARD: Same action repeated {}x with 0 page changes. Stop repeating this call — retry once with trusted=true, wait with browser_wait_for, inspect a different ref/snapshot, or stop and report current state.",
                    streak
                )
            } else {
                format!(
                    "\nLOOP_GUARD: Same action repeated {}x with 0 page changes. Stop repeating this call — wait with browser_wait_for, check browser_network, inspect a different ref/snapshot, or use a layout-enabled profile (--layout) / browser_handoff if real pointer geometry is required.",
                    streak
                )
            }
        } else {
            String::new()
        }
    }

    /// Only write requests (POST/PUT/PATCH/DELETE) issued after the action count as
    /// network-side progress. Background GET polling must never mask a real NO_OP,
    /// otherwise LOOP_GUARD stops firing on pages that poll continuously.
    pub(super) fn collect_triggered_writes(
        cdp: &CdpPipeClient,
        sid: &str,
        prev_net_seq: u64,
    ) -> Vec<crate::network::NetworkEntry> {
        cdp.network_entries_since(sid, prev_net_seq)
            .into_iter()
            .filter(|e| e.involves_write())
            .collect()
    }

    pub(super) fn entry_still_inflight(e: &crate::network::NetworkEntry) -> bool {
        !e.failed && !e.finished
    }

    pub(super) fn action_allows_learning(response: &str) -> bool {
        crate::trace::receipt_line(response)
            .is_some_and(|line| line == "OK" || line.starts_with("OK |"))
    }

    pub(super) fn write_status(writes: &[&crate::network::NetworkEntry], ui_changed: bool) -> &'static str {
        // A lost reply or failed confirmation page cannot tell us whether
        // the original write took effect. Only direct HTTP errors count.
        let mut failures = 0;
        for e in writes {
            let http_error = e.status.is_some_and(|s| s >= 400);
            if e.failed || http_error {
                if !http_error || e.redirected_write.is_some() {
                    return "WRITE_UNCONFIRMED";
                }
                failures += 1;
            }
        }
        if failures > 0 && failures < writes.len() {
            "WRITE_UNCONFIRMED"
        } else if failures > 0 {
            "WRITE_FAILED"
        } else if writes.iter().any(|e| Self::entry_still_inflight(e)) {
            "PENDING_NETWORK"
        } else if ui_changed && writes.iter().all(|e| {
            e.redirected_write.is_none() && matches!(e.status, Some(200..=299))
        }) {
            "UI_CHANGED"
        } else {
            // A transport-level 2xx (possibly after a redirect) is no business receipt.
            "WRITE_UNCONFIRMED"
        }
    }

    pub(super) fn format_compact_api_list(entries: &[&crate::network::NetworkEntry], limit: usize) -> String {
        let shown: Vec<String> = entries
            .iter()
            .take(limit)
            .map(|e| e.format_compact_trigger_summary())
            .collect();
        let extra = entries.len().saturating_sub(limit);
        if extra > 0 {
            format!("{}; +{} more", shown.join("; "), extra)
        } else {
            shown.join("; ")
        }
    }

    fn should_downgrade_background_write_failure(
        status: &str,
        effective_ui_changed: bool,
        triggered_writes: &[&crate::network::NetworkEntry],
        evidence: &ActionEvidence,
    ) -> bool {
        // A failed background fetch alongside UI progress need not belong to
        // this action. When the action produced 0 UI progress (or was explicitly
        // waited through), keep direct HTTP errors as WRITE_FAILED.
        status == "WRITE_FAILED"
            && effective_ui_changed
            && triggered_writes.iter().any(|e| {
                e.resource_type != "Document"
                    && (e.failed || e.status.is_some_and(|s| s >= 400))
                    && (evidence.dispatch_seq.is_some_and(|seq| e.seq > seq)
                        || evidence.waited_through.is_none_or(|seq| e.seq > seq))
            })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn format_action_response(
        &mut self,
        action_label: &str,
        before_url: &str,
        blocked: Option<&ActionBlock>,
        max_chars: usize,
        should_settle: bool,
        page_reloaded: bool,
        opts: SnapshotOptions,
        diff_mode: bool,
        include_snapshot: bool,
        prev_net_seq: Option<u64>,
        evidence: ActionEvidence,
    ) -> Result<String, String> {
        let prev = self
            .core.tabs
            .get_mut(self.core.current_tab)
            .and_then(|t| t.ax.last_snapshot.take());

        // Fast path for explicitly blocked DOM-state actions (disabled / readonly) in diff mode when we
        // already hold a baseline snapshot: skip redundant AXTree fetch AND preserve `prev` so
        // any concurrent background DOM change is never swallowed.
        let trusted_supported = self.trusted_click_supported();
        if !include_snapshot {
            let prev_url = prev
                .as_ref()
                .map(|p| p.url.clone())
                .unwrap_or_else(|| before_url.to_string());
            let prev_title = prev.as_ref().map(|p| p.title.clone());
            if let Some(ActionBlock::DomState(reason)) = blocked {
                if prev_net_seq.is_none() {
                    let streak = self.track_no_op_streak(action_label, true);
                    let loop_hint =
                        Self::format_loop_guard_suffix_for_mode(streak, trusted_supported);
                    let (url, title) = match prev {
                        Some(p) => {
                            let u = p.url.clone();
                            let t = p.title.clone();
                            if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
                                tab.ax.last_snapshot = Some(p);
                            }
                            (u, t)
                        }
                        None => self
                            .sync_current_page_meta()
                            .map(|(u, t, _)| (u, t))
                            .unwrap_or_else(|_| (before_url.to_string(), String::new())),
                    };
                    return Ok(format!(
                        "### Page\n- Page URL: {}\n- Page Title: {}\n\n### Receipt\nWARNING: NO_OP | {} target is {} (0 page changes). Resolve prerequisite validation or enable the control first.{}\n",
                        url, title, action_label, reason, loop_hint
                    ));
                }
            }

            self.mark_current_tab_action_dispatched();
            // Stale baseline was already removed via `.take()` above so the next
            // snapshot=true call builds a clean baseline instead of diffing across
            // skipped actions.
            let sid_opt = self.current_session_id().ok();
            if blocked.is_none() && !should_settle {
                if let (Some(seq), Some(sid)) = (prev_net_seq, sid_opt.as_deref()) {
                    if let Ok(c) = self.cdp() {
                        let writes = Self::collect_triggered_writes(c, sid, seq);
                        if writes.iter().any(Self::entry_still_inflight) {
                            c.wait_for_writes_since(sid, seq, NO_OP_NETWORK_RECHECK_DELAY);
                        }
                    }
                }
            }
            let (url, title, _) = self.sync_current_page_meta()?;
            let url_changed = url != prev_url;
            if url_changed && normalize_origin(&url) != normalize_origin(&prev_url) {
                self.reconcile_tab_landed_origin(self.core.current_tab);
            }
            let title_changed = prev_title.as_deref().is_some_and(|t| t != title);
            let new_popups = if blocked.is_none() {
                self.collect_new_popups_for_current_tab()
            } else {
                Vec::new()
            };
            let triggered_write_entries: Vec<crate::network::NetworkEntry> =
                match (prev_net_seq, sid_opt.as_deref()) {
                    (Some(seq), Some(sid)) => self
                        .cdp()
                        .ok()
                        .map(|c| Self::collect_triggered_writes(c, sid, seq))
                        .unwrap_or_default(),
                    _ => Vec::new(),
                };
            let triggered_writes: Vec<&crate::network::NetworkEntry> =
                triggered_write_entries.iter().collect();

            if url_changed || page_reloaded {
                if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
                    tab.clear_snapshot_state();
                    tab.staged_uploads.clear();
                    tab.consecutive_no_op = None;
                }
            }
            self.track_no_op_streak(action_label, false);

            let receipt = if let Some(block) = blocked.filter(|_| triggered_writes.is_empty()) {
                match block {
                    ActionBlock::DomState(reason) => format!(
                        "INCOMPLETE | {action_label} | Later step blocked: target is {reason}. Check earlier steps before retrying."
                    ),
                    ActionBlock::Guarded(intercept) => {
                        format_guard_receipt(action_label, intercept, self.core.cfg.handoff_enabled)
                    }
                }
            } else if evidence.download_saved
                && triggered_writes.is_empty()
                && !url_changed
                && !page_reloaded
                && new_popups.is_empty()
                && blocked.is_none()
            {
                format!("DOWNLOAD_SAVED | {action_label} | File saved without a page change.")
            } else {
                let mut parts: Vec<String> = Vec::with_capacity(4);
                if url_changed {
                    parts.push(format!("URL changed: {} -> {}", prev_url, url));
                } else if page_reloaded {
                    parts.push("Page reloaded".to_string());
                }
                if title_changed && !url_changed {
                    parts.push(format!("Title changed: \"{}\"", title));
                }
                if !new_popups.is_empty() {
                    parts.push(format!(
                        "Opened {} popup tab(s) from tab {}",
                        new_popups.len(),
                        self.core.current_tab
                    ));
                }
                if !triggered_writes.is_empty() {
                    let ui_changed = !parts.is_empty();
                    let mut status = Self::write_status(
                        &triggered_writes,
                        blocked.is_none() && ui_changed,
                    );
                    if Self::should_downgrade_background_write_failure(
                        status,
                        ui_changed,
                        &triggered_writes,
                        &evidence,
                    ) {
                        status = "WRITE_UNCONFIRMED";
                        parts.push("HTTP error observed; link to this action uncertain".to_string());
                    }
                    parts.push(Self::format_compact_api_list(&triggered_writes, 2));
                    if let Some(block) = blocked {
                        parts.push(match block {
                            ActionBlock::DomState(reason) => {
                                format!("Later step blocked: target is {reason}")
                            }
                            ActionBlock::Guarded(intercept) => format_guard_receipt(
                                action_label,
                                intercept,
                                self.core.cfg.handoff_enabled,
                            ),
                        });
                    }
                    format!(
                        "{status} | {action_label} | {}. Do not repeat. Verify the result via browser_network or browser_wait_for.",
                        parts.join(" | ")
                    )
                } else if evidence.file_selected {
                    format!("UI_CHANGED | {action_label} | File selected locally; server receipt not verified.")
                } else if parts.is_empty() {
                    // Zero observable navigation/title/popup/write changes without an AXTree diff:
                    // emit DISPATCHED (not OK) so unverified actions never pollute auto-playbooks,
                    // savePlaybook, playbook degradation stats, or trustedClickOk memory.
                    format!("DISPATCHED | {} | snapshot omitted", action_label)
                } else {
                    format!("OK | {} | snapshot omitted", parts.join(" | "))
                }
            };

            let mut out = Self::format_page_header(&url, &title, None);
            out.push_str("\n### Receipt\n");
            out.push_str(&receipt);
            out.push('\n');
            if let Some(status_line) = Self::format_tab_status_line(
                self.core.tabs.len(),
                self.core.current_tab,
                &new_popups,
            ) {
                out.push_str(&status_line);
            }
            return Ok(out);
        }

        if let Some(ActionBlock::DomState(reason)) = blocked {
            // A later blocked step does not cancel earlier dispatched batch steps.
            if diff_mode && prev_net_seq.is_none() {
                if let Some(p) = prev {
                    let streak = self.track_no_op_streak(action_label, true);
                    let loop_hint =
                        Self::format_loop_guard_suffix_for_mode(streak, trusted_supported);
                    let out = format!(
                        "### Page\n- Page URL: {}\n- Page Title: {}\n\n### Receipt\nWARNING: NO_OP | {} target is {} (0 page changes). Resolve prerequisite validation or enable the control first.{}\n",
                        p.url, p.title, action_label, reason, loop_hint
                    );
                    if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
                        tab.ax.last_snapshot = Some(p);
                    }
                    return Ok(out);
                }
            }
        }

        self.mark_current_tab_action_dispatched();
        let sid_opt = self.current_session_id().ok();
        let prev_mut_seq = sid_opt
            .as_deref()
            .and_then(|s| self.cdp().ok().map(|c| c.current_mutation_seq(s)))
            .unwrap_or(0);

        let (mut url, mut title, mut snap) = self.capture_settled_snapshot(
            max_chars,
            opts,
            should_settle,
            page_reloaded,
            Some(before_url),
        )?;

        let mut prev_url = prev.as_ref().map(|p| p.url.as_str()).unwrap_or(before_url);
        let mut url_changed = url != prev_url;
        if url_changed && normalize_origin(&url) != normalize_origin(prev_url) {
            self.reconcile_tab_landed_origin(self.core.current_tab);
        }
        let mut title_changed = prev.as_ref().is_some_and(|p| p.title != title);
        let mut modal_changed = prev
            .as_ref()
            .is_some_and(|p| p.active_modal != snap.active_modal);

        let mut comparable = !page_reloaded
            && !url_changed
            && !modal_changed
            && !snap.truncated
            && prev
                .as_ref()
                .is_some_and(|p| p.opts == opts && !p.truncated);
        let mut diff = if comparable {
            prev.as_ref()
                .map(|p| compute_snapshot_diff(&p.entries, &snap.entries))
        } else {
            None
        };

        let mut new_popups = if blocked.is_none() {
            self.collect_new_popups_for_current_tab()
        } else {
            Vec::new()
        };

        let mut is_no_op = (blocked.is_some() && prev_net_seq.is_none())
            || (new_popups.is_empty()
                && comparable
                && !title_changed
                && diff.as_ref().is_some_and(crate::ax::SnapshotDiff::is_empty));

        // Catch short async SPA DOM/network updates with ONE event-driven bounded re-check
        // only when the immediate post-action snapshot looks like a NO_OP.
        if is_no_op && blocked.is_none() && !should_settle {
            let mut should_recheck_snapshot = true;
            if let Some(ref sid) = sid_opt {
                let mut had_write_activity = false;
                if let Ok(c) = self.cdp() {
                    let new_writes = prev_net_seq
                        .map(|seq| Self::collect_triggered_writes(c, sid, seq))
                        .unwrap_or_default();
                    had_write_activity = !new_writes.is_empty();
                    if had_write_activity {
                        if let Some(seq) = prev_net_seq {
                            if new_writes.iter().any(Self::entry_still_inflight) {
                                c.wait_for_writes_since(sid, seq, NO_OP_NETWORK_RECHECK_DELAY);
                            }
                        }
                        // The request itself is already observable. Use the same short
                        // DOM grace as an idle page instead of a second full network wait.
                        let _ = c.wait_for_mutation_advance(sid, prev_mut_seq, NO_OP_IDLE_RECHECK_DELAY);
                    } else {
                        // Unchanged pre-existing behavior for actions without new writes.
                        let recheck_budget = if c.has_inflight_network(sid) {
                            NO_OP_RECHECK_DELAY
                        } else {
                            NO_OP_IDLE_RECHECK_DELAY
                        };
                        let mut_advanced =
                            c.wait_for_mutation_advance(sid, prev_mut_seq, recheck_budget);
                        if !mut_advanced
                            && c.ax_events_supported(sid)
                            && self
                                .core.tabs
                                .get(self.core.current_tab)
                                .filter(|t| !t.ax.has_child_frames)
                                .and_then(|t| t.ax.ax_cache.as_ref())
                                .is_some_and(|cache| c.is_ax_cache_up_to_date(sid, cache.ax_seq))
                        {
                            should_recheck_snapshot = false;
                        }
                    }
                }
                if had_write_activity {
                    should_recheck_snapshot = true;
                }
            } else {
                thread::sleep(NO_OP_IDLE_RECHECK_DELAY);
            }
            let late_popups = self.collect_new_popups_for_current_tab();
            if !late_popups.is_empty() {
                new_popups.extend(late_popups);
                is_no_op = false;
                should_recheck_snapshot = false;
            }
            if should_recheck_snapshot {
                self.clear_current_tab_fresh_meta();
                let (u2, t2, s2) =
                    self.capture_settled_snapshot(max_chars, opts, false, false, Some(before_url))?;
                let (u2, t2, s2) = if u2 != before_url && s2.looks_like_loading_shell {
                    self.capture_settled_snapshot(max_chars, opts, true, false, None)?
                } else {
                    (u2, t2, s2)
                };
                url = u2;
                title = t2;
                snap = s2;
                prev_url = prev.as_ref().map(|p| p.url.as_str()).unwrap_or(before_url);
                url_changed = url != prev_url;
                title_changed = prev.as_ref().is_some_and(|p| p.title != title);
                modal_changed = prev
                    .as_ref()
                    .is_some_and(|p| p.active_modal != snap.active_modal);
                comparable = !page_reloaded
                    && !url_changed
                    && !modal_changed
                    && !snap.truncated
                    && prev
                        .as_ref()
                        .is_some_and(|p| p.opts == opts && !p.truncated);
                diff = if comparable {
                    prev.as_ref()
                        .map(|p| compute_snapshot_diff(&p.entries, &snap.entries))
                } else {
                    None
                };
                is_no_op = comparable
                    && !title_changed
                    && diff.as_ref().is_some_and(crate::ax::SnapshotDiff::is_empty);
            }
        }

        // Earlier form-fill steps in a batch make `is_no_op` false even when the
        // trailing submit step itself produced 0 DOM changes and left a write in flight.
        let mut post_write_dom_unchanged: Option<bool> = None;
        if !is_no_op
            && blocked.is_none()
            && !should_settle
            && !page_reloaded
            && !url_changed
            && !modal_changed
            && !title_changed
            && new_popups.is_empty()
        {
            if let (Some(pre_sig), Some(seq), Some(sid)) = (
                evidence.pre_write_dom_sig.as_deref(),
                prev_net_seq,
                sid_opt.as_deref(),
            ) {
                let has_inflight_write = self.cdp().ok().is_some_and(|c| {
                    Self::collect_triggered_writes(c, sid, seq)
                        .iter()
                        .any(Self::entry_still_inflight)
                });
                if has_inflight_write
                    && self
                        .capture_dom_write_sig(sid)
                        .as_deref()
                        .is_some_and(|cur| cur == pre_sig)
                {
                    if let Ok(c) = self.cdp() {
                        c.wait_for_writes_since(sid, seq, NO_OP_NETWORK_RECHECK_DELAY);
                        let _ = c.wait_for_mutation_advance(
                            sid,
                            prev_mut_seq,
                            NO_OP_IDLE_RECHECK_DELAY,
                        );
                    }
                    let late_popups = self.collect_new_popups_for_current_tab();
                    if !late_popups.is_empty() {
                        new_popups.extend(late_popups);
                    }
                    self.clear_current_tab_fresh_meta();
                    let (u2, t2, s2) = self.capture_settled_snapshot(
                        max_chars,
                        opts,
                        false,
                        false,
                        Some(before_url),
                    )?;
                    url = u2;
                    title = t2;
                    snap = s2;
                    prev_url = prev.as_ref().map(|p| p.url.as_str()).unwrap_or(before_url);
                    url_changed = url != prev_url;
                    title_changed = prev.as_ref().is_some_and(|p| p.title != title);
                    modal_changed = prev
                        .as_ref()
                        .is_some_and(|p| p.active_modal != snap.active_modal);
                    comparable = !page_reloaded
                        && !url_changed
                        && !modal_changed
                        && !snap.truncated
                        && prev
                            .as_ref()
                            .is_some_and(|p| p.opts == opts && !p.truncated);
                    diff = if comparable {
                        prev.as_ref()
                            .map(|p| compute_snapshot_diff(&p.entries, &snap.entries))
                    } else {
                        None
                    };
                }
            }
        }

        let triggered_write_entries: Vec<crate::network::NetworkEntry> =
            match (prev_net_seq, sid_opt.as_deref()) {
                (Some(seq), Some(sid)) => self
                    .cdp()
                    .ok()
                    .map(|c| Self::collect_triggered_writes(c, sid, seq))
                    .unwrap_or_default(),
                _ => Vec::new(),
            };
        let triggered_writes: Vec<&crate::network::NetworkEntry> =
            triggered_write_entries.iter().collect();
        let network_only_progress = blocked.is_none() && is_no_op && !triggered_writes.is_empty();
        if !triggered_writes.is_empty() || evidence.file_selected {
            is_no_op = false;
        }

        if url_changed || page_reloaded {
            if let Some(tab) = self.core.tabs.get_mut(self.core.current_tab) {
                tab.staged_uploads.clear();
                tab.consecutive_no_op = None;
            }
        }

        let download_only = evidence.download_saved && is_no_op && blocked.is_none();
        let no_op_for_streak =
            is_no_op && !download_only && !matches!(blocked, Some(ActionBlock::Guarded(_)));
        let no_op_streak = self.track_no_op_streak(action_label, no_op_for_streak);
        let loop_hint = Self::format_loop_guard_suffix_for_mode(no_op_streak, trusted_supported);

        // Build structured Action Receipt.
        let receipt = if let Some(block) = blocked.filter(|_| triggered_writes.is_empty()) {
            match block {
                ActionBlock::DomState(reason) if !is_no_op => format!(
                    "INCOMPLETE | {action_label} | Later step blocked: target is {reason}. Check earlier steps before retrying."
                ),
                ActionBlock::DomState(reason) => format!(
                    "WARNING: NO_OP | {} target is {} (0 page changes). Resolve prerequisite validation or enable the control first.{}",
                    action_label, reason, loop_hint
                ),
                ActionBlock::Guarded(intercept) => {
                    format_guard_receipt(action_label, intercept, self.core.cfg.handoff_enabled)
                }
            }
        } else if download_only {
            format!("DOWNLOAD_SAVED | {action_label} | File saved without a page change.")
        } else if is_no_op {
            if opts.interactive_only {
                format!(
                    "WARNING: NO_OP | {} produced 0 URL, title, modal, or interactive-control changes. Element may be disabled, obscured, already active, or awaiting prior form validation.{}",
                    action_label, loop_hint
                )
            } else {
                format!(
                    "WARNING: NO_OP | {} produced 0 URL, title, modal, or accessibility-tree changes. Element may be disabled, obscured, already active, or awaiting prior form validation.{}",
                    action_label, loop_hint
                )
            }
        } else {
            let mut parts: Vec<String> = Vec::with_capacity(4);
            if url_changed {
                parts.push(format!("URL changed: {} -> {}", prev_url, url));
            } else if page_reloaded {
                parts.push("Page reloaded".to_string());
            }
            if modal_changed {
                match snap.active_modal.as_deref() {
                    Some(m) if snap.modal_scoped => parts.push(format!(
                        "Modal opened: \"{}\" | Scoped ({} interactive, {} background suppressed)",
                        m, snap.interactive_count, snap.obscured_interactive_count
                    )),
                    Some(m) => parts.push(format!("Modal opened: \"{}\"", m)),
                    None => parts.push("Modal closed".to_string()),
                }
            }
            if title_changed && !url_changed {
                parts.push(format!("Title changed: \"{}\"", title));
            }
            if !new_popups.is_empty() {
                parts.push(format!(
                    "Opened {} popup tab(s) from tab {}",
                    new_popups.len(),
                    self.core.current_tab
                ));
            }
            if let Some(ref d) = diff {
                if !d.is_empty() {
                    parts.push(format!("+{} -{} elements", d.added.len(), d.removed.len()));
                }
            } else if url_changed || page_reloaded {
                parts.push(format!(
                    "{} elements ({} interactive)",
                    snap.entries.len(),
                    snap.interactive_count
                ));
            }
            if !triggered_writes.is_empty() {
                let ui_changed = !parts.is_empty();
                if ui_changed
                    && !page_reloaded
                    && !url_changed
                    && !modal_changed
                    && !title_changed
                    && new_popups.is_empty()
                {
                    if let (Some(pre_sig), Some(sid)) =
                        (evidence.pre_write_dom_sig.as_deref(), sid_opt.as_deref())
                    {
                        if triggered_writes
                            .iter()
                            .any(|e| e.failed || e.status.is_some_and(|s| s >= 400))
                        {
                            post_write_dom_unchanged =
                                self.capture_dom_write_sig(sid).map(|cur| cur == pre_sig);
                        }
                    }
                }
                let effective_ui_changed = ui_changed && post_write_dom_unchanged != Some(true);
                let mut status = Self::write_status(
                    &triggered_writes,
                    blocked.is_none() && effective_ui_changed,
                );
                if Self::should_downgrade_background_write_failure(
                    status,
                    effective_ui_changed,
                    &triggered_writes,
                    &evidence,
                ) {
                    status = "WRITE_UNCONFIRMED";
                    parts.push("HTTP error observed; link to this action uncertain".to_string());
                }
                if network_only_progress {
                    parts.push("0 immediate DOM changes".to_string());
                }
                parts.push(Self::format_compact_api_list(&triggered_writes, 2));
                if let Some(block) = blocked {
                    parts.push(match block {
                        ActionBlock::DomState(reason) => {
                            format!("Later step blocked: target is {reason}")
                        }
                        ActionBlock::Guarded(intercept) => {
                            format_guard_receipt(action_label, intercept, self.core.cfg.handoff_enabled)
                        }
                    });
                }
                format!(
                    "{status} | {action_label} | {}. Do not repeat. Verify the result via browser_network or browser_wait_for.",
                    parts.join(" | ")
                )
            } else if evidence.file_selected {
                format!("UI_CHANGED | {action_label} | File selected locally; server receipt not verified.")
            } else if parts.is_empty() {
                format!("OK | {}", action_label)
            } else {
                format!("OK | {}", parts.join(" | "))
            }
        };

        let mut out = Self::format_page_header(&url, &title, Some(&snap));
        out.push_str("\n### Receipt\n");
        out.push_str(&receipt);
        out.push('\n');

        if diff_mode && comparable {
            self.publish_visible_refs(&mut snap, diff.as_ref(), if is_no_op { 0 } else { max_chars });
            if !is_no_op {
                if let Some(ref d) = diff {
                    if !d.is_empty() {
                        out.push_str("\n### Diff\n```diff\n");
                        out.push_str(&format_snapshot_diff(d, max_chars));
                        out.push_str("```\n");
                    }
                }
            }
        } else {
            self.publish_visible_refs(&mut snap, None, max_chars);
            out.push_str("\n### Snapshot\n```yaml\n");
            out.push_str(&snap.yaml);
            out.push_str("```\n");
            Self::append_compact_static_text_note(&mut out, opts, snap.omitted_static_text_count);
        }

        if let Some(status_line) =
            Self::format_tab_status_line(self.core.tabs.len(), self.core.current_tab, &new_popups)
        {
            out.push_str(&status_line);
        }

        self.record_last_snapshot(
            url,
            title,
            snap.entries,
            snap.active_modal,
            opts,
            snap.truncated,
        );
        Ok(out)
    }
}
