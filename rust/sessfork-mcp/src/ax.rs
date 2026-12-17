use serde_json::Value;
use std::collections::{HashMap, HashSet};

const MAX_PERSISTENT_REFS: usize = 4096;
const MAX_YAML_INDENT: usize = 48;
pub const MAX_CACHED_AX_NODES: usize = 16_384;

#[inline]
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SnapshotOptions {
    /// Zero-layout distillation: emit flat interactive controls plus high-signal
    /// semantic anchors (headings, alerts, status, modal text) without deep indentation.
    pub interactive_only: bool,
    /// When an active modal dialog (`role="alertdialog"` or `role="dialog"` with `modal=true`)
    /// is present and non-empty, scope snapshot output to the topmost modal subtree.
    pub scope_modal: bool,
    /// Collapse page chrome landmarks (`banner`, `navigation`, `contentinfo`, `complementary`)
    /// into 1-line summaries at the end whenever non-chrome content exists.
    pub collapse_chrome: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotEntry {
    /// Full rendered single-line representation WITH `[ref=eN]` when interactive.
    /// Prefix `rendered[..key_len]` is the exact structural key without `[ref=eN]`.
    pub rendered: String,
    pub key_len: u32,
    pub hash64: u64,
}

impl SnapshotEntry {
    #[inline]
    pub fn new(rendered: String, key_len: usize) -> Self {
        debug_assert!(key_len <= rendered.len());
        let hash64 = fnv1a_64(rendered.as_bytes());
        Self {
            rendered,
            key_len: key_len as u32,
            hash64,
        }
    }

    #[inline]
    pub fn key(&self) -> &str {
        &self.rendered[..(self.key_len as usize).min(self.rendered.len())]
    }
}

/// Bounded per-tab Accessibility Tree mirror updated incrementally by `Accessibility.nodesUpdated`
/// and deduplicated across intra-turn read tools via `(ax_seq, load_seq, mutation_seq)`.
#[derive(Debug, Clone)]
pub struct CachedAxTree {
    nodes: Vec<Value>,
    id_to_idx: HashMap<String, usize>,
    pub ax_seq: u64,
    pub load_seq: u64,
    pub mutation_seq: u64,
    dirty_deletes: usize,
}

impl CachedAxTree {
    pub fn from_full_nodes(
        nodes: Vec<Value>,
        ax_seq: u64,
        load_seq: u64,
        mutation_seq: u64,
    ) -> Option<Self> {
        if nodes.is_empty() || nodes.len() > MAX_CACHED_AX_NODES {
            return None;
        }
        let _root_id = nodes[0]
            .get("nodeId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())?;
        let mut id_to_idx = HashMap::with_capacity(nodes.len());
        for (idx, node) in nodes.iter().enumerate() {
            if let Some(nid) = node.get("nodeId").and_then(Value::as_str) {
                if !nid.is_empty() {
                    id_to_idx.insert(nid.to_string(), idx);
                }
            }
        }
        if !nodes[0]
            .get("nodeId")
            .and_then(Value::as_str)
            .is_some_and(|rid| id_to_idx.get(rid) == Some(&0))
        {
            return None;
        }
        Some(Self {
            nodes,
            id_to_idx,
            ax_seq,
            load_seq,
            mutation_seq,
            dirty_deletes: 0,
        })
    }

    #[inline]
    pub fn nodes(&self) -> &[Value] {
        &self.nodes
    }

    #[inline]
    pub fn root_backend_node_id(&self) -> Option<i64> {
        self.nodes
            .first()
            .and_then(|n| n.get("backendDOMNodeId"))
            .and_then(Value::as_i64)
    }

    #[inline]
    pub fn mark_observed(&mut self, load_seq: u64, mutation_seq: u64) {
        self.load_seq = load_seq;
        self.mutation_seq = mutation_seq;
    }

    /// Apply ordered `Accessibility.nodesUpdated` delta batches in O(k) time.
    /// Returns `false` (forcing a clean `Accessibility.getFullAXTree` reload) if the root node is
    /// replaced by a new document root, any updated `childIds` points to an unknown `nodeId`, or
    /// live node count exceeds `MAX_CACHED_AX_NODES`.
    pub fn apply_nodes_updated(
        &mut self,
        patches: &[Vec<Value>],
        new_ax_seq: u64,
        load_seq: u64,
        mutation_seq: u64,
    ) -> bool {
        if self.nodes.is_empty() {
            return false;
        }
        let Some(root_nid) = self.nodes[0]
            .get("nodeId")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            return false;
        };

        let mut touched_indices: Vec<usize> = Vec::new();
        for patch in patches {
            for new_node in patch {
                let Some(nid) = new_node
                    .get("nodeId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                else {
                    return false;
                };
                let is_root_role = new_node
                    .pointer("/role/value")
                    .and_then(Value::as_str)
                    .is_some_and(|r| matches!(r, "RootWebArea" | "WebArea"));
                let has_parent = new_node
                    .get("parentId")
                    .and_then(Value::as_str)
                    .is_some_and(|p| !p.is_empty());
                if is_root_role && !has_parent && nid != root_nid {
                    return false;
                }
                if let Some(&idx) = self.id_to_idx.get(nid) {
                    let old_kids_len = self.nodes[idx]
                        .get("childIds")
                        .and_then(Value::as_array)
                        .map_or(0, Vec::len);
                    let new_kids_len = new_node
                        .get("childIds")
                        .and_then(Value::as_array)
                        .map_or(0, Vec::len);
                    if old_kids_len > new_kids_len {
                        self.dirty_deletes = self
                            .dirty_deletes
                            .saturating_add(old_kids_len - new_kids_len);
                    }
                    self.nodes[idx] = new_node.clone();
                    touched_indices.push(idx);
                } else {
                    if self.nodes.len() >= MAX_CACHED_AX_NODES
                        && (!self.gc_unreachable() || self.nodes.len() >= MAX_CACHED_AX_NODES)
                    {
                        return false;
                    }
                    let idx = self.nodes.len();
                    self.nodes.push(new_node.clone());
                    self.id_to_idx.insert(nid.to_string(), idx);
                    touched_indices.push(idx);
                }
            }
        }

        for idx in touched_indices {
            let Some(node) = self.nodes.get(idx) else {
                return false;
            };
            if let Some(kids) = node.get("childIds").and_then(Value::as_array) {
                for cid in kids {
                    let Some(cid_str) = cid.as_str() else {
                        return false;
                    };
                    if !self.id_to_idx.contains_key(cid_str) {
                        return false;
                    }
                }
            }
        }

        if self.dirty_deletes >= 2048 && !self.gc_unreachable() {
            return false;
        }

        self.ax_seq = new_ax_seq;
        self.load_seq = load_seq;
        self.mutation_seq = mutation_seq;
        true
    }

    pub fn gc_unreachable(&mut self) -> bool {
        if self.nodes.is_empty() {
            return false;
        }
        let mut reachable = vec![false; self.nodes.len()];
        let mut stack = Vec::with_capacity(64);
        reachable[0] = true;
        stack.push(0usize);
        while let Some(idx) = stack.pop() {
            if let Some(kids) = self.nodes[idx].get("childIds").and_then(Value::as_array) {
                for cid in kids {
                    if let Some(s) = cid.as_str() {
                        if let Some(&c_idx) = self.id_to_idx.get(s) {
                            if c_idx < reachable.len() && !reachable[c_idx] {
                                reachable[c_idx] = true;
                                stack.push(c_idx);
                            }
                        }
                    }
                }
            }
        }
        self.dirty_deletes = 0;
        if reachable.iter().all(|&r| r) {
            return true;
        }
        let keep_count = reachable.iter().filter(|&&r| r).count();
        let mut new_nodes = Vec::with_capacity(keep_count);
        let mut new_map = HashMap::with_capacity(keep_count);
        for (old_idx, node) in self.nodes.drain(..).enumerate() {
            if reachable[old_idx] {
                let Some(nid) = node
                    .get("nodeId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                else {
                    return false;
                };
                let new_idx = new_nodes.len();
                new_nodes.push(node);
                new_map.insert(nid, new_idx);
            }
        }
        self.nodes = new_nodes;
        self.id_to_idx = new_map;
        true
    }
}

pub struct AxSnapshot {
    pub yaml: String,
    pub ref_map: HashMap<String, i64>,
    pub interactive_count: usize,
    pub content_lines: usize,
    pub looks_like_loading_shell: bool,
    pub entries: Vec<SnapshotEntry>,
    /// Title of the topmost active modal dialog detected in the AX tree (even when unscoped).
    pub active_modal: Option<String>,
    /// True when output was actively scoped to `active_modal`.
    pub modal_scoped: bool,
    /// Number of interactive elements outside the modal suppressed by modal scoping.
    pub obscured_interactive_count: usize,
    /// Number of non-redundant static body/card text nodes omitted by `--compact` (`interactive_only`).
    pub omitted_static_text_count: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotDiff {
    pub added: Vec<SnapshotEntry>,
    pub removed: Vec<String>,
}

impl SnapshotDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty()
    }
}

/// Stable per-document mapping from CDP `backendDOMNodeId` to short `[ref=eN]` handles.
/// Preserves existing ref IDs across same-page DOM updates so diff responses remain actionable.
#[derive(Debug, Clone)]
pub struct RefRegistry {
    backend_to_ref: HashMap<i64, String>,
    next_ref: usize,
}

impl Default for RefRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl RefRegistry {
    pub fn new() -> Self {
        Self {
            backend_to_ref: HashMap::new(),
            next_ref: 1,
        }
    }

    pub fn reset(&mut self) {
        self.backend_to_ref.clear();
        self.next_ref = 1;
    }

    #[cfg(test)]
    pub fn get_or_assign(&mut self, backend_id: i64) -> String {
        self.get_or_assign_str(backend_id).to_string()
    }

    pub(crate) fn get_or_assign_str(&mut self, backend_id: i64) -> &str {
        use std::collections::hash_map::Entry;
        match self.backend_to_ref.entry(backend_id) {
            Entry::Occupied(e) => e.into_mut().as_str(),
            Entry::Vacant(e) => {
                let mut n = self.next_ref;
                self.next_ref += 1;
                let mut buf = [0u8; 24];
                let mut pos = buf.len();
                if n == 0 {
                    pos -= 1;
                    buf[pos] = b'0';
                } else {
                    while n > 0 {
                        pos -= 1;
                        buf[pos] = b'0' + (n % 10) as u8;
                        n /= 10;
                    }
                }
                pos -= 1;
                buf[pos] = b'e';
                // SAFETY: `buf[pos..]` contains only ASCII `'e'` and `'0'..='9'`.
                let s = unsafe { std::str::from_utf8_unchecked(&buf[pos..]) };
                e.insert(s.to_owned()).as_str()
            }
        }
    }

    /// Garbage-collect detached DOM node IDs when a long-lived SPA exceeds `MAX_PERSISTENT_REFS`,
    /// keeping memory strictly bounded while preserving stable refs for all currently live nodes.
    pub fn prune_if_oversized(&mut self, live_ref_map: &HashMap<String, i64>) {
        if self.backend_to_ref.len() > MAX_PERSISTENT_REFS {
            let live_bids: HashSet<i64> = live_ref_map.values().copied().collect();
            self.backend_to_ref.retain(|bid, _| live_bids.contains(bid));
        }
    }
}

#[derive(Default, Clone, Copy)]
struct NodeProps(u16);

impl NodeProps {
    const HIDDEN: u16 = 1 << 0;
    const FOCUSABLE_OR_CLICKABLE: u16 = 1 << 1;
    const MODAL: u16 = 1 << 2;
    const DISABLED: u16 = 1 << 3;
    const READONLY: u16 = 1 << 4;
    const REQUIRED: u16 = 1 << 5;
    const CHECKED: u16 = 1 << 6;
    const SELECTED: u16 = 1 << 7;
    const EXPANDED: u16 = 1 << 8;
    const PRESSED: u16 = 1 << 9;
    const INVALID: u16 = 1 << 10;

    #[inline]
    fn hidden(self) -> bool {
        (self.0 & Self::HIDDEN) != 0
    }
    #[inline]
    fn focusable_or_clickable(self) -> bool {
        (self.0 & Self::FOCUSABLE_OR_CLICKABLE) != 0
    }
    #[inline]
    fn modal(self) -> bool {
        (self.0 & Self::MODAL) != 0
    }
    #[inline]
    fn disabled(self) -> bool {
        (self.0 & Self::DISABLED) != 0
    }
    #[inline]
    fn readonly(self) -> bool {
        (self.0 & Self::READONLY) != 0
    }
    #[inline]
    fn required(self) -> bool {
        (self.0 & Self::REQUIRED) != 0
    }
    #[inline]
    fn checked(self) -> bool {
        (self.0 & Self::CHECKED) != 0
    }
    #[inline]
    fn selected(self) -> bool {
        (self.0 & Self::SELECTED) != 0
    }
    #[inline]
    fn expanded(self) -> bool {
        (self.0 & Self::EXPANDED) != 0
    }
    #[inline]
    fn pressed(self) -> bool {
        (self.0 & Self::PRESSED) != 0
    }
    #[inline]
    fn invalid(self) -> bool {
        (self.0 & Self::INVALID) != 0
    }
}

#[inline]
fn json_nested_value<'a>(v: &'a Value, k1: &str, k2: &str) -> Option<&'a Value> {
    v.get(k1).and_then(|o| o.get(k2))
}

fn value_is_truthy_prop(val: Option<&Value>) -> bool {
    match val {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => {
            let t = s.trim();
            t.eq_ignore_ascii_case("true")
                || t.eq_ignore_ascii_case("grammar")
                || t.eq_ignore_ascii_case("spelling")
        }
        _ => false,
    }
}

/// Extract all relevant ARIA / AX properties in a single pass over `node.properties`
/// with zero heap allocation and compact bitmask packing.
#[inline]
fn parse_props_array(props: &[Value]) -> NodeProps {
    let mut bits: u16 = 0;
    for p in props {
        let Some(name) = p.get("name").and_then(Value::as_str) else {
            continue;
        };
        let val = json_nested_value(p, "value", "value");
        match name {
            "hidden" => {
                if value_is_truthy_prop(val) {
                    bits |= NodeProps::HIDDEN;
                }
            }
            "focusable" | "clickable" => {
                if val.and_then(Value::as_bool) == Some(true) {
                    bits |= NodeProps::FOCUSABLE_OR_CLICKABLE;
                }
            }
            "modal" => {
                if value_is_truthy_prop(val) {
                    bits |= NodeProps::MODAL;
                }
            }
            "disabled" => {
                if value_is_truthy_prop(val) {
                    bits |= NodeProps::DISABLED;
                }
            }
            "readonly" => {
                if value_is_truthy_prop(val) {
                    bits |= NodeProps::READONLY;
                }
            }
            "required" => {
                if value_is_truthy_prop(val) {
                    bits |= NodeProps::REQUIRED;
                }
            }
            "checked" => {
                if value_is_truthy_prop(val) {
                    bits |= NodeProps::CHECKED;
                }
            }
            "selected" => {
                if value_is_truthy_prop(val) {
                    bits |= NodeProps::SELECTED;
                }
            }
            "expanded" => {
                if value_is_truthy_prop(val) {
                    bits |= NodeProps::EXPANDED;
                }
            }
            "pressed" => {
                if value_is_truthy_prop(val) {
                    bits |= NodeProps::PRESSED;
                }
            }
            "invalid" if value_is_truthy_prop(val) => {
                bits |= NodeProps::INVALID;
            }
            _ => {}
        }
    }
    NodeProps(bits)
}

fn is_loading_placeholder_text(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return false;
    }
    if t.len() >= 7 && t.is_ascii() {
        let b = t.as_bytes();
        if b[..7].eq_ignore_ascii_case(b"loading") {
            let rest = &t[7..];
            if rest.is_empty() || rest.starts_with("...") {
                return true;
            }
        }
    } else if t.len() >= 7 {
        if let Some(prefix) = t.get(..7) {
            if prefix.eq_ignore_ascii_case("loading") {
                let rest = &t[7..];
                if rest.is_empty() || rest.starts_with("...") || rest.starts_with('…') {
                    return true;
                }
            }
        }
    }
    t.contains("加载中") || t.contains("正在加载")
}

fn is_interactive_role(role: &str) -> bool {
    matches!(
        role,
        "button"
            | "link"
            | "textbox"
            | "searchbox"
            | "combobox"
            | "checkbox"
            | "radio"
            | "menuitem"
            | "menuitemcheckbox"
            | "menuitemradio"
            | "tab"
            | "switch"
            | "option"
            | "slider"
            | "spinbutton"
            | "listbox"
    )
}

/// Container / landmark roles that commonly carry `tabindex="-1"` (`focusable: true`) for
/// programmatic focus management (e.g. WAI-ARIA modals) and MUST NOT be treated as clickable buttons.
fn is_non_actionable_focus_container(role: &str) -> bool {
    matches!(
        role,
        "RootWebArea"
            | "document"
            | "WebArea"
            | "StaticText"
            | "dialog"
            | "alertdialog"
            | "alert"
            | "status"
            | "log"
            | "heading"
            | "main"
            | "region"
            | "navigation"
            | "banner"
            | "contentinfo"
            | "complementary"
            | "form"
            | "article"
            | "section"
    )
}

fn is_semantic_callout_role(role: &str) -> bool {
    matches!(role, "alert" | "status" | "dialog" | "alertdialog" | "log")
}

fn is_semantic_anchor_role(role: &str) -> bool {
    matches!(
        role,
        "heading" | "alert" | "status" | "dialog" | "alertdialog"
    )
}

fn is_structural_noise(role: &str) -> bool {
    matches!(
        role,
        "none" | "generic" | "GenericContainer" | "InlineTextBox" | "LineBreak" | "paragraph"
    )
}

fn is_modal_dialog_node(props: NodeProps, role: &str) -> bool {
    role == "alertdialog" || (role == "dialog" && props.modal())
}

fn is_chrome_landmark_role(role: &str) -> bool {
    matches!(
        role,
        "banner" | "navigation" | "contentinfo" | "complementary"
    )
}

#[inline]
fn is_pua_icon_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{E000}'..='\u{F8FF}' | '\u{F0000}'..='\u{FFFFD}' | '\u{100000}'..='\u{10FFFD}'
    )
}

#[inline]
fn has_non_empty_inline_text(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if s.is_ascii() {
        return s.bytes().any(|b| !b.is_ascii_whitespace());
    }
    s.chars()
        .any(|ch| !ch.is_whitespace() && !is_pua_icon_char(ch))
}

#[inline]
fn clean_inline_text_into(out: &mut String, s: &str) {
    out.clear();
    if s.is_ascii() && s.len() < 180 {
        let bytes = s.as_bytes();
        let mut start = 0usize;
        while start < bytes.len() && bytes[start].is_ascii_whitespace() {
            start += 1;
        }
        let mut end = bytes.len();
        while end > start && bytes[end - 1].is_ascii_whitespace() {
            end -= 1;
        }
        let trimmed = &bytes[start..end];
        let mut clean_ascii = true;
        let mut prev_space = false;
        for &b in trimmed {
            if b == b' ' {
                if prev_space {
                    clean_ascii = false;
                    break;
                }
                prev_space = true;
            } else if b.is_ascii_whitespace() {
                clean_ascii = false;
                break;
            } else {
                prev_space = false;
            }
        }
        if clean_ascii {
            // SAFETY: `trimmed` is a slice of valid ASCII bytes (`s`).
            let sub = unsafe { std::str::from_utf8_unchecked(trimmed) };
            out.push_str(sub);
            return;
        }
    }
    let mut prev_ws = false;
    for ch in s.chars() {
        if ch.is_whitespace() || is_pua_icon_char(ch) {
            if !prev_ws && !out.is_empty() {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
        if out.len() >= 180 {
            out.push_str("...");
            break;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
}

fn clean_inline_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(200));
    clean_inline_text_into(&mut out, s);
    out
}

fn push_escaped_yaml_quote(out: &mut String, s: &str) {
    if !s.contains(['\\', '"']) {
        out.push_str(s);
        return;
    }
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(ch),
        }
    }
}

#[inline]
fn compute_node_is_actionable(
    backend_id: Option<i64>,
    role: &str,
    props: NodeProps,
    has_name: bool,
) -> bool {
    if backend_id.is_none() {
        return false;
    }
    if is_interactive_role(role) {
        return true;
    }
    props.focusable_or_clickable() && !is_non_actionable_focus_container(role) && has_name
}

enum NodeIdIndex<'a> {
    Dense(Vec<u32>),
    Map(HashMap<&'a str, usize>),
}

impl<'a> NodeIdIndex<'a> {
    #[inline]
    fn parse_dense_id(id: &str, cap: usize) -> Option<usize> {
        let bytes = id.as_bytes();
        if bytes.is_empty() || (bytes.len() > 1 && bytes[0] == b'0') {
            return None;
        }
        let mut n = 0usize;
        for &b in bytes {
            if !b.is_ascii_digit() {
                return None;
            }
            n = n.checked_mul(10)?.checked_add((b - b'0') as usize)?;
            if n > cap {
                return None;
            }
        }
        Some(n)
    }

    fn build(nodes: &'a [Value]) -> Self {
        let dense_cap = nodes.len().saturating_mul(4).saturating_add(64);
        let mut vec = vec![u32::MAX; nodes.len().saturating_add(16)];
        for (idx, node) in nodes.iter().enumerate() {
            if let Some(id) = node.get("nodeId").and_then(Value::as_str) {
                if let Some(num) = Self::parse_dense_id(id, dense_cap) {
                    if num >= vec.len() {
                        vec.resize(num + 1, u32::MAX);
                    }
                    vec[num] = idx as u32;
                    continue;
                }
                let mut map = HashMap::with_capacity(nodes.len());
                for (j, n) in nodes.iter().enumerate() {
                    if let Some(nid) = n.get("nodeId").and_then(Value::as_str) {
                        map.insert(nid, j);
                    }
                }
                return Self::Map(map);
            }
        }
        Self::Dense(vec)
    }

    #[inline]
    fn get(&self, id: &str) -> Option<usize> {
        match self {
            Self::Dense(vec) => {
                let num = Self::parse_dense_id(id, vec.len().saturating_sub(1))?;
                let v = *vec.get(num)?;
                if v != u32::MAX {
                    Some(v as usize)
                } else {
                    None
                }
            }
            Self::Map(map) => map.get(id).copied(),
        }
    }
}

#[derive(Clone, Copy)]
struct ParsedNode<'a> {
    props: NodeProps,
    ignored: bool,
    role: &'a str,
    raw_name: Option<&'a str>,
    raw_value: Option<&'a str>,
    backend_id: Option<i64>,
    is_actionable: bool,
    child_start: u32,
    child_len: u32,
}

struct ParsedAxTree<'a> {
    nodes: &'a [Value],
    id_index: NodeIdIndex<'a>,
    parsed: Vec<Option<ParsedNode<'a>>>,
    /// Child node indices stored in reverse DOM order so `stack.extend(children)` pushes
    /// them in reverse (yielding forward DOM order when popped).
    child_indices_rev: Vec<u32>,
    visited_epoch: Vec<u32>,
    epoch: u32,
}

impl<'a> ParsedAxTree<'a> {
    fn new(nodes: &'a [Value]) -> Self {
        Self {
            nodes,
            id_index: NodeIdIndex::build(nodes),
            parsed: vec![None; nodes.len()],
            child_indices_rev: Vec::with_capacity(nodes.len()),
            visited_epoch: vec![0; nodes.len()],
            epoch: 0,
        }
    }

    fn next_epoch(&mut self) -> u32 {
        if self.epoch == u32::MAX {
            self.visited_epoch.fill(0);
            self.epoch = 1;
        } else {
            self.epoch += 1;
        }
        self.epoch
    }

    #[inline]
    fn get_or_parse(&mut self, idx: usize) -> Option<ParsedNode<'a>> {
        if idx >= self.nodes.len() {
            return None;
        }
        if let Some(p) = self.parsed[idx] {
            return Some(p);
        }
        let node = &self.nodes[idx];
        let mut props = NodeProps(0);
        let mut ignored = false;
        let mut role: &'a str = "none";
        let mut name_cand: Option<&'a str> = None;
        let mut desc_cand: Option<&'a str> = None;
        let mut raw_value: Option<&'a str> = None;
        let mut backend_id: Option<i64> = None;
        let mut child_ids_val: Option<&'a [Value]> = None;

        if let Some(obj) = node.as_object() {
            for (k, v) in obj {
                match k.as_str() {
                    "properties" => {
                        if let Some(arr) = v.as_array() {
                            props = parse_props_array(arr);
                            if props.hidden() {
                                let p = ParsedNode {
                                    props,
                                    ignored: true,
                                    role: "none",
                                    raw_name: None,
                                    raw_value: None,
                                    backend_id: None,
                                    is_actionable: false,
                                    child_start: 0,
                                    child_len: 0,
                                };
                                self.parsed[idx] = Some(p);
                                return Some(p);
                            }
                        }
                    }
                    "ignored" => {
                        ignored = v.as_bool().unwrap_or(false);
                    }
                    "childIds" => {
                        child_ids_val = v.as_array().map(Vec::as_slice);
                    }
                    "role" => {
                        if let Some(r) = v.get("value").and_then(Value::as_str) {
                            role = r;
                        }
                    }
                    "name" => {
                        name_cand = v.get("value").and_then(Value::as_str);
                    }
                    "description" => {
                        desc_cand = v.get("value").and_then(Value::as_str);
                    }
                    "value" => {
                        raw_value = v.get("value").and_then(Value::as_str);
                    }
                    "backendDOMNodeId" => {
                        backend_id = v.as_i64();
                    }
                    _ => {}
                }
            }
        }

        let child_start = self.child_indices_rev.len() as u32;
        if let Some(children) = child_ids_val {
            for cid in children.iter().rev() {
                if let Some(cid_str) = cid.as_str() {
                    if let Some(c_idx) = self.id_index.get(cid_str) {
                        self.child_indices_rev.push(c_idx as u32);
                    }
                }
            }
        }
        let child_len = (self.child_indices_rev.len() as u32) - child_start;

        let p = if ignored {
            ParsedNode {
                props,
                ignored: true,
                role: "none",
                raw_name: None,
                raw_value: None,
                backend_id: None,
                is_actionable: false,
                child_start,
                child_len,
            }
        } else {
            let raw_name = name_cand
                .filter(|s| has_non_empty_inline_text(s))
                .or_else(|| desc_cand.filter(|s| has_non_empty_inline_text(s)));
            let is_actionable =
                compute_node_is_actionable(backend_id, role, props, raw_name.is_some());
            ParsedNode {
                props,
                ignored: false,
                role,
                raw_name,
                raw_value,
                backend_id,
                is_actionable,
                child_start,
                child_len,
            }
        };
        self.parsed[idx] = Some(p);
        Some(p)
    }

    #[inline]
    fn children_rev(&self, p: &ParsedNode<'a>) -> &[u32] {
        let start = p.child_start as usize;
        let end = start + (p.child_len as usize);
        &self.child_indices_rev[start..end]
    }
}

struct SubtreeSummary {
    interactive_count: usize,
    has_visible_content: bool,
    first_heading: Option<String>,
}

fn summarize_subtree(tree: &mut ParsedAxTree<'_>, root_idx: usize) -> SubtreeSummary {
    let mut stack: Vec<usize> = Vec::with_capacity(32);
    let epoch = tree.next_epoch();
    let mut summary = SubtreeSummary {
        interactive_count: 0,
        has_visible_content: false,
        first_heading: None,
    };
    stack.push(root_idx);

    while let Some(idx) = stack.pop() {
        if idx >= tree.nodes.len() || tree.visited_epoch[idx] == epoch {
            continue;
        }
        tree.visited_epoch[idx] = epoch;
        let Some(p) = tree.get_or_parse(idx) else {
            continue;
        };
        if p.props.hidden() {
            continue;
        }
        if !p.ignored && idx != root_idx {
            let has_name = p.raw_name.is_some();
            if p.role == "heading" && summary.first_heading.is_none() {
                if let Some(rn) = p.raw_name {
                    let cleaned = clean_inline_text(rn);
                    if !cleaned.is_empty() {
                        summary.first_heading = Some(cleaned);
                    }
                }
            }
            if p.is_actionable {
                summary.interactive_count += 1;
                summary.has_visible_content = true;
            } else if p.role == "StaticText" && has_name {
                summary.has_visible_content = true;
            }
        }
        for &c_idx in tree.children_rev(&p) {
            stack.push(c_idx as usize);
        }
    }

    summary
}

struct ModalInfo {
    root_idx: usize,
    title: String,
    interactive_count: usize,
}

struct ModalDetection {
    modal: Option<ModalInfo>,
    total_interactive: usize,
    has_non_chrome_content: bool,
}

fn detect_topmost_modal(tree: &mut ParsedAxTree<'_>) -> ModalDetection {
    let mut stack: Vec<(usize, bool)> = Vec::with_capacity(64);
    let epoch = tree.next_epoch();
    let mut total_interactive: usize = 0;
    let mut modal_candidates: Vec<usize> = Vec::new();
    let mut has_non_chrome_content = false;

    if !tree.nodes.is_empty() {
        stack.push((0, false));
    }

    while let Some((idx, in_chrome)) = stack.pop() {
        if idx >= tree.nodes.len() || tree.visited_epoch[idx] == epoch {
            continue;
        }
        tree.visited_epoch[idx] = epoch;
        let Some(p) = tree.get_or_parse(idx) else {
            continue;
        };
        if p.props.hidden() {
            continue;
        }
        let mut next_in_chrome = in_chrome;
        if !p.ignored {
            let has_name = p.raw_name.is_some();
            if is_chrome_landmark_role(p.role) {
                next_in_chrome = true;
            }

            if p.is_actionable {
                total_interactive += 1;
                if !next_in_chrome {
                    has_non_chrome_content = true;
                }
            } else if !next_in_chrome
                && !matches!(
                    p.role,
                    "RootWebArea" | "document" | "WebArea" | "InlineTextBox"
                )
                && (has_name || !is_structural_noise(p.role))
            {
                has_non_chrome_content = true;
            }
            if is_modal_dialog_node(p.props, p.role) {
                modal_candidates.push(idx);
            }
        }

        for &c_idx in tree.children_rev(&p) {
            stack.push((c_idx as usize, next_in_chrome));
        }
    }

    // Pick the last (topmost in DOM stacking order) modal that actually has visible descendants.
    for modal_idx in modal_candidates.into_iter().rev() {
        let summary = summarize_subtree(tree, modal_idx);
        if summary.has_visible_content {
            let direct_name = tree
                .get_or_parse(modal_idx)
                .and_then(|p| p.raw_name)
                .map(clean_inline_text)
                .filter(|s| !s.is_empty());
            let title = direct_name
                .or(summary.first_heading)
                .unwrap_or_else(|| "Dialog".to_string());
            return ModalDetection {
                modal: Some(ModalInfo {
                    root_idx: modal_idx,
                    title,
                    interactive_count: summary.interactive_count,
                }),
                total_interactive,
                has_non_chrome_content,
            };
        }
    }

    ModalDetection {
        modal: None,
        total_interactive,
        has_non_chrome_content,
    }
}

/// Convert CDP `Accessibility.getFullAXTree` `nodes` into a compact Playwright-style YAML snapshot
/// with deterministic `[ref=eN]` handles mapped to `backendDOMNodeId`.
#[cfg_attr(not(test), allow(dead_code))]
pub fn format_ax_tree(nodes: &[Value], max_chars: usize) -> AxSnapshot {
    let mut reg = RefRegistry::new();
    format_ax_tree_with_options(nodes, max_chars, SnapshotOptions::default(), &mut reg)
}

#[inline]
fn write_formatted_ax_key(
    key: &mut String,
    role: &str,
    name: &str,
    val_str: &str,
    props: NodeProps,
) {
    key.clear();
    if role == "StaticText" && !name.is_empty() {
        key.push_str("text: \"");
        push_escaped_yaml_quote(key, name);
        key.push('"');
    } else {
        key.push_str(role);
        if !name.is_empty() {
            key.push_str(" \"");
            push_escaped_yaml_quote(key, name);
            key.push('"');
        }
        if !val_str.is_empty() && val_str != name {
            key.push_str(" value=\"");
            push_escaped_yaml_quote(key, val_str);
            key.push('"');
        }
        if props.required() {
            key.push_str(" [required]");
        }
        if props.disabled() {
            key.push_str(" [disabled]");
        }
        if props.readonly() {
            key.push_str(" [readonly]");
        }
        if props.checked() {
            key.push_str(" [checked]");
        }
        if props.selected() {
            key.push_str(" [selected]");
        }
        if props.expanded() {
            key.push_str(" [expanded]");
        }
        if props.pressed() {
            key.push_str(" [pressed]");
        }
        if props.invalid() {
            key.push_str(" [invalid]");
        }
    }
}

/// Convert CDP `Accessibility.getFullAXTree` `nodes` with zero-layout distillation, optional
/// active-modal scoping, and stable per-document `[ref=eN]` assignment.
/// Uses strictly iterative DFS (zero recursion) so deeply nested adversarial DOMs cannot
/// overflow the Rust thread stack.
pub fn format_ax_tree_with_options(
    nodes: &[Value],
    max_chars: usize,
    opts: SnapshotOptions,
    registry: &mut RefRegistry,
) -> AxSnapshot {
    if nodes.is_empty() {
        return AxSnapshot {
            yaml: String::new(),
            ref_map: HashMap::new(),
            interactive_count: 0,
            content_lines: 0,
            looks_like_loading_shell: true,
            entries: Vec::new(),
            active_modal: None,
            modal_scoped: false,
            obscured_interactive_count: 0,
            omitted_static_text_count: 0,
            truncated: false,
        };
    }

    let mut tree = ParsedAxTree::new(nodes);
    let detection = detect_topmost_modal(&mut tree);
    let (walk_root, active_modal, modal_scoped, obscured_interactive_count) = match detection.modal
    {
        Some(m) if opts.scope_modal => (
            m.root_idx,
            Some(m.title),
            true,
            detection
                .total_interactive
                .saturating_sub(m.interactive_count),
        ),
        Some(m) => (0, Some(m.title), false, 0),
        None => (0, None, false, 0),
    };
    let should_collapse_chrome =
        opts.collapse_chrome && !modal_scoped && detection.has_non_chrome_content;

    let mut yaml = String::with_capacity(max_chars.min(nodes.len().saturating_mul(24)).max(4096));
    let mut ref_map: HashMap<String, i64> = HashMap::with_capacity((nodes.len() / 5).min(1024));
    let mut entries: Vec<SnapshotEntry> = Vec::with_capacity(
        if opts.interactive_only {
            nodes.len() / 4
        } else {
            nodes.len() / 2
        }
        .clamp(64, 4096),
    );
    let mut collapsed_chrome: Vec<String> = Vec::new();
    let mut content_lines: usize = 0;
    // Count raw visible content nodes BEFORE `interactive_only` filtering so plain-text pages
    // (e.g. `<p>Hello</p>`) don't look like empty SPA loading shells in `--compact` mode.
    let mut raw_content_nodes: usize = 0;
    let mut omitted_static_text_count: usize = 0;
    let mut saw_loading_placeholder = false;
    let mut truncated = false;
    let mut visited = vec![false; nodes.len()];
    let mut name_buf = String::with_capacity(128);
    let mut val_buf = String::with_capacity(128);
    let mut key_buf = String::with_capacity(128);

    // Iterative DFS frame: (node_idx, indent_depth, in_callout, suppress_redundant_text)
    let mut stack: Vec<(usize, usize, bool, bool)> = Vec::with_capacity(64);
    stack.push((walk_root, 0, modal_scoped, false));

    while let Some((idx, depth, in_callout, suppress_redundant_text)) = stack.pop() {
        if truncated || idx >= nodes.len() || visited[idx] {
            continue;
        }
        visited[idx] = true;

        let Some(p) = tree.get_or_parse(idx) else {
            continue;
        };
        if p.props.hidden() {
            continue;
        }

        if should_collapse_chrome && !p.ignored && is_chrome_landmark_role(p.role) {
            let summary = summarize_subtree(&mut tree, idx);
            if summary.has_visible_content {
                name_buf.clear();
                if let Some(rn) = p.raw_name {
                    clean_inline_text_into(&mut name_buf, rn);
                }
                if name_buf.is_empty() {
                    if let Some(h) = summary.first_heading {
                        name_buf = h;
                    }
                }
                let line = if name_buf.is_empty() {
                    format!(
                        "{} ({} controls collapsed; pass includeChrome=true or use browser_find)",
                        p.role, summary.interactive_count
                    )
                } else {
                    let mut escaped = String::with_capacity(name_buf.len());
                    push_escaped_yaml_quote(&mut escaped, &name_buf);
                    format!(
                        "{} \"{}\" ({} controls collapsed; pass includeChrome=true or use browser_find)",
                        p.role, escaped, summary.interactive_count
                    )
                };
                collapsed_chrome.push(line);
                raw_content_nodes += 1;
            }
            continue;
        }

        let has_name = p.raw_name.is_some();
        let next_in_callout = in_callout || (!p.ignored && is_semantic_callout_role(p.role));
        // Inside compact mode, interactive controls and headings already carry their accessible
        // label, so repeating their immediate child StaticText wastes tokens.
        let next_suppress_text = suppress_redundant_text
            || (opts.interactive_only
                && !p.ignored
                && has_name
                && (p.is_actionable || p.role == "heading"));

        let emit = if p.ignored || p.role == "InlineTextBox" {
            false
        } else if opts.interactive_only {
            p.is_actionable
                || (is_semantic_anchor_role(p.role) && has_name)
                || (p.role == "StaticText" && has_name && in_callout && !suppress_redundant_text)
        } else {
            !is_structural_noise(p.role)
                || has_name
                || (p.props.focusable_or_clickable() && !is_non_actionable_focus_container(p.role))
        };

        let is_root_doc = matches!(p.role, "RootWebArea" | "document" | "WebArea");
        let count_raw = !p.ignored
            && p.role != "InlineTextBox"
            && !is_root_doc
            && (p.is_actionable || has_name || !is_structural_noise(p.role));
        if count_raw {
            raw_content_nodes += 1;
        }

        let child_depth = if emit {
            name_buf.clear();
            if let Some(rn) = p.raw_name {
                clean_inline_text_into(&mut name_buf, rn);
            }
            val_buf.clear();
            if let Some(rv) = p.raw_value {
                clean_inline_text_into(&mut val_buf, rv);
            }

            if !is_root_doc {
                content_lines += 1;
                if is_loading_placeholder_text(&name_buf) {
                    saw_loading_placeholder = true;
                }
            }

            write_formatted_ax_key(&mut key_buf, p.role, &name_buf, &val_buf, p.props);

            let ref_str_opt = if p.is_actionable {
                p.backend_id.map(|bid| {
                    let ref_id = registry.get_or_assign_str(bid);
                    if !ref_map.contains_key(ref_id) {
                        ref_map.insert(ref_id.to_string(), bid);
                    }
                    ref_id
                })
            } else {
                None
            };

            let ref_extra_len = ref_str_opt.map(|r| 7 + r.len()).unwrap_or(0);
            let indent = if opts.interactive_only {
                0
            } else {
                depth.min(MAX_YAML_INDENT)
            };
            let needed = indent * 2 + 2 + key_buf.len() + ref_extra_len + 1;
            if yaml.len() + needed > max_chars {
                truncated = true;
                break;
            }
            for _ in 0..indent {
                yaml.push_str("  ");
            }
            yaml.push_str("- ");
            yaml.push_str(&key_buf);
            if let Some(ref_id) = ref_str_opt {
                yaml.push_str(" [ref=");
                yaml.push_str(ref_id);
                yaml.push(']');
            }
            yaml.push('\n');

            if !is_root_doc {
                let key_len = key_buf.len();
                if let Some(ref_id) = ref_str_opt {
                    let mut rendered = String::with_capacity(key_len + 7 + ref_id.len());
                    rendered.push_str(&key_buf);
                    rendered.push_str(" [ref=");
                    rendered.push_str(ref_id);
                    rendered.push(']');
                    entries.push(SnapshotEntry::new(rendered, key_len));
                } else {
                    entries.push(SnapshotEntry::new(key_buf.clone(), key_len));
                }
            }

            if opts.interactive_only {
                0
            } else {
                (depth + 1).min(MAX_YAML_INDENT)
            }
        } else {
            if opts.interactive_only
                && !p.ignored
                && p.role == "StaticText"
                && has_name
                && !suppress_redundant_text
            {
                omitted_static_text_count += 1;
            }
            if count_raw {
                if let Some(rn) = p.raw_name {
                    if !saw_loading_placeholder && (rn.contains(['l', 'L']) || rn.contains("加载"))
                    {
                        clean_inline_text_into(&mut name_buf, rn);
                        if is_loading_placeholder_text(&name_buf) {
                            saw_loading_placeholder = true;
                        }
                    }
                }
            }
            depth
        };

        for &c_idx in tree.children_rev(&p) {
            stack.push((
                c_idx as usize,
                child_depth,
                next_in_callout,
                next_suppress_text,
            ));
        }
    }

    if !truncated && !collapsed_chrome.is_empty() {
        for line in collapsed_chrome {
            let needed = 2 + line.len() + 1;
            if yaml.len() + needed > max_chars {
                truncated = true;
                break;
            }
            yaml.push_str("- ");
            yaml.push_str(&line);
            yaml.push('\n');
            let key_len = line.len();
            entries.push(SnapshotEntry::new(line, key_len));
            content_lines += 1;
        }
    }

    if truncated {
        yaml.push_str("... (snapshot truncated)\n");
    }
    registry.prune_if_oversized(&ref_map);

    let looks_like_loading_shell =
        raw_content_nodes == 0 || (raw_content_nodes <= 2 && saw_loading_placeholder);
    let interactive_count = ref_map.len();

    AxSnapshot {
        yaml,
        ref_map,
        interactive_count,
        content_lines,
        looks_like_loading_shell,
        entries,
        active_modal,
        modal_scoped,
        obscured_interactive_count,
        omitted_static_text_count,
        truncated,
    }
}

#[derive(Clone, Copy, Eq)]
struct PrehashedRendered<'a> {
    hash: u64,
    s: &'a str,
}

impl<'a> PartialEq for PrehashedRendered<'a> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.hash == other.hash && self.s == other.s
    }
}

impl<'a> std::hash::Hash for PrehashedRendered<'a> {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write_u64(self.hash);
    }
}

/// Compute a ref-aware O(N) multiset diff between two snapshots' entries.
/// Because `RefRegistry` preserves `[ref=eN]` for unchanged DOM nodes across same-document updates:
/// - Inserting a new element at the top does NOT shift existing refs (zero false diffs).
/// - Inserting a duplicate-label element (e.g. a new `button "Delete" [ref=e2]`) accurately
///   emits the NEW element's live ref rather than an older sibling.
/// - Replacing/remounting a DOM node with a new `backendDOMNodeId` emits `- old` and `+ new [ref=eM]`
///   so the agent never gets stuck with a stale ref.
pub fn compute_snapshot_diff(prev: &[SnapshotEntry], next: &[SnapshotEntry]) -> SnapshotDiff {
    let mut prev_counts: HashMap<PrehashedRendered<'_>, usize> = HashMap::with_capacity(prev.len());
    for entry in prev {
        let k = PrehashedRendered {
            hash: entry.hash64,
            s: entry.rendered.as_str(),
        };
        *prev_counts.entry(k).or_insert(0) += 1;
    }

    let mut next_counts: HashMap<PrehashedRendered<'_>, usize> = HashMap::with_capacity(next.len());
    for entry in next {
        let k = PrehashedRendered {
            hash: entry.hash64,
            s: entry.rendered.as_str(),
        };
        *next_counts.entry(k).or_insert(0) += 1;
    }

    // Walk `next` in visual/DOM order: entries not covered by `prev` carry their live `[ref=eN]`.
    let mut remaining_prev = prev_counts;
    let mut added: Vec<SnapshotEntry> = Vec::new();
    for entry in next {
        let k = PrehashedRendered {
            hash: entry.hash64,
            s: entry.rendered.as_str(),
        };
        if let Some(cnt) = remaining_prev.get_mut(&k) {
            if *cnt > 0 {
                *cnt -= 1;
                continue;
            }
        }
        added.push(entry.clone());
    }

    // Walk `prev` in original order: removed entries emit `key()` only (never stale `[ref=eN]`).
    let mut remaining_next = next_counts;
    let mut removed: Vec<String> = Vec::new();
    for entry in prev {
        let k = PrehashedRendered {
            hash: entry.hash64,
            s: entry.rendered.as_str(),
        };
        if let Some(cnt) = remaining_next.get_mut(&k) {
            if *cnt > 0 {
                *cnt -= 1;
                continue;
            }
        }
        removed.push(entry.key().to_string());
    }

    SnapshotDiff { added, removed }
}

/// Format a `SnapshotDiff` into a bounded diff block suitable for small-model context windows.
pub fn format_snapshot_diff(diff: &SnapshotDiff, max_chars: usize) -> String {
    let mut out = String::with_capacity(512);
    let mut truncated = false;

    for entry in &diff.added {
        let needed = 2 + entry.rendered.len() + 1;
        if out.len() + needed > max_chars {
            truncated = true;
            break;
        }
        out.push_str("+ ");
        out.push_str(&entry.rendered);
        out.push('\n');
    }
    if !truncated {
        for key in &diff.removed {
            let needed = 2 + key.len() + 1;
            if out.len() + needed > max_chars {
                truncated = true;
                break;
            }
            out.push_str("- ");
            out.push_str(key);
            out.push('\n');
        }
    }
    if truncated {
        out.push_str("... (diff truncated)\n");
    }
    out
}

pub struct AxFindQuery<'a> {
    pub text: Option<&'a str>,
    pub any_of: &'a [String],
    pub role: Option<&'a str>,
    pub max_results: usize,
    pub context_siblings: usize,
}

pub struct AxFindResult {
    pub formatted: String,
    pub ref_map: HashMap<String, i64>,
    pub match_count: usize,
    pub total_matches: usize,
}

struct FlatAxItem<'a> {
    node_idx: usize,
    ancestor_path_id: usize,
    role: &'a str,
    backend_id: Option<i64>,
    is_actionable: bool,
}

fn is_landmark_context_role(role: &str) -> bool {
    matches!(
        role,
        "banner"
            | "navigation"
            | "main"
            | "contentinfo"
            | "complementary"
            | "region"
            | "form"
            | "dialog"
            | "alertdialog"
            | "table"
            | "grid"
            | "list"
            | "heading"
    )
}

#[inline]
fn contains_ignore_ascii_or_unicode(
    hay: &str,
    needle_lower: &str,
    hay_low_buf: &mut String,
) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if hay.is_ascii() && needle_lower.is_ascii() {
        let hb = hay.as_bytes();
        let nb = needle_lower.as_bytes();
        if nb.len() > hb.len() {
            return false;
        }
        return hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb));
    }
    if hay_low_buf.is_empty() {
        *hay_low_buf = hay.to_lowercase();
    }
    hay_low_buf.contains(needle_lower)
}

/// Search the entire visible AX tree (including collapsed chrome landmarks) by text,
/// multi-branch `any_of`, and/or ARIA role, returning compact context snippets with `[ref=eN]`.
pub fn find_in_ax_tree(
    nodes: &[Value],
    query: &AxFindQuery<'_>,
    registry: &mut RefRegistry,
) -> AxFindResult {
    const MAX_FIND_CHARS: usize = 24_000;
    if nodes.is_empty() {
        return AxFindResult {
            formatted: "(empty accessibility tree)".to_string(),
            ref_map: HashMap::new(),
            match_count: 0,
            total_matches: 0,
        };
    }

    let mut tree = ParsedAxTree::new(nodes);
    let mut items: Vec<FlatAxItem<'_>> = Vec::with_capacity((nodes.len() / 2).clamp(64, 4096));
    let mut visited = vec![false; nodes.len()];
    let mut path_pool: Vec<String> = vec!["page".to_string()];
    let mut landmark_stack: Vec<(usize, usize)> = Vec::with_capacity(8); // (depth_len, path_id)
    landmark_stack.push((0, 0));

    enum FindStep {
        Visit(usize),
        PopLandmark,
    }

    let mut stack: Vec<FindStep> = Vec::with_capacity(64);
    stack.push(FindStep::Visit(0));
    let mut active_segs: Vec<String> = Vec::with_capacity(4);
    let mut name_buf = String::with_capacity(128);
    let mut val_buf = String::with_capacity(128);

    while let Some(step) = stack.pop() {
        let idx = match step {
            FindStep::PopLandmark => {
                if !active_segs.is_empty() {
                    active_segs.pop();
                    landmark_stack.pop();
                }
                continue;
            }
            FindStep::Visit(i) => i,
        };

        if idx >= nodes.len() || visited[idx] {
            continue;
        }
        visited[idx] = true;
        let Some(p) = tree.get_or_parse(idx) else {
            continue;
        };
        if p.props.hidden() {
            continue;
        }

        let cur_path_id = landmark_stack.last().map(|&(_, pid)| pid).unwrap_or(0);
        let has_name = p.raw_name.is_some();
        let is_landmark = !p.ignored && is_landmark_context_role(p.role) && active_segs.len() < 4;

        let emit = !p.ignored
            && p.role != "InlineTextBox"
            && !matches!(p.role, "RootWebArea" | "document" | "WebArea")
            && (p.is_actionable || has_name || !is_structural_noise(p.role));

        if emit {
            items.push(FlatAxItem {
                node_idx: idx,
                ancestor_path_id: cur_path_id,
                role: p.role,
                backend_id: p.backend_id,
                is_actionable: p.is_actionable,
            });
        }

        if is_landmark {
            name_buf.clear();
            if let Some(rn) = p.raw_name {
                clean_inline_text_into(&mut name_buf, rn);
            }
            let seg = if name_buf.is_empty() {
                p.role.to_string()
            } else {
                format!("{} \"{}\"", p.role, name_buf)
            };
            active_segs.push(seg);
            let new_path_id = path_pool.len();
            path_pool.push(active_segs.join(" > "));
            landmark_stack.push((active_segs.len(), new_path_id));
            stack.push(FindStep::PopLandmark);
        }

        for &c_idx in tree.children_rev(&p) {
            stack.push(FindStep::Visit(c_idx as usize));
        }
    }

    let text_needle = query
        .text
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);
    let any_needles: Vec<String> = query
        .any_of
        .iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let role_needle = query.role.map(str::trim).filter(|s| !s.is_empty());

    let mut matched_indices: Vec<usize> = Vec::new();
    let need_hay = text_needle.is_some() || !any_needles.is_empty();
    let mut key_buf = String::with_capacity(128);
    let mut hay_low_buf = String::with_capacity(128);

    for (idx, item) in items.iter().enumerate() {
        if let Some(rn) = role_needle {
            if !item.role.eq_ignore_ascii_case(rn) {
                continue;
            }
        }
        if need_hay {
            let Some(p) = tree.get_or_parse(item.node_idx) else {
                continue;
            };
            name_buf.clear();
            if let Some(rn) = p.raw_name {
                clean_inline_text_into(&mut name_buf, rn);
            }
            val_buf.clear();
            if let Some(rv) = p.raw_value {
                clean_inline_text_into(&mut val_buf, rv);
            }
            write_formatted_ax_key(&mut key_buf, p.role, &name_buf, &val_buf, p.props);
            hay_low_buf.clear();
            if let Some(ref tn) = text_needle {
                if !contains_ignore_ascii_or_unicode(&key_buf, tn, &mut hay_low_buf) {
                    continue;
                }
            }
            if !any_needles.is_empty()
                && !any_needles
                    .iter()
                    .any(|n| contains_ignore_ascii_or_unicode(&key_buf, n, &mut hay_low_buf))
            {
                continue;
            }
        }
        matched_indices.push(idx);
    }

    let total_matches = matched_indices.len();
    let max_results = query.max_results.max(1);
    let shown_matches: Vec<usize> = matched_indices.into_iter().take(max_results).collect();
    let mut ref_map: HashMap<String, i64> = HashMap::new();

    if shown_matches.is_empty() {
        return AxFindResult {
            formatted: "(no matching elements found)".to_string(),
            ref_map,
            match_count: 0,
            total_matches: 0,
        };
    }

    let mut out = String::with_capacity(1024);
    for (m_no, &m_idx) in shown_matches.iter().enumerate() {
        let Some(matched_item) = items.get(m_idx) else {
            continue;
        };
        let header = format!(
            "### Match {} (path: {})\n",
            m_no + 1,
            path_pool[matched_item.ancestor_path_id]
        );
        if out.len() + header.len() > MAX_FIND_CHARS {
            out.push_str("... (results truncated)\n");
            break;
        }
        out.push_str(&header);

        let start = m_idx.saturating_sub(query.context_siblings);
        let end = (m_idx + query.context_siblings).min(items.len().saturating_sub(1));
        for ctx_idx in start..=end {
            let Some(item) = items.get(ctx_idx) else {
                continue;
            };
            let Some(p) = tree.get_or_parse(item.node_idx) else {
                continue;
            };
            name_buf.clear();
            if let Some(rn) = p.raw_name {
                clean_inline_text_into(&mut name_buf, rn);
            }
            val_buf.clear();
            if let Some(rv) = p.raw_value {
                clean_inline_text_into(&mut val_buf, rv);
            }
            write_formatted_ax_key(&mut key_buf, p.role, &name_buf, &val_buf, p.props);

            let prefix = if ctx_idx == m_idx { "> " } else { "  " };
            let ref_extra = if item.is_actionable {
                item.backend_id
                    .map(|bid| 7 + registry.get_or_assign_str(bid).len())
                    .unwrap_or(0)
            } else {
                0
            };
            let line_len = prefix.len() + key_buf.len() + ref_extra + 1;
            if out.len() + line_len > MAX_FIND_CHARS {
                out.push_str("... (results truncated)\n");
                break;
            }
            out.push_str(prefix);
            out.push_str(&key_buf);
            if item.is_actionable {
                if let Some(bid) = item.backend_id {
                    let ref_id = registry.get_or_assign_str(bid);
                    if !ref_map.contains_key(ref_id) {
                        ref_map.insert(ref_id.to_string(), bid);
                    }
                    out.push_str(" [ref=");
                    out.push_str(ref_id);
                    out.push(']');
                }
            }
            out.push('\n');
        }
        out.push('\n');
    }

    AxFindResult {
        formatted: out,
        ref_map,
        match_count: shown_matches.len(),
        total_matches,
    }
}

/// Resolve a live AX node's `backendDOMNodeId` at runtime by optional ARIA `role`,
/// optional accessible `text` (exact case-insensitive match preferred over substring),
/// and 0-based `nth` match index in tree order. Used by `browser_batch` to click/type
/// dynamically spawned menus, modals, or newly mounted controls without a round-trip.
pub fn resolve_ax_target_backend_id(
    nodes: &[Value],
    role: Option<&str>,
    text: Option<&str>,
    nth: usize,
) -> Option<i64> {
    if nodes.is_empty() {
        return None;
    }
    let role_want = role.map(str::trim).filter(|s| !s.is_empty());
    let text_want = text
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);
    if role_want.is_none() && text_want.is_none() {
        return None;
    }

    let mut tree = ParsedAxTree::new(nodes);

    // Scope to topmost active modal dialog when present (prevents clicking obscured background buttons).
    let detection = detect_topmost_modal(&mut tree);
    let walk_root = match detection.modal {
        Some(ref m) if m.interactive_count > 0 => m.root_idx,
        _ => 0,
    };

    struct Cand {
        backend_id: i64,
        actionable: bool,
        disabled: bool,
        exact_text: bool,
    }

    let mut cands: Vec<Cand> = Vec::with_capacity(16);
    let epoch = tree.next_epoch();
    let mut stack: Vec<usize> = Vec::with_capacity(64);
    stack.push(walk_root);
    let mut name_buf = String::with_capacity(128);

    while let Some(idx) = stack.pop() {
        if idx >= nodes.len() || tree.visited_epoch[idx] == epoch {
            continue;
        }
        tree.visited_epoch[idx] = epoch;
        let Some(p) = tree.get_or_parse(idx) else {
            continue;
        };
        if p.props.hidden() {
            continue;
        }

        if !p.ignored {
            if let Some(bid) = p.backend_id {
                let role_ok = match role_want {
                    Some(rw) => p.role.eq_ignore_ascii_case(rw),
                    None => !matches!(
                        p.role,
                        "RootWebArea" | "document" | "WebArea" | "InlineTextBox" | "StaticText"
                    ),
                };
                if role_ok {
                    name_buf.clear();
                    if let Some(rn) = p.raw_name {
                        clean_inline_text_into(&mut name_buf, rn);
                    }
                    let (text_ok, exact_text) = match text_want {
                        Some(ref tw) => {
                            let low = name_buf.to_lowercase();
                            if low == *tw {
                                (true, true)
                            } else if low.contains(tw) {
                                (true, false)
                            } else {
                                (false, false)
                            }
                        }
                        None => (true, true),
                    };
                    if text_ok {
                        cands.push(Cand {
                            backend_id: bid,
                            actionable: p.is_actionable,
                            disabled: p.props.disabled(),
                            exact_text,
                        });
                    }
                }
            }
        }

        for &c_idx in tree.children_rev(&p) {
            stack.push(c_idx as usize);
        }
    }

    // Lock onto the highest non-empty priority tier and index `nth` strictly within that tier
    // (never cross-fallback into substring or non-actionable tiers when `nth` is out of bounds).
    let tiers: [fn(&Cand) -> bool; 5] = [
        |c| c.actionable && !c.disabled && c.exact_text,
        |c| c.actionable && !c.disabled,
        |c| c.actionable && c.exact_text,
        |c| c.actionable,
        |_| true,
    ];
    for pred in tiers {
        if cands.iter().any(pred) {
            return cands
                .iter()
                .filter(|c| pred(c))
                .nth(nth)
                .map(|c| c.backend_id);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn compresses_ignored_nodes_and_assigns_interactive_refs() {
        let nodes = vec![
            json!({
                "nodeId": "AX-0",
                "ignored": false,
                "role": {"value": "RootWebArea"},
                "name": {"value": "Demo"},
                "childIds": ["AX-1"]
            }),
            json!({
                "nodeId": "AX-1",
                "ignored": true,
                "role": {"value": "none"},
                "childIds": ["AX-2", "AX-3"]
            }),
            json!({
                "nodeId": "AX-2",
                "backendDOMNodeId": 1002,
                "ignored": false,
                "role": {"value": "button"},
                "name": {"value": "Submit"},
                "childIds": []
            }),
            json!({
                "nodeId": "AX-3",
                "backendDOMNodeId": 1003,
                "ignored": false,
                "role": {"value": "textbox"},
                "name": {"value": "Email"},
                "childIds": []
            }),
        ];
        let snap = format_ax_tree(&nodes, 10_000);
        assert_eq!(snap.ref_map.get("e1"), Some(&1002));
        assert_eq!(snap.ref_map.get("e2"), Some(&1003));
        assert!(snap.yaml.contains("button \"Submit\" [ref=e1]"));
        assert!(snap.yaml.contains("textbox \"Email\" [ref=e2]"));
        assert!(!snap.looks_like_loading_shell);
        assert!(!snap.truncated);
    }

    #[test]
    fn detects_spa_loading_shell_and_plain_text_page_is_not_loading_shell_in_compact() {
        let loading_nodes = vec![
            json!({
                "nodeId": "AX-0",
                "ignored": false,
                "role": {"value": "RootWebArea"},
                "name": {"value": "https://x.com/test"},
                "childIds": ["AX-1"]
            }),
            json!({
                "nodeId": "AX-1",
                "ignored": false,
                "role": {"value": "generic"},
                "name": {"value": "Loading…"},
                "childIds": []
            }),
        ];
        let snap_loading = format_ax_tree(&loading_nodes, 10_000);
        assert!(snap_loading.looks_like_loading_shell);

        // Plain-text page with zero interactive elements must NOT trigger 2.5s loading settle in compact mode.
        let plain_nodes = vec![
            json!({
                "nodeId": "0",
                "ignored": false,
                "role": {"value": "RootWebArea"},
                "name": {"value": "Home"},
                "childIds": ["1"]
            }),
            json!({
                "nodeId": "1",
                "ignored": false,
                "role": {"value": "StaticText"},
                "name": {"value": "Hello"},
                "childIds": []
            }),
        ];
        let mut reg = RefRegistry::new();
        let snap_plain = format_ax_tree_with_options(
            &plain_nodes,
            10_000,
            SnapshotOptions {
                interactive_only: true,
                scope_modal: true,
                ..SnapshotOptions::default()
            },
            &mut reg,
        );
        assert!(!snap_plain.looks_like_loading_shell);

        let div_btn_nodes = vec![
            json!({
                "nodeId": "AX-0",
                "ignored": false,
                "role": {"value": "RootWebArea"},
                "name": {"value": "Dashboard"},
                "childIds": ["AX-1"]
            }),
            json!({
                "nodeId": "AX-1",
                "backendDOMNodeId": 2001,
                "ignored": false,
                "role": {"value": "generic"},
                "name": {"value": "笔记管理"},
                "properties": [{"name": "focusable", "value": {"value": true}}],
                "childIds": []
            }),
        ];
        let snap_div = format_ax_tree(&div_btn_nodes, 10_000);
        assert_eq!(snap_div.ref_map.get("e1"), Some(&2001));
        assert!(snap_div.yaml.contains("generic \"笔记管理\" [ref=e1]"));
        assert!(!snap_div.looks_like_loading_shell);
    }

    #[test]
    fn compact_mode_distills_flat_controls_and_preserves_alerts_and_aria_states() {
        let nodes = vec![
            json!({
                "nodeId": "0",
                "ignored": false,
                "role": {"value": "RootWebArea"},
                "name": {"value": "Orders"},
                "childIds": ["1", "2", "3", "4", "5", "6"]
            }),
            json!({
                "nodeId": "1",
                "ignored": false,
                "role": {"value": "StaticText"},
                "name": {"value": "Long marketing boilerplate paragraph that should be stripped"},
                "childIds": []
            }),
            json!({
                "nodeId": "2",
                "ignored": false,
                "role": {"value": "heading"},
                "name": {"value": "Checkout"},
                "childIds": []
            }),
            json!({
                "nodeId": "3",
                "ignored": false,
                "role": {"value": "alert"},
                "name": {"value": ""},
                "childIds": ["3a"]
            }),
            json!({
                "nodeId": "3a",
                "ignored": false,
                "role": {"value": "StaticText"},
                "name": {"value": "Coupon code is required"},
                "childIds": []
            }),
            json!({
                "nodeId": "4",
                "backendDOMNodeId": 401,
                "ignored": false,
                "role": {"value": "checkbox"},
                "name": {"value": "Accept terms"},
                "properties": [{"name": "checked", "value": {"value": "true"}}],
                "childIds": []
            }),
            json!({
                "nodeId": "5",
                "backendDOMNodeId": 402,
                "ignored": false,
                "role": {"value": "button"},
                "name": {"value": "Pay Now"},
                "properties": [{"name": "disabled", "value": {"value": true}}],
                "childIds": []
            }),
            json!({
                "nodeId": "6",
                "backendDOMNodeId": 403,
                "ignored": false,
                "role": {"value": "button"},
                "name": {"value": "Details"},
                "properties": [
                    {"name": "expanded", "value": {"value": true}},
                    {"name": "pressed", "value": {"value": "true"}}
                ],
                "childIds": []
            }),
        ];

        let mut reg = RefRegistry::new();
        let snap = format_ax_tree_with_options(
            &nodes,
            10_000,
            SnapshotOptions {
                interactive_only: true,
                scope_modal: true,
                ..SnapshotOptions::default()
            },
            &mut reg,
        );
        assert!(!snap.yaml.contains("marketing boilerplate"));
        assert!(snap.yaml.contains("- heading \"Checkout\""));
        assert!(snap.yaml.contains("- text: \"Coupon code is required\""));
        assert!(snap
            .yaml
            .contains("- checkbox \"Accept terms\" [checked] [ref=e1]"));
        assert!(snap
            .yaml
            .contains("- button \"Pay Now\" [disabled] [ref=e2]"));
        assert!(snap
            .yaml
            .contains("- button \"Details\" [expanded] [pressed] [ref=e3]"));
        for line in snap.yaml.lines() {
            assert!(line.starts_with("- "), "unexpected indent in: {}", line);
        }
    }

    #[test]
    fn focusable_tabindex_minus_one_modal_preserves_body_text_and_empty_modal_does_not_hijack() {
        // Real Radix/MUI/HeadlessUI modals set tabindex="-1" -> focusable=true on the dialog itself.
        let nodes = vec![
            json!({
                "nodeId": "0",
                "ignored": false,
                "role": {"value": "RootWebArea"},
                "childIds": ["bg1", "modal1", "empty_focusable_modal"]
            }),
            json!({
                "nodeId": "bg1",
                "backendDOMNodeId": 10,
                "ignored": false,
                "role": {"value": "button"},
                "name": {"value": "Background Action"},
                "childIds": []
            }),
            json!({
                "nodeId": "modal1",
                "backendDOMNodeId": 88,
                "ignored": false,
                "role": {"value": "dialog"},
                "name": {"value": "Confirm Payment"},
                "properties": [
                    {"name": "modal", "value": {"value": true}},
                    {"name": "focusable", "value": {"value": true}}
                ],
                "childIds": ["m_txt", "m_ok"]
            }),
            json!({
                "nodeId": "m_txt",
                "ignored": false,
                "role": {"value": "StaticText"},
                "name": {"value": "Charge $42.00 now?"},
                "childIds": []
            }),
            json!({
                "nodeId": "m_ok",
                "backendDOMNodeId": 99,
                "ignored": false,
                "role": {"value": "button"},
                "name": {"value": "Confirm"},
                "childIds": ["m_ok_txt"]
            }),
            json!({
                "nodeId": "m_ok_txt",
                "ignored": false,
                "role": {"value": "StaticText"},
                "name": {"value": "Confirm"},
                "childIds": []
            }),
            // Empty placeholder modal with tabindex="-1" must NOT hijack page scope.
            json!({
                "nodeId": "empty_focusable_modal",
                "backendDOMNodeId": 101,
                "ignored": false,
                "role": {"value": "dialog"},
                "name": {"value": "Empty Shell"},
                "properties": [
                    {"name": "modal", "value": {"value": true}},
                    {"name": "focusable", "value": {"value": true}}
                ],
                "childIds": []
            }),
        ];

        let mut reg = RefRegistry::new();
        let scoped = format_ax_tree_with_options(
            &nodes,
            10_000,
            SnapshotOptions {
                interactive_only: true,
                scope_modal: true,
                ..SnapshotOptions::default()
            },
            &mut reg,
        );
        assert_eq!(scoped.active_modal.as_deref(), Some("Confirm Payment"));
        assert!(scoped.modal_scoped);
        assert_eq!(scoped.obscured_interactive_count, 1);
        assert!(scoped.yaml.contains("- text: \"Charge $42.00 now?\""));
        assert!(scoped.yaml.contains("- button \"Confirm\" [ref=e1]"));
        assert!(!scoped.yaml.contains("- text: \"Confirm\""));
        assert!(!scoped.yaml.contains("Background Action"));
        // The dialog container itself must NOT consume a clickable ref.
        assert_eq!(scoped.ref_map.len(), 1);
        assert_eq!(scoped.ref_map.get("e1"), Some(&99));
    }

    #[test]
    fn deep_dom_nesting_does_not_stack_overflow_in_compact_or_full_mode() {
        // 3,000 nested ignored/generic wrapper divs + 1 leaf button at the bottom.
        let depth = 3_000usize;
        let mut nodes = Vec::with_capacity(depth + 2);
        nodes.push(json!({
            "nodeId": "n0",
            "ignored": false,
            "role": {"value": "RootWebArea"},
            "childIds": ["n1"]
        }));
        for i in 1..depth {
            nodes.push(json!({
                "nodeId": format!("n{}", i),
                "ignored": true,
                "role": {"value": "generic"},
                "childIds": [format!("n{}", i + 1)]
            }));
        }
        nodes.push(json!({
            "nodeId": format!("n{}", depth),
            "backendDOMNodeId": 7777,
            "ignored": false,
            "role": {"value": "button"},
            "name": {"value": "DeepLeaf"},
            "childIds": []
        }));

        let mut reg = RefRegistry::new();
        let snap = format_ax_tree_with_options(
            &nodes,
            10_000,
            SnapshotOptions {
                interactive_only: true,
                scope_modal: true,
                ..SnapshotOptions::default()
            },
            &mut reg,
        );
        assert!(snap.yaml.contains("- button \"DeepLeaf\" [ref=e1]"));
        assert_eq!(snap.ref_map.get("e1"), Some(&7777));
    }

    #[test]
    fn diff_handles_top_insertion_duplicate_labels_and_dom_remount_accurately() {
        let mut reg = RefRegistry::new();
        let opts = SnapshotOptions {
            interactive_only: true,
            scope_modal: true,
            ..SnapshotOptions::default()
        };
        let initial = vec![
            json!({
                "nodeId": "0",
                "ignored": false,
                "role": {"value": "RootWebArea"},
                "childIds": ["b1"]
            }),
            json!({
                "nodeId": "b1",
                "backendDOMNodeId": 500,
                "ignored": false,
                "role": {"value": "button"},
                "name": {"value": "Delete"},
                "childIds": []
            }),
        ];
        let snap1 = format_ax_tree_with_options(&initial, 10_000, opts, &mut reg);
        assert_eq!(snap1.ref_map.get("e1"), Some(&500));

        // 1. Insert a DUPLICATE-LABEL button ABOVE existing Delete:
        //    Existing node (500) keeps e1; new node (999) gets e2; diff MUST report + [ref=e2]!
        let dup_insert = vec![
            json!({
                "nodeId": "0",
                "ignored": false,
                "role": {"value": "RootWebArea"},
                "childIds": ["b_new", "b1"]
            }),
            json!({
                "nodeId": "b_new",
                "backendDOMNodeId": 999,
                "ignored": false,
                "role": {"value": "button"},
                "name": {"value": "Delete"},
                "childIds": []
            }),
            json!({
                "nodeId": "b1",
                "backendDOMNodeId": 500,
                "ignored": false,
                "role": {"value": "button"},
                "name": {"value": "Delete"},
                "childIds": []
            }),
        ];
        let snap2 = format_ax_tree_with_options(&dup_insert, 10_000, opts, &mut reg);
        let diff_dup = compute_snapshot_diff(&snap1.entries, &snap2.entries);
        assert_eq!(diff_dup.added.len(), 1);
        assert_eq!(diff_dup.added[0].rendered, "button \"Delete\" [ref=e2]");
        assert!(diff_dup.removed.is_empty());

        // 2. React remount replaces backendDOMNodeId 500 with 600 (same label!):
        //    Diff MUST report - old and + new [ref=e3] so agent gets the live ref.
        let remounted = vec![
            json!({
                "nodeId": "0",
                "ignored": false,
                "role": {"value": "RootWebArea"},
                "childIds": ["b_new", "b_remount"]
            }),
            json!({
                "nodeId": "b_new",
                "backendDOMNodeId": 999,
                "ignored": false,
                "role": {"value": "button"},
                "name": {"value": "Delete"},
                "childIds": []
            }),
            json!({
                "nodeId": "b_remount",
                "backendDOMNodeId": 600,
                "ignored": false,
                "role": {"value": "button"},
                "name": {"value": "Delete"},
                "childIds": []
            }),
        ];
        let snap3 = format_ax_tree_with_options(&remounted, 10_000, opts, &mut reg);
        let diff_remount = compute_snapshot_diff(&snap2.entries, &snap3.entries);
        assert_eq!(diff_remount.added.len(), 1);
        assert_eq!(diff_remount.added[0].rendered, "button \"Delete\" [ref=e3]");
        assert_eq!(diff_remount.removed, vec!["button \"Delete\"".to_string()]);
        assert_eq!(
            format_snapshot_diff(&diff_remount, 20),
            "... (diff truncated)\n"
        );
    }

    #[test]
    fn ref_registry_prunes_dead_nodes_above_cap_while_preserving_live_refs() {
        let mut reg = RefRegistry::new();
        for bid in 1..=(MAX_PERSISTENT_REFS as i64 + 50) {
            let _ = reg.get_or_assign(bid);
        }
        let mut live = HashMap::new();
        live.insert("e10".to_string(), 10);
        reg.prune_if_oversized(&live);
        assert_eq!(reg.get_or_assign(10), "e10");
        // Detached node 1 was pruned so re-seeing it allocates a fresh ref rather than leaking unbounded memory.
        assert_ne!(reg.get_or_assign(1), "e1");
    }

    #[test]
    fn modal_detection_traverses_ignored_wrapper_divs_and_respects_unscoped_mode() {
        let nodes = vec![
            json!({
                "nodeId": "0",
                "ignored": false,
                "role": {"value": "RootWebArea"},
                "childIds": ["bg", "wrapper"]
            }),
            json!({
                "nodeId": "bg",
                "backendDOMNodeId": 10,
                "ignored": false,
                "role": {"value": "button"},
                "name": {"value": "Background"},
                "childIds": []
            }),
            json!({
                "nodeId": "wrapper",
                "ignored": true,
                "role": {"value": "generic"},
                "childIds": ["dlg"]
            }),
            json!({
                "nodeId": "dlg",
                "ignored": false,
                "role": {"value": "alertdialog"},
                "name": {"value": "Delete Item"},
                "childIds": ["body_txt", "ok_btn"]
            }),
            json!({
                "nodeId": "body_txt",
                "ignored": false,
                "role": {"value": "StaticText"},
                "name": {"value": "Are you sure?"},
                "childIds": []
            }),
            json!({
                "nodeId": "ok_btn",
                "backendDOMNodeId": 20,
                "ignored": false,
                "role": {"value": "button"},
                "name": {"value": "Confirm"},
                "childIds": ["ok_txt"]
            }),
            json!({
                "nodeId": "ok_txt",
                "ignored": false,
                "role": {"value": "StaticText"},
                "name": {"value": "Confirm"},
                "childIds": []
            }),
        ];
        let mut reg = RefRegistry::new();
        let scoped = format_ax_tree_with_options(
            &nodes,
            10_000,
            SnapshotOptions {
                interactive_only: true,
                scope_modal: true,
                ..SnapshotOptions::default()
            },
            &mut reg,
        );
        assert_eq!(scoped.active_modal.as_deref(), Some("Delete Item"));
        assert!(scoped.modal_scoped);
        assert_eq!(scoped.obscured_interactive_count, 1);
        assert!(scoped.yaml.contains("- text: \"Are you sure?\""));
        assert!(scoped.yaml.contains("- button \"Confirm\" [ref=e1]"));
        assert!(!scoped.yaml.contains("- text: \"Confirm\""));
        assert!(!scoped.yaml.contains("Background"));

        // Negative control: scope_modal=false keeps background elements while still reporting active_modal.
        let mut reg2 = RefRegistry::new();
        let unscoped = format_ax_tree_with_options(
            &nodes,
            10_000,
            SnapshotOptions {
                interactive_only: false,
                scope_modal: false,
                ..SnapshotOptions::default()
            },
            &mut reg2,
        );
        assert_eq!(unscoped.active_modal.as_deref(), Some("Delete Item"));
        assert!(!unscoped.modal_scoped);
        assert!(unscoped.yaml.contains("Background"));
    }

    #[test]
    fn strips_pua_icons_uses_description_fallback_emits_required_and_collapses_chrome() {
        let nodes = vec![
            json!({
                "nodeId": "0",
                "ignored": false,
                "role": {"value": "RootWebArea"},
                "childIds": ["nav", "main"]
            }),
            json!({
                "nodeId": "nav",
                "ignored": false,
                "role": {"value": "navigation"},
                "name": {"value": "Global"},
                "childIds": ["nav_home", "nav_settings"]
            }),
            json!({
                "nodeId": "nav_home",
                "backendDOMNodeId": 101,
                "ignored": false,
                "role": {"value": "link"},
                "name": {"value": "Home"},
                "childIds": []
            }),
            json!({
                "nodeId": "nav_settings",
                "backendDOMNodeId": 102,
                "ignored": false,
                "role": {"value": "button"},
                "name": {"value": "\u{E8C8}"},
                "description": {"value": "Download CSV"},
                "childIds": []
            }),
            json!({
                "nodeId": "main",
                "ignored": false,
                "role": {"value": "main"},
                "childIds": ["email", "accept_btn"]
            }),
            json!({
                "nodeId": "email",
                "backendDOMNodeId": 201,
                "ignored": false,
                "role": {"value": "textbox"},
                "name": {"value": "\u{F35F}Work Email"},
                "properties": [{"name": "required", "value": {"value": true}}],
                "childIds": []
            }),
            json!({
                "nodeId": "accept_btn",
                "backendDOMNodeId": 202,
                "ignored": false,
                "role": {"value": "button"},
                "name": {"value": "Accept credit"},
                "childIds": []
            }),
        ];

        let mut reg = RefRegistry::new();
        let snap = format_ax_tree_with_options(
            &nodes,
            10_000,
            SnapshotOptions {
                interactive_only: true,
                scope_modal: true,
                collapse_chrome: true,
            },
            &mut reg,
        );
        assert!(snap
            .yaml
            .contains("textbox \"Work Email\" [required] [ref=e1]"));
        assert!(snap.yaml.contains("button \"Accept credit\" [ref=e2]"));
        assert!(snap
            .yaml
            .contains("navigation \"Global\" (2 controls collapsed"));
        assert!(!snap.yaml.contains("link \"Home\""));

        // `find_in_ax_tree` must still search inside collapsed chrome and recover description-based label.
        let mut reg_find = RefRegistry::new();
        let res_csv = find_in_ax_tree(
            &nodes,
            &AxFindQuery {
                text: Some("Download CSV"),
                any_of: &[],
                role: Some("button"),
                max_results: 5,
                context_siblings: 1,
            },
            &mut reg_find,
        );
        assert_eq!(res_csv.match_count, 1);
        assert!(res_csv
            .formatted
            .contains("button \"Download CSV\" [ref=e2]"));
        assert!(res_csv.formatted.contains("navigation \"Global\""));
        assert_eq!(res_csv.ref_map.get("e2"), Some(&102));

        // Negative control: page with ONLY navigation must NOT collapse navigation away!
        let nav_only = vec![
            json!({
                "nodeId": "0",
                "ignored": false,
                "role": {"value": "RootWebArea"},
                "childIds": ["nav"]
            }),
            json!({
                "nodeId": "nav",
                "ignored": false,
                "role": {"value": "navigation"},
                "name": {"value": "OnlyNav"},
                "childIds": ["nav_home"]
            }),
            json!({
                "nodeId": "nav_home",
                "backendDOMNodeId": 101,
                "ignored": false,
                "role": {"value": "link"},
                "name": {"value": "Home"},
                "childIds": []
            }),
        ];
        let mut reg_nav = RefRegistry::new();
        let snap_nav = format_ax_tree_with_options(
            &nav_only,
            10_000,
            SnapshotOptions {
                interactive_only: true,
                scope_modal: true,
                collapse_chrome: true,
            },
            &mut reg_nav,
        );
        assert!(snap_nav.yaml.contains("link \"Home\" [ref=e1]"));
    }

    #[test]
    fn find_preserves_oversized_registry_and_matches_unicode_case_insensitively() {
        let mut nodes = vec![json!({
            "nodeId": "0",
            "ignored": false,
            "role": {"value": "RootWebArea"},
            "childIds": ["u1", "u2"]
        })];
        nodes.push(json!({
            "nodeId": "u1",
            "backendDOMNodeId": 9001,
            "ignored": false,
            "role": {"value": "button"},
            "name": {"value": "Настройки профиля"},
            "childIds": []
        }));
        nodes.push(json!({
            "nodeId": "u2",
            "backendDOMNodeId": 9002,
            "ignored": false,
            "role": {"value": "link"},
            "name": {"value": "Übersicht"},
            "childIds": []
        }));

        let mut reg = RefRegistry::new();
        for bid in 1..=4200i64 {
            reg.get_or_assign(bid);
        }
        let existing_ref = reg.get_or_assign(42);
        let before_len = reg.backend_to_ref.len();
        assert!(before_len > 4096);

        let res_cyrillic = find_in_ax_tree(
            &nodes,
            &AxFindQuery {
                text: Some("настройки"),
                any_of: &[],
                role: None,
                max_results: 5,
                context_siblings: 0,
            },
            &mut reg,
        );
        assert_eq!(res_cyrillic.match_count, 1);
        assert!(res_cyrillic.formatted.contains("Настройки профиля"));
        assert!(
            reg.backend_to_ref.len() >= before_len,
            "find_in_ax_tree must not prune unrelated active refs from RefRegistry"
        );
        assert_eq!(reg.backend_to_ref.get(&42), Some(&existing_ref));

        let res_latin = find_in_ax_tree(
            &nodes,
            &AxFindQuery {
                text: Some("übersicht"),
                any_of: &[],
                role: None,
                max_results: 5,
                context_siblings: 0,
            },
            &mut reg,
        );
        assert_eq!(res_latin.match_count, 1);
        assert!(res_latin.formatted.contains("Übersicht"));
    }

    #[test]
    fn resolve_ax_target_prefers_exact_actionable_and_supports_nth_slot() {
        let nodes = vec![
            json!({"nodeId":"0","ignored":false,"role":{"value":"RootWebArea"},"childIds":["1","2","3","4","5"]}),
            json!({"nodeId":"1","backendDOMNodeId":10,"ignored":false,"role":{"value":"StaticText"},"name":{"value":"删除"},"childIds":[]}),
            json!({"nodeId":"2","backendDOMNodeId":20,"ignored":false,"role":{"value":"menuitem"},"name":{"value":"删除全部记录"},"childIds":[]}),
            json!({"nodeId":"3","backendDOMNodeId":30,"ignored":false,"role":{"value":"menuitem"},"name":{"value":"删除"},"childIds":[]}),
            json!({"nodeId":"4","backendDOMNodeId":40,"ignored":false,"role":{"value":"button"},"name":{"value":"更多"},"childIds":[]}),
            json!({"nodeId":"5","backendDOMNodeId":50,"ignored":false,"role":{"value":"button"},"name":{"value":"更多"},"childIds":[]}),
        ];
        // Exact match ("删除" = 30) wins over substring ("删除全部记录" = 20) and StaticText (10).
        assert_eq!(
            resolve_ax_target_backend_id(&nodes, Some("menuitem"), Some("删除"), 0),
            Some(30)
        );
        assert_eq!(
            resolve_ax_target_backend_id(&nodes, None, Some("删除"), 0),
            Some(30)
        );
        // Substring fallback works when exact isn't requested.
        assert_eq!(
            resolve_ax_target_backend_id(&nodes, Some("menuitem"), Some("全部"), 0),
            Some(20)
        );
        // nth selects second identical slot button ("更多").
        assert_eq!(
            resolve_ax_target_backend_id(&nodes, Some("button"), Some("更多"), 0),
            Some(40)
        );
        assert_eq!(
            resolve_ax_target_backend_id(&nodes, Some("button"), Some("更多"), 1),
            Some(50)
        );
        // Negative controls: out-of-range nth or empty criteria returns None.
        assert_eq!(
            resolve_ax_target_backend_id(&nodes, Some("button"), Some("更多"), 2),
            None
        );
        // Critical negative control: nth=1 on exact "删除" MUST NOT cross-fallback to "删除全部记录" (20)!
        assert_eq!(
            resolve_ax_target_backend_id(&nodes, Some("menuitem"), Some("删除"), 1),
            None
        );
        assert_eq!(resolve_ax_target_backend_id(&nodes, None, None, 0), None);

        // Active modal scopes away obscured background buttons + enabled beats disabled.
        let modal_nodes = vec![
            json!({"nodeId":"0","ignored":false,"role":{"value":"RootWebArea"},"childIds":["bg","dlg"]}),
            json!({"nodeId":"bg","backendDOMNodeId":11,"ignored":false,"role":{"value":"button"},"name":{"value":"删除"},"childIds":[]}),
            json!({
                "nodeId":"dlg",
                "ignored":false,
                "role":{"value":"alertdialog"},
                "name":{"value":"确认删除"},
                "childIds":["d_dis","d_ok"]
            }),
            json!({
                "nodeId":"d_dis",
                "backendDOMNodeId":98,
                "ignored":false,
                "role":{"value":"button"},
                "name":{"value":"删除"},
                "properties":[{"name":"disabled","value":{"value":true}}],
                "childIds":[]
            }),
            json!({
                "nodeId":"d_ok",
                "backendDOMNodeId":99,
                "ignored":false,
                "role":{"value":"button"},
                "name":{"value":"删除"},
                "childIds":[]
            }),
        ];
        assert_eq!(
            resolve_ax_target_backend_id(&modal_nodes, Some("button"), Some("删除"), 0),
            Some(99)
        );
    }

    fn make_synthetic_5000_ax_nodes() -> Vec<Value> {
        // Deterministic 5,000+ node complex SPA AXTree mixing:
        // - collapsed chrome landmarks (`navigation`, `banner`)
        // - hidden subtrees (`properties: hidden=true`)
        // - ignored generic wrappers
        // - interactive controls, StaticText, headings, and an optional active modal
        let mut nodes: Vec<Value> = Vec::with_capacity(5120);
        let mut root_children: Vec<String> = Vec::new();
        nodes.push(json!({
            "nodeId": "0",
            "ignored": false,
            "role": {"value": "RootWebArea"},
            "name": {"value": "Complex SPA"},
            "childIds": []
        }));

        let mut next_id: usize = 1;
        let alloc_id = |nid: &mut usize| -> String {
            let s = nid.to_string();
            *nid += 1;
            s
        };

        // Chrome navigation with 300 items
        let nav_idx = nodes.len();
        let nav_id = alloc_id(&mut next_id);
        nodes.push(json!({
            "nodeId": nav_id,
            "ignored": false,
            "role": {"value": "navigation"},
            "name": {"value": "Primary Nav"},
            "childIds": []
        }));
        root_children.push(nav_id);
        let mut nav_kids = Vec::with_capacity(300);
        for i in 0..300 {
            let id = alloc_id(&mut next_id);
            let bid = (10_000 + i) as i64;
            nodes.push(json!({
                "nodeId": id,
                "backendDOMNodeId": bid,
                "ignored": false,
                "role": {"value": "link"},
                "name": {"value": format!("Nav Link {}", i)},
                "childIds": []
            }));
            nav_kids.push(Value::String(id));
        }
        nodes[nav_idx]["childIds"] = Value::Array(nav_kids);

        // Hidden subtree with 1,000 nodes (must be pruned early)
        let hid_idx = nodes.len();
        let hid_id = alloc_id(&mut next_id);
        nodes.push(json!({
            "nodeId": hid_id,
            "ignored": false,
            "role": {"value": "generic"},
            "properties": [{"name": "hidden", "value": {"value": true}}],
            "childIds": []
        }));
        root_children.push(hid_id);
        let mut hid_kids = Vec::with_capacity(1000);
        for i in 0..1000 {
            let id = alloc_id(&mut next_id);
            nodes.push(json!({
                "nodeId": id,
                "backendDOMNodeId": (20_000 + i) as i64,
                "ignored": false,
                "role": {"value": "button"},
                "name": {"value": format!("Hidden Btn {}", i)},
                "childIds": []
            }));
            hid_kids.push(Value::String(id));
        }
        nodes[hid_idx]["childIds"] = Value::Array(hid_kids);

        // Main region with nested generic wrappers + rows (~3,700 nodes)
        let main_idx = nodes.len();
        let main_id = alloc_id(&mut next_id);
        nodes.push(json!({
            "nodeId": main_id,
            "ignored": false,
            "role": {"value": "main"},
            "name": {"value": "Dashboard"},
            "childIds": []
        }));
        root_children.push(main_id);
        let mut main_kids = Vec::new();
        for row in 0..740 {
            let wrap_idx = nodes.len();
            let wrap_id = alloc_id(&mut next_id);
            nodes.push(json!({
                "nodeId": wrap_id,
                "ignored": true,
                "role": {"value": "GenericContainer"},
                "childIds": []
            }));
            main_kids.push(Value::String(wrap_id));

            let h_id = alloc_id(&mut next_id);
            nodes.push(json!({
                "nodeId": h_id,
                "ignored": false,
                "role": {"value": if row % 20 == 0 { "heading" } else { "generic" }},
                "name": {"value": format!("Section {}", row)},
                "childIds": []
            }));
            let b_id = alloc_id(&mut next_id);
            nodes.push(json!({
                "nodeId": b_id,
                "backendDOMNodeId": (30_000 + row * 2) as i64,
                "ignored": false,
                "role": {"value": if row % 3 == 0 { "textbox" } else { "button" }},
                "name": {"value": format!("Action Item {} \u{E001}", row)},
                "properties": [
                    {"name": "focusable", "value": {"value": true}},
                    {"name": "disabled", "value": {"value": row % 17 == 0}}
                ],
                "childIds": []
            }));
            let t_id = alloc_id(&mut next_id);
            nodes.push(json!({
                "nodeId": t_id,
                "ignored": false,
                "role": {"value": "StaticText"},
                "name": {"value": format!("Label {}", row)},
                "childIds": []
            }));
            let i_id = alloc_id(&mut next_id);
            nodes.push(json!({
                "nodeId": i_id,
                "ignored": false,
                "role": {"value": "InlineTextBox"},
                "name": {"value": format!("Label {}", row)},
                "childIds": []
            }));
            nodes[wrap_idx]["childIds"] = json!([h_id, b_id, t_id, i_id]);
        }
        nodes[main_idx]["childIds"] = Value::Array(main_kids);
        nodes[0]["childIds"] = Value::Array(root_children.into_iter().map(Value::String).collect());
        nodes
    }

    fn fnv1a_hash(s: &str) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325;
        for b in s.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x100000001b3);
        }
        h
    }

    #[test]
    fn optimized_ax_5000_nodes_matches_pre_p2_golden_byte_for_byte() {
        let nodes = make_synthetic_5000_ax_nodes();
        let mut reg_c = RefRegistry::new();
        let snap_c = format_ax_tree_with_options(
            &nodes,
            200_000,
            SnapshotOptions {
                interactive_only: true,
                scope_modal: true,
                collapse_chrome: true,
            },
            &mut reg_c,
        );
        assert_eq!(snap_c.yaml.len(), 29612);
        assert_eq!(fnv1a_hash(&snap_c.yaml), 0xc3e3_8fb1_6d9f_d397);

        let mut reg_f = RefRegistry::new();
        let snap_f = format_ax_tree_with_options(
            &nodes,
            200_000,
            SnapshotOptions {
                interactive_only: false,
                scope_modal: false,
                collapse_chrome: false,
            },
            &mut reg_f,
        );
        assert_eq!(snap_f.yaml.len(), 80962);
        assert_eq!(fnv1a_hash(&snap_f.yaml), 0x05ff_0b26_6ab4_e1f9);

        let mut reg_find = RefRegistry::new();
        let found = find_in_ax_tree(
            &nodes,
            &AxFindQuery {
                text: Some("Action Item 500"),
                any_of: &[],
                role: Some("button"),
                max_results: 5,
                context_siblings: 2,
            },
            &mut reg_find,
        );
        assert_eq!(fnv1a_hash(&found.formatted), 0x6e20_a448_aae3_eb34);
        assert_eq!(
            resolve_ax_target_backend_id(&nodes, Some("button"), Some("Action Item 500"), 0),
            Some(31000)
        );
    }

    #[test]
    #[ignore]
    fn bench_ax_5000_nodes() {
        let nodes = make_synthetic_5000_ax_nodes();
        assert!(nodes.len() >= 5000, "nodes={}", nodes.len());

        let opts_compact = SnapshotOptions {
            interactive_only: true,
            scope_modal: true,
            collapse_chrome: true,
        };
        let opts_full = SnapshotOptions {
            interactive_only: false,
            scope_modal: false,
            collapse_chrome: false,
        };

        // Golden hash check
        let mut reg_c = RefRegistry::new();
        let snap_c = format_ax_tree_with_options(&nodes, 200_000, opts_compact, &mut reg_c);
        let mut reg_f = RefRegistry::new();
        let snap_f = format_ax_tree_with_options(&nodes, 200_000, opts_full, &mut reg_f);
        let mut reg_find = RefRegistry::new();
        let found = find_in_ax_tree(
            &nodes,
            &AxFindQuery {
                text: Some("Action Item 500"),
                any_of: &[],
                role: Some("button"),
                max_results: 5,
                context_siblings: 2,
            },
            &mut reg_find,
        );
        let resolved =
            resolve_ax_target_backend_id(&nodes, Some("button"), Some("Action Item 500"), 0);
        println!(
            "GOLDEN nodes={} compact_hash={:016x} compact_len={} full_hash={:016x} full_len={} find_hash={:016x} resolved={:?}",
            nodes.len(),
            fnv1a_hash(&snap_c.yaml),
            snap_c.yaml.len(),
            fnv1a_hash(&snap_f.yaml),
            snap_f.yaml.len(),
            fnv1a_hash(&found.formatted),
            resolved
        );

        let measure = |mut f: Box<dyn FnMut()>| -> (f64, f64) {
            for _ in 0..5 {
                f();
            }
            let mut times_us = Vec::with_capacity(40);
            for _ in 0..40 {
                let t0 = std::time::Instant::now();
                f();
                times_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
            }
            times_us.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let p50 = times_us[times_us.len() / 2];
            let p95 = times_us[(times_us.len() * 95) / 100];
            (p50, p95)
        };

        let (c_p50, c_p95) = measure(Box::new(|| {
            let mut r = RefRegistry::new();
            let s = format_ax_tree_with_options(&nodes, 200_000, opts_compact, &mut r);
            std::hint::black_box(s.yaml.len());
        }));
        let (f_p50, f_p95) = measure(Box::new(|| {
            let mut r = RefRegistry::new();
            let s = format_ax_tree_with_options(&nodes, 200_000, opts_full, &mut r);
            std::hint::black_box(s.yaml.len());
        }));
        let (find_p50, find_p95) = measure(Box::new(|| {
            let mut r = RefRegistry::new();
            let res = find_in_ax_tree(
                &nodes,
                &AxFindQuery {
                    text: Some("Action Item 500"),
                    any_of: &[],
                    role: Some("button"),
                    max_results: 5,
                    context_siblings: 2,
                },
                &mut r,
            );
            std::hint::black_box(res.formatted.len());
        }));
        let (res_p50, res_p95) = measure(Box::new(|| {
            let id =
                resolve_ax_target_backend_id(&nodes, Some("button"), Some("Action Item 500"), 0);
            std::hint::black_box(id);
        }));
        println!(
            "BENCH compact_us=({:.1},{:.1}) full_us=({:.1},{:.1}) find_us=({:.1},{:.1}) resolve_us=({:.1},{:.1})",
            c_p50, c_p95, f_p50, f_p95, find_p50, find_p95, res_p50, res_p95
        );
    }

    #[test]
    fn cached_ax_tree_200_rounds_incremental_delta_matches_full_tree_byte_for_byte() {
        let base_nodes = make_synthetic_5000_ax_nodes();
        let mut authoritative: Vec<Value> = base_nodes.clone();
        let mut id_map: HashMap<String, usize> = HashMap::with_capacity(authoritative.len());
        for (idx, n) in authoritative.iter().enumerate() {
            if let Some(nid) = n.get("nodeId").and_then(Value::as_str) {
                id_map.insert(nid.to_string(), idx);
            }
        }
        let mut cached = CachedAxTree::from_full_nodes(base_nodes, 1, 1, 1)
            .expect("valid initial CachedAxTree");

        let mut rng: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_rand = || -> u64 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let mut next_dynamic_id: usize = 60_000;
        let opts = SnapshotOptions {
            interactive_only: true,
            scope_modal: true,
            collapse_chrome: true,
        };

        for round in 1..=200u64 {
            let mut patch: Vec<Value> = Vec::new();
            let mode = next_rand() % 4;
            match mode {
                0 => {
                    for _ in 0..3 {
                        let target_idx = 1304 + ((next_rand() as usize) % 700) * 5 + 2;
                        if target_idx < authoritative.len() {
                            authoritative[target_idx]["name"]["value"] =
                                Value::String(format!("Updated Action {}_{}", round, target_idx));
                            authoritative[target_idx]["properties"] = json!([
                                {"name": "focusable", "value": {"value": true}},
                                {"name": "expanded", "value": {"value": round % 2 == 0}}
                            ]);
                            patch.push(authoritative[target_idx].clone());
                        }
                    }
                }
                1 => {
                    let main_idx = *id_map.get("1303").expect("main region");
                    let new_nid = format!("dyn_{}", next_dynamic_id);
                    let new_bid = (90_000 + next_dynamic_id) as i64;
                    next_dynamic_id += 1;
                    let new_node = json!({
                        "nodeId": new_nid,
                        "backendDOMNodeId": new_bid,
                        "ignored": false,
                        "role": {"value": "button"},
                        "name": {"value": format!("DynamicMenu {}", round)},
                        "childIds": []
                    });
                    let idx = authoritative.len();
                    authoritative.push(new_node.clone());
                    id_map.insert(new_nid.clone(), idx);
                    if let Some(arr) = authoritative[main_idx]["childIds"].as_array_mut() {
                        arr.push(Value::String(new_nid));
                    }
                    patch.push(new_node);
                    patch.push(authoritative[main_idx].clone());
                }
                2 => {
                    let main_idx = *id_map.get("1303").expect("main region");
                    if let Some(arr) = authoritative[main_idx]["childIds"].as_array_mut() {
                        if arr.len() > 740 {
                            arr.pop();
                            patch.push(authoritative[main_idx].clone());
                        }
                    }
                }
                _ => {
                    let modal_nid = "dlg_live".to_string();
                    let modal_btn_nid = "dlg_live_btn".to_string();
                    if !id_map.contains_key(&modal_nid) {
                        let btn_node = json!({
                            "nodeId": modal_btn_nid,
                            "backendDOMNodeId": 888_888,
                            "ignored": false,
                            "role": {"value": "button"},
                            "name": {"value": "Confirm Live Modal"},
                            "childIds": []
                        });
                        let dlg_node = json!({
                            "nodeId": modal_nid,
                            "ignored": false,
                            "role": {"value": "alertdialog"},
                            "name": {"value": "Live Security Check"},
                            "childIds": [modal_btn_nid]
                        });
                        let bi = authoritative.len();
                        authoritative.push(btn_node.clone());
                        id_map.insert("dlg_live_btn".to_string(), bi);
                        let di = authoritative.len();
                        authoritative.push(dlg_node.clone());
                        id_map.insert(modal_nid.clone(), di);
                        if let Some(rk) = authoritative[0]["childIds"].as_array_mut() {
                            rk.push(Value::String(modal_nid));
                        }
                        patch.push(btn_node);
                        patch.push(dlg_node);
                        patch.push(authoritative[0].clone());
                    } else {
                        let di = id_map[&modal_nid];
                        let hidden = round % 2 == 1;
                        authoritative[di]["properties"] = json!([
                            {"name": "hidden", "value": {"value": hidden}}
                        ]);
                        patch.push(authoritative[di].clone());
                    }
                }
            }

            if patch.is_empty() {
                continue;
            }
            assert!(cached.apply_nodes_updated(
                std::slice::from_ref(&patch),
                round + 1,
                1,
                round + 1
            ));

            if round % 25 == 0 {
                assert!(cached.gc_unreachable());
                let mut reg_full = RefRegistry::new();
                let mut reg_inc = RefRegistry::new();
                let full_snap =
                    format_ax_tree_with_options(&authoritative, 200_000, opts, &mut reg_full);
                let inc_snap =
                    format_ax_tree_with_options(cached.nodes(), 200_000, opts, &mut reg_inc);
                assert_eq!(inc_snap.yaml, full_snap.yaml, "mismatch at round {}", round);
                assert_eq!(inc_snap.ref_map, full_snap.ref_map);
                assert_eq!(inc_snap.active_modal, full_snap.active_modal);
            }
        }

        let bad_patch = vec![json!({
            "nodeId": "0",
            "ignored": false,
            "role": {"value": "RootWebArea"},
            "childIds": ["missing_ghost_child"]
        })];
        assert!(!cached.apply_nodes_updated(&[bad_patch], 999, 1, 999));
    }

    #[test]
    fn compact_mode_counts_omitted_static_text_without_counting_button_labels() {
        let nodes = vec![
            json!({"nodeId": "0", "ignored": false, "role": {"value": "RootWebArea"}, "childIds": ["1", "2", "3", "4", "5"]}),
            json!({"nodeId": "1", "ignored": false, "role": {"value": "heading"}, "name": {"value": "Member A"}, "childIds": ["1a"]}),
            json!({"nodeId": "1a", "ignored": false, "role": {"value": "StaticText"}, "name": {"value": "Member A"}}),
            json!({"nodeId": "2", "ignored": false, "role": {"value": "button"}, "name": {"value": "Connect"}, "backendDOMNodeId": 10, "childIds": ["2a"]}),
            json!({"nodeId": "2a", "ignored": false, "role": {"value": "StaticText"}, "name": {"value": "Connect"}}),
            json!({"nodeId": "3", "ignored": false, "role": {"value": "StaticText"}, "name": {"value": "Shanghai"}}),
            json!({"nodeId": "4", "ignored": false, "role": {"value": "StaticText"}, "name": {"value": "Brand Founder"}}),
            json!({"nodeId": "5", "ignored": false, "role": {"value": "StaticText"}, "name": {"value": "Consumer Goods"}}),
        ];
        let mut reg = RefRegistry::new();
        let compact = format_ax_tree_with_options(
            &nodes,
            32_000,
            SnapshotOptions {
                interactive_only: true,
                scope_modal: true,
                collapse_chrome: true,
            },
            &mut reg,
        );
        assert_eq!(compact.omitted_static_text_count, 3);
        let full = format_ax_tree_with_options(
            &nodes,
            32_000,
            SnapshotOptions {
                interactive_only: false,
                scope_modal: true,
                collapse_chrome: true,
            },
            &mut reg,
        );
        assert_eq!(full.omitted_static_text_count, 0);
    }
}
