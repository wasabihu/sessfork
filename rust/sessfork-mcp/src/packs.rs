//! Orthogonal MCP Capability Packs (`PackId`, `PackSet`, `SchemaStyle`, `PackState`, `McpSession`).
//!
//! Keeps all capability-pack selection, preset expansion, fail-closed `--deny-packs` enforcement,
//! and dynamic `browser_load_pack` state transitions inside the MCP protocol layer with zero
//! changes to `browser.rs` and zero heap allocation on hot-path pack checks (`u16` bitmask).

/// Legacy `--toolset full|core` selector kept 100% backward-compatible inside the MCP pack layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ToolsetMode {
    #[default]
    Full,
    Core,
}

impl ToolsetMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "full" => Ok(Self::Full),
            "core" => Ok(Self::Core),
            other => Err(format!(
                "invalid toolset '{}': expected 'full' or 'core'",
                other
            )),
        }
    }
}

/// Orthogonal MCP capability packs covering all 27 tools (9 disjoint Tool Packs) plus 1
/// startup-immutable cross-cutting Policy Pack (`Guard`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum PackId {
    Core = 0,
    Extract = 1,
    Forms = 2,
    Batch = 3,
    Network = 4,
    Eval = 5,
    Handoff = 6,
    Trace = 7,
    WebMcp = 8,
    Guard = 9,
}

impl PackId {
    /// All 9 disjoint tool packs in canonical display/serialization order.
    pub const ALL_TOOL_PACKS: [Self; 9] = [
        Self::Core,
        Self::Extract,
        Self::Forms,
        Self::Batch,
        Self::Network,
        Self::Eval,
        Self::Handoff,
        Self::Trace,
        Self::WebMcp,
    ];

    /// All 10 packs (9 tool packs + `guard` policy pack) in canonical order.
    pub const ALL_PACKS: [Self; 10] = [
        Self::Core,
        Self::Extract,
        Self::Forms,
        Self::Batch,
        Self::Network,
        Self::Eval,
        Self::Handoff,
        Self::Trace,
        Self::WebMcp,
        Self::Guard,
    ];

    pub const fn bit(self) -> u16 {
        1u16 << (self as u8)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Extract => "extract",
            Self::Forms => "forms",
            Self::Batch => "batch",
            Self::Network => "network",
            Self::Eval => "eval",
            Self::Handoff => "handoff",
            Self::Trace => "trace",
            Self::WebMcp => "webmcp",
            Self::Guard => "guard",
        }
    }

    pub const fn is_policy(self) -> bool {
        matches!(self, Self::Guard)
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::Core => "Core navigation, AX snapshot/find, click/type/key, tabs, and close (always enabled)",
            Self::Extract => "Markdown/table extraction, concurrent URL scouting, and PNG screenshots",
            Self::Forms => "Structured form inspection, atomic multi-field fill, and sandboxed file uploads",
            Self::Batch => "1..12 step action batches, SitePlaybook replay, and condition/download waits",
            Self::Network => "Redacted XHR/Fetch inspection, 2KB JSON shapes, and console log messages",
            Self::Eval => "Frame enumeration and controlled JavaScript evaluation (high-risk isolation)",
            Self::Handoff => "Human-in-the-loop headed Chrome handoff and storageState hot-reload",
            Self::Trace => "In-memory redacted flight recorder, site hints, and SitePlaybook promotion",
            Self::WebMcp => "Page-native WebMCP tool discovery and direct zero-click invocation",
            Self::Guard => "Startup-immutable destructive action guardrail (equivalent to --guard-destructive)",
        }
    }

    /// Layout-aware description: zero-layout mode hides `browser_take_screenshot`, so `extract`
    /// must not advertise screenshots there.
    pub const fn description_for_mode(self, layout_supported: bool) -> &'static str {
        match self {
            Self::Extract if !layout_supported => "Markdown/table extraction and concurrent URL scouting",
            other => other.description(),
        }
    }

    /// Exact disjoint list of MCP tools belonging to this pack.
    pub const fn tools(self) -> &'static [&'static str] {
        match self {
            Self::Core => &[
                "browser_navigate",
                "browser_navigate_back",
                "browser_snapshot",
                "browser_find",
                "browser_click",
                "browser_type",
                "browser_press_key",
                "browser_tabs",
                "browser_close",
            ],
            Self::Extract => &[
                "browser_extract_markdown",
                "browser_extract_table",
                "browser_scout",
                "browser_take_screenshot",
            ],
            Self::Forms => &[
                "browser_inspect_forms",
                "browser_fill_form",
                "browser_file_upload",
            ],
            Self::Batch => &["browser_batch", "browser_wait_for"],
            Self::Network => &["browser_network", "browser_console_messages"],
            Self::Eval => &["browser_frames", "browser_evaluate"],
            Self::Handoff => &["browser_handoff", "browser_set_storage_state"],
            Self::Trace => &["browser_trace"],
            Self::WebMcp => &["browser_webmcp_list", "browser_webmcp_call"],
            Self::Guard => &[],
        }
    }

    pub fn parse_single(raw: &str) -> Result<Self, String> {
        let low = raw.trim().to_ascii_lowercase();
        match low.as_str() {
            "core" => Ok(Self::Core),
            "extract" => Ok(Self::Extract),
            "forms" => Ok(Self::Forms),
            "batch" => Ok(Self::Batch),
            "network" => Ok(Self::Network),
            "eval" => Ok(Self::Eval),
            "handoff" => Ok(Self::Handoff),
            "trace" => Ok(Self::Trace),
            "webmcp" => Ok(Self::WebMcp),
            "guard" => Ok(Self::Guard),
            other => Err(format!(
                "unknown pack '{other}' (expected one of: core, extract, forms, batch, network, eval, handoff, trace, webmcp, guard)"
            )),
        }
    }
}

/// Exhaustive 27-tool to `PackId` mapping (0 orphans, 0 duplicates).
pub fn tool_pack(name: &str) -> Option<PackId> {
    match name {
        "browser_navigate"
        | "browser_navigate_back"
        | "browser_snapshot"
        | "browser_find"
        | "browser_click"
        | "browser_type"
        | "browser_press_key"
        | "browser_tabs"
        | "browser_close" => Some(PackId::Core),
        "browser_extract_markdown"
        | "browser_extract_table"
        | "browser_scout"
        | "browser_take_screenshot" => Some(PackId::Extract),
        "browser_inspect_forms" | "browser_fill_form" | "browser_file_upload" => {
            Some(PackId::Forms)
        }
        "browser_batch" | "browser_wait_for" => Some(PackId::Batch),
        "browser_network" | "browser_console_messages" => Some(PackId::Network),
        "browser_frames" | "browser_evaluate" => Some(PackId::Eval),
        "browser_handoff" | "browser_set_storage_state" => Some(PackId::Handoff),
        "browser_trace" => Some(PackId::Trace),
        "browser_webmcp_list" | "browser_webmcp_call" => Some(PackId::WebMcp),
        _ => None,
    }
}

/// Concise 1-line inline parameter card for Tier 2 MCP clients that ignore `list_changed`
/// notifications but allow invoking tools outside the initial `tools/list` snapshot.
/// Omits `trusted?` when layout rendering / real CDP mouse events are unavailable.
pub fn tool_inline_param_card_for_mode(name: &str, trusted_supported: bool) -> Option<&'static str> {
    match name {
        "browser_navigate" => {
            Some("browser_navigate(url, snapshot?, compact?, waitUntil?, timeoutMs?, waitForText?, waitForTextGone?, waitForAnyText[]?, extract?, newTab?, tabId?)")
        }
        "browser_navigate_back" => Some("browser_navigate_back(tabId?)"),
        "browser_snapshot" => {
            Some("browser_snapshot(ref?, maxChars?, compact?, diff?, scopeModal?, includeChrome?, tabId?)")
        }
        "browser_find" => Some("browser_find(text?, anyOf[]?, role?, maxResults?, tabId?)"),
        "browser_click" => Some(if trusted_supported {
            "browser_click(ref?, selector?, trusted?, settleMs?, snapshot?, compact?, diff?, extract?, tabId?)"
        } else {
            "browser_click(ref?, selector?, settleMs?, snapshot?, compact?, diff?, extract?, tabId?)"
        }),
        "browser_type" => {
            Some("browser_type(text, ref?, selector?, clear?, submit?, snapshot?, compact?, diff?, tabId?)")
        }
        "browser_press_key" => {
            Some("browser_press_key(key, compact?, diff?, scopeModal?, tabId?)")
        }
        "browser_tabs" => {
            Some("browser_tabs(action?=list|new|select|close, index?, tabId?, isolatedContext?, profile?)")
        }
        "browser_close" => Some("browser_close()"),
        "browser_extract_markdown" => {
            Some("browser_extract_markdown(selector?, mainOnly?, cursor?, maxChars?, tabId?)")
        }
        "browser_extract_table" => {
            Some("browser_extract_table(selector?, tableIndex?, filterText?, maxRows?, maxChars?, tabId?)")
        }
        "browser_scout" => {
            Some("browser_scout(urls[], timeoutMs?, waitUntil?, extract?=forms|markdown|summary, maxCharsPerUrl?, isolatedContext?)")
        }
        "browser_take_screenshot" => {
            trusted_supported.then_some("browser_take_screenshot(filename?, tabId?)")
        }
        "browser_inspect_forms" => Some("browser_inspect_forms(selector?, tabId?)"),
        "browser_fill_form" => {
            Some("browser_fill_form(fields=[{ref|selector|label,mode?,value?,checked?,optionLabel?,valueFromFile?,waitAfterMs?}]?, uploads=[{ref?,selector?,paths[]}]?, submit?, settleMs?, scrollToSubmit?, tabId?)")
        }
        "browser_file_upload" => {
            Some("browser_file_upload(paths[], ref?, selector?, compact?, diff?, scopeModal?, tabId?)")
        }
        "browser_batch" => {
            Some("browser_batch(steps[]?, playbook?, params?, savePlaybook?, snapshot?, compact?, diff?, scopeModal?, tabId?)")
        }
        "browser_wait_for" => {
            Some("browser_wait_for(text?, textGone?, anyText[]?, download?, time?, snapshot?, tabId?)")
        }
        "browser_network" => {
            Some("browser_network(filter?, requestId?, includeStatic?, maxEntries?, maxShapeBytes?, clear?, tabId?)")
        }
        "browser_console_messages" => Some("browser_console_messages(tabId?)"),
        "browser_frames" => Some("browser_frames(tabId?)"),
        "browser_evaluate" => {
            Some("browser_evaluate(function?|expression?, frameId?, allowCrossOrigin?, expectedOrigin?, tabId?)")
        }
        "browser_handoff" => {
            Some("browser_handoff(action=start|fill|status|complete|cancel, handoffId?, reason?, persist?, allowDomains[]?, fields=[{ref|selector|label,mode?,value?,checked?,optionLabel?}]?, uploads=[{ref?,selector?,paths[]}]?, scrollToSubmit?, replaceExisting?, carryDomState?, compact?, scopeModal?, tabId?)")
        }
        "browser_set_storage_state" => Some("browser_set_storage_state(filename, tabId?)"),
        "browser_trace" => {
            Some("browser_trace(action?=summary|save|start|stop|clear|promote_playbook|set_site_hint|delete_playbook|clear_site_hint, last?, playbookId?, playbookName?, host?, wait?, comboboxAliases?, knownCaptcha?, tabId?)")
        }
        "browser_webmcp_list" => Some("browser_webmcp_list(frameId?, waitMs?, tabId?)"),
        "browser_webmcp_call" => {
            Some("browser_webmcp_call(name, arguments?, frameId?, confirm?, timeoutMs?, tabId?)")
        }
        _ => None,
    }
}

/// Zero-allocation `u16` bitmask of capability packs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PackSet(u16);

impl PackSet {
    pub const EMPTY: Self = Self(0);
    pub const CORE_ONLY: Self = Self(PackId::Core.bit());
    /// Bitmask containing all 9 tool packs (bits 0..=8; excludes Policy Pack `Guard`).
    pub const ALL_TOOL_PACKS: Self = Self(
        PackId::Core.bit()
            | PackId::Extract.bit()
            | PackId::Forms.bit()
            | PackId::Batch.bit()
            | PackId::Network.bit()
            | PackId::Eval.bit()
            | PackId::Handoff.bit()
            | PackId::Trace.bit()
            | PackId::WebMcp.bit(),
    );

    pub const fn from_pack(pack: PackId) -> Self {
        Self(pack.bit())
    }

    pub const fn contains(self, pack: PackId) -> bool {
        (self.0 & pack.bit()) != 0
    }

    /// Inserts `pack`, returning `true` iff the bitmask actually changed.
    pub fn insert(&mut self, pack: PackId) -> bool {
        let before = self.0;
        self.0 |= pack.bit();
        self.0 != before
    }

    /// Removes `pack`, returning `true` iff the bitmask actually changed.
    pub fn remove(&mut self, pack: PackId) -> bool {
        let before = self.0;
        self.0 &= !pack.bit();
        self.0 != before
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Format contained tool packs (and optionally `guard`) as a canonical comma-separated string.
    pub fn format_csv(self) -> String {
        let mut out = String::new();
        for p in PackId::ALL_PACKS {
            if self.contains(p) {
                if !out.is_empty() {
                    out.push(',');
                }
                out.push_str(p.as_str());
            }
        }
        out
    }
}

/// Controls whether `tools/list` emits compact or full verbose tool schemas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SchemaStyle {
    /// `--packs` defaults to `Compact`; legacy `--toolset full` defaults to `Full`;
    /// legacy `--toolset core` preserves exact `core_tools_manifest()` behavior.
    #[default]
    Auto,
    Compact,
    Full,
}

impl SchemaStyle {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "compact" => Ok(Self::Compact),
            "full" => Ok(Self::Full),
            other => Err(format!(
                "invalid schema style '{other}': expected 'auto', 'compact', or 'full'"
            )),
        }
    }
}

/// Parsed result of `--packs <csv|all|preset>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedPacks {
    /// Active tool packs (always includes `PackId::Core`; never contains `PackId::Guard`).
    pub tool_packs: PackSet,
    /// True when the specification explicitly included `guard` or a preset containing `guard` (e.g. `triage`).
    pub guard_policy: bool,
}

/// Parse `--packs` / `SESSFORK_MCP_PACKS` (presets + comma-separated pack names, fail-closed).
pub fn parse_packs_spec(raw: &str) -> Result<ParsedPacks, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "invalid --packs '': expected comma-separated pack names or preset (minimal, research, triage, automation, all)"
                .to_string(),
        );
    }

    let mut tool_packs = PackSet::CORE_ONLY;
    let mut guard_policy = false;

    for part in trimmed.split(',') {
        let tok = part.trim().to_ascii_lowercase();
        if tok.is_empty() {
            return Err(format!(
                "invalid --packs '{raw}': empty pack entry in comma-separated list"
            ));
        }
        match tok.as_str() {
            "minimal" => {
                tool_packs.insert(PackId::Core);
            }
            "research" => {
                tool_packs.insert(PackId::Core);
                tool_packs.insert(PackId::Extract);
            }
            "triage" => {
                tool_packs.insert(PackId::Core);
                tool_packs.insert(PackId::Extract);
                tool_packs.insert(PackId::Handoff);
                guard_policy = true;
            }
            "automation" => {
                tool_packs.insert(PackId::Core);
                tool_packs.insert(PackId::Forms);
                tool_packs.insert(PackId::Batch);
                tool_packs.insert(PackId::Handoff);
            }
            "all" => {
                tool_packs = tool_packs.union(PackSet::ALL_TOOL_PACKS);
            }
            _ => {
                let pack =
                    PackId::parse_single(&tok).map_err(|e| format!("invalid --packs: {e}"))?;
                if pack.is_policy() {
                    guard_policy = true;
                } else {
                    tool_packs.insert(pack);
                }
            }
        }
    }

    Ok(ParsedPacks {
        tool_packs,
        guard_policy,
    })
}

/// Parse `--deny-packs` / `SESSFORK_MCP_DENY_PACKS` (fail-closed; rejects `core`, `guard`, and unknown packs).
pub fn parse_deny_packs_spec(raw: &str) -> Result<PackSet, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "invalid --deny-packs '': expected comma-separated optional pack names (e.g. eval,webmcp)"
                .to_string(),
        );
    }

    let mut denied = PackSet::EMPTY;
    for part in trimmed.split(',') {
        let tok = part.trim().to_ascii_lowercase();
        if tok.is_empty() {
            return Err(format!(
                "invalid --deny-packs '{raw}': empty pack entry in comma-separated list"
            ));
        }
        let pack = PackId::parse_single(&tok).map_err(|e| format!("invalid --deny-packs: {e}"))?;
        if pack == PackId::Core {
            return Err(
                "invalid --deny-packs: pack 'core' is required and cannot be denied".to_string(),
            );
        }
        if pack == PackId::Guard {
            return Err(
                "invalid --deny-packs: policy pack 'guard' cannot be denied (use --no-guard-destructive instead)"
                    .to_string(),
            );
        }
        denied.insert(pack);
    }

    Ok(denied)
}

/// Strict fail-closed boolean parser for CLI flags and env vars (`--dynamic-packs`, `SESSFORK_MCP_DYNAMIC_PACKS`).
pub fn parse_bool_flag(raw: &str, name: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(format!(
            "invalid {name} '{other}': expected true/false/1/0/yes/no/on/off"
        )),
    }
}

/// Result of applying a dynamic `enable` or `disable` mutation to `PackState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackMutation {
    pub changed: bool,
    pub changed_packs: Vec<PackId>,
    pub unchanged_packs: Vec<PackId>,
}

/// Protocol-layer capability pack state (never stored in `BrowserManager`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackState {
    // INVARIANT: `active_packs` always contains `PackId::Core` and is disjoint from `denied_packs`
    // and never contains `PackId::Guard`.
    active_packs: PackSet,
    // INVARIANT: `denied_packs` never contains `PackId::Core` or `PackId::Guard`.
    denied_packs: PackSet,
    dynamic_packs: bool,
    schema_style: SchemaStyle,
    explicit_packs: bool,
    legacy_core_manifest: bool,
    started_from_legacy_core: bool,
    disabled_legacy_packs: PackSet,
    guard_policy_enabled: bool,
}

impl PackState {
    #[cfg(test)]
    pub fn from_legacy_toolset(mode: ToolsetMode) -> Self {
        Self::new_legacy(mode, PackSet::EMPTY, false, SchemaStyle::Auto, false)
    }

    pub fn new_legacy(
        mode: ToolsetMode,
        denied_packs: PackSet,
        dynamic_packs: bool,
        schema_style: SchemaStyle,
        guard_policy_enabled: bool,
    ) -> Self {
        let safe_denied = denied_packs
            .without(PackSet::from_pack(PackId::Core))
            .without(PackSet::from_pack(PackId::Guard));
        let (active, legacy_core) = match mode {
            ToolsetMode::Full => (PackSet::ALL_TOOL_PACKS.without(safe_denied), false),
            ToolsetMode::Core => (PackSet::CORE_ONLY, true),
        };
        Self {
            active_packs: active,
            denied_packs: safe_denied,
            dynamic_packs,
            schema_style,
            explicit_packs: false,
            legacy_core_manifest: legacy_core,
            started_from_legacy_core: legacy_core,
            disabled_legacy_packs: PackSet::EMPTY,
            guard_policy_enabled,
        }
    }

    pub fn new_explicit(
        requested_packs: PackSet,
        denied_packs: PackSet,
        dynamic_packs: bool,
        schema_style: SchemaStyle,
        guard_policy_enabled: bool,
    ) -> Self {
        let safe_denied = denied_packs
            .without(PackSet::from_pack(PackId::Core))
            .without(PackSet::from_pack(PackId::Guard));
        let active = requested_packs
            .union(PackSet::CORE_ONLY)
            .without(PackSet::from_pack(PackId::Guard))
            .without(safe_denied);
        Self {
            active_packs: active,
            denied_packs: safe_denied,
            dynamic_packs,
            schema_style,
            explicit_packs: true,
            legacy_core_manifest: false,
            started_from_legacy_core: false,
            disabled_legacy_packs: PackSet::EMPTY,
            guard_policy_enabled,
        }
    }

    pub const fn active_packs(&self) -> PackSet {
        self.active_packs
    }

    pub const fn denied_packs(&self) -> PackSet {
        self.denied_packs
    }

    pub const fn dynamic_packs(&self) -> bool {
        self.dynamic_packs
    }

    pub const fn schema_style(&self) -> SchemaStyle {
        self.schema_style
    }

    pub const fn uses_legacy_core_manifest(&self) -> bool {
        self.legacy_core_manifest
    }

    pub const fn started_from_legacy_core(&self) -> bool {
        self.started_from_legacy_core
    }

    pub const fn disabled_legacy_packs(&self) -> PackSet {
        self.disabled_legacy_packs
    }

    /// Resolves `SchemaStyle::Auto` into whether compact schemas should be emitted.
    pub const fn use_compact_schemas(&self) -> bool {
        match self.schema_style {
            SchemaStyle::Compact => true,
            SchemaStyle::Full => false,
            SchemaStyle::Auto => self.explicit_packs || self.legacy_core_manifest,
        }
    }

    /// Fail-closed check used before dispatching any tool call.
    pub fn check_tool_allowed(&self, tool_name: &str) -> Result<(), String> {
        if let Some(pack) = tool_pack(tool_name) {
            if self.denied_packs.contains(pack) {
                return Err(format!(
                    "Tool '{tool_name}' is blocked by --deny-packs (pack '{}')",
                    pack.as_str()
                ));
            }
        }
        Ok(())
    }

    /// Validate all requested packs atomically before mutating state.
    fn validate_dynamic_targets(&self, packs: &[PackId]) -> Result<(), String> {
        if packs.is_empty() {
            return Err(
                "Parameter 'packs' must be a non-empty array of optional pack names (extract, forms, batch, network, eval, handoff, trace, webmcp)"
                    .to_string(),
            );
        }
        for &pack in packs {
            if pack == PackId::Core {
                return Err(
                    "Pack 'core' is always enabled and cannot be modified dynamically".to_string(),
                );
            }
            if pack == PackId::Guard {
                return Err(
                    "Policy pack 'guard' is immutable at runtime and cannot be modified via browser_load_pack (configure via --guard-destructive or --packs at startup)"
                        .to_string(),
                );
            }
            if self.denied_packs.contains(pack) {
                return Err(format!(
                    "Pack '{}' is blocked by --deny-packs and cannot be enabled or disabled",
                    pack.as_str()
                ));
            }
        }
        Ok(())
    }

    pub fn enable_packs(&mut self, packs: &[PackId]) -> Result<PackMutation, String> {
        self.validate_dynamic_targets(packs)?;
        let mut changed = false;
        let mut changed_packs = Vec::new();
        let mut unchanged_packs = Vec::new();

        for &pack in packs {
            self.disabled_legacy_packs.remove(pack);
            if self.active_packs.insert(pack) {
                changed = true;
                changed_packs.push(pack);
            } else if !changed_packs.contains(&pack) && !unchanged_packs.contains(&pack) {
                unchanged_packs.push(pack);
            }
        }
        if changed && self.legacy_core_manifest {
            self.legacy_core_manifest = false;
            self.explicit_packs = true;
        }
        Ok(PackMutation {
            changed,
            changed_packs,
            unchanged_packs,
        })
    }

    pub fn disable_packs(&mut self, packs: &[PackId]) -> Result<PackMutation, String> {
        self.validate_dynamic_targets(packs)?;
        let mut changed = false;
        let mut changed_packs = Vec::new();
        let mut unchanged_packs = Vec::new();

        for &pack in packs {
            let removed_active = self.active_packs.remove(pack);
            let removed_legacy = self.started_from_legacy_core
                && !self.legacy_core_manifest
                && self.disabled_legacy_packs.insert(pack);
            if removed_active || removed_legacy {
                changed = true;
                changed_packs.push(pack);
            } else if !changed_packs.contains(&pack) && !unchanged_packs.contains(&pack) {
                unchanged_packs.push(pack);
            }
        }
        if changed && self.legacy_core_manifest {
            self.legacy_core_manifest = false;
            self.explicit_packs = true;
        }
        Ok(PackMutation {
            changed,
            changed_packs,
            unchanged_packs,
        })
    }

    /// Canonical `--packs` pin value reflecting currently active tool packs (and `guard` if armed).
    pub fn active_pin_csv(&self) -> String {
        let mut combined = self.active_packs;
        if self.guard_policy_enabled {
            combined.insert(PackId::Guard);
        }
        combined.format_csv()
    }

    pub fn render_pack_list_for_mode(&self, layout_supported: bool) -> String {
        let mut lines = Vec::with_capacity(PackId::ALL_PACKS.len() + 4);
        lines.push(format!("Active packs: {}", self.active_packs.format_csv()));
        if !self.denied_packs.is_empty() {
            lines.push(format!(
                "Denied packs (--deny-packs): {}",
                self.denied_packs.format_csv()
            ));
        }
        lines.push(format!(
            "Guard policy (startup-immutable): {}",
            if self.guard_policy_enabled {
                "enabled"
            } else {
                "disabled"
            }
        ));
        for pack in PackId::ALL_TOOL_PACKS {
            let status = if self.denied_packs.contains(pack) {
                "denied"
            } else if self.active_packs.contains(pack) {
                "active"
            } else {
                "available"
            };
            let visible_tools: Vec<&str> = pack
                .tools()
                .iter()
                .copied()
                .filter(|&name| layout_supported || name != "browser_take_screenshot")
                .collect();
            lines.push(format!(
                "- {} [{}] ({} tools: {}): {}",
                pack.as_str(),
                status,
                visible_tools.len(),
                visible_tools.join(", "),
                pack.description_for_mode(layout_supported)
            ));
        }
        lines.push(
            "Invoke enabled tools directly, or via browser_load_pack(action='call', tool='<name>', arguments={...}) if host hides dynamically added tools."
                .to_string(),
        );
        lines.push(format!(
            "Tip: for strict clients, pin --packs {}",
            self.active_pin_csv()
        ));
        lines.join("\n")
    }

    pub fn render_mutation_summary(
        &self,
        action: &str,
        requested: &[PackId],
        mutation: &PackMutation,
        include_schemas: bool,
        trusted_supported: bool,
    ) -> String {
        let mut lines = Vec::new();
        let verb = if action == "disable" {
            "Disabled"
        } else {
            "Enabled"
        };
        let changed_names: Vec<&str> = mutation.changed_packs.iter().map(|p| p.as_str()).collect();
        let unchanged_names: Vec<&str> = mutation
            .unchanged_packs
            .iter()
            .map(|p| p.as_str())
            .collect();

        if !changed_names.is_empty() {
            lines.push(format!(
                "{verb} packs: {} (notifications/tools/list_changed emitted).",
                changed_names.join(", ")
            ));
        } else {
            lines.push(format!(
                "No pack state change ({} already {}).",
                unchanged_names.join(", "),
                if action == "disable" {
                    "inactive"
                } else {
                    "active"
                }
            ));
        }
        if !changed_names.is_empty() && !unchanged_names.is_empty() {
            lines.push(format!(
                "Already {}: {}",
                if action == "disable" {
                    "inactive"
                } else {
                    "active"
                },
                unchanged_names.join(", ")
            ));
        }
        lines.push(format!("Active packs: {}", self.active_packs.format_csv()));

        if action == "enable" && include_schemas {
            lines.push(
                "Inline tool signatures (call directly if host refreshed tools, or via browser_load_pack(action='call', tool='<name>', arguments={...})):"
                    .to_string(),
            );
            let mut seen = PackSet::EMPTY;
            for &pack in requested {
                if !seen.insert(pack) {
                    continue;
                }
                for &tool_name in pack.tools() {
                    if let Some(card) = tool_inline_param_card_for_mode(tool_name, trusted_supported)
                    {
                        lines.push(format!("- [{pack_name}] {card}", pack_name = pack.as_str()));
                    }
                }
            }
        }

        lines.push(
            "Invoke enabled tools directly, or via browser_load_pack(action='call', tool='<name>', arguments={...}) if host hides dynamically added tools."
                .to_string(),
        );
        lines.push(format!(
            "Tip: for strict clients, pin --packs {}",
            self.active_pin_csv()
        ));
        lines.join("\n")
    }
}

/// Protocol-level MCP session wrapper holding `PackState` outside `BrowserManager`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpSession {
    pub pack_state: PackState,
}

impl McpSession {
    #[cfg(test)]
    pub fn from_legacy_toolset(mode: ToolsetMode) -> Self {
        Self {
            pack_state: PackState::from_legacy_toolset(mode),
        }
    }

    pub fn new(pack_state: PackState) -> Self {
        Self { pack_state }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn packs_partition_all_27_tools_with_zero_orphans_and_zero_duplicates() {
        let manifest = crate::mcp::tools_manifest();
        let arr = manifest.as_array().expect("manifest array");
        assert_eq!(arr.len(), 27, "expected 27 tools in full manifest");

        let mut from_packs: HashSet<&str> = HashSet::new();
        for pack in PackId::ALL_TOOL_PACKS {
            assert!(!pack.is_policy());
            assert!(
                !pack.tools().is_empty(),
                "tool pack {} empty",
                pack.as_str()
            );
            for &name in pack.tools() {
                assert!(
                    from_packs.insert(name),
                    "duplicate tool '{name}' across packs"
                );
                assert_eq!(
                    tool_pack(name),
                    Some(pack),
                    "tool_pack('{name}') mismatch with pack '{}'",
                    pack.as_str()
                );
                assert!(
                    tool_inline_param_card_for_mode(name, true).is_some(),
                    "missing inline param card for '{name}'"
                );
            }
        }
        assert!(PackId::Guard.is_policy());
        assert!(PackId::Guard.tools().is_empty());
        assert_eq!(from_packs.len(), 27);

        let manifest_names: HashSet<&str> = arr
            .iter()
            .filter_map(|t| t.get("name").and_then(|v| v.as_str()))
            .collect();
        assert_eq!(
            manifest_names, from_packs,
            "pack partition must match tools_manifest() 1:1"
        );
        assert_eq!(tool_pack("browser_nonexistent"), None);
    }

    #[test]
    fn preset_expansion_and_fail_closed_validation() {
        let minimal = parse_packs_spec("minimal").expect("minimal");
        assert_eq!(minimal.tool_packs, PackSet::CORE_ONLY);
        assert!(!minimal.guard_policy);

        let research = parse_packs_spec("research").expect("research");
        assert!(research.tool_packs.contains(PackId::Core));
        assert!(research.tool_packs.contains(PackId::Extract));
        assert!(!research.tool_packs.contains(PackId::Eval));
        assert!(!research.guard_policy);

        let triage = parse_packs_spec("triage").expect("triage");
        assert!(triage.tool_packs.contains(PackId::Core));
        assert!(triage.tool_packs.contains(PackId::Extract));
        assert!(triage.tool_packs.contains(PackId::Handoff));
        assert!(triage.guard_policy);

        let automation = parse_packs_spec("automation").expect("automation");
        assert!(automation.tool_packs.contains(PackId::Core));
        assert!(automation.tool_packs.contains(PackId::Forms));
        assert!(automation.tool_packs.contains(PackId::Batch));
        assert!(automation.tool_packs.contains(PackId::Handoff));
        assert!(!automation.guard_policy);

        let all = parse_packs_spec("all").expect("all");
        assert_eq!(all.tool_packs, PackSet::ALL_TOOL_PACKS);
        assert!(!all.guard_policy);

        // Omitting `core` automatically includes `core`.
        let implicit_core = parse_packs_spec("extract,handoff").expect("implicit core");
        assert!(implicit_core.tool_packs.contains(PackId::Core));
        assert!(implicit_core.tool_packs.contains(PackId::Extract));
        assert!(implicit_core.tool_packs.contains(PackId::Handoff));

        // Fail-closed on empty, trailing comma, and unknown pack names.
        for bad in [
            "",
            "   ",
            "core,",
            ",extract",
            "core,,extract",
            "bogus",
            "core,evil",
        ] {
            assert!(parse_packs_spec(bad).is_err(), "expected error for '{bad}'");
        }

        // Deny packs rejects core, guard, empty, and unknown names.
        let denied = parse_deny_packs_spec("eval,webmcp").expect("valid deny");
        assert!(denied.contains(PackId::Eval));
        assert!(denied.contains(PackId::WebMcp));
        for bad_deny in [
            "",
            "core",
            "eval,core",
            "guard",
            "triage",
            "unknown",
            "eval,",
        ] {
            assert!(
                parse_deny_packs_spec(bad_deny).is_err(),
                "expected deny error for '{bad_deny}'"
            );
        }
    }

    #[test]
    fn pack_state_enforces_denied_precedence_and_atomic_dynamic_mutations() {
        let denied = parse_deny_packs_spec("eval").unwrap();
        let st = PackState::new_explicit(
            PackSet::ALL_TOOL_PACKS,
            denied,
            true,
            SchemaStyle::Auto,
            true,
        );
        assert!(!st.active_packs().contains(PackId::Eval));
        assert!(st.check_tool_allowed("browser_navigate").is_ok());
        let err = st
            .check_tool_allowed("browser_evaluate")
            .expect_err("eval blocked");
        assert!(err.contains("browser_evaluate"));
        assert!(err.contains("eval"));

        // Dynamic mutations reject core, guard, and denied packs atomically (no partial apply).
        let mut dyn_st =
            PackState::new_explicit(PackSet::CORE_ONLY, denied, true, SchemaStyle::Auto, true);
        assert!(dyn_st
            .enable_packs(&[PackId::Extract, PackId::Eval])
            .is_err());
        assert!(
            !dyn_st.active_packs().contains(PackId::Extract),
            "failed batch must not partially enable extract"
        );
        assert!(dyn_st.disable_packs(&[PackId::Core]).is_err());
        assert!(dyn_st.disable_packs(&[PackId::Guard]).is_err());
        assert!(dyn_st.enable_packs(&[PackId::Guard]).is_err());

        // Enable emits changed=true once, then idempotent changed=false.
        let m1 = dyn_st.enable_packs(&[PackId::Extract]).unwrap();
        assert!(m1.changed);
        assert!(dyn_st.active_packs().contains(PackId::Extract));
        let m2 = dyn_st.enable_packs(&[PackId::Extract]).unwrap();
        assert!(!m2.changed);

        // Disable emits changed=true once, then idempotent changed=false.
        let m3 = dyn_st.disable_packs(&[PackId::Extract]).unwrap();
        assert!(m3.changed);
        assert!(!dyn_st.active_packs().contains(PackId::Extract));
        let m4 = dyn_st.disable_packs(&[PackId::Extract]).unwrap();
        assert!(!m4.changed);

        // Regression: no-op disable under legacy `--toolset core --dynamic-packs` must NOT clear
        // `legacy_core_manifest` or report `changed = true`.
        let mut legacy_dyn = PackState::new_legacy(
            ToolsetMode::Core,
            PackSet::EMPTY,
            true,
            SchemaStyle::Auto,
            false,
        );
        assert!(legacy_dyn.uses_legacy_core_manifest());
        let noop = legacy_dyn.disable_packs(&[PackId::Extract]).unwrap();
        assert!(!noop.changed);
        assert!(legacy_dyn.uses_legacy_core_manifest());

        // Real enable transitions cleanly out of legacy core manifest and reports `changed = true`.
        let enabled = legacy_dyn.enable_packs(&[PackId::Extract]).unwrap();
        assert!(enabled.changed);
        assert!(!legacy_dyn.uses_legacy_core_manifest());
        assert!(legacy_dyn.active_packs().contains(PackId::Extract));
    }
}
