# `sessfork-mcp` 架构演进与 `browser.rs` 模块化抗老化蓝图

> **状态**：**Phase 0 & Phase 1 已落地完成**（`primitives.rs` + 22 个 `src/browser/*.rs` 子模块 + 零开销静态分发 `ActionHook`，实测 `cargo test` **226 passed / 0 failed**、`cargo clippy -D warnings` **0 warnings**、`scripts/security_verify.py` **51/51 PASS**、剥离单二进制 **`2.67 MiB` / `2,804,128 B`**）；**Phase 2（Cargo Workspace 拆分）** 严格维持触发门控暂不启动。配套 RFC：[`docs/rfc-pluginization-on-demand.md`](./rfc-pluginization-on-demand.md)。  
> **审计目标**：`/Users/fengjiali/Documents/sessfork/rust/sessfork-mcp/`（crate `sessfork-mcp v0.7.0`，Rust 2021，`rust-version = "1.88"`）  
> **核心目标**：在不破坏 **零 Tokio、零外部重依赖、`~2.6 MB` 单二进制** 护城河的前提下，解耦 `browser.rs`（14,864 生产行 / 17,201 总行）的巨型协调器结构，建立清晰的 `sessfork-core` 内核、`ActionHook` 横切边界与可渐进抽离的 Capability Modules，并守住全部高风险安全与状态不变量。

---

## 1. 代码库与耦合实测基线（Verified Codebase & Coupling Baseline）

### 1.1 全模块生产 / 测试代码行数与测试分布

`rust/sessfork-mcp/src/` 实际包含 **21 个 `.rs` 文件**（除任务提示列出的 `browser.rs`、`mcp.rs`、`api_server.rs`、`main.rs` 与 16 个兄弟模块外，还包含纯标准库 WebSocket/HTTP 回环传输模块 `ws_cdp.rs`）。

**依赖与二进制基线**（实测自 `rust/sessfork-mcp/Cargo.toml` 与本地编译产物）：
- **运行时依赖**：仅 `serde = "1.0"`（`derive`）、`serde_json = "1.0"`、Unix 下 `libc = "0.2"`、Windows 下 `windows-sys = "0.59"`（`Win32_Foundation` / `Win32_Security` / `Win32_System_JobObjects` / `Win32_System_Threading`）。**零 Tokio、零异步运行时、零 HTTP/WS/TLS 第三方 crate**。
- **发布配置**：`opt-level = 3`、`lto = true`、`codegen-units = 1`、`strip = true`、`panic = "abort"`。
- **实测二进制体积**：`rust/sessfork-mcp/target/release/sessfork-mcp` 为 **2,688,416 bytes（2.56 MiB）**（`~/.local/bin/sessfork-mcp` 为 2,622,272 bytes / 2.50 MiB）。

下表逐文件统计精确总行数、生产行数（已剔除 `#[cfg(test)] mod tests` 及生产区内联 `#[cfg(test)]` 辅助项）、测试行数与 `#[test]` 单元测试数量：

| 模块文件 | 总行数 | 生产 LOC | 测试 LOC | `#[cfg(test)] mod tests` 起始行 | 内联 `#[cfg(test)]` 辅助行 | `#[test]` 数量 | 职责概览 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `browser.rs` | 17,201 | 14,864 | 2,337 | L14875 | 10（L65–66, L1527–1530, L5096–5099） | 35 | 核心编排器（`BrowserManager` + 27 MCP 工具实现） |
| `cdp.rs` | 5,410 | 3,568 | 1,842 | L3577 | 8（L2148, L3483 等） | 23 | 单管道 FD 3/4 与 WS 双传输 CDP 客户端、事件路由、弹窗快失败 |
| `trace.rs` | 4,955 | 3,705 | 1,250 | L3726 | 20（L154, L1062, L1099, L1104, L3419） | 13 | 脱敏飞行记录仪（ring/stream）、站点记忆、SitePlaybook |
| `ax.rs` | 4,348 | 2,585 | 1,763 | L2590 | 4（L403） | 17 | AX 树压缩、增量缓存、Diff、同源 iframe 合并、`RefRegistry` |
| `mcp.rs` | 3,375 | 1,456 | 1,919 | L1467 | 10（L565–576 `CORE_TOOLSET_NAMES` 等） | 16 | JSON-RPC 2.0 协议路由、27 工具 Schema、tabId 作用域与派发 |
| `api_server.rs` | 3,322 | 3,135 | 187 | L3136 | 0 | 5 | `serve-api` 纯 std 回环 HTTP/1.1 会话管理 REST 服务 |
| `forms.rs` | 2,531 | 2,199 | 332 | L2200 | 0 | 12 | 表单检查/批填 JS 生成、JSON Pointer/Markdown 读值、零回显回执 |
| `native_host.rs` | 2,336 | 1,832 | 504 | L1837 | 4（L1129） | 6 | Chrome/Edge Native Messaging、域名校验、原子落盘、`setup` |
| `network.rs` | 2,243 | 1,621 | 622 | L1644 | 22（L297） | 13 | 脱敏网络缓冲、2KB JSON 结构推断、登录墙诊断、CLI 回放提示 |
| `guard.rs` | 2,227 | 2,073 | 154 | L2078 | 4（L1950） | 6 | `--guard-destructive` 预检门控、运行时围栏 JS 与隔离世界初始化 |
| `profile.rs` | 1,837 | 1,441 | 396 | L1465 | 23（L496） | 7 | 命名本地 Profile 配置、伪装参数与热重载镜像路径 |
| `storage.rs` | 1,678 | 850 | 828 | L858 | 7（L761, L838） | 9 | Playwright `storageState` 解析、按域脚本索引、上传路径沙箱 |
| `launcher.rs` | 1,662 | 1,220 | 442 | L1221 | 0 | 6 | 自定义 `attach`/`spawn`/`http` 浏览器驱动与进程组清理 |
| `ws_cdp.rs` | 1,395 | 1,127 | 268 | L1134 | 6（L740, L1004） | 6 | 纯 std 回环 RFC 6455 WebSocket + HTTP 发现、Win32 JobObject |
| `main.rs` | 1,205 | 756 | 449 | L767 | 10（L212, L217, L226） | 9 | CLI 参数解析、子命令路由、stdio MCP 主循环与空闲回收 |
| `markdown.rs` | 1,044 | 733 | 311 | L734 | 0 | 12 | 零布局 DOM Markdown 提取、分页游标、内容截断 |
| `handoff.rs` | 919 | 826 | 93 | L827 | 0 | 5 | 非阻塞两阶段人工接管窗口生命周期、按域状态回流 |
| `table.rs` | 658 | 539 | 119 | L540 | 0 | 3 | `<table>`/`[role=grid]` 结构化 Markdown 表格提取 |
| `proxy.rs` | 550 | 426 | 124 | L439 | 12（L257, L262, L267） | 4 | 代理 URL 校验、脱敏展示、出口预检国家提取 |
| `webmcp.rs` | 520 | 290 | 230 | L291 | 0 | 4 | Moli 原生 `WebMCP` CDP 工具目录与调用结果格式化 |
| `downloads.rs` | 368 | 250 | 118 | L251 | 0 | 4 | `.incoming` 隔离下载区、文件名净化、`hard_link` 防覆盖落盘 |
| **合计（21 文件）** | **59,784** | **45,496** | **14,288** | — | **146** | **215** | `browser.rs` 独占 **32.7%** 生产代码（14,864 / 45,496） |

> 注：`browser.rs` 在 `#[cfg(test)] mod tests`（L14875）之前共有 14,874 行，其中含 10 行内联 `#[cfg(test)]` 辅助代码（L65–66 `use crate::trace::DEFAULT_TRACE_RING_STEPS;`、L1527–1530 `BrowserManager::new`、L5096–5099 `format_loop_guard_suffix`），净生产代码为 **14,864 LOC**。

---

### 1.2 `BrowserManager` 及核心状态结构体字段归属清单

`BrowserManager` 定义于 `browser.rs:L1476–1498`，共 **20 个字段**；其内部直接持有或索引 `BrowserConfig`（19 字段，L1445–1465）、`ContextState`（9 字段，L1346–1356）、`TabState`（27 字段，L1380–1408）以及瞬态 `ActionEvidence`（5 字段，L1508–1517）。下表按实测源码访问频次（统计范围：`impl BrowserManager` L1526–L14760）标注每一字段的归属域：

#### A. `BrowserManager` 字段归属矩阵（`browser.rs:L1476–1498`）

| 行号 | 字段名 | 精确类型 | 生产访问热力（引用次数 / 函数数） | 当前核心读/写函数 | 目标架构归属层 |
| :--- | :--- | :--- | ---: | :--- | :--- |
| L1477 | `cfg` | `BrowserConfig` | 94 / 39 | `tool_handoff`, `tool_press_key`, `validate_upload_paths_against_roots`, `tool_evaluate`, `ensure_started_inner` | `CoreConfig`（不可变配置；拆出 `toolset` 至 MCP 层） |
| L1478 | `cdp` | `Option<CdpPipeClient>` | 183 / 73 | `capture_settled_snapshot`, `tool_press_key`, `open_tab_in_context_with_profile`, `tool_navigate_with_options` | **Kernel**（`SessionRuntime`） |
| L1479 | `active_launched` | `Option<LaunchedSession>` | 7 / 5 | `ensure_started_inner`, `default_profile_uses_launcher`, `reap_if_idle`, `ensure_context_with_profile`, `tool_close` | **Kernel**（`SessionRuntime`） |
| L1480 | `default_profile_has_launcher` | `bool` | 2 / 2 | `default_profile_uses_launcher`, `ensure_started_inner` | **Kernel**（`SessionRuntime`） |
| L1481 | `default_profile_ephemeral` | `bool` | 2 / 2 | `ensure_started_inner`, `resolve_context_ephemeral_and_profile` | **Kernel**（`SessionRuntime`） |
| L1482 | `preloaded_default_profile` | `Option<LoadedProfile>` | 1 / 1 | `ensure_started_inner`（首次启动 `take()` 消费） | **Kernel**（`SessionRuntime`） |
| L1483 | `contexts` | `HashMap<String, ContextState>` | 18 / 10 | `apply_storage_state_to_context`, `tool_scout`, `ensure_context_with_profile`, `tool_close` | **Kernel**（`ContextRegistry`） |
| L1484 | `tabs` | `Vec<TabState>` | 112 / 61 | `resolve_tab_index_for_action`, `apply_storage_state_to_context`, `prepare_tab_init_script_for_origin`, `tool_fill_form` | **Kernel**（`TabRegistry`） |
| L1485 | `current_tab` | `usize` | 144 / 67 | `tool_navigate_with_options`, `tool_fill_form`, `format_action_response`, `ensure_synced_ax_cache`, `tool_tabs` | **Kernel**（`TabRegistry`） |
| L1486 | `scoped_tab_active` | `bool` | 5 / 5 | `ensure_started_inner`, `activate_tab_scoped`, `restore_tab_after_scoped`, `tool_batch_with_playbook`, `tool_handoff` | **Kernel**（`TabRegistry` 作用域守卫） |
| L1487 | `isolated_tab_expired` | `bool` | 13 / 9 | `format_open_tabs`, `ensure_started_inner`, `tool_tabs`, `clear_disconnected_tabs`, `tool_navigate_with_options` | **Kernel**（`TabRegistry` 失效守卫） |
| L1488 | `active_default_storage_state` | `Option<PathBuf>` | 9 / 9 | `has_storage_state`, `ensure_started_inner`, `maybe_auto_reload_default_state`, `tool_set_storage_state`, `validate_upload_paths_against_roots` | **Kernel**（`StorageHydrator`） |
| L1489 | `default_state_fingerprint` | `Option<(SystemTime, u64)>` | 2 / 2 | `record_default_state_meta`, `maybe_auto_reload_default_state` | **Kernel**（`StorageHydrator`） |
| L1490 | `default_state_host_cookies` | `HashMap<String, usize>` | 2 / 2 | `record_default_state_meta`, `count_default_cookies_for_url` | **Kernel**（`StorageHydrator`） |
| L1491 | `last_activity` | `Option<Instant>` | 9 / 7 | `ensure_started_inner`, `touch_activity`, `next_idle_deadline`, `reap_if_idle`, `clear_disconnected_tabs` | **Kernel**（`SessionRuntime` 空闲回收） |
| L1492 | `active_handoff` | `Option<ActiveHandoff>` | 14 / 4 | `tool_handoff`(10), `reap_if_idle`(2), `next_idle_deadline`(1), `tool_close`(1) | **Optional Pack**（`HandoffController`） |
| L1493 | `last_handoff_started` | `Option<Instant>` | 2 / 1 | `tool_handoff`(2)（启动冷却计时） | **Optional Pack**（`HandoffController`） |
| L1494 | `guard_token` | `String` | 10 / 10 | `open_tab_in_context_with_profile`, `arm/disarm/drain_guard_fence`, `execute_click/type/trusted_click` | **Cross-Cutting Hook**（`GuardPolicy`） |
| L1495 | `trace_recorder` | `TraceRecorder` | 40 / 16 | `tool_trace_with_args`(10), `tool_batch_with_playbook`(5), `tool_navigate_with_options`(3), `finish_tool_trace`(3) | **Cross-Cutting Hook**（`TraceHook`） |
| L1497 | `paused_waits` | `HashMap<u64, Instant>` | 5 / 2 | `tool_navigate_with_options`(4), `tool_close`(1) | **Cross-Cutting Hook / SiteHints**（`SiteWaitBackoff`） |

#### B. `TabState`（`browser.rs:L1380–1408`）与 `ContextState`（`L1346–1356`）内聚切片

- **`TabState`（27 字段）**明显混杂了 4 类生命周期不同的状态：
  1. **核心标签身份与元信息（Kernel）**：`target_id`(L1382)、`session_id`(L1383)、`context_name`(L1384)、`url`(L1385)、`title`(L1386)、`fresh_meta`(L1400)、`last_observed_popup_seq`(L1406)。
  2. **按域存储水合指针（Kernel / `StorageHydrator`）**：`init_script_id`(L1387)、`installed_init_origin`(L1388)。
  3. **AX 快照与引用解析（Kernel / `TabAxState`）**：`ref_map`(L1389)、`scope_ref_map`(L1390)、`ref_frame_map`(L1391)、`ref_top_nav_seq`(L1392)、`has_child_frames`(L1393)、`selector_ref_map`(L1394)、`ref_registry`(L1395)、`last_snapshot`(L1396)、`last_subtree_snapshot`(L1397)、`ax_cache`(L1398)、`ax_dirty_without_events`(L1399)——可整体折叠为一个 `TabAxState` 结构体（`clear_snapshot_state()` L1411 已证明这 11 个字段同生共死）。
  4. **横切与可选能力扩展槽（Hook / Pack Sidecar）**：`consecutive_no_op`(L1405)、`last_layout_blind_recorded_nav`(L1407)（动作回执/环路守卫）；`trace_tab`(L1381)、`last_hinted_host`(L1403)（Trace/SiteMemory）；`webmcp_error`(L1401)（WebMCP）；`staged_uploads`(L1402)（上传/Handoff 续传）；`pending_combobox_mismatch`(L1404)（Forms 别名学习）。
- **`ContextState`（9 字段，L1346–1356）**：完全内聚于隔离上下文 + 增量 Cookie/Origin 水合（`browser_context_id`、`cookies_fp`、`last_cookie_counts`、`origin_index`、`ever_hydrated_origins`、`removed_origins_rev`、`state_rev`、`env: ContextEnv`、`origins_cache`），无需拆碎，直接归属 Kernel。
- **`BrowserConfig`（19 字段，L1445–1465）**：存在一处明确的**层次倒置**——`pub toolset: ToolsetMode`（L1464）及 `pub enum ToolsetMode`（L1426–1443）在 `browser.rs` 内部**零消费**，仅通过 `pub fn toolset_mode(&self)`（L1584–1586）转发给 `mcp.rs:L739`。

---

### 1.3 模块依赖与耦合矩阵

#### A. 谁调用 `browser.rs`（入向依赖 / Callers）

| 调用方 | 精确引入位置 | 依赖的符号与契约面 | 耦合评估 |
| :--- | :--- | :--- | :--- |
| **`mcp.rs`** | L1–5, L738–1465 | **重度门面调用**：27 个 `pub fn tool_*`（一一对应 27 个 MCP 工具）；2 个 `pub(crate)` 作用域标签页钩子（`activate_tab_by_id_scoped` L3398、`restore_tab_after_scoped` L3420）；2 个 `pub(crate)` 追踪钩子（`begin_tool_trace` L14295、`finish_tool_trace` L14325）；5 个只读/心跳访问器（`toolset_mode`、`handoff_enabled`、`has_storage_state`、`trace_ring_capacity`、`touch_activity`）；6 个请求参数类型/解析函数（`NavigateCallOptions`、`NavigateExtractMode`、`NavigationWaitUntil`、`ToolsetMode`、`parse_batch_params`、`parse_batch_steps`、`parse_save_playbook_spec`、`parse_scout_options`、`parse_upload_paths`）。另外 `mcp.rs` 测试区含 **20 处** `BrowserConfig { ... }` 字面量构造。 | 合理的高层协议适配边界，但 `ToolsetMode` 与参数解析器（`parse_*`）应逐步下沉或独立。 |
| **`main.rs`** | L22, L254, L444, L458, L521, L623, L685, L709–721 | `BrowserConfig`、`BrowserManager::new_with_default_profile`、`ToolsetMode::parse`、`DEFAULT_IDLE_TIMEOUT_SECS`、`parse_idle_timeout_secs`、`next_idle_deadline`、`reap_if_idle`。 | 极轻且健康；唯一瑕疵是 CLI 工具函数 `parse_idle_timeout_secs` 寄居在 `browser.rs` 中。 |
| **`api_server.rs`** | L4 | **仅 1 个函数**：`use crate::browser::parse_idle_timeout_secs;`。`serve-api` 完全不实例化 `BrowserManager`，而是直接驱动 `cdp`、`launcher`、`profile`、`proxy`、`storage`、`native_host`、`ws_cdp`。 | **关键发现**：`api_server.rs` 与 `browser.rs` 几乎零耦合，移除那 1 个共享解析函数即可彻底断开两者编译边。 |
| **其他 17 个兄弟模块** | — | **零反向依赖 `browser.rs`**（所有兄弟模块在生产代码中均不导入 `crate::browser`）。 | 良好的单向扇出前提，为 Phase 1 拆分扫清最大障碍。 |

#### B. `browser.rs` 依赖矩阵与全仓隐藏倒置边（出向与跨模块耦合）

`browser.rs` 顶部（L1–78）直接扇出导入 **16 个兄弟模块**（生产代码仅未直接导入 `ws_cdp.rs`，后者通过 `cdp.rs`/`launcher.rs`/`handoff.rs` 间接使用，且仅在 `browser.rs` `mod tests` 中直接出现 1 次）：

```mermaid
flowchart LR
    main["main.rs (756L)"] --> mcp["mcp.rs (1,456L)"]
    main --> api["api_server.rs (3,135L)"]
    main --> nh["native_host.rs (1,832L)"]
    mcp --> browser["browser.rs (14,864L God Hub)"]
    api -. "L4: parse_idle_timeout_secs" .-> browser

    subgraph CoreSiblings["底层传输与状态模块"]
        cdp["cdp.rs (3,568L)"]
        wscdp["ws_cdp.rs (1,127L)"]
        ax["ax.rs (2,585L)"]
        storage["storage.rs (850L)"]
        profile["profile.rs (1,441L)"]
        launcher["launcher.rs (1,220L)"]
        proxy["proxy.rs (426L)"]
        downloads["downloads.rs (250L)"]
    end

    subgraph HookAndPackSiblings["横切守卫与可选能力模块"]
        guard["guard.rs (2,073L)"]
        trace["trace.rs (3,705L)"]
        forms["forms.rs (2,199L)"]
        network["network.rs (1,621L)"]
        markdown["markdown.rs (733L)"]
        table["table.rs (539L)"]
        handoff["handoff.rs (826L)"]
        webmcp["webmcp.rs (290L)"]
    end

    browser --> cdp & ax & storage & profile & launcher & proxy & downloads & nh
    browser --> guard & trace & forms & network & markdown & table & handoff & webmcp
    cdp --> wscdp
    cdp -. "L1-8 上向耦合" .-> downloads & markdown & network & webmcp
    guard -. "L41 倒置边" .-> api
    handoff -. "L8-10 倒置边" .-> api
    storage <-. "互引循环" .-> nh
    profile <-. "互引循环" .-> launcher
```

**审计发现的 6 条隐藏跨模块倒置 / 循环边**（Phase 2 拆 workspace 前必须切断，否则无法编译成独立 crate）：

| # | 耦合边（源码精确位置） | 涉及符号 | 问题定性 | 拆解解法 |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `guard.rs:L41` -> `api_server.rs` | `crate::api_server::fill_csprng_bytes` | 安全守卫模块反向依赖 HTTP API 服务器 | 下沉至零依赖内部模块 `primitives::csprng` |
| 2 | `handoff.rs:L8–10` -> `api_server.rs` | `cdp_cookie_to_playwright`, `fill_csprng_bytes`, `find_headless_chrome_binary`, `find_or_create_target` | 人工接管模块反向依赖 REST 服务实现 | `cdp_cookie_to_playwright` 移入 `storage.rs`；`find_headless_chrome_binary`/`find_or_create_target` 移入 `launcher.rs` 或 `cdp.rs` |
| 3 | `api_server.rs:L4,L6` -> `browser.rs` & `main.rs` | `browser::parse_idle_timeout_secs`, `crate::find_moli_binary` | REST 服务依赖 MCP 协调器与二进制入口 | 下沉至 `primitives` / `launcher.rs` |
| 4 | `storage.rs:L416–423,L825–828` <-> `native_host.rs:L8,L1493–1658` | `host_matches_domain`/`origin_host` vs `parse_max_upload_mb`/类型导入 | 双向循环依赖 | 域名规范化与无符号链接 FS 原语（`ensure_dir_no_symlink`、`write_file_atomic`、`host_matches_domain`、`origin_host`）提取至底层 `primitives` |
| 5 | `profile.rs:L4` <-> `launcher.rs:L6` | `validate_loopback_{attach,http}_url` vs `LoadedProfile`/`ProfileConfig` | 双向循环依赖 | URL 校验函数下沉至 `ws_cdp.rs` 或 `primitives` |
| 6 | `cdp.rs:L1–8` -> `downloads`, `markdown`, `network`, `webmcp` | `MAX_TRACKED_DOWNLOADS`, `truncate_chars`, `NetworkEntry` 等, `WebMcpTool` | 传输层硬编码了多个上层能力模块数据结构 | Phase 1 保留现状；Phase 2 在 `sessfork-cdp` 中提供泛型/回调 `CdpEventSink` 或按 feature flag 条件编译 `webmcp` 槽位 |

---

## 2. `browser.rs` 内部功能拆解地图（Functional Decomposition）

`browser.rs` 的 14,874 行生产区间共包含 **209 个顶层/impl 级函数**，其中 `impl BrowserManager` 单个块从 **L1526 延续至 L14760（长达 13,235 行）**。下表将 L1..L14874 完整无遗漏、连续不重叠地划分为 **15 个功能切片**，总行数精确加总为 **14,874 行**（加 `mod tests` L14875–17201 共 2,327 行 = 17,201 总行）：

| # | 功能切片 | 精确行号范围 | 行数 | 代表方法簇（含符号与行数） | 涉及兄弟模块 | 目标子模块（Phase 1） |
| :--- | :--- | :--- | ---: | :--- | :--- | :--- |
| 1 | 顶部导入与运行常量 | L1–L115 | 115 | `use crate::*`（16 模块）、超时/重试/配额常量（`MAX_BATCH_STEPS`, `DEFAULT_IDLE_TIMEOUT_SECS` 等） | 全部 16 兄弟模块 | `browser/mod.rs` + `config.rs` |
| 2 | 通用工具与 Markdown 稳定等待 | L116–L302 | 187 | `settle_markdown`, `navigation_error`, `markdown_http_error`, `parse_idle_timeout_secs`, `parse_upload_paths`, `compute_quad_center` | `cdp`, `markdown` | `primitives.rs` + `extract.rs` |
| 3 | 请求参数模型与 Batch DSL 解析 | L303–L929 | 627 | `NavigationWaitUntil`, `NavigateExtractMode`, `NavigateCallOptions`, `SavePlaybookSpec`, `ScoutCallOptions`, `BatchTarget`, `BatchStep`, `parse_batch_steps`(215L), `parse_scout_options`(78L) | `trace` | `browser/params.rs` + `batch.rs` |
| 4 | Frame 树解析、跨域校验与截图落盘 | L930–L1284 | 355 | `sanitize_frame_url_for_display`, `validate_expected_origin`, `build_guarded_frame_eval_expression`, `authorize_frame_evaluate`(64L), `collect_frame_tree_*`, `write_private_screenshot_file`(84L) | `webmcp`, `storage`, `native_host` | `browser/frames.rs` + `extract.rs` |
| 5 | 核心状态模型与配置结构定义 | L1285–L1525 | 241 | `ContextEnv`, `ContextState`, `LastSnapshotState`, `StagedUpload`, `SavedDownload`, `TabState`(27 字段), `ToolsetMode`, `BrowserConfig`(19 字段), `PreToolTraceSnapshot`, `BrowserManager`(20 字段), `ActionEvidence` | `ax`, `cdp`, `guard`, `handoff`, `launcher`, `profile`, `storage`, `trace` | `browser/state.rs` + `config.rs` |
| 6 | 构造器、空闲回收与引擎启停周期 | L1526–L1887 | 362 | `new_with_default_profile`, `toolset_mode`/`handoff_enabled`/`has_storage_state`, `touch_activity`, `next_idle_deadline`, `reap_if_idle`(56L), `clear_disconnected_tabs`, `ensure_started_inner`(142L), `cdp` | `cdp`, `launcher`, `profile`, `storage`, `trace` | `browser/lifecycle.rs` |
| 7 | 鉴权回放提示、代理预检与 Tab/Context 初始化 | L1888–L2666 | 779 | `collect_vault_auth_key_names`, `format_cli_replay_hint`(98L), `verify_context_preflight`(126L), `build_context_emulation_calls`, `ensure_context_with_profile`(144L), `open_tab_in_context_with_profile`(279L) | `cdp`, `downloads`, `guard`, `network`, `profile`, `proxy`, `storage`, `trace` | `browser/lifecycle.rs` + `network_ops.rs` |
| 8 | 隔离世界执行、Guard 围栏与上传暂存 | L2667–L3099 | 433 | `query_frame_tree_on_cdp`, `eval_in_isolated_world_named_on_cdp`(75L), `eval_in_guarded_isolated_world_on_cdp`(93L), `arm/disarm/drain_guard_fence`, `record_staged_upload`(96L) | `cdp`, `forms`, `guard`, `storage`, `webmcp` | `browser/frames.rs` + `guard_hook.rs` |
| 9 | 按域 StorageState 增量水合与落点对账 | L3100–L3383 | 284 | `apply_storage_state_to_context`(145L), `prepare_tab_init_script_for_origin`(78L), `reconcile_tab_landed_origin`(61L) | `cdp`, `storage` | `browser/storage_sync.rs` |
| 10 | Tab 作用域切换、弹窗跟踪与文件热重载 | L3384–L3800 | 417 | `activate_tab_by_id_scoped`, `restore_tab_after_scoped`, `resolve_tab_index_for_action`(71L), `format_open_tabs`, `collect_new_popups_for_current_tab`, `sync_current_page_meta`(67L), `maybe_auto_reload_default_state` | `cdp`, `storage` | `browser/lifecycle.rs` + `storage_sync.rs` |
| 11 | AX 快照捕获、同源 iframe 融合与增量缓存 | L3801–L4604 | 804 | `enrich_ax_nodes_with_same_origin_iframes`(195L), `ensure_synced_ax_cache`(94L), `capture_settled_snapshot`(234L), `ensure_baseline_snapshot` | `ax`, `cdp` | `browser/snapshot.rs` |
| 12 | 写入结果保真、环路守卫与 Action Receipt | L4605–L5644 | 1,040 | `dom_write_signature_js`, `wait_condition_already_satisfied`(129L), `format_page_response`, `wait_after_interaction`, `detect_zero_layout_virtual_list_hint`(110L), `write_status`, **`format_action_response`(459L)** | `ax`, `cdp`, `guard`, `network`, `trace` | `browser/receipt.rs` |
| 13 | Ref / Selector / BatchTarget 目标解析与站点提示 | L5645–L5972 | 328 | `resolve_target_on_cdp`(99L), `resolve_target_object_id`, `maybe_site_hint_for_current_tab`, `resolve_batch_target_object_id`(139L), `export_portable_selector_from_current_tab` | `ax`, `cdp`, `forms`, `trace` | `browser/snapshot.rs` |
| 14A | 核心导航与快照工具 | L5973–L6922 | 950 | `tool_tabs`(123L), `tool_set_storage_state`, `tool_navigate`, **`tool_navigate_with_options`(491L)**, `tool_snapshot`, `tool_snapshot_with_ref`(260L) | `ax`, `cdp`, `forms`, `markdown`, `profile`, `storage`, `table`, `trace` | `browser/navigate.rs` + `snapshot.rs` |
| 14B | 核心交互、文件上传、JS 弹窗处理与 Evaluate | L6923–L8089 | 1,167 | `execute_trusted_click_once`(166L), `tool_click`(100L), `tool_type`, `validate_upload_paths_against_roots`, `set_file_input_on_cdp`, `tool_file_upload`(93L), `handle_active_js_dialog`(114L), `tool_press_key`(142L), `tool_frames`, `tool_evaluate`(146L) | `cdp`, `guard`, `markdown`, `native_host`, `storage`, `webmcp` | `browser/actions.rs` + `eval_ops.rs` |
| 14C | 批处理执行器、段融合与 SitePlaybook 编排 | L8090–L10368 | 2,279 | `build_playbook_from_batch_steps`(217L), `materialize_playbook_steps`(116L), `tool_batch_with_playbook`(184L), **`try_execute_fused_batch_segment`(693L)**, **`tool_batch`(832L)**, `tool_navigate_back`(70L), `on_batch_step_navigated` | `ax`, `cdp`, `forms`, `guard`, `network`, `trace` | `browser/batch.rs`（`tool_navigate_back` 归 `navigate.rs`） |
| 14D | 条件等待、下载收割与多 URL 并发 Scout | L10369–L11431 | 1,063 | `poll_wait_condition`(246L), `harvest_downloads`, `tool_wait_for`(85L), **`tool_scout`(593L)** | `cdp`, `downloads`, `forms`, `markdown`, `storage`, `trace` | `browser/wait.rs` + `extract.rs` |
| 14E | 控制台/网络观测、截图、Markdown 与 AX Find | L11432–L12011 | 580 | `tool_console_messages`, **`tool_network`(350L)**, `tool_take_screenshot`, `tool_extract_markdown`/`read_markdown`(88L), `tool_find`(79L) | `ax`, `cdp`, `markdown`, `network`, `storage`, `trace` | `browser/network_ops.rs` + `extract.rs` + `snapshot.rs` |
| 14F | 结构化表单批填与表格提取 | L12012–L12951 | 940 | `tool_inspect_forms`, `execute_single_form_field_on_cdp`(92L), `resolve_form_fields_from_config`(73L), `execute_form_field_batch`(233L), **`tool_fill_form`(396L)**, `tool_extract_table` | `cdp`, `forms`, `guard`, `storage`, `table`, `trace` | `browser/forms_ops.rs` + `extract.rs` |
| 14G | 原生 WebMCP 桥接 | L12952–L13268 | 317 | `ensure_webmcp_supported`, `tool_webmcp_list`, `confirm_declarative_webmcp_form`, `tool_webmcp_call`(176L) | `cdp`, `webmcp` | `browser/webmcp_ops.rs` |
| 14H | 两阶段人工接管（Handoff）编排 | L13269–L14179 | 911 | `resolve_handoff_upload_selector`, `apply_handoff_prefill_and_uploads`(172L), **`tool_handoff`(711L)** | `cdp`, `forms`, `guard`, `handoff`, `native_host`, `profile`, `storage` | `browser/handoff_ops.rs` |
| 14I | 飞行记录仪钩子、站点记忆管理与关闭清理 | L14180–L14772 | 593 | `extract_dual_anchor_before_call`(86L), `begin_tool_trace`, `finish_tool_trace`(133L), `tool_trace_with_args`(226L), `tool_close`(78L), `Drop::drop`(14L) | `cdp`, `handoff`, `launcher`, `trace` | `browser/trace_ops.rs` + `lifecycle.rs` |
| 15 | 底部纯工具函数（Base64 解码与登录墙判定） | L14773–L14874 | 102 | `build_base64_lut`, `decode_base64`, `url_looks_like_auth_wall` | 无（纯 `std`） | `primitives.rs` |
| **生产区合计** | **L1–L14874** | — | **14,874** | **209 个函数**（含 10 行内联 `#[cfg(test)]` -> 净生产 **14,864 LOC**） | 16 生产兄弟模块 | 拆分为 ~14 个内聚子模块 |

**膨胀热点诊断**：仅前 **8 个巨型方法**（`tool_batch` 832L、`tool_handoff` 711L、`try_execute_fused_batch_segment` 693L、`tool_scout` 593L、`tool_navigate_with_options` 491L、`format_action_response` 459L、`tool_fill_form` 396L、`tool_network` 350L）合计就占 **4,525 LOC（占生产代码 30.4%）**，且其中 6 个属于“可选复合能力”而非核心浏览器引擎，证明分层剥离收益极大。

---

## 3. 目标分层架构与 `ActionHook` 横切边界

### 3.1 三层目标架构（零 Tokio / 零动态库反模式）

```mermaid
flowchart TB
    subgraph L0["接入协议层（外置薄适配层）"]
        MCP["sessfork-mcp (stdio JSON-RPC + packs.rs + McpSession)"]
        API["serve-api (纯 std HTTP/1.1)"]
        NH["native-host (Chrome/Edge Native Messaging)"]
    end

    subgraph L3["Layer 3: 可选能力模块（Static Capability Modules / Cargo Features）"]
        P_EXT["extract (markdown, table, scout, screenshot)"]
        P_FRM["forms (inspect_forms, fill_form, file_upload)"]
        P_BAT["batch (BatchStep, fused runner, SitePlaybook)"]
        P_NET["network (network, console, CLI replay hints)"]
        P_EVL["eval (frames, evaluate, cross-origin TOCTOU)"]
        P_HND["handoff (HandoffController, 2-phase headed)"]
        P_TRC["trace (flight recorder UI, site-memory ops)"]
        P_WMC["webmcp (webmcp_list, webmcp_call)"]
    end

    subgraph L2["Layer 2: 横切 ActionHook 管道（零动态派发 / 零锁静态组合）"]
        HK["HookPipeline<G, T, E>: GuardHook + TraceHook + EvidenceReceiptHook"]
    end

    subgraph L1["Layer 1: 最小 sessfork-core 内核"]
        CORE["BrowserCore = SessionRuntime + TabRegistry + StorageHydrator + TabAxState + Core 9 原语"]
        TRANS["CdpPipeClient (FD 3/4 零端口单管道 + ws_cdp 回环 WS) + Launcher + Profile"]
        PRIM["primitives (csprng, fs_safe 0700/0600, domain allowlist, base64, idle_parse)"]
    end

    MCP --> P_EXT & P_FRM & P_BAT & P_NET & P_EVL & P_HND & P_TRC & P_WMC
    MCP --> CORE
    P_EXT & P_FRM & P_BAT & P_NET & P_EVL & P_HND & P_TRC & P_WMC --> HK
    HK --> CORE
    CORE --> TRANS --> PRIM
    API --> TRANS
    NH --> PRIM
```

#### Layer 1：最小 `sessfork-core` 内核边界

`sessfork-core` 只保留“无它则无法驱动会话化无头浏览器”的不可分割基座，严格不包含 MCP 协议语义（移除 `ToolsetMode`）和复合策略：
1. **传输与进程生命周期**：`CdpPipeClient`（Unix FD 3/4 `--remote-debugging-pipe` + `ws_cdp` 回环 WebSocket）、`launcher.rs`（`attach`/`spawn`/`http`）、`profile.rs`、`proxy.rs`、空闲回收器与进程组无孤儿清理。
2. **Context / Tab 注册表与失效守卫**：`ContextState`、`TabRegistry`（`tabs`, `current_tab`, `scoped_tab_active`, `isolated_tab_expired`）。
3. **AX 快照与引用映射**：`ax.rs` + `TabAxState`（`ref_map`, `scope_ref_map`, `ref_frame_map`, `ref_registry`, `ax_cache`, `last_snapshot`, `last_subtree_snapshot`）+ 同源 iframe AX 合并。
4. **按域 `storageState` 注入与热重载**：`storage.rs` + `StorageHydrator`（`active_default_storage_state`, `default_state_fingerprint`, `default_state_host_cookies`, 隔离世界 `Page.addScriptToEvaluateOnNewDocument` 差分对账）。
5. **Core 9 核心动作原语**（与 [`rfc-pluginization-on-demand.md`](./rfc-pluginization-on-demand.md) 的 `core` 9 工具严格一一对应，同时区分历史 `--toolset core`）：
   - **`sessfork-core` Core 9 原语（= `--packs core` 9 工具）**：`browser_navigate`、`browser_navigate_back`、`browser_snapshot`、`browser_find`、`browser_click`、`browser_type`、`browser_press_key`、`browser_tabs`、`browser_close`（底层等待/下载收割与按域 `storageState` 注入原语同样驻留 Kernel 供 `navigate`/`click` 复调用；其独立 MCP 暴露工具 `browser_wait_for` 与 `browser_set_storage_state` 在协议层分别归属 `batch` 与 `handoff` Pack）。
   - **历史 `--toolset core` 清单**（`mcp.rs:L566–576`）：面向旧客户端的 9 工具正交视图（含 `browser_fill_form`/`browser_batch`/`browser_network`，不含 `browser_press_key`/`browser_navigate_back`/`browser_close`），在 Phase 0 由 `packs.rs` 100% 向后兼容保留。

#### Layer 2：`ActionHook` 横切边界与无借用冲突 Rust 状态拆分方案

**核心工程难题**：如果简单地在 `BrowserManager` 内塞一个 `hooks: Vec<Box<dyn ActionHook>>`，当 `BrowserManager` 调用 `hook.before_action(self)` 时会立刻触发 Rust 借用检查器的 **双重 `&mut self` 冲突**；而用 `RefCell`/`Arc<Mutex<_>>` 会引入运行时恐慌风险或热路径锁开销。

**零开销所有权拆分方案（Disjoint Sibling Fields + Static `HookPipeline`）**：
将 `BrowserManager` 拆为**互不相交的兄弟结构体字段**，门面方法同时将 `&mut self.core`（内核状态）与 `&mut self.hooks`（横切状态）按字段拆分借用传入，实现 **0 动态分配、0 `RefCell`、0 Tokio、0 锁竞争、编译期单态化内联**：

```rust
// --- Core Kernel State (no guard/trace/handoff/mcp fields) ---
pub struct BrowserCore {
    pub cfg: CoreConfig,
    pub runtime: SessionRuntime,     // cdp, active_launched, last_activity, default_profile_*
    pub contexts: ContextRegistry,   // HashMap<String, ContextState>
    pub tabs: TabRegistry,           // tabs, current_tab, scoped_tab_active, isolated_tab_expired
    pub storage: StorageHydrator,    // active_default_storage_state, fingerprint, host_cookies
}

// --- Cross-Cutting Action Metadata & Evidence ---
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    Navigate,
    Click { trusted: bool },
    Type { submit: bool },
    PressKey,
    FileUpload,
    FormFill { submit: bool },
    Batch,
    Evaluate { cross_origin: bool },
    WebMcpCall,
    Handoff,
    ReadOnly,
}

pub struct ActionMeta<'a> {
    pub tool_name: &'a str,
    pub action_label: &'a str,
    pub kind: ActionKind,
    pub session_id: &'a str,
    pub before_url: &'a str,
    pub prev_net_seq: u64,
    pub prev_load_seqs: (u64, u64),
}

pub enum PreActionDecision {
    Continue,
    /// Short-circuit without mutating the page (e.g., dialog guard or destructive pre-gate).
    ShortCircuit(ActionBlock),
}

/// Zero-overhead synchronous cross-cutting hook boundary.
/// Each hook owns its own state (`&mut self`) disjointly from `&mut BrowserCore`.
pub trait ActionHook {
    /// Invoked during `open_tab_in_context_with_profile` pipelined init (e.g., install guard fence).
    fn tab_init_commands(&self, _session_id: &str) -> Vec<(&'static str, serde_json::Value)> {
        Vec::new()
    }

    /// Runs BEFORE mutating CDP calls (e.g., arm runtime fence, capture PreToolTraceSnapshot).
    fn before_action(
        &mut self,
        _core: &mut BrowserCore,
        _meta: &ActionMeta<'_>,
    ) -> Result<PreActionDecision, String> {
        Ok(PreActionDecision::Continue)
    }

    /// Runs AFTER CDP dispatch + settle, BEFORE final receipt formatting.
    /// Allows guard fence drain, download harvesting, and write-outcome enrichment.
    fn after_dispatch(
        &mut self,
        _core: &mut BrowserCore,
        _meta: &ActionMeta<'_>,
        _blocked: &mut Option<ActionBlock>,
        _evidence: &mut ActionEvidence,
        _page_reloaded: bool,
        _should_settle: bool,
    ) {}

    /// Runs AFTER final receipt text is built (e.g., trace ring commit + site quirk learning).
    fn after_receipt(
        &mut self,
        _core: &mut BrowserCore,
        _meta: &ActionMeta<'_>,
        _elapsed: std::time::Duration,
        _outcome: &Result<String, String>,
    ) {}

    /// Runs BEFORE idle reap or explicit `tool_close` (e.g., seal trace streams, purge ephemeral rings).
    fn on_teardown(&mut self, _core: &BrowserCore) {}
}
```

**门面组合与字段拆分借用示例**（编译器直接证明 `&mut self.core` 与 `&mut self.guard`/`&mut self.trace` 互不重叠）：

```rust
pub struct BrowserManager {
    core: BrowserCore,
    // Disjoint cross-cutting hooks (concrete types => static dispatch, zero vtable/heap bloat)
    guard: GuardHook,            // owns `enabled: bool`, `guard_token: String`
    trace: TraceHook,            // owns `TraceRecorder`, `paused_waits: HashMap<u64, Instant>`
    // Disjoint optional capability controllers
    handoff: HandoffController,  // owns `active_handoff`, `last_handoff_started`
}

impl BrowserManager {
    /// Example: how `tool_click` borrows disjoint slices without RefCell or double-&mut self.
    pub fn run_mutating_action<F>(
        &mut self,
        meta: &ActionMeta<'_>,
        exec: F,
    ) -> Result<String, String>
    where
        F: FnOnce(&mut BrowserCore, &GuardHook) -> Result<(Option<ActionBlock>, ActionEvidence), String>,
    {
        if let PreActionDecision::ShortCircuit(block) =
            self.guard.before_action(&mut self.core, meta)?
        {
            return self.core.format_blocked_receipt(meta, &block, &self.guard);
        }
        let (mut blocked, mut evidence) = exec(&mut self.core, &self.guard)?;
        self.guard.after_dispatch(
            &mut self.core, meta, &mut blocked, &mut evidence, /* ... */ false, false,
        );
        self.core.format_action_response_with_evidence(meta, blocked.as_ref(), evidence)
    }
}
```

**各横切关注点在 `ActionHook` 上的精确落位**：
- **`GuardHook`**（来自 `guard.rs` + `browser.rs` L2882–2933, L7583–7640）：
  - `tab_init_commands`：启用 `--guard-destructive` 时注入 `Page.addScriptToEvaluateOnNewDocument(build_runtime_fence_init_js(&self.guard_token))`（并标记为 fail-closed，失败立即关闭 Target）。
  - `before_action` / `after_dispatch`：为 `Evaluate` 臂装/撤防 `arm_guard_fence`/`disarm_guard_fence`，为 `Click`/`Batch` 在 `page_reloaded == false` 时执行 `drain_guard_fence(sid, wait_ms)`，为 `PressKey` 拦截非 `alert` JS 弹窗的确认键。
- **`TraceHook`**（来自 `trace.rs` + `browser.rs` L14180–14456）：
  - `before_action` / `after_receipt`：接管当前 `mcp.rs:L910–919` 手动调用的 `begin_tool_trace`/`finish_tool_trace`，采集双锚点（`TargetAnchor`）、401/403/429 网络告警、站点交互怪癖与安全 Playbook 自动晋升。
  - `on_teardown`：在 `reap_if_idle` 和 `tool_close` 销毁进程前，强制执行 `seal_all_streams()` 与 `purge_ephemeral_rings()`。
- **`ActionEvidence` + `ReceiptFormatter`**（`browser.rs:L5122–5643`）：
  - 留在 `core/receipt.rs` 作为所有写操作共享的唯一回执引擎，确保 `write_status()`（`WRITE_FAILED` / `WRITE_UNCONFIRMED` / `PENDING_NETWORK` / `UI_CHANGED`）、`pre_write_dom_sig`、`LOOP_GUARD` 与下载回执在所有包（`core`、`forms`、`batch`）中行为 100% 一致。

#### Layer 3：可选能力模块边界与非目标护栏

| 能力模块 | 依赖的 Kernel 接口 | 依赖的兄弟模块 | 独占状态（可零成本剥离） |
| :--- | :--- | :--- | :--- |
| `extract` | `BrowserCore::cdp()`, `capture_settled_snapshot()`, `ensure_started()`, 临时 Tab 创建/关闭 | `markdown.rs`, `table.rs`, `forms.rs`（仅 `scout` 表单摘要） | 无持久化状态 |
| `forms` | `BrowserCore::cdp()`, `resolve_target_object_id()`, `validate_upload_paths_against_roots()`, `format_action_response()` | `forms.rs`, `storage.rs` | `TabState.staged_uploads`, `pending_combobox_mismatch` |
| `batch` | `BrowserCore::cdp()`, `resolve_batch_target_object_id()`, `format_action_response()`, `GuardHook`, `TraceHook`（Playbook 读写） | `forms.rs`, `guard.rs`, `trace.rs` | 无额外状态 |
| `network` | `BrowserCore::cdp().network_entries*()`, `StorageHydrator`（vault key 名提示） | `network.rs`, `storage.rs` | 无额外状态 |
| `eval` | `BrowserCore::cdp()`, `query_frame_tree()`, `GuardHook`（guarded isolated world） | `guard.rs`, `webmcp.rs`（`FrameOriginInfo`） | 无额外状态 |
| `handoff` | `BrowserCore::cdp()`, `StorageHydrator`, `forms` 预填辅助, `validate_upload_paths_against_roots()` | `handoff.rs`, `forms.rs`, `profile.rs`, `storage.rs`, `native_host.rs` | `HandoffController`（`active_handoff`, `last_handoff_started`） |
| `trace` | `BrowserCore::tabs` 只读元数据, `TraceHook` | `trace.rs` | `TraceRecorder` |
| `webmcp` | `BrowserCore::cdp()`, `query_frame_tree()` | `webmcp.rs` | `TabState.webmcp_error` |

**明确禁止的反模式（Anti-Bloat Guardrails）**：
- **禁止引入 Tokio / `async-std` / `async-trait`**：当前架构仅用 1 条 stdin 读线程（`main.rs:L690`）+ 1 条 CDP 读线程（`cdp.rs:L2926`）+ `std::sync::mpsc`，单管道冷启动与延迟极低；引入 async 运行时会增加 1.5–3 MB 二进制体积并破坏确定性同步锁序。
- **禁止 `.dylib`/`.so` ABI 动态插件或 WASM 运行时（`wasmtime`/`wasmer`）**：Rust 无稳定 ABI，且 WASM 运行时会直接将 2.56 MiB 单二进制膨胀 5–10 倍；可插拔边界在进程外协议层（L1 `StorageState Provider` CLI、L2 MCP Capability Packs）和编译期 Cargo Feature 层解决。

---

## 4. 零回归分阶段演进路线图（Phased Zero-Regression Extraction Roadmap）

### Phase 0：与 3–5 天外科手术式 RFC 对齐（`browser.rs` **0 行结构性改动**）

> **与 [`docs/rfc-pluginization-on-demand.md`](./rfc-pluginization-on-demand.md) 严格对齐的边界约定**：

1. **`browser.rs` 改动量 = 0 LOC**：
   - 不向 `BrowserConfig` 添加任何新字段（避免触动 `mcp.rs`(20)、`browser.rs`(10)、`main.rs`(1) 共 **31 处** `BrowserConfig { ... }` 结构体字面量，也不加深 `ToolsetMode` 已存在的层倒置）。
   - 不拆分 `impl BrowserManager`，不修改任何现有 `tool_*` 签名。
2. **新增/修改精确落点（全部局限在 MCP 协议壳层）**：
   - 新增 `rust/sessfork-mcp/src/packs.rs`：定义 9 个互斥 Tool Packs（覆盖 `mcp.rs` 全部 27 个工具：`core` 9、`extract` 4、`forms` 3、`batch` 2、`network` 2、`eval` 2、`handoff` 2、`trace` 1、`webmcp` 2）+ 1 个只读 Policy Pack（`guard`，直接映射到已存在的 `BrowserConfig.guard_destructive` L1458，**严禁**由 LLM 动态关闭），用单个 `u16` 位掩码 `PackSet` 管理激活与封禁集合（零堆分配）。
   - `rust/sessfork-mcp/src/mcp.rs`：引入 `McpSession`（持有 `PackState`）、轻量按需加载元工具 `browser_load_pack` 与 `handle_jsonrpc_message_with_session`（返回响应 + 可选 `notifications/tools/list_changed` 通知帧），同时保留现有 `pub fn handle_jsonrpc_message(msg: &Value, browser: &mut BrowserManager) -> Option<Value>` 作为 100% 兼容测试垫片。
   - `rust/sessfork-mcp/src/main.rs`：解析 `--packs` / `--dynamic-packs` / `--deny-packs` / `--schema-style`（同时 100% 向后兼容 `--toolset full|core` 与 `SESSFORK_MCP_TOOLSET`，并发传 `--packs` 与 `--toolset` 时 fail-closed 返回退出码 `2`），并在主循环（L756）将通知帧逐行 flush 到 stdout。
   - `rust/sessfork-mcp/src/native_host.rs`（可选）：`setup` 子命令（L1535–1760）透传 `--packs` / `--deny-packs` / `--dynamic-packs` 参数。
   - 直接复用 `BrowserManager` **已存在的 4 个只读访问器**：`toolset_mode()`(L1584)、`handoff_enabled()`(L1588)、`has_storage_state()`(L1592)、`trace_ring_capacity()`(L1580)。
3. **Phase 0 回归门禁**：
   - `cargo test`（全部 215+ Rust 单元测试通过，含新增 `packs.rs` 完备性测试：27 工具零遗漏、零重复、`--toolset core` 兼容测试、`--deny-packs eval` 硬拒绝测试）。
   - `PYTHONPATH=src python3 -m unittest discover -s tests`（或 `pytest tests/test_rust_mcp_e2e.py`）Python 测试套件全绿。
   - `python3 scripts/security_verify.py` 全量对抗安全探针全绿（当前实测 **47 项检查覆盖 D1–D16**，包含 `docs/security-report.md` 原 40/40 基线及 D15/D16 扩展；Phase 0 Day 5 合并 D17 后升级为 **51 项 D1–D17**）。

---

### Phase 1：单 Crate 内部机械拆分（`src/browser.rs` -> `src/browser/*.rs`）

**触发时机**：Phase 0 交付完成且主线稳定后，按机械搬迁原则分批执行，**对外行为零变更、二进制体积零增长、Cargo 依赖零新增**。

#### 1.1 目标目录布局

```text
rust/sessfork-mcp/src/
├── primitives.rs            # 切断 6 条倒置边：csprng, fs_safe(0700/0600), domain, base64, parse_idle_timeout_secs, find_moli_binary
├── packs.rs                 # Phase 0 产出的 MCP Capability Packs（吸收原 ToolsetMode）
├── mcp.rs / main.rs / api_server.rs / native_host.rs
├── cdp.rs / ws_cdp.rs / ax.rs / storage.rs / profile.rs / launcher.rs / proxy.rs / downloads.rs
├── guard.rs / trace.rs / forms.rs / network.rs / markdown.rs / table.rs / handoff.rs / webmcp.rs
└── browser/
    ├── mod.rs               # 仅 re-export 公共 API + BrowserManager 顶层组装（<250 LOC）
    ├── config.rs            # CoreConfig / BrowserConfig + 常量
    ├── state.rs             # BrowserCore, SessionRuntime, ContextState, TabState, TabAxState, ActionEvidence
    ├── params.rs            # NavigateCallOptions, ScoutCallOptions, SavePlaybookSpec, BatchTarget, BatchStep 解析
    ├── lifecycle.rs         # ensure_started_inner, ensure_context_with_profile, open_tab_in_context_with_profile, reap_if_idle, tool_tabs, tool_close, Drop
    ├── storage_sync.rs      # apply_storage_state_to_context, prepare_tab_init_script_for_origin, reconcile_tab_landed_origin, maybe_auto_reload_default_state, tool_set_storage_state
    ├── frames.rs            # FrameTree 解析, authorize_frame_evaluate, isolated_world / guarded_isolated_world 执行
    ├── snapshot.rs          # capture_settled_snapshot, enrich_ax_nodes_with_same_origin_iframes, ensure_synced_ax_cache, resolve_target_on_cdp, tool_snapshot_with_ref, tool_find
    ├── receipt.rs           # ActionEvidence, write_status, format_action_response, LOOP_GUARD, zero-layout 虚拟列表探测
    ├── navigate.rs          # tool_navigate_with_options, tool_navigate_back, url_looks_like_auth_wall
    ├── actions.rs           # tool_click, execute_trusted_click_once, tool_type, tool_file_upload, handle_active_js_dialog, tool_press_key
    ├── wait.rs              # poll_wait_condition, harvest_downloads, tool_wait_for
    ├── batch.rs             # tool_batch_with_playbook, try_execute_fused_batch_segment, tool_batch, playbook build/materialize
    ├── forms_ops.rs         # tool_inspect_forms, execute_form_field_batch, tool_fill_form, record_staged_upload
    ├── extract.rs           # tool_extract_markdown, read_markdown, tool_extract_table, tool_scout, tool_take_screenshot
    ├── network_ops.rs       # tool_network, tool_console_messages, collect_vault_auth_key_names, format_cli_replay_hint
    ├── eval_ops.rs          # tool_frames, tool_evaluate
    ├── handoff_ops.rs       # HandoffController + tool_handoff + apply_handoff_prefill_and_uploads
    ├── webmcp_ops.rs        # tool_webmcp_list, tool_webmcp_call, confirm_declarative_webmcp_form
    ├── trace_ops.rs         # TraceHook + begin/finish_tool_trace + tool_trace_with_args
    └── tests.rs             # 原 L14875–17201 的 35 个单元测试
```

#### 1.2 推荐的 6 步零回归机械提交序列

每一步必须单独通过 `cargo test` + `cargo clippy --all-targets`（单次 PR 仅做纯代码搬迁，不混入功能变更）：

1. **PR 1.1（断环）**：新增 `primitives.rs`，搬入 `fill_csprng_bytes`（自 `api_server.rs`）、`parse_idle_timeout_secs`（自 `browser.rs:L214`）、`find_moli_binary`（自 `main.rs:L90`）、`decode_base64`（自 `browser.rs:L14801`）、`host_matches_domain`/`origin_host`/`ensure_dir_no_symlink`（自 `native_host.rs`）；消除第 1.3 节列出的前 5 条倒置/循环依赖。
2. **PR 1.2（纯数据结构与叶子工具外提）**：将 `browser.rs` 转为 `browser/mod.rs`，率先抽出零状态耦合的大块能力：`params.rs`（L303–929）、`webmcp_ops.rs`（L12952–13268）、`handoff_ops.rs`（L13269–14179）、`network_ops.rs`（L1895–2064 + L11432–11792）、`extract.rs`（L116–213 + L1190–1284 + L10839–11431 + L11793–11932 + L12915–12951）。一次削减 `browser.rs` 约 **4,300 LOC**。
3. **PR 1.3（表单与批处理外提）**：抽出 `forms_ops.rs`（L12012–12914）与 `batch.rs`（L8090–10264 + L10335–10368），再削减约 **3,200 LOC**。
4. **PR 1.4（内核横切拆分）**：抽出 `frames.rs`、`storage_sync.rs`、`snapshot.rs`、`receipt.rs`、`wait.rs`、`navigate.rs`、`actions.rs`、`eval_ops.rs`、`trace_ops.rs`、`lifecycle.rs`、`tests.rs`。至此 `browser/mod.rs` 降至 <250 LOC。
5. **PR 1.5（结构体拆分与 `ActionHook` 落地）**：将 `BrowserManager` 20 字段收口为 `core: BrowserCore` + `guard: GuardHook` + `trace: TraceHook` + `handoff: HandoffController`；将 `TabState` 11 个快照字段收口为 `TabAxState`；将原 `ToolsetMode` 从 `BrowserConfig` 彻底迁出至 `packs.rs`。
6. **PR 1.6（全量回归门禁）**：
   - `cargo test`（215+ tests 全绿）
   - `cargo build --release` 验证二进制体积保持在 **≤ 2.8 MiB**（当前 2.56 MiB）
   - `PYTHONPATH=src python3 -m unittest discover -s tests` 全套 E2E（含 `test_rust_mcp_e2e.py`、`test_arena_core16.py`、`test_direct_api.py`）
   - `python3 scripts/security_verify.py`（Phase 0 完成后全部 **51/51** `D1–D17` 对抗安全探针通过，零退化；当前基线 **47/47** `D1–D16`）。

---

### Phase 2：Cargo Workspace + Feature Flags（严格触发门控，未达门槛绝不提前开工）

**硬性触发门槛（满足任一才启动 Phase 2，否则永久停留在 Phase 1 单 Crate）**：
1. 上游 Rust 生态嵌入方（如 `lexmount/moli`、`agent-browser` 或付费企业客户）明确提出将 `sessfork-core` 作为 **Rust library dependency** 嵌入，而不是通过 `sessfork-mcp` 子进程/CLI 集成；
2. 出现需要裁剪极小二进制（如嵌入式/容器 `core-only` < 1.5 MiB）的真实分发需求，或单 crate 增量编译时间持续超过 15 秒。

**触发后的 Workspace 拓扑与 Feature 设计**：

```text
rust/
├── Cargo.toml                  # [workspace] resolver = "2"
└── crates/
    ├── sessfork-primitives/    # 零依赖原语（csprng, fs 0700/0600, domain, base64, ws_cdp 回环校验）
    ├── sessfork-cdp/           # CdpPipeClient (FD 3/4 + ws_cdp), 泛型事件槽位（解除对 webmcp/markdown 硬依赖）
    ├── sessfork-core/          # BrowserCore, ActionHook, ax, storage, profile, launcher, proxy, downloads, Core 9 原语
    ├── sessfork-packs/         # Cargo features 按需编译：pack-extract, pack-forms, pack-batch, pack-network, pack-eval, pack-handoff, pack-trace, pack-webmcp, policy-guard
    └── sessfork-mcp/           # 薄二进制入口：main.rs, mcp.rs, packs.rs + 可选 features: serve-api, native-host
```

**编译期 Feature 矩阵**（保持默认发布二进制 100% 向后兼容）：
- `default = ["full", "serve-api", "native-host"]`（与当前 `sessfork-mcp` 功能完全等价）
- `full = ["pack-extract", "pack-forms", "pack-batch", "pack-network", "pack-eval", "pack-handoff", "pack-trace", "pack-webmcp", "policy-guard"]`
- `core-only = []`（仅编入 `sessfork-core` + `mcp` + `packs` 壳，供上游极简嵌入）

---

## 5. 必须永久守住的高风险不变量清单（High-Risk Invariants to Preserve）

任何 Phase 1 拆文件或 Phase 2 抽 crate 重构，**绝不允许破坏**以下 10 条从 `browser.rs` / `cdp.rs` / `downloads.rs` / `mcp.rs` 源码中核实的核心不变量：

| # | 不变量名称 | 源码精确锚点 | 必须守住的行为语义 | 违背后的严重后果 | 守门测试 / 安全探针 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **写入结果保真与 `WRITE_FAILED` 升级** | `browser.rs:L1508–1517` (`ActionEvidence`), `L5122–5169` (`collect_triggered_writes`, `write_status`), `L5186–5643` (`format_action_response`), `mcp.rs:L928–934` | 仅统计 `e.involves_write()`（过滤后台 GET 轮询以免屏蔽 `LOOP_GUARD`）；仅直接 HTTP `>=400` 且无重定向/部分成功才判 `WRITE_FAILED`（并由 `mcp.rs` 标 `isError=true`）；丢回复/重定向写/无 UI 变化的 2xx 必须判 `WRITE_UNCONFIRMED`；批处理用 `pre_write_dom_sig` 防止前置填表掩盖提交失败；后续步被拦截绝不覆盖前序已发出的写请求（`blocked.filter(\|_\| triggered_writes.is_empty())` L5473）。 | Agent 误判写失败而**重复扣款/重复下单**，或将静默失败当成功继续往下跑。 | `browser.rs` `tests` + `mcp.rs` `tests` |
| 2 | **过期隔离标签页与 `scoped_tab_active` 失效闭环** | `browser.rs:L1712–1723` (`clear_disconnected_tabs`), `L1740–1773` (`ensure_started_inner`), `L3398–3436` (`activate_tab_by_id_scoped` / `restore_tab_after_scoped`), `L6180–6191` | 非 `"default"` 隔离上下文在空闲回收或进程崩溃时锁定 `isolated_tab_expired = true`，后续调用必须 fail-closed 报错，**严禁**静默重启到 `"default"` 上下文；传入显式 `tabId` 时 `scoped_tab_active = true` 禁止自动重启空白页。 | 隔离账号工作流静默串号，导致默认上下文 Cookie 泄露到隔离租户目标站。 | `browser.rs` `tests` + `mcp.rs` `tests` + `security_verify.py` D12 |
| 3 | **下载区隔离与防路径遍历/覆盖** | `downloads.rs:L45–249`, `browser.rs:L2521–2531`, `L10707–10736` (`harvest_downloads`) | 强制 `Page.setDownloadBehavior(behavior="allowAndName", downloadPath="<output_dir>/downloads/.incoming")`（0700 无符号链接）；仅按 GUID 从 `.incoming` 消费常规文件；文件名净化移除路径遍历/隐藏点文件/Windows 保留设备名/敏感凭证名；用 `hard_link` + `remove_file`（回退 `O_CREAT\|O_EXCL\|O_NOFOLLOW` 0600）防止同名覆写。 | 恶意站点通过 `Content-Disposition` 覆盖 `~/.sessfork/state.json` 或任意宿主机文件。 | `downloads.rs` 4 单元测试 + `security_verify.py` D4 |
| 4 | **JS 模态弹窗零等待快失败 + 破坏性确认拦截** | `cdp.rs:L86–119` (`is_dialog_safe_cdp_method`), `L2392–2443` (`call_ref` store-before-load 屏障), `browser.rs:L7583–7754` (`resolve_dialog_key_decision`, `handle_active_js_dialog`) | 仅 `Target.*`/`Browser.*`/`Storage.*`/`Page.handleJavaScriptDialog`/`Page.setDownloadBehavior` 允许在弹窗打开时下发，其余页面 CDP 调用立即返回 `PAGE_DIALOG_OPENED`（避免挂死 20s）；`--guard-destructive` 激活时，对非 `alert` 弹窗（`confirm`/`prompt`/`beforeunload`）拒绝 `Enter`/空格确认，只放行 `Escape` 取消。 | 渲染线程被 `alert`/`confirm` 挂起导致整条工具链 20 秒超时死锁，或 Agent 误按 Enter 确认删除弹窗。 | `cdp.rs` `tests` + `security_verify.py` D14 (`dlg_enter_blocked`) |
| 5 | **全链路零凭据回显（Zero-Secret-Echo）** | `browser.rs:L6096–6125`, `L7349–7401` (`forbidden_dirs`/`forbidden_files`), `L11443–11792` (`tool_network`), `L13469–14179` (`tool_handoff`), `mcp.rs:L1150–1158` | 任何工具输出、回执、网络列表、JSON shape、CLI replay hint、表单填值回执、批处理日志、Handoff 回执、Trace `.jsonl` 均不得回显 Cookie 原值、Auth Header 值、密码或输入明文；`--upload-root` 强制排除 `output_dir`/`profiles_dir`/`storage_state` 文件；MCP `browser_tabs` 永久封禁直接 `proxy`/`proxyServer` 参数防代理外泄。 | Prompt Injection 或日志落盘直接窃取用户线上登录态和敏感输入。 | `security_verify.py` D5, D6, D9, D10, D11, D13, D15, D16 |
| 6 | **单管道 FD 3/4 低延迟、流水线建页与零孤儿退出** | `cdp.rs:L2008–2095` (`spawn_moli_with_options`), `L2500–2540` (`call_pipelined`), `L3452–3478` (`terminate_child_process_group_with_eof`), `L3502–3575` (`impl Drop for CdpPipeClient`), `browser.rs:L2489–2614`, `L14684–14771` (`tool_close`, `Drop`) | Unix 下用 `CLOEXEC` 管道安全重映射到 FD 3/4 且 `setpgid(0, 0)` 独立进程组（Windows 用 `Win32JobGuard`）；新建标签页 8+ 条 CDP 初始化命令通过 `call_pipelined` 一次写盘批量下发；外接 `--cdp-url` 关闭时仅释放本进程创建的隔离 `BrowserContext`，绝不误杀用户浏览器；Drop 时确保关闭管道/清理 handoff 临时目录与子进程组。 | 退化为 TCP 端口暴露、冷启动 RTT 翻倍、或留下僵尸 Moli/Chrome 进程与临时凭证目录。 | `cdp.rs` `tests` + `security_verify.py` D12, D13 |
| 7 | **按域隔离世界 `localStorage` 水合与主世界防篡改** | `browser.rs:L3100–3243` (`apply_storage_state_to_context`), `L3245–3321` (`prepare_tab_init_script_for_origin`), `L3323–3382` (`reconcile_tab_landed_origin`) | 仅信任浏览器权威 CDP `Page.getFrameTree` Origin（绝不信任页面 JS `location.href`）；按单 Origin 差分安装 `Page.addScriptToEvaluateOnNewDocument(worldName="__sessfork_ls_isolated")` 并在严格隔离世界同步；永不向无关 Origin 暴露全量 `origins` 列表；非隐身主上下文（`ctx_id.is_empty()`）绝不调用 `Storage.clearCookies` 以保护养号数据。 | 恶意页面篡改 `Storage.prototype` 窃取跨域 Token，或误清空指纹浏览器原生养号 Cookie。 | `security_verify.py` D3 (`origin_scoped_hydration_under_main_world_tampering`) |
| 8 | **跨源 iframe TOCTOU 防护与隔离世界不降级** | `browser.rs:L991–1072` (`build_guarded_frame_eval_expression`, `authorize_frame_evaluate`), `L2789–2880` (`eval_in_guarded_isolated_world_on_cdp`), `L7944–8088` (`tool_evaluate`) | 子 iframe 必须走隔离世界执行，创建失败时 fail-closed **严禁回退到顶层文档**；跨源评估必须同时显式提供 `frameId` + `allowCrossOrigin=true` + 精确 `expectedOrigin`，并在隔离世界执行前二次校验真实非不透明 Origin 防导航中途 TOCTOU；`--guard-destructive` 下所有 `evaluate` 均锁定在禁用写网络/提交原语的 `GUARD_EVAL_ISOLATED_WORLD_NAME`。 | 跨源数据越权读取或通过 `browser_evaluate` 绕过破坏性写操作守卫。 | `security_verify.py` D9, D14 (`guard_isolates_evaluate_and_blocks_bypasses`) |
| 9 | **`--guard-destructive` 双层围栏与人工接管永不自动提交** | `browser.rs:L2533–2605` (fail-closed 安装), `L2882–2933` (`arm/disarm/drain_guard_fence`), `L7186–7191`, `L13469–14179` (`tool_handoff`) | `--guard-destructive` 激活时若 `Page.addScriptToEvaluateOnNewDocument` 安装围栏失败必须立即关闭 Target 并报错；CLI/env 解析 fail-closed 且运行时不可被动态 Pack 调用关闭；`browser_handoff` 仅预填并滚动至提交按钮，**永不自动点击 Submit**，且支持 1 并发锁与冷却期。 | 安全守卫静默失效导致高危写/删请求直达生产服务器，或人工复核环节被绕过自动提交。 | `security_verify.py` D13, D14, D15 (`playbook_replay_preserves_guard_destructive`) |
| 10 | **Ephemeral 零落盘与空闲回收/Handoff 互斥** | `browser.rs:L1636–1654` (`next_idle_deadline`), `L1656–1710` (`reap_if_idle`), `L6066–6079` (`tool_tabs` close), `L14524–14527` (`set_site_hint`) | Ephemeral Profile 绝不落盘 `site_memory`、Playbook 或 trace 文件，且关闭隔离上下文或空闲回收前必须先 `seal_all_streams()` + `purge_ephemeral_rings()`；存在活跃 `active_handoff` 时空闲回收只追踪 `ho.expires_at`，绝不在用户手动过验证中途杀掉无头 Moli；空闲回收保留 `active_default_storage_state` 以便下次调用透明恢复登录态。 | 临时隐私会话向磁盘残留访问痕迹，或用户在有头窗口做 2FA 时后台无头会话被误杀导致接管失败。 | `security_verify.py` D12, D13, D15 (`ephemeral_profile_zero_disk_site_memory`) |

---

## 6. 配套文档与校验命令速查

- **Phase 0 外科手术式插件化 RFC**：[`docs/rfc-pluginization-on-demand.md`](./rfc-pluginization-on-demand.md)
- **历史安全审计报告（D1–D15 基线）**：[`docs/security-report.md`](./security-report.md)
- **每次 Phase 0 / Phase 1 改动后的标准回归验证命令**：
  ```bash
  # 1. Rust 单元测试（215+ tests）与静态检查
  cargo test --manifest-path rust/sessfork-mcp/Cargo.toml
  cargo clippy --manifest-path rust/sessfork-mcp/Cargo.toml --all-targets

  # 2. 发布构建与单二进制体积核查（目标保持 ~2.6 MB）
  cargo build --release --manifest-path rust/sessfork-mcp/Cargo.toml
  ls -lh rust/sessfork-mcp/target/release/sessfork-mcp

  # 3. 端到端与对抗安全探针全量验证（当前 47 项 D1..D16；RFC Day 5 补齐 D17 后为 51 项）
  PYTHONPATH=src python3 -m unittest discover -s tests
  python3 scripts/security_verify.py
  ```
