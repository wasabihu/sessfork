# Sessfork 第一至第三层第一性原理性能优化架构与基准归档

- **归档日期**：2026-12-09
- **验证硬件**：Apple Silicon M5（macOS，内核 `AF_UNIX` 流式管道与本地 SSD 实测）
- **核心约束**：零新增第三方依赖（Python 标准库 `dependencies = []`；Rust 仅保留 `serde`、`serde_json`、`libc`）、零默认后台常驻守护进程、全部功能与安全红线 100% 兼容零退化。

---

## 一、总体设计哲学与演进脉络

从第一性原理审视认证态无头浏览器系统，端到端延迟、内存占用与大模型上下文消耗并非由底层内核带宽决定，而是由**不必要的工作（Unnecessary Work）**决定：

1. **第一层（存储与密码学减法）**：消除“为提取单站点凭证而拷贝并全表扫描几百个站点的 LevelDB/SQLite 目录”、消除“逐条跨 FFI 调用解密函数”、消除“把所有已存站点的 `localStorage` 打包进同一段初始化脚本注入每个新页面”。
2. **第二层（状态指纹短路与差分协议）**：消除“源库未变时的重复解析与无意义原子双写”、消除“单站点刷新时清空并重装全部 50 个标签页状态”、消除“`serve-api` 建连时的 10 次串行 CDP 往返”以及“每轮对话重复广播低频诊断工具 Schema”。
3. **第三层（事件驱动增量树与多步融合流水线）**：消除“每次快照、查找与无变更复核都跨管道拉取兆字节级全量无障碍树”、消除“`100 ms` 轮询睡眠与 `55 ms` 固定防护盲睡”、消除“`browser_batch` 多步表单填充与点击之间的逐指令串行往返”。

```mermaid
flowchart LR
    L1["第一层：存储索引剪枝与密码学批处理"] --> L2["第二层：指纹短路、差分热重载与预热单次RTT"]
    L2 --> L3["第三层：无障碍树增量镜像、零轮询收敛与多步融合流水线"]
```

---

## 二、三层架构改造原理与函数级落点

### 2.1 第一层：存储尾部索引剪枝、向量化 AES-CBC 与按 Origin 精准注入

1. **LevelDB SSTable 只读 `os.pread` 尾部索引剪枝（`src/sessfork/localstorage.py`）**
   - 直接在原目录通过 `lstat` 拒绝符号链接并以只读描述符调用 `os.pread` 读取 SSTable 末尾 `48 B` Footer，定位 Index Block 与重启点（Restart Points）数组。
   - 利用 Chromium LocalStorage 键格式 `_<origin>\x00\x01<key>` 的字典序局部性，在重启点上执行二分查找，仅读取并 Snappy 解压目标域名覆盖的数据块；配合 WAL 增量合并与 MVCC 序列号墓碑裁剪，避免整目录临时拷贝。
2. **SQLite B-Tree 跳表枚举与精确 `IN` 下推（`src/sessfork/chrome.py`）**
   - 利用 `cookies(host_key, ...)` 复合唯一索引的前导列局部性，通过递归 B-Tree 跳表扫描（`_SKIP_SCAN_HOSTS_CTE`，硬上限 `_MAX_SKIP_SCAN_DISTINCT_HOSTS = 2048`，超出时自动回退单遍扫描以锁定 $O(\min(K \log N, N))$ 最坏复杂度）枚举匹配子域并转化为精确 `host_key IN (...)` 索引点查；仅当数据库存在并发排他锁时才回退至临时快照读取。
3. **向量化硬件 AES-128-CBC 批解密（`src/sessfork/crypto.py`）**
   - 利用 CBC 解密自同步性质 $P_i = D_K(C_i) \oplus C_{i-1}$，将多条 Chromium `v10`/`v11`/`v24` Cookie 密文前拼接固定 `16 B` 空格 IV 块合成为单段连续字节缓冲区，通过单次 `CCCrypt`（macOS CommonCrypto）或 `EVP_DecryptUpdate`（Linux OpenSSL）完成整批硬件 AES-NI/ARMv8 Crypto 扩展解密，并在切分时严格忽略跨条目的首块衔接伪块。
4. **紧凑序列化与按 Origin 精确脚本装载（`src/sessfork/state.py`、`rust/sessfork-mcp/src/storage.rs`、`browser.rs`）**
   - 热重载镜像统一采用紧凑 JSON 落盘；Rust 侧构建 `OriginScriptIndex`，在 `tool_navigate_with_options` 与落地重定向对账 `reconcile_tab_landed_origin` 中仅向匹配当前权威 `securityOrigin` 的标签页装载单站点初始化脚本，跨源跳转时立即卸载旧脚本。

### 2.2 第二层：三元组源指纹短路、128 位差分热重载、预热池与双模 Schema

1. **源库 `(inode, mtime_ns, size)` 指纹短路与双写消除（`src/sessfork/chrome.py`、`state.py`、`cli.py`）**
   - `compute_browser_source_fingerprint` 采集 SQLite 主文件及 `-wal`、LevelDB `CURRENT` / `.ldb` / `.log` 的 `(st_ino, st_mtime_ns, st_size)` 聚合 SHA-256 指纹；当请求作用域与源指纹未变，且现有 `state.json` 与热重载镜像均满足目录 `0700`、文件 `0600` 非符号链接红线时，`try_short_circuit_unchanged_fork` 直接在亚毫秒级完成短路返回。
   - `upsert_session_state` 在归并排序后与内存已有结构做精确等价比较，无实质变更时跳过临时文件创建与双份 `os.replace`。
2. **128 位双种子 FNV-1a 差分热重载（`rust/sessfork-mcp/src/storage.rs`、`browser.rs`）**
   - `ContentFingerprint128` 对 Cookie 集合与各 Origin 的 `localStorage` 键值计算 128 位指纹。`apply_storage_state_to_context` 在 Cookie 指纹未变时跳过 `Storage.clearCookies` + `Storage.setCookies`；`build_origin_script_index_incremental` 复用未变更 Origin 的已编译脚本，仅对指纹变化的活跃标签页重装 `Page.addScriptToEvaluateOnNewDocument`。
3. **`serve-api` 预热待命池与单次管道化水合（`rust/sessfork-mcp/src/api_server.rs`、`cdp.rs`）**
   - `CdpPipeClient::call_pipelined` 将同一会话的多条独立初始化指令合并为单次内核管道/WebSocket 批量写并支持乱序 ID 收集；`serve-api` 维护最多 `MAX_WARM_POOL_SIZE = 4` 个预热隔离 `BrowserContext`，新会话认领预热槽位后仅需 1 次管道化 RTT 即可完成 Cookie、仿真环境与防护脚本注入。
4. **正交核心工具集与上下文自适应展开（`rust/sessfork-mcp/src/mcp.rs`、`main.rs`）**
   - 新增 `--toolset core|full`（及环境变量 `SESSFORK_TOOLSET`）。`core` 模式在初始 `tools/list` 中仅广播 9 个高频正交工具（`browser_navigate`、`browser_snapshot`、`browser_find`、`browser_click`、`browser_type`、`browser_fill_form`、`browser_batch`、`browser_network`、`browser_tabs`），当启用 `--guard-destructive` 接管或页面检测到动态 WebMCP 工具时按需解锁对应工具，同时 `tools/call` 保持全部 27 个工具 100% 向后兼容可调用。

### 2.3 第三层：无障碍树增量镜像、零轮询事件收敛与多步融合流水线

1. **无障碍树增量事件队列与原地修补镜像（`rust/sessfork-mcp/src/cdp.rs`、`ax.rs`、`browser.rs`）**
   - `cdp.rs:SharedState` 新增 `AxSyncState`（硬上限 `MAX_AX_DELTA_QUEUE_NODES = 1024`），消费 `Accessibility.nodesUpdated` 与 `Accessibility.loadComplete` 推送并唤醒 `dom_cv`，以连续区间 `[base_seq, ax_seq]` 保证补丁链严密衔接；一旦队列溢出或发生顶层导航自动置 `dirty_full = true` 回退全量同步。
   - `ax.rs:CachedAxTree`（硬上限 `MAX_CACHED_AX_NODES = 16_384`）通过 `id_to_idx` 哈希索引在 $O(k)$ 时间内原地应用增量补丁，严格校验根节点身份及更新节点的 `childIds` 完整性（悬空引用立即回退全量拉取），并在累积删除达阈值时通过迭代式 DFS `gc_unreachable` 回收卸载子树。
   - `browser.rs` 实施双层一致性协议：在推送 `Accessibility.*` 事件的 Chromium 引擎上，动作与读取均走增量同步，热路径在 `capture_settled_snapshot` 中仅执行 `120 B` 元数据校验而跳过兆字节级 `getFullAXTree`；在轻量 `moli` 引擎上，同轮只读工具（`browser_snapshot`、`browser_find`）零 RTT 复用缓存，动作分发后自动刷新全量树。`resolve_batch_target_object_id` 优先从鲜活 `CachedAxTree` 或 `< 1 KB` 的 `Accessibility.queryAXTree` 解析动态目标。
   - `ax.rs:SnapshotEntry` 重构为 `{ rendered: String, key_len: u32, hash64: u64 }`，消除每个节点的独立 `key` 堆分配；`compute_snapshot_diff` 基于预计算的 64 位 FNV-1a `PrehashedRendered` 键执行 $O(N)$ 多重集差分；`format_ax_nodes` 以 `std::mem::take(&mut s.ref_map)` 配合 `AxSnapshot.interactive_count` 消除每次快照的 `HashMap` 克隆。
2. **零轮询事件驱动导航与防护微围栏（`rust/sessfork-mcp/src/browser.rs`、`guard.rs`）**
   - `poll_wait_condition` 废弃 `100 ms` 睡眠轮询，改为单次 `Runtime.evaluate(awaitPromise: true)`：先执行 `0 ms` 同步首检（正向文本命中时跳过 `[aria-label]` DOM 扫描），未命中时在页面内挂载 `MutationObserver` 加 `16 ms` `setTimeout` 防抖，跨文档导航销毁上下文时由 `cdp.wait_for_dom_advance` 唤醒重挂载。
   - `capture_settled_snapshot` 的 SPA 水合循环改由 `cdp.wait_for_mutation_advance` 驱动并附带 `12 ms` 静默合并窗口；`format_action_response` 在无突变推进且 `is_ax_cache_up_to_date` 为真时直接跳过重复的 `NO_OP` 二次快照。
   - `guard.rs:build_runtime_fence_init_js` 新增 `notifyDrainWaiters`、武装期定时器期限追踪（`armedMaxTimerDue` 监控武装窗口内注册的 `<= 250 ms` `setTimeout` 与 `requestAnimationFrame`）及 `ctl.waitDrain(tok, maxMs)`：高危拦截发生时 `0 ms` 立即唤醒返回；未调度异步定时器的常规点击通过双宏任务 `4 ms` 微围栏快速排空，而调度了延迟异步写请求（如 `20 ms` `setTimeout` `POST`）的图标按钮则动态延续围栏监听直至拦截触发，兼顾常规点击提速与零漏拦。
3. **多步动作融合流水线与快速可信点击（`rust/sessfork-mcp/src/browser.rs`、`guard.rs`）**
   - `compute_fusable_batch_end` 与 `try_execute_fused_batch_segment` 自动将 `browser_batch` 中连续的 `Type(submit=false)`、`Select`、`Check` 及最多 1 个尾部 `Click` 合并为“1 次管道化 `DOM.resolveNode` 批量解析 + 1 次页面内异步顺序执行器（`build_fused_batch_runner_decl`）”，完整保留每步 URL 防盲点跳转检查（`STOPPED_NAVIGATED`）、禁用/只读拦截（`STOPPED_BLOCKED`）、`--guard-destructive` 预检加微围栏（`STOPPED_GUARDED`）与零输入明文回显；遇到非原生自定义复合下拉框或罕见自定义组件时以 `fallback_rust` 无损切回单步逻辑。
   - `execute_trusted_click_once` 在预检 `Runtime.callFunctionOn` 中内联采集 `getBoundingClientRect`、祖先链 CSS `transform`/`perspective` 检测与 `needsHover` 判定：无 CSS 变换的可视元素跳过 `DOM.getBoxModel` RTT，非悬停触发按钮在 1 次管道化批次中合并派发 `[mouseMoved, mousePressed, mouseReleased]`，省去 `40 ms` 悬停延迟。

---

## 三、本机实测基准与差分等价性数据

### 3.1 第一至第三层实测性能对照表（Apple Silicon M5）

| 层级 | 测试场景（验证脚本） | 改造前基线 (`p50`) | 改造后实测 (`p50`) | 加速 / 缩减倍数 |
| :--- | :--- | :--- | :--- | :--- |
| **Layer 1** | 600 站点画像 LevelDB 冷提取 (`bench_layer1_verify.py`) | `78.233 ms` | `8.638 ms` | **9.1x** |
| **Layer 1** | 600 站点画像单域端到端提取 (`bench_layer1_verify.py`) | `79.805 ms` | `9.369 ms` | **8.5x** |
| **Layer 1** | 600 站点 SQLite Cookies B-Tree 查询 (`bench_layer1_verify.py`) | `1.572 ms` | `0.731 ms` | **2.2x** |
| **Layer 1** | 2,000 条 v24 Cookie 向量化 AES-CBC 解密 (`bench_layer1_verify.py`) | `4.274 ms` | `1.691 ms` | **2.5x** |
| **Layer 1** | 100 站点双状态文件原子落盘 (`bench_layer1_verify.py`) | `10.823 ms` (`1.26 MB`) | `3.349 ms` (`1.02 MB`) | **3.2x** |
| **Layer 1** | 500 站点单页 `localStorage` 注入体积 (`bench_layer1_verify.py`) | `2,466,826 B` | `5,185 B`（非受信源 `0 B`） | **475.8x** |
| **Layer 2** | 600 站点增量 `--refresh` 短路 (`bench_layer2_verify.py`) | `76.032 ms`（L1 后 `8.263 ms`） | `0.355 ms`（CLI 端到端 `0.756 ms`） | **214.0x**（较 L1 **23.3x**） |
| **Layer 2** | 100 站点无变更落盘写消除 (`bench_layer2_verify.py`) | `0.463 ms`（双次原子替换） | `0.249 ms`（0 次磁盘重写） | **1.9x** |
| **Layer 2** | 50 标签页单域更新差分热重载 (`bench_layer2_verify.py`) | `152` 条指令 / `1.497 ms` | `3` 条指令 / `0.030 ms` | **50.7x** |
| **Layer 2** | `serve-api` 预热待命池水合往返 (`bench_layer2_verify.py`) | `10` 次串行 RTT (`0.137 ms`) | `1` 次管道化 RTT (`0.062 ms`) | **10.0x** RTT / **2.2x** IPC |
| **Layer 2** | `--toolset core` 工具 Schema 载荷 (`bench_layer2_verify.py`) | `25,941 B`（约 `6,485` tokens） | `11,290 B`（约 `2,822` tokens） | **2.3x**（节省 **56.5%**） |
| **Layer 3** | 5,098 节点 SPA 增量快照同步 (`bench_layer3_verify.py`) | `8.279 ms`（`p95: 12.026 ms`，`685,044 B`） | `0.148 ms`（`p95: 0.160 ms`，`3,521 B`） | **55.9x**（字节 **-99.5%**） |
| **Layer 3** | 同轮快照加 `browser_find` 缓存复用 (`bench_layer3_verify.py`) | `26.549 ms`（`p95: 31.755 ms`，2 次拉取） | `4.942 ms`（`p95: 5.581 ms`，0 次额外拉取） | **5.4x** |
| **Layer 3** | `wait_for` 18 ms 异步突变收敛 (`bench_layer3_verify.py`) | `103.125 ms`（`p95: 105.311 ms`） | `39.073 ms`（`p95: 39.219 ms`） | **2.6x** |
| **Layer 3** | `--guard-destructive` 常规点击围栏排空 (`bench_layer3_verify.py`) | `58.655 ms`（`p95: 60.189 ms`，55 ms 睡眠） | `5.124 ms`（`p95: 5.345 ms`，4 ms 微围栏） | **11.4x** |
| **Layer 3** | 6 步表单加点击 `browser_batch` 流水线 (`bench_layer3_verify.py`) | `81.495 ms`（`p95: 107.491 ms`，15 RTT） | `12.747 ms`（`p95: 13.633 ms`，3 RTT） | **6.4x** |

### 3.2 确定性与差分等价性证明

- **LevelDB / SQLite / AES-CBC 提取等价性**：600 站点混合 Snappy 压缩 SSTable、多批次 WAL 覆盖写、MVCC 删除墓碑及 2,000 条加密 Cookie 下，第一层与旧版全表提取结果逐键值 100% 一致。
- **5,000+ 节点无障碍树金标准哈希锁定（`ax.rs:optimized_ax_5000_nodes_matches_pre_p2_golden_byte_for_byte`）**：
  - 紧凑模式 YAML 长度锁定 `29,612 B`，64 位 FNV-1a 锁定 `0xc3e3_8fb1_6d9f_d397`；
  - 完整模式 YAML 长度锁定 `80,962 B`，64 位 FNV-1a 锁定 `0x05ff_0b26_6ab4_e1f9`；
  - `find_in_ax_tree` 输出 FNV-1a 锁定 `0x6e20_a448_aae3_eb34`，目标节点解析锁定 `Some(31000)`。
- **200 轮随机树突变与模态框显隐切换等价性（`ax.rs` 单元测试与 `bench_layer3_verify.py`）**：在 5,098 节点基准树上连续执行 200 轮随机属性变更、动态节点挂载、节点卸载加 `gc_unreachable` 回收及 `alertdialog` 模态框开关，增量 `CachedAxTree` 与全量重算输出的快照条目及引用映射 **200/200 轮 100% 逐字节一致**；注入悬空 `childIds` 时 100% 触发安全回退。

---

## 四、资源占用硬上界清单

| 模块与结构 | 常量定义 | 硬上限值 | 边界保护与回收机制 |
| :--- | :--- | :--- | :--- |
| 单标签页 AX 节点缓存 | `ax.rs:MAX_CACHED_AX_NODES` | `16,384` 节点 | 删除累积达 `2,048` 或触顶时执行迭代式 `gc_unreachable`；超大树不驻留内存，直接流式蒸馏 |
| 会话级 AX 增量补丁队列 | `cdp.rs:MAX_AX_DELTA_QUEUE_NODES` | `1,024` 节点 | 溢出、顶层导航或文档重置时立即清空队列并置 `dirty_full = true` |
| 持久化稳定 `[ref=eN]` 映射 | `ax.rs:MAX_PERSISTENT_REFS` | `4,096` 条目 | 超限时按当前存活 `backendDOMNodeId` 集合自动回收已卸载 DOM 引用 |
| CDP 帧缓冲与单帧上限 | `cdp.rs:FRAME_BUF_SHRINK_CAP` / `MAX_CDP_FRAME_BYTES` | `4 MiB` / `64 MiB` | 大帧解析后自动收缩至 `4 MiB`；超 `64 MiB` 异常帧流式丢弃并恢复后续帧解析 |
| `serve-api` 预热池与会话数 | `api_server.rs:MAX_WARM_POOL_SIZE` / `MAX_CONFIGURABLE_SESSIONS` | `4` 预热槽 / `64` 会话 | 仅在 `serve-api` 运行期维护；租约到期或 `Drop` 时通过 `killpg` / Win32 Job Object 终止整个子进程组 |
| 网络缓冲与日志环 | `network.rs:MAX_NETWORK_TOTAL_BUFFER_BYTES` / `MAX_NETWORK_ENTRIES_PER_SESSION` | `16 MiB` / `200` 条 | 单响应体上限 `2 MiB`，环形队列定长淘汰，标签关闭时 `clear_session` 全量释放 |
| 控制台与 WebMCP 缓存 | `cdp.rs:MAX_CONSOLE_ENTRIES_PER_SESSION` / `MAX_WEBMCP_TOOLS_PER_SESSION` | `200` 条 (`4,096` 字符) / `128` 工具 | 单行截断防日志洪泛；子帧卸载或顶层导航时自动清理对应帧的 WebMCP 工具与隔离世界 ID |
| 状态文件与轨迹存储 | `storage.rs:MAX_STORAGE_STATE_BYTES` / `trace.rs:MAX_TRACE_DIR_BYTES` | `16 MiB` / `16 MiB` (`32` 文件) | 超限拒绝加载防止内存耗尽；临时 Profile（`ephemeral`）严禁写入任何状态或站点记忆文件 |

---

## 五、安全红线核对矩阵（对应 `scripts/security_verify.py` 八大域 40 项检查）

| 安全域 | 核心不变量 | 三层改造中的保护与闭锁回退机制 |
| :--- | :--- | :--- |
| **D1 / D8** 域名后缀与输入校验 | 拒绝空域名、顶级后缀（`com`、`co.uk`）、共享云公共后缀（`github.io`）及含 `userinfo`/路径欺骗的过滤串 | 第一层 SQLite 跳表 `IN` 与 LevelDB 前缀/区间定位仅在通过 `normalize_domain_filter` 严格白名单校验后构造参数化查询 |
| **D2** 导航协议与 SSRF 沙箱 | 阻断 `file://`、`javascript:`、`data:`、`chrome://` 导航及 14 类非回环/畸形 CDP URL | 导航协议沙箱、回环 WebSocket 端点解析与 `--block-private-networks` 参数传递零放宽 |
| **D3** 跨源隔离与防原型污染 | 主世界篡改 `Storage.prototype` 不得窃取其他站点凭证；跨域 `evaluate` 必须显式授权并绑定 `expectedOrigin` | 第一层 `OriginScriptIndex` 使单页仅注入匹配当前权威 `securityOrigin` 的数据，非匹配源注入严格为 `0 B`；隔离世界内执行防 TOCTOU 二次源核验 |
| **D4** 文件系统与符号链接防护 | 状态目录 `0700`、文件 `0600`；全面拒绝符号链接（`O_NOFOLLOW` / `lstat`）；外部路径无存在性预言机 | 第一层 `pread` 前逐文件 `lstat` 跳过符号链接；第二层写消除强制校验现有文件模式精确等于 `0600` 且目录为 `0700`，否则重写修复 |
| **D5 / D6** 零明文回显与最小工具面 | 严禁暴露原始凭证读取工具；CLI `--status --json`、网络日志、批处理收据与轨迹文件零敏感值泄露 | 第三层融合批处理页面端执行器绝不回传输入控件 `value`，仅回传状态码，Rust 侧仅记录字符长度 `text.chars().count()` |
| **交互安全** 防盲点跳转与旋转点击 | `browser_batch` 遇到非预期 URL 变化立即停止（`STOPPED_NAVIGATED`）；CSS 旋转变换元素点击精确命中几何中心 | 融合段对 `Type`/`Select`/`Check`/`Click` 全步骤执行跳转中断与浏览器权威 CDP URL 对账（绝不采信主世界返回 URL），异常中断闭锁输出 `WRITE_STATE_UNKNOWN`；检测到祖先 CSS `transform`/`perspective` 时自动回退 `DOM.getBoxModel` 质心计算 |
| **破坏性防护** `--guard-destructive` 与接管 | 同步预检门加 Main World 运行时围栏拦截写请求/提交（零服务端命中），保留脏表单供 `browser_handoff` 迁移 | `ctl.waitDrain` 对无定时器常规点击 `4 ms` 排空，对武装期 `setTimeout`/`requestAnimationFrame` 异步写请求动态延续围栏并 `0 ms` 实时唤醒；融合批处理内 `Click` 统一使用 `waitDrain(__auth, 55)` |
| **代理与多身份库** Profile Vault & Proxy | 代理不可达或出口国家不符时闭锁失败不直连（Fail-Closed），代理口令全链路脱敏，临时库零落盘 | 第二层预热池仅复用于无特殊代理差异的标准隔离上下文，命名 Profile 代理连通性预检、环境仿真对齐与 `ephemeral` 零磁盘写入完整保留 |

---

## 六、一键复现与回归验证命令

在仓库根目录执行以下命令，可完整复现 Rust 单元测试、Release 编译、Python 全量回归测试、40 项安全红线核验以及第一至第三层 A/B 基准对比：

```bash
cargo test --manifest-path rust/sessfork-mcp/Cargo.toml && \
cargo build --release --manifest-path rust/sessfork-mcp/Cargo.toml && \
PYTHONPATH=src python3 -m unittest discover -s tests && \
python3 scripts/security_verify.py && \
python3 scripts/bench_layer1_verify.py && \
python3 scripts/bench_layer2_verify.py && \
python3 scripts/bench_layer3_verify.py
```
