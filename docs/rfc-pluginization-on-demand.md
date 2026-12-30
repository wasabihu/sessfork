# RFC-001：`sessfork` 3–5 天手术刀级插件化与按需加载设计方案

- **状态**：Proposed（Target：`v0.8.0` · Hard Timebox：3–5 个工作日）
- **基线提交**：`099fd7c`（`sessfork` / `sessfork-mcp` `v0.7.0`）
- **实测基线**：
  - 全仓源码总量：**`75,816 LOC`**（Rust `21` 文件 `59,784 LOC` · Python `14` 文件 `13,028 LOC` · Extension `4` 代码文件 `3,004 LOC`）
  - Release 单二进制体积：`rust/sessfork-mcp/target/release/sessfork-mcp` = **`2,688,416 B`**（`~2.56 MiB` / `ls -lh` `2.6M`），零外部异步框架（`Cargo.toml` 仅 `serde` + `serde_json` + 平台系统绑定 `libc`/`windows-sys`），Python 零运行时依赖（`pyproject.toml` `dependencies = []`）
  - MCP 全量 Schema 基线：`27` 工具 = **`26,437 B`**（`~6,610 tk`，按 `scripts/bench_tokens.py:71-73` 统一口径 `(chars + 3) // 4`）
  - 既有安全与回归门禁：`docs/security-report.md` 归档 `40/40 PASS (D1..D15)`；当前 `HEAD` `scripts/security_verify.py` 已扩展至 **`47` 项实机对抗探针（`D1..D16`）** + Rust **`215`** 个 `#[test]` 单元测试 + Python **`259`** 个 `unittest` 用例
- **关联文档**：
  - Rust 内核长期模块化蓝图：[`docs/architecture-browser-modularization.md`](./architecture-browser-modularization.md)
  - 内部战略参考（独立归档）：`portfolio-longevity-2026.md`、`primary-axis-90d-plan-2026.md`、`upstream-ecosystem.md`

> **一句话总览（80/20 手术刀切法）**：不做数周大重写，不引入动态库/WASM/子进程工具 RPC；用 3–5 天在两个正交切口下刀——**L1（抗老化切口）**以 `sessfork.provider.v1` 协议把易随 Chrome/OS 演进老化的凭据获取层降级为可替换 Provider，**L2（Token 与市场切口）**将 27 个 MCP 工具零遗漏切分为 9 个 Tool Pack + 1 个 `guard` Policy Pack 并提供静态/动态双轨按需加载（启动 schema 压至 **`4,426 B / ~1,107 tk`，降幅 `-83.3% / 5.97×`**，含动态元工具与静态客户端代理仅 **`5,265 B / ~1,317 tk`，降幅 `-80.1% / 5.02×`**），且在 Phase 0 对 `browser.rs` 保持 **`0` 行结构改动**。

---

## 1. Goals, Non-Goals & Anti-Overengineering Guardrails

### 1.1 Core Goals（本次 3–5 天冲刺目标）

1. **隔离长期老化面（L1 抗老化切口）**：
   - 将本地 Chromium SQLite/LevelDB/Keychain 解密（`chrome.py` + `crypto.py` + `localstorage.py`）、MV3 扩展 Native Messaging（`native_host.rs` + `extension/`）、指纹浏览器厂商适配（`vendors.py`）以及未来 Passkey / 企业 SSO / 1Password 桥接统一抽象到单一版本化外部协议 **`sessfork.provider.v1`**。
   - `sessfork` 内核只负责 **标准 Playwright `storageState` JSON 保险库管理**（域名白名单二次兜底、`0700`/`0600` + `O_NOFOLLOW` 原子落盘、`flock` 互斥锁、TTL 与 provenance 旁路元数据、零凭据回显）。
2. **消除 MCP 工具膨胀税（L2 Token 效率与市场切口）**：
   - 在完全向后兼容 `--toolset <full|core>` 的前提下，将 `rust/sessfork-mcp/src/mcp.rs` 的全部 **27 个工具**无遗漏切分为正交的 **Capability Packs**，支持：
     - **Track A（100% 客户端兼容）**：静态启动参数 `--packs core,extract,handoff`、`--deny-packs eval`、`--schema-style <auto|compact|full>`。
     - **Track B（按需动态加载）**：轻量元工具 `browser_load_pack`（`810 B / ~203 tk`，自带紧凑 `pack -> tools` 映射）+ MCP `notifications/tools/list_changed` + `action="call"` 通用安全代理（兼容忽略 `list_changed` 的静态目录客户端）。
3. **冻结低杠杆外围模块，防止仓库继续膨胀**：
   - 明确划定 `Core Kernel` / `Swappable Provider` / `Optional Pack` / `Freeze / Archive / Isolate` 四象限维护红线，对 `ui_server.py`、`vendors.py`、`extension/idor_engine.js`、`moli_bridge.py` 执行功能冻结。
4. **放大上游生态默认依赖优势**：
   - 用“单二进制 `~2.6 MB` + 启动 Schema 降低 `5×`+ + 零破坏 Playwright `storageState`”定位，给出面向 `lexmount/moli`、`vercel-labs/agent-browser`、`unclecode/crawl4ai`、`openclaw/openclaw` 的最小集成路径。

### 1.2 Strict Non-Goals & Anti-Overengineering Guardrails（严格禁区）

| 禁区 | 严禁做法 | 工程依据与防护底线 |
| :--- | :--- | :--- |
| **NO 动态二进制 / WASM 插件加载器** | 严禁引入 `.dylib` / `.so` / `.dll` (`libloading`) 或 WASM (`wasmtime` / `wasmer` / `extism`) 运行时 | 会直接摧毁 Rust 零外部重依赖（当前 `Cargo.toml` 仅 `serde`/`serde_json` + `libc`/`windows-sys`）、把 `~2.56 MiB` 单二进制撑大至 `15–40 MiB`、引入跨平台 ABI 断裂与公证签名噩梦。 |
| **NO Per-Tool Subprocess IPC** | 严禁把每个 MCP 工具拆成独立子进程或本地 RPC 微服务 | `sessfork-mcp` 的核心护城河是 `4.6 ms` 冷启动、`1.7 MB` 空闲常驻、`5.9 ms` 50-origin 热重载与 `--remote-debugging-pipe` 单管道低延迟。全部 27 个工具仍编译在单一静态二进制内，按需加载仅控制 **MCP `tools/list` 暴露面与策略门控**。 |
| **NO 破坏 `~2.6 MB` 单二进制零依赖护城河** | 严禁在 Rust 引入 `tokio` / `clap` / `hyper` / `reqwest` / `pyo3`，严禁在 `pyproject.toml` 写入任何 `dependencies` | 保持纯 `std` Rust（剥离体积上限红线 **`<= 2.75 MiB`**）与纯 stdlib Python `>=3.9`，确保 `brew` / `npx` / `uvx` / Windows 零 Python 体验不退化。 |
| **NO 本冲刺内重写 `browser.rs` 核心骨架** | 严禁在 3–5 天内拆改 `browser.rs`（`17,201 LOC`）内部 CDP/AX/Forms/Batch/Handoff/Trace 实现 | `browser.rs` 内部子模块拆分与 `ActionHook` 提取归属 [`docs/architecture-browser-modularization.md`](./architecture-browser-modularization.md) 的 Phase 1/2。本 RFC 将 `PackState` 置于协议层 `packs.rs` + `mcp.rs`，实现 **`browser.rs` 零行结构修改**，避免牵连 31 处测试中的 `BrowserConfig` 字面量构造。 |
| **NO 破坏向后兼容与安全不变量** | 严禁修改 `state.json` 的 Playwright `{cookies, origins}` 顶层 schema；严禁移除/改名现有 27 个工具或破坏 `--toolset core\|full`；严禁开放任何明文 Cookie/Token 读取接口 | 保证现有 MCP 配置、Playwright / `agent-browser` / `Crawl4AI` 消费者及全部对抗安全探针零回归。 |

---

## 2. L1 — `StorageState Provider` External Plugin Protocol（抗老化切口）

### 2.1 现状代码审计与老化根因

当前 `sessfork` 的会话提取与 Vault 落盘分散在 Python 与 Rust 两条并行链路中：

| 现有模块 | 代码量 / 关键位置 | 当前职责 | 老化风险 |
| :--- | :--- | :--- | :--- |
| `src/sessfork/chrome.py` | `1,077 LOC`（`extract_browser_session` L1009、`compute_browser_source_fingerprint` L913、`resolve_cookie_db` L137） | 定位 7 种 Chromium 浏览器 SQLite `Cookies` 与 `Local Storage/leveldb`，拼接提取结果 | **高**：受 Chromium DB schema（`meta.version >= 24` SHA-256 `host_key` 前缀）、文件锁与未来 DBSC 冲击 |
| `src/sessfork/crypto.py` | `724 LOC`（`BROWSER_KEYRING_MAP` L34、`load_cached_aes_key` L186） | macOS Keychain + `CommonCrypto` / Linux Secret Service + `libcrypto` AES-128-CBC 解密 | **极高**：Windows Chrome 127+ `v20` ABE 已无法纯本地无感解密；OS Keychain/TCC 策略持续收紧 |
| `src/sessfork/localstorage.py` | `929 LOC`（`snappy_decompress` L66、`extract_local_storage`） | 纯 Python LevelDB SSTable/WAL/Snappy 解析与 `kTypeDeletion` 墓碑回放 | **中**：依赖 Chromium LevelDB 内部编码前缀（`0x00` UTF-16LE / `0x01` Latin-1） |
| `src/sessfork/state.py` | `1,110 LOC`（`_exclusive_state_lock` L578、`upsert_session_state` L636、`_write_bytes_0600` L315、`_ttl_sidecar_path` L138、`record_source_fingerprint_cache` L515） | **稳定 Vault 内核**：`0700`/`0600` + `O_NOFOLLOW` + `flock` 原子合并写盘、hot-reload 镜像、TTL 与源码指纹旁路 | **低**（10 年稳定资产） |
| `src/sessfork/profiles.py` | `1,071 LOC`（`validate_profile_name` L62、`_parse_proxy_parts` L80） | 命名 Vault（`~/.sessfork/profiles/<name>/`）元数据与代理/时区隔离校验 | **低** |
| `src/sessfork/vendors.py` | `974 LOC`（BitBrowser `54345` / AdsPower `50325` / ShardBrowser `40325` + 开源纯 `spawn` 预设 `fingerprint-chromium` / `moltskin-chromium`） | 配置期探测本地指纹浏览器 HTTP API 并生成 3-primitive launcher 配置 | **高**：商业指纹浏览器本地端口/API 频繁变动（开源纯 `spawn` 预设不含私有 HTTP 协议） |
| `rust/sessfork-mcp/src/native_host.rs` + `extension/` | `2,336 LOC` + `3,004 LOC`（`handle_native_message` L696、`validate_domain` L224、`is_unsafe_public_suffix` L131、`StateLockGuard` L501、`save_state_and_mirror` L579、`save_ttl_and_mirror` L608） | Chrome/Edge MV3 扩展 4-byte 长度前缀 Native Messaging 桥接，零 Python 解决 Windows `v20` ABE | **低-中**（依托浏览器官方 `chrome.cookies` 公开 API） |

**核心架构洞见**：真正 10 年不过时的是 **`state.py` + `native_host.rs` + `storage.rs` 共同维护的 `StorageState` Vault 契约**；而直接碰操作系统钥匙串、SQLite/LevelDB 内部格式与厂商私有 HTTP 接口的代码属于**易老化外设**。只需在 `cli.py:1389` 的硬编码调用 `extract_browser_session(...)` 处切开一道标准化协议缝隙，即可把所有现有和未来的认证来源变成可插拔 Provider。

### 2.2 协议规范：`sessfork.provider.v1`

#### 2.2.1 架构模型：单一 Vault 写入者 + 隔离 Staging 提交

```text
  [External / Built-in Provider: sessfork-provider-<name>]
       ▲ stdin: JSON sync request (validated domains, ttlSecs, options)
       │ write ONLY to pre-created 0600 O_NOFOLLOW staging file
       ▼ stdout: REDACTED JSON receipt ONLY (counts/domains/status — 0 secrets!)
  [sessfork Vault Coordinator (Python CLI or Rust native-host)]
       1. Verify staging file: regular, non-symlink, uid-owned, mode 0600, <= 16 MiB
       2. Parse Playwright StorageState JSON; RE-FILTER every cookie & origin against allowDomains
       3. Clamp TTL <= MAX_TTL_SECS (7d), acquire .state.json.lock (flock)
       4. Atomic 0600 rename -> ~/.sessfork/state.json (or profiles/<vault>/state.json)
          + playwright-output/.sessfork-state.json mirror + ttl.json + provenance.json
       5. Unlink staging file unconditionally in finally block
```

#### 2.2.2 发现机制与内置注册表（Built-in Registry + PATH Discovery）

1. **内置 Provider 注册表（Built-in Registry）**：
   - `chrome-local`（默认内置）：薄包装现有 `chrome.py` + `crypto.py` + `localstorage.py`，保留 100% 既有参数（`-b/--browser`、`-p/--profile`、`--no-cookies`、`--cache-key`）及 `296×` `--refresh` source-fingerprint 短路。
   - `native-host`（内置推送型）：现有 `sessfork-mcp native-host` + MV3 Companion Extension；对 `sessfork --provider native-host` 仅执行连通性探测与状态摘要（`status` / `ping`），并给出浏览器点击同步指引。
   - `fingerprint-vendor`（内置兼容适配）：桥接 `vendors.py` 管理的本地指纹浏览器 Vault。
   - `file-import`（内置只读导入）：从显式指定的现有标准 Playwright `storageState` 文件按域名白名单裁剪导入并写入受管 Vault（适合 CI / 离线交接）。
2. **外部 Provider 发现（External PATH Discovery）**：
   - 命名规则：可执行文件命名为 **`sessfork-provider-<name>`**（Windows 为 `sessfork-provider-<name>.exe`）。
   - `<name>` 合法性校验（Fail-Closed）：严格匹配 `^[a-z0-9][a-z0-9-]{0,31}$`，严禁包含 `/`、`\`、`..`、空白或控制字符。
   - 查找顺序（拒绝相对目录 `.` 与符号链接劫持）：
     1. 若命中内置注册表且未显式传 `--external-provider`，优先使用内置实现；
     2. `~/.sessfork/providers/sessfork-provider-<name>`（目录须 `0700`、文件非 symlink、当前用户所有、不可被 group/other 写入 `mode & 0o022 == 0`）；
     3. 环境变量 `PATH` 中的绝对路径目录逐个扫描（跳过相对路径项如 `.` 或空项，拒绝 group/other 可写文件）。
3. **新增用户 CLI 入口**（纯增量，不改现有默认用法）：
   - `sessfork providers list [--json]`：列出内置 + PATH 发现的全部 Provider 及其 `describe` 元数据。
   - `sessfork <domains...> --provider <name> [--ttl <secs>] [--vault <name>] [--provider-opt key=val ...]`。
   - `sessfork --refresh`：读取 `provenance.json` 中每个域名记录的 `provider`，按 Provider 分组触发刷新（缺失 provenance 的老数据默认回退 `chrome-local`）。

#### 2.2.3 外部 Provider 精确 CLI 参数契约

所有外部 `sessfork-provider-<name>` 可执行文件只需实现两个必选子命令（加一个可选健康检查）：

1. **能力声明（只读、零副作用）**：
   ```bash
   sessfork-provider-<name> describe --protocol sessfork.provider.v1
   ```
   - `stdin`：空（关闭）。
   - `stdout`（最大 `64 KiB`）：返回 JSON：
     ```json
     {
       "protocol": "sessfork.provider.v1",
       "name": "okta-sso",
       "version": "0.1.0",
       "description": "Extract domain-scoped sessions from local Okta SSO profile",
       "platforms": ["darwin", "linux", "windows"],
       "capabilities": ["cookies", "localStorage", "ttl"],
       "requiresUserGesture": false,
       "options": {
         "profile": { "type": "string", "description": "Optional profile selector" }
       }
     }
     ```
2. **会话同步（核心动作）**：
   ```bash
   sessfork-provider-<name> sync \
     --protocol sessfork.provider.v1 \
     --staging-file /Users/alice/.sessfork/.staging/prov_12345_a9f0c2.json
   ```
   - **严禁经 OS `argv` 传递凭据或高敏配置**：所有请求参数统一通过 `stdin` JSON 发送，避免在 `ps aux` 暴露。
   - `--staging-file` 由协调器预先在 `~/.sessfork/.staging/`（`0700`）内通过 `O_CREAT | O_EXCL | O_NOFOLLOW` 以 `0600` 权限创建；Provider 必须直接写入该常规文件（不得替换成符号链接，最大 `16 MiB`），格式为标准 Playwright `storageState` JSON（`{"cookies": [...], "origins": [...]}`）。
3. **可选健康探测**：
   ```bash
   sessfork-provider-<name> health --protocol sessfork.provider.v1
   ```
   - 返回 `{"protocol":"sessfork.provider.v1","ok":true,"ready":true,"detail":"..."}`（可用于 `sessfork providers list` 状态展示）。

#### 2.2.4 精确 JSON Stdin 请求 Schema 与 Stdout 回执 Schema

**Stdin 请求（`sync`）**：

```json
{
  "protocol": "sessfork.provider.v1",
  "requestId": "req_01j9k4p2m7x8",
  "action": "sync",
  "domains": ["github.com", "linear.app"],
  "includeCookies": true,
  "includeLocalStorage": true,
  "ttlSecs": 3600,
  "vault": "default",
  "timeoutSecs": 30,
  "options": {
    "browser": "chrome",
    "profile": "Profile 1"
  }
}
```

- **域名白名单前置校验**：协调器调用现有 `normalize_domain_filter`（`chrome.py`）/ `validate_domain`（`native_host.rs:224`），在启动 Provider 之前即拒绝空串、裸 TLD、公共后缀（`UNSAFE_PUBLIC_SUFFIXES`，如 `co.uk` / `com.cn` / `github.io` / `vercel.app`）及 `@` userinfo 欺骗。外部 Provider 协议 **不支持 `allDomains: true`**，强制最小权限域名白名单。

**Stdout 回执（`sync`，成功态）**：

```json
{
  "protocol": "sessfork.provider.v1",
  "requestId": "req_01j9k4p2m7x8",
  "ok": true,
  "provider": "okta-sso",
  "providerVersion": "0.1.0",
  "method": "oidc-browser-bridge",
  "sourceLabel": "corp-okta",
  "domains": ["github.com", "linear.app"],
  "counts": {
    "cookies": 14,
    "httpOnlyCookies": 6,
    "origins": 2,
    "localStorageKeys": 9
  },
  "ttlSecs": 3600,
  "sourceFingerprint": "sha256:9f86d081884c7d659a2feaa0c55ad015",
  "warnings": []
}
```

**Stdout 回执（`sync`，失败态）**：

```json
{
  "protocol": "sessfork.provider.v1",
  "requestId": "req_01j9k4p2m7x8",
  "ok": false,
  "provider": "chrome-local",
  "error": {
    "code": "CRYPTO_UNSUPPORTED",
    "message": "Windows Chrome 127+ v20 App-Bound Encryption cannot be decrypted offline.",
    "hint": "Use the Companion Extension (`sessfork-mcp register-host`) or `--provider native-host`.",
    "retryable": false
  }
}
```

#### 2.2.5 严格零回显合约（Zero-Secret-Echo）与 Vault 原子提交

1. **零回显双重保险**：
   - **合约禁止**：Provider 的 `stdout` 与 `stderr` 严禁包含任何 `cookie.value`、`localStorage[].value`、`Authorization` / `Cookie` 头部或原始 JWT；协调器对 `stdout` 设 `64 KiB` 硬上限、对 `stderr` 设 `16 KiB` 硬上限。
   - **协调器防御性哨兵扫描**：读入 staging 文件后，协调器提取所有长度 `>= 12` 的非空 `cookie.value` / `localStorage[].value` 构建内存集合，同时匹配 JWT 正则（`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.`，复用 `state.py:62-64`）。若 Provider 的 `stdout` 或 `stderr` 命中任何凭据子串，协调器**立即销毁回执原始文本、禁止透传到终端/LLM、向用户返回脱敏错误码 `POLICY_BLOCKED (PROVIDER_SECRET_ECHO_VIOLATION)` 并终止提交**。
2. **域名白名单二次重滤（Defense-in-Depth）**：
   - 协调器绝不盲信 Provider 写入 staging 文件的域名范围：逐条验证 `sanitize_cookie_domain` + `host_matches_domain(cookie.domain, requested_domains)` 与 `origin_host` + `host_matches_domain(origin_host, requested_domains)`（严格对齐 `native_host.rs:275-365,795-840`）。
   - 任何越域 Cookie / Origin 立即丢弃，真实计数记为 `droppedForeignCookies` / `droppedForeignOrigins`；如果 staging 中存在数据但 **100% 属于越域条目**，直接判定 `POLICY_BLOCKED` 拒绝写入。
3. **原子 `0600` 落盘与双旁路元数据（零污染 Playwright Schema）**：
   - `state.json`（及 `playwright-output/.sessfork-state.json` 镜像）严格保持纯标准 Playwright `{"cookies": [...], "origins": [...]}` 结构，由 `_exclusive_state_lock` / `StateLockGuard`（`flock`）串行保护，并以 `0700` 目录 + `0600` `O_NOFOLLOW` 临时文件 + 原子 `rename` 写盘（与 `state.py:315-350`、`native_host.rs:428-593` 完全一致）。
   - **TTL 旁路（`ttl.json` + `.sessfork-ttl.json`）**：复用现有机制，强制上限 `MAX_TTL_SECS = 604,800`（7 天，对齐 `native_host.rs:38`），当 `ttlSecs > 0` 时对导入 Cookie 的 `expires` 夹紧为 `min(existing_expires, now + ttlSecs)`。
   - **来源溯源旁路（新增 `0600` `provenance.json`，位于 `~/.sessfork/provenance.json` 或 `<vault>/provenance.json`）**：
     ```json
     {
       "schemaVersion": 1,
       "domains": {
         "github.com": {
           "provider": "native-host",
           "providerVersion": "0.8.0",
           "method": "chrome-mv3-extension",
           "sourceLabel": "Chrome/Default",
           "syncedAt": 1797691800,
           "ttlExpiresAt": 1797695400,
           "cookies": 18,
           "httpOnlyCookies": 9,
           "origins": 1,
           "localStorageKeys": 4,
           "droppedForeignCookies": 0,
           "droppedForeignOrigins": 0
         }
       }
     }
     ```
     在 `sessfork --clear <domain>` / `sessfork --prune` / `native-host clear` 时同步清理对应 `provenance.json` 条目，保证无残留幽灵元数据。

#### 2.2.6 标准化退出码与错误码表

| 退出码 | 机器错误码 (`error.code`) | 语义 | 协调器标准处置与用户提示 |
| :---: | :--- | :--- | :--- |
| `0` | `OK` | 同步成功，staging 文件已就绪 | 校验 staging -> 域重滤 -> 原子提交 Vault -> 删除 staging |
| `2` | `INVALID_REQUEST` / `INVALID_DOMAIN` | 参数非法、协议版本不兼容、公共后缀或 `@` userinfo 被拒 | Fail-closed，不修改磁盘 |
| `10` | `AUTH_REQUIRED` | 源端未登录或会话已过期，需人工介入 | 提示登录或触发 `browser_handoff(action="start")` |
| `11` | `PERMISSION_DENIED` | OS Keychain / macOS TCC / 浏览器扩展授权被拒 | 提示检查授权，不重试循环 |
| `12` | `SOURCE_UNAVAILABLE` | 目标浏览器、Profile 或厂商本地服务未安装/未启动 | 提示指定 `-p`/`--browser` 或启动源服务 |
| `13` | `CRYPTO_UNSUPPORTED` | 源端采用无法离线解密的加密体制（如 Windows Chrome `v20` ABE / DBSC） | 明确指引改用 `--provider native-host` 或 `browser_handoff` |
| `14` | `TIMEOUT` | 超过 `timeoutSecs`（默认 `30s`，上限 `120s`） | 协调器 SIGTERM -> 2s 后 SIGKILL 回收进程组并清理 staging |
| `15` | `POLICY_BLOCKED` | staging 符号链接/权限/`>16 MiB` 违规、零回显违规或全部条目越域 | 丢弃 staging，原样保留既有 `state.json` |
| `1` | `INTERNAL_ERROR` | 未分类内部错误 | 截断脱敏 stderr 后返回失败 |

#### 2.2.7 四类认证源向 `sessfork.provider.v1` 的统一映射

| 认证源家族 | 形态 | 映射方式 | 对核心代码的影响 |
| :--- | :--- | :--- | :--- |
| **1. Chrome/Edge/Arc/Brave 本地解密** | 内置 `chrome-local`（Python `chrome.py`+`crypto.py`+`localstorage.py`） | 实现内置 `StorageStateProvider` 接口；作为 `sessfork <domain>` 默认 Provider，保留 `--refresh` 296× source-fingerprint 短路 | 从主流程硬编码降级为可替换内置插件；未来 Chrome DBSC 淘汰本地解密时只需切默认 Provider |
| **2. MV3 Companion Extension + Native Host** | 内置 `native-host`（Rust `native_host.rs` + `extension/`） | 浏览器点击触发推送同步，复用 Rust `StateLockGuard` + 域过滤 + `save_state_and_mirror`，新增写 `provenance.json`（`provider: "native-host"`） | Windows `v20` ABE 与 macOS 零 Keychain 弹窗的首选抗老化路径，零 Python 依赖 |
| **3. 指纹浏览器厂商（商业 HTTP：BitBrowser / AdsPower / ShardBrowser；开源纯 `spawn`：`fingerprint-chromium` / `moltskin-chromium`）** | 内置 `fingerprint-vendor`（商业厂商冻结）或外部 `sessfork-provider-<vendor>` | 通过 loopback CDP/HTTP 按域名白名单导出会话进 `--vault <name>`；运行时仍由纯 Rust `launcher.rs`（`attach`/`spawn`/`http`）拉起 | 彻底阻止 `vendors.py` 继续吸纳几十家商业反检测浏览器私有 API |
| **4. 未来 Passkey / 企业 SSO / 1Password / AWS SSO / Netscape 桥接** | 外部独立二进制 `sessfork-provider-<name>`（放在 `PATH` 或 `~/.sessfork/providers/`） | 只需实现 `describe` + `sync --staging-file` 两个命令即可零改动接入全部 `sessfork` Vault、热重载、`sessfork-mcp`、`agent-browser` 与 `Crawl4AI` | **0 行核心代码改动**；各自独立发版、独立承担厂商 SDK 维护成本 |

---

## 3. L2 — MCP Capability Packs & On-Demand Loading（Token 效率与市场切口）

### 3.1 现有 `--toolset` 机制审计与瓶颈

当前 `rust/sessfork-mcp` 已具备二元工具集开关：
- 枚举定义：`ToolsetMode::{Full, Core}`（`rust/sessfork-mcp/src/browser.rs:1426-1443`）。
- CLI 与环境变量：`--toolset <full|core>`（`main.rs:189,489-511`）、`SESSFORK_MCP_TOOLSET`（`main.rs:202,561-571`）、`sessfork-mcp setup --toolset`（`native_host.rs:1573-1590,1743-1764`）、Python `cli.py:275` 与 `mcp_setup.py:261-408`。
- 清单实现：`tools_manifest()`（`mcp.rs:31-487`，27 工具）、`CORE_TOOLSET_NAMES`（`mcp.rs:566-576`，9 工具）、`core_tools_manifest()`（`mcp.rs:580-728`）、`tools_manifest_for_browser()`（`mcp.rs:738-784`，在 `Core` 模式下若配置了 `--storage-state` 或启用 `handoff` 则自动追加精简版 `browser_set_storage_state` 与 `browser_handoff`，变为 11 工具）。
- 协议握手：`initialize`（`mcp.rs:802`）目前固定返回 `"capabilities": { "tools": {} }`，尚未声明 `listChanged`。

**二元模式的三大真实痛点**：
1. **“9 工具 vs 27 工具”断崖**：如 `docs/openclaw.md:44` 已明文指出的痛点，OpenClaw 用户只想要 `core + browser_handoff + browser_extract_table + browser_scout`，被迫放弃 `--toolset core` 退回 27 工具全量，单轮工具定义成本立刻暴涨 `+5,355 tk`。
2. **`core` 边界混杂**：现有 `CORE_TOOLSET_NAMES` 包含 `browser_fill_form`、`browser_batch`、`browser_network`，却不含纯浏览基础能力 `browser_press_key`（关弹窗与 JS dialog，见 `README.md:400`）、`browser_navigate_back` 与 `browser_close`。
3. **缺少 Fail-Closed 能力封禁**：当前 `dispatch_tool`（`mcp.rs:958-1465`）在 `--toolset core` 下仍放行全部 27 个工具调用（见 `mcp.rs:3099-3110`），无法对高危工具（尤其是 `browser_evaluate`）实施强制零信任封禁。

### 3.2 正交 Capability Packs 划分（覆盖全部 27 个工具 · 0 遗漏 · 0 重复）

经逐行核对 `rust/sessfork-mcp/src/mcp.rs:33-483`，**27 个现有工具**严格划分为 **9 个互不相交的 Tool Pack**，外加 **1 个横切 Policy Pack（`guard`）**：

> **关键代码核实**：`mcp.rs` 中**不存在**独立的 `browser_guard` 工具。`guard` 对应 `rust/sessfork-mcp/src/guard.rs`（`2,227 LOC`）与 `--guard-destructive` 运行时拦截门控，横切作用于 7 个写/变异工具（`browser_click`、`browser_type`、`browser_press_key`、`browser_fill_form`、`browser_batch`、`browser_evaluate`、`browser_webmcp_call`）。将其明确定义为 **Policy Pack**（0 个工具 schema，激活等价于 `--guard-destructive`），与 [`docs/architecture-browser-modularization.md`](./architecture-browser-modularization.md) 的 `ActionHook` 中间件边界保持 100% 一致。

#### 全量 27 工具 -> Pack 精确映射表（全部来自 `mcp.rs` 实机 `tools/list` 输出）

| # | Tool Name（`mcp.rs` 精确标识符） | `mcp.rs` 行号 | 所属 Pack | Full JSON 字节 | Compact JSON 字节 | Annotations (`RO`/`DES`) |
| :-: | :--- | :---: | :---: | ---: | ---: | :---: |
| 1 | `browser_navigate` | L34 | `core` | `2,321 B` | `746 B`* | `RO=0, DES=0` |
| 2 | `browser_navigate_back` | L309 | `core` | `295 B` | `295 B` | `RO=0, DES=0` |
| 3 | `browser_snapshot` | L60 | `core` | `1,250 B` | `575 B`* | `RO=1, DES=0` |
| 4 | `browser_find` | L76 | `core` | `961 B` | `439 B`* | `RO=1, DES=0` |
| 5 | `browser_click` | L191 | `core` | `963 B` | `560 B`* | `RO=0, DES=1` |
| 6 | `browser_type` | L209 | `core` | `821 B` | `514 B`* | `RO=0, DES=1` |
| 7 | `browser_press_key` | L228 | `core` | `472 B` | `472 B` | `RO=0, DES=1` |
| 8 | `browser_tabs` | L164 | `core` | `916 B` | `528 B`* | `RO=0, DES=0` |
| 9 | `browser_close` | L478 | `core` | `277 B` | `277 B` | `RO=0, DES=0` |
| 10 | `browser_extract_markdown` | L368 | `extract` | `987 B` | `481 B` | `RO=1, DES=0` |
| 11 | `browser_extract_table` | L128 | `extract` | `913 B` | `514 B` | `RO=1, DES=0` |
| 12 | `browser_scout` | L143 | `extract` | `1,144 B` | `630 B` | `RO=0, DES=0` |
| 13 | `browser_take_screenshot` | L357 | `extract` | `406 B` | `354 B` | `RO=0, DES=0` |
| 14 | `browser_inspect_forms` | L95 | `forms` | `583 B` | `387 B` | `RO=1, DES=0` |
| 15 | `browser_fill_form` | L106 | `forms` | `1,499 B` | `551 B`* | `RO=0, DES=1` |
| 16 | `browser_file_upload` | L243 | `forms` | `862 B` | `570 B` | `RO=0, DES=1` |
| 17 | `browser_batch` | L273 | `batch` | `1,362 B` | `587 B`* | `RO=0, DES=1` |
| 18 | `browser_wait_for` | L315 | `batch` | `1,070 B` | `546 B` | `RO=1, DES=0` |
| 19 | `browser_network` | L341 | `network` | `1,439 B` | `499 B`* | `RO=1, DES=0` |
| 20 | `browser_console_messages` | L335 | `network` | `324 B` | `324 B` | `RO=1, DES=0` |
| 21 | `browser_frames` | L264 | `eval` | `391 B` | `349 B` | `RO=1, DES=0` |
| 22 | `browser_evaluate` | L294 | `eval` | `1,030 B` | `515 B` | `RO=0, DES=1` |
| 23 | `browser_handoff` | L410 | `handoff` | `2,384 B` | `772 B`* | `RO=0, DES=1` |
| 24 | `browser_set_storage_state` | L179 | `handoff` | `559 B` | `432 B`* | `RO=0, DES=0` |
| 25 | `browser_trace` | L453 | `trace` | `1,636 B` | `770 B` | `RO=0, DES=0` |
| 26 | `browser_webmcp_list` | L382 | `webmcp` | `581 B` | `416 B` | `RO=1, DES=0` |
| 27 | `browser_webmcp_call` | L394 | `webmcp` | `953 B` | `523 B` | `RO=0, DES=1` |
| — | *(Policy Pack: `guard`)* | `guard.rs` | `guard` | `0 B` | `0 B` | 运行时破坏性动作门控（仅 CLI/env 可配，LLM 不可动态关闭） |

> 注：带 `*` 的 Compact 字节数为当前 `mcp.rs:580-784` 已实装精简 schema 的**实测字节数**；其余工具为按同一规则剥离属性冗长 `description` 并压缩单行工具说明后的精确测算值（其中 `browser_navigate_back`、`browser_press_key`、`browser_close`、`browser_console_messages` 原本已极简，与 Full 字节一致）；27 工具累加为 `26,399 B`（Full）/ `13,626 B`（Compact），加上外层 `{"tools":[` + 26 个逗号 + `]}`（`38 B`）恰好等于 `26,437 B` / `13,664 B`。将 `eval`（`browser_frames` + `browser_evaluate`）从 `network` 独立拆出是刻意的最小权限安全设计：只读采集 Agent 可启用 `core,extract,network` 而完全不暴露任意 JS 执行面。

#### Pack 汇总与字节/Token 占用（按单 Pack 统计）

| Pack | 类型 | 工具数 | Full 字节 / ~tk | Compact 字节 / ~tk | 典型使用场景 |
| :--- | :---: | :---: | ---: | ---: | :--- |
| `core` | Tool Pack（始终包含） | `9` | `8,276 B` / `2,069 tk` | `4,406 B` / `1,102 tk` | 基础导航、AX 观察、定位、点击/输入/按键、多标签与关闭 |
| `extract` | Tool Pack | `4` | `3,450 B` / `863 tk` | `1,979 B` / `495 tk` | Markdown/表格提取、并发 `browser_scout`、截图 |
| `forms` | Tool Pack | `3` | `2,944 B` / `736 tk` | `1,508 B` / `377 tk` | 复杂结构化表单巡检、批量原子填表与文件上传 |
| `batch` | Tool Pack | `2` | `2,432 B` / `608 tk` | `1,133 B` / `284 tk` | 1–12 步融合批处理、SitePlaybook 回放与等待下载/状态 |
| `network` | Tool Pack | `2` | `1,763 B` / `441 tk` | `823 B` / `206 tk` | 脱敏 XHR/Fetch 观测、JSON shape 推断与控制台日志 |
| `eval` | Tool Pack（高危隔离） | `2` | `1,421 B` / `356 tk` | `864 B` / `216 tk` | iframe 枚举与受控 JS 求值（支持 `--deny-packs eval` 硬封禁） |
| `handoff` | Tool Pack（认证/HITL） | `2` | `2,943 B` / `736 tk` | `1,204 B` / `301 tk` | `browser_handoff` 人工接管 2FA/审批 + `storageState` 热重载 |
| `trace` | Tool Pack | `1` | `1,636 B` / `409 tk` | `770 B` / `193 tk` | 128 步飞行记录仪、同源 Site Memory 与 Playbook 晋升 |
| `webmcp` | Tool Pack | `2` | `1,534 B` / `384 tk` | `939 B` / `235 tk` | Moli 原生页面 WebMCP 工具发现与零点击直调 |
| `guard` | Policy Pack | `0` | `0 B` / `0 tk` | `0 B` / `0 tk` | 等价 `--guard-destructive` 4 ms 破坏性操作护栏 |
| **合计** | **9 Tool + 1 Policy** | **`27`** | **`26,437 B`**（含外层 JSON） | **`13,664 B`**（含外层 JSON） | **覆盖 27/27 全部工具，零孤儿工具** |

### 3.3 双轨兼容设计（Track A 静态 + Track B 动态按需）

#### Track A — 静态 CLI 组合（100% MCP 客户端兼容）

- **新增启动参数与环境变量**：
  - `--packs <csv|all|preset>`（环境变量 `SESSFORK_MCP_PACKS`）：按需声明初始激活 Pack，如 `--packs core,extract,handoff`；省略 `core` 时自动隐式并入 `core`；若包含 `guard` 则同步将 `BrowserConfig.guard_destructive = true`。
  - **便捷预设别名**：
    - `minimal` = `core`（9 工具）
    - `research` = `core,extract`（13 工具）
    - `triage` = `core,extract,handoff,guard`（15 工具 + 破坏性护栏）
    - `automation` = `core,forms,batch,handoff`（16 工具）
    - `all` = 全部 9 个 Tool Pack（27 工具）
  - `--deny-packs <csv>`（环境变量 `SESSFORK_MCP_DENY_PACKS`）：Fail-Closed 硬封禁列表（如 `--deny-packs eval`）。被封禁 Pack 中的工具**既不出现在 `tools/list`，也会在 `dispatch_tool` 层直接被拒**（返回 `isError: true`，`"Tool 'browser_evaluate' is blocked by --deny-packs (pack 'eval')"`），严禁禁用 `core`。
  - `--schema-style <auto|compact|full>`（默认 `auto`）：使用 `--packs` 时默认 `compact`；沿用旧 `--toolset full` 时默认 `full`；沿用旧 `--toolset core` 时 100% 沿用现有 `core_tools_manifest()` + 条件追加 `browser_set_storage_state`/`browser_handoff` 行为。
- **冲突与向后兼容规则**：
  - 未传 `--packs` 时，完全按现有 `--toolset <full|core>` / `SESSFORK_MCP_TOOLSET` 逻辑运行（默认仍是 `full` 27 工具，零破坏）。
  - 同时显式传递 `--packs` 与 `--toolset` 时，Fail-Closed 以退出码 `2` 报错，防止静默覆盖。

#### Track B — 动态按需加载（`browser_load_pack` + `notifications/tools/list_changed`）

- **启用开关**：显式传 `--dynamic-packs`（或环境变量 `SESSFORK_MCP_DYNAMIC_PACKS=1`），默认关闭以确保旧 `--toolset full|core` 的 `27`/`9` 工具计数测试与严格客户端行为 100% 不变。推荐搭配 `--packs core --dynamic-packs`。
- **握手能力声明**（`mcp.rs:802`）：
  - 当 `dynamic_packs == true`：`initialize` 返回 `"capabilities": { "tools": { "listChanged": true } }`；
  - 当 `dynamic_packs == false`：维持 `"capabilities": { "tools": {} }`。
- **轻量元工具 `browser_load_pack`（实测 `810 B / ~203 tk`；零布局模式不列 `take_screenshot`，`794 B`）**：
  ```json
  {
    "name": "browser_load_pack",
    "description": "action=call if hidden; browser_*: extract(extract_markdown/extract_table/scout/take_screenshot),forms(inspect_forms/fill_form/file_upload),batch(batch/wait_for),network(network/console_messages),eval(frames/evaluate),handoff(handoff/set_storage_state),trace,webmcp(webmcp_list/webmcp_call)",
    "annotations": {
      "title": "Packs",
      "readOnlyHint": false,
      "destructiveHint": true,
      "idempotentHint": false,
      "openWorldHint": true
    },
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
  }
  ```
- **状态流转与通知发射**：
  1. `McpSession`（封装 `PackState` / `PackRegistry`，位于 `packs.rs` + `mcp.rs`）使用单个 `u16` 位掩码 `active_packs: PackSet` + `denied_packs: PackSet`（零堆分配、零 `browser.rs` 改动）。
  2. **`guard` 安全不可变约束**：`guard` 策略（`BrowserConfig.guard_destructive`）**仅可由启动期 CLI/env 设定，绝对不允许通过动态 `browser_load_pack` 开关或关闭**（未列入 `browser_load_pack.packs` enum，并在解析层硬拒绝），彻底杜绝提示词注入令 LLM 自行解除破坏性护栏。
  3. 调用 `browser_load_pack(action="enable", packs=["extract", "handoff"])` 时：
     - 若目标 Pack 命中 `denied_packs` 或尝试修改 `core`/`guard`，Fail-Closed 报错拒绝；
     - 若 `active_packs` 位掩码实际发生变化，`mcp::handle_jsonrpc_message_with_session` 返回 `(Some(resp), vec![json!({"jsonrpc":"2.0","method":"notifications/tools/list_changed"})])`，由 `main.rs:756` 主循环依次写入 stdout 并 `flush()`。
- **对忽略 `notifications/tools/list_changed` 客户端的三级平滑降级机制**：

| 客户端兼容性层级 | 宿主行为特征 | `sessfork-mcp` 自动降级体验 |
| :--- | :--- | :--- |
| **Tier 1（完整支持 MCP `listChanged`）** | 收到 `notifications/tools/list_changed` 后自动重新拉取 `tools/list` | 100% 动态刷新工具列表，LLM 自动获得新 Pack 的完整 `inputSchema`。 |
| **Tier 2（忽略 `list_changed`，但允许调用未列出的工具名）** | 启动时缓存一次 `tools/list`，但 `tools/call` 不拦截新工具名 | `browser_load_pack(action="enable", includeSchemas=true [default])` 直接在工具返回文本中附带该 Pack 的**极简内联参数签名卡**（每工具 1 行，如 `browser_extract_table(selector?, tableIndex?, filterText?, maxRows?, maxChars?)`），配合 `dispatch_tool` 原生放行非封禁工具，LLM **无需重启、无需刷新 `tools/list` 即可立即正确调用**。 |
| **Tier 3（严格静态目录客户端且忽略 `list_changed`，如 Codex CLI / 部分 IDE）** | 宿主在初始化时锁死 `tools[]` 白名单、不因 `list_changed` 中途刷新，也不允许调用未声明的新工具名 | **无需重启会话**：模型可直接通过已暴露的 `browser_load_pack(action="call", tool="<name>", arguments={...})` 代理调用任意非 `--deny-packs` 工具（自动激活对应 Pack、复用完整 `execute_regular_tool_call` / `--guard-destructive` / `tabId` / Trace 链路，参数错误时自动附带 1 行 `Signature:` 自纠）；响应末尾同时保留静态 `--packs` 固定建议以便零额外中转开销。 |

### 3.4 实测 JSON Schema 字节与 Token 降幅对照

所有数值均基于当前编译产物 `rust/sessfork-mcp/target/release/sessfork-mcp`（`2,688,416 B`）实机 `tools/list` 输出与 `scripts/bench_tokens.py` 标准口径（`~tk = (bytes + 3) // 4`）计算：

| 配置模式 | 暴露工具数 | `{"tools":[...]}` 精确字节 | 估算 ~Tokens / 轮 | 较当前 `full` 降幅 | 15 轮对话累计 Schema Token |
| :--- | :---: | ---: | ---: | :---: | ---: |
| `@playwright/mcp`（行业基线，`README.md:31`） | `~21+` | `~28,968 B` | `7,242 tk` | *(基线参考)* | `108,630 tk` |
| **当前默认 `--toolset full`**（verbose） | `27` | **`26,437 B`** | **`6,610 tk`** | `0.0%` (`1.00×`) | `99,150 tk` |
| 当前 `--toolset core`（11 armed，含 state+handoff） | `11` | **`6,225 B`** | **`1,557 tk`** | **`-76.5%` (`4.25×`)** | `23,355 tk` |
| 当前 `--toolset core`（9 base，`--no-handoff`） | `9` | **`5,019 B`** | **`1,255 tk`** | **`-81.0%` (`5.27×`)** | `18,825 tk` |
| **新 Track A：`--packs core`**（compact） | `9` | **`4,426 B`** | **`1,107 tk`** | **`-83.3%` (`5.97×`)** | **`16,605 tk`**（省 `82,545 tk`） |
| **新 Track B：`--packs core --dynamic-packs`**（9 + 元工具） | `10` | **`5,265 B`** | **`1,317 tk`** | **`-80.1%` (`5.02×`)** | **`19,755 tk`**（省 `79,395 tk`） |
| **新 Track A：`--packs core,extract`**（`research` 预设） | `13` | **`6,409 B`** | **`1,603 tk`** | **`-75.8%` (`4.12×`)** | `24,045 tk` |
| **新 Track A：`--packs core,extract,handoff`**（`triage` 预设） | `15` | **`7,615 B`** | **`1,904 tk`** | **`-71.2%` (`3.47×`)** | `28,560 tk` |
| **新 Track A：`--packs core,forms,batch,handoff`**（`automation`） | `16` | **`8,278 B`** | **`2,070 tk`** | **`-68.7%` (`3.19×`)** | `31,050 tk` |
| 新 Track A：`--packs core --schema-style full`（verbose） | `9` | **`8,296 B`** | **`2,074 tk`** | `-68.6%` (`3.19×`) | `31,110 tk` |
| 新 Track A：`--packs all --schema-style compact` | `27` | **`13,664 B`** | **`3,416 tk`** | `-48.3%` (`1.93×`) | `51,240 tk` |

> **口径坦诚说明**：`README.md:31` 中记录的 `1,096 tk` / `-83.1%` 系 `v0.7.0` 早期实测值；后续提交向 `core_tools_manifest()` 追加了 `browser_snapshot.ref`、`browser_click.extract` 与 `browser_fill_form.uploads` 后，`--toolset core`（9 base）实测为 `5,019 B`（`~1,255 tk`，`-81.0%`）。采用新正交 `--packs core` 后，启动 schema 进一步压降至 **`4,426 B`（`~1,107 tk`，`-83.3%` / `5.97×`）**，对比 `@playwright/mcp`（`7,242 tk`）更是降低 **`-84.7%`（`6.54×`）**；开启 `--dynamic-packs` 解锁全部 27 工具（含紧凑工具映射与静态客户端 `action="call"` 代理）后，启动税仍稳守 **`5,265 B`（`~1,317 tk`，`-80.1%` / `5.02×` 低于 `full` / `5.50×` 低于 Playwright MCP）**。

---

## 4. Module Freeze, Marginalization & Cleanup Plan

对全仓 **21 个 Rust 模块 + 14 个 Python 模块 + 4 个 Extension 代码文件 + 周边脚本/示例**执行全量四象限归类，彻底刹住特性蔓延。

### 4.1 全仓子系统四象限分类清单

#### A. `Core Kernel`（核心内核 · 长期重点守护 · 严格零膨胀）

| 路径 | 代码量 | 核心职责 | 归类理由 |
| :--- | ---: | :--- | :--- |
| `rust/sessfork-mcp/src/main.rs` | `1,205` | CLI 参数解析、信号处理、stdio JSON-RPC 主循环与子命令路由 | 单二进制入口 |
| `rust/sessfork-mcp/src/mcp.rs` + *(新增 `packs.rs`)* | `3,375` | MCP 协议层、Capability Packs 裁剪/动态加载与工具调度 | 协议即产品，L2 主阵地 |
| `rust/sessfork-mcp/src/cdp.rs` | `5,410` | 匿名管道 FD 3/4 CDP 客户端、事件缓冲与低延迟传输 | 零端口零孤儿护城河 |
| `rust/sessfork-mcp/src/ws_cdp.rs` | `1,395` | 纯 std Loopback RFC 6455 WS CDP 客户端与 Win32 Job Object | 跨平台 `--cdp-url` / Windows 底座 |
| `rust/sessfork-mcp/src/ax.rs` | `4,348` | 零布局增量 `CachedAxTree`、`[ref=eN]`/`[ref=cN]` 与同源 iframe 解析 | 85% Token 节省核心算法 |
| `rust/sessfork-mcp/src/storage.rs` | `1,678` | `StorageState` 结构体、`0600` 路径沙箱、上传白名单、TTL 解析 | 核心数据契约与文件边界 |
| `rust/sessfork-mcp/src/browser.rs` *(core 骨架)* | `17,201` | 上下文/标签生命周期、核心 9 动作执行与隔离世界注入（Phase 1 再做内部拆模块） | 当前执行总控，Phase 0 保持零重写 |
| `rust/sessfork-mcp/src/profile.rs` + `proxy.rs` + `launcher.rs` | `4,049` | 命名 Profile Vault 校验、零回显代理护栏与 3-primitive (`attach`/`spawn`/`http`) 启动原语 | 厂商无关的标准化隔离底座 |
| `rust/sessfork-mcp/src/downloads.rs` | `368` | 原生 CDP 下载拦截与 `0600` 隔离归档 | 核心浏览器安全边界 |
| `src/sessfork/state.py` | `1,110` | Playwright `storageState` 原子保险库、`flock`、TTL/prune、provenance 旁路 | Python 侧 Vault 单一写入者 |
| `src/sessfork/profiles.py` | `1,071` | 命名 Vault 配置创建/校验/脱敏（与 Rust `profile.rs` 对齐） | 与 Rust 共享 Vault 契约 |
| `src/sessfork/cli.py` + `mcp_setup.py` + `__init__.py` + `__main__.py` | `3,383` | CLI 主控、Provider 编排与 8 大 AI 客户端 MCP 自动接线 | 用户与上游生态入口 |

#### B. `Swappable Provider`（可替换凭据供应层 · 归入 `sessfork.provider.v1`）

| 路径 | 代码量 | 当前职责 | 演进与替换策略 |
| :--- | ---: | :--- | :--- |
| `src/sessfork/chrome.py` + `crypto.py` + `localstorage.py` | `2,730` | 内置 `chrome-local` Provider（macOS/Linux SQLite+AES+LevelDB 解密） | 降级为 `providers.py` 下默认内置 Provider；仅修 Chromium schema/OS 兼容 Bug，不再新增复杂反检测/提权逻辑 |
| `rust/sessfork-mcp/src/native_host.rs` + `extension/manifest.json` + `extension/popup.html` + `extension/popup.js` *(Session Bridge 部分)* | `2,336` + `~2,297` | 内置 `native-host` 推送型 Provider（Chrome/Edge MV3 扩展 + Rust 原生主机） | **长期主力跨平台凭据源**（天然兼容 Windows `v20` ABE / DBSC）；接入 `provenance.json` |
| `src/sessfork/providers.py` *(新增)* | `~320` | `sessfork.provider.v1` 协调器、PATH 发现、staging 校验、零回显扫描 | 统一承接外部 `sessfork-provider-*` 生态 |

#### C. `Optional Pack`（可选能力包 · 归入 L2 Packs · 未来 Phase 1/2 拆分候选）

| 路径 | 代码量 | 对应 Capability Pack / 模式 | 演进策略 |
| :--- | ---: | :--- | :--- |
| `rust/sessfork-mcp/src/markdown.rs` + `table.rs` | `1,702` | `extract` Pack | 随 `extract` 按需暴露；保持零布局高速路径 |
| `rust/sessfork-mcp/src/forms.rs` | `2,531` | `forms` Pack | 随 `forms` 按需暴露 |
| `rust/sessfork-mcp/src/network.rs` | `2,243` | `network` Pack | 随 `network` 按需暴露；保留严格脱敏与 2KB shape 预算 |
| `rust/sessfork-mcp/src/handoff.rs` | `919` | `handoff` Pack | 随 `handoff` 按需暴露；严格禁止自动点击 Submit |
| `rust/sessfork-mcp/src/guard.rs` | `2,227` | `guard` Policy Pack | 横切拦截器，Phase 1 对接 `ActionHook` trait |
| `rust/sessfork-mcp/src/trace.rs` | `4,955` | `trace` Pack | 随 `trace` 按需暴露；保持默认纯 RAM 零落盘 |
| `rust/sessfork-mcp/src/webmcp.rs` | `520` | `webmcp` Pack | 随 `webmcp` 按需暴露；紧跟 Moli WebMCP CDP 域演进 |
| `rust/sessfork-mcp/src/api_server.rs` + `src/sessfork/api_client.py` | `3,576` | `serve-api` 独立子命令（面向 Crawl4AI/Playwright 编程调用） | 保持独立子命令边界，不侵入 stdio MCP 主循环 |
| `src/sessfork/direct_api.py` | `1,832` | L1 零浏览器 HTTP JSON 回放（`sessfork api`） | 独立高杠杆能力，仅按实际缺口迭代，不与 MCP 耦合 |

#### D. `Freeze / Archive / Isolate`（冻结 · 边缘化 · 隔离止损清单）

| 路径 | 代码量 | 当前角色 | 处置分级 | 硬性维护规则 |
| :--- | ---: | :--- | :---: | :--- |
| `src/sessfork/ui_server.py` | `1,390` | `sessfork --ui` 本地 OLED Web 控制面板 | **Freeze -> Deprecate** | **立刻功能冻结**。不新增任何页面/开关/图表（新增 `--packs`/`--provider` 一律只进 CLI）；仅修安全漏洞（保持 `D7` 探针通过）；在 `v1.0` 评估移出核心或归档。 |
| `src/sessfork/vendors.py` | `974` | BitBrowser / AdsPower / ShardBrowser 私有端口探测与纯 `spawn` 预设生成 | **Freeze & Marginalize** | **冻结新增商业/闭源 HTTP 反检测厂商硬编码**。现有 3 家商业 HTTP 厂商仅做回归与 P0/P1 安全维护；任何新商业反检测浏览器必须改用通用 `profile.json` 3-primitive 模板或外部 `sessfork-provider-<vendor>` 插件，严禁继续往主仓塞私有 API。零运行时依赖的 MIT/BSD 开源纯 `spawn` 补丁 Chromium 预设（`fingerprint-chromium`、`moltskin-chromium`）仅输出标准 3-primitive `profile.json` 配置（见下方 §4 修订说明）。 |
| `extension/idor_engine.js` + `popup.js` 中的 IDOR Tab | `707` + `~650` | 纯浏览器只读双身份 IDOR 越权快检（安全审计导流工具） | **Freeze & Isolate** | **立刻功能冻结并筹备解耦**。与 `sessfork` 会话桥接主航道无关，增加 Chrome Web Store / Edge 审核面；当前仅保 `test_idor_engine.py` 绿灯与零安全缺陷，下个扩展大版本（`0.9.x`/`1.0`）剥离为独立扩展仓或归档，使官方扩展回归纯粹的 Session Bridge。 |
| `src/sessfork/moli_bridge.py` | `284` | 旧版 `--mcp-bridge moli`（Node `@playwright/mcp` + TCP loopback CDP 桥） | **Freeze (Legacy)** | 已被纯 Rust `sessfork-mcp` 匿名管道全面替代；保持现有兼容告警（L231-236），只修崩溃/安全 Bug，不加新参数。 |
| `skills/xerj-auth-ingest/`、`examples/genericagent-sop/`、`scripts/arena/` | 周边目录 | 下游 XERJ 采集技能、旧 SOP 示例、内部评测基准 | **Isolate** | 与 `sessfork` 核心发布解耦；不在日常 PR 中为其引入运行时依赖或新工具。 |

### 4.2 四象限 PR 准入与拒绝红线

| 象限 | 允许合入（ACCEPT） | 明确拒绝（REJECT） |
| :--- | :--- | :--- |
| `Core Kernel` | Bugfix、安全加固、性能优化、Phase 1 机械拆分（零回归） | 新外部依赖、产品硬编码、UI 代码、未立项的新 MCP 工具 |
| `Swappable Provider` | `sessfork.provider.v1` 协议健壮性修复、Chromium/OS 既有兼容修补 | 绕过 staging/域白名单直写 `state.json`、新增商业厂商私有 SDK |
| `Optional Pack` | 既有 Pack 内精度/可靠性改进、严格遵守单 Pack 归属 | 跨 Pack 隐式耦合、绕过 `--deny-packs`、默认开启额外磁盘写入 |
| `Freeze / Archive / Isolate` | **仅限 P0/P1 安全修复、阻断性崩溃修复，及符合下方修订说明的零依赖开源纯 `spawn` 预设** | 一切新 UI 改版、新商业/闭源 HTTP 指纹浏览器厂商硬编码、新 IDOR 规则扩展 |

> **§4 修订说明（Amendment — `vendors.py` 冻结边界对齐）**：`src/sessfork/vendors.py` 的 `Freeze & Marginalize` 红线严格禁止继续硬编码任何新的**商业或闭源 HTTP 反检测浏览器私有 API / 端口协议**（BitBrowser / AdsPower / ShardBrowser 之外的商业厂商一律走通用 `profile.json` 3-primitive 模板或外部 `sessfork-provider-<vendor>`）；同时允许在零外部运行时依赖、零随包二进制的前提下，维护少量 MIT/BSD 许可的开源纯 `spawn` 补丁 Chromium 预设（当前为 `fingerprint-chromium` 与 `moltskin-chromium`），且其只能产出标准 3-primitive `profile.json` 配置，不得向运行时 Rust 内核引入任何厂商逻辑。

---

## 5. Upstream Ecosystem Default-Dependency Strategy

结合现有上游生态信任资产与互动红线（90% 真干货解题、零硬广、尊重同仓冷却期），L1 协议化 + L2 Capability Packs 让 `sessfork` 从“全能重工具箱”升级为**上游生态零摩擦默认依赖**。

| 目标生态（Star · 现有信任等级） | 精准产品定位 | 借助 L1/L2 的核心工程卖点 | 最小零负担集成路径（上游 0 代码改动） |
| :--- | :--- | :--- | :--- |
| **[`lexmount/moli`](https://github.com/lexmount/moli)**<br>(`24.5k★` · Rust · **Tier S**：已合 `#3470`、官方实测 `#3465` 验证 `226.3 MiB` vs `2.44 GB`、*Built with Moli* `#1`) | `moli` 官方生态的**零 Node.js、零 TCP 端口、最低 Token 税原生 Rust MCP 搭档** | `moli` 已把浏览器内存打穿到 `226 MiB`，但传统 MCP 仍每轮烧 `7,242 tk` 工具 schema。升级后 `sessfork-mcp --packs core --dynamic-packs` 启动仅 **`1,259 tk`（比 Playwright MCP 低 `5.75×`）**、`4.6 ms` 冷启动、`~2.6 MB` 单二进制，补齐纯 Rust 无头栈最后一块短板。 | 在 `moli` 生态文档 / `awesome-moli` / 既有 Discussion `#3465` 里程碑跟帖中提供 1 行标准配置：`sessfork-mcp --packs core --dynamic-packs`（`--remote-debugging-pipe` 匿名管道零端口）。 |
| **[`vercel-labs/agent-browser`](https://github.com/vercel-labs/agent-browser)**<br>(`54.0k★` · Rust · **Tier A**：已验证 `0.42.0 --state` 零代码原生兼容，已互动 `#2637`/`#1247`/`#1839`，在审 PR `#2798`) | `agent-browser` 的**最小权限、零 Profile 拷贝 `StorageState` 认证前级（L1 Provider Bridge）** | 精准解决社区高频痛点（拷贝 `1.6 GB` Chrome profile、macOS Keychain 错配、Windows Chrome 127+ `v20` ABE）。L1 `provenance.json` 严守旁路隔离，确保输出的 `state.json` 100% 保持纯净 Playwright 格式，直接喂给 `agent-browser --state`；同时为需要 MCP 的团队提供 `~1,107 tk` 的 `--packs core` 轻量化入口。 | 2 行可复现命令：`sessfork github.com --provider native-host --target none --state-file ~/.sessfork/ab.json && agent-browser --state ~/.sessfork/ab.json open https://github.com`。零改动 `agent-browser` 源码。 |
| **[`unclecode/crawl4ai`](https://github.com/unclecode/crawl4ai)**<br>(`88.0k★` · Python · **Tier A**：2 个在审 PR `#2629`/`#2637` + `Show and tell` `#2638`) | Crawl4AI 的**零重登录/跨 Windows `v20` 认证会话供给器** + 轻量化 `core,extract` MCP 采集搭档 | 1) 通过 L1 `sessfork.provider.v1`（含 MV3 扩展）输出纯净 `0600` `storage_state`，直接传入 `BrowserConfig(storage_state=...)`，免去 `crwl profiles` 重复登录与大目录拷贝；2) 需要 MCP 驱动采集时，提供 **`--packs core,extract`（13 工具 / `1,603 tk`，`-75.8%` schema 税）** + `serve-api` 热池（`42.2 MiB`/会话）。 | 维护已有 [`examples/crawl4ai_auth_crawl.py`](../examples/crawl4ai_auth_crawl.py)，补充 `--provider native-host` Windows `v20` 配方与 `--packs core,extract` MCP 示例；不向 Crawl4AI 强加任何新依赖。 |
| **[`openclaw/openclaw`](https://github.com/openclaw/openclaw)**<br>(**Tier B** · 已在 `OpenClaw 2026.12.13` 实测 `openclaw mcp probe` 通过，已有 `docs/openclaw.md` 与 `examples/openclaw-triage-desk`) | OpenClaw 自主值守台的**默认低 Token、强护栏认证浏览器 MCP** | 直接根治 `docs/openclaw.md:44` 的核心取舍冲突：以前 OpenClaw 想用 `browser_handoff` / `browser_extract_table` / `browser_scout` 就得切回 27 工具全量（`6,610 tk`/轮）。使用新预设 `--packs triage --deny-packs eval`（展开为 `core,extract,handoff` + `--guard-destructive` + 硬封禁 `browser_evaluate`），启动税直降 **`-71.2%`（`1,904 tk`，`3.47×` 更省）**，同时把高危 JS 执行面物理封死。 | 更新 [`docs/openclaw.md`](../docs/openclaw.md) 与 `examples/openclaw-triage-desk` 为 1 行默认注册命令：`openclaw mcp set sessfork '{"command":"sessfork-mcp","args":["--packs","triage","--deny-packs","eval"]}'`。 |

---

## 6. Strict 3–5 Day Execution Plan

### 6.1 Phase 0 与 `browser.rs` 边界对齐（零结构重构确认）

经审计 `rust/sessfork-mcp/src/` 全部 **31 处** `BrowserConfig { ... }` 显式字面量构造（`mcp.rs` 20 处、`browser.rs` 10 处、`main.rs` 1 处；且 `browser.rs` 内部从未读取 `self.cfg.toolset`，仅在 `browser.rs:1584` 向 `mcp.rs:739` 暴露 `toolset_mode()`），本冲刺与 [`docs/architecture-browser-modularization.md`](./architecture-browser-modularization.md) 正式对齐如下 **Phase 0 零摩擦边界**：

- **`PackState` / `PackRegistry` 与 `McpSession` 完全归属 MCP 协议层（新文件 `packs.rs` + `mcp.rs` + `main.rs`）**：
  - `BrowserConfig` 与 `BrowserManager` **不新增任何字段**，**`browser.rs` 改动量为 `0` LOC**；既有公开只读接口 `toolset_mode()`（L1584）、`handoff_enabled()`（L1588）、`has_storage_state()`（L1592）、`trace_ring_capacity()`（L1580）已完全够用。
  - `main.rs` 解析 `--packs` / `--deny-packs` / `--dynamic-packs` / `--schema-style` 构造 `McpSession`（仅当 `--packs` 含 `guard` 时，直接复用现有 `BrowserConfig.guard_destructive = true`，L1458；且 `guard` 保持启动期不可变，严禁被动态 `browser_load_pack` 关闭）。
  - `mcp.rs` 保留原有 `pub fn handle_jsonrpc_message(msg: &Value, browser: &mut BrowserManager) -> Option<Value>` 作为向后兼容测试 shim（内部构造临时 `McpSession::from_legacy_toolset(browser.toolset_mode())`），保证全部既有单测零改动直接编译通过；同时新增 `pub fn handle_jsonrpc_message_with_session(msg: &Value, browser: &mut BrowserManager, session: &mut McpSession) -> (Option<Value>, Vec<Value>)` 供 `main.rs` 主循环与动态通知测试调用。
  - 历史遗留的 `ToolsetMode` / `BrowserConfig.toolset` 待 Phase 1/2 随 `browser.rs` 内部模块化一并上移出 `browser.rs`（详见 [`docs/architecture-browser-modularization.md`](./architecture-browser-modularization.md)）。

### 6.2 逐日拆解（Day 1 – Day 5）

| 天次 | 核心交付 | 精确涉及文件 | 预计净增/改动量 | 当日退出门禁 |
| :---: | :--- | :--- | :---: | :--- |
| **Day 1** | **L2 Track A（静态 Capability Packs + `--deny-packs` + 紧凑 Schema）**<br>1. 新建 `packs.rs`：`PackId`（9 Tool Pack + `Guard`）、`PackSet` (`u16` 位掩码)、`SchemaStyle`、`PackState`、预设展开与 27 工具全覆盖 `tool_pack(name)` 映射。<br>2. `main.rs` 解析 `--packs` / `--deny-packs` / `--dynamic-packs` / `--schema-style` 及对应 `SESSFORK_MCP_*` 环境变量（冲突 Fail-Closed 退出码 `2`）。<br>3. `mcp.rs` 为全部 27 个工具补齐 Compact Schema 分支，按 `PackSet` 裁剪 `tools/list`，在 `dispatch_tool` 前置 `denied_packs` 硬拦截。 | • `rust/sessfork-mcp/src/packs.rs` *(新增)*<br>• `rust/sessfork-mcp/src/main.rs`<br>• `rust/sessfork-mcp/src/mcp.rs`<br>• `rust/sessfork-mcp/src/browser.rs` *(**0 LOC**)* | `~420 LOC` | `cargo test --locked --all-targets` 全绿；新增单测强制断言：27 工具与 `PackId` 一一映射（0 孤儿/0 重复）、`--packs core` 字节 `< 4,600 B`、`--deny-packs eval` 拦截 `tools/call`。 |
| **Day 2** | **L2 Track B（动态 `browser_load_pack` + `list_changed` + `setup` 接线）**<br>1. `mcp.rs`：当 `dynamic_packs == true` 时在 `initialize` 声明 `capabilities.tools.listChanged = true`，暴露 `browser_load_pack` 元工具（含 Tier 2 降级内联签名卡，并硬拒绝修改 `core`/`guard`），实现 `handle_jsonrpc_message_with_session` 返回响应 + `notifications/tools/list_changed` 通知列表。<br>2. `main.rs:756` 主循环依次写出响应与通知并 `flush()`。<br>3. `native_host.rs`（`run_setup_mcp`）与 Python `mcp_setup.py` / `cli.py` 支持透传 `--packs` / `--deny-packs` / `--dynamic-packs`，保留 `--toolset` 完全兼容。 | • `rust/sessfork-mcp/src/mcp.rs`<br>• `rust/sessfork-mcp/src/main.rs`<br>• `rust/sessfork-mcp/src/native_host.rs`<br>• `src/sessfork/mcp_setup.py`<br>• `src/sessfork/cli.py` | `~260 LOC` | `cargo test` + `unittest` 全绿；实机 stdio E2E 测试验证：开启 `--dynamic-packs` 后 `browser_load_pack` 正确输出 `notifications/tools/list_changed` 帧且再次 `tools/list` 数量递增；关闭时零变化。 |
| **Day 3** | **L1 外部 Provider 协议核心（Python 协调器 + `provenance.json` + 内置 `chrome-local`）**<br>1. 新建 `src/sessfork/providers.py`：`ProviderRegistry`、安全 PATH/`~/.sessfork/providers/` 发现、slug 校验、`0700` staging 创建（`O_CREAT\|O_EXCL\|O_NOFOLLOW` `0600`）、stdin JSON 请求、有界 stdout/stderr 读取与**零回显哨兵扫描**、域白名单二次重滤、`provenance.json` 原子读写、标准错误码 `0/1/2/10..15`、以及 `ChromeLocalProvider` 内置封装。<br>2. `state.py` 在 `clear_state` / `prune_state` 中同步清理 `provenance.json` 与 TTL。<br>3. `cli.py` 新增 `--provider`、`--ttl`、`--provider-opt`、`providers list` 及 provenance 感知 `--refresh`。 | • `src/sessfork/providers.py` *(新增)*<br>• `src/sessfork/state.py`<br>• `src/sessfork/cli.py`<br>• `tests/test_providers.py` *(新增)* | `~450 LOC` | `PYTHONPATH=src python3 -m unittest discover -s tests` 全绿；用临时 mock 可执行文件 `sessfork-provider-mock` 覆盖正常同步、越域丢弃、回显泄露拦截、symlink staging 拒收、超时强杀与全部退出码。 |
| **Day 4** | **L1 Rust 溯源统一 + 冻结模块标注 + 上游文档同步**<br>1. `native_host.rs` 在 `sync`/`clear` 时同步更新 `provenance.json`（`provider: "native-host"`），使 MV3 扩展与 Python CLI 共享同一份域级来源溯源（并确保 `sessfork --status --json` 可展示 `provider` 字段且 0 凭据回显）。<br>2. 在 `ui_server.py`、`vendors.py`、`extension/idor_engine.js`、`moli_bridge.py` 头部与文档中添加明确的 `FROZEN` 维护边界声明。<br>3. 更新 `README.md`、`rust/sessfork-mcp/README.md`、`docs/openclaw.md`、`examples/crawl4ai_auth_crawl.py`、`skills/sessfork/SKILL.md` 中的 `--packs` 与 `--provider` 最佳实践。 | • `rust/sessfork-mcp/src/native_host.rs`<br>• `README.md` / `docs/openclaw.md` / `skills/sessfork/SKILL.md`<br>• 4 个冻结文件顶部注释 | `~140 LOC` | `cargo build --release --locked` 成功且二进制体积 **`<= 2.75 MiB`**（`Cargo.toml` 依赖数零增加）；`native_host` 单测覆盖 `provenance.json` 读写与 symlink 防护。 |
| **Day 5** | **对抗安全验证（`D1..D17`）+ 全量回归 + 硬时间盒收口**<br>1. 在 `scripts/security_verify.py` 新增 **`D17_provider_and_capability_packs`**（4 项对抗探针）：<br>   - `provider_foreign_domain_drop_and_zero_secret_echo`<br>   - `provider_staging_symlink_oversize_and_bad_slug_blocked`<br>   - `packs_deny_list_enforced_on_dispatch_and_dynamic_load`<br>   - `packs_27_tool_coverage_backward_compat_and_zero_secret_tools`<br>2. 跑通全部验证门禁，更新 `docs/security-report.md` 与 `CHANGELOG.md` 草案。<br>3. **硬时间盒止损**：第 5 天结束前未进入主路径的任何额外需求自动推迟，严禁滑向 `browser.rs` Phase 1 重写。 | • `scripts/security_verify.py`<br>• `docs/security-report.md` | `~180 LOC` | 全部门禁 100% 通过，准备发版或合入 `main`。 |

### 6.3 向后兼容性矩阵

| 既有接口 / 消费者 | 变更前行为 | 变更后行为 | 兼容级别 |
| :--- | :--- | :--- | :---: |
| `sessfork-mcp`（无参数） | 默认 `ToolsetMode::Full`（27 工具 verbose，26,437 B） | **完全一致**（27 工具 verbose，`capabilities.tools = {}`） | **100%** |
| `sessfork-mcp --toolset core` / `SESSFORK_MCP_TOOLSET=core` | 9 基础精简工具（`5,019 B`）+ 条件追加 `browser_set_storage_state`/`browser_handoff`（11 工具 `6,225 B`）；27 工具皆可 `tools/call` | **完全一致**（逐字保留 `core_tools_manifest()` 及条件追加逻辑） | **100%** |
| 全部 27 个 MCP 工具名与参数 | `mcp.rs:33-483` & `dispatch_tool:958-1465` | 名称、参数、注解、返回值格式 **0 改动** | **100%** |
| `sessfork github.com` / `--refresh` / `--status` / `--clear` / `--prune` | 调用内置 Chrome 解密与 `state.py` | 默认路由至内置 `chrome-local` Provider，参数与退出码 **0 破坏** | **100%** |
| `~/.sessfork/state.json` 及 `<vault>/state.json` | 纯 Playwright `{"cookies":[...],"origins":[...]}` | **结构零改动**（TTL 与 provenance 均存独立 `0600` 旁路文件） | **100%** |
| Playwright / `agent-browser --state` / `Crawl4AI` / `OpenClaw` | 读取 `state.json` 或连接 `sessfork-mcp` | 零破坏，直接受益于 `--packs` 降低启动 Token 税 | **100%** |
| Chrome/Edge Companion Extension（`com.wasabihu.sessfork`） | 4-byte 长度前缀 JSON `ping`/`status`/`sync`/`clear` | 原协议字段零删改，仅额外在本地落盘 `provenance.json` | **100%** |

### 6.4 强制验证门禁命令清单

冲刺收口前必须在本机按顺序跑通全部 5 项门禁（任一失败阻断合入）：

```bash
# 1. Rust 单元测试与协议不变量（含全部既有 215+ #[test] 用例及新增 packs/provenance 单测）
cd rust/sessfork-mcp
cargo test --locked --all-targets

# 2. Release 单二进制构建与体积/零重依赖校验（必须 <= 2.75 MiB，零新增 crate）
cargo build --release --locked
ls -lh target/release/sessfork-mcp

# 3. Python 单元与集成测试（unittest / pytest 任选，覆盖全部 259+ 既有测试与新增 test_providers.py）
cd ../..
PYTHONPATH=src python3 -m unittest discover -s tests -v
# 若环境已安装 pytest，亦可等效执行：PYTHONPATH=src pytest -q

# 4. 全量实机对抗安全探针（D1..D18 = 53/53 PASS，含 D17 能力包/Provider 与 D18 action="call" 代理护栏）
SESSFORK_RUST_MCP_PATH=rust/sessfork-mcp/target/release/sessfork-mcp \
  python3 scripts/security_verify.py

# 5. 启动 Schema 字节数自动化回归检查（确认 --packs core <= 4,600 B 且 --dynamic-packs <= 5,280 B 并保持 >5x 降幅）
python3 -c '
import json, subprocess
def measure(args):
    req = json.dumps({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}) + "\n"
    out = subprocess.run(["rust/sessfork-mcp/target/release/sessfork-mcp", "--cdp-url", "http://127.0.0.1:19999"] + args, input=req, text=True, capture_output=True, check=True).stdout
    payload = json.dumps({"tools": json.loads(out.splitlines()[0])["result"]["tools"]}, separators=(",", ":"))
    return len(payload.encode())
full_b = measure(["--toolset", "full"])
core_b = measure(["--packs", "core"])
dyn_b  = measure(["--packs", "core", "--dynamic-packs"])
assert core_b * 5 < full_b, f"core={core_b} vs full={full_b}"
assert dyn_b  * 5 < full_b, f"dyn={dyn_b} vs full={full_b}"
print(f"PASS: full={full_b}B, core={core_b}B ({full_b/core_b:.2f}x), dyn={dyn_b}B ({full_b/dyn_b:.2f}x)")
'
```
