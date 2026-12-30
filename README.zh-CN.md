# sessfork

**Claude Code / Cursor 的下一代纯 Rust 浏览器 MCP —— 比官方 Playwright MCP 省 85% Token、省 90% 内存，还自带零抢焦点 Chrome 登录态分叉。**

[![CI](https://github.com/wasabihu/sessfork/actions/workflows/ci.yml/badge.svg)](https://github.com/wasabihu/sessfork/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-22c55e.svg)](pyproject.toml)
[![Install in VS Code](https://img.shields.io/badge/VS%20Code-Install%20MCP-0098FF?logo=visualstudiocode&logoColor=white)](https://insiders.vscode.dev/redirect/mcp/install?name=sessfork&config=%7B%22type%22%3A%22stdio%22%2C%22command%22%3A%22uvx%22%2C%22args%22%3A%5B%22sessfork%22%2C%22--mcp-bridge%22%2C%22moli%22%5D%7D)
[![Homebrew Tap](https://img.shields.io/badge/Homebrew-wasabihu%2Ftap%2Fsessfork--mcp-FBB040?logo=homebrew&logoColor=black)](https://github.com/wasabihu/homebrew-tap)

[English](README.md) · **简体中文** · [交互式可视化指南](https://wasabihu.github.io/sessfork/) · [压测与基准数据](docs/benchmarks.md) · [安全审计 (`53/53`)](docs/security-report.md) · [纯 Rust CDP MCP](rust/sessfork-mcp/README.md) · [公开讨论区](https://github.com/wasabihu/sessfork/discussions)

![sessfork 对比 Playwright MCP 省 85% Token 实测数据](docs/assets/benchmark-tokens-zh.png)

---

## 为什么换掉常规浏览器 MCP？

让 AI 编程助手操作网页通常踩三个坑：**官方 Playwright MCP 动辄烧掉 10 万+ Token 和几 GB 内存**、**空白无头浏览器每次进站都撞登录/2FA 墙**、**直连前台 Chrome 又会疯狂抢焦点乱切标签页**。

| 核心痛点 | `@playwright/mcp` | `chrome-devtools-mcp` | **`sessfork` (`v0.8.2`)** |
| :--- | :---: | :---: | :--- |
| **直接带登录态（免重登 / 免 2FA）？** | 空白环境（撞登录墙） | 暴露整个 Chrome | **按域名白名单最小权限分叉** |
| **会抢占你正在看的 Chrome 窗口？** | 独立窗口 | 会（打断前台操作） | **绝不抢焦点** — 纯后台静默无头 |
| **工具 Schema 与页面 Token 消耗** | `7,242` tk / `174k` 单任务 | 原始 DOM/AX 膨胀 | **`1,116` tk (`--packs core`, `-83.3%` / `6.00×`) · `1,319` tk (`--dynamic-packs`, `5.08×`) / 省 85% 页面 Token** |
| **12 路重型 DOM 内存与冷启动** | `2.44 GB` / `1,788 ms` | 复用主 Chrome 内存 | **`226 MB` (`-90.7%`) / `4.6 ms` (`388×` 提速)** |
| **运行时依赖** | Node.js + Playwright | Node.js + Chrome | **零依赖**（`~2.67 MiB` Rust MCP + 标准库 CLI） |

*（12 路重型 DOM 数据已由 `lexmount/moli` 团队在 Apple M4 上独立复现验证 — [Discussion #3465](https://github.com/lexmount/moli/discussions/3465#discussioncomment-19846839)。）*

```bash
# 一行接入模式 A（纯 Rust 浏览器 MCP — 完全不碰 Chrome Cookie 或钥匙串，省 83% Schema / 85% 页面 Token）
claude mcp add sessfork-mcp -- npx -y sessfork-mcp --packs core --dynamic-packs
```

> [!NOTE]
> **两种独立用法，按需选用 —— 100% 本地运行、零云端、零遥测、`53/53` 对抗安全验证全绿（[docs/security-report.md](docs/security-report.md)）：**
> 1. **纯 Rust 浏览器 MCP 模式 *（完全不碰 Chrome Cookie 或系统钥匙串）*：** 直接替代 `@playwright/mcp`（`~2.67 MiB` 单文件、按需能力包省 83% Schema Token、省 90% 内存），支持 [`moli`](https://github.com/lexmount/moli) 或 `--cdp-url` 接入任意本地 Chromium。
> 2. **+ Chrome 登录态无感分叉 *（可选，域名白名单最小权限）*：** 只提取你显式指定的域名（如 `sessfork github.com linear.app`）写入 `0600` 隔离 `storageState`，绝不把网银、邮箱、公司 SSO 和整个 Chrome 目录交给 AI。不想弹钥匙串授权？SPA 站加 `--no-cookies`，或直接用开源可审的 Chrome/Edge 伴生扩展手动点一下授权。

<details>
<summary><strong>查看 <code>v0.8.2</code> 完整更新亮点</strong> — 按需能力包（Schema 直降 <code>83.3%</code> + 静态客户端代理）、可插拔会话来源协议、22 模块 Rust 引擎与 <code>53/53</code> 安全验证</summary>

- **L2 正交 MCP 能力包与按需热加载（`--packs` / `--deny-packs` / `--dynamic-packs`）：** 将全部 27 个工具（默认零布局模式隐藏截图，仅宣告 26 个）拆为 9 个互不重叠的能力包（`core`、`extract`、`forms`、`batch`、`network`、`eval`、`handoff`、`trace`、`webmcp`）+ 启动锁死的 `guard` 策略包。`--packs core` 首屏仅 **`4,463 B`（`~1,116` tk，`-83.3%` / `6.00×`；零布局 Moli 默认 `4,434 B`）**；`--packs core --dynamic-packs` 首屏仅 **`5,274 B`（`~1,319` tk，`-80.3%` / `5.08×`；零布局 Moli 默认 `5,229 B`）**，通过 `browser_load_pack`（声明 `destructiveHint: true`）发出 `notifications/tools/list_changed` 并内置 `action="call"` 通用安全代理（兼容忽略 `list_changed` 的静态目录 MCP 客户端）；`--deny-packs eval` 在列表、直调、动态加载与代理调用四处物理封死。
- **L1 可插拔会话来源协议（`sessfork.provider.v1`）：** 把 Chrome 本地解密降格为内置 Provider 之一（与 `native-host`、`fingerprint-vendor`、`file-import` 并列），开放 fail-closed 外部 `sessfork-provider-<name>` 插件协议、单写者 `0600` `O_NOFOLLOW` 暂存、零凭据回显扫描、越权域名二次剥离、TTL 夹紧与 `provenance.json` 来源台账（`sessfork providers list|health`）。
- **Phase 1 模块化 Rust 引擎与零开销 `ActionHook`：** 将 1.72 万行单体 `browser.rs` 拆解为 22 个高内聚 `src/browser/*.rs` 子模块与零循环依赖 `primitives.rs`，引入静态分发 `ActionHook`（`GuardHook`/`TraceHook`）与 4 字段解耦 `BrowserManager`，安全验证扩充至 **`53/53 PASS`（D1–D18）** —— 仍保持 **`~2.67 MiB`** 单二进制与**零新增依赖**。
- **延续 `v0.7.0` 核心底座：** 同源站点记忆与改版自愈（`~/.sessfork/sites/{host}.json`）、三层底层加速（`296×` `--refresh` 短路、`80.2×` 只读/轮询增量 AX、`7.2×` 融合批处理）、三原语指纹浏览器接管、128 步飞行黑匣子（`browser_trace`）、`carryDomState` 人工复核交接与 L1 `sessfork api`。完整细节见 [docs/benchmarks.md](docs/benchmarks.md)、[docs/rfc-pluginization-on-demand.md](docs/rfc-pluginization-on-demand.md) 与 [CHANGELOG.md](CHANGELOG.md)。

</details>

---

## 30 秒极速上手（二选一）

![sessfork 30 秒 npx 纯 Rust MCP 实测演示](docs/assets/sessfork-demo-npx.gif)

### 模式 A · 独立使用纯 Rust 浏览器 MCP *（免 Python、不碰 Chrome 密码）*

只想立刻给 Claude Code / Cursor / Codex CLI 省 85% Token 和 90% 内存？通过 **`npx`** 或 **Homebrew** 一行接入（自动校验 SHA-256 预编译 Rust 二进制）：

```bash
# Claude Code（npx 一行接入，自动下载并校验 SHA-256 预编译 Rust 二进制）
# --packs core --dynamic-packs 首屏仅 5,274 B（~1,319 tk，较 full 缩减 5.08×），兼容动态与静态目录客户端
claude mcp add sessfork-mcp -- npx -y sessfork-mcp --packs core --dynamic-packs

# 或通过 Homebrew 安装 ~2.67 MiB 原生二进制（macOS & Linux）
brew install wasabihu/tap/sessfork-mcp
claude mcp add sessfork-mcp -- sessfork-mcp --packs core --dynamic-packs
```

**Cursor / Windsurf / Antigravity / VS Code（`mcpServers` JSON）：**

```json
{
  "mcpServers": {
    "sessfork-mcp": {
      "command": "npx",
      "args": ["-y", "sessfork-mcp", "--packs", "core", "--dynamic-packs"]
    }
  }
}
```

> **静态预设 vs 动态按需选型建议**：若你使用**静态目录 MCP 客户端**（如 Codex CLI）且任务边界明确，推荐直接固定轻量静态预设（如 `--packs automation` 仅 `8,323 B` / `-68.9%` 或 `--packs triage --deny-packs eval` 仅 `7,636 B` / `-71.5%`），零代理中转、总调用与 Token 均最低；若上下文同时挂载多个 MCP 服务或需自由探索，使用 `--packs core --dynamic-packs`（`5,274 B` / `-80.3%`），借助 `list_changed` + `action="call"` 代理在所有客户端均可免重启解锁全部 27 工具（实测见 [docs/benchmarks.md](docs/benchmarks.md)）。

*（默认自动接入 [`moli`](https://github.com/lexmount/moli)，也可通过 `--cdp-url http://127.0.0.1:9222` 直连任意本地 Chromium/Chrome —— 详见 [rust/sessfork-mcp/README.md](rust/sessfork-mcp/README.md)。）*

### 模式 B · 完整版 *（+ 零抢焦点 Chrome 登录态分叉）*

![sessfork 使用前后对比示意图](docs/assets/hero-zh.svg)

#### 方式一 · 免安装直接试用（`uvx` PyPI 官方包）

```bash
uvx sessfork github.com
```

#### 方式二 · 通过 `uv` 全局安装或源码安装

```bash
# 通过 uv 从 PyPI 全局安装
uv tool install sessfork
sessfork --setup

# 或克隆到本地安装
git clone https://github.com/wasabihu/sessfork.git
cd sessfork
uv tool install -e .
```

#### 方式三 · 一键全自动配置脚本 *（自动装配 8 大 AI 编程工具）*

自动检测本机已安装的 **Antigravity / Claude Code / Cursor / OpenCode / Gemini CLI / WorkBuddy / Windsurf / Codex CLI**，注册后台 MCP 服务并安装全局 `SKILL.md`（可先查阅 [`install.sh`](install.sh)）：

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/wasabihu/sessfork/v0.8.2/install.sh | bash -s -- --with-rust-mcp
```

想顺手同步常用网站登录态，直接把域名接在后面：

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/wasabihu/sessfork/v0.8.2/install.sh | bash -s -- github.com linear.app
```

*（提示：提取 Cookie 时 macOS 会弹窗请求读取钥匙串 `"Chrome Safe Storage"`，点击 **允许** 即可；纯 SPA/JWT 站点加 `--no-cookies` 全程零弹窗。装完在编辑器重载一次 MCP 或终端输入 `/mcp` 生效。）*

![sessfork 三步懒人使用流程](docs/assets/lazy-flow-zh.svg)

---

## 7 个高频实战事例（直接复制提示词给 AI 即可）

配置好一次后，平时完全不用记命令行参数。挑一个场景，直接把下面这段话发给你的 AI 助手：

### 1. 后台悄悄排查 GitHub 未读通知与 PR 报错

> **直接复制发给 AI：**
> *“用 `sessfork` 把我 Chrome 里的 `github.com` 登录态分叉到 `sessfork-browser`，在后台无头浏览器里帮我看下未读通知和失败的 PR 检查，别切换我前台浏览器。”*

```bash
sessfork github.com
```

### 2. 同步 Linear / Notion / Jira 看板状态

> **直接复制发给 AI：**
> *“用 `sessfork` 分叉我的 `linear.app` 和 `notion.so` 登录态，在后台汇总一下今天分配给我的阻塞任务。”*

```bash
sessfork linear.app notion.so
```

### 3. 纯 SPA / JWT 应用或本地 `localhost`（免钥匙串弹窗）

很多现代单页应用（Supabase、Vercel 控制台、本地开发后台）把令牌存在 `localStorage` 里，根本不需要读 Cookie。加上 `--no-cookies` 彻底跳过钥匙串弹窗：

> **直接复制发给 AI：**
> *“运行 `sessfork app.supabase.com localhost:3000 --no-cookies`，然后在 `sessfork-browser` 后台验证已登录态下的接口渲染结果。”*

```bash
sessfork app.supabase.com localhost:3000 --no-cookies
```

### 4. 直接从浏览器地址栏复制完整链接

懒得手删 `https://` 和路径？直接把整条网址贴进去，工具会自动提取并匹配对应域名：

```bash
sessfork https://github.com/notifications
```

### 5. 指定 Arc / Brave / Edge 浏览器或多账号分身（Profile）

支持 `chrome`、`canary`、`brave`、`edge`、`arc`，默认自动选择最近活跃的账号目录，也可以显式指定：

```bash
sessfork x.com --browser arc
sessfork console.cloud.google.com --profile "Profile 1"
```

### 6. 直接喂给 `agent-browser`（免拷贝 GB 级 Chrome Profile）

由于 `sessfork` 生成标准 `0600` Playwright `storageState` JSON，可直接按单域名提取 `HttpOnly` Cookie 与 `localStorage` 喂给 [`vercel-labs/agent-browser`](https://github.com/vercel-labs/agent-browser)，彻底绕开 `--profile` 拷贝整个 Chrome 目录耗时超时与拉起无关标签页的问题：

```bash
sessfork example.com --target none --state-file ~/.sessfork/agent-browser.json
agent-browser --state ~/.sessfork/agent-browser.json open https://example.com
```

### 7. 免重登喂给 `Crawl4AI` 做带鉴权抓取（零 Profile 克隆）

将单域名的实时登录态（`0600` 标准 Playwright `storageState`）直接传给本地自托管 [`unclecode/crawl4ai`](https://github.com/unclecode/crawl4ai)，无需在第二个窗口重新过 2FA 登录（`crwl profiles`），也无需拷贝数百 MB 的浏览器目录（Windows Chrome 127+ `v20` 站点可直接通过伴生扩展一键导出）：

```bash
sessfork docs.example.com --target none --state-file ~/.sessfork/crawl4ai.json
```

```python
import asyncio, os
from crawl4ai import AsyncWebCrawler, BrowserConfig

async def main():
    cfg = BrowserConfig(headless=True, storage_state=os.path.expanduser("~/.sessfork/crawl4ai.json"))
    async with AsyncWebCrawler(config=cfg) as crawler:
        result = await crawler.arun(url="https://docs.example.com/private")
        print(result.markdown.raw_markdown)

asyncio.run(main())
```

*（带 `fit_markdown` 与 JSONL 导出接入本地 RAG 的完整脚本见 [`examples/crawl4ai_auth_crawl.py`](examples/crawl4ai_auth_crawl.py)。与 Crawl4AI 的 `ManagedBrowser` 互补——遇到强反爬/设备指纹校验站点仍建议使用持久化 `ManagedBrowser`。）*

---

## 架构原理与技术亮点

![sessfork 技术架构原理图](docs/assets/architecture-zh.svg)

- **零第三方运行时依赖**：纯 Python `>=3.9` 标准库实现。macOS 通过 `ctypes` 直接调用系统 `CommonCrypto`（`/usr/lib/libSystem.B.dylib`）在内存中完成 AES-128-CBC 解密（Linux 调用 `openssl` CLI），内置纯 Python [LevelDB SSTable/WAL](https://github.com/google/leveldb/blob/main/doc/log_format.md) 与 [Snappy](https://github.com/google/snappy/blob/main/format_description.txt) 解析器。
- **双层完整登录态（`Cookies` + `LocalStorage`）**：
  - **SQLite Cookies**：完整兼容 [Chrome 130+ (`meta.version >= 24`)](https://gist.github.com/creachadair/937179894a24571ce9860e2475a2d2ec) 密文前 32 字节 `SHA-256(host_key)` 剥离、实时 `-wal`/`-shm` 侧车快照，以及 `SameSite` / `HttpOnly` 属性还原。
  - **LevelDB LocalStorage (`origins`)**：跨 `.ldb` 与 `.log` 解析 Chromium `_<origin>\x00` 编码前缀（`0x00` UTF-16LE / `0x01` Latin-1），按 MVCC 序列号合并并严格遵循 `kTypeDeletion` 删除墓碑，防止已退出的旧 JWT 死灰复燃。
- **一次调用闭环**：自动检测 Antigravity / Claude Code / Cursor（`--target auto`），自动解析 `npx` 绝对路径（规避 [macOS GUI 启动 Agent 找不到 PATH](https://discuss.ai.google.dev/t/bug-mcp-servers-crash-with-executable-file-not-found-in-path-when-antigravity-is-launched-via-macos-gui/138495) 的常见故障），并在单次命令中同时完成 MCP 与 `SKILL.md` 装配；`sessfork-mcp` 在 MCP `initialize` 握手中原生下发零侵入 `instructions`，需要全局强路由规则的用户也可显式执行 `sessfork rules print` / `sessfork rules install`（或 `sessfork --setup --install-rule`，自动检测已有自定义规则防重复冲突）。
- **可选全 Rust 极速栈（`moli` + 原生 `sessfork-mcp`，`--engine dual` / `moli`）与本地可视化台（`--ui`）**：默认保持 `chrome-headless-shell` 保证 99.9% 兼容；可选接入 [`lexmount/moli`](https://github.com/lexmount/moli) 与内置的 **~2.67 MiB 纯 Rust 原生 CDP MCP 服务**（[`rust/sessfork-mcp`](rust/sessfork-mcp)），通过 `moli serve --remote-debugging-pipe` 零端口直连，**彻底告别 Node.js / `npx`**（`4.6 ms` 初始化、空载 `1.7 MB`、退出由内核 EOF 自动回收零孤儿进程）。

---

## 实测压测数据（Chrome vs Node+Moli vs 全 Rust `sessfork-mcp`+Moli）

![单台 24 GB 笔记本并发极限：56 路 Chrome / 160 路 Moli（纯 Rust sessfork-mcp）](docs/assets/benchmark-v022-zh.png)

![Sessfork 站点记忆学习曲线与抗改版自愈 (gpt-6.2-sol)](docs/assets/benchmark-learning-zh.svg)

在 Apple Silicon 本机（`macOS 26.6.2 arm64` / M5 24 GB / Python 3.14.7 / `@playwright/mcp@0.0.85` / `moli 1.1.27` / `sessfork-mcp 0.1.4` 初始压测基线；最新 `v0.8.2` 能力包压测见 **[docs/benchmarks.md](docs/benchmarks.md)**）通过 [`scripts/stress_test.py`](scripts/stress_test.py) 全本地同场实测（零外部网络请求）：

| 压测维度 | `chrome-headless-shell` + Node MCP | `moli 1.1.27` + Node MCP | **`moli 1.1.27` + Rust `sessfork-mcp`** | 对比 Chrome 收益 |
| :--- | :---: | :---: | :---: | :--- |
| **100 域名 CLI 提取**（2k Cookie + 2k LS） | `26.6 ms` p50（`211k/s`） | 共用 CLI 内核 | 共用 CLI 内核 | 纯 Python 标准库 + CommonCrypto |
| **16 进程并发写入风暴**（64 域名） | **`0.0%` 丢更新**（`223.7 ms`） | 共用 CLI 内核 | 共用 CLI 内核 | `fcntl.flock` 从 `57.5%` 压至 `0.0%` |
| **MCP 冷启动 `initialize`** | `1,787.5 ms` | `1,229.5 ms` | **`4.6 ms`**（空载 `1.7 MB`） | **快 388×**（彻底去 Node.js / `npx`） |
| **50-Origin 热重载 p50**（20 轮） | `263.8 ms` | `672.5 ms` | **`5.9 ms`**（`20/20` 零陈旧） | **快 44.7×**（比 Node+Moli 快 114×） |
| **6 路轻量鉴权耗时 / 总内存** | `3,413 ms` / `1,219 MB` | `779 ms` / `383 MB` | **`230 ms` / `85 MB`** | **快 14.8× · 内存小 14.4×（-93%）** |
| **12 路重型 DOM 总内存**（1,775 节点/页） | `2,531.4 MB`（15 进程） | `656.8 MB`（1 进程） | **`260.4 MB`（1 进程）** | **小 9.72×（省 89.7% / 2.27 GB）** |
| **12 路重型 DOM 总耗时**（含完整无障碍树） | `2,915.4 ms` | `5,543.9 ms` | **`1,501.0 ms`**（12/12 零串号） | **反超 Chrome 快 1.94×**（比 Node+Moli 快 3.69×） |

> **`lexmount/moli` 团队独立复现（Apple M4 / 24 GB，5 轮中位数 — [Discussion #3465](https://github.com/lexmount/moli/discussions/3465#discussioncomment-19846839)）：** 同一套 12 路重型 DOM 压测（1 次预热 + 5 轮实测，全部 12/12 隔离检查通过），`moli` + `sessfork-mcp` 为 **`4.22 s` / `226.3 MiB`**，对比 `moli` + `@playwright/mcp`（`25.41 s` / `575.6 MiB`）与 `chrome-headless-shell` + `@playwright/mcp`（`11.65 s` / `2,439.5 MiB`）——**总内存直降 `90.7%`（小 `10.78×`）、速度快 `2.76×`**。

> **为什么推荐 `--engine dual` 双通道？** 装上纯 Rust `sessfork-mcp` 后，日常 `sessfork-moli` 直接做到 **总内存小 `9.72×`–`10.78×`、耗时快 `1.94×`–`14.8×`、空载仅 `1.7 MB`、零 Node.js**；只有遇到 WebGL 或强风控反爬站点时再惰性唤醒 Chrome（未调用前常驻 `0 MB`），性能与 99.9% 兼容兼得。

```bash
# 通过 Homebrew 安装 ~2.67 MiB 预编译纯 Rust 原生 CDP MCP（macOS & Linux）
brew install wasabihu/tap/sessfork-mcp

# 或通过带 SHA-256 校验的安装脚本下载（免装 Cargo）
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/wasabihu/sessfork/v0.8.2/install.sh | bash -s -- --rust-mcp-only

# 或从源码安装（Rust >=1.88；装完后 --engine moli / dual 自动直连）
cargo install --git https://github.com/wasabihu/sessfork sessfork-mcp

# 一键复现三方 12 路重型 DOM 同场压测（约 18 秒）
python3 scripts/stress_test.py --heavy-compare
```

*（仅想配合 `moli` 单独使用 `sessfork-mcp`、不装 Python？见独立文档 [rust/sessfork-mcp/README.md](rust/sessfork-mcp/README.md)。）*

---

## 隔离 Profile Vault、指纹浏览器接管、`serve-api`、站点记忆与人工接管（`v0.8.2`）

除了单人日常无抢焦点分叉之外，`v0.8.2` 在 `v0.7.0` 之上新增了可插拔 `sessfork.provider.v1` 会话来源协议与 9 个正交按需 MCP 能力包（`--packs` / `--deny-packs` / `--dynamic-packs` + 静态目录客户端通用 `action="call"` 代理），并与同源站点记忆（`~/.sessfork/sites/{host}.json`）、三层底层加速、指纹浏览器三原语接管、全页语义检索（`browser_find`/`browser_extract_table`）、零回显级联填表、128 步内存飞行黑匣子（`browser_trace`）、`--guard-destructive` 护栏、原生下载捕获与多环境金库、`serve-api` 及自动带入脏表单的人工复核窗口整合为一站式后台工作台：

### 1. 命名 Profile Vault、指纹浏览器接管与启动前防漏熔断

```bash
# 创建一个绑定代理、时区与语言的隔离环境（默认启用启动前 TCP 防漏预检）
sessfork profile create us-qa \
  --domains example.com,app.example.com \
  --proxy socks5h://127.0.0.1:1080 \
  --timezone America/New_York --locale en-US

# 创建 Moltskin Chromium 159（MIT）或 fingerprint-chromium 隔离环境，或一键导入本机桌面指纹浏览器
sessfork profile create qa-ms --preset moltskin-chromium
sessfork profile create fp-work --preset fingerprint-chromium
sessfork profile import
sessfork --setup --vault qa-ms --packs core

# 创建阅后即焚环境（全程只驻留内存，绝不向磁盘写 state.json）
sessfork profile create scratch-jp --timezone Asia/Tokyo --locale ja-JP --ephemeral

# 把 Chrome 分身账号登录态分叉到指定 Vault（-p 依然保留给源 Chrome 目录）
sessfork github.com linear.app --vault work -p "Profile 4"
sessfork profile list
```

*（MIT Moltskin Chromium 159 接入与 M5 实测见 [`docs/moltskin.md`](docs/moltskin.md)；完整开源选型矩阵、macOS `arm64` 安装卸载与避坑、`passthrough` 持久化机制及多引擎同场实测对比，详见 [`docs/fingerprint-browsers.md`](docs/fingerprint-browsers.md)。）*

在 MCP 中可直接通过 `browser_tabs(action="new", profile="us-qa")` 切换不同代理/身份的沙箱上下文（MCP 参数硬禁直接传外网代理 URL，防提示词注入劫持凭证），也可启动时传 `sessfork-mcp --profile us-qa --block-private-networks`。

### 2. 纯 Rust 本地 CDP 生命周期 REST API（`serve-api` + 零依赖 Python 客户端）

供 Playwright / Puppeteer / Crawl4AI 脚本按需拉起独立进程级隔离浏览器（严格绑定 `127.0.0.1`、`0600` 256-bit Bearer Token、抗 DNS 重绑定、`409` 单主租约锁、零凭证导出接口）：

```bash
sessfork-mcp serve-api --max-sessions 16 --idle-timeout-secs 300
```

```python
from sessfork.api_client import open_profile_session

with open_profile_session("us-qa") as sess:
    browser = playwright.chromium.connect_over_cdp(sess.cdp_ws_url)
    # 退出 with 块自动调用 POST /v1/sessions/{id}/stop（可选 save_state=True）并零孤儿清理
```

### 3. 两阶段非阻塞人工接管（`browser_handoff`）

当无头标签页遇到 2FA、SSO 确认或人工验证时：
1. 调用 `browser_handoff(action="start", reason="请完成登录验证", carryDomState=true)`——开启独立 `0700` `--user-data-dir` 临时桌面窗口后 2 秒内即返回（自动带入未脱敏脏表单输入与同源预上传文件，永不阻塞 MCP 超时，且绝不碰用户主力 Chrome）。
2. 用户手动操作完成后，调用 `browser_handoff(action="complete", handoffId="ho_...", persist=true)`——仅将归属于 `{起始域, 结束域} ∪ allowDomains` 的 Cookie 与隔离世界 `localStorage` 回流至无头 Moli（外域串台 Cookie 自动丢弃，零明文回显），关闭临时窗口并删净临时目录。纯无头 CI 服务器可传 `--no-handoff` 显式禁用。

### 4. 128 步内存飞行黑匣子（`browser_trace`）、同源站点记忆与 `--guard-destructive`

```bash
# 保留 128 步纯内存飞行记录（1..=1024 可调）+ 开启高危动作二次确认护栏
sessfork-mcp --trace-steps 128 --guard-destructive --compact --diff
```

- **`browser_trace`**：默认 0 磁盘写入，只保留脱敏参数、结构化回执与同源 `~/.sessfork/sites/{host}.json` 站点提示；按需传 `action="save"` 或 `"start"`/`"stop"` 写入 `0600` `.jsonl` 文件（`--ephemeral` 全程零落盘且关闭/空闲自动清零）。
- **`--guard-destructive`**：拦截高危点击（含 `trusted=true`）、`submit=true` 表单提交、Enter 提交及隔离世界内 `browser_evaluate` 写操作（返回 `BLOCKED: GUARDED_DESTRUCTIVE`），保留脏表单状态并引导至 `browser_handoff` 人工确认（`browser_webmcp_call` 变更需显式传 `confirm=true`）。

### 5. L1 零浏览器直调 JSON 接口与配方复用（`sessfork api`）

通过 `browser_network(requestId=...)` 抓到脱敏后的鉴权头名称、匹配 Vault 键名、自动推导的 `--root`/`--pick` 与现成的 `CLI Replay Hint` 后，对高频只读后台/SaaS 查数可直接走 **L1 纯 HTTP 直调**（不拉起浏览器进程、原始凭据绝不进入 LLM 上下文，形成 `L1 -> L2 -> L3` 分层）：

```bash
# --shape 零原文结构探形，确认字段后再按域名注入 Cookie/Token 只输出精简 TSV
sessfork api get "https://api.example.com/v1/items" --shape
sessfork api get "https://api.example.com/v1/items" \
  --header-from-ls authorization=Bearer:auth.token \
  --root data.items --pick id,title,status --limit 10 --format tsv

# 沉淀为参数化配方（0600 权限存入 api-recipes.json；也支持 POST 查询体的 --json-body）并一句复现
sessfork api save items.list "https://api.example.com/v1/items?page={page}" --pick id,title --format tsv
sessfork api run items.list --param page=1
```

- **默认安全边界**：仅放行 `GET`/`HEAD` 只读请求（写操作须显式 `--allow-write`）、默认拦截私网/回环地址（SSRF 防护，`--allow-private` 仅限当次运行时生效、绝不写入配方；本机 TUN Fake-IP `198.18.0.0/15` 仅对公开多级域名窄放行，完整威胁边界见 [`docs/security-report.md`](docs/security-report.md)）、遇跨主机或登录跳转立即止损拦截（退出码 `2`）、遇 WAF/TLS 挑战自动标记降级回 L2/L3 `sessfork-mcp`（退出码 `3`）。

---

## 常用命令速查表

| 你想做什么 | 一行命令搞定 |
| :--- | :--- |
| 一键配置所有已安装的 AI 工具（MCP + Skill） | `sessfork --setup` |
| 免浏览器直调 JSON 接口 / 复用已保存只读配方 | `sessfork api get "<url>" --pick id,title --format tsv` / `sessfork api run <name>` |
| 分叉指定域名的 Cookies + LocalStorage | `sessfork github.com linear.app` |
| 创建/查看/分叉到命名隔离 Profile Vault | `sessfork profile create us-qa --timezone America/New_York` / `sessfork github.com --vault us-qa` |
| 启动纯 Rust 本地 CDP 生命周期 REST API | `sessfork-mcp serve-api --max-sessions 16` |
| 只分叉 LocalStorage JWT（零钥匙串弹窗） | `sessfork app.spa.io --no-cookies` |
| 只分叉 SQLite Cookies | `sessfork github.com --no-local-storage` |
| 从 Arc / Brave / Edge 等其他浏览器分叉 | `sessfork x.com --browser arc` |
| 指定 Chrome 分身账号目录 | `sessfork github.com --profile "Profile 1"` |
| 单独写入 OpenCode（`~/.config/opencode/opencode.json`）配置 | `sessfork --setup --target opencode` |
| 单独写入 WorkBuddy / Gemini CLI / Windsurf / Codex CLI 配置 | `sessfork --setup --target codex`（或 `workbuddy` / `gemini` / `windsurf`） |
| 同时为全部 8 款主流 Harness 写入配置 | `sessfork --setup --target all` |
| 打开本机可视化配置台（`127.0.0.1`、零依赖一键切引擎与管理域名） | `sessfork --ui` |
| 一键切换无头引擎（`chrome` 默认 / `moli` 自动托管 / `dual` 双通道惰性兜底） | `sessfork --engine dual`（或 `chrome` / `moli`） |
| 接入外部已启动的 CDP 浏览器（如手动 `moli serve`） | `sessfork --setup --cdp-endpoint http://127.0.0.1:9222` |
| 从外部 CDP 切回本地默认 `chrome-headless-shell` | `sessfork --setup --cdp-endpoint local` |
| 安全查看已缓存的域名与键数量（完全脱敏） | `sessfork --status` |
| 一键重新同步 `state.json` 里已有的全部域名 | `sessfork --refresh` |
| 可选：缓存派生密钥，以后免钥匙串弹窗（见 FAQ） | `sessfork github.com --cache-key` |
| 强制重新从钥匙串读取密钥 | `sessfork github.com --refresh-key` |
| 删除已缓存的派生密钥 | `sessfork --purge-keys` |
| 清理某个域名或全部已分叉登录态 | `sessfork --clear linear.app` / `sessfork --clear` |

---

## 常见问题（FAQ）

<details>
<summary><strong>sessfork 和 AI 专属桌面浏览器（如 ego-lite）有什么区别？</strong></summary>

`citrolabs/ego-lite` 这类 AI 专属浏览器（将 MIT 开源的 Node.js/TypeScript 驱动层与独立的闭源 Chromium 桌面应用打包在一起）在第二个浏览器里内置了可视化工作区（Spaces），并提供整份 Chrome Profile 迁移，方便你与 Agent 同屏协作。`sessfork` 走的是更轻量、100% 开源、最小权限的另一条路线：

- **保留你原本的日常浏览器（100% MIT 开源，零遥测）**：不用额外安装、升级或迁移到第二个桌面浏览器，继续按习惯使用 Chrome / Arc / Brave / Edge。Python CLI 与约 `2.67 MiB` 的纯 Rust `sessfork-mcp` 服务端均采用 MIT 开源协议、零云端依赖、零遥测，并已全量支持 **macOS、Linux 和 Windows**。
- **按域名白名单最小权限隔离（无整份 Profile 共享爆炸半径）**：不必把整份 Chrome 数据迁入共享 Cookie 池（`ego-lite` 自身 `clearing-state.md` 提到，默认 Profile 下的单个 TaskSpace 即可共享上千个域名、数千条 Cookie，且开放了原始 `page.cdp()` 通道）；`sessfork` **只分叉你显式列出的域名**（如 `sessfork github.com linear.app`）到 `0600` 权限单向快照或命名 Profile Vault，MCP 层不暴露原始凭据导出工具，并用 `53/53` 可复现对抗安全测试守住边界。
- **标准 CDP / Playwright 生态 + 三层执行路由**：输出标准 Playwright `storageState` JSON，底层经标准 CDP（`moli` 或 Chromium）无头运行，配合零 LLM 消耗的同源站点记忆（`~/.sessfork/sites/{host}.json`），高频只读接口查询更可直接走 **L1 `sessfork api`** 彻底跳过浏览器进程。
- **不膨胀工具数、不牺牲安全边界的工程体验**：洁净室纯 Rust 借鉴了 `ego-lite` MIT 驱动层中的多项工程思路，在不增加任何 MCP 工具的前提下（严格保持 **27 全量 / 9 `--toolset core`**），`sessfork-mcp` 已内置：
  - **原生 JS 弹窗毫秒级快速失败**：经 CDP 追踪 `alert` / `confirm` / `prompt` / `beforeunload`，阻断被挂起的渲染命令并毫秒级返回脱敏的 `PAGE_DIALOG_OPENED` 错误，直接复用 `browser_press_key`（`Escape` / `Enter`，受 `--guard-destructive` 护栏约束）解除弹窗。
  - **紧凑标签与弹窗状态提示**：准确上报真实页面拉起的新窗口（`target="_blank"` / `window.open`）避免误报 `NO_OP`，并在打开 `>= 5` 个标签页时提醒复用或关闭以省内存；常规 1–4 标签页无弹窗路径严格增加 `0` 字节。
  - **子树定向快照与同源 iframe 交互 Ref**：`browser_snapshot` 支持可选 `ref` 参数（兼容交互元素 `[ref=eN]` 及结构容器 / 同源 iframe `[ref=cN]` 句柄）按单节点子树裁剪快照——遇空白、未知、过期、已卸载或隔离节点一律 fail-closed 报错；并为已验同源 `<iframe>` 内控件分配稳定交互 Ref（无 iframe 页面零额外 CDP 调用），同时严格保留 `allowCrossOrigin` 对跨域与沙箱 iframe 的失败关闭隔离。

如果你需要零配置可视化人机同屏协作、高频有头接管强反爬页面，或针对深层跨域嵌套 iframe 的定制引擎渲染，可以选择 `ego-lite` 这类 AI 专属浏览器；如果你想要一套 100% 开源、零遥测、低内存占用的无头技术栈，在不打扰日常浏览器的前提下严格执行域名级最小权限隔离，则推荐选择 `sessfork`。

</details>

<details>
<summary><strong>如果目标网站使用一次性轮换的 Refresh Token（single-use refresh token rotation）会怎样？</strong></summary>

`sessfork` 生成的是某个时间点的登录态快照（`storageState`），最适合常规滑动会话 Cookie、偏只读的后台看板/调研页面以及短时 Agent 任务。

如果目标站点在每次刷新令牌时都会**强制吊销旧的 single-use refresh token**（常见于部分 OAuth SPA 或金融类应用），前台 Chrome 标签页与后台分叉的无头上下文只要有一方先触发刷新，就可能导致另一方会话失效。这类站点更适合交给 Agent 独占一个独立的 Chrome Profile 登录使用；而对绝大多数普通站点，用 `sessfork` 既免维护第二套浏览器配置，也不会打断你的主浏览器窗口。

</details>

<details>
<summary><strong>为什么提取 Cookie 时 macOS 会弹钥匙串授权窗口？</strong></summary>

Chromium 会在系统钥匙串的 `"Chrome Safe Storage"` 条目下保存主加密口令。读取时点击 **允许** 即可授权当前用户读取自己的加密密钥。如果目标站点仅靠 `localStorage` 存 JWT，只需加 `--no-cookies` 即可完全免弹窗。

`sessfork` 默认**不会**把派生出的解密密钥保存到任何地方，每次授权都由 macOS 把关。如果你更看重省事，可以加 `--cache-key`，把派生密钥保存到 `~/.sessfork/keys.json`（权限 `0600`）。代价是：本机以你的用户身份运行的任何程序都能读取这个文件，不经钥匙串确认就解密你的 Chrome Cookie。随时可以用 `sessfork --purge-keys` 删除。

</details>

<details>
<summary><strong>支持哪些系统？</strong></summary>

- **macOS（`arm64` / `x64`）**：完整支持并在真实 Chrome 配置上充分验证，提供 `sessfork-mcp` 预编译包。
- **Linux（`x64` / `arm64`）**：已支持（纯内存 `libcrypto` AES-128-CBC + Secret Service / `peanuts`，Ubuntu 全版本 CI 通过，提供 `x64` / `arm64` 预编译包）。
- **Windows（`x64`，零 Python、零 Node.js）**：已原生支持，采用独立 Rust `sessfork-mcp.exe`（`v0.8.2` 发布包约 `1.48 MiB` zip，纯标准库回环 WebSocket CDP + `--port 0` 内核分配端口零 TOCTOU + Win32 Job Object 零孤儿回收 + `CREATE_NO_WINDOW` 静默无黑框）搭配 Windows 原生 [`moli.exe`](https://github.com/lexmount/moli) 与可审计中英双语 [Chrome/Edge 伴生扩展](extension/README.md)。针对 Windows Chrome 127+ 应用绑定加密（`v20` ABE）与文件锁，不碰任何进程注入或提权黑科技，而是由用户在浏览器中主动点击「同步当前站点」，经 Chrome 官方 API 与 Native Messaging（`com.wasabihu.sessfork`）毫秒级落盘并热重载。锁定 `v0.8.2` 并做 SHA-256 校验后执行安装（写入 PATH、预注册固定扩展 ID、自动接入已装 AI 客户端，并把扩展目录自动复制到剪贴板）：
  ```powershell
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  $f = Join-Path $env:TEMP "sessfork-install-v0.8.2.ps1"
  Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/wasabihu/sessfork/v0.8.2/install.ps1" -OutFile $f
  if ((Get-FileHash $f -Algorithm SHA256).Hash -ne "196AF38D5493DF193F322F7BE27DC6E02821E497A85502F7CD5A1908F9B84E3A") { Remove-Item $f -Force; throw "SHA-256 mismatch" } else { powershell -NoProfile -ExecutionPolicy Bypass -File $f }
  ```
  - **OpenCode 手动配置示例**（Windows 路径 `%USERPROFILE%\.config\opencode\opencode.json`，macOS/Linux 路径 `~/.config/opencode/opencode.json`；新版 `install.ps1` 与 `sessfork-mcp setup --mcp-file <路径>` 已支持自动写入，实测兼容 `opencode 1.19.6`）：
    ```json
    {
      "$schema": "https://opencode.ai/config.json",
      "mcp": {
        "sessfork-moli": {
          "type": "local",
          "command": ["sessfork-mcp"],
          "enabled": true
        }
      }
    }
    ```
  - **Hermes Agent（`~/.hermes/config.yaml`）与 Codex CLI（`~/.codex/config.toml`）**：
    - **Codex CLI**：一行官方命令直连 `codex mcp add sessfork-moli -- ~/.local/bin/sessfork-mcp`
    - **Hermes Agent**：不手改用户带注释的 YAML，直接往 `~/.hermes/config.yaml` 追加以下配置后在会话里执行 `/reload-mcp`（或通过 `hermes import-agent claude-code` 从 Claude Code 一键导入）：
      ```yaml
      mcp_servers:
        sessfork-moli:
          command: "sessfork-mcp"
      ```

</details>

<details>
<summary><strong>刚在 Chrome 登录完 1 秒就执行 sessfork，为什么 LocalStorage 还没同步过来？</strong></summary>

Chromium 默认大约每 5 秒才将内存中的 `localStorage` 变更刷盘到 LevelDB。刚登完新账号时稍微等 5 秒再执行一次 `sessfork <域名>` 即可。

</details>

<details>
<summary><strong>不用了之后怎么彻底清除缓存的登录凭证？</strong></summary>

执行 `sessfork --clear <域名>` 可按域名精细移除，执行 `sessfork --clear`（或直接 `rm -rf ~/.sessfork`）即可彻底清空全部本地快照。

</details>

<details>
<summary><strong>每次新分叉域名或刷新 Cookie 后，都需要手动重启 AI 客户端吗？</strong></summary>

不需要——只需在初次安装配置后重载一次 MCP。以后每当运行 `sessfork <域名>` 或 `sessfork --refresh` 时，`sessfork` 会同步原子更新位于 Playwright MCP `--output-dir` 沙箱内的 `0600` 镜像 `~/.sessfork/playwright-output/.sessfork-state.json`，AI 助手会直接调用 `browser_set_storage_state` 将最新登录态毫秒级热加载进运行中的 `sessfork-browser`，无需再关开或重启。

</details>

<details>
<summary><strong>在 macOS 上调用 <code>sessfork-browser</code> 报错 <code>Target page, context or browser has been closed</code> / <code>Mach rendezvous failed</code> 怎么办？</strong></summary>

`@playwright/mcp` 默认调用系统 `/Applications/Google Chrome.app` 运行 `--headless`。在 macOS 上，当 `--isolated --storage-state=<state.json>` 包含较多 LocalStorage Origin 时，系统 Chrome 会在注入阶段触发 `Mach rendezvous failed` 崩溃，导致所有 MCP 调用报错 `Target page, context or browser has been closed`。

`sessfork` 在 macOS 上会自动扫描 Playwright 缓存中版本号最高的 `chrome-headless-shell` 可执行文件，并在 MCP 配置中自动写入 `--executable-path=<chrome-headless-shell>` 以绕开系统 Chrome 崩溃。如果本机尚未安装 `chrome-headless-shell`，或旧版配置尚未写入该参数，执行以下两行命令并重载一次 `sessfork-browser` 即可恢复：

```bash
npx -y playwright-core install chromium-headless-shell
sessfork --setup
```

可运行 `sessfork --status` 检查检测到的路径和 MCP 配置绑定状态。如需显式回退到系统 Chrome 或自定义浏览器可执行文件路径，可在运行 `sessfork --setup` 前设置 `SESSFORK_BROWSER_EXECUTABLE_PATH=system`（或 `none`，或具体可执行文件路径）。

</details>

---

## 登录后页面静默入库 XERJ（`skills/xerj-auth-ingest`）

想在不打断前台 Chrome 的前提下，把需要登录的 Notion、飞书、Confluence 或内部投研页面静默清洗并索引到本地全文检索引擎，同时严防 Cookie/Token 误入知识库？

- 参见 **[`skills/xerj-auth-ingest/SKILL.md`](skills/xerj-auth-ingest/SKILL.md)** 与零依赖清洗脚本 [`skills/xerj-auth-ingest/ingest_to_xerj.py`](skills/xerj-auth-ingest/ingest_to_xerj.py)：
  - 将抓取的 HTML / Markdown / JSONL 转为带 YAML Frontmatter（`source_url`、`captured_at`、`title`、`domain`）的纯净 UTF-8 Markdown，剥离 `<script>`/`<style>`/`<svg>` 与页面杂项并完整保留中文/CJK 内容。
  - **落盘前密钥自动脱敏**：内置正则将误带入的 `Authorization: Bearer ...`、`ApiKey ...`、`Cookie: ...`、`hf_...`、`ghp_...`、`sk-...` 与 JWT（`eyJ...`）统一替换为 `<REDACTED>`，杜绝凭据进入索引。
  - 默认 `--dry-run` 仅落盘预览不写索引，默认强制 XERJ 仅限本机回环地址（`127.0.0.1` / `::1` / `localhost`）并拦截 `..` 路径穿越；确认无误后加 `--index` 调用 `xerj autoindex`。

### 已验证的 XERJ 开源生态闭环

| 环节 | 项目 / 公开模型 | 在本地优先 AI 栈中的职责 |
| :--- | :--- | :--- |
| **1. 静默采集清洗** | **[`wasabihu/sessfork`](https://github.com/wasabihu/sessfork)**（`skills/xerj-auth-ingest/`、`examples/crawl4ai_auth_crawl.py`） | 零抢焦点分叉登录态（`sessfork-moli` / `sessfork-browser` / 可选本地 [`Crawl4AI`](https://github.com/unclecode/crawl4ai) 鉴权批量抓取）+ 自动脱敏 HTML/Markdown/JSONL 清洗入库。 |
| **2. 索引与双语语义检索** | **[`xerj-org/xerj`](https://github.com/xerj-org/xerj)** + HF **[`wasabihu/xerj-bilingual-fin-law-384`](https://huggingface.co/wasabihu/xerj-bilingual-fin-law-384)**（MIT）与 **[`wasabihu/VeriCorpus-Reranker-0.6B`](https://huggingface.co/wasabihu/VeriCorpus-Reranker-0.6B)**（Apache-2.0） | 单二进制 Rust 检索引擎（空载约 `9.9 MB` RSS），搭配中英金融/法律 384d 向量模型与 0.6B 重排模型。 |
| **3. 只读断网 MCP 防火墙** | **[`wasabihu/kbwall`](https://github.com/wasabihu/kbwall)** | 约 `1 MB` 纯 Rust 只读回环 MCP 防火墙，内置离线全 BMP 汉字繁简/拼音/法条增强，输出 `xerj://` 证据 URI。 |
| **4. 逐字引文核验与基准语料** | **[`wasabihu/claimcite`](https://github.com/wasabihu/claimcite)** + **[`wasabihu/vericorpus`](https://github.com/wasabihu/vericorpus)** | 对 DOI/PMID 及 `xerj://` 证据 URI 做逐字引文防篡改校验（`claimcite`），配合审计级中英金融/法条评测集（`vericorpus`）。 |

---

## 安全设计与合规边界

- **默认域名白名单最小化提取**：仅提取你显式指定的域名与 Origin，绝不顺带导出整个浏览器的无关网站凭证。
- **严格原子权限隔离**：`~/.sessfork/` 为 `0700`，`~/.sessfork/state.json` 在写入任意字节前即以 `0600` 原子创建并替换。
- **输出全面脱敏**：`sessfork --status`、`--json` 及 `SKILL.md` 严禁向终端或 AI 上下文打印原始 Cookie / Token 明文。
- **默认不保存密钥**：派生出的 Cookie 解密密钥只在单次命令运行期间存在于内存中；持久化保存（`--cache-key`）必须由你主动开启。
- **隔离的无头浏览器**：`sessfork-browser` 以 `@playwright/mcp --headless --isolated` 运行，每次会话都从分叉出的 `state.json` 启动，不沿用持久化的浏览器配置。页面快照和截图统一写到 `~/.sessfork/playwright-output/`（`--output-dir`），不会在你的项目目录里生成 `.playwright-mcp/` 文件夹。
- **合规使用声明**：`sessfork` 严格运行在当前登录用户的权限边界内，并依赖操作系统原生钥匙串鉴权（macOS Keychain / Linux Secret Service），不会绕过任何系统访问控制或沙箱机制。请仅用于个人设备及已获明确授权的账号与自动化测试场景，并遵守目标网站的服务条款。
- **安全问题报告**：见 [SECURITY.md](SECURITY.md)。

## 本地开发与测试

```bash
# 单元测试与多进程并发回归测试
PYTHONPATH=src python3 -m unittest discover -s tests -v

# 可复现的 53/53 对抗安全测试（D1..D18）与 5 维度本地压测
SESSFORK_RUST_MCP_PATH=rust/sessfork-mcp/target/release/sessfork-mcp python3 scripts/security_verify.py
python3 scripts/stress_test.py
```

实测基准数据与安全报告见 [docs/benchmarks.md](docs/benchmarks.md)、[docs/performance-layer1-to-3.md](docs/performance-layer1-to-3.md) 与 [docs/security-report.md](docs/security-report.md)（macOS ARM64：LevelDB 600 站点冷提取 `13.4×`、增量 `--refresh` 短路 `296.0×`、只读/轮询增量 AX 同步 `80.2×`、融合批处理 `7.2×`、`--packs core` `6.00×` / `--dynamic-packs` `5.08×` 首屏瘦身、16 进程并发写入丢更新率 `0%`、50-Origin 热重载 `20/20` 零崩溃、8 路独立 `serve-api` Moli 会话平均每路仅 `42.2 MiB` 且零孤儿，`D1..D18` `53/53` 对抗验证全绿）。

## 商业支持与异步工程定制

如果你的团队正在构建 AI 浏览器、本地 Agent 沙箱或高并发 MCP 运行时，希望彻底消掉 Node.js 内存膨胀、冷启动延迟、孤儿进程残留或跨上下文安全缺口，我承接 **100% 纯文字异步跨时区技术交付**（架构规格书、可复现基准测试与可直接合入的 PR，全程 GitHub/邮件沟通，无需开会）：

| 服务范围 | 交付物 | 常规周期 |
| :--- | :--- | :---: |
| **Rust MCP 极速瘦身冲刺** | 将重型 Node.js / Python MCP 封装替换为 `<3 MiB` 纯 Rust 单二进制（macOS/Linux/Windows CI + 改造前后 Token 与内存可复现对比报告） | **1 周** |
| **浏览器 / 沙箱 CDP 与鉴权集成** | 将原生 Rust MCP（`moli` 管道、`--cdp-url`、`serve-api`、Win32 Job Object）接入你的 Chromium / CEF / 指纹浏览器或 Agent 沙箱，配隔离 Profile 金库、零凭据回显工具面与对抗安全验证套件 | **1–2 周** |
| **[异步安全守卫与 AI / SaaS 安全审计](https://wasabihu.github.io/blog/audit/)** | 鉴权、多租户 IDOR/RLS、本地 Daemon / 沙箱与 MCP / Agent 边界审查（`¥1,299` / `$199` 48 小时首单快检可全额抵扣首月 · `$299` / `$599/月` 随时可退护航 · `$599` 单次深度审计含可合入补丁 · 免费开源安全义诊） | **48 小时** |

**异步联系**：[`wasabi.net@gmail.com`](mailto:wasabi.net@gmail.com) · [开源与商业服务总览](https://wasabihu.github.io/blog/work/) · [异步安全审计详情](https://wasabihu.github.io/blog/audit/)

## 目录收录与浏览器扩展

[![wasabihu/sessfork MCP server](https://glama.ai/mcp/servers/wasabihu/sessfork/badges/score.svg)](https://glama.ai/mcp/servers/wasabihu/sessfork)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/wasabihu/sessfork)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-wasabihu-sessfork-6e6bcca3/badge.svg)](https://www.tensorblock.co/mcp/servers/github-wasabihu-sessfork-6e6bcca3)
[![Microsoft Edge Add-ons](https://img.shields.io/badge/Edge%20Add--ons-一键安装扩展-0078D7?logo=microsoftedge&logoColor=white)](https://microsoftedge.microsoft.com/addons/detail/gfjpmefbcbenccjlmakaalgnmkpbageo)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)

更多文档：[OpenClaw 接入指南](docs/openclaw.md) · [AI 自动安装 (`llms-install.md`)](llms-install.md) · [技术博客](https://wasabihu.github.io/blog/)

## 开源协议

[MIT](LICENSE)
