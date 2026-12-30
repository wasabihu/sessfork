# sessfork 后台静默浏览器接入 SOP — 零抢焦点、不删全局 CSP、省 85.4% Token

> **定位**：`lsdefine/GenericAgent` 的互补后台浏览器技能（MIT 开源，不改动 GA 任何源码，通过 GA 的 `code_run` 直接调用，或配合 `GenericAgent-Harness` 挂载为 MCP 服务）。
> **项目仓库**：https://github.com/wasabihu/sessfork（`v0.6.1`）

---

## 1. 什么时候用 `sessfork`，什么时候用 GA 自带 `TMWebdriver`？

两者是**场景互补**，不是替代：

| 场景 | 推荐引擎 | 原因 |
| :--- | :--- | :--- |
| 前台需要人工介入登录、复杂桌面交互、单次可视化操作 | **GA 自带 `TMWebdriver`** | 直连真实前台浏览器窗口，人工随时可接管 |
| **后台定时巡检网页 / 你正在写代码不想被抢前台窗口焦点** | **`sessfork`（本 SOP）** | 仅按域名无锁分叉登录态进后台无头上下文，前台零打扰 |
| **安全敏感环境（不想在主力 Chrome 安装全局剥离 CSP 的扩展）** | **`sessfork`（本 SOP）** | 不修改目标站点 CSP 响应头；MCP 工具面零原始 Cookie 导出接口 |
| **多步 SaaS 表单 / 省 Token / 高并发后台采集（10–160 路）** | **`sessfork`（本 SOP）** | ~1.18 MiB 纯 Rust `sessfork-mcp` 零布局 `--compact --diff`（Token `-85.4%`）+ `browser_batch` 批处理 + Moli 仅 `66.6 MB` 峰值内存 |

---

## 2. 一键安装（macOS / Linux / Windows）

```bash
# macOS / Linux：安装 sessfork + ~1.9 MiB 预编译纯 Rust sessfork-mcp（SHA-256 校验，无需 Rust 工具链）
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/wasabihu/sessfork/v0.6.1/install.sh | bash -s -- --with-rust-mcp

# 仅需纯 Rust 无头浏览器 MCP（无登录态需求 / 免装 Python）
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/wasabihu/sessfork/v0.6.1/install.sh | bash -s -- --rust-mcp-only

# Windows PowerShell（锁定 v0.8.2 并做 SHA-256 校验后再执行，注册 MV3 伴侣扩展解决 Chrome v20 ABE）
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$f = Join-Path $env:TEMP "sessfork-install-v0.8.2.ps1"
Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/wasabihu/sessfork/v0.8.2/install.ps1" -OutFile $f
if ((Get-FileHash $f -Algorithm SHA256).Hash -ne "196AF38D5493DF193F322F7BE27DC6E02821E497A85502F7CD5A1908F9B84E3A") { Remove-Item $f -Force; throw "SHA-256 mismatch" } else { powershell -NoProfile -ExecutionPolicy Bypass -File $f }
```

---

## 3. 标准作业流程（通过 GA `code_run` 3 步闭环）

### Step 1：按域名最小权限分叉登录态（绝不传 `--all-domains`）

```bash
# 仅提取本次任务需要的 1~2 个域名（Cookie + LocalStorage JWT 写入 0600 隔离文件）
sessfork github.com linear.app

# 如目标站是纯 LocalStorage JWT（无需 Cookie），加 --no-cookies 全程零钥匙串弹窗
sessfork app.example.com --no-cookies

# 查看已同步域名计数（安全只读，不回显凭证原值）
sessfork --status
```

### Step 2：用附带的零依赖脚本 `sessfork_mcp_client.py` 驱动 `sessfork-mcp`

将同目录下的 `sessfork_mcp_client.py` 放进 GA 的 `memory/` 或工作目录，在 `code_run` 中即可用一行命令跑完**登录态加载 → 导航 → 紧凑快照 / 批量交互 / 跨域 iframe 只读读取 / Markdown 提取 → 自动关闭释放**：

```bash
# 1) 静默访问已登录页面并提取结构化 Markdown（默认开启 --compact --diff，极省 Token）
python3 sessfork_mcp_client.py --url https://github.com/notifications --mode markdown

# 2) 静默获取零布局蒸馏后的交互树（自动弹窗隔离 + 稳定 [ref=eN] + NO_OP 防呆）
python3 sessfork_mcp_client.py --url https://github.com/notifications --mode snapshot

# 3) 列出页面全部 iframe（URL 已脱敏，不泄漏 query token）
python3 sessfork_mcp_client.py --url https://example.com/app --mode frames

# 4) 单会话多步执行（支持 browser_batch 白名单批处理 + trusted=true 真实鼠标点击）
python3 sessfork_mcp_client.py --plan-json '[
  {"tool": "browser_navigate", "args": {"url": "https://example.com/form"}},
  {"tool": "browser_batch", "args": {
    "steps": [
      {"action": "type", "ref": "e2", "text": "hello", "clear": true},
      {"action": "click", "ref": "e5"},
      {"action": "wait_for", "text": "Saved", "time": 5}
    ],
    "stopOnError": true
  }}
]'

# 5) 若遇到复杂 WebGL / 反爬站点，加 --cdp-url 直连本机任意 Chromium / chrome-headless-shell（同样省 85.4% Token）
python3 sessfork_mcp_client.py --cdp-url http://127.0.0.1:9222 --url https://example.com --mode snapshot
```

### Step 3：如果已安装 `GenericAgent-Harness`（MCP 插件模式）

直接在 MCP 配置中添加（开启 `--compact --diff` 零布局蒸馏）：

```json
{
  "mcpServers": {
    "sessfork-moli": {
      "command": "sessfork-mcp",
      "args": [
        "--compact",
        "--diff",
        "--storage-state",
        "/Users/<you>/.sessfork/state.json"
      ]
    }
  }
}
```

可用核心能力（`v0.6.1` 共 27 个工具，全部自带标准 MCP `annotations`，已通过 `34/34` 对抗安全测试 `scripts/security_verify.py`）：
- **零布局蒸馏 & 差分**：`browser_navigate`、`browser_snapshot`、`browser_click`（支持 `trusted: true` 四点均值真鼠标点击）、`browser_type`（支持 `submit: true` 保留 SPA `preventDefault`）、`browser_press_key`、`browser_wait_for`、`browser_extract_markdown`；
- **多步白名单批处理**：`browser_batch`（单轮最多 12 步，零密码明文回显，页面跳转立即 `STOPPED_NAVIGATED` 中止防误点）；
- **安全跨域 `iframe`**：`browser_frames` + `browser_evaluate(frameId, expectedOrigin)`（同源默认隔离世界、跨域需显式双绑定校验、自动阻断 `data:` 与 sandboxed opaque origin）；
- **默认关闭的白名单文件上传**：`browser_file_upload`（仅当显式传入 `--upload-root <DIR>` 时开启，支持 `--max-upload-mb` 限流并硬拦截 symlink 逃逸与 `.sessfork` / `--output-dir`）；
- **命名 Profile Vault & 两阶段人工接管**：`browser_tabs(action="new", profile="<name>")`（支持 per-context 代理、时区/语言对齐、启动前防漏与 `ephemeral` 阅后即焚）+ `browser_handoff`（`start` -> 用户在独立 `0700` 临时窗口完成登录/2FA/验证 -> `complete` 域白名单回流，纯无头环境可通过 `--no-handoff` 禁用）；
- **免重启热重载**：`browser_set_storage_state`（直接从磁盘加载，永不回显凭证原值）。

---

## 4. 安全与使用红线（执行本 SOP 必须遵守）

1. **严禁读取凭证原文**：禁止 `cat` / `open` 读取 `~/.sessfork/state.json` 或 `~/.sessfork/keys.json`，也不要把任何 Cookie / Token 原值打印到 GA 对话上下文或记忆文件。
2. **严格按域名最小权限分叉**：始终传入具体域名（如 `sessfork github.com`），禁止随手传 `--all-domains`；券商、银行、实名认证、2FA 设置页严禁同步。
3. **禁止绕过验证码或访问控制**：若目标站点弹出人机验证 / CAPTCHA，立即停止并交由用户在前台浏览器手动完成。
4. **不在主力浏览器剥离 CSP**：本 SOP 全程依赖 CDP 原生无障碍树与隔离世界，无需也不会移除任何网页的 `Content-Security-Policy`。
