# `sessfork-mcp` 最小增强设计方案（借鉴 GenericAgent 浏览器实战模式）

- 状态：Batch 1 + Batch 2 + Batch 3（P0-1 / P0-2 / P1）已按安全加固方案实现并实测通过；P2 待按需排期
- 更新时间：2026-11-30
- 实测基线：已安装 release 二进制 `~/.local/bin/sessfork-mcp`（`913.2 KiB`），`cargo test` `45/45 PASS`，`cargo clippy --all-targets -- -D warnings` `0 warnings`，Python `unittest` `47/47 PASS`，`scripts/security_verify.py` `17/17 PASS`（18 tools，含 D9 跨域 iframe / sandbox 二次防线 / `browser_batch` 零明文回显与跳转中止 / `trusted: true` 旋转按钮 `isTrusted` 实测）
- 源码基线：`rust/sessfork-mcp/src/{browser.rs, mcp.rs, ax.rs, cdp.rs}`
- 对照参考：`lsdefine/GenericAgent`（MIT，重点对照 `assets/tmwd_cdp_bridge/background.js`、`simphtml.py`、`memory/tmwebdriver_sop.md`）

---

## 一、核心原则：取其精髓，守住 `sessfork` 红线

`sessfork-mcp` 当前架构（848 KiB 零 Tokio Rust MCP + Moli/Chrome 双引擎 + 零布局 AXTree 蒸馏 + `--compact --diff --scopeModal` + `WARNING: NO_OP` 护栏）在**静默隔离、内存占用、安全边界与 Token 压缩（-85.4%）**上均明显优于 GenericAgent 的 Chrome 扩展注入方案。

**明确不引入的反模式：**
- **严禁照搬全局剥离 CSP**（GenericAgent 扩展通过 `declarativeNetRequest` 全局移除 `Content-Security-Policy` 响应头以放行 `eval`，安全风险过高）。
- **严禁向模型暴露任意裸 CDP 原语**：不给 LLM 直接下发 `Storage.getCookies` / `Network.getAllCookies` 或任意 `Page.*` 协议调用的能力，守住「凭证绝不回显」安全红线。
- **不破坏默认零布局路径**：所有涉及盒模型或真实鼠标坐标的能力均为按需触发（opt-in），零布局 Moli 模式保持零回归。

---

## 二、4 项高 ROI 最小升级切口（按优先级排序）

### P0-1：跨域 `iframe` 穿透（复用已有 `query_frame_tree` + `eval_in_isolated_world`）

**现状定位：**
- `browser.rs` 已经内置完整的 `query_frame_tree()`（`src/browser.rs:383-399`）与 `eval_in_isolated_world()`（`src/browser.rs:401-440`），并已在 `collect_frame_tree_node()`（`src/browser.rs:42-84`）中妥善处理了 sandboxed iframe 的 opaque `securityOrigin == "null"` 边界。
- 但这两套基建目前仅被 LocalStorage 同步与 `browser_webmcp_list` 内部使用；`tool_evaluate()`（`src/browser.rs:1458-1485`）直接调用默认主文档 `Runtime.evaluate`，无法进入跨域 `iframe` 执行只读读取或表单诊断。

**最小改动方案：**
1. **`mcp.rs`（`tools_manifest`）**：
   - 新增极轻只读工具 `browser_frames`（零参数）：调用现有 `query_frame_tree()`，返回精简的 `[frameId, origin, url, isTop]` 列表（过滤超长 URL 查询串，避免泄漏 token 类参数）。
   - 为 `browser_evaluate` 增加可选参数 `frameId: Option<String>`（及可选 `isolated: Option<bool>`，指定非 top `frameId` 时默认走隔离世界）。
2. **`browser.rs`（`tool_evaluate`）**：
   - 当 `frameId` 为空或等于 top frame：保持现有路径不变。
   - 当指定子 `frameId`：先校验 `frameId` 存在于 `query_frame_tree()`，调用 `Page.createIsolatedWorld({ frameId, worldName: "__sessfork_eval_isolated" })` 获取 `executionContextId`，再带 `contextId` + `awaitPromise: true` + `returnByValue: true` 执行 `Runtime.evaluate`。
3. **收益**：几乎零新增代码量（~40–60 行），打通跨域嵌入式文档、OAuth 嵌套面板、第三方组件 iframe 的只读提取与交互诊断。

---

### P0-2：白名单动作批处理 `browser_batch`（减少多步表单往返与瞬态失效）

**现状定位：**
- 填写一个 4 字段表单并提交，当前需连续发起 5 次 MCP 工具调用（`browser_type` × 4 + `browser_click` × 1），每次都会触发一次 LLM 回合与 Action Receipt/Diff 往返。
- GenericAgent 的 `handleBatch` 证明了单次批量下发在降低延迟、减少 Token 和缩短瞬态 DOM 失效窗上的巨大收益。

**最小改动方案：**
1. **`mcp.rs`**：新增 `browser_batch` 工具，**严格限定白名单动作集**（仅允许调用已有高级动作，不透传裸 CDP）：
   ```json
   {
     "steps": [
       { "action": "type", "ref": "e4", "text": "alice@example.com", "clear": true },
       { "action": "type", "ref": "e5", "text": "Quarterly report" },
       { "action": "click", "ref": "e8" },
       { "action": "wait_for", "text": "Saved", "time": 5 }
     ],
     "stopOnError": true,
     "compact": true,
     "diff": true,
     "scopeModal": true
   }
   ```
   - 允许动作：`click`、`type`、`press_key`、`wait_for`；硬上限 `MAX_BATCH_STEPS = 12`（防滥用或超时）。
   - 若某步触发页面导航（`page_reloaded`）且后续步骤仍引用旧 `ref`：立即中止（fail-fast）并返回当前步结果与最新快照，防止盲点错元素。
2. **`browser.rs`**：抽出 `execute_click_core` / `execute_type_core` / `execute_press_key_core` 内部辅助函数（不产生中间 snapshot）；`tool_batch` 顺序执行每步并记录紧凑回执（`[step 1: type(e4) ok, step 2: click(e8) ok]`），**仅在最后一步或首个失败/阻塞步生成一次 AXTree 快照或 Diff**。
3. **收益**：多字段表单填写与连点交互的 MCP 往返轮次和输入 Token 可在现有 `-85.4%` 基础上再压降 **50%–70%**。

---

### P1：可选 `trusted: true` 原生鼠标事件点击（突破 `isTrusted=false` 与悬浮触发组件）

**现状定位：**
- `tool_click()`（`src/browser.rs:1211-1231`）使用 `Runtime.callFunctionOn` 触发 `this.click()`，DOM 事件 `isTrusted` 为 `false`，且不派发 `mousemove`/`mousedown`/`mouseup`。
- 对强校验 `isTrusted` 的按钮、或依赖 `hover` 才展开的组件（MUI Tooltip、Ant Design Dropdown、部分 React/Vue 菜单），`this.click()` 容易触发 `WARNING: NO_OP`。

**最小改动方案：**
1. **`mcp.rs`**：为 `browser_click` 增加可选布尔参数 `trusted`（默认 `false`，完全保持向后兼容与零布局优势）。
2. **`browser.rs`**：当 `trusted == true` 时：
   - 先通过 `DOM.scrollIntoViewIfNeeded({ objectId })`（或现有 `scrollIntoView`）确保进入视口；
   - 调用 `DOM.getBoxModel({ objectId })` 取 `model.content` 八元组 `[x1, y1, x2, y2, x3, y3, x4, y4]`，按 **四点均值** 计算中心点 `cx = (x1+x2+x3+x4)/4, cy = (y1+y2+y3+y4)/4`（借鉴 `tmwebdriver_sop.md`，兼容 CSS `transform: rotate/skew`）；
   - 按三事件序列发送 CDP `Input.dispatchMouseEvent`：`mouseMoved` →（短暂 40ms 间隔）→ `mousePressed(left, clickCount=1)` → `mouseReleased(left, clickCount=1)`；
   - 若处于无布局 Moli 模式导致 `DOM.getBoxModel` 返回空/错误，明确返回可解释提示（建议启用 `--layout` 或退回默认 `trusted=false`），**不静默吞错**。

---

### P2：受保护 Autofill 探测、Shadow DOM 穿透与隐身度基准回归

1. **Autofill 感知（`ax.rs` / `browser.rs`）**：
   - 在表单交互或 `browser_snapshot` 补充探测逻辑（可做成轻量可选增强）：若输入控件存在 `:-webkit-autofill` 但可观测 `value` 为空，在快照标签旁加注 `[autofilled-protected]`，避免 Agent 误以为字段未填而重复输入或误判登录态。
2. **Selector 回退支持 Closed Shadow DOM（`browser.rs`）**：
   - 当前 `ref` 路径依赖 AXTree 的 `backendDOMNodeId`（Chromium AXTree 天然能覆盖大部分 open shadow 节点）；当用户改用 `selector` 兜底且位于 Shadow DOM 内时，可按 `DOM.getDocument({ depth: -1, pierce: true })` 分步定位并优先缓存 `backendNodeId`（而非易失效的 `nodeId`）。
3. **浏览器真实度基准清单（`docs/benchmarks.md` 补充项）**：
   - 吸收 GenericAgent README 的 6 项公开指纹/隐身测试作为 `sessfork --engine chrome` 的可选人工/CI 体检矩阵：`bot.sannysoft.com`、`bot.incolumitas.com`、`browserscan.net`、`deviceandbrowserinfo.com`、FingerprintJS demo（仅用于衡量自身无头/CDP 引擎指纹暴露度，**严禁用于绕过反爬或 CAPTCHA**）。

---

## 三、分批落地与验收测试规划（遵循 Rust Playbook 门禁）

| 批次 | 改动文件 | 核心测试（红灯先行 + 负向对照） | 预估改动量 |
|---|---|---|---|
| **Batch 1（P0-1）** | `mcp.rs`, `browser.rs` | 1. 同源/跨域 iframe `browser_frames` + `browser_evaluate(frameId)` 正常返回值；<br>2. 负向对照：不存在 `frameId` 与 sandboxed opaque origin frame 明确报错/隔离，不泄漏主文档状态 | ~120 行 + 单测 |
| **Batch 2（P0-2）** | `mcp.rs`, `browser.rs` | 1. 4 步 `browser_batch` 只生成 1 次最终 Diff；<br>2. 负向对照：超过 `MAX_BATCH_STEPS` 拒收；第 2 步 `disabled` 或触发页面跳转时立刻 `stopOnError` 中止并回传中间状态 | ~220 行 + 单测 |
| **Batch 3（P1）** | `mcp.rs`, `browser.rs` | 1. 带 `transform: rotate(15deg)` 与 `isTrusted` 校验的按钮：`trusted=false` 触发 `NO_OP`，`trusted=true` 成功触发；<br>2. 负向对照：无布局环境下 `DOM.getBoxModel` 失败时清晰报错而非 panic | ~130 行 + 单测 |

每批执行完成后，均须在 `rust/sessfork-mcp` 跑通：
```bash
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```
并维持零 Tokio、单二进制体量受控与 `0600` 凭证安全边界不变。
