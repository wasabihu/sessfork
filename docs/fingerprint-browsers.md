# 开源指纹浏览器真机适配指南（macOS Apple Silicon `arm64` & `sessfork`）

> **适用定位与合规边界**：本指南面向**白帽安全研发、出海应用多区 QA 联调、多环境/多账号隔离合规运维**（例如隔离测试环境 Cookie、本地化时区/语言回归测试、互不串号的研发与运维 Vault）。  
> **严禁灰产用途**：不提供绕过反爬风控或批量养号方案。遇到 Cloudflare Turnstile、reCAPTCHA、hCaptcha 等人机验证时，`sessfork` 只会触发 `knownCaptcha` 标记或通过 `browser_handoff` 交给人工安全处理，绝不尝试自动破解或绕过。

---

## 一、开源与半开源指纹浏览器选型矩阵（macOS `arm64` + 原生 CDP 视角）

`sessfork-mcp` 在运行时**不绑定任何特定商业客户端**，仅通过 `attach`、`spawn`、`http` 三类纯标准库原语接管本地回环（`127.0.0.1`）CDP 浏览器。在选型时，必须严格区分**内核二进制本身的开源许可**与**外层包装脚本的许可**（实测前已逐一核验上游 GitHub 仓库与发行资产）：

| 项目 | 内核与外壳开源边界 | macOS `arm64` 发行资产状态 | 原生 Chromium CDP | `sessfork` 接管方式与选型建议 |
| :--- | :--- | :--- | :---: | :--- |
| **`yushui2022/Moltskin-Browser`**<br>*（Layer 1 独立内核）* | **真开源（`MIT`）**<br>10 组正交 Chromium C++ 补丁 + V8 `Runtime.enable` 隐身补丁（40 项原生 `--moltskin-*` 能力）；零闭源核、零遥测 | **最新稳定版官方预编译**：`159.0.8154.113`（`187 MB` `tar.gz`，含 `SHA-256`、`Developer ID` 签名与 Apple 公证，`arm64` 原生） | **原生支持** | **首选主力（推荐）**：`sessfork profile create <name> --preset moltskin-chromium` 一键生成纯 `spawn` 配置并按版本号自动发现最新内核（详见 [`docs/moltskin.md`](./moltskin.md)） |
| **`adryfish/fingerprint-chromium`** | **真开源（`BSD-3-Clause`）**<br>基于 `Ungoogled Chromium`，补丁按版本滞后 1 轮在 Git Tag 公开；零商业授权锁、零遥测 | **有官方 DMG，但版本滞后**：最新 `150.0.7871.186`（2026-10-02）仅发 Linux/Windows；最近含 macOS 包为 **`148.0.7778.215`**（2026-06-21，`arm64` `ad-hoc` 签名） | **原生支持** | **开源备选**：`sessfork profile create <name> --preset fingerprint-chromium` 一键生成 `spawn` 配置并自动发现 |
| **`daijro/camoufox`** | **真开源（`MPL-2.0`）** | 原生支持（`v159.0-beta.44` 提供 `camoufox-159.0-beta.44-mac.arm64.zip`） | **不支持**（Firefox/Gecko + Juggler） | 协议栈不同（非 Chromium CDP），不纳入 `sessfork` 原生 CDP 引擎对照，适合 Playwright Firefox 场景 |
| **`CloakHQ/CloakBrowser`** | **外壳 MIT，内核二进制专有**（`BINARY-LICENSE.md`，最新大版本需付费订阅） | GitHub 最新 Pro Releases 未公开挂载 macOS 资产 | 支持（受商业二进制许可约束） | 非纯开源内核；若内部已有授权，可用 `attach`/`spawn` 接入，不作为开源基线推荐 |
| **`botswin/BotBrowser`** | **文档与 4 个示例补丁 MIT，完整内核闭源专有**（高频裁剪版等高级能力属企业分层） | Releases 提供 `mac_arm64.dmg`（Standard Build） | 支持 | 内核非完全开源；按需用自定义 `spawn` 接入，不作为开源基线 |
| **`donutbrowser/donutbrowser`** | **桌面管理端 `AGPL-3.0`，底层 Wayfern 引擎专有闭源**（本地自动化与 MCP 需付费方案） | Releases 提供 `Donut_0.37.2_aarch64.dmg` | 经本地 REST API/付费方案暴露 | 引擎闭源且含 `AGPL-3.0` + 商业自动化门槛，不作为零门槛开源方案 |
| **`DFarm6/Prism-Browser-Community`** | **早期社区壳 MIT**（自 `v0.3.17` 起不再同步新源码，本地自动化 API 属 Pro 付费功能） | Releases 提供 `macos-arm64.dmg`（内置 Chromium 144） | 本地 API 需 Pro | 源码已停更且自动化 API 商业化，不作为开源 CLI 自动化基线 |
| **`moli`（`lexmount/moli`）** | 纯 Rust / CDP 轻量无头引擎 | 原生支持 macOS `arm64`（本机实测 `moli 1.1.31`） | **原生管道 CDP** | **日常 AI 阅读/表单/低内存首选**（`56.5 MB` RSS、`72.2 ms` 冷启，无 WebGL/完整渲染管线） |
| **`chrome-headless-shell`** | Chromium 官方无头测试壳（`Chrome for Testing`） | 原生支持 `mac-arm64`（Playwright 缓存 `159.0.8154.6`） | **原生支持** | 标准站点回归、无设备指纹需求首选（`261.2 MB` RSS、`134.0 ms` 冷启，但带 `HeadlessChrome` 与 `webdriver=true`） |

---

## 二、macOS Apple Silicon (`arm64`) 下载、安装与卸载

### A. 首选：`yushui2022/Moltskin-Browser` 独立 Chromium `159.0.8154.113` 内核（MIT · 已签名公证）

如果只需要纯开源、带最新安全补丁与 Apple Developer ID 签名的 Chromium 159 内核（无需安装完整桌面管理端），推荐直接下载上游官方 `chromium-kernels` 发行包并落盘至标准用户目录，由 `sessfork` 通过纯 `spawn` 原语自动发现：

- **官方发行资产**：`https://github.com/yushui2022/Moltskin-Browser/releases/download/chromium-kernels/moltskin-kernel-159.0.8154.113-macos-arm64-v120.tar.gz`
- **官方核验 SHA-256（解压前必须强校验）**：`c32a324c186e2a45b2d44003f85758a59a424e1dad3a0f2258c2a342a2fde420`
- **二进制特征**：内部包为 `Moltskin Browser.app/Contents/MacOS/Chromium`（`Mach-O 64-bit executable arm64`，`Developer ID Application` 签名 + Hardened Runtime + Apple 公证，无需 `xattr` 去隔离，汇报 `40` 项原生 `--moltskin-*` 能力）。

```bash
# 1. 下载官方 159.0.8154.113 macOS arm64 内核归档并做 Fail-Closed SHA-256 校验
URL="https://github.com/yushui2022/Moltskin-Browser/releases/download/chromium-kernels/moltskin-kernel-159.0.8154.113-macos-arm64-v120.tar.gz"
EXPECTED="c32a324c186e2a45b2d44003f85758a59a424e1dad3a0f2258c2a342a2fde420"
curl -fSL -o /tmp/moltskin-kernel-159.tar.gz "$URL"
echo "${EXPECTED}  /tmp/moltskin-kernel-159.tar.gz" | shasum -a 256 -c -

# 2. 解压至 sessfork 自动发现目录（支持多版本按数字版本号自动选中最新）
DEST="$HOME/Library/Application Support/Moltskin/kernels/159.0.8154.113"
mkdir -p "$DEST"
tar -xzf /tmp/moltskin-kernel-159.tar.gz -C "$DEST"
rm -f /tmp/moltskin-kernel-159.tar.gz

# 3. 核验版本与原生能力列表（应返回 Chromium 159.0.8154.113 + 40 项能力）
"$DEST/Moltskin Browser.app/Contents/MacOS/Chromium" --version --moltskin-capabilities

# 4. 一键创建隔离金库并接入 --packs core（4,426 B / ~1,107 tk）
sessfork profile create qa-ms \
  --preset moltskin-chromium \
  --seed 11223344 \
  --timezone America/New_York \
  --locale en-US \
  --accept-language "en-US,en;q=0.9" \
  --no-require-proxy
sessfork --setup --vault qa-ms --packs core

# 卸载方式：sessfork profile delete qa-ms && rm -rf "$HOME/Library/Application Support/Moltskin/kernels/159.0.8154.113"
```

*（完整的 Moltskin 双向协同指南——含 Chrome 域名白名单分叉导出 `storageState` 喂给 Moltskin、UA-CH 可选开关与商标/安全边界——详见 [`docs/moltskin.md`](./moltskin.md)。）*

---

### B. 备选：`adryfish/fingerprint-chromium`（`148.0.7778.215`，`BSD-3-Clause`）

#### 1. 官方下载与架构/签名核验

不要盲目下载 `adryfish/fingerprint-chromium` 的 `latest` tag（`150.0.7871.186` 缺少 macOS 资产），请从官方 Release 页面下载目前最新的 macOS 版 `148.0.7778.215`：

- **官方发行资产**：`https://github.com/adryfish/fingerprint-chromium/releases/download/148.0.7778.215/ungoogled-chromium_148.0.7778.215-1.1_macos.dmg`
- **本机实测 SHA-256**：`b72f091e2e1a7583eed389c4b8e3534ed355e568af8c8bbf8fc30a25e23ca679`
- **二进制特征**：内部包名为 `Chromium.app`，可执行文件 `Contents/MacOS/Chromium` 为 `Mach-O 64-bit executable arm64`，签名状态为 `Signature=adhoc`（`TeamIdentifier=not set`）。

### 2. 安装到独立目录（绝不覆盖日常 Chrome）

建议安装到用户目录 `~/Applications/Fingerprint Chromium.app`（即 `/Users/<you>/Applications/Fingerprint Chromium.app`），与 `/Applications/Google Chrome.app` 完全物理隔离：

```bash
# 1. 下载官方 DMG
curl -fSL -o /tmp/fp-chromium-148.dmg \
  "https://github.com/adryfish/fingerprint-chromium/releases/download/148.0.7778.215/ungoogled-chromium_148.0.7778.215-1.1_macos.dmg"

# 2. 挂载并拷贝到独立目录 ~/Applications/Fingerprint Chromium.app
MNT=$(mktemp -d /tmp/fp_dmg_XXXXXX)
hdiutil attach -nobrowse -readonly -mountpoint "$MNT" /tmp/fp-chromium-148.dmg
mkdir -p ~/Applications
ditto "$MNT/Chromium.app" ~/Applications/"Fingerprint Chromium.app"
hdiutil detach "$MNT"
rmdir "$MNT"
rm -f /tmp/fp-chromium-148.dmg

# 3. 清除 macOS 下载隔离属性（因 ad-hoc 签名未公证，若通过浏览器下载会带 quarantine）
xattr -dr com.apple.quarantine ~/Applications/"Fingerprint Chromium.app"

# 4. 验证原生 arm64 版本
~/Applications/"Fingerprint Chromium.app/Contents/MacOS/Chromium" --version
# 预期输出: Chromium 148.0.7778.215
```

### 3. 彻底卸载方法

指纹浏览器及其沙箱配置均保存在独立路径，卸载时不会影响任何日常 Chrome 数据或常规 `sessfork` 配置：

```bash
# 1. 清理在 sessfork 中创建的指纹 Profile 金库（替换 <vault_name>）
sessfork profile delete <vault_name>

# 2. 删除独立应用包
rm -rf ~/Applications/"Fingerprint Chromium.app"

# 3. 若此前用 --setup --vault 绑定过 MCP，可运行以下命令切回默认无头配置
sessfork --setup
```

---

## 三、`sessfork` 全链路接入与 `passthrough` 运维

### 1. 创建隔离环境、轮换指纹种子与接入 MCP

```bash
# 1. 创建基于 fingerprint-chromium 的隔离金库（自动发现 ~/Applications/Fingerprint Chromium.app）
sessfork profile create qa-us \
  --preset fingerprint-chromium \
  --seed 11223344 \
  --timezone America/New_York \
  --locale en-US \
  --accept-language "en-US,en;q=0.9" \
  --no-require-proxy

# 2. 绑定到 MCP 配置（--toolset core 仅暴露 9 个核心工具，Schema 体积压降 83.1%）
sessfork --setup --vault qa-us
# 或显式测试精简工具集启动：
# sessfork-mcp --profile=qa-us --toolset=core --compact --diff

# 3. 仅在需要换身份时轮换 32-bit 指纹种子（默认同步清空 user-data/ 防跨身份关联）
sessfork profile rotate-seed qa-us --seed 55667788
```

### 2. `passthrough` 模式行为边界说明

`--preset moltskin-chromium` 与 `--preset fingerprint-chromium` 均默认写入 `"emulation": "passthrough"`：
- 启动时 `sessfork-mcp` 自动以非隐身主上下文（`ctx_id == ""`）接管，跳过 `Emulation.set*Override` 覆盖，让浏览器内核自身的指纹开关（`moltskin-chromium` 为 `--moltskin-hide-webdriver`、`--moltskin-port-scan-protection`、`--moltskin-hardware-seed`、`--moltskin-canvas-noise`、`--moltskin-client-rects-noise`、`--moltskin-audio-noise`、`--moltskin-locale`、`--lang`、`--accept-lang` 以及由 Rust `launcher.rs` 自动注入的 `TZ` 环境变量；`fingerprint-chromium` 为 `--fingerprint`、`--timezone`、`--lang`、`--accept-lang`）原生生效；
- 退出时（无论 `browser_close`、空闲回收还是 `SIGTERM`），`sessfork-mcp` 会先向受控 `spawn` 进程发送 CDP `Browser.close` 等待 SQLite `Default/Cookies` 落盘再回收进程组。**带 `Max-Age`/`Expires` 的持久化 Cookie 会自动跨重启保留**；不带过期时间的会话级 Cookie 会随 Chromium 退出自然失效。

---

## 四、macOS 真机实测踩坑与已落盘修复（`v0.7.0+`）

在 Apple Silicon 真机调试 `adryfish/fingerprint-chromium 148.0.7778.215` 期间，共发现并直接修复了 5 个真实兼容问题：

1. **隔离 Agent Shell 漏检用户主目录应用（`src/sessfork/vendors.py`）**：
   - **现象**：部分 AI 宿主（如沙箱 Profile）重写 `$HOME` 后，`Path.home()` 不再指向真实用户目录 `/Users/<you>`，导致自动发现报 `Could not auto-detect fingerprint-chromium binary`。
   - **修复**：改为优先通过 `real_user_home()` 探测真实主目录（仅当未设 `SESSFORK_HOME` 时合并 `Path.home()`），并补齐 `~/Applications/Ungoogled Chromium.app`。
2. **macOS 钥匙串模态弹窗阻塞启动超时（`src/sessfork/vendors.py`）**：
   - **现象**：ad-hoc 签名的 Chromium 在隔离环境或无登录钥匙串下启动时，会弹出系统模态框 *“找不到用于储存‘Chromium’的钥匙串”*，阻塞 `DevToolsActivePort` 写入直到 15 秒超时。
   - **修复**：`build_fingerprint_chromium_launcher()` 默认追加 `--use-mock-keychain` 与 `--password-store=basic`，`DevToolsActivePort` 就绪时间降至 ~240 ms 且全程零弹窗。
3. **Chromium 自有锁软链导致 `rotate-seed` / `delete` 失败（`src/sessfork/profiles.py`、`vendors.py`）**：
   - **现象**：Chromium 运行或异常中断后会在 `user-data/` 顶层写入 `RunningChromeVersion`、`SingletonLock`、`SingletonCookie`、`SingletonSocket` 四个软链，`assert_no_symlinks_recursive()` 原先一刀切拒绝所有软链。
   - **修复**：仅对 `user-data/` 顶层这 4 个固定文件名放行并先 `unlink` 再清理，其余任意文件名或子目录内的软链（含越界软链）依然 fail-closed 拦截。
4. **`SIGTERM` 退出未触发 `Drop` 导致子进程与 Helper 孤儿残留（`rust/sessfork-mcp/src/main.rs`、`launcher.rs`）**：
   - **现象**：MCP 客户端发 `SIGTERM` 关闭时，主循环阻塞在 `rx.recv()`，未能执行 `BrowserManager::drop`，且 Chromium Helper 进程偶尔脱离主进程生存。
   - **修复**：在 `main.rs` 接入与 `api_server.rs` 一致的 `SIGINT`/`SIGTERM` 原子标志退出循环；`terminate_process_group()` 在主进程退出后继续按 `pgid` 轮询探测并强制回收残留 Helper。
5. **仅发 `SIGTERM` 不提交 Chromium `Default/Cookies`（`rust/sessfork-mcp/src/browser.rs`、`launcher.rs`、`api_server.rs`）**：
   - **现象**：Chromium NetworkService 将 SQLite Cookie 写入缓冲在内存中，直接 `SIGTERM` 退出后 `Default/Cookies` 为 0 行，`passthrough` 持久化 Cookie 丢失。
   - **修复**：托管 `spawn` 会话退出前先发 1.5s 超时上限的 CDP `Browser.close`，等待浏览器自行落盘并正常退出后再回收进程组。

---

## 五、多引擎同场实测数据对比（macOS Apple Silicon `arm64`）

测试环境：macOS Apple Silicon (`arm64` · Apple M5)、Python `3.14.7`、本地 `127.0.0.1` 探针页（3 轮中位数）；其中 `moltskin-chromium 159.0.8154.113` 使用 `sessfork-mcp 0.8.2` `--packs core`（`9` 工具 / `4,426` B / `~1,107` tk），其余列为 `v0.7.0` `--toolset=core` 同口径实测基线：

| 对比维度 | `sessfork-mcp` + `moli 1.1.31` | `sessfork-mcp` + `chrome-headless-shell 159` | `@playwright/mcp` + `chrome-headless-shell 159` | `sessfork-mcp` + `fingerprint-chromium 148` | `sessfork-mcp` + `moltskin-chromium 159` *(M5 实测)* |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **MCP `tools/list` 负载** | `9` 工具 / `4,383` B (`~1,096` tk) | `9` 工具 / `4,383` B (`~1,096` tk) | `42` 工具 / `28,966` B (`~7,242` tk) | `9` 工具 / `4,383` B (`~1,096` tk) | **`9` 工具 / `4,426` B (`~1,107` tk)** *(`--packs core`)* |
| **冷启 + 首跳导航（中位数）** | **`72.2 ms`** | `134.0 ms` | `1,280.8 ms` | `370.8 ms`（比 Playwright 快 `3.45×`） | **`537.1 ms`**（3 轮 `1003.7` / `537.1` / `362.5 ms`，比 Playwright 快 `2.38×`） |
| **热页面二次导航（中位数）** | `6.7 ms` | **`6.2 ms`** | `13.1 ms` | `21.1 ms` | **`11.7 ms`**（3 轮 `11.7` / `11.5` / `23.5 ms`） |
| **进程树稳态内存（RSS 中位数）** | **`56.5 MB`**（2 进程） | `261.2 MB`（5 进程） | `532.9 MB`（6 进程） | `820.0 MB`（8 进程） | `1,243.5 MB`（`10` 进程；`ps` 进程树 RSS 之和） |
| **`navigator.webdriver`** | `false` | `true`（暴露自动化特征） | `true` | **`false`** | **`false`**（含 V8 `Runtime.enable` 隐身补丁） |
| **UA 伪装 / Headless 暴露** | 静态 Chrome UA | 含 `HeadlessChrome/159` | 含 `HeadlessChrome/159` | 完整 `Chrome/148.0.0.0`（无 Headless） | **完整 `Chrome/159.0.0.0`（无 Headless，内核最新）** |
| **WebGL / Canvas / 硬件指纹** | 无独立 WebGL 渲染器（`""`） | WebGL 渲染器为 `null` | WebGL 渲染器为 `null` | 按种子隔离（易出现 Windows GPU + `MacIntel` 错配） | **原生自洽 + 按种子确定性隔离**：`MacIntel` + `Apple M5 Metal`；Canvas 随 `rotate-seed` 变化（`11223344`→`4580e060`，`55667788`→`66322170`）；`TZ=America/New_York`、`en-US` 均原生效 |
| **退出后孤儿进程残留** | `0` | `0` | `0` | **`0`** | **`0`**（`browser_close` + `EOF` 与 `SIGTERM` 均 `0` 残留） |

> **选型与工程实话**：
> - `moltskin-chromium 159` 与 `fingerprint-chromium 148` 均为完整 Chromium 图形与安全沙箱进程树（实测 `ps` RSS 累加分别约 `1.24 GB` / `820 MB`），**仅建议在需要最新 Chromium 159、真实 Metal/WebGL/Canvas 一致性或强隔离多身份 QA 时选用**；日常后台读网页、表格提取与常规表单自动化仍优先 `moli`（`56.5 MB`）或 `chrome-headless-shell`（`261.2 MB`）。
> - 在 `moltskin-chromium 159` 默认参数下，`navigator.userAgentData.brands` 报告标准 Chromium（`Chromium 159`）；如测试场景需要 Google Chrome UA-CH 品牌声明或将 `navigator.deviceMemory` 夹紧至 `8`，可在 `profile.json` 的 `launcher.args` 中追加 `--moltskin-brand=chrome`、`--moltskin-brand-version=159.0.0.0`、`--moltskin-brand-full-version=159.0.8154.113` 与 `--moltskin-device-memory=8`。
> - 在 `adryfish/fingerprint-chromium 148` 上，仅传 `--fingerprint=<seed>` 时 WebGL 可能随机到 Windows ANGLE/D3D11 字符串而 `navigator.platform` 仍为 `MacIntel`；若做跨平台一致性 QA，建议显式附加 `--fingerprint-platform=windows` 或 `macos` 参数保持上下游自洽。

---

## 六、常见故障排查

| 现象 | 原因 | 解决方法 |
| :--- | :--- | :--- |
| **弹出“已损坏，无法打开”或 Gatekeeper 拦截** | DMG 通过浏览器下载带 `com.apple.quarantine` 且内核为 ad-hoc 签名 | 执行 `xattr -dr com.apple.quarantine ~/Applications/"Fingerprint Chromium.app"` |
| **未传入 `--executable` 提示找不到二进制** | 未装到标准路径或 `SESSFORK_HOME` 沙箱隔离了默认路径 | 移入 `~/Applications/Fingerprint Chromium.app` 或设置 `SESSFORK_FINGERPRINT_CHROMIUM_PATH` / `--executable` |
| **启动时报 `exit status: 21`** | 上次异常强制杀进程留下 `SingletonLock` 占用 `user-data/` | 清理残留进程后执行 `sessfork profile rotate-seed <name>`（会自动清除锁软链） |
| **需要把已登录的第三方桌面指纹浏览器迁入 `sessfork`** | 已有 BitBrowser / AdsPower / ShardBrowser 本地配置 | 运行 `sessfork profile import` 自动发现回环端口并生成 `http` 原语 Vault（零导出密钥） |
