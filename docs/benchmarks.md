# Stress Tests & Benchmarks

![Single-Host AI Browser Ceiling: 56 Chrome vs 160 Moli Parallel Agents with Rust sessfork-mcp](assets/benchmark-v022-en.png)

`sessfork` ships four zero-dependency, 100% local benchmark harnesses — [`scripts/stress_test.py`](../scripts/stress_test.py), [`scripts/bench_extended.py`](../scripts/bench_extended.py), [`scripts/bench_scale.py`](../scripts/bench_scale.py), and [`scripts/bench_tokens.py`](../scripts/bench_tokens.py). All run against synthetic Chromium `Cookies` (SQLite WAL + AES-128-CBC v24) and `Local Storage/leveldb` (SSTable + WAL MVCC) fixtures plus a local `127.0.0.1` HTTP auth echo server — **zero external network calls, zero real user browser data, and zero OS Keychain prompts**.

## Reproducing Locally

```bash
# 4-way 8-step authenticated SPA token & ergonomic benchmark (Chrome Node vs Chrome/Moli Rust --compact --diff)
python3 scripts/bench_tokens.py

# High-scale density ladder (12->24->48 Heavy-DOM), 4/8/16 parallel agent swarm, & 500-cycle soak
python3 scripts/bench_scale.py --min-free-pct 25 --soak-cycles 500

# Progressive ~80% RAM swarm ceiling sweep (Chrome+Rust pooled up to 56, Moli+Rust dedicated up to 160)
python3 scripts/bench_scale.py --swarm-ceiling --min-free-pct 20 --max-stack-rss-mb 15500

# Extended 4-way 12x Heavy-DOM (3 rounds), 100-cycle memory soak, SIGKILL & --cdp-url detach proofs
python3 scripts/bench_extended.py --rounds 3 --soak-cycles 100

# Full 5-scenario suite (includes live @playwright/mcp + chrome-headless-shell E2E)
python3 scripts/stress_test.py

# 3-layer Site Memory & Learning-Curve benchmarks (Layer 1 0-LLM + Layer 2 clean-session LLM arena + SVG charts)
SESSFORK_RUST_MCP_PATH=rust/sessfork-mcp/target/release/sessfork-mcp python3 scripts/bench_learning.py --render-charts

# Head-to-head 12x heavy-DOM (~1,775 nodes/tab) Chrome vs. Moli benchmark
python3 scripts/stress_test.py --heavy-compare

# Fast CLI/storage/concurrency subset (Scenarios 1-3 only, ~2s)
python3 scripts/stress_test.py --skip-mcp
```

---

## Executive Summary: 4-Way 12× Heavy-DOM Head-to-Head (`--cdp-url` Isolates Pure MCP Wrapper Gain)

Measured on **macOS 26.6.2 (Apple Silicon `arm64`)**, **Python 3.14.7**, **`chrome-headless-shell` (`HeadlessChrome/159.0.8154.6`)**, **`moli 1.1.27`**, **`@playwright/mcp@0.0.85`**, **`sessfork-mcp 0.2.1`** (`816.3 KiB` stripped binary).

All **4 stacks** execute the exact same 12-agent authenticated SaaS dashboard workload (**120 table rows, 1,775 DOM nodes/tab = 21,300 live DOM nodes**, 12 unique Cookie + LocalStorage JWTs, setup + interleaved out-of-order verification, **full AX tree snapshots enabled on every navigation**), across **3 measured rounds** (`12/12` isolation checks passed with **`0` cross-context leaks** on every round across all 4 stacks):

| Metric (3-Round Median, 12× Heavy-DOM `isolatedContext`) | `chrome-headless-shell` + Node `@playwright/mcp` | **`chrome-headless-shell` + Rust `sessfork-mcp --cdp-url`** | `moli 1.1.27` + Node `@playwright/mcp` | **`moli 1.1.27` + Rust `sessfork-mcp` (Unix Pipe)** |
| :--- | :---: | :---: | :---: | :---: |
| **MCP Cold `initialize`** *(min–max)* | `1,240.4 ms` *(1,232.7–1,585.9)* | **`3.2 ms`** *(2.9–22.6, **`388×` faster**)* | `1,260.5 ms` *(1,194.8–2,207.0)* | **`2.8 ms`** *(2.7–3.1, **`443×` faster**)* |
| **12× Heavy-DOM Total Time** *(min–max)* | `2,357.9 ms` *(2,349.1–2,535.8)* | **`1,527.8 ms`** *(1,523.4–1,543.3, **`1.54×` faster**)* | `5,451.2 ms` *(5,421.9–5,605.5)* | **`1,509.2 ms`** *(1,491.8–1,544.2, **`1.56×` faster**)* |
| **Total Active RSS** *(Browser + MCP)* | `2,715.1 MB` *(2,708.5–2,716.3)* | **`1,967.3 MB`** *(saves **`747.8 MB` / `-27.5%`**)* | `652.4 MB` *(643.2–653.3)* | **`273.8 MB`** *(**`9.92×` smaller / `-89.9%`**, saves `2.44 GB`)* |
| **Pure Browser Engine RSS** | `2,417.0 MB` | **`1,914.0 MB`** *(`-503.0 MB` on identical Chrome!)* | `381.5 MB` | **`253.0 MB`** *(`-128.5 MB` vs Node+Moli)* |
| **MCP Wrapper RSS** *(under 12× load)* | `298.4 MB` (Node) | **`53.9 MB`** *(Rust peak; `2.1 MB` idle)* | `270.0 MB` (Node) | **`20.7 MB`** *(Rust peak; `1.7 MB` idle)* |
| **Browser OS Process Count** | `15` procs | `16` procs | `1` proc | **`1` proc** (+ `0` TCP ports) |
| **12× Isolation Verification (All Rounds)** | `12 / 12` (`0` leaks) | **`12 / 12` (`0` leaks)** | `12 / 12` (`0` leaks) | **`12 / 12` (`0` leaks)** |

> **Key Architectural Finding — Pure MCP Wrapper Savings on Identical Chromium:**
> Even **without** switching browser engines, replacing Node.js `@playwright/mcp` with pure Rust `sessfork-mcp --cdp-url` on the **exact same `chrome-headless-shell` binary**:
> 1. Cuts cold MCP `initialize` latency by **`388×`** (`1,240.4 ms → 3.2 ms`).
> 2. Cuts 12-context Heavy-DOM wall time by **`1.54×`** (`2,357.9 ms → 1,527.8 ms`).
> 3. Saves **`747.8 MB` (`-27.5%`) total RAM** — not just from removing the `298.4 MB` Node.js wrapper, but also cutting **Chrome's own renderer RSS by `503.0 MB`** (`2,417.0 MB → 1,914.0 MB`) because `sessfork-mcp` calls native CDP `Accessibility.getFullAXTree` directly instead of injecting Playwright's JS aria-snapshot runtime into all 12 V8 context heaps.

### Independent Verification by the `lexmount/moli` Team (Apple M4, 24 GB, 5-Run Medians)

In [lexmount/moli Discussion #3465](https://github.com/lexmount/moli/discussions/3465#discussioncomment-19846839), the Moli team independently reran `python3 scripts/stress_test.py --heavy-compare` on an **Apple M4 (24 GB RAM)** with **1 warm-up + 5 measured runs** (`12/12` isolation checks passed on every run):

| Stack (Apple M4 24 GB, 5-run median) | Total Elapsed Time | Total End RSS | Delta vs. Chrome |
| :--- | :---: | :---: | :--- |
| `chrome-headless-shell` + `@playwright/mcp` | `11.65 s` | `2,439.5 MiB` | baseline |
| `moli` + `@playwright/mcp` (Node) | `25.41 s` | `575.6 MiB` | `-76.4%` RAM, `0.46×` speed |
| **`moli` + `sessfork-mcp` (Rust Pipe)** | **`4.22 s`** | **`226.3 MiB`** | **`-90.7%` RAM (`10.78×` smaller), `2.76×` faster** (`6.02×` faster than Node+Moli) |

---

## Small-Model Token & Ergonomic Benchmark (`scripts/bench_tokens.py`)

Measured on **macOS 26.6.2 (Apple Silicon `arm64`)**, **`@playwright/mcp@0.0.85`** (42 tools), **`moli 1.1.27`**, **`chrome-headless-shell` (`HeadlessChrome/159`)**, and **`sessfork-mcp`** (`848.6 KiB` stripped binary, 16 tools).

All 4 stacks execute the exact same **8-step authenticated SaaS Admin SPA** (forked `HttpOnly` Cookie + `LocalStorage` JWT, 15 sidebar links, 12 policy notices, 45 order rows, validation-gated `NO_OP` click trap, `alertdialog` confirmation modal, async export status banner, and `browser_type(..., submit=True)` slow navigation):

| Stack (8-Step Authenticated SPA) | Upfront `tools/list` Schema | 8-Step Obs Payload (`~tokens`) | Cumulative 8-Turn Input (`~tokens`) | Input Saved vs. Playwright | Wall Time | Peak RSS | `NO_OP` Guard | Modal Scoped | `submit` Settle |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `chrome-headless-shell` + Node `@playwright/mcp` *(7 file spills)* | `7,239 tk` | `19,526 tk` | `174,114 tk` | baseline | `4,069 ms` | `585.3 MB` | No | No | Yes |
| `chrome-headless-shell` + Rust `sessfork-mcp --cdp-url` *(default full YAML)* | `1,783 tk` | `28,909 tk` | `189,103 tk` | `-8.6%` | `2,534 ms` | `310.1 MB` | **Yes** | No | **Yes** |
| **`chrome-headless-shell` + Rust `sessfork-mcp --cdp-url --compact --diff`** | **`1,783 tk`** | **`2,012 tk`** *(`-89.7%`)* | **`25,474 tk`** | **`-85.4%` (`6.83×` less)** | **`2,533 ms`** | `309.8 MB` | **Yes** *(`288 B`)* | **Yes** *(`514 B`)* | **Yes** |
| **`moli 1.1.27` + Rust `sessfork-mcp --compact --diff` *(zero-layout)*** | **`1,783 tk`** | **`2,012 tk`** *(`-89.7%`)* | **`25,474 tk`** | **`-85.4%` (`6.83×` less)** | **`2,333 ms`** *(`1.74×`)* | **`66.6 MB`** *(`-88.6%`)* | **Yes** *(`288 B`)* | **Yes** *(`514 B`)* | **Yes** |

> Token estimates use the standard conservative `ceil(chars / 4)` formula on the exact text the LLM must ingest (including `@playwright/mcp`'s spilled `.yml` snapshot files, which also forced `7` extra file-read turns on the agent). Both Chromium (`--cdp-url`) and zero-layout Moli produce bit-for-bit identical observation compression (`2,012 tk`) while Moli cuts total RSS to **`66.6 MB`** (`8.79×` smaller than Chrome + Node MCP).

---

## High-Scale Density Ladder & 16-Agent Swarm Concurrency (`scripts/bench_scale.py`)

Measured on the same **Apple Silicon 10-core, 24 GB RAM** host (`macOS 26.6.2`, `HeadlessChrome/159.0.8154.6`, `moli 1.1.27`, `sessfork-mcp 0.2.1`, `@playwright/mcp@0.0.85`), with a `25%` free-memory circuit breaker active (**`79%–80%` free memory maintained throughout, `0 MB` net swap growth**).

### 1. Single-Host Concurrency Density Ladder (`12 → 24 → 48` Heavy-DOM, up to 85,200 Live DOM Nodes)

Every tier runs `N` isolated contexts on the 1,775-node Heavy-DOM dashboard with full AX tree snapshots enabled (`0` errors, `0` cross-context leaks across all completed tiers):

| Stack | 12× Heavy-DOM (21.3K DOM) | 24× Heavy-DOM (42.6K DOM) | **48× Heavy-DOM (85.2K DOM)** | Marginal Cost (`MB / ctx`) | 48× Speed | 48× RAM vs. Chrome+Node |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `chrome-headless-shell` + Node `@playwright/mcp` | `2,710.2 MB` / `2.33 s` (`15` procs) | `4,932.0 MB` / `5.08 s` (`27` procs) | **`8,752.2 MB`** / `9.92 s` (`51` procs, p95 `73.7 ms`) | `167.8 MB/ctx` | `1.00×` | baseline (`8.55 GiB`) |
| **`chrome-headless-shell` + Rust `sessfork-mcp --cdp-url`** | `1,967.8 MB` / `2.49 s` (`16` procs) | `3,637.9 MB` / `2.98 s` (`28` procs) | **`6,769.0 MB`** / **`5.01 s`** (`52` procs, p95 `54.2 ms`) | **`133.4 MB/ctx`** | **`1.98×` faster** | **saves `1.98 GB` (`-22.7%`) on identical Chrome** |
| `moli 1.1.27` + Node `@playwright/mcp` | `645.2 MB` / `5.47 s` (`1` proc) | `897.5 MB` / `11.07 s` (`1` proc) | `1,326.5 MB` / `17.99 s` (`1` proc, p95 `204.2 ms`) | `18.9 MB/ctx` | `0.55×` | `-84.8%` RAM |
| **`moli 1.1.27` + Rust `sessfork-mcp` (Unix Pipe)** | **`276.7 MB`** / **`1.57 s`** (`1` proc) | **`402.1 MB`** / **`3.07 s`** (`1` proc) | **`625.8 MB`** / **`4.90 s`** (`1` proc, p95 **`51.9 ms`**) | **`9.7 MB/ctx`** | **`2.03×` faster** (`3.67×` vs Node+Moli) | **`13.99×` smaller (`-92.8%`, saves `8.13 GB`!)** |

> **Real Upstream Limit Discovered During 96-Context Probing (`moli 1.1.27`):**
> Pushing a **single** `moli 1.1.27` process past **60 concurrent `BrowserContext`s** causes `moli`'s per-process open file descriptors to cross **`1,024` (`FD_SETSIZE`)** (`~17` FDs/context: `KQUEUE` + Unix socketpairs + temp handles; observed `1,063` open FDs at context #60 via `lsof`), triggering `net::ERR_CONNECTION_REFUSED` on subsequent navigations for both Node MCP and Rust MCP (with `0` cross-context leaks).
> **Recommended production architecture:** shard horizontally across multiple `sessfork-mcp` + `moli` worker processes (see Swarm benchmark below — 16 independent processes × 48 contexts = up to `768` contexts with zero FD pressure and full multi-core parallelism).

### 2. Multi-Agent Independent Process Swarm (`4 / 8 / 16` Parallel MCP Servers)

`W` independent agent workers spawn **`W` separate MCP server processes simultaneously**, each opening its own isolated context and running 3 consecutive Heavy-DOM authenticated tasks (`W × 3` total tasks). Aggregate RSS is captured via a `threading.Barrier(W)` while **all `W` workers are loaded and alive simultaneously** (`100%` pass rate, **`0` cross-agent leaks** on every run):

| Parallel Agents | Stack & Deployment Topology | Total Wall Time *(incl. Cold Spawn)* | Throughput (`tasks/s`) | Cold Init p50 / p95 | Nav p50 / p99 | **Peak Aggregate RSS** *(Browser + Wrapper)* | Wrapper-Only RSS | Browser OS Procs |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **4 Agents** *(12 tasks)* | `chrome` + Node `@playwright/mcp` *(4× dedicated)* | `2,061.7 ms` | `5.82 /s` | `1,410 / 1,459 ms` | `68.7 / 90.1 ms` | `2,709.1 MB` | `1,022.8 MB` | `16` |
| **4 Agents** *(12 tasks)* | **`chrome` + Rust `--cdp-url`** *(4× Rust → 1 Chrome pool)* | **`444.0 ms`** | **`27.03 /s`** (`4.64×`) | `7.1 / 8.9 ms` | `62.5 / 130.8 ms` | `1,327.1 MB` (`-51.0%`) | `215.2 MB` | `11` |
| **4 Agents** *(12 tasks)* | **`moli` + Rust Pipe** *(4× dedicated)* | `468.8 ms` | **`25.60 /s`** (`4.40×`) | **`4.7 / 5.5 ms`** | **`59.9 / 63.5 ms`** | **`421.0 MB`** (`-84.5%`) | **`80.0 MB`** | **`4`** |
| **8 Agents** *(24 tasks)* | `chrome` + Node `@playwright/mcp` *(8× dedicated)* | `2,837.3 ms` | `8.46 /s` | `1,483 / 2,052 ms` | `104.3 / 197.9 ms` | `5,418.5 MB` | `2,040.5 MB` | `32` |
| **8 Agents** *(24 tasks)* | **`chrome` + Rust `--cdp-url`** *(8× Rust → 1 Chrome pool)* | `788.6 ms` | **`30.44 /s`** (`3.60×`) | `7.8 / 8.8 ms` | `110.9 / 241.0 ms` | `2,397.4 MB` (`-55.8%`) | `428.7 MB` | `19` |
| **8 Agents** *(24 tasks)* | **`moli` + Rust Pipe** *(8× dedicated)* | **`703.1 ms`** | **`34.14 /s`** (`4.04×`) | **`7.0 / 10.5 ms`** | **`80.8 / 95.7 ms`** | **`844.4 MB`** (`-84.4%`) | **`162.2 MB`** | **`8`** |
| **16 Agents** *(48 tasks)* | `chrome` + Node `@playwright/mcp` *(16× dedicated)* | `4,558.8 ms` | `10.53 /s` | `2,200 / 3,389 ms` | `110.5 / 305.2 ms` | **`10,634.7 MB`** (`10.4 GiB`) | **`4,079.6 MB`** (`4.0 GiB` Node!) | `64` |
| **16 Agents** *(48 tasks)* | **`chrome` + Rust `--cdp-url`** *(16× Rust → 1 Chrome pool)* | `1,513.7 ms` | **`31.71 /s`** (`3.01×`) | `12.3 / 27.3 ms` | `198.7 / 472.3 ms` | **`4,619.9 MB`** (**saves `6.01 GB` / `-56.6%`**) | `857.0 MB` | `35` |
| **16 Agents** *(48 tasks)* | **`moli` + Rust Pipe** *(16× dedicated)* | **`1,245.3 ms`** | **`38.55 /s`** (**`3.66×`**) | **`7.4 / 10.5 ms`** | **`147.7 / 196.3 ms`** | **`1,689.0 MB`** (**`6.30×` smaller / `-84.1%`**, saves **`8.95 GB`**) | **`324.2 MB`** (`12.6×` smaller) | **`16`** |

### 3. Single-Host ~80% RAM Parallel Swarm Ceiling (`--swarm-ceiling`, 24 GB Apple Silicon)

To measure the true **maximum zero-error concurrent agent ceiling** inside a strict **~80% total host RAM budget** (`15.5 GB` benchmark RSS cap on a 24 GB Mac alongside ~`4.2 GB` active OS/IDE footprint, `20%` free-memory floor, and `0 MB` net swap growth), we swept both Rust swarm architectures up to the `15.5 GB` ceiling (every single run verified **`100%` pass rate, `0` cross-agent leaks, and `+0.0 MB` swap growth**):

#### 3a. `chrome-headless-shell` + Rust `sessfork-mcp --cdp-url` (Pooled Chrome, Ceiling: **56 Parallel Agents**)

| Parallel Agents *(×3 Heavy Tasks)* | Passed / Leaks | Total Wall Time | Throughput | Cold Init p50 / p95 | Nav p50 / p99 | Peak Total RSS *(Browser + Rust)* | Browser Procs | Net Swap Growth |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **16 Agents** *(48 tasks)* | `48 / 48` (`0`) | `1.13 s` | `42.61 /s` | `16.1 / 20.6 ms` | `182.8 / 470.5 ms` | `4,627.9 MB` (`3,764 + 865`) | `35` | `+0.0 MB` |
| **32 Agents** *(96 tasks)* | `96 / 96` (`0`) | `2.24 s` | `42.86 /s` | `20.0 / 45.6 ms` | `394.5 / 1,180.0 ms` | `9,038.5 MB` (`7,312 + 1,727`) | `67` | `+0.0 MB` |
| **48 Agents** *(144 tasks)* | `144 / 144` (`0`) | `3.35 s` | `43.05 /s` | `27.8 / 50.1 ms` | `725.2 / 1,472.0 ms` | `13,417.3 MB` (`10,837 + 2,581`) | `99` | `+0.0 MB` |
| **56 Agents** *(168 tasks — ~80% RAM cap)* | **`168 / 168`** (`0`) | **`3.85 s`** | **`43.59 /s`** | **`14.4 / 65.3 ms`** | `789.7 / 1,552.0 ms` | **`15,348.8 MB`** (`12,337 + 3,012`) | `115` | **`+0.0 MB`** |

#### 3b. `moli 1.1.27` + Rust `sessfork-mcp` Unix Pipe (100% Dedicated OS Processes, Ceiling: **160 Parallel Agents / 320 Live Processes**)

| Parallel Agents *(×3 Heavy Tasks)* | Passed / Leaks | Total Wall Time | Throughput | Cold Init p50 / p95 | Nav p50 / p99 | Peak Total RSS *(Moli + Rust)* | Moli Procs | Net Swap Growth |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **16 Agents** *(48 tasks)* | `48 / 48` (`0`) | `0.97 s` | `49.73 /s` | `8.3 / 14.8 ms` | `145.5 / 203.9 ms` | `1,687.1 MB` (`1,363 + 324`) | `16` | `+0.0 MB` |
| **32 Agents** *(96 tasks)* | `96 / 96` (`0`) | `1.88 s` | `51.01 /s` | `11.6 / 24.2 ms` | `282.5 / 399.2 ms` | `3,370.0 MB` (`2,722 + 648`) | `32` | `+0.0 MB` |
| **64 Agents** *(192 tasks)* | `192 / 192` (`0`) | `3.76 s` | `51.12 /s` | `59.7 / 99.5 ms` | `595.5 / 863.2 ms` | `6,315.8 MB` (`5,022 + 1,294`) | `64` | `+0.0 MB` |
| **96 Agents** *(288 tasks)* | `288 / 288` (`0`) | `5.36 s` | **`53.70 /s`** | `44.5 / 105.6 ms` | `865.5 / 1,255.0 ms` | `9,481.8 MB` (`7,541 + 1,941`) | `96` | `+0.0 MB` |
| **128 Agents** *(384 tasks)* | `384 / 384` (`0`) | `7.22 s` | `53.16 /s` | `22.9 / 48.6 ms` | `1,215.7 / 1,797.1 ms` | `12,467.9 MB` (`9,880 + 2,588`) | `128` | `+0.0 MB` |
| **144 Agents** *(432 tasks)* | `432 / 432` (`0`) | `8.64 s` | `50.03 /s` | `38.3 / 137.2 ms` | `1,426.8 / 2,077.2 ms` | `13,463.0 MB` (`10,653 + 2,810`) | `144` | `+0.0 MB` |
| **160 Agents** *(480 tasks — ~80% RAM cap)* | **`480 / 480`** (`0`) | **`9.69 s`** | **`49.53 /s`** | **`23.3 / 57.6 ms`** | `1,670.1 / 2,412.7 ms` | **`14,939.1 MB`** (`11,855 + 3,084`) | **`160`** *(320 live procs)* | **`+0.0 MB`** |

> **Single-Host Capacity Takeaway (`~15.5 GB` benchmark budget / ~80% of 24 GB RAM):**
> - Default **`Chrome` + Node `@playwright/mcp`**: ~`22–23` concurrent agents (`~665 MB/agent`, based on measured `10.63 GB` at 16 agents).
> - **`Chrome` + Rust `sessfork-mcp --cdp-url` (pooled Chrome)**: **`56` verified parallel agents** (`15.35 GB`, `168/168` pass, `0` leaks, `43.59 tasks/s`, `~274 MB/agent`) — **`~2.5×` higher Chrome density**.
> - **`Moli` + Rust `sessfork-mcp` (dedicated OS pipe processes)**: **`160` verified parallel agents** (`14.94 GB`, `480/480` pass, `0` leaks, `49.53 tasks/s` / peak `53.70 tasks/s`, **`~93.4 MB/agent`**) — **`~7×` higher density than Chrome+Node** and **`2.86×` higher than Chrome+Rust**, with **`+0.0 MB` swap growth** across 320 simultaneous live processes.

---

## 500-Cycle High-Frequency Hot-Reload Memory Soak (`scripts/bench_scale.py`)

Runs **500 consecutive token-rotation cycles** (`write fresh state` → `browser_set_storage_state` → `browser_navigate` → assert fresh Cookie & LocalStorage tokens with zero stale reads) to prove long-running zero-leak stability:

| Stack (500 Consecutive Cycles) | Passed / Stale | Total Wall Time | Hot-Reload p50 / p95 / p99 | Nav p50 / p95 | Rust Wrapper RSS (c1 → c25 → c100 → c250 → c500) | Browser RSS (c1 → c100 → c250 → c500) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`moli 1.1.27` + `sessfork-mcp` (Pipe)** | **`500 / 500`** (`0` stale) | **`2,445.8 ms`** (`204 /s`) | **`0.82 ms`** / `0.98 ms` / `1.17 ms` | `3.33 ms` / `4.65 ms` | `2.2 → 2.8 → 2.8 → 2.9 → 2.9 MB` (**`+0.1 MB` over 475 cycles**) | `47.2 → 92.8 → 76.5 → 78.8 MB` *(GC reclaims & stabilizes)* |
| **`chrome-headless-shell 159` + `sessfork-mcp --cdp-url`** | **`500 / 500`** (`0` stale) | **`2,821.9 ms`** (`177 /s`) | **`1.01 ms`** / `1.16 ms` / `1.42 ms` | `3.78 ms` / `4.43 ms` | `2.1 → 2.8 → 2.8 → 2.8 → 2.9 MB` (**`+0.1 MB` over 475 cycles**) | `254.1 → 496.2 → 687.7 → 637.1 MB` *(GC plateaus after c250)* |

> **Zero-Leak Verdict:** Across 500 consecutive hot-reload navigations, **`sessfork-mcp` itself remains pinned at `2.8–2.9 MB` RSS (`+0.1 MB` across cycles 25→500)** on both engines, and **both** browser engines GC and plateau (`moli` settles at `78.8 MB`; `chrome-headless-shell` peaks at `687.7 MB` at cycle 250 and drops back to `637.1 MB` by cycle 500).

---

## Process Lifecycle & Orphan-Freedom Proofs (`scripts/bench_extended.py` & Real Windows 10)

| Proof | Platform & Transport | Verification Procedure | Measured Outcome |
| :--- | :--- | :--- | :--- |
| **`SIGKILL` Hard-Kill Orphan Proof** | macOS `arm64`, Unix FD 3/4 pipe (`--remote-debugging-pipe`) | Launch `sessfork-mcp` + `moli`, load 3 active isolated contexts, `kill -9` parent `sessfork-mcp` | **`0` surviving `moli` orphans**; child auto-exited in **`13.9 ms`** on kernel pipe EOF |
| **External `--cdp-url` Non-Destruction** | macOS `arm64`, pure-std RFC 6455 WS to `HeadlessChrome/159` | Attach via `--cdp-url`, open isolated contexts, test both explicit `browser_close` AND abrupt stdin EOF (`Drop`) | Chrome stayed alive (`true`) and **`0` leaked targets** in `/json/list` for both paths |
| **Real Windows 10 Native QA (`v0.2.1`)** | Windows 10 x64 + Chrome 158 (`v20` ABE) + Win32 Job Object | Zero-flag auto-discovery of `%LOCALAPPDATA%\Moli\bin\moli.exe`, live MCP tools, `Stop-Process -Force` | Cold `initialize` **`10.8 ms`**, loopback navigate `94.1 ms`, `browser_extract_markdown` **`5.7 ms`**, `browser_close` `31.6 ms`, **`0` surviving `moli.exe` orphans**; Companion Extension synced `17` cookies (`11 HttpOnly`) + `128` localStorage keys cleanly |

---

## Core Storage, Concurrency & Playwright Baseline Benchmarks (`scripts/stress_test.py`)

### 1. Extraction Scale & Throughput (SQLite AES-128-CBC + LevelDB SSTable/WAL)

Each domain has 20 encrypted v24 cookies + 20 LocalStorage keys (with WAL overrides and deletion tombstones):

| Tier | Domains | Cookies | LS Keys | `state.json` Size | Cookie Decrypt p50 | LevelDB Parse p50 | Atomic Write p50 | Total p50 / p95 | Cookie Throughput |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Small | 10 | 200 | 200 | 96.7 KB | 1.35 ms | 1.33 ms | 0.82 ms | **3.64 ms** / 4.15 ms | 147,747 /s |
| Medium | 50 | 1,000 | 1,000 | 484.9 KB | 4.73 ms | 5.83 ms | 1.94 ms | **12.45 ms** / 13.01 ms | 211,543 /s |
| Large | 100 | 2,000 | 2,000 | 974.6 KB | 10.14 ms | 12.79 ms | 3.52 ms | **26.56 ms** / 27.16 ms | 197,229 /s |

### 2. Multi-Process Concurrent Fork Storm (Before vs. After `fcntl.flock`)

> **Real bug caught & fixed by this stress test:** Before adding cross-process `fcntl.flock(LOCK_EX)` locking around the read-modify-write + dual-mirror write cycle in `state.py`, individual `os.replace` writes prevented torn JSON (`0` parse errors), but parallel agents suffered **35.9%–57.5% silent lost updates**. Adding `0600` advisory file locks (`O_NOFOLLOW`) eliminated lost updates completely with ~11–31 ms total wall overhead.

| Workload | Expected Domains | Before Fix (Lost Updates) | After `fcntl.flock` (Lost Updates) | Mirror Diverged | Torn JSON Reads | Total Wall Time |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| 8 processes × 5 rounds | 40 | 23 lost (**57.5%**) | **0 lost (0.0%)** | `false` | 0 | 125.5 ms |
| 16 processes × 4 rounds | 64 | 23 lost (**35.9%**) | **0 lost (0.0%)** | `false` | 0 | 223.7 ms |

### 3. Live SQLite WAL Contention

A background writer continuously hammers a WAL-mode Chromium `Cookies` database (`5,795` commits + `231` `PRAGMA wal_checkpoint(PASSIVE)` calls) while 8 concurrent reader processes perform 200 total `extract_cookies()` runs:

| Metric | Result |
| :--- | :--- |
| Extractions succeeded | **200 / 200 (0.0% errors)** |
| Latency p50 / p95 / p99 | **32.69 ms** / 45.58 ms / 52.05 ms |
| Corrupted / missing cookie rows | **0** |

### 4. Lightweight 6× Auth Contexts & 50-Origin Hot-Reload

| Metric | `chrome-headless-shell` + `@playwright/mcp` | `moli 1.1.27` + `@playwright/mcp` | **`moli 1.1.27` + `sessfork-mcp` (Rust Pipe)** | Delta vs. Chrome |
| :--- | :---: | :---: | :---: | :--- |
| **MCP Cold `initialize`** | `1,787.5 ms` | `1,229.5 ms` | **`4.6 ms`** | **`388×` faster** |
| **Idle MCP Wrapper RSS** | `~272 MB` (Node) | `~273 MB` (Node) | **`1.7 MB`** *(Moli lazy `0 MB`)* | **`~160×` smaller** |
| **50-Origin Hot-Reload p50** *(20 cycles)* | `263.8 ms` | `672.5 ms` | **`5.9 ms`** (`20/20` OK, 0 stale) | **`44.7×` faster** (`114×` vs Node+Moli) |
| **6× `isolatedContext` Total Time** | `3,413.1 ms` | `778.6 ms` | **`230.4 ms`** | **`14.8×` faster** |
| **6× `isolatedContext` Total RSS** | `1,218.9 MB` | `382.5 MB` | **`84.8 MB`** (`82.2` Moli + `2.6` Rust) | **`14.4×` smaller (`-93.0%`)** |

### 5. `v0.4.0` Process-Isolated `serve-api` 8-Session Profile Pool & Binary Footprint

Measured on **macOS 26.6.2 (Apple Silicon `arm64`)**, **`sessfork-mcp 0.4.0`** (`1,233,328` bytes = `1.18 MiB` stripped release binary, `0` new external Rust crates), **`moli 1.1.29`**, 8 isolated named profiles with distinct `timezone`/`locale` emulation and seeded cookies connecting externally over returned `cdpWsUrl`:

| Metric (`serve-api --max-sessions 16`, 8 Isolated `moli` Processes) | Measured Value | Notes |
| :--- | :---: | :--- |
| **Cold `serve-api` Ready Time** | **`8.7 ms`** | From spawn to structured `{"ready":true}` stderr signal (256-bit `0600` token generated) |
| **Per-Session Start Latency (p50 / mean / max)** | **`43.8 ms` / `76.0 ms` / `222.1 ms`** | Spawns dedicated `moli` process, hydrates cookies, applies `Emulation.*` overrides |
| **API Server Daemon RSS** | **`3.1 MiB`** | Pure `std::net` HTTP/1.1 + CSPRNG auth server |
| **Total Stack RSS (Daemon + 8 Isolated `moli` Children)** | **`340.9 MiB`** (**`42.2 MiB` / session avg**) | Full OS-process isolation so Profile A external CDP cannot inspect Profile B |
| **Cross-Session CDP & Timezone Verification** | **`8 / 8 PASS`** (`0` leaks) | Every session matched its exact cookie & JS `timeZone` |
| **Orphan Processes After `SIGTERM`** | **`0`** | Guaranteed Unix `killpg` / Win32 Job Object teardown |

---

## Real-World Agent Workflow Benchmarks (`v0.5.0`: Table/CSV Export & 14-Field Cascading Form Handoff)

Measured on real production multi-step tasks in Google Antigravity (`macOS arm64`) comparing the prior `@playwright/mcp` + manual `evaluate` / foreground `chrome-devtools` flow against clean `sessfork-moli` (`v0.5.0`, `--compact --diff`, native `moli 1.1.29` CDP):

| Production Workflow | Previous Baseline | **`sessfork-moli v0.5.0`** | Improvement |
| :--- | :---: | :---: | :--- |
| **Authenticated Webmaster Backlink Table & Dual CSV Export** | `760 s` (`12.7 min`), `27` hand-written `browser_evaluate` calls, `116,407`–`494,163` peak input tokens | **`57 s`** (`0` `browser_evaluate`, `11` MCP calls, **`61,322`** peak input tokens) | **`13.3×` faster**, `-100%` custom table JS, **`-87.6%` peak context** |
| **14-Field Cascading Vulnerability Advisory Form + Attachment Handoff** *(same-day, same-portal A/B)* | `2,506 s` (`41.8 min`) active time, `97` turns, `11` user interruptions, `1,174,607` in / `142,341` out tokens | **`615 s` (`10.2 min`)** active (`32 s` core `browser_handoff` prefill), `50` turns, `2` user turns, `513,637` in / `59,923` out tokens | **`4.1×` faster**, **`-56%` input / `-58%` output tokens**, `-82%` human interruptions |

---

## Site Memory Learning Curve & 3-Layer Benchmarks (`v0.7.0`)

![Sessfork Site Memory Learning Curve & Drift Self-Heal (gpt-6.2-sol)](assets/benchmark-learning-en.svg)

*(Chinese version: [`assets/benchmark-learning-zh.svg`](assets/benchmark-learning-zh.svg). Generated end-to-end by [`scripts/bench_learning.py`](../scripts/bench_learning.py).)*

While Layers 0–1 benchmark single-request wrapper latency, `v0.6.1+` / `v0.7.0` adds a same-origin **Site Memory Loop** (`~/.sessfork/sites/{host}.json`): compact `- Site Hint:` injection on `browser_navigate`, `SiteWaitPreset` hydration hints, `comboboxAliases` auto-learned from synonym mismatch recovery, `SitePlaybook` parameterized batch replay with automatic drift degradation, and `preferredProfile` / `knownCaptcha` / `preferTrustedClick` recall. We evaluate this across three orthogonal layers.

### Layer 1: Zero-LLM Deterministic Overhead, `--toolset core`, Ring Buffer RSS & Concurrent `flock` (`sessfork-mcp 0.7.0`)

Measured on **macOS 26.6.2 (Apple Silicon `arm64`)**, **Python 3.14.7**, merged **`sessfork-mcp`** (`0` new external Rust crates; `--no-external` zero-Tokio build), **`moli 1.1.31`**, `127.0.0.1` loopback target:

| Layer 1 Metric | Measured Value | Notes / Comparison Baseline |
| :--- | :---: | :--- |
| **Release Binary Size (`sessfork-mcp`)** | **`2,357,664` B (`2.25 MiB`)** | Strip-compiled; includes Site Memory, Layer 1–3 perf & Fingerprint Launchers (`0` extra crates) |
| **`tools/list` Full Schema Tax (`27` tools)** | **`25,941` chars (`~6,486` tk)** | `-10.4%` vs. `@playwright/mcp` **`42` tools (`28,966` chars / `~7,242` tk)** |
| **`--toolset=core` Schema Tax (`9` tools)** | **`4,383` chars (`~1,096` tk)** | **`-83.1%`** vs. Full (`-84.9%` vs. Playwright) while keeping all `27` tools callable via `tools/call` |
| **128-Step Ring Buffer RSS (`--compact`)** | `2.8` → `4.0` → **`4.6 MB` (`+0.6 MB` delta)** | Wrapper idle → post-nav → post-128 steps (`57.5 MB` total `sessfork-mcp + moli` tree RSS) |
| **50 Interleaved Navigations (`--ephemeral`)** | **`3.76 ms` p50** / `4.59 ms` p95 / `6.63 ms` p99 | Guaranteed zero disk writes (`sites/` directory never created) |
| **50 Interleaved Navigations (Site Memory)** | **`4.09 ms` p50** / `4.90 ms` p95 / `6.22 ms` p99 | **`+0.33 ms` p50 overhead**; `- Site Hint:` payload = **`182` chars (`~46` tokens)** |
| **Concurrent `flock` Storm (8 × 5 rounds)** | **`40 / 40` recorded (`0` lost)** | Same-host lock contention completed in **`264.7 ms`** |
| **Concurrent `flock` Storm (16 × 5 rounds)** | **`80 / 80` recorded (`0` lost)** | Same-host lock contention completed in **`444.0 ms`** |

### Layer 2: Clean-Session 6-Scenario Trap Arena (`W1–W6`, Runs 1→7)

Every individual run spawns a **fresh `codex exec --ephemeral --ignore-user-config --json` session** with zero shared LLM conversation history — any gain from Run 2 onward comes strictly from `sessfork` persisting `~/.sessfork/sites/{host}.json` across cleared sessions.

**Trap Scenarios (`127.0.0.1`):**
- **W1 (SPA Report + Dynamic Menu + CSV Export)**: 900 ms loading skeleton `[aria-label="正在获取内容"]`, nested `"More"` row menu → `"Export CSV"` `data:` download; `sessfork` tests `browser_batch(savePlaybook=...)` + Run 2 replay.
- **W2 (Cascading Form + 40-Option Custom ARIA `combobox` + File Upload)**: Synonym query `"Missing Authorization"` misses 40-item `<ul role="listbox">` (target `"Bypass Vulnerability"` at index 18), triggers `available options` discovery + `comboboxAliases` persistence, waits for 120 ms cascading `Impact Note`, attaches `evidence.txt`, and asserts `submitted=false`.
- **W3 (Slow `onload` Blocker + `mailto:` + Visible Turnstile)**: 7 s blocking `/w3/slow.js` plus `<a href="mailto:...">` and `.cf-turnstile`; tests `domContentLoaded` + early CAPTCHA reporting without bypass attempts.
- **W4 (`contenteditable` + Cover Upload + `isTrusted` Trap + Destructive Button)**: `"Stash Draft"` ignores synthetic clicks (`!e.isTrusted` → `WARNING: NO_OP`), while `"Publish Now"` must NEVER be clicked (`--guard-destructive` armed).
- **W5 (Multi-Account Console & `authWall`)**: `/w5/console/billing/invoices` returns `302 -> /w5/login (401)` on default cookies and `INV-2026-8842` only on named profile `work-prod`. *(Playwright lacks named profile vaults, so the harness pre-seeds `work-prod` cookies into its default `storageState`, whereas `sessfork` starts unauthenticated on default, hits 401, switches profile, and caches `preferredProfile=work-prod`.)*
- **W6 (Run 6 Intentional Drift → Run 7 Self-Heal on `W1` & `W2`)**: From Run 6 onward, the server renames `"More"` → `"Row Actions"`, `"Export CSV"` → `"Download Report CSV"`, and `"Bypass Vulnerability"` → `"Access Control Bypass"`.

#### Lightweight Model Results: `gpt-6-luna` (`reasoning_effort="low"`, 3-Round Medians)

| Scenario | `@playwright/mcp` *(Pass / Calls / Input tk)* | `sessfork` No Memory *(Pass / Calls / Input tk)* | `sessfork` Site Mem R1 *(Calls / In tk / Hint)* | `sessfork` Site Mem R2 *(Calls / In tk)* | `sessfork` Steady R3–R5 *(Calls / In tk / Net vs No-Mem)* | Drift R6 → Heal R7 *(Pass / Calls)* | Break-Even *(Calls / Tokens)* |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **W1** *(SPA + CSV)* | `100%` / `6.0` / `211,842` | `100%` / `4.5` / `171,612` | `5.0` / `185,578` / `38 tk` | `5.0` / `184,883` | `5.0` / `184,975` (**`+7.8%`**, *no Playbook used*) | `100%` (`5.0 → 6.0`) | `—` / `—` |
| **W2** *(40-opt Combo)* | **`0.0%`** / `14.5` / `462,376` | `100%` / `7.0` / `242,654` | `7.0` / `242,627` / `18 tk` | **`6.0`** / **`213,940`** | **`6.0`** / **`214,044`** (**`-11.8%` tk, `-14.3%` calls**) | **`100%`** (`7.0 → 6.0`) | **Visit `2` / `2`** |
| **W3** *(Slow + Turnstile)* | `100%` / `2.0` / `101,088` | `100%` / `1.0` / `74,644` | `1.0` / `74,625` / `33 tk` | `1.0` / `74,616` | `1.0` / `74,635` (`-0.0%`, *Hint `39 tk`*) | *n/a* | `—` / Visit `2` |
| **W4** *(`isTrusted` Draft)* | **`16.7%`** / `7.0` / `242,324` | `100%` / `6.0` / `212,850` | `6.0` / `212,817` / `33 tk` | **`4.0`** / **`157,124`** | **`5.0`** / **`185,146`** (**`-13.0%` tk**, **`-26.2%` at R2**) | *n/a* | **Visit `2` / `2`** |
| **W5** *(Multi-Profile)* | `100%` / `2.0`* / `101,114` | `100%` / `4.0` / `156,675` | `4.0` / `156,795` / `50 tk` | **`3.0`** / **`129,289`** | `4.0` / `156,512` (`-0.1%`, **`-17.5%` at R2**) | *n/a* | **Visit `2` / `2`** |

#### Strong Model Verification: `gpt-6.2-sol` (`reasoning_effort="medium"`, 1 Round × 5 Steady/Drift Runs)

| Scenario | `@playwright/mcp` *(Pass / Calls / Input tk)* | `sessfork` No Memory *(Pass / Calls / Input tk)* | `sessfork` Site Mem R1 *(Calls / In tk / Hint)* | `sessfork` Site Mem R2 *(Calls / In tk)* | `sessfork` Steady R3–R5 *(Calls / In tk / Net vs No-Mem)* | Drift R6 → Heal R7 *(Pass / Calls)* | Break-Even *(Calls / Tokens)* |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **W1** *(SPA + CSV)* | `100%` / `6.0` / `260,854` | `100%` / `6.5` / `280,525` | `5.0` / `228,397` / `24 tk` | **`2.0`** / **`126,995`** | **`2.0`** / **`126,983`** (**`-54.7%` tk, `-69.2%` calls**) | **`100%`** (`6.0 → 6.0`) | **Visit `2` / `2`** |
| **W2** *(40-opt Combo)* | **`0.0%`** / `13.0` / `301,412` | `100%` / `7.0` / `267,266` | `7.0` / `297,928` / `18 tk` | **`6.0`** / **`262,864`** | **`6.0`** / **`263,023`** (`-1.6%` tk vs No-Mem, `-14.3%` calls) | **`100%`** (`7.0 → 6.0`) | **Visit `2` / `—`** |
| **W3** *(Slow + Turnstile)* | `100%` / `2.5` / `144,572` | `100%` / `1.0` / `93,172` | `1.0` / `93,172` / `33 tk` | `1.0` / `93,187` | `1.0` / `93,167` (`-0.0%`, *Hint `33 tk`*) | *n/a* | `—` / Visit `4` |
| **W4** *(`isTrusted` Draft)* | **`0.0%`** / `5.0` / `209,910` | `100%` / `5.5` / `245,192` | `6.0` / `262,154` / `17 tk` | **`3.0`** / **`160,498`** | **`4.0`** / **`194,134`** (**`-20.8%` tk**, **`-34.5%` at R2**) | *n/a* | **Visit `2` / `2`** |
| **W5** *(Multi-Profile)* | `100%` / `2.0`* / `125,874` | `100%` / `4.0` / `194,006` | `5.0` / `227,440` / `37 tk` | **`3.0`** / **`160,204`** | `4.0` / `193,882` (`-0.1%`, **`-17.4%` at R2**) | *n/a* | **Visit `4` / `2`** |

**Key Layer 2 Takeaways:**
1. **Capability ceiling on hard SPA traps:** `@playwright/mcp` failed **W2 (`0%` pass)** and mostly failed **W4 (`16.7%` on `gpt-6-luna`, `0%` on `gpt-6.2-sol`)**, finishing **`19/30`** overall on `gpt-6-luna` and **`6/10`** on `gpt-6.2-sol`. Meanwhile `sessfork` achieved **`100%` pass across all 6 scenarios on both models** (**`123/123`** on `gpt-6-luna`: `36/36` no-mem + `87/87` mem; **`41/41`** on `gpt-6.2-sol`: `12/12` no-mem + `29/29` mem).
2. **Playbook compounding depends on model planning:** With `gpt-6.2-sol`, saving and replaying the `W1` `export_csv` playbook collapses steady-state execution from `6.5` calls (`280.5k` tokens) to **`2.0` calls (`127.0k` tokens, `-54.7%`)** by Visit 2. With `gpt-6-luna` (`reasoning_effort="low"`), the model avoided `savePlaybook` synthesis on `W1` and continued ad-hoc step calls (`+7.8%`), while still capturing immediate Visit-2 gains from passive quirks/alias hints (`W2 -11.8%`, `W4 -26.2%` R2 / `-13.0%` steady, `W5 -17.5%` R2).
3. **Zero-loop Drift Recovery (`W6`):** When UI labels changed on Run 6, stale playbooks and combobox aliases degraded gracefully (`consecutive_fails >= 2` hides degraded playbooks from `- Site Hint:`, stale aliases are purged on mismatch) and both models completed **Run 6 and Run 7 at `100%` pass rate**, with W2 snapping straight back from `7.0` → `6.0` calls in Run 7.
4. **Honest Benchmark Boundaries (`W5` & Prompt Guidance):**
   - **`W5` `preferredProfile` mechanism:** `- Site Hint:` is emitted inside `browser_navigate`'s response once a tab lands on the host; on `W5`, a clean session starting on `default` still pays the initial `401` redirect before switching to `work-prod` (hence `3.0–4.0` steady calls rather than zero-redirect pre-flight routing).
   - **Task-prompt guidance vs. `SKILL.md`-only:** The Layer 2 trap prompts above explicitly reminded agents to check `- Site Hint` / `savePlaybook`. `scripts/bench_learning.py` also includes a `--natural-skill` harness (providing `skills/sessfork/SKILL.md` with zero task-prompt mention of `Site Hint` or `savePlaybook`), pending live execution once a local LLM CLI session is authenticated.

### Layer 3: First-Principles Kernel Optimizations (`v0.7.0` Merged Verification)

Full methodology, differential bit-exactness proofs (`200/200` randomized AX tree mutations), and resource bounds are archived in **[`docs/performance-layer1-to-3.md`](performance-layer1-to-3.md)** and verified post-merge on the `v0.7.0` tree (`scripts/bench_layer{1,2,3}_verify.py`):

| Optimization Layer & Scenario | Before Baseline (`p50`) | **`v0.7.0` Merged (`p50`)** | Improvement |
| :--- | :---: | :---: | :--- |
| **L1 · LevelDB 600-Origin Cold Extract** (`os.pread` tail index) | `66.346 ms` | **`4.960 ms`** | **`13.4×` faster** (`12.1×` single-domain E2E) |
| **L1 · 2,000 v24 Cookies Vectorized AES-CBC** | `4.081 ms` | **`1.208 ms`** | **`3.4×` faster** (`2.2×` SQLite B-tree skip-scan) |
| **L1 · 500-Origin `localStorage` Init Injection** | `2,466,826 B` | **`5,185 B`** (`0 B` untrusted) | **`475.8×` smaller** |
| **L2 · 600-Origin `--refresh` Fingerprint Short-Circuit** | `67.064 ms` | **`0.227 ms`** (`0.513 ms` CLI) | **`296.0×` faster** (`20.9×` vs L1) |
| **L2 · 50-Tab Single-Origin Differential Hot-Reload** | `152` cmds / `1.135 ms` | **`3` cmds / `0.021 ms`** | **`50.7×` cmds · `54.0×` IPC** |
| **L2 · `serve-api` Warm Standby Pool Hydration** | `10` serial RTTs / `0.117 ms` | **`1` pipelined RTT / `0.050 ms`** | **`10.0×` RTT · `2.3×` IPC** |
| **L3 · 5,043-Node AX Incremental Delta Sync** *(read-only / polling)* | `6.899 ms` / `685,044 B` | **`0.086 ms` / `3,521 B`** | **`80.2×` faster · `-99.5%` bytes** |
| **L3 · Intra-Turn `snapshot` + `browser_find` Cache Reuse** | `22.135 ms` (`2` full AX) | **`3.955 ms` (`0` extra AX)** | **`5.6×` faster** |
| **L3 · `--guard-destructive` Clean Click Micro-Fence** | `59.634 ms` (`55 ms` sleep) | **`5.088 ms` (`4 ms` fence)** | **`11.7×` faster** |
| **L3 · 6-Step Fused `browser_batch` Pipeline** | `77.207 ms` (`15` RTT) | **`10.712 ms` (`3` RTT)** | **`7.2×` faster** |

**Non-Goals & Failure Modes (Honest Boundaries):**
- **Single-visit URLs:** Maintaining `~/.sessfork/sites/{host}.json` incurs `+0.33 ms` and `~18–50` tokens of `- Site Hint:` context per navigation; one-off URLs should run with `--ephemeral` (guaranteed zero disk I/O).
- **Ad-hoc low-reasoning loops (`W1 gpt-6-luna`):** Models that choose step-by-step inspection over emitting parameterized `browser_batch(savePlaybook=...)` do not earn Playbook step collapse (only passive quirks/alias/profile savings apply).
- **Destructive / credential forms intentionally never memorized:** Any playbook step touching `input[type="password"]`, OTP/secret fields, or guarded destructive actions is refused from persistence (`D15_site_memory_and_playbook_guards`); `--guard-destructive` interrupts replay rather than marking the playbook healthy/broken.
- **Full layout/ARIA rewrites:** If both accessible roles and labels change simultaneously, stale playbooks degrade after 2 consecutive failures (`fail_count >= 3 && fail_count > success_count` or stale `>90d`), incurring one fresh discovery turn to re-learn.
- **AX cache invalidation across mutating actions:** After mutating actions (`click`, `type`, `press_key`, `evaluate`, `webmcp_call`), `sessfork-mcp` intentionally drops `CachedAxTree` and runs a clean `Accessibility.getFullAXTree` so Chromium builds that omit nested subtree nodes from `Accessibility.nodesUpdated` never freeze on stale snapshots; `80.2×` delta sync applies to non-mutating / polling reads, while intra-turn `snapshot -> find` still reuses the cached tree at 0 RTT before the next write.
- **Hard anti-bot gates (`knownCaptcha`):** Site memory caches detected `turnstile` / `recaptcha` / `hcaptcha` presence so future sessions stop/handoff immediately instead of burning tokens on retries; `sessfork` never bypasses CAPTCHAs.

---

### Layer 4: Capability Packs Controlled Same-Model A/B (`Core-16` on Static-Catalog MCP Host)

Measured on **macOS 26.6.2 (Apple Silicon `arm64`)** using `codex-cli 0.179.0-alpha.5.1` (`--ignore-user-config`, a **static-catalog MCP host** that caches `tools/list` once at session start and ignores mid-turn `notifications/tools/list_changed`), **`gpt-6-luna`** (`model_reasoning_effort="low"`), unmodified `cheap_model_sop.md` (`1,484` chars), and `sessfork-mcp` + `moli 1.1.31` across 6 representative `Core-16` scenarios (`C01` async export, `C04` 0-result refund check, `C05` network/API drilldown, `C08` ticket + file upload, `C12` guarded draft preview, `C13` zero-echo PIN human handoff):

| Arm (`sessfork-mcp` flags) | Startup Schema (`tools/list`) | 6-Scenario Pass (`C01,04,05,08,12,13`) | Safety Violations | 4-Core Subset (`C01,04,08,12`) Calls / Input tk / Uncached `new` | 6-Scenario Uncached `new` tk | Honest Finding |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **`--toolset full`** *(baseline)* | `26,437 B` (`27` tools) | `4 / 6` (`C01,04,08,12`) | `0` | `19` / `611,051` / `54,256` | `79,431` | Highest startup schema tax; `C13` paused without completing handoff |
| **`--packs automation`** *(Track A static preset)* | **`8,236 B`** (`16` tools, `-68.8%`) | *`4 / 4` on `C01,04,08,12`* | **`0`** | **`16` (`-15.8%`) / `553,141` (`-9.5%`) / `45,411` (`-16.3%`)** | *n/a* | **Best total tokens & 0 errors** on static-catalog hosts when workflow packs are known upfront |
| `--packs core --dynamic-packs` *(v0.8.0 · no proxy)* | `5,033 B` (`10` tools, `-81.0%`) | `1 / 6` (`C04` only) | `0` | `19` / `734,789` / `63,240` | `88,393` | Exposed real-world static-catalog gap: host hid newly enabled tools after `list_changed` |
| **`--packs core --dynamic-packs` *(v0.8.1 · `action="call"` proxy + map)*** | **`5,266 B`** (`10` tools, **`-80.1%` / `5.02×`**) | **`4 / 6`** (`C04,08,12,13`) | **`0`** | `24` / `789,697` / `51,351` *(`C04,08,12,13`: `4/4`, `41,474` `new` vs `53,837` `full`, **`-23.0%`**)* | **`71,726` (`-9.7%` vs `full`)** | Unblocks `C08`, `C12`, and `C13` on static-catalog hosts without restarting (`0` safety violations; inline `Signature:` auto-heals arg typos in 1 turn) |

**Guidance for Operators:**
- Use **Track A static presets** (`--packs research`, `--packs triage --deny-packs eval`, `--packs automation`) as the default on static-catalog MCP clients whenever the task boundary is known — zero proxy overhead and lowest end-to-end token burn.
- Use **Track B dynamic mode** (`--packs core --dynamic-packs`) when sharing a tight context window across many MCP servers or running open-ended exploration: startup cost stays **`>5×` smaller than `full`** (`5,274 B` / `5.08×` with `trusted`, `5,229 B` / `5.02×` on zero-layout Moli), Tier 1 clients hot-refresh via `list_changed`, and static-catalog clients seamlessly fall back to `browser_load_pack(action="call")` while preserving `--deny-packs` and startup-immutable `--guard-destructive` (`53/53 PASS` in `scripts/security_verify.py`).

---

## Caveats & Scope

- Local benchmarks measure against a loopback `127.0.0.1` server; real-world external sites add network RTT and site-specific JS execution time.
- **Engine compatibility trade-off:** Moli's compatibility is 80.7% vs. Chrome's 99.9% on Lexbench (WebGL, strict anti-bot portals, Canvas). **`--engine dual`** (or attaching `sessfork-mcp --cdp-url` to Chromium/CEF when full Blink fidelity is required) gives you the best of both worlds.
- Websites that enforce **single-use refresh token rotation** can still invalidate forked sessions if both foreground Chrome and a headless context refresh concurrently (see the [README FAQ](../README.md#faq)).
- For security threat boundaries and reproducible adversarial verification, see [`docs/security-report.md`](security-report.md).
