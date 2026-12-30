# Using `sessfork` with OpenClaw

Give [OpenClaw](https://openclaw.ai/) fast, least-privilege access to authenticated websites—without login walls, without stealing your foreground Chrome focus, and without handing an autonomous agent your entire Chrome profile.

## Why Pair `sessfork` with OpenClaw?

| Challenge in OpenClaw Browser Workflows | How `sessfork` Solves It |
| :--- | :--- |
| Fresh headless browsers hit login / 2FA walls | Domain-allowlist fork (`sessfork github.com linear.app`) copies **only** the domains you name into `0600` `~/.sessfork/state.json` |
| Attaching to live Chrome steals window focus & exposes banking/SSO tabs | Runs silently in background headless Rust `sessfork-mcp` (Moli / CDP) |
| Heavy browser MCPs burn 100k+ tokens & GBs of RAM | **`-85%` tokens** and **`-90.7%` RAM** (`226 MB` vs `2.44 GB` across 12 heavy DOM pages) |
| Prompt-injected pages or hallucinated clicks trigger destructive actions | `--guard-destructive` blocks destructive clicks/submits in **`4 ms`** at the MCP layer |
| Approvals & 2FA still need a human | `browser_handoff(carryDomState=true)` opens an isolated prefilled window scrolled to Submit—never auto-submits |

## Quick Setup (2 Commands)

### 1. Install `sessfork-mcp` & Register in OpenClaw
```bash
# macOS / Linux native binary (~2.67 MiB, zero Node wrapper overhead)
brew install wasabihu/tap/sessfork-mcp

# Recommended: triage preset (core,extract,handoff + startup-immutable guard)
# with JS eval hard-blocked — 15 tools, 7,599 B (~1,900 tk, -71.3% vs full)
openclaw mcp set sessfork '{"command":"sessfork-mcp","args":["--packs","triage","--deny-packs","eval"]}'
openclaw mcp doctor
openclaw mcp probe sessfork
```

*(Verified on OpenClaw `2026.12.13`: `openclaw mcp probe sessfork` connects cleanly; `--packs triage --deny-packs eval` exposes `15 tools` at `~1,900 tk` (`-71.3%` / `3.48×` smaller than `27`-tool `full`) while keeping `--guard-destructive` armed and hard-blocking `browser_evaluate` / `browser_frames` on both `tools/list` and `tools/call`.)*

Or add it directly under `mcp.servers` in `~/.openclaw/openclaw.json`:

```json5
{
  "mcp": {
    "servers": {
      "sessfork": {
        "command": "sessfork-mcp",
        "args": ["--packs", "triage", "--deny-packs", "eval"]
      }
    }
  }
}
```

> **Choosing Capability Packs (`--packs` / `--deny-packs` / `--dynamic-packs`):**
> - **Recommended for OpenClaw (`--packs triage --deny-packs eval`)**: Expands to `core,extract,handoff` + startup-immutable `guard` (`15` tools, **`7,636 B` / `~1,909 tk`**, **`-71.5%`** vs. `full`) so OpenClaw immediately discovers `browser_handoff`, `browser_extract_table`, and `browser_scout` while physically blocking arbitrary JS execution (`eval`).
> - **Ultra-lean dynamic mode (`--packs core --deny-packs eval --dynamic-packs --guard-destructive`)**: Starts at **`5,274 B` / `~1,319 tk`** (`-80.3%` / `5.08×` smaller than `full`, `10` tools) and loads or proxies `extract`, `forms`, `batch`, `handoff`, or `trace` on demand via `browser_load_pack` (`destructiveHint: true`, `list_changed` + `action="call"` fallback for static-catalog hosts; `guard` remains startup-immutable and `eval` stays fail-closed blocked).
> - **Full 27-tool mode**: Omit `--packs` and pass `["--guard-destructive"]` (or `--packs all,guard`) if you want all tools advertised upfront (`27` with `--layout`/`--cdp-url`; `26` in default zero-layout mode, screenshot hidden). Legacy `--toolset core` (`5,106 B`, 9-base) remains 100% backward-compatible.

### 2. Fork Only the Domain(s) OpenClaw Needs
```bash
# Example: allow OpenClaw to inspect your authenticated Linear & GitHub queues
sessfork linear.app github.com

# Windows Chrome 127+ (v20 ABE) or zero Keychain prompts via Companion Extension:
sessfork linear.app github.com --provider native-host

# Refresh all forked domains later (provenance-aware, zero MCP restart needed — auto hot-reloads)
sessfork --refresh
```

### 3. Install the Triage Desk Skill (Optional Ready-to-Run Workflow)
```bash
openclaw skills install ./examples/openclaw-triage-desk
openclaw skills info sessfork-triage-desk
```

Try the full self-contained local demo (including a prompt-injection trap ticket and a prefilled refund handoff) in [`examples/openclaw-triage-desk/README.md`](../examples/openclaw-triage-desk/README.md).
