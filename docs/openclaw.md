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
# macOS / Linux native binary (~2.25 MiB, zero Node wrapper overhead)
brew install wasabihu/tap/sessfork-mcp

openclaw mcp set sessfork '{"command":"sessfork-mcp","args":["--guard-destructive"]}'
openclaw mcp doctor
openclaw mcp probe sessfork
```

*(Verified on OpenClaw `2026.12.13`: `openclaw mcp probe sessfork` connects cleanly and discovers all `27 tools`.)*

Or add it directly under `mcp.servers` in `~/.openclaw/openclaw.json`:

```json5
{
  "mcp": {
    "servers": {
      "sessfork": {
        "command": "sessfork-mcp",
        "args": ["--guard-destructive"]
      }
    }
  }
}
```

> **Tip on `--toolset core`:** Pass `["-y", "sessfork-mcp", "--toolset", "core", "--guard-destructive"]` to cut advertised MCP schema size by `-83.1%` (9 core tools) when your OpenClaw setup only needs core navigation/form tools. Keep the default `full` toolset above when you want OpenClaw's tool registry to discover `browser_handoff`, `browser_extract_table`, `browser_scout`, and `browser_trace` directly from `tools/list`.

### 2. Fork Only the Domain(s) OpenClaw Needs
```bash
# Example: allow OpenClaw to inspect your authenticated Linear & GitHub queues
sessfork linear.app github.com

# Refresh all forked domains later (zero MCP restart needed — auto hot-reloads)
sessfork --refresh
```

### 3. Install the Triage Desk Skill (Optional Ready-to-Run Workflow)
```bash
openclaw skills install ./examples/openclaw-triage-desk
openclaw skills info sessfork-triage-desk
```

Try the full self-contained local demo (including a prompt-injection trap ticket and a prefilled refund handoff) in [`examples/openclaw-triage-desk/README.md`](../examples/openclaw-triage-desk/README.md).
