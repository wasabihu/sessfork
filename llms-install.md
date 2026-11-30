# sessfork MCP installation

*For AI agents and developers connecting `sessfork` / `sessfork-mcp` to an MCP client.*

`sessfork` forks live Chrome/Edge authentication state (Cookies + LocalStorage) into isolated headless AI agent browsers with zero foreground window focus theft, and ships **`sessfork-mcp`** — a single `~913 KiB` zero-Tokio / zero-Node.js Rust CDP MCP server (`-85.4%` cumulative input tokens with `--compact --diff`, `66.6 MB` peak RAM on Moli, `17/17` adversarial security checks).

## Option 1 · Zero-Install via `uvx` (Python CLI + Moli / Chrome bridge)

```json
{
  "mcpServers": {
    "sessfork": {
      "command": "uvx",
      "args": ["sessfork", "--mcp-bridge", "moli"]
    }
  }
}
```

Or register directly from the CLI:

```bash
claude mcp add sessfork -- uvx sessfork --mcp-bridge moli
codex mcp add sessfork -- uvx sessfork --mcp-bridge moli
```

## Option 2 · Standalone Pure-Rust `sessfork-mcp` (~913 KiB, zero Python / Node.js)

Install the prebuilt binary (macOS / Linux):

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/wasabihu/sessfork/v0.3.1/install.sh | bash -s -- --rust-mcp-only
```

Connect to any local Chromium/Chrome over `--cdp-url` (or `lexmount/moli` over Unix FD 3/4 pipe) with `--compact --diff`:

```json
{
  "mcpServers": {
    "sessfork-mcp": {
      "command": "sessfork-mcp",
      "args": ["--cdp-url", "http://127.0.0.1:9222", "--compact", "--diff"]
    }
  }
}
```

## Forking a Live Chrome Login Session

Before navigating to an authenticated site, fork only the target domain(s) from your signed-in Chrome profile (never use `--all-domains`):

```bash
sessfork github.com
```

Then hot-reload the forked `0600` storage state inside the MCP session without restarting:

- Call `browser_set_storage_state` with `filename: "~/.sessfork/playwright-output/.sessfork-state.json"`.

## Security Guarantees

- Exposes **18** browser/CDP tools and **0** raw cookie or `localStorage` export tools (`tools/list` never leaks raw credentials into LLM context).
- Cross-origin iframe evaluation is rejected by default unless explicitly bound with `(frameId, allowCrossOrigin: true, expectedOrigin)` inside an isolated CDP world — CSP headers are never stripped.
- `browser_batch` redacts password inputs and aborts immediately (`STOPPED_NAVIGATED`) if an earlier step navigates to a new page.
- Verify locally offline in ~5 seconds: `python3 scripts/security_verify.py` (`17/17 PASS`).
