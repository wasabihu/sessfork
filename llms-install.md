# sessfork MCP installation

*For AI agents and developers connecting `sessfork` / `sessfork-mcp` to an MCP client.*

`sessfork` forks live Chrome/Edge authentication state (Cookies + LocalStorage) into isolated headless AI agent browsers (and named per-proxy Profile Vaults) with zero foreground window focus theft, and ships **`sessfork-mcp`** — a single `~2.67 MiB` zero-Tokio / zero-Node.js Rust CDP MCP server + loopback `serve-api` (`-83.3%` startup schema with `--packs core` / `-80.3%` with `--packs core --dynamic-packs`, `-85.4%` cumulative input tokens with `--compact --diff`, `66.6 MB` peak RAM on Moli, `53/53` adversarial security checks).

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

## Option 2 · Standalone Pure-Rust `sessfork-mcp` (~2.67 MiB, zero Python / Node.js)

Install the prebuilt binary via `npx`, Homebrew (macOS / Linux), or verified release script:

```bash
# Quickstart via npx (downloads SHA-256 verified prebuilt Rust binary)
claude mcp add sessfork-mcp -- npx -y sessfork-mcp --packs core --dynamic-packs

# Or via Homebrew:
brew install wasabihu/tap/sessfork-mcp

# Or via SHA-256 verified release script:
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/wasabihu/sessfork/v0.8.2/install.sh | bash -s -- --rust-mcp-only
```

For Windows Chrome/Edge `v20` App-Bound Encryption, install the 1-click official Companion Extension from **[Microsoft Edge Add-ons Store](https://microsoftedge.microsoft.com/addons/detail/gfjpmefbcbenccjlmakaalgnmkpbageo)** (Store ID `0RDCKDW6WFH7`) and run `sessfork-mcp register-host`.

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
# Or fork into a named isolated Profile Vault (with optional proxy/timezone/locale):
sessfork github.com --vault work
```

Then hot-reload the forked `0600` storage state inside the MCP session without restarting:

- Call `browser_set_storage_state` with `filename: "~/.sessfork/playwright-output/.sessfork-state.json"` (or switch directly to a vault via `browser_tabs(action="new", profile="work")`).
- If a headless tab hits 2FA or human verification, call `browser_handoff(action="start")`, ask the user to complete verification in the temporary isolated window, and call `browser_handoff(action="complete", handoffId=...)` (use `--no-handoff` on headless CI servers).

## Discovery & Optional Global Routing Rule

- **L0 (MCP-native, zero dotfiles)**: `sessfork-mcp` returns concise `result.instructions` in its `initialize` response covering L1 `sessfork api` -> L2 MCP -> L3 `browser_handoff`, CLI-blocked web fallback (e.g. when `gh` lacks an endpoint or write access), and secret guardrails.
- **L1 (Lazy Skills)**: `sessfork --setup` updates `SKILL.md` across `~/.gemini/skills`, `~/.agents/skills`, and detected `~/.claude`, `~/.codex`, `~/.cursor` skill directories.
- **L2 (Explicit opt-in only)**: Plain `sessfork --setup` never edits your global rule files. For clients that ignore `instructions` and Skills, inspect or opt into a concise marker-fenced routing rule:
  ```bash
  sessfork rules print             # Copy-pasteable Markdown snippet (zero writes)
  sessfork rules status            # Check managed & existing custom rules
  sessfork rules install           # Opt-in install (skips custom rules unless --force)
  sessfork rules remove            # Remove only sessfork-managed rule files/blocks
  ```

## Security Guarantees

- Exposes **27** browser/CDP tools (26 in default zero-layout mode, screenshot hidden) partitioned into **9** orthogonal Capability Packs (`--packs core` at `4,463 B` / `--packs core --dynamic-packs` at `5,274 B` with `action="call"` proxy + startup-immutable `guard`) with full MCP `annotations` (`10` read-only, `9` destructive/open-world, plus `destructiveHint: true` on `browser_load_pack` when enabled) and **0** raw cookie or `localStorage` export tools (`tools/list` never leaks raw credentials into LLM context, and `serve-api` exposes zero secret-read endpoints).
- `browser_file_upload` is disabled by default unless explicit `--upload-root <DIR>` allowlists are passed, enforcing `--max-upload-mb` limits and unconditionally blocking symlinks, `.sessfork`, `--output-dir`, and `--storage-state`.
- Cross-origin iframe evaluation is rejected by default unless explicitly bound with `(frameId, allowCrossOrigin: true, expectedOrigin)` inside an isolated CDP world — CSP headers are never stripped.
- `browser_batch` redacts password inputs and aborts immediately (`STOPPED_NAVIGATED`) if an earlier step navigates to a new page.
- Verify locally offline: `python3 scripts/security_verify.py` (`53/53 PASS` across `D1..D18`).
