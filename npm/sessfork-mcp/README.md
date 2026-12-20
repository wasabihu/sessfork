# sessfork-mcp

**Drop-in native Rust browser MCP server (`~2.67 MiB`, zero Node.js runtime, `-83.3%` startup schema tokens, `-85%` page tokens & `-90%` RAM vs. `@playwright/mcp`).**

This npm package is a zero-dependency launcher for the prebuilt Rust [`sessfork-mcp`](https://github.com/wasabihu/sessfork) binary. On first run, it downloads the platform archive from GitHub Releases, verifies its `SHA256SUMS.txt` checksum, caches the binary locally, and transparently forwards `stdio` for MCP JSON-RPC.

## Quickstart

### Claude Code

```bash
claude mcp add sessfork-mcp -- npx -y sessfork-mcp --packs core --dynamic-packs
```

### Codex CLI

```bash
codex mcp add sessfork-mcp -- npx -y sessfork-mcp --packs core --dynamic-packs
```

### Cursor / Windsurf / Antigravity / VS Code (`mcpServers`)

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

### Attach to any local Chrome / Chromium CDP port (no Moli required)

```bash
npx -y sessfork-mcp --cdp-url http://127.0.0.1:9222
```

### Want zero-focus-theft Chrome session forking too?

Pair `sessfork-mcp` with the main Python CLI (`uvx sessfork github.com`) or the Chrome/Edge Companion Extension — see the [main `sessfork` README](https://github.com/wasabihu/sessfork#readme).

## Supported Platforms

Prebuilt binaries are automatically selected and SHA-256 verified for:
- macOS (`arm64`, `x64`)
- Linux (`x64`, `arm64`)
- Windows (`x64`)

## Environment Variables

- `SESSFORK_MCP_BIN`: Path to a local `sessfork-mcp` executable (skips download).
- `SESSFORK_MCP_CACHE_DIR`: Custom binary cache directory.
- `SESSFORK_MCP_BASE_URL`: Custom HTTPS mirror URL hosting release archives and `SHA256SUMS.txt`.

## License

MIT — see [wasabihu/sessfork](https://github.com/wasabihu/sessfork).
