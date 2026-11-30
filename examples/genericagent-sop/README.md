# GenericAgent Integration — Silent Background Browser SOP (`sessfork`)

Complementary SOP & zero-dependency Python helper for **[`lsdefine/GenericAgent`](https://github.com/lsdefine/GenericAgent)** users.

- **Use GA's built-in `TMWebdriver`** when you want foreground interactive browsing or manual takeover.
- **Use `sessfork` (this bundle)** when you want **zero window focus theft**, **no global CSP header stripping**, **domain-scoped `0600` Chrome/Edge session forking**, **`-85.4%` token zero-layout `--compact --diff`**, **`browser_batch`**, **origin-guarded `browser_frames`**, and **66.6 MB / 160-agent parallel scale** with `lexmount/moli` or local Chrome (`--cdp-url`).

## Files
- [`sessfork_silent_browser_sop.md`](sessfork_silent_browser_sop.md) — Drop-in SOP for GenericAgent's `memory/` directory (also published to Sophub).
- [`sessfork_mcp_client.py`](sessfork_mcp_client.py) — Zero-dependency Python 3.9+ stdio JSON-RPC helper callable directly from GenericAgent's `code_run` without modifying GA source code.

## Quick Test
```bash
# Fork only the domain you need (zero focus theft)
sessfork github.com

# Read authenticated page as compact Markdown via Rust sessfork-mcp
python3 examples/genericagent-sop/sessfork_mcp_client.py \
  --url https://github.com/notifications \
  --mode markdown
```
