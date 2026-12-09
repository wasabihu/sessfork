#!/usr/bin/env python3
"""Zero-dependency Python 3.9+ stdio JSON-RPC helper for GenericAgent -> sessfork-mcp.

Lets GenericAgent (via `code_run`) or any CLI workflow drive `sessfork-mcp`
with `--compact --diff` zero-layout AX distillation, `browser_batch`,
`browser_frames`, and `browser_click(trusted=true)` without stealing foreground
Chrome focus or stripping global CSP headers.

Security boundaries:
  - Never reads or echoes `~/.sessfork/state.json` contents; passes only the
    path to `sessfork-mcp --storage-state`.
  - Validates `--url` to http:// or https:// only.
  - Always attempts `browser_close` and terminates the child cleanly on exit.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Sequence


def validate_http_url(url: str) -> str:
    cleaned = url.strip()
    if not cleaned.startswith(("http://", "https://")):
        raise ValueError(f"Only http:// and https:// URLs are supported: {url!r}")
    return cleaned


def find_sessfork_mcp(explicit: str | None = None) -> str:
    if explicit:
        return explicit
    found = shutil.which("sessfork-mcp")
    if found:
        return found
    home = Path.home()
    for cand in (
        home / ".local" / "bin" / "sessfork-mcp",
        home / ".local" / "bin" / "sessfork-mcp.exe",
    ):
        if cand.exists():
            return str(cand)
    raise FileNotFoundError(
        "sessfork-mcp not found on PATH or ~/.local/bin. "
        "Install with: curl -fsSL https://raw.githubusercontent.com/wasabihu/sessfork/v0.6.1/install.sh | bash -s -- --rust-mcp-only"
    )


def build_mcp_command(
    binary: str,
    *,
    compact: bool = True,
    diff: bool = True,
    storage_state: Path | None = None,
    cdp_url: str | None = None,
    layout: bool = False,
) -> list[str]:
    cmd = [binary]
    if compact:
        cmd.append("--compact")
    if diff:
        cmd.append("--diff")
    if layout:
        cmd.append("--layout")
    if cdp_url:
        cmd.extend(["--cdp-url", cdp_url])
    if storage_state is not None and storage_state.exists():
        cmd.extend(["--storage-state", str(storage_state)])
    return cmd


class SessforkMcpClient:
    """Minimal newline-delimited JSON-RPC 2.0 client over stdio."""

    def __init__(self, cmd: Sequence[str], *, timeout: float = 30.0) -> None:
        self._cmd = list(cmd)
        self._timeout = timeout
        self._proc: subprocess.Popen[str] | None = None
        self._next_id = 1

    def __enter__(self) -> "SessforkMcpClient":
        self._proc = subprocess.Popen(
            self._cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "genericagent-sessfork-helper", "version": "0.6.1"},
            },
        )
        self.notify("notifications/initialized", {})
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._proc is None:
            return
        try:
            if self._proc.poll() is None:
                try:
                    self.call_tool("browser_close", {})
                except Exception:
                    pass
                if self._proc.stdin:
                    self._proc.stdin.close()
                self._proc.wait(timeout=5)
        except Exception:
            self._proc.kill()
            self._proc.wait(timeout=3)
        finally:
            for stream in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
            self._proc = None

    def notify(self, method: str, params: dict[str, Any]) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        self._proc.stdin.write(json.dumps(msg, ensure_ascii=False) + "\n")
        self._proc.stdin.flush()

    def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None
        req_id = self._next_id
        self._next_id += 1
        msg = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        self._proc.stdin.write(json.dumps(msg, ensure_ascii=False) + "\n")
        self._proc.stdin.flush()

        while True:
            line = self._proc.stdout.readline()
            if not line:
                err_tail = (self._proc.stderr.read() if self._proc.stderr else "").strip()
                raise RuntimeError(f"sessfork-mcp exited unexpectedly: {err_tail[:400]}")
            line = line.strip()
            if not line:
                continue
            resp = json.loads(line)
            if resp.get("id") == req_id:
                if "error" in resp:
                    raise RuntimeError(f"MCP error {resp['error']}")
                return resp.get("result") or {}

    def call_tool(self, name: str, arguments: dict[str, Any]) -> str:
        result = self.request("tools/call", {"name": name, "arguments": arguments})
        blocks = result.get("content") or []
        texts = [str(b.get("text", "")) for b in blocks if isinstance(b, dict) and b.get("type") == "text"]
        text = "\n".join(t for t in texts if t)
        if result.get("isError"):
            raise RuntimeError(text or f"Tool {name} returned isError=true")
        return text


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default=None, help="Path to sessfork-mcp binary (auto-detected by default)")
    parser.add_argument("--url", default=None, help="Target http(s) URL for quick single-page modes")
    parser.add_argument(
        "--mode",
        choices=("snapshot", "markdown", "frames"),
        default="snapshot",
        help="Quick action after navigating to --url (default: snapshot)",
    )
    parser.add_argument("--plan-json", default=None, help="JSON array of {tool, args} steps in one session")
    parser.add_argument(
        "--state-file",
        type=Path,
        default=Path.home() / ".sessfork" / "state.json",
        help="Path to sessfork storageState (passed by path only; ignored if missing)",
    )
    parser.add_argument("--no-state", action="store_true", help="Do not attach storageState")
    parser.add_argument("--cdp-url", default=None, help="Attach to local Chromium CDP loopback URL")
    parser.add_argument("--no-compact", action="store_true", help="Disable --compact AX distillation")
    parser.add_argument("--no-diff", action="store_true", help="Disable --diff incremental receipts")
    parser.add_argument("--layout", action="store_true", help="Enable Moli on-demand layout (needed for trusted click)")
    args = parser.parse_args(argv)

    if not args.url and not args.plan_json:
        parser.error("Provide either --url or --plan-json.")

    plan: list[dict[str, Any]]
    if args.plan_json:
        raw = json.loads(args.plan_json)
        if not isinstance(raw, list) or not raw:
            raise ValueError("--plan-json must be a non-empty JSON array of {tool, args} objects")
        plan = raw
    else:
        url = validate_http_url(args.url)
        if args.mode == "snapshot":
            plan = [{"tool": "browser_navigate", "args": {"url": url}}]
        elif args.mode == "markdown":
            plan = [
                {"tool": "browser_navigate", "args": {"url": url, "snapshot": False}},
                {"tool": "browser_extract_markdown", "args": {}},
            ]
        else:
            plan = [
                {"tool": "browser_navigate", "args": {"url": url, "snapshot": False}},
                {"tool": "browser_frames", "args": {}},
            ]

    binary = find_sessfork_mcp(args.binary)
    state_path = None if args.no_state else args.state_file.expanduser()
    cmd = build_mcp_command(
        binary,
        compact=not args.no_compact,
        diff=not args.no_diff,
        storage_state=state_path,
        cdp_url=args.cdp_url,
        layout=args.layout,
    )

    with SessforkMcpClient(cmd) as client:
        for idx, step in enumerate(plan, 1):
            tool = str(step.get("tool") or "").strip()
            tool_args = step.get("args") or {}
            if not tool or not isinstance(tool_args, dict):
                raise ValueError(f"Invalid step #{idx}: expected {{'tool': str, 'args': dict}}")
            if tool == "browser_navigate" and "url" in tool_args:
                tool_args = dict(tool_args, url=validate_http_url(str(tool_args["url"])))
            out = client.call_tool(tool, tool_args)
            if len(plan) > 1:
                print(f"=== Step {idx}: {tool} ===")
            print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
