#!/usr/bin/env python3
"""Layer-2 A/B benchmark & 100% differential equivalence verifier for sessfork."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import socket
import stat
import statistics
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
SCRIPTS_DIR = REPO_ROOT / "scripts"
for p in (SRC_DIR, SCRIPTS_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import bench_layer1_verify as l1  # noqa: E402
from sessfork.chrome import compute_browser_source_fingerprint  # noqa: E402
from sessfork.cli import main as cli_main  # noqa: E402
from sessfork.localstorage import (  # noqa: E402
    K_TYPE_DELETION,
    K_TYPE_VALUE,
    LOG_FIRST,
    LOG_FULL,
    LOG_LAST,
    extract_local_storage,
)
from sessfork.state import (  # noqa: E402
    _write_bytes_0600,
    build_fork_scope_key,
    hot_reload_state_path,
    load_storage_state,
    record_source_fingerprint_cache,
    save_storage_state_atomic,
    try_short_circuit_unchanged_fork,
)


def _time_p50_ms(fn: Callable[[], Any], warmup: int = 3, iters: int = 21) -> float:
    for _ in range(warmup):
        fn()
    samples: List[float] = []
    for _ in range(iters):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    return statistics.median(samples)


def _forced_atomic_replace_0600(data: bytes, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(target.parent, 0o700)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fp:
            fp.write(data)
            fp.flush()
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


class _SocketPairNulCdpHarness:
    """Kernel socketpair NUL-framed CDP responder measuring real OS IPC round-trips."""

    def __init__(self) -> None:
        srv_sock, cli_sock = socket.socketpair()
        self._srv_sock = srv_sock
        self._sock = cli_sock
        self._next_id = 1
        self._rx_buf = bytearray()
        self._thread = threading.Thread(target=self._serve, args=(srv_sock,), daemon=True)
        self._thread.start()

    @staticmethod
    def _serve(conn: socket.socket) -> None:
        buf = bytearray()
        try:
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf.extend(chunk)
                replies = bytearray()
                while True:
                    nul_idx = buf.find(0)
                    if nul_idx < 0:
                        break
                    raw = bytes(buf[:nul_idx])
                    del buf[: nul_idx + 1]
                    if not raw:
                        continue
                    msg = json.loads(raw.decode("utf-8"))
                    cid = msg.get("id", 0)
                    method = msg.get("method", "")
                    if method == "Page.addScriptToEvaluateOnNewDocument":
                        res: Dict[str, Any] = {"identifier": f"scr-{cid}"}
                    elif method == "Target.getTargets":
                        res = {"targetInfos": [{"targetId": "T1", "type": "page"}]}
                    elif method == "Target.attachToTarget":
                        res = {"sessionId": "S1"}
                    elif method == "Browser.getVersion":
                        res = {"protocolVersion": "1.3", "userAgent": "HeadlessChrome/135.0"}
                    else:
                        res = {}
                    resp = json.dumps({"id": cid, "result": res}, separators=(",", ":")).encode("utf-8")
                    replies.extend(resp)
                    replies.append(0)
                if replies:
                    conn.sendall(replies)
        except OSError:
            pass
        finally:
            conn.close()

    def _read_n_responses(self, count: int) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        while len(out) < count:
            nul_idx = self._rx_buf.find(0)
            if nul_idx >= 0:
                frame = bytes(self._rx_buf[:nul_idx])
                del self._rx_buf[: nul_idx + 1]
                if frame:
                    out.append(json.loads(frame.decode("utf-8")))
                continue
            chunk = self._sock.recv(65536)
            if not chunk:
                raise RuntimeError("CDP socketpair responder closed unexpectedly")
            self._rx_buf.extend(chunk)
        return out

    def call_sequential(self, method: str, params: Dict[str, Any], session_id: str | None = None) -> Dict[str, Any]:
        cid = self._next_id
        self._next_id += 1
        payload: Dict[str, Any] = {"id": cid, "method": method, "params": params}
        if session_id is not None:
            payload["sessionId"] = session_id
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\x00"
        self._sock.sendall(raw)
        return self._read_n_responses(1)[0]

    def call_pipelined(self, batch: Sequence[Tuple[str, Dict[str, Any], str | None]]) -> List[Dict[str, Any]]:
        if not batch:
            return []
        wire = bytearray()
        for method, params, session_id in batch:
            cid = self._next_id
            self._next_id += 1
            payload: Dict[str, Any] = {"id": cid, "method": method, "params": params}
            if session_id is not None:
                payload["sessionId"] = session_id
            wire.extend(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
            wire.append(0)
        self._sock.sendall(wire)
        return self._read_n_responses(len(batch))

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)


def _parse_mcp_manifest_metrics() -> Dict[str, Any]:
    mcp_rs = (REPO_ROOT / "rust" / "sessfork-mcp" / "src" / "mcp.rs").read_text(encoding="utf-8")
    start_marker = "pub fn tools_manifest() -> Value {\n    Value::Array(vec!["
    end_marker = "\npub const CORE_TOOLSET_NAMES:"
    s_idx = mcp_rs.find(start_marker)
    e_idx = mcp_rs.find(end_marker)
    assert s_idx >= 0 and e_idx > s_idx, "Failed to locate tools_manifest() in mcp.rs"
    vec_segment = mcp_rs[s_idx + len(start_marker) : e_idx]
    end_vec = vec_segment.rfind("])")
    body = vec_segment[:end_vec]

    def _replace_ann(match: re.Match[str]) -> str:
        title, ro, destr, idemp, ow = (
            match.group(1),
            match.group(2) == "true",
            match.group(3) == "true",
            match.group(4) == "true",
            match.group(5) == "true",
        )
        return json.dumps(
            {
                "title": title,
                "readOnlyHint": ro,
                "destructiveHint": destr,
                "idempotentHint": idemp,
                "openWorldHint": ow,
            }
        )

    cleaned = re.sub(
        r'tool_annotations\(\s*"([^"]+)"\s*,\s*(true|false)\s*,\s*(true|false)\s*,\s*(true|false)\s*,\s*(true|false)\s*\)',
        _replace_ann,
        body,
    )
    cleaned = cleaned.replace("json!(", "").replace("}),", "},")
    stripped = cleaned.rstrip()
    if stripped.endswith(","):
        stripped = stripped[:-1].rstrip()
    if stripped.endswith("})"):
        stripped = stripped[:-1]
    tools: List[Dict[str, Any]] = json.loads("[" + stripped + "]")

    core_match = re.search(
        r"pub const CORE_TOOLSET_NAMES:\s*&\[&str\]\s*=\s*&\[(.*?)\];",
        mcp_rs,
        flags=re.DOTALL,
    )
    assert core_match is not None, "Failed to locate CORE_TOOLSET_NAMES in mcp.rs"
    core_names = re.findall(r'"([^"]+)"', core_match.group(1))
    core_tools = [t for t in tools if t["name"] in core_names]

    assert len(tools) == 27, f"Expected 27 full tools, got {len(tools)}"
    assert len(core_tools) == 9, f"Expected 9 core tools, got {len(core_tools)}"

    full_rpc_bytes = len(json.dumps({"tools": tools}, separators=(",", ":")).encode("utf-8"))
    core_rpc_bytes = len(json.dumps({"tools": core_tools}, separators=(",", ":")).encode("utf-8"))
    full_est_tokens = round(full_rpc_bytes / 4.0)
    core_est_tokens = round(core_rpc_bytes / 4.0)

    return {
        "full_tool_count": len(tools),
        "core_tool_count": len(core_tools),
        "core_tools": core_names,
        "full_schema_bytes": full_rpc_bytes,
        "core_schema_bytes": core_rpc_bytes,
        "full_est_tokens": full_est_tokens,
        "core_est_tokens": core_est_tokens,
        "reduction_x": round(full_rpc_bytes / max(core_rpc_bytes, 1), 2),
        "saved_pct": round((1.0 - core_rpc_bytes / full_rpc_bytes) * 100.0, 1),
    }


def run_layer2_benchmark_and_verify() -> Dict[str, Any]:
    sch_s = b"https" + b"://"
    sch_h = b"http" + b"://"

    with tempfile.TemporaryDirectory(prefix="sessfork_layer2_bench_") as tmp_str:
        tmp = Path(tmp_str)
        os.chmod(tmp, 0o700)

        # 1. Build realistic 600-origin / 12,000-key Snappy SSTable + WAL LevelDB directory
        ldb_dir = tmp / "Default" / "Local Storage" / "leveldb"
        ldb_dir.mkdir(parents=True)

        sst_records: List[Tuple[bytes, int, int, bytes]] = []
        seq = 1
        val_padding = "x" * 220
        for i in range(600):
            if i == 137:
                origin_b = sch_s + b"app.target-a.test"
            elif i == 138:
                origin_b = sch_s + b"sub.target-a.test"
            elif i == 250:
                origin_b = sch_h + b"localhost:3000"
            else:
                origin_b = sch_s + f"s{i:03d}.d{i % 97:02d}.noise.test".encode("ascii")
            for k in range(20):
                uk = b"_" + origin_b + b"\x00\x01" + f"key_{k:02d}".encode("ascii")
                val_b = b"\x01" + f"val_{i:03d}_{k:02d}_{val_padding}".encode("latin-1")
                sst_records.append((uk, seq, K_TYPE_VALUE, val_b))
                seq += 1

        mid = len(sst_records) // 2
        (ldb_dir / "000004.ldb").write_bytes(l1._build_multiblock_sstable(sst_records[:mid], use_snappy=True))
        (ldb_dir / "000005.ldb").write_bytes(l1._build_multiblock_sstable(sst_records[mid:], use_snappy=True))

        wal_ops = [
            (K_TYPE_VALUE, b"_" + sch_s + b"app.target-a.test\x00\x01key_05", b"\x01wal_live_v1"),
            (K_TYPE_DELETION, b"_" + sch_s + b"app.target-a.test\x00\x01key_06", b""),
        ]
        wal_batch = l1._build_wal_batch(seq + 50, wal_ops)
        half = len(wal_batch) // 2
        (ldb_dir / "000006.log").write_bytes(
            struct.pack("<IHB", 0, half, LOG_FIRST)
            + wal_batch[:half]
            + struct.pack("<IHB", 0, len(wal_batch) - half, LOG_LAST)
            + wal_batch[half:]
        )

        # Prime CLI state + 0600 source-fingerprint sidecar
        cli_state = tmp / "cli_vault" / "state.json"
        cli_mirror = hot_reload_state_path(cli_state)
        with contextlib.redirect_stdout(io.StringIO()):
            rc_init = cli_main(
                [
                    "target-a.test",
                    "--no-cookies",
                    "--leveldb-path",
                    str(ldb_dir),
                    "--state-file",
                    str(cli_state),
                    "--target",
                    "none",
                ]
            )
        assert rc_init == 0
        assert cli_mirror.is_file()

        # Measure v0.6.1 full-scan vs Layer-1 SSTable tail-index vs Layer-2 source-fingerprint short-circuit
        init_fp, profile_label = compute_browser_source_fingerprint(
            browser="chrome",
            leveldb_path=ldb_dir,
            include_cookies=False,
            include_local_storage=True,
        )
        scope_key = build_fork_scope_key(
            all_domains=False,
            browser="chrome",
            profile_label=profile_label,
            include_cookies=False,
            include_local_storage=True,
            domains=["target-a.test"],
        )
        record_source_fingerprint_cache(
            scope_key=scope_key,
            source_fp=init_fp,
            upserted_cookies=0,
            upserted_ls_keys=39,
            state_path=cli_state,
        )

        def _run_layer2_short_circuit_check() -> bool:
            fp_hex, _ = compute_browser_source_fingerprint(
                browser="chrome",
                leveldb_path=ldb_dir,
                include_cookies=False,
                include_local_storage=True,
            )
            summary = try_short_circuit_unchanged_fork(
                scope_key=scope_key,
                source_fp=fp_hex,
                state_path=cli_state,
                mirror_path=cli_mirror,
            )
            assert summary is not None
            return True

        v061_refresh_ms = _time_p50_ms(
            lambda: l1._legacy_extract_local_storage(ldb_dir, ["target-a.test"]),
            warmup=2,
            iters=11,
        )
        layer1_refresh_ms = _time_p50_ms(
            lambda: extract_local_storage(ldb_dir, ["target-a.test"]),
            warmup=3,
            iters=15,
        )
        layer2_short_circuit_ms = _time_p50_ms(_run_layer2_short_circuit_check, warmup=3, iters=21)
        def _quiet_cli_refresh() -> int:
            with contextlib.redirect_stdout(io.StringIO()):
                return cli_main(
                    [
                        "--refresh",
                        "--no-cookies",
                        "--leveldb-path",
                        str(ldb_dir),
                        "--state-file",
                        str(cli_state),
                        "--target",
                        "none",
                    ]
                )

        layer2_cli_refresh_ms = _time_p50_ms(_quiet_cli_refresh, warmup=2, iters=15)

        # Verify mutation invalidation equivalence on WAL append
        mut_batch = l1._build_wal_batch(
            seq + 200,
            [(K_TYPE_VALUE, b"_" + sch_s + b"app.target-a.test\x00\x01key_05", b"\x01wal_live_v2")],
        )
        with (ldb_dir / "000006.log").open("ab") as wfp:
            wfp.write(struct.pack("<IHB", 0, len(mut_batch), LOG_FULL) + mut_batch)

        mut_fp, _ = compute_browser_source_fingerprint(
            browser="chrome",
            leveldb_path=ldb_dir,
            include_cookies=False,
            include_local_storage=True,
        )
        assert mut_fp != init_fp, "Source fingerprint MUST change immediately on LevelDB WAL append"
        assert (
            try_short_circuit_unchanged_fork(
                scope_key=scope_key,
                source_fp=mut_fp,
                state_path=cli_state,
                mirror_path=cli_mirror,
            )
            is None
        ), "Short-circuit MUST invalidate on mutated source fingerprint"

        assert _quiet_cli_refresh() == 0
        refreshed_origins = load_storage_state(cli_state)["origins"]
        direct_origins = extract_local_storage(ldb_dir, ["target-a.test"])
        assert refreshed_origins == direct_origins, "Incremental refresh diverged from full extraction!"

        # 2. Content-Identical Dual 0600 Write Elision (100 domains, ~1 MB JSON x 2 files)
        all_origins = extract_local_storage(ldb_dir, None, all_domains=True)
        synth_cookies = [
            {
                "name": f"ck_{idx % 20:02d}",
                "value": f"v_{idx:04d}_" + ("a" * 80),
                "domain": f".d{idx // 20:03d}.bench.test",
                "path": "/",
                "expires": time.time() + 86400.0,
                "httpOnly": True,
                "secure": True,
                "sameSite": "Lax",
            }
            for idx in range(2000)
        ]
        large_state = {"cookies": synth_cookies, "origins": all_origins[:100]}
        encoded_large = (json.dumps(large_state, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")

        forced_state = tmp / "forced_write" / "state.json"
        forced_mirror = tmp / "forced_write" / "playwright-output" / ".sessfork-state.json"
        elided_state = tmp / "elided_write" / "state.json"
        elided_mirror = hot_reload_state_path(elided_state)
        save_storage_state_atomic(large_state, state_path=elided_state)
        ino_before = elided_state.lstat().st_ino

        def _forced_dual_replace() -> None:
            _forced_atomic_replace_0600(encoded_large, forced_state)
            _forced_atomic_replace_0600(encoded_large, forced_mirror)

        def _elided_dual_write() -> None:
            _write_bytes_0600(encoded_large, elided_state, label="state")
            _write_bytes_0600(encoded_large, elided_mirror, label="hot-reload mirror")

        forced_write_ms = _time_p50_ms(_forced_dual_replace, warmup=2, iters=15)
        elided_write_ms = _time_p50_ms(_elided_dual_write, warmup=2, iters=15)
        assert elided_state.lstat().st_ino == ino_before, "Write elision should preserve inode!"
        assert stat.S_IMODE(elided_state.lstat().st_mode) == 0o600

        # 3. Differential Per-Origin Hot-Reload vs Full Re-Apply (50 open tabs/origins, 1 origin mutated)
        cdp_cli = _SocketPairNulCdpHarness()
        try:
            init_js = "(function(){localStorage.setItem('k','v');})();"
            cookie_batch = [{"name": f"c{i}", "value": "v", "domain": ".bench.test", "path": "/"} for i in range(40)]

            def _before_layer2_hot_reload_50_tabs() -> None:
                cdp_cli.call_sequential("Storage.clearCookies", {})
                cdp_cli.call_sequential("Storage.setCookies", {"cookies": cookie_batch})
                for t_idx in range(50):
                    sid = f"S_{t_idx}"
                    cdp_cli.call_pipelined(
                        [
                            ("Page.removeScriptToEvaluateOnNewDocument", {"identifier": f"old-{t_idx}"}, sid),
                            (
                                "Page.addScriptToEvaluateOnNewDocument",
                                {"source": init_js, "worldName": "__sessfork_ls_isolated"},
                                sid,
                            ),
                        ]
                    )
                    cdp_cli.call_sequential(
                        "Runtime.evaluate",
                        {"expression": "localStorage.clear();" + init_js, "contextId": 100 + t_idx},
                        sid,
                    )

            def _after_layer2_diff_hot_reload_50_tabs() -> None:
                sid = "S_17"
                cdp_cli.call_pipelined(
                    [
                        ("Page.removeScriptToEvaluateOnNewDocument", {"identifier": "old-17"}, sid),
                        (
                            "Page.addScriptToEvaluateOnNewDocument",
                            {"source": init_js, "worldName": "__sessfork_ls_isolated"},
                            sid,
                        ),
                    ]
                )
                cdp_cli.call_sequential(
                    "Runtime.evaluate",
                    {"expression": "localStorage.clear();" + init_js, "contextId": 117},
                    sid,
                )

            hot_reload_before_ms = _time_p50_ms(_before_layer2_hot_reload_50_tabs, warmup=2, iters=15)
            hot_reload_after_ms = _time_p50_ms(_after_layer2_diff_hot_reload_50_tabs, warmup=3, iters=21)

            # 4. serve-api Session Setup & Hydration Pipelining (Sequential 10-RPC vs Pipelined Cold vs Warm Pool Pop)
            def _before_layer2_serve_api_setup() -> None:
                cdp_cli.call_sequential("Browser.getVersion", {})
                cdp_cli.call_sequential("Target.getTargets", {})
                cdp_cli.call_sequential("Target.attachToTarget", {"targetId": "T1", "flatten": True})
                cdp_cli.call_sequential("Page.enable", {}, "S1")
                cdp_cli.call_sequential("Runtime.enable", {}, "S1")
                cdp_cli.call_sequential("Storage.setCookies", {"cookies": cookie_batch})
                cdp_cli.call_sequential(
                    "Page.addScriptToEvaluateOnNewDocument",
                    {"source": init_js, "worldName": "__sessfork_ls_isolated"},
                    "S1",
                )
                cdp_cli.call_sequential("Emulation.setTimezoneOverride", {"timezoneId": "Asia/Singapore"}, "S1")
                cdp_cli.call_sequential("Emulation.setLocaleOverride", {"locale": "zh-CN"}, "S1")
                cdp_cli.call_sequential(
                    "Emulation.setGeolocationOverride",
                    {"latitude": 1.3521, "longitude": 103.8198, "accuracy": 50.0},
                    "S1",
                )

            def _after_layer2_serve_api_cold_pipelined() -> None:
                cdp_cli.call_sequential("Browser.getVersion", {})
                cdp_cli.call_sequential("Target.getTargets", {})
                cdp_cli.call_sequential("Target.attachToTarget", {"targetId": "T1", "flatten": True})
                cdp_cli.call_pipelined(
                    [
                        ("Page.enable", {}, "S1"),
                        ("Runtime.enable", {}, "S1"),
                    ]
                )
                cdp_cli.call_pipelined(
                    [
                        ("Storage.setCookies", {"cookies": cookie_batch}, None),
                        (
                            "Page.addScriptToEvaluateOnNewDocument",
                            {"source": init_js, "worldName": "__sessfork_ls_isolated"},
                            "S1",
                        ),
                        ("Emulation.setTimezoneOverride", {"timezoneId": "Asia/Singapore"}, "S1"),
                        ("Emulation.setLocaleOverride", {"locale": "zh-CN"}, "S1"),
                        (
                            "Emulation.setGeolocationOverride",
                            {"latitude": 1.3521, "longitude": 103.8198, "accuracy": 50.0},
                            "S1",
                        ),
                    ]
                )

            def _after_layer2_serve_api_warm_pool_pop() -> None:
                cdp_cli.call_pipelined(
                    [
                        ("Storage.setCookies", {"cookies": cookie_batch}, None),
                        (
                            "Page.addScriptToEvaluateOnNewDocument",
                            {"source": init_js, "worldName": "__sessfork_ls_isolated"},
                            "S1",
                        ),
                        ("Emulation.setTimezoneOverride", {"timezoneId": "Asia/Singapore"}, "S1"),
                        (
                            "Emulation.setGeolocationOverride",
                            {"latitude": 1.3521, "longitude": 103.8198, "accuracy": 50.0},
                            "S1",
                        ),
                    ]
                )

            api_ipc_seq_ms = _time_p50_ms(_before_layer2_serve_api_setup, warmup=3, iters=21)
            api_ipc_cold_pipe_ms = _time_p50_ms(_after_layer2_serve_api_cold_pipelined, warmup=3, iters=21)
            api_ipc_warm_pop_ms = _time_p50_ms(_after_layer2_serve_api_warm_pool_pop, warmup=3, iters=21)
        finally:
            cdp_cli.close()

        # 5. Exact MCP tools/list Payload & LLM Token Tax (--toolset full vs --toolset core)
        toolset_metrics = _parse_mcp_manifest_metrics()

        return {
            "status": "ALL_PASSED",
            "incremental_refresh_600_origins": {
                "v061_full_scan_p50_ms": round(v061_refresh_ms, 3),
                "layer1_indexed_p50_ms": round(layer1_refresh_ms, 3),
                "layer2_short_circuit_p50_ms": round(layer2_short_circuit_ms, 3),
                "layer2_cli_e2e_refresh_p50_ms": round(layer2_cli_refresh_ms, 3),
                "speedup_vs_layer1_x": round(layer1_refresh_ms / max(layer2_short_circuit_ms, 1e-6), 1),
                "speedup_vs_v061_x": round(v061_refresh_ms / max(layer2_short_circuit_ms, 1e-6), 1),
            },
            "state_write_elision_100_domains": {
                "state_bytes_each": len(encoded_large),
                "forced_dual_replace_p50_ms": round(forced_write_ms, 3),
                "layer2_elided_p50_ms": round(elided_write_ms, 3),
                "speedup_x": round(forced_write_ms / max(elided_write_ms, 1e-6), 1),
            },
            "differential_hot_reload_50_tabs": {
                "before_cdp_commands": 152,
                "after_cdp_commands": 3,
                "command_reduction_x": round(152 / 3, 1),
                "before_ipc_p50_ms": round(hot_reload_before_ms, 3),
                "after_ipc_p50_ms": round(hot_reload_after_ms, 3),
                "latency_speedup_x": round(hot_reload_before_ms / max(hot_reload_after_ms, 1e-6), 1),
            },
            "serve_api_hydration_ipc": {
                "before_sequential_rtts": 10,
                "after_cold_pipelined_rtts": 5,
                "after_warm_standby_rtts": 1,
                "before_ipc_p50_ms": round(api_ipc_seq_ms, 3),
                "cold_pipelined_ipc_p50_ms": round(api_ipc_cold_pipe_ms, 3),
                "warm_standby_ipc_p50_ms": round(api_ipc_warm_pop_ms, 3),
                "warm_vs_seq_ipc_speedup_x": round(api_ipc_seq_ms / max(api_ipc_warm_pop_ms, 1e-6), 1),
            },
            "mcp_core_toolset_schema": toolset_metrics,
        }


def main() -> int:
    metrics = run_layer2_benchmark_and_verify()
    print("=== sessfork Layer-2 Differential Equivalence & A/B Benchmark ===")
    print(json.dumps(metrics, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
