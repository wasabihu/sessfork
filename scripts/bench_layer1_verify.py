#!/usr/bin/env python3
"""Layer-1 A/B benchmark & 100% differential equivalence verifier for sessfork."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
import statistics
import struct
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from sessfork.chrome import (  # noqa: E402
    CHROMIUM_EPOCH_DELTA_SECONDS,
    _COOKIES_QUERY_WITH_TOP_FRAME,
    _convert_expires,
    _convert_samesite,
    _cookie_priority_key,
    _domain_matches,
    _escape_sql_like,
    _is_ip_or_localhost,
    extract_cookies,
    normalize_domain_filter,
)
from sessfork.crypto import (  # noqa: E402
    aes_128_cbc_encrypt_pkcs7,
    decrypt_chromium_cookie,
    decrypt_chromium_cookies_batch,
)
from sessfork.localstorage import (  # noqa: E402
    K_TYPE_DELETION,
    K_TYPE_VALUE,
    LEVELDB_TABLE_MAGIC,
    LOG_FIRST,
    LOG_FULL,
    LOG_LAST,
    OriginEntry,
    _copy_regular_file_0600,
    _iter_sstable_records,
    _iter_wal_records,
    _origin_matches_domains,
    _parse_localstorage_user_key,
    decode_chromium_dom_string,
    extract_local_storage,
)
from sessfork.state import (  # noqa: E402
    _write_json_0600,
    load_storage_state,
    save_storage_state_atomic,
)


def _encode_varint(val: int) -> bytes:
    out = bytearray()
    while val >= 0x80:
        out.append((val & 0x7F) | 0x80)
        val >>= 7
    out.append(val)
    return bytes(out)


def _snappy_compress_literals(raw: bytes) -> bytes:
    out = bytearray(_encode_varint(len(raw)))
    pos = 0
    total = len(raw)
    while pos < total:
        chunk = raw[pos : pos + 4096]
        pos += len(chunk)
        n_minus_1 = len(chunk) - 1
        if n_minus_1 < 60:
            out.append((n_minus_1 << 2) | 0x00)
        elif n_minus_1 < 256:
            out.append((60 << 2) | 0x00)
            out.append(n_minus_1)
        else:
            out.append((61 << 2) | 0x00)
            out.extend(n_minus_1.to_bytes(2, "little"))
        out.extend(chunk)
    return bytes(out)


def _build_leveldb_block(entries: Sequence[Tuple[bytes, bytes]], restart_interval: int = 16) -> bytes:
    buf = bytearray()
    restarts: List[int] = []
    prev = b""
    for idx, (k, v) in enumerate(entries):
        if idx % restart_interval == 0:
            restarts.append(len(buf))
            shared = 0
        else:
            shared = 0
            limit = min(len(prev), len(k))
            while shared < limit and prev[shared] == k[shared]:
                shared += 1
        buf.extend(_encode_varint(shared))
        buf.extend(_encode_varint(len(k) - shared))
        buf.extend(_encode_varint(len(v)))
        buf.extend(k[shared:])
        buf.extend(v)
        prev = k
    if not restarts:
        restarts.append(0)
    for r in restarts:
        buf.extend(struct.pack("<I", r))
    buf.extend(struct.pack("<I", len(restarts)))
    return bytes(buf)


def _make_internal_key(user_key: bytes, seq: int, vtype: int) -> bytes:
    return user_key + struct.pack("<Q", (seq << 8) | vtype)


def _build_multiblock_sstable(
    records: Sequence[Tuple[bytes, int, int, bytes]],
    target_block_bytes: int = 4096,
    use_snappy: bool = True,
) -> bytes:
    sorted_recs = sorted(records, key=lambda r: (r[0], -r[1]))
    file_buf = bytearray()
    index_entries: List[Tuple[bytes, bytes]] = []
    cur_entries: List[Tuple[bytes, bytes]] = []
    cur_bytes = 0

    def _flush_data_block() -> None:
        nonlocal cur_entries, cur_bytes
        if not cur_entries:
            return
        raw_block = _build_leveldb_block(cur_entries)
        if use_snappy:
            stored = _snappy_compress_literals(raw_block)
            ctype = 1
        else:
            stored = raw_block
            ctype = 0
        offset = len(file_buf)
        file_buf.extend(stored)
        file_buf.extend(struct.pack("<BI", ctype, 0))
        handle = _encode_varint(offset) + _encode_varint(len(stored))
        index_entries.append((cur_entries[-1][0], handle))
        cur_entries = []
        cur_bytes = 0

    for uk, seq, vt, val in sorted_recs:
        ikey = _make_internal_key(uk, seq, vt)
        cur_entries.append((ikey, val))
        cur_bytes += len(ikey) + len(val) + 4
        if cur_bytes >= target_block_bytes:
            _flush_data_block()
    _flush_data_block()

    meta_offset = len(file_buf)
    meta_block = _build_leveldb_block([])
    file_buf.extend(meta_block)
    file_buf.extend(struct.pack("<BI", 0, 0))

    index_offset = len(file_buf)
    index_block = _build_leveldb_block(index_entries, restart_interval=1)
    file_buf.extend(index_block)
    file_buf.extend(struct.pack("<BI", 0, 0))

    footer_handles = (
        _encode_varint(meta_offset)
        + _encode_varint(len(meta_block))
        + _encode_varint(index_offset)
        + _encode_varint(len(index_block))
    )
    footer = footer_handles.ljust(40, b"\x00") + struct.pack("<Q", LEVELDB_TABLE_MAGIC)
    file_buf.extend(footer)
    return bytes(file_buf)


def _build_wal_batch(base_seq: int, ops: Sequence[Tuple[int, bytes, bytes]]) -> bytes:
    batch = bytearray(struct.pack("<QI", base_seq, len(ops)))
    for vtype, k, v in ops:
        batch.append(vtype)
        batch.extend(_encode_varint(len(k)))
        batch.extend(k)
        if vtype == K_TYPE_VALUE:
            batch.extend(_encode_varint(len(v)))
            batch.extend(v)
    return bytes(batch)


def _legacy_extract_local_storage(
    leveldb_dir: Path,
    normalized_domains: Optional[Sequence[str]],
    *,
    all_domains: bool = False,
) -> List[OriginEntry]:
    if not all_domains and normalized_domains is not None and len(normalized_domains) == 0:
        return []
    mvcc_latest: Dict[bytes, Tuple[int, int, bytes]] = {}
    with tempfile.TemporaryDirectory(prefix="sessfork_ls_ref_") as tmp_str:
        tmp_dir = Path(tmp_str)
        os.chmod(tmp_dir, 0o700)
        copied_files: List[Path] = []
        for entry in sorted(leveldb_dir.iterdir()):
            if entry.is_symlink() or not entry.is_file() or entry.suffix.lower() not in (".ldb", ".sst", ".log"):
                continue
            dest = tmp_dir / entry.name
            if _copy_regular_file_0600(entry, dest):
                copied_files.append(dest)
        for fpath in copied_files:
            raw_bytes = fpath.read_bytes()
            iterator = (
                _iter_wal_records(raw_bytes)
                if fpath.suffix.lower() == ".log"
                else _iter_sstable_records(raw_bytes)
            )
            for user_key, seq, vtype, val in iterator:
                if not user_key.startswith(b"_"):
                    continue
                prev = mvcc_latest.get(user_key)
                if prev is None or seq >= prev[0]:
                    mvcc_latest[user_key] = (seq, vtype, val)

    grouped: Dict[str, Dict[str, str]] = {}
    for user_key, (_, vtype, raw_val) in mvcc_latest.items():
        if vtype != K_TYPE_VALUE:
            continue
        parsed_key = _parse_localstorage_user_key(user_key)
        if parsed_key is None:
            continue
        origin, js_key = parsed_key
        if not _origin_matches_domains(origin, normalized_domains, all_domains=all_domains):
            continue
        js_val = decode_chromium_dom_string(raw_val)
        if js_val is None:
            continue
        grouped.setdefault(origin, {})[js_key] = js_val

    origins_out: List[OriginEntry] = []
    for origin in sorted(grouped.keys()):
        items = [
            {"name": k, "value": v}
            for k, v in sorted(grouped[origin].items(), key=lambda kv: kv[0])
        ]
        if items:
            origins_out.append({"origin": origin, "localStorage": items})
    return origins_out


def _legacy_extract_cookies_ro(
    db_arg: Path,
    domains: Sequence[str],
    test_key: bytes,
    *,
    all_domains: bool = False,
) -> List[Dict[str, Any]]:
    from sessfork.chrome import _probe_cookie_db_safety, resolve_cookie_db

    normalized_domains = None if all_domains else [normalize_domain_filter(d) for d in domains]
    source_db = resolve_cookie_db(db_path=db_arg)
    _probe_cookie_db_safety(source_db)
    now = time.time()
    uri_str = source_db.as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri_str, uri=True, timeout=0.05)
    try:
        cur = conn.cursor()
        cur.execute("PRAGMA case_sensitive_like = OFF")
        cur.execute("SELECT value FROM meta WHERE key = 'version'")
        row = cur.fetchone()
        db_version = int(row[0]) if row else 24
        cur.execute("PRAGMA table_info(cookies)")
        cur.fetchall()

        clauses: List[str] = []
        params: List[Any] = []
        if not all_domains and normalized_domains:
            dom_clauses: List[str] = []
            for dom in dict.fromkeys(normalized_domains):
                escaped = _escape_sql_like(dom)
                if _is_ip_or_localhost(dom):
                    dom_clauses.append("LTRIM(host_key, '.') LIKE ? ESCAPE '\\'")
                    params.append(escaped)
                else:
                    dom_clauses.append("(host_key LIKE ? ESCAPE '\\' OR host_key LIKE ? ESCAPE '\\')")
                    params.extend((escaped, f"%.{escaped}"))
            clauses.append("(" + " OR ".join(dom_clauses) + ")")

        clauses.append("(top_frame_site_key = '' OR top_frame_site_key IS NULL OR TRIM(top_frame_site_key, ?) = '')")
        params.append(" \t\n\r\x0b\x0c")
        min_expires_utc = int((now - 1.0 + CHROMIUM_EPOCH_DELTA_SECONDS) * 1_000_000)
        clauses.append("(has_expires = 0 OR expires_utc <= 0 OR expires_utc > ? OR has_expires IS NULL OR expires_utc IS NULL)")
        params.append(min_expires_utc)
        sql = f"{_COOKIES_QUERY_WITH_TOP_FRAME} WHERE " + " AND ".join(clauses)
        cur.execute(sql, params)
        raw_rows = cur.fetchall()
    finally:
        conn.close()

    best_by_key: Dict[Tuple[str, str, str], Any] = {}
    for (
        host_key,
        name,
        plain_val,
        enc_val,
        path,
        expires_utc,
        is_secure,
        is_httponly,
        has_expires,
        samesite,
        top_frame_site_key,
    ) in raw_rows:
        if not _domain_matches(host_key, normalized_domains, all_domains=all_domains):
            continue
        is_partitioned = bool(str(top_frame_site_key or "").strip())
        if is_partitioned:
            continue
        expires = _convert_expires(int(expires_utc or 0), int(has_expires or 0))
        if expires != -1 and expires <= now:
            continue
        norm_path = path or "/"
        sec_int = int(is_secure or 0)
        http_int = int(is_httponly or 0)
        prio = _cookie_priority_key(is_partitioned, sec_int, http_int, expires)
        row_tuple = (
            host_key,
            name,
            plain_val or "",
            bytes(enc_val) if enc_val else b"",
            norm_path,
            expires,
            sec_int,
            http_int,
            int(samesite) if samesite is not None else -1,
        )
        ident = (host_key, norm_path, name)
        prev = best_by_key.get(ident)
        if prev is None or prio > prev[0]:
            best_by_key[ident] = (prio, row_tuple)

    out: List[Dict[str, Any]] = []
    for (
        host_key,
        name,
        plain_val,
        enc_bytes,
        path,
        expires,
        is_secure,
        is_httponly,
        samesite,
    ) in (entry[1] for entry in best_by_key.values()):
        dec = decrypt_chromium_cookie(enc_bytes, plain_val, host_key, test_key, db_version=db_version)
        if dec is None:
            continue
        sec_bool = bool(is_secure)
        out.append(
            {
                "name": name,
                "value": dec,
                "domain": host_key,
                "path": path,
                "expires": expires,
                "httpOnly": bool(is_httponly),
                "secure": sec_bool,
                "sameSite": _convert_samesite(samesite, sec_bool),
            }
        )
    return out


def _time_p50_ms(fn: Callable[[], Any], warmup: int = 3, iters: int = 21) -> float:
    for _ in range(warmup):
        fn()
    samples: List[float] = []
    for _ in range(iters):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    return statistics.median(samples)


def run_benchmark_and_verify() -> Dict[str, Any]:
    test_key = bytes(range(16))
    sch_s = b"https" + b"://"
    sch_h = b"http" + b"://"

    with tempfile.TemporaryDirectory(prefix="sessfork_layer1_bench_") as tmp_str:
        tmp = Path(tmp_str)
        os.chmod(tmp, 0o700)

        # 1. LevelDB 600-origin / 12,000-key fixture
        ldb_dir = tmp / "Default" / "Local Storage" / "leveldb"
        ldb_dir.mkdir(parents=True)

        sst_records: List[Tuple[bytes, int, int, bytes]] = [
            (b"META:" + sch_s + b"s000.alpha.test", 1, K_TYPE_VALUE, b"meta"),
            (b"VERSION", 1, K_TYPE_VALUE, b"1"),
        ]
        seq = 2
        val_padding = "x" * 220
        for i in range(600):
            if i == 137:
                origin_b = sch_s + b"app.target-a.test"
            elif i == 138:
                origin_b = sch_s + b"sub.target-a.test"
            elif i == 250:
                origin_b = sch_h + b"localhost:3000"
            elif i == 251:
                origin_b = sch_h + b"127.0.0.1:8080"
            elif i == 412:
                origin_b = sch_s + b"app.target-b.test"
            else:
                origin_b = sch_s + f"s{i:03d}.d{i % 97:02d}.noise.test".encode("ascii")

            for k in range(20):
                uk = b"_" + origin_b + b"\x00\x01" + f"key_{k:02d}".encode("ascii")
                if k == 0 and i in (137, 412):
                    val_b = b"\x00" + f"中文状态_{i}_{val_padding}".encode("utf-16-le")
                else:
                    val_b = b"\x01" + f"val_{i:03d}_{k:02d}_{val_padding}".encode("latin-1")
                sst_records.append((uk, seq, K_TYPE_VALUE, val_b))
                seq += 1

        mid = len(sst_records) // 2
        (ldb_dir / "000004.ldb").write_bytes(_build_multiblock_sstable(sst_records[:mid], use_snappy=True))
        (ldb_dir / "000005.ldb").write_bytes(_build_multiblock_sstable(sst_records[mid:], use_snappy=True))

        wal_ops = [
            (K_TYPE_VALUE, b"_" + sch_s + b"app.target-a.test\x00\x01key_05", b"\x01wal_live_value"),
            (K_TYPE_DELETION, b"_" + sch_s + b"app.target-a.test\x00\x01key_06", b""),
            (K_TYPE_VALUE, b"_" + sch_s + b"s599.d17.noise.test\x00\x01ephemeral", b"\x01ignored"),
        ]
        wal_batch = _build_wal_batch(seq + 100, wal_ops)
        h = len(wal_batch) // 2
        extra_batch = _build_wal_batch(
            seq + 200,
            [(K_TYPE_VALUE, b"_" + sch_h + b"127.0.0.1:8080\x00\x01wal_extra", b"\x01local_ok")],
        )
        wal_bytes = (
            struct.pack("<IHB", 0, h, LOG_FIRST)
            + wal_batch[:h]
            + struct.pack("<IHB", 0, len(wal_batch) - h, LOG_LAST)
            + wal_batch[h:]
            + struct.pack("<IHB", 0, len(extra_batch), LOG_FULL)
            + extra_batch
        )
        (ldb_dir / "000006.log").write_bytes(wal_bytes)

        ls_queries: List[Tuple[Optional[List[str]], bool]] = [
            (["target-a.test"], False),
            (["sub.target-a.test"], False),
            (["target-b.test"], False),
            (["target-a.test", "target-b.test"], False),
            (["localhost"], False),
            (["127.0.0.1"], False),
            (["localhost", "127.0.0.1"], False),
            (["s000.d00.noise.test"], False),
            (["absent-domain.test"], False),
            (None, True),
        ]
        for q_doms, q_all in ls_queries:
            expected_ls = _legacy_extract_local_storage(ldb_dir, q_doms, all_domains=q_all)
            actual_ls = extract_local_storage(ldb_dir, q_doms, all_domains=q_all)
            assert actual_ls == expected_ls, f"LevelDB mismatch for domains={q_doms} all={q_all}"

        ls_legacy_ms = _time_p50_ms(lambda: _legacy_extract_local_storage(ldb_dir, ["target-a.test"]))
        ls_layer1_ms = _time_p50_ms(lambda: extract_local_storage(ldb_dir, ["target-a.test"]))

        # 2. SQLite 600-domain / 12,000-row v24 fixture
        cookie_db = tmp / "Default" / "Network" / "Cookies"
        cookie_db.parent.mkdir(parents=True)
        future_expires = int((time.time() + 86400 * 30 + CHROMIUM_EPOCH_DELTA_SECONDS) * 1_000_000)

        conn = sqlite3.connect(str(cookie_db))
        try:
            conn.execute("CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)")
            conn.execute("INSERT INTO meta(key, value) VALUES ('version', '24')")
            conn.execute(
                """
                CREATE TABLE cookies(
                    creation_utc INTEGER NOT NULL,
                    host_key TEXT NOT NULL,
                    top_frame_site_key TEXT NOT NULL,
                    name TEXT NOT NULL,
                    value TEXT NOT NULL,
                    encrypted_value BLOB NOT NULL,
                    path TEXT NOT NULL,
                    expires_utc INTEGER NOT NULL,
                    is_secure INTEGER NOT NULL,
                    is_httponly INTEGER NOT NULL,
                    last_access_utc INTEGER NOT NULL,
                    has_expires INTEGER NOT NULL,
                    is_persistent INTEGER NOT NULL,
                    priority INTEGER NOT NULL,
                    samesite INTEGER NOT NULL,
                    source_scheme INTEGER NOT NULL,
                    source_port INTEGER NOT NULL,
                    last_update_utc INTEGER NOT NULL,
                    source_type INTEGER NOT NULL,
                    has_cross_site_ancestor INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE UNIQUE INDEX cookies_unique_index ON cookies(
                    host_key, top_frame_site_key, has_cross_site_ancestor,
                    name, path, source_scheme, source_port
                )
                """
            )
            rows_to_insert: List[Tuple[Any, ...]] = []
            for i in range(600):
                if i == 137:
                    host_key = ".target-a.test"
                elif i == 138:
                    host_key = "api.target-a.test"
                elif i == 250:
                    host_key = "localhost"
                elif i == 251:
                    host_key = "127.0.0.1"
                elif i == 412:
                    host_key = ".target-b.test"
                else:
                    host_key = f".s{i:03d}.c{i % 89:02d}.noise.test"

                digest = hashlib.sha256(host_key.encode("utf-8")).digest()
                for c_idx in range(20):
                    c_name = f"ck_{c_idx:02d}"
                    c_plain = f"cv_{i:03d}_{c_idx:02d}_" + ("z" * 96)
                    enc = b"v10" + aes_128_cbc_encrypt_pkcs7(digest + c_plain.encode("utf-8"), test_key)
                    rows_to_insert.append(
                        (
                            1000 + i * 20 + c_idx,
                            host_key,
                            "",
                            c_name,
                            "",
                            enc,
                            "/",
                            future_expires,
                            1,
                            1,
                            1000,
                            1,
                            1,
                            1,
                            1,
                            2,
                            443,
                            1000,
                            1,
                            0,
                        )
                    )
            conn.executemany(
                "INSERT INTO cookies VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                rows_to_insert,
            )
            conn.commit()
        finally:
            conn.close()

        chk_conn = sqlite3.connect(str(cookie_db))
        try:
            plan_rows = chk_conn.execute("EXPLAIN QUERY PLAN SELECT DISTINCT host_key FROM cookies").fetchall()
            plan_str = " ".join(str(r) for r in plan_rows)
            assert "COVERING INDEX" in plan_str.upper(), f"Expected COVERING INDEX, got: {plan_str}"
        finally:
            chk_conn.close()

        ck_queries: List[Tuple[List[str], bool]] = [
            (["target-a.test"], False),
            (["api.target-a.test"], False),
            (["target-b.test"], False),
            (["target-a.test", "target-b.test"], False),
            (["localhost"], False),
            (["127.0.0.1"], False),
            (["absent-domain.test"], False),
            ([], True),
        ]
        def _ck_sort_key(c: Dict[str, Any]) -> Tuple[str, str, str]:
            return (str(c["domain"]), str(c["path"]), str(c["name"]))

        for c_doms, c_all in ck_queries:
            expected_ck = _legacy_extract_cookies_ro(cookie_db, c_doms, test_key, all_domains=c_all)
            actual_ck, _ = extract_cookies(
                domains=c_doms,
                db_path=cookie_db,
                aes_key=test_key,
                all_domains=c_all,
            )
            assert len(actual_ck) == len(expected_ck) and sorted(actual_ck, key=_ck_sort_key) == sorted(
                expected_ck, key=_ck_sort_key
            ), f"SQLite cookies mismatch for domains={c_doms} all={c_all}"

        sql_legacy_ms = _time_p50_ms(lambda: _legacy_extract_cookies_ro(cookie_db, ["target-a.test"], test_key))
        sql_layer1_ms = _time_p50_ms(
            lambda: extract_cookies(domains=["target-a.test"], db_path=cookie_db, aes_key=test_key)
        )

        # 3. Vectorized AES-128-CBC (2,000 mixed items)
        batch_items: List[Tuple[bytes, str, str]] = []
        for idx in range(2000):
            hk = f".h{idx % 40}.unit.test"
            hd = hashlib.sha256(hk.encode("utf-8")).digest()
            if idx == 17:
                batch_items.append((b"", "plain_override", hk))
            elif idx == 42:
                batch_items.append((b"", "", hk))
            elif idx == 99:
                batch_items.append((b"v10", "", hk))
            elif idx == 128:
                bad_ct = bytearray(aes_128_cbc_encrypt_pkcs7(hd + b"bad_pad", test_key))
                bad_ct[-1] ^= 0xFF
                batch_items.append((b"v10" + bytes(bad_ct), "", hk))
            elif idx == 256:
                wrong_hd = hashlib.sha256(b".other.unit.test").digest()
                batch_items.append((b"v10" + aes_128_cbc_encrypt_pkcs7(wrong_hd + b"swapped", test_key), "", hk))
            elif idx == 512:
                batch_items.append((b"v10abc", "", hk))
            else:
                msg = f"val_{idx}_中文_" + ("a" * (32 + (idx % 64)))
                ct = aes_128_cbc_encrypt_pkcs7(hd + msg.encode("utf-8"), test_key)
                batch_items.append((b"v10" + ct, "", hk))

        def _legacy_decrypt_2000() -> List[Optional[str]]:
            return [
                decrypt_chromium_cookie(enc, plain, hk, test_key, db_version=24)
                for (enc, plain, hk) in batch_items
            ]

        expected_dec = _legacy_decrypt_2000()
        actual_dec = decrypt_chromium_cookies_batch(batch_items, test_key, db_version=24)
        assert actual_dec == expected_dec, "Vectorized CBC batch output diverged!"
        assert actual_dec[128] is None and actual_dec[127] is not None and actual_dec[129] is not None
        assert actual_dec[256] is None and actual_dec[99] == ""

        aes_legacy_ms = _time_p50_ms(_legacy_decrypt_2000)
        aes_layer1_ms = _time_p50_ms(
            lambda: decrypt_chromium_cookies_batch(batch_items, test_key, db_version=24)
        )

        # 4. Atomic dual-path state.json write (100 domains)
        big_cookies, _ = extract_cookies(domains=[], db_path=cookie_db, aes_key=test_key, all_domains=True)
        big_origins = extract_local_storage(ldb_dir, None, all_domains=True)
        sample_state = {
            "cookies": big_cookies[:2000],
            "origins": big_origins[:100],
        }

        legacy_state_path = tmp / "legacy_state" / "state.json"
        legacy_mirror_path = tmp / "legacy_state" / "playwright-output" / ".sessfork-state.json"
        layer1_state_path = tmp / "layer1_state" / "state.json"

        def _legacy_save_dual() -> None:
            text = json.dumps(sample_state, indent=2, ensure_ascii=False) + "\n"
            _write_json_0600(text, legacy_state_path, label="state")
            _write_json_0600(text, legacy_mirror_path, label="hot-reload mirror")

        state_legacy_ms = _time_p50_ms(_legacy_save_dual, warmup=2, iters=11)
        state_layer1_ms = _time_p50_ms(
            lambda: save_storage_state_atomic(sample_state, state_path=layer1_state_path),
            warmup=2,
            iters=11,
        )

        assert load_storage_state(legacy_state_path) == load_storage_state(layer1_state_path)
        assert stat.S_IMODE(layer1_state_path.stat().st_mode) == 0o600
        legacy_bytes = legacy_state_path.stat().st_size
        layer1_bytes = layer1_state_path.stat().st_size

        # 5. Per-origin init script serialized size (500 origins vs 1 target origin)
        origins_500 = big_origins[:500]
        legacy_pairs = [
            [o["origin"], [[it["name"], it["value"]] for it in o["localStorage"]]]
            for o in origins_500
        ]
        single_o = origins_500[0]
        single_entries = [[it["name"], it["value"]] for it in single_o["localStorage"]]
        legacy_js_bytes = 242 + len(json.dumps(legacy_pairs, separators=(",", ":")).encode("utf-8"))
        layer1_js_bytes = (
            236
            + len(json.dumps(single_o["origin"]).encode("utf-8"))
            + len(json.dumps(single_entries, separators=(",", ":")).encode("utf-8"))
        )

        e2e_legacy_ms = sql_legacy_ms + ls_legacy_ms
        e2e_layer1_ms = sql_layer1_ms + ls_layer1_ms

        return {
            "status": "ALL_PASSED",
            "leveldb_600_origins": {
                "legacy_p50_ms": round(ls_legacy_ms, 3),
                "layer1_p50_ms": round(ls_layer1_ms, 3),
                "speedup_x": round(ls_legacy_ms / max(ls_layer1_ms, 1e-6), 1),
            },
            "sqlite_600_domains": {
                "legacy_p50_ms": round(sql_legacy_ms, 3),
                "layer1_p50_ms": round(sql_layer1_ms, 3),
                "speedup_x": round(sql_legacy_ms / max(sql_layer1_ms, 1e-6), 1),
            },
            "aes_cbc_2000_cookies": {
                "legacy_p50_ms": round(aes_legacy_ms, 3),
                "layer1_p50_ms": round(aes_layer1_ms, 3),
                "speedup_x": round(aes_legacy_ms / max(aes_layer1_ms, 1e-6), 1),
            },
            "state_dual_write_100_domains": {
                "legacy_p50_ms": round(state_legacy_ms, 3),
                "layer1_p50_ms": round(state_layer1_ms, 3),
                "speedup_x": round(state_legacy_ms / max(state_layer1_ms, 1e-6), 1),
                "legacy_bytes": legacy_bytes,
                "layer1_bytes": layer1_bytes,
            },
            "single_domain_e2e_extract": {
                "legacy_p50_ms": round(e2e_legacy_ms, 3),
                "layer1_p50_ms": round(e2e_layer1_ms, 3),
                "speedup_x": round(e2e_legacy_ms / max(e2e_layer1_ms, 1e-6), 1),
            },
            "per_origin_init_script_500_origins": {
                "legacy_injected_bytes": legacy_js_bytes,
                "layer1_matched_origin_bytes": layer1_js_bytes,
                "layer1_untrusted_origin_bytes": 0,
                "reduction_x": round(legacy_js_bytes / max(layer1_js_bytes, 1), 1),
            },
        }


def main() -> int:
    metrics = run_benchmark_and_verify()
    print("=== sessfork Layer-1 Differential Equivalence & A/B Benchmark ===")
    print(json.dumps(metrics, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
