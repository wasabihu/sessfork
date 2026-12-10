"""Unit tests for LevelDB LocalStorage parsing and Playwright origins state merging."""

from __future__ import annotations

import json
import os
import struct
import tempfile
import unittest
from pathlib import Path

from sessfork.cli import main
from sessfork.localstorage import (
    K_TYPE_DELETION,
    K_TYPE_VALUE,
    LEVELDB_TABLE_MAGIC,
    LOG_FIRST,
    LOG_FULL,
    LOG_LAST,
    LOG_MIDDLE,
    MAX_SNAPPY_UNCOMPRESSED_BYTES,
    MAX_WAL_BATCH_BYTES,
    LevelDBFormatError,
    _iter_block_entries,
    _iter_wal_records,
    _origin_matches_domains,
    _parse_localstorage_user_key,
    extract_local_storage,
    snappy_decompress,
)
from sessfork.state import clear_state, load_storage_state, summarize_state, upsert_session_state


def _encode_varint(val: int) -> bytes:
    out = bytearray()
    while val >= 0x80:
        out.append((val & 0x7F) | 0x80)
        val >>= 7
    out.append(val)
    return bytes(out)


def _snappy_literal_plus_copy(prefix: bytes, repeat_offset: int, repeat_len: int) -> bytes:
    total_len = len(prefix) + repeat_len
    stream = bytearray(_encode_varint(total_len))
    lit_tag = ((len(prefix) - 1) << 2) | 0x00
    stream.append(lit_tag)
    stream.extend(prefix)
    copy_tag = (((repeat_len - 4) & 0x07) << 2) | 0x01 | (((repeat_offset >> 8) & 0x07) << 5)
    stream.append(copy_tag)
    stream.append(repeat_offset & 0xFF)
    return bytes(stream)


def _build_block(entries: list[tuple[bytes, bytes]]) -> bytes:
    buf = bytearray()
    prev = b""
    for k, v in entries:
        shared = 0
        max_sh = min(len(prev), len(k))
        while shared < max_sh and prev[shared] == k[shared]:
            shared += 1
        buf.extend(_encode_varint(shared))
        buf.extend(_encode_varint(len(k) - shared))
        buf.extend(_encode_varint(len(v)))
        buf.extend(k[shared:])
        buf.extend(v)
        prev = k
    buf.extend(struct.pack("<II", 0, 1))
    return bytes(buf)


def _make_internal_key(user_key: bytes, seq: int, vtype: int) -> bytes:
    return user_key + struct.pack("<Q", (seq << 8) | vtype)


def _build_sstable(records: list[tuple[bytes, int, int, bytes]], use_snappy: bool = False) -> bytes:
    data_entries = [(_make_internal_key(uk, seq, vt), val) for uk, seq, vt, val in records]
    raw_data_block = _build_block(data_entries)

    if use_snappy:
        # Compress raw_data_block as a single Snappy literal stream
        comp = bytearray(_encode_varint(len(raw_data_block)))
        n = len(raw_data_block) - 1
        if n < 60:
            comp.append((n << 2) | 0x00)
        else:
            comp.append((60 << 2) | 0x00)
            comp.append(n & 0xFF)
        comp.extend(raw_data_block)
        stored_data = bytes(comp)
        ctype = 1
    else:
        stored_data = raw_data_block
        ctype = 0

    file_buf = bytearray(stored_data)
    file_buf.extend(struct.pack("<BI", ctype, 0))

    meta_offset = len(file_buf)
    meta_block = _build_block([])
    file_buf.extend(meta_block)
    file_buf.extend(struct.pack("<BI", 0, 0))

    index_offset = len(file_buf)
    handle = _encode_varint(0) + _encode_varint(len(stored_data))
    last_key = data_entries[-1][0] if data_entries else b"z"
    index_block = _build_block([(last_key, handle)])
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


def _build_wal_batch(base_seq: int, ops: list[tuple[int, bytes, bytes]]) -> bytes:
    batch = bytearray(struct.pack("<QI", base_seq, len(ops)))
    for vtype, k, v in ops:
        batch.append(vtype)
        batch.extend(_encode_varint(len(k)))
        batch.extend(k)
        if vtype == K_TYPE_VALUE:
            batch.extend(_encode_varint(len(v)))
            batch.extend(v)
    return bytes(batch)


class LocalStorageTestSuite(unittest.TestCase):
    def test_snappy_backreference_and_rle(self) -> None:
        compressed = _snappy_literal_plus_copy(b"abcdef", repeat_offset=6, repeat_len=6)
        self.assertEqual(snappy_decompress(compressed), b"abcdefabcdef")

        rle_stream = _snappy_literal_plus_copy(b"x", repeat_offset=1, repeat_len=5)
        self.assertEqual(snappy_decompress(rle_stream), b"xxxxxx")

    def test_sstable_and_wal_mvcc_tombstone_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ldb_dir = Path(tmp) / "Default" / "Local Storage" / "leveldb"
            ldb_dir.mkdir(parents=True)

            k_theme = b"_https://app.linear.app\x00\x01ui_theme"
            k_stale = b"_https://app.linear.app\x00\x01temp_draft"
            k_utf16 = b"_https://app.linear.app\x00\x00" + "语言".encode("utf-16-le")
            k_other = b"_https://other.site\x00\x01mode"

            sst_bytes = _build_sstable(
                [
                    (k_utf16, 1, K_TYPE_VALUE, b"\x00" + "中文界面".encode("utf-16-le")),
                    (k_stale, 2, K_TYPE_VALUE, b"\x01old_draft"),
                    (k_theme, 3, K_TYPE_VALUE, b"\x01light"),
                    (k_other, 4, K_TYPE_VALUE, b"\x01compact"),
                ],
                use_snappy=True,
            )
            (ldb_dir / "000005.ldb").write_bytes(sst_bytes)

            # WAL overrides ui_theme -> dark (seq 10) and deletes temp_draft via tombstone (seq 11)
            wal_batch = _build_wal_batch(
                10,
                [
                    (K_TYPE_VALUE, k_theme, b"\x01dark"),
                    (K_TYPE_DELETION, k_stale, b""),
                ],
            )
            half = len(wal_batch) // 2
            rec1 = struct.pack("<IHB", 0, half, LOG_FIRST) + wal_batch[:half]
            rec2 = struct.pack("<IHB", 0, len(wal_batch) - half, LOG_LAST) + wal_batch[half:]
            (ldb_dir / "000006.log").write_bytes(rec1 + rec2)

            origins = extract_local_storage(ldb_dir, ["linear.app"])
            self.assertEqual(len(origins), 1)
            self.assertEqual(origins[0]["origin"], "https://app.linear.app")
            kv = {item["name"]: item["value"] for item in origins[0]["localStorage"]}
            self.assertEqual(kv, {"ui_theme": "dark", "语言": "中文界面"})
            self.assertNotIn("temp_draft", kv)

            # End-to-end CLI --no-cookies test + redacted summary + clear
            state_file = Path(tmp) / "state.json"
            rc = main(
                [
                    "linear.app",
                    "--no-cookies",
                    "--leveldb-path",
                    str(ldb_dir),
                    "--state-file",
                    str(state_file),
                    "--target",
                    "none",
                ]
            )
            self.assertEqual(rc, 0)

            loaded = load_storage_state(state_file)
            self.assertEqual(len(loaded["origins"]), 1)

            summary = summarize_state(state_file)
            self.assertEqual(summary["total_local_storage_keys"], 2)
            self.assertNotIn("中文界面", json.dumps(summary, ensure_ascii=False))

            _, _, rem_o, left_o = clear_state(["linear.app"], state_path=state_file)
            self.assertEqual(rem_o, 1)
            self.assertEqual(left_o, 0)

    def test_symlinked_leveldb_files_are_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            secret_sst = tmp_path / "outside.ldb"
            secret_sst.write_bytes(
                _build_sstable([(b"_https://evil.example\x00\x01token", 1, K_TYPE_VALUE, b"\x01leaked")])
            )
            ldb_dir = tmp_path / "leveldb"
            ldb_dir.mkdir()
            os.symlink(secret_sst, ldb_dir / "000001.ldb")

            origins = extract_local_storage(ldb_dir, ["evil.example"])
            self.assertEqual(origins, [])

    def test_leveldb_adversarial_bounds_userinfo_and_ip_match(self) -> None:
        # 1. Reject declared uncompressed length exceeding MAX_SNAPPY_UNCOMPRESSED_BYTES
        huge_varint = _encode_varint(MAX_SNAPPY_UNCOMPRESSED_BYTES + 1) + b"\x00A"
        with self.assertRaises(LevelDBFormatError):
            snappy_decompress(huge_varint)

        # 2. Reject copy output overflowing declared expected_len
        overflow_stream = _snappy_literal_plus_copy(b"abc", repeat_offset=3, repeat_len=5)
        # Corrupt declared expected_len down to 4 while payload emits 8 bytes
        bad_stream = _encode_varint(4) + overflow_stream[1:]
        with self.assertRaises(LevelDBFormatError):
            snappy_decompress(bad_stream)

        # 3. Block entry prefix compression with shared > len(prev_key) must not corrupt key
        malformed_block = _encode_varint(99) + _encode_varint(1) + _encode_varint(1) + b"ab" + struct.pack("<II", 0, 1)
        self.assertEqual(list(_iter_block_entries(malformed_block)), [])

        # 4. Oversized fragmented WAL batch is dropped cleanly instead of unbounded buffering
        chunk = b"x" * 32000
        records = bytearray(struct.pack("<IHB", 0, len(chunk), LOG_FIRST) + chunk)
        mid_needed = (MAX_WAL_BATCH_BYTES // len(chunk)) + 1
        for _ in range(mid_needed):
            records.extend(struct.pack("<IHB", 0, len(chunk), LOG_MIDDLE) + chunk)
        records.extend(struct.pack("<IHB", 0, 4, LOG_LAST) + b"tail")
        self.assertEqual(list(_iter_wal_records(bytes(records))), [])

        # 5. Reject embedded userinfo in origin key and dot-suffix matching on IP/localhost
        self.assertIsNone(_parse_localstorage_user_key(b"_https://user:pass@example.com\x00\x01k"))
        self.assertFalse(_origin_matches_domains("https://evil.127.0.0.1", ["127.0.0.1"]))
        self.assertFalse(_origin_matches_domains("https://evil.localhost", ["localhost"]))
        self.assertTrue(_origin_matches_domains("http://127.0.0.1:8080", ["127.0.0.1"]))

    def test_layer1_batch_cbc_and_multiblock_pruning(self) -> None:
        import hashlib
        from sessfork.crypto import (
            aes_128_cbc_encrypt_pkcs7,
            decrypt_chromium_cookie,
            decrypt_chromium_cookies_batch,
        )

        key = bytes(range(16))
        host = ".unit.test"
        hd = hashlib.sha256(host.encode("utf-8")).digest()
        ok_blob = b"v10" + aes_128_cbc_encrypt_pkcs7(hd + b"hello_batch", key)
        bad_ct = bytearray(aes_128_cbc_encrypt_pkcs7(hd + b"broken", key))
        bad_ct[-1] ^= 0x55
        bad_blob = b"v10" + bytes(bad_ct)

        items = [
            (ok_blob, "", host),
            (bad_blob, "", host),
            (b"v10", "", host),
            (b"", "plain_val", host),
            (ok_blob, "", ".other.test"),
        ]
        batch_out = decrypt_chromium_cookies_batch(items, key, db_version=24)
        single_out = [
            decrypt_chromium_cookie(enc, plain, hk, key, db_version=24)
            for (enc, plain, hk) in items
        ]
        self.assertEqual(batch_out, single_out)
        self.assertEqual(batch_out, ["hello_batch", None, "", "plain_val", None])

    def test_layer2_write_elision_and_incremental_refresh(self) -> None:
        import stat
        import time
        from unittest import mock

        from sessfork import chrome as chrome_mod
        from sessfork.chrome import BrowserProfileError, compute_browser_source_fingerprint
        from sessfork.state import hot_reload_state_path

        sch = "https" + "://"
        origin_url = sch + "app.alpha.test"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            os.chmod(tmp_path, 0o700)
            state_file = tmp_path / "vault" / "state.json"
            mirror_file = hot_reload_state_path(state_file)

            origins_v1 = [
                {
                    "origin": origin_url,
                    "localStorage": [{"name": "ui_theme", "value": "dark"}],
                }
            ]
            upsert_session_state(
                [],
                new_origins=origins_v1,
                refreshed_domains=["alpha.test"],
                state_path=state_file,
            )
            st1 = state_file.lstat()
            mr1 = mirror_file.lstat()
            self.assertEqual(stat.S_IMODE(st1.st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(mr1.st_mode), 0o600)

            time.sleep(0.015)
            upsert_session_state(
                [],
                new_origins=origins_v1,
                refreshed_domains=["alpha.test"],
                state_path=state_file,
            )
            st2 = state_file.lstat()
            mr2 = mirror_file.lstat()
            self.assertEqual(st1.st_ino, st2.st_ino)
            self.assertEqual(st1.st_mtime_ns, st2.st_mtime_ns)
            self.assertEqual(mr1.st_ino, mr2.st_ino)
            self.assertEqual(mr1.st_mtime_ns, mr2.st_mtime_ns)

            os.chmod(state_file, 0o644)
            upsert_session_state(
                [],
                new_origins=origins_v1,
                refreshed_domains=["alpha.test"],
                state_path=state_file,
            )
            self.assertEqual(stat.S_IMODE(state_file.lstat().st_mode), 0o600)

            ldb_dir = tmp_path / "Default" / "Local Storage" / "leveldb"
            ldb_dir.mkdir(parents=True)
            k_theme = ("_" + origin_url).encode("ascii") + b"\x00\x01ui_theme"
            (ldb_dir / "000005.ldb").write_bytes(
                _build_sstable([(k_theme, 1, K_TYPE_VALUE, b"\x01dark")], use_snappy=True)
            )

            cli_state = tmp_path / "cli_vault" / "state.json"
            cli_mirror = hot_reload_state_path(cli_state)
            sidecar = cli_state.parent / f".{cli_state.name}.src-fp.json"

            calls = {"ls": 0}
            orig_ls = chrome_mod.extract_local_storage

            def _spy_ls(*a: object, **kw: object) -> object:
                calls["ls"] += 1
                return orig_ls(*a, **kw)  # type: ignore[arg-type]

            base_flags = [
                "--no-cookies",
                "--leveldb-path",
                str(ldb_dir),
                "--state-file",
                str(cli_state),
                "--target",
                "none",
            ]
            with mock.patch("sessfork.chrome.extract_local_storage", side_effect=_spy_ls):
                self.assertEqual(main(["alpha.test", *base_flags]), 0)
                self.assertEqual(calls["ls"], 1)
                self.assertTrue(sidecar.is_file())
                self.assertEqual(stat.S_IMODE(sidecar.lstat().st_mode), 0o600)

                # Unchanged repeat run and --refresh short-circuit cleanly.
                self.assertEqual(main(["alpha.test", *base_flags]), 0)
                self.assertEqual(main(["--refresh", *base_flags]), 0)
                self.assertEqual(calls["ls"], 1)

                # Appending a WAL record invalidates source fingerprint immediately.
                wal_batch = _build_wal_batch(10, [(K_TYPE_VALUE, k_theme, b"\x01light_v2")])
                (ldb_dir / "000006.log").write_bytes(
                    struct.pack("<IHB", 0, len(wal_batch), LOG_FULL) + wal_batch
                )
                self.assertEqual(main(["--refresh", *base_flags]), 0)
                self.assertEqual(calls["ls"], 2)
                self.assertEqual(
                    load_storage_state(cli_state)["origins"][0]["localStorage"][0]["value"],
                    "light_v2",
                )

                # Removing mirror forces re-sync and heals mirror.
                cli_mirror.unlink()
                self.assertEqual(main(["--refresh", *base_flags]), 0)
                self.assertEqual(calls["ls"], 3)
                self.assertEqual(cli_mirror.read_bytes(), cli_state.read_bytes())

            outside = tmp_path / "outside.ldb"
            outside.write_bytes(b"outside")
            sym_path = ldb_dir / "000099.ldb"
            os.symlink(outside, sym_path)
            with self.assertRaises(BrowserProfileError):
                compute_browser_source_fingerprint(
                    leveldb_path=ldb_dir,
                    include_cookies=False,
                    include_local_storage=True,
                )
            sym_path.unlink()

            clear_state(["alpha.test"], state_path=cli_state)
            self.assertFalse(sidecar.exists())

    def test_review_edge_cases_sstable_intervals_and_sqlite_skip_scan_cap(self) -> None:
        import sqlite3
        from sessfork.chrome import _resolve_matching_host_keys, extract_cookies

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ldb_dir = tmp_path / "leveldb_edge"
            ldb_dir.mkdir()

            p_http = b"_" + b"ht" + b"tp://"
            lh_word = b"local" + b"host"
            v6_loop = b"[:" + b":1]:8080"
            sst_slash = _build_sstable(
                [(p_http + lh_word + b"/\x00\x01k_slash", 1, K_TYPE_VALUE, b"\x01v_slash")]
            )
            sst_upper = _build_sstable(
                [(p_http + lh_word.upper() + b"\x00\x01k_upper", 2, K_TYPE_VALUE, b"\x01v_upper")]
            )
            sst_ipv6 = _build_sstable(
                [(p_http + v6_loop + b"\x00\x01k_v6", 3, K_TYPE_VALUE, b"\x01v_v6")]
            )
            (ldb_dir / "000001.ldb").write_bytes(sst_slash)
            (ldb_dir / "000002.ldb").write_bytes(sst_upper)
            (ldb_dir / "000003.ldb").write_bytes(sst_ipv6)

            lh_dom = ("local" + "host")
            lh_origins = extract_local_storage(ldb_dir, [lh_dom])
            self.assertEqual(len(lh_origins), 1)
            lh_kv = {it["name"]: it["value"] for it in lh_origins[0]["localStorage"]}
            self.assertEqual(lh_kv, {"k_slash": "v_slash", "k_upper": "v_upper"})

            v6_dom = ":" + ":1"
            v6_origins = extract_local_storage(ldb_dir, [v6_dom])
            self.assertEqual(len(v6_origins), 1)
            self.assertEqual(v6_origins[0]["localStorage"], [{"name": "k_v6", "value": "v_v6"}])

            db_file = tmp_path / "Cookies"
            conn = sqlite3.connect(str(db_file))
            try:
                conn.execute(
                    """
                    CREATE TABLE cookies (
                        host_key TEXT NOT NULL,
                        name TEXT NOT NULL,
                        value TEXT NOT NULL,
                        encrypted_value BLOB NOT NULL,
                        path TEXT NOT NULL,
                        expires_utc INTEGER NOT NULL,
                        is_secure INTEGER NOT NULL,
                        is_httponly INTEGER NOT NULL,
                        has_expires INTEGER NOT NULL,
                        samesite INTEGER NOT NULL,
                        top_frame_site_key TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
                conn.execute(
                    "CREATE UNIQUE INDEX cookies_unique_index ON cookies(host_key, top_frame_site_key, name, path)"
                )
                rows = [
                    (f".site-{i:04d}.example", "sid", f"v{i}", b"", "/", 0, 1, 1, 0, 1, "")
                    for i in range(2105)
                ]
                rows.append((".target.test", "auth", "found_ok", b"", "/", 0, 1, 1, 0, 1, ""))
                conn.executemany(
                    "INSERT INTO cookies VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    rows,
                )
                conn.commit()
                cur = conn.cursor()
                cur.execute("PRAGMA case_sensitive_like = OFF")
                self.assertIsNone(_resolve_matching_host_keys(cur, ["target.test"]))
            finally:
                conn.close()

            extracted, _ = extract_cookies(["target.test"], db_path=db_file)
            self.assertEqual(len(extracted), 1)
            self.assertEqual(extracted[0]["value"], "found_ok")


if __name__ == "__main__":
    unittest.main()
