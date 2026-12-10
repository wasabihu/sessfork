"""Zero-dependency Chromium LevelDB LocalStorage reader (SSTable + WAL + Snappy).

Implements a pure-Python standard-library reader for `<Profile>/Local Storage/leveldb`:
- Copies `.ldb`, `.sst`, and `.log` files into an isolated `0700` temp directory (lock-free).
- Decompresses Snappy-encoded LevelDB blocks in pure Python.
- Reconciles MVCC sequence numbers across SSTables and Write-Ahead Logs, honoring
  `kTypeDeletion` tombstones (`localStorage.removeItem` / `clear`) so stale tokens
  are never resurrected.
- Decodes Chromium's encoding-prefixed strings (`0x00` UTF-16LE, `0x01` Latin-1)
  into Playwright's `storageState["origins"]` format.
"""

from __future__ import annotations

import ipaddress
import os
import shutil
import stat
import struct
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

LEVELDB_TABLE_MAGIC = 0xDB4775248B80FB57
LEVELDB_FOOTER_SIZE = 48
LEVELDB_BLOCK_TRAILER_SIZE = 5
LEVELDB_LOG_BLOCK_SIZE = 32768
LEVELDB_LOG_HEADER_SIZE = 7
MAX_SNAPPY_UNCOMPRESSED_BYTES = 16 * 1024 * 1024
MAX_WAL_BATCH_BYTES = 16 * 1024 * 1024
MAX_LEVELDB_SINGLE_FILE_BYTES = 64 * 1024 * 1024

# LevelDB ValueType
K_TYPE_DELETION = 0
K_TYPE_VALUE = 1

# LevelDB WAL RecordType
LOG_FULL = 1
LOG_FIRST = 2
LOG_MIDDLE = 3
LOG_LAST = 4

OriginEntry = Dict[str, Any]


class LevelDBFormatError(RuntimeError):
    """Raised when a LevelDB block or Snappy stream is malformed."""


def read_varint(buf: bytes, pos: int) -> Tuple[int, int]:
    """Read an unsigned base-128 little-endian varint from `buf` starting at `pos`."""
    result = 0
    shift = 0
    limit = len(buf)
    while pos < limit and shift <= 63:
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, pos
        shift += 7
    raise LevelDBFormatError("Truncated or overflowed varint in LevelDB stream")


def snappy_decompress(data: bytes) -> bytes:
    """Pure-Python Snappy block decompressor per Google Snappy format specification."""
    if not data:
        return b""
    expected_len, pos = read_varint(data, 0)
    if expected_len == 0:
        return b""
    if expected_len > MAX_SNAPPY_UNCOMPRESSED_BYTES:
        raise LevelDBFormatError(
            f"Snappy uncompressed size {expected_len} exceeds {MAX_SNAPPY_UNCOMPRESSED_BYTES} byte limit"
        )

    out = bytearray()
    limit = len(data)

    while pos < limit:
        tag = data[pos]
        pos += 1
        elem_type = tag & 0x03

        if elem_type == 0:  # Literal
            len_minus_1 = tag >> 2
            if len_minus_1 < 60:
                lit_len = len_minus_1 + 1
            else:
                extra = len_minus_1 - 59  # 1..4 bytes
                if pos + extra > limit:
                    raise LevelDBFormatError("Truncated Snappy literal length")
                lit_len = int.from_bytes(data[pos : pos + extra], "little") + 1
                pos += extra
            if pos + lit_len > limit:
                raise LevelDBFormatError("Truncated Snappy literal payload")
            if len(out) + lit_len > expected_len:
                raise LevelDBFormatError("Snappy output exceeds declared uncompressed size")
            out.extend(data[pos : pos + lit_len])
            pos += lit_len
        else:
            if elem_type == 1:  # Copy with 1-byte offset (len 4..11, offset 1..2047)
                if pos >= limit:
                    raise LevelDBFormatError("Truncated Snappy 1-byte copy")
                length = ((tag >> 2) & 0x07) + 4
                offset = ((tag & 0xE0) << 3) | data[pos]
                pos += 1
            elif elem_type == 2:  # Copy with 2-byte LE offset (len 1..64)
                if pos + 2 > limit:
                    raise LevelDBFormatError("Truncated Snappy 2-byte copy")
                length = (tag >> 2) + 1
                offset = int.from_bytes(data[pos : pos + 2], "little")
                pos += 2
            else:  # elem_type == 3: Copy with 4-byte LE offset (len 1..64)
                if pos + 4 > limit:
                    raise LevelDBFormatError("Truncated Snappy 4-byte copy")
                length = (tag >> 2) + 1
                offset = int.from_bytes(data[pos : pos + 4], "little")
                pos += 4

            if offset <= 0 or offset > len(out):
                raise LevelDBFormatError(f"Invalid Snappy backreference offset {offset}")
            if len(out) + length > expected_len:
                raise LevelDBFormatError("Snappy copy output exceeds declared uncompressed size")

            if offset >= length:
                start = len(out) - offset
                out.extend(out[start : start + length])
            elif offset == 1:
                out.extend(bytes([out[-1]]) * length)
            else:
                # Overlapping RLE backreference
                pat = bytes(out[len(out) - offset :])
                full, rem = divmod(length, offset)
                if full:
                    out.extend(pat * full)
                if rem:
                    out.extend(pat[:rem])

    if len(out) != expected_len:
        raise LevelDBFormatError(
            f"Snappy uncompressed size mismatch: got {len(out)}, expected {expected_len}"
        )
    return bytes(out)


def _iter_block_entries(block: bytes) -> Iterator[Tuple[bytes, bytes]]:
    """Iterate prefix-compressed `(key, value)` pairs inside a LevelDB table block."""
    if len(block) < 4:
        return
    (num_restarts,) = struct.unpack_from("<I", block, len(block) - 4)
    restarts_bytes = num_restarts * 4
    if 4 + restarts_bytes > len(block):
        return
    entries_end = len(block) - 4 - restarts_bytes

    pos = 0
    prev_key = b""
    while pos < entries_end:
        try:
            shared, pos = read_varint(block, pos)
            non_shared, pos = read_varint(block, pos)
            val_len, pos = read_varint(block, pos)
        except LevelDBFormatError:
            break
        if shared > len(prev_key) or pos + non_shared + val_len > entries_end:
            break
        key = prev_key[:shared] + block[pos : pos + non_shared]
        pos += non_shared
        val = block[pos : pos + val_len]
        pos += val_len
        prev_key = key
        yield key, val


def _read_table_block(file_bytes: bytes, offset: int, size: int) -> Optional[bytes]:
    end = offset + size + LEVELDB_BLOCK_TRAILER_SIZE
    if offset < 0 or size < 0 or end > len(file_bytes):
        return None
    raw = file_bytes[offset : offset + size]
    compression_type = file_bytes[offset + size]
    if compression_type == 0:
        return raw
    if compression_type == 1:
        return snappy_decompress(raw)
    return None


def _iter_sstable_records(file_bytes: bytes) -> Iterator[Tuple[bytes, int, int, bytes]]:
    """Yield `(user_key, seq, value_type, value)` from a `.ldb` / `.sst` file."""
    if len(file_bytes) < LEVELDB_FOOTER_SIZE:
        return
    footer = file_bytes[-LEVELDB_FOOTER_SIZE:]
    (magic,) = struct.unpack_from("<Q", footer, 40)
    if magic != LEVELDB_TABLE_MAGIC:
        return

    try:
        # Footer starts with metaindex_handle followed by index_handle
        _, pos = read_varint(footer, 0)
        _, pos = read_varint(footer, pos)
        index_offset, pos = read_varint(footer, pos)
        index_size, _ = read_varint(footer, pos)
        index_block = _read_table_block(file_bytes, index_offset, index_size)
    except LevelDBFormatError:
        return

    if index_block is None:
        return

    for _, handle_bytes in _iter_block_entries(index_block):
        try:
            data_offset, hpos = read_varint(handle_bytes, 0)
            data_size, _ = read_varint(handle_bytes, hpos)
            data_block = _read_table_block(file_bytes, data_offset, data_size)
        except LevelDBFormatError:
            continue
        if data_block is None:
            continue
        for internal_key, val in _iter_block_entries(data_block):
            if len(internal_key) < 8:
                continue
            user_key = internal_key[:-8]
            (trailer,) = struct.unpack_from("<Q", internal_key, len(internal_key) - 8)
            seq = trailer >> 8
            vtype = trailer & 0xFF
            yield user_key, seq, vtype, val


def _iter_wal_records(file_bytes: bytes) -> Iterator[Tuple[bytes, int, int, bytes]]:
    """Yield `(user_key, seq, value_type, value)` from a LevelDB `.log` Write-Ahead Log."""
    batches: List[bytes] = []
    frag = bytearray()
    in_fragment = False

    for block_start in range(0, len(file_bytes), LEVELDB_LOG_BLOCK_SIZE):
        chunk = file_bytes[block_start : block_start + LEVELDB_LOG_BLOCK_SIZE]
        pos = 0
        while pos + LEVELDB_LOG_HEADER_SIZE <= len(chunk):
            _, length, rec_type = struct.unpack_from("<IHB", chunk, pos)
            pos += LEVELDB_LOG_HEADER_SIZE
            if rec_type == 0 or pos + length > len(chunk):
                break
            payload = chunk[pos : pos + length]
            pos += length

            if rec_type == LOG_FULL:
                frag.clear()
                in_fragment = False
                if len(payload) <= MAX_WAL_BATCH_BYTES:
                    batches.append(payload)
            elif rec_type == LOG_FIRST:
                if len(payload) <= MAX_WAL_BATCH_BYTES:
                    frag = bytearray(payload)
                    in_fragment = True
                else:
                    frag.clear()
                    in_fragment = False
            elif rec_type == LOG_MIDDLE and in_fragment:
                if len(frag) + len(payload) <= MAX_WAL_BATCH_BYTES:
                    frag.extend(payload)
                else:
                    frag.clear()
                    in_fragment = False
            elif rec_type == LOG_LAST and in_fragment:
                if len(frag) + len(payload) <= MAX_WAL_BATCH_BYTES:
                    frag.extend(payload)
                    batches.append(bytes(frag))
                frag.clear()
                in_fragment = False

    for batch in batches:
        if len(batch) < 12:
            continue
        base_seq, count = struct.unpack_from("<QI", batch, 0)
        pos = 12
        for idx in range(count):
            if pos >= len(batch):
                break
            vtype = batch[pos]
            pos += 1
            try:
                klen, pos = read_varint(batch, pos)
                if pos + klen > len(batch):
                    break
                user_key = batch[pos : pos + klen]
                pos += klen
                if vtype == K_TYPE_VALUE:
                    vlen, pos = read_varint(batch, pos)
                    if pos + vlen > len(batch):
                        break
                    val = batch[pos : pos + vlen]
                    pos += vlen
                    yield user_key, base_seq + idx, K_TYPE_VALUE, val
                elif vtype == K_TYPE_DELETION:
                    yield user_key, base_seq + idx, K_TYPE_DELETION, b""
                else:
                    break
            except LevelDBFormatError:
                break


def decode_chromium_dom_string(blob: bytes) -> Optional[str]:
    """Decode Chromium LocalStorage string prefixed with `0x00` (UTF-16LE) or `0x01` (Latin-1)."""
    if not blob:
        return ""
    prefix = blob[0]
    body = blob[1:]
    if prefix == 0x00:
        return body.decode("utf-16-le", errors="replace")
    if prefix == 0x01:
        return body.decode("latin-1")
    return None


def _parse_localstorage_user_key(user_key: bytes) -> Optional[Tuple[str, str]]:
    """Parse `_<origin>\\x00<encoded_js_key>` into `(canonical_origin, js_key)`."""
    if not user_key.startswith(b"_") or b"\x00" not in user_key:
        return None
    raw_origin, raw_js_key = user_key[1:].split(b"\x00", 1)
    # Skip third-party iframe partitioned StorageKeys containing '^'
    if b"^" in raw_origin:
        return None
    try:
        origin_text = raw_origin.decode("ascii").strip().rstrip("/")
    except UnicodeDecodeError:
        return None

    parsed = urlparse(origin_text)
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        return None

    js_key = decode_chromium_dom_string(raw_js_key)
    if js_key is None:
        return None
    return f"{parsed.scheme}://{parsed.netloc.lower()}", js_key


def _is_ip_or_localhost(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _origin_matches_domains(
    origin: str,
    normalized_domains: Optional[Sequence[str]],
    *,
    all_domains: bool = False,
) -> bool:
    if all_domains or normalized_domains is None:
        return True
    if not normalized_domains:
        return False
    host = (urlparse(origin).hostname or "").lstrip(".").lower()
    for dom in normalized_domains:
        if _is_ip_or_localhost(dom):
            if host == dom:
                return True
        elif host == dom or host.endswith("." + dom):
            return True
    return False


def _copy_regular_file_0600(src: Path, dst: Path) -> bool:
    """Copy a regular non-symlink file using O_NOFOLLOW into a 0600 destination."""
    read_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        src_fd = os.open(str(src), read_flags)
    except OSError:
        return False
    src_owned = True
    try:
        src_st = os.fstat(src_fd)
        if not stat.S_ISREG(src_st.st_mode):
            return False
        write_flags = os.O_CREAT | os.O_TRUNC | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
        dst_fd = os.open(str(dst), write_flags, 0o600)
        dst_owned = True
        try:
            os.fchmod(dst_fd, 0o600)
            src_owned = False
            dst_owned = False
            with os.fdopen(src_fd, "rb") as rfh, os.fdopen(dst_fd, "wb") as wfh:
                shutil.copyfileobj(rfh, wfh)
            return True
        except OSError:
            if dst_owned:
                try:
                    os.close(dst_fd)
                except OSError:
                    pass
            try:
                dst.unlink()
            except OSError:
                pass
            return False
    finally:
        if src_owned:
            try:
                os.close(src_fd)
            except OSError:
                pass


def _pread_exact(fd: int, offset: int, size: int) -> Optional[bytes]:
    """Read exactly `size` bytes at `offset` via `os.pread` without mutating file offset."""
    if offset < 0 or size < 0:
        return None
    if size == 0:
        return b""
    if hasattr(os, "pread"):
        chunks: List[bytes] = []
        rem = size
        cur = offset
        while rem > 0:
            try:
                part = os.pread(fd, rem, cur)
            except OSError:
                return None
            if not part:
                return None
            chunks.append(part)
            got = len(part)
            cur += got
            rem -= got
        return chunks[0] if len(chunks) == 1 else b"".join(chunks)
    try:
        os.lseek(fd, offset, os.SEEK_SET)
        data = os.read(fd, size)
    except OSError:
        return None
    return data if len(data) == size else None


def _pread_table_block(fd: int, file_size: int, offset: int, size: int) -> Optional[bytes]:
    total = size + LEVELDB_BLOCK_TRAILER_SIZE
    if (
        offset < 0
        or size < 0
        or offset + total > file_size
        or total > MAX_SNAPPY_UNCOMPRESSED_BYTES + LEVELDB_BLOCK_TRAILER_SIZE
    ):
        return None
    buf = _pread_exact(fd, offset, total)
    if buf is None:
        return None
    compression_type = buf[size]
    raw = buf[:size]
    if compression_type == 0:
        return raw
    if compression_type == 1:
        return snappy_decompress(raw)
    return None


def _compile_domain_matchers(
    normalized_domains: Optional[Sequence[str]],
    all_domains: bool,
) -> Tuple[bool, frozenset[bytes], Tuple[bytes, ...], Tuple[Tuple[bytes, bytes], ...]]:
    """Precompile byte-level host matchers and exact-only intervals for zero-urlparse filtering."""
    if all_domains or normalized_domains is None:
        return True, frozenset(), (), ()
    exact_set: set[bytes] = set()
    suffix_list: List[bytes] = []
    intervals: List[Tuple[bytes, bytes]] = []
    for dom in normalized_domains:
        clean = dom.strip().lstrip(".").lower()
        if not clean:
            continue
        dom_b = clean.encode("ascii", errors="ignore")
        if not dom_b:
            continue
        exact_set.add(dom_b)
        if _is_ip_or_localhost(clean):
            if b":" in dom_b:
                # Non-canonical IPv6 literals (e.g. [0:0:0:0:0:0:0:1] vs [::1]) disable
                # byte-interval pruning so block filtering stays 100% zero-false-negative.
                intervals.clear()
                suffix_list.append(b"__ipv6_no_interval__")
            else:
                for scheme_p in (b"_http://", b"_https://"):
                    base = scheme_p + dom_b
                    intervals.append((base + b"\x00", base + b"\x00\xff"))
                    intervals.append((base + b"/", base + b"/\xff"))
                    intervals.append((base + b":", base + b":\xff"))
        else:
            suffix_list.append(b"." + dom_b)
    return False, frozenset(exact_set), tuple(dict.fromkeys(suffix_list)), tuple(intervals)


def _raw_origin_bytes_match(
    raw_origin: bytes,
    exact_hosts: frozenset[bytes],
    suffix_dots: Tuple[bytes, ...],
) -> bool:
    """Fast C-level byte matcher strictly equivalent to `_parse_localstorage_user_key` + `_origin_matches_domains`."""
    if b"^" in raw_origin:
        return False
    cleaned = raw_origin.strip().rstrip(b"/").lower()
    if cleaned.startswith(b"https://"):
        rest = cleaned[8:]
    elif cleaned.startswith(b"http://"):
        rest = cleaned[7:]
    else:
        return False
    for sep in (b"/", b"?", b"#"):
        idx = rest.find(sep)
        if idx != -1:
            rest = rest[:idx]
    if not rest or b"@" in rest:
        return False
    if rest.startswith(b"["):
        rb = rest.find(b"]")
        if rb <= 1:
            return False
        host = rest[1:rb]
    else:
        colon = rest.find(b":")
        host = rest[:colon] if colon != -1 else rest
    host = host.lstrip(b".")
    if not host:
        return False
    if host in exact_hosts:
        return True
    return bool(suffix_dots) and host.endswith(suffix_dots)


def _raw_user_key_matches(
    user_key: bytes,
    match_all: bool,
    exact_hosts: frozenset[bytes],
    suffix_dots: Tuple[bytes, ...],
) -> bool:
    if not user_key.startswith(b"_"):
        return False
    nul = user_key.find(0, 1)
    if nul <= 1:
        return False
    if match_all:
        return True
    return _raw_origin_bytes_match(user_key[1:nul], exact_hosts, suffix_dots)


def _common_prefix_len(a: bytes, b: bytes) -> int:
    limit = min(len(a), len(b))
    i = 0
    while i < limit and a[i] == b[i]:
        i += 1
    return i


def _sstable_block_may_contain_match(
    u_min: bytes,
    u_max: bytes,
    match_all: bool,
    exact_hosts: frozenset[bytes],
    suffix_dots: Tuple[bytes, ...],
    exact_only_intervals: Tuple[Tuple[bytes, bytes], ...],
) -> bool:
    """Provably sound SSTable block range check on `[u_min, u_max]` (zero false negatives)."""
    if u_max < b"_" or u_min >= b"`":
        return False
    if match_all:
        return True

    if u_min.startswith(b"_"):
        lcp_len = _common_prefix_len(u_min, u_max)
        if lcp_len > 8:
            lcp = u_min[:lcp_len]
            nul_pos = lcp.find(0, 1)
            if nul_pos != -1:
                return _raw_origin_bytes_match(lcp[1:nul_pos], exact_hosts, suffix_dots)
            low_lcp = lcp.lower()
            scheme_end = (
                9
                if low_lcp.startswith(b"_https://")
                else (8 if low_lcp.startswith(b"_http://") else 0)
            )
            if scheme_end and not low_lcp[scheme_end:].startswith(b"["):
                colon_pos = low_lcp.find(b":", scheme_end)
                if colon_pos > scheme_end:
                    return _raw_origin_bytes_match(lcp[1:colon_pos], exact_hosts, suffix_dots)

    if not suffix_dots and exact_only_intervals:
        if (
            u_min == u_min.lower()
            and u_max == u_max.lower()
            and (u_min == b"" or u_min.startswith((b"_http://", b"_https://")))
            and u_max.startswith((b"_http://", b"_https://"))
        ):
            for lo, hi in exact_only_intervals:
                if u_max >= lo and (not u_min or u_min <= hi):
                    return True
            return False

    return True


def _scan_data_block_filtered(
    block: bytes,
    match_all: bool,
    exact_hosts: frozenset[bytes],
    suffix_dots: Tuple[bytes, ...],
    mvcc_latest: Dict[bytes, Tuple[int, int, bytes]],
) -> None:
    """Scan a LevelDB data block using prefix-length induction to skip non-matching origins in O(1)."""
    blen = len(block)
    if blen < 4:
        return
    (num_restarts,) = struct.unpack_from("<I", block, blen - 4)
    restarts_bytes = num_restarts * 4
    if 4 + restarts_bytes > blen:
        return
    entries_end = blen - 4 - restarts_bytes

    pos = 0
    prev_key = b""
    prev_full_len = 0
    skip_prefix_len = 0
    match_prefix_len = 0

    while pos < entries_end:
        b0 = block[pos]
        if b0 < 0x80:
            shared = b0
            pos += 1
        else:
            try:
                shared, pos = read_varint(block, pos)
            except LevelDBFormatError:
                break
        if pos >= entries_end:
            break

        b1 = block[pos]
        if b1 < 0x80:
            non_shared = b1
            pos += 1
        else:
            try:
                non_shared, pos = read_varint(block, pos)
            except LevelDBFormatError:
                break
        if pos >= entries_end:
            break

        b2 = block[pos]
        if b2 < 0x80:
            val_len = b2
            pos += 1
        else:
            try:
                val_len, pos = read_varint(block, pos)
            except LevelDBFormatError:
                break

        full_len = shared + non_shared
        entry_end = pos + non_shared + val_len
        if shared > prev_full_len or entry_end > entries_end:
            break

        if skip_prefix_len and shared >= skip_prefix_len and (full_len - 8) >= skip_prefix_len:
            prev_full_len = full_len
            pos = entry_end
            continue

        key = prev_key[:shared] + block[pos : pos + non_shared]
        prev_key = key
        prev_full_len = full_len
        val_start = pos + non_shared
        pos = entry_end

        if full_len < 8:
            skip_prefix_len = 0
            match_prefix_len = 0
            continue

        user_len = full_len - 8
        if match_prefix_len and shared >= match_prefix_len and user_len >= match_prefix_len:
            user_key = key[:user_len]
        else:
            skip_prefix_len = 0
            match_prefix_len = 0
            if key[0] != 0x5F:
                continue
            nul = key.find(0, 1, user_len)
            if nul <= 1:
                continue
            origin_prefix_end = nul + 1
            if match_all or _raw_origin_bytes_match(key[1:nul], exact_hosts, suffix_dots):
                match_prefix_len = origin_prefix_end
                user_key = key[:user_len]
            else:
                skip_prefix_len = origin_prefix_end
                continue

        (trailer,) = struct.unpack_from("<Q", key, user_len)
        seq = trailer >> 8
        vtype = trailer & 0xFF
        prev = mvcc_latest.get(user_key)
        if prev is None or seq >= prev[0]:
            mvcc_latest[user_key] = (seq, vtype, block[val_start:entry_end])


def _scan_sstable_fd_pruned(
    fd: int,
    file_size: int,
    match_all: bool,
    exact_hosts: frozenset[bytes],
    suffix_dots: Tuple[bytes, ...],
    exact_only_intervals: Tuple[Tuple[bytes, bytes], ...],
    mvcc_latest: Dict[bytes, Tuple[int, int, bytes]],
) -> None:
    """Read LevelDB SSTable 48-byte footer + index block via `pread`, prune blocks, and coalesce reads."""
    if file_size < LEVELDB_FOOTER_SIZE or file_size > MAX_LEVELDB_SINGLE_FILE_BYTES:
        return
    footer = _pread_exact(fd, file_size - LEVELDB_FOOTER_SIZE, LEVELDB_FOOTER_SIZE)
    if footer is None:
        return
    (magic,) = struct.unpack_from("<Q", footer, 40)
    if magic != LEVELDB_TABLE_MAGIC:
        return

    try:
        _, pos = read_varint(footer, 0)
        _, pos = read_varint(footer, pos)
        index_offset, pos = read_varint(footer, pos)
        index_size, _ = read_varint(footer, pos)
        index_block = _pread_table_block(fd, file_size, index_offset, index_size)
    except LevelDBFormatError:
        return

    if index_block is None:
        return

    max_block_total = MAX_SNAPPY_UNCOMPRESSED_BYTES + LEVELDB_BLOCK_TRAILER_SIZE
    wanted_blocks: List[Tuple[int, int]] = []
    prev_sep_user = b""
    for sep_internal_key, handle_bytes in _iter_block_entries(index_block):
        sep_user = sep_internal_key[:-8] if len(sep_internal_key) >= 8 else sep_internal_key
        may_match = _sstable_block_may_contain_match(
            prev_sep_user,
            sep_user,
            match_all,
            exact_hosts,
            suffix_dots,
            exact_only_intervals,
        )
        prev_sep_user = sep_user
        if not may_match:
            continue
        try:
            data_offset, hpos = read_varint(handle_bytes, 0)
            data_size, _ = read_varint(handle_bytes, hpos)
        except LevelDBFormatError:
            continue
        total = data_size + LEVELDB_BLOCK_TRAILER_SIZE
        if data_offset < 0 or data_size < 0 or data_offset + total > file_size or total > max_block_total:
            continue
        wanted_blocks.append((data_offset, data_size))

    if not wanted_blocks:
        return

    max_coalesce_gap = 16384
    max_group_span = 4 * 1024 * 1024
    idx = 0
    n_blocks = len(wanted_blocks)
    while idx < n_blocks:
        g_start, first_size = wanted_blocks[idx]
        g_end = g_start + first_size + LEVELDB_BLOCK_TRAILER_SIZE
        end_idx = idx + 1
        while end_idx < n_blocks:
            nxt_off, nxt_size = wanted_blocks[end_idx]
            nxt_end = nxt_off + nxt_size + LEVELDB_BLOCK_TRAILER_SIZE
            if nxt_off < g_end or (nxt_off - g_end) > max_coalesce_gap or (nxt_end - g_start) > max_group_span:
                break
            g_end = nxt_end
            end_idx += 1

        group_buf = _pread_exact(fd, g_start, g_end - g_start)
        if group_buf is not None:
            for b_idx in range(idx, end_idx):
                b_off, b_size = wanted_blocks[b_idx]
                rel = b_off - g_start
                ctype = group_buf[rel + b_size]
                raw = group_buf[rel : rel + b_size]
                if ctype == 0:
                    data_block: Optional[bytes] = raw
                elif ctype == 1:
                    try:
                        data_block = snappy_decompress(raw)
                    except LevelDBFormatError:
                        data_block = None
                else:
                    data_block = None
                if data_block is not None:
                    _scan_data_block_filtered(
                        data_block,
                        match_all,
                        exact_hosts,
                        suffix_dots,
                        mvcc_latest,
                    )
        idx = end_idx


def _read_fd_bounded(fd: int, max_bytes: int) -> Optional[bytes]:
    chunks: List[bytes] = []
    total = 0
    while True:
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            return None
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def extract_local_storage(
    leveldb_dir: Path,
    normalized_domains: Optional[Sequence[str]],
    *,
    all_domains: bool = False,
) -> List[OriginEntry]:
    """Read `<Profile>/Local Storage/leveldb` lock-free with `O_NOFOLLOW` + SSTable index `pread` pruning."""
    if leveldb_dir.is_symlink():
        raise LevelDBFormatError(f"Refusing to read symlinked LevelDB directory: {leveldb_dir}")
    if not leveldb_dir.is_dir():
        return []
    if not all_domains and normalized_domains is not None and len(normalized_domains) == 0:
        return []

    match_all, exact_hosts, suffix_dots, exact_only_intervals = _compile_domain_matchers(
        normalized_domains,
        all_domains,
    )
    read_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    mvcc_latest: Dict[bytes, Tuple[int, int, bytes]] = {}

    try:
        entries = sorted(leveldb_dir.iterdir())
    except OSError:
        return []

    for entry in entries:
        suffix = entry.suffix.lower()
        if suffix not in (".ldb", ".sst", ".log") or entry.is_symlink():
            continue
        try:
            fd = os.open(str(entry), read_flags)
        except OSError:
            continue
        try:
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_size <= 0
                or st.st_size > MAX_LEVELDB_SINGLE_FILE_BYTES
            ):
                continue
            if suffix == ".log":
                raw_wal = _read_fd_bounded(fd, MAX_LEVELDB_SINGLE_FILE_BYTES)
                if raw_wal is None:
                    continue
                for user_key, seq, vtype, val in _iter_wal_records(raw_wal):
                    if not _raw_user_key_matches(user_key, match_all, exact_hosts, suffix_dots):
                        continue
                    prev = mvcc_latest.get(user_key)
                    if prev is None or seq >= prev[0]:
                        mvcc_latest[user_key] = (seq, vtype, val)
            else:
                _scan_sstable_fd_pruned(
                    fd,
                    st.st_size,
                    match_all,
                    exact_hosts,
                    suffix_dots,
                    exact_only_intervals,
                    mvcc_latest,
                )
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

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
