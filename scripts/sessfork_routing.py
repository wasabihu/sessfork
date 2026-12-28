"""Local, bounded feedback for the preview's already-approved public reads."""
import hashlib
import json
import os
import random
import re
import tempfile
import threading
import time
from pathlib import Path
from statistics import median
from urllib.parse import urlsplit


_ENGINES = {"moli", "obscura"}
_OUTCOMES = {"SUCCESS", "NETWORK_ERROR", "TLS_ERROR", "DNS_ERROR", "TIMEOUT",
             "EMPTY", "LOADING", "ENGINE_UNAVAILABLE", "EXTRACT_ERROR",
             "VERIFIED", "UNCONFIRMED"}
_WINDOW = 8
_MAX_BUCKETS = 128
_TTL = 24 * 3600
_BACKOFF = 300
_LOCK_TIMEOUT = 1.0
_LOCK_MIN_SLEEP = 0.002
_LOCK_MAX_SLEEP = 0.02
_WRITE_LOCK = threading.Lock()


def _key(url, engines, targeted=False):
    # The static plan is authoritative. Never expand a single-engine plan.
    if len(engines) != 2 or set(engines) != _ENGINES or "?" in url or "#" in url:
        return None
    try:
        target = urlsplit(url)
        host = target.hostname
        if not host or target.username is not None:
            return None
        if target.scheme == "https" and target.port in (None, 443):
            origin = "https://" + host
        elif target.scheme == "http" and host.endswith(".test"):
            origin = f"http://{host}:{target.port or 80}"
        else:
            return None
        # Checked reads use separate evidence. Do not persist phrases, paths
        # or their hashes. Leave existing plain-read keys unchanged.
        scope = f"{origin}|{engines[0]}" + ("|checked" if targeted else "")
        return hashlib.sha256(scope.encode()).hexdigest()[:32]
    except ValueError:
        return None


def _valid(row, now):
    return (isinstance(row, list) and len(row) == 3
            and type(row[0]) is int and 0 <= now - row[0] < _TTL
            and isinstance(row[1], str) and row[1] in _OUTCOMES
            and (row[2] is None or (type(row[2]) is int and 0 <= row[2] <= 600_000)))


def _lock(fd, timeout=None):
    # Also serialize writers from separate CLI processes. Never wait on a
    # stalled writer indefinitely; losing a timing sample is harmless.
    budget = _LOCK_TIMEOUT if timeout is None else max(0.0, float(timeout))
    deadline = time.monotonic() + budget
    delay = _LOCK_MIN_SLEEP
    while True:
        try:
            if os.name == "nt":
                import msvcrt
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except (BlockingIOError, PermissionError):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            sleep_for = min(remaining, delay * random.uniform(0.75, 1.25))
            time.sleep(sleep_for)
            delay = min(_LOCK_MAX_SLEEP, delay * 1.5)


class Router:
    def __init__(self, path: Path, *, clock=time.time):
        self.path = Path(path)
        self.clock = clock

    def _load(self, now):
        if not self.path.is_file() or self.path.is_symlink():
            return {}
        try:
            with self.path.open("rb") as stream:
                raw = json.loads(stream.read(128 * 1024))
        except (ValueError, RecursionError):
            return {}
        if not isinstance(raw, dict) or len(raw) > _MAX_BUCKETS:
            return {}
        clean = {}
        for key, group in raw.items():
            if not re.fullmatch("[a-f0-9]{32}", key) or not isinstance(group, dict):
                continue
            for name, rows in group.items():
                if name in _ENGINES and isinstance(rows, list):
                    valid = [row for row in rows[-_WINDOW:] if _valid(row, now)]
                    if valid:
                        clean.setdefault(key, {})[name] = valid
        return clean

    def choose(self, url, engines, reason, *, targeted=False):
        key = _key(url, engines, targeted)
        if key is None:
            return engines, reason
        now = int(self.clock())
        try:
            group = self._load(now).get(key, {})
        except OSError:
            return engines, reason
        first, second = (group.get(name, []) for name in engines)
        success = "VERIFIED" if targeted else "SUCCESS"
        if not first:
            return engines, reason
        when, outcome, _ = first[-1]
        if not second:
            # Explore only on a subsequent real read, never replay the page
            # that failed. One missing phrase may be an intentional negative.
            repeated = (len(first) >= 2 and first[-2][1] == "UNCONFIRMED"
                        and now - first[-2][0] < _BACKOFF and outcome == "UNCONFIRMED")
            if now - when < _BACKOFF and (repeated or outcome == "EXTRACT_ERROR"
                                           or targeted and outcome == "TIMEOUT"):
                return engines[::-1], f"{reason}，{engines[0]} 近期 {outcome}，本次试用备用引擎"
            return engines, reason
        if second[-1][1] != success:
            return engines, reason
        if outcome != success:
            if now - when < _BACKOFF:
                return engines[::-1], f"{reason}，{engines[0]} 近期 {outcome}，暂时退避"
            # Give the static choice a chance on the next real read, not a probe.
            return engines, reason
        if min(len(first), len(second)) >= 3:
            a, b = ([ms for _, code, ms in rows if code == success] for rows in (first, second))
            rate_a, rate_b = len(a) / len(first), len(b) / len(second)
            if rate_b - rate_a >= 0.25:
                metric = "目标命中率" if targeted else "成功率"
                return engines[::-1], f"{reason}，{engines[1]} 近期{metric}更高"
            # A warm read counts towards reliability, but its timing omits
            # startup and cannot predict the latency of a standalone read.
            a, b = ([ms for ms in samples if ms is not None] for samples in (a, b))
            if rate_b >= rate_a and min(len(a), len(b)) >= 3:
                slow, fast = median(a), median(b)
                if slow - fast >= max(100, slow * 0.25):
                    return engines[::-1], f"{reason}，{engines[1]} 近期耗时中位数更低"
        return engines, reason

    def reserve(self, url, engines, alternate, seconds, default, *, targeted=False):
        """Keep both attempts inside the same navigation window."""
        key = _key(url, engines, targeted)
        if key is None or seconds < 6:
            return default
        now = int(self.clock())
        try:
            group = self._load(now).get(key, {})
        except OSError:
            return default
        rows = group.get(alternate, [])
        primary = group.get(next(name for name in engines if name != alternate), [])

        def recent(history, code):
            return bool(history and history[-1][1] == code and now - history[-1][0] < _BACKOFF)

        # A small recovery window leaves most of the time to a slow first
        # route. Allow for the 1s minimum to retry plus worker teardown.
        if not targeted and recent(primary, "TIMEOUT") and recent(rows, "TIMEOUT"):
            return min(default, max(1.2, seconds * 0.15))
        success = "VERIFIED" if targeted else "SUCCESS"

        def cold_times(history):
            return [ms / 1000 for _, code, ms in history if code == success and ms is not None]

        backup = cold_times(rows)
        reserve = default
        if targeted and (not rows or rows[-1][1] != success):
            # One transport failure needn't erase a fast verified route.
            # A timeout alone says nothing about the backup's usefulness.
            if (len(rows) < 2 or now - rows[-1][0] >= _BACKOFF
                    or rows[-1][1] not in ("TIMEOUT", "NETWORK_ERROR", "TLS_ERROR", "DNS_ERROR")
                    or not recent(rows[:-1], success) or rows[-2][2] is None):
                return 0
            reserve = max(2, rows[-2][2] * 1.5 / 1000)
            if reserve > seconds * 0.25:
                return 0
        elif len(backup) >= (1 if targeted else 3):
            reserve = min(8, seconds * 0.45, max(2, median(backup) * 1.5))
        preferred = cold_times(primary)
        if preferred and (targeted or recent(primary, success)):
            typical = median(preferred)
            if recent(primary, success) and primary[-1][2] is not None:
                typical = max(typical, preferred[-1])
            reserve = min(reserve, seconds - typical * 1.2)
        return reserve if reserve >= 2 else 0

    def record(self, url, engines, engine, outcome, elapsed_ms, *, targeted=False):
        key = _key(url, engines, targeted)
        if key is None or engine not in engines or outcome not in _OUTCOMES:
            return
        if (targeted and outcome == "SUCCESS") or (not targeted and outcome in ("VERIFIED", "UNCONFIRMED")):
            return
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            lock = self.path.with_name(self.path.name + ".lock")
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            with _WRITE_LOCK, os.fdopen(os.open(lock, flags, 0o600), "r+b") as handle:
                _lock(handle.fileno())
                if self.path.is_symlink() or (self.path.exists() and not self.path.is_file()):
                    return
                now = int(self.clock())
                data = self._load(now)
                group = data.pop(key, {})
                rows = group.setdefault(engine, [])
                timing = None if elapsed_ms is None else max(0, min(600_000, int(elapsed_ms)))
                rows.append([now, outcome, timing])
                group[engine] = rows[-_WINDOW:]
                if len(data) >= _MAX_BUCKETS:
                    del data[next(iter(data))]
                data[key] = group
                encoded = json.dumps(data, separators=(",", ":")).encode("ascii")
                temp = tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False)
                try:
                    with temp:
                        temp.write(encoded)
                    os.replace(temp.name, self.path)
                except OSError:
                    Path(temp.name).unlink(missing_ok=True)
                    raise
        except (OSError, ValueError, OverflowError):
            # The routing cache is optional. A read result must never depend on it.
            pass
