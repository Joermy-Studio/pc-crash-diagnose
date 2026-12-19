from __future__ import annotations

import collections
import csv
import datetime as dt
import glob
import gzip
import os
import shutil
import threading

from .util import ensure_dir, fmt, log, open_text_maybe_gz, parse_iso, utcnow

STREAMS = ("hardware_metrics", "gpu_metrics", "storage_metrics", "sensors_all")


class HourlyCsv:
    def __init__(self, root: str, stream: str, fsync: bool = True):
        self.dir = ensure_dir(os.path.join(root, "monitoring", stream))
        self.stream = stream
        self.fsync = fsync
        self.f = None
        self.writer = None
        self.columns: list[str] = []
        self.hour_key = None
        self._colset: set = set()
        self.lock = threading.Lock()

    def _open(self, hour_key: str, columns: list[str]):
        self.close()
        base = os.path.join(self.dir, hour_key)
        path = base + ".csv"
        part = 1
        while os.path.exists(path) or os.path.exists(path + ".gz"):
            part += 1
            path = f"{base}_part{part}.csv"
        self.f = open(path, "w", encoding="utf-8", newline="")
        self.writer = csv.writer(self.f)
        self.writer.writerow(columns)
        self.columns = columns
        self.hour_key = hour_key
        self.path = path

    def write(self, row: dict, ts: dt.datetime) -> None:
        hour_key = ts.strftime("%Y-%m-%d_%H")
        with self.lock:
            if self.f is None or hour_key != self.hour_key or any(k not in self._colset for k in row):
                cols = ["ts_utc"] + sorted(k for k in row if k != "ts_utc")
                if self.f is not None and hour_key == self.hour_key:
                    cols = self.columns + [k for k in cols if k not in self._colset]
                old_hour = self.hour_key
                self._open(hour_key, cols)
                self._colset = set(cols)
                if old_hour and old_hour != hour_key:
                    threading.Thread(target=compress_old, args=(self.dir,), daemon=True).start()
            self.writer.writerow([fmt(row.get(c)) for c in self.columns])
            self.f.flush()
            if self.fsync:
                try:
                    os.fsync(self.f.fileno())
                except OSError:
                    pass

    _colset: set = set()

    def close(self):
        if self.f:
            try:
                self.f.close()
            except Exception:
                pass
        self.f = None


def compress_old(directory: str) -> None:
    files = sorted(glob.glob(os.path.join(directory, "*.csv")))
    if not files:
        return
    newest_hour = os.path.basename(files[-1])[:13]
    for p in files:
        if os.path.basename(p)[:13] == newest_hour:
            continue
        try:
            with open(p, "rb") as src, gzip.open(p + ".gz", "wb", compresslevel=6) as dst:
                shutil.copyfileobj(src, dst)
            os.remove(p)
        except Exception as e:
            log.warning("compress %s failed: %s", p, e)


def prune(root: str, days: int) -> int:
    cutoff = (utcnow() - dt.timedelta(days=days)).strftime("%Y-%m-%d")
    n = 0
    for stream in STREAMS + ("process_metrics",):
        for p in glob.glob(os.path.join(root, "monitoring", stream, "*")):
            if os.path.basename(p)[:10] < cutoff:
                try:
                    os.remove(p)
                    n += 1
                except OSError:
                    pass
    return n


def read_window(root: str, stream: str, start: dt.datetime, end: dt.datetime) -> list[dict]:
    d = os.path.join(root, "monitoring", stream)
    rows: list[dict] = []
    if not os.path.isdir(d):
        return rows
    h = start.replace(minute=0, second=0, microsecond=0) - dt.timedelta(hours=1)
    keys = set()
    while h <= end:
        keys.add(h.strftime("%Y-%m-%d_%H"))
        h += dt.timedelta(hours=1)
    for p in sorted(os.listdir(d)):
        if p[:13] not in keys:
            continue
        try:
            with open_text_maybe_gz(os.path.join(d, p)) as f:
                for r in csv.DictReader(f):
                    ts = r.get("ts_utc")
                    if not ts:
                        continue
                    try:
                        t = parse_iso(ts)
                    except ValueError:
                        continue
                    if start <= t <= end:
                        rows.append(r)
        except (OSError, EOFError, gzip.BadGzipFile, csv.Error) as e:
            log.info("read_window %s: %s", p, e)
    rows.sort(key=lambda r: r["ts_utc"])
    return rows


def merge_streams(root: str, start: dt.datetime, end: dt.datetime, streams=("hardware_metrics", "gpu_metrics", "storage_metrics")) -> list[dict]:
    by_ts: dict[str, dict] = {}
    for s in streams:
        for r in read_window(root, s, start, end):
            by_ts.setdefault(r["ts_utc"], {}).update(r)
    return [by_ts[k] for k in sorted(by_ts)]


class RingBuffer:
    def __init__(self, minutes: int, interval_s: float):
        self.maxlen = int(minutes * 60 / max(0.5, min(interval_s, 1.0))) + 60
        self.buf: collections.deque = collections.deque(maxlen=self.maxlen)
        self.lock = threading.Lock()

    def add(self, sample: dict) -> None:
        with self.lock:
            self.buf.append(sample)

    def window(self, start: dt.datetime, end: dt.datetime | None = None) -> list[dict]:
        with self.lock:
            items = list(self.buf)
        return [s for s in items if s["_t"] >= start and (end is None or s["_t"] <= end)]

    def last(self):
        with self.lock:
            return self.buf[-1] if self.buf else None

    def all(self) -> list[dict]:
        with self.lock:
            return list(self.buf)


def flatten(sample: dict, sections=("hw", "gpu", "disk")) -> dict:
    row = {"ts_utc": sample["ts_utc"]}
    for s in sections:
        row.update(sample.get(s, {}))
    return row
