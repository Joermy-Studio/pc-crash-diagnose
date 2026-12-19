from __future__ import annotations

import csv
import datetime as dt
import gzip
import io
import json
import logging
import logging.handlers
import os
import subprocess
import threading

CREATE_NO_WINDOW = 0x08000000

log = logging.getLogger("crashwatch")


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso(t: dt.datetime | None = None) -> str:
    t = t or utcnow()
    return t.astimezone(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_iso(s: str) -> dt.datetime:
    s = s.strip().replace("Z", "+00:00")
    if "." in s:
        head, rest = s.split(".", 1)
        frac = ""
        tz = ""
        for i, ch in enumerate(rest):
            if ch.isdigit():
                frac += ch
            else:
                tz = rest[i:]
                break
        s = f"{head}.{frac[:6]}{tz}"
    t = dt.datetime.fromisoformat(s)
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone.utc)
    return t


def local_str(t: dt.datetime) -> str:
    return t.astimezone().strftime("%Y-%m-%d %H:%M:%S")


def ensure_dir(p: str) -> str:
    os.makedirs(p, exist_ok=True)
    return p


def atomic_write_json(path: str, obj) -> None:
    ensure_dir(os.path.dirname(path))
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False, default=str)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def read_json(path: str, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


class JsonlWriter:

    def __init__(self, path: str, max_mb: int = 50):
        self.path = path
        self.max = max_mb * 1024 * 1024
        self.lock = threading.Lock()
        ensure_dir(os.path.dirname(path))

    def write(self, obj: dict, fsync: bool = False) -> None:
        line = json.dumps(obj, ensure_ascii=False, default=str) + "\n"
        with self.lock:
            try:
                if os.path.exists(self.path) and os.path.getsize(self.path) > self.max:
                    stamp = utcnow().strftime("%Y%m%d_%H%M%S")
                    os.replace(self.path, self.path.replace(".jsonl", f"_{stamp}.jsonl"))
            except OSError:
                pass
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(line)
                if fsync:
                    f.flush()
                    os.fsync(f.fileno())


def read_jsonl(path: str) -> list[dict]:
    out = []
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return out


def open_text_maybe_gz(path: str):
    if path.endswith(".gz"):
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", errors="replace", newline="")
    return open(path, encoding="utf-8", errors="replace", newline="")


def write_csv(path: str, rows: list[dict], columns: list[str] | None = None) -> None:
    ensure_dir(os.path.dirname(path))
    if columns is None:
        columns = []
        seen = set()
        for r in rows:
            for k in r:
                if k not in seen:
                    seen.add(k)
                    columns.append(k)
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: fmt(r.get(k)) for k in columns})


def fmt(v):
    if v is None:
        return ""
    if isinstance(v, float):
        return f"{v:.3f}".rstrip("0").rstrip(".") if abs(v) < 1e12 else f"{v:.0f}"
    if isinstance(v, bool):
        return "1" if v else "0"
    return v


def run_hidden(args: list[str], timeout: int = 120) -> tuple[int, str]:
    try:
        p = subprocess.run(args, capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)
        out = p.stdout
        for enc in ("utf-8", "cp850", "mbcs"):
            try:
                return p.returncode, out.decode(enc)
            except UnicodeDecodeError:
                continue
        return p.returncode, out.decode("utf-8", errors="replace")
    except Exception as e:
        return -1, f"ERROR: {e}"


def powershell_json(script: str, timeout: int = 180):
    pre = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ErrorActionPreference='SilentlyContinue'; $ProgressPreference='SilentlyContinue';"
    code, out = run_hidden(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                            "-Command", pre + script], timeout=timeout)
    out = out.strip()
    if not out:
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        start = min([i for i in (out.find("{"), out.find("[")) if i >= 0] or [0])
        try:
            return json.loads(out[start:])
        except json.JSONDecodeError:
            return {"_raw": out[:4000]}


def setup_logging(data_dir: str) -> None:
    d = ensure_dir(os.path.join(data_dir, "monitoring"))
    h = logging.handlers.RotatingFileHandler(os.path.join(d, "monitoring_health.log"), maxBytes=5 * 1024 * 1024,
                                             backupCount=5, encoding="utf-8")
    h.setFormatter(logging.Formatter("%(asctime)s UTC %(levelname)s [%(threadName)s] %(message)s"))
    logging.Formatter.converter = __import__("time").gmtime
    root = logging.getLogger("crashwatch")
    root.setLevel(logging.INFO)
    if not any(isinstance(x, logging.handlers.RotatingFileHandler) for x in root.handlers):
        root.addHandler(h)
