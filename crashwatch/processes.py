from __future__ import annotations

import datetime as dt
import fnmatch
import os
import time

import psutil

from .util import JsonlWriter, ensure_dir, iso, log, utcnow
from .winapi import proc as wproc

NORMAL_EXIT = {0}


class ProcessMonitor:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.root = cfg["data_dir"]
        ensure_dir(os.path.join(self.root, "monitoring", "process_metrics"))
        self.watched = {n.lower() for n in cfg.get("watched_processes", [])}
        self.known: dict[int, dict] = {}
        self.handles: dict[int, wproc.ProcessHandle] = {}
        self.lifecycle = JsonlWriter(os.path.join(self.root, "monitoring", "process_lifecycle.jsonl"))
        self.top: list[dict] = []
        self.first = True
        self._file_hour = None
        self._file = None

    def _metrics_file(self):
        h = utcnow().strftime("%Y-%m-%d_%H")
        if h != self._file_hour:
            if self._file:
                self._file.close()
            path = os.path.join(self.root, "monitoring", "process_metrics", f"{h}.csv")
            new = not os.path.exists(path)
            self._file = open(path, "a", encoding="utf-8", newline="")
            if new:
                self._file.write("ts_utc,pid,name,cpu_pct,working_set_mb,private_mb,threads,handles,gpu_pct,vram_mb,status\n")
            self._file_hour = h
        return self._file

    def _pdh(self):
        if getattr(self, "_q", None) is None:
            from .winapi import pdh
            self._q = pdh.PdhQuery()
            for k, c in (("cpu", "% Processor Time"), ("ws", "Working Set"), ("priv", "Private Bytes"), ("th", "Thread Count"),
                         ("hd", "Handle Count"), ("el", "Elapsed Time")):
                self._q.add(k, rf"\Process V2(*)\{c}", True)
            self._q.collect()
        return self._q

    def poll(self, gpu_by_pid: dict, vram_by_pid: dict) -> list[dict]:
        now = utcnow()
        ts = iso(now)
        q = self._pdh()
        q.collect()
        d = {k: q.array(k) for k in ("cpu", "ws", "priv", "th", "hd", "el")}
        ncpu = psutil.cpu_count() or 1
        cur: dict[int, dict] = {}
        rows = []
        for inst, ws in d["ws"].items():
            if ":" not in inst:
                continue
            name, _, pid_s = inst.rpartition(":")
            try:
                pid = int(pid_s)
            except ValueError:
                continue
            if pid in (0, 4):
                continue
            exe = name + ".exe" if not name.lower().endswith(".exe") else name
            el = d["el"].get(inst)
            started = round(time.time() - el) if el is not None else None
            cur[pid] = {"pid": pid, "name": exe, "create_time": started}
            rows.append({"pid": pid, "name": exe, "cpu": (d["cpu"].get(inst) or 0) / ncpu, "ws": ws, "priv": d["priv"].get(inst),
                         "th": d["th"].get(inst), "hd": d["hd"].get(inst), "gpu": gpu_by_pid.get(pid), "vram": vram_by_pid.get(pid)})
        events = []
        if not self.first:
            for pid, p in cur.items():
                if pid not in self.known:
                    events.append({"time_utc": ts, "type": "start", "pid": pid, "name": p["name"]})
                    if p["name"].lower() in self.watched:
                        self.handles[pid] = wproc.ProcessHandle(pid)
            for pid, p in self.known.items():
                if pid not in cur:
                    ev = {"time_utc": ts, "type": "exit", "pid": pid, "name": p["name"],
                          "runtime_s": round(time.time() - p["create_time"]) if p.get("create_time") else None}
                    h = self.handles.pop(pid, None)
                    if h:
                        code = h.exit_code()
                        ev["exit_code"] = code
                        ev["exit_desc"] = wproc.describe_exit(code)
                        ev["abnormal"] = code is not None and code not in NORMAL_EXIT
                        h.close()
                    events.append(ev)
        else:
            for pid, p in cur.items():
                if p["name"].lower() in self.watched:
                    self.handles[pid] = wproc.ProcessHandle(pid)
        self.first = False
        self.known = cur
        for ev in events:
            if (ev.get("name") or "").lower() in self.watched or ev.get("abnormal"):
                self.lifecycle.write(ev)

        by_cpu = sorted(rows, key=lambda r: -(r["cpu"] or 0))[:15]
        by_mem = sorted(rows, key=lambda r: -(r["ws"] or 0))[:15]
        by_gpu = sorted([r for r in rows if r["gpu"]], key=lambda r: -r["gpu"])[:5]
        sel = {r["pid"]: r for r in by_cpu + by_mem + by_gpu}
        f = self._metrics_file()
        self.top = []
        for r in sorted(sel.values(), key=lambda r: -(r["ws"] or 0)):
            dd = {"pid": r["pid"], "name": r["name"], "cpu_pct": _r(r["cpu"]), "working_set_mb": _mb(r["ws"]),
                  "private_mb": _mb(r["priv"]), "threads": _i(r["th"]), "handles": _i(r["hd"]), "gpu_pct": r["gpu"], "vram_mb": r["vram"]}
            self.top.append(dd)
            name = (r["name"] or "").replace(",", "_")
            f.write(f"{ts},{r['pid']},{name},{_v(dd['cpu_pct'])},{_v(dd['working_set_mb'])},{_v(dd['private_mb'])},"
                    f"{_v(dd['threads'])},{_v(dd['handles'])},{_v(r['gpu'])},{_v(r['vram'])},\n")
        f.flush()
        return events

    def snapshot(self) -> list[dict]:
        return list(self.top)


class GameMonitor:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.root = cfg["data_dir"]
        self.games = cfg.get("games", [])
        self.auto = cfg.get("auto_game_detect", {})
        self.session: dict | None = None
        self.proc: psutil.Process | None = None
        self.handle: wproc.ProcessHandle | None = None
        self.hung_since: float | None = None
        self.hang_reported = False
        self.candidates: dict[int, float] = {}
        self.sessions_dir = ensure_dir(os.path.join(self.root, "games"))
        self._last_scan = 0.0
        self.last_sample: dict = {}

    def _match(self, name: str) -> str | None:
        n = (name or "").lower()
        for g in self.games:
            for pat in g.get("exe", []):
                if fnmatch.fnmatch(n, pat.lower()):
                    return g["name"]
        return None

    @staticmethod
    def slug(game: str) -> str:
        return "".join(c if c.isalnum() else "_" for c in game.lower()).strip("_")

    def _start(self, p: psutil.Process, game: str, auto: bool):
        self.proc = p
        self.handle = wproc.ProcessHandle(p.pid)
        try:
            started = dt.datetime.fromtimestamp(p.create_time(), dt.timezone.utc)
        except psutil.Error:
            started = utcnow()
        self.session = {
            "session_id": f"{self.slug(game)}_{started.strftime('%Y%m%d_%H%M%S')}",
            "game": game, "exe": p.name(), "pid": p.pid, "auto_detected": auto,
            "start_utc": iso(started), "exe_path": self.handle.image_path(),
            "stats": {}, "samples": 0, "hangs": 0, "outcome": "running",
        }
        self.hung_since = None
        self.hang_reported = False
        log.info("game started: %s pid %s", game, p.pid)

    def tick(self, sample: dict, gpu_by_pid: dict, vram_by_pid: dict) -> list[dict]:
        signals: list[dict] = []
        now = time.time()
        if self.session is None:
            if now - self._last_scan >= 3:
                self._last_scan = now
                for p in psutil.process_iter(["name", "pid"]):
                    g = self._match(p.info["name"])
                    if g:
                        self._start(p, g, False)
                        signals.append({"signal": "game_start", "session": dict(self.session)})
                        break
                if self.session is None and self.auto.get("enabled"):
                    for pid, gpu in gpu_by_pid.items():
                        if gpu >= self.auto.get("gpu_pct", 40) and vram_by_pid.get(pid, 0) >= self.auto.get("vram_mb", 1500):
                            self.candidates.setdefault(pid, now)
                            if now - self.candidates[pid] >= self.auto.get("seconds", 60):
                                try:
                                    p = psutil.Process(pid)
                                    name = p.name()
                                    if name.lower() in ("dwm.exe", "python.exe", "pythonw.exe", "blender.exe", "resolve.exe"):
                                        continue
                                    self._start(p, name.rsplit(".", 1)[0], True)
                                    signals.append({"signal": "game_start", "session": dict(self.session)})
                                    break
                                except psutil.Error:
                                    pass
                        else:
                            self.candidates.pop(pid, None)
            if self.session is None:
                self.last_sample = {"game_running": 0}
                return signals

        p = self.proc
        alive = False
        try:
            alive = p.is_running() and p.status() != psutil.STATUS_ZOMBIE
        except psutil.Error:
            alive = False
        if not alive:
            code = self.handle.exit_code() if self.handle else None
            end = utcnow()
            s = self.session
            s["end_utc"] = iso(end)
            s["duration_s"] = round((end - _p(s["start_utc"])).total_seconds())
            s["exit_code"] = code
            s["exit_desc"] = wproc.describe_exit(code)
            s["outcome"] = "exited_normally" if code in NORMAL_EXIT else ("exited_abnormally" if code is not None else "exited_unknown")
            signals.append({"signal": "game_exit", "session": dict(s)})
            if self.handle:
                self.handle.close()
            self.session = None
            self.proc = None
            self.last_sample = {"game_running": 0}
            return signals

        d: dict = {"game_running": 1}
        try:
            with p.oneshot():
                d["game_cpu_pct"] = round(p.cpu_percent(None) / (psutil.cpu_count() or 1), 1)
                mi = p.memory_info()
                d["game_working_set_mb"] = mi.rss // 1048576
                d["game_private_mb"] = getattr(mi, "private", mi.vms) // 1048576
                d["game_threads"] = p.num_threads()
                d["game_handles"] = p.num_handles()
        except psutil.Error as e:
            d["game_error"] = type(e).__name__
        d["game_gpu_pct"] = gpu_by_pid.get(p.pid)
        d["game_vram_mb"] = vram_by_pid.get(p.pid)
        hung = wproc.is_hung(p.pid)
        d["game_hung"] = 1 if hung else 0
        d["game_uptime_s"] = round((utcnow() - _p(self.session["start_utc"])).total_seconds())
        if hung:
            if self.hung_since is None:
                self.hung_since = now
            elif now - self.hung_since >= self.cfg.get("hang_seconds", 10) and not self.hang_reported:
                self.hang_reported = True
                self.session["hangs"] += 1
                signals.append({"signal": "game_hang", "session": dict(self.session), "hung_s": round(now - self.hung_since)})
        else:
            self.hung_since = None
            self.hang_reported = False
        self._stats(sample, d)
        self.last_sample = d
        return signals

    def _stats(self, sample: dict, d: dict):
        st = self.session["stats"]
        self.session["samples"] += 1
        hw, gpu = sample.get("hw", {}), sample.get("gpu", {})
        vals = {
            "cpu_temp_c": hw.get("cpu_temp_c"), "cpu_load_pct": hw.get("cpu_load_pct"),
            "cpu_package_power_w": hw.get("cpu_package_power_w"), "ram_pct": hw.get("ram_pct"),
            "commit_pct": hw.get("commit_pct"), "gpu_temp_c": gpu.get("gpu0_temp_c"),
            "gpu_hotspot_c": gpu.get("gpu0_hotspot_c"), "gpu_load_pct": gpu.get("gpu0_load_pct"),
            "gpu_power_w": gpu.get("gpu0_power_w"), "gpu_clock_core_mhz": gpu.get("gpu0_clock_core_mhz"),
            "vram_pct": gpu.get("gpu0_vram_pct"), "game_private_mb": d.get("game_private_mb"),
            "game_vram_mb": d.get("game_vram_mb"), "rail_12v": hw.get("rail_12v"),
        }
        for k, v in vals.items():
            if v is None:
                continue
            e = st.setdefault(k, {"min": v, "max": v, "sum": 0.0, "n": 0})
            e["min"] = min(e["min"], v)
            e["max"] = max(e["max"], v)
            e["sum"] += v
            e["n"] += 1


def _p(s):
    from .util import parse_iso
    return parse_iso(s)


def _r(v):
    return None if v is None else round(v, 1)


def _mb(v):
    return None if v is None else int(v // 1048576)


def _i(v):
    return None if v is None else int(v)


def _v(v):
    return "" if v is None else v
