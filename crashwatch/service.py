from __future__ import annotations

import datetime as dt
import os
import threading
import time
import traceback

import psutil

from . import config as config_mod
from . import inventory, report, store
from .anomaly import AnomalyDetector
from .crash import CrashManager
from .events import EventMonitor
from .processes import GameMonitor, ProcessMonitor
from .sensors import Collector
from .util import JsonlWriter, atomic_write_json, ensure_dir, iso, log, parse_iso, read_json, setup_logging, utcnow
from .winapi import proc as wproc


class Service:
    def __init__(self, cfg: dict | None = None):
        self.cfg = cfg or config_mod.load()
        self.root = ensure_dir(self.cfg["data_dir"])
        for d in ("system", "monitoring", "events", "games", "crashes", "reports", "exports", "state"):
            ensure_dir(os.path.join(self.root, d))
        setup_logging(self.root)
        self.admin = wproc.is_admin()
        self.stop_ev = threading.Event()
        self.threads: dict[str, threading.Thread] = {}
        self.thread_errors: dict[str, int] = {}
        self.healthlog = JsonlWriter(os.path.join(self.root, "monitoring", "monitoring_health.jsonl"))
        self.started = utcnow()
        self.boot_t = dt.datetime.fromtimestamp(psutil.boot_time(), dt.timezone.utc)
        self.inventory_cache: dict = {}
        self.storage_health: list = []
        self.notifier = None
        self.last_sample: dict | None = None
        self.interval = self.cfg["sample_interval_s"]
        self.own = psutil.Process()
        self.own.cpu_percent(None)
        self.own_stats: dict = {}

        self.collector = Collector(self.cfg, self.admin)
        self.cfg["_gpu_static"] = self.collector.gpu_static
        self.ring = store.RingBuffer(self.cfg["ring_minutes"], self.cfg["fast_interval_s"])
        self.writers = {s: store.HourlyCsv(self.root, s, fsync=self.cfg["fsync_every_sample"] if s != "sensors_all" else False)
                        for s in store.STREAMS}
        self.events = EventMonitor(self.cfg)
        self.procmon = ProcessMonitor(self.cfg)
        self.game = GameMonitor(self.cfg)
        self.anomaly = AnomalyDetector(self.cfg)
        self.crash = CrashManager(self)
        self.sessions = JsonlWriter(os.path.join(self.root, "games", "sessions.jsonl"))
        self._last_hb = 0.0
        self._last_sensors_fsync = 0.0

    def health(self, kind: str, data: dict):
        self.healthlog.write({"time_utc": iso(), "kind": kind, **data})

    def notify(self, title: str, msg: str):
        try:
            if self.notifier:
                self.notifier(title, msg)
        except Exception:
            pass

    def write_session(self, sess: dict):
        import copy
        s = copy.deepcopy(sess)
        st = s.get("stats") or {}
        for k, v in st.items():
            if isinstance(v, dict) and v.get("n"):
                v["avg"] = round(v["sum"] / v["n"], 2)
                v.pop("sum", None)
        self.sessions.write(s, fsync=True)

    def heartbeat(self, clean_exit: bool = False):
        hb = {"last_utc": iso(), "boot_utc": iso(self.boot_t), "pid": os.getpid(), "clean_exit": clean_exit,
              "started_utc": iso(self.started), "game_session": self.game.session}
        if self.last_sample:
            hb["last_state"] = {k: v for k, v in store.flatten(self.last_sample).items() if not k.startswith(("cpu_load_t", "cpu_clock_t"))}
        atomic_write_json(os.path.join(self.root, "state", "heartbeat.json"), hb)

    def _loop(self, name: str, fn, interval_fn):
        while not self.stop_ev.is_set():
            t0 = time.time()
            try:
                fn()
            except Exception as e:
                self.thread_errors[name] = self.thread_errors.get(name, 0) + 1
                log.error("%s failed: %s\n%s", name, e, traceback.format_exc())
                if self.thread_errors[name] % 20 == 1:
                    self.health("module_error", {"module": name, "error": str(e), "count": self.thread_errors[name]})
            wait = interval_fn() - (time.time() - t0)
            self.stop_ev.wait(max(0.05, wait))

    def _start(self, name, fn, interval_fn):
        t = threading.Thread(target=self._loop, args=(name, fn, interval_fn), name=name, daemon=True)
        t.start()
        self.threads[name] = (t, fn, interval_fn)

    def _sample_once(self):
        s = self.collector.sample()
        gs = self.game.tick(s, getattr(self.collector, "gpu_by_pid", {}), getattr(self.collector, "vram_by_pid", {}))
        s["hw"].update(self.game.last_sample)
        s["hw"]["monitor_cpu_pct"] = self.own_stats.get("cpu_pct")
        s["hw"]["monitor_rss_mb"] = self.own_stats.get("rss_mb")
        self.ring.add(s)
        self.last_sample = s
        ts = s["_t"]
        self.writers["hardware_metrics"].write({"ts_utc": s["ts_utc"], **s["hw"]}, ts)
        self.writers["gpu_metrics"].write({"ts_utc": s["ts_utc"], **s["gpu"]}, ts)
        if s["disk"]:
            self.writers["storage_metrics"].write({"ts_utc": s["ts_utc"], **s["disk"]}, ts)
        if s["raw"]:
            w = self.writers["sensors_all"]
            w.write({"ts_utc": s["ts_utc"], **s["raw"]}, ts)
            if time.time() - self._last_sensors_fsync > 10 and w.f:
                try:
                    os.fsync(w.f.fileno())
                except OSError:
                    pass
                self._last_sensors_fsync = time.time()
        for a in self.anomaly.check(s, self.game.session is not None, self.interval):
            if a["severity"] in ("high", "critical"):
                self.notify("Auffaelligkeit", a["explanation"][:200])
        for g in gs:
            self._game_signal(g)
        busy = self.game.session is not None and (s["gpu"].get("gpu0_load_pct") or 0) > 50
        recent_anom = any((utcnow() - parse_iso(a["time_utc"])).total_seconds() < 120 and a["severity"] != "info"
                          for a in list(self.anomaly.recent)[-5:])
        self.interval = self.cfg["fast_interval_s"] if (busy or recent_anom) else self.cfg["sample_interval_s"]
        if time.time() - self._last_hb >= 5:
            self.heartbeat()
            self._last_hb = time.time()

    def _game_signal(self, g: dict):
        sig = g["signal"]
        sess = g["session"]
        if sig == "game_start":
            self.health("game_start", {"game": sess["game"], "pid": sess["pid"]})
        elif sig == "game_hang":
            self.crash.signal("GAME_HANG", utcnow(), {"game": sess["game"], "game_exe": sess["exe"], "session_id": sess["session_id"],
                              "game_runtime_s": self.game.last_sample.get("game_uptime_s"), "hung_s": g.get("hung_s")})
        elif sig == "game_exit":
            crashed = sess["outcome"] != "exited_normally"
            time.sleep(0.5)
            new = self.events.poll()
            for e in new:
                self._event_signal(e)
            appcrash = [e for e in self.events.window(utcnow() - dt.timedelta(seconds=90), utcnow() + dt.timedelta(seconds=5))
                        if e.get("signal") in ("app_crash", "wer_appcrash", "app_hang")
                        and (sess["exe"].lower() in str((e.get("info") or {}).get("AppName", "")).lower()
                             or sess["exe"].lower() in str((e.get("info") or {}).get("P1", "")).lower())]
            if appcrash:
                crashed = True
            sess["crashed"] = crashed
            if crashed:
                kind = "GAME_HANG" if any(e.get("signal") == "app_hang" for e in appcrash) else "GAME_CRASH"
                cid = self.crash.signal(kind, utcnow(), {"game": sess["game"], "game_exe": sess["exe"], "session_id": sess["session_id"],
                                        "exit_code": sess.get("exit_code"), "exit_desc": sess.get("exit_desc"),
                                        "game_runtime_s": sess.get("duration_s")})
                sess["crash_id"] = cid
                if self.crash.open:
                    self.crash.open["game_exe"] = sess["exe"]
            self.write_session(sess)
            self.health("game_exit", {"game": sess["game"], "outcome": sess["outcome"], "crashed": crashed,
                                      "exit": sess.get("exit_desc")})

    def _event_signal(self, e: dict):
        self.anomaly.from_event(e)
        sig = e.get("signal")
        try:
            t = parse_iso(e["time_utc"])
        except Exception:
            t = utcnow()
        if (utcnow() - t).total_seconds() > 900:
            return
        if sig in ("gpu_tdr", "live_kernel_event") or (sig == "gpu_driver_error" and e.get("level_num", 4) <= 2):
            self.crash.signal("GPU_DRIVER_RESET", t, {"event": f"{e.get('provider')} {e.get('event_id')}"})
        elif sig == "whea_fatal":
            self.crash.signal("HARDWARE_ERROR", t, {"event": f"{e.get('provider')} {e.get('event_id')}"})
        elif sig in ("app_crash", "wer_appcrash", "app_hang"):
            info = e.get("info") or {}
            app = (info.get("AppName") or info.get("P1") or "").lower()
            watched = {x.lower() for x in self.cfg.get("watched_processes", [])}
            if app in watched:
                self.crash.signal("PROCESS_TERMINATED", t, {"faulting_app": info.get("AppName") or info.get("P1"),
                                  "faulting_module": info.get("ModuleName"), "exception_code": info.get("ExceptionCode")})
            if self.crash.open and not self.crash.open.get("_finalized"):
                ge = (self.crash.open.get("game_exe") or "").lower()
                if ge and ge in app:
                    self.crash._enrich_from_events(self.crash.open, [e])

    def _events_once(self):
        for e in self.events.poll():
            self._event_signal(e)

    def _procs_once(self):
        evs = self.procmon.poll(getattr(self.collector, "gpu_by_pid", {}), getattr(self.collector, "vram_by_pid", {}))
        for e in evs:
            if e.get("type") == "exit" and e.get("abnormal") and (e.get("name") or "").lower() in {x.lower() for x in self.cfg["watched_processes"]}:
                if e.get("exit_code") not in (1, 0xC000013A, 0x40010004):
                    self.crash.signal("PROCESS_TERMINATED", utcnow(), {"faulting_app": e["name"], "exit_code": e.get("exit_code"),
                                      "exit_desc": e.get("exit_desc")})
        try:
            self.own_stats = {"cpu_pct": round(self.own.cpu_percent(None) / (psutil.cpu_count() or 1), 2),
                              "rss_mb": self.own.memory_info().rss // 1048576}
        except psutil.Error:
            pass

    def _storage_once(self):
        data = inventory.storage_health(self.root)
        prev = {d.get("serial") or d.get("name"): d for d in self.storage_health}
        for d in data:
            p = prev.get(d.get("serial") or d.get("name"))
            for k in ("read_errors_uncorrected", "write_errors_uncorrected", "read_errors_total", "write_errors_total"):
                if p and d.get(k) is not None and p.get(k) is not None and d[k] > p[k]:
                    self.anomaly.emit(f"smart_{k}_{d.get('name')}", "storage", "high", d.get("name"), {k: d[k], "before": p[k]},
                                      f"Fehlerzaehler {k} des Laufwerks ist gestiegen.", "mittel", cooldown_s=0)
            if d.get("health") and d["health"] not in ("Healthy", "0"):
                self.anomaly.emit(f"health_{d.get('name')}", "storage", "high", d.get("name"), {"health": d["health"]},
                                  "Windows meldet das Laufwerk als nicht gesund.", "hoch", cooldown_s=86400)
        self.storage_health = data
        atomic_write_json(os.path.join(self.root, "monitoring", "storage_health_latest.json"), {"time_utc": iso(), "disks": data,
                          "admin": self.admin, "note": None if self.admin else "Zuverlaessigkeitszaehler (SMART) brauchen Administratorrechte"})
        JsonlWriter(os.path.join(self.root, "monitoring", "storage_health.jsonl")).write({"time_utc": iso(), "disks": data})

    def _inventory_once(self):
        extra = {"nvml_gpus": self.collector.gpu_static, "nvml_driver": self.collector.nv.driver_version() if self.collector.nv.ok else None,
                 "lhm_hardware": self.collector.lhm.inventory() if self.collector.lhm and self.collector.lhm.ok else None,
                 "monitor_availability": self.collector.availability, "admin": self.admin}
        dx = inventory.directx_info(self.root)
        extra["directx"] = dx
        self.inventory_cache = inventory.collect_inventory(self.root, extra)
        self.health("inventory", {"ok": bool(self.inventory_cache.get("os"))})

    def _housekeeping_once(self):
        self.crash.tick()
        now = time.time()
        if now - getattr(self, "_last_report", 0) > 3600:
            self._last_report = now
            try:
                report.write_reports(self)
            except Exception as e:
                log.error("report failed: %s", e)
            n = store.prune(self.root, self.cfg["retention_days_metrics"])
            if n:
                log.info("pruned %d old metric files", n)
        for name, (t, fn, ivf) in list(self.threads.items()):
            if name != "housekeeping" and not t.is_alive() and not self.stop_ev.is_set():
                log.error("thread %s died - restarting", name)
                self.health("thread_restart", {"thread": name})
                self._start(name, fn, ivf)

    def start(self):
        prev = read_json(os.path.join(self.root, "state", "heartbeat.json"))
        self.health("start", {"admin": self.admin, "pid": os.getpid(), "availability": self.collector.availability,
                              "pdh_missing": self.collector.q.missing, "previous_heartbeat": (prev or {}).get("last_utc")})
        log.info("CrashWatch start, admin=%s, data=%s", self.admin, self.root)
        self.events.load_recent_from_disk()
        try:
            self.events.poll()
        except Exception as e:
            log.error("initial event poll failed: %s", e)
        try:
            self.crash.recover_after_boot(prev, self.boot_t)
        except Exception as e:
            log.exception("recovery failed: %s", e)
        self.heartbeat()
        self._start("sampler", self._sample_once, lambda: self.interval)
        self._start("events", self._events_once, lambda: self.cfg["event_poll_s"])
        self._start("processes", self._procs_once, lambda: self.cfg["process_interval_s"])
        self._start("storage", self._storage_once, lambda: self.cfg["storage_health_interval_min"] * 60)
        self._start("inventory", self._inventory_once, lambda: self.cfg["inventory_interval_h"] * 3600)
        self._start("housekeeping", self._housekeeping_once, lambda: 30)

    def stop(self):
        self.stop_ev.set()
        if self.game.session:
            s = dict(self.game.session)
            s.update({"end_utc": iso(), "outcome": "monitor_stopped", "crashed": False})
            self.write_session(s)
        for w in self.writers.values():
            w.close()
        self.collector.close()
        self.heartbeat(clean_exit=True)
        self.health("stop", {"clean": True})
        log.info("CrashWatch stopped cleanly")
