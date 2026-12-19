from __future__ import annotations

import datetime as dt
import glob
import os
import re
import shutil
import stat
import threading
import time

from . import analysis, inventory, store
from .util import (atomic_write_json, ensure_dir, iso, local_str, log, parse_iso, read_json, utcnow, write_csv)

SEVERITY = ["PROCESS_TERMINATED", "GAME_HANG", "GAME_CRASH", "HARDWARE_ERROR", "GPU_DRIVER_RESET", "UNEXPECTED_RESTART", "BSOD"]


def _readonly(path: str):
    try:
        os.chmod(path, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)
    except OSError:
        pass


def parse_bugcheck_1001(e: dict) -> dict:
    d = e.get("data") or {}
    s = d.get("param1") or ""
    if not s:
        vals = d.get("_values") or []
        s = vals[0] if vals else ""
    out = {"raw": s, "dump": d.get("param2"), "report_id": d.get("param3")}
    m = re.match(r"\s*(0x[0-9a-fA-F]+)\s*\((.*)\)", s)
    if m:
        out["code"] = int(m.group(1), 16)
        out["params"] = [p.strip() for p in m.group(2).split(",")]
    else:
        m = re.search(r"0x[0-9a-fA-F]+", e.get("message") or "")
        if m:
            out["code"] = int(m.group(0), 16)
    return out


def parse_kp41(e: dict) -> dict:
    d = e.get("data") or {}
    code = d.get("BugcheckCode")
    try:
        code = int(code) if code is not None else None
    except ValueError:
        code = None
    return {"code": code, "params": [d.get(f"BugcheckParameter{i}") for i in range(1, 5)],
            "power_button_ts": (d.get("PowerButtonTimestamp") not in (None, "0")),
            "sleep_in_progress": d.get("SleepInProgress"), "source": "Kernel-Power 41"}


class CrashManager:
    def __init__(self, svc):
        self.svc = svc
        self.cfg = svc.cfg
        self.root = self.cfg["data_dir"]
        self.dir = ensure_dir(os.path.join(self.root, "crashes"))
        self.open: dict | None = None
        self.lock = threading.RLock()
        self.pending_finalize: list[dict] = []

    def signal(self, kind: str, t: dt.datetime, details: dict, from_disk: bool = False, pre_end: dt.datetime | None = None):
        with self.lock:
            if self.open and abs((t - self.open["_t"]).total_seconds()) <= 300 and not self.open.get("_finalized"):
                inc = self.open
                if kind not in inc["types"]:
                    inc["types"].append(kind)
                inc["signals"].append({"kind": kind, "time_utc": iso(t), **_slim(details)})
                self._merge_details(inc, details)
                self._write_summary(inc)
                log.info("crash %s: merged signal %s", inc["crash_id"], kind)
                return inc["crash_id"]
            local = t.astimezone()
            cid = f"CRASH_{local.strftime('%Y%m%d_%H%M%S')}_{kind}"
            folder = os.path.join(self.dir, cid)
            n = 2
            while os.path.exists(folder):
                folder = os.path.join(self.dir, f"{cid}_{n}")
                n += 1
            ensure_dir(folder)
            if not from_disk and self.svc.game.session and not details.get("game"):
                gs = self.svc.game.session
                details = {**details, "game": gs["game"], "game_exe": gs["exe"], "session_id": gs["session_id"],
                           "game_runtime_s": self.svc.game.last_sample.get("game_uptime_s")}
            inc = {"crash_id": os.path.basename(folder), "_t": t, "_folder": folder, "_from_disk": from_disk,
                   "time_utc": iso(t), "time_local": local_str(t), "types": [kind],
                   "signals": [{"kind": kind, "time_utc": iso(t), **_slim(details)}],
                   "status": "pre_captured", "post_until_utc": iso(t + dt.timedelta(minutes=self.cfg["post_crash_minutes"]))}
            self._merge_details(inc, details)
            self.open = inc
            try:
                self._capture_pre(inc, pre_end or t)
            except Exception as e:
                log.exception("pre capture failed: %s", e)
                inc["pre_capture_error"] = str(e)
            self._write_summary(inc)
            log.warning("CRASH detected: %s", inc["crash_id"])
            self.svc.notify(f"Absturz erkannt: {kind}", f"Bericht {inc['crash_id']} wird erstellt.")
            return inc["crash_id"]

    def _merge_details(self, inc: dict, d: dict):
        for k in ("game", "game_exe", "game_runtime_s", "exit_code", "exit_desc", "faulting_module", "exception_code", "fault_offset",
                  "faulting_app", "bugcheck", "session_id", "last_heartbeat_utc", "boot_utc"):
            if d.get(k) is not None and inc.get(k) is None:
                inc[k] = d[k]

    def _capture_pre(self, inc: dict, end: dt.datetime):
        start = end - dt.timedelta(minutes=self.cfg["pre_crash_minutes"])
        folder = inc["_folder"]
        if inc["_from_disk"]:
            rows = store.merge_streams(self.root, start, end)
            raw = store.read_window(self.root, "sensors_all", start, end)
            inc["pre_source"] = "Festplatte (Ringpuffer-Dateien vor dem Neustart)"
        else:
            samples = self.svc.ring.window(start, end)
            rows = [store.flatten(s) for s in samples]
            raw = [{"ts_utc": s["ts_utc"], **s.get("raw", {})} for s in samples if s.get("raw")]
            inc["pre_source"] = "Arbeitsspeicher-Ringpuffer"
        inc["pre_rows"] = len(rows)
        inc["pre_window_utc"] = [iso(start), iso(end)]
        if rows:
            write_csv(os.path.join(folder, "pre_crash_metrics.csv"), rows)
            _readonly(os.path.join(folder, "pre_crash_metrics.csv"))
            inc["last_known_state"] = {k: v for k, v in rows[-1].items() if not k.startswith(("cpu_load_t", "cpu_clock_t"))}
        if raw:
            write_csv(os.path.join(folder, "pre_crash_sensors_all.csv"), raw)
            _readonly(os.path.join(folder, "pre_crash_sensors_all.csv"))
        procs = {"top_processes": self.svc.procmon.snapshot() if not inc["_from_disk"] else [],
                 "game_session": self.svc.game.session or inc.get("session"),
                 "note": "Prozessliste ist nach einem Neustart nicht mehr verfuegbar" if inc["_from_disk"] else None}
        atomic_write_json(os.path.join(folder, "processes.json"), procs)

    def tick(self):
        with self.lock:
            inc = self.open
            if not inc or inc.get("_finalized"):
                return
            if utcnow() >= parse_iso(inc["post_until_utc"]):
                try:
                    self.finalize(inc)
                except Exception as e:
                    log.exception("finalize failed: %s", e)
                    inc["finalize_error"] = str(e)
                    self._write_summary(inc)
                inc["_finalized"] = True

    def finalize(self, inc: dict, partial: bool = False):
        folder = inc["_folder"]
        t = inc["_t"]
        end = min(utcnow(), t + dt.timedelta(minutes=self.cfg["post_crash_minutes"]))
        post_start = t if not inc["_from_disk"] else parse_iso(inc.get("boot_utc") or iso(t))
        samples = self.svc.ring.window(post_start, end + dt.timedelta(minutes=self.cfg["post_crash_minutes"]))
        if samples:
            write_csv(os.path.join(folder, "post_crash_metrics.csv"), [store.flatten(s) for s in samples])
        inc["post_rows"] = len(samples)
        ev_start = t - dt.timedelta(minutes=self.cfg["pre_crash_minutes"])
        ev_end = (utcnow() if inc["_from_disk"] else end) + dt.timedelta(seconds=30)
        events = self.svc.events.window_from_disk(ev_start, ev_end, with_xml=True)
        atomic_write_json(os.path.join(folder, "relevant_events.json"), events)
        cnt: dict = {}
        for e in events:
            cnt[e.get("category", "other")] = cnt.get(e.get("category", "other"), 0) + 1
        inc["counts"] = cnt
        inc["important_events"] = [{"time_utc": e.get("time_utc"), "provider": e.get("provider"), "id": e.get("event_id"),
                                    "level": e.get("level"), "signal": e.get("signal"), "message": (e.get("message") or "")[:300]}
                                   for e in events if e.get("signal") or e.get("level_num", 4) <= 2][:80]
        self._enrich_from_events(inc, events)
        since = (t - dt.timedelta(minutes=self.cfg["pre_crash_minutes"] + 5)).timestamp()
        dirs = inventory.game_log_dirs(self.svc.game.session or inc.get("session"))
        inc["game_log_dirs"] = dirs
        inc["game_log_findings"] = inventory.scan_game_logs(dirs, since, os.path.join(folder, "game_logs"))
        inc["wer_reports"] = self._copy_wer(since, os.path.join(folder, "wer"))
        inc["minidumps"], inc["dump_notes"] = self._dumps(since, os.path.join(folder, "dumps"))
        pre_rows = []
        p = os.path.join(folder, "pre_crash_metrics.csv")
        if os.path.exists(p):
            import csv
            with open(p, encoding="utf-8", newline="") as f:
                pre_rows = list(csv.DictReader(f))
        inv = self.svc.inventory_cache or read_json(os.path.join(self.root, "system", "hardware_inventory.json"), {}) or {}
        sysinfo = read_json(os.path.join(self.root, "system", "system_info.json"), {}) or {}
        a = analysis.analyze(inc, pre_rows, events, {**inv, **sysinfo}, self.svc.collector.availability)
        inc["analysis"] = {k: a[k] for k in ("hypotheses", "background_factors", "note")}
        inc["top_hypothesis"] = a["hypotheses"][0]["cause"] if a["hypotheses"] else None
        inc["window_stats_last30s"] = a["window_stats_last30s"]
        with open(os.path.join(folder, "analysis.txt"), "w", encoding="utf-8") as f:
            f.write(analysis.analysis_text(inc, a))
        atomic_write_json(os.path.join(folder, "window_stats.json"), {k: a[k] for k in ("window_stats_all", "window_stats_last30s", "window_stats_last120s")})
        inc["status"] = "complete" if not partial else "post_incomplete"
        inc["finalized_utc"] = iso()
        self._write_summary(inc)
        log.warning("crash report complete: %s -> %s", inc["crash_id"], inc.get("top_hypothesis"))
        self.svc.notify("Absturzbericht fertig", f"{inc['crash_id']}: {inc.get('top_hypothesis')}")

    def _enrich_from_events(self, inc: dict, events: list[dict]):
        game = (inc.get("game_exe") or "").lower()
        for e in events:
            sig = e.get("signal")
            info = e.get("info") or {}
            if sig == "app_crash":
                app = (info.get("AppName") or "").lower()
                if (game and app == game) or (not game and "division" in app) or inc.get("faulting_module") is None and app == (inc.get("faulting_app") or "").lower():
                    inc.setdefault("faulting_app", info.get("AppName"))
                    inc.setdefault("faulting_module", info.get("ModuleName"))
                    inc.setdefault("exception_code", info.get("ExceptionCode"))
                    inc.setdefault("fault_offset", info.get("FaultingOffset"))
                    if inc.get("faulting_module") is None:
                        inc["faulting_module"] = info.get("ModuleName")
            if sig == "bugcheck" and not (inc.get("bugcheck") or {}).get("code"):
                inc["bugcheck"] = parse_bugcheck_1001(e)
            if sig == "kernel_power_41" and not inc.get("bugcheck"):
                inc["bugcheck"] = parse_kp41(e)
        for k in ("faulting_module", "exception_code"):
            if inc.get(k) and isinstance(inc[k], str):
                inc[k] = inc[k].strip()

    def _copy_wer(self, since: float, dest: str) -> list[dict]:
        roots = [r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive", r"C:\ProgramData\Microsoft\Windows\WER\ReportQueue",
                 os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Microsoft\Windows\WER\ReportArchive"),
                 os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Microsoft\Windows\WER\ReportQueue")]
        out = []
        for r in roots:
            try:
                subs = [os.path.join(r, d) for d in os.listdir(r)]
            except OSError:
                continue
            for d in subs:
                try:
                    if os.path.getmtime(d) < since:
                        continue
                    name = os.path.basename(d)
                    entry = {"folder": name, "files": []}
                    for f in os.listdir(d):
                        p = os.path.join(d, f)
                        sz = os.path.getsize(p)
                        entry["files"].append({"name": f, "size": sz})
                        if sz <= 2 * 1024 * 1024 and f.lower().endswith((".wer", ".txt", ".xml", ".csv", ".log")):
                            ensure_dir(os.path.join(dest, name))
                            shutil.copy2(p, os.path.join(dest, name, f))
                    out.append(entry)
                except OSError:
                    continue
        return out

    def _dumps(self, since: float, dest: str) -> tuple[list[str], list[str]]:
        found, notes = [], []
        maxb = self.cfg["export"]["max_minidump_mb"] * 1024 * 1024
        for pattern in (r"C:\Windows\Minidump\*.dmp", r"C:\Windows\LiveKernelReports\**\*.dmp", r"C:\Windows\MEMORY.DMP"):
            try:
                files = glob.glob(pattern, recursive=True)
            except OSError:
                files = []
            for p in files:
                try:
                    mt = os.path.getmtime(p)
                    if mt < since:
                        continue
                    sz = os.path.getsize(p)
                    found.append(f"{p} ({sz // 1024} KB, {dt.datetime.fromtimestamp(mt).strftime('%Y-%m-%d %H:%M:%S')})")
                    if sz <= maxb:
                        ensure_dir(dest)
                        shutil.copy2(p, os.path.join(dest, os.path.basename(p)))
                    else:
                        notes.append(f"{os.path.basename(p)} zu gross zum Kopieren ({sz // 1048576} MB)")
                except PermissionError:
                    notes.append(f"{p}: kein Zugriff (Administratorrechte noetig)")
                except OSError as e:
                    notes.append(f"{p}: {e}")
        if not os.access(r"C:\Windows\Minidump", os.R_OK):
            notes.append(r"C:\Windows\Minidump nicht lesbar - Tool mit Administratorrechten starten (install.ps1)")
        return found, notes

    def _write_summary(self, inc: dict):
        clean = {k: v for k, v in inc.items() if not k.startswith("_")}
        atomic_write_json(os.path.join(inc["_folder"], "crash_summary.json"), clean)

    def recover_after_boot(self, prev: dict | None, boot_t: dt.datetime):
        if not prev:
            return
        try:
            last = parse_iso(prev["last_utc"])
        except Exception:
            return
        prev_boot = prev.get("boot_utc")
        same_boot = prev_boot and abs((parse_iso(prev_boot) - boot_t).total_seconds()) < 5
        if same_boot:
            if not prev.get("clean_exit"):
                log.warning("monitor was stopped without clean exit (same boot) - last heartbeat %s", prev["last_utc"])
                self.svc.health("monitor_restart", {"last_heartbeat": prev["last_utc"], "reason": "Monitor beendet/abgestuerzt, PC lief weiter"})
            return
        if prev.get("clean_exit"):
            return
        evs = self.svc.events.window_from_disk(last - dt.timedelta(minutes=2), utcnow(), with_xml=False)
        sigs = {e.get("signal") for e in evs}
        clean = [e for e in evs if (e.get("provider") == "User32" and e.get("event_id") == 1074) or
                 (e.get("provider") == "EventLog" and e.get("event_id") == 6006) or
                 (e.get("provider") == "Microsoft-Windows-Kernel-General" and e.get("event_id") == 13)]
        crashy = "kernel_power_41" in sigs or "unexpected_shutdown_6008" in sigs or "bugcheck" in sigs
        if clean and not crashy:
            log.info("previous shutdown was clean (events %s)", [(e['provider'], e['event_id']) for e in clean])
            self.svc.health("clean_shutdown", {"last_heartbeat": prev["last_utc"]})
            return
        bug = None
        for e in evs:
            if e.get("signal") == "bugcheck":
                bug = parse_bugcheck_1001(e)
        if bug is None:
            for e in evs:
                if e.get("signal") == "kernel_power_41":
                    bug = parse_kp41(e)
        kind = "BSOD" if bug and bug.get("code") else "UNEXPECTED_RESTART"
        sess = prev.get("game_session") or {}
        details = {"bugcheck": bug, "last_heartbeat_utc": prev["last_utc"], "boot_utc": iso(boot_t),
                   "game": sess.get("game"), "session_id": sess.get("session_id"), "session": sess,
                   "game_runtime_s": round((last - parse_iso(sess["start_utc"])).total_seconds()) if sess.get("start_utc") else None,
                   "note": ("Keine Kernel-Power/BugCheck-Ereignisse gefunden; Zeitpunkt = letzter Herzschlag des Monitors" if not crashy else None)}
        if not crashy:
            kind = "UNEXPECTED_RESTART"
        self.signal(kind, last, details, from_disk=True, pre_end=last)
        if sess:
            sess = dict(sess)
            sess.update({"end_utc": prev["last_utc"], "outcome": "system_crash", "crashed": True, "crash_id": self.open["crash_id"]})
            self.svc.write_session(sess)


def _slim(d: dict) -> dict:
    return {k: v for k, v in d.items() if k != "session"}
