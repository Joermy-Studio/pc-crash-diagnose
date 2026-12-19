from __future__ import annotations

import collections
import datetime as dt
import os
import threading

from .util import JsonlWriter, atomic_write_json, ensure_dir, log, parse_iso, read_json, read_jsonl
from .winapi import evt

SYSTEM_PROVIDERS = [
    "Microsoft-Windows-Kernel-Power", "EventLog", "User32", "Microsoft-Windows-WHEA-Logger",
    "Microsoft-Windows-WER-SystemErrorReporting", "BugCheck", "Display", "nvlddmkm", "amdkmdag", "amdwddmg",
    "igfx", "Microsoft-Windows-Resource-Exhaustion-Detector", "Microsoft-Windows-Kernel-Processor-Power",
]
APP_PROVIDERS = ["Windows Error Reporting", "Application Error", "Application Hang", ".NET Runtime"]

CHANNELS = [
    ("System", "windows_system",
     "(Level=1 or Level=2 or Level=3 or Provider[" + " or ".join(f"@Name='{p}'" for p in SYSTEM_PROVIDERS) + "]"
     " or (Provider[@Name='Microsoft-Windows-Kernel-General'] and (EventID=12 or EventID=13)))"),
    ("Application", "windows_application",
     "(Level=1 or Level=2 or Provider[" + " or ".join(f"@Name='{p}'" for p in APP_PROVIDERS) + "])"),
    ("Microsoft-Windows-Kernel-WHEA/Errors", "whea_events", None),
    ("Microsoft-Windows-Kernel-WHEA/Operational", "whea_events", None),
    ("Microsoft-Windows-Resource-Exhaustion-Detector/Operational", "windows_other", None),
    ("Microsoft-Windows-Kernel-Power/Thermal-Operational", "windows_other", None),
    ("Microsoft-Windows-Kernel-PnP/Configuration", "windows_other", "(Level=1 or Level=2 or Level=3)"),
    ("Microsoft-Windows-DriverFrameworks-UserMode/Operational", "windows_other", "(Level=1 or Level=2 or Level=3)"),
    ("Microsoft-Windows-Ntfs/Operational", "windows_other", "(Level=1 or Level=2 or Level=3)"),
]

STORAGE_PROVIDERS = {"disk", "Ntfs", "Microsoft-Windows-Ntfs", "stornvme", "storahci", "volmgr", "Microsoft-Windows-StorPort",
                     "iaStorA", "amdsata", "amdnvme", "nvme", "secnvme", "partmgr"}
DISPLAY_PROVIDERS = {"Display", "nvlddmkm", "amdkmdag", "amdwddmg", "igfx", "Microsoft-Windows-DxgKrnl", "dxgkrnl"}

APP_ERROR_FIELDS = ["AppName", "AppVersion", "AppTimeStamp", "ModuleName", "ModuleVersion", "ModuleTimeStamp",
                    "ExceptionCode", "FaultingOffset", "ProcessId", "ProcessCreationTime", "AppPath", "ModulePath",
                    "IntegratorReportId", "PackageFullName", "PackageRelativeAppId"]


def _vals(e: dict) -> list:
    return (e.get("data") or {}).get("_values") or []


def classify(e: dict) -> tuple[str, str | None]:
    p = e.get("provider") or ""
    i = e.get("event_id")
    lvl = e.get("level_num", 4)
    ch = e.get("channel") or ""
    if p == "Microsoft-Windows-Kernel-Power":
        if i == 41:
            return "power", "kernel_power_41"
        return "power", None
    if p == "EventLog" and i == 6008:
        return "power", "unexpected_shutdown_6008"
    if p == "EventLog" and i in (6005, 6006, 6009, 6013):
        return "power", None
    if p == "Microsoft-Windows-Kernel-General" and i in (12, 13):
        return "power", None
    if p == "User32" and i == 1074:
        return "power", None
    if p in ("Microsoft-Windows-WER-SystemErrorReporting", "BugCheck") and i == 1001:
        return "bugcheck", "bugcheck"
    if "WHEA" in p or "WHEA" in ch:
        if lvl >= 4:
            return "whea", None
        if p == "Microsoft-Windows-WHEA-Logger" and i in (18, 1, 20) or lvl <= 2:
            return "whea", "whea_fatal"
        return "whea", "whea_corrected"
    if p in DISPLAY_PROVIDERS:
        if p == "Display" and i == 4101:
            return "display", "gpu_tdr"
        return "display", "gpu_driver_error" if lvl <= 2 else None
    if p in STORAGE_PROVIDERS:
        return "storage", "storage_error" if lvl <= 3 else None
    if p == "Application Error" and i == 1000:
        return "application", "app_crash"
    if p == "Application Hang" and i == 1002:
        return "application", "app_hang"
    if p == "Windows Error Reporting" and i == 1001:
        v = _vals(e)
        kind = v[2] if len(v) > 2 else ""
        if kind == "LiveKernelEvent":
            return "display", "live_kernel_event"
        if kind in ("APPCRASH", "BEX", "BEX64", "MoAppCrash"):
            return "application", "wer_appcrash"
        if kind.startswith("AppHang"):
            return "application", "wer_apphang"
        if kind == "BlueScreen":
            return "bugcheck", "wer_bluescreen"
        return "application", None
    if "Resource-Exhaustion" in p:
        return "memory", "resource_exhaustion"
    if p == "Microsoft-Windows-Kernel-Processor-Power" and i in (37, 35):
        return "cpu", "cpu_firmware_limited" if i == 37 else None
    return "other", None


def app_error_info(e: dict) -> dict:
    d = dict(e.get("data") or {})
    v = d.pop("_values", None) or []
    p = e.get("provider")
    if p == "Application Error" and v:
        d.update({APP_ERROR_FIELDS[i]: x for i, x in enumerate(v) if i < len(APP_ERROR_FIELDS)})
    elif p == "Application Hang" and v:
        names = ["AppName", "AppVersion", "ProcessId", "StartTime", "TerminationTime", "AppPath", "ReportId"]
        d.update({names[i]: x for i, x in enumerate(v) if i < len(names)})
    elif p == "Windows Error Reporting" and v:
        names = ["Bucket", "BucketType", "EventName", "Response", "CabId"] + [f"P{i}" for i in range(1, 11)] + \
                ["AttachedFiles", "ReportLocation", "AnalysisSymbol", "Rechecking", "ReportId", "ReportStatus", "HashedBucket"]
        d.update({names[i]: x for i, x in enumerate(v) if i < len(names)})
    return d


class EventMonitor:
    def __init__(self, cfg: dict, on_event=None):
        self.cfg = cfg
        self.root = cfg["data_dir"]
        self.dir = ensure_dir(os.path.join(self.root, "events"))
        self.state_path = os.path.join(self.root, "state", "event_bookmarks.json")
        self.bookmarks: dict = read_json(self.state_path, {}) or {}
        self.writers: dict[str, JsonlWriter] = {}
        self.recent: collections.deque = collections.deque(maxlen=3000)
        self.on_event = on_event
        self.missing: dict[str, str] = {}
        self.lock = threading.Lock()
        self.stats = collections.Counter()

    def _writer(self, name: str) -> JsonlWriter:
        if name not in self.writers:
            self.writers[name] = JsonlWriter(os.path.join(self.dir, f"{name}.jsonl"))
        return self.writers[name]

    def load_recent_from_disk(self, days: int = 3) -> None:
        cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)
        items = []
        for name in ("windows_system", "windows_application", "whea_events", "windows_other"):
            for e in read_jsonl(os.path.join(self.dir, f"{name}.jsonl")):
                try:
                    if parse_iso(e["time_utc"]) >= cutoff:
                        e.pop("xml", None)
                        items.append(e)
                except Exception:
                    pass
        items.sort(key=lambda e: e.get("time_utc", ""))
        seen = set()
        for e in items:
            k = (e.get("channel"), e.get("record_id"))
            if k not in seen:
                seen.add(k)
                self.recent.append(e)

    def poll(self, backfill_days: int = 30) -> list[dict]:
        with self.lock:
            return self._poll(backfill_days)

    def _poll(self, backfill_days: int) -> list[dict]:
        new: list[dict] = []
        for channel, fname, core in CHANNELS:
            last = self.bookmarks.get(channel)
            if last is None:
                cond = f"TimeCreated[timediff(@SystemTime) <= {backfill_days * 86400000}]"
            else:
                cond = f"EventRecordID > {int(last)}"
            inner = f"({core}) and {cond}" if core else cond
            xpath = f"*[System[{inner}]]"
            try:
                evs = evt.query(channel, xpath, max_events=20000 if last is None else 2000)
            except evt.ChannelMissing:
                self.missing[channel] = "Kanal existiert nicht oder ist deaktiviert"
                continue
            except Exception as ex:
                self.missing[channel] = str(ex)
                continue
            self.missing.pop(channel, None)
            if last is not None and not evs:
                try:
                    newest = evt.query(channel, "*", reverse=True, max_events=1, with_message=False)
                    if newest and newest[0].get("record_id", 0) < int(last):
                        log.warning("event log %s was cleared, resetting bookmark", channel)
                        self.bookmarks[channel] = newest[0]["record_id"]
                except Exception:
                    pass
                continue
            maxid = last or 0
            for e in evs:
                e["channel"] = e.get("channel") or channel
                cat, sig = classify(e)
                e["category"] = cat
                e["signal"] = sig
                if e.get("provider") in ("Application Error", "Application Hang", "Windows Error Reporting"):
                    e["info"] = app_error_info(e)
                self._writer(fname).write(e)
                if cat == "display":
                    self._writer("display_events").write(e)
                elif cat in ("power", "bugcheck"):
                    self._writer("power_events").write(e)
                elif cat == "storage":
                    self._writer("storage_events").write(e)
                if cat == "whea" and fname != "whea_events":
                    self._writer("whea_events").write(e)
                maxid = max(maxid, e.get("record_id") or 0)
                slim = {k: v for k, v in e.items() if k != "xml"}
                self.recent.append(slim)
                self.stats[cat] += 1
                new.append(slim)
            if evs:
                self.bookmarks[channel] = maxid
        if new:
            atomic_write_json(self.state_path, self.bookmarks)
        return new

    def window(self, start: dt.datetime, end: dt.datetime) -> list[dict]:
        out = []
        for e in list(self.recent):
            try:
                t = parse_iso(e["time_utc"])
            except Exception:
                continue
            if start <= t <= end:
                out.append(e)
        return out

    def window_from_disk(self, start: dt.datetime, end: dt.datetime, with_xml: bool = True) -> list[dict]:
        out = []
        seen = set()
        for name in ("windows_system", "windows_application", "whea_events", "windows_other"):
            for e in read_jsonl(os.path.join(self.dir, f"{name}.jsonl")):
                try:
                    t = parse_iso(e["time_utc"])
                except Exception:
                    continue
                k = (e.get("channel"), e.get("record_id"))
                if start <= t <= end and k not in seen:
                    seen.add(k)
                    if not with_xml:
                        e.pop("xml", None)
                    out.append(e)
        out.sort(key=lambda e: e.get("time_utc", ""))
        return out
