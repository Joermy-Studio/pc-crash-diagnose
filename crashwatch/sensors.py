from __future__ import annotations

import re
import time

import psutil

from . import lhm as lhm_mod
from .util import iso, log, utcnow
from .winapi import nvml as nvml_mod
from .winapi import pdh

_PID_RX = re.compile(r"pid_(\d+)_")
_ENG_RX = re.compile(r"engtype_([A-Za-z0-9]+)")


class Collector:
    def __init__(self, cfg: dict, admin: bool):
        self.cfg = cfg
        self.availability: dict[str, str] = {}
        self.q = pdh.PdhQuery()
        counters = [
            ("cpu_perf", r"\Processor Information(*)\% Processor Performance", True),
            ("cpu_freq", r"\Processor Information(*)\Processor Frequency", True),
            ("cpu_util", r"\Processor Information(*)\% Processor Utility", True),
            ("dpc", r"\Processor Information(_Total)\% DPC Time", False),
            ("irq", r"\Processor Information(_Total)\% Interrupt Time", False),
            ("pqueue", r"\System\Processor Queue Length", False),
            ("ctx", r"\System\Context Switches/sec", False),
            ("commit", r"\Memory\Committed Bytes", False),
            ("commit_limit", r"\Memory\Commit Limit", False),
            ("hard_faults", r"\Memory\Page Reads/sec", False),
            ("pages_in", r"\Memory\Pages Input/sec", False),
            ("page_faults", r"\Memory\Page Faults/sec", False),
            ("pool_np", r"\Memory\Pool Nonpaged Bytes", False),
            ("pool_p", r"\Memory\Pool Paged Bytes", False),
            ("pagefile", r"\Paging File(_Total)\% Usage", False),
            ("d_idle", r"\PhysicalDisk(*)\% Idle Time", True),
            ("d_rlat", r"\PhysicalDisk(*)\Avg. Disk sec/Read", True),
            ("d_wlat", r"\PhysicalDisk(*)\Avg. Disk sec/Write", True),
            ("d_riops", r"\PhysicalDisk(*)\Disk Reads/sec", True),
            ("d_wiops", r"\PhysicalDisk(*)\Disk Writes/sec", True),
            ("d_rbps", r"\PhysicalDisk(*)\Disk Read Bytes/sec", True),
            ("d_wbps", r"\PhysicalDisk(*)\Disk Write Bytes/sec", True),
            ("d_queue", r"\PhysicalDisk(*)\Current Disk Queue Length", True),
            ("gpu_eng", r"\GPU Engine(*)\Utilization Percentage", True),
            ("gpu_pmem", r"\GPU Process Memory(*)\Dedicated Usage", True),
            ("gpu_amem", r"\GPU Adapter Memory(*)\Dedicated Usage", True),
            ("tz", r"\Thermal Zone Information(*)\Temperature", True),
        ]
        for key, path, arr in counters:
            self.q.add(key, path, arr)
        for k, v in self.q.missing.items():
            self.availability[f"pdh:{k}"] = f"nicht verfuegbar: {v}"
        self.q.collect()
        psutil.cpu_percent(percpu=True)

        self.nv = nvml_mod.NVML()
        self.availability["nvml"] = "ok" if self.nv.ok else f"nicht verfuegbar: {self.nv.error or 'keine NVIDIA-GPU'}"
        if self.nv.ok:
            self.availability["gpu_hotspot/vram_temp/gpu_voltage"] = "NVML liefert das bei GeForce nicht; nur ueber LibreHardwareMonitor"

        self.lhm = None
        if cfg.get("use_librehardwaremonitor", True):
            self.lhm = lhm_mod.LHM(cfg["lhm_dll"], admin)
            self.availability["librehardwaremonitor"] = "ok" if self.lhm.ok else f"nicht verfuegbar: {self.lhm.error}"
        else:
            self.availability["librehardwaremonitor"] = "abgeschaltet in config.json (use_librehardwaremonitor=false)"
        if not (self.lhm and self.lhm.ok):
            self.availability["cpu_temp/cpu_power/cpu_voltage/12V/5V/3.3V/VRM/chipset/fans"] = (
                "nicht verfuegbar ohne LibreHardwareMonitor (Windows bietet diese Werte nicht an)")
        self.availability["cpu_throttling_flags"] = ("AMD Ryzen meldet Thermal/Power-Throttling nicht als Flag an Windows; "
                                                     "indirekt ueber effektiven Takt vs. Last und Temperatur erkennbar")
        self.availability["psu_telemetry"] = ("normales Netzteil hat keine Telemetrie; 12V/5V/3.3V nur ueber Mainboard-Sensor "
                                              "(ungenau, traege, erkennt Millisekunden-Einbrueche nicht)")
        self.gpu_static = self.nv.static if self.nv.ok else []
        self._last_lhm_error = 0.0

    def sample(self) -> dict:
        t0 = time.perf_counter()
        now = utcnow()
        s: dict = {"_t": now, "ts_utc": iso(now)}
        hw: dict = {}
        self.q.collect()

        per = psutil.cpu_percent(percpu=True)
        hw["cpu_load_pct"] = round(sum(per) / len(per), 1) if per else None
        hw["cpu_load_max_thread_pct"] = max(per) if per else None
        for i, v in enumerate(per):
            hw[f"cpu_load_t{i:02d}"] = v
        perf = self.q.array("cpu_perf")
        freq = self.q.array("cpu_freq")
        clocks = []
        for inst, p in perf.items():
            if "_Total" in inst or inst not in freq:
                continue
            try:
                idx = int(inst.split(",")[1])
            except (IndexError, ValueError):
                continue
            mhz = round(freq[inst] * p / 100.0)
            hw[f"cpu_clock_t{idx:02d}_mhz"] = mhz
            clocks.append(mhz)
        if clocks:
            hw["cpu_clock_avg_mhz"] = round(sum(clocks) / len(clocks))
            hw["cpu_clock_max_mhz"] = max(clocks)
            hw["cpu_clock_min_mhz"] = min(clocks)
        util = self.q.array("cpu_util")
        if "_Total" in util:
            hw["cpu_utility_pct"] = round(util["_Total"], 1)
        hw["cpu_dpc_pct"] = _r(self.q.value("dpc"), 2)
        hw["cpu_interrupt_pct"] = _r(self.q.value("irq"), 2)
        hw["proc_queue_len"] = _r(self.q.value("pqueue"), 0)
        hw["context_switches_ps"] = _r(self.q.value("ctx"), 0)
        tz = self.q.array("tz")
        if tz:
            hw["acpi_thermal_zone_c"] = round(max(tz.values()) - 273.15, 1)

        vm = psutil.virtual_memory()
        hw["ram_total_mb"] = vm.total // 1048576
        hw["ram_used_mb"] = (vm.total - vm.available) // 1048576
        hw["ram_avail_mb"] = vm.available // 1048576
        hw["ram_pct"] = vm.percent
        c, cl = self.q.value("commit"), self.q.value("commit_limit")
        if c is not None and cl:
            hw["commit_mb"] = round(c / 1048576)
            hw["commit_limit_mb"] = round(cl / 1048576)
            hw["commit_pct"] = round(100 * c / cl, 1)
        hw["pagefile_pct"] = _r(self.q.value("pagefile"), 1)
        hw["hard_faults_ps"] = _r(self.q.value("hard_faults"), 1)
        hw["pages_input_ps"] = _r(self.q.value("pages_in"), 1)
        hw["page_faults_ps"] = _r(self.q.value("page_faults"), 0)
        np_ = self.q.value("pool_np")
        hw["pool_nonpaged_mb"] = round(np_ / 1048576) if np_ else None
        pp = self.q.value("pool_p")
        hw["pool_paged_mb"] = round(pp / 1048576) if pp else None

        gpu: dict = {}
        if self.nv.ok:
            try:
                for i, g in enumerate(self.nv.sample()):
                    for k, v in g.items():
                        gpu[f"gpu{i}_{k}"] = v
            except Exception as e:
                log.warning("nvml sample failed: %s", e)
        amem = self.q.array("gpu_amem")
        for inst, v in amem.items():
            gpu[f"wddm_adapter_{_short_luid(inst)}_dedicated_mb"] = round(v / 1048576)

        eng = self.q.array("gpu_eng")
        per_pid: dict[int, dict[str, float]] = {}
        for inst, v in eng.items():
            m = _PID_RX.search(inst)
            e = _ENG_RX.search(inst)
            if not m:
                continue
            pid = int(m.group(1))
            et = e.group(1) if e else "?"
            per_pid.setdefault(pid, {})
            per_pid[pid][et] = per_pid[pid].get(et, 0.0) + v
        self.gpu_by_pid = {pid: round(max(d.values()), 1) for pid, d in per_pid.items()}
        pmem = self.q.array("gpu_pmem")
        vram_pid: dict[int, float] = {}
        for inst, v in pmem.items():
            m = _PID_RX.search(inst)
            if m:
                pid = int(m.group(1))
                vram_pid[pid] = vram_pid.get(pid, 0.0) + v / 1048576
        self.vram_by_pid = {k: round(v) for k, v in vram_pid.items()}

        disk: dict = {}
        idle = self.q.array("d_idle")
        rl, wl = self.q.array("d_rlat"), self.q.array("d_wlat")
        ri, wi = self.q.array("d_riops"), self.q.array("d_wiops")
        rb, wb = self.q.array("d_rbps"), self.q.array("d_wbps")
        qu = self.q.array("d_queue")
        for inst in idle:
            if inst == "_Total":
                continue
            n = inst.split(" ")[0]
            p = f"disk{n}_"
            disk[p + "busy_pct"] = round(max(0.0, 100.0 - idle[inst]), 1)
            disk[p + "read_lat_ms"] = _ms(rl.get(inst))
            disk[p + "write_lat_ms"] = _ms(wl.get(inst))
            disk[p + "read_iops"] = _r(ri.get(inst), 1)
            disk[p + "write_iops"] = _r(wi.get(inst), 1)
            disk[p + "read_mbps"] = _r((rb.get(inst) or 0) / 1048576, 2)
            disk[p + "write_mbps"] = _r((wb.get(inst) or 0) / 1048576, 2)
            disk[p + "queue"] = _r(qu.get(inst), 0)
        self.disk_instances = [i for i in idle if i != "_Total"]

        raw: dict = {}
        if self.lhm and self.lhm.ok:
            try:
                raw = self.lhm.sample()
                cur = lhm_mod.curated(raw)
                for k, v in cur.items():
                    if k.startswith("gpu_"):
                        gpu["gpu0_" + k[4:]] = v
                    else:
                        hw[k] = v
                for k, v in raw.items():
                    t, name, st, sn = k.split("|", 3)
                    if t == "Storage" and st in ("Temperature", "Level"):
                        disk[f"lhm_{_slug(name)}_{_slug(sn)}"] = v
            except Exception as e:
                if time.time() - self._last_lhm_error > 300:
                    log.warning("LHM sample failed: %s", e)
                    self._last_lhm_error = time.time()

        hw["sample_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        s["hw"] = hw
        s["gpu"] = gpu
        s["disk"] = disk
        s["raw"] = raw
        return s

    def close(self):
        try:
            self.q.close()
        except Exception:
            pass
        self.nv.close()
        if self.lhm:
            self.lhm.close()


def _r(v, n):
    if v is None:
        return None
    return round(v, n) if n else round(v)


def _ms(v):
    return None if v is None else round(v * 1000, 2)


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")[:40]


def _short_luid(inst: str) -> str:
    m = re.search(r"luid_0x[0-9A-Fa-f]+_(0x[0-9A-Fa-f]+)", inst)
    return m.group(1) if m else _slug(inst)
