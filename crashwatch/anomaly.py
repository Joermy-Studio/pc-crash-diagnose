from __future__ import annotations

import collections
import os
import statistics
import time

from .util import JsonlWriter, iso, utcnow

SEV = ("info", "warning", "high", "critical")


class AnomalyDetector:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.th = cfg["thresholds"]
        self.out = JsonlWriter(os.path.join(cfg["data_dir"], "monitoring", "anomalies.jsonl"))
        self.recent: collections.deque = collections.deque(maxlen=500)
        self.hist: collections.deque = collections.deque(maxlen=30)
        self.cooldown: dict[str, float] = {}
        self.last_replay = None
        self.last_t = None
        self.count = collections.Counter()

    def emit(self, key: str, category: str, severity: str, component: str, values: dict, explanation: str,
             confidence: str, events: list | None = None, cooldown_s: int = 300, t=None) -> dict | None:
        now = time.time()
        if now - self.cooldown.get(key, 0) < cooldown_s:
            return None
        self.cooldown[key] = now
        a = {"time_utc": iso(t or utcnow()), "key": key, "category": category, "severity": severity, "component": component,
             "values": values, "events": events or [], "explanation": explanation, "confidence": confidence}
        self.out.write(a)
        self.recent.append(a)
        self.count[severity] += 1
        return a

    def check(self, s: dict, game_running: bool, interval: float) -> list[dict]:
        hw, gpu, disk = s.get("hw", {}), s.get("gpu", {}), s.get("disk", {})
        th = self.th
        found = []

        def add(*a, **k):
            r = self.emit(*a, t=s["_t"], **k)
            if r:
                found.append(r)

        if self.last_t is not None:
            gap = (s["_t"] - self.last_t).total_seconds()
            if gap > max(10, interval * 5):
                add("stall", "system", "warning", "System", {"gap_s": round(gap, 1)},
                    f"Zwischen zwei Messungen lagen {gap:.0f} s statt {interval:.0f} s. Ursache: kurzes Einfrieren des Systems, "
                    "Energiesparmodus oder Ueberlast. Mit Spielstand und Ereignissen vergleichen.", "niedrig", cooldown_s=60)
        self.last_t = s["_t"]

        ct = hw.get("cpu_temp_c")
        if ct is not None and ct >= th["cpu_temp_c"]:
            add("cpu_temp", "thermal", "high" if ct >= th["cpu_temp_c"] + 4 else "warning", "CPU", {"cpu_temp_c": ct},
                f"CPU-Temperatur {ct:.0f} C (Grenze {th['cpu_temp_c']} C). Ryzen 9000 regelt ab 95 C herunter.", "mittel")
        c1, c2 = hw.get("cpu_ccd1_temp_c"), hw.get("cpu_ccd2_temp_c")
        if c1 is not None and c2 is not None and abs(c1 - c2) > 25:
            add("ccd_delta", "thermal", "info", "CPU", {"ccd1": c1, "ccd2": c2},
                "Grosser Temperaturunterschied zwischen den CCDs. Bei ungleicher Last normal; dauerhaft: Kuehlerkontakt pruefen.", "niedrig", cooldown_s=1800)
        gt = gpu.get("gpu0_temp_c")
        if gt is not None and gt >= th["gpu_temp_c"]:
            add("gpu_temp", "thermal", "high" if gt >= th["gpu_temp_c"] + 5 else "warning", "GPU", {"gpu_temp_c": gt},
                f"GPU-Temperatur {gt} C (Grenze {th['gpu_temp_c']} C).", "mittel")
        hs = gpu.get("gpu0_hotspot_c")
        if hs is not None and hs >= th["gpu_hotspot_c"]:
            add("gpu_hotspot", "thermal", "high", "GPU", {"gpu_hotspot_c": hs, "gpu_temp_c": gt},
                f"GPU-Hotspot {hs:.0f} C. Grosser Abstand zur Kerntemperatur deutet auf schlechte Waermeleitpaste/Kuehlerkontakt.", "mittel")
        tm = gpu.get("gpu0_throttle_mask")
        if tm:
            bad = tm & (0x8 | 0x40 | 0x80)
            if bad:
                names = gpu.get("gpu0_throttle", "")
                sev = "high" if tm & 0x80 or tm & 0x8 else "warning"
                expl = ("Die GPU bremst wegen eines HARDWARE-Signals: " + names + ". "
                        "HwPowerBrakeSlowdown/HwSlowdown werden von externer Stromversorgungs-Erkennung ausgeloest "
                        "(Spannungseinbruch am PCIe-Stromstecker oder Netzteil) - ein ernster Hinweis auf die Stromversorgung. "
                        "HwThermalSlowdown: Ueberhitzung.")
                add("gpu_hw_throttle", "power" if tm & 0x88 else "thermal", sev, "GPU/Netzteil", {"throttle": names, "mask": tm,
                    "power_w": gpu.get("gpu0_power_w"), "temp_c": gt}, expl, "mittel", cooldown_s=120)
        vp = gpu.get("gpu0_vram_pct")
        if vp is not None and vp >= th["vram_pct"]:
            add("vram_full", "memory", "warning", "GPU-VRAM", {"vram_pct": vp, "vram_used_mb": gpu.get("gpu0_vram_used_mb")},
                "VRAM fast voll. Kann Ruckler, DXGI_ERROR_DEVICE_REMOVED oder Out-of-Memory im Spiel ausloesen.", "mittel")
        rp = hw.get("ram_pct")
        if rp is not None and rp >= th["ram_pct"]:
            add("ram_full", "memory", "warning", "RAM", {"ram_pct": rp}, "Arbeitsspeicher fast voll.", "mittel")
        cp = hw.get("commit_pct")
        if cp is not None and cp >= th["commit_pct"]:
            add("commit_full", "memory", "high", "RAM/Auslagerung", {"commit_pct": cp, "commit_mb": hw.get("commit_mb"),
                "commit_limit_mb": hw.get("commit_limit_mb")},
                "Commit Charge nahe am Limit. Ist es erreicht, scheitern Speicheranforderungen: Spielabsturz (Out of Memory) moeglich.", "hoch")
        tol = th["rail_tolerance_pct"] / 100
        for key, nom in (("rail_12v", 12.0), ("rail_5v", 5.0), ("rail_3v3", 3.3)):
            v = hw.get(key)
            if v is not None and v > 0.5 and abs(v - nom) > nom * tol:
                add(f"rail_{key}", "power", "high", "Netzteil/Mainboard", {key: v, "nominal": nom},
                    f"{key} = {v:.3f} V, mehr als {th['rail_tolerance_pct']} % von {nom} V entfernt (ATX erlaubt +/-5 %). "
                    "Mainboard-Sensoren sind ungenau; ein Wert weit daneben ist trotzdem ein Hinweis.", "niedrig")
        for k, v in disk.items():
            if k.endswith("_lat_ms") and v is not None and v >= th["disk_latency_ms"]:
                add(f"disklat_{k}", "storage", "warning", k.split("_")[0], {k: v},
                    f"Laufwerk antwortet langsam ({v:.0f} ms). Haeuft sich das, Kabel/Steckplatz/Controller oder Laufwerk pruefen.", "niedrig", cooldown_s=600)
            if "temperature" in k and v is not None and v >= th["disk_temp_c"]:
                add(f"disktemp_{k}", "thermal", "warning", k, {k: v}, "Laufwerk sehr warm.", "niedrig", cooldown_s=1800)
        dpc = hw.get("cpu_dpc_pct")
        if dpc is not None and dpc >= th["dpc_pct"]:
            add("dpc", "driver", "warning", "Treiber", {"dpc_pct": dpc, "interrupt_pct": hw.get("cpu_interrupt_pct")},
                "Hohe DPC-Zeit: ein Treiber blockiert die CPU (Netzwerk, Audio, USB, GPU). Kann Ruckler und Haenger erklaeren.", "niedrig")
        gen, gmax = gpu.get("gpu0_pcie_gen"), None
        st = self.cfg.get("_gpu_static") or []
        if st:
            gmax = st[0].get("pcie_gen_max")
            wmax = st[0].get("pcie_width_max")
            w = gpu.get("gpu0_pcie_width")
            load = gpu.get("gpu0_load_pct") or 0
            if load > 60 and ((gen and gmax and gen < gmax) or (w and wmax and w < wmax)):
                add("pcie_degraded", "pcie", "warning", "GPU/PCIe", {"gen": gen, "gen_max": gmax, "width": w, "width_max": wmax},
                    "PCIe-Verbindung laeuft unter Last langsamer als moeglich. Steckplatz, Riser-Kabel oder BIOS-PCIe-Einstellung pruefen.", "mittel", cooldown_s=3600)
        rc = gpu.get("gpu0_pcie_replay_count")
        if rc is not None:
            if self.last_replay is not None and rc > self.last_replay:
                add("pcie_replay", "pcie", "high", "GPU/PCIe", {"replay_count": rc, "delta": rc - self.last_replay},
                    "PCIe-Uebertragungsfehler (Replay) zwischen GPU und Mainboard. Hinweis auf Signalprobleme: Steckplatz, Riser, Mainboard, GPU.", "mittel", cooldown_s=120)
            self.last_replay = rc

        self.hist.append(s)
        if game_running and len(self.hist) >= 8:
            prev = list(self.hist)[-8:-1]
            gl = [p.get("gpu", {}).get("gpu0_load_pct") for p in prev]
            gl = [x for x in gl if x is not None]
            now_l = gpu.get("gpu0_load_pct")
            if gl and now_l is not None and statistics.mean(gl) > 85 and now_l < 85 - th["gpu_load_drop_pct"]:
                add("gpu_load_drop", "gpu", "info", "GPU", {"before_avg": round(statistics.mean(gl)), "now": now_l},
                    "GPU-Auslastung brach im Spiel ploetzlich ein. Oft harmlos (Ladebildschirm, Menue); kurz vor einem Absturz relevant.", "niedrig", cooldown_s=120)
            ck = [p.get("gpu", {}).get("gpu0_clock_core_mhz") for p in prev]
            ck = [x for x in ck if x]
            now_c = gpu.get("gpu0_clock_core_mhz")
            if ck and now_c and (gpu.get("gpu0_load_pct") or 0) > 80 and now_c < statistics.median(ck) * (1 - th["clock_drop_pct"] / 100):
                add("gpu_clock_drop", "gpu", "warning", "GPU", {"before_median": statistics.median(ck), "now": now_c,
                    "throttle": gpu.get("gpu0_throttle")}, "GPU-Takt fiel unter Last stark ab.", "niedrig", cooldown_s=120)
            pw = [p.get("gpu", {}).get("gpu0_power_w") for p in prev[-1:]]
            if pw and pw[0] is not None and gpu.get("gpu0_power_w") is not None and gpu["gpu0_power_w"] - pw[0] >= th["power_spike_w"]:
                add("gpu_power_step", "power", "info", "GPU", {"from_w": pw[0], "to_w": gpu["gpu0_power_w"]},
                    "Schneller Lastsprung der GPU. Netzteile mit schwacher Transientenreaktion schalten bei solchen Spruengen ab.", "niedrig", cooldown_s=60)
        cpu_l = hw.get("cpu_load_pct") or 0
        if len(self.hist) >= 8 and cpu_l > 40:
            prev = [p.get("hw", {}).get("cpu_clock_avg_mhz") for p in list(self.hist)[-8:-1]]
            prev = [x for x in prev if x]
            now_c = hw.get("cpu_clock_avg_mhz")
            if prev and now_c and now_c < statistics.median(prev) * (1 - th["clock_drop_pct"] / 100):
                add("cpu_clock_drop", "cpu", "warning", "CPU", {"before_median": statistics.median(prev), "now": now_c, "cpu_temp_c": ct},
                    "Effektiver CPU-Takt fiel unter Last stark ab (thermisch, Power-Limit oder Firmware-Drosselung).", "niedrig", cooldown_s=120)
        return found

    def from_event(self, e: dict) -> dict | None:
        sig = e.get("signal")
        if not sig:
            return None
        msg = (e.get("message") or "")[:600]
        ev = [{"time_utc": e.get("time_utc"), "provider": e.get("provider"), "event_id": e.get("event_id")}]
        table = {
            "whea_fatal": ("hardware", "critical", "CPU/RAM/PCIe", "Nicht korrigierbarer Hardwarefehler (WHEA). Quelle steht in der Meldung.", "hoch"),
            "whea_corrected": ("hardware", "high", "CPU/RAM/PCIe", "Korrigierter Hardwarefehler (WHEA). Einzelne sind moeglich, Haeufung = instabile Hardware/Spannung/Takt.", "mittel"),
            "gpu_tdr": ("gpu_driver", "high", "GPU/Treiber", "Grafiktreiber reagierte nicht und wurde zurueckgesetzt (TDR).", "hoch"),
            "gpu_driver_error": ("gpu_driver", "high", "GPU/Treiber", "Fehler des Grafiktreibers.", "mittel"),
            "live_kernel_event": ("gpu_driver", "high", "GPU/Treiber", "LiveKernelEvent: Windows hat einen Treiber-/Hardware-Haenger ohne Bluescreen protokolliert (oft 141/117 = GPU).", "mittel"),
            "storage_error": ("storage", "warning", "Laufwerk/Controller", "Fehler im Speicher-Stack (Laufwerk, Controller, Treiber, Kabel).", "mittel"),
            "resource_exhaustion": ("memory", "high", "RAM/Auslagerung", "Windows meldet Speichererschoepfung (virtueller Speicher).", "hoch"),
            "cpu_firmware_limited": ("cpu", "warning", "CPU/Firmware", "Prozessorgeschwindigkeit wird durch Firmware begrenzt (Kernel-Processor-Power 37).", "mittel"),
            "app_crash": ("application", "warning", "Anwendung", "Eine Anwendung ist abgestuerzt.", "hoch"),
            "app_hang": ("application", "warning", "Anwendung", "Eine Anwendung hat nicht mehr reagiert.", "hoch"),
        }
        if sig not in table:
            return None
        cat, sev, comp, expl, conf = table[sig]
        info = e.get("info") or {}
        vals = {k: info.get(k) for k in ("AppName", "ModuleName", "ExceptionCode", "EventName", "P1") if info.get(k)}
        return self.emit(f"evt_{sig}_{e.get('record_id')}", cat, sev, comp, vals, expl + (" Meldung: " + msg if msg else ""), conf,
                         events=ev, cooldown_s=0)
