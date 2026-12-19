from __future__ import annotations

import collections
import os
import re
import statistics

from .util import read_json, read_jsonl

BUGCHECKS = {
    0x0: ("Kein Bluescreen-Code (Strom weg, Reset oder harter Freeze)", "Netzteil/Stromversorgung, harter Freeze"),
    0x124: ("WHEA_UNCORRECTABLE_ERROR", "Hardware: CPU (Takt/Spannung/PBO/Curve Optimizer), RAM/EXPO, PCIe, Spannungsversorgung"),
    0x116: ("VIDEO_TDR_FAILURE", "GPU/Grafiktreiber, GPU-Stromversorgung, GPU-Uebertaktung"),
    0x117: ("VIDEO_TDR_TIMEOUT_DETECTED", "GPU/Grafiktreiber"),
    0x141: ("VIDEO_ENGINE_TIMEOUT_DETECTED", "GPU/Grafiktreiber"),
    0x1A8: ("VIDEO_DXGKRNL_BLACK_SCREEN_LIVEDUMP", "GPU/Grafiktreiber"),
    0x1A: ("MEMORY_MANAGEMENT", "RAM/EXPO/Speichercontroller, seltener Treiber"),
    0x4E: ("PFN_LIST_CORRUPT", "RAM/EXPO, Treiber"),
    0x50: ("PAGE_FAULT_IN_NONPAGED_AREA", "RAM, Treiber, Laufwerk"),
    0x0A: ("IRQL_NOT_LESS_OR_EQUAL", "Treiber, RAM-Instabilitaet"),
    0xD1: ("DRIVER_IRQL_NOT_LESS_OR_EQUAL", "Treiber (Netzwerk, Anti-Cheat, Monitoring, GPU), RAM"),
    0x3B: ("SYSTEM_SERVICE_EXCEPTION", "Treiber (oft GPU/Anti-Cheat), RAM"),
    0x1E: ("KMODE_EXCEPTION_NOT_HANDLED", "Treiber, CPU/RAM-Instabilitaet"),
    0x7E: ("SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", "Treiber"),
    0x7F: ("UNEXPECTED_KERNEL_MODE_TRAP", "Hardware (CPU/RAM), Treiber"),
    0x101: ("CLOCK_WATCHDOG_TIMEOUT", "CPU-Instabilitaet (Spannung/Takt/PBO), BIOS"),
    0x133: ("DPC_WATCHDOG_VIOLATION", "Treiber (Speicher-/Chipsatz-/GPU-Treiber), SSD-Firmware"),
    0x139: ("KERNEL_SECURITY_CHECK_FAILURE", "Treiber, RAM"),
    0xEF: ("CRITICAL_PROCESS_DIED", "Systemdateien, Laufwerk, RAM"),
    0xF4: ("CRITICAL_OBJECT_TERMINATION", "Laufwerk/Controller/Kabel"),
    0x7A: ("KERNEL_DATA_INPAGE_ERROR", "Laufwerk/Controller/Kabel, RAM"),
    0x77: ("KERNEL_STACK_INPAGE_ERROR", "Laufwerk/Controller, RAM"),
    0x154: ("UNEXPECTED_STORE_EXCEPTION", "Laufwerk/Speicher-Treiber"),
    0x9F: ("DRIVER_POWER_STATE_FAILURE", "Treiber + Energiesparen"),
    0x19: ("BAD_POOL_HEADER", "Treiber, RAM"),
    0xC2: ("BAD_POOL_CALLER", "Treiber"),
    0x109: ("CRITICAL_STRUCTURE_CORRUPTION", "RAM, Treiber"),
    0x1E0: ("ILLEGAL_ATS_INITIALIZATION", "PCIe/IOMMU"),
}

GPU_DRIVER_MODULES = re.compile(r"^(nvwgf2umx|nvd3dumx|nvoglv|nvlddmkm|nvgpucomp|nvapi|nvldumd|nvcuda|amdxx|atiumd|amdxc|aticfx|"
                                r"amdkmdag|igd|igxe|igc)", re.I)
DX_MODULES = re.compile(r"^(d3d1[12]|dxgi|d3d9|dxcore|D3DCompiler|vulkan-1)", re.I)
OVERLAY_MODULES = re.compile(r"(RTSSHooks|DiscordHook|GameOverlay|nvspcap|nvcamera|obs-|graphics-hook|Overwolf|MSIAfterburner|"
                             r"gameoverlayrenderer|EOSOVH|uplay_overlay|upc_r2|igo64)", re.I)
ANTI_CHEAT = re.compile(r"(EasyAntiCheat|EAC|BattlEye|BE(Client|Daemon)|vgk|vanguard)", re.I)


def fnum(v):
    if v is None or v == "":
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def series(rows: list[dict], key: str) -> list[float]:
    return [x for x in (fnum(r.get(key)) for r in rows) if x is not None]


def stat(rows: list[dict], key: str) -> dict | None:
    s = series(rows, key)
    if not s:
        return None
    return {"min": round(min(s), 2), "max": round(max(s), 2), "avg": round(statistics.mean(s), 2), "last": round(s[-1], 2), "n": len(s)}


KEY_METRICS = ["cpu_temp_c", "cpu_ccd1_temp_c", "cpu_ccd2_temp_c", "cpu_load_pct", "cpu_load_max_thread_pct", "cpu_clock_avg_mhz",
               "cpu_clock_max_mhz", "cpu_package_power_w", "cpu_core_voltage_v", "cpu_soc_voltage_v", "ram_pct", "commit_pct", "commit_mb",
               "hard_faults_ps", "pagefile_pct", "cpu_dpc_pct", "rail_12v", "rail_5v", "rail_3v3", "board_temp_c", "vrm_temp_c",
               "chipset_temp_c", "dimm_temp_max_c", "acpi_thermal_zone_c", "gpu0_temp_c", "gpu0_hotspot_c", "gpu0_mem_temp_c",
               "gpu0_load_pct", "gpu0_mem_ctrl_load_pct", "gpu0_clock_core_mhz", "gpu0_clock_mem_mhz", "gpu0_power_w", "gpu0_vram_pct",
               "gpu0_vram_used_mb", "gpu0_fan_pct", "gpu0_pcie_gen", "gpu0_pcie_width", "gpu0_pcie_replay_count", "game_cpu_pct",
               "game_private_mb", "game_working_set_mb", "game_vram_mb", "game_gpu_pct", "game_handles", "game_threads"]


def summarize_window(rows: list[dict]) -> dict:
    out = {}
    for k in KEY_METRICS:
        s = stat(rows, k)
        if s:
            out[k] = s
    thr = [r.get("gpu0_throttle") for r in rows if r.get("gpu0_throttle")]
    if thr:
        out["gpu0_throttle_reasons_seen"] = dict(collections.Counter(thr).most_common(8))
    return out


def last_seconds(rows: list[dict], end_iso: str, seconds: int) -> list[dict]:
    from .util import parse_iso
    import datetime as dt
    try:
        end = parse_iso(end_iso)
    except Exception:
        return rows[-max(1, seconds // 2):]
    start = end - dt.timedelta(seconds=seconds)
    out = []
    for r in rows:
        try:
            if parse_iso(r["ts_utc"]) >= start:
                out.append(r)
        except Exception:
            pass
    return out


def _whea_component(msg: str) -> str:
    m = msg or ""
    for pat, comp in ((r"Cache Hierarchy|Cachehierarchie|Cache-Hierarchie", "CPU-Kern/Cache (Takt/Spannung, PBO/Curve Optimizer, defekte CPU)"),
                      (r"PCI Express|PCIe|PCI-Express", "PCIe (GPU-Steckplatz, Riser, NVMe, Mainboard)"),
                      (r"Memory|Speicher", "Arbeitsspeicher/Speichercontroller (EXPO, Spannung, Modul)"),
                      (r"Bus/Interconnect|Bus/Verbindung|Interconnect", "CPU-Interconnect (Infinity Fabric/FCLK, SoC-Spannung)"),
                      (r"Translation Lookaside|TLB", "CPU-Kern"), (r"Internal parity|interne Parit", "CPU")):
        if re.search(pat, m, re.I):
            return comp
    return "unbekannt (Meldung lesen)"


def analyze(summary: dict, pre_rows: list[dict], events: list[dict], inventory: dict | None, availability: dict | None) -> dict:
    hyps: list[dict] = []
    kinds = set(summary.get("types", []))
    crash_t = summary.get("time_utc")
    last30 = last_seconds(pre_rows, crash_t, 30) if pre_rows else []
    last120 = last_seconds(pre_rows, crash_t, 120) if pre_rows else []
    w_all = summarize_window(pre_rows)
    w30 = summarize_window(last30)
    ev_by_sig = collections.defaultdict(list)
    for e in events:
        if e.get("signal"):
            ev_by_sig[e["signal"]].append(e)

    def H(cause, component, conf, evidence, against=None, steps=None):
        hyps.append({"cause": cause, "component": component, "confidence": conf,
                     "confidence_label": "hoch" if conf >= 0.7 else ("mittel" if conf >= 0.4 else "niedrig"),
                     "evidence": evidence, "against": against or [], "next_steps": steps or []})

    gpu_power = (w30.get("gpu0_power_w") or {}).get("max")
    gpu_limit = None
    for r in reversed(pre_rows):
        gpu_limit = fnum(r.get("gpu0_power_limit_w"))
        if gpu_limit:
            break
    cpu_load30 = (w30.get("cpu_load_pct") or {}).get("max")
    gpu_load30 = (w30.get("gpu0_load_pct") or {}).get("max")
    under_load = (gpu_load30 or 0) >= 60 or (cpu_load30 or 0) >= 50

    bc = summary.get("bugcheck") or {}
    code = bc.get("code")
    if code is not None:
        name, comp = BUGCHECKS.get(code, (f"0x{code:X}", "siehe Bugcheck-Referenz"))
        if code == 0:
            ev = [f"Kernel-Power 41 ohne Bugcheck-Code: Windows wurde nicht geordnet beendet und hat keinen Bluescreen geschrieben."]
            ag = []
            if bc.get("power_button_ts"):
                ev.append("Power-Taste wurde gedrueckt/gehalten (PowerButtonTimestamp != 0): wahrscheinlich eingefroren und von Hand neu gestartet.")
                H("System eingefroren, danach von Hand ausgeschaltet", "CPU/RAM/GPU/Treiber (Freeze)", 0.55, ev,
                  steps=["Beim naechsten Freeze 2 min warten, ob ein Bluescreen kommt", "RAM ohne EXPO testen", "GPU-Treiber sauber neu installieren (DDU)"])
            else:
                if under_load:
                    ev.append(f"Unter Last kurz vorher: GPU bis {gpu_load30}% / {gpu_power} W, CPU bis {cpu_load30}%.")
                    conf = 0.6
                else:
                    ag.append("Kurz vor dem Neustart lag keine hohe Last an (Netzteil-Abschaltung typischerweise unter Last).")
                    conf = 0.3
                if (w_all.get("rail_12v") or {}).get("min") is not None:
                    ev.append(f"12V-Sensor min {w_all['rail_12v']['min']} V im Fenster (Mainboard-Sensor, traege).")
                H("Netzteil/Stromversorgung schaltet ab (oder Stromunterbrechung)", "Netzteil, PCIe-Stromkabel, Steckdosenleiste", conf, ev, ag,
                  ["Anderes Netzteil (gleiche/hoehere Leistung, gute Marke) testen - der einzige sichere Test",
                   "Separate PCIe-Stromkabel statt Y-Kabel/Daisy-Chain fuer die GPU", "Direkt an Wandsteckdose ohne Leiste/USV testen",
                   "Test: GPU-Power-Limit im Treiber-Tool um 20-30 % senken; werden Abstuerze seltener, spricht das fuer Lastspitzen"])
        else:
            conf = 0.75 if code in (0x124, 0x116, 0x1A, 0x101, 0x7A, 0xF4) else 0.55
            H(f"Bluescreen {name} (0x{code:X})", comp, conf, [f"BugCheck-Code 0x{code:X} ({name})",
              f"Parameter: {bc.get('params')}" if bc.get("params") else "Parameter nicht verfuegbar",
              f"Minidump: {', '.join(summary.get('minidumps') or []) or 'keiner gefunden'}"],
              steps=["Minidump mit WinDbg '!analyze -v' auswerten (oder Datei an KI geben)", "BIOS aktuell? Chipsatztreiber aktuell?"])

    whea = ev_by_sig.get("whea_fatal", []) + ev_by_sig.get("whea_corrected", [])
    if whea:
        comps = collections.Counter(_whea_component(e.get("message") or "") for e in whea)
        fatal = len(ev_by_sig.get("whea_fatal", []))
        H("Hardwarefehler laut WHEA", ", ".join(comps), 0.8 if fatal else 0.55,
          [f"{len(whea)} WHEA-Ereignisse im Fenster ({fatal} fatal)", f"Quellen: {dict(comps)}"],
          steps=["PBO/Curve Optimizer/CPU-OC aus, EXPO aus, dann erneut testen", "BIOS-Update, SoC-Spannung nicht ueber 1.3 V",
                 "Bei PCIe-Fehlern: GPU fest im Slot, PCIe auf Gen4 fest einstellen"])

    tdr = ev_by_sig.get("gpu_tdr", []) + ev_by_sig.get("gpu_driver_error", []) + ev_by_sig.get("live_kernel_event", [])
    fm = summary.get("faulting_module") or ""
    if tdr or GPU_DRIVER_MODULES.search(fm) or "GPU_DRIVER_RESET" in kinds:
        ev = []
        if tdr:
            ev.append(f"{len(tdr)} Grafiktreiber-Ereignisse (TDR/nvlddmkm/LiveKernelEvent) im Fenster")
        if GPU_DRIVER_MODULES.search(fm):
            ev.append(f"Fehlerhaftes Modul im Spiel: {fm} (Grafiktreiber)")
        t = (w30.get("gpu0_temp_c") or {}).get("max")
        if t is not None:
            ev.append(f"GPU-Temperatur zuletzt max {t} C")
        ag = []
        if t is not None and t < 80:
            ag.append("GPU nicht heiss: Ueberhitzung unwahrscheinlich")
        H("Grafiktreiber stuerzt ab / GPU haengt (TDR)", "GPU, Grafiktreiber, GPU-Stromversorgung, PCIe", 0.7 if tdr else 0.5, ev, ag,
          ["Treiber mit DDU sauber neu installieren (andere Version testen, Studio-Treiber)", "GPU-OC/Undervolt-Profile entfernen",
           "Overlays testweise aus (Discord, NVIDIA, Ubisoft, RTSS)", "Separate PCIe-Stromkabel"])

    exc = summary.get("exception_code")
    if exc and "GAME_CRASH" in kinds and not GPU_DRIVER_MODULES.search(fm):
        ev = [f"Ausnahme {exc} in Modul {fm or 'unbekannt'}"]
        if DX_MODULES.search(fm):
            H("DirectX-Fehler im Spiel", "GPU/Treiber/DirectX", 0.5, ev, steps=["Spiel im DX11- statt DX12-Modus testen", "Treiber neu installieren"])
        elif OVERLAY_MODULES.search(fm):
            H("Overlay/Hook stuerzt im Spiel ab", "Overlay-Software", 0.65, ev, steps=["Genanntes Overlay abschalten"])
        elif ANTI_CHEAT.search(fm):
            H("Anti-Cheat-Konflikt", "EasyAntiCheat/Monitoring-Treiber", 0.5, ev,
              steps=["EAC reparieren (Spielordner EasyAntiCheat_Setup.exe)", "Monitoring-Tools mit Kernel-Treiber testweise beenden"])
        else:
            H("Absturz im Spielcode oder Speicherfehler", "Spiel / RAM-Stabilitaet", 0.35, ev,
              ["Gleiche Adresse bei jedem Absturz spricht fuer Spielfehler/Spieldateien, wechselnde Adressen fuer instabilen RAM/CPU"],
              ["Spieldateien in Ubisoft Connect ueberpruefen", "EXPO testweise aus", "Vergleich der Absturzadressen ueber mehrere Abstuerze (crash_comparison.json)"])

    th = []
    for k, lim in (("cpu_temp_c", 95), ("gpu0_temp_c", 87), ("gpu0_hotspot_c", 105), ("gpu0_mem_temp_c", 100), ("vrm_temp_c", 110)):
        v = (w30.get(k) or w_all.get(k) or {}).get("max")
        if v is not None and v >= lim - 5:
            th.append(f"{k} erreichte {v}")
    if th:
        H("Ueberhitzung", "Kuehlung", 0.55, th, steps=["Staub, Waermeleitpaste, Gehaeuseluefter pruefen"])
    elif pre_rows and any(k in w_all for k in ("cpu_temp_c", "gpu0_temp_c")):
        hyps.append({"cause": "Ueberhitzung", "component": "Kuehlung", "confidence": 0.05, "confidence_label": "unwahrscheinlich",
                     "evidence": [], "against": [f"{k}: max {w_all[k]['max']}" for k in ("cpu_temp_c", "gpu0_temp_c", "gpu0_hotspot_c") if k in w_all],
                     "next_steps": []})

    mem = []
    if (w_all.get("commit_pct") or {}).get("max", 0) >= 90:
        mem.append(f"Commit bis {w_all['commit_pct']['max']} %")
    if (w_all.get("gpu0_vram_pct") or {}).get("max", 0) >= 95:
        mem.append(f"VRAM bis {w_all['gpu0_vram_pct']['max']} %")
    if ev_by_sig.get("resource_exhaustion"):
        mem.append("Resource-Exhaustion-Ereignis")
    if mem:
        H("Speicher knapp (RAM/Commit/VRAM)", "RAM/Auslagerungsdatei/VRAM", 0.5, mem,
          steps=["Auslagerungsdatei systemverwaltet lassen, genug freien Platz auf C:", "Texturqualitaet senken"])

    thr_seen = w_all.get("gpu0_throttle_reasons_seen") or {}
    hw_brake = [k for k in thr_seen if "HwPowerBrake" in k or "HwSlowdown" in k]
    if hw_brake:
        H("GPU meldet Hardware-Bremse (Stromversorgung)", "Netzteil / PCIe-Stromkabel / GPU", 0.6,
          [f"Throttle-Gruende im Fenster: {hw_brake}"], steps=["PCIe-Stromkabel und Stecker pruefen (fest, nicht geknickt)", "Anderes Netzteil testen"])

    st = ev_by_sig.get("storage_error", [])
    if st:
        provs = collections.Counter(e.get("provider") for e in st)
        H("Laufwerk/Controller meldet Fehler", "SSD/HDD, Controller, Kabel", 0.45 if "BSOD" not in kinds else 0.6,
          [f"{len(st)} Speicher-Ereignisse: {dict(provs)}"], steps=["SMART-Werte in storage_health pruefen", "SSD-Firmware aktualisieren"])

    if "GAME_HANG" in kinds:
        gl = (w30.get("gpu0_load_pct") or {}).get("last")
        H("Spiel reagierte nicht", "Spiel/GPU/Treiber", 0.4, [f"GPU-Last zuletzt {gl} %"],
          steps=["Kam danach ein TDR-Ereignis? Dann GPU/Treiber", "Ohne TDR: Spiel/Anti-Cheat/Laufwerk"])

    bg = []
    ma = (inventory or {}).get("memory_assessment") or {}
    for n in ma.get("notes", []):
        bg.append("RAM: " + n)
    gs = (inventory or {}).get("graphics_settings") or {}
    if gs.get("TdrDelay") or gs.get("TdrLevel") is not None:
        bg.append(f"TDR-Registry wurde veraendert: {gs}")

    if not hyps:
        H("Keine eindeutige Ursache in den Daten", "unbekannt", 0.1, ["Keine passenden Ereignisse oder Messwerte im Fenster"],
          steps=["Weitere Abstuerze sammeln; Muster ergeben sich oft erst ab 3-5 Abstuerzen (crash_comparison.json)"])
    hyps.sort(key=lambda h: -h["confidence"])
    return {
        "hypotheses": hyps,
        "background_factors": bg,
        "window_stats_all": w_all,
        "window_stats_last30s": w30,
        "window_stats_last120s": summarize_window(last120),
        "note": "Zeitliche Korrelation ist kein Ursachennachweis. Die Konfidenz bewertet nur, wie gut die Daten zur Erklaerung passen.",
        "missing_sensors": {k: v for k, v in (availability or {}).items() if v != "ok"},
    }


def analysis_text(summary: dict, a: dict) -> str:
    L = [f"CRASH {summary['crash_id']}", "=" * 60,
         f"Zeit (UTC):   {summary.get('time_utc')}", f"Zeit (lokal): {summary.get('time_local')}",
         f"Typ:          {', '.join(summary.get('types', []))}",
         f"Spiel:        {summary.get('game') or '-'}  (Laufzeit {summary.get('game_runtime_s')} s)" if summary.get("game") else "Spiel:        keins aktiv",
         ""]
    if summary.get("exit_desc"):
        L.append(f"Spiel-Exit-Code: {summary.get('exit_desc')}")
    if summary.get("faulting_module"):
        L.append(f"Fehlerhaftes Modul: {summary['faulting_module']}  Ausnahme: {summary.get('exception_code')}")
    if summary.get("bugcheck"):
        L.append(f"Bugcheck: {summary['bugcheck']}")
    L += ["", "MOEGLICHE URSACHEN (sortiert nach Konfidenz)", "-" * 60]
    for i, h in enumerate(a["hypotheses"], 1):
        L.append(f"{i}. {h['cause']}  [{h['confidence_label']}, {h['confidence']:.2f}]")
        L.append(f"   Komponente: {h['component']}")
        for e in h["evidence"]:
            L.append(f"   + {e}")
        for e in h["against"]:
            L.append(f"   - {e}")
        for e in h["next_steps"]:
            L.append(f"   > {e}")
        L.append("")
    if a.get("background_factors"):
        L += ["HINTERGRUND", "-" * 60] + [f"* {b}" for b in a["background_factors"]] + [""]
    L += ["LETZTE 30 SEKUNDEN VOR DEM EREIGNIS", "-" * 60]
    for k, v in a.get("window_stats_last30s", {}).items():
        L.append(f"{k:32s} {v}")
    L += ["", "FEHLENDE SENSOREN", "-" * 60] + [f"{k}: {v}" for k, v in a.get("missing_sensors", {}).items()]
    L += ["", a["note"]]
    return "\n".join(L)


def compare(root: str) -> dict:
    crashes = []
    cdir = os.path.join(root, "crashes")
    if os.path.isdir(cdir):
        for d in sorted(os.listdir(cdir)):
            s = read_json(os.path.join(cdir, d, "crash_summary.json"))
            if s:
                crashes.append(s)
    sessions = read_jsonl(os.path.join(root, "games", "sessions.jsonl"))
    out: dict = {"crash_count": len(crashes), "session_count": len(sessions)}
    out["types"] = dict(collections.Counter(t for c in crashes for t in c.get("types", [])))
    out["bugcheck_codes"] = dict(collections.Counter(f"0x{c['bugcheck']['code']:X}" for c in crashes if (c.get("bugcheck") or {}).get("code") is not None))
    out["faulting_modules"] = dict(collections.Counter(c.get("faulting_module") for c in crashes if c.get("faulting_module")))
    out["exception_codes"] = dict(collections.Counter(c.get("exception_code") for c in crashes if c.get("exception_code")))
    out["fault_offsets"] = dict(collections.Counter(f"{c.get('faulting_module')}+{c.get('fault_offset')}" for c in crashes if c.get("fault_offset")))
    out["games"] = dict(collections.Counter(c.get("game") or "(kein Spiel)" for c in crashes))
    out["top_hypotheses"] = dict(collections.Counter((c.get("top_hypothesis") or "-") for c in crashes))
    out["whea_events_per_crash"] = [c.get("counts", {}).get("whea", 0) for c in crashes]
    out["tdr_events_per_crash"] = [c.get("counts", {}).get("display", 0) for c in crashes]
    out["game_runtime_at_crash_s"] = [c.get("game_runtime_s") for c in crashes if c.get("game_runtime_s") is not None]
    out["local_hour_of_crash"] = dict(collections.Counter((c.get("time_local") or "")[11:13] for c in crashes))

    def agg(items, key):
        vals = [((s.get("stats") or {}).get(key) or {}).get("max") for s in items]
        vals = [v for v in vals if v is not None]
        return {"n": len(vals), "avg_of_max": round(statistics.mean(vals), 1), "max": max(vals)} if vals else None

    bad = [s for s in sessions if s.get("crashed")]
    good = [s for s in sessions if not s.get("crashed") and s.get("outcome") == "exited_normally"]
    keys = ["cpu_temp_c", "gpu_temp_c", "gpu_hotspot_c", "gpu_power_w", "gpu_load_pct", "cpu_package_power_w", "vram_pct", "commit_pct",
            "game_private_mb", "game_vram_mb", "rail_12v"]
    out["sessions_crashed_vs_normal"] = {k: {"crashed": agg(bad, k), "normal": agg(good, k)} for k in keys}
    out["session_durations_s"] = {"crashed": [s.get("duration_s") for s in bad], "normal": [s.get("duration_s") for s in good]}
    out["games_with_crash_sessions"] = dict(collections.Counter(s.get("game") for s in bad))
    out["games_with_normal_sessions"] = dict(collections.Counter(s.get("game") for s in good))

    pats = []
    n = len(crashes)
    if n >= 2:
        for label, d in (("Typ", out["types"]), ("Bugcheck", out["bugcheck_codes"]), ("Modul", out["faulting_modules"]),
                         ("Ursache", out["top_hypotheses"]), ("Spiel", out["games"])):
            for k, v in d.items():
                if v >= 2 and v / n >= 0.5:
                    pats.append(f"{label} '{k}' in {v} von {n} Abstuerzen")
        if sum(1 for x in out["whea_events_per_crash"] if x) >= 2:
            pats.append(f"WHEA-Ereignisse rund um {sum(1 for x in out['whea_events_per_crash'] if x)} von {n} Abstuerzen")
        offs = [k for k, v in out["fault_offsets"].items() if v >= 2]
        if offs:
            pats.append(f"Gleiche Absturzadresse mehrfach: {offs} - spricht eher fuer einen Fehler im Spiel/Treiber als fuer instabile Hardware")
        elif len(out["fault_offsets"]) >= 3:
            pats.append("Absturzadressen wechseln jedes Mal - typisch fuer instabile Hardware (RAM/CPU) statt fuer einen festen Programmfehler")
        if any(g != "(kein Spiel)" and "Division" not in g for g in out["games"]):
            pats.append("Abstuerze auch ausserhalb von The Division")
        elif out["games"] and all("Division" in g for g in out["games"]):
            pats.append("Bisher alle Abstuerze waehrend The Division")
    hist = historical_incidents(root)
    out["historical_unclean_shutdowns"] = hist
    if hist:
        types = collections.Counter(h["type"] for h in hist)
        codes = collections.Counter(h["bugcheck_hex"] for h in hist if h["bugcheck_hex"] and h["bugcheck_code"])
        pats.append(f"Windows-Ereignisprotokoll: {len(hist)} unsaubere Neustarts (Kernel-Power 41) seit {hist[0]['time_local'][:10]}: {dict(types)}")
        if codes:
            pats.append(f"Bluescreen-Codes darunter: {dict(codes)}")
        nobc = types.get("UNEXPECTED_RESTART", 0)
        if nobc and nobc / len(hist) >= 0.5:
            pats.append(f"{nobc} von {len(hist)} ohne Bluescreen-Code und ohne Power-Taste: PC ging schlagartig aus - typisch fuer "
                        "Netzteil/Stromversorgung, Spannungseinbruch, Ueberhitzungsschutz oder harte Hardware-Haenger (nicht beweisend)")
        gpu_before = sum(1 for h in hist if any(e["signal"] in ("gpu_driver_error", "gpu_tdr", "live_kernel_event") for e in h["events_15min_before"]))
        if gpu_before:
            pats.append(f"Bei {gpu_before} dieser Neustarts gab es in den 15 Minuten davor Grafiktreiber-Fehler")
    out["patterns"] = pats or ["Noch zu wenige Abstuerze fuer Muster (mindestens 2-3 noetig)"]
    return out


def _systemtime_utc(binary_hex: str):
    import datetime as dt
    try:
        b = bytes.fromhex(binary_hex)
        import struct
        y, mo, _dow, d, h, mi, s, ms = struct.unpack("<8H", b[16:32])
        return dt.datetime(y, mo, d, h, mi, s, ms * 1000, tzinfo=dt.timezone.utc)
    except Exception:
        return None


def historical_incidents(root: str) -> list[dict]:
    import datetime as dt
    from .util import parse_iso, local_str
    ev = []
    for name in ("power_events", "display_events", "whea_events", "storage_events", "windows_application"):
        ev += read_jsonl(os.path.join(root, "events", f"{name}.jsonl"))
    for e in ev:
        try:
            e["_t"] = parse_iso(e["time_utc"])
        except Exception:
            e["_t"] = None
    ev = [e for e in ev if e["_t"] is not None]
    ev.sort(key=lambda e: e["_t"])
    out = []
    kp = [e for e in ev if e.get("signal") == "kernel_power_41"]
    for k in kp:
        near = [e for e in ev if abs((e["_t"] - k["_t"]).total_seconds()) <= 300]
        c6008 = [e for e in near if e.get("signal") == "unexpected_shutdown_6008"]
        e6008 = min(c6008, key=lambda e: abs((e["_t"] - k["_t"]).total_seconds())) if c6008 else None
        crash_t = _systemtime_utc(((e6008 or {}).get("data") or {}).get("_binary", "")) if e6008 else None
        d = k.get("data") or {}
        code = d.get("BugcheckCode")
        try:
            code = int(code)
        except (TypeError, ValueError):
            code = None
        cbc = [e for e in near if e.get("signal") == "bugcheck"] if code else []
        bc = min(cbc, key=lambda e: abs((e["_t"] - k["_t"]).total_seconds())) if cbc else None
        t = crash_t or k["_t"]
        before = [e for e in ev if t - dt.timedelta(minutes=15) <= e["_t"] <= t + dt.timedelta(seconds=30)]
        inc = {
            "time_utc": t.isoformat().replace("+00:00", "Z"), "time_local": local_str(t),
            "boot_after_utc": k["time_utc"], "time_source": "EventLog 6008 (letzter Lebenszeitpunkt)" if crash_t else "Kernel-Power 41 (Neustartzeit)",
            "bugcheck_code": code, "bugcheck_hex": f"0x{code:X}" if code is not None else None,
            "bugcheck_name": BUGCHECKS.get(code, ("?",))[0] if code is not None else None,
            "bugcheck_1001": ((bc or {}).get("data") or {}).get("param1"), "dump": ((bc or {}).get("data") or {}).get("param2"),
            "power_button": d.get("PowerButtonTimestamp") not in (None, "0"),
            "type": "BSOD" if code else ("FREEZE_POWER_BUTTON" if d.get("PowerButtonTimestamp") not in (None, "0") else "UNEXPECTED_RESTART"),
            "events_15min_before": [{"time_utc": e["time_utc"], "provider": e.get("provider"), "id": e.get("event_id"), "signal": e.get("signal"),
                                     "app": (e.get("info") or {}).get("AppName"), "module": (e.get("info") or {}).get("ModuleName"),
                                     "msg": (e.get("message") or "")[:160]}
                                    for e in before if e.get("signal") and e.get("signal") not in ("kernel_power_41", "unexpected_shutdown_6008")],
        }
        out.append(inc)
    return out
