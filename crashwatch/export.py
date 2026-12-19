from __future__ import annotations

import csv
import datetime as dt
import getpass
import hashlib
import io
import json
import os
import re
import socket
import zipfile

from . import analysis, report, store
from .util import ensure_dir, iso, local_str, parse_iso, read_json, read_jsonl, utcnow

TEXT_EXT = (".json", ".jsonl", ".csv", ".txt", ".log", ".wer", ".xml", ".html", ".ini", ".md")

DATA_DICTIONARY = """DATENWOERTERBUCH (Spalten der CSV-Dateien)
Alle Zeitstempel ts_utc / time_utc sind UTC (ISO 8601). Lokale Zeit steht zusaetzlich in den Zusammenfassungen.
Alle Messreihen einer Messung haben denselben ts_utc (Join-Schluessel).
Leeres Feld = Sensor nicht verfuegbar (nicht 0!).

CPU
 cpu_load_pct              CPU-Last gesamt in %
 cpu_load_max_thread_pct   hoechste Last eines logischen Prozessors
 cpu_load_tNN              Last je logischem Prozessor (Thread NN)
 cpu_clock_tNN_mhz         effektiver Takt je logischem Prozessor (Windows: Processor Frequency x % Processor Performance)
 cpu_clock_avg/max/min_mhz effektiver Takt Mittel/Max/Min
 cpu_utility_pct           % Processor Utility (taktbereinigte Auslastung)
 cpu_temp_c                CPU Tctl/Tdie (LibreHardwareMonitor)
 cpu_ccd1/2_temp_c         Temperatur der Chiplets
 cpu_package_power_w       CPU-Paketleistung
 cpu_core_voltage_v        Kernspannung (SVI)
 cpu_soc_voltage_v         SoC-Spannung
 cpu_dpc_pct / cpu_interrupt_pct  Zeit in Treiber-DPCs/Interrupts (hoch = Treiberproblem)
 acpi_thermal_zone_c       ACPI-Thermalzone (NICHT die CPU-Temperatur, nur Fallback)
RAM
 ram_*                     physischer Speicher
 commit_mb/commit_limit_mb/commit_pct  Commit Charge (zugesagter virtueller Speicher) und Grenze
 pagefile_pct              Auslastung der Auslagerungsdatei
 hard_faults_ps            Hard Faults pro Sekunde (Memory\\Page Reads/sec)
 dimm_temp_max_c           DDR5-Modultemperatur (falls LHM)
Mainboard / Netzteil (nur mit LibreHardwareMonitor, Super-I/O-Sensor, ungenau)
 rail_12v / rail_5v / rail_3v3, board_vcore_v, board_temp_c, chipset_temp_c, vrm_temp_c, fan_*_rpm
GPU (gpu0_ = erste NVIDIA-GPU, Quelle NVML)
 load_pct, mem_ctrl_load_pct, temp_c, vram_used_mb, vram_total_mb, vram_pct, power_w, power_limit_w,
 clock_core_mhz, clock_mem_mhz, fan_pct, pstate, throttle_mask, throttle (Bremsgruende als Text),
 pcie_gen/pcie_width (aktuelle Verbindung), pcie_replay_count (PCIe-Wiederholungen = Uebertragungsfehler),
 pcie_tx_kbs/rx_kbs, energy_j (Zaehler seit Treiberstart)
 hotspot_c, mem_temp_c, fan_rpm, core_voltage_v   nur mit LibreHardwareMonitor
 throttle: SwPowerCap = normales Power-Limit; HwSlowdown / HwPowerBrakeSlowdown = Hardware-Bremse durch
           Stromversorgung (ernst); HwThermalSlowdown = Ueberhitzung; GpuIdle = Leerlauf
 wddm_adapter_*_dedicated_mb  belegter VRAM je Grafikadapter laut Windows
Spiel
 game_running, game_cpu_pct, game_working_set_mb, game_private_mb, game_threads, game_handles,
 game_gpu_pct (Windows GPU-Engine-Zaehler), game_vram_mb (Windows GPU Process Memory), game_hung, game_uptime_s
Laufwerke (diskN_ = physischer Datentraeger N, Zuordnung in system/hardware_inventory.json)
 busy_pct, read_lat_ms, write_lat_ms, read_iops, write_iops, read_mbps, write_mbps, queue
 lhm_<modell>_<wert>       NVMe/SMART-Werte von LibreHardwareMonitor
Monitor selbst
 sample_ms (Dauer einer Messung), monitor_cpu_pct, monitor_rss_mb
"""


class Anonymizer:
    def __init__(self, root: str, enabled: bool):
        self.enabled = enabled
        self.rules: list[tuple[re.Pattern, str]] = []
        if not enabled:
            return
        user = getpass.getuser()
        host = socket.gethostname()
        home = os.path.expanduser("~")
        secrets = set()
        inv = read_json(os.path.join(root, "system", "hardware_inventory.json"), {}) or {}
        bios = read_json(os.path.join(root, "system", "bios_info.json"), {}) or {}

        def walk(o):
            if isinstance(o, dict):
                for k, v in o.items():
                    if isinstance(v, str) and k.lower() in ("serial", "serialnumber", "uuid") and len(v.strip()) >= 4:
                        secrets.add(v.strip())
                    else:
                        walk(v)
            elif isinstance(o, list):
                for x in o:
                    walk(x)
        walk(inv)
        walk(bios)
        for d in read_json(os.path.join(root, "monitoring", "storage_health_latest.json"), {}).get("disks", []) if os.path.exists(
                os.path.join(root, "monitoring", "storage_health_latest.json")) else []:
            if d.get("serial"):
                secrets.add(str(d["serial"]).strip())
        for s in sorted(secrets, key=len, reverse=True):
            if s.lower() in ("default string", "to be filled by o.e.m.", "system serial number", "none", "0"):
                continue
            tok = "SERIAL_" + hashlib.sha256(s.encode()).hexdigest()[:8]
            self.rules.append((re.compile(re.escape(s), re.I), tok))
        for variant in (home, home.replace("\\", "/"), home.replace("\\", "\\\\")):
            self.rules.append((re.compile(re.escape(variant), re.I), "%USERPROFILE%"))
        if len(user) >= 3:
            self.rules.append((re.compile(r"(?<![A-Za-z0-9])" + re.escape(user) + r"(?![A-Za-z0-9])", re.I), "<USER>"))
        if len(host) >= 3:
            self.rules.append((re.compile(r"(?<![A-Za-z0-9])" + re.escape(host) + r"(?![A-Za-z0-9])", re.I), "<PC>"))
        self.rules.append((re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "<EMAIL>"))

    def text(self, s: str) -> str:
        for rx, rep in self.rules:
            s = rx.sub(rep, s)
        return s

    def data(self, b: bytes, name: str) -> bytes:
        if not self.enabled or not name.lower().endswith(TEXT_EXT):
            return b
        enc = "utf-8"
        if b[:2] in (b"\xff\xfe", b"\xfe\xff"):
            enc = "utf-16"
        try:
            s = b.decode(enc)
        except UnicodeDecodeError:
            s = b.decode("utf-8", errors="replace")
        return self.text(s).encode("utf-8")


def _downsample(rows: list[dict], seconds: int) -> list[dict]:
    out, last = [], None
    for r in rows:
        try:
            t = parse_iso(r["ts_utc"])
        except Exception:
            continue
        if last is None or (t - last).total_seconds() >= seconds:
            out.append(r)
            last = t
    return out


def _csv_bytes(rows: list[dict]) -> bytes:
    cols, seen = [], set()
    for r in rows:
        for k in r:
            if k not in seen:
                seen.add(k)
                cols.append(k)
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow(r)
    return buf.getvalue().encode("utf-8")


def ai_readme(root: str, cfg: dict, crashes: list[dict], cmp_: dict, hh: dict, sessions: list[dict], anomalies: list[dict]) -> str:
    inv = read_json(os.path.join(root, "system", "hardware_inventory.json"), {}) or {}
    si = read_json(os.path.join(root, "system", "system_info.json"), {}) or {}
    bios = read_json(os.path.join(root, "system", "bios_info.json"), {}) or {}
    kh = cfg.get("known_history", {})
    L = ["AI_ANALYSIS_README", "=" * 70,
         "Dieses Archiv stammt von CrashWatch, einem Diagnose-Monitor auf einem Windows-Spiele-PC.",
         "Ziel: die Ursache wiederkehrender Abstuerze finden (besonders in Tom Clancy's The Division).",
         "Bitte: Daten pruefen, Muster ueber alle Abstuerze suchen, Hypothesen mit Beleg und Gegenbeleg nennen,",
         "Korrelation nicht als Ursache ausgeben, und konkrete naechste Tests vorschlagen (einer nach dem anderen).",
         "", f"Erstellt: {local_str(utcnow())} lokal / {iso()} UTC", ""]
    L += ["1. HARDWARE", "-" * 70]
    cpu = inv.get("cpu") or []
    for c in (cpu if isinstance(cpu, list) else [cpu]):
        L.append(f"CPU: {c.get('name')} ({c.get('cores')} Kerne/{c.get('threads')} Threads), Microcode {c.get('microcode_rev')}")
    b = bios.get("board") or {}
    bi = bios.get("bios") or {}
    L.append(f"Mainboard: {b.get('manufacturer')} {b.get('product')}, BIOS {bi.get('version')} vom {bi.get('release')}")
    ma = inv.get("memory_assessment") or {}
    mem = inv.get("memory") or []
    for m in (mem if isinstance(mem, list) else [mem]):
        L.append(f"RAM: {m.get('slot')} {m.get('manufacturer')} {m.get('part')} {m.get('capacity_gb')} GB, Nennwert {m.get('rated_mts')} MT/s, "
                 f"konfiguriert {m.get('configured_mts')} MT/s, {m.get('voltage_mv')} mV")
    for n in ma.get("notes", []):
        L.append(f"  -> {n}")
    gpus = inv.get("gpu") or []
    for g in (gpus if isinstance(gpus, list) else [gpus]):
        L.append(f"GPU: {g.get('name')}, Treiber {g.get('driver_version')} ({g.get('driver_date')})")
    for g in inv.get("nvml_gpus") or []:
        L.append(f"  NVML: {g.get('name')}, VBIOS {g.get('vbios')}, PCIe max Gen{g.get('pcie_gen_max')} x{g.get('pcie_width_max')}, "
                 f"Power-Limit Standard {g.get('power_default_limit_w')} W, Drossel ab {g.get('temp_slowdown_c')} C")
    disks = inv.get("disks") or []
    for d in (disks if isinstance(disks, list) else [disks]):
        L.append(f"Laufwerk {d.get('index')}: {d.get('model')} {d.get('size_gb')} GB, Firmware {d.get('firmware')}")
    L.append("Netzteil: Modell nicht per Software auslesbar - bitte vom Nutzer erfragen (Hersteller, Modell, Watt, Alter).")
    os_ = si.get("os") or {}
    L += ["", "2. BETRIEBSSYSTEM", "-" * 70,
          f"{os_.get('caption')} {os_.get('display_version')} Build {os_.get('build')}.{os_.get('ubr')}",
          f"DirectX: {(si.get('directx') or {}).get('directx_version')}", f"Energieplan: {si.get('power_plan')}",
          f"Grafik-Registry (TDR/HAGS): {si.get('graphics_settings')}", f"Speicherintegritaet (HVCI): {si.get('memory_integrity')}",
          f"Dump-Einstellungen: {si.get('crash_control')}"]
    L += ["", "3. VORGESCHICHTE (vom Nutzer)", "-" * 70, f"Symptom: {kh.get('symptom')}",
          f"Bereits ausgetauscht: {', '.join(kh.get('replaced', []))}",
          "Hinweis: Ausgetauschte Teile sind NICHT automatisch als Ursache ausgeschlossen.", f"Notizen: {kh.get('notes') or '-'}"]
    L += ["", f"4. ABSTUERZE: {len(crashes)}", "-" * 70]
    for c in sorted(crashes, key=lambda c: c.get("time_utc", "")):
        L.append(f"{c.get('time_local')} | {', '.join(c.get('types', []))} | Spiel: {c.get('game') or '-'} | "
                 f"Modul: {c.get('faulting_module') or '-'} {c.get('exception_code') or ''} | "
                 f"Bugcheck: {(c.get('bugcheck') or {}).get('code')} | Top-Hypothese: {c.get('top_hypothesis')} | Ordner: crashes/{c.get('crash_id')}")
    hist = cmp_.get("historical_unclean_shutdowns") or []
    L += ["", f"4b. UNSAUBERE NEUSTARTS LAUT WINDOWS-EREIGNISPROTOKOLL: {len(hist)} (auch vor CrashWatch, ohne Sensordaten)", "-" * 70]
    for h in hist:
        ev = "; ".join(f"{e['provider']} {e['id']} {e.get('app') or ''}".strip() for e in h["events_15min_before"][:6]) or "keine auffaelligen Ereignisse in 15 min davor"
        L.append(f"{h['time_local']} | {h['type']} | Bugcheck {h['bugcheck_hex']} {h.get('bugcheck_name') or ''} | "
                 f"Power-Taste: {'ja' if h['power_button'] else 'nein'} | Dump: {h.get('dump') or '-'} | davor: {ev}")
    L += ["", "5. MUSTER (automatisch)", "-" * 70] + [f"* {p}" for p in cmp_.get("patterns", [])]
    L += ["", "6. SPIELSITZUNGEN", "-" * 70, f"{len(sessions)} Sitzungen, davon {sum(1 for s in sessions if s.get('crashed'))} mit Absturz. "
          "Vergleich Absturz/normal: reports/crash_comparison.json -> sessions_crashed_vs_normal"]
    L += ["", "7. ERKANNTE AUFFAELLIGKEITEN", "-" * 70]
    cnt: dict = {}
    for a in anomalies:
        k = f"{a['severity']} {a['category']} ({a['component']})"
        cnt[k] = cnt.get(k, 0) + 1
    L += [f"{v:5d} x {k}" for k, v in sorted(cnt.items(), key=lambda x: -x[1])] or ["keine"]
    L += ["", "8. VERFUEGBARE MESSDATEN", "-" * 70,
          "monitoring/metrics_lastNh.csv   CPU/RAM/GPU/Laufwerke/Spiel, heruntergerechnet (siehe Dateiname)",
          "crashes/<ID>/pre_crash_metrics.csv  volle Aufloesung (1-2 s) der Minuten VOR dem Absturz",
          "crashes/<ID>/post_crash_metrics.csv volle Aufloesung NACH dem Ereignis (bzw. nach dem Neustart)",
          "crashes/<ID>/pre_crash_sensors_all.csv  alle Rohsensoren (nur mit LibreHardwareMonitor)",
          "crashes/<ID>/relevant_events.json   Windows-Ereignisse im Fenster inkl. XML",
          "crashes/<ID>/analysis.txt           automatische Einschaetzung",
          "events/*.jsonl                      Windows-Ereignisse (System, Application, WHEA, Display, Power, Storage)",
          "system/*.json, system/dxdiag.txt    Inventar, Treiber, BIOS, DirectX",
          "reports/                            Zusammenfassung, Vergleich, Gesundheit",
          "DATA_DICTIONARY.txt                 Bedeutung aller Spalten"]
    L += ["", "9. FEHLENDE / UNGENAUE SENSORINFORMATIONEN", "-" * 70]
    L += [f"{k}: {v}" for k, v in (hh.get("sensor_availability") or {}).items() if v != "ok"]
    L += ["Grundsaetzlich: Eine Software kann Spannungseinbrueche des Netzteils im Millisekundenbereich NICHT messen. "
          "Fehlende Fehlermeldungen beweisen nicht, dass das Netzteil in Ordnung ist.",
          "Bei hartem Freeze/Stromverlust koennen die letzten 1-2 Sekunden fehlen."]
    L += ["", "10. CHRONOLOGIE (Abstuerze, Neustarts, Hardware-/Treiberereignisse)", "-" * 70]
    chron = []
    for c in crashes:
        chron.append((c.get("time_utc", ""), f"ABSTURZ {', '.join(c.get('types', []))} ({c.get('crash_id')})"))
    for e in read_jsonl(os.path.join(root, "events", "power_events.jsonl"))[-300:] + read_jsonl(os.path.join(root, "events", "whea_events.jsonl"))[-200:] + \
            read_jsonl(os.path.join(root, "events", "display_events.jsonl"))[-200:]:
        if e.get("signal") or (e.get("provider"), e.get("event_id")) in (("EventLog", 6005), ("EventLog", 6006), ("User32", 1074)):
            chron.append((e.get("time_utc", ""), f"{e.get('provider')} {e.get('event_id')} {e.get('signal') or ''} {(e.get('message') or '')[:120]}"))
    for t, s in sorted(chron)[-250:]:
        try:
            tl = local_str(parse_iso(t))
        except Exception:
            tl = t
        L.append(f"{tl}  {s}".replace("\n", " "))
    L += ["", "11. HINWEISE FUER DIE WEITERE DIAGNOSE", "-" * 70,
          "- Kernel-Power 41 mit BugcheckCode 0 unter Last: Netzteil/Stromversorgung zuerst testen (Tauschnetzteil).",
          "- WHEA 18/19 'Cache Hierarchy' auf Ryzen: PBO/Curve Optimizer/EXPO aus, BIOS aktualisieren.",
          "- Display 4101 / nvlddmkm / LiveKernelEvent 141: GPU-Treiber (DDU), Overlays, GPU-Stromkabel.",
          "- Absturz nur im Spiel mit wechselnden Adressen: RAM-Stabilitaet (EXPO aus, MemTest86 ueber Nacht).",
          "- Absturz mit gleicher Adresse/Modul im Spiel: Spielfehler, Spieldateien pruefen, DX11/DX12 wechseln.",
          "- Ein Test zur Zeit aendern, danach mehrere Spielstunden sammeln und das Bundle neu erzeugen."]
    return "\n".join(L)


def build_bundle(svc, out_dir: str | None = None) -> str:
    cfg = svc.cfg
    root = svc.root
    ex = cfg["export"]
    if not os.path.exists(os.path.join(root, "system", "hardware_inventory.json")):
        try:
            svc._inventory_once()
        except Exception:
            pass
    rep = report.write_reports(svc)
    cmp_, hh = rep["comparison"], rep["health"]
    anon = Anonymizer(root, ex.get("anonymize", True))
    out_dir = ensure_dir(out_dir or os.path.join(root, "exports"))
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(out_dir, f"diagnostic_bundle_{stamp}.zip")
    crashes = report.crashes(root)
    sessions = read_jsonl(os.path.join(root, "games", "sessions.jsonl"))
    an = report.anomalies(root, 24 * ex.get("events_days", 30))
    manifest = []

    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        def put(arc: str, data: bytes):
            data = anon.data(data, arc)
            z.writestr(arc, data)
            manifest.append(f"{arc}  ({len(data) // 1024} KB)")

        def put_file(arc: str, p: str):
            try:
                with open(p, "rb") as f:
                    put(arc, f.read())
            except OSError as e:
                manifest.append(f"{arc}  FEHLT: {e}")

        put("AI_ANALYSIS_README.txt", ai_readme(root, cfg, crashes, cmp_, hh, sessions, an).encode("utf-8"))
        put("DATA_DICTIONARY.txt", DATA_DICTIONARY.encode("utf-8"))
        for d in ("system", "reports"):
            base = os.path.join(root, d)
            if os.path.isdir(base):
                for f in os.listdir(base):
                    put_file(f"{d}/{f}", os.path.join(base, f))
        end = utcnow()
        start = end - dt.timedelta(hours=ex.get("metrics_hours", 24))
        rows = store.merge_streams(root, start, end)
        rows = _downsample(rows, ex.get("downsample_s", 10))
        if rows:
            put(f"monitoring/metrics_last{ex.get('metrics_hours', 24)}h_{ex.get('downsample_s', 10)}s.csv", _csv_bytes(rows))
        for f in ("anomalies.jsonl", "monitoring_health.log", "monitoring_health.jsonl", "process_lifecycle.jsonl",
                  "storage_health.jsonl", "storage_health_latest.json"):
            p = os.path.join(root, "monitoring", f)
            if os.path.exists(p):
                put_file(f"monitoring/{f}", p)
        cutoff = end - dt.timedelta(days=ex.get("events_days", 30))
        edir = os.path.join(root, "events")
        if os.path.isdir(edir):
            for f in sorted(os.listdir(edir)):
                if not f.endswith(".jsonl"):
                    continue
                lines = []
                for e in read_jsonl(os.path.join(edir, f)):
                    try:
                        if parse_iso(e["time_utc"]) < cutoff:
                            continue
                    except Exception:
                        continue
                    if not e.get("signal"):
                        e.pop("xml", None)
                    lines.append(json.dumps(e, ensure_ascii=False))
                if lines:
                    put(f"events/{f}", ("\n".join(lines) + "\n").encode("utf-8"))
        put_file("games/sessions.jsonl", os.path.join(root, "games", "sessions.jsonl"))
        cdir = os.path.join(root, "crashes")
        if os.path.isdir(cdir):
            for cid in sorted(os.listdir(cdir)):
                for dp, _, files in os.walk(os.path.join(cdir, cid)):
                    for f in files:
                        p = os.path.join(dp, f)
                        rel = os.path.relpath(p, root).replace("\\", "/")
                        if f.lower().endswith(".dmp") and not ex.get("include_minidumps", True):
                            manifest.append(f"{rel}  (Dump nicht eingepackt, config export.include_minidumps=false)")
                            continue
                        put_file(rel, p)
        put("MANIFEST.txt", ("Inhalt dieses Archivs\n" + ("Anonymisiert: Benutzername, PC-Name, Profilpfade, Seriennummern, E-Mail.\n"
            "Hinweis: Minidumps (.dmp) sind Binaerdateien und werden nicht veraendert.\n" if anon.enabled else "NICHT anonymisiert.\n") +
            "\n".join(manifest)).encode("utf-8"))
    return path
