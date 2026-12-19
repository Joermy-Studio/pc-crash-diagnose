# CrashWatch – Absturzdiagnose für Windows-Spiele-PCs

![Dashboard von CrashWatch mit Demo-Daten](docs/bilder/dashboard.png)

CrashWatch läuft unsichtbar im Hintergrund, misst alle 1–2 Sekunden CPU, RAM, GPU, Laufwerke und (mit LibreHardwareMonitor) Temperaturen und Spannungen, liest das Windows-Ereignisprotokoll mit und erkennt Abstürze. Bei jedem Absturz entsteht ein eigener Bericht mit den **10 Minuten davor** und den 5 Minuten danach. Ein Knopf packt alles in eine ZIP-Datei für die Auswertung mit einem Sprachmodell oder von Hand.

Das Programm arbeitet **nur lesend**. Es übertaktet nichts, ändert keine Spannungen, Lüfterkurven, TDR-Werte, Treiber, Energiepläne oder das BIOS und startet keine Stresstests.

## Installation (einmal)

1. Rechtsklick auf `install.ps1` → **Mit PowerShell ausführen**. Windows fragt einmal nach Administratorrechten (UAC): **Ja**.
   - Richtet die Aufgabe „CrashWatch“ ein: startet bei jeder Anmeldung mit höchsten Rechten, ohne Konsolenfenster, startet sich nach einem Fehler selbst neu.
   - Startet CrashWatch sofort. Unten rechts in der Taskleiste erscheint ein kleines Symbol (Herzlinie).
2. Optional, aber empfohlen: `install.ps1 -WithLHM`
   - Lädt LibreHardwareMonitor v0.9.6 (6,6 MB, GitHub, SHA256 geprüft) nach `lib\lhm`.
   - Erst damit gibt es CPU-Temperatur, CPU-Leistung und -Spannung, 12V/5V/3,3V, VRM-/Chipsatz-Temperatur, Lüfter, GPU-Hotspot, NVMe-SMART.
   - Für CPU- und Mainboard-Sensoren braucht LibreHardwareMonitor den Kerneltreiber **PawnIO**. Der wird **nicht** automatisch installiert: `lib\lhm\LibreHardwareMonitor.exe` starten → *Options → Hardware Driver* → PawnIO installieren, danach CrashWatch neu starten.

Prüfen, was installiert ist:

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1 -Check
```

Entfernen (Daten bleiben): `uninstall.ps1`.

Voraussetzung: Python 3.10+ (getestet mit 3.12.10) mit `psutil`; für LibreHardwareMonitor zusätzlich `pythonnet`. Windows 10/11.

## Benutzung

| Was | Wie |
|---|---|
| Dashboard öffnen | Doppelklick auf das Tray-Symbol, oder <http://127.0.0.1:8765/> |
| Diagnose-ZIP erstellen | Tray-Symbol → Rechtsklick → *Diagnose-Bundle erstellen*, oder Dashboard → *Export*, oder `Diagnose-Bundle erstellen.bat` |
| Ohne Autostart starten | `CrashWatch starten.bat` |
| Beenden | Tray-Symbol → *Monitoring beenden* |

Das Dashboard hat die Bereiche Übersicht, Hardware (alle Sensoren live), Spiel (The Division erkannt?, Sitzungen), Ereignisse, Auffälligkeiten, Abstürze (jeder Absturz einzeln mit Graphen auf derselben Zeitachse, Vergleich aller Abstürze, unsaubere Neustarts aus dem Windows-Protokoll) und Export.

## Nach einem Absturz

1. PC neu starten, anmelden. CrashWatch startet von selbst und erkennt den unsauberen Neustart (Herzschlag-Datei + Kernel-Power 41 / EventLog 6008 / BugCheck 1001).
2. Nach etwa 5 Minuten ist der Bericht fertig: `diagnostics\crashes\CRASH_<Datum>_<Zeit>_<Typ>\analysis.txt`.
3. Diagnose-ZIP erstellen und in einer Analyseumgebung öffnen: *„Lies AI_ANALYSIS_README.txt und finde die Absturzursache.“*

Erkannte Typen: `GAME_CRASH` (Spiel beendet mit Fehlercode oder Application-Error-Ereignis), `GAME_HANG` (Fenster reagiert ≥10 s nicht oder Application Hang), `GPU_DRIVER_RESET` (Display 4101, nvlddmkm, LiveKernelEvent), `BSOD`, `UNEXPECTED_RESTART` (Strom weg, Reset, Freeze), `HARDWARE_ERROR` (WHEA fatal), `PROCESS_TERMINATED` (überwachter Prozess wie Ubisoft Connect, EasyAntiCheat stürzt ab).

## Datenablage

```
diagnostics/
  system/      system_info, hardware_inventory, driver_inventory, bios_info (JSON), dxdiag.txt
  monitoring/  hardware_metrics/, gpu_metrics/, storage_metrics/, sensors_all/, process_metrics/
               (je Stunde eine CSV, ältere Stunden gzip), anomalies.jsonl, monitoring_health.log
  events/      windows_system, windows_application, whea_events, display_events, power_events, storage_events (JSONL, mit XML)
  games/       sessions.jsonl (jede Spielsitzung mit Min/Max/Mittel und Ausgang)
  crashes/     CRASH_…/ crash_summary.json, pre_crash_metrics.csv, pre_crash_sensors_all.csv, post_crash_metrics.csv,
               relevant_events.json, processes.json, game_logs/, wer/, dumps/, analysis.txt, window_stats.json
  reports/     daily_report.html, hardware_health.json, diagnostic_summary.txt, crash_comparison.json
  exports/     diagnostic_bundle_<Zeit>.zip
  state/       heartbeat.json, event_bookmarks.json, dashboard_url.txt
```

Zeitstempel sind UTC; das Dashboard zeigt lokale Zeit. Messreihen werden 14 Tage aufbewahrt (`retention_days_metrics`), Absturzordner nie gelöscht. Einstellungen: `config.json` (Schwellwerte, Intervalle, bereits getauschte Teile für die Auswertung).

## Grenzen (ehrlich)

- **Netzteil:** Eine Software kann Spannungseinbrüche im Millisekundenbereich nicht messen. Die 12V-Anzeige kommt vom Mainboard-Sensor und ist träge. Fehlende Fehler beweisen nicht, dass das Netzteil gut ist. Der sichere Test bleibt ein Tauschnetzteil.
- **Harter Freeze / Stromverlust:** Die letzten 1–2 Sekunden können fehlen. Messwerte werden jede Messung auf die Platte geschrieben (fsync).
- **Ohne Administratorrechte:** keine CPU-Temperatur/Spannungen (LHM), keine SMART-Zähler, `C:\Windows\Minidump` nicht kopierbar. Über `install.ps1` läuft CrashWatch mit höchsten Rechten.
- **NVIDIA GeForce:** Hotspot, VRAM-Temperatur und GPU-Spannung liefert NVML nicht, nur LibreHardwareMonitor.
- **AMD Ryzen:** meldet Thermal-/Power-Throttling nicht als Flag; CrashWatch erkennt es indirekt (Takt fällt unter Last).
- **XMP/EXPO:** nicht direkt lesbar; Schätzung aus SMBIOS (Nennwert vs. konfigurierter Takt), so gekennzeichnet.
- **Anti-Cheat:** Kerneltreiber von Monitoring-Tools (PawnIO) können theoretisch mit Anti-Cheat kollidieren. Wer das testen will: `"use_librehardwaremonitor": false` in `config.json` setzen und vergleichen.

## Technik

Python 3 ohne fremde Laufzeit außer `psutil`; alle Windows-Schnittstellen direkt über ctypes: PDH-Leistungszähler (englische Pfade, auch auf deutschem Windows), Event Log API `wevtapi` (inkrementell per EventRecordID), NVML (`nvml.dll` des Treibers), Win32 (`OpenProcess`/`GetExitCodeProcess`, `IsHungAppWindow`, `Shell_NotifyIconW`). CIM/WMI per PowerShell für Inventar und Laufwerks-Zuverlässigkeit. Optional LibreHardwareMonitorLib per pythonnet. Dashboard: eingebauter HTTP-Server nur auf 127.0.0.1 mit Host-Prüfung und Token für Aktionen.

Tests: `python -m unittest discover -s tests -v` (18 Tests, auch ein Ende-zu-Ende-Lauf mit simuliertem Absturz und Neustart).
