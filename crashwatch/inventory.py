from __future__ import annotations

import glob
import os
import re

from .util import atomic_write_json, ensure_dir, iso, log, powershell_json, run_hidden

_PS_INVENTORY = r"""
$o = [ordered]@{}
$os = Get-CimInstance Win32_OperatingSystem
$o.os = [ordered]@{ caption=$os.Caption; version=$os.Version; build=$os.BuildNumber; arch=$os.OSArchitecture;
  install_date=$os.InstallDate.ToString('o'); last_boot=$os.LastBootUpTime.ToUniversalTime().ToString('o');
  ubr=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR;
  display_version=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').DisplayVersion }
$cs = Get-CimInstance Win32_ComputerSystem
$o.computer = [ordered]@{ manufacturer=$cs.Manufacturer; model=$cs.Model; ram_bytes=$cs.TotalPhysicalMemory; name=$cs.Name }
$b = Get-CimInstance Win32_BIOS
$o.bios = [ordered]@{ vendor=$b.Manufacturer; version=$b.SMBIOSBIOSVersion; release=$b.ReleaseDate.ToString('yyyy-MM-dd'); serial=$b.SerialNumber }
$bb = Get-CimInstance Win32_BaseBoard
$o.board = [ordered]@{ manufacturer=$bb.Manufacturer; product=$bb.Product; version=$bb.Version; serial=$bb.SerialNumber }
$o.cpu = @(Get-CimInstance Win32_Processor | % { [ordered]@{ name=$_.Name.Trim(); cores=$_.NumberOfCores; threads=$_.NumberOfLogicalProcessors;
  max_mhz=$_.MaxClockSpeed; socket=$_.SocketDesignation; microcode_rev=$null } })
try { $o.cpu[0].microcode_rev = ((Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0').'Update Revision' | % { '{0:X2}' -f $_ }) -join '' } catch {}
$o.memory = @(Get-CimInstance Win32_PhysicalMemory | % { [ordered]@{ slot=$_.DeviceLocator; bank=$_.BankLabel; manufacturer=$_.Manufacturer;
  part=$_.PartNumber.Trim(); capacity_gb=[math]::Round($_.Capacity/1GB); rated_mts=$_.Speed; configured_mts=$_.ConfiguredClockSpeed;
  voltage_mv=$_.ConfiguredVoltage; serial=$_.SerialNumber; type=$_.SMBIOSMemoryType } })
$o.gpu = @(Get-CimInstance Win32_VideoController | % { [ordered]@{ name=$_.Name; driver_version=$_.DriverVersion;
  driver_date=$(if($_.DriverDate){$_.DriverDate.ToString('yyyy-MM-dd')}); vram_bytes_wmi=$_.AdapterRAM; pnp=$_.PNPDeviceID;
  status=$_.Status; mode="$($_.CurrentHorizontalResolution)x$($_.CurrentVerticalResolution)@$($_.CurrentRefreshRate)" } })
$o.disks = @(Get-CimInstance Win32_DiskDrive | % { [ordered]@{ index=$_.Index; model=$_.Model; interface=$_.InterfaceType;
  size_gb=[math]::Round($_.Size/1GB); serial=$_.SerialNumber.Trim(); firmware=$_.FirmwareRevision; status=$_.Status; pnp=$_.PNPDeviceID } })
$o.volumes = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | % { [ordered]@{ drive=$_.DeviceID; fs=$_.FileSystem;
  size_gb=[math]::Round($_.Size/1GB,1); free_gb=[math]::Round($_.FreeSpace/1GB,1) } })
$pf = Get-CimInstance Win32_PageFileUsage
$o.pagefile = @($pf | % { [ordered]@{ name=$_.Name; allocated_mb=$_.AllocatedBaseSize; peak_mb=$_.PeakUsage } })
$o.pagefile_auto = (Get-CimInstance Win32_ComputerSystem).AutomaticManagedPagefile
$o.power_plan = (powercfg /getactivescheme) -join ' '
$o.psu_monitor_note = 'no software telemetry for a standard PSU'
$gc = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' -ErrorAction SilentlyContinue
$o.graphics_settings = [ordered]@{ HwSchMode=$gc.HwSchMode; TdrDelay=$gc.TdrDelay; TdrLevel=$gc.TdrLevel; TdrDdiDelay=$gc.TdrDdiDelay }
$o.crash_control = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' | Select CrashDumpEnabled,MinidumpDir,DumpFile,AutoReboot,Overwrite
$o.memory_integrity = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -ErrorAction SilentlyContinue).Enabled
$o.drivers = @(Get-CimInstance Win32_PnPSignedDriver | ? { $_.DeviceClass -in @('DISPLAY','SYSTEM','SCSIADAPTER','HDC','NET','MEDIA','USB','PROCESSOR','DISKDRIVE','MONITOR','HIDCLASS','BLUETOOTH','SOFTWARECOMPONENT') -and $_.DeviceName } |
  % { [ordered]@{ class=$_.DeviceClass; device=$_.DeviceName; provider=$_.DriverProviderName; version=$_.DriverVersion;
       date=$(if($_.DriverDate){$_.DriverDate.ToString('yyyy-MM-dd')}); inf=$_.InfName; signed=$_.IsSigned } })
$o.problem_devices = @(Get-CimInstance Win32_PnPEntity | ? { $_.ConfigManagerErrorCode -ne 0 } | % { [ordered]@{ name=$_.Name; code=$_.ConfigManagerErrorCode; pnp=$_.PNPDeviceID } })
$apps = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
$o.relevant_software = @(Get-ItemProperty $apps -ErrorAction SilentlyContinue | ? { $_.DisplayName -match 'NVIDIA|AMD|Ryzen|Chipset|Ubisoft|Division|EasyAntiCheat|BattlEye|Afterburner|RivaTuner|Armoury|AI Suite|Aura|iCUE|G HUB|Discord|Steam|Overwolf|Wallpaper|HWiNFO|DirectX|Visual C\+\+|Radmin|Razer|MSI|ASUS|Corsair|Logitech|NZXT|Fan|RGB' } |
  % { [ordered]@{ name=$_.DisplayName; version=$_.DisplayVersion; publisher=$_.Publisher } } | Sort-Object name -Unique)
$o | ConvertTo-Json -Depth 6 -Compress
"""

_PS_STORAGE = r"""
$r = @()
foreach ($d in Get-PhysicalDisk) {
  $rc = $null; try { $rc = $d | Get-StorageReliabilityCounter -ErrorAction Stop } catch {}
  $r += [ordered]@{ device_id=$d.DeviceId; name=$d.FriendlyName; serial=$d.SerialNumber; media=[string]$d.MediaType; bus=[string]$d.BusType;
    health=[string]$d.HealthStatus; operational=(@($d.OperationalStatus) -join ','); size_gb=[math]::Round($d.Size/1GB); firmware=$d.FirmwareVersion;
    reliability_available=($rc -ne $null);
    temperature_c=$rc.Temperature; temperature_max_c=$rc.TemperatureMax; wear_pct=$rc.Wear; power_on_hours=$rc.PowerOnHours;
    read_errors_total=$rc.ReadErrorsTotal; read_errors_corrected=$rc.ReadErrorsCorrected; read_errors_uncorrected=$rc.ReadErrorsUncorrected;
    write_errors_total=$rc.WriteErrorsTotal; write_errors_uncorrected=$rc.WriteErrorsUncorrected; read_latency_max_ms=$rc.ReadLatencyMax;
    write_latency_max_ms=$rc.WriteLatencyMax; flush_latency_max_ms=$rc.FlushLatencyMax; start_stop=$rc.StartStopCycleCount; load_unload=$rc.LoadUnloadCycleCount }
}
$r | ConvertTo-Json -Depth 4 -Compress
"""


def collect_inventory(root: str, extra: dict | None = None) -> dict:
    d = ensure_dir(os.path.join(root, "system"))
    inv = powershell_json(_PS_INVENTORY, timeout=240) or {}
    inv["collected_utc"] = iso()
    if extra:
        inv.update(extra)
    mem = inv.get("memory") or []
    if isinstance(mem, dict):
        mem = [mem]
    inv["memory_assessment"] = memory_assessment(mem)
    atomic_write_json(os.path.join(d, "system_info.json"), {k: inv.get(k) for k in ("collected_utc", "os", "computer", "power_plan",
                      "graphics_settings", "crash_control", "memory_integrity", "pagefile", "pagefile_auto", "relevant_software", "directx")})
    atomic_write_json(os.path.join(d, "hardware_inventory.json"), {k: inv.get(k) for k in ("collected_utc", "cpu", "memory", "memory_assessment",
                      "gpu", "disks", "volumes", "board", "nvml_gpus", "lhm_hardware", "problem_devices")})
    atomic_write_json(os.path.join(d, "driver_inventory.json"), {"collected_utc": inv["collected_utc"], "gpu_driver_nvml": inv.get("nvml_driver"),
                      "drivers": inv.get("drivers")})
    atomic_write_json(os.path.join(d, "bios_info.json"), {"collected_utc": inv["collected_utc"], "bios": inv.get("bios"), "board": inv.get("board"),
                      "cpu_microcode": (inv.get("cpu") or [{}])[0].get("microcode_rev") if isinstance(inv.get("cpu"), list) else None,
                      "note": "XMP/EXPO-Status ist per Software nicht direkt lesbar; Schaetzung siehe hardware_inventory.memory_assessment"})
    return inv


def memory_assessment(mem: list[dict]) -> dict:
    out: dict = {"modules": len(mem), "total_gb": sum((m.get("capacity_gb") or 0) for m in mem)}
    if not mem:
        return out
    types = {m.get("type") for m in mem}
    ddr5 = 34 in types
    rated = [m.get("rated_mts") or 0 for m in mem]
    conf = [m.get("configured_mts") or 0 for m in mem]
    parts = {m.get("part") for m in mem}
    out.update({"type": "DDR5" if ddr5 else ("DDR4" if 26 in types else str(types)), "rated_mts": rated, "configured_mts": conf,
                "mixed_parts": len(parts) > 1, "parts": sorted(p for p in parts if p)})
    jedec_base = 4800 if ddr5 else 2133
    c = min(conf) if conf else 0
    r = max(rated) if rated else 0
    notes = []
    if c and c > jedec_base + 100:
        out["expo_xmp_likely"] = True
        notes.append(f"Konfiguriert {c} MT/s liegt ueber JEDEC-Basis {jedec_base}: XMP/EXPO (oder manuelles OC) wahrscheinlich aktiv.")
    elif c:
        out["expo_xmp_likely"] = False
        notes.append(f"Konfiguriert {c} MT/s, Modul-Angabe {r} MT/s: XMP/EXPO wahrscheinlich aus.")
    if c and r and c < r and c < jedec_base:
        notes.append(f"Auffaellig: Windows meldet {c} MT/s, das liegt UNTER der JEDEC-Basis {jedec_base} MT/s. Bitte im BIOS "
                     "(DRAM Frequency) oder mit CPU-Z gegenpruefen. Stimmt der Wert, wurde der Takt von Hand gesenkt (z. B. als "
                     "Stabilitaetsversuch) oder das BIOS ist nach fehlgeschlagenem Speichertraining zurueckgefallen; manche BIOS "
                     "melden den Wert auch falsch an Windows.")
    if len(parts) > 1:
        notes.append("Module mit unterschiedlicher Teilenummer gemischt: haeufige Ursache fuer Instabilitaet.")
    out["notes"] = notes
    out["method"] = "Inferenz aus SMBIOS (Win32_PhysicalMemory.Speed vs ConfiguredClockSpeed), kein direkter BIOS-Zugriff"
    return out


def storage_health(root: str) -> list[dict]:
    data = powershell_json(_PS_STORAGE, timeout=120)
    if isinstance(data, dict) and "_raw" not in data:
        data = [data]
    if not isinstance(data, list):
        data = []
    return data


def directx_info(root: str) -> dict:
    out_dir = ensure_dir(os.path.join(root, "system"))
    path = os.path.join(out_dir, "dxdiag.txt")
    code, _ = run_hidden(["dxdiag", "/whql:off", "/t", path], timeout=180)
    info: dict = {"dxdiag_file": "system/dxdiag.txt" if os.path.exists(path) else None}
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            txt = f.read()
        if "\x00" in txt:
            with open(path, encoding="utf-16", errors="replace") as f:
                txt = f.read()
        m = re.search(r"DirectX Version:\s*(.+)", txt)
        info["directx_version"] = m.group(1).strip() if m else None
        info["dxdiag_notes"] = re.findall(r"DxDiag Notes.*?\n(.*?)\n\n", txt, re.S)[:1]
        info["feature_levels"] = list(dict.fromkeys(re.findall(r"Feature Levels:\s*(.+)", txt)))[:3]
        info["driver_model"] = list(dict.fromkeys(re.findall(r"Driver Model:\s*(.+)", txt)))[:3]
    except OSError as e:
        info["error"] = str(e)
    return info


def game_log_dirs(session: dict | None) -> list[str]:
    cands = []
    home = os.path.expanduser("~")
    docs = os.path.join(home, "Documents", "My Games")
    cands += glob.glob(os.path.join(docs, "*Division*"))
    try:
        import winreg
        for base in (r"SOFTWARE\WOW6432Node\Ubisoft\Launcher", r"SOFTWARE\Ubisoft\Launcher"):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as k:
                    inst = winreg.QueryValueEx(k, "InstallDir")[0]
                    cands += [os.path.join(inst, "logs"), os.path.join(inst, "crashes")]
            except OSError:
                pass
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base + r"\Installs") as k:
                    i = 0
                    while True:
                        try:
                            sub = winreg.EnumKey(k, i)
                        except OSError:
                            break
                        i += 1
                        try:
                            with winreg.OpenKey(k, sub) as s:
                                d = winreg.QueryValueEx(s, "InstallDir")[0]
                                if "division" in d.lower():
                                    cands.append(d)
                        except OSError:
                            pass
            except OSError:
                pass
    except ImportError:
        pass
    la = os.environ.get("LOCALAPPDATA", "")
    cands += [os.path.join(la, "Ubisoft Game Launcher", "logs"), os.path.join(la, "Ubisoft Game Launcher", "crashes"),
              os.path.join(la, "CrashDumps"), os.path.join(la, "EasyAntiCheat"), os.path.join(os.environ.get("APPDATA", ""), "EasyAntiCheat")]
    if session and session.get("exe_path"):
        cands.append(os.path.dirname(session["exe_path"]))
    return [c for c in dict.fromkeys(cands) if c and os.path.isdir(c)]


LOG_PATTERNS = re.compile(
    r"(DEVICE_REMOVED|DEVICE_HUNG|DEVICE_RESET|DXGI_ERROR|D3D1[12]|out of memory|OutOfMemory|E_OUTOFMEMORY|"
    r"access violation|0xC0000005|EXCEPTION_|crash|fatal|assert|TDR|driver|EasyAntiCheat|anti-?cheat|BattlEye|"
    r"corrupt|checksum|failed to load|disconnected|timeout)", re.I)


def scan_game_logs(dirs: list[str], since_ts: float, dest: str | None = None, max_files: int = 40) -> list[dict]:
    found = []
    files = []
    for d in dirs:
        for pat in ("*.log", "*.txt", "*.json", "*.xml", "*.ini"):
            for p in glob.glob(os.path.join(d, "**", pat), recursive=True)[:500]:
                try:
                    if os.path.getmtime(p) >= since_ts and os.path.getsize(p) > 0:
                        files.append(p)
                except OSError:
                    pass
        for p in glob.glob(os.path.join(d, "**", "*.dmp"), recursive=True)[:50]:
            try:
                if os.path.getmtime(p) >= since_ts:
                    found.append({"file": p, "type": "dump", "size": os.path.getsize(p)})
            except OSError:
                pass
    files = sorted(set(files), key=lambda p: -os.path.getmtime(p))[:max_files]
    for p in files:
        try:
            size = os.path.getsize(p)
            with open(p, "rb") as f:
                if size > 262144:
                    f.seek(size - 262144)
                data = f.read()
            text = data.decode("utf-8", errors="replace")
            hits = [ln.strip()[:400] for ln in text.splitlines() if LOG_PATTERNS.search(ln)][-60:]
            found.append({"file": p, "type": "log", "size": size, "error_lines": hits})
            if dest:
                ensure_dir(dest)
                safe = re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.relpath(p, os.path.dirname(os.path.dirname(p))))[-120:]
                with open(os.path.join(dest, safe + ".tail.txt"), "wb") as out:
                    out.write(data)
        except OSError as e:
            log.info("game log %s: %s", p, e)
    return found
