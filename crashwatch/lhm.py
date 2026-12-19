from __future__ import annotations

import os
import re

from .util import log


class LHM:
    def __init__(self, dll_path: str, admin: bool):
        self.ok = False
        self.error = None
        self.computer = None
        self.visitor = None
        if not os.path.exists(dll_path):
            self.error = f"LibreHardwareMonitorLib.dll nicht gefunden ({dll_path}). Installation: install.ps1 -WithLHM"
            return
        if not admin:
            self.error = "LibreHardwareMonitor braucht Administratorrechte (Aufgabe mit hoechsten Rechten starten)."
            return
        try:
            import pythonnet
            try:
                pythonnet.load("netfx")
            except Exception:
                pass
            import clr

            libdir = os.path.dirname(dll_path)
            import sys
            if libdir not in sys.path:
                sys.path.append(libdir)
            clr.AddReference(dll_path)
            from LibreHardwareMonitor.Hardware import Computer, IVisitor

            class UpdateVisitor(IVisitor):
                __namespace__ = "CrashWatch"

                def VisitComputer(self, computer):
                    computer.Traverse(self)

                def VisitHardware(self, hardware):
                    hardware.Update()
                    for sub in hardware.SubHardware:
                        sub.Update()

                def VisitSensor(self, sensor):
                    pass

                def VisitParameter(self, parameter):
                    pass

            c = Computer()
            c.IsCpuEnabled = True
            c.IsGpuEnabled = True
            c.IsMemoryEnabled = True
            c.IsMotherboardEnabled = True
            c.IsControllerEnabled = True
            c.IsStorageEnabled = True
            try:
                c.IsPsuEnabled = True
            except Exception:
                pass
            c.Open()
            self.computer = c
            self.visitor = UpdateVisitor()
            self.ok = True
        except Exception as e:
            self.error = f"LibreHardwareMonitor konnte nicht geladen werden: {e}"
            log.warning(self.error)

    def _iter(self):
        for hw in self.computer.Hardware:
            yield hw, hw
            for sub in hw.SubHardware:
                yield hw, sub

    def sample(self) -> dict:
        out: dict = {}
        if not self.ok:
            return out
        self.computer.Accept(self.visitor)
        for top, hw in self._iter():
            for s in hw.Sensors:
                v = s.Value
                if v is None:
                    continue
                try:
                    val = float(v)
                except (TypeError, ValueError):
                    continue
                key = f"{hw.HardwareType}|{hw.Name}|{s.SensorType}|{s.Name}"
                out[key] = round(val, 3)
        return out

    def inventory(self) -> list[dict]:
        if not self.ok:
            return []
        inv = []
        for top, hw in self._iter():
            inv.append({
                "type": str(hw.HardwareType),
                "name": str(hw.Name),
                "parent": str(top.Name) if top is not hw else None,
                "sensors": [f"{s.SensorType}:{s.Name}" for s in hw.Sensors],
            })
        return inv

    def close(self):
        if self.computer is not None:
            try:
                self.computer.Close()
            except Exception:
                pass


def _first(raw: dict, hw_type: str, sensor_type: str, patterns: list[str], exclude: str | None = None):
    for pat in patterns:
        rx = re.compile(pat, re.I)
        for k, v in raw.items():
            t, name, st, sn = k.split("|", 3)
            if t.startswith(hw_type) and st == sensor_type and rx.search(sn):
                if exclude and re.search(exclude, sn, re.I):
                    continue
                return v
    return None


def curated(raw: dict) -> dict:
    if not raw:
        return {}
    d = {
        "cpu_temp_c": _first(raw, "Cpu", "Temperature", [r"Tctl/Tdie", r"^Core \(Tctl", r"^CPU Package$", r"^Package$", r"Core Max"]),
        "cpu_ccd1_temp_c": _first(raw, "Cpu", "Temperature", [r"CCD1", r"CCD ?#?1"]),
        "cpu_ccd2_temp_c": _first(raw, "Cpu", "Temperature", [r"CCD2", r"CCD ?#?2"]),
        "cpu_package_power_w": _first(raw, "Cpu", "Power", [r"^Package$", r"CPU Package"]),
        "cpu_core_voltage_v": _first(raw, "Cpu", "Voltage", [r"Core \(SVI", r"^Core$", r"VID", r"CPU Core"]),
        "cpu_soc_voltage_v": _first(raw, "Cpu", "Voltage", [r"SoC"]),
        "board_vcore_v": _first(raw, "SuperIO", "Voltage", [r"Vcore", r"CPU Core"]),
        "rail_12v": _first(raw, "SuperIO", "Voltage", [r"\+?12 ?V"]),
        "rail_5v": _first(raw, "SuperIO", "Voltage", [r"^\+?5 ?V", r"\+5V"], exclude=r"standby|VSB|5VSB"),
        "rail_3v3": _first(raw, "SuperIO", "Voltage", [r"\+?3\.3 ?V", r"3VCC", r"AVCC3"], exclude=r"standby|VSB|3VSB"),
        "board_temp_c": _first(raw, "SuperIO", "Temperature", [r"Motherboard", r"System", r"^Mainboard"]),
        "chipset_temp_c": _first(raw, "SuperIO", "Temperature", [r"Chipset", r"PCH"]) or _first(raw, "Motherboard", "Temperature", [r"Chipset"]),
        "vrm_temp_c": _first(raw, "SuperIO", "Temperature", [r"VRM", r"MOS"]),
        "gpu_hotspot_c": _first(raw, "Gpu", "Temperature", [r"Hot ?Spot"]),
        "gpu_mem_temp_c": _first(raw, "Gpu", "Temperature", [r"Memory Junction", r"Memory"]),
        "gpu_fan_rpm": _first(raw, "Gpu", "Fan", [r"Fan"]),
        "gpu_core_voltage_v": _first(raw, "Gpu", "Voltage", [r"Core"]),
        "dimm_temp_max_c": None,
    }
    dimm = [v for k, v in raw.items() if k.split("|")[0] == "Memory" and k.split("|")[2] == "Temperature"]
    if dimm:
        d["dimm_temp_max_c"] = max(dimm)
    fans = {k.split("|", 3)[3]: v for k, v in raw.items() if k.split("|")[0] == "SuperIO" and k.split("|")[2] == "Fan"}
    for i, (n, v) in enumerate(sorted(fans.items())):
        d[f"fan_{re.sub(r'[^a-z0-9]+', '_', n.lower()).strip('_')}_rpm"] = v
    return d
