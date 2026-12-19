from __future__ import annotations

import ctypes
import os
from ctypes import c_uint, c_ulonglong, c_int, byref, c_char, c_void_p

NVML_SUCCESS = 0
NVML_TEMPERATURE_GPU = 0
NVML_CLOCK_GRAPHICS, NVML_CLOCK_SM, NVML_CLOCK_MEM, NVML_CLOCK_VIDEO = 0, 1, 2, 3
NVML_TEMPERATURE_THRESHOLD_SHUTDOWN = 0
NVML_TEMPERATURE_THRESHOLD_SLOWDOWN = 1
NVML_TEMPERATURE_THRESHOLD_GPU_MAX = 3
NVML_PCIE_UTIL_TX_BYTES, NVML_PCIE_UTIL_RX_BYTES = 0, 1

THROTTLE_REASONS = {
    0x1: "GpuIdle",
    0x2: "ApplicationsClocksSetting",
    0x4: "SwPowerCap",
    0x8: "HwSlowdown",
    0x10: "SyncBoost",
    0x20: "SwThermalSlowdown",
    0x40: "HwThermalSlowdown",
    0x80: "HwPowerBrakeSlowdown",
    0x100: "DisplayClockSetting",
}
SUSPICIOUS_THROTTLE = 0x8 | 0x40 | 0x80


class _Util(ctypes.Structure):
    _fields_ = [("gpu", c_uint), ("memory", c_uint)]


class _Mem(ctypes.Structure):
    _fields_ = [("total", c_ulonglong), ("free", c_ulonglong), ("used", c_ulonglong)]


class _PciInfo(ctypes.Structure):
    _fields_ = [
        ("busIdLegacy", c_char * 16),
        ("domain", c_uint),
        ("bus", c_uint),
        ("device", c_uint),
        ("pciDeviceId", c_uint),
        ("pciSubSystemId", c_uint),
        ("busId", c_char * 32),
    ]


def decode_throttle(mask: int | None) -> str:
    if mask is None:
        return ""
    names = [n for b, n in THROTTLE_REASONS.items() if mask & b]
    known = 0
    for b in THROTTLE_REASONS:
        known |= b
    if mask & ~known:
        names.append(f"Other0x{mask & ~known:X}")
    return "|".join(names)


class NVML:
    def __init__(self):
        self.lib = None
        self.handles: list = []
        self.static: list[dict] = []
        self.error = None
        path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "nvml.dll")
        try:
            self.lib = ctypes.CDLL(path)
            rc = self.lib.nvmlInit_v2()
            if rc != NVML_SUCCESS:
                raise OSError(f"nvmlInit_v2 rc={rc}")
            n = c_uint(0)
            self.lib.nvmlDeviceGetCount_v2(byref(n))
            for i in range(n.value):
                h = c_void_p()
                if self.lib.nvmlDeviceGetHandleByIndex_v2(i, byref(h)) == NVML_SUCCESS:
                    self.handles.append(h)
                    self.static.append(self._static(h))
        except Exception as e:
            self.error = str(e)
            self.lib = None

    @property
    def ok(self) -> bool:
        return self.lib is not None and bool(self.handles)

    def _call_uint(self, fn: str, *args):
        v = c_uint(0)
        f = getattr(self.lib, fn, None)
        if f is None:
            return None
        return v.value if f(*args, byref(v)) == NVML_SUCCESS else None

    def _call_ull(self, fn: str, *args):
        v = c_ulonglong(0)
        f = getattr(self.lib, fn, None)
        if f is None:
            return None
        return v.value if f(*args, byref(v)) == NVML_SUCCESS else None

    def _str(self, fn: str, *args, size: int = 96):
        buf = ctypes.create_string_buffer(size)
        f = getattr(self.lib, fn, None)
        if f is None:
            return None
        return buf.value.decode(errors="replace") if f(*args, buf, c_uint(size)) == NVML_SUCCESS else None

    def driver_version(self):
        buf = ctypes.create_string_buffer(96)
        if self.lib and self.lib.nvmlSystemGetDriverVersion(buf, c_uint(96)) == NVML_SUCCESS:
            return buf.value.decode()
        return None

    def _static(self, h) -> dict:
        d = {
            "name": self._str("nvmlDeviceGetName", h),
            "uuid": self._str("nvmlDeviceGetUUID", h),
            "vbios": self._str("nvmlDeviceGetVbiosVersion", h),
            "temp_slowdown_c": self._call_uint("nvmlDeviceGetTemperatureThreshold", h, c_int(NVML_TEMPERATURE_THRESHOLD_SLOWDOWN)),
            "temp_shutdown_c": self._call_uint("nvmlDeviceGetTemperatureThreshold", h, c_int(NVML_TEMPERATURE_THRESHOLD_SHUTDOWN)),
            "temp_gpu_max_c": self._call_uint("nvmlDeviceGetTemperatureThreshold", h, c_int(NVML_TEMPERATURE_THRESHOLD_GPU_MAX)),
            "pcie_gen_max": self._call_uint("nvmlDeviceGetMaxPcieLinkGeneration", h),
            "pcie_width_max": self._call_uint("nvmlDeviceGetMaxPcieLinkWidth", h),
            "clock_core_max_mhz": self._call_uint("nvmlDeviceGetMaxClockInfo", h, c_int(NVML_CLOCK_GRAPHICS)),
            "clock_mem_max_mhz": self._call_uint("nvmlDeviceGetMaxClockInfo", h, c_int(NVML_CLOCK_MEM)),
            "power_default_limit_w": None,
            "fans": self._call_uint("nvmlDeviceGetNumFans", h),
        }
        pl = self._call_uint("nvmlDeviceGetPowerManagementDefaultLimit", h)
        d["power_default_limit_w"] = round(pl / 1000, 1) if pl else None
        pci = _PciInfo()
        if self.lib.nvmlDeviceGetPciInfo_v3(h, byref(pci)) == NVML_SUCCESS:
            d["pci_bus_id"] = pci.busId.decode(errors="replace")
            d["pci_device_id"] = f"0x{pci.pciDeviceId:08X}"
        return d

    def sample(self) -> list[dict]:
        out = []
        for idx, h in enumerate(self.handles):
            d: dict = {}
            u = _Util()
            if self.lib.nvmlDeviceGetUtilizationRates(h, byref(u)) == NVML_SUCCESS:
                d["load_pct"] = u.gpu
                d["mem_ctrl_load_pct"] = u.memory
            d["temp_c"] = self._call_uint("nvmlDeviceGetTemperature", h, c_int(NVML_TEMPERATURE_GPU))
            m = _Mem()
            if self.lib.nvmlDeviceGetMemoryInfo(h, byref(m)) == NVML_SUCCESS:
                d["vram_used_mb"] = round(m.used / 1048576)
                d["vram_total_mb"] = round(m.total / 1048576)
                d["vram_pct"] = round(100.0 * m.used / m.total, 1) if m.total else None
            p = self._call_uint("nvmlDeviceGetPowerUsage", h)
            d["power_w"] = round(p / 1000, 1) if p is not None else None
            pl = self._call_uint("nvmlDeviceGetEnforcedPowerLimit", h)
            d["power_limit_w"] = round(pl / 1000, 1) if pl is not None else None
            d["clock_core_mhz"] = self._call_uint("nvmlDeviceGetClockInfo", h, c_int(NVML_CLOCK_GRAPHICS))
            d["clock_mem_mhz"] = self._call_uint("nvmlDeviceGetClockInfo", h, c_int(NVML_CLOCK_MEM))
            d["fan_pct"] = self._call_uint("nvmlDeviceGetFanSpeed", h)
            ps = self._call_uint("nvmlDeviceGetPerformanceState", h)
            d["pstate"] = f"P{ps}" if ps is not None else None
            tr = self._call_ull("nvmlDeviceGetCurrentClocksEventReasons", h)
            if tr is None:
                tr = self._call_ull("nvmlDeviceGetCurrentClocksThrottleReasons", h)
            d["throttle_mask"] = tr
            d["throttle"] = decode_throttle(tr)
            d["pcie_gen"] = self._call_uint("nvmlDeviceGetCurrPcieLinkGeneration", h)
            d["pcie_width"] = self._call_uint("nvmlDeviceGetCurrPcieLinkWidth", h)
            d["pcie_replay_count"] = self._call_uint("nvmlDeviceGetPcieReplayCounter", h)
            d["pcie_tx_kbs"] = self._call_uint("nvmlDeviceGetPcieThroughput", h, c_int(NVML_PCIE_UTIL_TX_BYTES))
            d["pcie_rx_kbs"] = self._call_uint("nvmlDeviceGetPcieThroughput", h, c_int(NVML_PCIE_UTIL_RX_BYTES))
            e = self._call_ull("nvmlDeviceGetTotalEnergyConsumption", h)
            d["energy_j"] = round(e / 1000, 1) if e is not None else None
            out.append(d)
        return out

    def close(self):
        if self.lib:
            try:
                self.lib.nvmlShutdown()
            except Exception:
                pass
