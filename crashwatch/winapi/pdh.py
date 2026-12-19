from __future__ import annotations

import ctypes
from ctypes import wintypes

_pdh = ctypes.WinDLL("pdh.dll")

PDH_FMT_DOUBLE = 0x00000200
PDH_FMT_NOCAP100 = 0x00008000
PDH_MORE_DATA = 0x800007D2
PDH_CSTATUS_VALID_DATA = 0x0
PDH_CSTATUS_NEW_DATA = 0x1
PDH_INVALID_DATA = 0xC0000BC6
PDH_CALC_NEGATIVE_DENOMINATOR = 0x800007D6
PDH_NO_DATA = 0x800007D5


class _VALUE(ctypes.Union):
    _fields_ = [
        ("longValue", ctypes.c_long),
        ("doubleValue", ctypes.c_double),
        ("largeValue", ctypes.c_longlong),
        ("AnsiStringValue", ctypes.c_char_p),
        ("WideStringValue", ctypes.c_wchar_p),
    ]


class PDH_FMT_COUNTERVALUE(ctypes.Structure):
    _fields_ = [("CStatus", wintypes.DWORD), ("value", _VALUE)]


class PDH_FMT_COUNTERVALUE_ITEM_W(ctypes.Structure):
    _fields_ = [("szName", ctypes.c_wchar_p), ("FmtValue", PDH_FMT_COUNTERVALUE)]


_pdh.PdhOpenQueryW.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
_pdh.PdhOpenQueryW.restype = wintypes.DWORD
_pdh.PdhAddEnglishCounterW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
_pdh.PdhAddEnglishCounterW.restype = wintypes.DWORD
_pdh.PdhCollectQueryData.argtypes = [ctypes.c_void_p]
_pdh.PdhCollectQueryData.restype = wintypes.DWORD
_pdh.PdhGetFormattedCounterValue.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(PDH_FMT_COUNTERVALUE)]
_pdh.PdhGetFormattedCounterValue.restype = wintypes.DWORD
_pdh.PdhGetFormattedCounterArrayW.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
_pdh.PdhGetFormattedCounterArrayW.restype = wintypes.DWORD
_pdh.PdhCloseQuery.argtypes = [ctypes.c_void_p]
_pdh.PdhCloseQuery.restype = wintypes.DWORD


class PdhQuery:

    def __init__(self):
        self._h = ctypes.c_void_p()
        rc = _pdh.PdhOpenQueryW(None, None, ctypes.byref(self._h))
        if rc != 0:
            raise OSError(f"PdhOpenQueryW failed 0x{rc:08X}")
        self._counters: dict[str, tuple[ctypes.c_void_p, bool]] = {}
        self.missing: dict[str, str] = {}

    def add(self, key: str, path: str, array: bool = False) -> bool:
        hc = ctypes.c_void_p()
        rc = _pdh.PdhAddEnglishCounterW(self._h, path, None, ctypes.byref(hc))
        if rc != 0:
            self.missing[key] = f"{path} (PDH 0x{rc:08X})"
            return False
        self._counters[key] = (hc, array)
        return True

    def collect(self) -> None:
        _pdh.PdhCollectQueryData(self._h)

    def value(self, key: str):
        c = self._counters.get(key)
        if not c:
            return None
        hc, _ = c
        v = PDH_FMT_COUNTERVALUE()
        rc = _pdh.PdhGetFormattedCounterValue(hc, PDH_FMT_DOUBLE | PDH_FMT_NOCAP100, None, ctypes.byref(v))
        if rc != 0 or v.CStatus not in (PDH_CSTATUS_VALID_DATA, PDH_CSTATUS_NEW_DATA):
            return None
        return v.value.doubleValue

    def array(self, key: str) -> dict[str, float]:
        c = self._counters.get(key)
        if not c:
            return {}
        hc, _ = c
        size = wintypes.DWORD(0)
        count = wintypes.DWORD(0)
        rc = _pdh.PdhGetFormattedCounterArrayW(hc, PDH_FMT_DOUBLE | PDH_FMT_NOCAP100, ctypes.byref(size), ctypes.byref(count), None)
        if rc != PDH_MORE_DATA:
            return {}
        for _ in range(3):
            buf = ctypes.create_string_buffer(size.value)
            rc = _pdh.PdhGetFormattedCounterArrayW(hc, PDH_FMT_DOUBLE | PDH_FMT_NOCAP100, ctypes.byref(size), ctypes.byref(count), buf)
            if rc == PDH_MORE_DATA:
                continue
            if rc != 0:
                return {}
            items = ctypes.cast(buf, ctypes.POINTER(PDH_FMT_COUNTERVALUE_ITEM_W))
            out: dict[str, float] = {}
            for i in range(count.value):
                it = items[i]
                if it.FmtValue.CStatus in (PDH_CSTATUS_VALID_DATA, PDH_CSTATUS_NEW_DATA):
                    name = it.szName or ""
                    out[name] = out.get(name, 0.0) + it.FmtValue.value.doubleValue
            return out
        return {}

    def close(self) -> None:
        if self._h:
            _pdh.PdhCloseQuery(self._h)
            self._h = ctypes.c_void_p()
