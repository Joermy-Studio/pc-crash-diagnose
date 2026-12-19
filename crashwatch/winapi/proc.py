from __future__ import annotations

import ctypes
from ctypes import wintypes

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_u32 = ctypes.WinDLL("user32", use_last_error=True)

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SYNCHRONIZE = 0x00100000
STILL_ACTIVE = 259

_k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_k32.OpenProcess.restype = wintypes.HANDLE
_k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
_k32.GetExitCodeProcess.restype = wintypes.BOOL
_k32.CloseHandle.argtypes = [wintypes.HANDLE]
_k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
_k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
_k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
_k32.CreateMutexW.restype = wintypes.HANDLE

WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
_u32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
_u32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
_u32.IsWindowVisible.argtypes = [wintypes.HWND]
_u32.IsHungAppWindow.argtypes = [wintypes.HWND]
_u32.IsHungAppWindow.restype = wintypes.BOOL

EXIT_CODES = {
    0xC0000005: "STATUS_ACCESS_VIOLATION",
    0xC0000374: "STATUS_HEAP_CORRUPTION",
    0xC0000409: "STATUS_STACK_BUFFER_OVERRUN (fail fast)",
    0xC00000FD: "STATUS_STACK_OVERFLOW",
    0xC000001D: "STATUS_ILLEGAL_INSTRUCTION",
    0xC0000096: "STATUS_PRIVILEGED_INSTRUCTION",
    0xC0000017: "STATUS_NO_MEMORY",
    0xC000012D: "STATUS_COMMITMENT_LIMIT",
    0xC0000142: "STATUS_DLL_INIT_FAILED",
    0x887A0005: "DXGI_ERROR_DEVICE_REMOVED",
    0x887A0006: "DXGI_ERROR_DEVICE_HUNG",
    0x887A0007: "DXGI_ERROR_DEVICE_RESET",
    0x887A0020: "DXGI_ERROR_DRIVER_INTERNAL_ERROR",
    0xE0434352: "CLR exception",
    0x40010004: "DBG_TERMINATE_PROCESS (killed)",
    0xC000013A: "STATUS_CONTROL_C_EXIT (closed by system/user)",
    0xCFFFFFFF: "Application hang (killed by Windows)",
    0x1: "exit code 1",
}


def describe_exit(code: int | None) -> str:
    if code is None:
        return "unknown (no handle)"
    return EXIT_CODES.get(code, f"0x{code:08X}")


class ProcessHandle:

    def __init__(self, pid: int):
        self.pid = pid
        self.h = _k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, False, pid)
        self.error = None if self.h else ctypes.get_last_error()

    def exit_code(self) -> int | None:
        if not self.h:
            return None
        c = wintypes.DWORD(0)
        if not _k32.GetExitCodeProcess(self.h, ctypes.byref(c)):
            return None
        return None if c.value == STILL_ACTIVE else c.value

    def image_path(self) -> str | None:
        if not self.h:
            return None
        n = wintypes.DWORD(1024)
        buf = ctypes.create_unicode_buffer(1024)
        if _k32.QueryFullProcessImageNameW(self.h, 0, buf, ctypes.byref(n)):
            return buf.value
        return None

    def close(self):
        if self.h:
            _k32.CloseHandle(self.h)
            self.h = None


def windows_of(pid: int) -> list[int]:
    found: list[int] = []

    def cb(hwnd, _):
        p = wintypes.DWORD(0)
        _u32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
        if p.value == pid and _u32.IsWindowVisible(hwnd):
            found.append(hwnd)
        return True

    _u32.EnumWindows(WNDENUMPROC(cb), 0)
    return found


def is_hung(pid: int) -> bool | None:
    wins = windows_of(pid)
    if not wins:
        return None
    return any(bool(_u32.IsHungAppWindow(w)) for w in wins)


def single_instance(name: str) -> bool:
    h = _k32.CreateMutexW(None, False, name)
    return bool(h) and ctypes.get_last_error() != 183


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False
