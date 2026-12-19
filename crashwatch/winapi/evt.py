from __future__ import annotations

import ctypes
import xml.etree.ElementTree as ET
from ctypes import wintypes

_w = ctypes.WinDLL("wevtapi.dll", use_last_error=True)

EvtQueryChannelPath = 0x1
EvtQueryForwardDirection = 0x100
EvtQueryReverseDirection = 0x200
EvtQueryTolerateQueryErrors = 0x1000
EvtRenderEventXml = 1
EvtFormatMessageEvent = 1
ERROR_NO_MORE_ITEMS = 259
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_EVT_CHANNEL_NOT_FOUND = 15007

EVT_HANDLE = ctypes.c_void_p

_w.EvtQuery.argtypes = [EVT_HANDLE, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
_w.EvtQuery.restype = EVT_HANDLE
_w.EvtNext.argtypes = [EVT_HANDLE, wintypes.DWORD, ctypes.POINTER(EVT_HANDLE), wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
_w.EvtNext.restype = wintypes.BOOL
_w.EvtRender.argtypes = [EVT_HANDLE, EVT_HANDLE, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD)]
_w.EvtRender.restype = wintypes.BOOL
_w.EvtClose.argtypes = [EVT_HANDLE]
_w.EvtClose.restype = wintypes.BOOL
_w.EvtOpenPublisherMetadata.argtypes = [EVT_HANDLE, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
_w.EvtOpenPublisherMetadata.restype = EVT_HANDLE
_w.EvtFormatMessage.argtypes = [EVT_HANDLE, EVT_HANDLE, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_wchar_p, ctypes.POINTER(wintypes.DWORD)]
_w.EvtFormatMessage.restype = wintypes.BOOL

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
LEVELS = {0: "LogAlways", 1: "Critical", 2: "Error", 3: "Warning", 4: "Information", 5: "Verbose"}


class ChannelMissing(Exception):
    pass


_publisher_cache: dict[str, int | None] = {}


def _publisher(name: str):
    if name in _publisher_cache:
        return _publisher_cache[name]
    h = _w.EvtOpenPublisherMetadata(None, name, None, 0, 0)
    _publisher_cache[name] = h or None
    return _publisher_cache[name]


def _render_xml(hevent) -> str:
    used = wintypes.DWORD(0)
    props = wintypes.DWORD(0)
    _w.EvtRender(None, hevent, EvtRenderEventXml, 0, None, ctypes.byref(used), ctypes.byref(props))
    if used.value == 0:
        return ""
    buf = ctypes.create_string_buffer(used.value)
    if not _w.EvtRender(None, hevent, EvtRenderEventXml, used.value, buf, ctypes.byref(used), ctypes.byref(props)):
        return ""
    return buf.raw[: used.value].decode("utf-16-le", errors="replace").rstrip("\x00")


def _format_message(provider: str, hevent) -> str | None:
    hp = _publisher(provider)
    if not hp:
        return None
    used = wintypes.DWORD(0)
    _w.EvtFormatMessage(hp, hevent, 0, 0, None, EvtFormatMessageEvent, 0, None, ctypes.byref(used))
    if used.value == 0:
        return None
    buf = ctypes.create_unicode_buffer(used.value)
    if not _w.EvtFormatMessage(hp, hevent, 0, 0, None, EvtFormatMessageEvent, used.value, buf, ctypes.byref(used)):
        return None
    return buf.value.strip()


def parse_xml(xml: str) -> dict:
    out: dict = {}
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return out
    sysn = root.find(NS + "System")
    if sysn is not None:
        p = sysn.find(NS + "Provider")
        if p is not None:
            out["provider"] = p.get("Name") or p.get("EventSourceName") or ""
        eid = sysn.find(NS + "EventID")
        if eid is not None and eid.text:
            out["event_id"] = int(eid.text)
        lvl = sysn.find(NS + "Level")
        if lvl is not None and lvl.text:
            out["level"] = LEVELS.get(int(lvl.text), lvl.text)
            out["level_num"] = int(lvl.text)
        tc = sysn.find(NS + "TimeCreated")
        if tc is not None:
            out["time_utc"] = tc.get("SystemTime")
        rid = sysn.find(NS + "EventRecordID")
        if rid is not None and rid.text:
            out["record_id"] = int(rid.text)
        ch = sysn.find(NS + "Channel")
        if ch is not None:
            out["channel"] = ch.text
        task = sysn.find(NS + "Task")
        if task is not None and task.text:
            out["task"] = task.text
    data: dict = {}
    ed = root.find(NS + "EventData")
    if ed is not None:
        unnamed = []
        for i, d in enumerate(ed.findall(NS + "Data")):
            n = d.get("Name")
            if n:
                data[n] = d.text
            else:
                unnamed.append(d.text)
        if unnamed:
            data["_values"] = unnamed
        b = ed.find(NS + "Binary")
        if b is not None and b.text:
            data["_binary"] = b.text[:512]
    ud = root.find(NS + "UserData")
    if ud is not None:
        for el in ud.iter():
            tag = el.tag.split("}")[-1]
            if el.text and el.text.strip() and len(list(el)) == 0:
                data[tag] = el.text.strip()
    out["data"] = data
    return out


def query(channel: str, xpath: str = "*", reverse: bool = False, max_events: int = 5000,
          with_message: bool = True) -> list[dict]:
    flags = EvtQueryChannelPath
    flags |= EvtQueryReverseDirection if reverse else EvtQueryForwardDirection
    hq = _w.EvtQuery(None, channel, xpath, flags)
    if not hq:
        err = ctypes.get_last_error()
        if err in (ERROR_EVT_CHANNEL_NOT_FOUND, 2, 15002):
            raise ChannelMissing(channel)
        raise OSError(f"EvtQuery({channel}) failed, error {err}")
    out: list[dict] = []
    try:
        arr = (EVT_HANDLE * 32)()
        while len(out) < max_events:
            ret = wintypes.DWORD(0)
            if not _w.EvtNext(hq, 32, arr, 1000, 0, ctypes.byref(ret)):
                break
            for i in range(ret.value):
                h = arr[i]
                if len(out) >= max_events:
                    _w.EvtClose(h)
                    continue
                try:
                    xml = _render_xml(h)
                    ev = parse_xml(xml)
                    ev["xml"] = xml
                    if with_message and ev.get("provider"):
                        try:
                            ev["message"] = _format_message(ev["provider"], h)
                        except Exception:
                            ev["message"] = None
                    out.append(ev)
                finally:
                    _w.EvtClose(h)
    finally:
        _w.EvtClose(hq)
    return out
