from __future__ import annotations

import csv
import json
import os
import secrets
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psutil

from . import export, report, store
from .util import iso, local_str, log, parse_iso, read_json, read_jsonl, utcnow

STATIC = os.path.join(os.path.dirname(__file__), "static")

SERIES_KEYS = ["cpu_temp_c", "gpu0_temp_c", "gpu0_hotspot_c", "cpu_load_pct", "gpu0_load_pct", "ram_pct", "commit_pct", "gpu0_vram_pct",
               "cpu_clock_avg_mhz", "cpu_clock_max_mhz", "gpu0_clock_core_mhz", "gpu0_power_w", "cpu_package_power_w", "rail_12v",
               "game_vram_mb", "game_private_mb", "game_gpu_pct", "acpi_thermal_zone_c", "hard_faults_ps", "cpu_dpc_pct"]


def _num(v):
    if v is None or v == "":
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _series_from_rows(rows: list[dict]) -> dict:
    out = {"t": [r["ts_utc"] for r in rows]}
    for k in SERIES_KEYS:
        out[k] = [_num(r.get(k)) for r in rows]
    return {k: v for k, v in out.items() if k == "t" or any(x is not None for x in v)}


def _read_csv(p: str) -> list[dict]:
    if not os.path.exists(p):
        return []
    with open(p, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


class Handler(BaseHTTPRequestHandler):
    svc = None
    token = ""
    port = 0

    def log_message(self, *a):
        pass

    def _host_ok(self) -> bool:
        h = (self.headers.get("Host") or "").split(":")[0]
        return h in ("127.0.0.1", "localhost")

    def _send(self, code: int, body: bytes, ctype: str = "application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if "json" in ctype or "html" in ctype else ""))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8"))

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, b"forbidden", "text/plain")
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        svc = self.svc
        try:
            if u.path in ("/", "/index.html"):
                with open(os.path.join(STATIC, "index.html"), encoding="utf-8") as f:
                    body = f.read().replace("__TOKEN__", self.token)
                return self._send(200, body.encode("utf-8"), "text/html")
            if u.path == "/api/status":
                s = svc.last_sample or {}
                flat = store.flatten(s) if s else {}
                cr = report.crashes(svc.root)
                an = list(svc.anomaly.recent)
                return self._json({
                    "now_utc": iso(), "now_local": local_str(utcnow()), "monitoring": bool(s) and (utcnow() - s["_t"]).total_seconds() < 15,
                    "admin": svc.admin, "pc_uptime_s": round(time.time() - psutil.boot_time()), "monitor_started_local": local_str(svc.started),
                    "interval_s": svc.interval, "last": {k: v for k, v in flat.items() if not k.startswith(("cpu_load_t", "cpu_clock_t"))},
                    "game": svc.game.session, "game_live": svc.game.last_sample, "crash_count": len(cr),
                    "last_crash": cr[0] if cr else None, "last_anomaly": an[-1] if an else None,
                    "anomaly_counts": dict(svc.anomaly.count), "availability": svc.collector.availability,
                    "threads": {n: t[0].is_alive() for n, t in svc.threads.items()}, "own": svc.own_stats,
                    "thread_errors": svc.thread_errors, "event_channels_missing": svc.events.missing,
                    "disk_names": _disk_names(svc)})
            if u.path == "/api/series":
                mins = float(q.get("minutes", 15))
                start = utcnow() - __import__("datetime").timedelta(minutes=mins)
                rows = [store.flatten(x) for x in svc.ring.window(start)]
                return self._json(_series_from_rows(rows))
            if u.path == "/api/hardware":
                s = svc.last_sample or {}
                return self._json({"hw": s.get("hw"), "gpu": s.get("gpu"), "disk": s.get("disk"), "raw": s.get("raw"),
                                   "gpu_static": svc.collector.gpu_static, "storage_health": svc.storage_health,
                                   "availability": svc.collector.availability})
            if u.path == "/api/events":
                lim = int(q.get("limit", 400))
                only = q.get("only")
                evs = list(svc.events.recent)
                if only == "signals":
                    evs = [e for e in evs if e.get("signal") or e.get("level_num", 4) <= 2]
                return self._json(evs[-lim:][::-1])
            if u.path == "/api/anomalies":
                return self._json(report.anomalies(svc.root, int(q.get("hours", 168)))[::-1][:500])
            if u.path == "/api/crashes":
                return self._json(report.crashes(svc.root))
            if u.path == "/api/crash":
                cid = os.path.basename(q.get("id", ""))
                d = os.path.join(svc.root, "crashes", cid)
                if not os.path.isdir(d):
                    return self._json({"error": "not found"}, 404)
                pre = _read_csv(os.path.join(d, "pre_crash_metrics.csv"))
                post = _read_csv(os.path.join(d, "post_crash_metrics.csv"))
                txt = ""
                if os.path.exists(os.path.join(d, "analysis.txt")):
                    with open(os.path.join(d, "analysis.txt"), encoding="utf-8") as f:
                        txt = f.read()
                return self._json({"summary": read_json(os.path.join(d, "crash_summary.json")), "pre": _series_from_rows(pre),
                                   "post": _series_from_rows(post), "analysis_text": txt})
            if u.path == "/api/sessions":
                return self._json(read_jsonl(os.path.join(svc.root, "games", "sessions.jsonl"))[::-1][:200])
            if u.path == "/api/compare":
                p = os.path.join(svc.root, "reports", "crash_comparison.json")
                from . import analysis
                return self._json(analysis.compare(svc.root))
            return self._send(404, b"not found", "text/plain")
        except Exception as e:
            log.exception("dashboard GET %s: %s", u.path, e)
            return self._json({"error": str(e)}, 500)

    def do_POST(self):
        if not self._host_ok():
            return self._send(403, b"forbidden", "text/plain")
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        if not secrets.compare_digest(q.get("token", ""), self.token):
            return self._json({"error": "bad token"}, 403)
        try:
            if u.path == "/api/export":
                p = export.build_bundle(self.svc)
                return self._json({"path": p, "size_mb": round(os.path.getsize(p) / 1048576, 2)})
            if u.path == "/api/open":
                what = q.get("what", "data")
                target = {"data": self.svc.root, "exports": os.path.join(self.svc.root, "exports"),
                          "crashes": os.path.join(self.svc.root, "crashes"), "reports": os.path.join(self.svc.root, "reports")}.get(what)
                if q.get("id"):
                    target = os.path.join(self.svc.root, "crashes", os.path.basename(q["id"]))
                if target and os.path.exists(target):
                    os.startfile(target)
                return self._json({"ok": True})
            if u.path == "/api/report":
                report.write_reports(self.svc)
                os.startfile(os.path.join(self.svc.root, "reports", "daily_report.html"))
                return self._json({"ok": True})
            return self._send(404, b"not found", "text/plain")
        except Exception as e:
            log.exception("dashboard POST %s: %s", u.path, e)
            return self._json({"error": str(e)}, 500)


def _disk_names(svc) -> dict:
    inv = svc.inventory_cache or read_json(os.path.join(svc.root, "system", "hardware_inventory.json"), {}) or {}
    disks = inv.get("disks") or []
    if isinstance(disks, dict):
        disks = [disks]
    return {f"disk{d.get('index')}": d.get("model") for d in disks}


def start(svc, port: int) -> tuple[ThreadingHTTPServer, str]:
    Handler.svc = svc
    Handler.token = secrets.token_urlsafe(24)
    for p in (port, port + 1, port + 2, 0):
        try:
            srv = ThreadingHTTPServer(("127.0.0.1", p), Handler)
            break
        except OSError:
            continue
    srv.daemon_threads = True
    Handler.port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, name="dashboard", daemon=True).start()
    url = f"http://127.0.0.1:{Handler.port}/"
    with open(os.path.join(svc.root, "state", "dashboard_url.txt"), "w", encoding="utf-8") as f:
        f.write(url)
    log.info("dashboard on %s", url)
    return srv, url
