from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
import urllib.request
import webbrowser

from . import config as config_mod


def _pythonw_safe():
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w")


def cmd_run(args):
    from . import dashboard
    from .service import Service
    from .util import log
    from .winapi import proc

    if not proc.single_instance("Local\\CrashWatchMonitor"):
        url = _url()
        if url and not args.no_browser:
            webbrowser.open(url)
        return 0
    config_mod.write_default_if_missing()
    svc = Service()
    svc.start()
    srv, url = dashboard.start(svc, svc.cfg["dashboard_port"])
    stopped = {"v": False}

    def shutdown():
        if not stopped["v"]:
            stopped["v"] = True
            svc.stop()

    signal.signal(signal.SIGINT, lambda *a: (shutdown(), os._exit(0)))
    if args.no_tray or not svc.cfg.get("tray", True):
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            shutdown()
        return 0

    from .winapi.tray import Tray
    from . import export

    def do_export():
        tray.balloon("CrashWatch", "Diagnose-Bundle wird erstellt ...")
        try:
            p = export.build_bundle(svc)
            tray.balloon("Diagnose-Bundle fertig", p)
            os.startfile(os.path.dirname(p))
        except Exception as e:
            log.exception("export failed")
            tray.balloon("Export fehlgeschlagen", str(e), warning=True)

    def do_quit():
        shutdown()
        tray.quit()

    icon = os.path.join(config_mod.PROJECT_DIR, "assets", "crashwatch.ico")
    tray = Tray("CrashWatch - Absturzdiagnose laeuft", icon, [
        ("Dashboard oeffnen", lambda: webbrowser.open(url)),
        ("Diagnose-Bundle erstellen (ZIP)", lambda: __import__("threading").Thread(target=do_export, daemon=True).start()),
        ("Datenordner oeffnen", lambda: os.startfile(svc.root)),
        None,
        ("Monitoring beenden", do_quit),
    ], on_default=lambda: webbrowser.open(url), on_end=shutdown)
    svc.notifier = lambda t, m: tray.balloon(t, m, warning=True)
    if not svc.admin:
        tray.balloon("CrashWatch ohne Administratorrechte",
                     "CPU-Temperaturen, Spannungen, SMART und Minidumps fehlen. Ueber install.ps1 mit hoechsten Rechten starten.", True)
    tray.run()
    shutdown()
    return 0


def _url():
    p = os.path.join(config_mod.load()["data_dir"], "state", "dashboard_url.txt")
    try:
        with open(p, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return None


def cmd_selftest(args):
    from .sensors import Collector
    from .winapi import proc
    from . import store
    cfg = config_mod.load()
    admin = proc.is_admin()
    c = Collector(cfg, admin)
    time.sleep(1.0)
    s = c.sample()
    flat = store.flatten(s)
    print(f"Administrator: {admin}")
    print(f"Messung dauerte {s['hw']['sample_ms']} ms, {len(flat)} Werte, {len(s['raw'])} LHM-Rohsensoren")
    for k in ("cpu_load_pct", "cpu_clock_avg_mhz", "cpu_temp_c", "cpu_package_power_w", "ram_pct", "commit_pct", "gpu0_temp_c",
              "gpu0_hotspot_c", "gpu0_load_pct", "gpu0_power_w", "gpu0_vram_pct", "gpu0_throttle", "gpu0_pcie_gen", "rail_12v"):
        print(f"  {k:24s} {flat.get(k)}")
    print("Verfuegbarkeit:")
    for k, v in c.availability.items():
        print(f"  {k}: {v}")
    c.close()
    return 0


def cmd_status(args):
    url = _url()
    if not url:
        print("Monitor laeuft nicht (keine Dashboard-Adresse).")
        return 1
    try:
        with urllib.request.urlopen(url + "api/status", timeout=5) as r:
            st = json.loads(r.read())
        print(json.dumps({k: st[k] for k in ("monitoring", "admin", "interval_s", "crash_count", "game", "threads", "own", "thread_errors")},
                         indent=1, ensure_ascii=False, default=str))
        print("Dashboard:", url)
        return 0
    except Exception as e:
        print("Monitor antwortet nicht:", e)
        return 1


def cmd_export(args):
    url = _url()
    if url:
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                page = r.read().decode("utf-8")
            import re
            tok = re.search(r'TOKEN="([^"]+)"', page).group(1)
            req = urllib.request.Request(url + "api/export?token=" + tok, method="POST")
            with urllib.request.urlopen(req, timeout=600) as r:
                print(json.loads(r.read()))
            return 0
        except Exception:
            pass
    from .service import Service
    svc = Service()
    svc.events.load_recent_from_disk()
    from . import export
    p = export.build_bundle(svc, args.out)
    print(p)
    svc.collector.close()
    return 0


def cmd_test_crash(args):
    from .service import Service
    from .util import utcnow
    cfg = config_mod.load()
    cfg["post_crash_minutes"] = args.post_seconds / 60
    svc = Service(cfg)
    svc.start()
    print("sammle Daten ...")
    time.sleep(args.pre_seconds)
    cid = svc.crash.signal("TEST", utcnow(), {"note": "Testlauf, kein echter Absturz"})
    print("Incident:", cid)
    time.sleep(args.post_seconds + 2)
    svc.crash.tick()
    svc.stop()
    print(os.path.join(svc.root, "crashes", cid))
    return 0


def main(argv=None):
    _pythonw_safe()
    ap = argparse.ArgumentParser(prog="crashwatch")
    sub = ap.add_subparsers(dest="cmd")
    r = sub.add_parser("run")
    r.add_argument("--no-tray", action="store_true")
    r.add_argument("--no-browser", action="store_true")
    sub.add_parser("selftest")
    sub.add_parser("status")
    e = sub.add_parser("export")
    e.add_argument("--out", default=None)
    t = sub.add_parser("test-crash")
    t.add_argument("--pre-seconds", type=int, default=30)
    t.add_argument("--post-seconds", type=int, default=20)
    a = ap.parse_args(argv)
    fn = {"run": cmd_run, "selftest": cmd_selftest, "status": cmd_status, "export": cmd_export, "test-crash": cmd_test_crash}.get(a.cmd)
    if not fn:
        ap.print_help()
        return 1
    return fn(a)


if __name__ == "__main__":
    sys.exit(main())
