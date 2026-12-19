from __future__ import annotations

import datetime as dt
import html
import os

from . import analysis, store
from .util import atomic_write_json, iso, local_str, parse_iso, read_json, read_jsonl, utcnow


def crashes(root: str) -> list[dict]:
    out = []
    d = os.path.join(root, "crashes")
    if os.path.isdir(d):
        for n in sorted(os.listdir(d), reverse=True):
            s = read_json(os.path.join(d, n, "crash_summary.json"))
            if s:
                out.append(s)
    return out


def anomalies(root: str, hours: int = 24 * 7) -> list[dict]:
    cutoff = utcnow() - dt.timedelta(hours=hours)
    out = []
    for a in read_jsonl(os.path.join(root, "monitoring", "anomalies.jsonl")):
        try:
            if parse_iso(a["time_utc"]) >= cutoff:
                out.append(a)
        except Exception:
            pass
    return out


def hardware_health(svc) -> dict:
    root = svc.root
    end = utcnow()
    rows = [store.flatten(s) for s in svc.ring.all()] or store.merge_streams(root, end - dt.timedelta(hours=1), end)
    day = store.merge_streams(root, end - dt.timedelta(hours=24), end, streams=("hardware_metrics", "gpu_metrics"))
    return {
        "time_utc": iso(), "admin": svc.admin,
        "sensor_availability": svc.collector.availability,
        "last_15min": analysis.summarize_window(rows),
        "last_24h": analysis.summarize_window(day),
        "storage_health": svc.storage_health,
        "anomaly_counts_7d": _count(anomalies(root)),
        "event_counts_since_start": dict(svc.events.stats),
        "monitor": {"started_utc": iso(svc.started), "thread_errors": svc.thread_errors, "own": svc.own_stats,
                    "threads_alive": {n: t[0].is_alive() for n, t in svc.threads.items()}},
    }


def _count(items):
    c: dict = {}
    for a in items:
        k = f"{a['severity']}:{a['category']}"
        c[k] = c.get(k, 0) + 1
    return c


def summary_text(svc, cmp_: dict, hh: dict) -> str:
    root = svc.root
    inv = read_json(os.path.join(root, "system", "hardware_inventory.json"), {}) or {}
    si = read_json(os.path.join(root, "system", "system_info.json"), {}) or {}
    cr = crashes(root)
    L = ["DIAGNOSE-ZUSAMMENFASSUNG (CrashWatch)", "=" * 60, f"Erstellt: {local_str(utcnow())} (lokal) / {iso()} (UTC)", ""]
    os_ = si.get("os") or {}
    L.append(f"Windows: {os_.get('caption')} {os_.get('display_version')} Build {os_.get('build')}.{os_.get('ubr')}")
    cpu = (inv.get("cpu") or [{}])
    cpu = cpu[0] if isinstance(cpu, list) and cpu else cpu
    L.append(f"CPU: {cpu.get('name') if isinstance(cpu, dict) else cpu}")
    gpus = inv.get("gpu") or []
    if isinstance(gpus, dict):
        gpus = [gpus]
    for g in gpus:
        L.append(f"GPU: {g.get('name')} Treiber {g.get('driver_version')}")
    b = (read_json(os.path.join(root, "system", "bios_info.json"), {}) or {})
    L.append(f"Mainboard: {(b.get('board') or {}).get('manufacturer')} {(b.get('board') or {}).get('product')}  BIOS {(b.get('bios') or {}).get('version')} ({(b.get('bios') or {}).get('release')})")
    ma = inv.get("memory_assessment") or {}
    L.append(f"RAM: {ma.get('total_gb')} GB, {ma.get('modules')} Module, {ma.get('type')}, konfiguriert {ma.get('configured_mts')} MT/s, Nennwert {ma.get('rated_mts')}")
    for n in ma.get("notes", []):
        L.append(f"  ! {n}")
    L += ["", f"Abstuerze erfasst: {len(cr)}"]
    for c in cr[:20]:
        L.append(f"  {c.get('time_local')}  {', '.join(c.get('types', []))}  -> {c.get('top_hypothesis')}")
    L += ["", "MUSTER UEBER ALLE ABSTUERZE"] + [f"  * {p}" for p in cmp_.get("patterns", [])]
    L += ["", "AUFFAELLIGKEITEN (7 Tage)"] + [f"  {k}: {v}" for k, v in hh.get("anomaly_counts_7d", {}).items()]
    L += ["", "FEHLENDE SENSOREN"] + [f"  {k}: {v}" for k, v in hh["sensor_availability"].items() if v != "ok"]
    return "\n".join(L)


def daily_html(svc, cmp_: dict, hh: dict) -> str:
    root = svc.root
    cr = crashes(root)
    an = anomalies(root, 24)
    e = html.escape
    rows = "".join(f"<tr><td>{e(c.get('time_local') or '')}</td><td>{e(', '.join(c.get('types', [])))}</td><td>{e(c.get('game') or '-')}</td>"
                   f"<td>{e(str(c.get('top_hypothesis')))}</td><td>{e(c.get('crash_id'))}</td></tr>" for c in cr[:50])
    arows = "".join(f"<tr><td>{e(local_str(parse_iso(a['time_utc'])))}</td><td>{e(a['severity'])}</td><td>{e(a['category'])}</td>"
                    f"<td>{e(a['component'])}</td><td>{e(a['explanation'][:240])}</td></tr>" for a in reversed(an[-200:]))
    stats = "".join(f"<tr><td>{e(k)}</td><td>{v.get('min')}</td><td>{v.get('avg')}</td><td>{v.get('max')}</td></tr>"
                    for k, v in hh.get("last_24h", {}).items() if isinstance(v, dict) and "max" in v)
    pats = "".join(f"<li>{e(p)}</li>" for p in cmp_.get("patterns", []))
    miss = "".join(f"<li><b>{e(k)}</b>: {e(v)}</li>" for k, v in hh["sensor_availability"].items() if v != "ok")
    return f"""<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>CrashWatch Tagesbericht</title>
<style>body{{font:14px system-ui,Segoe UI,sans-serif;margin:24px;color:#1b1f24;background:#f6f7f9}}h1{{font-size:22px}}h2{{font-size:17px;margin-top:28px}}
table{{border-collapse:collapse;width:100%;background:#fff}}td,th{{border:1px solid #dde1e6;padding:4px 8px;text-align:left;vertical-align:top}}
th{{background:#eef1f4}}.m{{color:#5b6570}}</style></head><body>
<h1>CrashWatch Tagesbericht</h1><p class="m">Erstellt {e(local_str(utcnow()))} lokal. Werte der letzten 24 h.</p>
<h2>Abstuerze ({len(cr)})</h2><table><tr><th>Zeit</th><th>Typ</th><th>Spiel</th><th>Wahrscheinlichste Erklaerung</th><th>Ordner</th></tr>{rows}</table>
<h2>Muster</h2><ul>{pats}</ul>
<h2>Messwerte 24 h</h2><table><tr><th>Wert</th><th>min</th><th>Mittel</th><th>max</th></tr>{stats}</table>
<h2>Auffaelligkeiten 24 h ({len(an)})</h2><table><tr><th>Zeit</th><th>Schwere</th><th>Kategorie</th><th>Komponente</th><th>Erklaerung</th></tr>{arows}</table>
<h2>Nicht verfuegbare Sensoren</h2><ul>{miss}</ul></body></html>"""


def write_reports(svc) -> dict:
    root = svc.root
    cmp_ = analysis.compare(root)
    atomic_write_json(os.path.join(root, "reports", "crash_comparison.json"), cmp_)
    hh = hardware_health(svc)
    atomic_write_json(os.path.join(root, "reports", "hardware_health.json"), hh)
    with open(os.path.join(root, "reports", "diagnostic_summary.txt"), "w", encoding="utf-8") as f:
        f.write(summary_text(svc, cmp_, hh))
    with open(os.path.join(root, "reports", "daily_report.html"), "w", encoding="utf-8") as f:
        f.write(daily_html(svc, cmp_, hh))
    return {"comparison": cmp_, "health": hh}
