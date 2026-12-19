from __future__ import annotations

import copy
import json
import os

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_PATH = os.path.join(PROJECT_DIR, "config.json")

DEFAULTS: dict = {
    "data_dir": os.path.join(PROJECT_DIR, "diagnostics"),
    "sample_interval_s": 2.0,
    "fast_interval_s": 1.0,
    "ring_minutes": 15,
    "pre_crash_minutes": 10,
    "post_crash_minutes": 5,
    "process_interval_s": 10,
    "event_poll_s": 3,
    "storage_health_interval_min": 15,
    "inventory_interval_h": 24,
    "retention_days_metrics": 14,
    "fsync_every_sample": True,
    "dashboard_port": 8765,
    "use_librehardwaremonitor": True,
    "lhm_dll": os.path.join(PROJECT_DIR, "lib", "lhm", "LibreHardwareMonitorLib.dll"),
    "tray": True,
    "games": [
        {"name": "The Division 2", "exe": ["TheDivision2.exe", "TheDivision2_vulkan.exe", "TheDivision2_dx11.exe"]},
        {"name": "The Division", "exe": ["TheDivision.exe"]},
        {"name": "The Division Resurgence", "exe": ["TheDivisionResurgence.exe"]},
    ],
    "auto_game_detect": {"enabled": True, "gpu_pct": 40, "vram_mb": 1500, "seconds": 60},
    "watched_processes": ["upc.exe", "UbisoftGameLauncher.exe", "UbisoftConnect.exe", "EasyAntiCheat_EOS.exe",
                          "EasyAntiCheat.exe", "BEService.exe", "steam.exe", "Discord.exe", "NVIDIA Overlay.exe",
                          "nvcontainer.exe", "lghub.exe", "lghub_agent.exe", "MSIAfterburner.exe", "RTSS.exe"],
    "hang_seconds": 10,
    "thresholds": {
        "cpu_temp_c": 90,
        "gpu_temp_c": 83,
        "gpu_hotspot_c": 100,
        "vram_pct": 95,
        "ram_pct": 92,
        "commit_pct": 90,
        "disk_latency_ms": 500,
        "disk_temp_c": 70,
        "rail_tolerance_pct": 5,
        "gpu_load_drop_pct": 60,
        "clock_drop_pct": 40,
        "power_spike_w": 120,
        "dpc_pct": 5,
    },
    "known_history": {
        "replaced": ["Mainboard", "Festplatten/SSDs", "Grafikkarte"],
        "symptom": "Wiederkehrende Abstuerze, besonders beim Spielen von Tom Clancy's The Division (2).",
        "notes": "",
    },
    "export": {
        "anonymize": True,
        "metrics_hours": 24,
        "downsample_s": 10,
        "events_days": 30,
        "include_minidumps": True,
        "max_minidump_mb": 20,
    },
}


def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load() -> dict:
    cfg = copy.deepcopy(DEFAULTS)
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, encoding="utf-8") as f:
                cfg = _merge(cfg, json.load(f))
        except Exception as e:
            cfg["_config_error"] = str(e)
    cfg["ring_minutes"] = max(int(cfg["ring_minutes"]), int(cfg["pre_crash_minutes"]) + 1)
    return cfg


def write_default_if_missing() -> None:
    if os.path.exists(CONFIG_PATH):
        return
    user = {
        "sample_interval_s": DEFAULTS["sample_interval_s"],
        "pre_crash_minutes": DEFAULTS["pre_crash_minutes"],
        "post_crash_minutes": DEFAULTS["post_crash_minutes"],
        "retention_days_metrics": DEFAULTS["retention_days_metrics"],
        "use_librehardwaremonitor": True,
        "thresholds": DEFAULTS["thresholds"],
        "known_history": DEFAULTS["known_history"],
    }
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(user, f, indent=2, ensure_ascii=False)
