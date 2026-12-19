import datetime as dt
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crashwatch import analysis, config, events, export, store
from crashwatch.util import iso, parse_iso, utcnow
from crashwatch.winapi import evt, nvml, pdh, proc


def tmpcfg():
    d = tempfile.mkdtemp(prefix="cwtest_")
    cfg = config.load()
    cfg["data_dir"] = d
    cfg["post_crash_minutes"] = 0.05
    return cfg


class TestUtil(unittest.TestCase):
    def test_parse_iso_7_digits(self):
        t = parse_iso("2026-12-15T11:31:10.9892541Z")
        self.assertEqual(t.tzinfo, dt.timezone.utc)
        self.assertEqual(t.microsecond, 989254)

    def test_systemtime_6008(self):
        b = "EA070C0004001100150004002B00E700EA070C0004001100140004002B00E700600900003C000000"
        t = analysis._systemtime_utc(b)
        self.assertEqual((t.year, t.month, t.day, t.hour, t.minute, t.second), (2026, 12, 17, 20, 4, 43))


class TestClassify(unittest.TestCase):
    def ev(self, provider, eid, level=2, **data):
        return {"provider": provider, "event_id": eid, "level_num": level, "data": data, "channel": "System"}

    def test_signals(self):
        self.assertEqual(events.classify(self.ev("Microsoft-Windows-Kernel-Power", 41, 1))[1], "kernel_power_41")
        self.assertEqual(events.classify(self.ev("Display", 4101, 3))[1], "gpu_tdr")
        self.assertEqual(events.classify(self.ev("nvlddmkm", 153, 2))[1], "gpu_driver_error")
        self.assertEqual(events.classify(self.ev("Microsoft-Windows-WHEA-Logger", 18, 2))[1], "whea_fatal")
        self.assertEqual(events.classify(self.ev("Microsoft-Windows-WHEA-Logger", 19, 3))[1], "whea_corrected")
        self.assertIsNone(events.classify(self.ev("Microsoft-Windows-Kernel-WHEA", 42, 4))[1], "info WHEA must not alarm")
        self.assertEqual(events.classify(self.ev("disk", 153, 3))[1], "storage_error")
        self.assertEqual(events.classify(self.ev("Application Error", 1000, 2))[1], "app_crash")
        wer = self.ev("Windows Error Reporting", 1001, 4, _values=["b", "5", "LiveKernelEvent", "", "", "141"])
        self.assertEqual(events.classify(wer)[1], "live_kernel_event")

    def test_app_error_fields(self):
        e = {"provider": "Application Error", "data": {"_values": ["TheDivision2.exe", "1.0", "x", "nvwgf2umx.dll", "32.0", "y", "c0000005", "0x1234"]}}
        i = events.app_error_info(e)
        self.assertEqual(i["ModuleName"], "nvwgf2umx.dll")
        self.assertEqual(i["ExceptionCode"], "c0000005")


class TestAnalysis(unittest.TestCase):
    def rows(self, n=60, **over):
        t0 = utcnow() - dt.timedelta(seconds=n)
        out = []
        for i in range(n):
            r = {"ts_utc": iso(t0 + dt.timedelta(seconds=i)), "gpu0_load_pct": "97", "gpu0_power_w": "160", "gpu0_power_limit_w": "165",
                 "gpu0_temp_c": "70", "cpu_load_pct": "45", "cpu_temp_c": "75", "commit_pct": "60"}
            r.update({k: str(v) for k, v in over.items()})
            out.append(r)
        return out

    def test_power_loss_under_load(self):
        s = {"crash_id": "x", "time_utc": iso(), "types": ["UNEXPECTED_RESTART"], "bugcheck": {"code": 0, "power_button_ts": False}}
        a = analysis.analyze(s, self.rows(), [], {}, {})
        self.assertIn("Netzteil", a["hypotheses"][0]["cause"])
        self.assertGreaterEqual(a["hypotheses"][0]["confidence"], 0.5)

    def test_tdr_and_driver_module(self):
        s = {"crash_id": "x", "time_utc": iso(), "types": ["GAME_CRASH"], "faulting_module": "nvwgf2umx.dll", "exception_code": "c0000005"}
        evs = [{"signal": "gpu_tdr", "time_utc": iso()}]
        a = analysis.analyze(s, self.rows(), evs, {}, {})
        self.assertIn("Grafiktreiber", a["hypotheses"][0]["cause"])

    def test_thermal(self):
        s = {"crash_id": "x", "time_utc": iso(), "types": ["GAME_CRASH"]}
        a = analysis.analyze(s, self.rows(gpu0_temp_c=89), [], {}, {})
        self.assertTrue(any("Ueberhitzung" == h["cause"] and h["confidence"] > 0.3 for h in a["hypotheses"]))

    def test_whea(self):
        s = {"crash_id": "x", "time_utc": iso(), "types": ["BSOD"], "bugcheck": {"code": 0x124}}
        evs = [{"signal": "whea_fatal", "message": "Ein schwerwiegender Hardwarefehler... Komponente: Prozessorkern. Fehlerquelle: Machine Check Exception. Cache Hierarchy Error"}]
        a = analysis.analyze(s, self.rows(), evs, {}, {})
        causes = [h["cause"] for h in a["hypotheses"]]
        self.assertTrue(any("WHEA" in c for c in causes))
        self.assertTrue(any("WHEA_UNCORRECTABLE" in c for c in causes))

    def test_no_data(self):
        a = analysis.analyze({"crash_id": "x", "time_utc": iso(), "types": ["TEST"]}, [], [], {}, {})
        self.assertTrue(a["hypotheses"])


class TestStore(unittest.TestCase):
    def test_hourly_csv_roundtrip_and_header_change(self):
        cfg = tmpcfg()
        try:
            w = store.HourlyCsv(cfg["data_dir"], "hardware_metrics", fsync=True)
            t = utcnow()
            w.write({"ts_utc": iso(t), "a": 1}, t)
            w.write({"ts_utc": iso(t + dt.timedelta(seconds=1)), "a": 2, "b": 3}, t + dt.timedelta(seconds=1))
            w.close()
            rows = store.read_window(cfg["data_dir"], "hardware_metrics", t - dt.timedelta(seconds=5), t + dt.timedelta(seconds=5))
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[1]["b"], "3")
            store.compress_old(os.path.join(cfg["data_dir"], "monitoring", "hardware_metrics"))
        finally:
            shutil.rmtree(cfg["data_dir"], ignore_errors=True)

    def test_ring(self):
        r = store.RingBuffer(1, 1.0)
        t = utcnow()
        for i in range(200):
            r.add({"_t": t + dt.timedelta(seconds=i), "ts_utc": "x"})
        self.assertLessEqual(len(r.all()), r.maxlen)


class TestAnonymizer(unittest.TestCase):
    def test_user_and_paths(self):
        cfg = tmpcfg()
        try:
            a = export.Anonymizer(cfg["data_dir"], True)
            import getpass
            home = os.path.expanduser("~")
            s = a.text(f"{home}\\Documents\\x.log user {getpass.getuser()} mail a.b@example.com")
            self.assertNotIn(getpass.getuser(), s.replace("%USERPROFILE%", ""))
            self.assertIn("<EMAIL>", s)
        finally:
            shutil.rmtree(cfg["data_dir"], ignore_errors=True)


class TestLive(unittest.TestCase):

    def test_pdh_english_counters(self):
        q = pdh.PdhQuery()
        self.assertTrue(q.add("c", r"\Memory\Committed Bytes"))
        q.collect()
        time.sleep(0.2)
        q.collect()
        self.assertGreater(q.value("c"), 0)

    def test_eventlog_system(self):
        ev = evt.query("System", "*", reverse=True, max_events=3)
        self.assertEqual(len(ev), 3)
        self.assertIn("provider", ev[0])
        self.assertIn("xml", ev[0])

    def test_missing_channel(self):
        with self.assertRaises(evt.ChannelMissing):
            evt.query("Does-Not-Exist/Operational", "*", max_events=1)

    def test_nvml_optional(self):
        n = nvml.NVML()
        if n.ok:
            s = n.sample()[0]
            self.assertIn("temp_c", s)
        else:
            self.assertIsNotNone(n.error)

    def test_proc_helpers(self):
        h = proc.ProcessHandle(os.getpid())
        self.assertIsNone(h.exit_code())
        h.close()


class TestPipeline(unittest.TestCase):

    def test_end_to_end(self):
        from crashwatch.service import Service
        cfg = tmpcfg()
        cfg["inventory_interval_h"] = 999
        try:
            svc = Service(cfg)
            svc.start()
            time.sleep(8)
            cid = svc.crash.signal("TEST", utcnow(), {"note": "unit test"})
            time.sleep(5)
            svc.crash.tick()
            last = utcnow() - dt.timedelta(seconds=3)
            hb = {"last_utc": iso(last), "boot_utc": iso(svc.boot_t - dt.timedelta(hours=1)), "clean_exit": False,
                  "game_session": {"game": "The Division 2", "session_id": "t", "start_utc": iso(last - dt.timedelta(minutes=30))}}
            fake = {"time_utc": iso(utcnow()), "provider": "Microsoft-Windows-Kernel-Power", "event_id": 41, "level_num": 1,
                    "signal": "kernel_power_41", "category": "power", "channel": "System", "record_id": 1,
                    "data": {"BugcheckCode": "0", "PowerButtonTimestamp": "0"}}
            with open(os.path.join(cfg["data_dir"], "events", "windows_system.jsonl"), "a", encoding="utf-8") as f:
                f.write(json.dumps(fake) + "\n")
            svc.crash.open = None
            svc.crash.recover_after_boot(hb, svc.boot_t)
            rid = svc.crash.open["crash_id"]
            self.assertIn("UNEXPECTED_RESTART", rid)
            svc.crash.finalize(svc.crash.open)
            p = export.build_bundle(svc)
            svc.stop()
            with zipfile.ZipFile(p) as z:
                names = z.namelist()
                readme = z.read("AI_ANALYSIS_README.txt").decode("utf-8")
            self.assertIn("AI_ANALYSIS_README.txt", names)
            self.assertTrue(any(n.endswith("pre_crash_metrics.csv") and cid in n for n in names))
            self.assertIn("Netzteil", readme)
            with open(os.path.join(cfg["data_dir"], "crashes", rid, "crash_summary.json"), encoding="utf-8") as f:
                s = json.load(f)
            self.assertEqual(s["status"], "complete")
            self.assertEqual(s["game"], "The Division 2")
            with open(os.path.join(cfg["data_dir"], "state", "heartbeat.json"), encoding="utf-8") as f:
                hb2 = json.load(f)
            self.assertTrue(hb2["clean_exit"])
        finally:
            shutil.rmtree(cfg["data_dir"], ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
