import json
import os
import tempfile
import unittest
from pathlib import Path

import engine.alerts as alerts_mod
import engine.common as common_mod
from engine.alerts import evaluate
from engine.common import redact
from engine.reporter import render_infra_report, render_incidents_report


def base_config():
    return {
        "project_name": "VPS Guardian",
        "hostname": "test",
        "timezone": "UTC",
        "project_path": "/tmp",
        "domain": "example.com",
        "domain_url": "https://example.com",
        "opencode": {"enabled": False},
        "services": {
            "apache2": {"type": "systemd", "required": True},
            "postgresql": {"type": "systemd", "required": False},
        },
        "paths": {
            "data_dir": "data",
            "state_file": "data/state/latest.json",
            "incidents_file": "data/state/incidents.json",
            "analysis_state_file": "data/state/analysis_state.json",
            "history_dir": "data/history",
            "reports_dir": "reports",
            "logs_dir": "logs",
            "log_file": "logs/guardian.log",
        },
        "backups": {"search_paths": ["/tmp/backups"], "max_age_hours": 48, "min_size_bytes": 1},
    }


def base_thresholds():
    return json.loads((Path(__file__).resolve().parents[1] / "config/thresholds.json").read_text())


def healthy_snapshot():
    return {
        "generated_at": "2026-01-01T00:00:00+00:00",
        "generated_at_local": "2026-01-01T00:00:00+00:00",
        "host": {"hostname": "test"},
        "load": {"load1": 0.1, "load5": 0.1, "load15": 0.1, "cpu_count": 2},
        "memory": {"ram": {"total_bytes": 4*1024**3, "used_bytes": 1*1024**3, "available_bytes": 3*1024**3, "percent": 25.0},
                   "swap": {"total_bytes": 1*1024**3, "used_bytes": 0, "free_bytes": 1*1024**3, "percent": 0.0}},
        "disk": {"disks": [{"mount": "/", "device": "/dev/sda1", "percent": 40.0, "free_bytes": 10*1024**3, "inodes_percent": 10.0}]},
        "services": {"services": [
            {"name": "apache2", "type": "systemd", "required": True, "ok": True, "status": "active"},
            {"name": "postgresql", "type": "systemd", "required": False, "ok": True, "status": "optional_inactive"},
        ]},
        "network": {"ok": True, "checks": [], "ports": []},
        "laravel": {"project_path": "/tmp/x", "exists": True, "ok": True, "checks": {
            "files": {}, "env": {"exists": True}, "logs": {"exists": True, "error_count": 0, "exception_marker_count": 0, "files": []},
            "failed_jobs": {"ok": True, "count": 0}, "horizon": {"ok": True, "status": "running", "detail": "running"},
            "http": {"ok": True, "status_code": 200, "url": "https://example.com"}
        }},
        "redis": {"ok": True, "used_memory_bytes": 10*1024**2, "used_memory_human": "10M", "connected_clients": 5, "queues": {}},
        "backups": {"ok": True, "latest": {"path": "/tmp/b.sql.gz", "size_bytes": 1234, "age_hours": 1.0}},
        "summary": {"services_down": [], "ram_percent": 25.0, "swap_percent": 0.0, "worst_disk_percent": 40.0,
                    "horizon_ok": True, "http_ok": True, "redis_ok": True, "backup_found": True},
    }


class TempBaseDir:
    def __enter__(self):
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)
        (self.tmp / "data/state").mkdir(parents=True)
        self._old_alerts = alerts_mod.BASE_DIR
        self._old_common = common_mod.BASE_DIR
        alerts_mod.BASE_DIR = self.tmp
        common_mod.BASE_DIR = self.tmp
        return self.tmp

    def __exit__(self, exc_type, exc, tb):
        alerts_mod.BASE_DIR = self._old_alerts
        common_mod.BASE_DIR = self._old_common
        self.td.cleanup()


class TestRedact(unittest.TestCase):
    def test_redacts_secrets(self):
        s = "DB_PASSWORD=supersecret APP_KEY=base64:abc TOKEN=xyz OPENCODE_SERVER_PASSWORD=Mostard00[][]"
        out = redact(s)
        self.assertNotIn("supersecret", out)
        self.assertNotIn("base64:abc", out)
        self.assertNotIn("Mostard00", out)
        self.assertIn("[REDACTED]", out)


class TestAlerts(unittest.TestCase):
    def test_healthy_has_no_incidents(self):
        with TempBaseDir():
            res = evaluate(healthy_snapshot(), base_thresholds(), base_config())
            self.assertEqual(res["counts"]["open"], 0)

    def test_detects_disk_critical(self):
        with TempBaseDir():
            snap = healthy_snapshot()
            snap["disk"]["disks"][0]["percent"] = 95.0
            snap["disk"]["disks"][0]["free_bytes"] = 1
            res = evaluate(snap, base_thresholds(), base_config())
            self.assertTrue(any("Disco" in i["title"] for i in res["open_incidents"]))
            self.assertEqual(res["open_incidents"][0]["severity"] in ("CRITICAL", "WARNING"), True)

    def test_optional_service_absent_not_incident(self):
        with TempBaseDir():
            res = evaluate(healthy_snapshot(), base_thresholds(), base_config())
            self.assertFalse(any("postgresql" in i["title"].lower() for i in res["open_incidents"]))

    def test_new_incident_then_resolved(self):
        with TempBaseDir():
            cfg = base_config()
            thr = base_thresholds()
            snap = healthy_snapshot()
            snap["redis"]["ok"] = False
            snap["redis"]["ping"] = "Connection refused"
            res1 = evaluate(snap, thr, cfg)
            self.assertEqual(res1["counts"]["new"], 1)
            snap2 = healthy_snapshot()
            res2 = evaluate(snap2, thr, cfg)
            self.assertEqual(res2["counts"]["resolved"], 1)


class TestReporter(unittest.TestCase):
    def test_render_reports(self):
        cfg = base_config()
        snap = healthy_snapshot()
        alert_result = {"open_incidents": [], "new_incident_ids": [], "resolved_ids": [], "counts": {"open":0,"new":0,"resolved":0,"critical":0,"warning":0}}
        infra = render_infra_report(snap, alert_result, cfg)
        inc = render_incidents_report(alert_result, cfg)
        self.assertIn("VPS Guardian", infra)
        self.assertIn("Nenhum incidente aberto", inc)


if __name__ == "__main__":
    unittest.main()
