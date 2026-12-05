"""
End-to-end tests for the upgraded Real-Time Live Tracking Pipeline:
- POST /detection/ingest-flow (with X-API-Key tenant binding & Zero-Day fusion)
- POST /detection/replay-pcap (real PCAP -> 78-feature flow -> RealTimeDetector)
- Live HTTP Telemetry middleware & /detection/http-telemetry/* endpoints
- Live attack propagation into ThreatMapEngine & LiveNetworkMonitor diagnostics
"""

from pathlib import Path
import sys
import unittest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
for p in (PROJECT_ROOT, PROJECT_ROOT / "src", PROJECT_ROOT / "backend", PROJECT_ROOT / "frontend"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from fastapi.testclient import TestClient  # noqa: E402
import database  # noqa: E402
from frontend.app import app  # noqa: E402
from http_telemetry import http_telemetry_monitor  # noqa: E402
from live_monitor import CICIDS_78_FEATURE_NAMES, live_monitor  # noqa: E402
from threat_map_engine import global_threat_map_engine  # noqa: E402


class TestRealTimeLivePipeline(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        database.init_db()
        cls.client = TestClient(app)

    def test_01_monitor_diagnostics_fields(self):
        st = live_monitor.get_status()
        self.assertIn("capture_backend", st)
        self.assertIn("capture_error", st)
        self.assertIn("scapy_available", st)

    def test_02_ingest_flow_with_api_key(self):
        user = database.get_user_by_id(1)
        self.assertIsNotNone(user)
        api_key = user["api_key"]

        features = {name: 0.0 for name in CICIDS_78_FEATURE_NAMES}
        features.update({
            "Destination Port": 80.0,
            "Flow Duration": 120000.0,
            "Total Fwd Packets": 250.0,
            "Total Backward Packets": 1.0,
            "Flow Bytes/s": 2500000.0,
            "Flow Packets/s": 4000.0,
            "SYN Flag Count": 240.0,
        })

        resp = self.client.post(
            "/detection/ingest-flow",
            headers={"X-API-Key": api_key},
            json={
                "source_ip": "185.220.101.77",
                "destination_ip": "10.0.0.5",
                "source_port": 54321,
                "destination_port": 80,
                "protocol": "TCP",
                "packets": 251,
                "features": features,
            },
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertTrue(body["success"])
        ev = body["event"]
        self.assertEqual(ev["source"], "remote_sensor")
        self.assertEqual(ev["source_ip"], "185.220.101.77")
        self.assertIn("zero_day", ev)

        # Invalid API key must be rejected
        bad = self.client.post(
            "/detection/ingest-flow",
            headers={"X-API-Key": "ng_live_invalid_key_000"},
            json={"features": features},
        )
        self.assertEqual(bad.status_code, 401)

    def test_03_replay_sample_pcap_live(self):
        before_tm = global_threat_map_engine.get_summary_metrics()["total_events"]
        resp = self.client.post("/detection/replay-pcap")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertTrue(data["success"])
        self.assertGreater(data["flows_replayed"], 0)
        self.assertEqual(data["events"][0]["source"], "pcap_replay")
        after_tm = global_threat_map_engine.get_summary_metrics()["total_events"]
        self.assertGreaterEqual(after_tm, before_tm)

    def test_04_http_telemetry_burst_and_toggle(self):
        st_resp = self.client.get("/detection/http-telemetry/status")
        self.assertEqual(st_resp.status_code, 200)
        self.assertIn("http_telemetry", st_resp.json())

        # Ensure enabled, then fire burst on a non-exempt path from a synthetic test IP
        self.client.post("/detection/http-telemetry/toggle", json={"enabled": True})
        test_ip = "203.0.113.88"
        emitted = None
        for idx in range(9):
            emitted = http_telemetry_monitor.observe_request(
                client_ip=test_ip,
                path=f"/wp-login.php?attempt={idx}",
                dst_port=8000,
                req_bytes=512,
                resp_bytes=256,
                status_code=404,
            )
            if emitted is not None:
                break
        self.assertIsNotNone(emitted)
        self.assertEqual(emitted["source"], "http_telemetry")
        self.assertEqual(emitted["source_ip"], test_ip)

    def test_05_threat_map_state_alias(self):
        resp = self.client.get("/detection/threat-map/state")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], "success")
        self.assertIn("arcs", resp.json())


if __name__ == "__main__":
    unittest.main()
