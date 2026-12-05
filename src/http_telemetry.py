"""
Real-Time HTTP Request Telemetry Monitor for NetGuard AI.
Provides Npcap-free live traffic anomaly detection inside the FastAPI server
(works locally, in Docker, and on cloud PaaS hosts like Render / HF Spaces).
"""

from __future__ import annotations

from collections import defaultdict, deque
import os
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Tuple
import numpy as np

from live_monitor import CICIDS_78_FEATURE_NAMES, live_monitor
from realtime_detector import realtime_detector


# Dashboard polling / diagnostic endpoints excluded from burst detection
EXEMPT_PATHS = {
    "/health",
    "/api/status",
    "/docs",
    "/redoc",
    "/openapi.json",
    "/favicon.ico",
    "/detection/latest",
    "/detection/stats",
    "/detection/http-telemetry/status",
    "/monitor/status",
    "/monitor/interfaces",
    "/monitor/flows/recent",
    "/ips/status",
    "/ips/allowlist",
    "/ips/audit",
    "/threat-map/telemetry",
    "/detection/threat-map/state",
}

SUSPICIOUS_PATH_TOKENS = (
    "/.env",
    "/wp-admin",
    "/wp-login",
    "/phpmyadmin",
    "/etc/passwd",
    "../",
    "<script",
    "union select",
    "/xmlrpc.php",
    "/actuator",
)


class LiveHTTPTelemetryMonitor:
    """
    Tracks per-IP sliding-window HTTP request telemetry at the FastAPI edge,
    builds a 78-feature CICIDS flow vector, and feeds RealTimeDetector.
    """

    def __init__(self, window_sec: float = 5.0, burst_threshold: int = 8, cooldown_sec: float = 2.0):
        self.enabled: bool = os.getenv("NETGUARD_HTTP_TELEMETRY", "true").strip().lower() in ("1", "true", "yes", "on")
        self.window_sec = window_sec
        self.burst_threshold = burst_threshold
        self.cooldown_sec = cooldown_sec

        self._lock = threading.Lock()
        # ip -> deque of (timestamp, req_bytes, resp_bytes, status_code, path)
        self._windows: Dict[str, Deque[Tuple[float, int, int, int, str]]] = defaultdict(deque)
        self._last_eval_ts: Dict[str, float] = {}
        self._total_requests_observed = 0
        self._total_flows_emitted = 0

    def set_enabled(self, enabled: bool) -> Dict[str, Any]:
        with self._lock:
            self.enabled = bool(enabled)
        return self.get_status()

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "enabled": self.enabled,
                "window_sec": self.window_sec,
                "burst_threshold": self.burst_threshold,
                "tracked_clients": len(self._windows),
                "total_requests_observed": self._total_requests_observed,
                "total_flows_emitted": self._total_flows_emitted,
            }

    @staticmethod
    def _is_suspicious_path(path: str) -> bool:
        low = (path or "").lower()
        return any(tok in low for tok in SUSPICIOUS_PATH_TOKENS)

    def observe_request(
        self,
        client_ip: str,
        path: str,
        dst_port: int = 8000,
        req_bytes: int = 256,
        resp_bytes: int = 512,
        status_code: int = 200,
    ) -> Optional[Dict[str, Any]]:
        """Records an HTTP request and evaluates a flow when a burst or suspicious probe occurs."""
        if not self.enabled or not client_ip:
            return None
        if path in EXEMPT_PATHS:
            return None

        now = time.time()
        suspicious = self._is_suspicious_path(path) or status_code in (401, 403, 404)
        batch_snapshot: Optional[List[Tuple[float, int, int, int, str]]] = None

        with self._lock:
            self._total_requests_observed += 1
            win = self._windows[client_ip]
            win.append((now, max(64, req_bytes), max(64, resp_bytes), int(status_code), path))
            while win and (now - win[0][0]) > self.window_sec:
                win.popleft()

            last_eval = self._last_eval_ts.get(client_ip, 0.0)
            should_eval = (len(win) >= self.burst_threshold or (suspicious and len(win) >= 3)) and ((now - last_eval) >= self.cooldown_sec)
            if should_eval:
                self._last_eval_ts[client_ip] = now
                self._total_flows_emitted += 1
                batch_snapshot = list(win)

        if not batch_snapshot:
            return None

        flow_dict = self._build_78_feature_flow(client_ip=client_ip, dst_port=dst_port, records=batch_snapshot)
        live_monitor.record_external_flow(flow_dict)
        return realtime_detector.evaluate_flow(flow_dict, source="http_telemetry")

    def _build_78_feature_flow(
        self,
        client_ip: str,
        dst_port: int,
        records: List[Tuple[float, int, int, int, str]],
    ) -> Dict[str, Any]:
        times = [r[0] for r in records]
        fwd_lens = [float(r[1]) for r in records]
        bwd_lens = [float(r[2]) for r in records]
        all_lens = fwd_lens + bwd_lens

        dur_sec = max(1e-3, max(times) - min(times))
        dur_us = max(1.0, dur_sec * 1e6)
        n_fwd = len(fwd_lens)
        n_bwd = len(bwd_lens)
        total_bytes = sum(all_lens)

        iats = [(t2 - t1) * 1e6 for t1, t2 in zip(times[:-1], times[1:])] if len(times) > 1 else [dur_us]
        iat_mean = float(np.mean(iats))
        iat_std = float(np.std(iats)) if len(iats) > 1 else 0.0
        iat_max = float(max(iats))
        iat_min = float(min(iats))

        features: Dict[str, float] = {name: 0.0 for name in CICIDS_78_FEATURE_NAMES}
        features.update({
            "Destination Port": float(dst_port),
            "Flow Duration": float(dur_us),
            "Total Fwd Packets": float(n_fwd),
            "Total Backward Packets": float(n_bwd),
            "Total Length of Fwd Packets": float(sum(fwd_lens)),
            "Total Length of Bwd Packets": float(sum(bwd_lens)),
            "Fwd Packet Length Max": float(max(fwd_lens)),
            "Fwd Packet Length Min": float(min(fwd_lens)),
            "Fwd Packet Length Mean": float(np.mean(fwd_lens)),
            "Fwd Packet Length Std": float(np.std(fwd_lens)),
            "Bwd Packet Length Max": float(max(bwd_lens)),
            "Bwd Packet Length Min": float(min(bwd_lens)),
            "Bwd Packet Length Mean": float(np.mean(bwd_lens)),
            "Bwd Packet Length Std": float(np.std(bwd_lens)),
            "Flow Bytes/s": float(total_bytes / dur_sec),
            "Flow Packets/s": float((n_fwd + n_bwd) / dur_sec),
            "Flow IAT Mean": iat_mean,
            "Flow IAT Std": iat_std,
            "Flow IAT Max": iat_max,
            "Flow IAT Min": iat_min,
            "Fwd IAT Total": float(sum(iats)),
            "Fwd IAT Mean": iat_mean,
            "Fwd IAT Std": iat_std,
            "Fwd IAT Max": iat_max,
            "Fwd IAT Min": iat_min,
            "Bwd IAT Total": float(sum(iats)),
            "Bwd IAT Mean": iat_mean,
            "Bwd IAT Std": iat_std,
            "Bwd IAT Max": iat_max,
            "Bwd IAT Min": iat_min,
            "Fwd Header Length": float(n_fwd * 32),
            "Bwd Header Length": float(n_bwd * 32),
            "Fwd Packets/s": float(n_fwd / dur_sec),
            "Bwd Packets/s": float(n_bwd / dur_sec),
            "Min Packet Length": float(min(all_lens)),
            "Max Packet Length": float(max(all_lens)),
            "Packet Length Mean": float(np.mean(all_lens)),
            "Packet Length Std": float(np.std(all_lens)),
            "Packet Length Variance": float(np.var(all_lens)),
            "SYN Flag Count": float(n_fwd),
            "ACK Flag Count": float(n_bwd),
            "PSH Flag Count": float(n_fwd),
            "Down/Up Ratio": float(n_bwd / max(1, n_fwd)),
            "Average Packet Size": float(np.mean(all_lens)),
            "Avg Fwd Segment Size": float(np.mean(fwd_lens)),
            "Avg Bwd Segment Size": float(np.mean(bwd_lens)),
            "Fwd Header Length.1": float(n_fwd * 32),
            "Subflow Fwd Packets": float(n_fwd),
            "Subflow Fwd Bytes": float(sum(fwd_lens)),
            "Subflow Bwd Packets": float(n_bwd),
            "Subflow Bwd Bytes": float(sum(bwd_lens)),
            "Init_Win_bytes_forward": 64240.0,
            "Init_Win_bytes_backward": 65535.0,
            "act_data_pkt_fwd": float(n_fwd),
            "min_seg_size_forward": 32.0,
            "Active Mean": float(dur_us),
            "Active Max": float(dur_us),
            "Active Min": float(dur_us),
        })

        return {
            "source_ip": client_ip,
            "destination_ip": "127.0.0.1",
            "source_port": 0,
            "destination_port": int(dst_port),
            "protocol": "TCP",
            "start_time": min(times),
            "end_time": max(times),
            "packets": n_fwd + n_bwd,
            "features": features,
        }


http_telemetry_monitor = LiveHTTPTelemetryMonitor()
