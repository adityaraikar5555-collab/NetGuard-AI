"""
Real-Time Intrusion Detection Engine for NetGuard AI.
Part of Phase 3: Real-Time Detection, Risk Scoring & WebSocket Streaming.

Responsibilities:
1. Feeds live 78-feature flows from LiveNetworkMonitor into NetworkPredictionEngine.
2. Calculates calibrated risk score (0-100) and severity ratings (CRITICAL, HIGH, MEDIUM, LOW, SAFE).
3. Classifies specific attack vectors (DDoS, PortScan, Brute Force, Botnet, Web Attack, Infiltration)
   using MultiClassClassifier and links to MITRE ATT&CK techniques.
4. Maintains an active event ring-buffer and notifies registered WebSocket subscribers.
"""

from collections import deque
from datetime import datetime, timezone
import json
import threading
import time
from typing import Any, Callable, Deque, Dict, List, Optional
import numpy as np
import pandas as pd

from live_monitor import live_monitor
from multiclass_engine import multiclass_classifier
from prediction_engine import NetworkPredictionEngine

try:
    from src.firewall_enforcer import active_ips
except Exception:
    try:
        from firewall_enforcer import active_ips
    except Exception:
        active_ips = None

try:
    from zero_day_engine import zero_day_engine
except Exception:
    try:
        from src.zero_day_engine import zero_day_engine
    except Exception:
        zero_day_engine = None

try:
    from threat_map_engine import global_threat_map_engine
except Exception:
    try:
        from src.threat_map_engine import global_threat_map_engine
    except Exception:
        global_threat_map_engine = None

try:
    from notification_engine import notification_engine
except Exception:
    try:
        from src.notification_engine import notification_engine
    except Exception:
        notification_engine = None

try:
    import database
except Exception:
    try:
        from src import database
    except Exception:
        database = None


# Mapping attack families to MITRE ATT&CK Matrix techniques
MITRE_ATTACK_MAPPING = {
    "DOS": {"technique_id": "T1498", "name": "Network Denial of Service", "tactic": "Impact"},
    "PORTSCAN": {"technique_id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"},
    "BRUTE_FORCE": {"technique_id": "T1110", "name": "Brute Force", "tactic": "Credential Access"},
    "BOTNET": {"technique_id": "T1071", "name": "Application Layer Protocol (C2)", "tactic": "Command and Control"},
    "WEB_ATTACK": {"technique_id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    "INFILTRATION": {"technique_id": "T1059", "name": "Command and Scripting Interpreter", "tactic": "Execution"},
    "ANOMALY": {"technique_id": "T1205", "name": "Traffic Signaling / Anomaly", "tactic": "Defense Evasion"},
}


class RealTimeDetector:
    """
    Sub-second real-time detection pipeline consuming live network flows,
    running ML inference, computing risk/severity, and broadcasting alerts.
    """

    def __init__(self):
        self.engine = NetworkPredictionEngine()
        self.classifier = multiclass_classifier

        self._lock = threading.Lock()
        self._history: Deque[Dict[str, Any]] = deque(maxlen=1000)
        self._listeners: List[Callable[[Dict[str, Any]], None]] = []

        self._total_evaluated = 0
        self._total_attacks = 0
        self._is_active = False

        # Rolling MSE baseline for adaptive zero-day gating. Live-reconstructed
        # flows have a systematic reconstruction offset versus CICIDS training
        # CSVs, so the static 95th-percentile threshold cannot be applied
        # directly on the live path. We flag only flows that are extreme
        # outliers relative to the recent live-traffic manifold.
        self._ae_mse_baseline: Deque[float] = deque(maxlen=64)
        self._ae_baseline_min_samples = 8
        self._ae_baseline_multiplier = 4.0

    # --------------------------------------------------------------------------
    # SUBSCRIBER MANAGEMENT (FOR WEBSOCKETS)
    # --------------------------------------------------------------------------

    def register_listener(self, callback: Callable[[Dict[str, Any]], None]):
        """Registers a listener callback (e.g. WebSocket broadcaster)."""
        with self._lock:
            if callback not in self._listeners:
                self._listeners.append(callback)

    def unregister_listener(self, callback: Callable[[Dict[str, Any]], None]):
        """Removes a listener callback."""
        with self._lock:
            if callback in self._listeners:
                self._listeners.remove(callback)

    def _broadcast(self, detection_event: Dict[str, Any]):
        """Dispatches detection event to all active WebSocket listeners."""
        with self._lock:
            listeners_snapshot = list(self._listeners)

        for callback in listeners_snapshot:
            try:
                callback(detection_event)
            except Exception:
                pass

    # --------------------------------------------------------------------------
    # DETECTION & RISK SCORING PIPELINE
    # --------------------------------------------------------------------------

    def evaluate_flow(
        self,
        flow_dict: Dict[str, Any],
        user_id: Optional[int] = None,
        source: str = "live_capture",
    ) -> Dict[str, Any]:
        """
        Runs ML inference + Zero-Day Autoencoder fusion on a reconstructed 5-tuple flow,
        calculates risk and severity, assigns MITRE techniques, updates 3D Threat Map,
        persists/deduplicates alerts, evaluates Active IPS auto-blocking, and broadcasts via WebSocket.
        """
        features_dict = flow_dict.get("features", {})
        if not features_dict:
            features_dict = {k: v for k, v in flow_dict.items() if isinstance(v, (int, float))}

        # Skip loopback traffic — 127.x.x.x flows are internal API/Streamlit
        # polling and will always produce false positives from the autoencoder.
        src_ip = flow_dict.get("source_ip") or flow_dict.get("src_ip") or ""
        dst_ip = flow_dict.get("destination_ip") or flow_dict.get("dst_ip") or ""
        if str(src_ip).startswith("127.") and str(dst_ip).startswith("127."):
            return {
                "type": "flow_detection",
                "source": source,
                "event_id": f"skip_{int(time.time() * 1000)}",
                "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "source_port": int(flow_dict.get("source_port") or 0),
                "destination_port": int(flow_dict.get("destination_port") or 0),
                "protocol": flow_dict.get("protocol", "TCP"),
                "prediction": "BENIGN",
                "attack_family": "LOOPBACK",
                "is_attack": False,
                "confidence": 1.0,
                "attack_probability": 0.0,
                "risk_score": 0,
                "severity": "SAFE",
                "skipped": True,
                "skip_reason": "loopback_traffic",
            }

        # Construct single-row DataFrame for NetworkPredictionEngine
        df = pd.DataFrame([features_dict])

        # Execute actual trained Random Forest model
        t0 = time.perf_counter()
        pred_res = self.engine.predict_cicids(df)
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)

        pred_label = str(pred_res.get("prediction", "BENIGN")).upper()
        confidence = float(pred_res.get("confidence", 0.95))
        attack_prob = float(pred_res.get("attack_probability", 0.0))
        is_attack = bool(pred_res.get("is_attack", False) or pred_label == "ATTACK" or attack_prob >= 0.50)

        # Unsupervised Autoencoder Zero-Day Dual-Engine Fusion
        # The autoencoder is only allowed to escalate a BENIGN supervised
        # verdict to ZERO_DAY when (a) the flow is a complete bidirectional
        # session (one-packet/one-direction capture fragments are unreliable),
        # and (b) its reconstruction error is an extreme outlier versus the
        # rolling live-traffic baseline. This keeps benign live traffic BENIGN
        # while preserving relative novelty detection.
        zero_day_info: Optional[Dict[str, Any]] = None
        if zero_day_engine is not None and getattr(zero_day_engine, "is_loaded", False):
            try:
                fusion = zero_day_engine.dual_engine_fusion(
                    rf_prediction=pred_label,
                    rf_attack_probability=attack_prob,
                    flow_features=features_dict,
                )
                ae_res = fusion.get("autoencoder", {})
                ae_mse = float(ae_res.get("reconstruction_error", 0.0))
                ae_threshold = float(ae_res.get("threshold", 0.0))

                is_bidirectional = float(features_dict.get("Total Backward Packets", 0) or 0) >= 1

                # Adaptive threshold: static training threshold OR a multiple
                # of the live baseline median (whichever is higher).
                with self._lock:
                    baseline_snapshot = list(self._ae_mse_baseline)
                if baseline_snapshot:
                    baseline_median = float(np.median(baseline_snapshot))
                else:
                    baseline_median = 0.0
                adaptive_threshold = max(
                    ae_threshold,
                    self._ae_baseline_multiplier * baseline_median,
                )

                escalated = (
                    fusion.get("status") == "ZERO_DAY_ANOMALY"
                    and not is_attack
                    and is_bidirectional
                    and ae_mse > adaptive_threshold
                    and len(baseline_snapshot) >= self._ae_baseline_min_samples
                )

                zero_day_info = {
                    "status": "ZERO_DAY_ANOMALY" if escalated else fusion.get("status"),
                    "is_zero_day": bool(ae_res.get("is_zero_day", False)) and escalated,
                    "mse": ae_mse,
                    "threshold": ae_threshold,
                    "adaptive_threshold": round(adaptive_threshold, 4),
                    "baseline_median_mse": round(baseline_median, 4),
                    "baseline_samples": len(baseline_snapshot),
                    "gated_reason": (
                        None if escalated else (
                            "calibrating_baseline" if len(baseline_snapshot) < self._ae_baseline_min_samples
                            else "incomplete_unidirectional_flow" if not is_bidirectional
                            else "below_adaptive_threshold"
                        )
                    ),
                }

                # Feed the rolling baseline with benign flows only, so attack
                # reconstruction errors do not inflate the reference manifold.
                if not escalated and not is_attack:
                    with self._lock:
                        self._ae_mse_baseline.append(ae_mse)

                if escalated:
                    is_attack = True
                    mse_val = ae_mse
                    thr_val = max(1e-6, adaptive_threshold)
                    ratio = mse_val / thr_val
                    # Scale confidence/risk by how severely the flow violates the benign manifold
                    zd_conf = round(min(0.99, max(0.88, 0.85 + 0.05 * min(3.0, ratio))), 4)
                    attack_prob = max(attack_prob, zd_conf)
                    confidence = max(confidence, zd_conf)
            except Exception:
                pass

        # Dynamic Risk Scoring (0 to 100 scale)
        if is_attack:
            risk_score = min(100, max(50, round(attack_prob * 100)))
        else:
            risk_score = min(49, max(0, round(attack_prob * 100)))

        # Dynamic Severity Calibration
        if is_attack:
            if risk_score >= 85:
                severity = "CRITICAL"
            elif risk_score >= 70:
                severity = "HIGH"
            else:
                severity = "MEDIUM"
        else:
            severity = "LOW" if risk_score >= 20 else "SAFE"

        # Multi-class attack vector classification
        attack_family = "BENIGN"
        mitre_info = {}
        if is_attack:
            if zero_day_info and zero_day_info.get("status") == "ZERO_DAY_ANOMALY":
                attack_family = "ZERO_DAY"
                mitre_info = {
                    "technique_id": "T1190",
                    "name": "Zero-Day / Novel Exploit Anomaly",
                    "tactic": "Initial Access",
                }
            else:
                try:
                    mc_res = self.classifier.classify_flow(features_dict, dataset="CICIDS-2017")
                    attack_family = mc_res.get("predicted_class", "ANOMALY")
                except Exception:
                    attack_family = "DOS" if features_dict.get("Destination Port") in (80, 443) else "PORTSCAN"
                mitre_info = MITRE_ATTACK_MAPPING.get(attack_family, MITRE_ATTACK_MAPPING["ANOMALY"])

        src_ip = flow_dict.get("source_ip") or flow_dict.get("src_ip") or "Unknown"
        dst_ip = flow_dict.get("destination_ip") or flow_dict.get("dst_ip") or "Unknown"
        src_port = int(flow_dict.get("source_port") or flow_dict.get("src_port") or 0)
        dst_port = int(flow_dict.get("destination_port") or flow_dict.get("dst_port") or features_dict.get("Destination Port", 0))
        proto = flow_dict.get("protocol") or flow_dict.get("proto") or "TCP"

        # Format detection event
        event = {
            "type": "flow_detection",
            "source": source,
            "event_id": f"det_{int(time.time() * 1000)}_{np.random.randint(100, 999)}",
            "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": src_port,
            "destination_port": dst_port,
            "protocol": proto,
            "prediction": "ATTACK" if is_attack else "BENIGN",
            "attack_family": attack_family,
            "is_attack": is_attack,
            "confidence": confidence,
            "attack_probability": attack_prob,
            "risk_score": risk_score,
            "severity": severity,
            "flow_duration_us": float(features_dict.get("Flow Duration", 0.0)),
            "total_packets": int(flow_dict.get("packets", features_dict.get("Total Fwd Packets", 1) + features_dict.get("Total Backward Packets", 0))),
            "flow_bytes_per_sec": float(features_dict.get("Flow Bytes/s", 0.0)),
            "inference_latency_ms": latency_ms,
            "mitre": mitre_info,
            "zero_day": zero_day_info,
        }

        # Tag event with the user_id who triggered it so per-user filtering works
        event["user_id"] = user_id

        with self._lock:
            self._total_evaluated += 1
            if is_attack:
                self._total_attacks += 1
            self._history.append(event)

        # Confidence-Gated Active IPS Auto-Block Evaluation
        if is_attack and active_ips is not None:
            try:
                ips_action = active_ips.evaluate_auto_block(event)
                event["ips_action"] = ips_action
            except Exception:
                pass

        # Feed Global 3D Threat Map & Deduplicated Persistent Alert Ledger on Attacks
        if is_attack:
            if global_threat_map_engine is not None:
                try:
                    global_threat_map_engine.record_detection_event(event)
                except Exception:
                    pass

            if notification_engine is not None:
                try:
                    target_uid = user_id
                    if target_uid is None and database is not None:
                        database.init_db()
                        default_u = database.get_user_by_id(1)
                        target_uid = default_u["id"] if default_u else None
                    if target_uid is not None:
                        notif_res = notification_engine.process_incoming_alert(
                            alert_payload=event,
                            user_id=target_uid,
                        )
                        event["notification_status"] = notif_res.get("status")
                except Exception:
                    pass

        # Notify WebSockets
        self._broadcast(event)
        return event

    # --------------------------------------------------------------------------
    # PIPELINE CONTROLLER
    # --------------------------------------------------------------------------

    def start_pipeline(self, interface: Optional[str] = None) -> Dict[str, Any]:
        """
        Starts live monitoring and hooks the real-time detector to emitted flows.
        """
        if self._is_active:
            return {"status": "already_running"}

        target_if = interface or live_monitor.get_status().get("authorized_interface")
        if not target_if:
            raise PermissionError("No network interface authorized. Please authorize an interface first.")

        # Start live monitor with callback pointing to evaluate_flow
        res = live_monitor.start_monitoring(target_if, on_flow_callback=self.evaluate_flow)
        self._is_active = True
        return {
            "status": "started",
            "authorized_interface": target_if,
            "monitor_status": res,
        }

    def stop_pipeline(self) -> Dict[str, Any]:
        """Stops live monitoring and detection pipeline."""
        self._is_active = False
        res = live_monitor.stop_monitoring()
        return {"status": "stopped", "monitor_status": res}

    def reset_session(self) -> Dict[str, Any]:
        """Per-user session reset: stops the pipeline, clears the detection
        event ring buffer, throughput counters, and the adaptive zero-day
        baseline so a newly signed-in analyst starts from a clean state.
        """
        self._is_active = False
        live_monitor.reset_session()
        with self._lock:
            cleared_events = len(self._history)
            self._history.clear()
            self._total_evaluated = 0
            self._total_attacks = 0
            self._ae_mse_baseline.clear()
        return {
            "status": "reset",
            "cleared_events": cleared_events,
        }

    def get_latest_detections(
        self,
        limit: int = 50,
        user_id: Optional[int] = None,
        admin_all: bool = False,
    ) -> List[Dict[str, Any]]:
        """Returns the most recent detection events.

        When ``user_id`` is supplied and ``admin_all`` is False, only events
        belonging to that user (or events with no user tag, e.g. auto-IPS /
        HTTP-telemetry flows) are returned. Admins see everything.
        """
        with self._lock:
            recent = list(self._history)

        # Filter by user unless admin
        if user_id is not None and not admin_all:
            recent = [
                e for e in recent
                if e.get("user_id") is None or e.get("user_id") == user_id
            ]

        return recent[-limit:][::-1]  # newest first

    def get_statistics(
        self,
        user_id: Optional[int] = None,
        admin_all: bool = False,
    ) -> Dict[str, Any]:
        """Returns aggregate detection throughput and anomaly ratios.

        When ``user_id`` is provided and ``admin_all`` is False, counters are
        derived only from that user's events so each analyst sees their own
        numbers, not the global total.
        """
        mon_status = live_monitor.get_status()
        with self._lock:
            if user_id is not None and not admin_all:
                user_events = [
                    e for e in self._history
                    if e.get("user_id") is None or e.get("user_id") == user_id
                ]
                total_evaluated = len(user_events)
                total_attacks = sum(1 for e in user_events if e.get("is_attack"))
            else:
                total_evaluated = self._total_evaluated
                total_attacks = self._total_attacks
            rate = round((total_attacks / max(1, total_evaluated)) * 100, 2)
            return {
                "is_active": self._is_active,
                "total_evaluated": total_evaluated,
                "total_attacks": total_attacks,
                "attack_rate_pct": rate,
                "cached_events": len(self._history),
                "active_listeners": len(self._listeners),
                "monitor_status": mon_status,
            }


# Singleton engine instance
realtime_detector = RealTimeDetector()
