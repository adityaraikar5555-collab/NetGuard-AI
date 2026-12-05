"""
FastAPI Real-Time Detection & WebSocket Streaming Router for NetGuard AI.
Part of Phase 3: Real-Time Detection, Risk Scoring & WebSocket Streaming.

Endpoints:
- WebSocket /ws/live-stream               Live bidirectional WebSocket detection feed
- GET       /detection/latest             Fetch recent real-time flow detections
- GET       /detection/stats              Real-time engine throughput & attack statistics
- POST      /detection/start              Start continuous detection on authorized interface
- POST      /detection/stop               Stop continuous detection
- POST      /detection/simulate-event     Synthesizes flow and tests end-to-end WebSocket push
"""

import asyncio
from dataclasses import asdict
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, File, Header, HTTPException, Query, Request, UploadFile, WebSocket, WebSocketDisconnect, status
from pydantic import BaseModel, Field

import auth
import database
from backend.auth_routes import get_current_user
from realtime_detector import realtime_detector
from live_monitor import BidirectionalFlow, PacketRecord, live_monitor

try:
    from http_telemetry import http_telemetry_monitor
except Exception:
    try:
        from src.http_telemetry import http_telemetry_monitor
    except Exception:
        http_telemetry_monitor = None

try:
    from pcap_extractor import pcap_extractor
except Exception:
    try:
        from src.pcap_extractor import pcap_extractor
    except Exception:
        pcap_extractor = None

try:
    from attack_simulator import attack_simulator
except Exception:
    try:
        from src.attack_simulator import attack_simulator
    except Exception:
        attack_simulator = None

try:
    from threat_map_engine import global_threat_map_engine
except Exception:
    try:
        from src.threat_map_engine import global_threat_map_engine
    except Exception:
        global_threat_map_engine = None

try:
    from zero_day_engine import zero_day_engine
except Exception:
    try:
        from src.zero_day_engine import zero_day_engine
    except Exception:
        zero_day_engine = None

try:
    from src.firewall_enforcer import active_ips
except Exception:
    try:
        from firewall_enforcer import active_ips
    except Exception:
        active_ips = None

router = APIRouter(tags=["Real-Time Detection & WebSocket Stream"])


# ==============================================================================
# WEBSOCKET CONNECTION MANAGER
# ==============================================================================

class WebSocketConnectionManager:
    """Manages active WebSocket client connections and broadcasts live detection payloads."""

    def __init__(self):
        self.active_connections: List[WebSocket] = []
        self._lock = asyncio.Lock()
        # Reference to the server's running event loop, captured the first
        # time any async method runs on it. Detection events are produced on
        # worker threads (sniffer, threadpool endpoints), which have no
        # running loop, so we must schedule broadcasts onto this loop with
        # run_coroutine_threadsafe instead of get_running_loop().
        self._loop: Optional[asyncio.AbstractEventLoop] = None

        # Connect to realtime_detector events
        realtime_detector.register_listener(self._on_detector_event)

    def _capture_loop(self) -> None:
        """Lazily captures the current running event loop (server main loop)."""
        if self._loop is None or self._loop.is_closed():
            try:
                self._loop = asyncio.get_running_loop()
            except RuntimeError:
                pass

    async def connect(self, websocket: WebSocket):
        self._capture_loop()
        await websocket.accept()
        async with self._lock:
            self.active_connections.append(websocket)

    async def disconnect(self, websocket: WebSocket):
        async with self._lock:
            if websocket in self.active_connections:
                self.active_connections.remove(websocket)

    async def broadcast_json(self, message: Dict[str, Any]):
        async with self._lock:
            stale = []
            for connection in self.active_connections:
                try:
                    await connection.send_text(json.dumps(message))
                except Exception:
                    stale.append(connection)
            for s in stale:
                if s in self.active_connections:
                    self.active_connections.remove(s)

    def _on_detector_event(self, event: Dict[str, Any]):
        """Callback from realtime_detector synchronous thread; schedules async broadcast."""
        try:
            # Fast path: we are already on the event loop thread.
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                loop = None

            if loop is None:
                loop = self._loop

            if loop is not None and loop.is_running():
                asyncio.run_coroutine_threadsafe(self.broadcast_json(event), loop)
        except RuntimeError:
            # No running event loop in current thread and no captured loop yet
            pass
        except Exception:
            pass



ws_manager = WebSocketConnectionManager()


# ==============================================================================
# WEBSOCKET ENDPOINT
# ==============================================================================

@router.websocket("/ws/live-stream")
async def websocket_live_stream(
    websocket: WebSocket,
    token: Optional[str] = Query(None),
    api_key: Optional[str] = Query(None),
):
    """
    Real-time WebSocket feed emitting live network flow detections and alerts.
    Clients receive sub-second JSON notifications for every evaluated flow.
    """
    if active_ips is not None and websocket.client and websocket.client.host:
        if active_ips.is_ip_blocked(str(websocket.client.host)) is not None:
            active_ips.record_blocked_hit(str(websocket.client.host), path="/ws/live-stream")
            await websocket.close(code=1008)
            return
    # Authenticate client if credentials provided
    client_user = "guest_observer"
    if token:
        try:
            payload = auth.decode_access_token(token)
            client_user = payload.get("username", "analyst")
        except Exception:
            pass
    elif api_key:
        u = database.get_user_by_api_key(api_key)
        if u:
            client_user = u["username"]

    await ws_manager.connect(websocket)

    # Send initial welcome and state snapshot
    await websocket.send_text(json.dumps({
        "type": "connection_established",
        "client": client_user,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "stats": realtime_detector.get_statistics(),
        "message": "Connected to NetGuard AI Real-Time Detection WebSocket Stream.",
    }))

    try:
        while True:
            # Handle incoming client messages (e.g. heartbeat or test simulation)
            raw_data = await websocket.receive_text()
            try:
                msg = json.loads(raw_data)
                action = msg.get("action", "").lower()
                if action == "ping":
                    await websocket.send_text(json.dumps({
                        "type": "pong",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "subscribers": len(ws_manager.active_connections),
                    }))
                elif action in ("simulate", "test"):
                    # Synthesize a flow and evaluate it through the pipeline
                    sim_flow = live_monitor.inject_synthetic_flow(
                        src_ip=msg.get("src_ip", "192.168.1.100"),
                        dst_ip=msg.get("dst_ip", "10.0.0.1"),
                        dst_port=int(msg.get("dst_port", 80)),
                    )
                    det_event = realtime_detector.evaluate_flow(sim_flow)
                    # Sent via broadcast automatically
            except Exception:
                pass
    except WebSocketDisconnect:
        await ws_manager.disconnect(websocket)
    except Exception:
        await ws_manager.disconnect(websocket)


# ==============================================================================
# REST ENDPOINTS FOR REAL-TIME DETECTION
# ==============================================================================

class SimulateEventRequest(BaseModel):
    source_ip: str = "192.168.1.105"
    destination_ip: str = "10.0.0.1"
    destination_port: int = 80
    packet_count: int = 8


@router.get("/detection/latest")
def get_latest_detections(
    limit: int = Query(25, ge=1, le=100),
    user: Dict[str, Any] = Depends(get_current_user),
):
    """
    Fetches recent real-time flow detection events scoped to the requesting user.
    Admins see events across all users.
    """
    is_admin = user.get("role") == "admin"
    user_id = user.get("id")
    events = realtime_detector.get_latest_detections(
        limit=limit,
        user_id=user_id,
        admin_all=is_admin,
    )
    return {
        "status": "success",
        "count": len(events),
        "detections": events,
    }


@router.get("/detection/stats")
def get_detector_statistics(user: Dict[str, Any] = Depends(get_current_user)):
    """
    Returns real-time detection pipeline telemetry and attack statistics
    scoped to the requesting user.
    """
    is_admin = user.get("role") == "admin"
    user_id = user.get("id")
    stats = realtime_detector.get_statistics(user_id=user_id, admin_all=is_admin)
    stats["active_websocket_clients"] = len(ws_manager.active_connections)
    return {
        "status": "success",
        "statistics": stats,
    }


@router.post("/detection/start")
def start_realtime_detector(interface: Optional[str] = None):
    """
    Starts the real-time detection pipeline on the authorized interface.
    """
    try:
        res = realtime_detector.start_pipeline(interface=interface)
        return {"success": True, "result": res}
    except PermissionError as pe:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(pe))
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(e))


@router.post("/detection/stop")
def stop_realtime_detector():
    """
    Stops the real-time detection pipeline.
    """
    res = realtime_detector.stop_pipeline()
    return {"success": True, "result": res}


@router.post("/detection/simulate-event")
def simulate_detection_event(req: SimulateEventRequest):
    """
    Synthesizes a flow, executes ML inference, computes risk/severity,
    and broadcasts the result to all active WebSocket clients.
    """
    sim_flow = live_monitor.inject_synthetic_flow(
        src_ip=req.source_ip,
        dst_ip=req.destination_ip,
        dst_port=req.destination_port,
        packet_count=req.packet_count,
    )
    event = realtime_detector.evaluate_flow(sim_flow, source="synthetic")
    return {"success": True, "event": event}


class IngestFlowRequest(BaseModel):
    source_ip: str = Field("192.168.1.105", description="Source IP address")
    destination_ip: str = Field("10.0.0.1", description="Destination IP address")
    source_port: int = Field(0, ge=0, le=65535)
    destination_port: int = Field(80, ge=0, le=65535)
    protocol: str = Field("TCP", description="Transport protocol")
    packets: int = Field(1, ge=1)
    features: Dict[str, Any] = Field(default_factory=dict, description="78 CICIDS flow features")


@router.post("/detection/ingest-flow")
def ingest_remote_flow(
    req: IngestFlowRequest,
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    authorization: Optional[str] = Header(None),
):
    """
    Ingests a pre-reconstructed 78-feature flow from a remote sensor agent (sensor_agent.py)
    or API client, runs ML + Zero-Day inference, updates Threat Map & IPS, and broadcasts via WebSocket.
    """
    resolved_uid: Optional[int] = None
    if x_api_key:
        database.init_db()
        u = database.get_user_by_api_key(x_api_key)
        if not u or not u.get("is_active"):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or deactivated X-API-Key.")
        resolved_uid = int(u["id"])
    elif authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        try:
            payload = auth.decode_access_token(token)
            resolved_uid = int(payload.get("sub"))
        except Exception:
            pass

    flow_payload = req.model_dump() if hasattr(req, "model_dump") else req.dict()
    recorded = live_monitor.record_external_flow(flow_payload)
    event = realtime_detector.evaluate_flow(recorded, user_id=resolved_uid, source="remote_sensor")
    return {"success": True, "event": event}


@router.post("/detection/replay-pcap")
async def replay_pcap_live(
    file: Optional[UploadFile] = File(None),
    max_packets: int = Query(5000, ge=1, le=50000),
):
    """
    Replays packets from an uploaded PCAP file (or bundled sample_capture.pcap) through the
    78-feature BidirectionalFlow reconstructor and RealTimeDetector, emitting live events.
    """
    if pcap_extractor is None:
        raise HTTPException(status_code=503, detail="PCAP extractor unavailable.")

    if file is not None and file.filename:
        raw_bytes = await file.read()
        source_name = file.filename
    else:
        sample_path = Path(__file__).resolve().parent.parent / "data" / "test" / "sample_capture.pcap"
        if not sample_path.exists():
            raise HTTPException(status_code=404, detail="No PCAP uploaded and sample_capture.pcap not found.")
        raw_bytes = sample_path.read_bytes()
        source_name = sample_path.name

    packets = pcap_extractor._extract_packets(raw_bytes, max_packets=max_packets)
    if not packets:
        return {"success": True, "filename": source_name, "flows_replayed": 0, "events": []}

    # Reconstruct 78-feature flows grouped by canonical 5-tuple
    flow_map: Dict[Any, BidirectionalFlow] = {}
    for p in packets:
        pkt_rec = PacketRecord(
            timestamp=float(p["timestamp"]),
            src_ip=p["src_ip"],
            dst_ip=p["dst_ip"],
            src_port=int(p["src_port"]),
            dst_port=int(p["dst_port"]),
            protocol=p["protocol"],
            length=int(p["length"]),
            header_length=32,
            payload_length=max(0, int(p["length"]) - 32),
            tcp_flags={
                "SYN": int(p["flags"].get("SYN", 0)),
                "ACK": int(p["flags"].get("ACK", 0)),
                "FIN": int(p["flags"].get("FIN", 0)),
                "RST": int(p["flags"].get("RST", 0)),
                "PSH": int(p["flags"].get("PSH", 0)),
                "URG": int(p["flags"].get("URG", 0)),
                "ECE": 0,
                "CWE": 0,
            },
        )
        key = (
            min((pkt_rec.src_ip, pkt_rec.src_port), (pkt_rec.dst_ip, pkt_rec.dst_port)),
            max((pkt_rec.src_ip, pkt_rec.src_port), (pkt_rec.dst_ip, pkt_rec.dst_port)),
            pkt_rec.protocol,
        )
        if key not in flow_map:
            flow_map[key] = BidirectionalFlow(pkt_rec)
        else:
            flow_map[key].add_packet(pkt_rec)

    events = []
    for bf in list(flow_map.values())[:200]:
        flow_dict = {
            "source_ip": bf.src_ip,
            "destination_ip": bf.dst_ip,
            "source_port": bf.src_port,
            "destination_port": bf.dst_port,
            "protocol": bf.protocol,
            "start_time": bf.start_time,
            "end_time": bf.last_seen,
            "packets": len(bf.all_packets),
            "features": bf.extract_78_features(),
        }
        live_monitor.record_external_flow(flow_dict)
        events.append(realtime_detector.evaluate_flow(flow_dict, source="pcap_replay"))

    return {
        "success": True,
        "filename": source_name,
        "packets_parsed": len(packets),
        "flows_replayed": len(events),
        "events": events,
    }


class HTTPTelemetryToggleRequest(BaseModel):
    enabled: bool = True


@router.get("/detection/http-telemetry/status")
def get_http_telemetry_status():
    if http_telemetry_monitor is None:
        raise HTTPException(status_code=503, detail="HTTP telemetry monitor unavailable.")
    return {"status": "success", "http_telemetry": http_telemetry_monitor.get_status()}


@router.post("/detection/http-telemetry/toggle")
def toggle_http_telemetry(req: HTTPTelemetryToggleRequest):
    if http_telemetry_monitor is None:
        raise HTTPException(status_code=503, detail="HTTP telemetry monitor unavailable.")
    return {"status": "success", "http_telemetry": http_telemetry_monitor.set_enabled(req.enabled)}


# ==============================================================================
# RED VS BLUE CYBER ATTACK SIMULATOR & WAR-ROOM ENDPOINTS
# ==============================================================================

class LaunchAttackRequest(BaseModel):
    attack_type: str = Field("SYN_FLOOD", description="Attack profile key from arsenal")
    intensity: float = Field(1.0, ge=0.1, le=5.0, description="Offensive packet cadence multiplier")
    duration_sec: int = Field(3, ge=1, le=30, description="Duration of simulated attack campaign")
    attacker_ip: Optional[str] = Field(None, description="Spoofed or dedicated attacker source IP")
    target_ip: str = Field("192.168.1.100", description="Victim / SOC perimeter destination IP")
    target_port: Optional[int] = Field(None, description="Target destination network port")
    emit_live_probe: bool = Field(True, description="Whether to emit local loopback test socket frames")


class ReleaseQuarantineRequest(BaseModel):
    ip: str = Field(..., description="IP address to release from active quarantine")


@router.get("/simulator/arsenal")
def get_attack_arsenal():
    """
    Returns registered offensive attack profiles and MITRE ATT&CK techniques.
    """
    if attack_simulator is None:
        raise HTTPException(status_code=503, detail="Attack simulator engine not loaded.")
    return {
        "status": "success",
        "arsenal": attack_simulator.get_arsenal_list(),
    }


@router.post("/simulator/launch")
def launch_attack_campaign(req: LaunchAttackRequest):
    """
    Executes a Red vs Blue attack campaign:
    Synthesizes attack vector, runs ML inference & XAI attribution,
    generates automated SOAR containment, and isolates the host.
    """
    if attack_simulator is None:
        raise HTTPException(status_code=503, detail="Attack simulator engine not loaded.")

    battle_report = attack_simulator.run_war_game(
        attack_type=req.attack_type,
        intensity=req.intensity,
        duration_sec=req.duration_sec,
        attacker_ip=req.attacker_ip,
        target_ip=req.target_ip,
        target_port=req.target_port,
        emit_live_probe=req.emit_live_probe,
    )
    return {
        "status": "success",
        "battle_report": battle_report,
    }


@router.get("/simulator/quarantine")
def list_quarantined_hosts():
    """
    Returns all actively isolated/quarantined host IP addresses.
    """
    if attack_simulator is None:
        raise HTTPException(status_code=503, detail="Attack simulator engine not loaded.")
    return {
        "status": "success",
        "quarantined_hosts": attack_simulator.get_quarantined_hosts(),
    }


@router.post("/simulator/quarantine/release")
def release_quarantined_host(req: ReleaseQuarantineRequest):
    """
    Un-quarantines an IP address and restores authorized traffic flow.
    """
    if attack_simulator is None:
        raise HTTPException(status_code=503, detail="Attack simulator engine not loaded.")
    released = attack_simulator.unquarantine_host(req.ip)
    return {
        "status": "success" if released else "not_found",
        "released": released,
        "ip": req.ip,
    }


# ==============================================================================
# GLOBAL 3D THREAT INTELLIGENCE MAP TELEMETRY
# ==============================================================================

class ThreatPulseRequest(BaseModel):
    count: int = Field(default=3, ge=1, le=25)


@router.get("/threat-map/telemetry")
@router.get("/detection/threat-map/state")
def get_threat_map_telemetry(
    limit_arcs: int = Query(default=30, ge=5, le=100),
    limit_events: int = Query(default=50, ge=5, le=200),
    severity: Optional[str] = Query(default=None),
):
    """
    Returns spatial threat coordinates, active cyber attack arcs, top threat origins,
    and rolling telemetry feed for the 3D Global Threat Intelligence visualization.
    """
    if global_threat_map_engine is None:
        raise HTTPException(status_code=503, detail="Global Threat Map engine not loaded.")

    return {
        "status": "success",
        "summary": global_threat_map_engine.get_summary_metrics(),
        "top_countries": global_threat_map_engine.get_top_origin_countries(limit=6),
        "arcs": global_threat_map_engine.get_threat_arc_data(limit=limit_arcs),
        "recent_events": global_threat_map_engine.get_recent_events(limit=limit_events, severity_filter=severity),
        "soc_hq": global_threat_map_engine.soc_location,
    }


@router.post("/threat-map/pulse")
@router.post("/detection/threat-map/pulse")
def pulse_global_threats(req: ThreatPulseRequest):
    """
    Simulates a burst of real-time incoming cyber attack vectors from global endpoints.
    """
    if global_threat_map_engine is None:
        raise HTTPException(status_code=503, detail="Global Threat Map engine not loaded.")

    pulsed = global_threat_map_engine.pulse_attack(count=req.count)
    return {
        "status": "success",
        "pulsed_count": len(pulsed),
        "events": [asdict(e) if hasattr(e, "__dataclass_fields__") else e for e in pulsed],
        "summary": global_threat_map_engine.get_summary_metrics(),
    }


# ==============================================================================
# UNSUPERVISED AUTOENCODER (ZERO-DAY ENGINE) ENDPOINTS
# ==============================================================================

class ZeroDayScoreRequest(BaseModel):
    features: Dict[str, Any]


class ZeroDayFusionRequest(BaseModel):
    rf_prediction: str = Field(default="BENIGN")
    rf_probability: float = Field(default=0.0)
    features: Dict[str, Any]


@router.get("/detection/zero-day/status")
def get_zero_day_engine_status():
    """
    Returns the operational parameters, reconstruction threshold tau,
    and latent compression dimensions of the Unsupervised Autoencoder.
    """
    if zero_day_engine is None or not zero_day_engine.is_loaded:
        raise HTTPException(status_code=503, detail="Zero-Day Autoencoder engine not loaded.")

    return {
        "status": "ready",
        "input_dimensions": len(zero_day_engine.feature_names),
        "latent_bottleneck": zero_day_engine.latent_dim,
        "compression_ratio": f"{round((1 - zero_day_engine.latent_dim / len(zero_day_engine.feature_names)) * 100, 1)}%",
        "threshold_90": zero_day_engine.threshold_90,
        "threshold_95_tau": zero_day_engine.threshold_95,
        "threshold_99": zero_day_engine.threshold_99,
        "benign_mean_mse": zero_day_engine.benign_mean_mse,
    }


@router.post("/detection/zero-day/score")
def score_zero_day_flow(req: ZeroDayScoreRequest):
    """
    Passes a network flow through the deep Autoencoder, calculating reconstruction error,
    novelty anomaly score, and top 5 feature attribution residuals.
    """
    if zero_day_engine is None or not zero_day_engine.is_loaded:
        raise HTTPException(status_code=503, detail="Zero-Day Autoencoder engine not loaded.")

    result = zero_day_engine.score_flow(req.features)
    return {
        "status": "success",
        "analysis": result,
    }


@router.post("/detection/zero-day/fuse")
def fuse_dual_engine(req: ZeroDayFusionRequest):
    """
    Synthesizes Supervised Random Forest predictions with Unsupervised Autoencoder residuals
    to detect zero-day exploits that bypassed supervised classification.
    """
    if zero_day_engine is None or not zero_day_engine.is_loaded:
        raise HTTPException(status_code=503, detail="Zero-Day Autoencoder engine not loaded.")

    verdict = zero_day_engine.dual_engine_fusion(
        rf_prediction=req.rf_prediction,
        rf_probability=req.rf_probability,
        flow_features=req.features,
    )
    return {
        "status": "success",
        "verdict": verdict,
    }


# ==============================================================================
# ACTIVE IPS & PERIMETER FIREWALL ENFORCEMENT ENDPOINTS
# ==============================================================================

class IPSBlockRequest(BaseModel):
    ip_address: str = Field(..., min_length=3, max_length=64)
    reason: str = Field(default="Manual SOC Analyst Quarantine")
    attack_type: str = Field(default="ANOMALY")
    mitre_id: str = Field(default="T1498")
    risk_score: int = Field(default=95, ge=0, le=100)
    ttl_seconds: Optional[int] = Field(default=1800, ge=0, le=31536000)
    blocked_by: str = Field(default="SOC_ADMIN")
    force_os: Optional[bool] = Field(default=None)


class IPSUnblockRequest(BaseModel):
    ip_address: str = Field(..., min_length=3, max_length=64)
    actor: str = Field(default="SOC_ADMIN")


class IPSModeRequest(BaseModel):
    mode: str = Field(..., description="'app_only' or 'os_enforce'")
    actor: str = Field(default="SOC_ADMIN")


class IPSPolicyRequest(BaseModel):
    auto_block_enabled: Optional[bool] = None
    auto_block_min_risk: Optional[int] = Field(default=None, ge=50, le=100)
    auto_block_min_conf: Optional[float] = Field(default=None, ge=0.5, le=1.0)
    auto_block_ttl_seconds: Optional[int] = Field(default=None, ge=0, le=31536000)


class IPSAllowlistRequest(BaseModel):
    ip_or_cidr: str = Field(..., min_length=3, max_length=64)
    note: str = Field(default="Trusted Host")
    actor: str = Field(default="SOC_ADMIN")


def _require_ips():
    if active_ips is None:
        raise HTTPException(status_code=503, detail="Active IPS Firewall Enforcer unavailable.")
    return active_ips


@router.get("/ips/status")
def get_ips_status(
    include_inactive: bool = Query(default=False),
    user: Dict[str, Any] = Depends(get_current_user),
):
    """Returns full Active IPS configuration, blocked hosts, allowlist, and recent audit logs."""
    ips = _require_ips()
    return {
        "status": "success",
        "ips_status": ips.get_status(),
        "blocked_ips": ips.list_blocked(include_inactive=include_inactive),
        "audit_logs": ips.get_audit_logs(limit=40),
    }


@router.post("/ips/block")
def block_attacker_ip(
    req: IPSBlockRequest,
    user: Dict[str, Any] = Depends(get_current_user),
):
    """Actively blocks an IP across FastAPI Edge + persistent SQLite + optional OS firewall."""
    ips = _require_ips()
    try:
        res = ips.block_ip(
            ip_address=req.ip_address,
            reason=req.reason,
            attack_type=req.attack_type,
            mitre_id=req.mitre_id,
            risk_score=req.risk_score,
            blocked_by=req.blocked_by or user.get("username", "SOC_USER"),
            ttl_seconds=req.ttl_seconds if req.ttl_seconds and req.ttl_seconds > 0 else None,
            force_os=req.force_os,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    return {"status": "blocked" if res.get("blocked") else "protected", **res}


@router.post("/ips/unblock")
def unblock_attacker_ip(
    req: IPSUnblockRequest,
    user: Dict[str, Any] = Depends(get_current_user),
):
    """Releases an IP from quarantine and deletes any applied OS firewall rule."""
    ips = _require_ips()
    try:
        res = ips.unblock_ip(
            ip_address=req.ip_address,
            actor=req.actor or user.get("username", "SOC_USER"),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"status": "success" if res.get("released") else "not_found", **res}


@router.post("/ips/mode")
def set_ips_mode(
    req: IPSModeRequest,
    user: Dict[str, Any] = Depends(get_current_user),
):
    """Switches Active IPS mode between 'app_only' and 'os_enforce'. Requires admin role."""
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="IPS mode changes require admin role.")
    ips = _require_ips()
    try:
        new_mode = ips.set_mode(req.mode, actor=user.get("username", "ADMIN"))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"status": "success", "mode": new_mode, "policy": ips.get_policy_config()}


@router.post("/ips/policy")
def update_ips_policy(
    req: IPSPolicyRequest,
    user: Dict[str, Any] = Depends(get_current_user),
):
    """Updates autonomous Auto-IPS risk/confidence thresholds and default TTL. Requires admin role."""
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="IPS policy changes require admin role.")
    ips = _require_ips()
    policy = ips.set_auto_policy(
        enabled=req.auto_block_enabled,
        min_risk=req.auto_block_min_risk,
        min_conf=req.auto_block_min_conf,
        ttl_seconds=req.auto_block_ttl_seconds,
    )
    return {"status": "success", "policy": policy}


@router.get("/ips/allowlist")
def get_ips_allowlist(user: Dict[str, Any] = Depends(get_current_user)):
    ips = _require_ips()
    return {"status": "success", "allowlist": ips.get_allowlist()}


@router.post("/ips/allowlist")
def add_ips_allowlist(
    req: IPSAllowlistRequest,
    user: Dict[str, Any] = Depends(get_current_user),
):
    ips = _require_ips()
    try:
        entry = ips.add_allowlist(
            req.ip_or_cidr,
            note=req.note,
            actor=req.actor or user.get("username", "SOC_USER"),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"status": "success", "entry": entry}


@router.post("/ips/allowlist/remove")
def remove_ips_allowlist(
    req: IPSAllowlistRequest,
    user: Dict[str, Any] = Depends(get_current_user),
):
    ips = _require_ips()
    try:
        removed = ips.remove_allowlist(
            req.ip_or_cidr,
            actor=req.actor or user.get("username", "SOC_USER"),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"status": "success" if removed else "not_found", "removed": removed}


@router.get("/ips/audit")
def get_ips_audit(
    limit: int = Query(default=50, ge=1, le=500),
    user: Dict[str, Any] = Depends(get_current_user),
):
    ips = _require_ips()
    return {"status": "success", "audit_logs": ips.get_audit_logs(limit=limit)}


@router.post("/ips/probe")
async def probe_ips_middleware(req: IPSUnblockRequest, request: Request):
    """
    Runs an internal ASGI HTTP /health request impersonating `req.ip_address`
    through FastAPI's Active IPS gatekeeper middleware. Useful behind reverse
    proxies (e.g. Render/Cloudflare) that overwrite X-Forwarded-For.
    """
    _require_ips()
    import httpx
    transport = httpx.ASGITransport(app=request.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://ips-probe") as client:
        resp = await client.get("/health", headers={"X-Forwarded-For": req.ip_address})
    try:
        body = resp.json()
    except Exception:
        body = {"detail": resp.text}
    return {
        "status": "success",
        "probe_status_code": resp.status_code,
        "probe_body": body,
    }



