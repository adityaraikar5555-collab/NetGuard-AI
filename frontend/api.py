import os
import requests

CLOUD_RENDER_API_URL = "https://netguard-ai-nd5e.onrender.com"
LOCAL_API_URL = "http://127.0.0.1:8000"


def _detect_default_api_url() -> str:
    env_val = os.environ.get("NETGUARD_API_URL")
    if env_val:
        return env_val.rstrip("/")
    # Always default to the deployed Render cloud backend.
    # Local backend is only used when explicitly set via environment variable.
    return CLOUD_RENDER_API_URL


API_BASE_URL = _detect_default_api_url()


def set_api_base_url(url: str):
    global API_BASE_URL
    API_BASE_URL = url.rstrip("/")


def get_api_base_url() -> str:
    return API_BASE_URL


def get_health(base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/")
    timeout = 30 if "onrender.com" in url else 10
    response = requests.get(
        f"{url}/health",
        timeout=timeout
    )
    response.raise_for_status()
    return response.json()


def get_model_info(base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/")
    timeout = 30 if "onrender.com" in url else 10
    response = requests.get(
        f"{url}/model-info",
        timeout=timeout
    )
    response.raise_for_status()
    return response.json()


def predict_cicids(features, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/")
    response = requests.post(
        f"{url}/predict/cicids",
        json={"features": features},
        timeout=30
    )
    response.raise_for_status()
    return response.json()


def predict_nsl_kdd(features, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/")
    response = requests.post(
        f"{url}/predict/nsl-kdd",
        json={"features": features},
        timeout=30
    )
    response.raise_for_status()
    return response.json()


def investigate_agent(context: dict, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/agent/investigate"
    response = requests.post(url, json=context, timeout=45)
    response.raise_for_status()
    return response.json()


def hunt_agent(context: dict, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/agent/hunt"
    response = requests.post(url, json=context, timeout=45)
    response.raise_for_status()
    return response.json()


def swarm_agent(context: dict, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/agent/swarm"
    response = requests.post(url, json=context, timeout=45)
    response.raise_for_status()
    return response.json()


def analyze_pcap_file(file_bytes: bytes, filename: str = "capture.pcap", max_packets: int = 15000, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/analyze/pcap"
    files = {"file": (filename, file_bytes, "application/vnd.tcpdump.pcap")}
    params = {"max_packets": max_packets}
    response = requests.post(url, files=files, params=params, timeout=120)
    response.raise_for_status()
    return response.json()


def simulate_adversarial(flows: list = None, attack_type: str = "HEADER_PADDING", epsilon: float = 0.15, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/adversarial/simulate"
    payload = {
        "flows": flows or [],
        "attack_type": attack_type,
        "epsilon": epsilon,
    }
    response = requests.post(url, json=payload, timeout=60)
    response.raise_for_status()
    return response.json()


def export_forensic_package(incident_data: dict, flows: list = None, investigator: str = "NetGuard Autonomous SOC Tier-2", base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/forensics/export-package"
    payload = {
        "incident_data": incident_data,
        "flows": flows,
        "investigator": investigator,
    }
    response = requests.post(url, json=payload, timeout=60)
    response.raise_for_status()
    return response.json()


# ==============================================================================
# ACTIVE IPS & FIREWALL ENFORCEMENT CLIENT HELPERS
# ==============================================================================

def get_ips_status(base_url: str = None, include_inactive: bool = False, token: str = None, api_key: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/ips/status"
    response = requests.get(url, params={"include_inactive": include_inactive}, headers=_auth_headers(token, api_key), timeout=15)
    response.raise_for_status()
    return response.json()


def ips_block_ip(
    ip_address: str,
    reason: str = "Manual SOC Quarantine",
    attack_type: str = "ANOMALY",
    mitre_id: str = "T1498",
    risk_score: int = 95,
    ttl_seconds: int = 1800,
    blocked_by: str = "SOC_DASHBOARD",
    base_url: str = None,
    token: str = None,
    api_key: str = None,
):
    url = (base_url or API_BASE_URL).rstrip("/") + "/ips/block"
    payload = {
        "ip_address": ip_address,
        "reason": reason,
        "attack_type": attack_type,
        "mitre_id": mitre_id,
        "risk_score": risk_score,
        "ttl_seconds": ttl_seconds,
        "blocked_by": blocked_by,
    }
    response = requests.post(url, json=payload, headers=_auth_headers(token, api_key), timeout=15)
    response.raise_for_status()
    return response.json()


def ips_unblock_ip(ip_address: str, actor: str = "SOC_DASHBOARD", base_url: str = None, token: str = None, api_key: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/ips/unblock"
    response = requests.post(url, json={"ip_address": ip_address, "actor": actor}, headers=_auth_headers(token, api_key), timeout=15)
    response.raise_for_status()
    return response.json()


def ips_set_mode(mode: str, actor: str = "SOC_DASHBOARD", base_url: str = None, token: str = None, api_key: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/ips/mode"
    response = requests.post(url, json={"mode": mode, "actor": actor}, headers=_auth_headers(token, api_key), timeout=15)
    response.raise_for_status()
    return response.json()


def ips_probe_blocked_ip(ip_address: str, base_url: str = None):
    """Sends an HTTP request to verify real-time HTTP 403 rejection by Active IPS middleware."""
    root = (base_url or API_BASE_URL).rstrip("/")
    response = requests.get(f"{root}/health", headers={"X-Forwarded-For": ip_address}, timeout=10)
    body = response.json() if response.headers.get("content-type", "").startswith("application/json") else {"detail": response.text}
    if response.status_code == 403:
        return {"status_code": 403, "body": body, "via": "direct_http"}

    # Behind a cloud reverse proxy that strips/overwrites X-Forwarded-For, or on an un-updated backend:
    probe_resp = requests.post(f"{root}/ips/probe", json={"ip_address": ip_address, "actor": "PROBE"}, timeout=10)
    if probe_resp.status_code == 404:
        return {
            "status_code": response.status_code,
            "body": body,
            "legacy_backend": True,
        }
    if probe_resp.status_code == 200:
        data = probe_resp.json()
        return {
            "status_code": int(data.get("probe_status_code", response.status_code)),
            "body": data.get("probe_body", {}),
            "via": "asgi_probe",
        }
    return {"status_code": response.status_code, "body": body}


# ==============================================================================
# PHASE 2 & 3: LIVE MONITOR, REAL-TIME DETECTION, THREAT MAP & WAR-ROOM CLIENTS
# ==============================================================================

def _auth_headers(token: str = None, api_key: str = None) -> dict:
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if api_key:
        headers["X-API-Key"] = api_key
    return headers


def monitor_interfaces(token: str = None, api_key: str = None, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/monitor/interfaces"
    r = requests.get(url, headers=_auth_headers(token, api_key), timeout=10)
    r.raise_for_status()
    return r.json()


def monitor_authorize(interface: str, token: str = None, api_key: str = None, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/monitor/authorize"
    r = requests.post(url, json={"interface": interface}, headers=_auth_headers(token, api_key), timeout=10)
    r.raise_for_status()
    return r.json()


def monitor_start(interface: str, token: str = None, api_key: str = None, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/monitor/start"
    r = requests.post(url, json={"interface": interface}, headers=_auth_headers(token, api_key), timeout=10)
    r.raise_for_status()
    return r.json()


def monitor_stop(token: str = None, api_key: str = None, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/monitor/stop"
    r = requests.post(url, headers=_auth_headers(token, api_key), timeout=10)
    r.raise_for_status()
    return r.json()


def monitor_status(token: str = None, api_key: str = None, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/monitor/status"
    r = requests.get(url, headers=_auth_headers(token, api_key), timeout=10)
    r.raise_for_status()
    return r.json()


def monitor_recent_flows(limit: int = 25, token: str = None, api_key: str = None, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/monitor/flows/recent"
    r = requests.get(url, params={"limit": limit}, headers=_auth_headers(token, api_key), timeout=10)
    r.raise_for_status()
    return r.json()


def monitor_simulate_stream(payload: dict, token: str = None, api_key: str = None, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/monitor/simulate-packet-stream"
    r = requests.post(url, json=payload, headers=_auth_headers(token, api_key), timeout=10)
    r.raise_for_status()
    return r.json()


def monitor_reset_session(token: str = None, api_key: str = None, base_url: str = None):
    """Resets live monitor + detection state (per-user session boundary)."""
    url = (base_url or API_BASE_URL).rstrip("/") + "/monitor/reset-session"
    r = requests.post(url, headers=_auth_headers(token, api_key), timeout=15)
    r.raise_for_status()
    return r.json()


def detection_stats(base_url: str = None, token: str = None, api_key: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/detection/stats"
    r = requests.get(url, headers=_auth_headers(token, api_key), timeout=10)
    r.raise_for_status()
    return r.json()


def detection_latest(limit: int = 30, base_url: str = None, token: str = None, api_key: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/detection/latest"
    r = requests.get(url, params={"limit": limit}, headers=_auth_headers(token, api_key), timeout=10)
    r.raise_for_status()
    return r.json()


def detection_start(interface: str = None, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/detection/start"
    params = {"interface": interface} if interface else {}
    r = requests.post(url, params=params, timeout=10)
    r.raise_for_status()
    return r.json()


def detection_stop(base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/detection/stop"
    r = requests.post(url, timeout=10)
    r.raise_for_status()
    return r.json()


def detection_simulate_event(payload: dict, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/detection/simulate-event"
    r = requests.post(url, json=payload, timeout=15)
    r.raise_for_status()
    return r.json()


def detection_replay_pcap(file_bytes: bytes = None, filename: str = "capture.pcap", base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/detection/replay-pcap"
    if file_bytes:
        r = requests.post(url, files={"file": (filename, file_bytes, "application/vnd.tcpdump.pcap")}, timeout=60)
    else:
        r = requests.post(url, timeout=60)
    r.raise_for_status()
    return r.json()


def http_telemetry_status(base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/detection/http-telemetry/status"
    r = requests.get(url, timeout=10)
    r.raise_for_status()
    return r.json()


def http_telemetry_toggle(enabled: bool, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/detection/http-telemetry/toggle"
    r = requests.post(url, json={"enabled": enabled}, timeout=10)
    r.raise_for_status()
    return r.json()


def threat_map_telemetry(limit_arcs: int = 40, limit_events: int = 50, severity: str = None, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/threat-map/telemetry"
    params = {"limit_arcs": limit_arcs, "limit_events": limit_events}
    if severity and severity != "All":
        params["severity"] = severity
    r = requests.get(url, params=params, timeout=10)
    r.raise_for_status()
    return r.json()


def threat_map_pulse(count: int = 4, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/threat-map/pulse"
    r = requests.post(url, json={"count": count}, timeout=10)
    r.raise_for_status()
    return r.json()


def simulator_launch(payload: dict, base_url: str = None):
    url = (base_url or API_BASE_URL).rstrip("/") + "/simulator/launch"
    r = requests.post(url, json=payload, timeout=30)
    r.raise_for_status()
    return r.json()



