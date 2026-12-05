"""
NetGuard AI — Standalone Live Network Sensor Agent (Phase 2/3 Edge Daemon)
===========================================================================
Captures packets on a local host/LAN interface (or replays a PCAP capture),
assembles 5-tuple bidirectional flows with all 78 CICIDS-2017 features, and
streams them in real time to any NetGuard AI FastAPI server (local or cloud).

Usage Examples:
  1) List available network interfaces:
       python sensor_agent.py --list-interfaces

  2) Sniff live interface & stream to local or cloud FastAPI backend:
       python sensor_agent.py --server http://127.0.0.1:8000 --api-key ng_live_xxx --iface "Wi-Fi"
       python sensor_agent.py --server https://netguard-ai-nd5e.onrender.com --api-key ng_live_xxx

  3) Replay a real PCAP file packet-by-packet to the live server (no Npcap needed):
       python sensor_agent.py --server http://127.0.0.1:8000 --replay data/test/sample_capture.pcap
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import signal
import sys
import time
from typing import Any, Dict, Optional

import requests

PROJECT_ROOT = Path(__file__).resolve().parent
SRC_DIR = PROJECT_ROOT / "src"
for p in (str(PROJECT_ROOT), str(SRC_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from live_monitor import BidirectionalFlow, LiveNetworkMonitor, PacketRecord  # noqa: E402
from pcap_extractor import pcap_extractor  # noqa: E402


def post_flow_to_server(
    session: requests.Session,
    server_url: str,
    flow_dict: Dict[str, Any],
    api_key: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Dispatches a reconstructed 78-feature flow to POST /detection/ingest-flow."""
    endpoint = f"{server_url.rstrip('/')}/detection/ingest-flow"
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key

    payload = {
        "source_ip": flow_dict.get("source_ip", "0.0.0.0"),
        "destination_ip": flow_dict.get("destination_ip", "0.0.0.0"),
        "source_port": int(flow_dict.get("source_port", 0)),
        "destination_port": int(flow_dict.get("destination_port", 0)),
        "protocol": flow_dict.get("protocol", "TCP"),
        "packets": int(flow_dict.get("packets", 1)),
        "features": flow_dict.get("features", {}),
    }

    resp = session.post(endpoint, json=payload, headers=headers, timeout=15)
    resp.raise_for_status()
    return resp.json()


def print_event_line(res: Optional[Dict[str, Any]]) -> None:
    if not res or not res.get("event"):
        return
    ev = res["event"]
    tag = "ATTACK" if ev.get("is_attack") else "BENIGN"
    zd = ev.get("zero_day") or {}
    zd_note = " [ZERO-DAY]" if zd.get("is_zero_day") else ""
    ts_raw = str(ev.get('timestamp', ''))
    ts_short = ts_raw[11:19] if len(ts_raw) >= 19 else ts_raw
    print(
        f"[{ts_short}] {tag:6s}{zd_note} "
        f"{ev.get('source_ip')}:{ev.get('source_port')} -> "
        f"{ev.get('destination_ip')}:{ev.get('destination_port')} ({ev.get('protocol')}) | "
        f"Family={ev.get('attack_family')} Risk={ev.get('risk_score')}/100 "
        f"Sev={ev.get('severity')} ({ev.get('inference_latency_ms')} ms)"
    )


def run_pcap_replay(
    pcap_path: Path,
    server_url: str,
    api_key: Optional[str],
    delay_sec: float = 0.2,
) -> None:
    if not pcap_path.exists():
        print(f"[ERROR] PCAP file not found: {pcap_path}")
        sys.exit(1)

    raw_bytes = pcap_path.read_bytes()
    packets = pcap_extractor._extract_packets(raw_bytes, max_packets=20000)
    if not packets:
        print("[WARN] No IPv4 packets found in PCAP.")
        return

    print(f"[SENSOR] Replaying {len(packets)} packets from {pcap_path.name} -> {server_url}")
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

    session = requests.Session()
    for bf in flow_map.values():
        flow_dict = {
            "source_ip": bf.src_ip,
            "destination_ip": bf.dst_ip,
            "source_port": bf.src_port,
            "destination_port": bf.dst_port,
            "protocol": bf.protocol,
            "packets": len(bf.all_packets),
            "features": bf.extract_78_features(),
        }
        try:
            res = post_flow_to_server(session, server_url, flow_dict, api_key=api_key)
            print_event_line(res)
        except Exception as exc:
            print(f"[ERROR] Failed to send flow: {exc}")
        if delay_sec > 0:
            time.sleep(delay_sec)


def run_live_capture(
    server_url: str,
    api_key: Optional[str],
    iface: Optional[str],
    demo_mode: bool = False,
) -> None:
    monitor = LiveNetworkMonitor()
    interfaces = monitor.get_available_interfaces()
    if not interfaces:
        print("[ERROR] No network interfaces detected.")
        sys.exit(1)

    target = iface or interfaces[0].get("guid") or interfaces[0].get("name")
    auth_res = monitor.authorize_interface(target)
    print(f"[SENSOR] Authorized interface: {auth_res['authorized_interface']}")
    print(f"[SENSOR] Streaming flows to: {server_url.rstrip('/')}/detection/ingest-flow")

    session = requests.Session()

    def _on_flow(flow_dict: Dict[str, Any]) -> None:
        try:
            res = post_flow_to_server(session, server_url, flow_dict, api_key=api_key)
            print_event_line(res)
        except Exception as exc:
            print(f"[WARN] Flow upload failed: {exc}")

    running = True

    def _stop_handler(_sig, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, _stop_handler)

    if demo_mode:
        import random
        print("[SENSOR] Running in --demo synthetic stream mode (Ctrl+C to stop)...")
        ports = [80, 443, 22, 8080, 53]
        while running:
            flow = monitor.inject_synthetic_flow(
                src_ip=f"192.168.1.{random.randint(10, 240)}",
                dst_ip="10.0.0.1",
                dst_port=random.choice(ports),
                packet_count=random.randint(6, 16),
            )
            _on_flow(flow)
            time.sleep(1.5)
        return

    start_res = monitor.start_monitoring(target, on_flow_callback=_on_flow)
    if start_res.get("capture_error"):
        print(f"[ERROR] Live packet capture failed: {start_res['capture_error']}")
        print("[HINT] On Windows, install Npcap (https://npcap.com/) with 'WinPcap API-compatible Mode'.")
        print("[HINT] On Linux/EC2, install libpcap and run with sudo or CAP_NET_RAW.")
        print("[HINT] Or run with '--replay data/test/sample_capture.pcap' or '--demo' without Npcap.")
        monitor.stop_monitoring()
        sys.exit(1)

    print("[SENSOR] Live packet sniffing active (Ctrl+C to stop)...")
    try:
        while running:
            time.sleep(1.0)
    finally:
        monitor.stop_monitoring()
        print("[SENSOR] Stopped cleanly.")


def main() -> None:
    parser = argparse.ArgumentParser(description="NetGuard AI Remote Live Network Sensor Agent")
    parser.add_argument("--server", default=os.getenv("NETGUARD_API_URL", "http://127.0.0.1:8000"), help="FastAPI backend URL")
    parser.add_argument("--api-key", default=os.getenv("NETGUARD_API_KEY"), help="Sensor X-API-Key (ng_live_...)")
    parser.add_argument("--iface", default=None, help="Network interface name or GUID to monitor")
    parser.add_argument("--list-interfaces", action="store_true", help="List detected network interfaces and exit")
    parser.add_argument("--replay", default=None, help="Replay a .pcap file live to the server")
    parser.add_argument("--demo", action="store_true", help="Stream synthetic test flows to the server")
    args = parser.parse_args()

    if args.list_interfaces:
        monitor = LiveNetworkMonitor()
        for idx, iface in enumerate(monitor.get_available_interfaces(), 1):
            print(f"{idx:2d}. {iface['name']} | IPv4={iface.get('ipv4')} | {iface.get('description')} | ID={iface['id']}")
        return

    if args.replay:
        run_pcap_replay(Path(args.replay), args.server, args.api_key)
        return

    run_live_capture(args.server, args.api_key, args.iface, demo_mode=args.demo)


if __name__ == "__main__":
    main()
