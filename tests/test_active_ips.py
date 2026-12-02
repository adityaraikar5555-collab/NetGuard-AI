"""
Automated Unit & Integration Tests for NetGuard AI Multi-Layer Active IPS Engine.
Verifies:
1. Strict IP validation & command-injection prevention
2. Anti-lockout immutable & custom allowlist guardrails
3. Persistent SQLite blocklist, hit counting & TTL expiry
4. FastAPI Edge Gatekeeper Middleware (HTTP 403 enforcement & immediate rollback)
5. OS firewall parameterized subprocess execution (mocked safely with shell=False)
6. Confidence-gated autonomous blocking policy
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
from unittest.mock import patch, MagicMock

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PROJECT_ROOT / "src"
for p in (PROJECT_ROOT, SRC_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import database
from fastapi.testclient import TestClient
from frontend.app import app
from src.firewall_enforcer import active_ips, validate_ip_address


@pytest.fixture(autouse=True)
def cleanup_test_ips():
    """Ensures any test IPs are cleanly released after each test."""
    test_ips = [
        "203.0.113.77",
        "203.0.113.88",
        "203.0.113.99",
        "198.51.100.77",
        "198.51.100.88",
    ]
    prev_mode = active_ips.mode
    yield
    active_ips.mode = prev_mode
    for ip in test_ips:
        try:
            active_ips.unblock_ip(ip, actor="TEST_TEARDOWN")
        except Exception:
            pass
    try:
        active_ips.remove_allowlist("203.0.113.88", actor="TEST_TEARDOWN")
    except Exception:
        pass


def test_ip_validation_rejects_injection():
    assert validate_ip_address(" 203.0.113.77 ") == "203.0.113.77"
    assert validate_ip_address("198.51.100.10:8080") == "198.51.100.10"

    for bad in ("203.0.113.1; rm -rf /", "not_an_ip", "$(whoami)", "999.999.1.1", ""):
        with pytest.raises(ValueError):
            validate_ip_address(bad)


def test_immutable_allowlist_anti_lockout():
    for protected_ip in ("127.0.0.1", "::1", "169.254.169.254", "0.0.0.1"):
        res = active_ips.block_ip(protected_ip, reason="Should be blocked by guardrail")
        assert res["blocked"] is False
        assert res["protected"] is True


def test_custom_allowlist_prevents_and_releases_blocks():
    ip = "203.0.113.88"
    res = active_ips.block_ip(ip, reason="Temp suspicious burst")
    assert res["blocked"] is True
    assert active_ips.is_ip_blocked(ip) is not None

    # Adding to allowlist must immediately lift active block and block future bans
    active_ips.add_allowlist(ip, note="VIP Scanner Whitelist", actor="TEST")
    assert active_ips.is_ip_blocked(ip) is None

    res2 = active_ips.block_ip(ip, reason="Retry block")
    assert res2["blocked"] is False
    assert res2["protected"] is True


def test_fastapi_edge_middleware_403_and_unblock():
    client = TestClient(app)
    attacker_ip = "203.0.113.77"

    # 1. Clean before block
    r_before = client.get("/health", headers={"X-Forwarded-For": attacker_ip})
    assert r_before.status_code == 200

    # 2. Block via /ips/block REST endpoint
    r_blk = client.post(
        "/ips/block",
        json={
            "ip_address": attacker_ip,
            "reason": "SYN Flood Test Campaign",
            "attack_type": "DOS_SYN_FLOOD",
            "mitre_id": "T1498.001",
            "risk_score": 98,
            "ttl_seconds": 600,
        },
    )
    assert r_blk.status_code == 200
    assert r_blk.json()["blocked"] is True

    # 3. Verify FastAPI Edge Middleware returns 403 Forbidden for the blocked IP
    r_denied = client.get("/health", headers={"X-Forwarded-For": attacker_ip})
    assert r_denied.status_code == 403
    body = r_denied.json()
    assert body["blocked"] is True
    assert body["ip_address"] == attacker_ip
    assert "Active IPS" in body["detail"]

    # 3b. Verify /ips/probe ASGI endpoint also confirms 403
    r_probe = client.post("/ips/probe", json={"ip_address": attacker_ip})
    assert r_probe.status_code == 200
    assert r_probe.json()["probe_status_code"] == 403
    assert r_probe.json()["probe_body"]["blocked"] is True

    # 4. Verify non-blocked client still gets 200 OK
    clean_ip = "192.0.2.201"
    active_ips.unblock_ip(clean_ip, actor="TEST_PRECLEAN")
    r_clean = client.get("/health", headers={"X-Forwarded-For": clean_ip})
    assert r_clean.status_code == 200

    # 5. Verify blocked_hits counter incremented and persisted in /ips/status
    r_status = client.get("/ips/status")
    assert r_status.status_code == 200
    blocked_rows = r_status.json()["blocked_ips"]
    match = next((x for x in blocked_rows if x["ip_address"] == attacker_ip), None)
    assert match is not None
    assert int(match["blocked_hits"]) >= 1

    # 6. Unblock via /ips/unblock and confirm immediate access restoration
    r_unblk = client.post("/ips/unblock", json={"ip_address": attacker_ip})
    assert r_unblk.status_code == 200
    assert r_unblk.json()["released"] is True

    r_after = client.get("/health", headers={"X-Forwarded-For": attacker_ip})
    assert r_after.status_code == 200


def test_ttl_auto_expiry_reaper():
    ip = "203.0.113.99"
    active_ips.block_ip(ip, reason="Short TTL Ban", ttl_seconds=60)
    assert active_ips.is_ip_blocked(ip) is not None

    # Force expiry timestamp into the past in SQLite and verify reaper unlocks it
    past_iso = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
    with database.get_db_connection() as conn:
        conn.execute("UPDATE blocked_ips SET expires_at = ? WHERE ip_address = ?", (past_iso, ip))

    active_ips.sync_from_db()
    assert active_ips.is_ip_blocked(ip) is None
    rec = database.get_blocked_ip_record(ip)
    assert rec is not None
    assert rec["status"] == "EXPIRED"


def test_os_enforce_safe_subprocess_mock():
    ip = "198.51.100.77"
    mock_proc = MagicMock(returncode=0, stdout="OK", stderr="")
    with patch("src.firewall_enforcer.subprocess.run", return_value=mock_proc) as mock_run:
        res = active_ips.block_ip(ip, reason="OS Drop Test", force_os=True)
        assert res["blocked"] is True
        assert res["os_rule_applied"] is True
        assert mock_run.called
        call_kwargs = mock_run.call_args.kwargs
        assert call_kwargs["shell"] is False
        argv = mock_run.call_args.args[0]
        assert isinstance(argv, list)
        assert any(ip in str(tok) for tok in argv)

        unres = active_ips.unblock_ip(ip, actor="TEST_OS_UNBLOCK")
        assert unres["released"] is True
        assert unres["os_rule_removed"] is True


def test_confidence_gated_auto_block_policy():
    ip = "198.51.100.88"
    # Medium risk below threshold -> review required, not auto-blocked
    res_med = active_ips.evaluate_auto_block({
        "is_attack": True,
        "risk_score": 72,
        "confidence": 0.78,
        "source_ip": ip,
        "attack_family": "PORTSCAN",
    })
    assert res_med["action"] == "REVIEW_REQUIRED"
    assert active_ips.is_ip_blocked(ip) is None

    # Critical high-confidence attack -> auto-blocked
    res_crit = active_ips.evaluate_auto_block({
        "is_attack": True,
        "risk_score": 97,
        "confidence": 0.99,
        "source_ip": ip,
        "attack_family": "DOS_SYN_FLOOD",
        "mitre": {"technique_id": "T1498"},
    })
    assert res_crit["action"] == "AUTO_BLOCKED"
    assert active_ips.is_ip_blocked(ip) is not None


def test_stale_database_module_auto_reloads():
    """Simulates hot-reload where sys.modules['database'] lacks IPS functions before reload."""
    import src.firewall_enforcer as fe
    orig_db = fe.database
    try:
        # Remove attribute on database object temporarily to trigger _db() importlib.reload recovery
        delattr(orig_db, "get_active_blocked_ips")
        assert not hasattr(orig_db, "get_active_blocked_ips")
        rows = active_ips.list_blocked()
        assert isinstance(rows, list)
        assert hasattr(fe.database, "get_active_blocked_ips")
    finally:
        pass
