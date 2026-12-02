"""
NetGuard AI — Multi-Layer Active IPS & Pluggable OS Firewall Enforcer.
=========================================================================
Transforms NetGuard AI from passive detection into a production-safe,
multi-perimeter Intrusion Prevention System (True IPS):

1. Persistent Policy Store (SQLite WAL `blocked_ips` + `ips_allowlist`)
2. FastAPI Edge Middleware Cache (O(1) HTTP 403 rejection before app logic)
3. Pluggable OS Kernel Firewall Enforcer:
   - Linux (AWS EC2 / Ubuntu): `iptables` (`sudo -n iptables ...`)
   - Windows (Local SOC Host): `New-NetFirewallRule` / `Remove-NetFirewallRule`
4. Anti-Lockout Guardrails:
   - Strict `ipaddress` validation (`shell=False`, zero command injection risk)
   - Immutable core allowlist (loopback, wildcard, host's own IPs, custom allowlist)
   - Auto-TTL expiry reaper & 1-click rollback
   - Confidence-gated autonomous blocking policy (`risk >= 90` & `confidence >= 0.90`)
"""

from __future__ import annotations

from datetime import datetime, timezone
import importlib
import ipaddress
import os
import platform
import shutil
import socket
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

try:
    import database
except Exception:
    try:
        from src import database  # type: ignore
    except Exception:
        database = None  # type: ignore


def _db():
    """Returns database module, auto-reloading if Streamlit cached an older version prior to git pull."""
    global database
    if database is None:
        try:
            import database as _d
            database = _d
        except Exception:
            try:
                from src import database as _d  # type: ignore
                database = _d
            except Exception:
                return None
    if database is not None and not hasattr(database, "get_active_blocked_ips"):
        try:
            database = importlib.reload(database)
            if hasattr(database, "init_db"):
                database.init_db()
        except Exception:
            return None
    return database if (database is not None and hasattr(database, "get_active_blocked_ips")) else None


VALID_MODES = ("app_only", "os_enforce")
IMMUTABLE_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local / AWS EC2 metadata protection
)


def validate_ip_address(ip_str: str) -> str:
    """Validates and normalizes a single IPv4 or IPv6 address (prevents shell injection)."""
    if not ip_str or not isinstance(ip_str, str):
        raise ValueError("IP address must be a non-empty string.")
    cleaned = ip_str.strip()
    # Strip optional port if passed accidentally (e.g. '1.2.3.4:8080')
    if cleaned.count(":") == 1 and "." in cleaned:
        cleaned = cleaned.split(":", 1)[0]
    ip_obj = ipaddress.ip_address(cleaned)
    return str(ip_obj)


def validate_ip_or_cidr(value: str) -> str:
    """Validates and normalizes a single IP or CIDR network."""
    if not value or not isinstance(value, str):
        raise ValueError("IP/CIDR must be a non-empty string.")
    cleaned = value.strip()
    if "/" in cleaned:
        return str(ipaddress.ip_network(cleaned, strict=False))
    return str(ipaddress.ip_address(cleaned))


def _discover_local_host_ips() -> List[str]:
    """Discovers non-loopback IPs bound to this machine to prevent accidental self-lockout."""
    discovered: List[str] = []
    try:
        hostname = socket.gethostname()
        _, _, addrs = socket.gethostbyname_ex(hostname)
        for addr in addrs:
            if addr and addr not in discovered:
                discovered.append(addr)
    except Exception:
        pass
    return discovered


class FirewallEnforcer:
    """
    Production-safe Multi-Layer Active IPS Engine.
    Coordinates SQLite persistence, edge cache, TTL expiry, allowlist protection,
    and optional kernel-level firewall execution.
    """

    def __init__(self):
        self._lock = threading.Lock()
        env_mode = os.getenv("NETGUARD_IPS_MODE", "app_only").strip().lower()
        self.mode: str = env_mode if env_mode in VALID_MODES else "app_only"
        self.auto_block_enabled: bool = os.getenv("NETGUARD_AUTO_IPS", "true").strip().lower() in ("1", "true", "yes", "on")
        self.auto_block_min_risk: int = int(os.getenv("NETGUARD_AUTO_IPS_RISK", "90"))
        self.auto_block_min_conf: float = float(os.getenv("NETGUARD_AUTO_IPS_CONF", "0.90"))
        self.auto_block_ttl_seconds: int = int(os.getenv("NETGUARD_AUTO_IPS_TTL", "1800"))

        self._host_os: str = platform.system().lower()
        self._host_ips: List[str] = _discover_local_host_ips()
        self._env_allowlist: List[str] = [
            x.strip() for x in os.getenv("NETGUARD_IPS_ALLOWLIST", "").split(",") if x.strip()
        ]

        # Fast O(1) cache synced with SQLite: normalized_ip -> record dict
        self._active_cache: Dict[str, Dict[str, Any]] = {}
        self._last_sync_ts: float = 0.0
        self.sync_from_db()

    # --------------------------------------------------------------------------
    # CONFIGURATION & ALLOWLIST GUARDRAILS
    # --------------------------------------------------------------------------

    def set_mode(self, mode: str, actor: str = "ADMIN") -> str:
        """Switches enforcement mode between 'app_only' and 'os_enforce'."""
        normalized = (mode or "").strip().lower()
        if normalized not in VALID_MODES:
            raise ValueError(f"Invalid IPS mode '{mode}'. Choose one of {VALID_MODES}.")
        with self._lock:
            self.mode = normalized
        db = _db()
        if db is not None:
            try:
                db.log_ips_audit("MODE_CHANGE", None, actor, f"Enforcement mode changed to {normalized}")
            except Exception:
                pass
        return self.mode

    def set_auto_policy(
        self,
        enabled: Optional[bool] = None,
        min_risk: Optional[int] = None,
        min_conf: Optional[float] = None,
        ttl_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Updates autonomous blocking thresholds cleanly."""
        with self._lock:
            if enabled is not None:
                self.auto_block_enabled = bool(enabled)
            if min_risk is not None:
                self.auto_block_min_risk = max(50, min(100, int(min_risk)))
            if min_conf is not None:
                self.auto_block_min_conf = max(0.50, min(1.0, float(min_conf)))
            if ttl_seconds is not None:
                self.auto_block_ttl_seconds = max(0, int(ttl_seconds))
        return self.get_policy_config()

    def get_policy_config(self) -> Dict[str, Any]:
        return {
            "mode": self.mode,
            "host_os": self._host_os,
            "os_capable": self.is_os_enforcer_capable(),
            "auto_block_enabled": self.auto_block_enabled,
            "auto_block_min_risk": self.auto_block_min_risk,
            "auto_block_min_conf": self.auto_block_min_conf,
            "auto_block_ttl_seconds": self.auto_block_ttl_seconds,
        }

    def is_os_enforcer_capable(self) -> Dict[str, Any]:
        """Checks whether native OS firewall binaries exist on the host."""
        if "linux" in self._host_os:
            has_iptables = shutil.which("iptables") is not None
            has_ufw = shutil.which("ufw") is not None
            is_root = hasattr(os, "geteuid") and os.geteuid() == 0
            return {
                "platform": "linux",
                "tool": "iptables" if has_iptables else ("ufw" if has_ufw else "none"),
                "binary_found": has_iptables or has_ufw,
                "privileged": is_root,
            }
        if "windows" in self._host_os:
            has_ps = shutil.which("powershell") is not None
            return {
                "platform": "windows",
                "tool": "New-NetFirewallRule",
                "binary_found": has_ps,
                "privileged": False,  # Elevated shell required for actual NetFirewall modification
            }
        return {"platform": self._host_os, "tool": "none", "binary_found": False, "privileged": False}

    def get_allowlist(self) -> Dict[str, Any]:
        """Returns immutable system allowlist and custom persisted allowlist."""
        immutable = [str(net) for net in IMMUTABLE_NETWORKS] + list(self._host_ips) + list(self._env_allowlist)
        custom: List[Dict[str, Any]] = []
        db = _db()
        if db is not None:
            try:
                custom = db.get_ips_allowlist()
            except Exception:
                custom = []
        return {
            "immutable": immutable,
            "custom": custom,
        }

    def is_ip_protected(self, ip_str: str) -> Tuple[bool, str]:
        """Checks whether an IP is protected by immutable or custom allowlist guardrails."""
        norm_ip = validate_ip_address(ip_str)
        ip_obj = ipaddress.ip_address(norm_ip)

        for net in IMMUTABLE_NETWORKS:
            if ip_obj in net:
                return True, f"Immutable system network ({net})"

        for host_ip in self._host_ips:
            try:
                if ip_obj == ipaddress.ip_address(host_ip):
                    return True, f"Local host interface IP ({host_ip})"
            except Exception:
                pass

        for entry in self._env_allowlist:
            try:
                net = ipaddress.ip_network(entry, strict=False)
                if ip_obj in net:
                    return True, f"Environment allowlist ({entry})"
            except Exception:
                pass

        db = _db()
        if db is not None:
            try:
                for row in db.get_ips_allowlist():
                    net = ipaddress.ip_network(row["ip_address"], strict=False)
                    if ip_obj in net:
                        return True, f"Custom allowlist ({row['ip_address']}: {row.get('note', '')})"
            except Exception:
                pass

        return False, ""

    def add_allowlist(self, ip_or_cidr: str, note: str = "Trusted host", actor: str = "ADMIN") -> Dict[str, Any]:
        """Adds an IP/CIDR to allowlist and automatically unblocks matching active blocks."""
        normalized = validate_ip_or_cidr(ip_or_cidr)
        net = ipaddress.ip_network(normalized, strict=False)
        db = _db()
        entry = (
            db.add_ips_allowlist(normalized, note=note, actor=actor)
            if db is not None
            else {"ip_address": normalized, "note": note}
        )
        # Release any currently blocked IP inside this allowlisted range
        for blocked_ip in list(self._active_cache.keys()):
            try:
                if ipaddress.ip_address(blocked_ip) in net:
                    self.unblock_ip(blocked_ip, actor=f"ALLOWLIST:{actor}")
            except Exception:
                pass
        return entry

    def remove_allowlist(self, ip_or_cidr: str, actor: str = "ADMIN") -> bool:
        """Removes a custom entry from the persisted allowlist."""
        normalized = validate_ip_or_cidr(ip_or_cidr)
        db = _db()
        if db is not None:
            return db.remove_ips_allowlist(normalized, actor=actor)
        return False

    # --------------------------------------------------------------------------
    # OS FIREWALL COMMAND SYNTHESIS & SAFE SUBPROCESS EXECUTION
    # --------------------------------------------------------------------------

    def _rule_name(self, norm_ip: str) -> str:
        safe = norm_ip.replace(".", "_").replace(":", "_")
        return f"NetGuard_IPS_{safe}"

    def build_os_commands(self, norm_ip: str) -> Dict[str, Any]:
        """Builds exact parameterized argv lists (no shell string concatenation) and human command previews."""
        tag = self._rule_name(norm_ip)
        if "windows" in self._host_os:
            block_cmd = [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f'New-NetFirewallRule -DisplayName "{tag}" -Direction Inbound -RemoteAddress "{norm_ip}" -Action Block -ErrorAction Stop | Out-Null',
            ]
            unblock_cmd = [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f'Remove-NetFirewallRule -DisplayName "{tag}" -ErrorAction SilentlyContinue',
            ]
            preview_block = f'New-NetFirewallRule -DisplayName "{tag}" -Direction Inbound -RemoteAddress "{norm_ip}" -Action Block'
            preview_unblock = f'Remove-NetFirewallRule -DisplayName "{tag}"'
        else:
            # Linux / macOS default preview uses iptables
            use_sudo = not (hasattr(os, "geteuid") and os.geteuid() == 0)
            prefix = ["sudo", "-n"] if use_sudo else []
            block_cmd = prefix + [
                "iptables", "-I", "INPUT", "1", "-s", norm_ip, "-j", "DROP",
                "-m", "comment", "--comment", tag,
            ]
            unblock_cmd = prefix + [
                "iptables", "-D", "INPUT", "-s", norm_ip, "-j", "DROP",
                "-m", "comment", "--comment", tag,
            ]
            preview_block = " ".join(block_cmd)
            preview_unblock = " ".join(unblock_cmd)

        return {
            "rule_name": tag,
            "block_argv": block_cmd,
            "unblock_argv": unblock_cmd,
            "preview_block": preview_block,
            "preview_unblock": preview_unblock,
        }

    def _run_os_argv(self, argv: List[str]) -> Tuple[bool, str]:
        """Executes an OS firewall argv list safely with shell=False and short timeout."""
        try:
            proc = subprocess.run(
                argv,
                shell=False,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0:
                return True, (proc.stdout or "OK").strip()
            err = (proc.stderr or proc.stdout or f"Exit code {proc.returncode}").strip()
            return False, err
        except FileNotFoundError as exc:
            return False, f"Binary not found: {exc}"
        except subprocess.TimeoutExpired:
            return False, "Firewall command timed out after 5s"
        except Exception as exc:
            return False, str(exc)

    # --------------------------------------------------------------------------
    # SYNC, TTL REAPER & FAST LOOKUP
    # --------------------------------------------------------------------------

    def sync_from_db(self) -> None:
        """Reloads active blocks from SQLite and cleans up any OS rules for TTL-expired IPs."""
        db = _db()
        if db is None:
            return
        try:
            expired_ips = db.expire_stale_blocks()
            for exp_ip in expired_ips:
                # Best-effort OS firewall cleanup if any expired entry had OS enforcement
                if self.mode == "os_enforce":
                    cmds = self.build_os_commands(exp_ip)
                    self._run_os_argv(cmds["unblock_argv"])

            rows = db.get_active_blocked_ips(include_inactive=False)
            new_cache: Dict[str, Dict[str, Any]] = {}
            for r in rows:
                new_cache[r["ip_address"]] = r
            with self._lock:
                self._active_cache = new_cache
                self._last_sync_ts = time.time()
        except Exception as exc:
            print(f"[IPS SYNC WARNING] {exc}")

    def is_ip_blocked(self, ip_str: str) -> Optional[Dict[str, Any]]:
        """
        O(1) hot-path check for FastAPI edge middleware.
        Refreshes expired TTL entries automatically and respects allowlist guardrails.
        """
        try:
            norm_ip = validate_ip_address(ip_str)
        except ValueError:
            return None

        # Never block protected allowlist even if somehow present
        protected, _ = self.is_ip_protected(norm_ip)
        if protected:
            return None

        # Refresh periodically every 5 seconds or check inline TTL
        if time.time() - self._last_sync_ts > 5.0:
            self.sync_from_db()

        with self._lock:
            rec = self._active_cache.get(norm_ip)
            if not rec:
                return None

        # Inline TTL check so expired entries stop blocking instantaneously
        exp_str = rec.get("expires_at")
        if exp_str:
            try:
                exp_dt = datetime.fromisoformat(exp_str)
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if datetime.now(timezone.utc) >= exp_dt:
                    self.sync_from_db()
                    return None
            except Exception:
                pass

        return rec

    def record_blocked_hit(self, ip_str: str, path: str = "/") -> None:
        """Updates blocked hit counter in both cache and persistent DB."""
        try:
            norm_ip = validate_ip_address(ip_str)
        except ValueError:
            return

        with self._lock:
            if norm_ip in self._active_cache:
                self._active_cache[norm_ip]["blocked_hits"] = int(self._active_cache[norm_ip].get("blocked_hits", 0)) + 1

        db = _db()
        if db is not None:
            try:
                db.increment_blocked_hit(norm_ip, path=path)
            except Exception:
                pass

    # --------------------------------------------------------------------------
    # PUBLIC BLOCK / UNBLOCK / AUTO-POLICY OPERATIONS
    # --------------------------------------------------------------------------

    def block_ip(
        self,
        ip_address: str,
        reason: str = "Malicious Network Anomaly",
        attack_type: str = "ANOMALY",
        mitre_id: str = "T1498",
        risk_score: int = 95,
        blocked_by: str = "AUTO_IPS",
        ttl_seconds: Optional[int] = None,
        force_os: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """
        Blocks an attacking IP address across persistent DB, FastAPI edge cache,
        and (when enabled) the host OS firewall.
        """
        norm_ip = validate_ip_address(ip_address)
        protected, guard_reason = self.is_ip_protected(norm_ip)
        if protected:
            return {
                "blocked": False,
                "protected": True,
                "ip_address": norm_ip,
                "message": f"Refused to block protected IP {norm_ip}: {guard_reason}",
            }

        cmds = self.build_os_commands(norm_ip)
        apply_os = self.mode == "os_enforce" if force_os is None else bool(force_os)
        os_applied = False
        os_status_msg = "App Edge Enforcement Active (OS command staged only)"

        if apply_os:
            ok, msg = self._run_os_argv(cmds["block_argv"])
            os_applied = ok
            os_status_msg = f"OS Firewall Enforced: {msg}" if ok else f"OS Firewall fallback to App Edge ({msg})"

        eff_mode = "os_enforce" if os_applied else ("os_enforce_fallback" if apply_os else "app_only")

        db = _db()
        if db is not None:
            record = db.upsert_blocked_ip(
                ip_address=norm_ip,
                reason=reason,
                attack_type=attack_type,
                mitre_id=mitre_id,
                risk_score=risk_score,
                enforcement_mode=eff_mode,
                os_rule_applied=os_applied,
                os_command=cmds["preview_block"],
                blocked_by=blocked_by,
                ttl_seconds=ttl_seconds,
            )
        else:
            record = {
                "ip_address": norm_ip,
                "reason": reason,
                "attack_type": attack_type,
                "mitre_id": mitre_id,
                "risk_score": risk_score,
                "enforcement_mode": eff_mode,
                "os_rule_applied": 1 if os_applied else 0,
                "os_command": cmds["preview_block"],
                "blocked_by": blocked_by,
                "blocked_hits": 0,
                "status": "ACTIVE",
                "created_at": datetime.now(timezone.utc).isoformat(),
                "expires_at": None,
            }

        with self._lock:
            self._active_cache[norm_ip] = record
            self._last_sync_ts = time.time()

        return {
            "blocked": True,
            "protected": False,
            "ip_address": norm_ip,
            "os_rule_applied": os_applied,
            "os_message": os_status_msg,
            "record": record,
        }

    def unblock_ip(self, ip_address: str, actor: str = "ANALYST") -> Dict[str, Any]:
        """Unblocks an IP from DB, edge cache, and deletes any OS firewall drop rule."""
        norm_ip = validate_ip_address(ip_address)
        prev = None
        db = _db()
        if db is not None:
            try:
                prev = db.release_blocked_ip(norm_ip, actor=actor)
            except Exception:
                prev = None

        with self._lock:
            cached = self._active_cache.pop(norm_ip, None)

        existed = prev is not None or cached is not None
        os_removed = False
        had_os_rule = bool((prev or cached or {}).get("os_rule_applied"))

        if had_os_rule or self.mode == "os_enforce":
            cmds = self.build_os_commands(norm_ip)
            ok, _ = self._run_os_argv(cmds["unblock_argv"])
            os_removed = ok

        return {
            "released": existed,
            "ip_address": norm_ip,
            "os_rule_removed": os_removed,
        }

    def evaluate_auto_block(self, detection_event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Confidence-gated autonomous IPS policy:
        Automatically blocks high-confidence critical threats detected by RealTimeDetector
        or Zero-Day Dual Fusion, while respecting anti-lockout guardrails.
        """
        if not self.auto_block_enabled:
            return {"action": "SKIPPED", "reason": "Auto-IPS disabled"}

        is_attack = bool(detection_event.get("is_attack", False))
        if not is_attack:
            return {"action": "SKIPPED", "reason": "Flow classified benign"}

        risk_score = int(detection_event.get("risk_score", 0))
        confidence = float(detection_event.get("confidence", 0.0))
        src_ip = str(detection_event.get("source_ip") or detection_event.get("src_ip") or "").strip()

        if not src_ip or src_ip.lower() in ("unknown", "n/a", "none"):
            return {"action": "SKIPPED", "reason": "No valid source IP in flow telemetry"}

        if risk_score < self.auto_block_min_risk or confidence < self.auto_block_min_conf:
            return {
                "action": "REVIEW_REQUIRED",
                "reason": f"Below autonomous threshold (risk={risk_score} < {self.auto_block_min_risk} or conf={confidence:.2f} < {self.auto_block_min_conf:.2f})",
            }

        mitre = detection_event.get("mitre") or {}
        mitre_id = mitre.get("technique_id", detection_event.get("mitre_id", "T1498"))
        family = detection_event.get("attack_family", "ANOMALY")

        res = self.block_ip(
            ip_address=src_ip,
            reason=f"Autonomous IPS containment: {family} (Risk {risk_score}/100, Conf {confidence*100:.1f}%)",
            attack_type=str(family),
            mitre_id=str(mitre_id),
            risk_score=risk_score,
            blocked_by="AUTO_IPS",
            ttl_seconds=self.auto_block_ttl_seconds if self.auto_block_ttl_seconds > 0 else None,
        )
        return {"action": "AUTO_BLOCKED" if res.get("blocked") else "PROTECTED", **res}

    def list_blocked(self, include_inactive: bool = False) -> List[Dict[str, Any]]:
        """Returns persisted blocked IP records."""
        self.sync_from_db()
        db = _db()
        if db is not None:
            try:
                return db.get_active_blocked_ips(include_inactive=include_inactive)
            except Exception:
                pass
        with self._lock:
            return list(self._active_cache.values())

    def get_status(self) -> Dict[str, Any]:
        """Returns comprehensive IPS status summary and metrics."""
        active = self.list_blocked(include_inactive=False)
        total_hits = sum(int(r.get("blocked_hits", 0)) for r in active)
        os_enforced_count = sum(1 for r in active if r.get("os_rule_applied"))
        return {
            **self.get_policy_config(),
            "active_blocks_count": len(active),
            "os_enforced_count": os_enforced_count,
            "total_blocked_requests": total_hits,
            "allowlist": self.get_allowlist(),
        }

    def get_audit_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        db = _db()
        if db is not None:
            try:
                return db.get_ips_audit_logs(limit=limit)
            except Exception:
                pass
        return []


# Singleton instance
active_ips = FirewallEnforcer()
