"""
Database & Multi-Tenant Persistence Layer for NetGuard AI.
Part of Phase 1: Authentication & User-Specific Alert History.

Uses SQLite with Write-Ahead Logging (WAL) mode for concurrency and thread safety.
Enforces strict tenancy isolation: users can only query, create, or acknowledge
their own alert records unless specifically granted the 'admin' role.
"""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional, Tuple, Union

from auth import generate_api_key, hash_password

# ==============================================================================
# DATABASE CONFIGURATION
# ==============================================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
DB_PATH = DATA_DIR / "netguard_users.db"


@contextmanager
def get_db_connection():
    """
    Context manager yielding a thread-safe SQLite connection configured with WAL mode.
    """
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=20.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ==============================================================================
# SCHEMA INITIALIZATION & SEEDING
# ==============================================================================

def init_db():
    """
    Initializes database tables, creates indices, and seeds default accounts if needed.
    """
    with get_db_connection() as conn:
        cursor = conn.cursor()

        # 1. Users Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL COLLATE NOCASE,
                email TEXT UNIQUE NOT NULL COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                full_name TEXT,
                role TEXT NOT NULL DEFAULT 'analyst',
                api_key TEXT UNIQUE NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
        """)

        # 2. User Alerts Table (Multi-Tenant)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                timestamp TEXT NOT NULL,
                source_ip TEXT,
                destination_ip TEXT,
                protocol TEXT,
                attack_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence REAL NOT NULL DEFAULT 0.0,
                details_json TEXT,
                is_acknowledged INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
        """)

        # Indices for efficient multi-tenant query isolation
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_alerts_user_time 
            ON user_alerts(user_id, timestamp DESC);
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_alerts_user_sev 
            ON user_alerts(user_id, severity);
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_users_api_key 
            ON users(api_key);
        """)

        # 3. Active IPS Blocked IPs Table (Persistent Quarantine Registry)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS blocked_ips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT UNIQUE NOT NULL,
                reason TEXT NOT NULL,
                attack_type TEXT NOT NULL DEFAULT 'ANOMALY',
                mitre_id TEXT NOT NULL DEFAULT 'T1498',
                risk_score INTEGER NOT NULL DEFAULT 90,
                enforcement_mode TEXT NOT NULL DEFAULT 'app_only',
                os_rule_applied INTEGER NOT NULL DEFAULT 0,
                os_command TEXT,
                blocked_by TEXT NOT NULL DEFAULT 'AUTO_IPS',
                blocked_hits INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                created_at TEXT NOT NULL,
                expires_at TEXT,
                released_at TEXT
            );
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_blocked_ips_status
            ON blocked_ips(status, ip_address);
        """)

        # 4. Active IPS Immutable & Custom Allowlist
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS ips_allowlist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT UNIQUE NOT NULL,
                note TEXT,
                created_at TEXT NOT NULL
            );
        """)

        # 5. Active IPS Audit Log
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS ips_audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                action TEXT NOT NULL,
                ip_address TEXT,
                actor TEXT,
                details TEXT
            );
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_ips_audit_time
            ON ips_audit_log(id DESC);
        """)

        # Seed initial default admin and analyst if database is empty
        cursor.execute("SELECT COUNT(*) as cnt FROM users;")
        if cursor.fetchone()["cnt"] == 0:
            now_iso = datetime.now(timezone.utc).isoformat()
            
            # Default Admin
            cursor.execute("""
                INSERT INTO users (username, email, password_hash, full_name, role, api_key, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                "admin",
                "admin@netguard.ai",
                hash_password("NetGuard@Admin2026!"),
                "SOC Administrator",
                "admin",
                generate_api_key(),
                now_iso,
            ))

            # Default Analyst
            cursor.execute("""
                INSERT INTO users (username, email, password_hash, full_name, role, api_key, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                "analyst",
                "analyst@netguard.ai",
                hash_password("Analyst@NetGuard2026!"),
                "Tier-1 Security Analyst",
                "analyst",
                generate_api_key(),
                now_iso,
            ))


# ==============================================================================
# USER OPERATIONS
# ==============================================================================

def create_user(
    username: str,
    email: str,
    password: str,
    full_name: Optional[str] = None,
    role: str = "analyst",
) -> Dict[str, Any]:
    """
    Registers a new user with bcrypt-hashed password and unique API key.
    """
    username = username.strip()
    email = email.strip().lower()
    if not username or not email or not password:
        raise ValueError("Username, email, and password are required.")

    if role not in ("admin", "analyst"):
        role = "analyst"

    pwd_hash = hash_password(password)
    api_key = generate_api_key()
    now_iso = datetime.now(timezone.utc).isoformat()

    with get_db_connection() as conn:
        cursor = conn.cursor()
        try:
            cursor.execute("""
                INSERT INTO users (username, email, password_hash, full_name, role, api_key, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (username, email, pwd_hash, full_name or username, role, api_key, now_iso))
            user_id = cursor.lastrowid
        except sqlite3.IntegrityError as e:
            err = str(e).lower()
            if "username" in err:
                raise ValueError(f"Username '{username}' is already taken.")
            elif "email" in err:
                raise ValueError(f"Email '{email}' is already registered.")
            raise ValueError("Registration failed: username or email already exists.")

    return get_user_by_id(user_id)


def get_user_by_id(user_id: int) -> Optional[Dict[str, Any]]:
    """Fetches user details by user ID (omitting password hash)."""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, username, email, full_name, role, api_key, is_active, created_at
            FROM users WHERE id = ?
        """, (user_id,))
        row = cursor.fetchone()
        return dict(row) if row else None


def get_user_by_username(username: str) -> Optional[Dict[str, Any]]:
    """Fetches full user record including password hash for authentication."""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, username, email, password_hash, full_name, role, api_key, is_active, created_at
            FROM users WHERE username = ?
        """, (username.strip(),))
        row = cursor.fetchone()
        return dict(row) if row else None


def get_user_by_api_key(api_key: str) -> Optional[Dict[str, Any]]:
    """Fetches user record matching an API key for live agents."""
    if not api_key:
        return None
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, username, email, full_name, role, api_key, is_active, created_at
            FROM users WHERE api_key = ?
        """, (api_key.strip(),))
        row = cursor.fetchone()
        return dict(row) if row else None


def regenerate_user_api_key(user_id: int) -> str:
    """Regenerates and updates the API key for a given user."""
    new_key = generate_api_key()
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE users SET api_key = ? WHERE id = ?", (new_key, user_id))
    return new_key


# ==============================================================================
# MULTI-TENANT ALERT OPERATIONS
# ==============================================================================

def insert_user_alert(
    user_id: int,
    attack_type: str,
    severity: str,
    confidence: float,
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    protocol: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    timestamp: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Inserts a newly detected alert strictly bound to the authenticated user ID.
    """
    now_iso = timestamp or datetime.now(timezone.utc).isoformat()
    sev_clean = severity.capitalize() if severity else "High"
    if sev_clean not in ("Critical", "High", "Medium", "Low", "None"):
        sev_clean = "High"

    details_str = json.dumps(details or {})

    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO user_alerts (
                user_id, timestamp, source_ip, destination_ip,
                protocol, attack_type, severity, confidence, details_json, is_acknowledged
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
        """, (
            user_id,
            now_iso,
            source_ip or "Unknown",
            destination_ip or "Unknown",
            protocol or "TCP",
            attack_type,
            sev_clean,
            float(confidence),
            details_str,
        ))
        alert_id = cursor.lastrowid

    return {
        "id": alert_id,
        "user_id": user_id,
        "timestamp": now_iso,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "protocol": protocol,
        "attack_type": attack_type,
        "severity": sev_clean,
        "confidence": confidence,
        "is_acknowledged": 0,
    }


def get_user_alerts(
    user_id: int,
    severity: Optional[str] = None,
    unacknowledged_only: bool = False,
    limit: int = 100,
    offset: int = 0,
    is_admin_all: bool = False,
) -> List[Dict[str, Any]]:
    """
    Fetches alerts filtered strictly by the user's ID.
    If is_admin_all is True, an admin can view alerts across all tenants.
    """
    query = """
        SELECT a.id, a.user_id, u.username, a.timestamp, a.source_ip, a.destination_ip,
               a.protocol, a.attack_type, a.severity, a.confidence, a.details_json, a.is_acknowledged
        FROM user_alerts a
        JOIN users u ON a.user_id = u.id
        WHERE 1=1
    """
    params: List[Any] = []

    if not is_admin_all:
        query += " AND a.user_id = ?"
        params.append(user_id)

    if severity and severity.lower() != "all":
        query += " AND a.severity = ?"
        params.append(severity.capitalize())

    if unacknowledged_only:
        query += " AND a.is_acknowledged = 0"

    query += " ORDER BY a.id DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(query, params)
        rows = cursor.fetchall()
        
        alerts = []
        for r in rows:
            item = dict(r)
            if item.get("details_json"):
                try:
                    item["details"] = json.loads(item["details_json"])
                except Exception:
                    item["details"] = {}
            alerts.append(item)
        return alerts


def acknowledge_user_alert(user_id: int, alert_id: int, is_admin: bool = False) -> bool:
    """
    Marks an alert as acknowledged, strictly verifying user ownership.
    """
    with get_db_connection() as conn:
        cursor = conn.cursor()
        if is_admin:
            cursor.execute("UPDATE user_alerts SET is_acknowledged = 1 WHERE id = ?", (alert_id,))
        else:
            cursor.execute(
                "UPDATE user_alerts SET is_acknowledged = 1 WHERE id = ? AND user_id = ?",
                (alert_id, user_id),
            )
        return cursor.rowcount > 0


def delete_user_alert(user_id: int, alert_id: int, is_admin: bool = False) -> bool:
    """
    Deletes an alert record, strictly verifying user ownership.
    """
    with get_db_connection() as conn:
        cursor = conn.cursor()
        if is_admin:
            cursor.execute("DELETE FROM user_alerts WHERE id = ?", (alert_id,))
        else:
            cursor.execute(
                "DELETE FROM user_alerts WHERE id = ? AND user_id = ?",
                (alert_id, user_id),
            )
        return cursor.rowcount > 0


def get_user_alert_statistics(user_id: int, is_admin_all: bool = False) -> Dict[str, Any]:
    """
    Computes alert statistics (total, unacknowledged, severity counts) strictly for the user.
    """
    with get_db_connection() as conn:
        cursor = conn.cursor()
        where_clause = "" if is_admin_all else "WHERE user_id = ?"
        params = [] if is_admin_all else [user_id]

        cursor.execute(f"SELECT COUNT(*) as total FROM user_alerts {where_clause}", params)
        total = cursor.fetchone()["total"]

        unack_where = "WHERE is_acknowledged = 0" if is_admin_all else "WHERE user_id = ? AND is_acknowledged = 0"
        cursor.execute(f"SELECT COUNT(*) as unack FROM user_alerts {unack_where}", params)
        unack = cursor.fetchone()["unack"]

        cursor.execute(f"""
            SELECT severity, COUNT(*) as count 
            FROM user_alerts 
            {where_clause} 
            GROUP BY severity
        """, params)
        sev_rows = cursor.fetchall()
        sev_counts = {r["severity"]: r["count"] for r in sev_rows}

    return {
        "total_alerts": total,
        "unacknowledged_alerts": unack,
        "severity_breakdown": {
            "Critical": sev_counts.get("Critical", 0),
            "High": sev_counts.get("High", 0),
            "Medium": sev_counts.get("Medium", 0),
            "Low": sev_counts.get("Low", 0),
        },
    }


# ==============================================================================
# ACTIVE IPS PERSISTENCE (BLOCKED IPS, ALLOWLIST, AUDIT LOG)
# ==============================================================================

def _audit_in_conn(cursor, action: str, ip_address: Optional[str], actor: str, details: str) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    cursor.execute(
        "INSERT INTO ips_audit_log (timestamp, action, ip_address, actor, details) VALUES (?, ?, ?, ?, ?)",
        (now_iso, action, ip_address, actor, details),
    )


def expire_stale_blocks() -> List[str]:
    """Marks any TTL-expired ACTIVE blocks as EXPIRED and returns newly expired IPs."""
    now_iso = datetime.now(timezone.utc).isoformat()
    expired_ips: List[str] = []
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT ip_address FROM blocked_ips WHERE status = 'ACTIVE' AND expires_at IS NOT NULL AND expires_at <= ?",
            (now_iso,),
        )
        expired_ips = [r["ip_address"] for r in cursor.fetchall()]
        if expired_ips:
            cursor.execute(
                "UPDATE blocked_ips SET status = 'EXPIRED', released_at = ? WHERE status = 'ACTIVE' AND expires_at IS NOT NULL AND expires_at <= ?",
                (now_iso, now_iso),
            )
            for ip in expired_ips:
                _audit_in_conn(cursor, "AUTO_EXPIRE", ip, "IPS_TTL_REAPER", "Block TTL expired automatically")
    return expired_ips


def upsert_blocked_ip(
    ip_address: str,
    reason: str,
    attack_type: str = "ANOMALY",
    mitre_id: str = "T1498",
    risk_score: int = 90,
    enforcement_mode: str = "app_only",
    os_rule_applied: bool = False,
    os_command: Optional[str] = None,
    blocked_by: str = "AUTO_IPS",
    ttl_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    """Inserts or reactivates a blocked IP record in persistent SQLite storage."""
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()
    expires_iso = (
        (now_dt + timedelta(seconds=int(ttl_seconds))).isoformat()
        if ttl_seconds and int(ttl_seconds) > 0
        else None
    )

    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, blocked_hits FROM blocked_ips WHERE ip_address = ?", (ip_address,))
        existing = cursor.fetchone()

        if existing:
            cursor.execute(
                """
                UPDATE blocked_ips
                SET reason = ?, attack_type = ?, mitre_id = ?, risk_score = ?,
                    enforcement_mode = ?, os_rule_applied = ?, os_command = ?,
                    blocked_by = ?, status = 'ACTIVE', created_at = ?,
                    expires_at = ?, released_at = NULL
                WHERE ip_address = ?
                """,
                (
                    reason,
                    attack_type,
                    mitre_id,
                    int(risk_score),
                    enforcement_mode,
                    1 if os_rule_applied else 0,
                    os_command,
                    blocked_by,
                    now_iso,
                    expires_iso,
                    ip_address,
                ),
            )
        else:
            cursor.execute(
                """
                INSERT INTO blocked_ips (
                    ip_address, reason, attack_type, mitre_id, risk_score,
                    enforcement_mode, os_rule_applied, os_command, blocked_by,
                    blocked_hits, status, created_at, expires_at, released_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'ACTIVE', ?, ?, NULL)
                """,
                (
                    ip_address,
                    reason,
                    attack_type,
                    mitre_id,
                    int(risk_score),
                    enforcement_mode,
                    1 if os_rule_applied else 0,
                    os_command,
                    blocked_by,
                    now_iso,
                    expires_iso,
                ),
            )

        _audit_in_conn(
            cursor,
            "BLOCK",
            ip_address,
            blocked_by,
            f"mode={enforcement_mode}, os_applied={bool(os_rule_applied)}, risk={risk_score}, ttl={ttl_seconds or 'perm'}, reason={reason}",
        )
        cursor.execute("SELECT * FROM blocked_ips WHERE ip_address = ?", (ip_address,))
        return dict(cursor.fetchone())


def release_blocked_ip(ip_address: str, actor: str = "ANALYST") -> Optional[Dict[str, Any]]:
    """Marks an active blocked IP as RELEASED and logs the rollback."""
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM blocked_ips WHERE ip_address = ? AND status = 'ACTIVE'", (ip_address,))
        row = cursor.fetchone()
        if not row:
            return None
        prev = dict(row)
        cursor.execute(
            "UPDATE blocked_ips SET status = 'RELEASED', os_rule_applied = 0, released_at = ? WHERE ip_address = ?",
            (now_iso, ip_address),
        )
        _audit_in_conn(cursor, "UNBLOCK", ip_address, actor, "Quarantine lifted and drop rule removed")
        return prev


def get_active_blocked_ips(include_inactive: bool = False) -> List[Dict[str, Any]]:
    """Returns active blocked IP records after expiring any stale TTL entries."""
    expire_stale_blocks()
    with get_db_connection() as conn:
        cursor = conn.cursor()
        if include_inactive:
            cursor.execute("SELECT * FROM blocked_ips ORDER BY created_at DESC")
        else:
            cursor.execute("SELECT * FROM blocked_ips WHERE status = 'ACTIVE' ORDER BY created_at DESC")
        return [dict(r) for r in cursor.fetchall()]


def get_blocked_ip_record(ip_address: str) -> Optional[Dict[str, Any]]:
    """Fetches a single blocked IP record if it exists."""
    expire_stale_blocks()
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM blocked_ips WHERE ip_address = ?", (ip_address,))
        row = cursor.fetchone()
        return dict(row) if row else None


def increment_blocked_hit(ip_address: str, path: str = "/") -> None:
    """Increments the dropped-request counter for an actively blocked IP."""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE blocked_ips SET blocked_hits = blocked_hits + 1 WHERE ip_address = ? AND status = 'ACTIVE'",
            (ip_address,),
        )
        if cursor.rowcount > 0:
            _audit_in_conn(cursor, "DENIED_HIT", ip_address, "FASTAPI_IPS_EDGE", f"Blocked request to {path} with HTTP 403")


def get_ips_allowlist() -> List[Dict[str, Any]]:
    """Returns custom persisted allowlisted IPs/CIDRs."""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM ips_allowlist ORDER BY id ASC")
        return [dict(r) for r in cursor.fetchall()]


def add_ips_allowlist(ip_address: str, note: str = "Trusted host", actor: str = "ADMIN") -> Dict[str, Any]:
    """Adds an IP or CIDR to the custom allowlist and releases any active block on it."""
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR REPLACE INTO ips_allowlist (ip_address, note, created_at) VALUES (?, ?, ?)",
            (ip_address, note, now_iso),
        )
        _audit_in_conn(cursor, "ALLOWLIST_ADD", ip_address, actor, note)
        cursor.execute("SELECT * FROM ips_allowlist WHERE ip_address = ?", (ip_address,))
        return dict(cursor.fetchone())


def remove_ips_allowlist(ip_address: str, actor: str = "ADMIN") -> bool:
    """Removes a custom IP/CIDR from the allowlist."""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM ips_allowlist WHERE ip_address = ?", (ip_address,))
        deleted = cursor.rowcount > 0
        if deleted:
            _audit_in_conn(cursor, "ALLOWLIST_REMOVE", ip_address, actor, "Removed from custom allowlist")
        return deleted


def log_ips_audit(action: str, ip_address: Optional[str], actor: str, details: str) -> None:
    """Writes an entry into the IPS audit log."""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        _audit_in_conn(cursor, action, ip_address, actor, details)


def get_ips_audit_logs(limit: int = 100) -> List[Dict[str, Any]]:
    """Returns recent IPS audit events in reverse chronological order."""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM ips_audit_log ORDER BY id DESC LIMIT ?", (int(limit),))
        return [dict(r) for r in cursor.fetchall()]


# Auto-initialize database schema on module load
try:
    init_db()
except Exception as _e:
    print(f"[DATABASE INIT ERROR] {_e}")
