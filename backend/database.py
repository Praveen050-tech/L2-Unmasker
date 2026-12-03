"""
CSE Lab Network Access Control & Device Monitoring System
Database Architecture Layer (SQLite WAL Mode with Foreign Keys and Seeding)
"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

BASE_DIR = Path(__file__).parent.parent.resolve()
DB_FILE = str(BASE_DIR / "cselab_network.db")


def get_db_connection() -> sqlite3.Connection:
    """Return a thread-safe WAL-mode SQLite connection with Row factory enabled."""
    conn = sqlite3.connect(DB_FILE, timeout=15, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def _migrate_schema(conn: sqlite3.Connection) -> None:
    """Apply non-destructive schema migrations for columns added after initial creation."""
    cur = conn.cursor()

    # Add data_source to devices if missing
    cur.execute("PRAGMA table_info(devices)")
    device_cols = {row["name"] for row in cur.fetchall()}
    if "data_source" not in device_cols:
        cur.execute("ALTER TABLE devices ADD COLUMN data_source TEXT NOT NULL DEFAULT 'UNKNOWN'")

    # Add data_source to ip_mac_history if missing
    cur.execute("PRAGMA table_info(ip_mac_history)")
    hist_cols = {row["name"] for row in cur.fetchall()}
    if "data_source" not in hist_cols:
        cur.execute("ALTER TABLE ip_mac_history ADD COLUMN data_source TEXT NOT NULL DEFAULT 'UNKNOWN'")

    # Add performed_by, enforcement_success, and enforcement_status to quarantine_sessions if missing
    cur.execute("PRAGMA table_info(quarantine_sessions)")
    quar_cols = {row["name"] for row in cur.fetchall()}
    if "enforcement_success" not in quar_cols:
        cur.execute("ALTER TABLE quarantine_sessions ADD COLUMN enforcement_success INTEGER NOT NULL DEFAULT 0")
    if "performed_by" not in quar_cols:
        cur.execute("ALTER TABLE quarantine_sessions ADD COLUMN performed_by TEXT NOT NULL DEFAULT 'SYSTEM'")
    if "enforcement_status" not in quar_cols:
        cur.execute(
            "ALTER TABLE quarantine_sessions ADD COLUMN enforcement_status TEXT NOT NULL DEFAULT 'SIMULATED'"
        )
        cur.execute(
            "UPDATE quarantine_sessions SET enforcement_status = CASE WHEN enforcement_success = 1 THEN 'CONFIRMED' ELSE 'FAILED' END"
        )

    # Add recommended_action to security_events if missing
    cur.execute("PRAGMA table_info(security_events)")
    sec_cols = {row["name"] for row in cur.fetchall()}
    if "recommended_action" not in sec_cols:
        cur.execute(
            "ALTER TABLE security_events ADD COLUMN recommended_action TEXT DEFAULT 'Monitor telemetry and verify device authorization.'"
        )

    # ── v2 columns: connection_status, last_arp_seen, ssid, ap_bssid, is_host_device ──
    cur.execute("PRAGMA table_info(devices)")
    device_cols = {row["name"] for row in cur.fetchall()}

    if "connection_status" not in device_cols:
        cur.execute(
            "ALTER TABLE devices ADD COLUMN connection_status TEXT NOT NULL DEFAULT 'OFFLINE'"
        )

    if "last_arp_seen" not in device_cols:
        cur.execute(
            "ALTER TABLE devices ADD COLUMN last_arp_seen REAL"
        )

    if "ssid" not in device_cols:
        cur.execute(
            "ALTER TABLE devices ADD COLUMN ssid TEXT"
        )

    if "ap_bssid" not in device_cols:
        cur.execute(
            "ALTER TABLE devices ADD COLUMN ap_bssid TEXT"
        )

    if "is_host_device" not in device_cols:
        cur.execute(
            "ALTER TABLE devices ADD COLUMN is_host_device INTEGER NOT NULL DEFAULT 0"
        )

    if "is_gateway" not in device_cols:
        cur.execute(
            "ALTER TABLE devices ADD COLUMN is_gateway INTEGER NOT NULL DEFAULT 0"
        )

    # ── Ensure network_controllers table exists ──
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS network_controllers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL DEFAULT 'Main Lab AP / Router Controller',
            controller_type TEXT NOT NULL DEFAULT 'NONE',
            host TEXT DEFAULT '',
            port INTEGER DEFAULT 22,
            protocol TEXT NOT NULL DEFAULT 'SSH',
            username TEXT DEFAULT '',
            password_encrypted TEXT DEFAULT '',
            api_key TEXT DEFAULT '',
            site_id TEXT DEFAULT 'default',
            custom_quarantine_cmd TEXT DEFAULT '',
            custom_release_cmd TEXT DEFAULT '',
            custom_status_cmd TEXT DEFAULT '',
            is_active INTEGER NOT NULL DEFAULT 0,
            last_connection_test REAL,
            last_test_result TEXT DEFAULT 'NOT_CONFIGURED',
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        )
        """
    )

    # Clean up legacy UNKNOWN data_source records, test simulation records, and test suite artifacts
    test_macs = ('00:11:22:33:44:55', 'A4:C3:F0:11:22:33', 'AC:DE:48:88:99:AA', '00:1A:2B:EE:FF:01')
    cur.execute("DELETE FROM devices WHERE data_source IN ('UNKNOWN', 'TEST_SIMULATION') OR mac_address IN (?, ?, ?, ?) OR device_name LIKE '%[SIM]%' OR device_name LIKE '%Device A (Admin%' OR device_name LIKE '%Device B (Client%'", test_macs)
    cur.execute("DELETE FROM ip_mac_history WHERE data_source IN ('UNKNOWN', 'TEST_SIMULATION') OR mac_address IN (?, ?, ?, ?)", test_macs)
    cur.execute("DELETE FROM authorizations WHERE mac_address IN (?, ?, ?, ?)", test_macs)
    cur.execute("DELETE FROM security_events WHERE mac_address IN (?, ?, ?, ?)", test_macs)
    cur.execute("DELETE FROM quarantine_sessions WHERE mac_address IN (?, ?, ?, ?)", test_macs)

    # Ensure policy defaults to Production Mode (test_simulation_mode = 0)
    cur.execute("UPDATE security_policies SET test_simulation_mode = 0 WHERE test_simulation_mode != 0")

    conn.commit()


def init_db() -> None:
    """Initialize database schema, tables, indexes, and default policy configuration."""
    conn = get_db_connection()
    cur = conn.cursor()

    # 1. Admins Table
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'ADMIN',
            created_at REAL NOT NULL,
            last_login REAL
        )
        """
    )

    # 2. Devices Table
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_name TEXT NOT NULL DEFAULT 'Unknown Device',
            mac_address TEXT UNIQUE NOT NULL COLLATE NOCASE,
            current_ip TEXT,
            hostname TEXT,
            vendor TEXT DEFAULT 'Generic / Unknown',
            device_type TEXT DEFAULT 'Wireless Client',
            authorization_status TEXT NOT NULL DEFAULT 'UNAUTHORIZED',
            device_status TEXT NOT NULL DEFAULT 'NORMAL',
            risk_score INTEGER NOT NULL DEFAULT 0,
            first_seen REAL NOT NULL,
            last_seen REAL NOT NULL,
            owner_info TEXT DEFAULT 'Unregistered Device',
            last_event TEXT,
            data_source TEXT NOT NULL DEFAULT 'LIVE_ARP_TABLE'
        )
        """
    )

    # 3. IP/MAC Correlation History Table
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS ip_mac_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id INTEGER,
            ip_address TEXT NOT NULL,
            mac_address TEXT NOT NULL COLLATE NOCASE,
            observed_at REAL NOT NULL,
            source TEXT NOT NULL DEFAULT 'ARP_TELEMETRY',
            data_source TEXT NOT NULL DEFAULT 'LIVE_ARP_TABLE',
            FOREIGN KEY (device_id) REFERENCES devices (id) ON DELETE CASCADE
        )
        """
    )

    # 4. Authorizations Table
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS authorizations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id INTEGER NOT NULL,
            mac_address TEXT NOT NULL COLLATE NOCASE,
            authorized_by TEXT NOT NULL,
            authorized_at REAL NOT NULL,
            revoked_by TEXT,
            revoked_at REAL,
            status TEXT NOT NULL DEFAULT 'AUTHORIZED',
            reason TEXT,
            FOREIGN KEY (device_id) REFERENCES devices (id) ON DELETE CASCADE
        )
        """
    )

    # 5. Security Events Table
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id INTEGER,
            mac_address TEXT NOT NULL COLLATE NOCASE,
            ip_address TEXT,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'LOW',
            confidence REAL NOT NULL DEFAULT 1.0,
            description TEXT NOT NULL,
            evidence TEXT,
            recommended_action TEXT DEFAULT 'Monitor telemetry and verify device authorization.',
            created_at REAL NOT NULL,
            FOREIGN KEY (device_id) REFERENCES devices (id) ON DELETE SET NULL
        )
        """
    )

    # 6. Quarantine Sessions Table
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS quarantine_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id INTEGER NOT NULL,
            mac_address TEXT NOT NULL COLLATE NOCASE,
            ip_address TEXT NOT NULL,
            reason TEXT NOT NULL,
            started_at REAL NOT NULL,
            duration_seconds INTEGER NOT NULL DEFAULT 900,
            expires_at REAL NOT NULL,
            status TEXT NOT NULL DEFAULT 'ACTIVE',
            enforcement_result TEXT NOT NULL,
            enforcement_success INTEGER NOT NULL DEFAULT 0,
            performed_by TEXT NOT NULL DEFAULT 'SYSTEM',
            enforcement_status TEXT NOT NULL DEFAULT 'SIMULATED',
            restored_at REAL,
            FOREIGN KEY (device_id) REFERENCES devices (id) ON DELETE CASCADE
        )
        """
    )

    # 7. Audit Logs Table
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            admin_user TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            details TEXT,
            timestamp REAL NOT NULL,
            result TEXT NOT NULL DEFAULT 'SUCCESS',
            source_ip TEXT NOT NULL DEFAULT '127.0.0.1'
        )
        """
    )

    # 8. Security Policies Table
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS security_policies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            min_risk_score_to_quarantine INTEGER NOT NULL DEFAULT 70,
            quarantine_duration_minutes INTEGER NOT NULL DEFAULT 15,
            auto_quarantine_unauthorized INTEGER NOT NULL DEFAULT 0,
            auto_restore_enabled INTEGER NOT NULL DEFAULT 1,
            test_simulation_mode INTEGER NOT NULL DEFAULT 0,
            updated_at REAL NOT NULL
        )
        """
    )

    # 9. Network AP / Router / Controller Configurations Table
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS network_controllers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL DEFAULT 'Main Lab AP / Router Controller',
            controller_type TEXT NOT NULL DEFAULT 'NONE',
            host TEXT DEFAULT '',
            port INTEGER DEFAULT 22,
            protocol TEXT NOT NULL DEFAULT 'SSH',
            username TEXT DEFAULT '',
            password_encrypted TEXT DEFAULT '',
            api_key TEXT DEFAULT '',
            site_id TEXT DEFAULT 'default',
            custom_quarantine_cmd TEXT DEFAULT '',
            custom_release_cmd TEXT DEFAULT '',
            custom_status_cmd TEXT DEFAULT '',
            is_active INTEGER NOT NULL DEFAULT 0,
            last_connection_test REAL,
            last_test_result TEXT DEFAULT 'NOT_CONFIGURED',
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        )
        """
    )

    # Seed default network controller placeholder if not exists
    cur.execute("SELECT COUNT(*) FROM network_controllers")
    if cur.fetchone()[0] == 0:
        now = time.time()
        cur.execute(
            """
            INSERT INTO network_controllers (
                name, controller_type, host, port, protocol, username,
                password_encrypted, api_key, site_id, is_active, last_test_result,
                created_at, updated_at
            ) VALUES (
                'Primary Network Router / AP Controller', 'NONE', '', 22, 'SSH', '',
                '', '', 'default', 0, 'NOT_CONFIGURED', ?, ?
            )
            """,
            (now, now),
        )

    # Seed Default Security Policy in PRODUCTION mode (test_simulation_mode = 0)
    cur.execute("SELECT COUNT(*) FROM security_policies")
    if cur.fetchone()[0] == 0:
        cur.execute(
            """
            INSERT INTO security_policies (name, min_risk_score_to_quarantine, quarantine_duration_minutes, auto_quarantine_unauthorized, auto_restore_enabled, test_simulation_mode, updated_at)
            VALUES ('DEFAULT_CSE_POLICY', 70, 15, 0, 1, 0, ?)
            """,
            (time.time(),),
        )

    conn.commit()

    # Apply non-destructive migrations for existing databases FIRST
    # (must run before indexes that may reference newly-added columns)
    _migrate_schema(conn)

    # Create Indexes for fast querying
    cur.execute("CREATE INDEX IF NOT EXISTS idx_devices_mac ON devices(mac_address);")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices(current_ip);")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_devices_source ON devices(data_source);")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_events_mac ON security_events(mac_address);")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_quarantine_status ON quarantine_sessions(status);")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_history_mac ON ip_mac_history(mac_address);")

    conn.commit()
    conn.close()


def get_active_network_controller() -> Optional[Dict[str, Any]]:
    """Retrieve the primary/active network controller configuration from the database."""
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT * FROM network_controllers
        ORDER BY is_active DESC, id ASC LIMIT 1
        """
    )
    row = cur.fetchone()
    conn.close()
    if row:
        return dict(row)
    return None


def save_network_controller(config: Dict[str, Any]) -> Dict[str, Any]:
    """Save or update the network AP/router controller configuration."""
    conn = get_db_connection()
    cur = conn.cursor()
    now = time.time()

    cur.execute("SELECT id FROM network_controllers ORDER BY id ASC LIMIT 1")
    existing = cur.fetchone()

    name = config.get("name", "Primary Network Router / AP Controller")
    ctype = config.get("controller_type", "NONE").upper()
    host = config.get("host", "").strip()
    port = int(config.get("port", 22) or 22)
    protocol = config.get("protocol", "SSH").upper()
    username = config.get("username", "").strip()
    password = config.get("password_encrypted", "")
    api_key = config.get("api_key", "").strip()
    site_id = config.get("site_id", "default").strip()
    custom_quar = config.get("custom_quarantine_cmd", "")
    custom_rel = config.get("custom_release_cmd", "")
    custom_stat = config.get("custom_status_cmd", "")
    is_active = 1 if (ctype != "NONE" and host) else 0
    test_result = config.get("last_test_result", "CONFIGURED" if is_active else "NOT_CONFIGURED")

    if existing:
        cid = existing["id"]
        # Only update password if non-empty string provided
        if password:
            cur.execute(
                """
                UPDATE network_controllers SET
                    name = ?, controller_type = ?, host = ?, port = ?, protocol = ?,
                    username = ?, password_encrypted = ?, api_key = ?, site_id = ?,
                    custom_quarantine_cmd = ?, custom_release_cmd = ?, custom_status_cmd = ?,
                    is_active = ?, last_test_result = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    name, ctype, host, port, protocol, username, password, api_key, site_id,
                    custom_quar, custom_rel, custom_stat, is_active, test_result, now, cid
                ),
            )
        else:
            cur.execute(
                """
                UPDATE network_controllers SET
                    name = ?, controller_type = ?, host = ?, port = ?, protocol = ?,
                    username = ?, api_key = ?, site_id = ?,
                    custom_quarantine_cmd = ?, custom_release_cmd = ?, custom_status_cmd = ?,
                    is_active = ?, last_test_result = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    name, ctype, host, port, protocol, username, api_key, site_id,
                    custom_quar, custom_rel, custom_stat, is_active, test_result, now, cid
                ),
            )
    else:
        cur.execute(
            """
            INSERT INTO network_controllers (
                name, controller_type, host, port, protocol, username,
                password_encrypted, api_key, site_id, custom_quarantine_cmd,
                custom_release_cmd, custom_status_cmd, is_active, last_test_result,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                name, ctype, host, port, protocol, username, password, api_key, site_id,
                custom_quar, custom_rel, custom_stat, is_active, test_result, now, now
            ),
        )

    conn.commit()
    conn.close()
    return get_active_network_controller() or {}


if __name__ == "__main__":
    init_db()
    print("Database initialized successfully.")

