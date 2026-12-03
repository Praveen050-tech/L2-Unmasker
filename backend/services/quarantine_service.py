"""
CSE Lab Network Access Control & Device Monitoring System
Automated 15-Minute Temporary Quarantine State Machine & Restoration Daemon
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Dict, List, Optional, Tuple

from backend.adapters.enforcement_adapter import get_enforcement_adapter
from backend.database import get_db_connection
from backend.services.discovery_service import get_wifi_interface_info
from backend.services.ws_manager import ws_manager

logger = logging.getLogger("QuarantineService")


def get_current_policy() -> Dict[str, Any]:
    """Fetch active security policy settings from database."""
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM security_policies ORDER BY id DESC LIMIT 1")
    row = cur.fetchone()
    conn.close()
    if row:
        return dict(row)
    return {
        "min_risk_score_to_quarantine": 70,
        "quarantine_duration_minutes": 15,
        "auto_quarantine_unauthorized": 0,
        "auto_restore_enabled": 1,
        "test_simulation_mode": 0,
    }


def get_active_quarantines() -> List[Dict[str, Any]]:
    """Retrieve all active quarantine sessions with live remaining countdown seconds."""
    conn = get_db_connection()
    cur = conn.cursor()
    now = time.time()

    cur.execute(
        """
        SELECT q.*, d.device_name, d.vendor, d.authorization_status, d.risk_score, d.current_ip as device_ip, d.is_host_device
        FROM quarantine_sessions q
        LEFT JOIN devices d ON q.device_id = d.id
        WHERE q.status = 'ACTIVE'
        ORDER BY q.started_at DESC
        """
    )
    rows = cur.fetchall()
    conn.close()

    sessions: List[Dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        exp = d.get("expires_at") or now
        remaining = max(0, int(exp - now))
        d["remaining_seconds"] = remaining
        d["remaining_formatted"] = f"{remaining // 60:02d}:{remaining % 60:02d}"
        sessions.append(d)

    return sessions


def execute_quarantine(
    device_id: int,
    reason: str,
    performed_by: str = "SYSTEM_POLICY_ENGINE",
    duration_minutes: Optional[int] = None,
) -> Dict[str, Any]:
    """Execute 15-minute temporary quarantine on a device through the Network Enforcement Adapter.

    Strictly protects Device A (Administrator) from quarantine while isolating Device B (Client).
    Preserves the device's authorization status (AUTHORIZED or UNAUTHORIZED).
    Explicitly reports QUARANTINE_FAILED if network controller is not configured.
    """
    policy = get_current_policy()
    if duration_minutes is None:
        duration_minutes = policy.get("quarantine_duration_minutes", 15)

    duration_seconds = duration_minutes * 60
    now = time.time()
    expires_at = now + duration_seconds

    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("SELECT * FROM devices WHERE id = ?", (device_id,))
    dev = cur.fetchone()
    if not dev:
        conn.close()
        return {"success": False, "message": "Device not found"}

    # ── CRITICAL SAFEGUARD: Never isolate the Administrator (Device A) ────────
    if dev["is_host_device"] == 1:
        logger.warning(
            f"[SAFEGUARD] Denied quarantine request for Device A (Host Administrator, ID: {device_id}, MAC: {dev['mac_address']})"
        )
        conn.close()
        return {
            "success": False,
            "detection_success": True,
            "enforcement_success": False,
            "enforcement_status": "ADMINISTRATOR_PROTECTED",
            "state": "NORMAL",
            "message": "CRITICAL SAFEGUARD: Administrator device (Device A) cannot be quarantined.",
        }

    mac = dev["mac_address"]
    ip = dev["current_ip"] or "0.0.0.0"
    auth_status = dev["authorization_status"]

    # Select enforcement adapter based on active test_simulation_mode flag
    test_mode = bool(policy.get("test_simulation_mode", 0))
    adapter = get_enforcement_adapter(test_mode=test_mode)

    # Automatically resolve host MAC and IP for additional protection
    wifi_info = get_wifi_interface_info()
    host_mac = wifi_info.get("mac") if wifi_info.get("mac") != "NOT AVAILABLE" else None
    host_ip = wifi_info.get("ip") if wifi_info.get("ip") != "NOT AVAILABLE" else None

    # Step 1: Temporarily transition device to QUARANTINE_PENDING in database
    cur.execute(
        """
        UPDATE devices
        SET device_status = 'QUARANTINE_PENDING',
            last_event = ?
        WHERE id = ?
        """,
        (f"Quarantine pending verification: {reason}", device_id),
    )
    conn.commit()

    # Step 2: Request enforcement from network adapter
    enforce_result = adapter.quarantine_client(
        mac=mac,
        ip=ip,
        duration_minutes=duration_minutes,
        reason=reason,
        host_mac=host_mac,
        host_ip=host_ip,
    )

    if enforce_result.get("enforcement_status") == "ADMINISTRATOR_PROTECTED":
        cur.execute("UPDATE devices SET device_status = 'NORMAL' WHERE id = ?", (device_id,))
        conn.commit()
        conn.close()
        return {
            "success": False,
            "detection_success": True,
            "enforcement_success": False,
            "enforcement_status": "ADMINISTRATOR_PROTECTED",
            "state": "NORMAL",
            "message": "CRITICAL SAFEGUARD: Administrator device cannot be quarantined.",
        }

    enforce_status_str = enforce_result.get(
        "enforcement_status",
        "CONTROLLER_NOT_CONFIGURED" if not test_mode else "CONFIRMED (SIMULATED)",
    )
    enforce_success = enforce_result.get("enforcement_success", False)
    final_device_status = "QUARANTINED" if enforce_success else "QUARANTINE_FAILED"
    session_status = "ACTIVE" if enforce_success else "FAILED"

    # Step 3: Close / supersede any prior active sessions for this device
    cur.execute(
        """
        UPDATE quarantine_sessions
        SET status = 'SUPERSEDED'
        WHERE device_id = ? AND status = 'ACTIVE'
        """,
        (device_id,),
    )

    # Step 4: Insert Quarantine Session record
    cur.execute(
        """
        INSERT INTO quarantine_sessions (
            device_id, mac_address, ip_address, reason, started_at, duration_seconds,
            expires_at, status, enforcement_result, enforcement_success, performed_by, enforcement_status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            device_id,
            mac,
            ip,
            reason,
            now,
            duration_seconds,
            expires_at if enforce_success else now,
            session_status,
            enforce_result.get("message", "Quarantine state recorded in SOC engine"),
            1 if enforce_success else 0,
            performed_by,
            enforce_status_str,
        ),
    )
    session_id = cur.lastrowid

    # Step 5: Update device status to final_device_status
    cur.execute(
        """
        UPDATE devices
        SET device_status = ?,
            last_event = ?
        WHERE id = ?
        """,
        (
            final_device_status,
            f"{final_device_status} ({duration_minutes}m): {reason}" if enforce_success else f"Quarantine Failed: {enforce_status_str}",
            device_id,
        ),
    )

    # Step 6: Insert Security Event & Audit Log
    event_type = "DEVICE_QUARANTINED" if enforce_success else "DEVICE_QUARANTINE_FAILED"
    severity = "HIGH" if enforce_success else "WARNING"
    rec_action = (
        "Observe isolated client. Access will automatically restore in 15 minutes."
        if enforce_success
        else "Configure Network Router / AP Controller in Security Policy to enable live isolation."
    )

    cur.execute(
        """
        INSERT INTO security_events (
            device_id, mac_address, ip_address, event_type, severity, confidence,
            description, evidence, recommended_action, created_at
        ) VALUES (?, ?, ?, ?, ?, 1.0, ?, ?, ?, ?)
        """,
        (
            device_id,
            mac,
            ip,
            event_type,
            severity,
            f"Device [{auth_status}] {mac} ({ip}) quarantine action: {enforce_status_str}. Reason: {reason}.",
            str(enforce_result),
            rec_action,
            now,
        ),
    )

    cur.execute(
        """
        INSERT INTO audit_logs (admin_user, action, target, details, timestamp, result)
        VALUES (?, 'QUARANTINE_DEVICE', ?, ?, ?, ?)
        """,
        (
            performed_by,
            f"MAC={mac}, IP={ip}",
            f"Duration={duration_minutes}m, Reason={reason}, Status={final_device_status}, Enforcement={enforce_status_str}",
            now,
            "SUCCESS" if enforce_success else "FAILED",
        ),
    )

    conn.commit()

    # Re-fetch session & device data
    cur.execute("SELECT * FROM quarantine_sessions WHERE id = ?", (session_id,))
    session_data = dict(cur.fetchone())
    session_data["remaining_seconds"] = duration_seconds if enforce_success else 0
    session_data["remaining_formatted"] = f"{duration_minutes:02d}:00" if enforce_success else "00:00"

    cur.execute("SELECT * FROM devices WHERE id = ?", (device_id,))
    updated_device = dict(cur.fetchone())
    conn.close()

    # Async WebSocket Broadcast
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(ws_manager.broadcast_quarantine_update(session_data))
        loop.create_task(ws_manager.broadcast_device_update(updated_device))
        loop.create_task(
            ws_manager.broadcast_alert(
                {
                    "event_type": "TEMPORARY_QUARANTINE_ACTIVATED" if enforce_success else "QUARANTINE_ENFORCEMENT_FAILED",
                    "severity": "CRITICAL" if ("Critical" in reason or "High" in reason) and enforce_success else ("HIGH" if enforce_success else "WARNING"),
                    "mac": mac,
                    "ip": ip,
                    "authorization_status": auth_status,
                    "device_status": final_device_status,
                    "message": (
                        f"Device {mac} [{auth_status}] quarantined for {duration_minutes} minutes."
                        if enforce_success
                        else f"Quarantine failed for {mac}: {enforce_result.get('message', enforce_status_str)}"
                    ),
                    "reason": reason,
                    "remaining_seconds": duration_seconds if enforce_success else 0,
                    "enforcement_status": enforce_status_str,
                    "timestamp": now,
                }
            )
        )
    except RuntimeError:
        pass
    except Exception as e:
        logger.warning(f"WebSocket broadcast error during quarantine: {e}")

    return {
        "success": enforce_success,
        "detection_success": True,
        "enforcement_success": enforce_success,
        "status": final_device_status,
        "state": final_device_status,
        "session": session_data,
        "enforcement_result": enforce_result,
        "enforcement_status": enforce_status_str,
        "message": (
            f"Device {mac} placed into {duration_minutes}-minute quarantine. Enforcement: {enforce_status_str}"
            if enforce_success
            else enforce_result.get("message", f"Quarantine failed: {enforce_status_str}")
        ),
    }


def execute_restoration(
    session_id: int,
    performed_by: str = "AUTOMATED_15MIN_EXPIRATION_TIMER",
    reason: str = "Quarantine window expired — restoring network access",
) -> Dict[str, Any]:
    """Restore device access upon 15-minute quarantine timer expiration or manual administrator override."""
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("SELECT * FROM quarantine_sessions WHERE id = ?", (session_id,))
    session = cur.fetchone()
    if not session:
        conn.close()
        return {"success": False, "message": "Quarantine session not found"}

    if session["status"] != "ACTIVE":
        conn.close()
        return {"success": False, "message": f"Session is not active (current status: {session['status']})"}

    device_id = session["device_id"]
    mac = session["mac_address"]
    ip = session["ip_address"]
    now = time.time()

    policy = get_current_policy()
    test_mode = bool(policy.get("test_simulation_mode", 0))
    adapter = get_enforcement_adapter(test_mode=test_mode)

    # 1. Request restoration from network adapter
    restore_result = adapter.release_client(mac=mac, ip=ip)

    # 2. Update quarantine session records for device to RESTORED
    cur.execute(
        """
        UPDATE quarantine_sessions
        SET status = 'RESTORED', restored_at = ?, enforcement_result = ?
        WHERE device_id = ? AND status = 'ACTIVE'
        """,
        (now, restore_result.get("message", "Quarantine released and access restored"), device_id),
    )

    # 3. Reset device_status to NORMAL / RELEASED
    cur.execute(
        "UPDATE devices SET device_status = 'NORMAL', last_event = 'Quarantine Released / Access Restored' WHERE id = ?",
        (device_id,),
    )

    # 4. Insert Security Event & Audit Log
    cur.execute(
        """
        INSERT INTO security_events (
            device_id, mac_address, ip_address, event_type, severity, confidence,
            description, evidence, recommended_action, created_at
        ) VALUES (?, ?, ?, 'QUARANTINE_RELEASED', 'INFO', 1.0, ?, ?, 'Device restored to standard network monitoring baseline.', ?)
        """,
        (
            device_id,
            mac,
            ip,
            f"Device {mac} ({ip}) quarantine released by {performed_by}. Reason: {reason}",
            str(restore_result),
            now,
        ),
    )

    cur.execute(
        """
        INSERT INTO audit_logs (admin_user, action, target, details, timestamp, result)
        VALUES (?, 'RESTORE_QUARANTINE', ?, ?, ?, 'SUCCESS')
        """,
        (
            performed_by,
            f"MAC={mac}, IP={ip}",
            f"Session ID={session_id}, Access restored successfully ({reason})",
            now,
        ),
    )

    conn.commit()

    cur.execute("SELECT * FROM quarantine_sessions WHERE id = ?", (session_id,))
    updated_session = dict(cur.fetchone())
    cur.execute("SELECT * FROM devices WHERE id = ?", (device_id,))
    updated_device = dict(cur.fetchone())
    conn.close()

    # Async WebSocket Broadcast
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(ws_manager.broadcast_quarantine_update(updated_session))
        loop.create_task(ws_manager.broadcast_device_update(updated_device))
        loop.create_task(
            ws_manager.broadcast_alert(
                {
                    "event_type": "QUARANTINE_ACCESS_RESTORED",
                    "severity": "INFO",
                    "mac": mac,
                    "ip": ip,
                    "device_status": "NORMAL",
                    "message": f"Quarantine restriction lifted for device {mac}. Network access restored.",
                    "timestamp": now,
                }
            )
        )
    except RuntimeError:
        pass
    except Exception as e:
        logger.warning(f"WebSocket broadcast error during restoration: {e}")

    return {
        "success": True,
        "status": "NORMAL",
        "state": "RELEASED",
        "session": updated_session,
        "restoration_result": restore_result,
        "message": f"Device {mac} quarantine released. Full network access restored.",
    }


async def quarantine_expiration_daemon_loop():
    """Background asynchronous daemon continuously checking active quarantine timer expirations."""
    logger.info("Quarantine timer daemon started polling active sessions...")
    while True:
        try:
            now = time.time()
            conn = get_db_connection()
            cur = conn.cursor()

            # Find active sessions where expires_at <= current timestamp
            cur.execute(
                "SELECT id, mac_address, ip_address, expires_at FROM quarantine_sessions WHERE status = 'ACTIVE' AND expires_at <= ?",
                (now,),
            )
            expired_sessions = cur.fetchall()
            conn.close()

            for sess in expired_sessions:
                sess_id = sess["id"]
                logger.info(f"Quarantine session #{sess_id} expired. Triggering automated 15m network restoration...")
                execute_restoration(
                    session_id=sess_id,
                    performed_by="AUTOMATED_15MIN_EXPIRATION_TIMER",
                    reason="15-minute quarantine duration completed",
                )

        except Exception as e:
            logger.error(f"Error in quarantine daemon loop: {e}")

        # Poll every 4 seconds
        await asyncio.sleep(4)
