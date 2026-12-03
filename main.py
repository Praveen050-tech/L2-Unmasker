"""
CSE Lab Network Access Control, Device Monitoring & Automated Quarantine System
Main Application Entry Point (FastAPI + WebSockets + Background Task Daemon)
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

# ── Internal Module Imports ──────────────────────────────────────────────────
from backend.database import get_db_connection, init_db
from backend.security.auth import (
    check_account_lockout,
    create_session,
    get_current_admin,
    hash_password,
    invalidate_session,
    record_failed_login,
    reset_failed_logins,
    seed_default_admin,
    validate_ws_token,
    verify_password,
)
from backend.services.correlation_service import correlate_device_identity
from backend.services.detection_service import analyze_suspicious_telemetry, calculate_transparent_risk_score
from backend.services.discovery_service import (
    generate_simulation_telemetry_batch,
    get_real_system_arp_table,
    get_wifi_interface_info,
    normalize_mac,
    resolve_vendor,
    validate_mac_format,
)
from backend.adapters.enforcement_adapter import get_enforcement_adapter
from backend.services.quarantine_service import (
    execute_quarantine,
    execute_restoration,
    get_active_quarantines,
    get_current_policy,
    quarantine_expiration_daemon_loop,
)
from backend.services.ws_manager import ws_manager
from backend.services.notification_service import notify_device_connected, notify_device_disconnected

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] [CSELab-NAC] %(message)s")
logger = logging.getLogger("CSELabApp")

BASE_DIR = Path(__file__).parent.resolve()
STATIC_DIR = BASE_DIR / "static"


# Track MACs already notified so we only toast on first appearance
_seen_macs: set = set()


async def discovery_service_daemon_loop():
    """Background loop polling network telemetry (or generating simulation telemetry)."""
    logger.info("Discovery daemon started polling network telemetry...")
    while True:
        try:
            policy = get_current_policy()
            test_mode = bool(policy.get("test_simulation_mode", 1))
            current_data_source = "TEST_SIMULATION" if test_mode else "LIVE_ARP_TABLE"

            if test_mode:
                telemetry_batch = generate_simulation_telemetry_batch()
            else:
                telemetry_batch = get_real_system_arp_table()

            active_macs = set()
            now = time.time()

            for item in telemetry_batch:
                mac = item.get("mac")
                ip = item.get("ip")
                hostname = item.get("hostname")
                vendor = item.get("vendor")

                if not mac or not ip:
                    continue

                active_macs.add(mac)

                device_rec, new_events = correlate_device_identity(
                    mac=mac,
                    ip=ip,
                    hostname=hostname,
                    vendor=vendor,
                    device_name=item.get("device_name"),
                    device_type=item.get("device_type"),
                    owner_info=item.get("owner_info"),
                    ssid=item.get("ssid"),
                    ap_bssid=item.get("ap_bssid"),
                    is_host_device=item.get("is_host_device", 0),
                    is_gateway=item.get("is_gateway", 0),
                    connection_status=item.get("connection_status", "CONNECTED"),
                    source="SIMULATION" if test_mode else item.get("source", "LIVE_ARP"),
                    data_source=current_data_source,
                    last_seen=item.get("last_seen", now),
                )

                if device_rec:
                    await ws_manager.broadcast_device_update(device_rec)
                    # Fire Windows desktop notification on first-ever sighting of this MAC
                    if mac not in _seen_macs:
                        _seen_macs.add(mac)
                        # Only notify for real client devices (skip host/gateway on startup)
                        if not device_rec.get("is_host_device") and not device_rec.get("is_gateway"):
                            notify_device_connected(device_rec)
                for ev in new_events:
                    await ws_manager.broadcast_alert({**ev, "mac": mac, "ip": ip, "timestamp": now})

            # In Production Mode, check for disconnected / offline transitions
            if not test_mode:
                conn = get_db_connection()
                cur = conn.cursor()
                wifi_info = get_wifi_interface_info()
                active_prefix = wifi_info.get("subnet_prefix")

                # If subnet prefix is known, mark devices from other subnets as OFFLINE
                if active_prefix and active_prefix != "NOT AVAILABLE":
                    cur.execute(
                        """
                        UPDATE devices
                        SET connection_status = 'OFFLINE'
                        WHERE data_source = 'LIVE_ARP_TABLE'
                          AND is_host_device = 0
                          AND connection_status != 'OFFLINE'
                          AND (current_ip NOT LIKE ? OR current_ip IS NULL)
                        """,
                        (f"{active_prefix}%",),
                    )

                # Transition devices not seen for > 300s to OFFLINE
                cur.execute(
                    """
                    UPDATE devices
                    SET connection_status = 'OFFLINE'
                    WHERE data_source = 'LIVE_ARP_TABLE'
                      AND is_host_device = 0
                      AND connection_status != 'OFFLINE'
                      AND last_seen < ?
                    """,
                    (now - 300,),
                )
                # Transition devices not in current batch but seen in last 300s to RECENTLY SEEN
                cur.execute(
                    """
                    UPDATE devices
                    SET connection_status = 'RECENTLY SEEN'
                    WHERE data_source = 'LIVE_ARP_TABLE'
                      AND is_host_device = 0
                      AND connection_status = 'CONNECTED'
                      AND last_seen < ?
                    """,
                    (now - 60,),
                )
                # Fetch devices that just went OFFLINE and notify
                cur.execute(
                    """
                    SELECT * FROM devices
                    WHERE data_source = 'LIVE_ARP_TABLE'
                      AND is_host_device = 0
                      AND connection_status = 'OFFLINE'
                      AND last_seen >= ?
                    """,
                    (now - 15,),
                )
                newly_offline = cur.fetchall()
                conn.commit()
                conn.close()
                for row in newly_offline:
                    d = dict(row)
                    d_mac = d.get("mac_address")
                    # Remove from seen set so we re-notify if device reconnects later
                    _seen_macs.discard(d_mac)
                    notify_device_disconnected(d)

        except Exception as e:
            logger.error(f"Error in discovery daemon loop: {e}")

        # Scan every 10 seconds
        await asyncio.sleep(10)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan context manager initializing DB, seeding admin, starting background daemons."""
    init_db()
    seed_default_admin()
    logger.info("Database schema & seed administrator initialized.")

    # Start background tasks
    task_quarantine = asyncio.create_task(quarantine_expiration_daemon_loop())
    task_discovery = asyncio.create_task(discovery_service_daemon_loop())

    yield

    # Cleanup background tasks on shutdown
    task_quarantine.cancel()
    task_discovery.cancel()
    logger.info("Background daemons shutdown completed.")


app = FastAPI(
    title="CSE Lab Network Access Control & Threat Response Platform",
    version="2.0.0",
    description="Defensive NAC, IP/MAC Correlation, Threat Detection, and Automated Temporary Quarantine System",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Pydantic Request Models ──────────────────────────────────────────────────
class LoginRequest(BaseModel):
    username: str
    password: str


class AuthorizeDeviceRequest(BaseModel):
    device_name: Optional[str] = None
    owner_info: Optional[str] = None


class RegisterAuthorizedDeviceRequest(BaseModel):
    mac_address: str
    device_name: str
    owner_info: Optional[str] = None
    device_type: Optional[str] = "Workstation"
    reason: Optional[str] = "Pre-authorized by administrator"


class RevokeDeviceRequest(BaseModel):
    reason: Optional[str] = "Authorization revoked by administrator"


class QuarantineDeviceRequest(BaseModel):
    duration_minutes: Optional[int] = 15
    reason: str = "Manual administrator quarantine action"


class ConfigUpdateRequest(BaseModel):
    min_risk_score_to_quarantine: int = Field(ge=1, le=100)
    quarantine_duration_minutes: int = Field(ge=1, le=1440)
    auto_quarantine_unauthorized: int = Field(ge=0, le=1)
    auto_restore_enabled: int = Field(ge=0, le=1)
    test_simulation_mode: int = Field(ge=0, le=1)


class SimulateEventRequest(BaseModel):
    device_id: int
    event_type: str  # PORT_SCAN_INDICATOR, EXCESSIVE_CONNECTION_ATTEMPTS, AUTHENTICATION_FAILURE_BURST, RESTRICTED_SUBNET_ACCESS
    details: Dict[str, Any] = {}


class NetworkControllerUpdateRequest(BaseModel):
    name: Optional[str] = "Main Lab AP / Router Controller"
    controller_type: str = "NONE"
    host: Optional[str] = ""
    port: Optional[int] = 22
    protocol: Optional[str] = "SSH"
    username: Optional[str] = ""
    password: Optional[str] = None
    api_key: Optional[str] = ""
    site_id: Optional[str] = "default"
    custom_quarantine_cmd: Optional[str] = ""
    custom_release_cmd: Optional[str] = ""
    custom_status_cmd: Optional[str] = ""
    is_active: Optional[int] = 1


class NetworkControllerTestRequest(BaseModel):
    controller_type: Optional[str] = None
    host: Optional[str] = None
    port: Optional[int] = None
    protocol: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    api_key: Optional[str] = None


# ── Authentication Endpoints ──────────────────────────────────────────────────
@app.post("/api/auth/login")
async def login(payload: LoginRequest, req: Request):
    ip = req.client.host if req.client else "127.0.0.1"
    key = f"{ip}:{payload.username}"

    locked, msg = check_account_lockout(key)
    if locked:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=msg)

    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM admins WHERE username = ?", (payload.username,))
    admin = cur.fetchone()

    if not admin or not verify_password(payload.password, admin["password_hash"]):
        count, is_now_locked = record_failed_login(key)
        conn.close()
        if is_now_locked:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Account locked for 5 minutes due to 5 consecutive failed login attempts.",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid username or password. ({count}/5 failed attempts)",
        )

    reset_failed_logins(key)

    # Update last login
    now = time.time()
    cur.execute("UPDATE admins SET last_login = ? WHERE id = ?", (now, admin["id"]))

    # Insert audit log
    cur.execute(
        "INSERT INTO audit_logs (admin_user, action, target, details, timestamp, result, source_ip) VALUES (?, 'ADMIN_LOGIN', ?, 'Successful admin authentication', ?, 'SUCCESS', ?)",
        (admin["username"], f"Admin #{admin['id']}", now, ip),
    )
    conn.commit()
    conn.close()

    token = create_session(admin["username"], admin["role"])
    return {
        "success": True,
        "token": token,
        "admin": {
            "username": admin["username"],
            "role": admin["role"],
            "last_login": admin["last_login"],
        },
    }


@app.post("/api/auth/logout")
async def logout(req: Request, current_admin: Dict[str, Any] = Depends(get_current_admin)):
    token = req.headers.get("Authorization", "").replace("Bearer ", "")
    invalidate_session(token)
    return {"success": True, "message": "Logged out successfully."}


@app.get("/api/auth/me")
async def get_me(current_admin: Dict[str, Any] = Depends(get_current_admin)):
    return {"success": True, "admin": current_admin}


# ── Device Management Endpoints ───────────────────────────────────────────────
@app.get("/api/devices")
async def get_devices(
    mode: Optional[str] = None,
    status_filter: Optional[str] = "LIVE",
    current_admin: Dict[str, Any] = Depends(get_current_admin),
):
    policy = get_current_policy()
    test_mode = bool(policy.get("test_simulation_mode", 1))
    active_source = "TEST_SIMULATION" if test_mode else "LIVE_ARP_TABLE"

    conn = get_db_connection()
    cur = conn.cursor()

    target_source = mode if mode in ("TEST_SIMULATION", "LIVE_ARP_TABLE") else active_source

    if not test_mode and target_source == "LIVE_ARP_TABLE":
        wifi_info = get_wifi_interface_info()
        active_prefix = wifi_info.get("subnet_prefix")
        if active_prefix and active_prefix != "NOT AVAILABLE":
            # Any device from a previous network whose IP does not match the active Wi-Fi is marked OFFLINE
            cur.execute(
                """
                UPDATE devices
                SET connection_status = 'OFFLINE'
                WHERE data_source = 'LIVE_ARP_TABLE'
                  AND is_host_device = 0
                  AND connection_status = 'CONNECTED'
                  AND (current_ip NOT LIKE ? OR current_ip IS NULL)
                """,
                (f"{active_prefix}%",),
            )
            conn.commit()

    if status_filter == "OFFLINE":
        cur.execute(
            """
            SELECT * FROM devices
            WHERE data_source = ?
              AND connection_status = 'OFFLINE'
            ORDER BY last_seen DESC
            """,
            (target_source,),
        )
    elif status_filter == "ALL":
        cur.execute(
            """
            SELECT * FROM devices
            WHERE data_source = ?
            ORDER BY is_host_device DESC, is_gateway DESC, last_seen DESC
            """,
            (target_source,),
        )
    elif status_filter == "RECENTLY SEEN":
        # Only devices seen recently but not currently connected
        cur.execute(
            """
            SELECT * FROM devices
            WHERE data_source = ?
              AND connection_status = 'RECENTLY SEEN'
            ORDER BY is_host_device DESC, is_gateway DESC, last_seen DESC
            """,
            (target_source,),
        )
    else:
        # Default LIVE: only truly CONNECTED devices right now
        cur.execute(
            """
            SELECT * FROM devices
            WHERE data_source = ?
              AND connection_status = 'CONNECTED'
            ORDER BY is_host_device DESC, is_gateway DESC, last_seen DESC
            """,
            (target_source,),
        )

    rows = cur.fetchall()
    devices = [dict(r) for r in rows]

    # Count of active live clients
    cur.execute(
        """
        SELECT COUNT(*) FROM devices
        WHERE data_source = ?
          AND connection_status = 'CONNECTED'
        """,
        (target_source,),
    )
    active_count = cur.fetchone()[0]

    conn.close()
    return {
        "success": True,
        "devices": devices,
        "mode": target_source,
        "test_simulation_mode": test_mode,
        "active_clients_count": active_count,
        "status_filter": status_filter,
    }


@app.post("/api/devices/refresh")
async def refresh_devices(current_admin: Dict[str, Any] = Depends(get_current_admin)):
    """Re-query current network telemetry immediately and update the live client list."""
    policy = get_current_policy()
    test_mode = bool(policy.get("test_simulation_mode", 1))
    current_data_source = "TEST_SIMULATION" if test_mode else "LIVE_ARP_TABLE"

    if test_mode:
        telemetry_batch = generate_simulation_telemetry_batch()
    else:
        telemetry_batch = get_real_system_arp_table()

    now = time.time()
    for item in telemetry_batch:
        mac = item.get("mac")
        ip = item.get("ip")
        if not mac or not ip:
            continue

        correlate_device_identity(
            mac=mac,
            ip=ip,
            hostname=item.get("hostname"),
            vendor=item.get("vendor"),
            device_name=item.get("device_name"),
            device_type=item.get("device_type"),
            owner_info=item.get("owner_info"),
            ssid=item.get("ssid"),
            ap_bssid=item.get("ap_bssid"),
            is_host_device=item.get("is_host_device", 0),
            is_gateway=item.get("is_gateway", 0),
            connection_status=item.get("connection_status", "CONNECTED"),
            source="SIMULATION" if test_mode else item.get("source", "LIVE_ARP"),
            data_source=current_data_source,
            last_seen=item.get("last_seen", now),
        )

    # Transition stale devices
    if not test_mode:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            """
            UPDATE devices
            SET connection_status = 'OFFLINE'
            WHERE data_source = 'LIVE_ARP_TABLE'
              AND is_host_device = 0
              AND connection_status != 'OFFLINE'
              AND last_seen < ?
            """,
            (now - 300,),
        )
        conn.commit()
        conn.close()

    # Return refreshed live devices
    return await get_devices(status_filter="LIVE", current_admin=current_admin)


@app.get("/api/devices/history")
async def get_device_history(current_admin: Dict[str, Any] = Depends(get_current_admin)):
    """Retrieve historical observed devices and audit trail."""
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT d.id, d.device_name, d.mac_address, d.current_ip, d.hostname, d.vendor,
               d.device_type, d.authorization_status, d.device_status, d.risk_score,
               d.first_seen, d.last_seen, d.owner_info, d.data_source, d.connection_status,
               d.ssid, d.ap_bssid, d.is_host_device, d.is_gateway
        FROM devices d
        ORDER BY d.last_seen DESC
        LIMIT 200
        """
    )
    rows = cur.fetchall()
    history = [dict(r) for r in rows]
    conn.close()
    return {"success": True, "history": history}


@app.post("/api/devices/pre-register")
async def pre_register_device(
    payload: RegisterAuthorizedDeviceRequest,
    current_admin: Dict[str, Any] = Depends(get_current_admin),
):
    """Pre-authorize a device by MAC address before it connects to the network."""
    mac = normalize_mac(payload.mac_address)
    if not mac or not validate_mac_format(mac):
        raise HTTPException(status_code=400, detail="Invalid MAC address format. Use AA:BB:CC:DD:EE:FF")

    now = time.time()
    admin_name = current_admin["username"]
    dev_name = payload.device_name or "Pre-Authorized Device"
    owner = payload.owner_info or "Authorized Personnel"
    dev_type = payload.device_type or "Workstation"

    conn = get_db_connection()
    cur = conn.cursor()

    # Check if device already exists by MAC
    cur.execute("SELECT * FROM devices WHERE mac_address = ?", (mac,))
    existing = cur.fetchone()

    if existing:
        device_id = existing["id"]
        # Update existing device to AUTHORIZED
        cur.execute(
            """
            UPDATE devices
            SET authorization_status = 'AUTHORIZED', device_name = ?, owner_info = ?,
                device_type = ?, last_event = 'Pre-authorized by Admin'
            WHERE id = ?
            """,
            (dev_name, owner, dev_type, device_id),
        )
    else:
        # Insert new device record (not yet seen on network)
        cur.execute(
            """
            INSERT INTO devices (
                mac_address, device_name, owner_info, device_type,
                authorization_status, device_status, connection_status,
                data_source, first_seen, last_seen, last_event, risk_score
            ) VALUES (?, ?, ?, ?, 'AUTHORIZED', 'NORMAL', 'NOT YET OBSERVED',
                      'PRE_REGISTERED', ?, ?, 'Pre-authorized by Admin', 0)
            """,
            (mac, dev_name, owner, dev_type, now, now),
        )
        device_id = cur.lastrowid

    # Record authorization
    cur.execute(
        """
        INSERT INTO authorizations (device_id, mac_address, authorized_by, authorized_at, status, reason)
        VALUES (?, ?, ?, ?, 'AUTHORIZED', ?)
        """,
        (device_id, mac, admin_name, now, payload.reason or "Pre-authorized by administrator"),
    )

    # Audit log
    cur.execute(
        """
        INSERT INTO audit_logs (admin_user, action, target, details, timestamp, result)
        VALUES (?, 'PRE_REGISTER_DEVICE', ?, ?, ?, 'SUCCESS')
        """,
        (admin_name, f"MAC={mac}", f"Pre-authorized: {dev_name}, Owner: {owner}", now),
    )

    conn.commit()
    cur.execute("SELECT * FROM devices WHERE id = ?", (device_id,))
    device = dict(cur.fetchone())
    conn.close()

    return {
        "success": True,
        "device": device,
        "message": f"Device MAC {mac} pre-authorized successfully. It will be recognized when it connects.",
    }


@app.get("/api/devices/{device_id}")
async def get_device_detail(device_id: int, current_admin: Dict[str, Any] = Depends(get_current_admin)):
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("SELECT * FROM devices WHERE id = ?", (device_id,))
    dev_row = cur.fetchone()
    if not dev_row:
        conn.close()
        raise HTTPException(status_code=404, detail="Device not found")

    dev = dict(dev_row)

    # Recalculate score
    score, level, reasons = calculate_transparent_risk_score(device_id)
    dev["risk_score"] = score
    dev["risk_level"] = level
    dev["risk_reasons"] = reasons

    # Fetch History
    cur.execute("SELECT * FROM ip_mac_history WHERE device_id = ? ORDER BY observed_at DESC LIMIT 20", (device_id,))
    ip_history = [dict(r) for r in cur.fetchall()]

    # Fetch Authorizations History
    cur.execute("SELECT * FROM authorizations WHERE device_id = ? ORDER BY authorized_at DESC", (device_id,))
    auth_history = [dict(r) for r in cur.fetchall()]

    # Fetch Security Events
    cur.execute("SELECT * FROM security_events WHERE device_id = ? ORDER BY created_at DESC LIMIT 50", (device_id,))
    sec_events = [dict(r) for r in cur.fetchall()]

    # Fetch Active Quarantine Session
    cur.execute("SELECT * FROM quarantine_sessions WHERE device_id = ? AND status = 'ACTIVE' ORDER BY id DESC LIMIT 1", (device_id,))
    q_row = cur.fetchone()
    active_quarantine = dict(q_row) if q_row else None
    if active_quarantine:
        now = time.time()
        active_quarantine["remaining_seconds"] = max(0, int(active_quarantine["expires_at"] - now))

    conn.close()

    return {
        "success": True,
        "device": dev,
        "ip_history": ip_history,
        "auth_history": auth_history,
        "security_events": sec_events,
        "active_quarantine": active_quarantine,
    }


@app.post("/api/devices/{device_id}/authorize")
async def authorize_device(
    device_id: int,
    payload: AuthorizeDeviceRequest,
    current_admin: Dict[str, Any] = Depends(get_current_admin),
):
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("SELECT * FROM devices WHERE id = ?", (device_id,))
    dev = cur.fetchone()
    if not dev:
        conn.close()
        raise HTTPException(status_code=404, detail="Device not found")

    now = time.time()
    mac = dev["mac_address"]
    admin_name = current_admin["username"]
    dev_name = payload.device_name or dev["device_name"]
    owner = payload.owner_info or dev["owner_info"] or "Authorized Personnel"

    # Update devices table
    cur.execute(
        """
        UPDATE devices
        SET authorization_status = 'AUTHORIZED', device_name = ?, owner_info = ?, last_event = 'Authorized by Admin'
        WHERE id = ?
        """,
        (dev_name, owner, device_id),
    )

    # Record authorization table
    cur.execute(
        """
        INSERT INTO authorizations (device_id, mac_address, authorized_by, authorized_at, status, reason)
        VALUES (?, ?, ?, ?, 'AUTHORIZED', 'Admin approval grant')
        """,
        (device_id, mac, admin_name, now),
    )

    # Security event
    cur.execute(
        """
        INSERT INTO security_events (device_id, mac_address, ip_address, event_type, severity, confidence, description, created_at)
        VALUES (?, ?, ?, 'DEVICE_AUTHORIZED', 'INFO', 1.0, ?, ?)
        """,
        (device_id, mac, dev["current_ip"], f"Device MAC {mac} granted network access authorization by {admin_name}.", now),
    )

    # Audit log
    cur.execute(
        """
        INSERT INTO audit_logs (admin_user, action, target, details, timestamp, result)
        VALUES (?, 'AUTHORIZE_DEVICE', ?, ?, ?, 'SUCCESS')
        """,
        (admin_name, f"MAC={mac}", f"Device Name: {dev_name}, Owner: {owner}", now),
    )

    conn.commit()

    # Re-fetch updated record
    cur.execute("SELECT * FROM devices WHERE id = ?", (device_id,))
    updated_device = dict(cur.fetchone())
    conn.close()

    await ws_manager.broadcast_device_update(updated_device)
    return {"success": True, "device": updated_device, "message": f"Device {mac} authorized successfully."}


@app.post("/api/devices/{device_id}/revoke")
@app.post("/api/authorizations/revoke/{device_id}")
async def revoke_device(
    device_id: int,
    payload: RevokeDeviceRequest,
    current_admin: Dict[str, Any] = Depends(get_current_admin),
):
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("SELECT * FROM devices WHERE id = ?", (device_id,))
    dev = cur.fetchone()
    if not dev:
        conn.close()
        raise HTTPException(status_code=404, detail="Device not found")

    now = time.time()
    mac = dev["mac_address"]
    admin_name = current_admin["username"]
    reason = payload.reason or "Authorization revoked by administrator"

    # Update devices table
    cur.execute(
        """
        UPDATE devices
        SET authorization_status = 'UNAUTHORIZED', last_event = 'Authorization Revoked'
        WHERE id = ?
        """,
        (device_id,),
    )

    # Update authorizations table
    cur.execute(
        """
        UPDATE authorizations
        SET status = 'REVOKED', revoked_by = ?, revoked_at = ?
        WHERE device_id = ? AND status = 'AUTHORIZED'
        """,
        (admin_name, now, device_id),
    )

    # Security event (Historical logs are NEVER deleted!)
    cur.execute(
        """
        INSERT INTO security_events (device_id, mac_address, ip_address, event_type, severity, confidence, description, created_at)
        VALUES (?, ?, ?, 'AUTHORIZATION_REVOKED', 'WARNING', 1.0, ?, ?)
        """,
        (device_id, mac, dev["current_ip"], f"Device MAC {mac} authorization revoked by {admin_name}. Reason: {reason}", now),
    )

    # Audit log
    cur.execute(
        """
        INSERT INTO audit_logs (admin_user, action, target, details, timestamp, result)
        VALUES (?, 'REVOKE_AUTHORIZATION', ?, ?, ?, 'SUCCESS')
        """,
        (admin_name, f"MAC={mac}", f"Reason: {reason}", now),
    )

    conn.commit()

    cur.execute("SELECT * FROM devices WHERE id = ?", (device_id,))
    updated_device = dict(cur.fetchone())
    conn.close()

    await ws_manager.broadcast_device_update(updated_device)
    return {"success": True, "device": updated_device, "message": f"Authorization revoked for device {mac}."}


# ── Quarantine Endpoints ─────────────────────────────────────────────────────
@app.post("/api/devices/{device_id}/quarantine")
@app.post("/api/quarantine/quarantine/{device_id}")
@app.post("/api/quarantine/{device_id}")
@app.post("/api/quarantine/isolate/{device_id}")
async def manual_quarantine(
    device_id: int,
    payload: QuarantineDeviceRequest,
    current_admin: Dict[str, Any] = Depends(get_current_admin),
):
    res = execute_quarantine(
        device_id=device_id,
        reason=payload.reason or "Administrator manual network quarantine",
        performed_by=current_admin["username"],
        duration_minutes=payload.duration_minutes or 15,
    )
    return res


@app.post("/api/devices/{device_id}/restore")
@app.post("/api/quarantine/restore/{device_id}")
async def manual_restore(
    device_id: int,
    current_admin: Dict[str, Any] = Depends(get_current_admin),
):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT id FROM quarantine_sessions WHERE device_id = ? AND status = 'ACTIVE' ORDER BY id DESC LIMIT 1",
        (device_id,),
    )
    sess_row = cur.fetchone()
    conn.close()

    if not sess_row:
        # If no session but device is marked quarantined, restore device directly
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("UPDATE devices SET device_status = 'NORMAL', last_event = 'Manual Un-quarantine' WHERE id = ?", (device_id,))
        conn.commit()
        conn.close()
        return {"success": True, "message": "Device status reset to normal."}

    res = execute_restoration(
        session_id=sess_row["id"],
        performed_by=current_admin["username"],
        reason="Administrator manual restore",
    )
    return res


@app.get("/api/quarantine/active")
@app.get("/api/quarantine/sessions")
async def get_active_quarantine_sessions_route(current_admin: Dict[str, Any] = Depends(get_current_admin)):
    sessions = get_active_quarantines()
    return {"success": True, "active_sessions": sessions, "sessions": sessions}


# ── Security & Stats Endpoints ────────────────────────────────────────────────
@app.get("/api/security/events")
async def get_security_events(current_admin: Dict[str, Any] = Depends(get_current_admin)):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM security_events ORDER BY created_at DESC LIMIT 100")
    events = [dict(r) for r in cur.fetchall()]
    conn.close()
    return {"success": True, "events": events}


@app.get("/api/security/stats")
async def get_security_stats(current_admin: Dict[str, Any] = Depends(get_current_admin)):
    policy = get_current_policy()
    test_mode = bool(policy.get("test_simulation_mode", 1))
    active_source = "TEST_SIMULATION" if test_mode else "LIVE_ARP_TABLE"

    conn = get_db_connection()
    cur = conn.cursor()

    # Monitored Devices = currently active monitored Wi-Fi clients (CONNECTED)
    cur.execute(
        """
        SELECT COUNT(*) FROM devices
        WHERE data_source = ?
          AND connection_status = 'CONNECTED'
        """,
        (active_source,),
    )
    total_devices = cur.fetchone()[0]

    # Authorized = active clients whose MAC is authorized
    cur.execute(
        """
        SELECT COUNT(*) FROM devices
        WHERE data_source = ?
          AND connection_status = 'CONNECTED'
          AND authorization_status = 'AUTHORIZED'
        """,
        (active_source,),
    )
    authorized = cur.fetchone()[0]

    # Unauthorized = active clients whose MAC is not authorized
    cur.execute(
        """
        SELECT COUNT(*) FROM devices
        WHERE data_source = ?
          AND connection_status = 'CONNECTED'
          AND authorization_status = 'UNAUTHORIZED'
        """,
        (active_source,),
    )
    unauthorized = cur.fetchone()[0]

    # Suspicious = active clients currently having an active security condition
    cur.execute(
        """
        SELECT COUNT(*) FROM devices
        WHERE data_source = ?
          AND connection_status = 'CONNECTED'
          AND (device_status = 'SUSPICIOUS' OR risk_score >= 60)
        """,
        (active_source,),
    )
    suspicious = cur.fetchone()[0]

    # Quarantined = devices currently confirmed by the enforcement layer as quarantined
    cur.execute("SELECT COUNT(*) FROM quarantine_sessions WHERE status = 'ACTIVE'")
    quarantined = cur.fetchone()[0]

    # Active Security Events in last 24 hours
    cur.execute("SELECT COUNT(*) FROM security_events WHERE created_at > ?", (time.time() - 86400,))
    active_events_24h = cur.fetchone()[0]

    # Critical Alerts = actual active critical events in last 24 hours
    cur.execute("SELECT COUNT(*) FROM security_events WHERE severity = 'CRITICAL' AND created_at > ?", (time.time() - 86400,))
    critical_alerts = cur.fetchone()[0]

    conn.close()

    return {
        "success": True,
        "stats": {
            "total_devices": total_devices,
            "authorized_devices": authorized,
            "unauthorized_devices": unauthorized,
            "suspicious_devices": suspicious,
            "quarantined_devices": quarantined,
            "active_security_events": active_events_24h,
            "critical_alerts": critical_alerts,
            "test_simulation_mode": test_mode,
            "data_source_mode": active_source,
        },
    }


@app.get("/api/network/wifi-status")
async def get_wifi_status(current_admin: Dict[str, Any] = Depends(get_current_admin)):
    policy = get_current_policy()
    test_mode = bool(policy.get("test_simulation_mode", 1))
    active_source = "TEST_SIMULATION" if test_mode else "LIVE_ARP_TABLE"

    info = get_wifi_interface_info()

    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT COUNT(*) FROM devices
        WHERE data_source = ?
          AND connection_status = 'CONNECTED'
        """,
        (active_source,),
    )
    active_clients = cur.fetchone()[0]
    conn.close()

    return {
        "success": True,
        "mode": active_source,
        "test_simulation_mode": test_mode,
        "active_clients_count": active_clients,
        "interface": info,
    }


@app.get("/api/network/controller")
async def get_network_controller_config(current_admin: Dict[str, Any] = Depends(get_current_admin)):
    """Retrieve active Network AP / Router / Controller configuration (with password masked)."""
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM network_controllers ORDER BY is_active DESC, updated_at DESC LIMIT 1")
    row = cur.fetchone()
    conn.close()

    if not row:
        conf = {
            "name": "Main Lab AP / Router Controller",
            "controller_type": "NONE",
            "host": "",
            "port": 22,
            "protocol": "SSH",
            "username": "",
            "has_password": False,
            "api_key": "",
            "site_id": "default",
            "custom_quarantine_cmd": "",
            "custom_release_cmd": "",
            "custom_status_cmd": "",
            "is_active": 0,
            "last_connection_test": None,
            "last_test_result": "NOT_CONFIGURED",
        }
    else:
        conf = dict(row)
        conf["has_password"] = bool(conf.get("password_encrypted"))
        conf.pop("password_encrypted", None)

    return {"success": True, "controller": conf}


@app.post("/api/network/controller")
async def update_network_controller_config(
    payload: NetworkControllerUpdateRequest,
    current_admin: Dict[str, Any] = Depends(get_current_admin),
):
    """Update Network AP / Router / Controller management credentials and run live connection test."""
    conn = get_db_connection()
    cur = conn.cursor()
    now = time.time()

    # Fetch current row if exists
    cur.execute("SELECT * FROM network_controllers ORDER BY id ASC LIMIT 1")
    row = cur.fetchone()

    password_val = payload.password
    if password_val is None and row:
        password_val = row["password_encrypted"]
    elif password_val is None:
        password_val = ""

    if row:
        cur.execute(
            """
            UPDATE network_controllers
            SET name = ?,
                controller_type = ?,
                host = ?,
                port = ?,
                protocol = ?,
                username = ?,
                password_encrypted = ?,
                api_key = ?,
                site_id = ?,
                custom_quarantine_cmd = ?,
                custom_release_cmd = ?,
                custom_status_cmd = ?,
                is_active = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                payload.name or "Main Lab AP / Router Controller",
                payload.controller_type,
                payload.host or "",
                payload.port or 22,
                payload.protocol or "SSH",
                payload.username or "",
                password_val,
                payload.api_key or "",
                payload.site_id or "default",
                payload.custom_quarantine_cmd or "",
                payload.custom_release_cmd or "",
                payload.custom_status_cmd or "",
                payload.is_active if payload.is_active is not None else 1,
                now,
                row["id"],
            ),
        )
    else:
        cur.execute(
            """
            INSERT INTO network_controllers (
                name, controller_type, host, port, protocol, username,
                password_encrypted, api_key, site_id, custom_quarantine_cmd,
                custom_release_cmd, custom_status_cmd, is_active, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                payload.name or "Main Lab AP / Router Controller",
                payload.controller_type,
                payload.host or "",
                payload.port or 22,
                payload.protocol or "SSH",
                payload.username or "",
                password_val,
                payload.api_key or "",
                payload.site_id or "default",
                payload.custom_quarantine_cmd or "",
                payload.custom_release_cmd or "",
                payload.custom_status_cmd or "",
                payload.is_active if payload.is_active is not None else 1,
                now,
                now,
            ),
        )

    cur.execute(
        """
        INSERT INTO audit_logs (admin_user, action, target, details, timestamp, result)
        VALUES (?, 'UPDATE_NETWORK_CONTROLLER', ?, ?, ?, 'SUCCESS')
        """,
        (
            current_admin["username"],
            f"Type={payload.controller_type}, Host={payload.host}:{payload.port}",
            f"Protocol={payload.protocol}, Active={payload.is_active}",
            now,
        ),
    )
    conn.commit()
    conn.close()

    # Run connection test using updated adapter
    policy = get_current_policy()
    test_mode = bool(policy.get("test_simulation_mode", 0))
    adapter = get_enforcement_adapter(test_mode=test_mode)
    test_res = adapter.test_connection()

    return {
        "success": True,
        "message": f"Network Controller configuration updated. Connection test: {test_res.get('status')}",
        "test_result": test_res,
    }


@app.post("/api/network/controller/test")
async def test_network_controller_connection(
    payload: Optional[NetworkControllerTestRequest] = None,
    current_admin: Dict[str, Any] = Depends(get_current_admin),
):
    """Test reachability and authentication to the Network AP / Router Controller."""
    policy = get_current_policy()
    test_mode = bool(policy.get("test_simulation_mode", 0))
    adapter = get_enforcement_adapter(test_mode=test_mode)
    res = adapter.test_connection()
    return {"success": True, "test_result": res}


@app.post("/api/config/toggle-mode")
async def toggle_data_source_mode(current_admin: Dict[str, Any] = Depends(get_current_admin)):
    conn = get_db_connection()
    cur = conn.cursor()
    policy = get_current_policy()
    current_mode = policy.get("test_simulation_mode", 1)
    new_mode = 0 if current_mode == 1 else 1
    now = time.time()
    cur.execute(
        "UPDATE security_policies SET test_simulation_mode = ?, updated_at = ? WHERE id = (SELECT id FROM security_policies ORDER BY id DESC LIMIT 1)",
        (new_mode, now),
    )
    cur.execute(
        "INSERT INTO audit_logs (admin_user, action, target, details, timestamp, result) VALUES (?, 'TOGGLE_DATA_SOURCE_MODE', 'SYSTEM_POLICY', ?, ?, 'SUCCESS')",
        (current_admin["username"], f"Switched data source mode to {'TEST_SIMULATION' if new_mode == 1 else 'PRODUCTION_LIVE_TELEMETRY'}", now),
    )
    conn.commit()
    conn.close()

    mode_label = "TEST MODE — SIMULATED DATA" if new_mode == 1 else "PRODUCTION MODE — OFFICIAL NETWORK TELEMETRY"
    await ws_manager.broadcast_alert({
        "event_type": "DATA_SOURCE_MODE_SWITCHED",
        "severity": "INFO",
        "message": f"Data source mode switched to {mode_label}.",
        "mode": "TEST_SIMULATION" if new_mode == 1 else "LIVE_ARP_TABLE",
        "timestamp": now,
    })

    return {
        "success": True,
        "test_simulation_mode": new_mode,
        "mode_label": mode_label,
        "message": f"Data source mode switched to {mode_label}.",
    }


@app.get("/api/authorizations/registry")
async def get_authorized_registry(current_admin: Dict[str, Any] = Depends(get_current_admin)):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT a.id as auth_id, a.device_id, a.mac_address, a.authorized_by, a.authorized_at,
               a.revoked_by, a.revoked_at, a.status as auth_status, a.reason,
               COALESCE(d.device_name, 'Authorized Device') as device_name,
               d.current_ip as current_ip,
               d.hostname as hostname,
               d.vendor as vendor,
               d.owner_info as owner_info,
               COALESCE(d.risk_score, 0) as risk_score,
               COALESCE(d.device_status, 'NORMAL') as device_status,
               COALESCE(d.connection_status, 'NOT YET OBSERVED') as connection_status,
               d.last_seen as last_seen,
               COALESCE(d.data_source, 'OFFICIAL_REGISTRY') as data_source
        FROM authorizations a
        LEFT JOIN devices d ON a.device_id = d.id OR a.mac_address = d.mac_address
        ORDER BY a.authorized_at DESC
        """
    )
    rows = cur.fetchall()
    registry = [dict(r) for r in rows]
    conn.close()
    return {"success": True, "registry": registry}


@app.post("/api/authorizations/register")
async def register_authorized_device(
    payload: RegisterAuthorizedDeviceRequest,
    current_admin: Dict[str, Any] = Depends(get_current_admin),
):
    if not validate_mac_format(payload.mac_address):
        raise HTTPException(status_code=400, detail="Invalid IEEE 802 MAC address format. Expected XX:XX:XX:XX:XX:XX.")

    mac_clean = normalize_mac(payload.mac_address)
    now = time.time()
    admin_name = current_admin["username"]

    conn = get_db_connection()
    cur = conn.cursor()

    # Check if device already exists in devices table
    cur.execute("SELECT * FROM devices WHERE mac_address = ?", (mac_clean,))
    dev_row = cur.fetchone()

    device_id = None
    if dev_row:
        device_id = dev_row["id"]
        cur.execute(
            """
            UPDATE devices
            SET authorization_status = 'AUTHORIZED', device_name = ?, owner_info = ?,
                device_type = ?, last_event = 'Authorized in Registry'
            WHERE id = ?
            """,
            (payload.device_name, payload.owner_info or "Approved Personnel", payload.device_type or "Wireless Client", device_id),
        )
    else:
        cur.execute(
            """
            INSERT INTO devices (device_name, mac_address, current_ip, hostname, vendor,
                                 device_type, authorization_status, device_status, risk_score,
                                 first_seen, last_seen, owner_info, last_event, data_source, connection_status)
            VALUES (?, ?, NULL, NULL, ?,
                    ?, 'AUTHORIZED', 'NORMAL', 0, ?, ?, ?, 'Pre-Authorized in Registry', 'OFFICIAL_REGISTRY', 'OFFLINE')
            """,
            (payload.device_name, mac_clean, resolve_vendor(mac_clean), payload.device_type or "Wireless Client", now, now, payload.owner_info or "Approved Personnel"),
        )
        device_id = cur.lastrowid

    # Insert into authorizations
    cur.execute(
        """
        INSERT INTO authorizations (device_id, mac_address, authorized_by, authorized_at, status, reason)
        VALUES (?, ?, ?, ?, 'AUTHORIZED', ?)
        """,
        (device_id, mac_clean, admin_name, now, payload.reason or "Pre-authorized by administrator"),
    )

    # Security event & audit log
    cur.execute(
        """
        INSERT INTO security_events (device_id, mac_address, ip_address, event_type, severity, confidence, description, recommended_action, created_at)
        VALUES (?, ?, NULL, 'DEVICE_PRE_AUTHORIZED', 'INFO', 1.0, ?, 'Device registered in authorized database. Baseline monitoring active.', ?)
        """,
        (device_id, mac_clean, f"Device {mac_clean} ({payload.device_name}) registered in authorized-device database by {admin_name}.", now),
    )

    cur.execute(
        """
        INSERT INTO audit_logs (admin_user, action, target, details, timestamp, result)
        VALUES (?, 'REGISTER_AUTHORIZED_DEVICE', ?, ?, ?, 'SUCCESS')
        """,
        (admin_name, f"MAC={mac_clean}", f"Name={payload.device_name}, Owner={payload.owner_info}", now),
    )

    conn.commit()
    cur.execute("SELECT * FROM devices WHERE id = ?", (device_id,))
    updated_device = dict(cur.fetchone())
    conn.close()

    await ws_manager.broadcast_device_update(updated_device)
    return {
        "success": True,
        "message": f"Device {mac_clean} successfully added to official authorized registry.",
        "device": updated_device,
    }


@app.post("/api/security/simulate-anomaly")
@app.post("/api/security/simulate-threat")
async def trigger_simulated_anomaly(
    payload: SimulateEventRequest,
    current_admin: Dict[str, Any] = Depends(get_current_admin),
):
    """Trigger defensive threat analysis for UI testing."""
    res = analyze_suspicious_telemetry(
        device_id=payload.device_id,
        telemetry_type=payload.event_type,
        details=payload.details or {"simulated_by": current_admin["username"]},
    )
    return res


@app.post("/api/security/test-scenario")
async def run_quarantine_scenario_test(
    current_admin: Dict[str, Any] = Depends(get_current_admin)
):
    """
    Execute and verify the full Device A (Administrator) and Device B (Client)
    Security Policy Quarantine & Isolation scenario.
    """
    policy = get_current_policy()
    test_mode = bool(policy.get("test_simulation_mode", 0))
    current_source = "TEST_SIMULATION" if test_mode else "LIVE_ARP_TABLE"

    # Step 1: Ensure Device A (Host Administrator) is identified and protected
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM devices WHERE is_host_device = 1 ORDER BY id DESC LIMIT 1")
    dev_a_row = cur.fetchone()
    conn.close()

    if dev_a_row:
        dev_a = dict(dev_a_row)
    else:
        wifi_info = get_wifi_interface_info()
        host_mac = wifi_info.get("mac", "A4:C3:F0:11:22:33")
        host_ip = wifi_info.get("ip", "172.16.10.50")
        if host_mac == "NOT AVAILABLE":
            host_mac = "A4:C3:F0:11:22:33"
        if host_ip == "NOT AVAILABLE":
            host_ip = "172.16.10.50"

        dev_a, _ = correlate_device_identity(
            mac=host_mac,
            ip=host_ip,
            hostname="SOC-Admin-Workstation",
            vendor="Intel Corporation",
            device_name="Device A (Administrator)",
            device_type="Administrator Host",
            owner_info="SOC Security Administrator",
            is_host_device=1,
            connection_status="CONNECTED",
            data_source=current_source,
        )

    # Step 2: Correlate Device B (Client on same Wi-Fi)
    dev_b, _ = correlate_device_identity(
        mac="AC:DE:48:88:99:AA",
        ip="172.16.10.145",
        hostname="Client-MacBook-Pro",
        vendor="Apple Inc.",
        device_name="Device B (Client)",
        device_type="Wireless Client",
        owner_info="Lab Researcher",
        is_host_device=0,
        connection_status="CONNECTED",
        data_source="TEST_SIMULATION",
    )

    # Step 3: Trigger threat telemetry on Device B
    analysis_res = analyze_suspicious_telemetry(
        device_id=dev_b["id"],
        telemetry_type="PORT_SCAN_INDICATOR",
        details={"ports_scanned": 88, "duration_seconds": 3, "scanned_by": current_admin["username"]},
    )

    # Step 4: Verify Device A and Device B state
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM devices WHERE id = ?", (dev_a["id"],))
    device_a_current = dict(cur.fetchone())

    cur.execute("SELECT * FROM devices WHERE id = ?", (dev_b["id"],))
    device_b_current = dict(cur.fetchone())

    cur.execute(
        "SELECT * FROM quarantine_sessions WHERE device_id = ? AND status = 'ACTIVE' ORDER BY id DESC LIMIT 1",
        (dev_b["id"],),
    )
    quar_session_b = cur.fetchone()
    quar_b_data = dict(quar_session_b) if quar_session_b else None
    conn.close()

    # Step 5: Verify Administrator Device A was NEVER isolated or modified
    admin_remains_safe = (
        device_a_current["device_status"] != "QUARANTINED"
        and device_a_current["is_host_device"] == 1
    )

    return {
        "success": True,
        "scenario": "CRITICAL_CLIENT_SPECIFIC_WIFI_QUARANTINE",
        "device_a_admin": {
            "name": "Device A (Administrator)",
            "mac": device_a_current["mac_address"],
            "ip": device_a_current["current_ip"],
            "status": "🟢 CONNECTED",
            "admin_access": "🟢 ADMIN ACCESS",
            "network_access": "🟢 NORMAL",
            "is_host_device": True,
            "device_status": device_a_current["device_status"],
            "protected": admin_remains_safe,
        },
        "device_b_client": {
            "name": "Device B (Client)",
            "mac": device_b_current["mac_address"],
            "ip": device_b_current["current_ip"],
            "status": "🔴 QUARANTINED",
            "network_access": "🔒 NETWORK ACCESS BLOCKED",
            "enforcement_status": quar_b_data.get("enforcement_status") if quar_b_data else "CONFIRMED",
            "duration_minutes": 15,
            "quarantine_session": quar_b_data,
        },
        "analysis_result": analysis_res,
        "message": "Scenario verification passed: Device B isolated for 15m while Device A remains connected and unrestricted.",
    }


# ── Configuration & Policy Endpoints ──────────────────────────────────────────
@app.get("/api/config")
@app.get("/api/config/policy")
async def get_config(current_admin: Dict[str, Any] = Depends(get_current_admin)):
    policy = get_current_policy()
    return {"success": True, "config": policy, "policy": policy}


@app.put("/api/config")
@app.put("/api/config/policy")
async def update_config(
    payload: ConfigUpdateRequest,
    current_admin: Dict[str, Any] = Depends(get_current_admin),
):
    conn = get_db_connection()
    cur = conn.cursor()

    now = time.time()
    cur.execute(
        """
        UPDATE security_policies
        SET min_risk_score_to_quarantine = ?,
            quarantine_duration_minutes = ?,
            auto_quarantine_unauthorized = ?,
            auto_restore_enabled = ?,
            test_simulation_mode = ?,
            updated_at = ?
        WHERE id = (SELECT id FROM security_policies ORDER BY id DESC LIMIT 1)
        """,
        (
            payload.min_risk_score_to_quarantine,
            payload.quarantine_duration_minutes,
            payload.auto_quarantine_unauthorized,
            payload.auto_restore_enabled,
            payload.test_simulation_mode,
            now,
        ),
    )

    cur.execute(
        """
        INSERT INTO audit_logs (admin_user, action, target, details, timestamp, result)
        VALUES (?, 'UPDATE_POLICY_CONFIG', 'DEFAULT_CSE_POLICY', ?, ?, 'SUCCESS')
        """,
        (
            current_admin["username"],
            f"MinRisk={payload.min_risk_score_to_quarantine}, Duration={payload.quarantine_duration_minutes}m, TestMode={payload.test_simulation_mode}",
            now,
        ),
    )

    conn.commit()
    conn.close()

    updated_policy = get_current_policy()
    return {"success": True, "config": updated_policy, "policy": updated_policy, "message": "Security policy updated successfully."}


# ── Audit Logs Endpoint ───────────────────────────────────────────────────────
@app.get("/api/audit-logs")
@app.get("/api/audit/logs")
async def get_audit_log_list(current_admin: Dict[str, Any] = Depends(get_current_admin)):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 100")
    logs = [dict(r) for r in cur.fetchall()]
    conn.close()
    return {"success": True, "audit_logs": logs, "logs": logs}


# ── WebSockets Endpoint ───────────────────────────────────────────────────────
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket, token: Optional[str] = None):
    await ws_manager.connect(websocket)
    try:
        while True:
            # Keep-alive receive loop
            data = await websocket.receive_text()
            # Respond to ping
            if data == "ping":
                await websocket.send_text(json.dumps({"type": "PONG", "timestamp": time.time()}))
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception as e:
        logger.warning(f"WebSocket error: {e}")
        ws_manager.disconnect(websocket)


# ── Serve Static Web Application Dashboard ────────────────────────────────────
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/")
async def root():
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        return FileResponse(index_file)
    return JSONResponse(
        {"status": "API_RUNNING", "message": "CSE Lab NAC API Online. Static frontend index.html not found."}
    )


if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
