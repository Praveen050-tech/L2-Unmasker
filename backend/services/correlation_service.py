"""
CSE Lab Network Access Control & Device Monitoring System
Device Identity Correlation & IP/MAC Spoofing Anomaly Detection Engine

Rules:
- Production Mode (data_source='LIVE_ARP_TABLE'): only processes real telemetry.
- Test Mode (data_source='TEST_SIMULATION'): only processes simulated telemetry.
- Cross-mode data is silently segregated to prevent contamination of the device registry.
- Stores and maintains authoritative connection status (CONNECTED, RECENTLY SEEN, OFFLINE),
  monitored Wi-Fi SSID, AP BSSID, Host status, and Gateway status.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any, Dict, List, Optional, Tuple

from backend.database import get_db_connection
from backend.services.discovery_service import normalize_mac, resolve_vendor, validate_mac_format

logger = logging.getLogger("CorrelationEngine")


def correlate_device_identity(
    mac: str,
    ip: str,
    hostname: Optional[str] = None,
    vendor: Optional[str] = None,
    device_name: Optional[str] = None,
    device_type: Optional[str] = None,
    owner_info: Optional[str] = None,
    ssid: Optional[str] = None,
    ap_bssid: Optional[str] = None,
    is_host_device: int = 0,
    is_gateway: int = 0,
    connection_status: str = "CONNECTED",
    source: str = "ARP_TELEMETRY",
    data_source: str = "LIVE_ARP_TABLE",
    last_seen: Optional[float] = None,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """
    Correlate Layer-2 MAC address and Layer-3 IP address observations.

    Updates the device table, inserts IP/MAC history, and evaluates identity
    anomalies. Returns (device_record, generated_security_events).
    """
    if not validate_mac_format(mac):
        logger.warning(f"Invalid MAC address format observed: {mac}")
        return {}, []

    mac_clean = normalize_mac(mac)
    now = last_seen or time.time()
    generated_events: List[Dict[str, Any]] = []

    conn = get_db_connection()
    cur = conn.cursor()

    # Check if MAC has an active authorization in registry
    cur.execute(
        "SELECT * FROM authorizations WHERE mac_address = ? AND status = 'AUTHORIZED' ORDER BY id DESC LIMIT 1",
        (mac_clean,),
    )
    auth_reg_row = cur.fetchone()
    is_pre_authorized = auth_reg_row is not None

    # 1. Fetch existing device by MAC
    cur.execute("SELECT * FROM devices WHERE mac_address = ?", (mac_clean,))
    device_row = cur.fetchone()

    # ── Cross-mode contamination guard ────────────────────────────────────────
    if device_row is not None:
        existing_source = device_row["data_source"]
        if existing_source not in ("UNKNOWN", data_source, "OFFICIAL_REGISTRY"):
            logger.debug(
                f"Skipping {mac_clean}: existing record is {existing_source}, "
                f"current telemetry is {data_source}. Mode mismatch."
            )
            updated_device = dict(device_row)
            conn.close()
            return updated_device, []
    # ─────────────────────────────────────────────────────────────────────────

    # 2. Fetch existing devices sharing the same IP (Duplicate IP Detection)
    cur.execute(
        "SELECT * FROM devices WHERE current_ip = ? AND mac_address != ?",
        (ip, mac_clean),
    )
    ip_conflict_rows = cur.fetchall()

    device_id: Optional[int] = None
    default_dev_name = device_name or (
        f"Monitoring Host ({hostname or 'Local'})" if is_host_device
        else f"Wi-Fi AP Router ({ssid or 'Gateway'})" if is_gateway
        else "Unknown Device"
    )
    default_owner = owner_info or (
        "SOC Administrator (This Host)" if is_host_device
        else "Infrastructure / Access Point" if is_gateway
        else "Unregistered Device"
    )
    default_type = device_type or (
        "Monitoring Host" if is_host_device
        else "Gateway / Access Point" if is_gateway
        else "Wireless Client"
    )

    if device_row is None:
        # ── NEW DEVICE DISCOVERY ──────────────────────────────────────────────
        vendor_resolved = vendor or resolve_vendor(mac_clean)
        initial_auth = "AUTHORIZED" if is_pre_authorized else ("AUTHORIZED" if is_host_device else "UNAUTHORIZED")
        initial_risk = 0 if (is_pre_authorized or is_host_device) else 15

        cur.execute(
            """
            INSERT INTO devices (device_name, mac_address, current_ip, hostname, vendor,
                                 device_type, owner_info, authorization_status, device_status,
                                 risk_score, first_seen, last_seen, last_event, data_source,
                                 connection_status, ssid, ap_bssid, is_host_device, is_gateway)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'NORMAL', ?, ?, ?, 'New Device Discovered', ?, ?, ?, ?, ?, ?)
            """,
            (
                default_dev_name,
                mac_clean,
                ip,
                hostname,
                vendor_resolved,
                default_type,
                default_owner,
                initial_auth,
                initial_risk,
                now,
                now,
                data_source,
                connection_status,
                ssid,
                ap_bssid,
                is_host_device,
                is_gateway,
            ),
        )
        device_id = cur.lastrowid

        if not is_pre_authorized and not is_host_device and not is_gateway:
            # Security Event: New Unauthorized Device
            event = {
                "event_type": "UNAUTHORIZED_DEVICE_DETECTED",
                "severity": "LOW",
                "confidence": 1.0,
                "description": (
                    f"Observed real Wi-Fi client: MAC={mac_clean}, IP={ip}."
                    + (" [TEST DATA]" if data_source == "TEST_SIMULATION" else "")
                ),
                "recommended_action": "Verify device ownership in administrator registry or grant authorization if legitimate.",
                "evidence": json.dumps(
                    {
                        "mac": mac_clean,
                        "ip": ip,
                        "hostname": hostname,
                        "vendor": vendor_resolved,
                        "ssid": ssid,
                        "data_source": data_source,
                    }
                ),
            }
            generated_events.append(event)
        else:
            # Info Event: Authorized / Host Device Connected
            event_type = "MONITORING_HOST_INITIALIZED" if is_host_device else "AUTHORIZED_DEVICE_CONNECTED"
            desc = (
                f"Monitoring Host interface initialized: MAC={mac_clean}, IP={ip}, SSID={ssid}."
                if is_host_device
                else f"Authorized device connected to Wi-Fi: MAC={mac_clean}, IP={ip}."
            )
            event = {
                "event_type": event_type,
                "severity": "INFO",
                "confidence": 1.0,
                "description": desc + (" [TEST DATA]" if data_source == "TEST_SIMULATION" else ""),
                "recommended_action": "Continue routine telemetry and behavioral monitoring.",
                "evidence": json.dumps(
                    {
                        "mac": mac_clean,
                        "ip": ip,
                        "authorized_by": auth_reg_row["authorized_by"] if auth_reg_row else "Host/Registry",
                        "ssid": ssid,
                        "data_source": data_source,
                    }
                ),
            }
            generated_events.append(event)

    else:
        # ── EXISTING DEVICE UPDATE ────────────────────────────────────────────
        device_id = device_row["id"]
        old_ip = device_row["current_ip"]
        auth_status = "AUTHORIZED" if (is_pre_authorized or is_host_device) else device_row["authorization_status"]
        risk_score = 0 if is_host_device else device_row["risk_score"]

        # Check for unexpected IP change (Identity Anomaly)
        if old_ip and old_ip != ip and old_ip != "0.0.0.0" and not is_host_device:
            cur.execute(
                "SELECT COUNT(*) FROM ip_mac_history WHERE mac_address = ? AND observed_at > ?",
                (mac_clean, now - 3600),
            )
            recent_ip_changes = cur.fetchone()[0]

            severity = "MEDIUM" if recent_ip_changes >= 2 else "LOW"
            event = {
                "event_type": "IDENTITY_ANOMALY_IP_CHANGED",
                "severity": severity,
                "confidence": 0.85,
                "description": (
                    f"Device identity observation: MAC {mac_clean} changed IP "
                    f"from {old_ip} to {ip}. "
                    f"({recent_ip_changes} changes in last hour)"
                    + (" [TEST DATA]" if data_source == "TEST_SIMULATION" else "")
                ),
                "recommended_action": "Correlate with DHCP leases to confirm normal roaming or lease expiration.",
                "evidence": json.dumps(
                    {
                        "mac": mac_clean,
                        "old_ip": old_ip,
                        "new_ip": ip,
                        "recent_changes_last_hour": recent_ip_changes,
                        "data_source": data_source,
                    }
                ),
            }
            generated_events.append(event)
            risk_score = min(100, risk_score + (25 if severity == "MEDIUM" else 10))

        vendor_resolved = vendor or resolve_vendor(mac_clean)
        dev_name_to_use = device_name or default_dev_name
        dev_type_to_use = device_type or default_type
        owner_to_use = owner_info or default_owner

        if is_host_device:
            cur.execute(
                """
                UPDATE devices
                SET current_ip = ?, hostname = COALESCE(?, hostname), last_seen = ?,
                    authorization_status = 'AUTHORIZED', device_status = 'NORMAL', risk_score = 0, data_source = ?,
                    connection_status = ?, ssid = COALESCE(?, ssid), ap_bssid = COALESCE(?, ap_bssid),
                    device_name = ?, vendor = ?, device_type = ?, owner_info = ?,
                    is_host_device = 1, is_gateway = ?
                WHERE id = ?
                """,
                (
                    ip,
                    hostname,
                    now,
                    data_source,
                    connection_status,
                    ssid,
                    ap_bssid,
                    dev_name_to_use,
                    vendor_resolved,
                    dev_type_to_use,
                    owner_to_use,
                    is_gateway,
                    device_id,
                ),
            )
        else:
            cur.execute(
                """
                UPDATE devices
                SET current_ip = ?, hostname = COALESCE(?, hostname), last_seen = ?,
                    authorization_status = ?, risk_score = ?, data_source = ?,
                    connection_status = ?, ssid = COALESCE(?, ssid), ap_bssid = COALESCE(?, ap_bssid),
                    device_name = CASE
                        WHEN (device_name = 'Unknown Device' OR device_name LIKE 'Device-%' OR device_name LIKE 'Wi-Fi Client%')
                        THEN ? ELSE device_name END,
                    vendor = CASE
                        WHEN (vendor IS NULL OR vendor = 'Generic Network Device' OR vendor = 'Generic / Unknown')
                        THEN ? ELSE vendor END,
                    device_type = CASE
                        WHEN (device_type = 'Wireless Client' OR device_type = 'Workstation' OR device_type IS NULL)
                        THEN ? ELSE device_type END,
                    owner_info = CASE
                        WHEN (owner_info = 'Unregistered Device' OR owner_info IS NULL)
                        THEN ? ELSE owner_info END,
                    is_host_device = ?, is_gateway = ?
                WHERE id = ?
                """,
                (
                    ip,
                    hostname,
                    now,
                    auth_status,
                    risk_score,
                    data_source,
                    connection_status,
                    ssid,
                    ap_bssid,
                    dev_name_to_use,
                    vendor_resolved,
                    dev_type_to_use,
                    owner_to_use,
                    is_host_device,
                    is_gateway,
                    device_id,
                ),
            )

    # 3. IP/MAC Identity Anomaly Detection (Conflicting MACs on same IP)
    for conf in ip_conflict_rows:
        if conf["data_source"] != data_source:
            continue
        conf_mac = conf["mac_address"]
        event = {
            "event_type": "IP_MAC_IDENTITY_ANOMALY",
            "severity": "MEDIUM",
            "confidence": 0.90,
            "description": (
                f"IP/MAC Identity Anomaly: IP {ip} is observed with conflicting MAC addresses "
                f"({mac_clean} and {conf_mac})."
                + (" [TEST DATA]" if data_source == "TEST_SIMULATION" else "")
            ),
            "recommended_action": "Investigate endpoints on network. Possible IP reuse, DHCP transition, or dual-homed device.",
            "evidence": json.dumps(
                {"observed_ip": ip, "observed_mac_1": mac_clean, "observed_mac_2": conf_mac}
            ),
        }
        generated_events.append(event)

    # 4. Insert into IP/MAC History Table
    cur.execute(
        """
        INSERT INTO ip_mac_history (device_id, ip_address, mac_address, observed_at, source, data_source)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (device_id, ip, mac_clean, now, source, data_source),
    )

    # 5. Insert security events into DB
    for ev in generated_events:
        cur.execute(
            """
            INSERT INTO security_events (device_id, mac_address, ip_address, event_type,
                                         severity, confidence, description, evidence, recommended_action, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                device_id,
                mac_clean,
                ip,
                ev["event_type"],
                ev["severity"],
                ev["confidence"],
                ev["description"],
                ev["evidence"],
                ev.get("recommended_action", "Monitor device telemetry."),
                now,
            ),
        )

    conn.commit()

    # Re-fetch updated full device record
    cur.execute("SELECT * FROM devices WHERE id = ?", (device_id,))
    updated_device = dict(cur.fetchone())
    conn.close()

    return updated_device, generated_events
