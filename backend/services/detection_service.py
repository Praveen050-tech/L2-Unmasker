"""
CSE Lab Network Access Control & Device Monitoring System
Defensive Threat Detection Engine & Dynamic Risk Scoring Pipeline
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any, Dict, List, Optional, Tuple

from backend.database import get_db_connection
from backend.services.quarantine_service import execute_quarantine, get_current_policy

logger = logging.getLogger("DetectionEngine")


def calculate_transparent_risk_score(device_id: int) -> Tuple[int, str, str]:
    """Calculate transparent risk score (0-100) and severity category for a device based on real defensive indicators."""
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("SELECT * FROM devices WHERE id = ?", (device_id,))
    dev = cur.fetchone()
    if not dev:
        conn.close()
        return 0, "NORMAL", "Device not found."

    # Host Administrator Safeguard: Device A is always clean baseline
    if dev["is_host_device"] == 1:
        cur.execute("UPDATE devices SET risk_score = 0, device_status = 'NORMAL' WHERE id = ?", (device_id,))
        conn.commit()
        conn.close()
        return 0, "NORMAL", "Administrator Host Device (Device A) baseline (0)."

    score = 0
    reasons: List[str] = []

    # 1. Authorization Status Factor (Unauthorized receives +20 baseline, does NOT quarantine on its own)
    if dev["authorization_status"] == "UNAUTHORIZED":
        score += 20
        reasons.append("Unregistered / Unauthorized endpoint baseline (+20)")

    # 2. Historical Defensive Security Events in past 24 hours
    now = time.time()
    cur.execute(
        "SELECT event_type, severity, confidence FROM security_events WHERE device_id = ? AND created_at > ?",
        (device_id, now - 86400),
    )
    events = cur.fetchall()

    for ev in events:
        sev = ev["severity"]
        ev_type = ev["event_type"]
        conf = ev["confidence"] or 1.0

        if sev == "CRITICAL":
            pts = int(80 * conf)
            score += pts
            reasons.append(f"Critical incident '{ev_type}' (+{pts})")
        elif sev == "HIGH":
            pts = int(45 * conf)
            score += pts
            reasons.append(f"High-severity threat '{ev_type}' (+{pts})")
        elif sev == "MEDIUM":
            pts = int(25 * conf)
            score += pts
            reasons.append(f"Medium-severity anomaly '{ev_type}' (+{pts})")
        elif sev == "LOW":
            pts = int(10 * conf)
            score += pts
            reasons.append(f"Minor security alert '{ev_type}' (+{pts})")

    # 3. Active Quarantine Status
    if dev["device_status"] == "QUARANTINED":
        score += 20
        reasons.append("Device currently in active temporary quarantine (+20)")

    # Cap score at 100
    final_score = min(100, max(0, score))

    # Determine Severity Level according to specification:
    # 0–29: NORMAL, 30–59: LOW/MEDIUM, 60–79: HIGH/SUSPICIOUS, 80–100: CRITICAL
    if final_score >= 80:
        level = "CRITICAL"
    elif final_score >= 60:
        level = "HIGH"
    elif final_score >= 30:
        level = "MEDIUM"
    else:
        level = "NORMAL"

    # Determine device_status based on risk score (preserving QUARANTINED state if active)
    if dev["device_status"] != "QUARANTINED":
        new_status = "SUSPICIOUS" if final_score >= 60 else "NORMAL"
        if new_status != dev["device_status"]:
            cur.execute("UPDATE devices SET device_status = ? WHERE id = ?", (new_status, device_id))
            conn.commit()

    # Update risk_score in devices table
    cur.execute("UPDATE devices SET risk_score = ? WHERE id = ?", (final_score, device_id))
    conn.commit()

    reason_str = " | ".join(reasons) if reasons else "Clean network baseline activity (0)."
    conn.close()

    return final_score, level, reason_str


def analyze_suspicious_telemetry(
    device_id: int,
    telemetry_type: str,
    details: Dict[str, Any],
) -> Dict[str, Any]:
    """Defensive Detection Engine: Analyzes incoming network telemetry for high-confidence security threats.

    Supports both AUTHORIZED and UNAUTHORIZED devices.
    If threat score breaches high-confidence threshold, automatically triggers 15-minute quarantine.
    """
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("SELECT * FROM devices WHERE id = ?", (device_id,))
    dev = cur.fetchone()
    if not dev:
        conn.close()
        return {"success": False, "message": "Device not found"}

    now = time.time()
    mac = dev["mac_address"]
    ip = dev["current_ip"] or "0.0.0.0"
    is_auth = dev["authorization_status"] == "AUTHORIZED"

    generated_event: Optional[Dict[str, Any]] = None

    if telemetry_type in ("PORT_SCAN_INDICATOR", "SUSPICIOUS_PORT_SCAN"):
        ports_scanned = details.get("ports_scanned", 64)
        if ports_scanned >= 50:
            sev = "CRITICAL"
        elif ports_scanned >= 20:
            sev = "HIGH"
        else:
            sev = "MEDIUM"
        generated_event = {
            "event_type": "SUSPICIOUS_PORT_SCAN_DETECTED",
            "severity": sev,
            "confidence": 0.95,
            "description": f"Suspicious network scanning activity: {ports_scanned} TCP/UDP ports rapidly probed from {mac} ({ip}).",
            "recommended_action": "Inspect client host processes for active network mapping or vulnerability scanning tools.",
            "evidence": json.dumps(details),
        }

    elif telemetry_type in ("EXCESSIVE_CONNECTION_ATTEMPTS", "CONNECTION_FLOOD"):
        rate = details.get("requests_per_sec", 150)
        generated_event = {
            "event_type": "EXCESSIVE_CONNECTION_FLOOD",
            "severity": "HIGH",
            "confidence": 0.89,
            "description": f"Abnormal connection flood: {rate} req/sec generated from endpoint {mac}.",
            "recommended_action": "Apply Layer-3 rate limiting and verify whether endpoint is infected or experiencing a runaway service.",
            "evidence": json.dumps(details),
        }

    elif telemetry_type in ("AUTHENTICATION_FAILURE_BURST", "BRUTE_FORCE_ATTEMPT"):
        failures = details.get("failures", 12)
        service = details.get("target_service", "SSH/LDAP/RADIUS")
        generated_event = {
            "event_type": "BURST_AUTHENTICATION_FAILURE",
            "severity": "HIGH" if failures >= 10 else "MEDIUM",
            "confidence": 0.95,
            "description": f"Repeated authentication failures ({failures} attempts in 60s) targeting {service}.",
            "recommended_action": "Enforce account credential lockout and audit endpoint authentication logs.",
            "evidence": json.dumps(details),
        }

    elif telemetry_type in ("RESTRICTED_SUBNET_ACCESS", "POLICY_VIOLATION"):
        resource = details.get("resource", "ADMIN_MANAGEMENT_GATEWAY")
        generated_event = {
            "event_type": "RESTRICTED_RESOURCE_POLICY_VIOLATION",
            "severity": "CRITICAL",
            "confidence": 0.98,
            "description": f"Security policy violation: Unauthorized access attempt to restricted laboratory segment '{resource}' by {mac}.",
            "recommended_action": "Immediately restrict administrative subnet routing and isolate host for security triage.",
            "evidence": json.dumps(details),
        }

    elif telemetry_type in ("ARP_SPOOFING_ATTEMPT", "ARP_CONFLICT"):
        conflicted_ip = details.get("conflicted_ip", ip)
        generated_event = {
            "event_type": "SUSPICIOUS_ARP_SPOOFING_DETECTED",
            "severity": "CRITICAL",
            "confidence": 0.97,
            "description": f"Layer-2 ARP identity conflict detected: Endpoint {mac} claiming ownership of IP {conflicted_ip}.",
            "recommended_action": "Enforce Dynamic ARP Inspection (DAI) and isolate attacking Layer-2 MAC address.",
            "evidence": json.dumps(details),
        }

    elif telemetry_type in ("MALICIOUS_PAYLOAD_SIGNATURE", "MALWARE_SIGNATURE"):
        sig_name = details.get("signature_name", "TROJAN_C2_BEACON_V4")
        generated_event = {
            "event_type": "KNOWN_MALWARE_SIGNATURE_DETECTED",
            "severity": "CRITICAL",
            "confidence": 0.99,
            "description": f"High-confidence malware signature matched: '{sig_name}' transmitted from {mac} ({ip}).",
            "recommended_action": "Execute immediate automated quarantine and perform offline endpoint malware scan.",
            "evidence": json.dumps(details),
        }

    elif telemetry_type in ("RAPID_RECONNECT_ANOMALY", "CONNECTION_ANOMALY"):
        reconnect_count = details.get("reconnect_count", 8)
        generated_event = {
            "event_type": "ABNORMAL_CONNECTION_BEHAVIOR",
            "severity": "MEDIUM",
            "confidence": 0.85,
            "description": f"Abnormal connection behavior: {reconnect_count} rapid Wi-Fi association/disassociation cycles.",
            "recommended_action": "Inspect wireless signal stability or potential rogue AP de-authentication interference.",
            "evidence": json.dumps(details),
        }

    else:
        generated_event = {
            "event_type": "GENERIC_SECURITY_ANOMALY",
            "severity": "MEDIUM",
            "confidence": 0.80,
            "description": f"Defensive network anomaly detected: {telemetry_type} from {mac} ({ip}).",
            "recommended_action": "Review host telemetry in SOC monitoring console.",
            "evidence": json.dumps(details),
        }

    # Insert security event into database
    cur.execute(
        """
        INSERT INTO security_events (
            device_id, mac_address, ip_address, event_type, severity, confidence,
            description, evidence, recommended_action, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            device_id,
            mac,
            ip,
            generated_event["event_type"],
            generated_event["severity"],
            generated_event["confidence"],
            generated_event["description"],
            generated_event["evidence"],
            generated_event["recommended_action"],
            now,
        ),
    )
    event_id = cur.lastrowid
    conn.commit()
    conn.close()

    # Recalculate transparent risk score
    new_risk, sev_level, reasons = calculate_transparent_risk_score(device_id)

    # Check policy threshold for automated 15-minute quarantine
    policy = get_current_policy()
    min_score_threshold = policy.get("min_risk_score_to_quarantine", 70)
    quar_duration = policy.get("quarantine_duration_minutes", 15)

    quarantine_triggered = False
    quar_session: Optional[Dict[str, Any]] = None

    # Administrator Safeguard: Device A is never automatically quarantined
    is_host = dev["is_host_device"] if "is_host_device" in dev.keys() else 0
    if is_host == 1:
        logger.info(f"[THREAT ENGINE] Device #{device_id} is Host Administrator (Device A) — protected from automatic quarantine.")
    # Both AUTHORIZED and UNAUTHORIZED client devices are quarantined if risk reaches threshold!
    elif new_risk >= min_score_threshold:
        logger.warning(
            f"[THREAT ENGINE] Client Device #{device_id} ({mac} | {dev['authorization_status']}) risk score {new_risk} "
            f"breached quarantine threshold ({min_score_threshold}). Triggering 15-minute quarantine..."
        )
        quar_res = execute_quarantine(
            device_id=device_id,
            reason=f"High-confidence threat: {generated_event['event_type']} (Risk: {new_risk}/100)",
            performed_by="AUTOMATED_POLICY_ENGINE",
            duration_minutes=quar_duration,
        )
        if quar_res.get("success"):
            quarantine_triggered = True
            quar_session = quar_res.get("session")

    return {
        "success": True,
        "device_id": device_id,
        "mac_address": mac,
        "ip_address": ip,
        "authorization_status": dev["authorization_status"],
        "event_id": event_id,
        "event_type": generated_event["event_type"],
        "severity": generated_event["severity"],
        "new_risk_score": new_risk,
        "risk_level": sev_level,
        "risk_breakdown": reasons,
        "quarantine_triggered": quarantine_triggered,
        "quarantine_session": quar_session,
        "message": f"Defensive telemetry processed. Device risk: {new_risk}/100 ({sev_level}).",
    }
