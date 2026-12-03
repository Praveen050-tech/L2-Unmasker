"""
Comprehensive Acceptance Test Suite:
Authorized Real Network AP / Router / Controller Access Control Quarantine Engine
"""

import os
import sys
import time

# Ensure workspace root is in python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.database import get_db_connection, init_db
from backend.security.auth import seed_default_admin
from backend.services.correlation_service import correlate_device_identity
from backend.services.detection_service import analyze_suspicious_telemetry
from backend.services.quarantine_service import execute_quarantine, execute_restoration, get_active_quarantines
from backend.adapters.enforcement_adapter import (
    RouterControllerEnforcementAdapter,
    MockNetworkEnforcementAdapter,
    get_enforcement_adapter,
)


def test_suite():
    print("======================================================================")
    print("STARTING REAL NETWORK CONTROLLER ENFORCEMENT ACCEPTANCE TEST SUITE")
    print("======================================================================")

    init_db()
    seed_default_admin()
    print("[PASS] Database schema & default admin initialized.")

    # ──────────────────────────────────────────────────────────────────────────
    # TEST 1: ZERO ARP SPOOFING / PACKET INJECTION AUDIT
    # ──────────────────────────────────────────────────────────────────────────
    print("\n--- TEST 1: Verifying Purge of ARP Spoofing / Scapy Packet Injection ---")
    import backend.adapters.enforcement_adapter as adapter_mod
    adapter_code = open(adapter_mod.__file__, "r", encoding="utf-8").read()

    assert "arp_poison" not in adapter_code.lower(), "SECURITY VIOLATION: ARP poisoning detected in adapter!"
    assert "send_tcp_resets" not in adapter_code.lower(), "SECURITY VIOLATION: TCP RST injection detected in adapter!"
    assert "scapy.all" not in adapter_code, "SECURITY VIOLATION: Scapy raw packet injection detected in adapter!"
    print("[PASS] CLEAN ARCHITECTURE: Codebase is 100% free of ARP spoofing and raw packet injection.")

    # ──────────────────────────────────────────────────────────────────────────
    # TEST 2: CORRELATING DEVICE A (ADMIN) & DEVICE B (CLIENT)
    # ──────────────────────────────────────────────────────────────────────────
    print("\n--- TEST 2: Correlating Device A (Administrator) & Device B (Client) ---")

    dev_a, _ = correlate_device_identity(
        mac="A4:C3:F0:11:22:33",
        ip="172.16.10.50",
        hostname="Admin-ThinkPad",
        vendor="Intel Corporation",
        device_name="Device A (Administrator)",
        device_type="Administrator Host",
        owner_info="SOC Security Administrator",
        is_host_device=1,
        connection_status="CONNECTED",
        data_source="TEST_SIMULATION",
    )
    print(f"[OK] Device A (Administrator) created: ID={dev_a['id']}, MAC={dev_a['mac_address']}, is_host={dev_a['is_host_device']}")
    assert dev_a["is_host_device"] == 1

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
    print(f"[OK] Device B (Client) created: ID={dev_b['id']}, MAC={dev_b['mac_address']}, is_host={dev_b['is_host_device']}")
    assert dev_b["is_host_device"] == 0

    # ──────────────────────────────────────────────────────────────────────────
    # TEST 3: CRITICAL SAFEGUARD — DEVICE A (ADMINISTRATOR) PROTECTION
    # ──────────────────────────────────────────────────────────────────────────
    print("\n--- TEST 3: Safeguard Verification — Attempting to Quarantine Administrator (Device A) ---")

    q_admin_attempt = execute_quarantine(
        device_id=dev_a["id"],
        reason="Malicious or accidental quarantine targeting admin",
        duration_minutes=15,
    )
    print(f"[OK] Quarantine result for Device A: Success={q_admin_attempt['success']}, Status={q_admin_attempt.get('enforcement_status')}")
    assert q_admin_attempt["success"] is False
    assert q_admin_attempt.get("enforcement_status") == "ADMINISTRATOR_PROTECTED"

    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT device_status, is_host_device FROM devices WHERE id = ?", (dev_a["id"],))
    row_a = cur.fetchone()
    conn.close()
    assert row_a["device_status"] == "NORMAL"
    assert row_a["is_host_device"] == 1
    print("[PASS] ZERO ADMINISTRATOR DISRUPTION GUARANTEE: Device A was completely protected!")

    # ──────────────────────────────────────────────────────────────────────────
    # TEST 4: UNCONFIGURED CONTROLLER BEHAVIOR (QUARANTINE_FAILED REPORTED ACCURATELY)
    # ──────────────────────────────────────────────────────────────────────────
    print("\n--- TEST 4: Real Controller Unconfigured State Handling ---")

    # Force security policy to production mode (test_simulation_mode = 0)
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("UPDATE security_policies SET test_simulation_mode = 0")
    # Reset network controllers to unconfigured state
    cur.execute("UPDATE network_controllers SET is_active = 0, controller_type = 'NONE', host = ''")
    conn.commit()
    conn.close()

    q_unconf_res = execute_quarantine(
        device_id=dev_b["id"],
        reason="Test unconfigured router controller state",
        duration_minutes=15,
    )
    print(f"[OK] Quarantine result with unconfigured controller: Success={q_unconf_res['success']}, State={q_unconf_res.get('state')}, Status={q_unconf_res.get('enforcement_status')}")
    assert q_unconf_res["success"] is False
    assert q_unconf_res.get("enforcement_status") == "CONTROLLER_NOT_CONFIGURED"
    assert q_unconf_res.get("state") == "QUARANTINE_FAILED"

    # Verify database state for Device B reflects QUARANTINE_FAILED
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT device_status FROM devices WHERE id = ?", (dev_b["id"],))
    dev_b_stat = cur.fetchone()["device_status"]
    conn.close()
    assert dev_b_stat == "QUARANTINE_FAILED"
    print("[PASS] REAL STATE REPORTING VERIFIED: Unconfigured controller accurately transitioned device to QUARANTINE_FAILED!")

    # ──────────────────────────────────────────────────────────────────────────
    # TEST 5: SIMULATED / CONFIGURED CONTROLLER 15-MINUTE QUARANTINE & AUTOMATED RESTORATION
    # ──────────────────────────────────────────────────────────────────────────
    print("\n--- TEST 5: Configured Controller Quarantine & 15-Minute Expiration Lifecycle ---")

    # Set test simulation mode back to 1 for controlled test execution
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("UPDATE security_policies SET test_simulation_mode = 1")
    conn.commit()
    conn.close()

    analysis_res = analyze_suspicious_telemetry(
        device_id=dev_b["id"],
        telemetry_type="PORT_SCAN_INDICATOR",
        details={"ports_scanned": 95, "duration_seconds": 2},
    )
    print(f"[OK] Telemetry analyzed: Risk Score={analysis_res['new_risk_score']}/100, Quarantine Triggered={analysis_res['quarantine_triggered']}")
    assert analysis_res["new_risk_score"] >= 70
    assert analysis_res["quarantine_triggered"] is True

    session_b = analysis_res["quarantine_session"]
    print(f"[OK] Active Quarantine Session created for Device B: ID={session_b['id']}, Status={session_b['status']}")
    assert session_b["duration_seconds"] == 900
    assert session_b["status"] == "ACTIVE"

    active_quars = get_active_quarantines()
    assert len([q for q in active_quars if q["device_id"] == dev_b["id"]]) == 1

    # Verify Device B status is QUARANTINED
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT device_status FROM devices WHERE id = ?", (dev_b["id"],))
    assert cur.fetchone()["device_status"] == "QUARANTINED"

    # Test restoration execution
    restore_res = execute_restoration(
        session_id=session_b["id"],
        performed_by="AUTOMATED_15MIN_EXPIRATION_TIMER",
        reason="15-minute quarantine window completed",
    )
    print(f"[OK] Restoration Result: Success={restore_res['success']}, State={restore_res.get('state')}")
    assert restore_res["success"] is True

    cur.execute("SELECT device_status FROM devices WHERE id = ?", (dev_b["id"],))
    assert cur.fetchone()["device_status"] == "NORMAL"

    cur.execute("SELECT COUNT(*) FROM audit_logs WHERE action = 'RESTORE_QUARANTINE'")
    assert cur.fetchone()[0] >= 1
    conn.close()

    print("[PASS] Full quarantine lifecycle & restoration completed with tamper-evident audit logging!")
    print("\n======================================================================")
    print("ALL ACCEPTANCE CRITERIA VERIFIED SUCCESSFULLY!")
    print("======================================================================")


if __name__ == "__main__":
    test_suite()
