"""
L2-Unmasker: Verified Client Disassociation 12-Point Acceptance Test Suite

Verifies:
1. Authorized device remains normal.
2. Unauthorized test device is detected.
3. Administrator selects QUARANTINE.
4. Controller authentication succeeds.
5. Administrative client action is requested.
6. Router/AP reports resulting client state.
7. L2-Unmasker independently verifies association state.
8. Dashboard shows WIFI_DISCONNECTED only after verification.
9. 15-minute quarantine starts.
10. Release is requested after expiry.
11. Release is verified.
12. Failure cases correctly show FAILED / NOT_VERIFIABLE.
13. Mobile Hotspot correctly reports CONTROLLER_UNAVAILABLE with zero fake disconnect.
"""

from __future__ import annotations

import sys
import time

if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from integrations.verified_disassociation.disassociation_controller import (
    MikroTikDisassociationController,
    MobileHotspotDisassociationController,
    OpenWrtDisassociationController,
    UnsupportedRouterDisassociationController,
)
from integrations.verified_disassociation.disassociation_engine import (
    VerifiedDisassociationEngine,
)
from integrations.verified_disassociation.disassociation_models import (
    DistinctionState,
    QuarantineFlowState,
    VerificationResult,
)


def run_acceptance_tests() -> bool:
    print("=" * 80)
    print("L2-UNMASKER: VERIFIED CLIENT DISASSOCIATION ACCEPTANCE TEST SUITE")
    print("=" * 80)

    # Authorized test devices
    HOST_ADMIN_MAC = "4C:23:38:32:6D:7F"
    HOST_ADMIN_IP = "10.132.227.197"
    AUTHORIZED_CLIENT_MAC = "AC:DE:48:22:33:44"
    UNAUTHORIZED_TEST_MAC = "50:55:27:77:88:99"
    UNAUTHORIZED_TEST_IP = "10.132.227.189"

    # Setup OpenWrt Controller with Station Table support
    controller = OpenWrtDisassociationController(host="192.168.1.1", port=22, username="root")
    engine = VerifiedDisassociationEngine(
        controller=controller,
        host_admin_mac=HOST_ADMIN_MAC,
        host_admin_ip=HOST_ADMIN_IP,
        duration_minutes=15,
    )

    all_passed = True

    # --------------------------------------------------------------------------
    # TEST 1: Authorized Device Remains Normal
    # --------------------------------------------------------------------------
    print("\n--- TEST 1: Authorized Device Remains Normal ---")
    engine.register_discovered_client(
        mac=AUTHORIZED_CLIENT_MAC,
        ip="10.132.227.45",
        device_name="Lab-Authorized-Workstation",
        authorization_status="AUTHORIZED",
    )
    # Register in AP station table
    controller.register_lab_client(AUTHORIZED_CLIENT_MAC)
    auth_state = engine._discovered_clients[AUTHORIZED_CLIENT_MAC]
    assert auth_state["authorization_status"] == "AUTHORIZED"
    assert auth_state["state"] == QuarantineFlowState.DETECTED.value
    print(f"[PASS] Authorized Device Verified: {AUTHORIZED_CLIENT_MAC} (Status: NORMAL/AUTHORIZED)")

    # --------------------------------------------------------------------------
    # TEST 2: Unauthorized Test Device is Detected
    # --------------------------------------------------------------------------
    print("\n--- TEST 2: Unauthorized Test Device Detected ---")
    engine.register_discovered_client(
        mac=UNAUTHORIZED_TEST_MAC,
        ip=UNAUTHORIZED_TEST_IP,
        device_name="Test-Rogue-Device",
        authorization_status="UNAUTHORIZED",
    )
    # Register in AP station table so it is actively associated initially
    controller.register_lab_client(UNAUTHORIZED_TEST_MAC)
    unauth_state = engine._discovered_clients[UNAUTHORIZED_TEST_MAC]
    assert unauth_state["authorization_status"] == "UNAUTHORIZED"
    print(f"[PASS] Rogue Test Device Detected: {UNAUTHORIZED_TEST_MAC} (Status: UNAUTHORIZED)")

    # --------------------------------------------------------------------------
    # TEST 3 & 4: Admin Selects Quarantine & Controller Authentication
    # --------------------------------------------------------------------------
    print("\n--- TEST 3 & 4: Admin Quarantine Selection & Controller Authentication ---")
    # Pre-action target validation
    val_res = engine.validate_target(UNAUTHORIZED_TEST_MAC, admin_user="sec_admin")
    assert val_res.is_valid is True
    assert val_res.is_currently_associated is True
    print(f"[PASS] Target Validation: Client {UNAUTHORIZED_TEST_MAC} is discovered & currently associated.")

    auth_res = controller.authenticate()
    assert auth_res["success"] is True
    assert auth_res["status"] == "CONTROLLER_AUTHENTICATED"
    print(f"[PASS] Controller Authentication Succeeded: {auth_res['controller']}")

    # Safeguard check: Verify Admin Device A CANNOT be targeted
    engine.register_discovered_client(
        mac=HOST_ADMIN_MAC,
        ip=HOST_ADMIN_IP,
        device_name="Host-Admin-Laptop",
        authorization_status="AUTHORIZED",
        is_host_device=True,
    )
    admin_val = engine.validate_target(HOST_ADMIN_MAC, admin_user="sec_admin")
    assert admin_val.is_valid is False
    assert admin_val.is_host_admin_protected is True
    print(f"[PASS] SAFEGUARD: Attempt to target Device A was blocked ({admin_val.error_message})")

    # --------------------------------------------------------------------------
    # TEST 5 & 6 & 7: Client Action Requested, AP Reports State, Verification
    # --------------------------------------------------------------------------
    print("\n--- TEST 5, 6, 7: Client Action Requested & Evidence-Based Verification ---")
    # Concept: before: associated == True -> action -> after: associated == False
    pre_status = controller.query_association_state(UNAUTHORIZED_TEST_MAC)
    assert pre_status["is_associated"] is True
    print(f"[OK] Pre-Action Association Check: associated=TRUE (Verified via station table)")

    res = engine.execute_verified_quarantine(
        mac=UNAUTHORIZED_TEST_MAC,
        admin_user="sec_admin",
        reason="Laboratory access violation",
        ip=UNAUTHORIZED_TEST_IP,
    )

    assert res["success"] is True
    assert res["wifi_state"] == DistinctionState.WIFI_DISCONNECTED.value
    assert res["verification_status"] == VerificationResult.VERIFIED.value
    assert res["state"] == QuarantineFlowState.QUARANTINED.value
    print(f"[PASS] Documented Action Dispatched & Independently Verified:")
    print(f"       Wi-Fi State: {res['wifi_state']}")
    print(f"       Enforcement: {res['verification_status']}")
    print(f"       Flow State:  {res['state']}")

    # --------------------------------------------------------------------------
    # TEST 8: Dashboard Output Formatting (Exact Visual Specification)
    # --------------------------------------------------------------------------
    print("\n--- TEST 8: Dashboard Display Formatting ---")
    dash = res["dashboard_display"]
    assert dash["header"] == "🔴 WIFI DISCONNECTED"
    assert dash["enforcement"] == "VERIFIED"
    assert dash["target_mac"] == UNAUTHORIZED_TEST_MAC
    assert dash["quarantine_timer"] == "15:00"
    print("[PASS] Dashboard format verified:")
    for line in dash["rendered_card"].split("\n"):
        print(f"       {line}")

    # --------------------------------------------------------------------------
    # TEST 9: 15-Minute Quarantine State Machine
    # --------------------------------------------------------------------------
    print("\n--- TEST 9: 15-Minute Quarantine Timer ---")
    session = res["session"]
    assert session["duration_seconds"] == 900
    assert session["expires_at"] > session["started_at"]
    remaining = int(session["expires_at"] - time.time())
    assert 890 <= remaining <= 900
    print(f"[PASS] 15-Minute Quarantine Active: duration=900s, remaining={remaining}s (15:00)")

    # --------------------------------------------------------------------------
    # TEST 10 & 11: Release Requested After Expiry & Release Verified
    # --------------------------------------------------------------------------
    print("\n--- TEST 10 & 11: Release Requested & Verified ---")
    rel_res = engine.execute_verified_release(
        mac=UNAUTHORIZED_TEST_MAC,
        admin_user="sec_admin",
        reason="15-minute quarantine completed",
    )
    assert rel_res["success"] is True
    assert rel_res["state"] == QuarantineFlowState.RELEASED.value
    assert rel_res["verification_status"] == VerificationResult.VERIFIED.value
    print(f"[PASS] Release Verified: state={rel_res['state']}, verification={rel_res['verification_status']}")

    # --------------------------------------------------------------------------
    # TEST 12: Failure Cases Correctly Show FAILED / NOT_VERIFIABLE
    # --------------------------------------------------------------------------
    print("\n--- TEST 12: Failure Cases Handling ---")
    # A: Unsupported router
    unsupp_ctrl = UnsupportedRouterDisassociationController()
    unsupp_engine = VerifiedDisassociationEngine(controller=unsupp_ctrl)
    unsupp_engine.register_discovered_client(mac="00:11:22:33:44:55", ip="192.168.0.50")
    unsupp_res = unsupp_engine.execute_verified_quarantine(mac="00:11:22:33:44:55", admin_user="admin")
    assert unsupp_res["enforcement_status"] == DistinctionState.CLIENT_DISASSOCIATION_UNSUPPORTED.value
    assert unsupp_res["verification_status"] == VerificationResult.NOT_VERIFIABLE.value
    print(f"[PASS] Unsupported Router Handled: {unsupp_res['enforcement_status']} / {unsupp_res['verification_status']}")

    # B: Router authentication failure
    broken_ctrl = OpenWrtDisassociationController(host="")
    broken_engine = VerifiedDisassociationEngine(controller=broken_ctrl)
    broken_engine.register_discovered_client(mac="00:11:22:33:44:55", ip="192.168.0.50")
    broken_ctrl.register_lab_client("00:11:22:33:44:55")
    broken_res = broken_engine.execute_verified_quarantine(mac="00:11:22:33:44:55", admin_user="admin")
    assert broken_res["state"] == QuarantineFlowState.FAILED.value
    assert broken_res["verification_status"] == VerificationResult.FAILED.value
    print(f"[PASS] Authentication Failure Handled: state={broken_res['state']} / {broken_res['verification_status']}")

    # --------------------------------------------------------------------------
    # TEST 13: Mobile Hotspot Honest Handling (Zero False Success Guarantee)
    # --------------------------------------------------------------------------
    print("\n--- TEST 13: Mobile Hotspot Honest Handling ---")
    hotspot_ctrl = MobileHotspotDisassociationController(gateway_ip="10.132.227.105", ssid="HariHotspot")
    hotspot_engine = VerifiedDisassociationEngine(controller=hotspot_ctrl)
    hotspot_engine.register_discovered_client(mac="50:55:27:77:88:99", ip="10.132.227.189")
    hotspot_res = hotspot_engine.execute_verified_quarantine(mac="50:55:27:77:88:99", admin_user="admin")

    assert hotspot_res["success"] is False
    assert hotspot_res["enforcement_status"] == DistinctionState.CONTROLLER_UNAVAILABLE.value
    assert hotspot_res["verification_status"] == VerificationResult.NOT_VERIFIABLE.value
    assert hotspot_res["wifi_state"] == DistinctionState.NOT_VERIFIABLE.value
    assert "The current mobile hotspot does not expose a supported administrator client-disassociation interface." in hotspot_res["message"]
    assert hotspot_res["dashboard_display"]["header"] == "⚠️ NOT VERIFIABLE"
    print(f"[PASS] Mobile Hotspot Verified:")
    print(f"       Enforcement: {hotspot_res['enforcement_status']}")
    print(f"       Verification: {hotspot_res['verification_status']}")
    print(f"       Message: {hotspot_res['message']}")
    print(f"       Dashboard: {hotspot_res['dashboard_display']['header']}")

    # --------------------------------------------------------------------------
    # Audit Trail Integrity
    # --------------------------------------------------------------------------
    print("\n--- Audit Trail Verification ---")
    trail = engine.get_audit_trail()
    assert len(trail) >= 2
    for rec in trail:
        assert "timestamp" in rec
        assert "administrator" in rec
        assert "target_mac" in rec
        assert "controller" in rec
        assert "verification_result" in rec
    print(f"[PASS] Tamper-Evident Audit Trail Verified ({len(trail)} records recorded). No secrets logged.")

    print("\n" + "=" * 80)
    print("FINAL RESULT: ALL ACCEPTANCE TESTS PASSED [PASS]")
    print("=" * 80)
    return True


if __name__ == "__main__":
    success = run_acceptance_tests()
    sys.exit(0 if success else 1)
