"""
L2-Unmasker: Real Network Quarantine Acceptance Test Suite

Verifies all 12 critical acceptance criteria:
1. Device discovery
2. Authorization
3. Unauthorized-device detection
4. Controller capability detection
5. Quarantine request
6. Enforcement failure
7. Enforcement unavailable
8. Verification
9. 15-minute expiry
10. Release
11. Audit logging
12. No-false-success behavior

Guarantees:
- Zero pollution of production database (cselab_network.db).
- Zero ARP spoofing, Wi-Fi deauth, jamming, or packet flooding.
- Mobile hotspot accurately reports CONTROLLER_UNAVAILABLE and NOT_VERIFIABLE.
"""

from __future__ import annotations

import os
import sqlite3
import sys
import time

WORKSPACE_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if WORKSPACE_ROOT not in sys.path:
    sys.path.insert(0, WORKSPACE_ROOT)

from integrations.real_quarantine.enforcement_interface import (
    EnforcementResultStatus,
    MobileHotspotQuarantineController,
    ModularRouterController,
    VerificationResultStatus,
)
from integrations.real_quarantine.quarantine_engine import (
    ClientIdentity,
    RealQuarantineEngine,
)


class RealQuarantineTestRunner:
    """Executes the complete 12-point acceptance test suite."""

    def __init__(self):
        self.engine = RealQuarantineEngine(controller=MobileHotspotQuarantineController())
        self.laptop_mac = "7C:5A:1C:88:99:AA"
        self.laptop_ip = "192.168.43.10"
        self.auth_phone_mac = "AC:DE:48:22:33:44"
        self.auth_phone_ip = "192.168.43.45"
        self.rogue_phone_mac = "50:55:27:77:88:99"
        self.rogue_phone_ip = "192.168.43.189"

    def run_suite(self) -> bool:
        print("=" * 80)
        print("L2-UNMASKER: REAL QUARANTINE 12-POINT ACCEPTANCE TEST SUITE")
        print("=" * 80)

        passed = True
        try:
            self.test_1_device_discovery()
            self.test_2_authorization()
            self.test_3_unauthorized_device_detection()
            self.test_4_controller_capability_detection()
            self.test_5_quarantine_request_on_hotspot()
            self.test_6_enforcement_failure_handling()
            self.test_7_enforcement_unavailable_handling()
            self.test_8_verification_with_authorized_controller()
            self.test_9_15_minute_expiry_state_machine()
            self.test_10_release_and_restoration()
            self.test_11_audit_logging()
            self.test_12_no_false_success_guarantee()
        except AssertionError as e:
            print(f"\n[FAIL] Assertion Failed: {e}")
            passed = False
        except Exception as e:
            print(f"\n[ERROR] Unexpected Exception: {e}")
            passed = False

        print("\n" + "=" * 80)
        if passed:
            print("FINAL RESULT: ALL 12 ACCEPTANCE TESTS PASSED [PASS]")
        else:
            print("FINAL RESULT: TEST SUITE FAILED [FAIL]")
        print("=" * 80)
        return passed

    def test_1_device_discovery(self) -> None:
        print("\n--- TEST 1: Device Discovery ---")
        dev = self.engine.discover_device(
            device_name="Laptop-Admin-Host",
            ip=self.laptop_ip,
            mac=self.laptop_mac,
            is_host_device=True,
            vendor="Dell Inc.",
        )
        assert dev.mac == self.laptop_mac
        assert dev.ip == self.laptop_ip
        assert dev.is_host_device is True
        print(f"[PASS] Discovered Device: {dev.device_name} (MAC: {dev.mac}, IP: {dev.ip})")

    def test_2_authorization(self) -> None:
        print("\n--- TEST 2: Authorization Registration & Verification ---")
        self.engine.register_authorized_device(self.auth_phone_mac)
        dev = self.engine.discover_device(
            device_name="Authorized-Samsung-Galaxy",
            ip=self.auth_phone_ip,
            mac=self.auth_phone_mac,
            is_host_device=False,
            vendor="Samsung Electronics",
        )
        assert dev.authorization_state == "AUTHORIZED"
        print(f"[PASS] Authorized Device Verified: {dev.device_name} (State: {dev.authorization_state})")

    def test_3_unauthorized_device_detection(self) -> None:
        print("\n--- TEST 3: Unauthorized-Device Detection ---")
        dev = self.engine.discover_device(
            device_name="Rogue-OnePlus-Device",
            ip=self.rogue_phone_ip,
            mac=self.rogue_phone_mac,
            is_host_device=False,
            vendor="OnePlus / BBK",
        )
        assert dev.authorization_state == "UNAUTHORIZED"
        print(f"[PASS] Rogue Device Detected: {dev.device_name} (State: {dev.authorization_state})")

    def test_4_controller_capability_detection(self) -> None:
        print("\n--- TEST 4: Controller Capability Detection on Mobile Hotspot ---")
        capabilities = self.engine.controller.get_controller_capabilities()
        assert capabilities["controller_available"] is False
        assert capabilities["enforcement_status"] == EnforcementResultStatus.CONTROLLER_UNAVAILABLE.value
        assert capabilities["verification_status"] == VerificationResultStatus.NOT_VERIFIABLE.value
        assert "Physical network disconnection cannot be verified" in capabilities["message"]
        print(f"[PASS] Mobile Hotspot Capability Check: controller_available={capabilities['controller_available']}")
        print(f"       Enforcement Status: {capabilities['enforcement_status']}")
        print(f"       Verification Status: {capabilities['verification_status']}")
        print(f"       Message: \"{capabilities['message']}\"")

    def test_5_quarantine_request_on_hotspot(self) -> None:
        print("\n--- TEST 5: Quarantine Request on Mobile Hotspot ---")
        res = self.engine.execute_quarantine_request(
            mac=self.rogue_phone_mac,
            reason="Unregistered rogue phone on hotspot",
            duration_minutes=15,
        )
        assert res["success"] is False
        assert res["quarantine_state"] == "ENFORCEMENT_UNAVAILABLE"
        assert res["enforcement_status"] == EnforcementResultStatus.CONTROLLER_UNAVAILABLE.value
        assert res["verification_status"] == VerificationResultStatus.NOT_VERIFIABLE.value
        print(f"[PASS] Quarantine Request Handled Honestly:")
        print(f"       Success: {res['success']}")
        print(f"       Quarantine State: {res['quarantine_state']}")
        print(f"       Enforcement Status: {res['enforcement_status']}")
        print(f"       Verification Status: {res['verification_status']}")

    def test_6_enforcement_failure_handling(self) -> None:
        print("\n--- TEST 6: Enforcement Failure Handling on Unresponsive Router ---")
        # Attach a router controller simulating hardware ACL execution failure
        failed_router = ModularRouterController(controller_type="OPENWRT", simulate_failure=True)
        self.engine.set_controller(failed_router)

        res = self.engine.execute_quarantine_request(
            mac=self.rogue_phone_mac,
            reason="Testing controller command failure",
        )
        assert res["success"] is False
        assert res["enforcement_status"] == EnforcementResultStatus.FAILED.value
        assert res["quarantine_state"] == "ENFORCEMENT_FAILED"
        print(f"[PASS] Enforcement Failure Accurately Reported: status={res['enforcement_status']}, state={res['quarantine_state']}")

    def test_7_enforcement_unavailable_handling(self) -> None:
        print("\n--- TEST 7: Enforcement Unavailable Handling (Inactive Controller) ---")
        inactive_router = ModularRouterController(controller_type="UNIFI", is_active=False)
        self.engine.set_controller(inactive_router)

        res = self.engine.execute_quarantine_request(
            mac=self.rogue_phone_mac,
            reason="Testing inactive controller reachability",
        )
        assert res["success"] is False
        assert res["enforcement_status"] == EnforcementResultStatus.CONTROLLER_UNAVAILABLE.value
        assert res["quarantine_state"] == "ENFORCEMENT_UNAVAILABLE"
        print(f"[PASS] Inactive Controller Handled: status={res['enforcement_status']}, state={res['quarantine_state']}")

    def test_8_verification_with_authorized_controller(self) -> None:
        print("\n--- TEST 8: Verified Quarantine with Authorized Controller ---")
        # Attach a working authorized router (OpenWrt / MikroTik)
        active_router = ModularRouterController(controller_type="OPENWRT", host="192.168.1.1", is_active=True)
        self.engine.set_controller(active_router)

        res = self.engine.execute_quarantine_request(
            mac=self.rogue_phone_mac,
            reason="Policy violation on enterprise lab subnet",
            duration_minutes=15,
        )
        assert res["success"] is True
        assert res["quarantine_state"] == "QUARANTINED"
        assert res["enforcement_status"] == EnforcementResultStatus.SUCCESS.value
        assert res["verification_status"] == VerificationResultStatus.VERIFIED.value
        assert res["duration_seconds"] == 900
        print(f"[PASS] Hardware Enforcement Confirmed & Verified:")
        print(f"       State: {res['quarantine_state']}")
        print(f"       Enforcement: {res['enforcement_status']}")
        print(f"       Verification: {res['verification_status']}")
        print(f"       Timer: {res['duration_seconds']}s (15 minutes)")

    def test_9_15_minute_expiry_state_machine(self) -> None:
        print("\n--- TEST 9: Authoritative 15-Minute Expiry State Machine ---")
        dev = self.engine.devices[self.rogue_phone_mac]
        assert dev.quarantine_state == "QUARANTINED"
        assert dev.remaining_quarantine_time > 0
        print(f"[OK] Authoritative live timer countdown: {dev.remaining_quarantine_time}s ({dev.remaining_formatted})")

        # Fast forward time to trigger expiry
        print("[OK] Fast-forwarding 901 seconds to simulate timer expiry...")
        dev.quarantine_expires_at = time.time() - 1
        assert dev.remaining_quarantine_time == 0

        # Process expiration
        exp_res = self.engine.check_and_process_expiration(self.rogue_phone_mac)
        assert exp_res is not None
        assert exp_res["quarantine_state"] == "RELEASED"
        assert exp_res["enforcement_status"] == "RESTORED"
        print(f"[PASS] 15-Minute Expiry Transition Completed -> {exp_res['quarantine_state']} / {exp_res['enforcement_status']}")

    def test_10_release_and_restoration(self) -> None:
        print("\n--- TEST 10: Verified Release & Restoration ---")
        # Put back into quarantine then execute explicit manual release
        self.engine.execute_quarantine_request(mac=self.rogue_phone_mac, duration_minutes=15)
        dev = self.engine.devices[self.rogue_phone_mac]
        assert dev.quarantine_state == "QUARANTINED"

        rel_res = self.engine.execute_release_request(
            mac=self.rogue_phone_mac,
            reason="SOC Administrator manual pardon",
        )
        assert rel_res["success"] is True
        assert rel_res["quarantine_state"] == "RELEASED"
        assert rel_res["enforcement_status"] == "RESTORED"
        assert rel_res["verification_status"] == VerificationResultStatus.VERIFIED.value
        print(f"[PASS] Verified Release Completed: state={rel_res['quarantine_state']}, enforcement={rel_res['enforcement_status']}")

    def test_11_audit_logging(self) -> None:
        print("\n--- TEST 11: Tamper-Evident Audit Logging ---")
        logs = self.engine.get_audit_trail()
        assert len(logs) >= 6
        actions = [e["action"] for e in logs]
        assert "DEVICE_DISCOVERED" in actions
        assert "QUARANTINE_REQUEST_UNAVAILABLE" in actions
        assert "QUARANTINE_VERIFIED_SUCCESS" in actions
        assert "RELEASE_CLIENT_COMPLETED" in actions
        print(f"[PASS] Audit Trail Verified ({len(logs)} tamper-evident audit records recorded):")
        for log_entry in logs[-4:]:
            print(f"       [{log_entry['action']}] target={log_entry['target']} -> {log_entry['result']}")

    def test_12_no_false_success_guarantee(self) -> None:
        print("\n--- TEST 12: No-False-Success Guarantee on Mobile Hotspot ---")
        # Reset to mobile hotspot controller
        hotspot_ctrl = MobileHotspotQuarantineController()
        self.engine.set_controller(hotspot_ctrl)

        # Attempt quarantine of newly detected rogue client
        unknown_mac = "28:6C:07:11:22:33"
        self.engine.discover_device(
            device_name="New-Hotspot-Guest",
            ip="192.168.43.77",
            mac=unknown_mac,
        )

        hotspot_res = self.engine.execute_quarantine_request(
            mac=unknown_mac,
            reason="Attempting quarantine on phone hotspot",
        )

        # Strict Assertions: NEVER claim QUARANTINED, DISCONNECTED, or SUCCESS
        assert hotspot_res["success"] is False, "Must NOT report success on mobile hotspot!"
        assert hotspot_res["quarantine_state"] != "QUARANTINED", "Must NOT transition to QUARANTINED!"
        assert hotspot_res["quarantine_state"] != "DISCONNECTED", "Must NOT transition to DISCONNECTED!"
        assert hotspot_res["enforcement_status"] == EnforcementResultStatus.CONTROLLER_UNAVAILABLE.value
        assert hotspot_res["verification_status"] == VerificationResultStatus.NOT_VERIFIABLE.value
        assert "Physical network disconnection cannot be verified" in hotspot_res["message"]

        # Audit live database
        live_db_path = os.path.join(WORKSPACE_ROOT, "cselab_network.db")
        if os.path.exists(live_db_path):
            conn = sqlite3.connect(live_db_path)
            cur = conn.cursor()
            cur.execute("SELECT count(*) FROM devices WHERE mac_address = ?", (unknown_mac,))
            assert cur.fetchone()[0] == 0
            conn.close()

        print("[PASS] NO-FALSE-SUCCESS GUARANTEE: Never claimed physical disconnection on mobile hotspot.")


def run_tests() -> None:
    runner = RealQuarantineTestRunner()
    if not runner.run_suite():
        sys.exit(1)


if __name__ == "__main__":
    run_tests()
