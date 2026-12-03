"""
Automated Threat Detection & 15-Minute Quarantine Pipeline Verification Suite
Tests the complete defensive NAC workflow end-to-end:
DISCOVER -> IDENTIFY -> VERIFY -> MONITOR -> DETECT -> SCORE -> ALERT -> QUARANTINE -> COUNTDOWN -> RESTORE -> AUDIT
"""

import json
import time
import urllib.request

BASE_URL = "http://127.0.0.1:8000"


def req(method, path, token=None, data=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = json.dumps(data).encode("utf-8") if data is not None else None
    r = urllib.request.Request(f"{BASE_URL}{path}", data=body, headers=headers, method=method)
    resp = urllib.request.urlopen(r, timeout=10)
    return json.loads(resp.read().decode())


def test_quarantine_pipeline():
    print("=" * 70)
    print("  AUTOMATED THREAT DETECTION & 15-MINUTE QUARANTINE PIPELINE TEST")
    print("=" * 70)

    # 1. Admin Authentication
    auth_resp = req("POST", "/api/auth/login", data={"username": "admin@cselab.local", "password": "AdminPass123!"})
    assert auth_resp["success"], "Authentication failed"
    token = auth_resp["token"]
    print(f"[PASS] 1. Authenticated as: {auth_resp['admin']['username']}")

    # 2. Wi-Fi & Device Discovery Check
    wifi = req("GET", "/api/network/wifi-status", token)
    assert wifi["success"], "Wi-Fi status endpoint failed"
    iface = wifi["interface"]
    print(f"[PASS] 2. Real Telemetry active on SSID: {iface['ssid']} | Host IP: {iface['ip']} | MAC: {iface['mac']}")

    # 3. Retrieve Live Device List
    dev_resp = req("GET", "/api/devices", token)
    assert dev_resp["success"], "Devices list endpoint failed"
    devices = dev_resp.get("devices", [])
    print(f"[PASS] 3. Discovered {len(devices)} active devices on network")
    assert len(devices) > 0, "At least 1 device must be active on network"

    target_dev = None
    for d in devices:
        print(f"       * MAC: {d['mac_address']} | IP: {d['current_ip']} | Auth: {d['authorization_status']} | Status: {d['device_status']} | Risk: {d['risk_score']}/100")
        if not d.get("is_host_device"):
            target_dev = d

    if not target_dev:
        target_dev = devices[0]

    target_id = target_dev["id"]
    target_mac = target_dev["mac_address"]
    initial_auth = target_dev["authorization_status"]
    print(f"\n[INFO] Target Endpoint for Threat Simulation: ID={target_id}, MAC={target_mac}, Auth={initial_auth}")

    # 4. Trigger High-Confidence Defensive Threat Event
    print("\n[STEP] 4. Simulating high-confidence security violation (PORT_SCAN_INDICATOR + RESTRICTED_SUBNET_ACCESS)...")
    threat_res = req(
        "POST",
        "/api/security/simulate-anomaly",
        token,
        data={
            "device_id": target_id,
            "event_type": "RESTRICTED_SUBNET_ACCESS",
            "details": {"resource": "LAB_ADMIN_FIREWALL_GATEWAY", "protocol": "TCP/443", "ports_scanned": 120},
        },
    )

    assert threat_res["success"], "Threat simulation failed"
    print(f"[PASS] 4. Threat processed. New Risk Score: {threat_res['new_risk_score']}/100 ({threat_res['risk_level']})")
    assert threat_res["new_risk_score"] >= 60, "Risk score should escalate on critical threat"
    print(f"       Quarantine Triggered: {threat_res.get('quarantine_triggered')}")

    # 5. Verify Active 15-Minute Quarantine Session
    print("\n[STEP] 5. Verifying active quarantine session & server-side countdown...")
    active_quar = req("GET", "/api/quarantine/active", token)
    assert active_quar["success"], "Active quarantine endpoint failed"
    sessions = active_quar["active_sessions"]
    print(f"[PASS] 5. Active quarantine sessions: {len(sessions)}")

    matching_sess = [s for s in sessions if s["mac_address"] == target_mac]
    assert len(matching_sess) > 0, f"Device {target_mac} must have an active quarantine session"

    sess = matching_sess[0]
    print(f"       * MAC: {sess['mac_address']} | Duration: {sess['duration_seconds']}s (15 min)")
    print(f"       * Remaining: {sess['remaining_seconds']}s ({sess.get('remaining_formatted')})")
    print(f"       * Enforcement Status: {sess.get('enforcement_status')}")
    print(f"       * Reason: {sess.get('reason')}")

    assert sess["duration_seconds"] == 900, "Quarantine duration must be exactly 15 minutes (900s)"
    assert 800 <= sess["remaining_seconds"] <= 900, f"Remaining seconds must be ~900s, got {sess['remaining_seconds']}"

    # 6. Verify Device Record Preserves Authorization Status
    dev_check = req("GET", f"/api/devices/{target_id}", token)["device"]
    print(f"\n[PASS] 6. Device State Check:")
    print(f"       * Authorization Status: {dev_check['authorization_status']} (Preserved: {dev_check['authorization_status'] == initial_auth})")
    print(f"       * Device Status: {dev_check['device_status']} (Expected: QUARANTINED)")
    assert dev_check["device_status"] == "QUARANTINED", "Device status must be QUARANTINED"
    assert dev_check["authorization_status"] == initial_auth, "Authorization status must NOT change when quarantined"

    # 7. Verify Security Events Log
    events = req("GET", "/api/security/events", token)["events"]
    quar_events = [e for e in events if e.get("mac_address") == target_mac and e.get("event_type") == "DEVICE_QUARANTINED"]
    assert len(quar_events) > 0, "DEVICE_QUARANTINED security event must be recorded"
    print(f"[PASS] 7. Security Event recorded: {quar_events[0]['description']}")

    # 8. Test Administrator Override / Manual Access Restoration
    print("\n[STEP] 8. Testing administrator manual access restoration...")
    restore_res = req("POST", f"/api/quarantine/restore/{target_id}", token)
    assert restore_res["success"], "Restore endpoint failed"
    print(f"[PASS] 8. Restoration result: {restore_res['message']}")

    # 9. Verify Post-Restoration State
    dev_restored = req("GET", f"/api/devices/{target_id}", token)["device"]
    print(f"[PASS] 9. Restored Device State: Status={dev_restored['device_status']} | Auth={dev_restored['authorization_status']}")
    assert dev_restored["device_status"] == "NORMAL", "Device status must return to NORMAL after release"

    quar_after = req("GET", "/api/quarantine/active", token)["active_sessions"]
    matching_after = [s for s in quar_after if s["mac_address"] == target_mac]
    assert len(matching_after) == 0, "Active quarantine session must be cleared after release"
    print(f"[PASS] 10. Active quarantine sessions cleared for {target_mac}")

    print("\n" + "=" * 70)
    print("  ALL 10 VERIFICATION CHECKS PASSED SUCCESSFULLY!")
    print("=" * 70)


if __name__ == "__main__":
    test_quarantine_pipeline()
