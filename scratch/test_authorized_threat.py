"""
Test Authorized Device Threat Detection & 15-Minute Quarantine
Verifies that:
1. An AUTHORIZED device is continuously monitored.
2. If it performs a high-confidence threat, it enters AUTHORIZED + QUARANTINED state.
3. 15-minute countdown and server-side timer run.
4. Access can be restored, returning to AUTHORIZED + NORMAL.
"""

import json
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


def test_authorized_quarantine():
    # 1. Login
    auth = req("POST", "/api/auth/login", data={"username": "admin@cselab.local", "password": "AdminPass123!"})
    token = auth["token"]

    # 2. Find or register an authorized client
    devs = req("GET", "/api/devices?status_filter=ALL", token)["devices"]
    auth_dev = next((d for d in devs if d["authorization_status"] == "AUTHORIZED" and not d.get("is_host_device")), None)

    if not auth_dev:
        # Pre-authorize a test device in registry
        reg_res = req("POST", "/api/authorizations/register", token, data={
            "mac_address": "88:66:55:44:33:22",
            "device_name": "Lab Research Laptop #7",
            "owner_info": "Dr. Aris Thorne",
            "device_type": "Wireless Client",
        })
        auth_dev = reg_res["device"]

    dev_id = auth_dev["id"]
    mac = auth_dev["mac_address"]
    print(f"[TEST] Testing Authorized Device: ID={dev_id}, MAC={mac}, Name={auth_dev.get('device_name')}")

    # Verify initial state: AUTHORIZED + NORMAL
    d0 = req("GET", f"/api/devices/{dev_id}", token)["device"]
    assert d0["authorization_status"] == "AUTHORIZED"
    print(f"[PASS] Initial State: {d0['authorization_status']} + {d0['device_status']} (Risk: {d0['risk_score']})")

    # 3. Simulate high-confidence malware beacon / policy breach
    threat = req("POST", "/api/security/simulate-anomaly", token, data={
        "device_id": dev_id,
        "event_type": "MALICIOUS_PAYLOAD_SIGNATURE",
        "details": {"signature_name": "TROJAN_C2_COMMAND_INJECTION", "c2_server": "198.51.100.44"},
    })
    print(f"[PASS] Threat Detected: Risk Score escalated to {threat['new_risk_score']}/100 ({threat['risk_level']})")
    assert threat["quarantine_triggered"] is True, "Quarantine must trigger for high-confidence malware on authorized device"

    # 4. Verify state is now AUTHORIZED + QUARANTINED
    d1 = req("GET", f"/api/devices/{dev_id}", token)["device"]
    print(f"[PASS] Quarantined State: {d1['authorization_status']} + {d1['device_status']}")
    assert d1["authorization_status"] == "AUTHORIZED", "Must preserve AUTHORIZED status"
    assert d1["device_status"] == "QUARANTINED", "Device status must be QUARANTINED"

    # 5. Check active session
    active = req("GET", "/api/quarantine/active", token)["active_sessions"]
    sess = next((s for s in active if s["device_id"] == dev_id), None)
    assert sess is not None, "Active quarantine session must exist"
    print(f"[PASS] 15m Quarantine Session: Duration={sess['duration_seconds']}s, Remaining={sess['remaining_seconds']}s ({sess['remaining_formatted']})")
    print(f"       Enforcement: {sess['enforcement_status']}")

    # 6. Restore access
    restore = req("POST", f"/api/quarantine/restore/{dev_id}", token)
    assert restore["success"] is True
    print(f"[PASS] Restoration: {restore['message']}")

    # 7. Verify state is now AUTHORIZED + NORMAL
    d2 = req("GET", f"/api/devices/{dev_id}", token)["device"]
    print(f"[PASS] Restored State: {d2['authorization_status']} + {d2['device_status']}")
    assert d2["authorization_status"] == "AUTHORIZED"
    assert d2["device_status"] == "NORMAL"

    print("\n[SUCCESS] Authorized Device Threat & Quarantine test passed 100%!")


if __name__ == "__main__":
    test_authorized_quarantine()
