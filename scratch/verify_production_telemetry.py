"""
Comprehensive Production Telemetry & NAC Integrity Verification Script
"""
import sqlite3
import time
import json
import os
import sys
from pathlib import Path

# Add project root to sys.path
BASE_DIR = Path(__file__).parent.parent.resolve()
sys.path.insert(0, str(BASE_DIR))

from fastapi.testclient import TestClient
from main import app
from backend.database import init_db, get_db_connection
from backend.security.auth import create_session, seed_default_admin

def main():
    print("=" * 60)
    print("RUNNING NAC PRODUCTION TELEMETRY INTEGRITY VERIFICATION")
    print("=" * 60)

    # 1. Initialize DB & Admin
    init_db()
    seed_default_admin()
    token = create_session("admin", "ADMIN")
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {token}"}

    # 2. Verify Database is Clean of Mock Data
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM devices WHERE data_source = 'TEST_SIMULATION'")
    sim_count = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM devices WHERE mac_address = '00:11:22:33:44:55'")
    fake_mac_count = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM devices WHERE current_ip = '0.0.0.0'")
    fake_ip_count = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM authorizations WHERE mac_address = '00:11:22:33:44:55'")
    fake_auth_count = cur.fetchone()[0]
    cur.execute("SELECT test_simulation_mode FROM security_policies ORDER BY id DESC LIMIT 1")
    policy_mode = cur.fetchone()[0]
    conn.close()

    print(f"[*] TEST_SIMULATION devices in DB: {sim_count} (Expected: 0)")
    print(f"[*] Fake MAC 00:11:22:33:44:55 in DB: {fake_mac_count} (Expected: 0)")
    print(f"[*] Fake IP 0.0.0.0 in DB: {fake_ip_count} (Expected: 0)")
    print(f"[*] Fake Authorizations in DB: {fake_auth_count} (Expected: 0)")
    print(f"[*] Security Policy Mode: {policy_mode} (Expected: 0 = Production)")

    assert sim_count == 0, f"Error: Found {sim_count} simulation devices in DB"
    assert fake_mac_count == 0, f"Error: Found fake MAC in DB"
    assert fake_ip_count == 0, f"Error: Found fake IP 0.0.0.0 in DB"
    assert fake_auth_count == 0, f"Error: Found fake auth record in DB"
    assert policy_mode == 0, f"Error: Default policy not in production mode"

    # 3. Test Wi-Fi Status Endpoint
    res_wifi = client.get("/api/network/wifi-status", headers=headers)
    assert res_wifi.status_code == 200, f"Failed: {res_wifi.text}"
    wifi_data = res_wifi.json()
    iface = wifi_data["interface"]
    print(f"\n[+] Wi-Fi Telemetry Source: {iface.get('telemetry_source')}")
    print(f"[+] Wi-Fi SSID: {iface.get('ssid')}")
    print(f"[+] Wi-Fi Interface: {iface.get('name')}")
    print(f"[+] Wi-Fi BSSID: {iface.get('bssid')}")
    print(f"[+] Wi-Fi Host IP: {iface.get('ip')}")
    print(f"[+] Wi-Fi Gateway: {iface.get('gateway')}")
    print(f"[+] Wi-Fi Subnet: {iface.get('subnet')}")
    print(f"[+] Wi-Fi DNS: {iface.get('dns')}")
    print(f"[+] Wi-Fi Status: {iface.get('status')}")

    # 4. Test Live Devices Endpoint
    res_dev = client.get("/api/devices", headers=headers)
    assert res_dev.status_code == 200
    dev_data = res_dev.json()
    live_devices = dev_data["devices"]
    print(f"\n[+] Live Devices Returned: {len(live_devices)}")
    for d in live_devices[:5]:
        print(f"    - Device: {d['device_name']} | MAC: {d['mac_address']} | IP: {d['current_ip']} | Status: {d['connection_status']} | Auth: {d['authorization_status']}")

    # Check that no live device has fake name or fake MAC
    for d in live_devices:
        assert "Dean" not in d["device_name"], f"Found fake Dean device: {d}"
        assert "Turing" not in d["owner_info"], f"Found fake Turing owner: {d}"
        assert d["mac_address"] != "00:11:22:33:44:55", f"Found fake MAC: {d}"

    # 5. Test Authorized Registry Endpoint
    res_reg = client.get("/api/authorizations/registry", headers=headers)
    assert res_reg.status_code == 200
    reg_data = res_reg.json()
    registry = reg_data["registry"]
    print(f"\n[+] Authorized Registry Records: {len(registry)}")
    for r in registry:
        print(f"    - Name: {r['device_name']} | MAC: {r['mac_address']} | Status: {r['auth_status']} | By: {r['authorized_by']}")
        assert "Dean" not in r["device_name"]
        assert r["mac_address"] != "00:11:22:33:44:55"

    # 6. Test Authorizing a Real Device (or Pre-registering a new clean test MAC)
    test_mac = "CA:FE:BA:BE:01:99"
    reg_payload = {
        "mac_address": test_mac,
        "device_name": "Official Verified Lab Station",
        "owner_info": "Lab Infrastructure Unit #1",
        "device_type": "Wireless Client",
        "reason": "Explicit verification grant"
    }
    res_add = client.post("/api/authorizations/register", json=reg_payload, headers=headers)
    assert res_add.status_code == 200
    added_dev = res_add.json()["device"]
    print(f"\n[+] Successfully Registered Device: {added_dev['mac_address']} -> {added_dev['authorization_status']}")
    assert added_dev["current_ip"] is None or added_dev["current_ip"] != "0.0.0.0"

    # Verify it appears in registry
    res_reg2 = client.get("/api/authorizations/registry", headers=headers)
    assert any(r["mac_address"] == test_mac for r in res_reg2.json()["registry"])

    # 7. Test Revoking Authorization
    res_revoke = client.post(f"/api/devices/{added_dev['id']}/revoke", json={"reason": "Test revocation"}, headers=headers)
    assert res_revoke.status_code == 200
    revoked_dev = res_revoke.json()["device"]
    print(f"[+] Successfully Revoked Authorization: {revoked_dev['mac_address']} -> {revoked_dev['authorization_status']}")
    assert revoked_dev["authorization_status"] == "UNAUTHORIZED"

    # Clean up test device from DB
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("DELETE FROM authorizations WHERE mac_address = ?", (test_mac,))
    cur.execute("DELETE FROM devices WHERE mac_address = ?", (test_mac,))
    cur.execute("DELETE FROM security_events WHERE mac_address = ?", (test_mac,))
    conn.commit()
    conn.close()

    # 8. Test Security Stats Calculation
    res_stats = client.get("/api/security/stats", headers=headers)
    assert res_stats.status_code == 200
    stats = res_stats.json()["stats"]
    print(f"\n[+] Dashboard Stats Computed:")
    print(f"    - Total Monitored: {stats['total_devices']}")
    print(f"    - Authorized: {stats['authorized_devices']}")
    print(f"    - Unauthorized: {stats['unauthorized_devices']}")
    print(f"    - Suspicious: {stats['suspicious_devices']}")
    print(f"    - Quarantined: {stats['quarantined_devices']}")
    print(f"    - Critical Alerts: {stats['critical_alerts']}")
    print(f"    - Production Mode Active: {not stats['test_simulation_mode']}")

    print("\n" + "=" * 60)
    print("ALL PRODUCTION INTEGRITY TESTS PASSED SUCCESSFULLY!")
    print("=" * 60)

if __name__ == "__main__":
    main()
