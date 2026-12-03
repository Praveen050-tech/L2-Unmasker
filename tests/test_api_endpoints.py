"""
API Integration & Scenario Endpoint Test using FastAPI TestClient
"""

import os
import sys

sys.stdout.reconfigure(encoding='utf-8')
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from fastapi.testclient import TestClient
from main import app
from backend.database import init_db
from backend.security.auth import seed_default_admin

client = TestClient(app)

def test_api():
    init_db()
    seed_default_admin()

    # 1. Login
    login_resp = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
    assert login_resp.status_code == 200, f"Login failed: {login_resp.text}"
    token = login_resp.json()["token"]
    headers = {"Authorization": f"Bearer {token}"}
    print("[PASS] Admin login successful.")

    # 2. Query Devices
    dev_resp = client.get("/api/devices", headers=headers)
    assert dev_resp.status_code == 200
    print(f"[PASS] /api/devices returned {len(dev_resp.json()['devices'])} devices.")

    # 3. Query Stats
    stats_resp = client.get("/api/security/stats", headers=headers)
    assert stats_resp.status_code == 200
    print(f"[PASS] /api/security/stats returned: {stats_resp.json()['stats']}")

    # 4. Query Quarantine Sessions
    quar_resp = client.get("/api/quarantine/active", headers=headers)
    assert quar_resp.status_code == 200
    print(f"[PASS] /api/quarantine/active returned {len(quar_resp.json()['active_sessions'])} active sessions.")

    # 5. Run Scenario Acceptance Test
    scen_resp = client.post("/api/security/test-scenario", headers=headers)
    assert scen_resp.status_code == 200, f"Scenario test failed: {scen_resp.text}"
    scen_data = scen_resp.json()
    assert scen_data["success"] is True
    assert scen_data["device_a_admin"]["protected"] is True
    assert scen_data["device_a_admin"]["device_status"] != "QUARANTINED"
    assert scen_data["device_b_client"]["status"] == "🔴 QUARANTINED"
    assert scen_data["device_b_client"]["network_access"] == "🔒 NETWORK ACCESS BLOCKED"
    print(f"[PASS] /api/security/test-scenario verified:")
    print(f"       Device A: {scen_data['device_a_admin']['name']} -> {scen_data['device_a_admin']['status']} | {scen_data['device_a_admin']['admin_access']}")
    print(f"       Device B: {scen_data['device_b_client']['name']} -> {scen_data['device_b_client']['status']} | {scen_data['device_b_client']['network_access']} | Enforcement: {scen_data['device_b_client']['enforcement_status']}")

    print("\n========================================================")
    print("ALL API ENDPOINTS & SCENARIO TESTS PASSED SUCCESSFULLY!")
    print("========================================================")

if __name__ == "__main__":
    test_api()
