"""
Verification of newly added API endpoints and mode separation
"""
import time
from fastapi.testclient import TestClient
from main import app
from backend.security.auth import create_session, seed_default_admin
from backend.database import init_db

def test_api():
    init_db()
    seed_default_admin()
    token = create_session("admin", "ADMIN")
    headers = {"Authorization": f"Bearer {token}"}
    client = TestClient(app)

    print("1. Testing GET /api/network/wifi-status...")
    r = client.get("/api/network/wifi-status", headers=headers)
    assert r.status_code == 200, f"Status code: {r.status_code}"
    data = r.json()
    print("   [OK] Wi-Fi status response:", data["interface"]["ssid"], data["interface"]["ip"])

    print("2. Testing POST /api/authorizations/register (Pre-register device)...")
    r2 = client.post("/api/authorizations/register", json={
        "mac_address": "00:11:22:33:44:55",
        "device_name": "Dean MacBook Pro M3",
        "owner_info": "Prof. Turing / ID: CSE-001",
        "device_type": "Laptop",
        "reason": "Official faculty laptop grant"
    }, headers=headers)
    assert r2.status_code == 200, f"Status code: {r2.status_code}, {r2.text}"
    print("   [OK] Registered device successfully:", r2.json()["message"])

    print("3. Testing GET /api/authorizations/registry...")
    r3 = client.get("/api/authorizations/registry", headers=headers)
    assert r3.status_code == 200
    reg = r3.json()["registry"]
    assert any(x["mac_address"] == "00:11:22:33:44:55" for x in reg)
    print(f"   [OK] Registry returned {len(reg)} records with target MAC present.")

    print("4. Testing POST /api/config/toggle-mode...")
    r4 = client.post("/api/config/toggle-mode", headers=headers)
    assert r4.status_code == 200
    print("   [OK] Toggle mode result:", r4.json()["mode_label"])

    print("5. Testing GET /api/security/stats...")
    r5 = client.get("/api/security/stats", headers=headers)
    assert r5.status_code == 200
    stats = r5.json()["stats"]
    print("   [OK] Security stats returned:", stats)

    print("=== ALL NEW ENDPOINTS & FEATURES VERIFIED SUCCESSFULLY ===")

if __name__ == "__main__":
    test_api()
