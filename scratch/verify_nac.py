import urllib.request
import json
import time

def test_api():
    # 1. Login
    req = urllib.request.Request(
        "http://127.0.0.1:8000/api/auth/login",
        data=json.dumps({"username": "admin@cselab.local", "password": "AdminPass123!"}).encode("utf-8"),
        headers={"Content-Type": "application/json"}
    )
    resp = urllib.request.urlopen(req)
    login_data = json.loads(resp.read().decode())
    token = login_data["token"]
    print("[PASS] Login success:", login_data["admin"]["username"])

    # 2. Wi-Fi Status
    req_wifi = urllib.request.Request(
        "http://127.0.0.1:8000/api/network/wifi-status",
        headers={"Authorization": f"Bearer {token}"}
    )
    resp_wifi = urllib.request.urlopen(req_wifi)
    wifi_data = json.loads(resp_wifi.read().decode())
    print("\n[PASS] WiFi Status:")
    print(json.dumps(wifi_data, indent=2))

    # 3. Live Wi-Fi Clients
    req_dev = urllib.request.Request(
        "http://127.0.0.1:8000/api/devices",
        headers={"Authorization": f"Bearer {token}"}
    )
    resp_dev = urllib.request.urlopen(req_dev)
    dev_data = json.loads(resp_dev.read().decode())
    devices = dev_data.get("devices", [])
    print(f"\n[PASS] Live Wi-Fi Clients ({len(devices)}):")
    for d in devices:
        print(f"  * Name: {d['device_name']} | MAC: {d['mac_address']} | IP: {d['current_ip']} | Auth: {d['authorization_status']} | Conn: {d['connection_status']} | Host: {d.get('is_host_device')} | GW: {d.get('is_gateway')}")

    # 4. Security Stats
    req_stats = urllib.request.Request(
        "http://127.0.0.1:8000/api/security/stats",
        headers={"Authorization": f"Bearer {token}"}
    )
    resp_stats = urllib.request.urlopen(req_stats)
    stats_data = json.loads(resp_stats.read().decode())
    print("\n[PASS] Security Stats:")
    print(json.dumps(stats_data, indent=2))

    # 5. Test Refresh Endpoint
    req_refresh = urllib.request.Request(
        "http://127.0.0.1:8000/api/devices/refresh",
        data=b"{}",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    )
    resp_refresh = urllib.request.urlopen(req_refresh)
    refresh_data = json.loads(resp_refresh.read().decode())
    print(f"\n[PASS] Refresh successful: {len(refresh_data.get('devices', []))} active devices returned.")

if __name__ == "__main__":
    test_api()
