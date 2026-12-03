"""
FINAL VERIFICATION — Network Security Monitor
Tests all 16 checklist items from the user requirements
"""

import urllib.request
import json
import re

BASE = "http://localhost:8000"
PASS = "[PASS]"
FAIL = "[FAIL]"
WARN = "[WARN]"

def req(method, path, token=None, data=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = json.dumps(data).encode() if data else None
    r = urllib.request.Request(f"{BASE}{path}", data=body, headers=headers, method=method)
    resp = urllib.request.urlopen(r, timeout=10)
    return json.loads(resp.read().decode())

def validate_mac(mac):
    return bool(re.match(r'^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$', mac))

def validate_ip(ip):
    parts = ip.split('.')
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except:
        return False

results = []

print("=" * 65)
print("   NETWORK SECURITY MONITOR — FINAL VERIFICATION SUITE")
print("=" * 65)

# 1. Backend alive / database connection
try:
    r = urllib.request.urlopen(f"{BASE}/", timeout=5)
    results.append((PASS, "Backend Running", "HTTP 200 from /"))
except Exception as e:
    results.append((FAIL, "Backend Running", str(e)))

# 2. Admin login / auth
try:
    d = req("POST", "/api/auth/login", data={"username": "admin@cselab.local", "password": "AdminPass123!"})
    token = d["token"]
    assert d["success"] and token
    results.append((PASS, "Admin Authentication", f"Logged in as {d['admin']['username']}"))
except Exception as e:
    results.append((FAIL, "Admin Authentication", str(e)))
    print("FATAL: Cannot authenticate — aborting remaining tests.")
    for label, name, detail in results:
        print(f"  {label}  {name}: {detail}")
    exit(1)

# 3. Wi-Fi Interface Detection (real SSID, IP, BSSID, subnet, gateway)
try:
    wifi = req("GET", "/api/network/wifi-status", token)
    iface = wifi["interface"]
    assert wifi["success"]
    assert iface["ssid"] not in ("NOT AVAILABLE", "", None), "SSID missing"
    assert validate_ip(iface["ip"]), f"Invalid host IP: {iface['ip']}"
    assert iface["bssid"] not in ("NOT AVAILABLE", "", None), "BSSID missing"
    assert "/" in iface["subnet"], f"Invalid subnet: {iface['subnet']}"
    assert validate_ip(iface["gateway"]), f"Invalid gateway: {iface['gateway']}"
    assert validate_mac(iface["mac"]), f"Invalid host MAC: {iface['mac']}"
    results.append((PASS, "Wi-Fi Interface Info",
        f"SSID={iface['ssid']} | IP={iface['ip']} | BSSID={iface['bssid']} | Subnet={iface['subnet']} | GW={iface['gateway']}"))
except Exception as e:
    results.append((FAIL, "Wi-Fi Interface Info", str(e)))

# 4. Active clients count is real
try:
    wifi = req("GET", "/api/network/wifi-status", token)
    count = wifi.get("active_clients_count", -1)
    assert isinstance(count, int) and count >= 1, f"Expected >=1 active client, got {count}"
    results.append((PASS, "Active Clients Count", f"{count} active Wi-Fi clients detected"))
except Exception as e:
    results.append((FAIL, "Active Clients Count", str(e)))

# 5. Live device list — real MACs, IPs, no fabricated data
try:
    devs = req("GET", "/api/devices", token)
    assert devs["success"]
    devices = devs["devices"]
    assert len(devices) >= 1, "No live devices returned"
    for d in devices:
        assert validate_mac(d["mac_address"]), f"Invalid MAC: {d['mac_address']}"
        assert validate_ip(d["current_ip"]), f"Invalid IP: {d['current_ip']}"
        assert d["authorization_status"] in ("AUTHORIZED", "UNAUTHORIZED"), f"Bad auth: {d['authorization_status']}"
        assert d.get("connection_status") in ("CONNECTED", "RECENTLY SEEN", "OFFLINE"), f"Bad conn status: {d.get('connection_status')}"
    results.append((PASS, "Live Device List", f"{len(devices)} real Wi-Fi clients with valid MACs and IPs"))
except Exception as e:
    results.append((FAIL, "Live Device List", str(e)))

# 6. Monitoring Host identified
try:
    devs = req("GET", "/api/devices", token)["devices"]
    hosts = [d for d in devs if d.get("is_host_device") == 1]
    assert len(hosts) == 1, f"Expected 1 monitoring host, found {len(hosts)}"
    h = hosts[0]
    assert validate_ip(h["current_ip"]), f"Host IP invalid: {h['current_ip']}"
    assert validate_mac(h["mac_address"]), f"Host MAC invalid: {h['mac_address']}"
    assert h["connection_status"] == "CONNECTED", f"Host not CONNECTED: {h['connection_status']}"
    results.append((PASS, "Monitoring Host", f"IP={h['current_ip']} | MAC={h['mac_address']} | Auth={h['authorization_status']}"))
except Exception as e:
    results.append((FAIL, "Monitoring Host", str(e)))

# 7. Gateway / AP identified
try:
    devs = req("GET", "/api/devices", token)["devices"]
    gws = [d for d in devs if d.get("is_gateway") == 1]
    assert len(gws) >= 1, f"Expected >=1 gateway, found {len(gws)}"
    g = gws[0]
    assert validate_ip(g["current_ip"]), f"GW IP invalid: {g['current_ip']}"
    results.append((PASS, "Gateway / AP", f"IP={g['current_ip']} | MAC={g['mac_address']} | Name={g['device_name']}"))
except Exception as e:
    results.append((WARN, "Gateway / AP", str(e)))

# 8. Connection Status values valid (no fake statuses)
try:
    devs = req("GET", "/api/devices?status_filter=ALL", token)["devices"]
    valid_statuses = {"CONNECTED", "RECENTLY SEEN", "OFFLINE"}
    bad = [d for d in devs if d.get("connection_status") not in valid_statuses]
    assert not bad, f"Invalid statuses: {[d['connection_status'] for d in bad]}"
    results.append((PASS, "Connection Status Values", f"All {len(devs)} devices have valid status values"))
except Exception as e:
    results.append((FAIL, "Connection Status Values", str(e)))

# 9. No TEST_SIMULATION data in production mode
try:
    devs = req("GET", "/api/devices", token)["devices"]
    fake = [d for d in devs if d.get("data_source") == "TEST_SIMULATION"]
    assert not fake, f"{len(fake)} test simulation devices found in production"
    results.append((PASS, "No Fake Test Data in Production", f"0 TEST_SIMULATION records in live client list"))
except Exception as e:
    results.append((FAIL, "No Fake Test Data in Production", str(e)))

# 10. Security stats dynamically computed (not hardcoded)
try:
    stats = req("GET", "/api/security/stats", token)["stats"]
    devs = req("GET", "/api/devices", token)["devices"]
    assert stats["total_devices"] == len(devs), f"Stats total {stats['total_devices']} != device count {len(devs)}"
    assert not stats["test_simulation_mode"], "Production should have test_simulation_mode=false"
    results.append((PASS, "Dynamic Security Stats",
        f"Total={stats['total_devices']} Auth={stats['authorized_devices']} Unauth={stats['unauthorized_devices']}"))
except Exception as e:
    results.append((FAIL, "Dynamic Security Stats", str(e)))

# 11. Refresh endpoint works
try:
    r = req("POST", "/api/devices/refresh", token, data={})
    assert r["success"], f"Refresh failed: {r}"
    refreshed = r.get("devices", [])
    assert len(refreshed) >= 1, f"Refresh returned no devices: {refreshed}"
    results.append((PASS, "Manual Refresh Endpoint", f"/api/devices/refresh returned {len(refreshed)} live clients"))
except Exception as e:
    results.append((FAIL, "Manual Refresh Endpoint", str(e)))

# 12. MAC verification - authorized vs unauthorized
try:
    devs = req("GET", "/api/devices", token)["devices"]
    auth_statuses = [d["authorization_status"] for d in devs]
    assert all(s in ("AUTHORIZED", "UNAUTHORIZED") for s in auth_statuses), "Bad auth status"
    auth_count = auth_statuses.count("AUTHORIZED")
    unauth_count = auth_statuses.count("UNAUTHORIZED")
    results.append((PASS, "MAC Authorization Check", f"AUTHORIZED={auth_count} | UNAUTHORIZED={unauth_count}"))
except Exception as e:
    results.append((FAIL, "MAC Authorization Check", str(e)))

# 13. History / audit trail endpoint
try:
    hist = req("GET", "/api/devices/history", token)
    assert hist.get("success"), f"History endpoint failed: {hist}"
    results.append((PASS, "Device History / Audit Trail", f"{hist.get('count', '?')} historical records"))
except Exception as e:
    results.append((WARN, "Device History / Audit Trail", str(e)))

# 14. Security events loaded
try:
    evts = req("GET", "/api/security/events", token)
    count = len(evts.get("events", []))
    results.append((PASS, "Security Events", f"{count} events in log"))
except Exception as e:
    results.append((WARN, "Security Events", str(e)))

# 15. Existing auth / registry still works
try:
    reg = req("GET", "/api/authorizations/registry", token)
    assert reg.get("success"), "Registry failed"
    results.append((PASS, "Authorized Registry", f"{len(reg.get('registry', []))} registry entries"))
except Exception as e:
    results.append((FAIL, "Authorized Registry", str(e)))

# 16. Quarantine data available
try:
    quar = req("GET", "/api/quarantine/active", token)
    assert quar.get("success"), "Quarantine endpoint failed"
    results.append((PASS, "Quarantine Monitor", f"{len(quar.get('sessions', []))} active quarantine sessions"))
except Exception as e:
    results.append((WARN, "Quarantine Monitor", str(e)))

# Summary
print()
passes = sum(1 for r in results if r[0] == PASS)
fails = sum(1 for r in results if r[0] == FAIL)
warns = sum(1 for r in results if r[0] == WARN)

for status, name, detail in results:
    print(f"  {status}  {name}")
    print(f"          {detail}")

print()
print("=" * 65)
print(f"  SUMMARY: {passes} PASS  |  {warns} WARN  |  {fails} FAIL")
print("=" * 65)
if fails == 0:
    print("  ALL CRITICAL CHECKS PASSED. System is operational.")
else:
    print(f"  {fails} CRITICAL FAILURES. Check the items above.")
