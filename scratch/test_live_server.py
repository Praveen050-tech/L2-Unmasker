import urllib.request
import json

# Authenticate
login_req = urllib.request.Request(
    'http://127.0.0.1:8000/api/auth/login', 
    data=json.dumps({'username': 'admin', 'password': 'admin123'}).encode('utf-8'),
    headers={'Content-Type': 'application/json'}
)
with urllib.request.urlopen(login_req) as res:
    token = json.loads(res.read().decode('utf-8'))['token']

headers = {'Authorization': f'Bearer {token}'}

def get(path):
    req = urllib.request.Request(f'http://127.0.0.1:8000{path}', headers=headers)
    with urllib.request.urlopen(req) as res:
        return json.loads(res.read().decode('utf-8'))

# Test stats
stats = get('/api/security/stats')['stats']
print('=== DASHBOARD STATS ===')
for k, v in stats.items():
    print(f'  {k}: {v}')

# Test live devices
devices = get('/api/devices')['devices']
print(f'\n=== LIVE DEVICES ({len(devices)}) ===')
for d in devices:
    print(f"  - Device: {d['device_name']} | MAC: {d['mac_address']} | IP: {d['current_ip']} | Status: {d['connection_status']}")

# Test authorized registry
registry = get('/api/authorizations/registry')['registry']
print(f'\n=== AUTHORIZED REGISTRY ({len(registry)}) ===')
if not registry:
    print('  [EMPTY STATE] No authorized devices registered yet.')
else:
    for r in registry:
        print(f"  - Device: {r['device_name']} | MAC: {r['mac_address']} | Status: {r['auth_status']}")

# Test wifi interface
wifi = get('/api/network/wifi-status')['interface']
print('\n=== WI-FI SETTINGS / TELEMETRY ===')
print(f"  Status: {wifi.get('status')}")
print(f"  SSID: {wifi.get('ssid')}")
print(f"  Interface: {wifi.get('name')}")
print(f"  BSSID/AP: {wifi.get('bssid')}")
print(f"  Host IP: {wifi.get('ip')}")
print(f"  Gateway: {wifi.get('gateway')}")
print(f"  Subnet: {wifi.get('subnet')}")
print(f"  DNS: {wifi.get('dns')}")
print(f"  Signal: {wifi.get('signal')}")
print(f"  Telemetry Source: {wifi.get('telemetry_source')}")
print(f"  Last Update: {wifi.get('last_telemetry_update')}")
