"""Quick audit of existing database records."""
import sqlite3

conn = sqlite3.connect('cselab_network.db')
conn.row_factory = sqlite3.Row
cur = conn.cursor()

print("=== ALL DEVICES ===")
cur.execute("SELECT id, device_name, mac_address, current_ip, data_source, authorization_status FROM devices ORDER BY id")
for r in cur.fetchall():
    print(dict(r))

print("\n=== TEST_SIMULATION + OFFICIAL_REGISTRY devices ===")
cur.execute("SELECT id, device_name, mac_address, current_ip, data_source FROM devices WHERE data_source IN ('TEST_SIMULATION', 'OFFICIAL_REGISTRY')")
for r in cur.fetchall():
    print(dict(r))

print("\n=== AUTHORIZATIONS ===")
cur.execute("SELECT * FROM authorizations ORDER BY authorized_at DESC")
for r in cur.fetchall():
    print(dict(r))

print("\n=== SECURITY POLICIES ===")
cur.execute("SELECT * FROM security_policies")
for r in cur.fetchall():
    print(dict(r))

conn.close()
