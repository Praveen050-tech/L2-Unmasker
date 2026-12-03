"""
One-time database purge script.
Removes all mock/fake/simulation device records from the production database.
Run ONCE before restarting the server.
"""
import sqlite3
import sys
import time

sys.stdout.reconfigure(encoding='utf-8')

DB_FILE = "cselab_network.db"

conn = sqlite3.connect(DB_FILE)
conn.row_factory = sqlite3.Row
conn.execute("PRAGMA foreign_keys=ON")
cur = conn.cursor()

# ── 1. Identify device IDs that are fake/mock ────────────────────────────────

# All TEST_SIMULATION records
cur.execute("SELECT id, device_name, mac_address FROM devices WHERE data_source = 'TEST_SIMULATION'")
sim_rows = cur.fetchall()
sim_ids = [r["id"] for r in sim_rows]
print(f"\n[PURGE] TEST_SIMULATION devices ({len(sim_rows)}):")
for r in sim_rows:
    print(f"  id={r['id']}  mac={r['mac_address']}  name={r['device_name']}")

# All OFFICIAL_REGISTRY records whose IPs are 0.0.0.0 or that have clearly fake MACs
# (Dean MacBook Pro M3 — 00:11:22:33:44:55 — and any other pre-registered fake devices)
cur.execute(
    """SELECT id, device_name, mac_address, current_ip FROM devices
       WHERE data_source = 'OFFICIAL_REGISTRY'
         AND (current_ip = '0.0.0.0' OR current_ip IS NULL OR current_ip = '')"""
)
reg_rows = cur.fetchall()
reg_ids = [r["id"] for r in reg_rows]
print(f"\n[PURGE] OFFICIAL_REGISTRY placeholder devices ({len(reg_rows)}):")
for r in reg_rows:
    print(f"  id={r['id']}  mac={r['mac_address']}  name={r['device_name']}  ip={r['current_ip']}")

all_mock_ids = list(set(sim_ids + reg_ids))
print(f"\n[PURGE] Total device IDs to delete: {all_mock_ids}")

if not all_mock_ids:
    print("\n[INFO] No mock devices found. Database is already clean.")
else:
    placeholders = ",".join("?" * len(all_mock_ids))

    # Delete from dependent tables first (FK cascade should handle it, but be explicit)
    cur.execute(f"DELETE FROM ip_mac_history WHERE device_id IN ({placeholders})", all_mock_ids)
    hist_del = cur.rowcount
    print(f"\n[PURGE] Deleted {hist_del} ip_mac_history records")

    cur.execute(f"DELETE FROM security_events WHERE device_id IN ({placeholders})", all_mock_ids)
    ev_del = cur.rowcount
    print(f"[PURGE] Deleted {ev_del} security_events records")

    cur.execute(f"DELETE FROM authorizations WHERE device_id IN ({placeholders})", all_mock_ids)
    auth_del = cur.rowcount
    print(f"[PURGE] Deleted {auth_del} authorization records")

    cur.execute(f"DELETE FROM quarantine_sessions WHERE device_id IN ({placeholders})", all_mock_ids)
    q_del = cur.rowcount
    print(f"[PURGE] Deleted {q_del} quarantine_session records")

    cur.execute(f"DELETE FROM devices WHERE id IN ({placeholders})", all_mock_ids)
    dev_del = cur.rowcount
    print(f"[PURGE] Deleted {dev_del} device records")

    # ── 2. Also purge dangling authorizations for known fake MACs ─────────────
    KNOWN_FAKE_MACS = [
        "00:11:22:33:44:55",   # Dean MacBook Pro M3
        "00:1A:2B:EE:FF:01",   # [SIM] Gateway
        "AC:DE:48:11:22:33",   # [SIM] Prof. Turing MacBook
        "70:85:C2:44:55:66",   # [SIM] Workstation 1
        "3C:D9:2B:77:88:99",   # [SIM] Workstation 2
        "DC:A6:32:AA:BB:CC",   # [SIM] IoT Gateway
        "00:E0:4C:99:AA:BB",   # [SIM] Rogue Device
    ]
    mac_placeholders = ",".join("?" * len(KNOWN_FAKE_MACS))
    cur.execute(f"DELETE FROM authorizations WHERE mac_address IN ({mac_placeholders})", KNOWN_FAKE_MACS)
    orphan_auth = cur.rowcount
    print(f"[PURGE] Deleted {orphan_auth} dangling authorization records for known fake MACs")

    # ── 3. Also purge dangling security_events for fake MACs ──────────────────
    cur.execute(f"DELETE FROM security_events WHERE mac_address IN ({mac_placeholders})", KNOWN_FAKE_MACS)
    orphan_ev = cur.rowcount
    print(f"[PURGE] Deleted {orphan_ev} dangling security_event records for known fake MACs")

    conn.commit()
    print("\n[OK] Database purge committed successfully.")

# ── 4. Ensure policy is in Production Mode (test_simulation_mode = 0) ─────────
cur.execute("SELECT test_simulation_mode FROM security_policies ORDER BY id DESC LIMIT 1")
row = cur.fetchone()
if row:
    if row["test_simulation_mode"] == 1:
        cur.execute(
            "UPDATE security_policies SET test_simulation_mode = 0, updated_at = ? WHERE id = (SELECT id FROM security_policies ORDER BY id DESC LIMIT 1)",
            (time.time(),),
        )
        conn.commit()
        print("\n[FIX] Policy updated: test_simulation_mode = 0 (Production Mode)")
    else:
        print("\n[OK] Policy already in Production Mode (test_simulation_mode = 0)")

# ── 5. Final verification count ───────────────────────────────────────────────
cur.execute("SELECT COUNT(*) FROM devices WHERE data_source IN ('TEST_SIMULATION', 'OFFICIAL_REGISTRY')")
remaining = cur.fetchone()[0]
print(f"\n[VERIFY] Remaining TEST_SIMULATION / OFFICIAL_REGISTRY device records: {remaining}")
if remaining == 0:
    print("[VERIFY] ✓ Database is clean — no fake records remain.")
else:
    print("[VERIFY] ✗ Some records were not purged. Check above for details.")

cur.execute("SELECT COUNT(*) FROM authorizations")
auth_total = cur.fetchone()[0]
cur.execute("SELECT COUNT(*) FROM devices")
dev_total = cur.fetchone()[0]
print(f"\n[SUMMARY] Total devices remaining: {dev_total}")
print(f"[SUMMARY] Total authorizations remaining: {auth_total}")

conn.close()
