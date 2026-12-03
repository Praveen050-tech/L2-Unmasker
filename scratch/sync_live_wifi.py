"""
Synchronize live Wi-Fi telemetry and sweep the active subnet to populate real devices in the DB.
"""
import sys
import os
import json
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.database import init_db, get_db_connection
from backend.services.discovery_service import get_wifi_interface_info, get_real_system_arp_table
from backend.services.correlation_service import correlate_device_identity

def main():
    print("=" * 60)
    print("SYNCHRONIZING LIVE WI-FI NETWORK TELEMETRY")
    print("=" * 60)

    # 1. Initialize & clean database
    init_db()

    # 2. Gather live Wi-Fi interface details
    wifi = get_wifi_interface_info()
    print(f"\n[1] ACTIVE WI-FI INTERFACE:")
    print(f"    SSID:       {wifi.get('ssid')}")
    print(f"    BSSID:      {wifi.get('bssid')}")
    print(f"    Host IP:    {wifi.get('ip')}")
    print(f"    Host MAC:   {wifi.get('mac')}")
    print(f"    Gateway IP: {wifi.get('gateway')}")
    print(f"    Gateway MAC:{wifi.get('gateway_mac')}")
    print(f"    Subnet:     {wifi.get('subnet')}")
    print(f"    Status:     {wifi.get('status')}")

    # 3. Sweep subnet and read real ARP table
    print(f"\n[2] RUNNING ACTIVE SUBNET DISCOVERY SWEEP...")
    devices = get_real_system_arp_table(do_sweep=True)
    print(f"    Discovered {len(devices)} real devices on Wi-Fi '{wifi.get('ssid')}'.")

    # 4. Correlate into DB
    now = time.time()
    for d in devices:
        correlate_device_identity(
            mac=d["mac"],
            ip=d["ip"],
            hostname=d.get("hostname"),
            vendor=d.get("vendor"),
            device_name=d.get("device_name"),
            device_type=d.get("device_type"),
            owner_info=d.get("owner_info"),
            ssid=d.get("ssid"),
            ap_bssid=d.get("ap_bssid"),
            is_host_device=d.get("is_host_device", 0),
            is_gateway=d.get("is_gateway", 0),
            connection_status=d.get("connection_status", "CONNECTED"),
            data_source="LIVE_ARP_TABLE",
            last_seen=d.get("last_seen", now),
        )

    # 5. Transition off-subnet devices to OFFLINE
    active_prefix = wifi.get("subnet_prefix")
    conn = get_db_connection()
    cur = conn.cursor()
    if active_prefix and active_prefix != "NOT AVAILABLE":
        cur.execute(
            """
            UPDATE devices
            SET connection_status = 'OFFLINE'
            WHERE data_source = 'LIVE_ARP_TABLE'
              AND is_host_device = 0
              AND connection_status = 'CONNECTED'
              AND (current_ip NOT LIKE ? OR current_ip IS NULL)
            """,
            (f"{active_prefix}%",),
        )
        conn.commit()

    # 6. Report live summary
    cur.execute("SELECT COUNT(*) FROM devices WHERE connection_status = 'CONNECTED' AND data_source = 'LIVE_ARP_TABLE'")
    live_count = cur.fetchone()[0]

    cur.execute("SELECT COUNT(*) FROM devices WHERE connection_status = 'OFFLINE' AND data_source = 'LIVE_ARP_TABLE'")
    offline_count = cur.fetchone()[0]

    cur.execute("SELECT id, device_name, mac_address, current_ip, hostname, vendor, device_type, connection_status FROM devices WHERE connection_status = 'CONNECTED' ORDER BY is_host_device DESC, is_gateway DESC, id ASC LIMIT 15")
    sample_rows = [dict(r) for r in cur.fetchall()]
    conn.close()

    print(f"\n[3] DATABASE STATUS:")
    print(f"    Live Connected Clients on Current Wi-Fi: {live_count}")
    print(f"    Offline / Historical Records:            {offline_count}")
    print(f"\n[4] SAMPLE LIVE CLIENTS ON CURRENT WI-FI:")
    for row in sample_rows:
        print(f"    - [{row['current_ip']}] {row['device_name']} | MAC: {row['mac_address']} | Vendor: {row['vendor']} | Type: {row['device_type']}")

    print("\n" + "=" * 60)
    print("SYNCHRONIZATION COMPLETED SUCCESSFULLY")
    print("=" * 60)

if __name__ == "__main__":
    main()
