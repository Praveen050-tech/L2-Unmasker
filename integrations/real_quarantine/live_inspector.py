"""
L2-Unmasker: Live Network Environment & Quarantine Inspector (CLI)

Interactive non-destructive inspection tool for testing in real environments
(e.g., Mobile Phone Hotspots, Lab Wi-Fi).

Features:
- Inspects live WLAN interface (SSID, BSSID, Host IP, Gateway).
- Probes gateway for management controller ports (SSH 22, HTTP 80, HTTPS 443).
- Accurately reports whether network controller capability is available.
- Discovers live peers using read-only OS telemetry (no mock injection).
- Demonstrates honest quarantine status evaluation on real connected devices.
- ZERO database pollution (does not touch cselab_network.db).
- ZERO rogue wireless disruptions (no ARP spoofing, no deauth, no jamming).
"""

from __future__ import annotations

import os
import socket
import sys
import time
from typing import Any, Dict, List

WORKSPACE_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if WORKSPACE_ROOT not in sys.path:
    sys.path.insert(0, WORKSPACE_ROOT)

from backend.services.discovery_service import get_wifi_interface_info, get_real_system_arp_table
from integrations.real_quarantine.enforcement_interface import (
    EnforcementResultStatus,
    MobileHotspotQuarantineController,
    ModularRouterController,
    VerificationResultStatus,
)
from integrations.real_quarantine.quarantine_engine import ClientIdentity, RealQuarantineEngine


def probe_management_port(host: str, port: int, timeout: float = 1.0) -> bool:
    """Safely probe if a management port is open on the gateway."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except Exception:
        return False


def run_live_inspection():
    print("=" * 80)
    print("  L2-UNMASKER: LIVE NETWORK ENVIRONMENT & QUARANTINE INSPECTOR")
    print("=" * 80)

    # 1. Inspect Live WLAN Interface
    print("\n[1] Reading Authoritative WLAN Telemetry...")
    wifi_info = get_wifi_interface_info()
    ssid = wifi_info.get("ssid", "UNKNOWN")
    bssid = wifi_info.get("bssid", "UNKNOWN")
    host_ip = wifi_info.get("ip", "UNKNOWN")
    host_mac = wifi_info.get("mac", "UNKNOWN")
    gateway_ip = wifi_info.get("gateway", "UNKNOWN")
    gateway_mac = wifi_info.get("gateway_mac", "UNKNOWN")

    print(f"    SSID:         {ssid}")
    print(f"    AP BSSID:     {bssid}")
    print(f"    Host IP:      {host_ip}")
    print(f"    Host MAC:     {host_mac}")
    print(f"    Gateway IP:   {gateway_ip}")
    print(f"    Gateway MAC:  {gateway_mac}")
    print(f"    Signal:       {wifi_info.get('signal', 'N/A')}")
    print(f"    Status:       {wifi_info.get('status', 'OFFLINE')}")

    # 2. Probe Gateway Controller Capability
    print("\n[2] Probing Gateway Controller Capability...")
    if gateway_ip not in ("NOT AVAILABLE", "UNKNOWN", None):
        ssh_open = probe_management_port(gateway_ip, 22)
        http_open = probe_management_port(gateway_ip, 80)
        https_open = probe_management_port(gateway_ip, 443)
        routeros_open = probe_management_port(gateway_ip, 8728)

        print(f"    SSH (Port 22):       {'OPEN' if ssh_open else 'CLOSED / REFUSED'}")
        print(f"    HTTP (Port 80):      {'OPEN' if http_open else 'CLOSED / REFUSED'}")
        print(f"    HTTPS (Port 443):    {'OPEN' if https_open else 'CLOSED / REFUSED'}")
        print(f"    RouterOS API (8728): {'OPEN' if routeros_open else 'CLOSED / REFUSED'}")

        has_management_api = ssh_open or routeros_open
    else:
        has_management_api = False

    # Instantiate appropriate controller based on live capabilities
    if has_management_api:
        controller = ModularRouterController(controller_type="DISCOVERED_ROUTER", host=gateway_ip, is_active=True)
        print("    --> Controller Capability: MANAGEMENT INTERFACE DETECTED")
    else:
        controller = MobileHotspotQuarantineController(hotspot_gateway_ip=gateway_ip)
        print("    --> Controller Capability: UNAVAILABLE (Mobile Hotspot / Unmanaged Gateway)")

    capabilities = controller.get_controller_capabilities()
    print(f"    --> Enforcement Status:   {capabilities['enforcement_status']}")
    print(f"    --> Verification Status:  {capabilities['verification_status']}")
    print(f"    --> Message:              \"{capabilities['message']}\"")

    # 3. Discover Live Network Peers
    print("\n[3] Reading Active Network Peers via Live ARP Cache...")
    engine = RealQuarantineEngine(controller=controller)

    # Register host device A
    engine.discover_device(
        device_name=f"Monitoring Host ({wifi_info.get('hostname', 'Host')})",
        ip=host_ip,
        mac=host_mac,
        is_host_device=True,
        vendor=wifi_info.get("vendor", "Monitoring Host"),
    )

    peers = get_real_system_arp_table()
    discovered_clients: List[ClientIdentity] = []

    for p in peers:
        p_mac = p.get("mac")
        p_ip = p.get("ip")
        if not p_mac or not p_ip or p_mac.upper() == host_mac.upper():
            continue

        client = engine.discover_device(
            device_name=p.get("device_name", f"Client ({p_ip})"),
            ip=p_ip,
            mac=p_mac,
            is_host_device=bool(p.get("is_host_device", 0)),
            vendor=p.get("vendor", "Unknown"),
        )
        discovered_clients.append(client)

    print(f"    Total Live Endpoints Discovered: {len(discovered_clients) + 1}")
    print("\n    Sample Discovered Endpoints:")
    print("    " + "-" * 75)
    print(f"    {'MAC Address':<20} {'IP Address':<16} {'Authorization':<14} {'Vendor / Classification'}")
    print("    " + "-" * 75)
    print(f"    {host_mac:<20} {host_ip:<16} {'AUTHORIZED':<14} [Host Device A (Admin)]")

    for c in discovered_clients[:5]:
        print(f"    {c.mac:<20} {c.ip:<16} {c.authorization_state:<14} {c.vendor[:25]}")
    if len(discovered_clients) > 5:
        print(f"    ... and {len(discovered_clients) - 5} additional live endpoints.")
    print("    " + "-" * 75)

    # 4. Demonstrate Honest Quarantine on First Client
    if discovered_clients:
        target = discovered_clients[0]
        print(f"\n[4] Evaluating Quarantine Request on Live Endpoint {target.mac} ({target.ip})...")
        q_result = engine.execute_quarantine_request(
            mac=target.mac,
            reason="Demonstrating non-intrusive honest quarantine evaluation on live network",
            duration_minutes=15,
        )

        dev_status = q_result["device_status"]
        print("\n    Live Device Status Evaluation:")
        print("    " + "-" * 50)
        print(f"    Device Name:         {dev_status['device_name']}")
        print(f"    IP:                  {dev_status['ip']}")
        print(f"    MAC:                 {dev_status['mac']}")
        print(f"    Authorization State: {dev_status['authorization_state']}")
        print(f"    Enforcement Status:  {dev_status['enforcement_status']}")
        print(f"    Verification Status: {dev_status['verification_status']}")
        print(f"    Quarantine State:    {dev_status['quarantine_state']}")
        print(f"    Remaining Time:      {dev_status['remaining_quarantine_formatted']}")
        print(f"    Status Message:      {dev_status['status_message']}")
        print("    " + "-" * 50)

        print("\n[5] Safeguard Check on Device A (Administrator):")
        admin_attempt = engine.execute_quarantine_request(mac=host_mac, reason="Attempting admin quarantine")
        print(f"    Device A Result:     {admin_attempt['enforcement_status']} -> {admin_attempt['message']}")

    print("\n" + "=" * 80)
    print("  LIVE INSPECTION COMPLETE — NO DATABASE MODIFICATIONS, NO WIRELESS ATTACKS")
    print("=" * 80)


if __name__ == "__main__":
    run_live_inspection()
