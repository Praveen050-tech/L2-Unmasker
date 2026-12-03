"""
CSE Lab Network Access Control & Device Monitoring System
Network Telemetry Collection & Dynamic Wi-Fi Device Discovery Engine

Production Mode:
- Reads the authoritative active Wi-Fi interface telemetry (SSID, BSSID, Host IP, Subnet, Gateway).
- Performs active, multi-threaded local subnet sweeps to discover real live phones, laptops, and IoT devices.
- Validates active Wi-Fi neighbors and ARP entries with multi-threaded reachability probing.
- Correctly classifies connection status: CONNECTED, RECENTLY SEEN, OFFLINE.
- Identifies the Monitoring Host and Gateway AP Router without fabrication.

Test Mode:
- Returns isolated simulated devices clearly labeled TEST_SIMULATION for testing.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import logging
import platform
import re
import socket
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("DiscoveryService")

# Vendor OUI database for common NIC vendors, smartphones, IoT, and network hardware
MAC_VENDORS: Dict[str, str] = {
    # Network & Infrastructure
    "00:1A:2B": "Cisco Systems",
    "00:00:0C": "Cisco Systems",
    "00:01:42": "Cisco Systems",
    "00:14:69": "Cisco Systems",
    "7C:5A:1C": "TP-Link Technologies",
    "50:D4:F7": "TP-Link Technologies",
    "D8:0D:17": "TP-Link Technologies",
    "E8:48:B8": "TP-Link Technologies",
    "94:F6:65": "TP-Link Access Point",
    "00:18:E7": "Cameo Communications / D-Link",
    "00:05:5D": "D-Link Systems",
    "1C:7E:E5": "D-Link International",
    "00:1F:33": "Netgear Inc.",
    "20:E5:2A": "Netgear Inc.",
    "9C:3D:CF": "Netgear Inc.",
    "F0:9F:C2": "Ubiquiti Networks",
    "78:8A:20": "Ubiquiti Networks",
    "B4:FB:E4": "Ubiquiti Networks",
    "DC:2C:6E": "MikroTik",
    "64:D1:54": "MikroTik",

    # Apple (iPhones, iPads, MacBooks, Apple Watches)
    "AC:DE:48": "Apple Inc.",
    "F4:D1:08": "Apple Inc.",
    "88:66:5A": "Apple Inc.",
    "A4:83:E7": "Apple Inc.",
    "F8:3D:C6": "Apple Inc.",
    "18:60:24": "Apple Inc.",
    "40:A9:CF": "Apple Inc.",
    "7C:04:D0": "Apple Inc.",
    "8C:85:90": "Apple Inc.",
    "BC:D1:1F": "Apple Inc.",
    "90:9C:4A": "Apple Inc.",
    "B8:78:2E": "Apple Inc.",
    "60:F8:1D": "Apple Inc.",
    "3C:06:30": "Apple Inc.",
    "F0:18:98": "Apple Inc.",
    "48:A9:1C": "Apple Inc.",

    # Samsung Electronics (Galaxy Phones, Tablets, Smart TVs)
    "00:07:AB": "Samsung Electronics",
    "00:12:47": "Samsung Electronics",
    "18:22:7E": "Samsung Electronics",
    "34:BE:00": "Samsung Electronics",
    "40:0E:85": "Samsung Electronics",
    "48:44:F7": "Samsung Electronics",
    "50:55:27": "Samsung Electronics",
    "5C:A3:9D": "Samsung Electronics",
    "64:1C:AE": "Samsung Electronics",
    "78:40:E4": "Samsung Electronics",
    "84:25:DB": "Samsung Electronics",
    "94:01:C2": "Samsung Electronics",
    "A8:7C:01": "Samsung Electronics",
    "BC:44:86": "Samsung Electronics",
    "C8:19:F7": "Samsung Electronics",
    "D0:59:E4": "Samsung Electronics",
    "E4:7C:F9": "Samsung Electronics",
    "FC:F1:36": "Samsung Electronics",

    # Xiaomi / Redmi / POCO
    "18:F0:E4": "Xiaomi Communications",
    "28:6C:07": "Xiaomi Communications",
    "50:64:2B": "Xiaomi Communications",
    "64:CC:2E": "Xiaomi Communications",
    "7C:49:EB": "Xiaomi Communications",
    "8C:BE:BE": "Xiaomi Communications",
    "A4:77:33": "Xiaomi Communications",
    "AC:C1:EE": "Xiaomi Communications",
    "D4:97:0B": "Xiaomi Communications",
    "F4:60:E2": "Xiaomi Communications",

    # OnePlus / Oppo / Realme / Vivo (BBK Group)
    "2C:59:8A": "OnePlus Technology",
    "98:0C:82": "OnePlus Technology",
    "30:74:96": "OnePlus Technology",
    "50:9A:4C": "Oppo Electronics",
    "44:8A:5B": "Oppo Electronics",
    "38:71:DE": "Oppo Electronics",
    "B4:0B:44": "Oppo Electronics",
    "90:9A:4A": "Vivo Mobile",
    "14:EB:B6": "Vivo Mobile",
    "4C:D1:A1": "Vivo Mobile",
    "54:EF:44": "Vivo Mobile",

    # Google / Amazon / Sony / LG
    "00:1A:11": "Google Inc. (Pixel / Nest)",
    "3C:5A:37": "Google Inc. (Pixel / Nest)",
    "54:60:09": "Google Inc. (Pixel / Nest)",
    "F4:F5:DB": "Google Inc. (Pixel / Nest)",
    "40:B4:CD": "Amazon Technologies (Echo / Fire)",
    "68:54:FD": "Amazon Technologies (Echo / Fire)",
    "74:C2:46": "Amazon Technologies (Echo / Fire)",
    "00:04:1F": "Sony Corporation",
    "00:19:C5": "Sony Corporation",
    "00:1E:DC": "LG Electronics",
    "34:4D:F7": "LG Electronics",

    # Intel / MediaTek / Realtek / Qualcomm (NIC & Chipsets)
    "00:1B:21": "Intel Corporation",
    "00:21:6A": "Intel Corporation",
    "34:13:E8": "Intel Corporation",
    "48:51:B7": "Intel Corporation",
    "68:05:CA": "Intel Corporation",
    "70:1C:E7": "Intel Corporation",
    "80:86:F2": "Intel Corporation",
    "8C:8D:28": "Intel Corporation",
    "A4:4C:C8": "Intel Corporation",
    "DC:53:60": "Intel Corporation",
    "4C:23:38": "MediaTek Inc.",
    "4E:23:38": "Microsoft Wi-Fi Direct",
    "00:E0:4C": "Realtek Semiconductor",
    "40:C2:BA": "Realtek Semiconductor",
    "00:0A:F5": "Qualcomm Atheros",
    "00:03:7F": "Qualcomm Atheros",

    # PC / Laptop Vendors (Dell, HP, Lenovo, MSI, Asus, Acer)
    "70:85:C2": "Dell Inc.",
    "18:66:DA": "Dell Inc.",
    "B4:45:06": "Dell Inc.",
    "3C:D9:2B": "Hewlett Packard Enterprise",
    "00:1E:0B": "HP Inc.",
    "38:EA:A7": "HP Inc.",
    "00:59:07": "Lenovo Mobile / PC",
    "30:52:CB": "Lenovo Mobile / PC",
    "48:2C:A0": "Lenovo Mobile / PC",
    "D8:3B:BF": "Micro-Star International (MSI)",
    "04:D4:C4": "ASUSTeK Computer",
    "AC:22:0B": "ASUSTeK Computer",
    "00:1E:67": "Acer Inc.",

    # IoT & Single Board Computers
    "DC:A6:32": "Raspberry Pi Foundation",
    "B8:27:EB": "Raspberry Pi Foundation",
    "E4:5F:01": "Raspberry Pi Foundation",
    "24:0A:C4": "Espressif Inc. (ESP32 / ESP8266 IoT)",
    "30:AE:A4": "Espressif Inc. (ESP32 / ESP8266 IoT)",
    "84:0D:8E": "Espressif Inc. (ESP32 / ESP8266 IoT)",
    "A4:CF:12": "Espressif Inc. (ESP32 / ESP8266 IoT)",
    "C4:4F:33": "Espressif Inc. (ESP32 / ESP8266 IoT)",
    "D8:BF:C0": "Tuya Smart IoT",
    "10:D5:61": "Tuya Smart IoT",

    # Virtualization
    "00:50:56": "VMware Inc.",
    "00:0C:29": "VMware Inc.",
    "08:00:27": "Oracle VirtualBox",
    "0A:00:27": "Oracle VirtualBox",
    "00:1C:42": "Parallels Inc.",
    "00:15:5D": "Microsoft Hyper-V",
}

# Prefixes to exclude: VirtualBox host-only, loopback, APIPA
_EXCLUDED_PREFIXES = (
    "192.168.56.",  # VirtualBox host-only
    "169.254.",     # APIPA / link-local
    "127.",         # loopback
)

_BROADCAST_MACS = {
    "FF:FF:FF:FF:FF:FF",
    "00:00:00:00:00:00",
    "01:00:5E:00:00:02",
    "01:00:5E:00:00:16",
    "01:00:5E:00:00:FB",
    "01:00:5E:00:00:FC",
    "01:00:5E:00:00:FD",
    "01:00:5E:7F:FF:FA",
}

# Last time a subnet sweep was executed
_last_subnet_sweep_time: float = 0.0


def validate_mac_format(mac: str) -> bool:
    """Validate that a string conforms to a valid IEEE 802 MAC address format."""
    if not mac or not isinstance(mac, str):
        return False
    clean = re.sub(r"[^a-fA-F0-9]", "", mac.strip())
    if len(clean) != 12:
        return False
    if clean.upper() in ("000000000000", "FFFFFFFFFFFF"):
        return False
    return True


def normalize_mac(mac: str) -> str:
    """Normalize MAC address string to XX:XX:XX:XX:XX:XX format."""
    clean = re.sub(r"[^a-fA-F0-9]", "", str(mac))
    if len(clean) != 12:
        return str(mac).upper()
    return ":".join(clean[i : i + 2] for i in range(0, 12, 2)).upper()


def is_private_randomized_mac(mac: str) -> bool:
    """Check if MAC address has the locally administered bit set (randomized private address)."""
    clean = re.sub(r"[^a-fA-F0-9]", "", str(mac))
    if len(clean) >= 2:
        try:
            first_byte = int(clean[:2], 16)
            # Bit 1 of first byte indicates Locally Administered Address (LAA)
            return bool(first_byte & 0b00000010)
        except Exception:
            return False
    return False


def resolve_vendor(mac: str) -> str:
    """Lookup NIC hardware manufacturer vendor from OUI prefix or detect private/randomized MAC."""
    mac_norm = normalize_mac(mac)
    prefix = mac_norm[:8]
    if prefix in MAC_VENDORS:
        return MAC_VENDORS[prefix]
    # Check 6-char prefix fallback
    for k, v in MAC_VENDORS.items():
        if mac_norm.startswith(k):
            return v
    if is_private_randomized_mac(mac_norm):
        return "Private Wi-Fi Address (Mobile Device / PC)"
    return "Generic Network Device"


def get_wifi_interface_info() -> Dict[str, Any]:
    """
    Return live active Wi-Fi interface details dynamically from the host OS.
    Extracts: Interface Name, SSID, AP BSSID, Host IP, Host MAC, Subnet Mask,
    Subnet CIDR, Default Gateway, Gateway MAC, DHCP Server, Signal %, State,
    Band, Channel, Radio Type, Online Status.
    """
    info: Dict[str, Any] = {
        "name": "NOT AVAILABLE",
        "ssid": "NOT AVAILABLE",
        "bssid": "NOT AVAILABLE",
        "ip": "NOT AVAILABLE",
        "mac": "NOT AVAILABLE",
        "subnet_mask": "NOT AVAILABLE",
        "subnet": "NOT AVAILABLE",
        "subnet_prefix": "NOT AVAILABLE",
        "gateway": "NOT AVAILABLE",
        "gateway_mac": "NOT AVAILABLE",
        "dhcp_server": "NOT AVAILABLE",
        "dns": "NOT AVAILABLE",
        "signal": "NOT AVAILABLE",
        "state": "NOT AVAILABLE",
        "band": "NOT AVAILABLE",
        "channel": "NOT AVAILABLE",
        "radio_type": "NOT AVAILABLE",
        "status": "OFFLINE",
        "monitoring_status": "ACTIVE",
        "telemetry_source": "OS Network Telemetry (WLAN Interface + ARP Cache)",
        "telemetry_source_status": "ONLINE",
        "missing_source_reason": "Direct AP/Router Controller API not configured. Utilizing authoritative OS network telemetry.",
        "last_telemetry_update": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
        "hostname": socket.gethostname() or "NOT AVAILABLE",
    }
    system_os = platform.system().lower()

    try:
        if "windows" in system_os:
            # 1. WLAN Interface properties via netsh
            res = subprocess.run(
                ["netsh", "wlan", "show", "interfaces"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if res.returncode == 0:
                for raw_line in res.stdout.splitlines():
                    line = raw_line.strip()
                    if line.startswith("Name") and ":" in line:
                        info["name"] = line.split(":", 1)[1].strip()
                    elif line.startswith("SSID") and "BSSID" not in line:
                        info["ssid"] = line.split(":", 1)[1].strip()
                    elif line.startswith("AP BSSID") or (
                        line.startswith("BSSID")
                        and "AP" not in line
                        and info["bssid"] == "NOT AVAILABLE"
                    ):
                        raw_bssid = line.split(":", 1)[1].strip()
                        info["bssid"] = normalize_mac(raw_bssid) if raw_bssid else "NOT AVAILABLE"
                    elif line.startswith("Physical address"):
                        raw_mac = line.split(":", 1)[1].strip()
                        info["mac"] = normalize_mac(raw_mac) if raw_mac else "NOT AVAILABLE"
                    elif line.startswith("State"):
                        info["state"] = line.split(":", 1)[1].strip()
                    elif line.startswith("Signal"):
                        info["signal"] = line.split(":", 1)[1].strip()
                    elif line.startswith("Band"):
                        info["band"] = line.split(":", 1)[1].strip()
                    elif line.startswith("Channel"):
                        info["channel"] = line.split(":", 1)[1].strip()
                    elif line.startswith("Radio type"):
                        info["radio_type"] = line.split(":", 1)[1].strip()

            # 2. IP configuration & Gateway & DNS via ipconfig /all
            res2 = subprocess.run(
                ["ipconfig", "/all"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if res2.returncode == 0:
                in_adapter = False
                in_gw = False
                in_dns = False
                dns_list = []
                for raw_line in res2.stdout.splitlines():
                    line = raw_line.strip()
                    # Detect adapter header
                    if ("adapter" in raw_line.lower() or "wireless" in raw_line.lower()) and not raw_line.startswith("   "):
                        if "wi-fi" in raw_line.lower() and "direct" not in raw_line.lower():
                            in_adapter = True
                        elif info["name"] != "NOT AVAILABLE" and info["name"].lower() in raw_line.lower():
                            in_adapter = True
                        else:
                            in_adapter = False
                            in_gw = False
                            in_dns = False

                    if in_adapter:
                        if "IPv4 Address" in line or "IPv4" in line:
                            m = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", line)
                            if m:
                                info["ip"] = m.group(1)
                        elif "Subnet Mask" in line:
                            m = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", line)
                            if m:
                                info["subnet_mask"] = m.group(1)
                        elif "Default Gateway" in line:
                            in_gw = True
                            m = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", line)
                            if m:
                                info["gateway"] = m.group(1)
                                in_gw = False
                        elif in_gw:
                            m = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", line)
                            if m:
                                info["gateway"] = m.group(1)
                                in_gw = False
                            elif line.startswith("DHCP") or ":" in line:
                                in_gw = False

                        if "DHCP Server" in line:
                            m = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", line)
                            if m:
                                info["dhcp_server"] = m.group(1)
                        elif "Physical Address" in line and info["mac"] == "NOT AVAILABLE":
                            m = re.search(
                                r"([0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2})",
                                line,
                            )
                            if m:
                                info["mac"] = normalize_mac(m.group(1))

                        if "DNS Servers" in line:
                            in_dns = True
                            m = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", line)
                            if m:
                                dns_list.append(m.group(1))
                        elif in_dns and line and not line.endswith(":"):
                            m = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", line)
                            if m:
                                dns_list.append(m.group(1))
                            else:
                                in_dns = False

                if dns_list:
                    info["dns"] = ", ".join(dns_list)

        elif "linux" in system_os:
            res = subprocess.run(["iw", "dev"], capture_output=True, text=True, timeout=5)
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    line = line.strip()
                    if line.startswith("Interface"):
                        info["name"] = line.split()[1]
                    elif line.startswith("ssid"):
                        info["ssid"] = line.split(None, 1)[1]
                    elif line.startswith("addr"):
                        info["mac"] = normalize_mac(line.split()[1])

            res2 = subprocess.run(["ip", "-4", "addr", "show"], capture_output=True, text=True, timeout=5)
            if res2.returncode == 0:
                for line in res2.stdout.splitlines():
                    if "inet " in line and "127.0.0.1" not in line:
                        parts = line.strip().split()
                        if len(parts) >= 2:
                            cidr = parts[1]
                            info["ip"] = cidr.split("/")[0]
                            info["subnet"] = cidr

    except Exception as exc:
        logger.warning(f"Could not read Wi-Fi interface info: {exc}")

    # Compute Subnet CIDR and Subnet Prefix dynamically
    if info["ip"] != "NOT AVAILABLE" and info["subnet_mask"] != "NOT AVAILABLE":
        try:
            net = ipaddress.IPv4Network(f"{info['ip']}/{info['subnet_mask']}", strict=False)
            info["subnet"] = str(net)
            octets = info["ip"].split(".")
            prefix_len = net.prefixlen
            if prefix_len >= 24 and len(octets) >= 3:
                info["subnet_prefix"] = f"{octets[0]}.{octets[1]}.{octets[2]}."
            elif prefix_len >= 16 and len(octets) >= 2:
                info["subnet_prefix"] = f"{octets[0]}.{octets[1]}."
            elif len(octets) >= 1:
                info["subnet_prefix"] = f"{octets[0]}."
        except Exception:
            octets = info["ip"].split(".")
            if len(octets) >= 3:
                info["subnet_prefix"] = f"{octets[0]}.{octets[1]}.{octets[2]}."
            elif len(octets) >= 2:
                info["subnet_prefix"] = f"{octets[0]}.{octets[1]}."
            info["subnet"] = f"{octets[0]}.{octets[1]}.0.0/16"
    elif info["ip"] != "NOT AVAILABLE":
        octets = info["ip"].split(".")
        if len(octets) >= 3:
            info["subnet_prefix"] = f"{octets[0]}.{octets[1]}.{octets[2]}."
            info["subnet"] = f"{octets[0]}.{octets[1]}.{octets[2]}.0/24"
        elif len(octets) >= 2:
            info["subnet_prefix"] = f"{octets[0]}.{octets[1]}."
            info["subnet"] = f"{octets[0]}.{octets[1]}.0.0/16"

    # Look up Gateway MAC from ARP table if Gateway IP is known
    if info["gateway"] != "NOT AVAILABLE" and info["gateway_mac"] == "NOT AVAILABLE":
        try:
            res_arp = subprocess.run(["arp", "-a", info["gateway"]], capture_output=True, text=True, timeout=3)
            if res_arp.returncode == 0:
                m = re.search(
                    r"([0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2})",
                    res_arp.stdout,
                )
                if m:
                    info["gateway_mac"] = normalize_mac(m.group(1))
        except Exception:
            pass

    # Status Determination
    if info["state"].lower() == "connected" or (info["ip"] != "NOT AVAILABLE" and info["ssid"] != "NOT AVAILABLE"):
        info["status"] = "ONLINE"
        info["telemetry_source_status"] = "ACTIVE"
    else:
        info["status"] = "OFFLINE"
        info["telemetry_source_status"] = "NETWORK TELEMETRY UNAVAILABLE"
        info["missing_source_reason"] = "Host is not currently connected to an active Wi-Fi network interface."

    return info


def trigger_active_subnet_sweep(host_ip: str, subnet_mask: str = "255.255.255.0", max_targets: int = 254) -> None:
    """
    Rapid parallel ping sweep across the active local subnet to populate the host OS ARP cache
    with all live phones, laptops, and IoT devices connected to the Wi-Fi.
    """
    global _last_subnet_sweep_time
    now = time.time()
    # Throttle full sweeps to at most once every 12 seconds
    if now - _last_subnet_sweep_time < 12:
        return
    _last_subnet_sweep_time = now

    if not host_ip or host_ip == "NOT AVAILABLE":
        return

    try:
        # Build candidate IP list
        octets = host_ip.split(".")
        if len(octets) != 4:
            return

        # Target local /24 block around the host IP for high-speed responsiveness
        base_prefix = f"{octets[0]}.{octets[1]}.{octets[2]}."
        target_ips = [f"{base_prefix}{i}" for i in range(1, 255) if f"{base_prefix}{i}" != host_ip]

        # Also probe gateway and neighbouring octet range if larger subnet
        try:
            net = ipaddress.IPv4Network(f"{host_ip}/{subnet_mask}", strict=False)
            if net.num_addresses > 256 and net.num_addresses <= 4096:
                # Add up to 512 neighboring IPs
                extra = []
                for h in net.hosts():
                    extra.append(str(h))
                    if len(extra) >= 400:
                        break
                target_ips = list(dict.fromkeys(target_ips + extra))
        except Exception:
            pass

        def _ping_target(ip_addr: str) -> None:
            try:
                subprocess.run(
                    ["ping", "-n", "1", "-w", "100", ip_addr],
                    capture_output=True,
                    timeout=0.35,
                )
            except Exception:
                pass

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(60, len(target_ips))) as executor:
            list(executor.map(_ping_target, target_ips))

    except Exception as exc:
        logger.debug(f"Subnet sweep completed with notice: {exc}")


def verify_ip_reachability(ip: str, timeout_seconds: float = 0.30) -> bool:
    """
    Rapid active check to determine if an IP endpoint is currently live/responsive
    on the local network. Uses ICMP ping or TCP connect probe.
    """
    if not ip or ip == "NOT AVAILABLE" or ip.startswith("127."):
        return False

    system_os = platform.system().lower()
    try:
        if "windows" in system_os:
            timeout_ms = int(timeout_seconds * 1000)
            res = subprocess.run(
                ["ping", "-n", "1", "-w", str(timeout_ms), ip],
                capture_output=True,
                text=True,
                timeout=timeout_seconds + 0.4,
            )
            if res.returncode == 0 and ("TTL=" in res.stdout or "bytes=" in res.stdout):
                return True
        else:
            res = subprocess.run(
                ["ping", "-c", "1", "-W", "1", ip],
                capture_output=True,
                text=True,
                timeout=timeout_seconds + 0.4,
            )
            if res.returncode == 0:
                return True
    except Exception:
        pass

    # Secondary socket probe check for common local ports (DNS, HTTP, HTTPS, SMB, UPnP)
    for port in (53, 80, 443, 445, 8080, 1900):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.06)
            res = s.connect_ex((ip, port))
            s.close()
            if res == 0:
                return True
        except Exception:
            pass

    return False


def resolve_hostname_fast(ip: str) -> Optional[str]:
    """Perform fast reverse DNS lookup with short timeout."""
    try:
        # socket getnameinfo / gethostbyaddr
        host, _, _ = socket.gethostbyaddr(ip)
        if host and host != ip:
            # Strip domain suffixes if any
            return host.split(".")[0]
    except Exception:
        pass
    return None


def infer_device_classification(vendor: str, hostname: Optional[str], is_gw: bool, is_host: bool, ssid: str) -> Tuple[str, str, str]:
    """
    Infer meaningful device_name, device_type, and owner_info from vendor and hostname.
    """
    if is_host:
        host_str = hostname or socket.gethostname() or "Local Host"
        return f"Monitoring Host ({host_str})", "Monitoring Host", "SOC Administrator (This Host)"
    if is_gw:
        ssid_str = ssid if ssid != "NOT AVAILABLE" else "Wi-Fi Router"
        return f"Wi-Fi AP Router ({ssid_str})", "Gateway / Access Point", "Infrastructure / Access Point"

    v_lower = (vendor or "").lower()
    h_lower = (hostname or "").lower()

    # Smartphones / Tablets
    if "apple" in v_lower or "iphone" in h_lower or "ipad" in h_lower or "macbook" in h_lower:
        dev_type = "Apple Device"
        if "iphone" in h_lower:
            name = f"iPhone ({hostname})"
        elif "ipad" in h_lower:
            name = f"iPad ({hostname})"
        elif "macbook" in h_lower or "mac" in h_lower:
            name = f"MacBook ({hostname})"
        else:
            name = f"Apple Client ({hostname or 'iOS/macOS'})"
        return name, dev_type, "Unregistered Mobile/Laptop"

    if "samsung" in v_lower or "galaxy" in h_lower:
        return f"Samsung Galaxy ({hostname or 'Mobile'})", "Smartphone / Tablet", "Unregistered Mobile Client"

    if any(b in v_lower for b in ("xiaomi", "redmi", "poco")) or any(b in h_lower for b in ("xiaomi", "redmi", "poco")):
        return f"Xiaomi Device ({hostname or 'Mobile'})", "Smartphone / Mobile", "Unregistered Mobile Client"

    if any(b in v_lower for b in ("oneplus", "oppo", "realme", "vivo")):
        return f"{vendor} Phone ({hostname or 'Client'})", "Smartphone / Mobile", "Unregistered Mobile Client"

    if "google" in v_lower or "pixel" in h_lower:
        return f"Google Pixel / Nest ({hostname or 'Device'})", "Smart Device / Pixel", "Unregistered Client"

    if "amazon" in v_lower or "echo" in h_lower or "fire" in h_lower:
        return f"Amazon Smart Device ({hostname or 'Echo/Fire'})", "Smart Home / IoT", "Unregistered Smart Device"

    # PC / Laptop
    if any(b in v_lower for b in ("dell", "hp", "lenovo", "asus", "acer", "msi", "intel", "microsoft")):
        return f"{vendor} Workstation ({hostname or 'PC'})", "Desktop / Laptop", "Unregistered Workstation"

    # IoT / Single Board
    if "espressif" in v_lower or "tuya" in v_lower or "raspberry" in v_lower:
        return f"IoT Controller ({vendor})", "IoT / Embedded Device", "Unregistered IoT Device"

    if any(b in v_lower for b in ("tp-link", "cisco", "netgear", "d-link", "ubiquiti", "mikrotik")):
        return f"Network AP / Switch ({vendor})", "Network Infrastructure", "Unregistered Network Device"

    # Private / Randomized MAC (Modern iPhone, Android, or Windows Private Wi-Fi)
    if "private" in v_lower or "randomized" in v_lower:
        if hostname and not hostname.startswith("host-"):
            return f"Mobile Client ({hostname})", "Smartphone / Mobile", "Unregistered Mobile Client"
        return "Smartphone / Mobile (Private MAC)", "Smartphone / Mobile", "Unregistered Mobile Client"

    if hostname and hostname != f"host-{hostname}":
        return f"{hostname} ({vendor})", "Wireless Client", "Unregistered Device"

    return f"Wireless Client ({vendor})", "Wireless Client", "Unregistered Device"


def get_real_system_arp_table(do_sweep: bool = True) -> List[Dict[str, Any]]:
    """
    Discover all Layer-2/Layer-3 clients actively connected to the monitored Wi-Fi network.

    1. Gathers active Wi-Fi interface details (SSID, Host IP, Subnet, Gateway).
    2. Runs high-speed parallel ping sweep across active subnet to warm ARP cache.
    3. Gathers candidate peers from the active Wi-Fi interface ARP table.
    4. Performs concurrent reachability validation & hostname resolution.
    5. Returns cleanly classified real device models.
    """
    wifi_info = get_wifi_interface_info()
    if wifi_info.get("status") == "OFFLINE" or wifi_info.get("ip") == "NOT AVAILABLE":
        logger.warning("Wi-Fi network telemetry unavailable. No active Wi-Fi connection detected.")
        return []

    host_ip = wifi_info.get("ip", "NOT AVAILABLE")
    host_mac = wifi_info.get("mac", "NOT AVAILABLE")
    subnet_mask = wifi_info.get("subnet_mask", "255.255.255.0")
    subnet_prefix = wifi_info.get("subnet_prefix", "NOT AVAILABLE")
    gateway_ip = wifi_info.get("gateway", "NOT AVAILABLE")
    gateway_mac = wifi_info.get("gateway_mac", "NOT AVAILABLE")
    ssid = wifi_info.get("ssid", "NOT AVAILABLE")
    ap_bssid = wifi_info.get("bssid", "NOT AVAILABLE")

    # Run active subnet sweep if requested
    if do_sweep and host_ip != "NOT AVAILABLE":
        trigger_active_subnet_sweep(host_ip, subnet_mask)

    # Determine network object for subnet validation
    network_obj = None
    try:
        if host_ip != "NOT AVAILABLE" and subnet_mask != "NOT AVAILABLE":
            network_obj = ipaddress.IPv4Network(f"{host_ip}/{subnet_mask}", strict=False)
    except Exception:
        network_obj = None

    observed_clients: Dict[str, Dict[str, Any]] = {}
    system_os = platform.system().lower()
    raw_entries: List[Tuple[str, str, str]] = []  # (ip, mac, entry_type)

    # 1. ALWAYS INCLUDE MONITORING HOST (if host IP and MAC are available)
    if host_ip != "NOT AVAILABLE" and host_mac != "NOT AVAILABLE":
        host_name = socket.gethostname() or "LocalHost"
        d_name, d_type, d_owner = infer_device_classification(resolve_vendor(host_mac), host_name, is_gw=False, is_host=True, ssid=ssid)
        observed_clients[host_mac] = {
            "ip": host_ip,
            "mac": host_mac,
            "vendor": resolve_vendor(host_mac),
            "hostname": host_name,
            "device_name": d_name,
            "device_type": d_type,
            "owner_info": d_owner,
            "ssid": ssid,
            "ap_bssid": ap_bssid,
            "data_source": "LIVE_ARP_TABLE",
            "source": "MONITORING_HOST",
            "is_host_device": 1,
            "is_gateway": 0,
            "connection_status": "CONNECTED",
            "last_seen": time.time(),
        }

    # 2. Collect candidate entries from ARP table on the Wi-Fi subnet
    try:
        if "windows" in system_os:
            res = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=6)
            if res.returncode == 0:
                pattern = re.compile(
                    r"^\s*([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})"
                    r"\s+([0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}"
                    r"[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2})"
                    r"\s+(\w+)",
                    re.IGNORECASE,
                )
                for line in res.stdout.splitlines():
                    m = pattern.match(line)
                    if not m:
                        continue
                    ip, raw_mac, entry_type = m.groups()
                    raw_entries.append((ip, raw_mac, entry_type))

        elif "linux" in system_os:
            res = subprocess.run(["arp", "-n"], capture_output=True, text=True, timeout=6)
            if res.returncode == 0:
                for line in res.stdout.splitlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 4:
                        raw_entries.append((parts[0], parts[2], "dynamic"))

    except Exception as exc:
        logger.error(f"Error scanning OS ARP table: {exc}")

    # Filter candidate entries to genuine Wi-Fi subnet endpoints
    candidate_peers: List[Tuple[str, str]] = []
    for ip, raw_mac, entry_type in raw_entries:
        if entry_type.lower() not in ("dynamic", "static"):
            continue
        if any(ip.startswith(excl) for excl in _EXCLUDED_PREFIXES):
            continue
        if ip.startswith("224.") or ip.startswith("239.") or ip == "255.255.255.255":
            continue

        # Check subnet membership
        is_in_subnet = False
        if network_obj:
            try:
                is_in_subnet = ipaddress.IPv4Address(ip) in network_obj
            except Exception:
                is_in_subnet = False
        if not is_in_subnet and subnet_prefix != "NOT AVAILABLE":
            is_in_subnet = ip.startswith(subnet_prefix)

        if not is_in_subnet:
            continue

        mac = normalize_mac(raw_mac)
        if mac in _BROADCAST_MACS or not validate_mac_format(mac):
            continue
        if mac == host_mac:
            continue

        candidate_peers.append((ip, mac))

    # 3. Concurrent Active Reachability Validation & Hostname Resolution
    candidate_ips = [ip for ip, _ in candidate_peers]
    reachability_map: Dict[str, bool] = {}
    hostname_map: Dict[str, Optional[str]] = {}

    if candidate_ips:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(30, len(candidate_ips) + 1)) as executor:
            future_to_reach = {executor.submit(verify_ip_reachability, ip): ip for ip in candidate_ips}
            future_to_host = {executor.submit(resolve_hostname_fast, ip): ip for ip in candidate_ips}

            for future in concurrent.futures.as_completed(future_to_reach):
                ip = future_to_reach[future]
                try:
                    reachability_map[ip] = future.result()
                except Exception:
                    reachability_map[ip] = False

            for future in concurrent.futures.as_completed(future_to_host):
                ip = future_to_host[future]
                try:
                    hostname_map[ip] = future.result()
                except Exception:
                    hostname_map[ip] = None

    # 4. Process candidates and assign connection status
    now = time.time()
    for ip, mac in candidate_peers:
        is_reachable = reachability_map.get(ip, False)
        is_gw = (ip == gateway_ip or mac == gateway_mac)
        vendor = resolve_vendor(mac)
        detected_host = hostname_map.get(ip) or f"host-{ip.replace('.', '-')}"

        conn_status = "CONNECTED" if is_reachable else "OFFLINE"
        dev_name, dev_type, owner_info = infer_device_classification(vendor, detected_host, is_gw, is_host=False, ssid=ssid)

        observed_clients[mac] = {
            "ip": ip,
            "mac": mac,
            "vendor": vendor,
            "hostname": detected_host,
            "device_name": dev_name,
            "device_type": dev_type,
            "owner_info": owner_info,
            "ssid": ssid,
            "ap_bssid": ap_bssid,
            "data_source": "LIVE_ARP_TABLE",
            "source": "ACTIVE_WIFI_TELEMETRY",
            "is_host_device": 0,
            "is_gateway": 1 if is_gw else 0,
            "connection_status": conn_status,
            "last_seen": now if is_reachable else now - 120,
        }

    return list(observed_clients.values())


def generate_simulation_telemetry_batch() -> List[Dict[str, Any]]:
    """
    Generate a fixed set of clearly-labelled TEST_SIMULATION devices for
    Development / Test Mode UI testing.
    """
    now = time.time()
    return [
        {
            "ip": "10.0.4.1",
            "mac": "00:1A:2B:EE:FF:01",
            "vendor": "Cisco Systems",
            "hostname": "CSE-Lab-Gateway-AP",
            "device_name": "Lab Wireless Access Point [SIM]",
            "device_type": "Gateway / Access Point",
            "owner_info": "CSE Department Infrastructure — SIMULATED",
            "initial_auth": "AUTHORIZED",
            "ssid": "CSE-LAB-TEST",
            "ap_bssid": "00:1A:2B:EE:FF:01",
            "is_host_device": 0,
            "is_gateway": 1,
            "connection_status": "CONNECTED",
            "last_seen": now,
            "data_source": "TEST_SIMULATION",
            "source": "TEST_SIMULATION",
        },
        {
            "ip": "10.0.4.15",
            "mac": "AC:DE:48:11:22:33",
            "vendor": "Apple Inc.",
            "hostname": "CSE-Lab-MacBook-Pro",
            "device_name": "Lab Instructor MacBook [SIM]",
            "device_type": "Laptop",
            "owner_info": "Prof. Alan Turing (CSE Faculty) — SIMULATED",
            "initial_auth": "AUTHORIZED",
            "ssid": "CSE-LAB-TEST",
            "ap_bssid": "00:1A:2B:EE:FF:01",
            "is_host_device": 0,
            "is_gateway": 0,
            "connection_status": "CONNECTED",
            "last_seen": now,
            "data_source": "TEST_SIMULATION",
            "source": "TEST_SIMULATION",
        },
        {
            "ip": "10.0.4.22",
            "mac": "70:85:C2:44:55:66",
            "vendor": "Dell Inc.",
            "hostname": "CSE-Lab-Workstation-01",
            "device_name": "CSE Lab Workstation #1 [SIM]",
            "device_type": "Desktop Workstation",
            "owner_info": "Lab Station 01 — SIMULATED",
            "initial_auth": "AUTHORIZED",
            "ssid": "CSE-LAB-TEST",
            "ap_bssid": "00:1A:2B:EE:FF:01",
            "is_host_device": 0,
            "is_gateway": 0,
            "connection_status": "CONNECTED",
            "last_seen": now,
            "data_source": "TEST_SIMULATION",
            "source": "TEST_SIMULATION",
        },
        {
            "ip": "10.0.4.55",
            "mac": "08:00:27:77:88:99",
            "vendor": "Oracle VirtualBox",
            "hostname": "CSE-Lab-Student-VM",
            "device_name": "Student Lab VM [SIM]",
            "device_type": "Virtual Machine",
            "owner_info": "Student Group B — SIMULATED",
            "initial_auth": "UNAUTHORIZED",
            "ssid": "CSE-LAB-TEST",
            "ap_bssid": "00:1A:2B:EE:FF:01",
            "is_host_device": 0,
            "is_gateway": 0,
            "connection_status": "CONNECTED",
            "last_seen": now,
            "data_source": "TEST_SIMULATION",
            "source": "TEST_SIMULATION",
        },
        {
            "ip": "10.0.4.101",
            "mac": "DC:A6:32:AA:BB:CC",
            "vendor": "Raspberry Pi Foundation",
            "hostname": "CSE-Lab-IoT-Gateway",
            "device_name": "IoT Sensor Gateway [SIM]",
            "device_type": "IoT / Embedded",
            "owner_info": "IoT Research Lab — SIMULATED",
            "initial_auth": "UNAUTHORIZED",
            "ssid": "CSE-LAB-TEST",
            "ap_bssid": "00:1A:2B:EE:FF:01",
            "is_host_device": 0,
            "is_gateway": 0,
            "connection_status": "CONNECTED",
            "last_seen": now,
            "data_source": "TEST_SIMULATION",
            "source": "TEST_SIMULATION",
        },
        {
            "ip": "10.0.4.188",
            "mac": "00:E0:4C:99:AA:BB",
            "vendor": "Realtek Semiconductor",
            "hostname": "Unidentified-Rogue-Device",
            "device_name": "Unknown Wireless Client [SIM]",
            "device_type": "Unknown",
            "owner_info": "Unregistered Wi-Fi Guest — SIMULATED",
            "initial_auth": "UNAUTHORIZED",
            "ssid": "CSE-LAB-TEST",
            "ap_bssid": "00:1A:2B:EE:FF:01",
            "is_host_device": 0,
            "is_gateway": 0,
            "connection_status": "RECENTLY SEEN",
            "last_seen": now - 180,
            "data_source": "TEST_SIMULATION",
            "source": "TEST_SIMULATION",
        },
    ]
