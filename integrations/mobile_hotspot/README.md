# L2-Unmasker: Mobile Hotspot Testing & Integration Layer

This module provides an isolated, additive integration layer for testing and demonstrating **L2-Unmasker** in a **Mobile Phone Hotspot** network environment.

---

## 1. Network Test Environment

```
                Mobile Hotspot (e.g., 192.168.43.1)
                              |
        +---------------------+---------------------+
        |                                           |
    My Laptop                               Authorized Phone
(Device A - Admin Host)                    (Whitelisted Client)
        |
   Test/Rogue Phone
 (Unauthorized Client)
```

---

## 2. Technical Limitation of Mobile Hotspots

When a laptop and phones are connected to a mobile phone hotspot (Android or iOS tethering):
- The mobile operating system acts as a DHCP server and NAT gateway (typically on `192.168.43.0/24` or similar).
- **Mobile operating systems do NOT expose router/AP management interfaces** (such as SSH, REST APIs, hostapd control sockets, or SNMP) to connected Wi-Fi clients.
- Therefore, software running on a connected laptop **cannot command the phone's Wi-Fi chip to physically kick another client off Wi-Fi**.

### Prohibited Disruption Techniques
In accordance with professional security engineering standards:
- **ZERO ARP spoofing / poisoning**
- **ZERO Wi-Fi 802.11 deauthentication frame injection**
- **ZERO RF jamming or packet flooding**

---

## 3. Honest Status Abstraction

The adapter (`MobileHotspotEnforcementAdapter`) evaluates devices through explicit, honest states:

| Status | Description |
| :--- | :--- |
| `DEVICE_DETECTED` | Live peer discovered via ARP/telemetry on the hotspot subnet. |
| `AUTHORIZED` | Device MAC is registered in the authorized whitelist or is Host Device A. |
| `UNAUTHORIZED` | Device is unregistered on the hotspot network. |
| `QUARANTINE_REQUESTED` | Threat policy or operator requested isolation. |
| `ENFORCEMENT_UNAVAILABLE` | **Standard Mobile Hotspot State**: Transparently reports that physical hardware disconnection is unavailable because no AP/router management API is exposed. |
| `NOT_VERIFIABLE` | Target format or network state cannot be confirmed. |

> [!NOTE]
> Under **no circumstances** does the system report `QUARANTINED_SUCCESS` unless an actual authorized network controller confirms hardware enforcement.

---

## 4. 15-Minute Quarantine State Machine

The project's standard 15-minute quarantine lifecycle is preserved:
```
Quarantine Request
       ↓
Session Created (duration_seconds = 900)
       ↓
Active Timer Countdown (15:00 → 00:00)
       ↓
Timer Expiration (now >= expires_at)
       ↓
Restoration Request Triggered → Access Restored
```

---

## 5. Zero Live Database Pollution

The test suite (`hotspot_test.py`) runs against an **isolated in-memory database session**:
- **`cselab_network.db` is NEVER touched or modified.**
- No fake or mock devices are inserted into your production database.

---

## 6. How to Run the Tests

To run the isolated mobile hotspot acceptance tests:

```powershell
python integrations/mobile_hotspot/hotspot_test.py
```

Or as a Python module:

```powershell
python -m integrations.mobile_hotspot.hotspot_test
```

---

## 7. Transitioning to Real Physical Enforcement

When you are ready to demonstrate real physical Wi-Fi client disconnection:
1. Connect the laptop and test devices to an **authorized enterprise or open router**:
   - **OpenWrt** (via SSH `hostapd_cli block_mac <mac>` + `hostapd_cli deauthenticate <mac>`)
   - **MikroTik RouterOS** (via SSH `/interface wireless access-list add mac-address=<mac> authentication=no`)
   - **Ubiquiti UniFi** (via UniFi Controller REST API `stamgr block-sta`)
   - **TP-Link Omada** (via Omada Controller REST API)
   - **Linux Gateway Bridge** (via `iptables -I FORWARD -m mac --mac-source <mac> -j DROP`)
2. In L2-Unmasker dashboard, navigate to **Settings / Security Policy** and enter the router credentials.
3. Once configured, L2-Unmasker automatically transitions to `PRODUCTION_CONTROLLER` mode with full hardware enforcement confirmation.
