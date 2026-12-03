# L2-Unmasker: Real Network Quarantine & Verification Layer

This module implements a clean, modular **Real Network Quarantine Abstraction** for **L2-Unmasker**, providing honest status verification for mobile phone hotspots and pluggable support for enterprise/open-source routers and access points.

---

## 1. Core Architecture

The quarantine engine adheres to an explicit, non-intrusive lifecycle:

```
Device detected
      ↓
IP/MAC identified
      ↓
Authorization check
      ↓
Unauthorized
      ↓
Admin selects QUARANTINE
      ↓
Network enforcement requested
      ↓
Enforcement verified
      ↓
QUARANTINED (or CONTROLLER_UNAVAILABLE / NOT_VERIFIABLE)
```

---

## 2. Enforcement Interface Contract

Every controller implements `RealQuarantineEnforcementInterface`:

1. `get_controller_capabilities() -> Dict[str, Any]`
2. `restrict_client(client_identity) -> Dict[str, Any]`
3. `verify_client_restriction(client_identity) -> Dict[str, Any]`
4. `release_client(client_identity) -> Dict[str, Any]`

### Return Statuses
- `SUCCESS`
- `FAILED`
- `CONTROLLER_UNAVAILABLE`
- `NOT_VERIFIABLE`

---

## 3. Mobile Phone Hotspot Environment

In a mobile phone hotspot network (Android / iOS cellular tethering):
- The mobile operating system acts as the gateway/DHCP router on `192.168.43.0/24`.
- **Mobile operating systems do NOT expose router/AP management APIs (SSH, REST, hostapd socket, SNMP) to connected Wi-Fi clients.**
- Software running on a connected laptop cannot command the hotspot phone to kick another client off Wi-Fi.

### Honest Status Reporting Guarantee
When a quarantine request is evaluated on a mobile hotspot:
- `enforcement_status`: `CONTROLLER_UNAVAILABLE`
- `verification_status`: `NOT_VERIFIABLE`
- **Dashboard / Status Message**:
  > *"Physical network disconnection cannot be verified because the current hotspot does not expose a supported client-control interface."*
- **Strict Rule**: The dashboard will **NEVER** display `QUARANTINED`, `DISCONNECTED`, or `SUCCESS` without confirmation from an authorized network controller.

---

## 4. Zero Wireless Attack Techniques

In strict compliance with professional ethical and architectural guidelines:
- **NO** ARP spoofing or ARP poisoning
- **NO** Wi-Fi 802.11 deauthentication frame injection
- **NO** Packet injection or RF jamming
- **NO** Packet flooding or forced wireless disruption
- **NO** Credential attacks or bypassing hotspot restrictions

---

## 5. Authoritative 15-Minute Quarantine Lifecycle

When connected to an authorized network controller:
```
QUARANTINED
    ↓
15-minute backend timer (900 seconds)
    ↓
RELEASE REQUEST
    ↓
VERIFY RELEASE
    ↓
RELEASED
```

---

## 6. 12-Point Acceptance Test Suite

The test suite in [`test_real_quarantine.py`](file:///e:/ai%20monitor/integrations/real_quarantine/test_real_quarantine.py) verifies:

1. **Device discovery**: Real IP/MAC registration without hallucination.
2. **Authorization**: Whitelist verification.
3. **Unauthorized-device detection**: Rogue phone classification.
4. **Controller capability detection**: Explicitly detects mobile hotspot lack of API.
5. **Quarantine request**: Handled non-intrusively.
6. **Enforcement failure**: Handled gracefully if router command fails.
7. **Enforcement unavailable**: Handled when controller is unreachable.
8. **Verification**: Live verification with authorized controller.
9. **15-minute expiry**: State transition after 900 seconds.
10. **Release**: Verified restoration of client network access.
11. **Audit logging**: Tamper-evident logging of all actions.
12. **No-false-success behavior**: Guarantee that mobile hotspot never claims physical disconnect.

---

## 7. Running the Tests

```powershell
python -m integrations.real_quarantine.test_real_quarantine
```
