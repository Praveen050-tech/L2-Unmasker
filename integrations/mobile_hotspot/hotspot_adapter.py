"""
L2-Unmasker: Mobile Hotspot Enforcement & Test Integration Adapter

Provides a dedicated, non-intrusive enforcement abstraction tailored for
mobile phone hotspot testing environments.

Design Principles:
1. Pure consumer of existing interfaces (does not modify any core code).
2. Honest status reporting:
   - DEVICE_DETECTED
   - AUTHORIZED
   - UNAUTHORIZED
   - QUARANTINE_REQUESTED
   - ENFORCEMENT_UNAVAILABLE
   - NOT_VERIFIABLE
3. Prohibits rogue disruptions:
   - ZERO ARP spoofing / poisoning
   - ZERO Wi-Fi deauthentication frame flooding
   - ZERO RF jamming or packet flooding
4. Administrator Device A protection is strictly preserved.
5. In mobile hotspot mode, quarantine requests check controller capability.
   Because standard phone hotspots do not expose router/AP management APIs,
   it returns ENFORCEMENT_UNAVAILABLE with transparent architectural guidance.
   NEVER claims physical disconnect success without confirmed controller dispatch.
"""

from __future__ import annotations

import enum
import logging
import time
from typing import Any, Dict, List, Optional, Set

from backend.adapters.enforcement_adapter import (
    NetworkEnforcementAdapter,
    is_administrator_target,
    validate_mac,
)

logger = logging.getLogger("MobileHotspotAdapter")


class HotspotDeviceState(str, enum.Enum):
    DEVICE_DETECTED = "DEVICE_DETECTED"
    AUTHORIZED = "AUTHORIZED"
    UNAUTHORIZED = "UNAUTHORIZED"
    QUARANTINE_REQUESTED = "QUARANTINE_REQUESTED"
    ENFORCEMENT_UNAVAILABLE = "ENFORCEMENT_UNAVAILABLE"
    NOT_VERIFIABLE = "NOT_VERIFIABLE"


class HotspotDeviceRecord:
    """Represents a device discovered or tracked during a mobile hotspot test session."""

    def __init__(
        self,
        mac: str,
        ip: str,
        hostname: Optional[str] = None,
        vendor: Optional[str] = None,
        is_host_device: bool = False,
        authorization_status: str = HotspotDeviceState.UNAUTHORIZED.value,
    ):
        self.mac = mac.upper().strip()
        self.ip = ip.strip()
        self.hostname = hostname or f"host-{self.ip.replace('.', '-')}"
        self.vendor = vendor or "Unknown Mobile Vendor"
        self.is_host_device = is_host_device
        self.authorization_status = authorization_status
        self.current_state = HotspotDeviceState.DEVICE_DETECTED.value
        self.last_seen = time.time()
        self.security_events: List[Dict[str, Any]] = []
        self.quarantine_sessions: List[Dict[str, Any]] = []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mac": self.mac,
            "ip": self.ip,
            "hostname": self.hostname,
            "vendor": self.vendor,
            "is_host_device": self.is_host_device,
            "authorization_status": self.authorization_status,
            "current_state": self.current_state,
            "last_seen": self.last_seen,
            "security_events_count": len(self.security_events),
            "quarantine_sessions_count": len(self.quarantine_sessions),
        }


class MobileHotspotEnforcementAdapter(NetworkEnforcementAdapter):
    """
    Non-destructive enforcement adapter designed for mobile phone hotspot environments.
    
    Mobile hotspots route Wi-Fi clients on a shared subnet (e.g., 192.168.43.0/24 or
    similar cellular tethering block). Standard mobile operating systems (Android / iOS)
    do not provide an external REST or SSH management interface for third-party access control.
    
    This adapter:
    - Accurately reports ENFORCEMENT_UNAVAILABLE when an administrative router is absent.
    - Accurately tracks detection, authorization, and quarantine requests.
    - Can attach an upstream authorized router controller if deployed in enterprise mode.
    - Safeguards Administrator Device A at all times.
    """

    adapter_mode = "MOBILE_HOTSPOT_NAC"

    def __init__(
        self,
        authorized_whitelist: Optional[Set[str]] = None,
        upstream_controller: Optional[NetworkEnforcementAdapter] = None,
    ):
        self._authorized_whitelist: Set[str] = {
            m.upper() for m in (authorized_whitelist or set())
        }
        self._upstream_controller = upstream_controller
        self._quarantine_requests: Dict[str, Dict[str, Any]] = {}
        self._audit_trail: List[Dict[str, Any]] = []

    def register_authorized_mac(self, mac: str) -> None:
        """Register a known MAC address as authorized."""
        self._authorized_whitelist.add(mac.upper().strip())

    def revoke_authorized_mac(self, mac: str) -> None:
        """Remove a MAC address from the authorized whitelist."""
        clean = mac.upper().strip()
        if clean in self._authorized_whitelist:
            self._authorized_whitelist.remove(clean)

    def is_mac_authorized(self, mac: str) -> bool:
        """Determine if a MAC address is recognized as authorized."""
        return mac.upper().strip() in self._authorized_whitelist

    def is_configured(self) -> bool:
        """
        Check if an authorized network controller capability is available.
        Standard mobile hotspots return False because phones do not expose
        router management APIs.
        """
        if self._upstream_controller and self._upstream_controller.is_configured():
            return True
        return False

    def check_controller_capability(self) -> Dict[str, Any]:
        """
        Inspect network controller capability in the current mobile hotspot environment.
        Returns explicit honest status explaining controller availability.
        """
        if self._upstream_controller and self._upstream_controller.is_configured():
            return {
                "controller_available": True,
                "controller_type": getattr(self._upstream_controller, "adapter_mode", "EXTERNAL_CONTROLLER"),
                "can_physically_enforce": True,
                "message": "Authorized network controller is configured and reachable.",
            }

        return {
            "controller_available": False,
            "controller_type": "MOBILE_HOTSPOT_GATEWAY",
            "can_physically_enforce": False,
            "enforcement_status": HotspotDeviceState.ENFORCEMENT_UNAVAILABLE.value,
            "message": (
                "Mobile Phone Hotspot environment detected. Mobile OS tethering gateways "
                "do not expose router/AP management APIs (SSH, REST, SNMP) to connected clients. "
                "Physical Wi-Fi client disconnection is therefore unavailable without an authorized "
                "enterprise AP/router (e.g., OpenWrt, MikroTik, UniFi, or TP-Link Omada)."
            ),
        }

    def test_connection(self) -> Dict[str, Any]:
        """Test management reachability to AP controller."""
        if self._upstream_controller:
            return self._upstream_controller.test_connection()

        return {
            "success": False,
            "status": "NO_CONTROLLER",
            "controller_type": "MOBILE_HOTSPOT",
            "message": "Mobile hotspot does not support external controller management API.",
            "latency_ms": None,
        }

    def classify_device(
        self,
        mac: str,
        ip: Optional[str] = None,
        is_host_device: bool = False,
    ) -> Dict[str, Any]:
        """
        Classify a detected device on the mobile hotspot.
        Returns:
            DEVICE_DETECTED
            AUTHORIZED / UNAUTHORIZED
        """
        mac_clean = mac.upper().strip()
        if not validate_mac(mac_clean):
            return {
                "mac": mac_clean,
                "ip": ip,
                "state": HotspotDeviceState.NOT_VERIFIABLE.value,
                "authorization_status": HotspotDeviceState.NOT_VERIFIABLE.value,
                "is_host_device": is_host_device,
                "message": "Invalid MAC address format; cannot classify.",
            }

        is_auth = is_host_device or self.is_mac_authorized(mac_clean)
        auth_status = (
            HotspotDeviceState.AUTHORIZED.value
            if is_auth
            else HotspotDeviceState.UNAUTHORIZED.value
        )

        return {
            "mac": mac_clean,
            "ip": ip or "0.0.0.0",
            "state": HotspotDeviceState.DEVICE_DETECTED.value,
            "authorization_status": auth_status,
            "is_host_device": is_host_device,
            "detected_at": time.time(),
            "message": f"Device {mac_clean} detected on mobile hotspot. Classification: {auth_status}.",
        }

    def quarantine_client(
        self,
        mac: str,
        ip: Optional[str] = None,
        reason: str = "",
        duration_minutes: int = 15,
        host_mac: Optional[str] = None,
        host_ip: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Handle quarantine request for a client on the mobile hotspot.
        
        Evaluates:
        1. Device A (Administrator) Protection: strictly prevents isolation of admin host.
        2. MAC validity check.
        3. Upstream controller capability check:
           - If upstream controller is configured, dispatches enforcement to controller.
           - If no controller available (standard mobile hotspot):
             Returns ENFORCEMENT_UNAVAILABLE with honest audit trail.
             NEVER claims client is physically disconnected.
        """
        mac_clean = mac.upper().strip()
        now = time.time()

        # ── CRITICAL SAFEGUARD: Administrator Protection ───────────────────────
        if is_administrator_target(mac_clean, ip, host_mac, host_ip):
            logger.warning(
                f"[SAFEGUARD] Blocked quarantine attempt targeting Administrator Device A ({mac_clean} / {ip})."
            )
            audit_entry = {
                "timestamp": now,
                "mac": mac_clean,
                "action": "QUARANTINE_REQUEST_BLOCKED",
                "reason": "ADMINISTRATOR_PROTECTION",
                "result": "SAFEGUARD_TRIGGERED",
            }
            self._audit_trail.append(audit_entry)
            return {
                "adapter_mode": self.adapter_mode,
                "success": False,
                "detection_success": True,
                "enforcement_success": False,
                "enforcement_status": "ADMINISTRATOR_PROTECTED",
                "state": "NORMAL",
                "network_access": "UNRESTRICTED",
                "mac": mac_clean,
                "ip": ip or "0.0.0.0",
                "message": "CRITICAL SAFEGUARD: Administrator device (Device A) cannot be quarantined.",
            }

        # Validate MAC format
        if not validate_mac(mac_clean):
            return {
                "adapter_mode": self.adapter_mode,
                "success": False,
                "enforcement_success": False,
                "enforcement_status": HotspotDeviceState.NOT_VERIFIABLE.value,
                "state": HotspotDeviceState.NOT_VERIFIABLE.value,
                "mac": mac_clean,
                "ip": ip,
                "message": f"Invalid MAC address format: {mac_clean}",
            }

        # Record quarantine request
        quarantine_record = {
            "mac": mac_clean,
            "ip": ip or "0.0.0.0",
            "reason": reason,
            "duration_minutes": duration_minutes,
            "requested_at": now,
            "expires_at": now + (duration_minutes * 60),
            "state": HotspotDeviceState.QUARANTINE_REQUESTED.value,
        }
        self._quarantine_requests[mac_clean] = quarantine_record

        # Check controller capability
        capability = self.check_controller_capability()
        if capability["controller_available"] and self._upstream_controller:
            logger.info(f"Dispatching quarantine to upstream controller for MAC={mac_clean}")
            return self._upstream_controller.quarantine_client(
                mac=mac_clean,
                ip=ip,
                reason=reason,
                duration_minutes=duration_minutes,
                host_mac=host_mac,
                host_ip=host_ip,
            )

        # Standard Mobile Hotspot Behavior: No controller available
        logger.info(
            f"[HOTSPOT ENFORCEMENT] Mobile hotspot quarantine request for {mac_clean}: "
            f"ENFORCEMENT_UNAVAILABLE (No router/AP controller API exposed by mobile OS)."
        )

        quarantine_record["enforcement_status"] = HotspotDeviceState.ENFORCEMENT_UNAVAILABLE.value
        audit_entry = {
            "timestamp": now,
            "mac": mac_clean,
            "ip": ip or "0.0.0.0",
            "action": "QUARANTINE_REQUESTED",
            "enforcement_status": HotspotDeviceState.ENFORCEMENT_UNAVAILABLE.value,
            "reason": reason,
            "controller_type": "MOBILE_HOTSPOT",
            "physical_disconnect": False,
        }
        self._audit_trail.append(audit_entry)

        return {
            "adapter_mode": self.adapter_mode,
            "success": False,
            "detection_success": True,
            "enforcement_success": False,
            "enforcement_status": HotspotDeviceState.ENFORCEMENT_UNAVAILABLE.value,
            "state": HotspotDeviceState.ENFORCEMENT_UNAVAILABLE.value,
            "network_access": "UNRESTRICTED",
            "mac": mac_clean,
            "ip": ip or "0.0.0.0",
            "duration_minutes": duration_minutes,
            "message": (
                "Quarantine requested, but mobile phone hotspot does not expose an AP management API. "
                "Enforcement status: ENFORCEMENT_UNAVAILABLE. Device has NOT been physically disconnected. "
                "Connect an authorized AP/Router (OpenWrt, UniFi, MikroTik, Omada) for live hardware isolation."
            ),
            "quarantine_record": quarantine_record,
        }

    def get_client_status(self, mac: str, ip: Optional[str] = None) -> Dict[str, Any]:
        """Query client isolation status."""
        mac_clean = mac.upper().strip()
        if self._upstream_controller:
            return self._upstream_controller.get_client_status(mac_clean, ip)

        record = self._quarantine_requests.get(mac_clean)
        if not record:
            return {
                "adapter_mode": self.adapter_mode,
                "mac": mac_clean,
                "ip": ip,
                "is_quarantined": False,
                "state": "NORMAL",
                "enforcement_status": "NORMAL",
                "network_access": "UNRESTRICTED",
                "message": "Client has no active quarantine request.",
            }

        now = time.time()
        is_expired = now >= record.get("expires_at", now)

        return {
            "adapter_mode": self.adapter_mode,
            "mac": mac_clean,
            "ip": ip or record.get("ip"),
            "is_quarantined": False,  # Never fake physical quarantine on hotspot
            "quarantine_requested": True,
            "is_expired": is_expired,
            "remaining_seconds": max(0, int(record.get("expires_at", now) - now)),
            "state": record.get("state", HotspotDeviceState.ENFORCEMENT_UNAVAILABLE.value),
            "enforcement_status": HotspotDeviceState.ENFORCEMENT_UNAVAILABLE.value,
            "network_access": "UNRESTRICTED",
            "message": "Mobile hotspot: quarantine recorded, physical enforcement unavailable.",
        }

    def release_client(self, mac: str, ip: Optional[str] = None) -> Dict[str, Any]:
        """Release client from quarantine session."""
        mac_clean = mac.upper().strip()
        now = time.time()

        if self._upstream_controller:
            return self._upstream_controller.release_client(mac_clean, ip)

        if mac_clean in self._quarantine_requests:
            del self._quarantine_requests[mac_clean]

        audit_entry = {
            "timestamp": now,
            "mac": mac_clean,
            "action": "QUARANTINE_RELEASED",
            "result": "SUCCESS",
        }
        self._audit_trail.append(audit_entry)

        return {
            "adapter_mode": self.adapter_mode,
            "success": True,
            "detection_success": True,
            "enforcement_success": True,
            "state": "RELEASED",
            "enforcement_status": "RESTORED",
            "network_access": "UNRESTRICTED",
            "mac": mac_clean,
            "ip": ip or "0.0.0.0",
            "message": f"Quarantine request cleared for client {mac_clean}.",
            "released_at": now,
        }

    def get_audit_trail(self) -> List[Dict[str, Any]]:
        """Return the in-memory audit log of all hotspot test events."""
        return list(self._audit_trail)
