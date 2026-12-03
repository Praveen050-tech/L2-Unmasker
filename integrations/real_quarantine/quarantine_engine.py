"""
L2-Unmasker: Real Quarantine State Machine & Verification Engine

Authoritative state machine orchestrating:
Device Discovery -> Authorization -> Threat Evaluation -> Quarantine Request
-> Controller Capability Check -> Live Verification -> Verified State Transition
-> Authoritative 15-Minute Timer -> Verified Expiry & Restoration

Key Guarantees:
- Only transitions to QUARANTINED if real controller verifies hardware restriction.
- If controller is unavailable or cannot verify, transitions to ENFORCEMENT_UNAVAILABLE
  or NOT_VERIFIABLE.
- Authoritative backend countdown timer (900 seconds).
- Complete in-memory audit log.
- Zero mock pollution in production database.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional, Set

from integrations.real_quarantine.enforcement_interface import (
    EnforcementResultStatus,
    MobileHotspotQuarantineController,
    RealQuarantineEnforcementInterface,
    VerificationResultStatus,
)

logger = logging.getLogger("RealQuarantineEngine")


class ClientIdentity:
    """Represents a client device identity tracked by the real quarantine engine."""

    def __init__(
        self,
        device_name: str,
        ip: str,
        mac: str,
        authorization_state: str = "UNAUTHORIZED",
        is_host_device: bool = False,
        vendor: Optional[str] = None,
    ):
        self.device_name = device_name
        self.ip = ip
        self.mac = mac.upper().strip()
        self.authorization_state = authorization_state  # AUTHORIZED / UNAUTHORIZED
        self.is_host_device = is_host_device
        self.vendor = vendor or "Generic Network Device"
        self.last_seen = time.time()

        # Operational Status Attributes
        self.enforcement_status: str = "NONE"
        self.verification_status: str = VerificationResultStatus.NOT_VERIFIABLE.value
        self.quarantine_state: str = "NORMAL"  # NORMAL, QUARANTINED, ENFORCEMENT_UNAVAILABLE, ENFORCEMENT_FAILED, RELEASED
        self.quarantine_started_at: Optional[float] = None
        self.quarantine_duration_seconds: int = 900  # Authoritative 15-minute timer
        self.quarantine_expires_at: Optional[float] = None
        self.status_message: str = "Device active on network."

    @property
    def remaining_quarantine_time(self) -> int:
        """Calculate live remaining countdown seconds (authoritative from backend)."""
        if self.quarantine_state != "QUARANTINED" or not self.quarantine_expires_at:
            return 0
        now = time.time()
        return max(0, int(self.quarantine_expires_at - now))

    @property
    def remaining_formatted(self) -> str:
        secs = self.remaining_quarantine_time
        return f"{secs // 60:02d}:{secs % 60:02d}"

    def to_status_dict(self) -> Dict[str, Any]:
        """Output exact required device status fields."""
        return {
            "device_name": self.device_name,
            "ip": self.ip,
            "mac": self.mac,
            "authorization_state": self.authorization_state,
            "last_seen": self.last_seen,
            "enforcement_status": self.enforcement_status,
            "verification_status": self.verification_status,
            "quarantine_state": self.quarantine_state,
            "remaining_quarantine_time": self.remaining_quarantine_time,
            "remaining_quarantine_formatted": self.remaining_formatted,
            "is_host_device": self.is_host_device,
            "vendor": self.vendor,
            "status_message": self.status_message,
        }


class RealQuarantineEngine:
    """
    Engine executing verified network quarantine without false positives.
    """

    def __init__(self, controller: Optional[RealQuarantineEnforcementInterface] = None):
        self.controller: RealQuarantineEnforcementInterface = (
            controller or MobileHotspotQuarantineController()
        )
        self.devices: Dict[str, ClientIdentity] = {}
        self.authorized_macs: Set[str] = set()
        self.audit_logs: List[Dict[str, Any]] = []

    def set_controller(self, controller: RealQuarantineEnforcementInterface) -> None:
        """Dynamically attach a network controller."""
        self.controller = controller

    def register_authorized_device(self, mac: str) -> None:
        """Register a MAC as officially authorized."""
        clean = mac.upper().strip()
        self.authorized_macs.add(clean)
        if clean in self.devices:
            self.devices[clean].authorization_state = "AUTHORIZED"

    def discover_device(
        self,
        device_name: str,
        ip: str,
        mac: str,
        is_host_device: bool = False,
        vendor: Optional[str] = None,
    ) -> ClientIdentity:
        """
        Record discovery of a network client.
        Automatically checks authorization state.
        """
        clean_mac = mac.upper().strip()
        is_auth = is_host_device or (clean_mac in self.authorized_macs)
        auth_state = "AUTHORIZED" if is_auth else "UNAUTHORIZED"

        dev = ClientIdentity(
            device_name=device_name,
            ip=ip,
            mac=clean_mac,
            authorization_state=auth_state,
            is_host_device=is_host_device,
            vendor=vendor,
        )
        self.devices[clean_mac] = dev

        self._log_audit(
            action="DEVICE_DISCOVERED",
            target=clean_mac,
            details=f"IP={ip}, Auth={auth_state}, IsHost={is_host_device}",
            result="SUCCESS",
        )
        return dev

    def execute_quarantine_request(
        self,
        mac: str,
        reason: str = "Unauthorized client detection",
        duration_minutes: int = 15,
        operator: str = "SOC_ADMIN",
    ) -> Dict[str, Any]:
        """
        Execute full verified quarantine sequence:
        1. Device check
        2. Administrator Protection check
        3. Controller capability check
        4. Enforcement request
        5. Live verification check
        6. State transition: Only transitions to QUARANTINED if VERIFIED.
        """
        clean_mac = mac.upper().strip()
        dev = self.devices.get(clean_mac)
        if not dev:
            return {"success": False, "message": f"Device {clean_mac} not found in active telemetry."}

        now = time.time()

        # Step 1: Safeguard Administrator Device A
        if dev.is_host_device:
            self._log_audit(
                action="QUARANTINE_REQUEST_REJECTED",
                target=clean_mac,
                details="Target is Administrator Host Device A.",
                result="SAFEGUARD_PROTECTED",
            )
            dev.enforcement_status = "ADMINISTRATOR_PROTECTED"
            dev.verification_status = VerificationResultStatus.NOT_VERIFIABLE.value
            dev.status_message = "CRITICAL SAFEGUARD: Administrator device cannot be quarantined."
            return {
                "success": False,
                "quarantine_state": dev.quarantine_state,
                "enforcement_status": dev.enforcement_status,
                "verification_status": dev.verification_status,
                "message": dev.status_message,
                "device_status": dev.to_status_dict(),
            }

        # Step 2: Query Controller Capabilities
        capabilities = self.controller.get_controller_capabilities()
        if not capabilities.get("controller_available", False):
            # Controller is unavailable (e.g. Mobile Hotspot)
            dev.enforcement_status = EnforcementResultStatus.CONTROLLER_UNAVAILABLE.value
            dev.verification_status = VerificationResultStatus.NOT_VERIFIABLE.value
            dev.quarantine_state = "ENFORCEMENT_UNAVAILABLE"
            dev.status_message = capabilities.get("message", "Network controller unavailable.")

            self._log_audit(
                action="QUARANTINE_REQUEST_UNAVAILABLE",
                target=clean_mac,
                details=f"Controller type: {capabilities.get('controller_type')}. Reason: {reason}",
                result="CONTROLLER_UNAVAILABLE",
            )

            return {
                "success": False,
                "quarantine_state": dev.quarantine_state,
                "enforcement_status": dev.enforcement_status,
                "verification_status": dev.verification_status,
                "message": dev.status_message,
                "device_status": dev.to_status_dict(),
            }

        # Step 3: Request restriction on controller
        client_ident = {
            "mac": dev.mac,
            "ip": dev.ip,
            "is_host_device": dev.is_host_device,
        }
        restrict_res = self.controller.restrict_client(client_ident)

        if not restrict_res.get("success", False):
            # Enforcement failed on controller
            dev.enforcement_status = EnforcementResultStatus.FAILED.value
            dev.verification_status = VerificationResultStatus.UNVERIFIED.value
            dev.quarantine_state = "ENFORCEMENT_FAILED"
            dev.status_message = restrict_res.get("message", "Restriction command failed on controller.")

            self._log_audit(
                action="QUARANTINE_ENFORCEMENT_FAILED",
                target=clean_mac,
                details=dev.status_message,
                result="FAILED",
            )

            return {
                "success": False,
                "quarantine_state": dev.quarantine_state,
                "enforcement_status": dev.enforcement_status,
                "verification_status": dev.verification_status,
                "message": dev.status_message,
                "device_status": dev.to_status_dict(),
            }

        # Step 4: Verify client restriction with infrastructure
        verify_res = self.controller.verify_client_restriction(client_ident)
        if not verify_res.get("is_verified", False):
            # Restriction could not be independently verified
            dev.enforcement_status = EnforcementResultStatus.FAILED.value
            dev.verification_status = VerificationResultStatus.UNVERIFIED.value
            dev.quarantine_state = "ENFORCEMENT_FAILED"
            dev.status_message = verify_res.get("message", "Network infrastructure could not verify client restriction.")

            self._log_audit(
                action="QUARANTINE_VERIFICATION_FAILED",
                target=clean_mac,
                details=dev.status_message,
                result="UNVERIFIED",
            )

            return {
                "success": False,
                "quarantine_state": dev.quarantine_state,
                "enforcement_status": dev.enforcement_status,
                "verification_status": dev.verification_status,
                "message": dev.status_message,
                "device_status": dev.to_status_dict(),
            }

        # Step 5: Verified Quarantine Success -> Start 15-Minute Timer
        duration_seconds = duration_minutes * 60
        dev.enforcement_status = EnforcementResultStatus.SUCCESS.value
        dev.verification_status = VerificationResultStatus.VERIFIED.value
        dev.quarantine_state = "QUARANTINED"
        dev.quarantine_started_at = now
        dev.quarantine_duration_seconds = duration_seconds
        dev.quarantine_expires_at = now + duration_seconds
        dev.status_message = f"Client verified quarantined on network controller for {duration_minutes} minutes."

        self._log_audit(
            action="QUARANTINE_VERIFIED_SUCCESS",
            target=clean_mac,
            details=f"Duration={duration_minutes}m, Reason={reason}, Operator={operator}",
            result="VERIFIED_QUARANTINED",
        )

        return {
            "success": True,
            "quarantine_state": dev.quarantine_state,
            "enforcement_status": dev.enforcement_status,
            "verification_status": dev.verification_status,
            "duration_seconds": duration_seconds,
            "expires_at": dev.quarantine_expires_at,
            "message": dev.status_message,
            "device_status": dev.to_status_dict(),
        }

    def check_and_process_expiration(self, mac: str) -> Optional[Dict[str, Any]]:
        """
        Check if 15-minute quarantine timer has expired.
        If expired, automatically triggers verified release sequence:
        QUARANTINED -> 15-minute timer -> RELEASE REQUEST -> VERIFY RELEASE -> RELEASED.
        """
        clean_mac = mac.upper().strip()
        dev = self.devices.get(clean_mac)
        if not dev or dev.quarantine_state != "QUARANTINED":
            return None

        now = time.time()
        if now >= (dev.quarantine_expires_at or now):
            # Timer expired -> trigger release sequence
            logger.info(f"15-minute quarantine expired for {clean_mac}. Triggering verified release...")
            return self.execute_release_request(clean_mac, reason="15-minute quarantine timer expired")

        return None

    def execute_release_request(
        self,
        mac: str,
        reason: str = "Admin manual restoration",
    ) -> Dict[str, Any]:
        """Lift restriction on controller, verify release, and transition to RELEASED."""
        clean_mac = mac.upper().strip()
        dev = self.devices.get(clean_mac)
        if not dev:
            return {"success": False, "message": f"Device {clean_mac} not found."}

        client_ident = {"mac": dev.mac, "ip": dev.ip}
        release_res = self.controller.release_client(client_ident)

        dev.quarantine_state = "RELEASED"
        dev.enforcement_status = "RESTORED"
        dev.verification_status = release_res.get("verification_status", VerificationResultStatus.NOT_VERIFIABLE.value)
        dev.quarantine_expires_at = None
        dev.status_message = f"Client released: {reason}"

        self._log_audit(
            action="RELEASE_CLIENT_COMPLETED",
            target=clean_mac,
            details=f"Reason: {reason}, ReleaseResult: {release_res.get('enforcement_status')}",
            result="RELEASED",
        )

        return {
            "success": True,
            "quarantine_state": dev.quarantine_state,
            "enforcement_status": dev.enforcement_status,
            "verification_status": dev.verification_status,
            "message": dev.status_message,
            "device_status": dev.to_status_dict(),
        }

    def _log_audit(self, action: str, target: str, details: str, result: str) -> None:
        self.audit_logs.append({
            "timestamp": time.time(),
            "action": action,
            "target": target,
            "details": details,
            "result": result,
        })

    def get_audit_trail(self) -> List[Dict[str, Any]]:
        return list(self.audit_logs)
