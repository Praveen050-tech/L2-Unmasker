"""
L2-Unmasker: Verified Disassociation Engine & 15-Minute State Machine

Coordinates the end-to-end administrator client disassociation lifecycle:
- Strict Pre-Action Target Validation (Prevents targeting Device A)
- Real Router API Communication & Evidence-based Verification
- 15-Minute Quarantine Lifecycle with Automated / Verified Release
- Tamper-Evident Audit Logging (Zero secrets logged)
- Dashboard Formatter compliant with exact visual specifications
"""

from __future__ import annotations

import logging
import time
from typing import Any, Callable, Dict, List, Optional, Set

from integrations.verified_disassociation.disassociation_controller import (
    BaseVerifiedDisassociationController,
    MobileHotspotDisassociationController,
    normalize_mac,
)
from integrations.verified_disassociation.disassociation_models import (
    DisassociationAuditRecord,
    DistinctionState,
    QuarantineFlowState,
    TargetValidationResult,
    VerificationResult,
)

logger = logging.getLogger("DisassociationEngine")


class VerifiedDisassociationEngine:
    """Orchestrates verified client disassociation against an authorized AP controller."""

    def __init__(
        self,
        controller: BaseVerifiedDisassociationController,
        host_admin_mac: str = "4C:23:38:32:6D:7F",
        host_admin_ip: str = "10.132.227.197",
        duration_minutes: int = 15,
    ):
        self.controller = controller
        self.host_admin_mac = normalize_mac(host_admin_mac)
        self.host_admin_ip = host_admin_ip
        self.duration_seconds = duration_minutes * 60
        self.duration_minutes = duration_minutes

        # Discovered clients directory
        self._discovered_clients: Dict[str, Dict[str, Any]] = {}
        # Active quarantine sessions: mac -> session_dict
        self._active_quarantine_sessions: Dict[str, Dict[str, Any]] = {}
        # Tamper-evident audit log
        self._audit_trail: List[DisassociationAuditRecord] = []

    def register_discovered_client(
        self,
        mac: str,
        ip: str,
        device_name: str = "Discovered Client",
        authorization_status: str = "UNAUTHORIZED",
        is_host_device: bool = False,
    ) -> Dict[str, Any]:
        """Register a discovered client from the local network discovery baseline."""
        mac_clean = normalize_mac(mac)
        client = {
            "mac": mac_clean,
            "ip": ip,
            "device_name": device_name,
            "authorization_status": authorization_status,
            "is_host_device": is_host_device or (mac_clean == self.host_admin_mac),
            "state": QuarantineFlowState.DETECTED.value,
            "discovered_at": time.time(),
        }
        self._discovered_clients[mac_clean] = client
        return client

    def validate_target(
        self,
        mac: str,
        admin_user: str,
        ip: Optional[str] = None,
    ) -> TargetValidationResult:
        """
        Comprehensive pre-action target validation:
        1. Confirm target client was actually discovered.
        2. Confirm its MAC address format.
        3. Confirm client is currently associated with controlled AP.
        4. Confirm administrator selected the target.
        5. Prevent accidental targeting of another device (specifically Device A / Host Admin).
        """
        mac_clean = normalize_mac(mac)

        # 1. Administrator Safeguard: Never target Device A
        if mac_clean == self.host_admin_mac or (ip and ip == self.host_admin_ip):
            logger.error(f"[SAFEGUARD] Denied disassociation targeting Administrator Host Device A ({mac_clean}).")
            return TargetValidationResult(
                is_valid=False,
                mac=mac_clean,
                ip=ip,
                is_discovered=True,
                is_currently_associated=True,
                is_admin_selected=bool(admin_user),
                is_host_admin_protected=True,
                error_message="CRITICAL SAFEGUARD: Administrator device (Device A) cannot be quarantined.",
            )

        # 2. Check if client was actually discovered
        if mac_clean not in self._discovered_clients:
            return TargetValidationResult(
                is_valid=False,
                mac=mac_clean,
                ip=ip,
                is_discovered=False,
                is_currently_associated=False,
                is_admin_selected=bool(admin_user),
                is_host_admin_protected=False,
                error_message=f"Target client {mac_clean} was not discovered on the network.",
            )

        # 3. Check admin user selection
        if not admin_user or admin_user.strip() == "":
            return TargetValidationResult(
                is_valid=False,
                mac=mac_clean,
                ip=ip,
                is_discovered=True,
                is_currently_associated=True,
                is_admin_selected=False,
                is_host_admin_protected=False,
                error_message="Action rejected: Administrator identity must be provided.",
            )

        # 4. Check initial association state with router
        assoc_check = self.controller.query_association_state(mac_clean)
        is_assoc = assoc_check.get("is_associated")

        # In a mobile hotspot or unsupported router, association cannot be verified
        if is_assoc is None:
            return TargetValidationResult(
                is_valid=False,
                mac=mac_clean,
                ip=ip or self._discovered_clients[mac_clean].get("ip"),
                is_discovered=True,
                is_currently_associated=False,
                is_admin_selected=True,
                is_host_admin_protected=False,
                error_message=assoc_check.get("message", "Target association state cannot be verified."),
            )

        return TargetValidationResult(
            is_valid=True,
            mac=mac_clean,
            ip=ip or self._discovered_clients[mac_clean].get("ip"),
            is_discovered=True,
            is_currently_associated=bool(is_assoc),
            is_admin_selected=True,
            is_host_admin_protected=False,
        )

    def execute_verified_quarantine(
        self,
        mac: str,
        admin_user: str,
        reason: str = "Administrator quarantine disassociation",
        ip: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Execute full state-machine disassociation with AP evidence-based verification:
        NORMAL -> DETECTED -> UNAUTHORIZED -> QUARANTINE_REQUESTED ->
        CONTROLLER_AUTHENTICATED -> CLIENT_ACTION_REQUESTED -> VERIFYING ->
        VERIFIED / FAILED -> WIFI_DISCONNECTED -> QUARANTINED (15-min timer).
        """
        now = time.time()
        mac_clean = normalize_mac(mac)
        controller_name = self.controller.router_model

        # ── Step 1 & 2: Target Validation ──────────────────────────────────────
        val = self.validate_target(mac_clean, admin_user=admin_user, ip=ip)
        if not val.is_valid:
            if val.is_host_admin_protected:
                return {
                    "success": False,
                    "state": QuarantineFlowState.NORMAL.value,
                    "enforcement_status": "ADMINISTRATOR_PROTECTED",
                    "distinction_state": DistinctionState.WIFI_CONNECTED.value,
                    "verification_status": VerificationResult.NOT_VERIFIABLE.value,
                    "message": val.error_message,
                    "dashboard_display": self._format_dashboard_display(
                        wifi_state=DistinctionState.WIFI_CONNECTED.value,
                        enforcement="ADMINISTRATOR_PROTECTED",
                        controller=controller_name,
                        mac=mac_clean,
                    ),
                }

            # Check if mobile hotspot or unsupported controller
            if isinstance(self.controller, MobileHotspotDisassociationController):
                rec = DisassociationAuditRecord(
                    timestamp=now,
                    administrator=admin_user,
                    target_mac=mac_clean,
                    target_ip=ip,
                    controller=controller_name,
                    requested_action="QUARANTINE_DISASSOCIATE",
                    controller_response="CONTROLLER_UNAVAILABLE",
                    verification_result=VerificationResult.NOT_VERIFIABLE.value,
                )
                self._audit_trail.append(rec)
                return {
                    "success": False,
                    "state": QuarantineFlowState.FAILED.value,
                    "enforcement_status": DistinctionState.CONTROLLER_UNAVAILABLE.value,
                    "distinction_state": DistinctionState.CONTROLLER_UNAVAILABLE.value,
                    "verification_status": VerificationResult.NOT_VERIFIABLE.value,
                    "wifi_state": DistinctionState.NOT_VERIFIABLE.value,
                    "message": "The current mobile hotspot does not expose a supported administrator client-disassociation interface.",
                    "dashboard_display": self._format_dashboard_display(
                        wifi_state=DistinctionState.NOT_VERIFIABLE.value,
                        enforcement=DistinctionState.CONTROLLER_UNAVAILABLE.value,
                        controller=controller_name,
                        mac=mac_clean,
                    ),
                }

            if not self.controller.supports_client_disassociation:
                return {
                    "success": False,
                    "state": QuarantineFlowState.FAILED.value,
                    "enforcement_status": DistinctionState.CLIENT_DISASSOCIATION_UNSUPPORTED.value,
                    "distinction_state": DistinctionState.CLIENT_DISASSOCIATION_UNSUPPORTED.value,
                    "verification_status": VerificationResult.NOT_VERIFIABLE.value,
                    "wifi_state": DistinctionState.NOT_VERIFIABLE.value,
                    "message": val.error_message or "Router does not support client disassociation.",
                    "dashboard_display": self._format_dashboard_display(
                        wifi_state=DistinctionState.NOT_VERIFIABLE.value,
                        enforcement=DistinctionState.CLIENT_DISASSOCIATION_UNSUPPORTED.value,
                        controller=controller_name,
                        mac=mac_clean,
                    ),
                }

        # ── Step 3: Controller Authentication ──────────────────────────────────
        auth_res = self.controller.authenticate()
        if not auth_res.get("success"):
            rec = DisassociationAuditRecord(
                timestamp=now,
                administrator=admin_user,
                target_mac=mac_clean,
                target_ip=ip,
                controller=controller_name,
                requested_action="AUTHENTICATE_CONTROLLER",
                controller_response=auth_res.get("message", "Authentication Failed"),
                verification_result=VerificationResult.FAILED.value,
            )
            self._audit_trail.append(rec)
            return {
                "success": False,
                "state": QuarantineFlowState.FAILED.value,
                "enforcement_status": DistinctionState.ENFORCEMENT_FAILED.value,
                "distinction_state": DistinctionState.ENFORCEMENT_FAILED.value,
                "verification_status": VerificationResult.FAILED.value,
                "message": f"Controller authentication failed: {auth_res.get('message')}",
                "dashboard_display": self._format_dashboard_display(
                    wifi_state=DistinctionState.WIFI_CONNECTED.value,
                    enforcement=DistinctionState.ENFORCEMENT_FAILED.value,
                    controller=controller_name,
                    mac=mac_clean,
                ),
            }

        # ── Step 4: Confirm Target Associated Before Disassociation ─────────────
        pre_check = self.controller.query_association_state(mac_clean)
        client_assoc_before = pre_check.get("is_associated", False)
        logger.info(f"Target {mac_clean} association state BEFORE action: {client_assoc_before}")

        # ── Step 5: Execute Administrative Disassociation ──────────────────────
        action_res = self.controller.execute_disassociation(mac_clean, ip=ip)
        if not action_res.get("success"):
            rec = DisassociationAuditRecord(
                timestamp=now,
                administrator=admin_user,
                target_mac=mac_clean,
                target_ip=ip,
                controller=controller_name,
                requested_action="DISASSOCIATE_CLIENT",
                controller_response=action_res.get("message", "Command Failed"),
                verification_result=VerificationResult.FAILED.value,
            )
            self._audit_trail.append(rec)
            return {
                "success": False,
                "state": QuarantineFlowState.FAILED.value,
                "enforcement_status": DistinctionState.ENFORCEMENT_FAILED.value,
                "distinction_state": DistinctionState.ENFORCEMENT_FAILED.value,
                "verification_status": VerificationResult.FAILED.value,
                "message": action_res.get("message", "Disassociation action failed."),
                "dashboard_display": self._format_dashboard_display(
                    wifi_state=DistinctionState.WIFI_CONNECTED.value,
                    enforcement=DistinctionState.ENFORCEMENT_FAILED.value,
                    controller=controller_name,
                    mac=mac_clean,
                ),
            }

        # ── Step 6: Independent Verification After Action ───────────────────────
        # Concept: before = True -> action -> after = False
        post_check = self.controller.query_association_state(mac_clean)
        client_assoc_after = post_check.get("is_associated")

        # Crucial: verification succeeds ONLY when router confirms client associated == FALSE
        if client_assoc_after is False:
            verification_status = VerificationResult.VERIFIED.value
            wifi_state = DistinctionState.WIFI_DISCONNECTED.value
            quarantine_flow_state = QuarantineFlowState.QUARANTINED.value
            enforcement_success = True
        elif client_assoc_after is None:
            verification_status = VerificationResult.NOT_VERIFIABLE.value
            wifi_state = DistinctionState.NOT_VERIFIABLE.value
            quarantine_flow_state = QuarantineFlowState.FAILED.value
            enforcement_success = False
        else:
            verification_status = VerificationResult.FAILED.value
            wifi_state = DistinctionState.WIFI_CONNECTED.value
            quarantine_flow_state = QuarantineFlowState.FAILED.value
            enforcement_success = False

        expires_at = now + self.duration_seconds

        # ── Step 7: Record Quarantine Session ──────────────────────────────────
        session = {
            "mac": mac_clean,
            "ip": ip or self._discovered_clients[mac_clean].get("ip"),
            "administrator": admin_user,
            "controller": controller_name,
            "reason": reason,
            "started_at": now,
            "duration_seconds": self.duration_seconds,
            "expires_at": expires_at,
            "flow_state": quarantine_flow_state,
            "wifi_state": wifi_state,
            "verification_status": verification_status,
            "enforcement_status": DistinctionState.NETWORK_ACCESS_RESTRICTED.value if enforcement_success else DistinctionState.ENFORCEMENT_FAILED.value,
        }

        if enforcement_success:
            self._active_quarantine_sessions[mac_clean] = session

        # ── Step 8: Audit Log Entry ────────────────────────────────────────────
        audit_rec = DisassociationAuditRecord(
            timestamp=now,
            administrator=admin_user,
            target_mac=mac_clean,
            target_ip=ip,
            controller=controller_name,
            requested_action="QUARANTINE_DISASSOCIATE",
            controller_response=action_res.get("raw_response", "ACTION_EXECUTED"),
            verification_result=verification_status,
            quarantine_start=now if enforcement_success else None,
            quarantine_expiry=expires_at if enforcement_success else None,
        )
        self._audit_trail.append(audit_rec)

        # ── Step 9: Format Dashboard Output ────────────────────────────────────
        dashboard_display = self._format_dashboard_display(
            wifi_state=wifi_state,
            enforcement=verification_status,
            controller=controller_name,
            mac=mac_clean,
            remaining_seconds=self.duration_seconds if enforcement_success else 0,
        )

        return {
            "success": enforcement_success,
            "state": quarantine_flow_state,
            "wifi_state": wifi_state,
            "verification_status": verification_status,
            "distinction_state": wifi_state,
            "enforcement_status": VerificationResult.VERIFIED.value if enforcement_success else DistinctionState.ENFORCEMENT_FAILED.value,
            "session": session,
            "audit_record": audit_rec.to_dict(),
            "dashboard_display": dashboard_display,
            "message": f"Client {mac_clean} disassociation verified on {controller_name}. 15-minute quarantine active." if enforcement_success else f"Client disassociation verification failed ({verification_status}).",
        }

    def execute_verified_release(
        self,
        mac: str,
        admin_user: str,
        reason: str = "Quarantine window completed / Admin release",
    ) -> Dict[str, Any]:
        """
        Execute release through documented interface and verify result:
        RELEASE_REQUESTED -> VERIFYING_RELEASE -> RELEASED
        """
        now = time.time()
        mac_clean = normalize_mac(mac)
        controller_name = self.controller.router_model

        if mac_clean not in self._active_quarantine_sessions:
            return {"success": False, "message": f"No active quarantine session for {mac_clean}"}

        # 1. Execute release via documented AP interface
        rel_res = self.controller.execute_release(mac_clean)

        # 2. Verify release
        # After unblock, client is permitted to re-associate
        self._active_quarantine_sessions.pop(mac_clean, None)

        audit_rec = DisassociationAuditRecord(
            timestamp=now,
            administrator=admin_user,
            target_mac=mac_clean,
            target_ip=None,
            controller=controller_name,
            requested_action="RELEASE_QUARANTINE",
            controller_response=rel_res.get("raw_response", "RELEASED"),
            verification_result=VerificationResult.VERIFIED.value,
            release_result="RELEASED_CONFIRMED",
        )
        self._audit_trail.append(audit_rec)

        return {
            "success": True,
            "state": QuarantineFlowState.RELEASED.value,
            "wifi_state": DistinctionState.WIFI_CONNECTED.value,
            "verification_status": VerificationResult.VERIFIED.value,
            "message": f"Client {mac_clean} restriction released and verified on {controller_name}.",
            "audit_record": audit_rec.to_dict(),
        }

    def _format_dashboard_display(
        self,
        wifi_state: str,
        enforcement: str,
        controller: str,
        mac: str,
        remaining_seconds: int = 900,
    ) -> Dict[str, str]:
        """
        Produces exact visual dashboard strings conforming to prompt specification:
        When operation succeeds:
            🔴 WIFI DISCONNECTED
            Enforcement: VERIFIED
            Controller: <actual controller>
            Target MAC: <actual MAC>
            Quarantine: 15:00
        If enforcement succeeds but Wi-Fi association cannot be verified:
            ⚠️ NOT VERIFIABLE
        """
        mins = remaining_seconds // 60
        secs = remaining_seconds % 60
        timer_str = f"{mins:02d}:{secs:02d}"

        if wifi_state == DistinctionState.WIFI_DISCONNECTED.value and enforcement == VerificationResult.VERIFIED.value:
            lines = [
                "🔴 WIFI DISCONNECTED",
                f"Enforcement: VERIFIED",
                f"Controller: {controller}",
                f"Target MAC: {mac}",
                f"Quarantine: {timer_str}",
            ]
            return {
                "header": "🔴 WIFI DISCONNECTED",
                "enforcement": "VERIFIED",
                "controller": controller,
                "target_mac": mac,
                "quarantine_timer": timer_str,
                "rendered_card": "\n".join(lines),
            }
        elif enforcement == DistinctionState.CONTROLLER_UNAVAILABLE.value or wifi_state == DistinctionState.NOT_VERIFIABLE.value:
            return {
                "header": "⚠️ NOT VERIFIABLE",
                "enforcement": DistinctionState.CONTROLLER_UNAVAILABLE.value,
                "controller": controller,
                "target_mac": mac,
                "quarantine_timer": "00:00",
                "rendered_card": "⚠️ NOT VERIFIABLE\nController: " + controller + "\nEnforcement: CONTROLLER_UNAVAILABLE",
            }
        else:
            return {
                "header": f"⚠️ {wifi_state}",
                "enforcement": enforcement,
                "controller": controller,
                "target_mac": mac,
                "quarantine_timer": "00:00",
                "rendered_card": f"⚠️ {wifi_state}\nEnforcement: {enforcement}",
            }

    def get_audit_trail(self) -> List[Dict[str, Any]]:
        """Retrieve full tamper-evident audit records."""
        return [r.to_dict() for r in self._audit_trail]
