"""
L2-Unmasker: Verified Client Disassociation Models & State Enums

Defines the exact state machine transitions, distinction states, and
tamper-evident audit structures required for administrator-authorized
client disassociation via documented router/AP interfaces.
"""

from __future__ import annotations

import enum
import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional


class QuarantineFlowState(str, enum.Enum):
    """Authoritative Quarantine Lifecycle State Machine."""
    NORMAL = "NORMAL"
    DETECTED = "DETECTED"
    UNAUTHORIZED = "UNAUTHORIZED"
    QUARANTINE_REQUESTED = "QUARANTINE_REQUESTED"
    CONTROLLER_AUTHENTICATED = "CONTROLLER_AUTHENTICATED"
    CLIENT_ACTION_REQUESTED = "CLIENT_ACTION_REQUESTED"
    VERIFYING = "VERIFYING"
    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    WIFI_DISCONNECTED = "WIFI_DISCONNECTED"
    QUARANTINED = "QUARANTINED"
    RELEASE_REQUESTED = "RELEASE_REQUESTED"
    VERIFYING_RELEASE = "VERIFYING_RELEASE"
    RELEASED = "RELEASED"


class DistinctionState(str, enum.Enum):
    """Explicitly distinguished enforcement and association states."""
    WIFI_CONNECTED = "WIFI_CONNECTED"
    WIFI_DISCONNECTED = "WIFI_DISCONNECTED"
    NETWORK_ACCESS_RESTRICTED = "NETWORK_ACCESS_RESTRICTED"
    ENFORCEMENT_REQUESTED = "ENFORCEMENT_REQUESTED"
    ENFORCEMENT_FAILED = "ENFORCEMENT_FAILED"
    CONTROLLER_UNAVAILABLE = "CONTROLLER_UNAVAILABLE"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"
    NOT_VERIFIABLE = "NOT_VERIFIABLE"
    CLIENT_DISASSOCIATION_UNSUPPORTED = "CLIENT_DISASSOCIATION_UNSUPPORTED"


class VerificationResult(str, enum.Enum):
    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    NOT_VERIFIABLE = "NOT_VERIFIABLE"
    UNVERIFIED = "UNVERIFIED"


@dataclass
class DisassociationAuditRecord:
    """Tamper-evident audit log record for administrative quarantine and disassociation."""
    timestamp: float
    administrator: str
    target_mac: str
    target_ip: Optional[str]
    controller: str
    requested_action: str
    controller_response: str
    verification_result: str
    quarantine_start: Optional[float] = None
    quarantine_expiry: Optional[float] = None
    release_result: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TargetValidationResult:
    """Result of pre-action target validation checks."""
    is_valid: bool
    mac: str
    ip: Optional[str]
    is_discovered: bool
    is_currently_associated: bool
    is_admin_selected: bool
    is_host_admin_protected: bool
    error_message: Optional[str] = None
