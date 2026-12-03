"""
L2-Unmasker: Real Network Quarantine & Verification Layer
Provides modular enforcement abstractions, controller capability detection,
and honest status verification for mobile hotspots and enterprise AP/routers.
"""

from integrations.real_quarantine.enforcement_interface import (
    RealQuarantineEnforcementInterface,
    MobileHotspotQuarantineController,
    ModularRouterController,
    EnforcementResultStatus,
    VerificationResultStatus,
)
from integrations.real_quarantine.quarantine_engine import (
    RealQuarantineEngine,
    ClientIdentity,
)

__all__ = [
    "RealQuarantineEnforcementInterface",
    "MobileHotspotQuarantineController",
    "ModularRouterController",
    "EnforcementResultStatus",
    "VerificationResultStatus",
    "RealQuarantineEngine",
    "ClientIdentity",
]
