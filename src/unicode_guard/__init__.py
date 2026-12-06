"""Zero-dependency detector and sanitizer for hidden Unicode attacks."""

from __future__ import annotations

from .engine import (
    AuditReport,
    Category,
    Finding,
    Policy,
    SanitizeResult,
    Severity,
    inspect,
    risk_band,
    sanitize,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "Policy",
    "Category",
    "Severity",
    "Finding",
    "AuditReport",
    "SanitizeResult",
    "inspect",
    "sanitize",
    "risk_band",
]
