
from dataclasses import dataclass
from typing import Literal

from cloudguard.models.security_rule import SecurityRule


Severity = Literal[
    "critical",
    "high",
    "medium",
    "low",
    "informational"
]


@dataclass(frozen=True)
class Finding:
    """Represents a security issue identified by CloudGuard."""

    group_id: str
    group_name: str
    rule: SecurityRule | None
    severity: Severity
    title: str
    description: str
    evidence: str
    remediation: str
    cwe_id: str | None = None
    cwe_name: str | None = None
    risk_score: float | None = None
    resource_type: str = "security_group"
