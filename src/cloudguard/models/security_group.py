
from dataclasses import dataclass, field
from typing import Literal

from cloudguard.models.security_rule import SecurityRule


AssetCriticality = Literal[
    "low",
    "medium",
    "high",
    "critical",
]


@dataclass(frozen=True)
class SecurityGroup:
    """Represents an AWS security group and its network rules."""

    group_id: str
    group_name: str
    description: str
    vpc_id: str | None
    ingress_rules: tuple[SecurityRule, ...] = ()
    egress_rules: tuple[SecurityRule, ...] = ()
    criticality: AssetCriticality = "medium"
    tags: dict[str, str] = field(default_factory=dict)
