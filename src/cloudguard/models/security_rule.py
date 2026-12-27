
from dataclasses import dataclass
from typing import Literal


RuleDirection = Literal["ingress", "egress"]

RuleSourceType = Literal[
    "cidr",
    "security_group",
    "prefix_list",
]


@dataclass(frozen=True)
class SecurityRule:
    """Represents a single AWS security group rule."""

    direction: RuleDirection
    protocol: str
    from_port: int | None
    to_port: int | None
    cidr: str | None = None
    description: str | None = None
    source_type: RuleSourceType = "cidr"
    source_id: str | None = None
