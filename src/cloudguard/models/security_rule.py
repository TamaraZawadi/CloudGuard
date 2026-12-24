from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class SecurityRule:
    """Represents a single AWS security group rule."""

    direction: Literal["ingress", "egress"]
    protocol: str
    from_port: int | None
    to_port: int | None
    cidr: str
    description: str | None = None