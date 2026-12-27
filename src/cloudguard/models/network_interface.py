
from dataclasses import dataclass


@dataclass(frozen=True)
class NetworkInterface:
    """Represents an AWS Elastic Network Interface."""

    interface_id: str
    security_group_ids: tuple[str, ...] = ()
