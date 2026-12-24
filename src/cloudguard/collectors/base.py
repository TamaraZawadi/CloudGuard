from typing import Protocol

from cloudguard.models.security_group import SecurityGroup


class SecurityGroupCollector(Protocol):
    """Defines the contract for collecting security groups."""

    def collect(self) -> list[SecurityGroup]:
        """Retrieve security groups from a data source."""
        ...