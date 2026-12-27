
from cloudguard.models.security_group import (
    AssetCriticality,
    SecurityGroup,
)


VALID_CRITICALITIES = {
    "low",
    "medium",
    "high",
    "critical",
}


class AssetContextResolver:
    """Resolve asset criticality using security group metadata."""

    def resolve_criticality(
        self,
        group: SecurityGroup,
    ) -> AssetCriticality:
        """Determine criticality from tags or existing group settings."""

        tags = {
            key.lower(): value.strip().lower()
            for key, value in group.tags.items()
            if isinstance(key, str) and isinstance(value, str)
        }

        tagged_criticality = tags.get("criticality")

        if tagged_criticality in VALID_CRITICALITIES:
            return tagged_criticality

        return group.criticality
