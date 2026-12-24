from dataclasses import dataclass

from cloudguard.models.security_rule import SecurityRule


@dataclass(frozen=True)
class SecurityGroup:
    """Represents an AWS security group and its network rules."""

    group_id: str
    group_name: str
    description: str
    vpc_id: str | None
    ingress_rules: tuple[SecurityRule, ...] = ()
    egress_rules: tuple[SecurityRule, ...] = ()