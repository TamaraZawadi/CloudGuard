from cloudguard.analyzers.asset_context import AssetContextResolver
from cloudguard.models.security_group import SecurityGroup


def create_security_group(
    criticality="medium",
    tags=None,
):
    return SecurityGroup(
        group_id="sg-12345",
        group_name="test-group",
        description="Test security group",
        vpc_id="vpc-12345",
        criticality=criticality,
        tags=tags or {},
    )


def test_resolves_criticality_from_tag():
    group = create_security_group(
        criticality="medium",
        tags={"Criticality": "critical"},
    )

    result = AssetContextResolver().resolve_criticality(group)

    assert result == "critical"


def test_criticality_tag_overrides_existing_criticality():
    group = create_security_group(
        criticality="low",
        tags={"Criticality": "high"},
    )

    result = AssetContextResolver().resolve_criticality(group)

    assert result == "high"


def test_criticality_tag_is_case_insensitive():
    group = create_security_group(
        tags={"CRITICALITY": "HIGH"},
    )

    result = AssetContextResolver().resolve_criticality(group)

    assert result == "high"


def test_criticality_tag_ignores_surrounding_whitespace():
    group = create_security_group(
        tags={"Criticality": "  critical  "},
    )

    result = AssetContextResolver().resolve_criticality(group)

    assert result == "critical"


def test_invalid_criticality_tag_uses_group_default():
    group = create_security_group(
        criticality="medium",
        tags={"Criticality": "urgent"},
    )

    result = AssetContextResolver().resolve_criticality(group)

    assert result == "medium"


def test_missing_criticality_tag_uses_group_default():
    group = create_security_group(criticality="high")

    result = AssetContextResolver().resolve_criticality(group)

    assert result == "high"