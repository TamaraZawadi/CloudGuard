
import pytest

from cloudguard.rules.risk_scoring import RiskScorer
from cloudguard.models.finding import Finding
from cloudguard.models.security_rule import SecurityRule


@pytest.fixture
def sample_finding():
    rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=22,
        to_port=22,
        cidr="0.0.0.0/0",
    )

    return Finding(
        group_id="sg-test-001",
        group_name="test-group",
        rule=rule,
        severity="high",
        title="SSH exposed to the internet",
        description="SSH is publicly accessible.",
        evidence="Protocol: tcp, ports: 22-22, source: 0.0.0.0/0",
        remediation="Restrict SSH access to trusted IP addresses.",
    )


@pytest.mark.parametrize(
    ("severity", "expected_score"),
    [
        ("critical", 10.0),
        ("high", 8.0),
        ("medium", 6.0),
        ("low", 3.0),
        ("informational", 1.0),
    ],
)
def test_calculates_correct_risk_score(
    sample_finding,
    severity,
    expected_score,
):
    finding = Finding(
        group_id=sample_finding.group_id,
        group_name=sample_finding.group_name,
        rule=sample_finding.rule,
        severity=severity,
        title=sample_finding.title,
        description=sample_finding.description,
        evidence=sample_finding.evidence,
        remediation=sample_finding.remediation,
    )

    score = RiskScorer().calculate_score(finding)

    assert score == expected_score


@pytest.mark.parametrize(
    ("criticality", "expected_score"),
    [
        ("low", 7.0),
        ("medium", 8.0),
        ("high", 9.0),
        ("critical", 10.0),
    ],
)
def test_adjusts_risk_score_based_on_asset_criticality(
    sample_finding,
    criticality,
    expected_score,
):
    score = RiskScorer().calculate_score(
        sample_finding,
        criticality,
    )

    assert score == expected_score


def test_risk_score_does_not_exceed_maximum(sample_finding):
    critical_finding = Finding(
        group_id=sample_finding.group_id,
        group_name=sample_finding.group_name,
        rule=sample_finding.rule,
        severity="critical",
        title=sample_finding.title,
        description=sample_finding.description,
        evidence=sample_finding.evidence,
        remediation=sample_finding.remediation,
    )

    score = RiskScorer().calculate_score(
        critical_finding,
        "critical",
    )

    assert score == 10.0


def test_risk_score_does_not_fall_below_zero(sample_finding):
    low_finding = Finding(
        group_id=sample_finding.group_id,
        group_name=sample_finding.group_name,
        rule=sample_finding.rule,
        severity="informational",
        title=sample_finding.title,
        description=sample_finding.description,
        evidence=sample_finding.evidence,
        remediation=sample_finding.remediation,
    )

    score = RiskScorer().calculate_score(
        low_finding,
        "low",
    )

    assert score == 0.0
