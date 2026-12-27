
from dataclasses import dataclass

from cloudguard.models.finding import Finding


@dataclass(frozen=True)
class SecurityPosture:
    """Represents the overall security posture of an assessment."""

    total_resources: int
    total_findings: int
    critical_findings: int
    high_findings: int
    medium_findings: int
    low_findings: int
    informational_findings: int
    average_risk_score: float
    posture_status: str


class SecurityPostureAnalyzer:
    """Summarize security findings into an overall posture assessment."""

    def analyze(
        self,
        findings: list[Finding],
        total_resources: int,
    ) -> SecurityPosture:
        """Calculate finding counts and overall security posture."""

        severity_counts = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "informational": 0,
        }

        for finding in findings:
            severity_counts[finding.severity] += 1

        risk_scores = [
            finding.risk_score
            for finding in findings
            if finding.risk_score is not None
        ]

        average_risk_score = (
            sum(risk_scores) / len(risk_scores)
            if risk_scores
            else 0.0
        )

        # Determine the overall security posture.
        if severity_counts["critical"] > 0:
            posture_status = "CRITICAL"
        elif severity_counts["high"] > 0:
            posture_status = "HIGH RISK"
        elif severity_counts["medium"] > 0:
            posture_status = "MODERATE RISK"
        elif severity_counts["low"] > 0:
            posture_status = "LOW RISK"
        else:
            posture_status = "GOOD"

        return SecurityPosture(
            total_resources=total_resources,
            total_findings=len(findings),
            critical_findings=severity_counts["critical"],
            high_findings=severity_counts["high"],
            medium_findings=severity_counts["medium"],
            low_findings=severity_counts["low"],
            informational_findings=severity_counts["informational"],
            average_risk_score=round(average_risk_score, 2),
            posture_status=posture_status,
        )
