from cloudguard.models.finding import Finding, Severity


# CloudGuard's initial severity-to-risk-score mapping.
SEVERITY_SCORES: dict[Severity, float] = {
    "critical": 10.0,
    "high": 8.0,
    "medium": 6.0,
    "low": 3.0,
    "informational": 1.0,
}


class RiskScorer:
    """Calculates numerical risk scores for security findings."""

    def calculate_score(self, finding: Finding) -> float:
        """Calculate a risk score based on finding severity."""

        return SEVERITY_SCORES[finding.severity]