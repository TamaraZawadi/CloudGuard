
from cloudguard.models.finding import Finding, Severity
from cloudguard.models.security_group import AssetCriticality


# Base scores determined by finding severity.
SEVERITY_SCORES: dict[Severity, float] = {
    "critical": 10.0,
    "high": 8.0,
    "medium": 6.0,
    "low": 3.0,
    "informational": 1.0,
}


# Adjustments based on the importance of the affected asset.
CRITICALITY_ADJUSTMENTS: dict[AssetCriticality, float] = {
    "low": -1.0,
    "medium": 0.0,
    "high": 1.0,
    "critical": 2.0,
}


class RiskScorer:
    """Calculates contextual numerical risk scores."""

    def calculate_score(
        self,
        finding: Finding,
        asset_criticality: AssetCriticality = "medium",
    ) -> float:
        """Calculate risk using severity and asset criticality."""

        base_score = SEVERITY_SCORES[finding.severity]
        adjustment = CRITICALITY_ADJUSTMENTS[asset_criticality]

        final_score = base_score + adjustment

        return max(0.0, min(10.0, final_score))
