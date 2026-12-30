from datetime import datetime, timezone

import pytest

from detection.models import DetectionIndicator
from detection.risk_scoring import RiskScoringEngine


NOW = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)


def make_indicator(
    category: str,
    confidence: float,
    *,
    unique_ports: int = 0,
) -> DetectionIndicator:
    """Create a synthetic rule indicator for scoring tests."""
    return DetectionIndicator(
        category=category,
        source_ip="192.0.2.10",
        observed_at=NOW,
        confidence=confidence,
        description="Synthetic indicator for a unit test.",
        evidence={"unique_destination_ports": unique_ports},
    )


def test_no_indicators_and_no_intel_score_low() -> None:
    assessment = RiskScoringEngine().assess([])

    assert assessment.score == 0
    assert assessment.severity == "low"
    assert assessment.contributions["traffic_behavior"] == 0
    assert any("unavailable" in line for line in assessment.explanation)


def test_single_indicator_includes_confidence_and_port_impact() -> None:
    assessment = RiskScoringEngine().assess(
        [
            make_indicator(
                "port_scan_indicator",
                0.8,
                unique_ports=10,
            )
        ]
    )

    assert assessment.contributions["traffic_behavior"] == 56
    assert assessment.contributions["port_impact"] == 2
    assert assessment.score == 58
    assert assessment.severity == "medium"


def test_related_indicators_get_small_corroboration_bonus() -> None:
    assessment = RiskScoringEngine().assess(
        [
            make_indicator("port_scan_indicator", 0.8, unique_ports=25),
            make_indicator("syn_rate_indicator", 0.9, unique_ports=25),
        ]
    )

    assert assessment.contributions["traffic_behavior"] == 59
    assert assessment.contributions["corroboration"] == 4
    assert assessment.contributions["port_impact"] == 5
    assert assessment.score == 68
    assert assessment.severity == "high"


def test_missing_reputation_does_not_add_risk() -> None:
    engine = RiskScoringEngine()

    without_reputation = engine.assess([])
    with_reputation = engine.assess([], reputation_score=80)

    assert without_reputation.contributions["ip_reputation"] == 0
    assert with_reputation.contributions["ip_reputation"] == 24
    assert with_reputation.score == 24


def test_repeated_event_contribution_is_capped() -> None:
    assessment = RiskScoringEngine().assess(
        [],
        repeated_event_count=20,
    )

    assert assessment.contributions["repeated_events"] == 15
    assert assessment.score == 15


def test_severity_thresholds_match_project_categories() -> None:
    severity_for = RiskScoringEngine.severity_for_score

    assert severity_for(29) == "low"
    assert severity_for(30) == "medium"
    assert severity_for(59) == "medium"
    assert severity_for(60) == "high"
    assert severity_for(79) == "high"
    assert severity_for(80) == "critical"
    assert severity_for(100) == "critical"


def test_invalid_reputation_score_is_rejected() -> None:
    with pytest.raises(ValueError, match="reputation_score"):
        RiskScoringEngine().assess([], reputation_score=101)