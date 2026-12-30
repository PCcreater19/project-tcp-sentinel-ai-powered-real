"""Explainable 0–100 risk scoring for detection indicators."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from math import floor, isfinite

from detection.models import DetectionIndicator


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    """A risk score and the factors that contributed to it."""

    score: int
    severity: str
    contributions: dict[str, int]
    explanation: tuple[str, ...]


class RiskScoringEngine:
    """Combine behavior, reputation, and recurrence without double counting."""

    _CATEGORY_WEIGHTS = {
        "port_scan_indicator": 70,
        "syn_rate_indicator": 65,
        "connection_burst_indicator": 60,
        "repeated_connection_indicator": 55,
    }

    def assess(
        self,
        indicators: Iterable[DetectionIndicator],
        *,
        reputation_score: int | None = None,
        intel_listed_malicious: bool = False,
        repeated_event_count: int = 1,
    ) -> RiskAssessment:
        """Score indicators and return a readable explanation."""
        indicator_list = list(indicators)

        if reputation_score is not None:
            if (
                isinstance(reputation_score, bool)
                or not isinstance(reputation_score, int)
                or not 0 <= reputation_score <= 100
            ):
                raise ValueError("reputation_score must be between 0 and 100")

        if (
            isinstance(repeated_event_count, bool)
            or not isinstance(repeated_event_count, int)
            or repeated_event_count < 1
        ):
            raise ValueError("repeated_event_count must be at least 1")

        weighted_indicators: list[tuple[str, float]] = []
        for indicator in indicator_list:
            confidence = indicator.confidence
            if (
                not isinstance(confidence, (int, float))
                or not isfinite(confidence)
                or not 0 <= confidence <= 1
            ):
                raise ValueError("indicator confidence must be between 0 and 1")

            weight = self._CATEGORY_WEIGHTS.get(indicator.category, 45)
            weighted_indicators.append(
                (indicator.category, confidence * weight)
            )

        # Use the strongest traffic indicator as the base. Additional distinct
        # indicators add only a small corroboration bonus.
        traffic_behavior = floor(
            max((value for _, value in weighted_indicators), default=0.0) + 0.5
        )
        categories = {category for category, _ in weighted_indicators}
        corroboration = min(12, max(0, len(categories) - 1) * 4)

        port_count = max(
            (
                self._port_count(indicator)
                for indicator in indicator_list
            ),
            default=0,
        )
        port_impact = min(10, port_count // 5)

        reputation_contribution = (
            floor(reputation_score * 0.30 + 0.5)
            if reputation_score is not None
            else 0
        )
        provider_match_contribution = 20 if intel_listed_malicious else 0
        repeated_events_contribution = min(
            15,
            max(0, repeated_event_count - 1) * 3,
        )

        contributions = {
            "traffic_behavior": traffic_behavior,
            "corroboration": corroboration,
            "port_impact": port_impact,
            "ip_reputation": reputation_contribution,
            "provider_malicious_match": provider_match_contribution,
            "repeated_events": repeated_events_contribution,
        }

        raw_score = sum(contributions.values())
        score = min(100, raw_score)
        explanation = self._build_explanation(
            indicator_count=len(indicator_list),
            categories=categories,
            contributions=contributions,
            reputation_score=reputation_score,
            intel_listed_malicious=intel_listed_malicious,
            repeated_event_count=repeated_event_count,
            was_capped=raw_score > 100,
        )

        return RiskAssessment(
            score=score,
            severity=self.severity_for_score(score),
            contributions=contributions,
            explanation=tuple(explanation),
        )

    @staticmethod
    def severity_for_score(score: int) -> str:
        """Map a validated score to the project's severity categories."""
        if isinstance(score, bool) or not isinstance(score, int):
            raise ValueError("score must be an integer from 0 to 100")
        if not 0 <= score <= 100:
            raise ValueError("score must be an integer from 0 to 100")

        if score < 30:
            return "low"
        if score < 60:
            return "medium"
        if score < 80:
            return "high"
        return "critical"

    @staticmethod
    def _port_count(indicator: DetectionIndicator) -> int:
        """Read a valid port count from detector evidence, when present."""
        value = indicator.evidence.get("unique_destination_ports")
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            return value
        return 0

    @staticmethod
    def _build_explanation(
        *,
        indicator_count: int,
        categories: set[str],
        contributions: dict[str, int],
        reputation_score: int | None,
        intel_listed_malicious: bool,
        repeated_event_count: int,
        was_capped: bool,
    ) -> list[str]:
        """Describe the nonzero score factors and unavailable inputs."""
        explanation: list[str] = []

        if indicator_count == 0:
            explanation.append("No rule-based detection indicators were supplied.")
        else:
            explanation.append(
                "Traffic behavior contributed "
                f"{contributions['traffic_behavior']} points from the "
                "strongest indicator."
            )

        if contributions["corroboration"]:
            explanation.append(
                f"{len(categories)} distinct indicators added "
                f"{contributions['corroboration']} corroboration points."
            )

        if contributions["port_impact"]:
            explanation.append(
                "Destination-port impact added "
                f"{contributions['port_impact']} points."
            )

        if reputation_score is None:
            explanation.append(
                "IP reputation was unavailable or not supplied; "
                "no reputation points were added."
            )
        elif contributions["ip_reputation"]:
            explanation.append(
                f"IP reputation score {reputation_score} contributed "
                f"{contributions['ip_reputation']} points."
            )

        if intel_listed_malicious:
            explanation.append(
                "A threat-intelligence provider reported an adverse match; "
                "verify the provider and context."
            )

        if repeated_event_count > 1:
            explanation.append(
                f"{repeated_event_count} repeated event(s) added "
                f"{contributions['repeated_events']} points."
            )

        if was_capped:
            explanation.append("The combined score was capped at 100.")

        if not any(contributions.values()):
            explanation.append("No scoring factors raised the score.")

        return explanation