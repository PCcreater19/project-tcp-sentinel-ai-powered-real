"""Persist detector events and create deduplicated risk-scored alerts."""

from collections.abc import Iterable
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from backend.schemas.alerts import AlertCreate
from backend.services.alert_service import create_alert
from database.database import Database
from database.models import DetectionEvent, SecurityAlert
from detection.pipeline import DetectionResult
from detection.risk_scoring import RiskScoringEngine


ALERT_CATEGORY = "traffic_behavior_indicator"
ACTIVE_ALERT_STATUSES = ("new", "acknowledged")
SEVERITY_RANK = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "critical": 3,
}


def _as_utc(value: datetime) -> datetime:
    """Normalize event times before comparisons and persistence."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _find_recent_open_alert(
    session,
    *,
    source_ip: str,
    observed_at: datetime,
    cooldown_seconds: int,
) -> SecurityAlert | None:
    """Find a recent active traffic alert for this source."""
    cutoff = observed_at - timedelta(seconds=cooldown_seconds)
    statement = (
        select(SecurityAlert)
        .where(
            SecurityAlert.source_ip == source_ip,
            SecurityAlert.category == ALERT_CATEGORY,
            SecurityAlert.status.in_(ACTIVE_ALERT_STATUSES),
            SecurityAlert.created_at >= cutoff,
        )
        .order_by(SecurityAlert.created_at.desc())
        .limit(1)
    )
    return session.scalars(statement).first()


def _repeat_count(evidence: dict[str, object]) -> int:
    """Read the alert's prior deduplicated event count safely."""
    value = evidence.get("repeat_event_count", 1)
    if isinstance(value, int) and not isinstance(value, bool) and value >= 1:
        return value + 1
    return 2


def _indicator_evidence(result: DetectionResult) -> dict[str, object]:
    """Convert one pipeline result to JSON-safe alert evidence."""
    indicator = result.indicator
    return {
        "detector": result.detector_name,
        "category": indicator.category,
        "observed_at": indicator.observed_at.isoformat(),
        "confidence": indicator.confidence,
        "description": indicator.description,
        "evidence": indicator.evidence,
    }


def persist_detection_events(
    database: Database,
    results: Iterable[DetectionResult],
    *,
    risk_engine: RiskScoringEngine | None = None,
    alert_cooldown_seconds: int = 60,
) -> int:
    """Persist detection events and create or update source alerts."""
    if alert_cooldown_seconds < 0:
        raise ValueError("alert_cooldown_seconds cannot be negative")

    result_list = list(results)
    if not result_list:
        return 0

    engine = risk_engine or RiskScoringEngine()
    grouped: dict[str, list[DetectionResult]] = {}
    for result in result_list:
        grouped.setdefault(result.indicator.source_ip, []).append(result)

    event_count = 0

    with database.session_scope() as session:
        for source_ip, source_results in grouped.items():
            observed_at = max(
                _as_utc(result.indicator.observed_at)
                for result in source_results
            )

            existing = _find_recent_open_alert(
                session,
                source_ip=source_ip,
                observed_at=observed_at,
                cooldown_seconds=alert_cooldown_seconds,
            )

            prior_evidence = dict(existing.evidence or {}) if existing else {}
            repeat_count = (
                _repeat_count(prior_evidence)
                if existing is not None
                else 1
            )

            assessment = engine.assess(
                [result.indicator for result in source_results],
                repeated_event_count=repeat_count,
            )

            new_indicator_evidence = [
                _indicator_evidence(result) for result in source_results
            ]
            prior_indicators = prior_evidence.get("indicators", [])
            if not isinstance(prior_indicators, list):
                prior_indicators = []
            combined_indicators = (
                prior_indicators + new_indicator_evidence
            )[-50:]

            if existing is None:
                categories = sorted(
                    {
                        result.indicator.category
                        for result in source_results
                    }
                )
                description = (
                    "Rule-based indicators require analyst review: "
                    f"{', '.join(categories)}. These indicators do not "
                    "confirm an attack."
                )
                alert = create_alert(
                    session,
                    AlertCreate(
                        source_ip=source_ip,
                        category=ALERT_CATEGORY,
                        severity=assessment.severity,
                        risk_score=assessment.score,
                        description=description,
                        evidence={
                            "indicators": combined_indicators,
                            "risk_contributions": assessment.contributions,
                            "risk_explanation": list(assessment.explanation),
                            "repeat_event_count": repeat_count,
                        },
                    ),
                )
                alert_id = alert.alert_id
            else:
                existing.risk_score = max(
                    existing.risk_score,
                    assessment.score,
                )
                if (
                    SEVERITY_RANK[assessment.severity]
                    > SEVERITY_RANK[existing.severity]
                ):
                    existing.severity = assessment.severity

                existing.updated_at = observed_at
                existing.description = (
                    "Repeated rule-based indicators require analyst review. "
                    "Review the attached evidence; these indicators do not "
                    "confirm an attack."
                )
                existing.evidence = {
                    **prior_evidence,
                    "indicators": combined_indicators,
                    "risk_contributions": assessment.contributions,
                    "risk_explanation": list(assessment.explanation),
                    "repeat_event_count": repeat_count,
                }
                session.flush()
                alert_id = existing.alert_id

            events = [
                DetectionEvent(
                    occurred_at=_as_utc(result.indicator.observed_at),
                    source_ip=source_ip,
                    category=result.indicator.category,
                    detector=result.detector_name,
                    confidence=result.indicator.confidence,
                    evidence=result.indicator.evidence,
                    alert_id=alert_id,
                )
                for result in source_results
            ]
            session.add_all(events)
            session.flush()
            event_count += len(events)

    return event_count