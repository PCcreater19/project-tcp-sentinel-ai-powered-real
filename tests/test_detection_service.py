from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from backend.services.detection_service import persist_detection_events
from database.database import Database
from database.models import DetectionEvent, SecurityAlert
from detection.models import DetectionIndicator
from detection.pipeline import DetectionResult


NOW = datetime.now(timezone.utc)


def make_result(
    category: str,
    confidence: float,
    *,
    offset_seconds: int = 0,
) -> DetectionResult:
    """Build a synthetic detector result."""
    indicator = DetectionIndicator(
        category=category,
        source_ip="192.0.2.10",
        observed_at=NOW + timedelta(seconds=offset_seconds),
        confidence=confidence,
        description="Synthetic indicator for a unit test.",
        evidence={"unique_destination_ports": 20},
    )
    return DetectionResult(
    detector_name="test_detector",
    indicator=indicator,
)


def test_persists_event_and_creates_scored_alert() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()

    try:
        count = persist_detection_events(
            database,
            [make_result("port_scan_indicator", 0.8)],
        )

        with database.session_scope() as session:
            events = session.scalars(select(DetectionEvent)).all()
            alerts = session.scalars(select(SecurityAlert)).all()

        assert count == 1
        assert len(events) == 1
        assert len(alerts) == 1
        assert events[0].alert_id == alerts[0].alert_id
        assert alerts[0].category == "traffic_behavior_indicator"
        assert alerts[0].risk_score > 0
        assert alerts[0].severity in {"low", "medium", "high", "critical"}
        assert alerts[0].status == "new"
    finally:
        database.close()


def test_recent_events_update_one_open_alert() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()

    try:
        persist_detection_events(
            database,
            [make_result("port_scan_indicator", 0.8)],
        )
        persist_detection_events(
            database,
            [make_result("syn_rate_indicator", 0.9, offset_seconds=10)],
        )

        with database.session_scope() as session:
            events = session.scalars(select(DetectionEvent)).all()
            alerts = session.scalars(select(SecurityAlert)).all()

        assert len(events) == 2
        assert len(alerts) == 1
        assert events[0].alert_id == events[1].alert_id
        assert alerts[0].evidence["repeat_event_count"] == 2
        assert len(alerts[0].evidence["indicators"]) == 2
    finally:
        database.close()