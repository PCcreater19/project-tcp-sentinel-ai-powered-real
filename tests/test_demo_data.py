from datetime import datetime, timezone
from ipaddress import ip_address

from sqlalchemy import func, select

from backend.services.demo_data import seed_demo_data
from database.database import Database
from database.models import DetectionEvent, SecurityAlert, SystemConfiguration, TrafficRecord


def test_demo_seed_adds_synthetic_records_and_alerts_once() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()
    fixed_now = datetime(2026, 1, 1, tzinfo=timezone.utc)

    with database.session_scope() as session:
        first_result = seed_demo_data(session, now=fixed_now)

    with database.session_scope() as session:
        second_result = seed_demo_data(session, now=fixed_now)

        traffic_count = session.scalar(
            select(func.count(TrafficRecord.id))
        )
        alert_count = session.scalar(
            select(func.count(SecurityAlert.alert_id))
        )
        detection_count = session.scalar(
            select(func.count(DetectionEvent.id))
        )
        sources = session.scalars(
            select(TrafficRecord.source_ip).distinct()
        ).all()
        marker = session.get(SystemConfiguration, "tcp_sentinel_demo_data_seeded")

    assert first_result.created is True
    assert first_result.traffic_records == 199
    assert first_result.alerts == 2
    assert first_result.detection_events == 2

    assert second_result.created is False
    assert traffic_count == 199
    assert alert_count == 2
    assert detection_count == 2
    assert marker is not None

    # All sample source addresses are reserved documentation addresses,
    # rather than addresses belonging to real hosts.
    assert all(ip_address(source).is_global is False for source in sources)

    database.close()