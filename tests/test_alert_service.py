import pytest
from pydantic import ValidationError

from backend.schemas.alerts import AlertCreate, AlertStatusUpdate
from backend.services.alert_service import (
    AlertNotFoundError,
    create_alert,
    list_alerts,
    update_alert_status,
)
from database.database import Database


def make_alert(
    *,
    source_ip: str = "192.0.2.10",
    category: str = "port_scan_indicator",
    severity: str = "medium",
    risk_score: int = 42,
    description: str = "Multiple destination ports were contacted.",
) -> AlertCreate:
    return AlertCreate(
        source_ip=source_ip,
        destination_ip="198.51.100.20",
        category=category,
        severity=severity,
        risk_score=risk_score,
        description=description,
        evidence={"unique_destination_ports": 8},
    )


def test_create_and_filter_alerts() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()

    with database.session_scope() as session:
        create_alert(session, make_alert())
        create_alert(
            session,
            make_alert(
                source_ip="192.0.2.11",
                category="syn_rate_indicator",
                severity="high",
                risk_score=71,
                description="Elevated SYN packet rate.",
            ),
        )

    with database.session_scope() as session:
        page = list_alerts(
            session,
            severity="high",
            search="SYN",
            limit=10,
        )

    assert page.total == 1
    assert len(page.items) == 1
    assert page.items[0].category == "syn_rate_indicator"
    assert page.items[0].status == "new"

    database.close()


def test_status_updates_record_acknowledged_and_resolved_times() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()

    with database.session_scope() as session:
        created = create_alert(session, make_alert())

    with database.session_scope() as session:
        acknowledged = update_alert_status(
            session,
            created.alert_id,
            AlertStatusUpdate(status="acknowledged"),
        )
        assert acknowledged.status == "acknowledged"
        assert acknowledged.acknowledged_at is not None

    with database.session_scope() as session:
        resolved = update_alert_status(
            session,
            created.alert_id,
            AlertStatusUpdate(status="resolved"),
        )
        assert resolved.status == "resolved"
        assert resolved.resolved_at is not None

    with database.session_scope() as session:
        false_positive = update_alert_status(
            session,
            created.alert_id,
            AlertStatusUpdate(status="false_positive"),
        )
        assert false_positive.status == "false_positive"

    database.close()


def test_invalid_alert_input_is_rejected() -> None:
    with pytest.raises(ValidationError):
        make_alert(source_ip="not-an-ip")

    with pytest.raises(ValidationError):
        make_alert(risk_score=101)

    with pytest.raises(ValidationError):
        AlertStatusUpdate(status="confirmed_attack")


def test_status_update_for_missing_alert_raises_error() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()

    with database.session_scope() as session:
        with pytest.raises(AlertNotFoundError):
            update_alert_status(
                session,
                "does-not-exist",
                AlertStatusUpdate(status="acknowledged"),
            )

    database.close()