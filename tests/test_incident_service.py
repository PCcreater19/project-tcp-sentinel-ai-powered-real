from datetime import datetime, timedelta, timezone

import pytest

from backend.schemas.alerts import AlertCreate
from backend.schemas.incidents import IncidentReportCreate
from backend.services.alert_service import create_alert
from backend.services.incident_service import (
    create_incident_report,
    get_incident_report,
    list_incident_reports,
)
from database.database import Database


def test_report_links_alerts_in_requested_period() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()
    now = datetime.now(timezone.utc)

    try:
        with database.session_scope() as session:
            first = create_alert(
                session,
                AlertCreate(
                    source_ip="192.0.2.10",
                    category="port_scan_indicator",
                    severity="high",
                    risk_score=70,
                    description="Potential scan indicator.",
                ),
            )
            second = create_alert(
                session,
                AlertCreate(
                    source_ip="192.0.2.11",
                    category="syn_rate_indicator",
                    severity="medium",
                    risk_score=45,
                    description="High SYN-rate indicator.",
                ),
            )

            report = create_incident_report(
                session,
                IncidentReportCreate(
                    title="Network review",
                    period_start=now - timedelta(hours=1),
                    period_end=now + timedelta(minutes=1),
                ),
            )

        assert report.alert_count == 2
        assert set(report.alert_ids) == {first.alert_id, second.alert_id}
        assert "2 alert(s)" in report.summary
        assert report.recommendations

        with database.session_scope() as session:
            loaded = get_incident_report(session, report.report_id)
            page = list_incident_reports(session)

        assert loaded is not None
        assert loaded.alert_count == 2
        assert page.total == 1
        assert page.items[0].report_id == report.report_id
    finally:
        database.close()


def test_report_can_be_created_when_no_alerts_match() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()
    now = datetime.now(timezone.utc)

    try:
        with database.session_scope() as session:
            report = create_incident_report(
                session,
                IncidentReportCreate(
                    title="Quiet period",
                    period_start=now - timedelta(days=2),
                    period_end=now - timedelta(days=1),
                ),
            )

        assert report.alert_count == 0
        assert report.alert_ids == []
        assert "No alerts matched" in report.recommendations[0]
    finally:
        database.close()


def test_report_rejects_reversed_time_range() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()
    now = datetime.now(timezone.utc)

    try:
        with database.session_scope() as session:
            with pytest.raises(ValueError, match="period_start"):
                create_incident_report(
                    session,
                    IncidentReportCreate(
                        title="Invalid period",
                        period_start=now,
                        period_end=now - timedelta(hours=1),
                    ),
                )
    finally:
        database.close()