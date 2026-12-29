from datetime import timedelta

import pytest
from sqlalchemy.exc import IntegrityError

from database.database import Database
from database.models import (
    DetectionEvent,
    IncidentReport,
    IncidentReportAlert,
    IPReputation,
    SecurityAlert,
    SystemConfiguration,
    TrafficRecord,
    utc_now,
)


def test_models_round_trip_in_sqlite_memory_database() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()

    now = utc_now()

    with database.session_scope() as session:
        alert = SecurityAlert(
            source_ip="192.0.2.10",
            destination_ip="198.51.100.20",
            category="port_scan_indicator",
            severity="medium",
            risk_score=42,
            description="Several destination ports were contacted in a short window.",
            evidence={"unique_destination_ports": 8},
        )
        session.add(alert)
        session.flush()

        session.add(
            TrafficRecord(
                captured_at=now,
                source_ip="192.0.2.10",
                destination_ip="198.51.100.20",
                source_port=50123,
                destination_port=443,
                tcp_flags="S",
                packet_size=60,
            )
        )
        session.add(
            DetectionEvent(
                source_ip="192.0.2.10",
                destination_ip="198.51.100.20",
                category="port_scan_indicator",
                detector="port_scan_rule",
                confidence=0.7,
                evidence={"port_count": 8},
                alert_id=alert.alert_id,
            )
        )
        session.add(
            IPReputation(
                ip_address="192.0.2.10",
                is_private=True,
                lookup_status="skipped_private",
            )
        )
        session.add(
            SystemConfiguration(
                key="port_scan_threshold",
                value={"unique_ports": 8, "window_seconds": 60},
            )
        )

        report = IncidentReport(
            title="Synthetic test report",
            period_start=now - timedelta(minutes=5),
            period_end=now,
            summary="One test alert was included.",
            recommendations=["Review the source host."],
        )
        session.add(report)
        session.flush()

        session.add(
            IncidentReportAlert(
                report_id=report.report_id,
                alert_id=alert.alert_id,
            )
        )
        alert_id = alert.alert_id
        report_id = report.report_id

    with database.session_scope() as session:
        saved_alert = session.get(SecurityAlert, alert_id)
        saved_report = session.get(IncidentReport, report_id)

        assert saved_alert is not None
        assert saved_alert.risk_score == 42
        assert saved_alert.evidence == {"unique_destination_ports": 8}
        assert saved_report is not None
        assert len(saved_report.alert_links) == 1
        assert saved_report.alert_links[0].alert.alert_id == alert_id
        assert session.query(TrafficRecord).count() == 1
        assert session.query(DetectionEvent).count() == 1
        assert session.query(IPReputation).count() == 1
        assert session.query(SystemConfiguration).count() == 1

    database.close()


def test_alert_risk_score_constraint_rejects_values_above_100() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()

    with pytest.raises(IntegrityError):
        with database.session_scope() as session:
            session.add(
                SecurityAlert(
                    category="test",
                    severity="high",
                    risk_score=101,
                    description="This should violate the database constraint.",
                )
            )

    database.close()