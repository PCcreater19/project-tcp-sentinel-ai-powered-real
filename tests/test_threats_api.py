from datetime import datetime, timezone

from fastapi.testclient import TestClient

from backend.main import create_app
from backend.schemas.alerts import AlertCreate
from backend.services.alert_service import create_alert
from database.models import DetectionEvent, TrafficRecord


def test_threat_summary_and_source_analysis() -> None:
    with TestClient(create_app("sqlite:///:memory:")) as client:
        database = client.app.state.database

        with database.session_scope() as session:
            alert = create_alert(
                session,
                AlertCreate(
                    source_ip="192.0.2.10",
                    category="port_scan_indicator",
                    severity="high",
                    risk_score=70,
                    description="Potential scan indicator.",
                ),
            )

            session.add(
                TrafficRecord(
                    captured_at=datetime.now(timezone.utc),
                    source_ip="192.0.2.10",
                    destination_ip="198.51.100.20",
                    source_port=49152,
                    destination_port=443,
                    tcp_flags="S",
                    packet_size=60,
                    protocol="TCP",
                )
            )
            session.add(
                DetectionEvent(
                    source_ip="192.0.2.10",
                    category="port_scan_indicator",
                    detector="PortScanDetector",
                    confidence=0.8,
                    evidence={"unique_destination_ports": 20},
                    alert_id=alert.alert_id,
                )
            )

        summary = client.get("/api/v1/threats/summary")
        source = client.get("/api/v1/threats/sources/192.0.2.10")

    assert summary.status_code == 200
    assert summary.json()["total_alerts"] == 1
    assert summary.json()["detection_events"] == 1
    assert summary.json()["unique_source_ips"] == 1

    assert source.status_code == 200
    assert source.json()["packet_count"] == 1
    assert source.json()["total_bytes"] == 60
    assert source.json()["top_destination_ports"][0]["destination_port"] == 443
    assert len(source.json()["alerts"]) == 1
    assert len(source.json()["detection_events"]) == 1