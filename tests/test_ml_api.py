from datetime import datetime, timedelta, timezone

import pandas as pd
from fastapi.testclient import TestClient

from backend.main import create_app
from database.models import TrafficRecord
from ml_engine.anomaly_detector import AnomalyDetector
from ml_engine.feature_extractor import FEATURE_COLUMNS


def training_frame() -> pd.DataFrame:
    """Return repeatable baseline rows for a small test model."""

    rows = []
    for index in range(30):
        rate = 2.0 + (index % 4) * 0.1
        mean_size = 500.0 + (index % 6) * 10
        rows.append(
            {
                "packet_rate": rate,
                "unique_destination_ports": 2 + (index % 2),
                "syn_count": 2 + (index % 3),
                "syn_ack_count": 1 + (index % 2),
                "ack_count": 3 + (index % 3),
                "rst_count": index % 2,
                "connection_attempts": 1 + (index % 2),
                "mean_packet_size": mean_size,
                "packet_size_stddev": 20.0 + (index % 4),
                "total_bytes": int(rate * mean_size * 60),
                "bytes_per_subwindow_stddev": 10.0 + (index % 5),
            }
        )

    return pd.DataFrame(rows, columns=FEATURE_COLUMNS)


def test_ml_status_reports_missing_model() -> None:
    with TestClient(
        create_app(
            "sqlite:///:memory:",
            model_path="models/does-not-exist.joblib",
        )
    ) as client:
        response = client.get("/api/v1/ml/status")

    assert response.status_code == 200
    assert response.json()["model_loaded"] is False
    assert "train_model" in response.json()["message"]


def test_ml_endpoint_scores_recent_traffic(tmp_path) -> None:
    model_path = tmp_path / "isolation_forest.joblib"
    AnomalyDetector(random_state=42).fit(training_frame()).save(model_path)

    with TestClient(
        create_app(
            "sqlite:///:memory:",
            model_path=model_path,
        )
    ) as client:
        now = datetime.now(timezone.utc)

        with client.app.state.database.session_scope() as session:
            for index, flags in enumerate(("S", "SA", "A")):
                session.add(
                    TrafficRecord(
                        captured_at=now - timedelta(seconds=index + 1),
                        source_ip="192.0.2.10",
                        destination_ip="198.51.100.20",
                        source_port=52000 + index,
                        destination_port=443 + index,
                        tcp_flags=flags,
                        packet_size=60 + index,
                    )
                )

        response = client.get(
            "/api/v1/ml/anomalies",
            params={"lookback_hours": 1, "include_normal": "true"},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["model_loaded"] is True
    assert body["count"] == 1
    assert body["items"][0]["source_ip"] == "192.0.2.10"
    assert len(body["items"][0]["top_feature_deviations"]) == 3


def test_ml_endpoint_validates_lookback_range() -> None:
    with TestClient(create_app("sqlite:///:memory:")) as client:
        response = client.get(
            "/api/v1/ml/anomalies",
            params={"lookback_hours": 0},
        )

    assert response.status_code == 422