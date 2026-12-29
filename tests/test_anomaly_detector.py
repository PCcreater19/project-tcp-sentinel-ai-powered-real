import numpy as np
import pandas as pd
import pytest

from ml_engine.anomaly_detector import AnomalyDetector
from ml_engine.feature_extractor import FEATURE_COLUMNS


def make_training_frame(row_count: int = 50) -> pd.DataFrame:
    """Create repeatable synthetic baseline feature rows."""

    rows = []
    for index in range(row_count):
        packet_rate = 2.0 + (index % 5) * 0.1
        mean_packet_size = 500.0 + (index % 7) * 10

        rows.append(
            {
                "packet_rate": packet_rate,
                "unique_destination_ports": 2 + (index % 2),
                "syn_count": 2 + (index % 3),
                "syn_ack_count": 1 + (index % 2),
                "ack_count": 3 + (index % 3),
                "rst_count": index % 2,
                "connection_attempts": 1 + (index % 2),
                "mean_packet_size": mean_packet_size,
                "packet_size_stddev": 20.0 + (index % 4),
                "total_bytes": int(packet_rate * mean_packet_size * 60),
                "bytes_per_subwindow_stddev": 10.0 + (index % 5),
            }
        )

    return pd.DataFrame(rows, columns=FEATURE_COLUMNS)


def make_unusual_frame() -> pd.DataFrame:
    """Create one deliberately extreme synthetic test window."""

    return pd.DataFrame(
        [
            {
                "packet_rate": 500.0,
                "unique_destination_ports": 40,
                "syn_count": 500,
                "syn_ack_count": 0,
                "ack_count": 1,
                "rst_count": 50,
                "connection_attempts": 500,
                "mean_packet_size": 60.0,
                "packet_size_stddev": 0.0,
                "total_bytes": 300_000,
                "bytes_per_subwindow_stddev": 10_000.0,
            }
        ],
        columns=FEATURE_COLUMNS,
    )


def test_detector_flags_extreme_window_and_reports_deviations() -> None:
    detector = AnomalyDetector(contamination=0.05, random_state=42)
    detector.fit(make_training_frame())

    result = detector.score_frame(make_unusual_frame()).iloc[0]

    assert bool(result["is_anomaly"]) is True
    assert result["anomaly_score"] > 0
    assert len(result["top_feature_deviations"]) == 3


def test_model_save_and_load_preserves_scores(tmp_path) -> None:
    detector = AnomalyDetector(contamination=0.05, random_state=42)
    detector.fit(make_training_frame())

    sample = make_unusual_frame()
    original = detector.score_frame(sample).iloc[0]

    model_path = tmp_path / "models" / "isolation_forest.joblib"
    detector.save(model_path)
    loaded = AnomalyDetector.load(model_path)
    restored = loaded.score_frame(sample).iloc[0]

    assert bool(restored["is_anomaly"]) == bool(original["is_anomaly"])
    assert restored["anomaly_score"] == pytest.approx(original["anomaly_score"])


def test_detector_rejects_too_little_training_data() -> None:
    detector = AnomalyDetector()

    with pytest.raises(ValueError):
        detector.fit(make_training_frame(row_count=5))


def test_detector_rejects_missing_or_non_finite_features() -> None:
    detector = AnomalyDetector()

    missing_column = make_training_frame().drop(columns=["syn_count"])
    with pytest.raises(ValueError, match="Missing feature columns"):
        detector.fit(missing_column)

    invalid_values = make_training_frame()
    invalid_values.loc[0, "packet_rate"] = np.nan
    with pytest.raises(ValueError, match="finite"):
        detector.fit(invalid_values)