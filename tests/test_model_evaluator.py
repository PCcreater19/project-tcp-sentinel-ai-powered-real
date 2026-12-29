import pandas as pd
import pytest

from ml_engine.anomaly_detector import AnomalyDetector
from ml_engine.feature_extractor import FEATURE_COLUMNS
from ml_engine.model_evaluator import (
    evaluate_labeled_holdout,
    time_based_split,
)


def make_features(row_count: int) -> pd.DataFrame:
    rows = []

    for index in range(row_count):
        rows.append(
            {
                "packet_rate": 2.0 + (index % 5) * 0.1,
                "unique_destination_ports": 2 + (index % 2),
                "syn_count": 2 + (index % 3),
                "syn_ack_count": 1 + (index % 2),
                "ack_count": 3 + (index % 3),
                "rst_count": index % 2,
                "connection_attempts": 1 + (index % 2),
                "mean_packet_size": 500.0 + (index % 7) * 10,
                "packet_size_stddev": 20.0 + (index % 4),
                "total_bytes": 70_000 + (index % 10) * 100,
                "bytes_per_subwindow_stddev": 10.0 + (index % 5),
            }
        )

    return pd.DataFrame(rows, columns=FEATURE_COLUMNS)


def test_time_split_keeps_equal_windows_together_and_chronological() -> None:
    rows = []
    for second in range(4):
        for source in ("192.0.2.10", "192.0.2.11"):
            rows.append(
                {
                    "window_start": pd.Timestamp("2026-01-01T00:00:00Z")
                    + pd.Timedelta(seconds=second * 60),
                    "source_ip": source,
                    "value": second,
                }
            )

    frame = pd.DataFrame(rows)
    training, evaluation = time_based_split(frame, evaluation_fraction=0.25)

    assert len(training) == 6
    assert len(evaluation) == 2
    assert training["window_start"].max() < evaluation["window_start"].min()


def test_evaluator_returns_metrics_for_labeled_holdout() -> None:
    detector = AnomalyDetector(contamination=0.05, random_state=42)
    detector.fit(make_features(50))

    normal_holdout = make_features(2)
    unusual_holdout = pd.DataFrame(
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
    holdout = pd.concat([normal_holdout, unusual_holdout], ignore_index=True)

    metrics = evaluate_labeled_holdout(detector, holdout, [0, 0, 1])

    assert metrics.sample_count == 3
    assert 0 <= metrics.precision <= 1
    assert 0 <= metrics.recall <= 1
    assert 0 <= metrics.f1 <= 1
    assert sum(sum(row) for row in metrics.confusion_matrix) == 3


def test_evaluator_rejects_mismatched_labels() -> None:
    detector = AnomalyDetector(random_state=42)
    detector.fit(make_features(20))

    with pytest.raises(ValueError, match="number of labels"):
        evaluate_labeled_holdout(detector, make_features(2), [0])