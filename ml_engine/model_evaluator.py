from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from ml_engine.anomaly_detector import AnomalyDetector


@dataclass(frozen=True, slots=True)
class EvaluationMetrics:
    """Binary anomaly-detection metrics for a labeled holdout set."""

    sample_count: int
    precision: float
    recall: float
    f1: float
    accuracy: float
    roc_auc: float | None
    confusion_matrix: tuple[tuple[int, int], tuple[int, int]]


def time_based_split(
    frame: pd.DataFrame,
    *,
    evaluation_fraction: float = 0.25,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Split chronologically by unique window start, keeping equal times together."""

    if "window_start" not in frame.columns:
        raise ValueError("frame must contain a window_start column")
    if not 0 < evaluation_fraction < 1:
        raise ValueError("evaluation_fraction must be between 0 and 1")

    timestamps = sorted(frame["window_start"].dropna().unique())
    if len(timestamps) < 2:
        raise ValueError("At least two unique windows are needed for a time split")

    split_index = int(len(timestamps) * (1 - evaluation_fraction))
    split_index = max(1, min(len(timestamps) - 1, split_index))

    train_times = timestamps[:split_index]
    evaluation_times = timestamps[split_index:]

    training_frame = frame[frame["window_start"].isin(train_times)].copy()
    evaluation_frame = frame[frame["window_start"].isin(evaluation_times)].copy()

    return training_frame, evaluation_frame


def evaluate_labeled_holdout(
    detector: AnomalyDetector,
    frame: pd.DataFrame,
    labels: Sequence[int | bool],
) -> EvaluationMetrics:
    """Evaluate an already-trained detector against separate labeled windows.

    Labels use 1 for an anomalous example and 0 for a normal example.
    """

    if frame.empty:
        raise ValueError("Evaluation frame cannot be empty")
    if len(frame) != len(labels):
        raise ValueError("The number of labels must match the frame row count")

    actual = np.asarray(labels, dtype=int)
    if not np.isin(actual, [0, 1]).all():
        raise ValueError("Labels must contain only 0/1 or False/True")

    scored = detector.score_frame(frame)
    predicted = scored["is_anomaly"].astype(int).to_numpy()
    anomaly_scores = scored["anomaly_score"].to_numpy(dtype=float)

    matrix = confusion_matrix(actual, predicted, labels=[0, 1])
    matrix_tuple = (
        (int(matrix[0, 0]), int(matrix[0, 1])),
        (int(matrix[1, 0]), int(matrix[1, 1])),
    )

    auc: float | None = None
    if len(np.unique(actual)) == 2:
        auc = float(roc_auc_score(actual, anomaly_scores))

    return EvaluationMetrics(
        sample_count=len(actual),
        precision=float(precision_score(actual, predicted, zero_division=0)),
        recall=float(recall_score(actual, predicted, zero_division=0)),
        f1=float(f1_score(actual, predicted, zero_division=0)),
        accuracy=float(accuracy_score(actual, predicted)),
        roc_auc=auc,
        confusion_matrix=matrix_tuple,
    )