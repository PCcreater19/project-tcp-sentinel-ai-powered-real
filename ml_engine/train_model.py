from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path

from database.database import Database
from ml_engine.anomaly_detector import AnomalyDetector
from ml_engine.feature_extractor import (
    extract_feature_vectors,
    feature_vectors_to_frame,
)
from ml_engine.model_evaluator import (
    evaluate_labeled_holdout,
    time_based_split,
)


DEFAULT_NORMAL_SOURCES = [
    "192.0.2.10",
    "192.0.2.11",
    "192.0.2.12",
]

DEFAULT_SYNTHETIC_ANOMALY_SOURCES = [
    "192.0.2.80",
    "192.0.2.90",
]


def build_parser() -> argparse.ArgumentParser:
    """Define training options for the local synthetic-data workflow."""

    parser = argparse.ArgumentParser(
        description="Train and evaluate TCP Sentinel's Isolation Forest model."
    )
    parser.add_argument(
        "--hours",
        type=int,
        default=24,
        help="How many recent hours of stored traffic to read.",
    )
    parser.add_argument(
        "--evaluation-fraction",
        type=float,
        default=0.25,
        help="Fraction of latest unique windows reserved for evaluation.",
    )
    parser.add_argument(
        "--normal-source",
        action="append",
        default=None,
        help="Baseline source IP; may be supplied multiple times.",
    )
    parser.add_argument(
        "--anomaly-source",
        action="append",
        default=None,
        help="Known synthetic anomaly source IP; may be supplied multiple times.",
    )
    parser.add_argument(
        "--model-path",
        default="models/isolation_forest.joblib",
        help="Where to save the trained model.",
    )
    return parser


def main() -> int:
    """Extract windows, train on earlier baseline windows, evaluate later ones."""

    args = build_parser().parse_args()
    if args.hours <= 0:
        raise SystemExit("--hours must be greater than zero")

    normal_sources = set(args.normal_source or DEFAULT_NORMAL_SOURCES)
    anomaly_sources = set(
        args.anomaly_source or DEFAULT_SYNTHETIC_ANOMALY_SOURCES
    )

    end = datetime.now(timezone.utc) + timedelta(seconds=1)
    start = end - timedelta(hours=args.hours)

    database = Database()
    try:
        database.create_schema()
        with database.session_scope() as session:
            vectors = extract_feature_vectors(
                session,
                start=start,
                end=end,
                window_seconds=60,
            )
    finally:
        database.close()

    frame = feature_vectors_to_frame(vectors)
    if frame.empty:
        raise SystemExit("No traffic feature windows were found in that time range.")

    earlier_windows, later_windows = time_based_split(
        frame,
        evaluation_fraction=args.evaluation_fraction,
    )

    training_frame = earlier_windows[
        earlier_windows["source_ip"].isin(normal_sources)
    ].copy()
    evaluation_frame = later_windows.copy()

    if len(training_frame) < 10:
        raise SystemExit(
            "Fewer than 10 baseline training windows were found. "
            "Run the demo-data seeder, increase --hours, or check --normal-source."
        )
    if evaluation_frame.empty:
        raise SystemExit("The time split produced no evaluation windows.")

    detector = AnomalyDetector(contamination=0.05)
    detector.fit(training_frame)

    labels = (
        evaluation_frame["source_ip"]
        .isin(anomaly_sources)
        .astype(int)
        .tolist()
    )
    metrics = evaluate_labeled_holdout(detector, evaluation_frame, labels)

    model_path = Path(args.model_path)
    detector.save(model_path)

    print(f"Training windows: {len(training_frame)}")
    print(f"Evaluation windows: {len(evaluation_frame)}")
    print(f"Precision: {metrics.precision:.3f}")
    print(f"Recall: {metrics.recall:.3f}")
    print(f"F1: {metrics.f1:.3f}")
    print(f"Accuracy: {metrics.accuracy:.3f}")
    if metrics.roc_auc is None:
        print("ROC AUC: unavailable (evaluation set contains one label class)")
    else:
        print(f"ROC AUC: {metrics.roc_auc:.3f}")
    print(f"Confusion matrix [[TN, FP], [FN, TP]]: {metrics.confusion_matrix}")
    print(f"Saved model to: {model_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())