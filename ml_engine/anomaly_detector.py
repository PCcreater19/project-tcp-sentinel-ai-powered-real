from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from ml_engine.feature_extractor import FEATURE_COLUMNS, TrafficFeatureVector


@dataclass(frozen=True, slots=True)
class AnomalyResult:
    """Anomaly output for one source/window feature vector."""

    source_ip: str
    window_start: object
    window_end: object
    is_anomaly: bool
    anomaly_score: float
    top_feature_deviations: tuple[tuple[str, float], ...]


class AnomalyDetector:
    """Train and run an Isolation Forest on numeric traffic features."""

    def __init__(
        self,
        *,
        contamination: float = 0.05,
        n_estimators: int = 200,
        random_state: int = 42,
    ) -> None:
        if not 0 < contamination <= 0.5:
            raise ValueError("contamination must be greater than 0 and at most 0.5")
        if n_estimators < 10:
            raise ValueError("n_estimators must be at least 10")

        self.contamination = contamination
        self.n_estimators = n_estimators
        self.random_state = random_state

        self._model: IsolationForest | None = None
        self._median: np.ndarray | None = None
        self._scale: np.ndarray | None = None

    @property
    def is_fitted(self) -> bool:
        """Whether this detector currently has a trained model."""

        return self._model is not None

    def fit(self, training_frame: pd.DataFrame) -> AnomalyDetector:
        """Fit using baseline training windows only.

        Do not include evaluation windows here. Isolation Forest is unsupervised,
        so this method only reads the numeric feature columns and ignores labels.
        """

        features = self._numeric_features(training_frame)
        if len(features) < 10:
            raise ValueError(
                "At least 10 training windows are required for a useful baseline"
            )

        self._model = IsolationForest(
            contamination=self.contamination,
            n_estimators=self.n_estimators,
            random_state=self.random_state,
        )
        self._model.fit(features)

        self._median = np.median(features, axis=0)
        lower_quartile = np.percentile(features, 25, axis=0)
        upper_quartile = np.percentile(features, 75, axis=0)
        spread = upper_quartile - lower_quartile
        self._scale = np.where(spread > 1e-9, spread, 1.0)

        return self

    def score_frame(self, frame: pd.DataFrame) -> pd.DataFrame:
        """Score rows and return labels, relative scores, and rough explanations."""

        self._require_fitted()
        features = self._numeric_features(frame)

        labels = self._model.predict(features)  # type: ignore[union-attr]
        decision_values = self._model.decision_function(features)  # type: ignore[union-attr]
        deviations = np.abs((features - self._median) / self._scale)  # type: ignore[operator]

        output_columns = [
            column
            for column in ("source_ip", "window_start", "window_end")
            if column in frame.columns
        ]
        result = frame.loc[:, output_columns].copy()

        explanations: list[tuple[tuple[str, float], ...]] = []
        for row in deviations:
            indices = np.argsort(row)[::-1][:3]
            explanations.append(
                tuple(
                    (FEATURE_COLUMNS[index], float(row[index]))
                    for index in indices
                )
            )

        result["is_anomaly"] = labels == -1
        # Higher means more unusual. This score is model-relative, not calibrated.
        result["anomaly_score"] = -decision_values
        result["top_feature_deviations"] = explanations
        return result

    def score_vector(self, vector: TrafficFeatureVector) -> AnomalyResult:
        """Score one feature vector and return its metadata and explanation."""

        frame = pd.DataFrame([vector.feature_values()])
        scored = self.score_frame(frame).iloc[0]

        return AnomalyResult(
            source_ip=vector.source_ip,
            window_start=vector.window_start,
            window_end=vector.window_end,
            is_anomaly=bool(scored["is_anomaly"]),
            anomaly_score=float(scored["anomaly_score"]),
            top_feature_deviations=scored["top_feature_deviations"],
        )

    def save(self, path: str | Path) -> None:
        """Persist the fitted model and feature scaling reference with joblib."""

        self._require_fitted()
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)

        joblib.dump(
            {
                "feature_columns": FEATURE_COLUMNS,
                "model": self._model,
                "median": self._median,
                "scale": self._scale,
                "contamination": self.contamination,
                "n_estimators": self.n_estimators,
                "random_state": self.random_state,
            },
            target,
        )

    @classmethod
    def load(cls, path: str | Path) -> AnomalyDetector:
        """Load a model saved by ``save``."""

        bundle = joblib.load(Path(path))
        if bundle.get("feature_columns") != FEATURE_COLUMNS:
            raise ValueError(
                "Saved model feature columns do not match this application version"
            )

        detector = cls(
            contamination=float(bundle["contamination"]),
            n_estimators=int(bundle["n_estimators"]),
            random_state=int(bundle["random_state"]),
        )
        detector._model = bundle["model"]
        detector._median = np.asarray(bundle["median"], dtype=float)
        detector._scale = np.asarray(bundle["scale"], dtype=float)
        return detector

    def _numeric_features(self, frame: pd.DataFrame) -> np.ndarray:
        """Validate and return model columns in the required order."""

        missing = [column for column in FEATURE_COLUMNS if column not in frame]
        if missing:
            raise ValueError(f"Missing feature columns: {', '.join(missing)}")

        try:
            features = frame.loc[:, FEATURE_COLUMNS].to_numpy(dtype=float)
        except (TypeError, ValueError) as exc:
            raise ValueError("All ML feature columns must contain numeric values") from exc

        if not np.isfinite(features).all():
            raise ValueError("ML feature values must be finite numbers")

        return features

    def _require_fitted(self) -> None:
        """Raise a clear error if scoring or saving happens before fitting."""

        if self._model is None or self._median is None or self._scale is None:
            raise RuntimeError("Train or load the anomaly detector before using it")