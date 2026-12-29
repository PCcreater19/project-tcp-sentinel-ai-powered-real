from datetime import datetime

from pydantic import BaseModel


class MLStatusResponse(BaseModel):
    """Whether the API loaded a saved anomaly model."""

    model_loaded: bool
    model_name: str
    message: str | None = None


class FeatureDeviation(BaseModel):
    """A feature's relative deviation from its training baseline."""

    feature: str
    deviation: float


class AnomalyItem(BaseModel):
    """Anomaly result for one source IP and time window."""

    source_ip: str
    window_start: datetime
    window_end: datetime
    is_anomaly: bool
    anomaly_score: float
    top_feature_deviations: list[FeatureDeviation]


class AnomalyListResponse(BaseModel):
    """Scored windows returned by the ML endpoint."""

    model_loaded: bool
    count: int
    items: list[AnomalyItem]
    message: str | None = None