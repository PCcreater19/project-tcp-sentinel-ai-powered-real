from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query, Request
from pydantic import IPvAnyAddress
from sqlalchemy.orm import Session

from backend.api.dependencies import get_session
from backend.schemas.anomaly import (
    AnomalyItem,
    AnomalyListResponse,
    FeatureDeviation,
    MLStatusResponse,
)
from database.models import utc_now
from ml_engine.feature_extractor import (
    extract_feature_vectors,
    feature_vectors_to_frame,
)


router = APIRouter(prefix="/api/v1/ml", tags=["machine learning"])


@router.get("/status", response_model=MLStatusResponse)
def model_status(request: Request) -> MLStatusResponse:
    """Report whether startup loaded the saved model."""

    detector = request.app.state.anomaly_detector
    message = None
    if detector is None:
        message = "Model unavailable. Run: python -m ml_engine.train_model"

    return MLStatusResponse(
        model_loaded=detector is not None,
        model_name="isolation_forest.joblib",
        message=message,
    )


@router.get("/anomalies", response_model=AnomalyListResponse)
def recent_anomalies(
    request: Request,
    lookback_hours: int = Query(default=24, ge=1, le=168),
    limit: int = Query(default=100, ge=1, le=500),
    include_normal: bool = False,
    source_ip: IPvAnyAddress | None = None,
    session: Session = Depends(get_session),
) -> AnomalyListResponse:
    """Score recent per-source feature windows with the loaded model."""

    detector = request.app.state.anomaly_detector
    if detector is None:
        return AnomalyListResponse(
            model_loaded=False,
            count=0,
            items=[],
            message="Model unavailable. Run: python -m ml_engine.train_model",
        )

    end_time = utc_now() + timedelta(seconds=1)
    start_time = end_time - timedelta(hours=lookback_hours)

    vectors = extract_feature_vectors(
        session,
        start=start_time,
        end=end_time,
        window_seconds=60,
        source_ip=str(source_ip) if source_ip is not None else None,
    )
    if not vectors:
        return AnomalyListResponse(
            model_loaded=True,
            count=0,
            items=[],
            message="No traffic feature windows exist in this time range.",
        )

    frame = feature_vectors_to_frame(vectors)
    scored = detector.score_frame(frame)

    if not include_normal:
        scored = scored[scored["is_anomaly"]]

    scored = scored.sort_values("anomaly_score", ascending=False)
    total = len(scored)
    items: list[AnomalyItem] = []

    for _, row in scored.head(limit).iterrows():
        deviations = [
            FeatureDeviation(feature=name, deviation=float(value))
            for name, value in row["top_feature_deviations"]
        ]
        items.append(
            AnomalyItem(
                source_ip=row["source_ip"],
                window_start=row["window_start"],
                window_end=row["window_end"],
                is_anomaly=bool(row["is_anomaly"]),
                anomaly_score=float(row["anomaly_score"]),
                top_feature_deviations=deviations,
            )
        )

    return AnomalyListResponse(
        model_loaded=True,
        count=total,
        items=items,
    )