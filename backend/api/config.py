"""Detection configuration endpoints."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.api.dependencies import get_session
from backend.schemas.detection_config import DetectionConfig
from backend.services.detection_config_service import (
    get_detection_config,
    save_detection_config,
)


router = APIRouter(prefix="/api/v1/config", tags=["configuration"])


@router.get("/detection", response_model=DetectionConfig)
def read_detection_config(
    session: Session = Depends(get_session),
) -> DetectionConfig:
    """Read saved detector thresholds or return defaults."""
    return get_detection_config(session)


@router.put("/detection", response_model=DetectionConfig)
def update_detection_config(
    config: DetectionConfig,
    session: Session = Depends(get_session),
) -> DetectionConfig:
    """Validate and save detector thresholds."""
    return save_detection_config(session, config)