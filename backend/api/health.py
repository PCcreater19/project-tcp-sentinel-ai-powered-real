from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.api.dependencies import get_session
from backend.schemas.health import HealthResponse


router = APIRouter(prefix="/api/v1", tags=["system"])


@router.get("/health", response_model=HealthResponse)
def health_check(session: Session = Depends(get_session)) -> HealthResponse:
    """Confirm the API can run a simple query against its database."""

    session.execute(select(1))
    return HealthResponse(status="ok", database="connected")