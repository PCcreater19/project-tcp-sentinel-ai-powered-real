from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import IPvAnyAddress
from sqlalchemy.orm import Session

from backend.api.dependencies import get_session
from backend.schemas.traffic import TrafficPage, TrafficSummary
from backend.services.traffic_service import (
    get_traffic_summary,
    list_traffic_records,
)


router = APIRouter(prefix="/api/v1/traffic", tags=["traffic"])


@router.get("/records", response_model=TrafficPage)
def recent_traffic(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    source_ip: IPvAnyAddress | None = None,
    session: Session = Depends(get_session),
) -> TrafficPage:
    """Return a page of recent packet metadata."""

    return list_traffic_records(
        session,
        limit=limit,
        offset=offset,
        source_ip=str(source_ip) if source_ip is not None else None,
    )


@router.get("/summary", response_model=TrafficSummary)
def traffic_summary(
    since: datetime | None = None,
    until: datetime | None = None,
    top_n: int = Query(default=10, ge=1, le=50),
    session: Session = Depends(get_session),
) -> TrafficSummary:
    """Return packet, byte, rate, source, and top-source statistics."""

    try:
        return get_traffic_summary(
            session,
            since=since,
            until=until,
            top_n=top_n,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc