"""IP reputation lookup and history endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import IPvAnyAddress
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.api.dependencies import get_session
from backend.schemas.intelligence import (
    IPReputationHistoryResponse,
    IPReputationLookupResponse,
    IPReputationRecordRead,
)
from backend.services.reputation_service import persist_reputation_result
from database.models import IPReputation
from intelligence.ip_reputation import IPReputationClient


router = APIRouter(
    prefix="/api/v1/intelligence",
    tags=["threat intelligence"],
)


@router.post(
    "/ip/{address}/lookup",
    response_model=IPReputationLookupResponse,
)
def lookup_ip_reputation(
    address: IPvAnyAddress,
    request: Request,
) -> IPReputationLookupResponse:
    """Request a provider lookup and save its result or status."""
    try:
        result = IPReputationClient().lookup(str(address))
    except ValueError as error:
        raise HTTPException(
            status_code=503,
            detail="Threat intelligence configuration is invalid.",
        ) from error

    database = request.app.state.database
    persist_reputation_result(database, result)

    return IPReputationLookupResponse(
        ip_address=result.ip_address,
        is_private=result.is_private,
        is_public=result.is_public,
        provider=result.provider,
        lookup_status=result.lookup_status,
        reputation_score=result.reputation_score,
        verdict=result.verdict,
        checked_at=result.checked_at,
        details=result.details,
    )


@router.get(
    "/ip/{address}/history",
    response_model=IPReputationHistoryResponse,
)
def reputation_history(
    address: IPvAnyAddress,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(get_session),
) -> IPReputationHistoryResponse:
    """Return stored reputation results, newest first."""
    normalized_ip = str(address)
    address_filter = IPReputation.ip_address == normalized_ip

    total = int(
        session.scalar(
            select(func.count(IPReputation.id)).where(address_filter)
        )
        or 0
    )

    records = session.scalars(
        select(IPReputation)
        .where(address_filter)
        .order_by(
            IPReputation.checked_at.desc(),
            IPReputation.id.desc(),
        )
        .limit(limit)
        .offset(offset)
    ).all()

    return IPReputationHistoryResponse(
        ip_address=normalized_ip,
        total=total,
        limit=limit,
        offset=offset,
        items=[
            IPReputationRecordRead.model_validate(record)
            for record in records
        ],
    )