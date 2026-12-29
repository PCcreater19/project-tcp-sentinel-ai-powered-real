from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import IPvAnyAddress
from sqlalchemy.orm import Session

from backend.api.dependencies import get_session
from backend.schemas.alerts import (
    AlertCreate,
    AlertPage,
    AlertSeverity,
    AlertStatus,
    AlertStatusUpdate,
    SecurityAlertRead,
)
from backend.services.alert_service import (
    AlertNotFoundError,
    create_alert,
    get_alert,
    list_alerts,
    update_alert_status,
)


router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])


@router.get("", response_model=AlertPage)
def search_alerts(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    severity: AlertSeverity | None = None,
    status: AlertStatus | None = None,
    source_ip: IPvAnyAddress | None = None,
    search: str | None = Query(default=None, max_length=200),
    session: Session = Depends(get_session),
) -> AlertPage:
    """Return filtered alerts, newest first."""

    return list_alerts(
        session,
        limit=limit,
        offset=offset,
        severity=severity,
        status=status,
        source_ip=str(source_ip) if source_ip is not None else None,
        search=search,
    )


@router.post("", response_model=SecurityAlertRead, status_code=201)
def create_security_alert(
    alert_data: AlertCreate,
    session: Session = Depends(get_session),
) -> SecurityAlertRead:
    """Create an alert record."""

    return create_alert(session, alert_data)


@router.get("/{alert_id}", response_model=SecurityAlertRead)
def alert_details(
    alert_id: str,
    session: Session = Depends(get_session),
) -> SecurityAlertRead:
    """Return the details for one alert."""

    alert = get_alert(session, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.patch("/{alert_id}/status", response_model=SecurityAlertRead)
def change_alert_status(
    alert_id: str,
    update: AlertStatusUpdate,
    session: Session = Depends(get_session),
) -> SecurityAlertRead:
    """Acknowledge, resolve, or mark an alert as a false positive."""

    try:
        return update_alert_status(session, alert_id, update)
    except AlertNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Alert not found") from exc