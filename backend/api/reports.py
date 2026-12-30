"""Incident report endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.api.dependencies import get_session
from backend.schemas.incidents import (
    IncidentReportCreate,
    IncidentReportPage,
    IncidentReportRead,
)
from backend.services.incident_service import (
    create_incident_report,
    get_incident_report,
    list_incident_reports,
)


router = APIRouter(prefix="/api/v1/reports", tags=["incident reports"])


@router.post("", response_model=IncidentReportRead, status_code=201)
def create_report(
    report_data: IncidentReportCreate,
    session: Session = Depends(get_session),
) -> IncidentReportRead:
    """Create a report from alerts in the requested period."""
    try:
        return create_incident_report(session, report_data)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error


@router.get("", response_model=IncidentReportPage)
def search_reports(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(get_session),
) -> IncidentReportPage:
    """List reports newest first."""
    return list_incident_reports(session, limit=limit, offset=offset)


@router.get("/{report_id}", response_model=IncidentReportRead)
def report_details(
    report_id: str,
    session: Session = Depends(get_session),
) -> IncidentReportRead:
    """Get one report and its linked alert IDs."""
    report = get_incident_report(session, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Incident report not found")
    return report