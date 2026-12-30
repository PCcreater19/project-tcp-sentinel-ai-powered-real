"""Create and query incident reports."""

from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from backend.schemas.incidents import (
    IncidentReportCreate,
    IncidentReportPage,
    IncidentReportRead,
)
from database.models import (
    IncidentReport,
    IncidentReportAlert,
    SecurityAlert,
)


def _as_utc(value: datetime) -> datetime:
    """Treat naive timestamps as UTC and normalize aware timestamps."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _to_read(report: IncidentReport) -> IncidentReportRead:
    """Convert a report and its alert links to the response schema."""
    alert_ids = sorted(link.alert_id for link in report.alert_links)
    return IncidentReportRead(
        report_id=report.report_id,
        title=report.title,
        generated_at=report.generated_at,
        period_start=report.period_start,
        period_end=report.period_end,
        summary=report.summary,
        recommendations=list(report.recommendations),
        alert_ids=alert_ids,
        alert_count=len(alert_ids),
    )


def _recommendations(alerts: list[SecurityAlert]) -> list[str]:
    """Return review steps based on the selected alert records."""
    if not alerts:
        return [
            "No alerts matched this period. Confirm monitoring coverage before "
            "drawing conclusions."
        ]

    recommendations = [
        "Review each alert's evidence and validate it before taking action.",
        "Treat rule indicators and reputation results as investigation leads, "
        "not confirmed attacks.",
    ]

    if any(alert.severity in {"critical", "high"} for alert in alerts):
        recommendations.insert(
            0,
            "Prioritize review of critical and high-severity alerts.",
        )

    if any(alert.status in {"new", "acknowledged"} for alert in alerts):
        recommendations.append(
            "Assign an owner and record follow-up for alerts that remain open."
        )

    return recommendations


def create_incident_report(
    session: Session,
    request: IncidentReportCreate,
) -> IncidentReportRead:
    """Generate a report and link alerts created during its time period."""
    period_start = _as_utc(request.period_start)
    period_end = _as_utc(request.period_end)

    if period_start > period_end:
        raise ValueError("period_start must be before or equal to period_end")

    alerts = session.scalars(
        select(SecurityAlert)
        .where(
            SecurityAlert.created_at >= period_start,
            SecurityAlert.created_at <= period_end,
        )
        .order_by(SecurityAlert.created_at.asc(), SecurityAlert.alert_id.asc())
    ).all()

    severity_counts: dict[str, int] = {}
    for alert in alerts:
        severity_counts[alert.severity] = (
            severity_counts.get(alert.severity, 0) + 1
        )

    severity_summary = ", ".join(
        f"{severity_counts.get(severity, 0)} {severity}"
        for severity in ("critical", "high", "medium", "low")
    )
    summary = (
        f"{len(alerts)} alert(s) matched the requested period. "
        f"Severity counts: {severity_summary}."
    )

    report = IncidentReport(
        title=request.title,
        period_start=period_start,
        period_end=period_end,
        summary=summary,
        recommendations=_recommendations(alerts),
        alert_links=[
            IncidentReportAlert(alert_id=alert.alert_id)
            for alert in alerts
        ],
    )
    session.add(report)
    session.flush()

    return _to_read(report)


def get_incident_report(
    session: Session,
    report_id: str,
) -> IncidentReportRead | None:
    """Return one report and its linked alerts, if it exists."""
    report = session.scalar(
        select(IncidentReport)
        .options(selectinload(IncidentReport.alert_links))
        .where(IncidentReport.report_id == report_id)
    )
    return _to_read(report) if report is not None else None


def list_incident_reports(
    session: Session,
    *,
    limit: int = 50,
    offset: int = 0,
) -> IncidentReportPage:
    """Return newest reports with pagination."""
    if not 1 <= limit <= 200:
        raise ValueError("limit must be between 1 and 200")
    if offset < 0:
        raise ValueError("offset cannot be negative")

    total = int(
        session.scalar(select(func.count(IncidentReport.report_id))) or 0
    )
    reports = session.scalars(
        select(IncidentReport)
        .options(selectinload(IncidentReport.alert_links))
        .order_by(
            IncidentReport.generated_at.desc(),
            IncidentReport.report_id.desc(),
        )
        .limit(limit)
        .offset(offset)
    ).all()

    return IncidentReportPage(
        items=[_to_read(report) for report in reports],
        total=total,
        limit=limit,
        offset=offset,
    )