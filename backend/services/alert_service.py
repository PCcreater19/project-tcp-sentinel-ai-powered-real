from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from backend.schemas.alerts import (
    AlertCreate,
    AlertPage,
    AlertSeverity,
    AlertStatus,
    AlertStatusUpdate,
    SecurityAlertRead,
)
from database.models import SecurityAlert, utc_now


class AlertNotFoundError(LookupError):
    """Raised when an alert ID does not exist."""


def create_alert(
    session: Session,
    alert_data: AlertCreate,
) -> SecurityAlertRead:
    """Add an alert to the current transaction and return its response shape."""

    alert = SecurityAlert(**alert_data.model_dump())
    session.add(alert)
    session.flush()
    return SecurityAlertRead.model_validate(alert)


def get_alert(
    session: Session,
    alert_id: str,
) -> SecurityAlertRead | None:
    """Return one alert by ID, or None if it does not exist."""

    alert = session.get(SecurityAlert, alert_id)
    if alert is None:
        return None

    return SecurityAlertRead.model_validate(alert)


def list_alerts(
    session: Session,
    *,
    limit: int = 100,
    offset: int = 0,
    severity: AlertSeverity | None = None,
    status: AlertStatus | None = None,
    source_ip: str | None = None,
    search: str | None = None,
) -> AlertPage:
    """Return a filtered, newest-first page of alerts."""

    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    if offset < 0:
        raise ValueError("offset cannot be negative")

    filters = []

    if severity is not None:
        filters.append(SecurityAlert.severity == severity)
    if status is not None:
        filters.append(SecurityAlert.status == status)
    if source_ip is not None:
        filters.append(SecurityAlert.source_ip == source_ip)

    if search:
        cleaned_search = search.strip()
        if cleaned_search:
            pattern = f"%{cleaned_search}%"
            filters.append(
                or_(
                    SecurityAlert.category.ilike(pattern),
                    SecurityAlert.description.ilike(pattern),
                    SecurityAlert.source_ip.ilike(pattern),
                )
            )

    total_statement = (
        select(func.count(SecurityAlert.alert_id))
        .select_from(SecurityAlert)
        .where(*filters)
    )
    total = int(session.scalar(total_statement) or 0)

    records_statement = (
        select(SecurityAlert)
        .where(*filters)
        .order_by(SecurityAlert.created_at.desc(), SecurityAlert.alert_id.desc())
        .limit(limit)
        .offset(offset)
    )
    records = session.scalars(records_statement).all()

    return AlertPage(
        items=[SecurityAlertRead.model_validate(record) for record in records],
        total=total,
        limit=limit,
        offset=offset,
    )


def update_alert_status(
    session: Session,
    alert_id: str,
    update: AlertStatusUpdate,
) -> SecurityAlertRead:
    """Change an alert's workflow status and record relevant timestamps."""

    alert = session.get(SecurityAlert, alert_id)
    if alert is None:
        raise AlertNotFoundError(f"Alert {alert_id!r} was not found")

    now = utc_now()
    alert.status = update.status
    alert.updated_at = now

    if update.status == "acknowledged" and alert.acknowledged_at is None:
        alert.acknowledged_at = now

    if update.status == "resolved" and alert.resolved_at is None:
        alert.resolved_at = now

    session.flush()
    return SecurityAlertRead.model_validate(alert)