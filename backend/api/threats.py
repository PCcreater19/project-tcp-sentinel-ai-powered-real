"""Threat summary and source-IP analysis endpoints."""

from datetime import timedelta

from fastapi import APIRouter, Depends, Query
from pydantic import IPvAnyAddress
from sqlalchemy import distinct, func, select
from sqlalchemy.orm import Session

from backend.api.dependencies import get_session
from backend.schemas.alerts import SecurityAlertRead
from backend.schemas.intelligence import IPReputationRecordRead
from backend.schemas.threats import (
    DetectionCategorySummary,
    DetectionEventRead,
    DestinationPortSummary,
    SourceIPAnalysisResponse,
    ThreatSummaryResponse,
    TopSourceSummary,
)
from database.models import DetectionEvent, IPReputation, SecurityAlert, TrafficRecord, utc_now


router = APIRouter(prefix="/api/v1/threats", tags=["threat analysis"])


@router.get("/summary", response_model=ThreatSummaryResponse)
def threat_summary(
    lookback_hours: int = Query(default=24, ge=1, le=168),
    session: Session = Depends(get_session),
) -> ThreatSummaryResponse:
    """Summarize stored alerts, detection events, and traffic."""
    window_end = utc_now()
    window_start = window_end - timedelta(hours=lookback_hours)

    alert_filter = SecurityAlert.created_at >= window_start
    detection_filter = DetectionEvent.occurred_at >= window_start
    traffic_filter = TrafficRecord.captured_at >= window_start

    total_alerts = int(
        session.scalar(
            select(func.count(SecurityAlert.alert_id)).where(alert_filter)
        )
        or 0
    )

    severity_rows = session.execute(
        select(
            SecurityAlert.severity,
            func.count(SecurityAlert.alert_id),
        )
        .where(alert_filter)
        .group_by(SecurityAlert.severity)
    ).all()
    alerts_by_severity = {
        "low": 0,
        "medium": 0,
        "high": 0,
        "critical": 0,
    }
    alerts_by_severity.update(
        {severity: int(count) for severity, count in severity_rows}
    )

    detection_count = int(
        session.scalar(
            select(func.count(DetectionEvent.id)).where(detection_filter)
        )
        or 0
    )

    unique_sources = int(
        session.scalar(
            select(func.count(distinct(TrafficRecord.source_ip))).where(
                traffic_filter
            )
        )
        or 0
    )

    source_rows = session.execute(
        select(
            TrafficRecord.source_ip,
            func.count(TrafficRecord.id).label("packet_count"),
        )
        .where(traffic_filter)
        .group_by(TrafficRecord.source_ip)
        .order_by(
            func.count(TrafficRecord.id).desc(),
            TrafficRecord.source_ip.asc(),
        )
        .limit(10)
    ).all()

    category_rows = session.execute(
        select(
            DetectionEvent.category,
            func.count(DetectionEvent.id).label("event_count"),
        )
        .where(detection_filter)
        .group_by(DetectionEvent.category)
        .order_by(
            func.count(DetectionEvent.id).desc(),
            DetectionEvent.category.asc(),
        )
        .limit(10)
    ).all()

    return ThreatSummaryResponse(
        window_start=window_start,
        window_end=window_end,
        lookback_hours=lookback_hours,
        total_alerts=total_alerts,
        alerts_by_severity=alerts_by_severity,
        detection_events=detection_count,
        unique_source_ips=unique_sources,
        top_sources=[
            TopSourceSummary(
                source_ip=row.source_ip,
                packet_count=int(row.packet_count),
            )
            for row in source_rows
        ],
        top_detection_categories=[
            DetectionCategorySummary(
                category=row.category,
                event_count=int(row.event_count),
            )
            for row in category_rows
        ],
    )


@router.get(
    "/sources/{address}",
    response_model=SourceIPAnalysisResponse,
)
def source_ip_analysis(
    address: IPvAnyAddress,
    lookback_hours: int = Query(default=24, ge=1, le=168),
    limit: int = Query(default=25, ge=1, le=100),
    session: Session = Depends(get_session),
) -> SourceIPAnalysisResponse:
    """Return recent traffic, detections, alerts, and stored reputation."""
    source_ip = str(address)
    window_end = utc_now()
    window_start = window_end - timedelta(hours=lookback_hours)

    traffic_row = session.execute(
        select(
            func.count(TrafficRecord.id),
            func.coalesce(func.sum(TrafficRecord.packet_size), 0),
            func.count(distinct(TrafficRecord.destination_port)),
            func.max(TrafficRecord.captured_at),
        ).where(
            TrafficRecord.source_ip == source_ip,
            TrafficRecord.captured_at >= window_start,
        )
    ).one()

    port_rows = session.execute(
        select(
            TrafficRecord.destination_port,
            func.count(TrafficRecord.id).label("packet_count"),
        )
        .where(
            TrafficRecord.source_ip == source_ip,
            TrafficRecord.captured_at >= window_start,
        )
        .group_by(TrafficRecord.destination_port)
        .order_by(
            func.count(TrafficRecord.id).desc(),
            TrafficRecord.destination_port.asc(),
        )
        .limit(10)
    ).all()

    alert_rows = session.scalars(
        select(SecurityAlert)
        .where(
            SecurityAlert.source_ip == source_ip,
            SecurityAlert.created_at >= window_start,
        )
        .order_by(SecurityAlert.created_at.desc())
        .limit(limit)
    ).all()

    event_rows = session.scalars(
        select(DetectionEvent)
        .where(
            DetectionEvent.source_ip == source_ip,
            DetectionEvent.occurred_at >= window_start,
        )
        .order_by(DetectionEvent.occurred_at.desc())
        .limit(limit)
    ).all()

    reputation = session.scalar(
        select(IPReputation)
        .where(IPReputation.ip_address == source_ip)
        .order_by(IPReputation.checked_at.desc(), IPReputation.id.desc())
        .limit(1)
    )

    return SourceIPAnalysisResponse(
        source_ip=source_ip,
        window_start=window_start,
        window_end=window_end,
        packet_count=int(traffic_row[0] or 0),
        total_bytes=int(traffic_row[1] or 0),
        unique_destination_ports=int(traffic_row[2] or 0),
        last_seen=traffic_row[3],
        top_destination_ports=[
            DestinationPortSummary(
                destination_port=row.destination_port,
                packet_count=int(row.packet_count),
            )
            for row in port_rows
        ],
        alerts=[
            SecurityAlertRead.model_validate(alert)
            for alert in alert_rows
        ],
        detection_events=[
            DetectionEventRead.model_validate(event)
            for event in event_rows
        ],
        latest_reputation=(
            IPReputationRecordRead.model_validate(reputation)
            if reputation is not None
            else None
        ),
    )