from datetime import datetime, timedelta

from sqlalchemy import distinct, func, select
from sqlalchemy.orm import Session

from backend.schemas.traffic import (
    TopSourceSummary,
    TrafficPage,
    TrafficRecordRead,
    TrafficSummary,
)
from database.models import utc_now
from database.models import TrafficRecord


def list_traffic_records(
    session: Session,
    *,
    limit: int = 100,
    offset: int = 0,
    source_ip: str | None = None,
) -> TrafficPage:
    """Return recent traffic records with optional source-IP filtering."""

    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    if offset < 0:
        raise ValueError("offset cannot be negative")

    filters = []
    if source_ip:
        filters.append(TrafficRecord.source_ip == source_ip)

    total_statement = (
        select(func.count(TrafficRecord.id))
        .select_from(TrafficRecord)
        .where(*filters)
    )
    total = int(session.scalar(total_statement) or 0)

    records_statement = (
        select(TrafficRecord)
        .where(*filters)
        .order_by(TrafficRecord.captured_at.desc(), TrafficRecord.id.desc())
        .limit(limit)
        .offset(offset)
    )
    records = session.scalars(records_statement).all()

    return TrafficPage(
        items=[TrafficRecordRead.model_validate(record) for record in records],
        total=total,
        limit=limit,
        offset=offset,
    )


def get_traffic_summary(
    session: Session,
    *,
    since: datetime | None = None,
    until: datetime | None = None,
    top_n: int = 10,
) -> TrafficSummary:
    """Aggregate packet, byte, source, rate, and top-source statistics."""

    if not 1 <= top_n <= 50:
        raise ValueError("top_n must be between 1 and 50")

    end_time = until or utc_now()
    start_time = since or (end_time - timedelta(seconds=60))

    if start_time > end_time:
        raise ValueError("since must be earlier than or equal to until")

    time_filter = (
        TrafficRecord.captured_at >= start_time,
        TrafficRecord.captured_at <= end_time,
    )

    aggregate_statement = (
        select(
            func.count(TrafficRecord.id),
            func.coalesce(func.sum(TrafficRecord.packet_size), 0),
            func.count(distinct(TrafficRecord.source_ip)),
        )
        .select_from(TrafficRecord)
        .where(*time_filter)
    )
    aggregate = session.execute(aggregate_statement).one()

    total_packets = int(aggregate[0] or 0)
    total_bytes = int(aggregate[1] or 0)
    unique_source_ips = int(aggregate[2] or 0)

    top_sources_statement = (
        select(
            TrafficRecord.source_ip,
            func.count(TrafficRecord.id).label("packet_count"),
        )
        .where(*time_filter)
        .group_by(TrafficRecord.source_ip)
        .order_by(
            func.count(TrafficRecord.id).desc(),
            TrafficRecord.source_ip.asc(),
        )
        .limit(top_n)
    )
    top_source_rows = session.execute(top_sources_statement).all()

    elapsed_seconds = max((end_time - start_time).total_seconds(), 1.0)

    return TrafficSummary(
        window_start=start_time,
        window_end=end_time,
        total_packets=total_packets,
        total_bytes=total_bytes,
        unique_source_ips=unique_source_ips,
        packets_per_second=round(total_packets / elapsed_seconds, 4),
        top_sources=[
            TopSourceSummary(source_ip=row.source_ip, packet_count=row.packet_count)
            for row in top_source_rows
        ],
    )