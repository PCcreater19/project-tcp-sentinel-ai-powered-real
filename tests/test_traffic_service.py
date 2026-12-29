from datetime import datetime, timedelta, timezone

import pytest

from backend.services.traffic_service import (
    get_traffic_summary,
    list_traffic_records,
)
from database.database import Database
from database.models import TrafficRecord


def add_record(
    session,
    *,
    captured_at: datetime,
    source_ip: str,
    destination_port: int,
    packet_size: int,
) -> None:
    session.add(
        TrafficRecord(
            captured_at=captured_at,
            source_ip=source_ip,
            destination_ip="198.51.100.20",
            source_port=50000 + destination_port,
            destination_port=destination_port,
            tcp_flags="S",
            packet_size=packet_size,
        )
    )


def test_traffic_summary_aggregates_records_in_time_window() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(seconds=60)

    with database.session_scope() as session:
        add_record(
            session,
            captured_at=start + timedelta(seconds=1),
            source_ip="192.0.2.10",
            destination_port=443,
            packet_size=60,
        )
        add_record(
            session,
            captured_at=start + timedelta(seconds=5),
            source_ip="192.0.2.10",
            destination_port=80,
            packet_size=70,
        )
        add_record(
            session,
            captured_at=start + timedelta(seconds=10),
            source_ip="192.0.2.11",
            destination_port=22,
            packet_size=80,
        )
        add_record(
            session,
            captured_at=end + timedelta(seconds=1),
            source_ip="192.0.2.12",
            destination_port=8080,
            packet_size=90,
        )

    with database.session_scope() as session:
        summary = get_traffic_summary(
            session,
            since=start,
            until=end,
            top_n=2,
        )

    assert summary.total_packets == 3
    assert summary.total_bytes == 210
    assert summary.unique_source_ips == 2
    assert summary.packets_per_second == 0.05
    assert summary.top_sources[0].source_ip == "192.0.2.10"
    assert summary.top_sources[0].packet_count == 2

    database.close()


def test_traffic_page_filters_and_paginates() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)

    with database.session_scope() as session:
        for index in range(3):
            add_record(
                session,
                captured_at=start + timedelta(seconds=index),
                source_ip="192.0.2.10",
                destination_port=1000 + index,
                packet_size=60,
            )
        add_record(
            session,
            captured_at=start + timedelta(seconds=4),
            source_ip="192.0.2.11",
            destination_port=2000,
            packet_size=70,
        )

    with database.session_scope() as session:
        page = list_traffic_records(
            session,
            source_ip="192.0.2.10",
            limit=2,
            offset=1,
        )

    assert page.total == 3
    assert len(page.items) == 2
    assert page.items[0].source_ip == "192.0.2.10"
    assert page.items[0].destination_port == 1001

    database.close()


def test_traffic_service_rejects_invalid_pagination_and_window() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()

    with database.session_scope() as session:
        with pytest.raises(ValueError):
            list_traffic_records(session, limit=0)

        with pytest.raises(ValueError):
            list_traffic_records(session, offset=-1)

        with pytest.raises(ValueError):
            get_traffic_summary(
                session,
                since=datetime(2026, 1, 2, tzinfo=timezone.utc),
                until=datetime(2026, 1, 1, tzinfo=timezone.utc),
            )

    database.close()