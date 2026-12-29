from datetime import datetime, timedelta, timezone

import pytest

from database.database import Database
from database.models import TrafficRecord
from ml_engine.feature_extractor import (
    FEATURE_COLUMNS,
    extract_feature_vectors,
    feature_vectors_to_frame,
)


def add_packet(
    session,
    *,
    at: datetime,
    source_ip: str,
    destination_port: int,
    flags: str,
    packet_size: int,
) -> None:
    session.add(
        TrafficRecord(
            captured_at=at,
            source_ip=source_ip,
            destination_ip="198.51.100.20",
            source_port=50000,
            destination_port=destination_port,
            tcp_flags=flags,
            packet_size=packet_size,
        )
    )


def test_extracts_features_per_source_and_window() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(seconds=120)

    with database.session_scope() as session:
        add_packet(
            session,
            at=start + timedelta(seconds=1),
            source_ip="192.0.2.10",
            destination_port=80,
            flags="S",
            packet_size=60,
        )
        add_packet(
            session,
            at=start + timedelta(seconds=2),
            source_ip="192.0.2.10",
            destination_port=443,
            flags="SA",
            packet_size=100,
        )
        add_packet(
            session,
            at=start + timedelta(seconds=63),
            source_ip="192.0.2.10",
            destination_port=443,
            flags="PA",
            packet_size=120,
        )
        add_packet(
            session,
            at=start + timedelta(seconds=4),
            source_ip="192.0.2.11",
            destination_port=22,
            flags="R",
            packet_size=40,
        )

    with database.session_scope() as session:
        vectors = extract_feature_vectors(
            session,
            start=start,
            end=end,
            window_seconds=60,
        )

    assert len(vectors) == 3

    first_window = next(
        vector
        for vector in vectors
        if vector.source_ip == "192.0.2.10"
        and vector.window_start == start
    )
    assert first_window.packet_rate == pytest.approx(2 / 60)
    assert first_window.unique_destination_ports == 2
    assert first_window.syn_count == 2
    assert first_window.syn_ack_count == 1
    assert first_window.ack_count == 1
    assert first_window.connection_attempts == 1
    assert first_window.mean_packet_size == 80
    assert first_window.packet_size_stddev == 20
    assert first_window.total_bytes == 160

    database.close()


def test_feature_frame_has_model_columns_and_empty_case() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(minutes=1)

    with database.session_scope() as session:
        vectors = extract_feature_vectors(
            session,
            start=start,
            end=end,
        )

    frame = feature_vectors_to_frame(vectors)

    assert frame.empty
    assert all(column in frame.columns for column in FEATURE_COLUMNS)

    database.close()


def test_feature_extraction_rejects_invalid_window_settings() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)

    with database.session_scope() as session:
        with pytest.raises(ValueError):
            extract_feature_vectors(
                session,
                start=start,
                end=start,
            )

        with pytest.raises(ValueError):
            extract_feature_vectors(
                session,
                start=start,
                end=start + timedelta(seconds=30),
                window_seconds=0,
            )

    database.close()