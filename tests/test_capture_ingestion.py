from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from backend.services.capture_ingestion import persist_captured_packet
from database.database import Database
from database.models import TrafficRecord
from database.models import DetectionEvent
from queue import Queue

from backend.services.capture_ingestion import (
    DatabasePacketSink,
    consume_next_batch,
    persist_captured_packet,
) 
def test_capture_sink_persists_detection_events() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()
    sink = DatabasePacketSink(
        database,
        batch_size=100,
        flush_interval_seconds=60,
    )

    try:
        for index in range(30):
            destination_port = 443 if index < 11 else 1000 + index
            sink(
                make_packet(
                    destination_port=destination_port,
                    tcp_flags="S",
                )
            )

        sink.flush()

        with database.session_scope() as session:
            events = session.query(DetectionEvent).all()

        categories = {event.category for event in events}
        assert categories == {
            "port_scan_indicator",
            "syn_rate_indicator",
            "connection_burst_indicator",
            "repeated_connection_indicator",
        }
        assert len(events) == 4
        assert sink.stats.detection_events_persisted == 4
        assert sink.stats.pending_detection_events == 0
    finally:
        database.close()
def test_database_sink_updates_traffic_analyzer() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()
    sink = DatabasePacketSink(
        database,
        batch_size=10,
        flush_interval_seconds=60,
    )

    try:
        sink(make_packet(tcp_flags="S", destination_port=443))
        sink(make_packet(tcp_flags="SA", destination_port=22))

        source = sink.analyzer.snapshot("192.0.2.10")

        assert source is not None
        assert source.packet_count == 2
        assert source.syn_count == 1
        assert source.syn_ack_count == 1
        assert source.unique_destination_ports == 2

        sink.flush()
        assert sink.stats.packets_persisted == 2
    finally:
        database.close()


def test_database_sink_batches_records_and_flushes_remainder() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()
    sink = DatabasePacketSink(
        database,
        batch_size=2,
        flush_interval_seconds=60,
    )

    try:
        sink(make_packet(source_port=49152))
        assert sink.stats.pending_packets == 1

        sink(make_packet(source_port=49153))
        assert sink.stats.packets_persisted == 2
        assert sink.stats.pending_packets == 0

        sink(make_packet(source_port=49154))
        sink.flush()

        with database.session_scope() as session:
            records = session.query(TrafficRecord).all()

        assert len(records) == 3
        assert sink.stats.packets_persisted == 3
        assert sink.stats.batches_persisted == 2
        assert sink.stats.pending_packets == 0
    finally:
        database.close()

def test_queue_consumer_persists_records_in_batches() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()
    metadata_queue = Queue()

    try:
        metadata_queue.put(make_packet(source_port=49152))
        metadata_queue.put(make_packet(source_port=49153))
        metadata_queue.put(make_packet(source_port=49154))

        first_count = consume_next_batch(
            metadata_queue,
            database,
            batch_size=2,
            wait_timeout=0.01,
        )
        second_count = consume_next_batch(
            metadata_queue,
            database,
            batch_size=2,
            wait_timeout=0.01,
        )

        with database.session_scope() as session:
            records = session.query(TrafficRecord).all()

        assert first_count == 2
        assert second_count == 1
        assert len(records) == 3
        metadata_queue.join()
    finally:
        database.close()


def test_queue_consumer_returns_zero_when_queue_is_empty() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()

    try:
        assert consume_next_batch(
            Queue(),
            database,
            wait_timeout=0.01,
        ) == 0
    finally:
        database.close()

def make_packet(**overrides: object) -> SimpleNamespace:
    """Create synthetic metadata without capturing network traffic."""
    values: dict[str, object] = {
        "timestamp": datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc),
        "source_ip": "192.0.2.10",
        "destination_ip": "198.51.100.20",
        "source_port": 49152,
        "destination_port": 443,
        "tcp_flags": "S",
        "packet_size": 60,
        "protocol": "TCP",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_persists_tcp_metadata_without_payload() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()

    try:
        packet = make_packet(payload=b"this field must not be stored")

        with database.session_scope() as session:
            created = persist_captured_packet(session, packet)
            record_id = created.id

        with database.session_scope() as session:
            stored = session.get(TrafficRecord, record_id)

        assert stored is not None
        assert stored.source_ip == "192.0.2.10"
        assert stored.destination_ip == "198.51.100.20"
        assert stored.source_port == 49152
        assert stored.destination_port == 443
        assert stored.tcp_flags == "S"
        assert stored.packet_size == 60
        assert stored.protocol == "TCP"
        assert not hasattr(stored, "payload")
    finally:
        database.close()


def test_naive_timestamp_is_treated_as_utc() -> None:
    packet = make_packet(timestamp=datetime(2026, 12, 29, 12, 0))
    database = Database("sqlite:///:memory:")
    database.create_schema()

    try:
        with database.session_scope() as session:
            record = persist_captured_packet(session, packet)
            assert record.captured_at.utcoffset().total_seconds() == 0
    finally:
        database.close()


def test_invalid_port_is_rejected() -> None:
    database = Database("sqlite:///:memory:")
    database.create_schema()

    try:
        with database.session_scope() as session:
            with pytest.raises(ValueError, match="destination_port"):
                persist_captured_packet(
                    session,
                    make_packet(destination_port=70000),
                )
    finally:
        database.close()