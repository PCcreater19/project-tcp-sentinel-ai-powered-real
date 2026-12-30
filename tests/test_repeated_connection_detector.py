from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from detection.repeated_connection_detector import (
    RepeatedConnectionConfig,
    RepeatedConnectionDetector,
)
from detection.traffic_analyzer import TrafficWindowSnapshot


BASE_TIME = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)


def make_snapshot(
    *,
    attempts_by_port: tuple[tuple[int, int], ...] = ((443, 10), (22, 2)),
    window_end: datetime = BASE_TIME,
) -> TrafficWindowSnapshot:
    """Build synthetic analyzer output for a detector test."""
    return TrafficWindowSnapshot(
        source_ip="192.0.2.10",
        window_start=window_end - timedelta(seconds=60),
        window_end=window_end,
        packet_count=12,
        bytes_total=720,
        packets_per_second=0.2,
        average_packet_size=60.0,
        unique_destination_ports=len(attempts_by_port),
        destination_ports=tuple(port for port, _ in attempts_by_port),
        syn_count=sum(count for _, count in attempts_by_port),
        syn_ack_count=0,
        ack_count=0,
        rst_count=0,
        syn_attempts_by_destination_port=attempts_by_port,
    )


def test_detector_emits_for_repeated_attempts_to_one_port() -> None:
    detector = RepeatedConnectionDetector()

    result = detector.detect(make_snapshot())

    assert result is not None
    assert result.category == "repeated_connection_indicator"
    assert result.evidence["destination_port"] == 443
    assert result.evidence["syn_attempts_to_destination_port"] == 10


def test_detector_ignores_attempts_below_threshold() -> None:
    detector = RepeatedConnectionDetector()

    result = detector.detect(
        make_snapshot(attempts_by_port=((443, 9), (22, 2)))
    )

    assert result is None


def test_detector_cooldown_suppresses_repeat_indicator() -> None:
    detector = RepeatedConnectionDetector()
    first = make_snapshot()

    assert detector.detect(first) is not None
    assert detector.detect(first) is None

    after_cooldown = replace(
        first,
        window_start=first.window_start + timedelta(seconds=61),
        window_end=first.window_end + timedelta(seconds=61),
    )
    assert detector.detect(after_cooldown) is not None


def test_invalid_threshold_is_rejected() -> None:
    with pytest.raises(ValueError, match="min_syn_attempts_to_port"):
        RepeatedConnectionConfig(min_syn_attempts_to_port=1)