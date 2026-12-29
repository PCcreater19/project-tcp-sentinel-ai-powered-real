from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from detection.port_scan_detector import (
    PortScanConfig,
    PortScanDetector,
)
from detection.traffic_analyzer import TrafficWindowSnapshot


BASE_TIME = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)


def make_snapshot(
    *,
    unique_ports: int = 20,
    syn_count: int = 15,
    window_end: datetime = BASE_TIME,
) -> TrafficWindowSnapshot:
    """Build synthetic analyzer output for a detector test."""
    ports = tuple(range(1, unique_ports + 1))

    return TrafficWindowSnapshot(
        source_ip="192.0.2.10",
        window_start=window_end - timedelta(seconds=60),
        window_end=window_end,
        packet_count=max(unique_ports, syn_count),
        bytes_total=900,
        packets_per_second=1.0,
        average_packet_size=60.0,
        unique_destination_ports=unique_ports,
        destination_ports=ports,
        syn_count=syn_count,
        syn_ack_count=0,
        ack_count=0,
        rst_count=0,
    )


def test_detector_emits_indicator_when_both_thresholds_are_met() -> None:
    detector = PortScanDetector()

    result = detector.detect(make_snapshot())

    assert result is not None
    assert result.category == "port_scan_indicator"
    assert result.source_ip == "192.0.2.10"
    assert 0.0 <= result.confidence <= 1.0
    assert result.evidence["unique_destination_ports"] == 20
    assert result.evidence["syn_attempts"] == 15
    assert "potential port-scan indicator" in result.description


def test_detector_ignores_activity_below_port_threshold() -> None:
    detector = PortScanDetector()

    result = detector.detect(make_snapshot(unique_ports=19, syn_count=15))

    assert result is None


def test_detector_ignores_activity_below_syn_threshold() -> None:
    detector = PortScanDetector()

    result = detector.detect(make_snapshot(unique_ports=20, syn_count=14))

    assert result is None


def test_cooldown_suppresses_repeat_then_allows_later_indicator() -> None:
    detector = PortScanDetector()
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
    with pytest.raises(ValueError, match="min_syn_attempts"):
        PortScanConfig(min_syn_attempts=0)