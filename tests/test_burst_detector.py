from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from detection.burst_detector import (
    BurstDetectorConfig,
    ConnectionBurstDetector,
)
from detection.traffic_analyzer import TrafficWindowSnapshot


BASE_TIME = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)


def make_snapshot(
    *,
    peak_packets: float = 25.0,
    peak_syn: float = 5.0,
    window_end: datetime = BASE_TIME,
) -> TrafficWindowSnapshot:
    """Build synthetic analyzer output for a detector test."""
    return TrafficWindowSnapshot(
        source_ip="192.0.2.10",
        window_start=window_end - timedelta(seconds=60),
        window_end=window_end,
        packet_count=100,
        bytes_total=6000,
        packets_per_second=100 / 60,
        average_packet_size=60.0,
        unique_destination_ports=3,
        destination_ports=(22, 80, 443),
        syn_count=30,
        syn_ack_count=4,
        ack_count=6,
        rst_count=3,
        peak_packets_per_second=peak_packets,
        peak_syn_per_second=peak_syn,
        peak_second=window_end - timedelta(seconds=2),
    )


def test_detector_emits_when_both_peak_thresholds_are_met() -> None:
    detector = ConnectionBurstDetector()

    result = detector.detect(make_snapshot())

    assert result is not None
    assert result.category == "connection_burst_indicator"
    assert result.evidence["peak_packets_per_second"] == 25.0
    assert result.evidence["peak_syn_per_second"] == 5.0
    assert 0.0 <= result.confidence <= 1.0


def test_detector_ignores_packet_peak_below_threshold() -> None:
    detector = ConnectionBurstDetector()

    result = detector.detect(make_snapshot(peak_packets=24.9))

    assert result is None


def test_detector_ignores_syn_peak_below_threshold() -> None:
    detector = ConnectionBurstDetector()

    result = detector.detect(make_snapshot(peak_syn=4.9))

    assert result is None


def test_detector_cooldown_suppresses_repeat_indicator() -> None:
    detector = ConnectionBurstDetector()
    first = make_snapshot()

    assert detector.detect(first) is not None
    assert detector.detect(first) is None

    after_cooldown = replace(
        first,
        window_start=first.window_start + timedelta(seconds=61),
        window_end=first.window_end + timedelta(seconds=61),
        peak_second=first.peak_second + timedelta(seconds=61),
    )
    assert detector.detect(after_cooldown) is not None


def test_invalid_threshold_is_rejected() -> None:
    with pytest.raises(ValueError, match="min_peak_syn_per_second"):
        BurstDetectorConfig(min_peak_syn_per_second=0)