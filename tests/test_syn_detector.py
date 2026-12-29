from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from detection.syn_detector import SynDetectorConfig, SynRateDetector
from detection.traffic_analyzer import TrafficWindowSnapshot


BASE_TIME = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)


def make_snapshot(
    *,
    syn_count: int = 30,
    window_seconds: int = 60,
    window_end: datetime = BASE_TIME,
) -> TrafficWindowSnapshot:
    """Build synthetic analyzer output for a detector test."""
    return TrafficWindowSnapshot(
        source_ip="192.0.2.10",
        window_start=window_end - timedelta(seconds=window_seconds),
        window_end=window_end,
        packet_count=syn_count,
        bytes_total=syn_count * 60,
        packets_per_second=syn_count / window_seconds,
        average_packet_size=60.0,
        unique_destination_ports=2,
        destination_ports=(22, 443),
        syn_count=syn_count,
        syn_ack_count=4,
        ack_count=6,
        rst_count=3,
    )


def test_detector_emits_indicator_when_count_and_rate_reach_thresholds() -> None:
    detector = SynRateDetector()

    result = detector.detect(make_snapshot())

    assert result is not None
    assert result.category == "syn_rate_indicator"
    assert result.source_ip == "192.0.2.10"
    assert result.evidence["syn_attempts"] == 30
    assert result.evidence["syn_rate_per_second"] == 0.5
    assert result.evidence["syn_ack_packets_observed"] == 4
    assert 0.0 <= result.confidence <= 1.0


def test_detector_ignores_activity_below_attempt_threshold() -> None:
    detector = SynRateDetector()

    result = detector.detect(make_snapshot(syn_count=20, window_seconds=30))

    assert result is None


def test_detector_ignores_activity_below_rate_threshold() -> None:
    detector = SynRateDetector()

    result = detector.detect(make_snapshot(syn_count=30, window_seconds=120))

    assert result is None


def test_detector_cooldown_suppresses_repeated_indicator() -> None:
    detector = SynRateDetector()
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
        SynDetectorConfig(min_syn_attempts=0)
        