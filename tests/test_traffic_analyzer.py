from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from detection.traffic_analyzer import TrafficAnalyzer


BASE_TIME = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)


def make_packet(**overrides: object) -> SimpleNamespace:
    """Build synthetic TCP metadata without capturing network traffic."""
    values: dict[str, object] = {
        "timestamp": BASE_TIME,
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


def test_counts_packets_bytes_ports_and_tcp_flags() -> None:
    analyzer = TrafficAnalyzer(window_seconds=60)

    analyzer.record_packet(make_packet(tcp_flags="S", destination_port=443))
    analyzer.record_packet(
        make_packet(
            timestamp=BASE_TIME + timedelta(seconds=1),
            tcp_flags="SA",
            destination_port=443,
            packet_size=70,
        )
    )
    analyzer.record_packet(
        make_packet(
            timestamp=BASE_TIME + timedelta(seconds=2),
            tcp_flags="A",
            destination_port=80,
            packet_size=50,
        )
    )

    result = analyzer.snapshot("192.0.2.10")

    assert result is not None
    assert result.packet_count == 3
    assert result.bytes_total == 180
    assert result.average_packet_size == 60
    assert result.unique_destination_ports == 2
    assert result.destination_ports == (80, 443)
    assert result.syn_count == 1
    assert result.syn_ack_count == 1
    assert result.ack_count == 2
    assert result.rst_count == 0
    assert result.packets_per_second == 0.05
    assert result.peak_packets_per_second == 1.0
    assert result.peak_syn_per_second == 1.0


def test_old_packets_expire_from_the_rolling_window() -> None:
    analyzer = TrafficAnalyzer(window_seconds=10)
    analyzer.record_packet(make_packet())

    result = analyzer.snapshot(
        "192.0.2.10",
        as_of=BASE_TIME + timedelta(seconds=11),
    )

    assert result is None


def test_source_statistics_are_kept_separate() -> None:
    analyzer = TrafficAnalyzer(window_seconds=60)
    analyzer.record_packet(make_packet(source_ip="192.0.2.10"))
    analyzer.record_packet(
        make_packet(
            source_ip="192.0.2.11",
            destination_port=22,
            tcp_flags="R",
        )
    )

    first = analyzer.snapshot("192.0.2.10")
    second = analyzer.snapshot("192.0.2.11")

    assert first is not None
    assert second is not None
    assert first.packet_count == 1
    assert first.destination_ports == (443,)
    assert first.rst_count == 0
    assert second.packet_count == 1
    assert second.destination_ports == (22,)
    assert second.rst_count == 1
    

def test_invalid_port_is_rejected() -> None:
    analyzer = TrafficAnalyzer()

    with pytest.raises(ValueError, match="destination_port"):
        analyzer.record_packet(make_packet(destination_port=70000))

def test_counts_syn_attempts_per_destination_port() -> None:
    analyzer = TrafficAnalyzer(window_seconds=60)

    analyzer.record_packet(
        make_packet(tcp_flags="S", destination_port=443)
    )
    analyzer.record_packet(
        make_packet(tcp_flags="S", destination_port=443)
    )
    analyzer.record_packet(
        make_packet(tcp_flags="S", destination_port=22)
    )
    analyzer.record_packet(
        make_packet(tcp_flags="SA", destination_port=443)
    )

    result = analyzer.snapshot("192.0.2.10")

    assert result is not None
    assert result.syn_count == 3
    assert result.syn_ack_count == 1
    assert result.syn_attempts_by_destination_port == ((443, 2), (22, 1))