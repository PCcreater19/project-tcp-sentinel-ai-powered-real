from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.packet import Raw

from capture.interface_manager import InterfaceError, InterfaceManager
from capture.packet_capture import PacketCaptureEngine
from capture.packet_parser import PacketMetadata, parse_tcp_packet

from datetime import datetime, timezone

def test_parse_tcp_ipv4_metadata_and_flags() -> None:
    packet = IP(src="192.0.2.10", dst="198.51.100.20") / TCP(
        sport=51514, dport=443, flags="S"
    )
    packet.time = 1_700_000_000.25

    metadata = parse_tcp_packet(packet)

    assert metadata == PacketMetadata(
        timestamp=datetime.fromtimestamp(1_700_000_000.25, tz=timezone.utc),
        source_ip="192.0.2.10",
        destination_ip="198.51.100.20",
        source_port=51514,
        destination_port=443,
        tcp_flags="S",
        packet_size=len(packet),
    )
    assert not hasattr(metadata, "payload")


def test_parse_tcp_ipv6_metadata() -> None:
    packet = IPv6(src="2001:db8::10", dst="2001:db8::20") / TCP(
        sport=40000, dport=22, flags="SA"
    )
    packet.time = 1_700_000_001.0

    metadata = parse_tcp_packet(packet)

    assert metadata is not None
    assert metadata.source_ip == "2001:db8::10"
    assert metadata.destination_ip == "2001:db8::20"
    assert metadata.tcp_flags == "SA"
    assert metadata.protocol == "TCP"


def test_parser_ignores_non_tcp_and_non_ip_packets() -> None:
    assert parse_tcp_packet(IP(src="192.0.2.1") / UDP(sport=1, dport=2)) is None
    assert parse_tcp_packet(TCP(sport=1, dport=2)) is None


def test_packet_payload_is_not_copied_to_metadata() -> None:
    packet = IP(src="192.0.2.1", dst="198.51.100.1") / TCP(dport=443) / Raw(
        load=b"synthetic test bytes"
    )
    packet.time = 1_700_000_002.0

    metadata = parse_tcp_packet(packet)

    assert metadata is not None
    assert metadata.packet_size == len(packet)
    assert "synthetic test bytes" not in repr(metadata)


def test_capture_queue_is_bounded_and_counts_drops() -> None:
    class FakeInterfaces:
        def validate(self, interface: str) -> str:
            return interface

    engine = PacketCaptureEngine(
        "test0", lambda _: None, queue_capacity=1, interface_manager=FakeInterfaces()
    )
    packet = IP(src="192.0.2.1", dst="198.51.100.1") / TCP(dport=80)
    packet.time = 1_700_000_003.0

    engine._handle_packet(packet)
    engine._handle_packet(packet)

    assert engine.stats.metadata_parsed == 2
    assert engine.stats.metadata_queued == 1
    assert engine.stats.queue_drops == 1


def test_interface_manager_rejects_unknown_interface() -> None:
    class EmptyInterfaceManager(InterfaceManager):
        def available_interfaces(self) -> tuple[str, ...]:
            return ("lo",)

    manager = EmptyInterfaceManager()
    assert manager.validate("lo") == "lo"
    try:
        manager.validate("not-an-interface")
    except InterfaceError as exc:
        assert "not-an-interface" in str(exc)
    else:
        raise AssertionError("Expected an unknown interface to be rejected")

