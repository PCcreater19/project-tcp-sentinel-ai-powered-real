"""Convert Scapy TCP packets into payload-free metadata records."""

from __future__ import annotations

from dataclasses import dataclass

from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6

from dataclasses import dataclass
from datetime import datetime, timezone

@dataclass(frozen=True, slots=True)
class PacketMetadata:
    """Small, immutable record containing no packet payload or credentials."""

    timestamp: datetime
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    tcp_flags: str
    packet_size: int
    protocol: str = "TCP"


def parse_tcp_packet(packet: object) -> PacketMetadata | None:
    """Return TCP/IP metadata, or ``None`` when the packet is not TCP/IP.

    ``timestamp`` is a timezone-aware UTC datetime. ``packet_size`` is the
    on-wire packet length reported by Scapy's packet representation; the packet
    bytes themselves are not copied into the returned record.
    """

    if not hasattr(packet, "haslayer"):
        return None

    if not packet.haslayer(TCP):  # type: ignore[attr-defined]
        return None

    if packet.haslayer(IP):  # type: ignore[attr-defined]
        ip_layer = packet[IP]  # type: ignore[index]
    elif packet.haslayer(IPv6):  # type: ignore[attr-defined]
        ip_layer = packet[IPv6]  # type: ignore[index]
    else:
        return None

    tcp_layer = packet[TCP]  # type: ignore[index]
    try:
        timestamp = datetime.fromtimestamp(
        float(getattr(packet, "time")),
        tz=timezone.utc,
        )
        packet_size = len(packet)  # type: ignore[arg-type]
        return PacketMetadata(
            timestamp=timestamp,
            source_ip=str(ip_layer.src),
            destination_ip=str(ip_layer.dst),
            source_port=int(tcp_layer.sport),
            destination_port=int(tcp_layer.dport),
            tcp_flags=str(tcp_layer.flags),
            packet_size=packet_size,
        )
    except (AttributeError, TypeError, ValueError, OverflowError) as exc:
        raise ValueError("Packet contains invalid TCP/IP metadata") from exc

