"""Bounded, per-source rolling analysis of TCP packet metadata."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from threading import Lock

from capture.packet_parser import PacketMetadata



@dataclass(slots=True)
class _SecondBucket:
    """Aggregated counts for one source IP during one second."""

    packet_count: int = 0
    bytes_total: int = 0
    syn_count: int = 0
    syn_ack_count: int = 0
    ack_count: int = 0
    rst_count: int = 0
    destination_ports: set[int] = field(default_factory=set)

    syn_attempts_by_destination_port: dict[int, int] = field(
        default_factory=dict
    )


@dataclass(slots=True)
class _SourceState:
    """Recent buckets retained for one source IP."""

    last_seen: datetime
    buckets: dict[int, _SecondBucket] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class TrafficWindowSnapshot:
    """Traffic statistics for one source within the configured window."""

    source_ip: str
    window_start: datetime
    window_end: datetime
    packet_count: int
    bytes_total: int
    packets_per_second: float
    average_packet_size: float
    unique_destination_ports: int
    destination_ports: tuple[int, ...]
    syn_count: int
    syn_ack_count: int
    ack_count: int
    rst_count: int
    peak_packets_per_second: float = 0.0
    peak_syn_per_second: float = 0.0
    peak_second: datetime | None = None
    syn_attempts_by_destination_port: tuple[tuple[int, int], ...] = ()

def _as_utc(value: datetime) -> datetime:
    """Normalize timestamps to timezone-aware UTC."""
    if not isinstance(value, datetime):
        raise ValueError("timestamp must be a datetime")
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _checked_port(value: int, field_name: str) -> int:
    """Validate a TCP port."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer")
    if not 0 <= value <= 65535:
        raise ValueError(f"{field_name} must be between 0 and 65535")
    return value


class TrafficAnalyzer:
    """Maintain rolling, bounded traffic statistics per source IP.

    Packets are aggregated into one-second buckets. Window boundary counts
    can therefore be approximate by up to one second.
    """

    def __init__(
        self,
        *,
        window_seconds: int = 60,
        max_sources: int = 10_000,
    ) -> None:
        if window_seconds < 1:
            raise ValueError("window_seconds must be at least 1")
        if max_sources < 1:
            raise ValueError("max_sources must be at least 1")

        self.window_seconds = window_seconds
        self.max_sources = max_sources
        self._sources: dict[str, _SourceState] = {}
        self._lock = Lock()

    def record_packet(self, packet: PacketMetadata) -> TrafficWindowSnapshot | None:
        """Add one parsed packet and return its source's current window."""
        if packet.protocol.strip().upper() != "TCP":
            raise ValueError("only TCP metadata can be analyzed")

        try:
            source_ip = str(ip_address(packet.source_ip))
            destination_ip = str(ip_address(packet.destination_ip))
        except ValueError as error:
            raise ValueError("packet contains an invalid IP address") from error

        # Validate destination port even though this module only aggregates it.
        _checked_port(packet.source_port, "source_port")
        destination_port = _checked_port(
            packet.destination_port,
            "destination_port",
        )

        if isinstance(packet.packet_size, bool) or not isinstance(packet.packet_size, int):
            raise ValueError("packet_size must be an integer")
        if packet.packet_size < 0:
            raise ValueError("packet_size cannot be negative")

        timestamp = _as_utc(packet.timestamp)
        flags = packet.tcp_flags.strip().upper()
        event_second = int(timestamp.timestamp())

        with self._lock:
            state = self._sources.get(source_ip)

            if state is None:
                if len(self._sources) >= self.max_sources:
                    oldest_ip = min(
                        self._sources,
                        key=lambda ip: self._sources[ip].last_seen,
                    )
                    del self._sources[oldest_ip]

                state = _SourceState(last_seen=timestamp)
                self._sources[source_ip] = state

            reference_time = max(state.last_seen, timestamp)
            state.last_seen = reference_time
            cutoff_second = int(
                (reference_time - timedelta(seconds=self.window_seconds)).timestamp()
            )

            # Remove expired buckets for this source.
            state.buckets = {
                second: bucket
                for second, bucket in state.buckets.items()
                if second >= cutoff_second
            }

            # Ignore an out-of-order record if it is already outside the window.
            if event_second >= cutoff_second:
                bucket = state.buckets.setdefault(event_second, _SecondBucket())
                bucket.packet_count += 1
                bucket.bytes_total += packet.packet_size
                bucket.destination_ports.add(destination_port)

                has_syn = "S" in flags
                has_ack = "A" in flags
                
                if has_syn and has_ack:
                    bucket.syn_ack_count += 1
                elif has_syn:
                    bucket.syn_count += 1
                    bucket.syn_attempts_by_destination_port[
                        destination_port
                    ] = (
                        bucket.syn_attempts_by_destination_port.get(
                            destination_port,
                            0,
                        )
                        + 1
                    )

                if has_ack:
                    bucket.ack_count += 1
                if "R" in flags:
                    bucket.rst_count += 1

                

            return self._snapshot_locked(source_ip, state, reference_time)

    def snapshot(
        self,
        source_ip: str,
        *,
        as_of: datetime | None = None,
    ) -> TrafficWindowSnapshot | None:
        """Return one source's current window, or None if it has expired."""
        normalized_ip = str(ip_address(source_ip))

        with self._lock:
            state = self._sources.get(normalized_ip)
            if state is None:
                return None

            end_time = _as_utc(as_of) if as_of is not None else state.last_seen
            return self._snapshot_locked(normalized_ip, state, end_time)

    def snapshots(
        self,
        *,
        as_of: datetime | None = None,
    ) -> list[TrafficWindowSnapshot]:
        """Return active source windows, ordered by packet count."""
        with self._lock:
            result: list[TrafficWindowSnapshot] = []

            for source_ip, state in self._sources.items():
                end_time = _as_utc(as_of) if as_of is not None else state.last_seen
                snapshot = self._snapshot_locked(source_ip, state, end_time)
                if snapshot is not None:
                    result.append(snapshot)

        return sorted(
            result,
            key=lambda item: (-item.packet_count, item.source_ip),
        )

    def _snapshot_locked(
        self,
        source_ip: str,
        state: _SourceState,
        end_time: datetime,
    ) -> TrafficWindowSnapshot | None:
        """Aggregate a source's buckets while the analyzer lock is held."""
        window_start = end_time - timedelta(seconds=self.window_seconds)
        cutoff_second = int(window_start.timestamp())
        end_second = int(end_time.timestamp())

        active_entries = [
            (second, bucket)
            for second, bucket in state.buckets.items()
            if cutoff_second <= second <= end_second
        ]
        if not active_entries:
            return None

        active_buckets = [bucket for _, bucket in active_entries]
        peak_second_value, peak_bucket = max(
            active_entries,
            key=lambda entry: entry[1].packet_count,
        )

        packet_count = sum(bucket.packet_count for bucket in active_buckets)
        bytes_total = sum(bucket.bytes_total for bucket in active_buckets)
        destination_ports = sorted(
            {
                port
                for bucket in active_buckets
                for port in bucket.destination_ports
            }
        )

        syn_attempts_by_port: dict[int, int] = {}
        for bucket in active_buckets:
            for port, count in bucket.syn_attempts_by_destination_port.items():
                syn_attempts_by_port[port] = (
                    syn_attempts_by_port.get(port, 0) + count
                )

        attempts_by_port = tuple(
            sorted(
                syn_attempts_by_port.items(),
                key=lambda item: (-item[1], item[0]),
            )
        )
        return TrafficWindowSnapshot(
            source_ip=source_ip,
            window_start=window_start,
            window_end=end_time,
            packet_count=packet_count,
            bytes_total=bytes_total,
            packets_per_second=round(
                packet_count / self.window_seconds,
                4,
            ),
            average_packet_size=round(bytes_total / packet_count, 2),
            unique_destination_ports=len(destination_ports),
            destination_ports=tuple(destination_ports),
            syn_count=sum(bucket.syn_count for bucket in active_buckets),
            syn_ack_count=sum(
                bucket.syn_ack_count for bucket in active_buckets
            ),
            ack_count=sum(bucket.ack_count for bucket in active_buckets),
            rst_count=sum(bucket.rst_count for bucket in active_buckets),
                        peak_packets_per_second=float(peak_bucket.packet_count),
            peak_syn_per_second=float(
                max(bucket.syn_count for bucket in active_buckets)
            ),
            peak_second=datetime.fromtimestamp(
                peak_second_value,
                tz=timezone.utc,
            ),
            syn_attempts_by_destination_port=attempts_by_port,
        )