from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable

import pandas as pd
from sqlalchemy import select
from sqlalchemy.orm import Session

from database.models import TrafficRecord


FEATURE_COLUMNS = (
    "packet_rate",
    "unique_destination_ports",
    "syn_count",
    "syn_ack_count",
    "ack_count",
    "rst_count",
    "connection_attempts",
    "mean_packet_size",
    "packet_size_stddev",
    "total_bytes",
    "bytes_per_subwindow_stddev",
)

FRAME_COLUMNS = (
    "source_ip",
    "window_start",
    "window_end",
    *FEATURE_COLUMNS,
)


@dataclass(frozen=True, slots=True)
class TrafficFeatureVector:
    """Numeric behavior features for one source IP in one time window."""

    source_ip: str
    window_start: datetime
    window_end: datetime
    packet_rate: float
    unique_destination_ports: int
    syn_count: int
    syn_ack_count: int
    ack_count: int
    rst_count: int
    connection_attempts: int
    mean_packet_size: float
    packet_size_stddev: float
    total_bytes: int
    bytes_per_subwindow_stddev: float

    def feature_values(self) -> dict[str, float | int]:
        """Return only numeric model inputs, excluding IP and timestamps."""

        return {
            "packet_rate": self.packet_rate,
            "unique_destination_ports": self.unique_destination_ports,
            "syn_count": self.syn_count,
            "syn_ack_count": self.syn_ack_count,
            "ack_count": self.ack_count,
            "rst_count": self.rst_count,
            "connection_attempts": self.connection_attempts,
            "mean_packet_size": self.mean_packet_size,
            "packet_size_stddev": self.packet_size_stddev,
            "total_bytes": self.total_bytes,
            "bytes_per_subwindow_stddev": self.bytes_per_subwindow_stddev,
        }

    def to_record(self) -> dict[str, object]:
        """Return metadata plus numeric values for a Pandas row."""

        return {
            "source_ip": self.source_ip,
            "window_start": self.window_start,
            "window_end": self.window_end,
            **self.feature_values(),
        }


@dataclass
class _Accumulator:
    """Mutable counters used while scanning packet records."""

    packet_count: int = 0
    total_bytes: int = 0
    destination_ports: set[int] = field(default_factory=set)
    syn_count: int = 0
    syn_ack_count: int = 0
    ack_count: int = 0
    rst_count: int = 0
    connection_attempts: int = 0
    packet_size_sum: int = 0
    packet_size_squared_sum: int = 0
    bytes_by_subwindow: Counter[int] = field(default_factory=Counter)

    def add(self, packet: TrafficRecord, subwindow_index: int) -> None:
        """Add one packet's metadata to this source/window accumulator."""

        flags = packet.tcp_flags.upper()
        has_syn = "S" in flags
        has_ack = "A" in flags

        self.packet_count += 1
        self.total_bytes += packet.packet_size
        self.destination_ports.add(packet.destination_port)
        self.packet_size_sum += packet.packet_size
        self.packet_size_squared_sum += packet.packet_size**2
        self.bytes_by_subwindow[subwindow_index] += packet.packet_size

        if has_syn:
            self.syn_count += 1
        if has_syn and has_ack:
            self.syn_ack_count += 1
        if has_ack:
            self.ack_count += 1
        if "R" in flags:
            self.rst_count += 1
        if has_syn and not has_ack:
            self.connection_attempts += 1


def _utc_epoch(value: datetime) -> float:
    """Convert a datetime to epoch seconds; treat naive DB values as UTC."""

    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    else:
        value = value.astimezone(timezone.utc)
    return value.timestamp()


def extract_feature_vectors(
    session: Session,
    *,
    start: datetime,
    end: datetime,
    window_seconds: float = 60.0,
    subwindow_seconds: float = 1.0,
    source_ip: str | None = None,
) -> list[TrafficFeatureVector]:
    """Build one feature vector per source IP and time window.

    The requested interval is half-open: records at ``start`` are included,
    while records at ``end`` are excluded.
    """

    if start >= end:
        raise ValueError("start must be earlier than end")
    if window_seconds <= 0:
        raise ValueError("window_seconds must be greater than zero")
    if subwindow_seconds <= 0:
        raise ValueError("subwindow_seconds must be greater than zero")

    start_epoch = _utc_epoch(start)
    duration_seconds = (end - start).total_seconds()

    statement = (
        select(TrafficRecord)
        .where(
            TrafficRecord.captured_at >= start,
            TrafficRecord.captured_at < end,
        )
        .order_by(TrafficRecord.captured_at.asc(), TrafficRecord.id.asc())
        .execution_options(yield_per=1000)
    )
    if source_ip is not None:
        statement = statement.where(TrafficRecord.source_ip == source_ip)

    accumulators: dict[tuple[str, int], _Accumulator] = {}

    for packet in session.scalars(statement):
        packet_epoch = _utc_epoch(packet.captured_at)
        window_index = int((packet_epoch - start_epoch) // window_seconds)
        key = (packet.source_ip, window_index)

        window_offset = window_index * window_seconds
        window_length = min(window_seconds, duration_seconds - window_offset)
        within_window = max(0.0, packet_epoch - (start_epoch + window_offset))
        subwindow_index = min(
            int(within_window // subwindow_seconds),
            max(0, math.ceil(window_length / subwindow_seconds) - 1),
        )

        accumulator = accumulators.setdefault(key, _Accumulator())
        accumulator.add(packet, subwindow_index)

    vectors: list[TrafficFeatureVector] = []

    for (ip, window_index), values in sorted(
        accumulators.items(),
        key=lambda item: (item[0][1], item[0][0]),
    ):
        window_offset = window_index * window_seconds
        window_start = start + timedelta(seconds=window_offset)
        window_end = min(
            window_start + timedelta(seconds=window_seconds),
            end,
        )
        actual_window_length = max(
            (window_end - window_start).total_seconds(),
            1e-9,
        )

        count = values.packet_count
        mean_size = values.packet_size_sum / count
        size_variance = max(
            0.0,
            values.packet_size_squared_sum / count - mean_size**2,
        )

        subwindow_count = max(
            1,
            math.ceil(actual_window_length / subwindow_seconds),
        )
        subwindow_sum = sum(values.bytes_by_subwindow.values())
        subwindow_squared_sum = sum(
            byte_count**2 for byte_count in values.bytes_by_subwindow.values()
        )
        mean_subwindow_bytes = subwindow_sum / subwindow_count
        subwindow_variance = max(
            0.0,
            subwindow_squared_sum / subwindow_count
            - mean_subwindow_bytes**2,
        )

        vectors.append(
            TrafficFeatureVector(
                source_ip=ip,
                window_start=window_start,
                window_end=window_end,
                packet_rate=count / actual_window_length,
                unique_destination_ports=len(values.destination_ports),
                syn_count=values.syn_count,
                syn_ack_count=values.syn_ack_count,
                ack_count=values.ack_count,
                rst_count=values.rst_count,
                connection_attempts=values.connection_attempts,
                mean_packet_size=mean_size,
                packet_size_stddev=math.sqrt(size_variance),
                total_bytes=values.total_bytes,
                bytes_per_subwindow_stddev=math.sqrt(subwindow_variance),
            )
        )

    return vectors


def feature_vectors_to_frame(
    vectors: Iterable[TrafficFeatureVector],
) -> pd.DataFrame:
    """Convert feature vectors to a stable-column Pandas DataFrame."""

    return pd.DataFrame(
        [vector.to_record() for vector in vectors],
        columns=FRAME_COLUMNS,
    )