"""Persist parsed TCP metadata and consume it from a capture queue."""

from datetime import datetime, timezone
from ipaddress import ip_address
from queue import Empty, Queue
from typing import Iterable, Protocol

from sqlalchemy.orm import Session

from database.database import Database
from database.models import TrafficRecord

from dataclasses import dataclass
from threading import Lock
from time import monotonic

from detection.traffic_analyzer import TrafficAnalyzer
from backend.services.detection_service import persist_detection_events
from detection.pipeline import DetectionPipeline, DetectionResult

class PacketMetadataLike(Protocol):
    """Fields the capture parser must provide."""

    timestamp: datetime
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    tcp_flags: str
    packet_size: int
    protocol: str


def _validate_ip(value: str, field_name: str) -> str:
    """Validate and normalize an IPv4 or IPv6 address."""
    try:
        return str(ip_address(value))
    except ValueError as error:
        raise ValueError(f"{field_name} must be a valid IP address") from error


def _validate_port(value: int, field_name: str) -> int:
    """Ensure a port is an integer in the TCP port range."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer")
    if not 0 <= value <= 65535:
        raise ValueError(f"{field_name} must be between 0 and 65535")
    return value


def to_traffic_record(packet: PacketMetadataLike) -> TrafficRecord:
    """Build a validated database record from parsed packet metadata."""
    if not isinstance(packet.timestamp, datetime):
        raise ValueError("timestamp must be a datetime")

    captured_at = packet.timestamp
    if captured_at.tzinfo is None:
        captured_at = captured_at.replace(tzinfo=timezone.utc)
    else:
        captured_at = captured_at.astimezone(timezone.utc)

    protocol = packet.protocol.strip().upper()
    if protocol != "TCP":
        raise ValueError("only TCP metadata can be stored")

    if isinstance(packet.packet_size, bool) or not isinstance(packet.packet_size, int):
        raise ValueError("packet_size must be an integer")
    if packet.packet_size < 0:
        raise ValueError("packet_size cannot be negative")

    flags = packet.tcp_flags.strip().upper()
    if len(flags) > 12:
        raise ValueError("tcp_flags is too long")

    return TrafficRecord(
        captured_at=captured_at,
        source_ip=_validate_ip(packet.source_ip, "source_ip"),
        destination_ip=_validate_ip(packet.destination_ip, "destination_ip"),
        source_port=_validate_port(packet.source_port, "source_port"),
        destination_port=_validate_port(
            packet.destination_port,
            "destination_port",
        ),
        tcp_flags=flags,
        packet_size=packet.packet_size,
        protocol=protocol,
    )


def persist_captured_packets(
    session: Session,
    packets: Iterable[PacketMetadataLike],
) -> list[TrafficRecord]:
    """Add a group of packet records to the current transaction."""
    records = [to_traffic_record(packet) for packet in packets]
    if records:
        session.add_all(records)
        session.flush()
    return records


def persist_captured_packet(
    session: Session,
    packet: PacketMetadataLike,
) -> TrafficRecord:
    """Add one packet's metadata to the current transaction."""
    return persist_captured_packets(session, [packet])[0]


def persist_packet_batch(
    database: Database,
    packets: Iterable[PacketMetadataLike],
) -> int:
    """Persist a batch and commit it as one transaction."""
    packet_list = list(packets)
    if not packet_list:
        return 0

    with database.session_scope() as session:
        records = persist_captured_packets(session, packet_list)

    return len(records)


def consume_next_batch(
    metadata_queue: Queue[PacketMetadataLike],
    database: Database,
    *,
    batch_size: int = 100,
    wait_timeout: float = 0.25,
) -> int:
    """Read and persist one queue batch; return the number stored."""
    if not 1 <= batch_size <= 1000:
        raise ValueError("batch_size must be between 1 and 1000")
    if wait_timeout <= 0:
        raise ValueError("wait_timeout must be greater than zero")

    try:
        batch = [metadata_queue.get(timeout=wait_timeout)]
    except Empty:
        return 0

    try:
        while len(batch) < batch_size:
            try:
                batch.append(metadata_queue.get_nowait())
            except Empty:
                break

        return persist_packet_batch(database, batch)
    finally:
        # Pair every successful get() with task_done(), including on errors.
        for _ in batch:
            metadata_queue.task_done()

@dataclass(frozen=True, slots=True)
class IngestionStats:
    """Snapshot of database sink activity."""

    packets_persisted: int
    batches_persisted: int
    pending_packets: int
    failed_batches: int
    detection_events_persisted: int = 0
    pending_detection_events: int = 0
    failed_detection_batches: int = 0

class DatabasePacketSink:
    """Analyze metadata and persist it in bounded database batches."""

    def __init__(
        self,
        database: Database,
        *,
        batch_size: int = 100,
        flush_interval_seconds: float = 1.0,
        analyzer: TrafficAnalyzer | None = None,
        detection_pipeline: DetectionPipeline | None = None,
    ) -> None:
        if not 1 <= batch_size <= 1000:
            raise ValueError("batch_size must be between 1 and 1000")
        if flush_interval_seconds <= 0:
            raise ValueError("flush_interval_seconds must be greater than zero")

        self._database = database
        self._batch_size = batch_size
        self._flush_interval_seconds = flush_interval_seconds
        self._analyzer = analyzer or TrafficAnalyzer()
        self._pending: list[PacketMetadataLike] = []
        self._last_flush_at = monotonic()
        self._lock = Lock()
        self._packets_persisted = 0
        self._batches_persisted = 0
        self._failed_batches = 0
        self._detection_pipeline = detection_pipeline or DetectionPipeline()
        self._pending_detections: list[DetectionResult] = []
        self._detection_events_persisted = 0
        self._failed_detection_batches = 0

    def __call__(self, packet: PacketMetadataLike) -> None:
        """Analyze one record, detect indicators, and buffer it for storage."""
        with self._lock:
            # Retry an earlier failed event write before accepting more work.
            if self._pending_detections:
                self._flush_detection_events_locked()

            if len(self._pending) >= self._batch_size:
                self._flush_locked()

            snapshot = self._analyzer.record_packet(packet)
            self._pending.append(packet)

            if snapshot is not None:
                self._pending_detections.extend(
                    self._detection_pipeline.evaluate(snapshot)
                )
                self._flush_detection_events_locked()

            elapsed = monotonic() - self._last_flush_at
            if (
                len(self._pending) >= self._batch_size
                or elapsed >= self._flush_interval_seconds
            ):
                self._flush_locked()

    def flush(self) -> None:
        """Persist remaining detection events and traffic records."""
        with self._lock:
            self._flush_detection_events_locked()
            self._flush_locked()

    @property
    def analyzer(self) -> TrafficAnalyzer:
        """Expose the thread-safe analyzer for read-only snapshots."""
        return self._analyzer

    @property
    def stats(self) -> IngestionStats:
        """Return a thread-safe snapshot of sink counters."""
        with self._lock:
            return IngestionStats(
                packets_persisted=self._packets_persisted,
                batches_persisted=self._batches_persisted,
                pending_packets=len(self._pending),
                failed_batches=self._failed_batches,
                detection_events_persisted=(
                    self._detection_events_persisted
                ),
                pending_detection_events=len(self._pending_detections),
                failed_detection_batches=self._failed_detection_batches,
            )

    def _flush_locked(self) -> None:
        """Persist pending records and retain them if the write fails."""
        if not self._pending:
            return

        try:
            written = persist_packet_batch(self._database, self._pending)
        except Exception:
            self._failed_batches += 1
            raise

        self._pending.clear()
        self._packets_persisted += written
        self._batches_persisted += 1
        self._last_flush_at = monotonic()

    def _flush_detection_events_locked(self) -> None:
        """Persist pending indicators and retain them if the write fails."""
        if not self._pending_detections:
            return

        try:
            written = persist_detection_events(
                self._database,
                self._pending_detections,
            )
        except Exception:
            self._failed_detection_batches += 1
            raise

        self._detection_events_persisted += written
        self._pending_detections.clear()