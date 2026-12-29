"""Bounded, metadata-only TCP capture using Scapy's AsyncSniffer."""

from __future__ import annotations

import logging
import queue
import threading
from collections.abc import Callable
from dataclasses import dataclass

from scapy.sendrecv import AsyncSniffer

from capture.interface_manager import InterfaceManager
from capture.packet_parser import PacketMetadata, parse_tcp_packet

logger = logging.getLogger(__name__)


class CaptureError(RuntimeError):
    """Raised when capture cannot be started or stopped cleanly."""


@dataclass(frozen=True, slots=True)
class CaptureStats:
    """Counters that help operators see overload and processing failures."""

    metadata_parsed: int
    metadata_queued: int
    queue_drops: int
    parse_errors: int
    sink_errors: int


class PacketCaptureEngine:
    """Capture TCP packets and forward metadata to a caller-provided sink.

    Scapy's capture callback only parses metadata and writes to a bounded
    queue. The consumer callback runs on a worker thread so database or API
    work cannot block packet capture. If the queue fills, records are dropped
    and counted instead of allowing unbounded memory growth.
    """

    def __init__(
        self,
        interface: str,
        on_packet: Callable[[PacketMetadata], None],
        *,
        queue_capacity: int = 4096,
        bpf_filter: str = "tcp",
        interface_manager: InterfaceManager | None = None,
    ) -> None:
        if queue_capacity < 1:
            raise ValueError("queue_capacity must be at least 1")
        if not bpf_filter.strip():
            raise ValueError("bpf_filter cannot be empty")

        self.interface = interface
        self.on_packet = on_packet
        self.bpf_filter = bpf_filter
        self._interface_manager = interface_manager or InterfaceManager()
        self._queue: queue.Queue[PacketMetadata] = queue.Queue(
            maxsize=queue_capacity
        )
        self._worker_stop = threading.Event()
        self._worker: threading.Thread | None = None
        self._sniffer: AsyncSniffer | None = None
        self._counter_lock = threading.Lock()
        self._counters = {
            "metadata_parsed": 0,
            "metadata_queued": 0,
            "queue_drops": 0,
            "parse_errors": 0,
            "sink_errors": 0,
        }

    @property
    def stats(self) -> CaptureStats:
        """Take a thread-safe snapshot of capture and processing counters."""

        with self._counter_lock:
            return CaptureStats(**self._counters)

    def start(self) -> None:
        """Start the consumer and begin capture on the configured interface."""

        if self._worker is not None and self._worker.is_alive():
            raise CaptureError("Packet capture is already running")

        self.interface = self._interface_manager.validate(self.interface)
        self._worker_stop.clear()
        self._worker = threading.Thread(
            target=self._consume,
            name="tcp-sentinel-packet-consumer",
            daemon=True,
        )
        self._worker.start()

        try:
            self._sniffer = AsyncSniffer(
                iface=self.interface,
                filter=self.bpf_filter,
                prn=self._handle_packet,
                store=False,
            )
            self._sniffer.start()
        except Exception as exc:
            self._worker_stop.set()
            self._worker.join(timeout=2)
            self._worker = None
            self._sniffer = None
            raise CaptureError(
                f"Could not start TCP capture on interface {self.interface!r}. "
                "Check capture permissions and packet-capture driver setup."
            ) from exc
        logger.info("TCP metadata capture started on interface %s", self.interface)

    def stop(self) -> None:
        """Stop capture and drain already queued metadata before returning."""

        sniffer = self._sniffer
        if sniffer is not None and getattr(sniffer, "running", False):
            try:
                sniffer.stop(join=True)
            except Exception as exc:
                logger.exception("Error while stopping the Scapy sniffer")
                raise CaptureError("Could not stop packet capture cleanly") from exc
        self._sniffer = None

        self._worker_stop.set()
        worker = self._worker
        if worker is not None:
            worker.join()
        self._worker = None
        logger.info("TCP metadata capture stopped on interface %s", self.interface)

    def _handle_packet(self, packet: object) -> None:
        """Parse one Scapy packet and enqueue metadata without blocking."""

        try:
            metadata = parse_tcp_packet(packet)
        except (TypeError, ValueError):
            with self._counter_lock:
                self._counters["parse_errors"] += 1
            logger.debug("Skipped packet with invalid TCP/IP metadata", exc_info=True)
            return

        if metadata is None:
            return

        with self._counter_lock:
            self._counters["metadata_parsed"] += 1

        try:
            self._queue.put_nowait(metadata)
        except queue.Full:
            with self._counter_lock:
                self._counters["queue_drops"] += 1
            return

        with self._counter_lock:
            self._counters["metadata_queued"] += 1

    def _consume(self) -> None:
        """Deliver queued records to the sink until stopped and drained."""

        while not self._worker_stop.is_set() or not self._queue.empty():
            try:
                metadata = self._queue.get(timeout=0.1)
            except queue.Empty:
                continue
            try:
                self.on_packet(metadata)
            except Exception:
                with self._counter_lock:
                    self._counters["sink_errors"] += 1
                logger.exception("Packet metadata sink failed")
            finally:
                self._queue.task_done()

    def __enter__(self) -> PacketCaptureEngine:
        self.start()
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.stop()

