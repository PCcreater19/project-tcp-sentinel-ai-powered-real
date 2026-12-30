"""Command-line runner for TCP capture and database ingestion."""

from __future__ import annotations

import argparse
import logging
import time
from collections.abc import Callable

from sqlalchemy.exc import SQLAlchemyError

from backend.services.capture_ingestion import DatabasePacketSink
from capture.packet_capture import CaptureError, PacketCaptureEngine
from capture.packet_parser import PacketMetadata
from database.database import Database

from datetime import datetime, timezone
from backend.services.capture_ingestion import DatabasePacketSink
from backend.services.detection_config_service import (
    build_detection_pipeline,
    get_detection_config,
)
def build_parser() -> argparse.ArgumentParser:
    """Create command-line options for an authorized local capture."""
    parser = argparse.ArgumentParser(
        description="Capture TCP metadata and store it in the local database."
    )
    parser.add_argument(
        "--interface",
        required=True,
        help="Interface name reported by Scapy (for example, Ethernet or eth0).",
    )
    parser.add_argument(
        "--queue-capacity",
        type=int,
        default=4096,
        help="Maximum capture records buffered before new records are dropped.",
    )
    parser.add_argument(
        "--show-packets",
        action="store_true",
        help="Print each metadata record. This can produce a lot of output.",
    )
    return parser


def run_capture(
    interface: str,
    *,
    queue_capacity: int = 4096,
    show_packets: bool = False,
    packet_writer: Callable[[PacketMetadata], None] | None = None,
) -> None:
    """Capture metadata, persist it in batches, and drain on shutdown."""
    database = Database()

    try:
        database.create_schema()
        sink = DatabasePacketSink(database)
        

        def write_packet(metadata: PacketMetadata) -> None:
            sink(metadata)
            if show_packets:
                print(metadata)
            if packet_writer is not None:
                packet_writer(metadata)

        engine = PacketCaptureEngine(
            interface=interface,
            on_packet=write_packet,
            queue_capacity=queue_capacity,
        )

        engine.start()
        logging.info(
            "Monitoring TCP metadata on %s; press Ctrl+C to stop",
            interface,
        )

        try:
            while True:
                time.sleep(5)
                logging.info("Capture counters: %s", engine.stats)
                logging.info("Database ingestion: %s", sink.stats)

                now = datetime.now(timezone.utc)
                for source in sink.analyzer.snapshots(as_of=now)[:5]:
                    logging.info(
                        (
                            "Traffic window source=%s packets=%d pps=%.4f "
                            "bytes=%d SYN=%d SYN_ACK=%d RST=%d unique_ports=%d"
                        ),
                        source.source_ip,
                        source.packet_count,
                        source.packets_per_second,
                        source.bytes_total,
                        source.syn_count,
                        source.syn_ack_count,
                        source.rst_count,
                        source.unique_destination_ports,
                    )
        except KeyboardInterrupt:
            logging.info("Shutdown requested; draining queued metadata")
        finally:
            try:
                engine.stop()
            finally:
                sink.flush()

        logging.info("Final capture counters: %s", engine.stats)
        logging.info("Final database ingestion: %s", sink.stats)
    finally:
        database.close()



def main() -> int:
    """Parse options, configure logging, and start local capture."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    args = build_parser().parse_args()

    try:
        run_capture(
            args.interface,
            queue_capacity=args.queue_capacity,
            show_packets=args.show_packets,
        )
    except (CaptureError, ValueError, SQLAlchemyError) as exc:
        logging.error("Capture or database ingestion failed: %s", exc)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())