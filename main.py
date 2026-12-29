"""Command-line runner for the TCP Sentinel packet-capture module."""

from __future__ import annotations

import argparse
import logging
import time
from collections.abc import Callable

from capture.packet_capture import CaptureError, PacketCaptureEngine
from capture.packet_parser import PacketMetadata


def build_parser() -> argparse.ArgumentParser:
    """Create the command-line options for a local authorized capture."""

    parser = argparse.ArgumentParser(
        description="Capture TCP packet metadata on an authorized interface."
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
        help="Maximum metadata records buffered before new records are dropped.",
    )
    parser.add_argument(
        "--show-packets",
        action="store_true",
        help="Print each metadata record. High-volume interfaces can produce a lot of output.",
    )
    return parser


def run_capture(
    interface: str,
    *,
    queue_capacity: int = 4096,
    show_packets: bool = False,
    packet_writer: Callable[[PacketMetadata], None] | None = None,
) -> None:
    """Run capture until Ctrl+C, periodically printing health counters."""

    writer = packet_writer or (lambda metadata: print(metadata) if show_packets else None)
    engine = PacketCaptureEngine(
        interface=interface,
        on_packet=writer,
        queue_capacity=queue_capacity,
    )
    engine.start()
    logging.info("Monitoring TCP metadata on %s; press Ctrl+C to stop", interface)
    try:
        while True:
            time.sleep(5)
            logging.info("Capture counters: %s", engine.stats)
    except KeyboardInterrupt:
        logging.info("Shutdown requested; draining queued metadata")
    finally:
        engine.stop()
    logging.info("Final capture counters: %s", engine.stats)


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
    except (CaptureError, ValueError) as exc:
        logging.error("Capture could not start: %s", exc)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

