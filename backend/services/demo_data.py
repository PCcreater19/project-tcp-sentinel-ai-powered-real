from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from backend.schemas.alerts import AlertCreate
from backend.services.alert_service import create_alert
from database.models import DetectionEvent, SystemConfiguration, TrafficRecord


DEMO_SEED_KEY = "tcp_sentinel_demo_data_seeded"


@dataclass(frozen=True, slots=True)
class DemoSeedResult:
    """Counts describing whether and what the seed function inserted."""

    created: bool
    traffic_records: int = 0
    alerts: int = 0
    detection_events: int = 0


def seed_demo_data(
    session: Session,
    *,
    now: datetime,
    random_seed: int = 7,
) -> DemoSeedResult:
    """Insert deterministic, documentation-address demo data once.

    Calling this again after the transaction commits returns ``created=False``
    and leaves the existing records untouched.
    """

    if session.get(SystemConfiguration, DEMO_SEED_KEY) is not None:
        return DemoSeedResult(created=False)

    rng = random.Random(random_seed)
    records: list[TrafficRecord] = []

    normal_sources = ["192.0.2.10", "192.0.2.11", "192.0.2.12"]
    normal_destinations = ["198.51.100.10", "198.51.100.11", "198.51.100.12"]
    normal_ports = [53, 80, 443]
    normal_flags = ["S", "SA", "A", "PA", "FA", "R"]

    # Spread ordinary-looking metadata over the last two hours.
    for _ in range(120):
        records.append(
            TrafficRecord(
                captured_at=now - timedelta(seconds=rng.randint(0, 7200)),
                source_ip=rng.choice(normal_sources),
                destination_ip=rng.choice(normal_destinations),
                source_port=rng.randint(49152, 65535),
                destination_port=rng.choice(normal_ports),
                tcp_flags=rng.choice(normal_flags),
                packet_size=rng.randint(60, 1400),
            )
        )

    # Many destination ports in a short time window. This is an indicator
    # scenario for the dashboard, not a claim of a confirmed attack.
    scan_source = "192.0.2.80"
    scan_destination = "203.0.113.10"
    scan_ports = [
        21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
        3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017,
    ]

    for index, destination_port in enumerate(scan_ports):
        records.append(
            TrafficRecord(
                captured_at=now - timedelta(seconds=45 - index * 2),
                source_ip=scan_source,
                destination_ip=scan_destination,
                source_port=52000 + index,
                destination_port=destination_port,
                tcp_flags="S",
                packet_size=60,
            )
        )

    # A separate synthetic SYN-rate indicator scenario.
    syn_source = "192.0.2.90"
    syn_destination = "203.0.113.20"

    for index in range(60):
        records.append(
            TrafficRecord(
                captured_at=now - timedelta(seconds=12 - (index % 12)),
                source_ip=syn_source,
                destination_ip=syn_destination,
                source_port=53000 + index,
                destination_port=443,
                tcp_flags="S",
                packet_size=60,
            )
        )

    session.add_all(records)
    session.flush()

    scan_alert = create_alert(
        session,
        AlertCreate(
            source_ip=scan_source,
            destination_ip=scan_destination,
            category="port_scan_indicator",
            severity="medium",
            risk_score=48,
            description=(
                "Several destination ports were contacted in a short window. "
                "This is a port-scan indicator, not a confirmed attack."
            ),
            evidence={
                "window_seconds": 60,
                "unique_destination_ports": len(scan_ports),
                "destination_ports": scan_ports,
                "synthetic": True,
            },
        ),
    )

    syn_alert = create_alert(
        session,
        AlertCreate(
            source_ip=syn_source,
            destination_ip=syn_destination,
            category="syn_rate_indicator",
            severity="high",
            risk_score=72,
            description=(
                "Synthetic traffic contains an elevated SYN count. "
                "This is a rate indicator, not a confirmed attack."
            ),
            evidence={
                "window_seconds": 12,
                "syn_packets": 60,
                "synthetic": True,
            },
        ),
    )

    session.add_all(
        [
            DetectionEvent(
                source_ip=scan_source,
                destination_ip=scan_destination,
                category="port_scan_indicator",
                detector="synthetic_demo",
                confidence=0.76,
                evidence={
                    "window_seconds": 60,
                    "unique_destination_ports": len(scan_ports),
                    "synthetic": True,
                },
                alert_id=scan_alert.alert_id,
            ),
            DetectionEvent(
                source_ip=syn_source,
                destination_ip=syn_destination,
                category="syn_rate_indicator",
                detector="synthetic_demo",
                confidence=0.82,
                evidence={
                    "window_seconds": 12,
                    "syn_packets": 60,
                    "synthetic": True,
                },
                alert_id=syn_alert.alert_id,
            ),
        ]
    )

    session.add(
        SystemConfiguration(
            key=DEMO_SEED_KEY,
            value={"seeded_at": now.isoformat(), "random_seed": random_seed},
        )
    )

    return DemoSeedResult(
        created=True,
        traffic_records=len(records),
        alerts=2,
        detection_events=2,
    )