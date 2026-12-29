"""Rule-based detection of potential TCP port scanning."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timezone

from detection.models import DetectionIndicator
from detection.traffic_analyzer import TrafficWindowSnapshot


@dataclass(frozen=True, slots=True)
class PortScanConfig:
    """Thresholds for a potential port-scan indicator."""

    min_unique_destination_ports: int = 20
    min_syn_attempts: int = 15
    cooldown_seconds: int = 60
    max_tracked_sources: int = 10_000

    def __post_init__(self) -> None:
        if self.min_unique_destination_ports < 2:
            raise ValueError("min_unique_destination_ports must be at least 2")
        if self.min_syn_attempts < 1:
            raise ValueError("min_syn_attempts must be at least 1")
        if self.cooldown_seconds < 0:
            raise ValueError("cooldown_seconds cannot be negative")
        if self.max_tracked_sources < 1:
            raise ValueError("max_tracked_sources must be at least 1")


class PortScanDetector:
    """Flag source windows with many destination ports and SYN attempts."""

    def __init__(self, config: PortScanConfig | None = None) -> None:
        self.config = config or PortScanConfig()
        self._last_emitted: dict[str, object] = {}

    def detect(
        self,
        snapshot: TrafficWindowSnapshot,
    ) -> DetectionIndicator | None:
        """Return an indicator when both configured thresholds are reached."""
        if (
            snapshot.unique_destination_ports
            < self.config.min_unique_destination_ports
            or snapshot.syn_count < self.config.min_syn_attempts
        ):
            return None

        observed_at = snapshot.window_end
        if observed_at.tzinfo is None:
            observed_at = observed_at.replace(tzinfo=timezone.utc)
        else:
            observed_at = observed_at.astimezone(timezone.utc)

        previous = self._last_emitted.get(snapshot.source_ip)
        if previous is not None:
            elapsed = (observed_at - previous).total_seconds()
            if elapsed < self.config.cooldown_seconds:
                return None

        if (
            snapshot.source_ip not in self._last_emitted
            and len(self._last_emitted) >= self.config.max_tracked_sources
        ):
            oldest_source = min(
                self._last_emitted,
                key=self._last_emitted.get,
            )
            del self._last_emitted[oldest_source]

        self._last_emitted[snapshot.source_ip] = observed_at

        port_ratio = (
            snapshot.unique_destination_ports
            / self.config.min_unique_destination_ports
        )
        syn_ratio = snapshot.syn_count / self.config.min_syn_attempts
        confidence = min(
            0.95,
            0.5
            + 0.1 * min(port_ratio, 2.0)
            + 0.1 * min(syn_ratio, 2.0),
        )

        return DetectionIndicator(
            category="port_scan_indicator",
            source_ip=snapshot.source_ip,
            observed_at=observed_at,
            confidence=round(confidence, 3),
            description=(
                "Observed TCP SYN attempts across many destination ports. "
                "This is a potential port-scan indicator for analyst review."
            ),
            evidence={
                "window_start": snapshot.window_start.isoformat(),
                "window_end": snapshot.window_end.isoformat(),
                "packet_count": snapshot.packet_count,
                "syn_attempts": snapshot.syn_count,
                "unique_destination_ports": (
                    snapshot.unique_destination_ports
                ),
                "destination_port_sample": list(
                    snapshot.destination_ports[:25]
                ),
                "thresholds": {
                    "min_unique_destination_ports": (
                        self.config.min_unique_destination_ports
                    ),
                    "min_syn_attempts": self.config.min_syn_attempts,
                },
            },
        )