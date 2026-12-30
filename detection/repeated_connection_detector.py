"""Rule-based detection of repeated TCP SYN attempts to one port."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from detection.models import DetectionIndicator
from detection.traffic_analyzer import TrafficWindowSnapshot


@dataclass(frozen=True, slots=True)
class RepeatedConnectionConfig:
    """Thresholds for repeated attempts to one destination port."""

    min_syn_attempts_to_port: int = 10
    cooldown_seconds: int = 60
    max_tracked_source_ports: int = 10_000

    def __post_init__(self) -> None:
        if self.min_syn_attempts_to_port < 2:
            raise ValueError("min_syn_attempts_to_port must be at least 2")
        if self.cooldown_seconds < 0:
            raise ValueError("cooldown_seconds cannot be negative")
        if self.max_tracked_source_ports < 1:
            raise ValueError("max_tracked_source_ports must be at least 1")


class RepeatedConnectionDetector:
    """Flag repeated SYN-only attempts to a destination port."""

    def __init__(
        self,
        config: RepeatedConnectionConfig | None = None,
    ) -> None:
        self.config = config or RepeatedConnectionConfig()
        self._last_emitted: dict[tuple[str, int], datetime] = {}

    def detect(
        self,
        snapshot: TrafficWindowSnapshot,
    ) -> DetectionIndicator | None:
        """Return an indicator when one port's SYN threshold is reached."""
        if not snapshot.syn_attempts_by_destination_port:
            return None

        destination_port, attempts = (
            snapshot.syn_attempts_by_destination_port[0]
        )
        if attempts < self.config.min_syn_attempts_to_port:
            return None

        observed_at = snapshot.window_end
        if observed_at.tzinfo is None:
            observed_at = observed_at.replace(tzinfo=timezone.utc)
        else:
            observed_at = observed_at.astimezone(timezone.utc)

        source_port_key = (snapshot.source_ip, destination_port)
        previous = self._last_emitted.get(source_port_key)
        if previous is not None:
            elapsed = (observed_at - previous).total_seconds()
            if elapsed < self.config.cooldown_seconds:
                return None

        if (
            source_port_key not in self._last_emitted
            and len(self._last_emitted)
            >= self.config.max_tracked_source_ports
        ):
            oldest_key = min(
                self._last_emitted,
                key=self._last_emitted.get,
            )
            del self._last_emitted[oldest_key]

        self._last_emitted[source_port_key] = observed_at

        ratio = attempts / self.config.min_syn_attempts_to_port
        confidence = min(0.95, 0.65 + 0.1 * min(ratio, 3.0))

        return DetectionIndicator(
            category="repeated_connection_indicator",
            source_ip=snapshot.source_ip,
            observed_at=observed_at,
            confidence=round(confidence, 3),
            description=(
                f"Repeated TCP SYN attempts to destination port "
                f"{destination_port} were observed. Retries can be benign; "
                "review the surrounding traffic before classifying."
            ),
            evidence={
                "destination_port": destination_port,
                "syn_attempts_to_destination_port": attempts,
                "total_syn_attempts": snapshot.syn_count,
                "unique_destination_ports": (
                    snapshot.unique_destination_ports
                ),
                "window_start": snapshot.window_start.isoformat(),
                "window_end": snapshot.window_end.isoformat(),
                "threshold": self.config.min_syn_attempts_to_port,
            },
        )