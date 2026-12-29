"""Rule-based detection of short TCP traffic bursts."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from detection.models import DetectionIndicator
from detection.traffic_analyzer import TrafficWindowSnapshot


@dataclass(frozen=True, slots=True)
class BurstDetectorConfig:
    """Thresholds for a short packet and SYN burst."""

    min_peak_packets_per_second: float = 25.0
    min_peak_syn_per_second: float = 5.0
    cooldown_seconds: int = 60
    max_tracked_sources: int = 10_000

    def __post_init__(self) -> None:
        if self.min_peak_packets_per_second <= 0:
            raise ValueError("min_peak_packets_per_second must be greater than 0")
        if self.min_peak_syn_per_second <= 0:
            raise ValueError("min_peak_syn_per_second must be greater than 0")
        if self.cooldown_seconds < 0:
            raise ValueError("cooldown_seconds cannot be negative")
        if self.max_tracked_sources < 1:
            raise ValueError("max_tracked_sources must be at least 1")


class ConnectionBurstDetector:
    """Flag high one-second packet and SYN rates for analyst review."""

    def __init__(self, config: BurstDetectorConfig | None = None) -> None:
        self.config = config or BurstDetectorConfig()
        self._last_emitted: dict[str, datetime] = {}

    def detect(
        self,
        snapshot: TrafficWindowSnapshot,
    ) -> DetectionIndicator | None:
        """Return an indicator when both peak-rate thresholds are reached."""
        if (
            snapshot.peak_packets_per_second
            < self.config.min_peak_packets_per_second
            or snapshot.peak_syn_per_second
            < self.config.min_peak_syn_per_second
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

        packet_ratio = (
            snapshot.peak_packets_per_second
            / self.config.min_peak_packets_per_second
        )
        syn_ratio = (
            snapshot.peak_syn_per_second
            / self.config.min_peak_syn_per_second
        )
        confidence = min(
            0.95,
            0.5
            + 0.1 * min(packet_ratio, 2.0)
            + 0.1 * min(syn_ratio, 2.0),
        )

        return DetectionIndicator(
            category="connection_burst_indicator",
            source_ip=snapshot.source_ip,
            observed_at=observed_at,
            confidence=round(confidence, 3),
            description=(
                "Observed a short burst of TCP packets and SYN attempts. "
                "Review the traffic context; this is not a confirmed attack."
            ),
            evidence={
                "window_start": snapshot.window_start.isoformat(),
                "window_end": snapshot.window_end.isoformat(),
                "peak_second": (
                    snapshot.peak_second.isoformat()
                    if snapshot.peak_second is not None
                    else None
                ),
                "peak_packets_per_second": (
                    snapshot.peak_packets_per_second
                ),
                "peak_syn_per_second": snapshot.peak_syn_per_second,
                "window_packet_count": snapshot.packet_count,
                "window_syn_attempts": snapshot.syn_count,
                "thresholds": {
                    "min_peak_packets_per_second": (
                        self.config.min_peak_packets_per_second
                    ),
                    "min_peak_syn_per_second": (
                        self.config.min_peak_syn_per_second
                    ),
                },
            },
        )