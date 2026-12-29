"""Rule-based detection of unusually high TCP SYN attempt rates."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timezone

from detection.models import DetectionIndicator
from detection.traffic_analyzer import TrafficWindowSnapshot


@dataclass(frozen=True, slots=True)
class SynDetectorConfig:
    """Thresholds for a high SYN-rate indicator."""

    min_syn_attempts: int = 30
    min_syn_rate_per_second: float = 0.5
    cooldown_seconds: int = 60
    max_tracked_sources: int = 10_000

    def __post_init__(self) -> None:
        if self.min_syn_attempts < 1:
            raise ValueError("min_syn_attempts must be at least 1")
        if self.min_syn_rate_per_second <= 0:
            raise ValueError("min_syn_rate_per_second must be greater than 0")
        if self.cooldown_seconds < 0:
            raise ValueError("cooldown_seconds cannot be negative")
        if self.max_tracked_sources < 1:
            raise ValueError("max_tracked_sources must be at least 1")


class SynRateDetector:
    """Flag a source with a high rate of SYN-only TCP attempts."""

    def __init__(self, config: SynDetectorConfig | None = None) -> None:
        self.config = config or SynDetectorConfig()
        self._last_emitted: dict[str, object] = {}

    def detect(
        self,
        snapshot: TrafficWindowSnapshot,
    ) -> DetectionIndicator | None:
        """Return an indicator when both SYN thresholds are reached."""
        window_seconds = (
            snapshot.window_end - snapshot.window_start
        ).total_seconds()
        if window_seconds <= 0:
            return None

        syn_rate = snapshot.syn_count / window_seconds
        if (
            snapshot.syn_count < self.config.min_syn_attempts
            or syn_rate < self.config.min_syn_rate_per_second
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

        rate_ratio = syn_rate / self.config.min_syn_rate_per_second
        confidence = min(0.95, 0.65 + 0.1 * min(rate_ratio, 3.0))

        return DetectionIndicator(
            category="syn_rate_indicator",
            source_ip=snapshot.source_ip,
            observed_at=observed_at,
            confidence=round(confidence, 3),
            description=(
                "Observed a high rate of TCP SYN-only attempts from one "
                "source. Review the traffic context; this is not a confirmed "
                "attack."
            ),
            evidence={
                "window_start": snapshot.window_start.isoformat(),
                "window_end": snapshot.window_end.isoformat(),
                "window_seconds": round(window_seconds, 3),
                "syn_attempts": snapshot.syn_count,
                "syn_rate_per_second": round(syn_rate, 4),
                "syn_ack_packets_observed": snapshot.syn_ack_count,
                "ack_packets_observed": snapshot.ack_count,
                "rst_packets_observed": snapshot.rst_count,
                "visibility_note": (
                    "Flag counts depend on capture point and traffic "
                    "direction; they do not establish connection outcomes."
                ),
                "thresholds": {
                    "min_syn_attempts": self.config.min_syn_attempts,
                    "min_syn_rate_per_second": (
                        self.config.min_syn_rate_per_second
                    ),
                },
            },
        )