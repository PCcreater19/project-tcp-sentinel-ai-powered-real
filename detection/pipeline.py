"""Run rule detectors against rolling traffic snapshots."""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol

from detection.burst_detector import ConnectionBurstDetector
from detection.models import DetectionIndicator
from detection.port_scan_detector import PortScanDetector
from detection.repeated_connection_detector import RepeatedConnectionDetector
from detection.syn_detector import SynRateDetector
from detection.traffic_analyzer import TrafficWindowSnapshot


class SnapshotDetector(Protocol):
    """Interface implemented by each rule detector."""

    def detect(
        self,
        snapshot: TrafficWindowSnapshot,
    ) -> DetectionIndicator | None:
        """Return an indicator or None if its rule did not trigger."""


@dataclass(frozen=True, slots=True)
class DetectionResult:
    """An indicator together with the detector that produced it."""

    detector_name: str
    indicator: DetectionIndicator


class DetectionPipeline:
    """Evaluate configured detectors against each source snapshot."""

    def __init__(
        self,
        detectors: Iterable[SnapshotDetector] | None = None,
    ) -> None:
        self._detectors = tuple(
            detectors
            if detectors is not None
            else (
                PortScanDetector(),
                SynRateDetector(),
                ConnectionBurstDetector(),
                RepeatedConnectionDetector(),
            )
        )

    def evaluate(
        self,
        snapshot: TrafficWindowSnapshot,
    ) -> tuple[DetectionResult, ...]:
        """Return indicators emitted by detectors for this snapshot."""
        results: list[DetectionResult] = []

        for detector in self._detectors:
            indicator = detector.detect(snapshot)
            if indicator is not None:
                results.append(
                    DetectionResult(
                        detector_name=type(detector).__name__,
                        indicator=indicator,
                    )
                )

        return tuple(results)