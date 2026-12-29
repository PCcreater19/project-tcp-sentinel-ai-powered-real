"""Shared result types for rule-based detectors."""

from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True, slots=True)
class DetectionIndicator:
    """A detection result intended for analyst review."""

    category: str
    source_ip: str
    observed_at: datetime
    confidence: float
    description: str
    evidence: dict[str, object]