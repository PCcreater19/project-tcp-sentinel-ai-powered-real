"""Response schemas for threat summaries and source analysis."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from backend.schemas.alerts import SecurityAlertRead
from backend.schemas.intelligence import IPReputationRecordRead


class TopSourceSummary(BaseModel):
    source_ip: str
    packet_count: int


class DetectionCategorySummary(BaseModel):
    category: str
    event_count: int


class ThreatSummaryResponse(BaseModel):
    window_start: datetime
    window_end: datetime
    lookback_hours: int
    total_alerts: int
    alerts_by_severity: dict[str, int]
    detection_events: int
    unique_source_ips: int
    top_sources: list[TopSourceSummary]
    top_detection_categories: list[DetectionCategorySummary]


class DestinationPortSummary(BaseModel):
    destination_port: int
    packet_count: int


class DetectionEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    occurred_at: datetime
    source_ip: str | None
    destination_ip: str | None
    category: str
    detector: str
    confidence: float
    evidence: dict[str, Any]
    alert_id: str | None


class SourceIPAnalysisResponse(BaseModel):
    source_ip: str
    window_start: datetime
    window_end: datetime
    packet_count: int
    total_bytes: int
    unique_destination_ports: int
    last_seen: datetime | None
    top_destination_ports: list[DestinationPortSummary]
    alerts: list[SecurityAlertRead]
    detection_events: list[DetectionEventRead]
    latest_reputation: IPReputationRecordRead | None