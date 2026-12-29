from datetime import datetime

from pydantic import BaseModel, ConfigDict


class TrafficRecordRead(BaseModel):
    """Public response shape for one stored TCP metadata record."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    captured_at: datetime
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    tcp_flags: str
    packet_size: int
    protocol: str


class TrafficPage(BaseModel):
    """A page of traffic records plus pagination details."""

    items: list[TrafficRecordRead]
    total: int
    limit: int
    offset: int


class TopSourceSummary(BaseModel):
    """Traffic count for one source address in a requested time window."""

    source_ip: str
    packet_count: int


class TrafficSummary(BaseModel):
    """Aggregated traffic statistics for a time window."""

    window_start: datetime
    window_end: datetime
    total_packets: int
    total_bytes: int
    unique_source_ips: int
    packets_per_second: float
    top_sources: list[TopSourceSummary]