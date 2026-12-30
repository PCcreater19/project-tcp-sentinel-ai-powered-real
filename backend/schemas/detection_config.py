"""Validated detector threshold settings."""

from pydantic import BaseModel, ConfigDict, Field


class DetectionConfig(BaseModel):
    """Thresholds used by the TCP rule detectors."""

    model_config = ConfigDict(extra="forbid")

    port_scan_min_unique_destination_ports: int = Field(default=20, ge=2, le=65535)
    port_scan_min_syn_attempts: int = Field(default=15, ge=1, le=100000)
    port_scan_cooldown_seconds: int = Field(default=60, ge=0, le=86400)

    syn_min_attempts: int = Field(default=30, ge=1, le=100000)
    syn_min_rate_per_second: float = Field(default=0.5, gt=0, le=100000)
    syn_cooldown_seconds: int = Field(default=60, ge=0, le=86400)

    burst_min_peak_packets_per_second: float = Field(default=25.0, gt=0, le=100000)
    burst_min_peak_syn_per_second: float = Field(default=5.0, gt=0, le=100000)
    burst_cooldown_seconds: int = Field(default=60, ge=0, le=86400)

    repeated_min_syn_attempts_to_port: int = Field(default=10, ge=2, le=100000)
    repeated_cooldown_seconds: int = Field(default=60, ge=0, le=86400)