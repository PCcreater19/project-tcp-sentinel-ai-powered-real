from datetime import datetime
from ipaddress import ip_address
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


AlertSeverity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal["new", "acknowledged", "resolved", "false_positive"]


class AlertCreate(BaseModel):
    """Validated input for creating an alert."""

    model_config = ConfigDict(str_strip_whitespace=True)

    source_ip: str | None = Field(default=None, max_length=45)
    destination_ip: str | None = Field(default=None, max_length=45)
    category: str = Field(min_length=1, max_length=80)
    severity: AlertSeverity
    risk_score: int = Field(ge=0, le=100)
    description: str = Field(min_length=1)
    evidence: dict[str, Any] = Field(default_factory=dict)

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_ip_address(cls, value: str | None) -> str | None:
        """Validate and normalize optional IPv4 or IPv6 addresses."""

        if value is None:
            return None

        try:
            return str(ip_address(value))
        except ValueError as exc:
            raise ValueError("Must be a valid IPv4 or IPv6 address") from exc


class AlertStatusUpdate(BaseModel):
    """Validated status change requested by an operator."""

    status: AlertStatus


class SecurityAlertRead(BaseModel):
    """Public response shape for one alert."""

    model_config = ConfigDict(from_attributes=True)

    alert_id: str
    created_at: datetime
    updated_at: datetime
    source_ip: str | None
    destination_ip: str | None
    category: str
    severity: AlertSeverity
    risk_score: int
    description: str
    evidence: dict[str, Any]
    status: AlertStatus
    acknowledged_at: datetime | None
    resolved_at: datetime | None


class AlertPage(BaseModel):
    """A page of alerts plus pagination details."""

    items: list[SecurityAlertRead]
    total: int
    limit: int
    offset: int