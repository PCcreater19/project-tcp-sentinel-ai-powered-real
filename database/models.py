from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def new_id() -> str:
    """Return a string UUID suitable for portable database primary keys."""
    return str(uuid4())


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy models."""


class TrafficRecord(Base):
    """One TCP packet's metadata; no payload is stored."""

    __tablename__ = "traffic_records"
    __table_args__ = (
        Index(
            "ix_traffic_records_captured_at_source_ip",
            "captured_at",
            "source_ip",
        ),
        CheckConstraint(
            "source_port BETWEEN 0 AND 65535",
            name="ck_traffic_source_port_range",
        ),
        CheckConstraint(
            "destination_port BETWEEN 0 AND 65535",
            name="ck_traffic_destination_port_range",
        ),
        CheckConstraint(
            "packet_size >= 0",
            name="ck_traffic_packet_size_nonnegative",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    captured_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        index=True,
        nullable=False,
    )
    source_ip: Mapped[str] = mapped_column(String(45), index=True, nullable=False)
    destination_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    source_port: Mapped[int] = mapped_column(Integer, nullable=False)
    destination_port: Mapped[int] = mapped_column(Integer, index=True, nullable=False)
    tcp_flags: Mapped[str] = mapped_column(String(12), default="", nullable=False)
    packet_size: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(10), default="TCP", nullable=False)


class SecurityAlert(Base):
    """A reviewable security indicator with evidence and workflow status."""

    __tablename__ = "security_alerts"
    __table_args__ = (
        Index(
            "ix_security_alerts_created_at_severity",
            "created_at",
            "severity",
        ),
        CheckConstraint(
            "risk_score BETWEEN 0 AND 100",
            name="ck_security_alerts_risk_score_range",
        ),
        CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_security_alerts_severity",
        ),
        CheckConstraint(
            "status IN ('new', 'acknowledged', 'resolved', 'false_positive')",
            name="ck_security_alerts_status",
        ),
    )

    alert_id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=new_id,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        index=True,
        nullable=False,
    )
    source_ip: Mapped[str | None] = mapped_column(String(45), index=True)
    destination_ip: Mapped[str | None] = mapped_column(String(45))
    category: Mapped[str] = mapped_column(String(80), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        default=dict,
        nullable=False,
    )
    status: Mapped[str] = mapped_column(
        String(20),
        default="new",
        index=True,
        nullable=False,
    )
    acknowledged_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True)
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )

    incident_links: Mapped[list[IncidentReportAlert]] = relationship(
        back_populates="alert",
        cascade="all, delete-orphan",
    )


class DetectionEvent(Base):
    """Evidence emitted by a rule detector or the ML model."""

    __tablename__ = "detection_events"
    __table_args__ = (
        Index(
            "ix_detection_events_occurred_at_source_ip",
            "occurred_at",
            "source_ip",
        ),
        CheckConstraint(
            "confidence BETWEEN 0 AND 1",
            name="ck_detection_events_confidence_range",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        index=True,
        nullable=False,
    )
    source_ip: Mapped[str | None] = mapped_column(String(45), index=True)
    destination_ip: Mapped[str | None] = mapped_column(String(45))
    category: Mapped[str] = mapped_column(String(80), index=True, nullable=False)
    detector: Mapped[str] = mapped_column(String(80), nullable=False)
    confidence: Mapped[float] = mapped_column(nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        default=dict,
        nullable=False,
    )
    alert_id: Mapped[str | None] = mapped_column(
        ForeignKey("security_alerts.alert_id", ondelete="SET NULL"),
        index=True,
    )


class IPReputation(Base):
    """A reputation lookup result or its unavailable/not-configured status."""

    __tablename__ = "ip_reputation"
    __table_args__ = (
        Index(
            "ix_ip_reputation_address_checked_at",
            "ip_address",
            "checked_at",
        ),
        CheckConstraint(
            "reputation_score IS NULL OR reputation_score BETWEEN 0 AND 100",
            name="ck_ip_reputation_score_range",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ip_address: Mapped[str] = mapped_column(String(45), index=True, nullable=False)
    is_private: Mapped[bool] = mapped_column(Boolean, nullable=False)
    provider: Mapped[str] = mapped_column(
        String(80),
        default="none",
        nullable=False,
    )
    lookup_status: Mapped[str] = mapped_column(
        String(30),
        default="not_configured",
        nullable=False,
    )
    reputation_score: Mapped[int | None] = mapped_column(Integer)
    verdict: Mapped[str | None] = mapped_column(String(80))
    checked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        index=True,
        nullable=False,
    )
    details: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        default=dict,
        nullable=False,
    )


class SystemConfiguration(Base):
    """Database-backed application settings, with no secret values committed."""

    __tablename__ = "system_configuration"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[Any] = mapped_column(JSON, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )


class IncidentReport(Base):
    """A generated report covering a time range and linked alerts."""

    __tablename__ = "incident_reports"
    __table_args__ = (
        Index("ix_incident_reports_generated_at", "generated_at"),
    )

    report_id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=new_id,
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    period_start: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    period_end: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    recommendations: Mapped[list[str]] = mapped_column(
        JSON,
        default=list,
        nullable=False,
    )

    alert_links: Mapped[list[IncidentReportAlert]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
    )


class IncidentReportAlert(Base):
    """Normalized many-to-many link between incident reports and alerts."""

    __tablename__ = "incident_report_alerts"

    report_id: Mapped[str] = mapped_column(
        ForeignKey("incident_reports.report_id", ondelete="CASCADE"),
        primary_key=True,
    )
    alert_id: Mapped[str] = mapped_column(
        ForeignKey("security_alerts.alert_id", ondelete="CASCADE"),
        primary_key=True,
    )

    incident: Mapped[IncidentReport] = relationship(back_populates="alert_links")
    alert: Mapped[SecurityAlert] = relationship(back_populates="incident_links")