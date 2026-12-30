"""Database models for chat devices and public protocol keys."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy import ForeignKey
from uuid import uuid4
from secure_chat_relay.database import Base


def utc_now() -> datetime:
    """Return the current UTC time."""

    return datetime.now(timezone.utc)


class ChatDevice(Base):
    """One registered browser or app device belonging to a chat user."""

    __tablename__ = "chat_devices"
    __table_args__ = (
        UniqueConstraint("user_id", "device_id", name="uq_chat_device_user_device"),
        CheckConstraint(
            "device_id >= 1 AND device_id <= 5",
            name="ck_chat_device_id_range",
        ),
        CheckConstraint(
            "device_type IN ('web', 'mobile', 'desktop', 'tablet')",
            name="ck_chat_device_type",
        ),
        Index("ix_chat_device_user_id", "user_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[str] = mapped_column(String(128), nullable=False)
    device_id: Mapped[int] = mapped_column(Integer, nullable=False)
    device_type: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="web",
    )
    registration_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    registered: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )
    last_seen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )


class ChatIdentity(Base):
    """Public account identity data used by the protocol."""

    __tablename__ = "chat_identities"
    __table_args__ = (
        UniqueConstraint(
            "user_id",
            "identity_type",
            name="uq_chat_identity_user_type",
        ),
        CheckConstraint(
            "identity_type IN ('aci', 'pni')",
            name="ck_chat_identity_type",
        ),
        Index("ix_chat_identity_user_id", "user_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[str] = mapped_column(String(128), nullable=False)
    identity_type: Mapped[str] = mapped_column(
        String(8),
        nullable=False,
        default="aci",
    )
    public_identity: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )


class ChatPreKey(Base):
    """Public prekey data; private prekeys remain on the user's device."""

    __tablename__ = "chat_prekeys"
    __table_args__ = (
        UniqueConstraint(
            "user_id",
            "device_id",
            "identity_type",
            "key_type",
            "key_id",
            name="uq_chat_prekey_device_type_id",
        ),
        CheckConstraint(
            "identity_type IN ('aci', 'pni')",
            name="ck_chat_prekey_identity_type",
        ),
        CheckConstraint(
            "key_type IN "
            "('ecPreKey', 'ecSignedPreKey', "
            "'kemOneTimePreKey', 'kemLastResortPreKey')",
            name="ck_chat_prekey_key_type",
        ),
        ForeignKeyConstraint(
            ["user_id", "device_id"],
            ["chat_devices.user_id", "chat_devices.device_id"],
            ondelete="CASCADE",
        ),
        Index("ix_chat_prekey_device", "user_id", "device_id"),
        Index("ix_chat_prekey_consumed", "consumed_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[str] = mapped_column(String(128), nullable=False)
    device_id: Mapped[int] = mapped_column(Integer, nullable=False)
    identity_type: Mapped[str] = mapped_column(
        String(8),
        nullable=False,
        default="aci",
    )
    key_type: Mapped[str] = mapped_column(String(32), nullable=False)
    key_id: Mapped[int] = mapped_column(Integer, nullable=False)
    public_key: Mapped[str] = mapped_column(Text, nullable=False)
    signature: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    consumed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )


class ChatUser(Base):
    """A chat account. The database stores only its password hash."""

    __tablename__ = "chat_users"
    __table_args__ = (
        Index("ix_chat_user_username", "username", unique=True),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid4()),
    )
    username: Mapped[str] = mapped_column(String(32), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(512), nullable=False)
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )
class ChatEnvelope(Base):
    """A pending encrypted envelope routed between two registered devices."""

    __tablename__ = "chat_envelopes"
    __table_args__ = (
        UniqueConstraint(
            "sender_user_id",
            "sender_device_id",
            "client_message_id",
            name="uq_chat_envelope_sender_client_id",
        ),
        CheckConstraint(
            "sender_device_id >= 1 AND sender_device_id <= 5",
            name="ck_chat_envelope_sender_device_range",
        ),
        CheckConstraint(
            "recipient_device_id >= 1 AND recipient_device_id <= 5",
            name="ck_chat_envelope_recipient_device_range",
        ),
        Index(
            "ix_chat_envelope_inbox",
            "recipient_user_id",
            "recipient_device_id",
            "acknowledged_at",
            "created_at",
        ),
        Index("ix_chat_envelope_expiration", "expires_at"),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid4()),
    )
    sender_user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("chat_users.id", ondelete="CASCADE"),
        nullable=False,
    )
    sender_device_id: Mapped[int] = mapped_column(Integer, nullable=False)
    recipient_user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("chat_users.id", ondelete="CASCADE"),
        nullable=False,
    )
    recipient_device_id: Mapped[int] = mapped_column(Integer, nullable=False)
    client_message_id: Mapped[str] = mapped_column(String(36), nullable=False)
    ciphertext: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    acknowledged_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
class ChatSecurityEvent(Base):
    """Privacy-safe chat activity metadata; never stores message content."""

    __tablename__ = "chat_security_events"
    __table_args__ = (
        CheckConstraint(
            "event_type IN ('message_sent', 'prekey_bundle_fetched')",
            name="ck_chat_security_event_type",
        ),
        CheckConstraint(
            "payload_bytes IS NULL OR payload_bytes >= 0",
            name="ck_chat_security_event_payload_bytes",
        ),
        Index(
            "ix_chat_security_actor_event_time",
            "actor_user_id",
            "event_type",
            "created_at",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor_user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("chat_users.id", ondelete="CASCADE"),
        nullable=False,
    )
    target_user_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("chat_users.id", ondelete="CASCADE"),
        nullable=True,
    )
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    payload_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )