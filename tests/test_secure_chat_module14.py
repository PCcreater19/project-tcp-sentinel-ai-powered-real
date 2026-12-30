from __future__ import annotations

import base64
from datetime import timedelta
from uuid import UUID

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from secure_chat_relay.database import Base
from secure_chat_relay.message_routes import send_envelope
from secure_chat_relay.models import (
    ChatDevice,
    ChatEnvelope,
    ChatSecurityEvent,
    ChatUser,
    utc_now,
)
from secure_chat_relay.monitoring import get_chat_metadata_summary
from secure_chat_relay.schemas import SendEnvelopeRequest


@pytest.fixture
def db_session():
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session = Session(engine)

    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


def make_user(session: Session, username: str) -> ChatUser:
    user = ChatUser(
        username=username,
        password_hash="test-only-hash",
        is_active=True,
    )
    session.add(user)
    session.flush()
    return user


def add_web_device(session: Session, user: ChatUser) -> None:
    session.add(
        ChatDevice(
            user_id=user.id,
            device_id=1,
            device_type="web",
            registered=True,
            enabled=True,
        )
    )
    session.flush()


def make_send_request(ciphertext: bytes) -> SendEnvelopeRequest:
    return SendEnvelopeRequest(
        recipient_username="bob",
        client_message_id=UUID("d47bff4e-0d39-4c7a-a8e4-4d99a5d28e44"),
        ciphertext=base64.b64encode(ciphertext).decode("ascii"),
    )


def test_repeating_same_send_does_not_create_duplicate(
    db_session: Session,
) -> None:
    sender = make_user(db_session, "alice")
    recipient = make_user(db_session, "bob")
    add_web_device(db_session, sender)
    add_web_device(db_session, recipient)
    db_session.commit()

    request = make_send_request(b"encrypted-test")

    first = send_envelope(request, sender, db_session)
    second = send_envelope(request, sender, db_session)

    assert second.message_id == first.message_id
    assert db_session.scalar(
        select(func.count(ChatEnvelope.id))
    ) == 1
    assert db_session.scalar(
        select(func.count(ChatSecurityEvent.id)).where(
            ChatSecurityEvent.event_type == "message_sent",
        )
    ) == 1


def test_same_message_id_with_different_ciphertext_is_rejected(
    db_session: Session,
) -> None:
    sender = make_user(db_session, "alice")
    recipient = make_user(db_session, "bob")
    add_web_device(db_session, sender)
    add_web_device(db_session, recipient)
    db_session.commit()

    first_request = make_send_request(b"first-ciphertext")
    send_envelope(first_request, sender, db_session)

    conflicting_request = make_send_request(b"different-ciphertext")

    with pytest.raises(HTTPException) as error:
        send_envelope(conflicting_request, sender, db_session)

    assert error.value.status_code == 409
    assert db_session.scalar(
        select(func.count(ChatEnvelope.id))
    ) == 1


def test_metadata_monitor_returns_burst_indicators(
    db_session: Session,
) -> None:
    actor = make_user(db_session, "monitor-owner")
    recipients = [
        make_user(db_session, f"recipient{index}")
        for index in range(10)
    ]
    now = utc_now()

    events: list[ChatSecurityEvent] = []

    for index in range(30):
        events.append(
            ChatSecurityEvent(
                actor_user_id=actor.id,
                target_user_id=recipients[index % 10].id,
                event_type="message_sent",
                payload_bytes=128,
                created_at=now,
            )
        )

    for _ in range(40):
        events.append(
            ChatSecurityEvent(
                actor_user_id=actor.id,
                target_user_id=recipients[0].id,
                event_type="prekey_bundle_fetched",
                payload_bytes=None,
                created_at=now,
            )
        )

    db_session.add_all(events)
    db_session.commit()

    summary = get_chat_metadata_summary(actor, db_session)
    categories = {item.category for item in summary.indicators}

    assert summary.counts == {
        "messages": 30,
        "distinct_recipients": 10,
        "prekey_bundle_requests": 40,
    }
    assert "chat_message_burst" in categories
    assert "chat_recipient_fanout" in categories
    assert "chat_prekey_request_burst" in categories


def test_monitor_ignores_old_events_and_other_accounts(
    db_session: Session,
) -> None:
    alice = make_user(db_session, "alice")
    bob = make_user(db_session, "bob")
    old_time = utc_now() - timedelta(minutes=3)

    db_session.add_all(
        [
            ChatSecurityEvent(
                actor_user_id=alice.id,
                target_user_id=bob.id,
                event_type="message_sent",
                payload_bytes=100,
                created_at=old_time,
            )
            for _ in range(35)
        ]
    )
    db_session.add_all(
        [
            ChatSecurityEvent(
                actor_user_id=bob.id,
                target_user_id=alice.id,
                event_type="message_sent",
                payload_bytes=100,
                created_at=utc_now(),
            )
            for _ in range(35)
        ]
    )
    db_session.commit()

    summary = get_chat_metadata_summary(alice, db_session)

    assert summary.counts["messages"] == 0
    assert summary.counts["distinct_recipients"] == 0
    assert summary.indicators == []