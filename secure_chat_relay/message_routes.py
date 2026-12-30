"""Authenticated send, inbox, and acknowledgement routes."""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Path, Query, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from secure_chat_relay.auth import get_current_user
from secure_chat_relay.database import get_session

from secure_chat_relay.schemas import (
    AcknowledgeEnvelopeResponse,
    InboxEnvelopeResponse,
    SendEnvelopeRequest,
    SendEnvelopeResponse,
)
from secure_chat_relay.models import (
    ChatDevice,
    ChatEnvelope,
    ChatSecurityEvent,
    ChatUser,
    utc_now,
)

router = APIRouter(prefix="/messages", tags=["encrypted mailbox"])

MESSAGE_TTL = timedelta(days=7)


def _get_primary_device(session: Session, user_id: str) -> ChatDevice:
    """Find the account's active, registered web device."""

    device = session.scalar(
        select(ChatDevice).where(
            ChatDevice.user_id == user_id,
            ChatDevice.device_id == 1,
            ChatDevice.device_type == "web",
            ChatDevice.registered.is_(True),
            ChatDevice.enabled.is_(True),
        )
    )

    if device is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Registered web device not found",
        )

    return device


def _send_response(envelope: ChatEnvelope) -> SendEnvelopeResponse:
    return SendEnvelopeResponse(
        message_id=envelope.id,
        accepted_at=envelope.created_at,
        expires_at=envelope.expires_at,
    )


@router.post("/send", response_model=SendEnvelopeResponse)
def send_envelope(
    request: SendEnvelopeRequest,
    current_user: Annotated[ChatUser, Depends(get_current_user)],
    session: Annotated[Session, Depends(get_session)],
) -> SendEnvelopeResponse:
    """Store opaque ciphertext for a registered recipient device."""

    sender_device = _get_primary_device(session, current_user.id)

    recipient = session.scalar(
        select(ChatUser).where(
            ChatUser.username == request.recipient_username,
            ChatUser.is_active.is_(True),
        )
    )
    if recipient is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Recipient not found",
        )

    recipient_device = session.scalar(
        select(ChatDevice).where(
            ChatDevice.user_id == recipient.id,
            ChatDevice.device_id == 1,
            ChatDevice.registered.is_(True),
            ChatDevice.enabled.is_(True),
        )
    )
    if recipient_device is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Recipient has no registered web device",
        )

    existing = session.scalar(
        select(ChatEnvelope).where(
            ChatEnvelope.sender_user_id == current_user.id,
            ChatEnvelope.sender_device_id == sender_device.device_id,
            ChatEnvelope.client_message_id == str(request.client_message_id),
        )
    )

    if existing is not None:
        if (
            existing.recipient_user_id != recipient.id
            or existing.ciphertext != request.ciphertext
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Message ID was already used for different content",
            )

        return _send_response(existing)
        
    now = utc_now()
    envelope = ChatEnvelope(
        sender_user_id=current_user.id,
        sender_device_id=sender_device.device_id,
        recipient_user_id=recipient.id,
        recipient_device_id=recipient_device.device_id,
        client_message_id=str(request.client_message_id),
        ciphertext=request.ciphertext,
        created_at=now,
        expires_at=now + MESSAGE_TTL,
    )
    session.add(envelope)
    session.add(
        ChatSecurityEvent(
            actor_user_id=current_user.id,
            target_user_id=recipient.id,
            event_type="message_sent",
            payload_bytes=len(request.ciphertext.encode("utf-8")),
        )
    )

    try:
        session.commit()
    except IntegrityError:
        
        session.rollback()

        existing = session.scalar(
            select(ChatEnvelope).where(
                ChatEnvelope.sender_user_id == current_user.id,
                ChatEnvelope.sender_device_id == sender_device.device_id,
                ChatEnvelope.client_message_id
                == str(request.client_message_id),
            )
        )

        if existing is not None:
            if (
                existing.recipient_user_id == recipient.id
                and existing.ciphertext == request.ciphertext
            ):
                return _send_response(existing)

            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Message ID was already used for different content",
            ) from None

        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Could not safely accept this message",
        ) from None
    session.refresh(envelope)
    return _send_response(envelope)


@router.get("/inbox", response_model=list[InboxEnvelopeResponse])
def read_inbox(
    current_user: Annotated[ChatUser, Depends(get_current_user)],
    session: Annotated[Session, Depends(get_session)],
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> list[InboxEnvelopeResponse]:
    """Return unacknowledged ciphertext addressed to this device."""

    device = _get_primary_device(session, current_user.id)
    now = utc_now()

    rows = session.execute(
        select(ChatEnvelope, ChatUser.username)
        .join(ChatUser, ChatUser.id == ChatEnvelope.sender_user_id)
        .where(
            ChatEnvelope.recipient_user_id == current_user.id,
            ChatEnvelope.recipient_device_id == device.device_id,
            ChatEnvelope.acknowledged_at.is_(None),
            ChatEnvelope.expires_at > now,
        )
        .order_by(ChatEnvelope.created_at)
        .limit(limit)
    ).all()

    return [
        InboxEnvelopeResponse(
            sender_user_id=envelope.sender_user_id,
            message_id=envelope.id,
            client_message_id=envelope.client_message_id,
            sender_username=sender_username,
            sender_device_id=envelope.sender_device_id,
            ciphertext=envelope.ciphertext,
            created_at=envelope.created_at,
        )
        for envelope, sender_username in rows
    ]


@router.post(
    "/{message_id}/ack",
    response_model=AcknowledgeEnvelopeResponse,
)
def acknowledge_envelope(
    message_id: Annotated[UUID, Path()],
    current_user: Annotated[ChatUser, Depends(get_current_user)],
    session: Annotated[Session, Depends(get_session)],
) -> AcknowledgeEnvelopeResponse:
    """Acknowledge an envelope only from its recipient account."""

    device = _get_primary_device(session, current_user.id)

    envelope = session.scalar(
        select(ChatEnvelope).where(
            ChatEnvelope.id == str(message_id),
            ChatEnvelope.recipient_user_id == current_user.id,
            ChatEnvelope.recipient_device_id == device.device_id,
        )
    )
    if envelope is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Message not found",
        )

    if envelope.acknowledged_at is None:
        envelope.acknowledged_at = utc_now()
        session.commit()

    return AcknowledgeEnvelopeResponse(
        message_id=envelope.id,
        acknowledged=True,
    )