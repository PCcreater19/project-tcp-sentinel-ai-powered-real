"""Privacy-safe chat metadata monitoring indicators."""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import distinct, func, select
from sqlalchemy.orm import Session

from secure_chat_relay.auth import get_current_user
from secure_chat_relay.database import get_session
from secure_chat_relay.models import ChatSecurityEvent, ChatUser, utc_now
from secure_chat_relay.schemas import (
    ChatMetadataIndicatorResponse,
    ChatMetadataSummaryResponse,
)


router = APIRouter(prefix="/monitoring", tags=["chat metadata monitoring"])

WINDOW_SECONDS = 60
MESSAGE_BURST_LIMIT = 30
RECIPIENT_FANOUT_LIMIT = 10
PREKEY_REQUEST_LIMIT = 40


@router.get(
    "/metadata",
    response_model=ChatMetadataSummaryResponse,
)
def get_chat_metadata_summary(
    current_user: Annotated[ChatUser, Depends(get_current_user)],
    session: Annotated[Session, Depends(get_session)],
) -> ChatMetadataSummaryResponse:
    """Return metadata indicators for the signed-in account only."""

    cutoff = utc_now() - timedelta(seconds=WINDOW_SECONDS)

    def event_count(event_type: str) -> int:
        value = session.scalar(
            select(func.count(ChatSecurityEvent.id)).where(
                ChatSecurityEvent.actor_user_id == current_user.id,
                ChatSecurityEvent.event_type == event_type,
                ChatSecurityEvent.created_at >= cutoff,
            )
        )
        return int(value or 0)

    message_count = event_count("message_sent")
    prekey_count = event_count("prekey_bundle_fetched")

    recipient_count_value = session.scalar(
        select(func.count(distinct(ChatSecurityEvent.target_user_id))).where(
            ChatSecurityEvent.actor_user_id == current_user.id,
            ChatSecurityEvent.event_type == "message_sent",
            ChatSecurityEvent.created_at >= cutoff,
            ChatSecurityEvent.target_user_id.is_not(None),
        )
    )
    recipient_count = int(recipient_count_value or 0)

    indicators: list[ChatMetadataIndicatorResponse] = []

    if message_count >= MESSAGE_BURST_LIMIT:
        indicators.append(
            ChatMetadataIndicatorResponse(
                category="chat_message_burst",
                severity="medium",
                confidence=0.72,
                description=(
                    "Unusually many encrypted messages were sent in the "
                    "monitoring window."
                ),
                evidence={
                    "messages": message_count,
                    "threshold": MESSAGE_BURST_LIMIT,
                    "window_seconds": WINDOW_SECONDS,
                },
            )
        )

    if recipient_count >= RECIPIENT_FANOUT_LIMIT:
        indicators.append(
            ChatMetadataIndicatorResponse(
                category="chat_recipient_fanout",
                severity="high",
                confidence=0.82,
                description=(
                    "The account sent messages to many distinct recipients "
                    "in the monitoring window."
                ),
                evidence={
                    "distinct_recipients": recipient_count,
                    "threshold": RECIPIENT_FANOUT_LIMIT,
                    "window_seconds": WINDOW_SECONDS,
                },
            )
        )

    if prekey_count >= PREKEY_REQUEST_LIMIT:
        indicators.append(
            ChatMetadataIndicatorResponse(
                category="chat_prekey_request_burst",
                severity="medium",
                confidence=0.70,
                description=(
                    "An unusually high number of session-prekey bundles were "
                    "requested in the monitoring window."
                ),
                evidence={
                    "prekey_requests": prekey_count,
                    "threshold": PREKEY_REQUEST_LIMIT,
                    "window_seconds": WINDOW_SECONDS,
                },
            )
        )

    return ChatMetadataSummaryResponse(
        window_seconds=WINDOW_SECONDS,
        counts={
            "messages": message_count,
            "distinct_recipients": recipient_count,
            "prekey_bundle_requests": prekey_count,
        },
        indicators=indicators,
    )