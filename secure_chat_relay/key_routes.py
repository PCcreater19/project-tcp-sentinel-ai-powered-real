"""Authenticated routes for public identity and prekey publication."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from secure_chat_relay.auth import get_current_user
from secure_chat_relay.database import get_session
from secure_chat_relay.models import ChatDevice, ChatIdentity, ChatPreKey, ChatUser
from secure_chat_relay.schemas import (
    IdentityPublishRequest,
    IdentityStoredResponse,
    PreKeyBatchRequest,
    PreKeyBatchResponse,
)


router = APIRouter(prefix="/devices/me", tags=["public chat keys"])


def _get_web_device(session: Session, user_id: str) -> ChatDevice:
    """Find the authenticated account's active primary web device."""

    device = session.scalar(
        select(ChatDevice).where(
            ChatDevice.user_id == user_id,
            ChatDevice.device_id == 1,
            ChatDevice.device_type == "web",
            ChatDevice.enabled.is_(True),
        )
    )

    if device is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Register this account's web device first",
        )

    return device


@router.put("/identity", response_model=IdentityStoredResponse)
def publish_identity(
    request: IdentityPublishRequest,
    current_user: Annotated[ChatUser, Depends(get_current_user)],
    session: Annotated[Session, Depends(get_session)],
) -> IdentityStoredResponse:
    """Store the account's public identity and this install's registration ID."""

    device = _get_web_device(session, current_user.id)
    public_identity = request.identity.model_dump(by_alias=True)

    identity_row = session.scalar(
        select(ChatIdentity).where(
            ChatIdentity.user_id == current_user.id,
            ChatIdentity.identity_type == request.identity_type,
        )
    )

    if identity_row is None:
        identity_row = ChatIdentity(
            user_id=current_user.id,
            identity_type=request.identity_type,
            public_identity=public_identity,
        )
        session.add(identity_row)
    elif identity_row.public_identity != public_identity:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "This account already has a different public identity. "
                "Identity rotation needs its own protected workflow."
            ),
        )

    device.registration_id = request.registration_id

    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Could not save the public identity",
        ) from None

    return IdentityStoredResponse(
        identity_type=request.identity_type,
        registration_id=request.registration_id,
        stored=True,
    )


@router.post("/prekeys", response_model=PreKeyBatchResponse)
def publish_prekeys(
    request: PreKeyBatchRequest,
    current_user: Annotated[ChatUser, Depends(get_current_user)],
    session: Annotated[Session, Depends(get_session)],
) -> PreKeyBatchResponse:
    """Store public prekeys for the authenticated account's web device."""

    device = _get_web_device(session, current_user.id)

    identity_row = session.scalar(
        select(ChatIdentity).where(
            ChatIdentity.user_id == current_user.id,
            ChatIdentity.identity_type == request.identity_type,
        )
    )
    if identity_row is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Publish the public identity before uploading prekeys",
        )

    submitted_ids = [(item.key_type, item.key_id) for item in request.keys]
    if len(submitted_ids) != len(set(submitted_ids)):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="The batch contains duplicate key type and key ID pairs",
        )

    uploaded = 0

    for item in request.keys:
        existing = session.scalar(
            select(ChatPreKey).where(
                ChatPreKey.user_id == current_user.id,
                ChatPreKey.device_id == device.device_id,
                ChatPreKey.identity_type == request.identity_type,
                ChatPreKey.key_type == item.key_type,
                ChatPreKey.key_id == item.key_id,
            )
        )

        if existing is not None:
            same_material = (
                existing.public_key == item.public_key
                and existing.signature == item.signature
            )

            if not same_material:
                session.rollback()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="A prekey ID already exists with different key material",
                )

            # Do not make a consumed key available again.
            continue

        session.add(
            ChatPreKey(
                user_id=current_user.id,
                device_id=device.device_id,
                identity_type=request.identity_type,
                key_type=item.key_type,
                key_id=item.key_id,
                public_key=item.public_key,
                signature=item.signature,
            )
        )
        uploaded += 1

    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A prekey ID was uploaded concurrently; retry the batch",
        ) from None

    total_for_device = session.scalar(
        select(func.count())
        .select_from(ChatPreKey)
        .where(
            ChatPreKey.user_id == current_user.id,
            ChatPreKey.device_id == device.device_id,
            ChatPreKey.identity_type == request.identity_type,
        )
    )

    return PreKeyBatchResponse(
        identity_type=request.identity_type,
        uploaded=uploaded,
        total_for_device=int(total_for_device or 0),
    )