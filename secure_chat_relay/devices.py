"""Authenticated device registration routes."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from secure_chat_relay.auth import get_current_user
from secure_chat_relay.database import get_session
from secure_chat_relay.models import ChatDevice, ChatUser
from secure_chat_relay.schemas import (
    DeviceRegistrationRequest,
    DeviceResponse,
)


router = APIRouter(prefix="/devices", tags=["chat devices"])


@router.post("/register", response_model=DeviceResponse)
def register_device(
    request: DeviceRegistrationRequest,
    current_user: Annotated[ChatUser, Depends(get_current_user)],
    session: Annotated[Session, Depends(get_session)],
) -> ChatDevice:
    """Register or return the account's existing web device."""

    existing_device = session.scalar(
        select(ChatDevice).where(
            ChatDevice.user_id == current_user.id,
            ChatDevice.enabled.is_(True),
        )
    )

    # Repeating this request returns the existing device instead of
    # creating a duplicate record.
    if existing_device is not None:
        return existing_device

    device = ChatDevice(
        user_id=current_user.id,
        device_id=1,
        device_type=request.device_type,
        registered=True,
        enabled=True,
    )
    session.add(device)

    try:
        session.commit()
    except IntegrityError:
        session.rollback()

        # Handles two registration requests arriving at nearly the same time.
        existing_device = session.scalar(
            select(ChatDevice).where(
                ChatDevice.user_id == current_user.id,
                ChatDevice.enabled.is_(True),
            )
        )
        if existing_device is not None:
            return existing_device

        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Could not register this device; try again",
        ) from None

    session.refresh(device)
    return device


@router.get("/me", response_model=list[DeviceResponse])
def list_my_devices(
    current_user: Annotated[ChatUser, Depends(get_current_user)],
    session: Annotated[Session, Depends(get_session)],
) -> list[ChatDevice]:
    """List devices belonging to the authenticated account only."""

    devices = session.scalars(
        select(ChatDevice)
        .where(ChatDevice.user_id == current_user.id)
        .order_by(ChatDevice.device_id)
    )
    return list(devices)