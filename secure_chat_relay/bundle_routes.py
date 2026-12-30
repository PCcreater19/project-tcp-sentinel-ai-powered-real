"""Authenticated public prekey bundle lookup."""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, status
from sqlalchemy import select, update
from sqlalchemy.orm import Session
from sqlalchemy import func, select, update

from secure_chat_relay.auth import get_current_user
from secure_chat_relay.database import get_session

from secure_chat_relay.models import utc_now
from secure_chat_relay.schemas import (
    BundleKeyResponse,
    PreKeyBundleResponse,
    PublicIdentityResponse,
    PreKeyStatusResponse,
)
from secure_chat_relay.models import (
    ChatDevice,
    ChatEnvelope,
    ChatSecurityEvent,
    ChatPreKey,
    ChatIdentity,
    ChatUser,
    utc_now,
)


router = APIRouter(prefix="/users", tags=["public prekey bundles"])




def _claim_one_time_key(
    session: Session,
    *,
    user_id: str,
    device_id: int,
    identity_type: str,
    key_type: str,
) -> ChatPreKey | None:
    """Atomically mark one unused key as consumed and return its public data."""

    for _ in range(3):
        candidate = session.scalar(
            select(ChatPreKey)
            .where(
                ChatPreKey.user_id == user_id,
                ChatPreKey.device_id == device_id,
                ChatPreKey.identity_type == identity_type,
                ChatPreKey.key_type == key_type,
                ChatPreKey.consumed_at.is_(None),
            )
            .order_by(ChatPreKey.id)
            .limit(1)
        )

        if candidate is None:
            return None

        consumed_at = utc_now()
        result = session.execute(
            update(ChatPreKey)
            .where(
                ChatPreKey.id == candidate.id,
                ChatPreKey.consumed_at.is_(None),
            )
            .values(consumed_at=consumed_at)
            .execution_options(synchronize_session=False)
        )

        if result.rowcount == 1:
            session.refresh(candidate)
            return candidate

    return None


def _bundle_key(key: ChatPreKey) -> BundleKeyResponse:
    """Convert a stored public key row into the SDK bundle shape."""

    return BundleKeyResponse(
        key_id=key.key_id,
        public_key=key.public_key,
        signature=key.signature,
    )

@router.get("/me/prekeys/status", response_model=PreKeyStatusResponse)
def get_my_prekey_status(
    current_user: Annotated[ChatUser, Depends(get_current_user)],
    session: Annotated[Session, Depends(get_session)],
    identity_type: Annotated[
        Literal["aci", "pni"],
        Query(),
    ] = "aci",
) -> PreKeyStatusResponse:
    """Report available prekey counts for the signed-in user's web device."""

    device = session.scalar(
        select(ChatDevice).where(
            ChatDevice.user_id == current_user.id,
            ChatDevice.device_id == 1,
            ChatDevice.registered.is_(True),
            ChatDevice.enabled.is_(True),
        )
    )
    if device is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Registered web device not found",
        )

    def count_keys(
        key_type: str,
        *,
        unused_only: bool = False,
    ) -> int:
        statement = select(func.count(ChatPreKey.id)).where(
            ChatPreKey.user_id == current_user.id,
            ChatPreKey.device_id == device.device_id,
            ChatPreKey.identity_type == identity_type,
            ChatPreKey.key_type == key_type,
        )
        if unused_only:
            statement = statement.where(ChatPreKey.consumed_at.is_(None))
        return int(session.scalar(statement) or 0)

    def maximum_key_id(key_type: str) -> int:
        value = session.scalar(
            select(func.max(ChatPreKey.key_id)).where(
                ChatPreKey.user_id == current_user.id,
                ChatPreKey.device_id == device.device_id,
                ChatPreKey.identity_type == identity_type,
                ChatPreKey.key_type == key_type,
            )
        )
        return int(value or 0)

    return PreKeyStatusResponse(
        identity_type=identity_type,
        device_id=device.device_id,
        available_ec_prekeys=count_keys("ecPreKey", unused_only=True),
        available_kem_one_time_prekeys=count_keys(
            "kemOneTimePreKey",
            unused_only=True,
        ),
        max_ec_prekey_id=maximum_key_id("ecPreKey"),
        max_kem_one_time_prekey_id=maximum_key_id("kemOneTimePreKey"),
        has_ec_signed_prekey=count_keys("ecSignedPreKey") > 0,
        has_kem_last_resort_prekey=count_keys("kemLastResortPreKey") > 0,
        total_for_device=count_keys("ecPreKey")
        + count_keys("ecSignedPreKey")
        + count_keys("kemOneTimePreKey")
        + count_keys("kemLastResortPreKey"),
    )

@router.get(
    "/{username}/identity",
    response_model=PublicIdentityResponse,
)
def fetch_public_identity(
    username: str,
    current_user: Annotated[ChatUser, Depends(get_current_user)],
    session: Annotated[Session, Depends(get_session)],
    identity_type: Annotated[
        Literal["aci", "pni"],
        Query(),
    ] = "aci",
) -> PublicIdentityResponse:
    """Return public identity data without consuming one-time prekeys."""

    target_user = session.scalar(
        select(ChatUser).where(
            ChatUser.username == username.lower(),
            ChatUser.is_active.is_(True),
        )
    )
    if target_user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User or device not found",
        )

    device = session.scalar(
        select(ChatDevice).where(
            ChatDevice.user_id == target_user.id,
            ChatDevice.device_id == 1,
            ChatDevice.registered.is_(True),
            ChatDevice.enabled.is_(True),
        )
    )
    identity_row = session.scalar(
        select(ChatIdentity).where(
            ChatIdentity.user_id == target_user.id,
            ChatIdentity.identity_type == identity_type,
        )
    )

    if device is None or identity_row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User or device not found",
        )

    return PublicIdentityResponse(
        user_id=target_user.id,
        device_id=device.device_id,
        identity_type=identity_type,
        identity=identity_row.public_identity,
    )

@router.get(
    "/{username}/devices/{device_id}/prekey-bundle",
    response_model=PreKeyBundleResponse,
)
def fetch_prekey_bundle(
    username: str,
    device_id: Annotated[int, Path(ge=1, le=5)],
    current_user: Annotated[ChatUser, Depends(get_current_user)],
    session: Annotated[Session, Depends(get_session)],
    identity_type: Annotated[
        Literal["aci", "pni"],
        Query(),
    ] = "aci",
) -> PreKeyBundleResponse:
    """Return public identity and prekeys for an active chat device."""

    # A logged-in account is required, but the bundle contains only public data.
    
    target_user = session.scalar(
        select(ChatUser).where(
            ChatUser.username == username.lower(),
            ChatUser.is_active.is_(True),
        )
    )
    if target_user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User or device not found",
        )

    target_device = session.scalar(
        select(ChatDevice).where(
            ChatDevice.user_id == target_user.id,
            ChatDevice.device_id == device_id,
            ChatDevice.registered.is_(True),
            ChatDevice.enabled.is_(True),
        )
    )
    if target_device is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User or device not found",
        )

    identity_row = session.scalar(
        select(ChatIdentity).where(
            ChatIdentity.user_id == target_user.id,
            ChatIdentity.identity_type == identity_type,
        )
    )
    if identity_row is None or target_device.registration_id is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This device has not published its public identity",
        )

    signed_prekey = session.scalar(
        select(ChatPreKey).where(
            ChatPreKey.user_id == target_user.id,
            ChatPreKey.device_id == device_id,
            ChatPreKey.identity_type == identity_type,
            ChatPreKey.key_type == "ecSignedPreKey",
        ).order_by(ChatPreKey.id.desc())
    )
    if signed_prekey is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This device has not uploaded an EC signed prekey",
        )

    # Check for a reusable KEM key before consuming any one-time keys.
    kem_last_resort = session.scalar(
        select(ChatPreKey).where(
            ChatPreKey.user_id == target_user.id,
            ChatPreKey.device_id == device_id,
            ChatPreKey.identity_type == identity_type,
            ChatPreKey.key_type == "kemLastResortPreKey",
        ).order_by(ChatPreKey.id.desc())
    )

    kem_one_time = _claim_one_time_key(
        session,
        user_id=target_user.id,
        device_id=device_id,
        identity_type=identity_type,
        key_type="kemOneTimePreKey",
    )

    if kem_one_time is None and kem_last_resort is None:
        session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This device has no available KEM prekey",
        )

    ec_one_time = _claim_one_time_key(
        session,
        user_id=target_user.id,
        device_id=device_id,
        identity_type=identity_type,
        key_type="ecPreKey",
    )
    session.add(
        ChatSecurityEvent(
            actor_user_id=current_user.id,
            target_user_id=target_user.id,
            event_type="prekey_bundle_fetched",
            payload_bytes=None,
        )
    )
    try:
        
        session.commit()
    except Exception:
        session.rollback()
        raise

    return PreKeyBundleResponse(
        user_id=target_user.id,
        registration_id=target_device.registration_id,
        device_id=target_device.device_id,
        identity=identity_row.public_identity,
        ec_signed_pre_key=_bundle_key(signed_prekey),
        ec_one_time_pre_key=(
            _bundle_key(ec_one_time) if ec_one_time is not None else None
        ),
        kem_one_time_pre_key=(
            _bundle_key(kem_one_time) if kem_one_time is not None else None
        ),
        kem_last_resort_pre_key=(
            _bundle_key(kem_last_resort)
            if kem_one_time is None and kem_last_resort is not None
            else None
        ),
    )

