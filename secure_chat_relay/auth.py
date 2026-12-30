"""Account registration, login, and authenticated-user routes."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import (
    HTTPAuthorizationCredentials,
    HTTPBearer,
)
from jwt.exceptions import InvalidTokenError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from secure_chat_relay.config import settings

from secure_chat_relay.database import get_session
from secure_chat_relay.models import ChatUser
from secure_chat_relay.schemas import (
    LoginRequest,
    RegisterRequest,
    TokenResponse,
    UserResponse,
)
from secure_chat_relay.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)


router = APIRouter(prefix="/auth", tags=["authentication"])
bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    credentials: Annotated[
        HTTPAuthorizationCredentials | None,
        Depends(bearer_scheme),
    ],
    session: Annotated[Session, Depends(get_session)],
) -> ChatUser:
    """Validate a bearer token and load its active account."""

    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Valid bearer token required",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if credentials is None:
        raise unauthorized

    try:
        claims = decode_access_token(credentials.credentials)
    except InvalidTokenError:
        raise unauthorized from None

    user_id = claims.get("sub")
    if not isinstance(user_id, str):
        raise unauthorized

    user = session.get(ChatUser, user_id)
    if user is None or not user.is_active:
        raise unauthorized

    return user


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
def register(
    request: RegisterRequest,
    session: Annotated[Session, Depends(get_session)],
) -> ChatUser:
    """Create an account with an Argon2 password hash."""

    existing_user = session.scalar(
        select(ChatUser).where(ChatUser.username == request.username)
    )
    if existing_user is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username is already registered",
        )

    user = ChatUser(
        username=request.username,
        password_hash=hash_password(request.password),
    )
    session.add(user)

    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username is already registered",
        ) from None

    session.refresh(user)
    return user


@router.post("/token", response_model=TokenResponse)
def login(
    request: LoginRequest,
    session: Annotated[Session, Depends(get_session)],
) -> TokenResponse:
    """Verify account credentials and return a short-lived bearer token."""

    user = session.scalar(
        select(ChatUser).where(ChatUser.username == request.username)
    )

    if user is None or not verify_password(request.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    expires_in = settings.access_token_minutes * 60
    return TokenResponse(
        access_token=create_access_token(user.id),
        expires_in=expires_in,
    )


@router.get("/me", response_model=UserResponse)
def read_current_user(
    current_user: Annotated[ChatUser, Depends(get_current_user)],
) -> ChatUser:
    """Return the account associated with the supplied bearer token."""

    return current_user