"""Local configuration for the secure chat relay."""

from __future__ import annotations

import os
from dataclasses import dataclass

from dotenv import load_dotenv

load_dotenv()


@dataclass(frozen=True)
class Settings:
    """Runtime settings read from environment variables."""

    allowed_origins: tuple[str, ...]
    database_url: str
    jwt_secret: str
    jwt_issuer: str
    jwt_audience: str
    access_token_minutes: int


def load_settings() -> Settings:
    """Load browser, database, and token settings."""

    raw_origins = os.getenv(
        "CHAT_RELAY_ALLOWED_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173",
    )
    allowed_origins = tuple(
        origin.strip().rstrip("/")
        for origin in raw_origins.split(",")
        if origin.strip()
    )

    return Settings(
        allowed_origins=allowed_origins,
        database_url=os.getenv(
            "CHAT_RELAY_DATABASE_URL",
            "sqlite:///./data/secure_chat_relay.db",
        ),
        jwt_secret=os.getenv("CHAT_RELAY_JWT_SECRET", ""),
        jwt_issuer=os.getenv("CHAT_RELAY_JWT_ISSUER", "tcp-sentinel-chat"),
        jwt_audience=os.getenv("CHAT_RELAY_JWT_AUDIENCE", "tcp-sentinel-chat-client"),
        access_token_minutes=int(
            os.getenv("CHAT_RELAY_ACCESS_TOKEN_MINUTES", "30")
        ),
    )


settings = load_settings()