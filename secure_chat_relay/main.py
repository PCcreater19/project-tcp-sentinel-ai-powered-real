"""FastAPI entry point for the secure chat relay."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from secure_chat_relay.devices import router as devices_router

from secure_chat_relay.auth import router as auth_router
from secure_chat_relay.config import settings
from secure_chat_relay.database import initialize_database
from secure_chat_relay.key_routes import router as key_router
from secure_chat_relay.bundle_routes import router as bundle_router
from secure_chat_relay.message_routes import router as message_router
from secure_chat_relay.monitoring import router as monitoring_router


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Validate configuration and initialize the relay database."""

    if len(settings.jwt_secret) < 32:
        raise RuntimeError(
            "Set CHAT_RELAY_JWT_SECRET in the root .env file. "
            "Use a randomly generated secret of at least 32 characters."
        )

    initialize_database()
    yield


def create_app() -> FastAPI:
    """Create the relay API."""

    app = FastAPI(
        title="TCP Sentinel Secure Chat Relay",
        version="0.3.0",
        description="Transport service for the TCP Sentinel E2EE chat.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.allowed_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT"],
        allow_headers=["Content-Type", "Authorization"],
    )

    app.include_router(auth_router)
    app.include_router(devices_router)
    app.include_router(key_router)
    app.include_router(monitoring_router)
    app.include_router(bundle_router)
    app.include_router(message_router)

    @app.get("/health")
    def health() -> dict[str, str]:
        """Return a simple status response."""

        return {
            "status": "ok",
            "service": "tcp-sentinel-secure-chat-relay",
        }

    return app


app = create_app()