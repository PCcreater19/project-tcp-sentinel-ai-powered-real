"""SQLAlchemy setup for the secure chat relay."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from secure_chat_relay.config import settings


class Base(DeclarativeBase):
    """Base class for relay database models."""


database_url = make_url(settings.database_url)

if database_url.get_backend_name() == "sqlite":
    sqlite_path = database_url.database
    if sqlite_path and sqlite_path != ":memory:":
        Path(sqlite_path).expanduser().resolve().parent.mkdir(
            parents=True,
            exist_ok=True,
        )

engine = create_engine(
    settings.database_url,
    connect_args=(
        {"check_same_thread": False}
        if database_url.get_backend_name() == "sqlite"
        else {}
    ),
    pool_pre_ping=True,
)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    expire_on_commit=False,
)


def initialize_database() -> None:
    """Create relay tables for local development."""

    # Import models so their tables are registered with Base.metadata.
    import secure_chat_relay.models  # noqa: F401

    Base.metadata.create_all(bind=engine)


def get_session() -> Iterator[Session]:
    """Provide a database session to a future API route."""

    with SessionLocal() as session:
        yield session