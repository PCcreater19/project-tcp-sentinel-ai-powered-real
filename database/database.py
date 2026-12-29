from __future__ import annotations

import os
from contextlib import contextmanager
from pathlib import Path
from collections.abc import Iterator

from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from database.models import Base


DEFAULT_DATABASE_URL = "sqlite:///./data/tcp_sentinel.db"


class Database:
    """Own the SQLAlchemy engine and create short-lived database sessions."""

    def __init__(self, database_url: str | None = None) -> None:
        self.database_url = database_url or os.getenv(
            "DATABASE_URL",
            DEFAULT_DATABASE_URL,
        )
        parsed_url = make_url(self.database_url)

        connect_args: dict[str, object] = {}
        engine_options: dict[str, object] = {"pool_pre_ping": True}

        if parsed_url.get_backend_name() == "sqlite":
            connect_args["check_same_thread"] = False

            database_name = parsed_url.database
            if database_name in (None, "", ":memory:"):
                # Share the in-memory database across FastAPI's test threads.
                engine_options["poolclass"] = StaticPool
            elif not database_name.startswith("file:"):
                Path(database_name).expanduser().parent.mkdir(
                    parents=True,
                    exist_ok=True,
                )

        self.engine = create_engine(
            self.database_url,
            connect_args=connect_args,
            **engine_options,
        )
        self.session_factory: sessionmaker[Session] = sessionmaker(
            bind=self.engine,
            autoflush=False,
            expire_on_commit=False,
        )

    def create_schema(self) -> None:
        """Create missing tables for local development and first-run setup."""

        Base.metadata.create_all(self.engine)

    @contextmanager
    def session_scope(self) -> Iterator[Session]:
        """Yield a session, commit on success, and roll back on failure."""

        session = self.session_factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def get_session(self) -> Iterator[Session]:
        """Yield a session for FastAPI dependency injection."""

        with self.session_factory() as session:
            yield session

    def close(self) -> None:
        """Release pooled database connections during application shutdown."""

        self.engine.dispose()
