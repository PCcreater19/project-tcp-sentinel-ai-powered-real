from collections.abc import Iterator

from fastapi import Request
from sqlalchemy.orm import Session

from database.database import Database


def get_session(request: Request) -> Iterator[Session]:
    """Provide a request-scoped SQLAlchemy session."""

    database: Database = request.app.state.database
    session = database.session_factory()

    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()