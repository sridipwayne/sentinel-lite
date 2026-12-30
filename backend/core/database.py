"""SQLAlchemy engine and session dependency."""

from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from backend.core.config import get_settings

settings = get_settings()
connect_args = (
    {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
)
engine = create_engine(
    settings.database_url, connect_args=connect_args, pool_pre_ping=True
)
SessionLocal = sessionmaker(
    bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
)


class Base(DeclarativeBase):
    """Base class for SQLAlchemy models."""


def init_db() -> None:
    """Create registered application tables if they do not already exist."""
    from backend.ingestion.models.event import Event
    from backend.models.alert import Alert
    from backend.models.incident import Incident

    _ = (Alert, Event, Incident)
    Base.metadata.create_all(bind=engine)


def get_db() -> Generator[Session, None, None]:
    """Yield a database session and always close it after the request."""
    database = SessionLocal()
    try:
        yield database
    finally:
        database.close()
