"""PostgreSQL session management; the engine is created lazily."""

from collections.abc import Generator
from functools import lru_cache

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from sentinel.config import settings


@lru_cache(maxsize=1)
def get_session_factory() -> sessionmaker[Session]:
    if not settings.database_url:
        raise RuntimeError("SENTINEL_DATABASE_URL is not configured")
    engine = create_engine(settings.database_url, pool_pre_ping=True)
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()
