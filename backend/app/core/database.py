"""Database connection. SQLAlchemy builds parameterised queries, so user input is
always treated as data, never as SQL.

Tables are created at startup for now. Controlled structure changes (migrations)
will be added before the schema starts changing.
"""
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path

from sqlalchemy import Engine, create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings


class Base(DeclarativeBase):
    pass


def make_engine(url: str) -> Engine:
    if url.startswith("sqlite:///"):
        db_file = Path(url.removeprefix("sqlite:///"))
        db_file.parent.mkdir(parents=True, exist_ok=True)
        engine = create_engine(url, connect_args={"check_same_thread": False})

        @event.listens_for(engine, "connect")
        def _enable_foreign_keys(dbapi_connection, _record):  # SQLite ignores FKs unless asked
            dbapi_connection.execute("PRAGMA foreign_keys=ON")

        return engine
    return create_engine(url)


@lru_cache
def get_engine() -> Engine:
    return make_engine(get_settings().database_url)


def add_missing_columns(engine: Engine) -> list[str]:
    """Temporary, additive-only schema upgrade: adds new NULLABLE columns to tables that
    already exist (create_all never alters existing tables). Nothing is renamed or dropped.
    To be replaced by proper migrations (Alembic) before any non-additive change."""
    added = []
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    with engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            if table.name not in existing_tables:
                continue
            present = {c["name"] for c in inspector.get_columns(table.name)}
            for column in table.columns:
                if column.name in present or not column.nullable:
                    continue
                ddl = column.type.compile(dialect=engine.dialect)
                conn.execute(text(f'ALTER TABLE "{table.name}" ADD COLUMN "{column.name}" {ddl}'))
                added.append(f"{table.name}.{column.name}")
    return added


def init_db(engine: Engine | None = None) -> None:
    from app import models  # noqa: F401  (registers the tables)

    engine = engine or get_engine()
    Base.metadata.create_all(engine)
    add_missing_columns(engine)


def get_session_factory() -> sessionmaker:
    """Used by background work, which must open its own database session."""
    return sessionmaker(bind=get_engine(), expire_on_commit=False)


def get_db() -> Iterator[Session]:
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()
