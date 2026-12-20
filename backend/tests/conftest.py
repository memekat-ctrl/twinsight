"""Test setup: every test gets its own empty SQLite database in a temporary folder,
so tests never touch backend/data/ and never affect each other."""
import os
import tempfile

# Point the app's default database at a throwaway folder BEFORE the app is imported,
# so even the startup step (which creates tables) never writes to backend/data/.
os.environ["TWINSIGHT_DATABASE_URL"] = "sqlite:///" + os.path.join(tempfile.mkdtemp(), "startup.db")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

from app.core.config import Settings, get_settings
from app.core.database import get_db, get_session_factory, init_db, make_engine
from app.main import app

PASSWORD = "correct horse battery"


@pytest.fixture
def settings(tmp_path):
    return Settings(database_url=f"sqlite:///{tmp_path / 'test.db'}", data_dir=str(tmp_path / "data"),
                    cookie_secure=True, login_max_attempts=5, lockout_minutes=15)


@pytest.fixture
def db_factory(settings):
    engine = make_engine(settings.database_url)
    init_db(engine)
    yield sessionmaker(bind=engine, expire_on_commit=False)
    engine.dispose()


@pytest.fixture
def client(settings, db_factory):
    def _get_db():
        db = db_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_db] = _get_db
    app.dependency_overrides[get_session_factory] = lambda: db_factory  # background work uses the test DB
    # https base URL so the client sends Secure cookies, like a browser would.
    with TestClient(app, base_url="https://testserver") as c:
        yield c
    app.dependency_overrides.clear()


@pytest.fixture
def make_user(db_factory, settings):
    from app.services.users import create_user

    def _make(email="analyst@example.com", role="analyst", password=PASSWORD):
        db = db_factory()
        try:
            return create_user(db, settings, email, password, role)
        finally:
            db.close()
    return _make
