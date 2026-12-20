"""The create-user command, with the hidden password prompt simulated."""
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from app import cli
from app.core.config import get_settings
from app.core.database import get_engine
from app.models import User
from tests.conftest import PASSWORD


def test_cli_creates_admin(monkeypatch, capsys):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": PASSWORD)
    assert cli.main(["create-user", "--email", "Admin@Example.com", "--role", "admin"]) == 0
    assert "Created admin admin@example.com" in capsys.readouterr().out
    db = sessionmaker(bind=get_engine())()
    assert db.scalar(select(User).where(User.email == "admin@example.com")).role == "admin"
    db.close()


def test_cli_refuses_mismatched_passwords(monkeypatch, capsys):
    answers = iter([PASSWORD, PASSWORD + "x"])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": next(answers))
    assert cli.main(["create-user", "--email", "other@example.com"]) == 1
    assert "do not match" in capsys.readouterr().err


def test_cli_refuses_short_password(monkeypatch, capsys):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "short")
    assert cli.main(["create-user", "--email", "third@example.com"]) == 1
    assert "at least" in capsys.readouterr().err


def test_settings_used_by_cli_point_at_throwaway_database():
    assert "startup.db" in get_settings().database_url
