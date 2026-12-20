"""Command-line tasks. There is no sign-up page, so the first admin is created here.

    python -m app.cli create-user --email you@example.com --role admin

The password is typed at a hidden prompt, so it never appears on screen or in the
terminal history.
"""
import argparse
import getpass
import sys

from sqlalchemy.orm import sessionmaker

from app.core.config import get_settings
from app.core.database import get_engine, init_db
from app.services.users import ROLES, UserError, create_user, set_initial_google_password


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create-user", help="Create a user account")
    create.add_argument("--email", required=True)
    create.add_argument("--role", choices=ROLES, default="analyst")
    initial = sub.add_parser("set-initial-password", help="Set the first TwinSight password for a Google-linked account")
    initial.add_argument("--email", required=True)
    args = parser.parse_args(argv)

    settings = get_settings()
    engine = get_engine()
    init_db(engine)
    password = getpass.getpass("Password: ")
    if password != getpass.getpass("Repeat password: "):
        print("Passwords do not match.", file=sys.stderr)
        return 1
    db = sessionmaker(bind=engine, expire_on_commit=False)()
    try:
        if args.command == "set-initial-password":
            email = set_initial_google_password(db, settings, args.email, password)
            message = f"Enabled password sign-in for {email}"
        else:
            user = create_user(db, settings, args.email, password, args.role)
            message = f"Created {user.role} {user.email}"
    except UserError as exc:
        print(exc, file=sys.stderr)
        return 1
    finally:
        db.close()
    print(message)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
