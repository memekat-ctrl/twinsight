"""Passwords and session tokens.

- Passwords: Argon2id (argon2-cffi defaults). Only the hash is stored.
- Session tokens: long random values. The browser keeps the token in an HttpOnly
  cookie; the database keeps only its SHA-256 hash, so a copied database cannot be
  used to sign in.
- CSRF: double-submit token. A second, readable cookie holds a random value that the
  frontend must echo in the X-CSRF-Token header on every state-changing request.
"""
import hashlib
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_hasher = PasswordHasher()
# Used when the email is unknown, so a failed sign-in takes about as long either way.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))

SESSION_COOKIE = "twinsight_session"
CSRF_COOKIE = "twinsight_csrf"
CSRF_HEADER = "X-CSRF-Token"


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def new_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def tokens_match(a: str | None, b: str | None) -> bool:
    return bool(a) and bool(b) and secrets.compare_digest(a, b)
