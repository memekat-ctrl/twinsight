"""Sign in with Google — the OpenID Connect pieces, kept free of FastAPI so they can be tested on their own.

Flow (authorization code with PKCE, per Google's "OpenID Connect" guide):
  1. start:    build the Google authorize URL with client_id, redirect_uri, scope "openid email", a single-use
               `state`, a `nonce`, and a PKCE code_challenge (S256). State, nonce and verifier are kept server-side.
  2. callback: Google returns ?code=…&state=…. We exchange the code at Google's token endpoint over TLS, using the
               client secret and the PKCE verifier, and receive an ID token.
  3. identity: the ID token's claims are checked — issuer, audience (our client id), expiry, nonce, email_verified —
               and `sub` (Google's stable account id) is the identity we store. The email is kept only for display.

Signature note: the ID token is obtained directly from Google's token endpoint over TLS, authenticated with the client
secret, so its claims are trusted on that basis (OpenID Connect Core §3.1.3.7.6 allows skipping signature validation
in exactly this case). We do not accept ID tokens from the browser, where a signature check would be essential.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlencode

import httpx

AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
ISSUERS = {"https://accounts.google.com", "accounts.google.com"}
SCOPE = "openid email"


class GoogleError(Exception):
    """A failure the user can be told about with a short code (the detail stays in the log)."""
    def __init__(self, code: str, detail: str = ""):
        super().__init__(detail or code)
        self.code = code
        self.detail = detail


def new_verifier() -> str:
    return secrets.token_urlsafe(64)[:128]


def challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def authorize_url(client_id: str, redirect_uri: str, state: str, nonce: str, verifier: str) -> str:
    params = {"client_id": client_id, "redirect_uri": redirect_uri, "response_type": "code", "scope": SCOPE,
              "state": state, "nonce": nonce, "code_challenge": challenge(verifier), "code_challenge_method": "S256",
              "access_type": "online", "prompt": "select_account"}
    return f"{AUTHORIZE_URL}?{urlencode(params)}"


def _b64url_json(segment: str) -> dict[str, Any]:
    padded = segment + "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))


def id_token_claims(id_token: str) -> dict[str, Any]:
    """The payload of a JWT; see the module note on why the signature is not checked here."""
    parts = id_token.split(".")
    if len(parts) != 3:
        raise GoogleError("id_token_invalid", "ID token is not a JWT")
    try:
        return _b64url_json(parts[1])
    except (ValueError, json.JSONDecodeError) as exc:
        raise GoogleError("id_token_invalid", f"ID token payload unreadable: {exc}") from exc


@dataclass
class GoogleIdentity:
    subject: str
    email: str | None
    email_verified: bool


def validate_claims(claims: dict[str, Any], client_id: str, nonce: str, now: float | None = None) -> GoogleIdentity:
    now = time.time() if now is None else now
    if claims.get("iss") not in ISSUERS:
        raise GoogleError("id_token_invalid", f"unexpected issuer {claims.get('iss')!r}")
    aud = claims.get("aud")
    if aud != client_id and not (isinstance(aud, list) and client_id in aud):
        raise GoogleError("id_token_invalid", "audience is not this application")
    try:
        if float(claims.get("exp", 0)) < now - 60:
            raise GoogleError("id_token_invalid", "ID token expired")
    except (TypeError, ValueError) as exc:
        raise GoogleError("id_token_invalid", "ID token has no usable expiry") from exc
    if not nonce or not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
        raise GoogleError("id_token_invalid", "nonce mismatch")
    sub = str(claims.get("sub") or "")
    if not sub:
        raise GoogleError("id_token_invalid", "ID token has no subject")
    verified = claims.get("email_verified") in (True, "true")
    return GoogleIdentity(subject=sub, email=claims.get("email"), email_verified=verified)


class CodeExchanger(Protocol):
    def exchange(self, code: str, verifier: str, redirect_uri: str) -> dict[str, Any]: ...


@dataclass
class GoogleTokenClient:
    """Exchanges an authorization code for tokens at Google's token endpoint."""
    client_id: str
    client_secret: str
    timeout: float = 10.0

    def exchange(self, code: str, verifier: str, redirect_uri: str) -> dict[str, Any]:
        # SECURITY: the authorization code is exchanged server to server over TLS, with the client secret and the PKCE
        # verifier, so a code intercepted in the browser is useless on its own. The ID token that comes back is then
        # checked for issuer, audience, expiry and nonce (validate_claims); its signature is not: see the module note.
        data = {"code": code, "client_id": self.client_id, "client_secret": self.client_secret,
                "redirect_uri": redirect_uri, "grant_type": "authorization_code", "code_verifier": verifier}
        try:
            response = httpx.post(TOKEN_URL, data=data, timeout=self.timeout)
        except httpx.HTTPError as exc:
            raise GoogleError("token_exchange_failed", f"token endpoint unreachable: {exc}") from exc
        if response.status_code != 200:
            raise GoogleError("token_exchange_failed", f"token endpoint answered {response.status_code}: {response.text[:200]}")
        body = response.json()
        if "id_token" not in body:
            raise GoogleError("token_exchange_failed", "token endpoint returned no ID token")
        return body
