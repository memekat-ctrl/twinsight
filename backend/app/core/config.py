"""Application settings, read from environment variables or a local .env file.

Every setting has the prefix TWINSIGHT_, e.g. TWINSIGHT_BATFISH_HOST.
Secrets (such as the Groq API key, added later) must only ever come from here,
never from code, Git or logs.
"""
from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="TWINSIGHT_", env_file=".env", extra="ignore")

    environment: str = "development"
    # Interactive API documentation (/docs, /redoc, /openapi.json). Off unless explicitly enabled: the schema
    # describes every endpoint to anyone who can reach the server.
    expose_docs: bool = False

    batfish_host: str = "localhost"
    batfish_port: int = 9996
    batfish_timeout_seconds: float = 1.0

    database_url: str = "sqlite:///./data/twinsight.db"
    data_dir: str = "./data"

    # Upload limits (checked before anything is unpacked)
    max_upload_mb: int = 20
    max_unzipped_mb: int = 100
    max_zip_entries: int = 2000

    session_hours: int = 8
    login_max_attempts: int = 5
    lockout_minutes: int = 15
    cookie_secure: bool = True
    # Sign in with Google (OpenID Connect, authorization code + PKCE). Empty client id = the feature is off and the
    # button is not shown. public_base_url is the address users type in the browser; the redirect URI registered in
    # Google Cloud must be exactly public_base_url + google_redirect_path.
    google_client_id: str = ""
    google_client_secret: str = ""
    public_base_url: str = "http://127.0.0.1:8080"
    google_redirect_path: str = "/api/auth/google/callback"
    google_state_minutes: int = 10
    # First-time Google sign-in. False (default, company instance): only accounts an administrator created can use
    # Google, after connecting it from the account menu; an unknown Google account is told to ask the administrator.
    # True (local demo): an unknown verified Google account gets a new Analyst account with an empty workspace.
    google_auto_create: bool = False
    min_password_length: int = 12

    # Language model (Groq). The key only ever comes from .env and is never logged.
    groq_api_key: SecretStr | None = None
    llm_model: str = "qwen/qwen3.8-27b"  # tested on TwinSight's real tasks; openai/gpt-oss-120b also works
    llm_temperature: float = 0.0         # explanations and proposals: as repeatable as possible
    llm_chat_temperature: float = 0.2    # chat: slightly more natural wording
    llm_seed: int = 7                    # helps repeatability; not a guarantee
    llm_explain_max_tokens: int = 700
    llm_chat_max_tokens: int = 700
    llm_proposal_max_tokens: int = 900
    llm_timeout_seconds: float = 60.0
    llm_rate_limit_max_wait_seconds: float = 60.0
    llm_reasoning_format: str | None = None  # optional Groq setting, e.g. "hidden" (model-dependent)
    # Optional: the AI service's per-request token cap (Groq's on-demand plan reports "Limit N" in its 413 error).
    # When set, an oversized chat request is compacted before it is sent instead of after a refusal. 0 = unknown.
    llm_request_token_limit: int = 0


@lru_cache
def get_settings() -> Settings:
    return Settings()
