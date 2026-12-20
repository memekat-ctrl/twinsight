from datetime import datetime

from pydantic import BaseModel, Field


class UserAdminOut(BaseModel):
    id: int
    email: str
    role: str
    is_active: bool
    has_password: bool
    google_linked: bool
    created_at: datetime
    last_login_at: datetime | None


class UserCreate(BaseModel):
    email: str = Field(max_length=254)
    initial_password: str = Field(max_length=1024)
    role: str = Field(pattern="^(admin|analyst)$")


class UserUpdate(BaseModel):
    """One or both; an empty body changes nothing."""
    role: str | None = Field(default=None, pattern="^(admin|analyst)$")
    is_active: bool | None = None
