"""Request/response shapes.

Requests are allow-lists: extra="forbid" rejects unknown fields with 400, so a client cannot
smuggle in {"role": "IAM_ADMIN"} (mass assignment). Responses never include the password hash.
"""

import uuid

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.models import Role
from app.security.pii import email_context

_NAME_EXTRA_CHARS = frozenset(" .'-")


def _validate_display_name(value: str) -> str:
    value = value.strip()
    if not value or not value[0].isalpha():
        raise ValueError("must start with a letter")
    if any(not (c.isalpha() or c in _NAME_EXTRA_CHARS) for c in value):
        raise ValueError("only letters, spaces and . ' - are allowed")
    return value


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RegisterRequest(StrictModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    display_name: str = Field(min_length=1, max_length=64)

    @field_validator("display_name")
    @classmethod
    def _name(cls, v: str) -> str:
        return _validate_display_name(v)


class LoginRequest(StrictModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)
    # Required once MFA is on: a 6-digit TOTP code or a one-time recovery code.
    otp: str | None = Field(default=None, min_length=6, max_length=32)


class RefreshRequest(StrictModel):
    refresh_token: str = Field(min_length=1, max_length=200)


class LogoutRequest(StrictModel):
    refresh_token: str | None = Field(default=None, max_length=200)


class UpdateProfileRequest(StrictModel):
    """Users may change their display name only. Role changes go through the admin API."""

    display_name: str = Field(min_length=1, max_length=64)

    @field_validator("display_name")
    @classmethod
    def _name(cls, v: str) -> str:
        return _validate_display_name(v)


class ReauthRequest(StrictModel):
    """Sensitive actions ask for the password again: a stolen access token alone is not enough."""

    password: str = Field(min_length=1, max_length=128)


class MfaCodeRequest(StrictModel):
    code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


class MfaDisableRequest(StrictModel):
    password: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=6, max_length=32)


class RoleChangeRequest(StrictModel):
    role: Role


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    refresh_token: str


class UserView(BaseModel):
    id: uuid.UUID
    email: str
    display_name: str
    role: str

    @classmethod
    def of(cls, user, vault) -> "UserView":
        """The only place an email is decrypted for a response."""
        return cls(
            id=user.id,
            email=vault.decrypt(user.email_ciphertext, email_context(user.id)),
            display_name=user.display_name,
            role=user.role,
        )
