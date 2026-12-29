"""Pydantic v2 request and response DTOs for authentication."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

ALLOWED_EMAIL_DOMAIN = "bennett.edu.in"
MAX_NAME_LENGTH = 100
MAX_EMAIL_LENGTH = 254
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128


def _normalize_email_input(value: object) -> object:
    """Trim whitespace and lowercase email before EmailStr syntax validation."""
    if isinstance(value, str):
        return value.strip().lower()
    return value


def _validate_bennett_domain(value: EmailStr) -> str:
    """Enforce exact @bennett.edu.in domain match after RFC syntax validation."""
    email = str(value).strip().lower()

    if len(email) > MAX_EMAIL_LENGTH:
        raise ValueError(f"Email address must not exceed {MAX_EMAIL_LENGTH} characters.")

    local_part, separator, domain = email.rpartition("@")
    if not separator or not local_part or domain != ALLOWED_EMAIL_DOMAIN:
        raise ValueError(
            f"Only exact @{ALLOWED_EMAIL_DOMAIN} email addresses are allowed."
        )

    return email


class SignupRequest(BaseModel):
    """Request payload for registering a new Bennett University account."""

    name: str = Field(
        ...,
        min_length=1,
        max_length=MAX_NAME_LENGTH,
        description="Full name of the participant (required, non-empty).",
        examples=["Mahi"],
    )
    email: EmailStr = Field(
        ...,
        max_length=MAX_EMAIL_LENGTH,
        description="Valid Bennett University email address ending strictly with @bennett.edu.in.",
        examples=["mahi@bennett.edu.in"],
    )
    password: str = Field(
        ...,
        min_length=MIN_PASSWORD_LENGTH,
        max_length=MAX_PASSWORD_LENGTH,
        description=f"Account password ({MIN_PASSWORD_LENGTH}–{MAX_PASSWORD_LENGTH} characters).",
        examples=["SecurePassword123"],
    )

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "name": "Mahi",
                    "email": "mahi@bennett.edu.in",
                    "password": "SecurePassword123",
                }
            ]
        }
    )

    @field_validator("name", mode="before")
    @classmethod
    def validate_name(cls, value: object) -> object:
        if isinstance(value, str):
            value = value.strip()
            if not value:
                raise ValueError("Name is required and cannot be empty.")
        return value

    @field_validator("email", mode="before")
    @classmethod
    def normalize_email(cls, value: object) -> object:
        return _normalize_email_input(value)

    @field_validator("email", mode="after")
    @classmethod
    def validate_bennett_email(cls, value: EmailStr) -> str:
        return _validate_bennett_domain(value)


class LoginRequest(BaseModel):
    """Request payload for authenticating an existing Bennett University account."""

    email: EmailStr = Field(
        ...,
        max_length=MAX_EMAIL_LENGTH,
        description="Registered Bennett University email address (@bennett.edu.in).",
        examples=["mahi@bennett.edu.in"],
    )
    password: str = Field(
        ...,
        min_length=1,
        max_length=MAX_PASSWORD_LENGTH,
        description="Account password.",
        examples=["SecurePassword123"],
    )

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "email": "mahi@bennett.edu.in",
                    "password": "SecurePassword123",
                }
            ]
        }
    )

    @field_validator("email", mode="before")
    @classmethod
    def normalize_email(cls, value: object) -> object:
        return _normalize_email_input(value)

    @field_validator("email", mode="after")
    @classmethod
    def validate_bennett_email(cls, value: EmailStr) -> str:
        return _validate_bennett_domain(value)


class UserResponse(BaseModel):
    """Public user details returned by the API (never includes password data)."""

    id: int = Field(..., examples=[1])
    name: str = Field(..., examples=["Mahi"])
    email: EmailStr = Field(..., examples=["mahi@bennett.edu.in"])
    created_at: datetime = Field(..., examples=["2026-12-29T08:00:00Z"])

    model_config = ConfigDict(from_attributes=True)


class AuthResponse(BaseModel):
    """Response payload returned after successful registration."""

    access_token: str = Field(..., description="Signed HS256 JWT access token.")
    token_type: Literal["bearer"] = Field(default="bearer", examples=["bearer"])
    user: UserResponse


class TokenResponse(BaseModel):
    """Response payload returned after successful login."""

    access_token: str = Field(..., description="Signed HS256 JWT access token.")
    token_type: Literal["bearer"] = Field(default="bearer", examples=["bearer"])


class ErrorResponse(BaseModel):
    """Standard JSON error response body."""

    detail: str = Field(..., examples=["Invalid email or password."])
