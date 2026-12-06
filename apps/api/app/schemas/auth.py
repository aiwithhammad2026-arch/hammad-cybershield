from pydantic import EmailStr, Field, field_validator

from app.core.validation import validate_person_name
from app.schemas.common import StrictModel


class UserPublic(StrictModel):
    id: str
    email: EmailStr
    name: str


class SessionResponse(StrictModel):
    user: UserPublic | None
    csrf_token: str
    registration_open: bool
    email_enabled: bool


class RegisterRequest(StrictModel):
    name: str = Field(min_length=1, max_length=100)
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    accept_terms: bool

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return validate_person_name(value)

    @field_validator("accept_terms")
    @classmethod
    def accept_terms_must_be_true(cls, value: bool) -> bool:
        if value is not True:
            raise ValueError("Terms must be accepted.")
        return value


class RegisterResponse(StrictModel):
    user: UserPublic


class LoginRequest(StrictModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)


class LoginResponse(StrictModel):
    user: UserPublic


class ForgotPasswordRequest(StrictModel):
    email: EmailStr


class ResetPasswordRequest(StrictModel):
    token: str = Field(min_length=1)
    password: str = Field(min_length=12, max_length=128)
