"""Pydantic request/response models with strict field validation."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

HEX_512 = r"^[0-9a-fA-F]{512}$"
HEX_64 = r"^[0-9a-fA-F]{64}$"
USERNAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$"


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class RegisterRequest(StrictModel):
    username: str = Field(min_length=3, max_length=32, pattern=USERNAME_PATTERN)
    public_key: str = Field(
        pattern=HEX_512,
        description="256-byte big-endian public key Y = g^x mod p, lowercase or uppercase hex",
    )


class ChallengeRequest(StrictModel):
    username: str = Field(min_length=3, max_length=32, pattern=USERNAME_PATTERN)


class VerifyRequest(StrictModel):
    username: str = Field(min_length=3, max_length=32, pattern=USERNAME_PATTERN)
    commitment: str = Field(pattern=HEX_512, description="R = g^r mod p as 256-byte hex")
    response: str = Field(pattern=HEX_512, description="s = (r + c*x) mod q as 256-byte hex")
    nonce: str = Field(pattern=HEX_64, description="32-byte server-issued challenge nonce as hex")


class GroupModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    bits: int
    field_bytes: int
    p: str
    q: str
    g: str
    encoding: str
    hash: str
    nonce_bytes: int


class UserModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str
    fingerprint: str
    created_at: str
    last_login_at: str | None
    login_count: int


class RegisterResponse(UserModel):
    """Response body for a successful registration."""


class ChallengeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str
    fingerprint: str
    nonce: str
    context: str
    issued_at: str
    expires_at: str
    expires_in: float
    group: GroupModel


class VerifyResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    expires_at: str
    session_id: str
    user: UserModel


class MeResponse(UserModel):
    session_id: str
    token_expires_at: str


class SessionItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    issued_at: str
    expires_at: str
    revoked_at: str | None
    client_ip: str | None
    user_agent: str | None
    current: bool


class SessionListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sessions: list[SessionItem]
    count: int


class LogoutResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    revoked: bool
    session_id: str


class ErrorDetail(BaseModel):
    code: str
    message: str
    details: dict[str, object] | None = None
    request_id: str | None = None


class ErrorEnvelope(BaseModel):
    error: ErrorDetail


class HealthResponse(BaseModel):
    status: str
    version: str
    uptime_seconds: float


class ReadinessResponse(BaseModel):
    status: str
    version: str
    checks: dict[str, str]
    backends: dict[str, str]
