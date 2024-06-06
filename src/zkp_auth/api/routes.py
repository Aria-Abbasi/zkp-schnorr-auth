"""Versioned authentication and protocol routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, status

from ..crypto.group import group_parameters
from ..service import AuthenticatedSession, AuthService
from ..storage.repositories import UserRecord
from .deps import bearer_token, client_ip, current_session, get_service
from .schemas import (
    ChallengeRequest,
    ChallengeResponse,
    GroupModel,
    LogoutResponse,
    MeResponse,
    RegisterRequest,
    RegisterResponse,
    SessionItem,
    SessionListResponse,
    UserModel,
    VerifyRequest,
    VerifyResponse,
)

router = APIRouter(prefix="/api/v1")


def _user_model(user: UserRecord) -> UserModel:
    return UserModel(
        username=user.username,
        fingerprint=user.fingerprint,
        created_at=user.created_at,
        last_login_at=user.last_login_at,
        login_count=user.login_count,
    )


@router.post(
    "/auth/register",
    response_model=RegisterResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["auth"],
    summary="Register a public identity",
)
def register(
    payload: RegisterRequest,
    request: Request,
    service: AuthService = Depends(get_service),
) -> RegisterResponse:
    user = service.register(payload.username, payload.public_key, client_ip=client_ip(request))
    return RegisterResponse(**_user_model(user).model_dump())


@router.post(
    "/auth/challenge",
    response_model=ChallengeResponse,
    tags=["auth"],
    summary="Issue a single-use 32-byte challenge nonce",
)
def challenge(
    payload: ChallengeRequest,
    request: Request,
    service: AuthService = Depends(get_service),
) -> ChallengeResponse:
    issued = service.issue_challenge(payload.username, client_ip=client_ip(request))
    return ChallengeResponse(
        username=issued.username,
        fingerprint=issued.fingerprint,
        nonce=issued.nonce.hex(),
        context=issued.context,
        issued_at=issued.issued_at,
        expires_at=issued.expires_at,
        expires_in=issued.expires_in,
        group=GroupModel(**group_parameters()),
    )


@router.post(
    "/auth/verify",
    response_model=VerifyResponse,
    tags=["auth"],
    summary="Verify a Schnorr proof and issue a short-lived access token",
)
def verify(
    payload: VerifyRequest,
    request: Request,
    service: AuthService = Depends(get_service),
) -> VerifyResponse:
    issued = service.verify(
        payload.username,
        payload.commitment,
        payload.response,
        payload.nonce,
        client_ip=client_ip(request),
        user_agent=request.headers.get("user-agent", "")[:256] or None,
    )
    return VerifyResponse(
        access_token=issued.access_token,
        expires_in=issued.expires_in,
        expires_at=issued.session.expires_at,
        session_id=issued.session.id,
        user=_user_model(issued.user),
    )


@router.get(
    "/auth/me",
    response_model=MeResponse,
    tags=["auth"],
    summary="Return the authenticated identity",
)
def me(authenticated: AuthenticatedSession = Depends(current_session)) -> MeResponse:
    return MeResponse(
        **_user_model(authenticated.user).model_dump(),
        session_id=authenticated.session.id,
        token_expires_at=authenticated.session.expires_at,
    )


@router.get(
    "/auth/sessions",
    response_model=SessionListResponse,
    tags=["auth"],
    summary="List the caller's recent sessions",
)
def list_sessions(
    token: str = Depends(bearer_token),
    service: AuthService = Depends(get_service),
) -> SessionListResponse:
    views = service.list_sessions(token)
    return SessionListResponse(
        sessions=[
            SessionItem(
                id=view.session.id,
                issued_at=view.session.issued_at,
                expires_at=view.session.expires_at,
                revoked_at=view.session.revoked_at,
                client_ip=view.session.client_ip,
                user_agent=view.session.user_agent,
                current=view.current,
            )
            for view in views
        ],
        count=len(views),
    )


@router.post(
    "/auth/logout",
    response_model=LogoutResponse,
    tags=["auth"],
    summary="Revoke the current session",
)
def logout(
    token: str = Depends(bearer_token),
    service: AuthService = Depends(get_service),
) -> LogoutResponse:
    result = service.revoke(token)
    return LogoutResponse(revoked=result.revoked, session_id=result.session_id)


@router.get(
    "/protocol/group",
    response_model=GroupModel,
    tags=["protocol"],
    summary="Expose the exact group parameters both implementations use",
)
def protocol_group() -> GroupModel:
    return GroupModel(**group_parameters())
