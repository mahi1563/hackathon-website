"""Authentication API routes: user signup and login."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from auth import (
    create_access_token,
    get_dummy_hash,
    hash_password,
    verify_password,
)
from database import get_db
from models import User
from schemas import (
    AuthResponse,
    ErrorResponse,
    LoginRequest,
    SignupRequest,
    TokenResponse,
    UserResponse,
)

router = APIRouter(tags=["Authentication"])

INVALID_CREDENTIALS_MESSAGE = "Invalid email or password."
EMAIL_ALREADY_REGISTERED_MESSAGE = "An account with this email is already registered."


@router.post(
    "/signup",
    response_model=AuthResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new Bennett University user",
    description=(
        "Creates a new user account restricted strictly to `@bennett.edu.in` email "
        "addresses, stores an Argon2 password hash, and returns a 24-hour HS256 JWT "
        "access token with basic user details (never the password or hash).\n\n"
        "**Note:** Email validation enforces the Bennett University domain format only. "
        "Actual email ownership verification (OTP or verification link) is a planned "
        "future enhancement and is **not** performed during signup."
    ),
    responses={
        status.HTTP_201_CREATED: {
            "description": "User registered successfully.",
            "content": {
                "application/json": {
                    "example": {
                        "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
                        "token_type": "bearer",
                        "user": {
                            "id": 1,
                            "name": "Mahi",
                            "email": "mahi@bennett.edu.in",
                            "created_at": "2026-12-29T08:00:00Z",
                        },
                    }
                }
            },
        },
        status.HTTP_409_CONFLICT: {
            "model": ErrorResponse,
            "description": "Email address is already registered.",
            "content": {
                "application/json": {
                    "example": {"detail": EMAIL_ALREADY_REGISTERED_MESSAGE}
                }
            },
        },
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "description": "Validation error (invalid email format, non-Bennett domain, empty name, or weak password).",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Internal server error.",
            "content": {
                "application/json": {"example": {"detail": "Internal server error."}}
            },
        },
    },
)
def signup(payload: SignupRequest, db: Session = Depends(get_db)) -> AuthResponse:
    """Register a new hackathon participant with a Bennett University email."""
    existing_user = db.query(User).filter(User.email == payload.email).first()
    if existing_user is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=EMAIL_ALREADY_REGISTERED_MESSAGE,
        )

    new_user = User(
        name=payload.name,
        email=payload.email,
        hashed_password=hash_password(payload.password),
    )

    try:
        db.add(new_user)
        db.commit()
        db.refresh(new_user)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=EMAIL_ALREADY_REGISTERED_MESSAGE,
        ) from exc

    access_token = create_access_token(user_id=new_user.id)

    return AuthResponse(
        access_token=access_token,
        token_type="bearer",
        user=UserResponse.model_validate(new_user),
    )


@router.post(
    "/login",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Authenticate an existing user",
    description=(
        "Verifies a registered `@bennett.edu.in` email and password against the "
        "stored Argon2 hash and returns a new 24-hour HS256 JWT access token.\n\n"
        "Failed logins always return a generic HTTP 401 message without revealing "
        "whether the email or password was incorrect."
    ),
    responses={
        status.HTTP_200_OK: {
            "description": "Authentication successful.",
            "content": {
                "application/json": {
                    "example": {
                        "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
                        "token_type": "bearer",
                    }
                }
            },
        },
        status.HTTP_401_UNAUTHORIZED: {
            "model": ErrorResponse,
            "description": "Invalid email or password.",
            "content": {
                "application/json": {
                    "example": {"detail": INVALID_CREDENTIALS_MESSAGE}
                }
            },
        },
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "description": "Validation error (invalid email format or non-Bennett domain).",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "model": ErrorResponse,
            "description": "Internal server error.",
            "content": {
                "application/json": {"example": {"detail": "Internal server error."}}
            },
        },
    },
)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    """Authenticate an existing participant and issue a JWT access token."""
    user = db.query(User).filter(User.email == payload.email).first()

    if user is None:
        # Equalize response timing when email does not exist.
        verify_password(payload.password, get_dummy_hash())
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=INVALID_CREDENTIALS_MESSAGE,
        )

    if not verify_password(payload.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=INVALID_CREDENTIALS_MESSAGE,
        )

    access_token = create_access_token(user_id=user.id)

    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
    )
