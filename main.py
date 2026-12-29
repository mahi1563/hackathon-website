"""FastAPI entry point for the Bennett University Hackathon Authentication Backend."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from dotenv import load_dotenv
from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse

load_dotenv()

import models  # noqa: F401, E402  (ensures ORM models are registered on Base.metadata)
from database import Base, engine  # noqa: E402
from routers import authentication  # noqa: E402

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Create database tables automatically during local development startup."""
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title="Hackathon Authentication API",
    description=(
        "Authentication backend for the Bennett University college hackathon platform.\n\n"
        "Provides user registration (`POST /signup`) and login (`POST /login`) with "
        "exact `@bennett.edu.in` domain validation, Argon2 password hashing, and "
        "HS256 JWT access tokens.\n\n"
        "**Scope:** Authentication module only. Email ownership verification (OTP or "
        "verification link) is a documented future enhancement."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)


@app.exception_handler(Exception)
async def unhandled_exception_handler(
    _request: Request, exc: Exception
) -> JSONResponse:
    """Return a consistent JSON 500 response without leaking internals or secrets."""
    logger.error("Unhandled server error: %s", type(exc).__name__)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Internal server error."},
    )


app.include_router(authentication.router)


@app.get("/", tags=["Health"], summary="Health check")
def home() -> dict[str, str]:
    """Simple health check endpoint to confirm the service is running."""
    return {"message": "Hackathon Backend is Running!"}
