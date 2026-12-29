"""Automated test suite for the Bennett University Hackathon Authentication Backend."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from auth import (
    ACCESS_TOKEN_EXPIRE_HOURS,
    JWT_ALGORITHM,
    InvalidTokenError,
    TokenExpiredError,
    create_access_token,
    verify_access_token,
)
from database import Base, get_db
from main import app
from models import User

TEST_JWT_SECRET = "unit-test-secret-key-with-sufficient-entropy-0123456789"


@pytest.fixture()
def test_db(tmp_path: Path):
    """Provide an isolated SQLite database session factory for each test."""
    db_file = tmp_path / "test_hackathon.db"
    test_engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )
    TestingSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=test_engine,
    )
    Base.metadata.create_all(bind=test_engine)

    try:
        yield TestingSessionLocal
    finally:
        Base.metadata.drop_all(bind=test_engine)
        test_engine.dispose()


@pytest.fixture()
def client(test_db, monkeypatch: pytest.MonkeyPatch):
    """Provide a FastAPI TestClient wired to an isolated test DB and JWT secret."""
    monkeypatch.setenv("JWT_SECRET_KEY", TEST_JWT_SECRET)

    def override_get_db():
        db: Session = test_db()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()


def _signup_payload(
    name: str = "Mahi",
    email: str = "mahi@bennett.edu.in",
    password: str = "SecurePassword123",
) -> dict[str, str]:
    return {"name": name, "email": email, "password": password}


# ---------------------------------------------------------------------------
# Health & OpenAPI Docs
# ---------------------------------------------------------------------------


def test_health_check(client: TestClient):
    response = client.get("/")
    assert response.status_code == 200
    assert response.json() == {"message": "Hackathon Backend is Running!"}


def test_swagger_docs_and_openapi_schema(client: TestClient):
    docs_response = client.get("/docs")
    assert docs_response.status_code == 200

    schema = client.get("/openapi.json").json()
    assert "/signup" in schema["paths"]
    assert "post" in schema["paths"]["/signup"]
    assert "/login" in schema["paths"]
    assert "post" in schema["paths"]["/login"]


# ---------------------------------------------------------------------------
# POST /signup
# ---------------------------------------------------------------------------


def test_signup_success_with_bennett_email(client: TestClient, test_db):
    response = client.post(
        "/signup",
        json=_signup_payload(
            name="  Mahi  ",
            email="  Mahi@BENNETT.EDU.IN  ",
            password="SecurePassword123",
        ),
    )

    assert response.status_code == 201
    data = response.json()

    assert data["token_type"] == "bearer"
    assert isinstance(data["access_token"], str) and len(data["access_token"]) > 0

    user_data = data["user"]
    assert user_data["id"] >= 1
    assert user_data["name"] == "Mahi"
    assert user_data["email"] == "mahi@bennett.edu.in"
    assert "created_at" in user_data
    assert "password" not in user_data
    assert "hashed_password" not in user_data

    # Verify DB stores Argon2 hash and never plain text
    with test_db() as db:
        db_user = db.query(User).filter(User.email == "mahi@bennett.edu.in").first()
        assert db_user is not None
        assert db_user.hashed_password != "SecurePassword123"
        assert db_user.hashed_password.startswith("$argon2")
        assert db_user.created_at is not None

        claims = verify_access_token(data["access_token"])
        assert claims["sub"] == str(db_user.id)


@pytest.mark.parametrize(
    "rejected_email",
    [
        "mahi@gmail.com",
        "mahi@yahoo.com",
        "mahi@outlook.com",
        "mahi@bennett.edu.in.example.com",
        "mahi@fakebennett.edu.in",
        "mahi@sub.bennett.edu.in",
    ],
)
def test_signup_rejects_non_bennett_domains(client: TestClient, rejected_email: str):
    response = client.post("/signup", json=_signup_payload(email=rejected_email))
    assert response.status_code == 422


@pytest.mark.parametrize(
    "invalid_email",
    [
        "not-an-email",
        "@bennett.edu.in",
        "mahi@",
        "mahi@@bennett.edu.in",
        "mahi bennett@bennett.edu.in",
        "",
    ],
)
def test_signup_rejects_invalid_email_syntax(client: TestClient, invalid_email: str):
    response = client.post("/signup", json=_signup_payload(email=invalid_email))
    assert response.status_code == 422


@pytest.mark.parametrize("weak_password", ["", "short", "1234567"])
def test_signup_rejects_weak_password(client: TestClient, weak_password: str):
    response = client.post("/signup", json=_signup_payload(password=weak_password))
    assert response.status_code == 422


@pytest.mark.parametrize("invalid_name", ["", "   ", "\t\n"])
def test_signup_rejects_empty_name(client: TestClient, invalid_name: str):
    response = client.post("/signup", json=_signup_payload(name=invalid_name))
    assert response.status_code == 422


def test_signup_rejects_duplicate_email(client: TestClient):
    first = client.post("/signup", json=_signup_payload(email="mahi@bennett.edu.in"))
    assert first.status_code == 201

    duplicate = client.post(
        "/signup",
        json=_signup_payload(name="Another Mahi", email="  MAHI@bennett.edu.in "),
    )
    assert duplicate.status_code == 409
    assert "detail" in duplicate.json()


# ---------------------------------------------------------------------------
# POST /login
# ---------------------------------------------------------------------------


def test_login_success(client: TestClient):
    signup_res = client.post(
        "/signup",
        json=_signup_payload(
            name="Mahi",
            email="mahi@bennett.edu.in",
            password="SecurePassword123",
        ),
    )
    assert signup_res.status_code == 201
    user_id = signup_res.json()["user"]["id"]

    login_res = client.post(
        "/login",
        json={
            "email": "  Mahi@BENNETT.edu.in ",
            "password": "SecurePassword123",
        },
    )
    assert login_res.status_code == 200
    data = login_res.json()
    assert data["token_type"] == "bearer"
    assert isinstance(data["access_token"], str) and len(data["access_token"]) > 0
    assert "password" not in data
    assert "hashed_password" not in data

    claims = verify_access_token(data["access_token"])
    assert claims["sub"] == str(user_id)


def test_login_wrong_password_and_unregistered_email_return_generic_401(
    client: TestClient,
):
    signup_res = client.post(
        "/signup",
        json=_signup_payload(email="mahi@bennett.edu.in", password="SecurePassword123"),
    )
    assert signup_res.status_code == 201

    wrong_pw_res = client.post(
        "/login",
        json={"email": "mahi@bennett.edu.in", "password": "WrongPassword999"},
    )
    unknown_email_res = client.post(
        "/login",
        json={"email": "nobody@bennett.edu.in", "password": "SecurePassword123"},
    )

    assert wrong_pw_res.status_code == 401
    assert unknown_email_res.status_code == 401
    assert wrong_pw_res.json()["detail"] == unknown_email_res.json()["detail"]


def test_login_rejects_non_bennett_email(client: TestClient):
    response = client.post(
        "/login",
        json={"email": "mahi@gmail.com", "password": "SecurePassword123"},
    )
    assert response.status_code == 422


# ---------------------------------------------------------------------------
# JWT Generation & Verification
# ---------------------------------------------------------------------------


def test_jwt_token_generation_claims_and_expiration(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("JWT_SECRET_KEY", TEST_JWT_SECRET)

    before = int(datetime.now(timezone.utc).timestamp())
    token = create_access_token(user_id=42)
    after = int(datetime.now(timezone.utc).timestamp())

    header = jwt.get_unverified_header(token)
    assert header["alg"] == JWT_ALGORITHM

    claims = verify_access_token(token)
    assert claims["sub"] == "42"
    assert before <= claims["iat"] <= after
    assert claims["exp"] - claims["iat"] == ACCESS_TOKEN_EXPIRE_HOURS * 3600


def test_jwt_expired_token_raises(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("JWT_SECRET_KEY", TEST_JWT_SECRET)

    expired_token = create_access_token(
        user_id=7,
        expires_delta=timedelta(seconds=-10),
    )

    with pytest.raises(TokenExpiredError):
        verify_access_token(expired_token)


def test_jwt_invalid_tokens_raise(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("JWT_SECRET_KEY", TEST_JWT_SECRET)

    valid_token = create_access_token(user_id=7)

    # Tampered signature
    tampered_token = valid_token[:-1] + ("A" if valid_token[-1] != "A" else "B")
    with pytest.raises(InvalidTokenError):
        verify_access_token(tampered_token)

    # Signed with a different secret
    wrong_secret_token = jwt.encode(
        {
            "sub": "7",
            "iat": int(datetime.now(timezone.utc).timestamp()),
            "exp": int((datetime.now(timezone.utc) + timedelta(hours=1)).timestamp()),
        },
        "completely-different-secret-key-0123456789",
        algorithm=JWT_ALGORITHM,
    )
    with pytest.raises(InvalidTokenError):
        verify_access_token(wrong_secret_token)

    # Malformed and empty tokens
    with pytest.raises(InvalidTokenError):
        verify_access_token("not.a.jwt")
    with pytest.raises(InvalidTokenError):
        verify_access_token("")


def test_jwt_missing_required_claims_raises(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("JWT_SECRET_KEY", TEST_JWT_SECRET)

    missing_sub_token = jwt.encode(
        {
            "iat": int(datetime.now(timezone.utc).timestamp()),
            "exp": int((datetime.now(timezone.utc) + timedelta(hours=1)).timestamp()),
        },
        TEST_JWT_SECRET,
        algorithm=JWT_ALGORITHM,
    )

    with pytest.raises(InvalidTokenError):
        verify_access_token(missing_sub_token)


def test_jwt_missing_secret_key_raises(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)

    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY"):
        create_access_token(user_id=1)
