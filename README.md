# Bennett University Hackathon — Authentication Backend

A production-ready FastAPI authentication service for the Bennett University college hackathon platform.

> **Scope:** This service implements **only** the Authentication module (`POST /signup` and `POST /login`). Team Registration, Team Management, and Problem Statement Management are intentionally out of scope.

## Tech Stack

- **Python 3**
- **FastAPI** (REST API & automatic Swagger/OpenAPI docs)
- **Pydantic v2** (`EmailStr` + strict `@bennett.edu.in` domain validation)
- **SQLAlchemy ORM** + **SQLite** (local development)
- **PyJWT** (HS256 JWT generation & verification, 24-hour expiry)
- **pwdlib** with **Argon2** (`argon2-cffi`) for password hashing
- **Uvicorn** (ASGI server)
- **pytest** + **httpx** (`TestClient` automated testing)

## Project Structure

```text
hackathon-website/
├── main.py                    # FastAPI app, lifespan table creation, global 500 handler
├── database.py                # SQLAlchemy engine, session factory, get_db dependency
├── models.py                  # User ORM model (id, name, email, hashed_password, created_at)
├── schemas.py                 # Pydantic v2 DTOs & exact @bennett.edu.in validators
├── auth.py                    # Argon2 password hashing & HS256 JWT helpers
├── requirements.txt           # Pinned dependencies
├── .env.example               # Environment variable template
├── .gitignore
├── routers/
│   ├── __init__.py
│   └── authentication.py      # POST /signup and POST /login endpoints
└── tests/
    ├── __init__.py
    └── test_authentication.py # Automated pytest suite
```

## Setup Instructions (macOS / Linux)

1. **Activate the virtual environment** (or create one if setting up fresh):

   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```

2. **Install dependencies**:

   ```bash
   pip install -r requirements.txt
   ```

3. **Configure environment variables**:

   Copy `.env.example` to `.env` (already created locally with a random key if set up on this machine):

   ```bash
   cp .env.example .env
   ```

   Generate a strong random `JWT_SECRET_KEY`:

   ```bash
   python3 -c "import secrets; print(secrets.token_urlsafe(32))"
   ```

   Set it in `.env`:

   ```env
   JWT_SECRET_KEY=<your-generated-secret>
   DATABASE_URL=sqlite:///./hackathon.db
   ```

   > **Security note:** Never commit `.env` or hardcode `JWT_SECRET_KEY` in source code. The backend refuses to sign or verify tokens if `JWT_SECRET_KEY` is missing.

## Running the Server Locally

```bash
source venv/bin/activate
uvicorn main:app --reload
```

The server starts at:
- API Base URL: `http://127.0.0.1:8000`
- Swagger UI: `http://127.0.0.1:8000/docs`
- ReDoc: `http://127.0.0.1:8000/redoc`

Database tables (`users`) are created automatically on startup in `hackathon.db`.

## API Endpoints

### `POST /signup`

Registers a new participant with an exact `@bennett.edu.in` email address. Emails are trimmed and lowercased before storage. Passwords are hashed using Argon2id and are never returned.

**Request (`201 Created`):**

```json
{
  "name": "Mahi",
  "email": "mahi@bennett.edu.in",
  "password": "SecurePassword123"
}
```

**Response (`201 Created`):**

```json
{
  "access_token": "<jwt-token>",
  "token_type": "bearer",
  "user": {
    "id": 1,
    "name": "Mahi",
    "email": "mahi@bennett.edu.in",
    "created_at": "2026-12-29T08:00:00Z"
  }
}
```

**Status Codes:** `201` Created, `409` Email already registered, `422` Validation error (invalid email, non-Bennett domain, empty name, password shorter than 8 characters), `500` Internal server error.

### `POST /login`

Authenticates an existing participant using their `@bennett.edu.in` email and password, returning a new 24-hour HS256 JWT access token.

**Request (`200 OK`):**

```json
{
  "email": "mahi@bennett.edu.in",
  "password": "SecurePassword123"
}
```

**Response (`200 OK`):**

```json
{
  "access_token": "<jwt-token>",
  "token_type": "bearer"
}
```

**Status Codes:** `200` OK, `401` Invalid email or password (generic message), `422` Validation error (invalid email or non-Bennett domain), `500` Internal server error.

## Testing via Swagger UI

1. Start the server with `uvicorn main:app --reload`.
2. Open `http://127.0.0.1:8000/docs` in your browser.
3. Expand **POST /signup**, click **Try it out**, submit a `@bennett.edu.in` payload, and click **Execute**. Confirm HTTP `201` with `access_token`, `token_type: "bearer"`, and `user` (no password or hash).
4. Expand **POST /login**, click **Try it out**, enter the same email and password, and click **Execute**. Confirm HTTP `200` with `access_token` and `token_type: "bearer"`.
5. Test negative cases: try `@gmail.com` or `@bennett.edu.in.example.com` (`422`), duplicate signup (`409`), and wrong password (`401`).

## Running Automated Tests

```bash
source venv/bin/activate
pytest -v
```

Tests run against an isolated temporary SQLite database and never modify your local `hackathon.db`.

## Security Notes & Future Enhancements

- **Domain validation vs. ownership verification:** Current validation strictly verifies that emails have valid syntax and end with the exact domain `@bennett.edu.in` (rejecting `gmail.com`, `yahoo.com`, `bennett.edu.in.example.com`, etc.). It does **not** prove the user owns the inbox.
- **Planned future enhancement:** Add email ownership verification via one-time passcode (OTP) or signed verification link sent to the Bennett University inbox, along with an `is_verified` column defaulted to `False` until confirmed.
- Passwords are hashed with **Argon2id** (`pwdlib[argon2]`), never logged, and never exposed in API responses.
- Login uses a generic `"Invalid email or password."` error message and dummy hash verification for unknown emails to reduce user-enumeration risk.
- JWT tokens use **HS256** with `sub`, `iat`, and `exp` (24-hour TTL) claims and require `JWT_SECRET_KEY` from the environment.
