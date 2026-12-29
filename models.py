"""SQLAlchemy ORM models for authentication."""

from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, Integer, String, func

from database import Base


class User(Base):
    """Registered hackathon user account.

    Note: Domain validation only checks that the email ends with
    @bennett.edu.in. Email ownership verification (OTP or verification
    link) is intentionally left as a future enhancement.
    """

    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), nullable=False)
    email = Column(String(254), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )
