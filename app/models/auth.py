# ============================================================================
# Login attempt audit trail.
#
# Rate limiting (5/min per IP) blocks fast brute-force, but a patient attacker
# who paces requests under the limit stays invisible. Recording every login
# attempt — success or failure — gives the operator a way to notice that
# pattern after the fact.
# ============================================================================

from datetime import datetime, timezone

from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    LargeBinary,
    String,
)

from app.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class LoginAttempt(Base):
    __tablename__ = "login_attempts"

    id = Column(Integer, primary_key=True)
    # Indexed because forensic queries are nearly always "show me the last N"
    # or "show me the last hour" — both want a fast scan back from now().
    created_at = Column(DateTime(timezone=True), default=_utcnow, index=True)
    # IPv6 maxes out at 45 characters (8 groups of 4 hex + 7 colons).
    ip = Column(String(45))
    # Truncated UA — full strings can be hundreds of bytes and we don't need them.
    user_agent = Column(String(255))
    # Indexed so "show me failures since X" is cheap.
    success = Column(Boolean, default=False, index=True)


class MfaAccount(Base):
    """One row per user with at least one confirmed factor."""

    __tablename__ = "mfa_accounts"

    id = Column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    totp_enc = Column(String(512))
    last_step = Column(BigInteger)
    recovery_hash = Column(String(64))
    failures = Column(Integer, nullable=False, default=0)
    retry_at = Column(BigInteger, nullable=False, default=0)


class Passkey(Base):
    __tablename__ = "passkeys"

    id = Column(Integer, primary_key=True)
    user_id = Column(
        ForeignKey("mfa_accounts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    label = Column(String(80), nullable=False)
    credential_id = Column(LargeBinary, unique=True, nullable=False)
    credential = Column(LargeBinary, nullable=False)
    user_handle = Column(LargeBinary, nullable=False)
    counter = Column(BigInteger, nullable=False)
    backup_eligible = Column(Boolean, nullable=False)


class MfaChallenge(Base):
    """A short-lived, single-use ceremony in this company's database."""

    __tablename__ = "mfa_challenges"

    token_hash = Column(String(64), primary_key=True)
    expires = Column(BigInteger, nullable=False, index=True)
    state = Column(JSON, nullable=False)
