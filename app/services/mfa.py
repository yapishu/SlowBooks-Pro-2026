"""Time-based passwords, recovery codes and WebAuthn for company sign-ins."""

import base64
import hashlib
import os
import secrets
import time
from io import BytesIO
from urllib.parse import urlsplit

import pyotp
import qrcode
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.fernet import InvalidToken
from cryptography.hazmat.primitives.asymmetric import mldsa
from fastapi import HTTPException, Request
from fido2.server import Fido2Server, reject_cross_origin
from fido2.webauthn import (
    AttestedCredentialData,
    PublicKeyCredentialRpEntity,
    UserVerificationRequirement,
)
from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.models.auth import MfaAccount, MfaChallenge
from app.services import crypto
from app.services.auth import restore_mark

# FIPS 204. No classical credential algorithms, including either P-256 ID.
PUBLIC_KEYS = {
    -50: mldsa.MLDSA87PublicKey,
    -49: mldsa.MLDSA65PublicKey,
    -48: mldsa.MLDSA44PublicKey,
}
VERIFICATION = UserVerificationRequirement.REQUIRED


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def issue_recovery_code(account: MfaAccount) -> str:
    code = secrets.token_hex(16)
    account.recovery_hash = _digest(code)
    return "-".join(code[i : i + 4] for i in range(0, len(code), 4))


def totp_setup(account_name: str) -> dict:
    secret = pyotp.random_base32()
    uri = pyotp.TOTP(secret).provisioning_uri(
        account_name.replace(":", "-")[:80], issuer_name="SlowBooks"
    )
    # The seed never goes to a third-party QR service.
    buf = BytesIO()
    qrcode.make(uri, box_size=5).save(buf, format="PNG")
    return {
        "secret": secret,
        "qr": "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode(),
    }


def matching_step(encrypted: str, code: str) -> int | None:
    if not crypto.is_encrypted(encrypted) or not (
        code.isascii() and code.isdigit() and len(code) == 6
    ):
        return None
    try:
        otp = pyotp.TOTP(crypto.decrypt_value(encrypted))
    except InvalidToken:
        return None
    current = int(time.time()) // otp.interval
    for step in (current, current - 1, current + 1):
        if secrets.compare_digest(otp.generate_otp(step), code):
            return step
    return None


def check_code(account: MfaAccount, code: str) -> bool:
    """The login transaction holds the user row until the code is consumed."""
    now = int(time.time())
    if now >= account.retry_at:
        account.failures = 0
        account.retry_at = now + 60
    if account.failures >= 5:
        raise HTTPException(429, "Too many attempts. Wait a minute and try again.")
    if account.recovery_hash and secrets.compare_digest(
        account.recovery_hash, _digest(code.replace("-", "").lower())
    ):
        account.recovery_hash = None
    else:
        step = matching_step(account.totp_enc, code)
        if step is None or account.last_step is None or step <= account.last_step:
            account.failures += 1
            return False
        account.last_step = step
    account.failures = 0
    return True


def begin(request: Request, db: Session, purpose: str, state: dict, user=None):
    """Only a random reference goes in the signed (readable) session."""
    now = int(time.time())
    db.execute(delete(MfaChallenge).where(MfaChallenge.expires <= now))
    token = secrets.token_urlsafe(32)
    state.update(purpose=purpose, restore=restore_mark(db))
    if user:
        state.update(user_id=user.id, version=user.session_version)
    db.add(MfaChallenge(token_hash=_digest(token), expires=now + 300, state=state))
    db.commit()
    request.session["mfa_challenge"] = token


def consume(request: Request, db: Session, purpose: str, user=None) -> dict:
    """An atomic delete prevents replay even with a copy of the cookie."""
    token = request.session.get("mfa_challenge", "")
    state = db.scalar(
        delete(MfaChallenge)
        .where(
            MfaChallenge.token_hash == _digest(token),
            MfaChallenge.expires > int(time.time()),
        )
        .returning(MfaChallenge.state)
    )
    if (
        not state
        or state["purpose"] != purpose
        or state["restore"] != restore_mark(db)
        or (
            user is not None
            and (state["user_id"], state["version"]) != (user.id, user.session_version)
        )
    ):
        raise HTTPException(400, "This request has expired. Start again.")
    return state


def origin(request: Request) -> str | None:
    configured = os.getenv("WEBAUTHN_ORIGIN", "").strip()
    if configured:
        try:
            address = urlsplit(configured)
        except ValueError:
            return None
        if (
            address.scheme == "https"
            and address.hostname
            and configured == "https://" + address.netloc
            and address.username is None
        ):
            return configured
    elif request.url.hostname == "localhost" and request.url.scheme in (
        "http",
        "https",
    ):
        return str(request.base_url).rstrip("/")
    return None


def server(request: Request) -> Fido2Server:
    expected = origin(request)
    if not expected or request.headers.get("origin") != expected:
        raise HTTPException(
            403,
            "Open SlowBooks at its configured HTTPS address or on localhost to use passkeys.",
        )
    rp = PublicKeyCredentialRpEntity(id=urlsplit(expected).hostname, name="SlowBooks")
    return Fido2Server(
        rp,
        allowed_algorithms=list(PUBLIC_KEYS),
        verify_origin=lambda value: value == expected,
        verify_top_origin=reject_cross_origin,
        timeout=120000,
    )


def check_key(credential: AttestedCredentialData):
    key = credential.public_key
    if (
        key[1] != 7
        or key[3] not in PUBLIC_KEYS
        or not 1 <= len(credential.credential_id) <= 1023
    ):
        raise ValueError("Expected an ML-DSA credential")
    PUBLIC_KEYS[key[3]].from_public_bytes(key[-1])


# Parsing externally supplied WebAuthn JSON, CBOR and COSE keys.
INVALID_CREDENTIAL = (
    ValueError,
    TypeError,
    KeyError,
    IndexError,
    AttributeError,
    OverflowError,
    RecursionError,
    UnsupportedAlgorithm,
)
