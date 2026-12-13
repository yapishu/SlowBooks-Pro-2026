"""Self-service MFA and discoverable, user-verified passkey sign-in."""

import secrets
from datetime import date
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from fido2.utils import websafe_decode, websafe_encode
from fido2.webauthn import (
    AttestedCredentialData,
    AuthenticationResponse,
    PublicKeyCredentialUserEntity,
    RegistrationResponse,
    ResidentKeyRequirement,
)
from pydantic import Field, StringConstraints, field_validator
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.auth import MfaAccount, Passkey
from app.models.users import User
from app.routes import auth
from app.schemas.common import StrictModel
from app.services import crypto, mfa
from app.services.auth import verify_password
from app.services.rate_limit import limiter


def _no_store(response: Response):
    response.headers["Cache-Control"] = "no-store"


router = APIRouter(
    prefix="/api/auth/mfa", tags=["auth"], dependencies=[Depends(_no_store)]
)


class Password(StrictModel):
    password: str = Field(min_length=1, max_length=512)


class Confirmation(StrictModel):
    code: str = Field(pattern=r"^[0-9]{6}$")


class Register(Password):
    label: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)
    ]


class Credential(StrictModel):
    credential: dict

    @field_validator("credential")
    @classmethod
    def validate_credential(cls, value):
        # Bound the binary fields before the WebAuthn library decodes them.
        raw_id = value.get("rawId")
        response = value.get("response")
        if (
            value.get("type") != "public-key"
            or not isinstance(raw_id, str)
            or not 1 <= len(raw_id) <= 1364
            or value.get("id") != raw_id
            or not isinstance(response, dict)
            or any(
                not isinstance(response[k], str) or len(response[k]) > 65536
                for k in (
                    "clientDataJSON",
                    "attestationObject",
                    "authenticatorData",
                    "signature",
                    "userHandle",
                )
                if k in response
            )
        ):
            raise ValueError("Invalid public key credential.")
        return value


def _current(request: Request, db: Session = Depends(get_db)) -> User:
    session = request.session
    refusal = auth.sign_in_refusal(session)
    if refusal == auth.RESTORING_MESSAGE:
        auth._wait_for_the_restore()
    if (
        refusal
        or session.get("authenticated") is not True
        or not session.get("user_id")
    ):
        if refusal:
            auth._sign_out_ended(session)
        raise HTTPException(401, refusal or auth.SESSION_ENDED_MESSAGE)
    user = db.get(User, session["user_id"])
    if user is None or user.session_version != session.get("session_version"):
        auth._sign_out_ended(session)
        raise HTTPException(401, auth.SESSION_ENDED_MESSAGE)
    if user.must_change_password or session.get("must_change_password"):
        raise HTTPException(403, "Set a password of your own first.")
    return user


def _account_name(db: Session, user: User) -> str:
    # One provider can hold the same username in several companies.
    company = auth._company_name(db)
    return f"{user.username} ({company})" if company else user.username


def _confirm(user: User, payload: Password):
    if not verify_password(payload.password, user.password_hash):
        raise HTTPException(403, "Incorrect current password.")


def _claim_account(request: Request, db: Session, user: User) -> MfaAccount | None:
    """Lock the user before changing factors, in the same order as login."""
    if not auth._claim_session_version(db, user, request.session["session_version"]):
        raise HTTPException(401, auth.SESSION_ENDED_MESSAGE)
    auth.bump_session_version(user)
    return db.get(MfaAccount, user.id)


def _save(request, db, user, account, *, replace_code=False):
    """Commit the factor change and revoke all other sessions atomically."""
    version = user.session_version
    result = {"status": "ok"}
    if (
        not account.totp_enc
        and not db.query(Passkey.id).filter_by(user_id=user.id).first()
    ):
        db.delete(account)
    elif replace_code or not account.recovery_hash:
        result["recovery_code"] = mfa.issue_recovery_code(account)
    db.commit()
    request.session.pop("mfa_challenge", None)
    request.session["session_version"] = version
    return result


def _keys(db, user):
    return db.query(Passkey).filter_by(user_id=user.id).order_by(Passkey.id).all()


@router.get("")
def settings(
    request: Request, user: User = Depends(_current), db: Session = Depends(get_db)
):
    account = db.get(MfaAccount, user.id)
    return {
        "username": user.username,
        "totp": bool(account and account.totp_enc),
        "recovery": bool(account and account.recovery_hash),
        "passkeys": [{"id": key.id, "label": key.label} for key in _keys(db, user)],
        "origin": mfa.origin(request),
    }


@router.post("/totp/begin")
@limiter.limit("5/minute")
def begin_totp(
    request: Request,
    payload: Password,
    user: User = Depends(_current),
    db: Session = Depends(get_db),
):
    _confirm(user, payload)
    account = db.get(MfaAccount, user.id)
    if account and account.totp_enc:
        raise HTTPException(409, "An authenticator app is already connected.")
    setup = mfa.totp_setup(_account_name(db, user))
    mfa.begin(
        request, db, "totp", {"seed": crypto.encrypt_value(setup["secret"])}, user
    )
    return setup


@router.post("/totp/confirm")
@limiter.limit("5/minute")
def confirm_totp(
    request: Request,
    payload: Confirmation,
    user: User = Depends(_current),
    db: Session = Depends(get_db),
):
    state = mfa.consume(request, db, "totp", user)
    step = mfa.matching_step(state["seed"], payload.code)
    if step is None:
        raise HTTPException(
            400, "Check your code and your device clock, then try again."
        )
    account = _claim_account(request, db, user) or MfaAccount(id=user.id)
    account.totp_enc = state["seed"]
    account.last_step = step
    db.add(account)
    return _save(request, db, user, account)


@router.post("/totp/remove")
@limiter.limit("5/minute")
def remove_totp(
    request: Request,
    payload: Password,
    user: User = Depends(_current),
    db: Session = Depends(get_db),
):
    _confirm(user, payload)
    account = _claim_account(request, db, user)
    if not account or not account.totp_enc:
        raise HTTPException(404, "No authenticator app is connected.")
    account.totp_enc = account.last_step = None
    return _save(request, db, user, account)


@router.post("/recovery")
@limiter.limit("5/minute")
def recovery(
    request: Request,
    payload: Password,
    user: User = Depends(_current),
    db: Session = Depends(get_db),
):
    _confirm(user, payload)
    account = _claim_account(request, db, user)
    if not account:
        raise HTTPException(400, "Set up a sign-in method first.")
    return _save(request, db, user, account, replace_code=True)


@router.post("/passkeys/register/begin")
@limiter.limit("5/minute")
def register_begin(
    request: Request,
    payload: Register,
    user: User = Depends(_current),
    db: Session = Depends(get_db),
):
    server = mfa.server(request)
    _confirm(user, payload)
    keys = _keys(db, user)
    handle = keys[0].user_handle if keys else secrets.token_bytes(32)
    options, state = server.register_begin(
        PublicKeyCredentialUserEntity(
            id=handle,
            name=_account_name(db, user),
            display_name=user.display_name or user.username,
        ),
        credentials=[AttestedCredentialData(key.credential) for key in keys],
        resident_key_requirement=ResidentKeyRequirement.REQUIRED,
        user_verification=mfa.VERIFICATION,
    )
    mfa.begin(
        request,
        db,
        "register",
        {"webauthn": state, "handle": websafe_encode(handle), "label": payload.label},
        user,
    )
    return dict(options)


@router.post("/passkeys/register/finish")
@limiter.limit("5/minute")
def register_finish(
    request: Request,
    payload: Credential,
    user: User = Depends(_current),
    db: Session = Depends(get_db),
):
    server = mfa.server(request)
    state = mfa.consume(request, db, "register", user)
    try:
        response = RegistrationResponse.from_dict(payload.credential)
        data = server.register_complete(state["webauthn"], response)
        credential = data.credential_data
        mfa.check_key(credential)
        if response.raw_id != credential.credential_id or (
            data.is_backed_up() and not data.is_backup_eligible()
        ):
            raise ValueError()
    except mfa.INVALID_CREDENTIAL:
        raise HTTPException(
            400, "Registration failed. Choose a passkey provider that supports ML-DSA."
        ) from None
    account = _claim_account(request, db, user) or MfaAccount(id=user.id)
    try:
        db.add(account)
        db.flush()
        db.add(
            Passkey(
                user_id=user.id,
                label=state["label"],
                credential_id=credential.credential_id,
                credential=bytes(credential),
                user_handle=websafe_decode(state["handle"]),
                counter=data.counter,
                backup_eligible=data.is_backup_eligible(),
            )
        )
        db.flush()
        return _save(request, db, user, account)
    except IntegrityError:
        raise HTTPException(409, "This passkey is already registered.") from None


@router.post("/passkeys/{key_id}/remove")
@limiter.limit("5/minute")
def remove_key(
    request: Request,
    key_id: Annotated[int, Path(ge=1, le=2147483647)],
    payload: Password,
    user: User = Depends(_current),
    db: Session = Depends(get_db),
):
    _confirm(user, payload)
    account = _claim_account(request, db, user)
    key = db.get(Passkey, key_id)
    if not account or not key or key.user_id != user.id:
        raise HTTPException(404, "Passkey not found.")
    db.delete(key)
    db.flush()
    return _save(request, db, user, account)


@router.post("/passkeys/login/begin")
@limiter.limit("10/minute")
def login_begin(request: Request, db: Session = Depends(get_db)):
    if auth.restore_under_way():
        auth._wait_for_the_restore()
    options, state = mfa.server(request).authenticate_begin(
        user_verification=mfa.VERIFICATION
    )
    mfa.begin(request, db, "login", {"webauthn": state})
    return dict(options)


@router.post("/passkeys/login/finish")
@limiter.limit("5/minute")
def login_finish(request: Request, payload: Credential, db: Session = Depends(get_db)):
    if auth.restore_under_way():
        auth._wait_for_the_restore()
    server = mfa.server(request)
    state = mfa.consume(request, db, "login")
    try:
        response = AuthenticationResponse.from_dict(payload.credential)
        key = db.query(Passkey).filter_by(credential_id=response.raw_id).first()
        if not key or response.response.user_handle != key.user_handle:
            raise ValueError()
        user = db.get(User, key.user_id)
        if (
            not auth.password_is_set(db)
            or not user
            or not user.is_active
            or (user.expires_on and date.today() > user.expires_on)
        ):
            raise ValueError()
        auth.lock_login(db, user)
        db.refresh(key)
        credential = AttestedCredentialData(key.credential)
        mfa.check_key(credential)
        server.authenticate_complete(state["webauthn"], [credential], response)
        data = response.response.authenticator_data
        if (
            key.backup_eligible != data.is_backup_eligible()
            or (data.is_backed_up() and not key.backup_eligible)
            or ((data.counter or key.counter) and data.counter <= key.counter)
        ):
            raise ValueError()
        key.counter = data.counter
    except mfa.INVALID_CREDENTIAL:
        auth._record_login_attempt(db, request, success=False)
        raise HTTPException(
            401, "Could not verify this passkey for this company."
        ) from None
    return auth.complete_login(request, db, user)
