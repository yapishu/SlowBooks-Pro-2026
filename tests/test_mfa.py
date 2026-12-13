"""MFA ceremonies with real TOTP and ML-DSA signatures."""

import hashlib
import secrets
import time
from datetime import date, timedelta

import pyotp
import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa
from fastapi.testclient import TestClient
from fido2.cose import MLDSA44, MLDSA65, MLDSA87
from fido2.utils import websafe_encode
from fido2.webauthn import (
    AttestationObject,
    AttestedCredentialData,
    AuthenticatorData,
    CollectedClientData,
)

from app.main import app
from app.models.audit import AuditLog
from app.models.auth import LoginAttempt, MfaAccount, MfaChallenge, Passkey
from app.models.users import User
from app.services import crypto
from tests.test_served_companies import A_PW, _sign_in, served  # noqa: F401
from tests.test_settings_key import (
    OTHER_PAYROLL_PW,
    PAYROLL_PW,
    fresh_keys,  # noqa: F401
)

ROOT = "/api/auth/mfa"
LOGIN = "/api/auth/login"
PASSWORD = {"password": "test-password-123"}
ORIGIN = "https://books.example.org"
RP_HASH = hashlib.sha256(b"books.example.org").digest()
FLAGS = AuthenticatorData.FLAG


def enable_totp(client, password=PASSWORD):
    start = client.post(ROOT + "/totp/begin", json=password)
    assert start.status_code == 200, start.text
    assert start.headers["cache-control"] == "no-store"
    assert start.json()["qr"].startswith("data:image/png;base64,")
    otp = pyotp.TOTP(start.json()["secret"])
    code = otp.now()
    finish = client.post(ROOT + "/totp/confirm", json={"code": code})
    assert finish.status_code == 200, finish.text
    return otp, code, finish.json()["recovery_code"]


def test_totp_requires_confirmation_and_current_password(client, db_session):
    assert (
        client.post(ROOT + "/totp/begin", json={"password": "wrong"}).status_code == 403
    )
    seed = client.post(ROOT + "/totp/begin", json=PASSWORD).json()["secret"]
    assert seed not in str(db_session.query(MfaChallenge).one().state)
    otp = pyotp.TOTP(seed)
    bad = next(
        str(i) for i in range(100000, 100005) if not otp.verify(str(i), valid_window=1)
    )
    assert client.post(ROOT + "/totp/confirm", json={"code": bad}).status_code == 400
    assert not client.get(ROOT).json()["totp"]
    assert client.post(ROOT + "/totp/confirm", json={"code": otp.now()}).is_success
    assert client.get(ROOT).json()["totp"]
    assert (
        client.post(ROOT + "/totp/remove", json={"password": "wrong"}).status_code
        == 403
    )
    assert client.post(ROOT + "/totp/remove", json=PASSWORD).is_success
    assert not client.get(ROOT).json()["totp"]
    client.post("/api/auth/logout")
    assert client.post(LOGIN, json=PASSWORD).json()["authenticated"]


def test_login_requires_fresh_code_and_revokes_other_sessions(client, db_session):
    stale = TestClient(app)
    stale.cookies.update(client.cookies)
    otp, code, backup = enable_totp(client)
    account = db_session.query(MfaAccount).one()
    assert crypto.is_encrypted(account.totp_enc)
    assert crypto.decrypt_value(account.totp_enc) == otp.secret
    assert account.recovery_hash and backup not in account.recovery_hash
    assert stale.get(ROOT).status_code == 401
    assert stale.post(ROOT + "/totp/remove", json=PASSWORD).status_code == 401
    client.post("/api/auth/logout")
    assert client.get(ROOT).status_code == 401
    assert client.post(LOGIN, json=PASSWORD).json()["status"] == "mfa_required"
    assert client.get("/api/customers").status_code == 401
    assert client.post(LOGIN, json={**PASSWORD, "code": code}).status_code == 401
    assert db_session.query(User).one().last_login_at is None
    assert not db_session.query(LoginAttempt).filter_by(success=True).count()
    next_code = otp.at((account.last_step + 1) * otp.interval)
    payload = {**PASSWORD, "code": next_code}
    assert client.post(LOGIN, json=payload).json()["authenticated"]
    client.post("/api/auth/logout")
    assert client.post(LOGIN, json=payload).status_code == 401
    assert db_session.query(LoginAttempt).filter_by(success=True).count() == 1


def test_key_rotation_preserves_totp_and_keeps_secrets_out_of_audit(
    fresh_keys, client, db_session, monkeypatch  # noqa: F811
):
    from app.services.encryption import rewrap_all

    otp, _, recovery = enable_totp(client)
    account = db_session.query(MfaAccount).one()
    original = account.totp_enc
    monkeypatch.setenv("PAYROLL_ENCRYPTION_SECRET", OTHER_PAYROLL_PW)
    monkeypatch.setenv("PAYROLL_ENCRYPTION_SECRET_PREV", PAYROLL_PW)
    crypto.reset_cache_for_tests()
    assert rewrap_all(db_session, dry_run=True)["rewrapped"] == 1
    assert account.totp_enc == original
    assert rewrap_all(db_session)["rewrapped"] == 1
    monkeypatch.delenv("PAYROLL_ENCRYPTION_SECRET_PREV")
    crypto.reset_cache_for_tests()
    db_session.refresh(account)
    assert account.totp_enc != original
    assert crypto.decrypt_value(account.totp_enc) == otp.secret
    audit = db_session.query(AuditLog)
    assert not audit.filter_by(table_name="mfa_challenges").count()
    events = audit.filter_by(table_name="mfa_accounts").all()
    assert events
    history = str([(e.old_values, e.new_values) for e in events])
    for value in (
        otp.secret,
        original,
        account.totp_enc,
        recovery,
        account.recovery_hash,
    ):
        assert value not in history


def test_recovery_is_single_use_and_replacement_invalidates_previous(client):
    _, _, previous = enable_totp(client)
    current = client.post(ROOT + "/recovery", json=PASSWORD).json()["recovery_code"]
    client.post("/api/auth/logout")
    assert client.post(LOGIN, json={**PASSWORD, "code": previous}).status_code == 401
    payload = {**PASSWORD, "code": current}
    assert client.post(LOGIN, json=payload).json()["authenticated"]
    assert not client.get(ROOT).json()["recovery"]
    client.post("/api/auth/logout")
    assert client.post(LOGIN, json=payload).status_code == 401


def test_mfa_attempt_limit(client):
    enable_totp(client)
    client.post("/api/auth/logout")
    for expected in [401] * 5 + [429]:
        assert (
            client.post(LOGIN, json={**PASSWORD, "code": "wrong"}).status_code
            == expected
        )


def test_shared_password_cannot_open_mfa_company(served):  # noqa: F811
    first = TestClient(app)
    assert _sign_in(first, "pat", A_PW).is_success
    other = TestClient(app)
    assert _sign_in(other, "pat", A_PW, "bravo.db").is_success
    enable_totp(other, {"password": A_PW})
    assert not first.post("/api/auth/company", json={"file": "bravo.db"}).json()[
        "authenticated"
    ]
    assert first.get("/api/customers").status_code == 401
    assert _sign_in(first, "pat", A_PW, "alpha.db").is_success
    assert not first.get("/api/auth/status").json()["companies"][1]["opens"]


@pytest.fixture
def browser(client, monkeypatch):
    monkeypatch.setenv("WEBAUTHN_ORIGIN", ORIGIN)
    client.headers["origin"] = ORIGIN
    return client


class Authenticator:
    def __init__(self, private=mldsa.MLDSA65PrivateKey, cose=MLDSA65):
        self.key = private.generate()
        self.public_key = cose.from_cryptography_key(self.key.public_key())
        self.raw_id = secrets.token_bytes(32)
        self.id = websafe_encode(self.raw_id)

    def _response(self, data, **fields):
        return {
            "credential": {
                "id": self.id,
                "rawId": self.id,
                "type": "public-key",
                "response": {"clientDataJSON": websafe_encode(data), **fields},
            }
        }

    def register(self, client, flags=FLAGS.UP | FLAGS.UV):
        start = client.post(
            ROOT + "/passkeys/register/begin", json={**PASSWORD, "label": "Laptop"}
        )
        assert start.is_success, start.text
        options = start.json()["publicKey"]
        body = self.creation(options, flags)
        return client.post(ROOT + "/passkeys/register/finish", json=body)

    def creation(self, options, flags=FLAGS.UP | FLAGS.UV):
        assert [p["alg"] for p in options["pubKeyCredParams"]] == [-50, -49, -48]
        assert options["authenticatorSelection"]["userVerification"] == "required"
        assert options["authenticatorSelection"]["residentKey"] == "required"
        self.handle = options["user"]["id"]
        data = CollectedClientData.create(
            "webauthn.create", options["challenge"], ORIGIN
        )
        key = AttestedCredentialData.create(bytes(16), self.raw_id, self.public_key)
        auth = AuthenticatorData.create(RP_HASH, flags | FLAGS.AT, 0, key)
        attestation = AttestationObject.create("none", auth, {})
        return self._response(data, attestationObject=websafe_encode(attestation))

    def assertion(self, client, **kwargs):
        options = client.post(ROOT + "/passkeys/login/begin").json()["publicKey"]
        return self.sign(options, **kwargs)

    def sign(
        self,
        options,
        *,
        flags=FLAGS.UP | FLAGS.UV,
        origin=ORIGIN,
        rp=RP_HASH,
        counter=0,
        cross=False,
    ):
        assert options["userVerification"] == "required" and not options.get(
            "allowCredentials"
        )
        data = CollectedClientData.create(
            "webauthn.get", options["challenge"], origin, cross
        )
        auth = AuthenticatorData.create(rp, flags, counter)
        return self._response(
            data,
            authenticatorData=websafe_encode(auth),
            userHandle=self.handle,
            signature=websafe_encode(self.key.sign(auth + data.hash)),
        )


FINISH = ROOT + "/passkeys/login/finish"


@pytest.mark.parametrize(
    "private,cose",
    [
        (mldsa.MLDSA44PrivateKey, MLDSA44),
        (mldsa.MLDSA65PrivateKey, MLDSA65),
        (mldsa.MLDSA87PrivateKey, MLDSA87),
    ],
)
def test_passkey_alone_with_totp_and_replay_protection(browser, private, cose):
    enable_totp(browser)
    key = Authenticator(private, cose)
    result = key.register(browser)
    assert result.is_success, result.text
    browser.post("/api/auth/logout")
    assertion = key.assertion(browser)
    old_cookie = browser.cookies.get("slowbooks_session")
    response = browser.post(FINISH, json=assertion)
    assert response.is_success, response.text
    assert browser.get("/api/auth/status").json()["user"]["username"] == "admin"
    replay = TestClient(
        app, headers={"origin": ORIGIN}, cookies={"slowbooks_session": old_cookie}
    )
    assert replay.post(FINISH, json=assertion).status_code == 400
    assert replay.get("/api/customers").status_code == 401


@pytest.mark.parametrize("alg", [-7, -9, -257, -8])
def test_registration_rejects_classical_algorithms(browser, alg):
    key = Authenticator()
    key.public_key = {1: 2, 3: alg, -1: 1, -2: bytes(32), -3: bytes(32)}
    assert key.register(browser).status_code == 400
    assert browser.get(ROOT).json()["passkeys"] == []


def test_passkey_requires_user_verification_and_exact_origin(browser, db_session):
    key = Authenticator()
    assert key.register(browser, FLAGS.UP).status_code == 400
    assert key.register(browser).is_success
    browser.post("/api/auth/logout")
    assert not browser.post(LOGIN, json=PASSWORD).json()["authenticated"]
    for invalid in (
        {"flags": FLAGS.UP},
        {"origin": "https://other.example.org"},
        {"cross": True},
        {"rp": bytes(32)},
    ):
        assert (
            browser.post(FINISH, json=key.assertion(browser, **invalid)).status_code
            == 401
        )
    for field in ("signature", "userHandle"):
        body = key.assertion(browser)
        body["credential"]["response"][field] = websafe_encode(bytes(32))
        assert browser.post(FINISH, json=body).status_code == 401
    body = key.assertion(browser)
    db_session.query(MfaChallenge).update({"expires": int(time.time()) - 1})
    db_session.commit()
    assert browser.post(FINISH, json=body).status_code == 400
    assert browser.get("/api/customers").status_code == 401
    assert (
        browser.post(
            ROOT + "/passkeys/login/begin",
            headers={"origin": "https://other.example.org"},
        ).status_code
        == 403
    )


def test_passkey_counter_and_removal(browser, db_session):
    key = Authenticator()
    assert key.register(browser).is_success
    assert key.register(browser).status_code == 409
    browser.post("/api/auth/logout")
    assert browser.post(FINISH, json=key.assertion(browser, counter=1)).is_success
    browser.post("/api/auth/logout")
    assert (
        browser.post(FINISH, json=key.assertion(browser, counter=1)).status_code == 401
    )
    assert browser.post(FINISH, json=key.assertion(browser, counter=2)).is_success
    key_id = browser.get(ROOT).json()["passkeys"][0]["id"]
    assert browser.post(ROOT + f"/passkeys/{key_id}/remove", json=PASSWORD).is_success
    assert (
        db_session.query(Passkey).count() == db_session.query(MfaAccount).count() == 0
    )
    browser.post("/api/auth/logout")
    assert (
        browser.post(FINISH, json=key.assertion(browser, counter=3)).status_code == 401
    )
    assert browser.post(LOGIN, json=PASSWORD).json()["authenticated"]


def test_passkeys_respect_inactive_and_expired_accounts(browser, db_session):
    key = Authenticator()
    assert key.register(browser).is_success
    browser.post("/api/auth/logout")
    user = db_session.query(User).one()
    user.is_active = False
    db_session.commit()
    assert browser.post(FINISH, json=key.assertion(browser)).status_code == 401
    user.is_active = True
    user.expires_on = date.today() - timedelta(days=1)
    db_session.commit()
    assert browser.post(FINISH, json=key.assertion(browser)).status_code == 401


def test_validation_never_echoes_authentication_secrets(client):
    secret = secrets.token_hex(40)
    for url, payload in [
        (LOGIN, {"password": secret, "code": secret}),
        (ROOT + "/passkeys/register/begin", {"password": secret}),
        (FINISH, {"credential": {"rawId": secret}}),
    ]:
        response = client.post(url, json=payload)
        assert response.status_code == 422 and secret not in response.text


def test_passkeys_are_bound_to_their_owner(browser, db_session):
    from tests.test_rbac_users import _login_as, _mk_user

    password = secrets.token_urlsafe(22)
    _mk_user(db_session, "viewer", password, "readonly")
    admin_key = Authenticator()
    assert admin_key.register(browser).is_success
    key_id = browser.get(ROOT).json()["passkeys"][0]["id"]
    _login_as(browser, "viewer", password)
    assert not browser.get(ROOT).json()["passkeys"]
    response = browser.post(
        ROOT + f"/passkeys/{key_id}/remove", json={"password": password}
    )
    assert response.status_code == 404
    browser.post("/api/auth/logout")
    assert browser.post(FINISH, json=admin_key.assertion(browser)).is_success
    assert browser.get(ROOT).json()["username"] == "admin"


def test_passkey_challenge_requires_original_session_and_restore(browser, db_session):
    from app.services.auth import RESTORE_MARK_SETTING
    from app.services.settings_service import set_setting

    key = Authenticator()
    assert key.register(browser).is_success
    browser.post("/api/auth/logout")
    body = key.assertion(browser)
    other = TestClient(app, headers={"origin": ORIGIN})
    assert other.post(FINISH, json=body).status_code == 400
    set_setting(db_session, RESTORE_MARK_SETTING, secrets.token_hex(16))
    db_session.commit()
    assert browser.post(FINISH, json=body).status_code == 400
    assert not browser.get("/api/auth/status").json()["authenticated"]


def test_default_origin_is_localhost_only(client, monkeypatch):
    monkeypatch.delenv("WEBAUTHN_ORIGIN", raising=False)
    url = ROOT + "/passkeys/login/begin"
    assert client.post(url, headers={"origin": "https://testserver"}).status_code == 403
    local = TestClient(app, base_url="http://localhost:3001")
    assert (
        local.post(url, headers={"origin": "http://localhost:3002"}).status_code == 403
    )
    options = local.post(url, headers={"origin": "http://localhost:3001"}).json()
    assert options["publicKey"]["rpId"] == "localhost"
