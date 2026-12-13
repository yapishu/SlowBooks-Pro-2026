"""Exercise the sign-in overlay and My Preferences against the app in Chromium."""

import pyotp
import pytest

pytest.importorskip("playwright.sync_api")

from tests import test_theme_contrast as ui  # noqa: E402
from tests.test_theme_contrast import browser_fixture  # noqa: E402,F401
from tests.test_mfa import Authenticator, ORIGIN, PASSWORD  # noqa: E402


@pytest.fixture
def page(browser, client, monkeypatch):
    monkeypatch.setattr(ui, "ORIGIN", ORIGIN)
    monkeypatch.setenv("WEBAUTHN_ORIGIN", ORIGIN)
    client.headers["origin"] = ORIGIN
    page, handled = ui._open(browser, client)
    page.set_default_timeout(7000)
    try:
        page.click("#splash-dismiss")
        ui._visit(page, handled, "#/settings")
        page.click('[data-group-tab="preferences"]')
        page.click("#mfa-manage")
        page.fill("#mfa-password", PASSWORD["password"])
        yield page
    finally:
        page.close()


def test_totp_enrollment_and_recovery_login(page, client):
    page.click('[data-method="totp/begin"]')
    seed = page.inner_text("#mfa-content code")
    page.fill("#mfa-code", pyotp.TOTP(seed).now())
    page.click("#mfa-content button[type=submit]")
    page.wait_for_selector("#mfa-content h4:has-text('recovery code')")
    recovery = page.inner_text("#mfa-content code")
    page.click("#mfa-close")
    assert not page.locator("#mfa-content").count()
    client.post("/api/auth/logout")
    page.reload()
    page.fill("#auth-password", PASSWORD["password"])
    page.click("#auth-submit")
    page.fill("#auth-code", recovery)
    assert not client.get("/api/auth/status").json()["authenticated"]
    page.click("#auth-submit")
    page.wait_for_selector("#auth-overlay", state="detached")
    assert client.get("/api/auth/status").json()["authenticated"]


def test_passkey_only_login(page, client):
    # The browser calls a software authenticator with real ML-DSA keys.
    key = Authenticator()
    page.expose_function("createCredential", key.creation)
    page.expose_function("signAssertion", key.sign)
    page.evaluate("""() => {
        const run = async (fn, {publicKey}) => {
            const b64 = v => btoa(String.fromCharCode(...v)).split('=')[0].replaceAll('+', '-').replaceAll('/', '_');
            publicKey.challenge = b64(publicKey.challenge);
            if (publicKey.user) publicKey.user.id = b64(publicKey.user.id);
            const {credential} = await fn(publicKey);
            const bytes = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)).buffer;
            credential.rawId = bytes(credential.rawId);
            for (const field in credential.response) credential.response[field] = bytes(credential.response[field]);
            return credential;
        };
        navigator.credentials.create = opts => run(window.createCredential, opts);
        navigator.credentials.get = opts => run(window.signAssertion, opts);
    }""")
    page.fill("#mfa-label", "Office")
    page.click('[data-method="passkeys/register"]')
    page.wait_for_selector("#mfa-content code")
    page.click("#mfa-close")
    client.post("/api/auth/logout")
    # Open the signed-out overlay while keeping the software authenticator.
    page.evaluate("() => SlowbooksAuth.promptAuth()")
    assert not page.input_value("#auth-password")
    page.click("#auth-passkey")
    page.wait_for_selector("#auth-overlay", state="detached")
    assert client.get("/api/auth/status").json()["authenticated"]
