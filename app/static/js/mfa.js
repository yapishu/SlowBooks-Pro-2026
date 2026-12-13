/* Self-service sign-in methods and discoverable, user-verified passkeys. */
const SlowBooksMfa = (() => {
    'use strict';

    function supported() {
        return Boolean(window.isSecureContext && window.PublicKeyCredential && navigator.credentials);
    }

    function decode(value) {
        return Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
    }

    function encode(buffer) {
        return btoa(String.fromCharCode(...new Uint8Array(buffer)))
            .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    async function passkey(options, create) {
        const key = options.publicKey;
        key.challenge = decode(key.challenge);
        if (create) {
            key.user.id = decode(key.user.id);
            for (const item of key.excludeCredentials || []) item.id = decode(item.id);
        }
        let result;
        try {
            result = create ? await navigator.credentials.create(options) : await navigator.credentials.get(options);
        } catch (err) {
            throw new Error(create
                ? 'Passkey setup was canceled or unavailable. Choose a provider that supports ML-DSA passkeys with device verification.'
                : 'Passkey sign-in was canceled or unavailable. Try again or use your password and code.');
        }
        if (!result) throw new Error('No passkey was selected.');
        const data = result.response;
        const response = { clientDataJSON: encode(data.clientDataJSON) };
        if (create) {
            response.attestationObject = encode(data.attestationObject);
        } else {
            response.authenticatorData = encode(data.authenticatorData);
            response.signature = encode(data.signature);
            response.userHandle = encode(data.userHandle);
        }
        return { credential: { id: result.id, rawId: encode(result.rawId), type: result.type, response } };
    }

    async function login(postJSON) {
        const options = await postJSON('/api/auth/mfa/passkeys/login/begin', {});
        return postJSON('/api/auth/mfa/passkeys/login/finish', await passkey(options, false));
    }

    function methods(info) {
        const enabled = info.totp || info.passkeys.length;
        const available = supported() && info.origin === location.origin;
        return `
            <p>Protect <strong>${escapeHtml(info.username)}</strong> in this company. After you add a method, sign in with a passkey alone or use your password with an authenticator code or recovery code. Changes sign you out on other devices.</p>
            <div class="form-group">
                <label for="mfa-password">Current password to make changes</label>
                <input id="mfa-password" type="password" autocomplete="current-password" required>
            </div>
            <section>
                <h4>Authenticator app</h4>
                <p>${info.totp ? 'Connected. Use a fresh six-digit code when signing in with your password.' : 'Get six-digit codes from an app on your phone or computer.'}</p>
                <button type="button" class="btn btn-secondary" data-method="${info.totp ? 'totp/remove' : 'totp/begin'}">
                    ${info.totp ? 'Remove authenticator' : 'Set up authenticator'}</button>
            </section>
            <section>
                <h4>Passkeys</h4>
                ${info.passkeys.map(k => `<div class="mfa-row"><span>${escapeHtml(k.label)}</span>
                    <button type="button" class="btn btn-secondary" data-method="remove-passkey" data-id="${k.id}"
                        aria-label="Remove ${escapeHtml(k.label)}">Remove</button></div>`).join('')}
                ${available ? `<p>Choose a provider that supports post-quantum ML-DSA passkeys.</p>
                    <div class="mfa-row"><input id="mfa-label" maxlength="80" placeholder="Passkey name" aria-label="Passkey name">
                    <button type="button" class="btn btn-secondary" data-method="passkeys/register">Add passkey</button></div>`
                    : '<p>Passkeys require a WebAuthn browser at the configured HTTPS address or on localhost.</p>'}
            </section>
            ${enabled ? `<section><h4>Recovery code</h4>
                <p>${info.recovery ? 'Generating a new code invalidates the current one.' : 'You have no unused recovery code. Save a new one in case you lose access.'}</p>
                <button type="button" class="btn btn-secondary" data-method="recovery">Generate recovery code</button></section>` : ''}`;
    }

    async function manage() {
        let info;
        try {
            info = await API.get('/auth/mfa');
        } catch (err) {
            toast(err.message, 'error');
            return;
        }
        let panel;
        openModal('Sign-in security', `<div id="mfa-panel" data-own-preference>
            <div id="mfa-content">${methods(info)}</div>
            <p role="alert" id="mfa-error"></p>
            <div class="form-actions"><button type="button" class="btn btn-secondary" id="mfa-close">Close</button></div>
        </div>`, { onClose() { panel.remove(); } });
        panel = document.getElementById('mfa-panel');
        const content = panel.querySelector('#mfa-content');
        const error = panel.querySelector('#mfa-error');
        panel.querySelector('#mfa-close').onclick = () => closeModal();
        let busy = false;

        function confirmTotp(result) {
            content.innerHTML = `<form data-readonly-ok>
                <h4>Connect your authenticator app</h4>
                <p>Scan this QR code or enter the setup key in the app. Enter a code within five minutes to finish.</p>
                <img alt="Authenticator setup QR code" src="${escapeHtml(result.qr)}">
                <code>${escapeHtml(result.secret)}</code>
                <div class="form-group"><label for="mfa-code">Six-digit code</label>
                <input id="mfa-code" autocomplete="one-time-code" inputmode="numeric" pattern="[0-9]{6}" required></div>
                <button type="submit" class="btn btn-primary">Verify and enable</button>
            </form>`;
            const input = content.querySelector('#mfa-code');
            content.querySelector('form').onsubmit = e => {
                e.preventDefault();
                change('totp/confirm', { code: input.value });
            };
            input.focus();
        }

        async function change(method, body, keyId) {
            if (busy) return;
            busy = true;
            error.textContent = '';
            const buttons = content.querySelectorAll('button');
            buttons.forEach(b => { b.disabled = true; });
            try {
                let result;
                if (method === 'passkeys/register') {
                    const options = await API.post('/auth/mfa/passkeys/register/begin', body);
                    const credential = await passkey(options, true);
                    if (!panel.isConnected) return;
                    result = await API.post('/auth/mfa/passkeys/register/finish', credential);
                } else if (method === 'totp/begin') {
                    result = await API.post('/auth/mfa/totp/begin', body);
                } else if (method === 'totp/confirm') {
                    result = await API.post('/auth/mfa/totp/confirm', body);
                } else if (method === 'totp/remove') {
                    result = await API.post('/auth/mfa/totp/remove', body);
                } else if (method === 'remove-passkey') {
                    result = await API.post(`/auth/mfa/passkeys/${keyId}/remove`, body);
                } else if (method === 'recovery') {
                    result = await API.post('/auth/mfa/recovery', body);
                }
                if (!panel.isConnected) return;
                if (method === 'totp/begin') {
                    confirmTotp(result);
                } else if (result.recovery_code) {
                    content.innerHTML = `<h4>Save your one-use recovery code</h4>
                        <p>Store this code separately from your password. You can use it once with your password if you lose your device.</p>
                        <code>${escapeHtml(result.recovery_code)}</code><p>This code is shown only once.</p>`;
                    panel.querySelector('#mfa-close').focus();
                } else {
                    closeModal();
                    toast('Sign-in security updated.');
                }
            } catch (err) {
                error.textContent = err.message;
            } finally {
                busy = false;
                buttons.forEach(b => { b.disabled = false; });
            }
        }

        content.addEventListener('click', event => {
            const method = event.target.dataset.method;
            if (!method) return;
            const password = content.querySelector('#mfa-password');
            if (!password.reportValidity()) return;
            const body = {password: password.value};
            if (method === 'passkeys/register') {
                const label = content.querySelector('#mfa-label');
                body.label = label.value.trim();
                if (!body.label) {
                    error.textContent = 'Give the passkey a name so you can recognize it later.';
                    label.focus();
                    return;
                }
            }
            if (method === 'totp/remove' || method === 'remove-passkey') {
                const last = Number(info.totp) + info.passkeys.length === 1;
                if (!confirm(last ? 'Remove your last method and allow password-only sign-in?' : 'Remove this sign-in method?')) return;
            }
            change(method, body, event.target.dataset.id);
        });
    }

    return { manage, login, supported };
})();
