import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import i18n, { i18nReady } from '@/i18n';
import { ApiError } from '@/api/client';
import { passkeyErrorMessage } from './passkeyErrors';

// The browser's WebAuthn errors are developer text in the browser's language;
// the user sees a translated sentence for each common DOMException name.

const t = i18n.getFixedT('en', 'settings');
const FALLBACK = 'Passkey registration failed';

function domError(name: string, message = 'raw browser text') {
  const e = new Error(message);
  e.name = name;
  return e;
}

beforeAll(async () => {
  await i18nReady;
});

describe('passkeyErrorMessage', () => {
  // The logic project runs in node: give it a WebAuthn-capable window.
  vi.stubGlobal('window', { PublicKeyCredential: function PublicKeyCredential() {} });
  afterEach(() => {
    vi.stubGlobal('window', { PublicKeyCredential: function PublicKeyCredential() {} });
  });

  it.each([
    ['NotAllowedError', 'register', 'The passkey request was cancelled or timed out. Try again.'],
    ['AbortError', 'authenticate', 'The passkey request was cancelled or timed out. Try again.'],
    ['InvalidStateError', 'register', 'This device already has a passkey for your account.'],
    ['NotSupportedError', 'register', "This browser or device doesn't support passkeys."],
    ['ConstraintError', 'register', "Your security key or device can't create this kind of passkey. Try another device."],
    ['SecurityError', 'authenticate', "Passkeys can't be used on this address. Open the app at its usual address and try again."],
  ] as const)('%s on %s is a friendly sentence, not the browser text', (name, ceremony, want) => {
    const got = passkeyErrorMessage(domError(name), ceremony, t, FALLBACK);
    expect(got).toBe(want);
    expect(got).not.toContain('raw browser text');
  });

  it('InvalidStateError while signing in is not "already registered"', () => {
    expect(passkeyErrorMessage(domError('InvalidStateError'), 'authenticate', t, FALLBACK)).toBe(FALLBACK);
  });

  it('an unknown error gets the fallback, never its own message', () => {
    expect(passkeyErrorMessage(domError('UnknownError', 'No available authenticator supported any of the specified pubKeyCredParams algorithms'), 'register', t, FALLBACK)).toBe(FALLBACK);
    expect(passkeyErrorMessage('boom', 'register', t, FALLBACK)).toBe(FALLBACK);
  });

  it('a server error keeps its own (already localized) message', () => {
    expect(passkeyErrorMessage(new ApiError(403, 'This passkey was refused.'), 'authenticate', t, FALLBACK)).toBe('This passkey was refused.');
  });

  it('a browser without WebAuthn says so', () => {
    vi.stubGlobal('window', {});
    expect(passkeyErrorMessage(new Error('WebAuthn is not supported in this browser'), 'register', t, FALLBACK)).toBe("This browser or device doesn't support passkeys.");
  });
});
