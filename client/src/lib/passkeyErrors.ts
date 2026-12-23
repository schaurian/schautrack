import type { TFunction } from 'i18next';
import { ApiError } from '@/api/client';

export type PasskeyCeremony = 'register' | 'authenticate';

/**
 * A user-facing message for a failed passkey ceremony.
 *
 * The browser's WebAuthn errors are DOMExceptions whose text is written for
 * developers ("No available authenticator supported any of the specified
 * pubKeyCredParams algorithms") and is not translated. SimpleWebAuthn rethrows
 * them as WebAuthnError but keeps the DOMException's `name`, so the name is
 * what is mapped here. A server error (ApiError) already carries a localized
 * message and passes through; anything else gets `fallback`.
 */
export function passkeyErrorMessage(err: unknown, ceremony: PasskeyCeremony, t: TFunction, fallback: string): string {
  if (err instanceof ApiError) return err.message;
  if (typeof window !== 'undefined' && typeof window.PublicKeyCredential !== 'function') {
    return t('passkeyErrors.notSupported', { ns: 'common' });
  }
  const name = err instanceof Error ? err.name : '';
  switch (name) {
    case 'NotAllowedError':
    case 'AbortError':
      return t('passkeyErrors.cancelled', { ns: 'common' });
    case 'InvalidStateError':
      // On create() it means this authenticator already holds a credential
      // for the account (excludeCredentials matched).
      return ceremony === 'register' ? t('passkeyErrors.alreadyRegistered', { ns: 'common' }) : fallback;
    case 'NotSupportedError':
      return t('passkeyErrors.notSupported', { ns: 'common' });
    case 'ConstraintError':
      return t('passkeyErrors.constraint', { ns: 'common' });
    case 'SecurityError':
      return t('passkeyErrors.security', { ns: 'common' });
    default:
      return fallback;
  }
}
