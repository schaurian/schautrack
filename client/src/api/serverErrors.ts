// The bare i18next singleton, as in client.ts (see the note there).
import i18n from 'i18next';

/**
 * The session surface answers errors as English prose (`{"error": "..."}`),
 * and the client used to show that text verbatim, so a German user read
 * "You cannot link to your own account." in an otherwise German UI.
 *
 * The server has no stable error codes on this surface, so the messages a user
 * meets in ordinary use are mapped here, by their exact text, to catalog keys.
 * Anything not listed (a new message, a generic "Failed to ...") falls through
 * unchanged: an English sentence beats a raw key. When a server message listed
 * here is reworded, `serverErrors.test.ts` keeps the two sides honest only for
 * the client half; grep internal/handler for the old text as well.
 *
 * Each value is a function with a literal key so `i18n:drift` sees the keys.
 */
const SERVER_ERRORS: Record<string, () => string> = {
  // Linking
  'You cannot link to your own account.': () => i18n.t('serverErrors.linkSelf', { ns: 'common' }),
  'You are already linked with this account.': () => i18n.t('serverErrors.linkAlreadyLinked', { ns: 'common' }),
  'No account found for that email.': () => i18n.t('serverErrors.linkNoAccount', { ns: 'common' }),
  'Request already sent and pending approval.': () => i18n.t('serverErrors.linkAlreadyRequested', { ns: 'common' }),
  'They already sent you a request. Check incoming requests below.': () => i18n.t('serverErrors.linkIncomingExists', { ns: 'common' }),
  'The other account already reached the linking limit.': () => i18n.t('serverErrors.linkOtherAtLimit', { ns: 'common' }),
  'The requester is already at the link limit.': () => i18n.t('serverErrors.linkRequesterAtLimit', { ns: 'common' }),
  // Sign-in, step-up, codes
  'Invalid credentials.': () => i18n.t('serverErrors.invalidCredentials', { ns: 'common' }),
  'Invalid 2FA code.': () => i18n.t('serverErrors.invalid2faCode', { ns: 'common' }),
  '2FA code is required.': () => i18n.t('serverErrors.twoFactorRequired', { ns: 'common' }),
  'Too many attempts.': () => i18n.t('serverErrors.tooManyAttempts', { ns: 'common' }),
  'Too many failed attempts. Please start over.': () => i18n.t('serverErrors.tooManyAttemptsStartOver', { ns: 'common' }),
  'Too many attempts. Please start over.': () => i18n.t('serverErrors.tooManyAttemptsStartOver', { ns: 'common' }),
  'Invalid or expired code.': () => i18n.t('serverErrors.invalidOrExpiredCode', { ns: 'common' }),
  'Invalid or expired verification code.': () => i18n.t('serverErrors.invalidOrExpiredCode', { ns: 'common' }),
  'Session expired.': () => i18n.t('serverErrors.sessionExpired', { ns: 'common' }),
  'Session invalid. Please log in again.': () => i18n.t('serverErrors.sessionExpired', { ns: 'common' }),
  // Registration and invites
  'Account already exists.': () => i18n.t('serverErrors.accountExists', { ns: 'common' }),
  'Registration requires an invite code.': () => i18n.t('serverErrors.inviteRequired', { ns: 'common' }),
  'Invalid invite code.': () => i18n.t('serverErrors.inviteInvalid', { ns: 'common' }),
  'This invite code has expired.': () => i18n.t('serverErrors.inviteExpired', { ns: 'common' }),
  'This invite code has already been used.': () => i18n.t('serverErrors.inviteUsed', { ns: 'common' }),
  'This invite code is for a different email address.': () => i18n.t('serverErrors.inviteOtherEmail', { ns: 'common' }),
  // Account
  'Passwords do not match.': () => i18n.t('serverErrors.passwordsDoNotMatch', { ns: 'common' }),
  'New passwords do not match.': () => i18n.t('serverErrors.passwordsDoNotMatch', { ns: 'common' }),
  'This email address is already in use.': () => i18n.t('serverErrors.emailInUse', { ns: 'common' }),
  'New email is the same as your current email.': () => i18n.t('serverErrors.emailUnchanged', { ns: 'common' }),
  'Cannot unlink — you need at least one login method.': () => i18n.t('serverErrors.lastLoginMethod', { ns: 'common' }),
  'Cannot delete — you need at least one login method.': () => i18n.t('serverErrors.lastLoginMethod', { ns: 'common' }),
  'Linked account not found.': () => i18n.t('serverErrors.linkedAccountNotFound', { ns: 'common' }),
  'Passkey not found.': () => i18n.t('serverErrors.passkeyNotFound', { ns: 'common' }),
  'This passkey was refused because it may have been copied. Sign in another way and remove it in Settings.': () => i18n.t('serverErrors.passkeyMayBeCopied', { ns: 'common' }),
  'Could not enable 2FA.': () => i18n.t('twofa.enableFailed', { ns: 'settings' }),
  'Could not regenerate codes.': () => i18n.t('twofa.regenerateFailed', { ns: 'settings' }),
  // Import
  'Invalid JSON file.': () => i18n.t('serverErrors.importInvalidJson', { ns: 'common' }),
  'No valid entries found in import file.': () => i18n.t('serverErrors.importNoEntries', { ns: 'common' }),
  'Invalid timezone in import file.': () => i18n.t('serverErrors.importInvalidTimezone', { ns: 'common' }),
  'Import failed — the file may contain invalid data.': () => i18n.t('serverErrors.importFailed', { ns: 'common' }),
  // Food, weight, plan
  'A saved food with that name already exists': () => i18n.t('serverErrors.savedFoodExists', { ns: 'common' }),
  'An entry needs at least a calorie value or one macro. This saved food has neither.': () => i18n.t('serverErrors.savedFoodEmpty', { ns: 'common' }),
  'Calories are computed from protein, carbs and fat for this entry': () => i18n.t('serverErrors.caloriesComputed', { ns: 'common' }),
  'Log a weight for that date first': () => i18n.t('serverErrors.weightFirst', { ns: 'common' }),
  'Log a weight entry before setting a goal.': () => i18n.t('serverErrors.weightBeforeGoal', { ns: 'common' }),
  'Image too large. Maximum size is 10MB.': () => i18n.t('serverErrors.imageTooLarge', { ns: 'common' }),
  'Invalid barcode format.': () => i18n.t('serverErrors.invalidBarcode', { ns: 'common' }),
  'Could not identify food in the description.': () => i18n.t('serverErrors.noFoodInDescription', { ns: 'common' }),
  // Copying entries (a recent food or a selection whose entry was deleted meanwhile)
  'Entry not found': () => i18n.t('serverErrors.entryNotFound', { ns: 'common' }),
  'No entries to copy': () => i18n.t('serverErrors.nothingToCopy', { ns: 'common' }),
};

/** The server's message in the UI language when it is a known one, else unchanged. */
export function localizeServerError(message: string): string {
  const translate = SERVER_ERRORS[message];
  return translate ? translate() : message;
}

/** Exposed for the catalog test only. */
export const KNOWN_SERVER_ERRORS = Object.keys(SERVER_ERRORS);
