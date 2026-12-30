package handler

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/session"
)

type PasskeyHandler struct {
	Pool         *pgxpool.Pool
	WebAuthn     *webauthn.WebAuthn
	SessionStore *session.Store
	TrustProxy   bool // for audit log IP extraction
}

// androidAPKKeyHashPrefix is the WebAuthn origin prefix an Android app's
// Credential Manager reports in clientDataJSON instead of an https origin.
const androidAPKKeyHashPrefix = "android:apk-key-hash:"

// AndroidAPKKeyHashOrigin derives the WebAuthn origin Android reports for an
// app signed with the certificate whose SHA-256 fingerprint is fp: the prefix
// followed by the 32 raw digest bytes, base64url without padding. fp is the
// colon-separated hex form ANDROID_CERT_FINGERPRINTS and assetlinks use
// (e.g. "AB:CD:…"); case does not matter.
func AndroidAPKKeyHashOrigin(fp string) (string, error) {
	raw, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(fp), ":", ""))
	if err != nil {
		return "", fmt.Errorf("fingerprint %q is not hex: %w", fp, err)
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("fingerprint %q is %d bytes, want a 32-byte SHA-256", fp, len(raw))
	}
	return androidAPKKeyHashPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// AndroidAPKKeyHashOrigins derives one passkey origin per configured signing
// fingerprint, so the app's passkey ceremonies verify against this server.
// A malformed fingerprint is logged and skipped rather than failing startup:
// assetlinks would be just as broken for it, and the web origins still work.
func AndroidAPKKeyHashOrigins(fingerprints []string) []string {
	var out []string
	for _, fp := range fingerprints {
		o, err := AndroidAPKKeyHashOrigin(fp)
		if err != nil {
			slog.Warn("ignoring ANDROID_CERT_FINGERPRINTS entry for passkey origins", "error", err)
			continue
		}
		out = append(out, o)
	}
	return out
}

// PasskeyRPOrigins is the WebAuthn RPOrigins list: the configured web origins
// (https://<rpID> when none are configured) followed by the Android app's
// android:apk-key-hash: origins, one per signing fingerprint that
// assetlinks.json vouches for. All go into RPOrigins — go-webauthn matches a
// host-less origin there by exact string — and none into RPOpaqueOrigins,
// whose validation would reject an admin-entered android origin in RPOrigins.
func PasskeyRPOrigins(configured []string, rpID string, fingerprints []string) []string {
	origins := append([]string(nil), configured...)
	if len(origins) == 0 {
		origins = []string{"https://" + rpID}
	}
	return append(origins, AndroidAPKKeyHashOrigins(fingerprints)...)
}

// webauthnUser adapts our user model to go-webauthn's User interface.
type webauthnUser struct {
	id          int
	email       string
	credentials []webauthn.Credential
}

func (u *webauthnUser) WebAuthnID() []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(u.id))
	return b
}

func (u *webauthnUser) WebAuthnName() string                       { return u.email }
func (u *webauthnUser) WebAuthnDisplayName() string                { return u.email }
func (u *webauthnUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

func passkeysToCredentials(records []service.PasskeyRecord) []webauthn.Credential {
	creds := make([]webauthn.Credential, len(records))
	for i, r := range records {
		var transports []protocol.AuthenticatorTransport
		if r.Transports != "" {
			for _, t := range strings.Split(r.Transports, ",") {
				transports = append(transports, protocol.AuthenticatorTransport(t))
			}
		}
		creds[i] = webauthn.Credential{
			ID:              r.CredentialID,
			PublicKey:       r.PublicKey,
			AttestationType: r.AttestationType,
			Transport:       transports,
			Flags: webauthn.CredentialFlags{
				BackupEligible: r.BackupEligible,
				BackupState:    r.BackupState,
			},
			Authenticator: webauthn.Authenticator{
				SignCount: uint32(r.SignCount),
				AAGUID:    r.AAGUID,
			},
		}
	}
	return creds
}

// ErrPasskeyCloneWarning is the answer to an assertion whose signature counter
// went backwards on a passkey that lives on one device.
const ErrPasskeyCloneWarning = "This passkey was refused because it may have been copied. Sign in another way and remove it in Settings."

// counterVerdict is what an assertion's signature counter says about it.
type counterVerdict int

const (
	counterOK        counterVerdict = iota // advanced, or 0 on both sides
	counterAnomaly                         // did not advance; accepted and audited
	counterRegressed                       // went backwards on a device-bound key; refused
)

// judgeSignCounter decides what to do with an assertion's signature counter.
//
// WebAuthn (L3 §7.2 step 22) leaves the reaction to a counter that did not
// advance to the relying party, and the counter is unreliable in practice:
//   - 0 means "this authenticator has no counter". A credential that counted
//     and later reports 0 (moved to a provider that does not count, or one that
//     switched to the synced-passkey convention of always 0) is the same key,
//     not a copy. It is accepted, and the stored counter is reset to 0.
//   - A backup-eligible (synced) credential may keep one counter per device,
//     so the device that is behind reports a lower value on every use. That is
//     accepted and audited: refusing it would lock that device out for good,
//     since a refusal never advances the stored counter.
//   - The same non-zero value again is not "backwards". It is accepted and
//     audited rather than refused, for the same reason.
//
// Only a non-zero counter that is strictly below the stored one on a
// credential that is not backup-eligible (a hardware key, whose counter
// lives in one secure element) is refused: that is the one case in which a
// second copy of the key is the likely explanation. The large relying
// parties treat the counter the same way: synced passkeys are not judged by
// it, device-bound keys may be.
func judgeSignCounter(stored, reported uint32, backupEligible bool) counterVerdict {
	switch {
	case reported > stored, reported == 0 && stored == 0:
		return counterOK
	case reported != 0 && reported < stored && !backupEligible:
		return counterRegressed
	default:
		return counterAnomaly
	}
}

// refuseClonedPasskey judges the assertion's signature counter (reported, as
// the authenticator sent it) against the stored one. It audits an assertion
// whose counter did not advance, answers 403 when judgeSignCounter refuses it,
// and reports whether it did. A refusal leaves the stored counter as it was.
//
// The counter must come from the parsed assertion: when go-webauthn flags
// CloneWarning it leaves credential.Authenticator.SignCount at the stored
// value, so the credential alone cannot tell a reset to 0 from a regression.
func refuseClonedPasskey(w http.ResponseWriter, r *http.Request, pool *pgxpool.Pool, trustProxy bool,
	userID, passkeyID int, credential *webauthn.Credential, reported uint32) bool {
	if !credential.Authenticator.CloneWarning {
		return false
	}
	stored := credential.Authenticator.SignCount
	verdict := judgeSignCounter(stored, reported, credential.Flags.BackupEligible)
	meta := map[string]any{"passkey_id": passkeyID, "stored_sign_count": stored,
		"reported_sign_count": reported, "backup_eligible": credential.Flags.BackupEligible}
	switch verdict {
	case counterRegressed:
		slog.Warn("passkey assertion refused: signature counter went backwards", "user_id", userID, "passkey_id", passkeyID)
		service.WriteAudit(r.Context(), pool, trustProxy, &userID, service.AuditPasskeyCloneWarning, r, meta)
		ErrorJSON(w, http.StatusForbidden, ErrPasskeyCloneWarning)
		return true
	case counterAnomaly:
		slog.Info("passkey signature counter did not advance; accepted", "user_id", userID, "passkey_id", passkeyID)
		service.WriteAudit(r.Context(), pool, trustProxy, &userID, service.AuditPasskeyCounterAnomaly, r, meta)
	}
	return false
}

// assertionCounter is the signature counter the authenticator reported.
func assertionCounter(parsed *protocol.ParsedCredentialAssertionData) uint32 {
	return parsed.Response.AuthenticatorData.Counter
}

// requireUserVerification makes the assertion check demand the UV flag,
// whatever the stored ceremony data says. Passkey login skips the TOTP step
// and passkey step-up stands in for password+TOTP, which is only sound if the
// authenticator verified the person (PIN or biometric), not merely their
// presence (a tap on a PIN-less key). Begin already requests "required";
// forcing it here as well covers a challenge issued before that change (a
// rolling deploy) or any begin path that forgets to ask.
func requireUserVerification(sd *webauthn.SessionData) {
	sd.UserVerification = protocol.VerificationRequired
}

// RegisterBegin starts WebAuthn registration for the current user.
func (h *PasskeyHandler) RegisterBegin(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	if user == nil {
		ErrorJSON(w, http.StatusUnauthorized, "Not authenticated")
		return
	}

	count, _ := service.CountPasskeys(r.Context(), h.Pool, user.ID)
	if count >= service.MaxPasskeys {
		ErrorJSON(w, http.StatusBadRequest, "Maximum number of passkeys reached.")
		return
	}

	existing, _ := service.ListPasskeys(r.Context(), h.Pool, user.ID)
	wUser := &webauthnUser{
		id:          user.ID,
		email:       user.Email,
		credentials: passkeysToCredentials(existing),
	}

	excludeList := make([]protocol.CredentialDescriptor, len(wUser.credentials))
	for i, c := range wUser.credentials {
		excludeList[i] = protocol.CredentialDescriptor{
			Type:         protocol.PublicKeyCredentialType,
			CredentialID: c.ID,
			Transport:    c.Transport,
		}
	}

	options, sessionData, err := h.WebAuthn.BeginRegistration(wUser,
		webauthn.WithExclusions(excludeList),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired}),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
	)
	if err != nil {
		slog.Error("WebAuthn BeginRegistration failed", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Failed to start passkey registration.")
		return
	}

	sess := session.GetSession(r)
	sessionBytes, _ := json.Marshal(sessionData)
	sess.Set("webauthn_registration", string(sessionBytes))

	JSON(w, http.StatusOK, options)
}

// RegisterFinish completes WebAuthn registration.
func (h *PasskeyHandler) RegisterFinish(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	if user == nil {
		ErrorJSON(w, http.StatusUnauthorized, "Not authenticated")
		return
	}

	sess := session.GetSession(r)
	sessionStr := sess.GetString("webauthn_registration")
	if sessionStr == "" {
		ErrorJSON(w, http.StatusBadRequest, "No registration in progress.")
		return
	}
	sess.Delete("webauthn_registration")

	var sessionData webauthn.SessionData
	if err := json.Unmarshal([]byte(sessionStr), &sessionData); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid session data.")
		return
	}
	requireUserVerification(&sessionData)

	existing, _ := service.ListPasskeys(r.Context(), h.Pool, user.ID)
	wUser := &webauthnUser{
		id:          user.ID,
		email:       user.Email,
		credentials: passkeysToCredentials(existing),
	}

	credential, err := h.WebAuthn.FinishRegistration(wUser, sessionData, r)
	if err != nil {
		slog.Error("WebAuthn FinishRegistration failed", "error", err)
		ErrorJSON(w, http.StatusBadRequest, "Passkey registration failed.")
		return
	}

	// Get name from query parameter or use default
	name := r.URL.Query().Get("name")
	if name == "" {
		name = "Passkey"
	}
	if len(name) > 50 {
		name = name[:50]
	}

	var transports []string
	for _, t := range credential.Transport {
		transports = append(transports, string(t))
	}

	err = service.CreatePasskey(r.Context(), h.Pool, user.ID,
		credential.ID, credential.PublicKey, credential.AttestationType,
		strings.Join(transports, ","), name,
		int(credential.Authenticator.SignCount), credential.Authenticator.AAGUID,
		credential.Flags.BackupEligible, credential.Flags.BackupState)
	if err != nil {
		slog.Error("Failed to store passkey", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Failed to save passkey.")
		return
	}

	service.WriteAudit(r.Context(), h.Pool, h.TrustProxy, &user.ID, service.AuditPasskeyAdded, r,
		map[string]any{"name": name, "transports": transports})
	OkJSON(w)
}

// webauthnLoginExpectField holds, for a passkey login that must sign in one
// particular account, that account's email (lower-cased).
const webauthnLoginExpectField = "webauthn_login_expect"

// ErrPasskeyAccountMismatch is LoginFinish's answer when the passkey belongs
// to another account than the one the login was started for.
const ErrPasskeyAccountMismatch = "passkey_account_mismatch"

// LoginBegin starts WebAuthn assertion for login (no user context needed).
//
// ?expect_email=<email> binds the login to one account: the native app's
// re-auth signs in again as the account it already holds, and LoginFinish
// refuses a passkey of any other account rather than switching accounts.
func (h *PasskeyHandler) LoginBegin(w http.ResponseWriter, r *http.Request) {
	expect := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("expect_email")))
	if len(expect) > 254 || (expect != "" && !strings.Contains(expect, "@")) {
		ErrorJSON(w, http.StatusBadRequest, "Invalid expect_email.")
		return
	}
	options, sessionData, err := h.WebAuthn.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		slog.Error("WebAuthn BeginDiscoverableLogin failed", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Failed to start passkey login.")
		return
	}

	sess := session.GetSession(r)
	sessionBytes, _ := json.Marshal(sessionData)
	sess.Set("webauthn_login", string(sessionBytes))
	if expect != "" {
		sess.Set(webauthnLoginExpectField, expect)
	} else {
		sess.Delete(webauthnLoginExpectField)
	}

	JSON(w, http.StatusOK, options)
}

// LoginFinish completes WebAuthn assertion and logs in the user.
func (h *PasskeyHandler) LoginFinish(w http.ResponseWriter, r *http.Request) {
	sess := session.GetSession(r)
	sessionStr := sess.GetString("webauthn_login")
	if sessionStr == "" {
		ErrorJSON(w, http.StatusBadRequest, "No login in progress.")
		return
	}
	sess.Delete("webauthn_login")
	expect := sess.GetString(webauthnLoginExpectField)
	sess.Delete(webauthnLoginExpectField)

	var sessionData webauthn.SessionData
	if err := json.Unmarshal([]byte(sessionStr), &sessionData); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid session data.")
		return
	}
	requireUserVerification(&sessionData)

	// Discoverable login: the handler function resolves the user from the credential
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		record, err := service.FindPasskeyByCredentialID(r.Context(), h.Pool, rawID)
		if err != nil {
			return nil, err
		}
		allPasskeys, _ := service.ListPasskeys(r.Context(), h.Pool, record.UserID)

		var email string
		_ = h.Pool.QueryRow(r.Context(), "SELECT email FROM users WHERE id = $1", record.UserID).Scan(&email)

		return &webauthnUser{
			id:          record.UserID,
			email:       email,
			credentials: passkeysToCredentials(allPasskeys),
		}, nil
	}

	// Parsed here rather than inside FinishDiscoverableLogin: the counter the
	// authenticator reported is needed by refuseClonedPasskey.
	parsed, err := protocol.ParseCredentialRequestResponse(r)
	var credential *webauthn.Credential
	if err == nil {
		credential, err = h.WebAuthn.ValidateDiscoverableLogin(handler, sessionData, parsed)
	}
	if err != nil {
		slog.Error("WebAuthn FinishDiscoverableLogin failed", "error", err)
		ErrorJSON(w, http.StatusUnauthorized, "Passkey login failed.")
		return
	}

	// Find the user from the credential
	record, err := service.FindPasskeyByCredentialID(r.Context(), h.Pool, credential.ID)
	if err != nil {
		ErrorJSON(w, http.StatusUnauthorized, "Passkey not found.")
		return
	}

	if refuseClonedPasskey(w, r, h.Pool, h.TrustProxy, record.UserID, record.ID, credential, assertionCounter(parsed)) {
		return
	}

	// A login bound to one account (re-auth) never signs in another.
	if expect != "" {
		var accountEmail string
		if err := h.Pool.QueryRow(r.Context(), `SELECT LOWER(email) FROM users WHERE id = $1`, record.UserID).Scan(&accountEmail); err != nil || accountEmail != expect {
			slog.Warn("passkey re-auth rejected: passkey belongs to another account", "user_id", record.UserID)
			ErrorJSON(w, http.StatusForbidden, ErrPasskeyAccountMismatch)
			return
		}
	}

	// Update sign count, backup state, and last used. BackupState can flip over a
	// credential's lifetime (e.g., when a user enables iCloud Keychain sync), so
	// we refresh the stored value on every successful login.
	_ = service.UpdatePasskeyUsage(r.Context(), h.Pool, credential.ID,
		int(assertionCounter(parsed)), credential.Flags.BackupState)

	// Log in without the TOTP step: the assertion was user-verified (PIN or
	// biometric on the authenticator, enforced by requireUserVerification),
	// so the passkey alone is two factors — the device and the PIN/biometric.
	newSess, _ := h.SessionStore.Regenerate(r, sess)
	session.SetSession(r, newSess)
	newSess.SetUserID(record.UserID)
	recordLogin(r.Context(), h.Pool, record.UserID)
	newSess.Set("auth_method", "passkey")

	OkJSON(w)
}

// Delete removes a passkey.
func (h *PasskeyHandler) Delete(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	if user == nil {
		ErrorJSON(w, http.StatusUnauthorized, "Not authenticated")
		return
	}

	var body struct {
		ID int `json:"id"`
	}
	if err := ReadJSON(r, &body); err != nil || !model.ValidID(body.ID) {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	// The account keeps at least one login method; see RemoveLoginMethod.
	switch err := service.RemoveLoginMethod(r.Context(), h.Pool, service.LoginMethodPasskey, body.ID, user.ID); {
	case errors.Is(err, service.ErrLoginMethodNotFound):
		// Nothing was removed, so no session ends and nothing is audited.
		ErrorJSON(w, http.StatusNotFound, "Passkey not found.")
		return
	case errors.Is(err, service.ErrLastLoginMethod):
		ErrorJSON(w, http.StatusBadRequest, "Cannot delete — you need at least one login method.")
		return
	case err != nil:
		slog.Error("passkey removal failed", "error", err, "user_id", user.ID)
		ErrorJSON(w, http.StatusInternalServerError, "Failed to delete passkey.")
		return
	}
	// A session opened with the removed passkey must not outlive it. Which
	// session a passkey opened is not recorded, so every other session of
	// the account ends; the one the user is acting from stays.
	if err := invalidateUserSessions(r.Context(), h.Pool, user.ID, session.GetSession(r).ID); err != nil {
		slog.Error("failed to sign out other sessions after passkey removal", "error", err, "user_id", user.ID)
	}

	service.WriteAudit(r.Context(), h.Pool, h.TrustProxy, &user.ID, service.AuditPasskeyDeleted, r,
		map[string]any{"passkey_id": body.ID})
	OkJSON(w)
}

// Rename changes a passkey's name.
func (h *PasskeyHandler) Rename(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	if user == nil {
		ErrorJSON(w, http.StatusUnauthorized, "Not authenticated")
		return
	}

	var body struct {
		ID   int    `json:"id"`
		Name string `json:"name"`
	}
	if err := ReadJSON(r, &body); err != nil || !model.ValidID(body.ID) {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" || len(body.Name) > 50 {
		ErrorJSON(w, http.StatusBadRequest, "Name must be 1-50 characters.")
		return
	}

	if err := service.RenamePasskey(r.Context(), h.Pool, body.ID, user.ID, body.Name); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to rename passkey.")
		return
	}

	service.WriteAudit(r.Context(), h.Pool, h.TrustProxy, &user.ID, service.AuditPasskeyRenamed, r,
		map[string]any{"passkey_id": body.ID, "new_name": body.Name})
	OkJSON(w)
}

// List returns the user's passkeys.
func (h *PasskeyHandler) List(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	if user == nil {
		ErrorJSON(w, http.StatusUnauthorized, "Not authenticated")
		return
	}

	passkeys, err := service.ListPasskeys(r.Context(), h.Pool, user.ID)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to list passkeys.")
		return
	}

	type passkeyItem struct {
		ID         int     `json:"id"`
		Name       string  `json:"name"`
		CreatedAt  string  `json:"createdAt"`
		LastUsedAt *string `json:"lastUsedAt"`
	}

	items := make([]passkeyItem, len(passkeys))
	for i, p := range passkeys {
		item := passkeyItem{
			ID:        p.ID,
			Name:      p.Name,
			CreatedAt: p.CreatedAt.Format("2006-01-02T15:04:05Z"),
		}
		if p.LastUsedAt != nil {
			s := p.LastUsedAt.Format("2006-01-02T15:04:05Z")
			item.LastUsedAt = &s
		}
		items[i] = item
	}

	JSON(w, http.StatusOK, map[string]any{"ok": true, "passkeys": items})
}
