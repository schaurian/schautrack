package handler

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/middleware"
	"schautrack/internal/service"
	"schautrack/internal/session"
)

// StepUpHandler implements the elevation endpoints used by sensitive auth-method
// changes. A successful call sets the session's step_up_at timestamp, granting
// the client a session.StepUpTTL window during which gated endpoints accept
// requests without re-authenticating.
type StepUpHandler struct {
	Pool         *pgxpool.Pool
	WebAuthn     *webauthn.WebAuthn
	SessionStore *session.Store
	TrustProxy   bool // for audit log IP extraction
}

// maxStepUpFailures is the per-session ceiling on failed step-up attempts
// before we destroy the session and force fresh login. Defense against an
// attacker with momentary session access (e.g. stolen cookie) brute-forcing
// the password — the IP rate limiter handles network-level abuse, this
// counter handles intra-session abuse and survives IP changes.
const maxStepUpFailures = 5

// recordStepUpFailure increments the per-session failure counter. On the
// maxStepUpFailures'th failure it destroys the session, writes an audit
// row, and emits a 401 with lockout:true so the client can redirect to
// /login. Returns true if a lockout response was written; the caller must
// then return without writing anything else.
func (h *StepUpHandler) recordStepUpFailure(
	w http.ResponseWriter, r *http.Request, sess *session.Session,
	userID int, reason, method string,
) bool {
	failures, _ := sess.GetInt("step_up_failures")
	failures++
	sess.Set("step_up_failures", failures)

	service.WriteAudit(r.Context(), h.Pool, h.TrustProxy, &userID, service.AuditStepUpFailed, r,
		map[string]any{"reason": reason, "method": method, "attempt": failures})

	if failures >= maxStepUpFailures {
		service.WriteAudit(r.Context(), h.Pool, h.TrustProxy, &userID, service.AuditStepUpLockout, r,
			map[string]any{"failures": failures, "method": method})
		_ = h.SessionStore.Destroy(w, r, sess)
		JSON(w, http.StatusUnauthorized, map[string]any{
			"error":   "Too many failed attempts. Please log in again.",
			"lockout": true,
		})
		return true
	}
	return false
}

// recordStepUpSuccess clears the failure counter on a clean step-up.
func recordStepUpSuccess(sess *session.Session) {
	sess.Delete("step_up_failures")
}

// PasswordTOTP handles POST /api/auth/step-up
// Body: {password, token?}. If the user has TOTP enabled, token is required
// and may be either the current TOTP code or a backup code.
func (h *StepUpHandler) PasswordTOTP(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	if user == nil {
		ErrorJSON(w, http.StatusUnauthorized, "Not authenticated")
		return
	}
	var body struct {
		Password string `json:"password"`
		Token    string `json:"token"`
	}
	if err := ReadJSON(r, &body); err != nil || body.Password == "" {
		ErrorJSON(w, http.StatusBadRequest, "Password is required.")
		return
	}

	var hash string
	if err := h.Pool.QueryRow(r.Context(),
		"SELECT COALESCE(password_hash, '') FROM users WHERE id = $1", user.ID,
	).Scan(&hash); err != nil || hash == "" {
		ErrorJSON(w, http.StatusBadRequest, "No password set on this account.")
		return
	}
	sess := session.GetSession(r)

	valid, _ := verifyPassword(hash, body.Password)
	if !valid {
		if h.recordStepUpFailure(w, r, sess, user.ID, "wrong_password", "password") {
			return
		}
		ErrorJSON(w, http.StatusUnauthorized, "Invalid credentials.")
		return
	}

	if user.TOTPEnabled && user.TOTPSecret != nil {
		if body.Token == "" {
			if h.recordStepUpFailure(w, r, sess, user.ID, "missing_totp", "password") {
				return
			}
			ErrorJSON(w, http.StatusUnauthorized, "2FA code is required.")
			return
		}
		totpOK, err := service.ConsumeTOTP(r.Context(), h.Pool, user.ID, *user.TOTPSecret, body.Token)
		if err != nil {
			ErrorJSON(w, http.StatusInternalServerError, "Step-up failed.")
			return
		}
		if !totpOK && !verifyAndUseBackupCodeForLogin(r, h.Pool, user.ID, body.Token) {
			if h.recordStepUpFailure(w, r, sess, user.ID, "wrong_totp", "password") {
				return
			}
			ErrorJSON(w, http.StatusUnauthorized, "Invalid 2FA code.")
			return
		}
	}

	recordStepUpSuccess(sess)
	sess.MarkStepUp()
	OkJSON(w)
}

// PasskeyBegin handles POST /api/auth/step-up/passkey/begin
// Returns assertion options scoped to the current user's credentials only
// (non-discoverable — we already know who's logged in).
func (h *StepUpHandler) PasskeyBegin(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	if user == nil {
		ErrorJSON(w, http.StatusUnauthorized, "Not authenticated")
		return
	}
	existing, _ := service.ListPasskeys(r.Context(), h.Pool, user.ID)
	if len(existing) == 0 {
		ErrorJSON(w, http.StatusBadRequest, "No passkey registered.")
		return
	}
	wUser := &webauthnUser{
		id:          user.ID,
		email:       user.Email,
		credentials: passkeysToCredentials(existing),
	}
	options, sessionData, err := h.WebAuthn.BeginLogin(wUser, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		slog.Error("step-up BeginLogin failed", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Failed to start step-up.")
		return
	}
	sess := session.GetSession(r)
	sb, _ := json.Marshal(sessionData)
	sess.Set("webauthn_step_up", string(sb))
	JSON(w, http.StatusOK, options)
}

// PasskeyFinish handles POST /api/auth/step-up/passkey/finish
func (h *StepUpHandler) PasskeyFinish(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	if user == nil {
		ErrorJSON(w, http.StatusUnauthorized, "Not authenticated")
		return
	}
	sess := session.GetSession(r)
	stored := sess.GetString("webauthn_step_up")
	if stored == "" {
		ErrorJSON(w, http.StatusBadRequest, "No step-up in progress.")
		return
	}
	sess.Delete("webauthn_step_up")

	var sessionData webauthn.SessionData
	if err := json.Unmarshal([]byte(stored), &sessionData); err != nil {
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
	parsed, err := protocol.ParseCredentialRequestResponse(r)
	var credential *webauthn.Credential
	if err == nil {
		credential, err = h.WebAuthn.ValidateLogin(wUser, sessionData, parsed)
	}
	if err != nil {
		slog.Error("step-up FinishLogin failed", "error", err)
		if h.recordStepUpFailure(w, r, sess, user.ID, "passkey_assertion_failed", "passkey") {
			return
		}
		ErrorJSON(w, http.StatusUnauthorized, "Step-up failed.")
		return
	}
	passkeyID := 0
	for _, p := range existing {
		if bytes.Equal(p.CredentialID, credential.ID) {
			passkeyID = p.ID
		}
	}
	if refuseClonedPasskey(w, r, h.Pool, h.TrustProxy, user.ID, passkeyID, credential, assertionCounter(parsed)) {
		return
	}
	_ = service.UpdatePasskeyUsage(r.Context(), h.Pool, credential.ID,
		int(assertionCounter(parsed)), credential.Flags.BackupState)

	recordStepUpSuccess(sess)
	sess.MarkStepUp()
	OkJSON(w)
}
