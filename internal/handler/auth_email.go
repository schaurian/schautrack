package handler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"schautrack/internal/middleware"
	"schautrack/internal/service"
	"schautrack/internal/session"
)

// VerifyEmail handles POST /api/auth/verify-email
func (h *AuthHandler) VerifyEmail(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code string `json:"code"`
	}
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	sess := session.GetSession(r)
	email := sess.GetString("verifyEmail")
	if email == "" {
		ErrorJSON(w, http.StatusBadRequest, "No verification session.")
		return
	}

	code := strings.TrimSpace(body.Code)
	if code == "" {
		ErrorJSON(w, http.StatusBadRequest, "Code is required.")
		return
	}

	// The attempt cap is a database counter claimed before the code is
	// compared (service/code_attempts.go), so parallel guesses on one cookie
	// or guesses spread over many cookies all count. An address with no
	// account has no code to guess; it gets the same answer as a wrong code.
	ctx := r.Context()
	var userID int
	if err := h.Pool.QueryRow(ctx, "SELECT id FROM users WHERE email = $1", email).Scan(&userID); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid or expired code.")
		return
	}
	allowed, err := service.ClaimCodeAttempt(ctx, h.Pool, userID, service.CodePurposeVerifyEmail)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not verify email.")
		return
	}
	if !allowed {
		ErrorJSON(w, http.StatusTooManyRequests, "Too many attempts. Request a new code.")
		return
	}

	// Never write the response while the transaction is open: the reply
	// triggers the session save, which needs a second pool connection, and
	// enough concurrent requests each holding one would starve the pool.
	if errMsg, status := h.consumeVerificationCode(ctx, userID, code); errMsg != "" {
		ErrorJSON(w, status, errMsg)
		return
	}
	_ = service.ResetCodeAttempts(ctx, h.Pool, userID, service.CodePurposeVerifyEmail)

	sess.Delete("verifyEmail")
	// Rotate the session ID on privilege elevation to prevent session fixation,
	// mirroring the login path (auth.go).
	newSess, regenErr := h.SessionStore.Regenerate(r, sess)
	if regenErr != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not verify email.")
		return
	}
	newSess.SetUserID(userID)
	recordLogin(r.Context(), h.Pool, userID)
	newSess.Set("auth_method", "password")
	session.SetSession(r, newSess)
	OkJSON(w)
}

// consumeVerificationCode marks the account's registration code used and the
// email verified, in one transaction that is closed before it returns. It
// answers "" on success, otherwise the error text and status to reply with.
// Email-change codes (new_email set) are not registration codes.
func (h *AuthHandler) consumeVerificationCode(ctx context.Context, userID int, code string) (string, int) {
	tx, err := h.Pool.Begin(ctx)
	if err != nil {
		return "Could not verify email.", http.StatusInternalServerError
	}
	defer tx.Rollback(ctx)

	// Atomically find and mark the token as used to prevent TOCTOU races.
	tag, err := tx.Exec(ctx, `
		UPDATE email_verification_tokens
		SET used = TRUE
		WHERE user_id = $1
			AND token = $2
			AND used = FALSE
			AND new_email IS NULL
			AND expires_at > NOW()`,
		userID, code)
	if err != nil {
		return "Could not verify email.", http.StatusInternalServerError
	}
	if tag.RowsAffected() == 0 {
		return "Invalid or expired code.", http.StatusBadRequest
	}
	if _, err := tx.Exec(ctx, "UPDATE users SET email_verified = TRUE, email_proven = TRUE WHERE id = $1", userID); err != nil {
		return "Could not verify email.", http.StatusInternalServerError
	}
	if err := tx.Commit(ctx); err != nil {
		return "Could not verify email.", http.StatusInternalServerError
	}
	return "", 0
}

// issueVerificationCode invalidates the account's older unused registration
// codes, stores a new one and resets the attempt counter, so every code gets
// its own MaxCodeAttempts and no more.
func issueVerificationCode(ctx context.Context, db service.Execer, userID int) (string, error) {
	if _, err := db.Exec(ctx,
		"UPDATE email_verification_tokens SET used = TRUE WHERE user_id = $1 AND used = FALSE AND new_email IS NULL",
		userID); err != nil {
		return "", err
	}
	code := service.GenerateResetCode()
	if _, err := db.Exec(ctx,
		"INSERT INTO email_verification_tokens (user_id, token, expires_at) VALUES ($1, $2, $3)",
		userID, code, time.Now().Add(30*time.Minute)); err != nil {
		return "", err
	}
	if err := service.ResetCodeAttempts(ctx, db, userID, service.CodePurposeVerifyEmail); err != nil {
		return "", err
	}
	return code, nil
}

// VerifyEmailResend handles POST /api/auth/verify-email/resend
func (h *AuthHandler) VerifyEmailResend(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Captcha string `json:"captcha"`
	}
	if err := ReadOptionalJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "The request body is not valid JSON.")
		return
	}

	sess := session.GetSession(r)
	email := sess.GetString("verifyEmail")
	if email == "" {
		ErrorJSON(w, http.StatusBadRequest, "No verification session.")
		return
	}

	resendAttempts, _ := sess.GetInt("resendAttempts")
	if resendAttempts >= 3 {
		ErrorJSON(w, http.StatusTooManyRequests, "Too many resend requests.")
		return
	}

	if resendAttempts > 0 {
		lastResendAt, _ := sess.GetInt64("lastResendAt")
		elapsed := time.Since(time.Unix(int64(lastResendAt), 0))
		if elapsed < 5*time.Minute {
			remaining := int((5*time.Minute - elapsed).Seconds())
			JSON(w, http.StatusTooManyRequests, map[string]any{
				"ok": false, "error": fmt.Sprintf("Please wait %ds.", remaining),
				"cooldown": remaining,
			})
			return
		}
		captchaAnswer := sess.GetString(resendCaptchaKey)
		if !service.VerifyCaptcha(captchaAnswer, body.Captcha) {
			c := issueCaptcha(sess, resendCaptchaKey)
			JSON(w, http.StatusBadRequest, map[string]any{
				"ok": false, "error": "Invalid captcha.", "captchaSvg": c.Data, "captchaQuestion": c.Question, "requireCaptcha": true,
			})
			return
		}
		sess.Delete(resendCaptchaKey)
	}

	var userID int
	var emailVerified bool
	var userLanguage *string
	err := h.Pool.QueryRow(r.Context(), "SELECT id, email_verified, language FROM users WHERE email = $1", email).Scan(&userID, &emailVerified, &userLanguage)
	if err != nil {
		ErrorJSON(w, http.StatusBadRequest, "User not found.")
		return
	}
	if emailVerified {
		OkJSON(w, map[string]any{"alreadyVerified": true})
		return
	}

	code, err := issueVerificationCode(r.Context(), h.Pool, userID)
	if err != nil {
		slog.Error("failed to insert verification token during resend", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Could not send verification email.")
		return
	}
	if err := h.Email.SendVerificationEmail(email, code, derefLang(userLanguage)); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not send verification email. Please try again.")
		return
	}

	sess.Set("resendAttempts", resendAttempts+1)
	sess.Set("lastResendAt", float64(time.Now().Unix()))

	if resendAttempts == 0 {
		c := issueCaptcha(sess, resendCaptchaKey)
		JSON(w, http.StatusOK, map[string]any{"ok": true, "nextRequiresCaptcha": true, "captchaSvg": c.Data})
		return
	}
	OkJSON(w)
}

// EmailChangeRequest handles POST /settings/email/request.
// Authorized by the step-up middleware — caller has already proven identity.
func (h *AuthHandler) EmailChangeRequest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NewEmail string `json:"new_email"`
	}
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	user := middleware.GetCurrentUser(r)

	// Same gate as registration and OIDC auto-provisioning. Without it the
	// registration check is trivially bypassed: sign up with a good address,
	// then change it to anything. The old check here ("contains an @") let
	// "<script>@x" and a 5 MB string straight through.
	newEmail, err := validateEmail(body.NewEmail)
	if err != nil {
		ErrorJSON(w, http.StatusBadRequest, err.Error())
		return
	}
	if newEmail == strings.ToLower(user.Email) {
		ErrorJSON(w, http.StatusBadRequest, "New email is the same as your current email.")
		return
	}

	var exists bool
	if err := h.Pool.QueryRow(r.Context(), "SELECT EXISTS(SELECT 1 FROM users WHERE LOWER(email) = $1)", newEmail).Scan(&exists); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not check email availability.")
		return
	}
	if exists {
		ErrorJSON(w, http.StatusConflict, "This email address is already in use.")
		return
	}

	// A new code replaces every older unused one and starts a fresh attempt
	// counter, so each code gets MaxCodeAttempts guesses and no more.
	if _, err := h.Pool.Exec(r.Context(),
		"UPDATE email_verification_tokens SET used = TRUE WHERE user_id = $1 AND used = FALSE AND new_email IS NOT NULL",
		user.ID); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not initiate email change.")
		return
	}
	code := service.GenerateResetCode()
	if _, err := h.Pool.Exec(r.Context(),
		"INSERT INTO email_verification_tokens (user_id, token, expires_at, new_email) VALUES ($1, $2, $3, $4)",
		user.ID, code, time.Now().Add(30*time.Minute), newEmail); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not initiate email change.")
		return
	}
	if err := service.ResetCodeAttempts(r.Context(), h.Pool, user.ID, service.CodePurposeEmailChange); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not initiate email change.")
		return
	}
	if err := h.Email.SendEmailChangeVerification(newEmail, code, derefLang(user.Language)); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not send verification email. Please try again.")
		return
	}

	sess := session.GetSession(r)
	sess.Set("pendingEmailChange", newEmail)
	sess.Set("pendingEmailChangeCreatedAt", float64(time.Now().Unix()))
	service.WriteAudit(r.Context(), h.Pool, h.Cfg.TrustProxy, &user.ID, service.AuditEmailChangeRequested, r,
		map[string]any{"old_email": user.Email, "new_email": newEmail})
	OkJSON(w)
}

// EmailChangeVerify handles POST /settings/email/verify
func (h *AuthHandler) EmailChangeVerify(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code string `json:"code"`
	}
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	sess := session.GetSession(r)
	user := middleware.GetCurrentUser(r)
	pendingEmail := sess.GetString("pendingEmailChange")

	createdAt, _ := sess.GetInt64("pendingEmailChangeCreatedAt")
	if pendingEmail == "" || (createdAt > 0 && time.Since(time.Unix(int64(createdAt), 0)) > 30*time.Minute) {
		sess.Delete("pendingEmailChange")
		sess.Delete("pendingEmailChangeCreatedAt")
		sess.Delete("emailChangeAttempts")
		ErrorJSON(w, http.StatusBadRequest, "Email change request expired. Please start again.")
		return
	}

	code := strings.TrimSpace(body.Code)
	if code == "" {
		ErrorJSON(w, http.StatusBadRequest, "Please enter the verification code.")
		return
	}

	// Database-held cap, claimed before the code is compared; see VerifyEmail.
	ctx := r.Context()
	allowed, err := service.ClaimCodeAttempt(ctx, h.Pool, user.ID, service.CodePurposeEmailChange)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not change email.")
		return
	}
	if !allowed {
		sess.Delete("pendingEmailChange")
		sess.Delete("pendingEmailChangeCreatedAt")
		sess.Delete("emailChangeAttempts")
		ErrorJSON(w, http.StatusTooManyRequests, "Too many failed attempts. Please start over.")
		return
	}

	// The transaction is closed before any reply is written (see VerifyEmail).
	newEmail, errMsg, status := h.consumeEmailChangeCode(ctx, user.ID, code)
	if errMsg != "" {
		ErrorJSON(w, status, errMsg)
		return
	}
	// Every other session of the account ends with the old address; the one
	// the change is made from stays.
	if err := invalidateUserSessions(ctx, h.Pool, user.ID, sess.ID); err != nil {
		slog.Error("failed to sign out other sessions after email change", "error", err, "user_id", user.ID)
	}
	_ = service.ResetCodeAttempts(ctx, h.Pool, user.ID, service.CodePurposeEmailChange)

	sess.Delete("pendingEmailChange")
	sess.Delete("pendingEmailChangeCreatedAt")
	sess.Delete("emailChangeAttempts")
	service.WriteAudit(r.Context(), h.Pool, h.Cfg.TrustProxy, &user.ID, service.AuditEmailChanged, r,
		map[string]any{"old_email": user.Email, "new_email": newEmail})
	h.notifyOldAddress(user.ID, user.Email, newEmail, derefLang(user.Language))
	OkJSON(w)
}

// notifyOldAddress tells the previous address that the change went through, so
// an owner whose account was taken over hears about it at an address the
// attacker does not control. Best effort, off the request: the change is
// already committed, and a slow or failing mail server must neither delay nor
// fail it.
func (h *AuthHandler) notifyOldAddress(userID int, oldEmail, newEmail, lang string) {
	if h.Email == nil || !h.Email.IsConfigured() || oldEmail == "" || strings.EqualFold(oldEmail, newEmail) {
		return
	}
	go func() {
		if err := h.Email.SendEmailChangedNotice(oldEmail, newEmail, lang); err != nil {
			slog.Warn("failed to send email-change notice to the old address", "error", err, "user_id", userID)
		}
	}()
}

// consumeEmailChangeCode spends an email-change code and moves the account to
// its new address in one transaction, closed before it returns.
//
// Moving the account to a new address also voids what was mailed to the old
// one: unused password-reset and verification codes, and with them a reset
// already verified in another browser (it holds the token's id).
func (h *AuthHandler) consumeEmailChangeCode(ctx context.Context, userID int, code string) (string, string, int) {
	tx, err := h.Pool.Begin(ctx)
	if err != nil {
		return "", "Could not change email.", http.StatusInternalServerError
	}
	defer tx.Rollback(ctx)

	// Atomically find and mark the token as used to prevent TOCTOU races.
	var newEmail string
	err = tx.QueryRow(ctx, `
		UPDATE email_verification_tokens
		SET used = TRUE
		WHERE user_id = $1 AND token = $2 AND used = FALSE
			AND new_email IS NOT NULL AND expires_at > NOW()
		RETURNING new_email`,
		userID, code).Scan(&newEmail)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "Invalid or expired verification code.", http.StatusBadRequest
	}
	if err != nil {
		return "", "Could not change email.", http.StatusInternalServerError
	}
	if _, err := tx.Exec(ctx, "UPDATE users SET email = $1, email_proven = TRUE WHERE id = $2", newEmail, userID); err != nil {
		return "", "Could not change email.", http.StatusInternalServerError
	}
	for _, q := range []string{
		"DELETE FROM password_reset_tokens WHERE user_id = $1 AND used = FALSE",
		"DELETE FROM email_verification_tokens WHERE user_id = $1 AND used = FALSE",
	} {
		if _, err := tx.Exec(ctx, q, userID); err != nil {
			return "", "Could not change email.", http.StatusInternalServerError
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return "", "Could not change email.", http.StatusInternalServerError
	}
	return newEmail, "", 0
}

// EmailChangeCancel handles POST /settings/email/cancel
func (h *AuthHandler) EmailChangeCancel(w http.ResponseWriter, r *http.Request) {
	sess := session.GetSession(r)
	sess.Delete("pendingEmailChange")
	sess.Delete("pendingEmailChangeCreatedAt")
	sess.Delete("emailChangeAttempts")
	OkJSON(w)
}

// DeleteAccount handles POST /delete.
// Authorized by the step-up middleware — caller has already proven identity.
func (h *AuthHandler) DeleteAccount(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	if user == nil {
		ErrorJSON(w, http.StatusUnauthorized, "Session invalid. Please log in again.")
		return
	}

	// Delete user in transaction
	tx, err := h.Pool.Begin(r.Context())
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not delete account. Please try again.")
		return
	}
	defer tx.Rollback(r.Context())

	partners, err := acceptedLinkPartners(r.Context(), tx, user.ID)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not delete account. Please try again.")
		return
	}

	tables := []string{
		"DELETE FROM totp_backup_codes WHERE user_id = $1",
		"DELETE FROM daily_notes WHERE user_id = $1",
		"DELETE FROM calorie_entries WHERE user_id = $1",
		"DELETE FROM weight_entries WHERE user_id = $1",
		"DELETE FROM ai_usage WHERE user_id = $1",
		"DELETE FROM account_links WHERE requester_id = $1 OR target_id = $1",
		"DELETE FROM password_reset_tokens WHERE user_id = $1",
		"DELETE FROM email_verification_tokens WHERE user_id = $1",
		// Sessions aren't FK-linked to users: delete them explicitly so no
		// other device stays "logged in" as a deleted account (matches
		// admin.go's DeleteUser).
		`DELETE FROM "session" WHERE (sess::jsonb->>'userId')::int = $1`,
		"DELETE FROM users WHERE id = $1",
	}
	for _, q := range tables {
		if _, err := tx.Exec(r.Context(), q, user.ID); err != nil {
			ErrorJSON(w, http.StatusInternalServerError, "Could not delete account. Please try again.")
			return
		}
	}
	if err := tx.Commit(r.Context()); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not delete account. Please try again.")
		return
	}
	if h.Broker != nil {
		h.Broker.InvalidateLinks(append(partners, user.ID)...)
	}

	// user_id will be NULLed by the FK ON DELETE SET NULL — capture identifying
	// info in metadata so the row still tells you "user X deleted their account".
	service.WriteAudit(r.Context(), h.Pool, h.Cfg.TrustProxy, nil, service.AuditAccountDeleted, r,
		map[string]any{"deleted_user_id": user.ID, "email": user.Email})

	sess := session.GetSession(r)
	// Unlike logout, this one stays best-effort: the account row is already
	// gone, so a surviving session row names a user that no longer exists and
	// authenticates nothing. Answering 500 here would tell the caller the
	// deletion failed when it succeeded, which is worse than a stale row the
	// prune loop will collect.
	if err := h.SessionStore.Destroy(w, r, sess); err != nil {
		slog.Error("failed to destroy the session after account deletion", "error", err)
	}
	OkJSON(w)
}
