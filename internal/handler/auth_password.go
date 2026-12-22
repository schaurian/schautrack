package handler

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"schautrack/internal/service"
	"schautrack/internal/session"
)

var errResetTokenNoLongerValid = errors.New("password reset token is no longer valid")

type resetTokenExecutor interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

// consumePasswordResetToken revalidates and consumes the token at the moment
// the password is changed. Code verification and password submission are two
// separate requests, so the token may expire or be consumed by another reset
// between them.
func consumePasswordResetToken(ctx context.Context, tx resetTokenExecutor, tokenID, userID int) error {
	tag, err := tx.Exec(ctx, `
		UPDATE password_reset_tokens
		SET used = TRUE
		WHERE id = $1 AND user_id = $2 AND used = FALSE AND expires_at > NOW()`,
		tokenID, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errResetTokenNoLongerValid
	}
	return nil
}

// ForgotPassword handles POST /api/auth/forgot-password
func (h *AuthHandler) ForgotPassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email   string `json:"email"`
		Captcha string `json:"captcha"`
	}
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	if !h.Email.IsConfigured() {
		ErrorJSON(w, http.StatusBadRequest, "Password recovery not available.")
		return
	}

	sess := session.GetSession(r)
	captchaAnswer := sess.GetString(resetCaptchaKey)
	if !service.VerifyCaptcha(captchaAnswer, body.Captcha) {
		c := issueCaptcha(sess, resetCaptchaKey)
		JSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Invalid captcha.", "captchaSvg": c.Data, "captchaQuestion": c.Question})
		return
	}

	email := strings.ToLower(strings.TrimSpace(body.Email))
	if email == "" {
		ErrorJSON(w, http.StatusBadRequest, "Email is required.")
		return
	}

	var userID int
	var userEmail string
	var userLanguage *string
	err := h.Pool.QueryRow(r.Context(), "SELECT id, email, language FROM users WHERE email = $1", email).Scan(&userID, &userEmail, &userLanguage)
	if err == nil {
		// Delete old unused tokens
		if _, err := h.Pool.Exec(r.Context(), "DELETE FROM password_reset_tokens WHERE user_id = $1 AND used = FALSE AND purpose = $2", userID, service.ResetTokenPassword); err != nil {
			slog.Error("failed to delete old password reset tokens", "error", err)
		}
		// The old codes are gone, so the new one starts a fresh counter.
		if err := service.ResetCodeAttempts(r.Context(), h.Pool, userID, service.CodePurposeReset); err != nil {
			slog.Error("failed to reset the reset-code attempt counter", "error", err)
		}
		code := service.GenerateResetCode()
		if _, err := h.Pool.Exec(r.Context(),
			"INSERT INTO password_reset_tokens (user_id, token, expires_at, purpose) VALUES ($1, $2, $3, $4)",
			userID, code, time.Now().Add(30*time.Minute), service.ResetTokenPassword); err != nil {
			slog.Error("failed to insert password reset token", "error", err)
		} else {
			// Sent in the background. The SMTP exchange takes from a few
			// hundred milliseconds to the 30 s deadline, and only an existing
			// account pays it, so replying after it made the response time
			// say whether the address is registered. A send failure is
			// logged, never surfaced, for the same reason.
			lang := derefLang(userLanguage)
			go func() {
				if err := h.Email.SendPasswordResetEmail(userEmail, code, lang); err != nil {
					slog.Error("failed to send password reset email", "error", err)
				}
			}()
		}
	}
	// Always return success (don't reveal if email exists)
	sess.Delete(resetCaptchaKey)
	sess.Set("resetEmail", email)
	sess.Set("resetCodeVerified", false)
	OkJSON(w)
}

// ResetPassword handles POST /api/auth/reset-password
func (h *AuthHandler) ResetPassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code            string `json:"code"`
		Password        string `json:"password"`
		ConfirmPassword string `json:"confirm_password"`
	}
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	sess := session.GetSession(r)
	email := sess.GetString("resetEmail")
	if email == "" {
		ErrorJSON(w, http.StatusBadRequest, "No reset session.")
		return
	}

	codeVerified := false
	if v, ok := sess.Data["resetCodeVerified"]; ok {
		codeVerified, _ = v.(bool)
	}

	if !codeVerified {
		if body.Code == "" {
			ErrorJSON(w, http.StatusBadRequest, "Code is required.")
			return
		}
		// Database-held attempt cap, claimed before the code is compared
		// (service/code_attempts.go). An address with no account has no code
		// and gets the same answer as a wrong one.
		ctx := r.Context()
		var acctID int
		if err := h.Pool.QueryRow(ctx, "SELECT id FROM users WHERE email = $1", email).Scan(&acctID); err != nil {
			ErrorJSON(w, http.StatusBadRequest, "Invalid or expired code.")
			return
		}
		allowed, err := service.ClaimCodeAttempt(ctx, h.Pool, acctID, service.CodePurposeReset)
		if err != nil {
			ErrorJSON(w, http.StatusInternalServerError, "Could not reset password.")
			return
		}
		if !allowed {
			ErrorJSON(w, http.StatusTooManyRequests, "Too many attempts.")
			return
		}
		// Verify code
		var tokenID, userID int
		var expiresAt time.Time
		err = h.Pool.QueryRow(ctx, `
			SELECT id, user_id, expires_at
			FROM password_reset_tokens
			WHERE user_id = $1 AND token = $2 AND used = FALSE AND purpose = $3
			ORDER BY created_at DESC LIMIT 1`,
			acctID, body.Code, service.ResetTokenPassword).Scan(&tokenID, &userID, &expiresAt)
		if err != nil || time.Now().After(expiresAt) {
			ErrorJSON(w, http.StatusBadRequest, "Invalid or expired code.")
			return
		}
		_ = service.ResetCodeAttempts(ctx, h.Pool, acctID, service.CodePurposeReset)
		sess.Set("resetCodeVerified", true)
		sess.Set("resetTokenId", tokenID)
		sess.Set("resetUserId", userID)
		JSON(w, http.StatusOK, map[string]any{"ok": true, "codeVerified": true})
		return
	}

	// Set new password
	if body.Password == "" {
		ErrorJSON(w, http.StatusBadRequest, "Password is required.")
		return
	}
	if body.Password != body.ConfirmPassword {
		ErrorJSON(w, http.StatusBadRequest, "Passwords do not match.")
		return
	}
	if err := validatePassword(body.Password); err != nil {
		ErrorJSON(w, http.StatusBadRequest, err.Error())
		return
	}

	userID, _ := sess.GetInt("resetUserId")
	tokenID, _ := sess.GetInt("resetTokenId")
	if userID == 0 || tokenID == 0 {
		sess.Delete("resetEmail")
		ErrorJSON(w, http.StatusBadRequest, "Session expired.")
		return
	}

	hash, err := hashPassword(body.Password)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not reset password.")
		return
	}

	// Revalidate and consume the token, update the password, and invalidate every
	// existing session atomically: an attacker holding a stolen session
	// cookie must not keep access after the victim resets their password.
	// The caller's own (anonymous) session carries no userId and survives.
	tx, err := h.Pool.Begin(r.Context())
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not reset password.")
		return
	}
	// Error branches roll back BEFORE replying: the reply saves the session
	// on a second pool connection (see VerifyEmail).
	defer tx.Rollback(r.Context())
	if err := consumePasswordResetToken(r.Context(), tx, tokenID, userID); err != nil {
		_ = tx.Rollback(r.Context())
		if errors.Is(err, errResetTokenNoLongerValid) {
			sess.Delete("resetEmail")
			sess.Delete("resetCodeVerified")
			sess.Delete("resetTokenId")
			sess.Delete("resetUserId")
			ErrorJSON(w, http.StatusBadRequest, "Reset code expired or already used. Please start again.")
			return
		}
		ErrorJSON(w, http.StatusInternalServerError, "Could not reset password.")
		return
	}
	if _, err := tx.Exec(r.Context(), "UPDATE users SET password_hash = $1, email_proven = TRUE WHERE id = $2", hash, userID); err != nil {
		_ = tx.Rollback(r.Context())
		ErrorJSON(w, http.StatusInternalServerError, "Could not reset password.")
		return
	}
	if err := invalidateUserSessions(r.Context(), tx, userID, ""); err != nil {
		_ = tx.Rollback(r.Context())
		ErrorJSON(w, http.StatusInternalServerError, "Could not reset password.")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not reset password.")
		return
	}

	sess.Delete("resetEmail")
	sess.Delete("resetCodeVerified")
	sess.Delete("resetTokenId")
	sess.Delete("resetUserId")
	OkJSON(w)
}
