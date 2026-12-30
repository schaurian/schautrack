package handler

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	qrcode "github.com/skip2/go-qrcode"

	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/session"
	"schautrack/internal/sse"
)

type SettingsHandler struct {
	Pool               *pgxpool.Pool
	Broker             *sse.Broker
	AIKeyEncryptSecret string
	TrustProxy         bool // for audit log IP extraction
}

// Preferences handles POST /settings/preferences
// supportedLanguages is the allow-list of UI locale codes the client offers.
// Keep in sync with SUPPORTED_LANGUAGES in client/src/i18n/index.ts.
var supportedLanguages = map[string]bool{
	"en": true, "de": true, "es": true, "fr": true,
	"it": true, "nl": true, "pl": true, "pt": true,
}

// normalizeLanguage returns a supported locale code, or "" for Automatic
// (empty, unknown, or region-tagged values collapse to the base language).
func normalizeLanguage(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if i := strings.IndexAny(s, "-_"); i >= 0 {
		s = s[:i]
	}
	if s == "" || !supportedLanguages[s] {
		return ""
	}
	return s
}

// weekStarts are the first days of the week a person can pick; NULL in
// users.week_start is Automatic (the client's locale decides).
var weekStarts = map[string]bool{"monday": true, "sunday": true, "saturday": true}

// normalizeWeekStart maps a submitted week start to the value to store: a
// known day, or nil for Automatic ("" or "auto"). ok is false for anything
// else, which the caller must not store.
func normalizeWeekStart(raw string) (value any, ok bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "auto" {
		return nil, true
	}
	if weekStarts[s] {
		return s, true
	}
	return nil, false
}

func (h *SettingsHandler) Preferences(w http.ResponseWriter, r *http.Request) {
	var body struct {
		WeightUnit string `json:"weight_unit"`
		Timezone   string `json:"timezone"`
		Language   string `json:"language"`
		// A pointer so an absent key leaves the stored choice alone: this
		// endpoint rewrites every other preference, and a client that predates
		// the field must not reset the week start to Automatic.
		WeekStart *string `json:"week_start"`
	}
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	// Checked before anything is written, so a bad value saves nothing.
	var ws any
	if body.WeekStart != nil {
		v, ok := normalizeWeekStart(*body.WeekStart)
		if !ok {
			ErrorJSON(w, http.StatusBadRequest, "Unknown first day of the week.")
			return
		}
		ws = v
	}

	user := middleware.GetCurrentUser(r)
	unit := strings.ToLower(strings.TrimSpace(body.WeightUnit))
	if unit != "kg" && unit != "lb" {
		unit = "kg"
	}

	tz := strings.TrimSpace(body.Timezone)
	// ValidTimezone, not a bare LoadLocation: "Local" loads fine but means
	// the server's own zone, not anything the user picked.
	if tz != "" && !service.ValidTimezone(tz) {
		tz = ""
	}

	// Empty/unsupported language means "Automatic" — store NULL so browser
	// detection stays in charge.
	lang := normalizeLanguage(body.Language)
	var langArg any
	if lang != "" {
		langArg = lang
	}

	if tz != "" {
		if _, err := h.Pool.Exec(r.Context(), "UPDATE users SET weight_unit = $1, timezone = $2, timezone_manual = TRUE, language = $3 WHERE id = $4", unit, tz, langArg, user.ID); err != nil {
			slog.Error("failed to update user preferences", "error", err)
			ErrorJSON(w, http.StatusInternalServerError, "Could not save preferences.")
			return
		}
	} else {
		if _, err := h.Pool.Exec(r.Context(), "UPDATE users SET weight_unit = $1, language = $2 WHERE id = $3", unit, langArg, user.ID); err != nil {
			slog.Error("failed to update user preferences", "error", err)
			ErrorJSON(w, http.StatusInternalServerError, "Could not save preferences.")
			return
		}
	}
	if body.WeekStart != nil {
		if _, err := h.Pool.Exec(r.Context(), "UPDATE users SET week_start = $1 WHERE id = $2", ws, user.ID); err != nil {
			slog.Error("failed to update week start", "error", err)
			ErrorJSON(w, http.StatusInternalServerError, "Could not save preferences.")
			return
		}
	}
	OkJSON(w)
}

// Macros handles POST /settings/macros
func (h *SettingsHandler) Macros(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	user := middleware.GetCurrentUser(r)

	calorieGoal := parseMacroInputFromBody(body, "calorie_goal")
	enabledMacros := map[string]any{}
	macroGoals := map[string]any{}

	enabledMacros["calories"] = bodyBool(body, "calories_enabled")

	if calorieGoal != nil {
		macroGoals["calories"] = *calorieGoal
	}
	if mode, ok := body["calories_mode"].(string); ok && (mode == "limit" || mode == "target") {
		macroGoals["calories_mode"] = mode
	}

	for _, key := range service.MacroKeys {
		enabledMacros[key] = bodyBool(body, key+"_enabled")
		goal := parseMacroInputFromBody(body, key+"_goal")
		if goal != nil {
			macroGoals[key] = *goal
		}
		if mode, ok := body[key+"_mode"].(string); ok && (mode == "limit" || mode == "target") {
			macroGoals[key+"_mode"] = mode
		}
	}

	wantsAutoCalc := bodyBool(body, "auto_calc_calories")
	canAutoCalc := enabledMacros["calories"] != false &&
		enabledMacros["protein"] == true &&
		enabledMacros["carbs"] == true &&
		enabledMacros["fat"] == true
	enabledMacros["auto_calc_calories"] = wantsAutoCalc && canAutoCalc

	rawThreshold := parseMacroInputFromBody(body, "goal_threshold")
	goalThreshold := 10
	if rawThreshold != nil {
		goalThreshold = max(0, min(*rawThreshold, 99))
	}

	enabledJSON, _ := json.Marshal(enabledMacros)
	goalsJSON, _ := json.Marshal(macroGoals)
	if _, err := h.Pool.Exec(r.Context(),
		// daily_goal is the calorie goal's legacy column, which
		// service.GetCalorieGoal falls back to: left set, a goal cleared
		// here would come straight back.
		"UPDATE users SET macros_enabled = $1, macro_goals = $2, goal_threshold = $3, daily_goal = NULL WHERE id = $4",
		enabledJSON, goalsJSON, goalThreshold, user.ID); err != nil {
		slog.Error("failed to update macro settings", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Could not save macro settings.")
		return
	}

	// Broadcast
	enabledKeys := []string{}
	for _, k := range service.MacroKeys {
		if enabledMacros[k] == true {
			enabledKeys = append(enabledKeys, k)
		}
	}
	macroModes := map[string]any{}
	for _, key := range append([]string{"calories"}, service.MacroKeys...) {
		if v, ok := macroGoals[key+"_mode"]; ok {
			macroModes[key] = v
		}
	}
	h.Broker.BroadcastSettingsChange(user.ID, map[string]any{
		"enabledMacros":    enabledKeys,
		"caloriesEnabled":  enabledMacros["calories"] != false,
		"autoCalcCalories": enabledMacros["auto_calc_calories"],
		"macroGoals":       macroGoals,
		"macroModes":       macroModes,
		"goalThreshold":    goalThreshold,
		"dailyGoal":        macroGoals["calories"],
	})

	OkJSON(w)
}

// shouldClearStoredAIKey reports whether an empty-key save should wipe the
// stored AI key. Provider-specific keys must not survive a provider switch,
// but autosaves on the same provider (e.g. after the input is cleared
// client-side) must not clobber the existing key.
func shouldClearStoredAIKey(newProvider, currentProvider *string) bool {
	if newProvider == nil {
		return false
	}
	return currentProvider == nil || *currentProvider != *newProvider
}

// AISettings handles POST /settings/ai
func (h *SettingsHandler) AISettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AIKey         string `json:"ai_key"`
		AIProvider    string `json:"ai_provider"`
		AIModel       string `json:"ai_model"`
		AIDailyLimit  string `json:"ai_daily_limit"`
		ClearSettings string `json:"clear_settings"`
	}
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	user := middleware.GetCurrentUser(r)

	if body.ClearSettings == "true" {
		if _, err := h.Pool.Exec(r.Context(),
			"UPDATE users SET ai_key = NULL, ai_key_last4 = NULL, ai_endpoint = NULL, ai_model = NULL, ai_daily_limit = NULL, preferred_ai_provider = NULL WHERE id = $1",
			user.ID); err != nil {
			slog.Error("failed to clear AI settings", "error", err)
			ErrorJSON(w, http.StatusInternalServerError, "Could not clear AI settings.")
			return
		}
		JSON(w, http.StatusOK, map[string]any{"ok": true, "message": "AI settings cleared."})
		return
	}

	updates := []string{}
	values := []any{}
	idx := 1

	// Provider
	validProviders := map[string]bool{"openai": true, "claude": true, "gemini": true, "ollama": true}
	var newProvider *string
	if validProviders[body.AIProvider] {
		newProvider = &body.AIProvider
	}
	updates = append(updates, fmt.Sprintf("preferred_ai_provider = $%d", idx))
	values = append(values, newProvider)
	idx++

	// API key
	trimmedKey := strings.TrimSpace(body.AIKey)
	if trimmedKey != "" {
		// A personal key is stored encrypted or not at all. Without a usable
		// AI_KEY_ENCRYPTION_SECRET it used to be written in plaintext, which
		// both exposed it at rest and left it unusable (DecryptApiKey cannot
		// read a plaintext value), while the save reported success.
		if !service.ValidAIKeySecret(h.AIKeyEncryptSecret) {
			ErrorJSON(w, http.StatusConflict, "This server cannot store personal API keys: its operator has not set AI_KEY_ENCRYPTION_SECRET.")
			return
		}
		keyToStore := service.EncryptApiKey(trimmedKey, h.AIKeyEncryptSecret)
		if keyToStore == "" {
			slog.Error("encrypting personal AI key failed")
			ErrorJSON(w, http.StatusInternalServerError, "Could not save the API key.")
			return
		}
		updates = append(updates, fmt.Sprintf("ai_key = $%d", idx))
		values = append(values, keyToStore)
		idx++
		var last4 *string
		if len(trimmedKey) >= 4 {
			s := trimmedKey[len(trimmedKey)-4:]
			last4 = &s
		}
		updates = append(updates, fmt.Sprintf("ai_key_last4 = $%d", idx))
		values = append(values, last4)
		idx++
	} else if shouldClearStoredAIKey(newProvider, user.PreferredAIProvider) {
		updates = append(updates, "ai_key = NULL", "ai_key_last4 = NULL")
	}

	// Model
	model := strings.TrimSpace(body.AIModel)
	if len(model) > 100 {
		model = truncateUTF8(model, 100)
	}
	updates = append(updates, fmt.Sprintf("ai_model = $%d", idx))
	if model == "" {
		values = append(values, nil)
	} else {
		values = append(values, model)
	}
	idx++

	// Daily limit
	limit, err := strconv.Atoi(body.AIDailyLimit)
	updates = append(updates, fmt.Sprintf("ai_daily_limit = $%d", idx))
	if err == nil && limit > 0 {
		values = append(values, limit)
	} else {
		values = append(values, nil)
	}
	idx++

	updates = append(updates, "ai_endpoint = NULL")

	values = append(values, user.ID)
	if _, err := h.Pool.Exec(r.Context(), fmt.Sprintf("UPDATE users SET %s WHERE id = $%d", strings.Join(updates, ", "), idx), values...); err != nil {
		slog.Error("failed to save AI settings", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Could not save AI settings.")
		return
	}
	JSON(w, http.StatusOK, map[string]any{"ok": true, "message": "AI settings saved."})
}

// Password handles POST /settings/password
// Password handles POST /settings/password.
// Authorized by the step-up middleware — caller has already proven identity
// (password+TOTP, or passkey assertion). The handler just validates and writes
// the new password.
func (h *SettingsHandler) Password(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NewPassword     string `json:"new_password"`
		ConfirmPassword string `json:"confirm_password"`
		// RevokeAPITokens also revokes every API token of the account. The
		// web form sends true unless the user unticks it: a password change
		// after a compromise should also cut off any token the intruder
		// minted. Absent means false, so a client that does not know the
		// field (an app changing the password with its own token) does not
		// sign itself out.
		RevokeAPITokens bool `json:"revoke_api_tokens"`
	}
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	user := middleware.GetCurrentUser(r)

	if body.NewPassword == "" {
		ErrorJSON(w, http.StatusBadRequest, "New password is required.")
		return
	}
	if body.NewPassword != body.ConfirmPassword {
		ErrorJSON(w, http.StatusBadRequest, "New passwords do not match.")
		return
	}
	if err := validatePassword(body.NewPassword); err != nil {
		ErrorJSON(w, http.StatusBadRequest, err.Error())
		return
	}

	hash, err := hashPassword(body.NewPassword)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not change password. Please try again.")
		return
	}

	// Write the new password and invalidate every OTHER session of the user
	// atomically, so a stolen session cookie doesn't survive the change. The
	// session the user is changing their password from stays logged in.
	sess := session.GetSession(r)
	tx, err := h.Pool.Begin(r.Context())
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not change password. Please try again.")
		return
	}
	defer tx.Rollback(r.Context())
	if _, err = tx.Exec(r.Context(), "UPDATE users SET password_hash = $1 WHERE id = $2", hash, user.ID); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not change password. Please try again.")
		return
	}
	// A reset code mailed before the change, or a reset already verified in
	// another browser, must not set a password over the one just chosen.
	if _, err = tx.Exec(r.Context(), "DELETE FROM password_reset_tokens WHERE user_id = $1 AND used = FALSE", user.ID); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not change password. Please try again.")
		return
	}
	if err = invalidateUserSessions(r.Context(), tx, user.ID, sess.ID); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not change password. Please try again.")
		return
	}
	var revoked int64
	if body.RevokeAPITokens {
		if revoked, err = revokeAllAPITokens(r.Context(), tx, user.ID); err != nil {
			ErrorJSON(w, http.StatusInternalServerError, "Could not change password. Please try again.")
			return
		}
	}
	if err = tx.Commit(r.Context()); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not change password. Please try again.")
		return
	}
	service.WriteAudit(r.Context(), h.Pool, h.TrustProxy, &user.ID, service.AuditPasswordChanged, r,
		map[string]any{"api_tokens_revoked": revoked})
	JSON(w, http.StatusOK, map[string]any{"ok": true, "apiTokensRevoked": revoked})
}

// TwoFactorSetup handles POST /2fa/setup
func (h *SettingsHandler) TwoFactorSetup(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	sess := session.GetSession(r)

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "Schautrack",
		AccountName: user.Email,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not generate 2FA secret.")
		return
	}

	sess.Set("tempSecret", key.Secret())
	sess.Set("tempUrl", key.URL())
	sess.Set("tempSecretCreatedAt", float64(time.Now().Unix()))

	var qrDataUrl string
	png, err := qrcode.Encode(key.URL(), qrcode.Medium, 256)
	if err == nil {
		qrDataUrl = "data:image/png;base64," + encodeBase64(png)
	}

	JSON(w, http.StatusOK, map[string]any{
		"ok": true, "qrDataUrl": qrDataUrl,
		"secret": key.Secret(), "otpauthUrl": key.URL(),
	})
}

// TwoFactorCancel handles POST /2fa/cancel
func (h *SettingsHandler) TwoFactorCancel(w http.ResponseWriter, r *http.Request) {
	sess := session.GetSession(r)
	sess.Delete("tempSecret")
	sess.Delete("tempUrl")
	sess.Delete("tempSecretCreatedAt")
	OkJSON(w)
}

// TwoFactorEnable handles POST /2fa/enable
func (h *SettingsHandler) TwoFactorEnable(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	sess := session.GetSession(r)
	secret := sess.GetString("tempSecret")
	if secret == "" {
		ErrorJSON(w, http.StatusBadRequest, "No 2FA setup in progress.")
		return
	}

	// The confirming code's step is stored with the secret, so the same code
	// cannot then be used again to sign in (service.ConsumeTOTP).
	step, ok := service.MatchTOTPStep(secret, body.Token, time.Now())
	if !ok {
		ErrorJSON(w, http.StatusUnauthorized, "Invalid 2FA code.")
		return
	}

	user := middleware.GetCurrentUser(r)

	// Enable 2FA and generate backup codes in a transaction
	plainCodes := service.GenerateBackupCodes()
	codeHashes, err := service.HashBackupCodes(plainCodes)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not enable 2FA.")
		return
	}
	tx, err := h.Pool.Begin(r.Context())
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not enable 2FA.")
		return
	}
	defer tx.Rollback(r.Context())

	if _, err := tx.Exec(r.Context(), "UPDATE users SET totp_secret = $1, totp_enabled = TRUE, totp_last_step = $3 WHERE id = $2", secret, user.ID, step); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not enable 2FA.")
		return
	}
	// Delete old backup codes
	if _, err := tx.Exec(r.Context(), "DELETE FROM totp_backup_codes WHERE user_id = $1", user.ID); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not enable 2FA.")
		return
	}
	for _, hash := range codeHashes {
		if _, err := tx.Exec(r.Context(), "INSERT INTO totp_backup_codes (user_id, code_hash) VALUES ($1, $2)", user.ID, hash); err != nil {
			ErrorJSON(w, http.StatusInternalServerError, "Could not enable 2FA.")
			return
		}
	}
	if err := tx.Commit(r.Context()); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not enable 2FA.")
		return
	}

	sess.Delete("tempSecret")
	sess.Delete("tempUrl")
	sess.Delete("tempSecretCreatedAt")
	service.WriteAudit(r.Context(), h.Pool, h.TrustProxy, &user.ID, service.AuditTOTPEnabled, r, nil)
	JSON(w, http.StatusOK, map[string]any{"ok": true, "backupCodes": plainCodes})
}

// TwoFactorDisable handles POST /2fa/disable.
// Authorization is provided by the step-up middleware on this route — the
// caller has already proven identity (password+TOTP, or passkey assertion).
func (h *SettingsHandler) TwoFactorDisable(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	if !user.TOTPEnabled || user.TOTPSecret == nil {
		ErrorJSON(w, http.StatusBadRequest, "2FA is not enabled.")
		return
	}

	tx, err := h.Pool.Begin(r.Context())
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not disable 2FA.")
		return
	}
	defer tx.Rollback(r.Context())

	if _, err := tx.Exec(r.Context(), "UPDATE users SET totp_secret = NULL, totp_enabled = FALSE WHERE id = $1", user.ID); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not disable 2FA.")
		return
	}
	if _, err := tx.Exec(r.Context(), "DELETE FROM totp_backup_codes WHERE user_id = $1", user.ID); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not disable 2FA.")
		return
	}
	// Disabling 2FA weakens the account's auth: kill every OTHER session so
	// a stolen cookie can't ride out the change.
	if err := invalidateUserSessions(r.Context(), tx, user.ID, session.GetSession(r).ID); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not disable 2FA.")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not disable 2FA.")
		return
	}
	service.WriteAudit(r.Context(), h.Pool, h.TrustProxy, &user.ID, service.AuditTOTPDisabled, r, nil)
	OkJSON(w)
}

// RegenerateBackupCodes handles POST /2fa/backup-codes.
// Authorized by the step-up middleware — caller has already proven identity.
func (h *SettingsHandler) RegenerateBackupCodes(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	if !user.TOTPEnabled || user.TOTPSecret == nil {
		ErrorJSON(w, http.StatusBadRequest, "2FA is not enabled.")
		return
	}

	plainCodes := service.GenerateBackupCodes()
	codeHashes, err := service.HashBackupCodes(plainCodes)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not regenerate codes.")
		return
	}
	tx, err := h.Pool.Begin(r.Context())
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not regenerate codes.")
		return
	}
	defer tx.Rollback(r.Context())

	if _, err := tx.Exec(r.Context(), "DELETE FROM totp_backup_codes WHERE user_id = $1", user.ID); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not regenerate codes.")
		return
	}
	for _, hash := range codeHashes {
		if _, err := tx.Exec(r.Context(), "INSERT INTO totp_backup_codes (user_id, code_hash) VALUES ($1, $2)", user.ID, hash); err != nil {
			ErrorJSON(w, http.StatusInternalServerError, "Could not regenerate codes.")
			return
		}
	}
	if err := tx.Commit(r.Context()); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not regenerate codes.")
		return
	}
	service.WriteAudit(r.Context(), h.Pool, h.TrustProxy, &user.ID, service.AuditBackupCodesRegen, r, nil)

	JSON(w, http.StatusOK, map[string]any{"ok": true, "backupCodes": plainCodes})
}

// --- Links handler ---

type LinksHandler struct {
	Pool   *pgxpool.Pool
	Broker *sse.Broker
}

// MaxLinks caps the accepted links per account; the value lives with the link
// writes in the service package.
const MaxLinks = service.MaxLinks

// linkLockOrder is service.LinkLockOrder, kept for links_test.go.
func linkLockOrder(a, b int) (first, second int32) { return service.LinkLockOrder(a, b) }

// LinkRequest handles POST /settings/link/request
func (h *LinksHandler) LinkRequest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
	}
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	email := strings.TrimSpace(body.Email)
	if email == "" {
		ErrorJSON(w, http.StatusBadRequest, "Email is required.")
		return
	}

	user := middleware.GetCurrentUser(r)

	sent, err := service.RequestLink(r.Context(), h.Pool, user.ID, email)
	switch {
	case err == nil:
	case errors.Is(err, service.ErrNoSuchAccount):
		ErrorJSON(w, http.StatusNotFound, "No account found for that email.")
		return
	case errors.Is(err, service.ErrSelfLink):
		ErrorJSON(w, http.StatusBadRequest, "You cannot link to your own account.")
		return
	case errors.Is(err, service.ErrRequestPending):
		ErrorJSON(w, http.StatusConflict, "Request already sent and pending approval.")
		return
	case errors.Is(err, service.ErrRequestIncoming):
		ErrorJSON(w, http.StatusConflict, "They already sent you a request. Check incoming requests below.")
		return
	case errors.Is(err, service.ErrAlreadyLinked):
		ErrorJSON(w, http.StatusConflict, "You are already linked with this account.")
		return
	case errors.Is(err, service.ErrPartnerLinkLimit):
		ErrorJSON(w, http.StatusConflict, "The other account already reached the linking limit.")
		return
	case errors.Is(err, service.ErrLinkLimit):
		ErrorJSON(w, http.StatusConflict, fmt.Sprintf("You already have %d linked accounts.", MaxLinks))
		return
	default:
		slog.Error("failed to send link request", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Could not send link request.")
		return
	}

	h.Broker.BroadcastLinkChange(sent.TargetID, "request", map[string]any{
		"requestId": sent.ID, "email": user.Email, "created_at": sent.CreatedAt,
	})

	JSON(w, http.StatusOK, map[string]any{
		"ok": true, "message": fmt.Sprintf("Request sent to %s.", sent.TargetEmail),
		"request": map[string]any{"id": sent.ID, "email": sent.TargetEmail, "created_at": sent.CreatedAt},
	})
}

// LinkRespond handles POST /settings/link/respond
func (h *LinksHandler) LinkRespond(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RequestID int    `json:"request_id"`
		Action    string `json:"action"`
	}
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	if !model.ValidID(body.RequestID) || (body.Action != "accept" && body.Action != "decline") {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	user := middleware.GetCurrentUser(r)
	accept := body.Action == "accept"

	requesterID, err := service.RespondLink(r.Context(), h.Pool, user.ID, body.RequestID, accept)
	switch {
	case err == nil:
	case errors.Is(err, service.ErrLinkNotFound):
		ErrorJSON(w, http.StatusNotFound, "Request not found.")
		return
	case errors.Is(err, service.ErrPartnerLinkLimit):
		ErrorJSON(w, http.StatusConflict, "The requester is already at the link limit.")
		return
	case errors.Is(err, service.ErrLinkLimit):
		ErrorJSON(w, http.StatusConflict, fmt.Sprintf("You already have %d linked accounts.", MaxLinks))
		return
	default:
		slog.Error("failed to answer link request", "error", err, "accept", accept)
		switch {
		case accept:
			ErrorJSON(w, http.StatusInternalServerError, "Could not accept link request.")
		default:
			ErrorJSON(w, http.StatusInternalServerError, "Could not decline request.")
		}
		return
	}

	if accept {
		// The accepted-links set of both parties just changed; drop their cached
		// broadcast targets so entry updates start flowing across the new link
		// immediately instead of after the broker cache TTL.
		h.Broker.InvalidateLinks(user.ID, requesterID)

		h.Broker.BroadcastLinkChange(requesterID, "accepted", map[string]any{
			"linkId": body.RequestID, "userId": user.ID, "email": user.Email,
		})
		JSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Link request accepted."})
		return
	}
	h.Broker.BroadcastLinkChange(requesterID, "declined", map[string]any{
		"requestId": body.RequestID, "email": user.Email,
	})
	JSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Request declined."})
}

// LinkRemove handles POST /settings/link/remove
func (h *LinksHandler) LinkRemove(w http.ResponseWriter, r *http.Request) {
	var body struct {
		LinkID int `json:"link_id"`
	}
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}
	if !model.ValidID(body.LinkID) {
		ErrorJSON(w, http.StatusBadRequest, "Invalid link.")
		return
	}

	user := middleware.GetCurrentUser(r)

	removed, err := service.RemoveLink(r.Context(), h.Pool, user.ID, body.LinkID, service.LinkAnyStatus)
	if err != nil {
		if !errors.Is(err, service.ErrLinkNotFound) {
			slog.Error("failed to remove link", "error", err)
		}
		ErrorJSON(w, http.StatusNotFound, "Link not found.")
		return
	}
	otherID := removed.OtherID(user.ID)

	// Removing (or cancelling) a link changes the accepted-links set of both
	// parties; drop their cached broadcast targets so updates stop crossing the
	// removed link immediately instead of after the broker cache TTL.
	h.Broker.InvalidateLinks(user.ID, otherID)

	if removed.Status == "accepted" {
		h.Broker.BroadcastLinkChange(otherID, "removed", map[string]any{"linkId": body.LinkID})
		JSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Link removed."})
	} else {
		h.Broker.BroadcastLinkChange(otherID, "cancelled", map[string]any{"requestId": body.LinkID})
		JSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Request cancelled."})
	}
}

// linkLabelMax is the longest label a link can carry, in characters (code
// points) — the unit the spec's maxLength and the clients count.
const linkLabelMax = 120

// LinkLabel handles POST /links/:id/label
func (h *LinksHandler) LinkLabel(w http.ResponseWriter, r *http.Request) {
	linkID, ok := model.ParseID(chi.URLParam(r, "id"))
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Invalid link")
		return
	}

	var body struct {
		Label string `json:"label"`
	}
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	label := strings.TrimSpace(body.Label)
	label = truncateRunes(label, linkLabelMax)
	var labelPtr *string
	if label != "" {
		labelPtr = &label
	}

	user := middleware.GetCurrentUser(r)

	updatedLabel, err := service.SetLinkLabel(r.Context(), h.Pool, user.ID, linkID, labelPtr)
	if err != nil {
		if !errors.Is(err, service.ErrLinkNotFound) {
			slog.Error("failed to set link label", "error", err)
		}
		ErrorJSON(w, http.StatusNotFound, "Link not found")
		return
	}

	h.Broker.BroadcastLinkLabelChange(linkID, user.ID, label)
	var respLabel any
	if updatedLabel != nil {
		respLabel = *updatedLabel
	}
	JSON(w, http.StatusOK, map[string]any{"ok": true, "label": respLabel})
}

// SetShares handles POST /links/{id}/shares — sets what the caller shares with
// the linked friend (per-category, read-only). Only the caller's own direction
// is updated; the friend's direction is untouched.
func (h *LinksHandler) SetShares(w http.ResponseWriter, r *http.Request) {
	linkID, ok := model.ParseID(chi.URLParam(r, "id"))
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Invalid link")
		return
	}

	var body map[string]bool
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	user := middleware.GetCurrentUser(r)

	savedMap, otherUserID, err := service.SetLinkShares(r.Context(), h.Pool, user.ID, linkID, body, false)
	if err != nil {
		if !errors.Is(err, service.ErrLinkNotFound) {
			slog.Error("failed to set link shares", "error", err)
		}
		ErrorJSON(w, http.StatusNotFound, "Link not found")
		return
	}

	// The broker caches each user's links with their shares; drop it so a
	// revoked category stops receiving activity events right away.
	h.Broker.InvalidateLinks(user.ID, otherUserID)
	// Notify both sides: the caller may have another settings tab open, while
	// the linked user must immediately gain/lose the affected dashboard data.
	h.Broker.BroadcastLinkSharesChange(linkID, user.ID, savedMap)
	h.Broker.BroadcastLinkSharesChange(linkID, otherUserID, savedMap)
	JSON(w, http.StatusOK, map[string]any{"ok": true, "shares": savedMap})
}

// --- helpers ---

func bodyBool(body map[string]any, key string) bool {
	v := body[key]
	switch val := v.(type) {
	case bool:
		return val
	case string:
		return val == "on" || val == "true"
	}
	return false
}

func parseMacroInputFromBody(body map[string]any, key string) *int {
	v, ok := body[key]
	if !ok || v == nil {
		return nil
	}
	switch val := v.(type) {
	case float64:
		n := int(val)
		if n < 0 {
			return nil
		}
		return &n
	case string:
		n, err := strconv.Atoi(val)
		if err != nil || n < 0 {
			return nil
		}
		return &n
	}
	return nil
}

func encodeBase64(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}
