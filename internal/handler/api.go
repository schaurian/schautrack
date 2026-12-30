package handler

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/middleware"
	"schautrack/internal/service"
	"schautrack/internal/session"
	"schautrack/internal/sse"
)

// CsrfToken handles GET /api/csrf
func CsrfToken(w http.ResponseWriter, r *http.Request) {
	sess := session.GetSession(r)
	token := session.GenerateCsrfToken(sess)
	JSON(w, http.StatusOK, map[string]any{"token": token})
}

// AuthInfo handles GET /auth/info — returns available auth methods (public, no auth required).
func AuthInfo(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var oidcInfo map[string]string
		if cfg.OIDC != nil {
			oidcInfo = map[string]string{
				"label": cfg.OIDC.Label,
				"slug":  cfg.OIDC.Slug,
				"logo":  cfg.OIDC.LogoURL,
			}
		}
		JSON(w, http.StatusOK, map[string]any{
			"passkeysEnabled": cfg.PasskeysEnabled(),
			"oidc":            oidcInfo,
		})
	}
}

// Me handles GET /api/me
func Me(pool *pgxpool.Pool, adminEmail string, settingsCache *database.SettingsCache, cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetCurrentUser(r)
		if user == nil {
			ErrorJSON(w, http.StatusUnauthorized, "Not authenticated")
			return
		}

		var macrosEnabled, macroGoals any
		// Decoding a json/jsonb column this process wrote. A NULL or empty column
		// yields an error and leaves the destination at its zero value, which is
		// exactly the intended fallback (an unset setting reads as empty), so the
		// error is discarded deliberately rather than by omission.
		_ = json.Unmarshal(user.MacrosEnabled, &macrosEnabled)
		_ = json.Unmarshal(user.MacroGoals, &macroGoals)

		if macrosEnabled == nil {
			macrosEnabled = map[string]any{}
		}
		if macroGoals == nil {
			macroGoals = map[string]any{}
		}

		// GetTimezone drops a stored name the server cannot load, so a bad
		// value reads as the UTC actually in force (and a Settings save fixes it).
		tz := user.GetTimezone()
		if tz == "" {
			tz = "UTC"
		}

		globalKey := settingsCache.GetEffectiveSetting(r.Context(), "ai_key", cfg.AIKey)
		hasGlobalAiKey := globalKey.Value != nil && *globalKey.Value != ""
		globalProviderResult := settingsCache.GetEffectiveSetting(r.Context(), "ai_provider", cfg.AIProvider)
		hasGlobalAiConfig := hasGlobalAiKey || (globalProviderResult.Value != nil && *globalProviderResult.Value != "")

		// Best-effort on purpose: this is the notification badge count. Failing
		// the whole /api/me payload — which the app needs to render at all —
		// because a badge could not be computed trades a working page for an
		// empty one. Zero is the honest fallback, but it must be visible.
		var pendingLinkRequests int
		if err := pool.QueryRow(r.Context(),
			"SELECT count(*) FROM account_links WHERE target_id = $1 AND status = 'pending'",
			user.ID).Scan(&pendingLinkRequests); err != nil {
			slog.Error("counting pending link requests for the badge", "error", err)
		}

		passkeyCount, _ := service.CountPasskeys(r.Context(), pool, user.ID)
		oidcCount, _ := service.CountOIDCAccounts(r.Context(), pool, user.ID)
		oidcLinked := oidcCount > 0
		authMethod := session.GetSession(r).GetString("auth_method")

		JSON(w, http.StatusOK, map[string]any{
			"user": map[string]any{
				"id":                  user.ID,
				"email":               user.Email,
				"timezone":            tz,
				"weightUnit":          user.WeightUnit,
				"language":            user.Language,
				"weekStart":           user.WeekStart,
				"dailyGoal":           user.DailyGoal,
				"totpEnabled":         user.TOTPEnabled,
				"macrosEnabled":       macrosEnabled,
				"macroGoals":          macroGoals,
				"macroModes":          resolvedMacroModes(user.MacroGoals),
				"goalThreshold":       user.GoalThreshold,
				"preferredAiProvider": user.PreferredAIProvider,
				"hasAiKey":            user.AIKey != nil && *user.AIKey != "",
				"hasGlobalAiKey":      hasGlobalAiKey,
				"hasGlobalAiConfig":   hasGlobalAiConfig,
				"aiModel":             user.AIModel,
				"aiDailyLimit":        user.AIDailyLimit,
				"todosEnabled":        user.TodosEnabled,
				"notesEnabled":        user.NotesEnabled,
				"todaySections":       todaySectionsOf(user),
				"bodyFatEnabled":      user.BodyFatEnabled,
				"onboardingCompleted": user.OnboardedAt != nil,
				"passkeyCount":        passkeyCount,
				"oidcLinked":          oidcLinked,
				"authMethod":          authMethod,
				"heightCm":            user.HeightCm,
				"birthYear":           user.BirthYear,
				"sex":                 user.Sex,
				"activityLevel":       user.ActivityLevel,
			},
			"isAdmin":             middleware.IsAdmin(user, adminEmail),
			"pendingLinkRequests": pendingLinkRequests,
		})
	}
}

// Settings handles GET /api/settings
func Settings(pool *pgxpool.Pool, adminEmail string, settingsCache *database.SettingsCache, cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetCurrentUser(r)
		sess := session.GetSession(r)

		var macrosEnabled, macroGoals any
		// Decoding a json/jsonb column this process wrote. A NULL or empty column
		// yields an error and leaves the destination at its zero value, which is
		// exactly the intended fallback (an unset setting reads as empty), so the
		// error is discarded deliberately rather than by omission.
		_ = json.Unmarshal(user.MacrosEnabled, &macrosEnabled)
		_ = json.Unmarshal(user.MacroGoals, &macroGoals)
		if macrosEnabled == nil {
			macrosEnabled = map[string]any{}
		}
		if macroGoals == nil {
			macroGoals = map[string]any{}
		}

		// GetTimezone drops a stored name the server cannot load, so a bad
		// value reads as the UTC actually in force (and a Settings save fixes it).
		tz := user.GetTimezone()
		if tz == "" {
			tz = "UTC"
		}

		hasAiKey := user.AIKey != nil && *user.AIKey != ""
		aiKeyLast4 := ""
		if user.AIKeyLast4 != nil {
			aiKeyLast4 = *user.AIKeyLast4
		}

		globalKey := settingsCache.GetEffectiveSetting(r.Context(), "ai_key", cfg.AIKey)
		hasGlobalAiKey := globalKey.Value != nil && *globalKey.Value != ""

		hasTempSecret := sess.GetString("tempSecret") != ""

		oidcAccounts, _ := service.ListOIDCAccounts(r.Context(), pool, user.ID)
		authMethod := sess.GetString("auth_method")

		const maxLinks = MaxLinks

		// Build user response
		userResp := map[string]any{
			"id":                  user.ID,
			"email":               user.Email,
			"timezone":            tz,
			"weightUnit":          user.WeightUnit,
			"language":            user.Language,
			"weekStart":           user.WeekStart,
			"totpEnabled":         user.TOTPEnabled,
			"macrosEnabled":       macrosEnabled,
			"macroGoals":          macroGoals,
			"macroModes":          resolvedMacroModes(user.MacroGoals),
			"goalThreshold":       user.GoalThreshold,
			"preferredAiProvider": user.PreferredAIProvider,
			"hasAiKey":            hasAiKey,
			// False when the server has no usable AI_KEY_ENCRYPTION_SECRET:
			// POST /settings/ai then refuses a personal key, so Settings
			// disables the field and says why instead of failing on save.
			"aiKeyStorageAvailable": service.ValidAIKeySecret(cfg.AIKeyEncryptSecret),
			// Who photos go to with consent on file ("OpenAI"), or null: Settings offers to withdraw it.
			"aiPhotoConsentProvider": aiPhotoConsentName(user, effectiveAIProvider(r, settingsCache, user)),
			"aiKeyLast4":             aiKeyLast4,
			"aiModel":                user.AIModel,
			"aiDailyLimit":           user.AIDailyLimit,
			"todosEnabled":           user.TodosEnabled,
			"notesEnabled":           user.NotesEnabled,
			"todaySections":          todaySectionsOf(user),
			"bodyFatEnabled":         user.BodyFatEnabled,
			"onboardingCompleted":    user.OnboardedAt != nil,
			"hasGlobalAiKey":         hasGlobalAiKey,
			"oidcLinked":             len(oidcAccounts) > 0,
			"authMethod":             authMethod,
			"heightCm":               user.HeightCm,
			"birthYear":              user.BirthYear,
			"sex":                    user.Sex,
			"activityLevel":          user.ActivityLevel,
		}

		// Load link state
		linkState, _ := service.GetLinkRequests(r.Context(), pool, user.ID)
		acceptedLinks, _ := service.GetAcceptedLinkUsers(r.Context(), pool, user.ID)
		availableSlots := maxLinks - len(acceptedLinks)
		if availableSlots < 0 {
			availableSlots = 0
		}

		resp := map[string]any{
			"user":             userResp,
			"hasTempSecret":    hasTempSecret,
			"incomingRequests": linkState.Incoming,
			"outgoingRequests": linkState.Outgoing,
			"acceptedLinks":    acceptedLinks,
			"maxLinks":         maxLinks,
			"availableSlots":   availableSlots,
			"timezones":        getTimezones(),
			"oidcAccounts":     oidcAccounts,
			"linkFeedback":     sess.Get("linkFeedback"),
			"passwordFeedback": sess.Get("passwordFeedback"),
			"aiFeedback":       sess.Get("aiFeedback"),
			"emailFeedback":    sess.Get("emailFeedback"),
			"importFeedback":   sess.Get("importFeedback"),
		}

		// Clear feedback after sending
		sess.Delete("linkFeedback")
		sess.Delete("passwordFeedback")
		sess.Delete("aiFeedback")
		sess.Delete("emailFeedback")
		sess.Delete("importFeedback")

		JSON(w, http.StatusOK, resp)
	}
}

func getTimezones() []string {
	// Common IANA timezone list
	zones := []string{
		"Africa/Abidjan", "Africa/Cairo", "Africa/Johannesburg", "Africa/Lagos", "Africa/Nairobi",
		"America/Anchorage", "America/Argentina/Buenos_Aires", "America/Bogota", "America/Chicago",
		"America/Denver", "America/Los_Angeles", "America/Mexico_City", "America/New_York",
		"America/Phoenix", "America/Sao_Paulo", "America/Toronto", "America/Vancouver",
		"Asia/Bangkok", "Asia/Calcutta", "Asia/Dubai", "Asia/Hong_Kong", "Asia/Jakarta",
		"Asia/Kolkata", "Asia/Seoul", "Asia/Shanghai", "Asia/Singapore", "Asia/Tokyo",
		"Atlantic/Reykjavik", "Australia/Melbourne", "Australia/Perth", "Australia/Sydney",
		"Europe/Amsterdam", "Europe/Athens", "Europe/Berlin", "Europe/Brussels", "Europe/Budapest",
		"Europe/Dublin", "Europe/Helsinki", "Europe/Istanbul", "Europe/Kiev", "Europe/Lisbon",
		"Europe/London", "Europe/Madrid", "Europe/Moscow", "Europe/Oslo", "Europe/Paris",
		"Europe/Prague", "Europe/Rome", "Europe/Stockholm", "Europe/Vienna", "Europe/Warsaw",
		"Europe/Zurich", "Pacific/Auckland", "Pacific/Fiji", "Pacific/Honolulu", "UTC",
	}
	// Try to get full list from system
	if full := getSystemTimezones(); len(full) > 0 {
		return full
	}
	return zones
}

func getSystemTimezones() []string {
	// Go doesn't have an equivalent of Intl.supportedValuesOf('timeZone'),
	// but we can try reading the zoneinfo database.
	// For now, return nil and use the hardcoded list above.
	// This will be populated from the timezone database in the container.
	return nil
}

// adminUsersMaxLimit hard-caps how many users a single GET /api/admin call
// returns (and is also the default when no limit parameter is given), so the
// endpoint never streams an unbounded users table. Older/larger installs page
// through with ?limit=&offset=.
const adminUsersMaxLimit = 1000

// parseLimitOffset parses optional limit/offset query parameters. An empty
// limit falls back to def; values above max are clamped to max. An empty
// offset falls back to 0. Non-numeric, zero or negative limits and negative
// offsets are rejected.
func parseLimitOffset(limitStr, offsetStr string, def, max int) (limit, offset int, err error) {
	limit = def
	if limitStr != "" {
		n, convErr := strconv.Atoi(limitStr)
		if convErr != nil || n < 1 {
			return 0, 0, errors.New("limit must be a positive integer")
		}
		limit = n
		if limit > max {
			limit = max
		}
	}
	if offsetStr != "" {
		n, convErr := strconv.Atoi(offsetStr)
		if convErr != nil || n < 0 {
			return 0, 0, errors.New("offset must be a non-negative integer")
		}
		offset = n
	}
	return limit, offset, nil
}

// adminUsersOrderBy maps the admin user list's ?sort=&order= to an ORDER BY
// clause from a fixed whitelist. ok is false for anything it does not know.
//
//   - no sort (or "created"): newest account first — the list's original order.
//   - sort=last_login: most recent sign-in first (order=desc, the default) or
//     the longest-ago first (order=asc). Accounts with no recorded login sort
//     LAST in both directions: NULL means "unknown", not "longest ago", so it
//     must not crowd out the real oldest logins an admin is looking for.
//
// Every clause ends in an id DESC tiebreaker so equal timestamps never make
// pagination skip or repeat rows, and the block of unknowns reads the same
// (newest account first) whichever direction is chosen.
func adminUsersOrderBy(sort, order string) (string, bool) {
	switch sort {
	case "", "created":
		if order != "" && order != "desc" {
			return "", false
		}
		return "created_at DESC, id DESC", true
	case "last_login":
		switch order {
		case "", "desc":
			return "last_login_at DESC NULLS LAST, id DESC", true
		case "asc":
			return "last_login_at ASC NULLS LAST, id DESC", true
		}
	}
	return "", false
}

// AdminData handles GET /api/admin
func AdminData(pool *pgxpool.Pool, settingsCache *database.SettingsCache, adminEmail string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		limit, offset, err := parseLimitOffset(
			r.URL.Query().Get("limit"), r.URL.Query().Get("offset"),
			adminUsersMaxLimit, adminUsersMaxLimit)
		if err != nil {
			ErrorJSON(w, http.StatusBadRequest, "Invalid limit/offset parameter.")
			return
		}

		orderBy, ok := adminUsersOrderBy(r.URL.Query().Get("sort"), r.URL.Query().Get("order"))
		if !ok {
			ErrorJSON(w, http.StatusBadRequest, "Invalid sort/order parameter.")
			return
		}

		// orderBy comes from a fixed whitelist (adminUsersOrderBy), never from
		// the request text itself.
		rows, err := pool.Query(r.Context(),
			"SELECT id, email, email_verified, created_at, last_login_at FROM users ORDER BY "+orderBy+" LIMIT $1 OFFSET $2",
			limit, offset)
		if err != nil {
			ErrorJSON(w, http.StatusInternalServerError, "Could not load users.")
			return
		}
		defer rows.Close()

		var users []map[string]any
		for rows.Next() {
			var id int
			var email string
			var emailVerified bool
			var createdAt interface{}
			var lastLoginAt *time.Time
			if err := rows.Scan(&id, &email, &emailVerified, &createdAt, &lastLoginAt); err != nil {
				continue
			}
			users = append(users, map[string]any{
				"id":             id,
				"email":          email,
				"email_verified": emailVerified,
				"created_at":     createdAt,
				// null = no login recorded since the column was introduced.
				"last_login_at": lastLoginAt,
			})
		}
		if users == nil {
			users = []map[string]any{}
		}

		// Build the settings response from the canonical list. Values for
		// secret settings are masked (the saved value never crosses the wire
		// back to the UI — admins re-enter to change).
		settings := map[string]any{}
		for i := range adminSettings {
			s := &adminSettings[i]
			effective := settingsCache.GetEffectiveSetting(r.Context(), s.Key, operatorEnv(s))
			settings[s.Key] = adminSettingResponse(s, effective)
		}

		// Order metadata so the client can render sections in the canonical order.
		order := make([]string, 0, len(adminSettings))
		for i := range adminSettings {
			order = append(order, adminSettings[i].Key)
		}

		JSON(w, http.StatusOK, map[string]any{
			"users":         users,
			"settings":      settings,
			"settingsOrder": order,
		})
	}
}

// RegistrationInfo handles GET /api/auth/registration-info (public endpoint).
//
// registrationEnabled reports whether sign-up is possible at all (open OR
// invite mode) — the client uses it to decide whether to render the register
// form. inviteRequired is an additive flag telling the client to show the
// invite-code field up front when the server is in invite-only mode.
func RegistrationInfo(settingsCache *database.SettingsCache, cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		mode := effectiveRegistrationMode(r.Context(), settingsCache, cfg)
		JSON(w, http.StatusOK, map[string]any{
			"registrationEnabled": mode != regModeClosed,
			"inviteRequired":      mode == regModeInvite,
		})
	}
}

// CleanExpiredTokens runs periodic cleanup of expired tokens.
// broker may be nil; when set, the link caches of reaped accounts' partners
// are invalidated.
func CleanExpiredTokens(pool *pgxpool.Pool, broker *sse.Broker) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := pool.Exec(ctx, "DELETE FROM password_reset_tokens WHERE expires_at < NOW() OR used = TRUE"); err != nil {
		slog.Error("failed to clean expired password reset tokens", "error", err)
	}
	if _, err := pool.Exec(ctx, "DELETE FROM email_verification_tokens WHERE expires_at < NOW() OR used = TRUE"); err != nil {
		slog.Error("failed to clean expired email verification tokens", "error", err)
	}
	if _, err := pool.Exec(ctx, "DELETE FROM invite_codes WHERE expires_at IS NOT NULL AND expires_at < NOW() AND used_by IS NULL"); err != nil {
		slog.Error("failed to clean expired invite codes", "error", err)
	}
	// Reap abandoned password signups whose email was never verified. Federated
	// (OIDC) and passkey-backed accounts must NEVER be deleted here: they
	// authenticate via an external IdP / authenticator and legitimately have no
	// email_verification_tokens row, so without these guards a freshly
	// auto-created OIDC user (whose IdP reports email_verified = false, the
	// stock Keycloak/Authentik/Authelia default) would be purged within minutes
	// of signup, cascading away all of their entries. Exclude any user that has
	// an OIDC account or a registered passkey.
	// The created_at grace period gives a just-registered user time to
	// recover (resend the code, or re-login to get a fresh token) before the
	// account is reaped — previously a single failed/expired verification
	// email could silently cost the account within one cleanup tick.
	//
	// Every sub-statement of one query sees the same snapshot, so the SELECT
	// below still reads the links the DELETE cascades away: it returns each
	// reaped id and its accepted-link partners, whose caches must be dropped.
	if rows, err := pool.Query(ctx, `
		WITH reaped AS (
			DELETE FROM users
			WHERE email_verified = FALSE
				AND created_at < NOW() - interval '1 hour'
				AND id NOT IN (SELECT DISTINCT user_id FROM email_verification_tokens WHERE used = FALSE)
				AND NOT EXISTS (SELECT 1 FROM user_oidc_accounts o WHERE o.user_id = users.id)
				AND NOT EXISTS (SELECT 1 FROM user_passkeys p WHERE p.user_id = users.id)
			RETURNING id
		)
		SELECT r.id FROM reaped r
		UNION
		SELECT CASE WHEN al.requester_id = r.id THEN al.target_id ELSE al.requester_id END
		FROM reaped r
		JOIN account_links al ON al.status = 'accepted' AND (al.requester_id = r.id OR al.target_id = r.id)
	`); err != nil {
		slog.Error("failed to clean unverified users", "error", err)
	} else if ids, err := pgx.CollectRows(rows, pgx.RowTo[int]); err != nil {
		slog.Error("failed to clean unverified users", "error", err)
	} else if broker != nil && len(ids) > 0 {
		broker.InvalidateLinks(ids...)
	}
	// Retention: audit_log and ai_usage otherwise grow unbounded.
	if _, err := pool.Exec(ctx, "DELETE FROM audit_log WHERE created_at < NOW() - interval '90 days'"); err != nil {
		slog.Error("failed to prune old audit log rows", "error", err)
	}
	if _, err := pool.Exec(ctx, "DELETE FROM ai_usage WHERE usage_date < CURRENT_DATE - 400"); err != nil {
		slog.Error("failed to prune old ai_usage rows", "error", err)
	}
}

// resolvedMacroModes is every metric's mode with the defaults applied
// (service.GetMacroModes), so the SPA's goal settings never have to invent a
// fallback for a mode that was never saved. macroGoals stays the raw stored
// object beside it.
func resolvedMacroModes(macroGoals json.RawMessage) map[string]string {
	return service.GetMacroModes(service.ParseMacroUser(nil, macroGoals, nil, 0))
}
