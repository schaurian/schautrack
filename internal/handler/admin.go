package handler

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/middleware"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

type AdminHandler struct {
	Pool     *pgxpool.Pool
	Settings *database.SettingsCache
	Cfg      *config.Config
	Email    *service.EmailService
	// Broker, when set, has its link caches invalidated for the partners of a
	// deleted user.
	Broker *sse.Broker
}

// UpdateSettings handles POST /admin/settings.
//
// Both single ({key, value}) and batch ({settings: {...}}) bodies are
// accepted. Validates against the canonical adminSettings list:
//   - the key must be in the allowlist
//   - the env var must not override the setting
//   - the value must pass the per-key validator (if any)
//
// All checks run before any write, so a batch save is all-or-nothing.
func (h *AdminHandler) UpdateSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Key      string            `json:"key"`
		Value    string            `json:"value"`
		Settings map[string]string `json:"settings"`
	}
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	// Normalise single → batch so we have one validation+write path.
	pending := body.Settings
	if pending == nil {
		if body.Key == "" {
			ErrorJSON(w, http.StatusBadRequest, "Missing setting key.")
			return
		}
		pending = map[string]string{body.Key: body.Value}
	}

	// Validate everything first.
	for k, v := range pending {
		spec, ok := adminSettingByKey[k]
		if !ok {
			ErrorJSON(w, http.StatusBadRequest, fmt.Sprintf("Invalid setting key: %s", k))
			return
		}
		if os.Getenv(spec.Env) != "" {
			ErrorJSON(w, http.StatusBadRequest, fmt.Sprintf("Setting '%s' is controlled by environment variable.", k))
			return
		}
		if spec.Validate != nil {
			if err := spec.Validate(v); err != nil {
				ErrorJSON(w, http.StatusBadRequest, fmt.Sprintf("%s: %s", k, err.Error()))
				return
			}
		}
	}

	// Write + audit.
	user := middleware.GetCurrentUser(r)
	var actorID *int
	if user != nil {
		actorID = &user.ID
	}
	for k, v := range pending {
		if err := h.Settings.SetAdminSetting(r.Context(), k, v); err != nil {
			ErrorJSON(w, http.StatusInternalServerError, "Failed to update settings.")
			return
		}
		// Capture *what* changed; for secret keys we only log the key name
		// and whether a value was set, never the value itself.
		spec := adminSettingByKey[k]
		meta := map[string]any{"key": k}
		if spec != nil && spec.Secret {
			meta["value_set"] = v != ""
		} else {
			meta["value"] = v
		}
		service.WriteAudit(r.Context(), h.Pool, h.Cfg.TrustProxy, actorID, service.AuditAdminSettingChanged, r, meta)
	}
	if body.Settings != nil {
		JSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Settings updated."})
	} else {
		JSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Setting updated."})
	}
}

// auditTrustProxy is cfg.TrustProxy for the audit rows' client IP, tolerating
// a handler built without a Cfg.
func (h *AdminHandler) auditTrustProxy() bool {
	return h.Cfg != nil && h.Cfg.TrustProxy
}

// DeleteUser handles POST /admin/users/:id/delete
func (h *AdminHandler) DeleteUser(w http.ResponseWriter, r *http.Request) {
	userID, err := strconv.Atoi(chi.URLParam(r, "id"))
	if err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid user ID.")
		return
	}

	currentUser := middleware.GetCurrentUser(r)
	if userID == currentUser.ID {
		ErrorJSON(w, http.StatusBadRequest, "Cannot delete yourself.")
		return
	}

	tx, err := h.Pool.Begin(r.Context())
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to delete user.")
		return
	}
	defer tx.Rollback(r.Context())

	partners, err := acceptedLinkPartners(r.Context(), tx, userID)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to delete user.")
		return
	}

	// Clean up sessions (not FK-linked to users)
	if _, err := tx.Exec(r.Context(), `DELETE FROM "session" WHERE (sess::jsonb->>'userId')::int = $1`, userID); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to delete user.")
		return
	}
	// Delete user — all child tables use ON DELETE CASCADE
	var deletedEmail string
	if err := tx.QueryRow(r.Context(), "DELETE FROM users WHERE id = $1 RETURNING email", userID).Scan(&deletedEmail); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			ErrorJSON(w, http.StatusNotFound, "User not found.")
			return
		}
		ErrorJSON(w, http.StatusInternalServerError, "Failed to delete user.")
		return
	}

	if err := tx.Commit(r.Context()); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to delete user.")
		return
	}
	if h.Broker != nil {
		h.Broker.InvalidateLinks(append(partners, userID)...)
	}
	// The deleted user's own audit rows lose their user_id (ON DELETE SET
	// NULL), so this row, on the admin, is the record of who removed whom.
	service.WriteAudit(r.Context(), h.Pool, h.auditTrustProxy(), &currentUser.ID, service.AuditAdminUserDeleted, r,
		map[string]any{"target_user_id": userID, "target_email": deletedEmail})
	JSON(w, http.StatusOK, map[string]any{"ok": true, "message": "User deleted completely."})
}

// CreateInvite handles POST /admin/invites
func (h *AdminHandler) CreateInvite(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
	}
	if err := ReadOptionalJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "The request body is not valid JSON.")
		return
	}

	// The invite email is bound to an account that does not exist yet, so it
	// is a credential write like any other and goes through the same gate.
	// Trimming alone is not enough:
	//
	//   - registerCredentials compares the stored address against the
	//     canonical form validateEmail produces for the registrant. An invite
	//     stored as "Not An Email" — or, before the read path was made
	//     canonical, as "Foo@Example.COM" — can never equal that. The admin
	//     gets a success response and a code nobody can ever redeem, and the
	//     recipient gets "This invite code is for a different email address."
	//     with no way to proceed.
	//   - the address is handed straight to the SMTP server below, which
	//     rejects a malformed one.
	//
	// Validating before GenerateInviteCode keeps the rejection free of side
	// effects: no code is minted and nothing is written.
	var email string
	var emailPtr *string
	if strings.TrimSpace(body.Email) != "" {
		clean, err := validateEmail(body.Email)
		if err != nil {
			ErrorJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		email = clean
		emailPtr = &email
	}

	user := middleware.GetCurrentUser(r)
	code := service.GenerateInviteCode()

	var id int
	err := h.Pool.QueryRow(r.Context(),
		"INSERT INTO invite_codes (code, email, created_by, expires_at) VALUES ($1, $2, $3, NOW() + INTERVAL '14 days') RETURNING id",
		code, emailPtr, user.ID).Scan(&id)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to create invite.")
		return
	}

	// Send email if address provided and SMTP is configured. The invite is
	// already created and its code is returned below, so a send failure is
	// reported alongside the result instead of failing the request.
	emailSent := false
	if email != "" && h.Email.IsConfigured() {
		baseURL := h.Cfg.BaseURL
		if baseURL == "" {
			baseURL = "https://" + r.Host
		}
		if err := h.Email.SendInviteEmail(email, code, baseURL); err != nil {
			slog.Error("failed to send invite email", "error", err, "invite_id", id)
		} else {
			emailSent = true
		}
	}

	service.WriteAudit(r.Context(), h.Pool, h.auditTrustProxy(), &user.ID, service.AuditAdminInviteCreated, r,
		map[string]any{"invite_id": id, "email": emailPtr})

	JSON(w, http.StatusOK, map[string]any{
		"ok": true, "emailSent": emailSent, "invite": map[string]any{
			"id": id, "code": code, "email": emailPtr,
		},
	})
}

// ListInvites handles GET /admin/invites
func (h *AdminHandler) ListInvites(w http.ResponseWriter, r *http.Request) {
	rows, err := h.Pool.Query(r.Context(), `
		SELECT ic.id, ic.code, ic.email, ic.used_by, u.email AS used_by_email, ic.expires_at, ic.created_at
		FROM invite_codes ic
		LEFT JOIN users u ON u.id = ic.used_by
		ORDER BY ic.created_at DESC
		LIMIT 100`)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to load invites.")
		return
	}
	defer rows.Close()

	var invites []map[string]any
	for rows.Next() {
		var id int
		var code string
		var email, usedByEmail *string
		var usedBy *int
		var expiresAt, createdAt interface{}
		if err := rows.Scan(&id, &code, &email, &usedBy, &usedByEmail, &expiresAt, &createdAt); err != nil {
			continue
		}
		// unredeemable marks a row bound to an address that is not an address
		// (#382). #342 made CreateInvite validate the binding and made
		// redemption canonicalize the stored side, so rows differing only in
		// case or whitespace redeem now — but a row written BEFORE that fix
		// holding "not an email" or "foo@" can never equal a valid registrant
		// address, so the code is permanently dead.
		//
		// Nothing surfaced that: the admin list rendered ic.email verbatim, so
		// a garbage binding looked exactly like a good one, and the recipient
		// got "This invite code is for a different email address" — which
		// sends them to check their own spelling for a problem on the server.
		// Computed here rather than stored so it needs no migration and cannot
		// go stale if validateEmail changes.
		unredeemable := false
		if email != nil && strings.TrimSpace(*email) != "" {
			if _, err := validateEmail(*email); err != nil {
				unredeemable = true
			}
		}

		invites = append(invites, map[string]any{
			"id": id, "code": code, "email": email,
			"used_by": usedBy, "used_by_email": usedByEmail,
			"expires_at": expiresAt, "created_at": createdAt,
			"unredeemable": unredeemable,
		})
	}
	if invites == nil {
		invites = []map[string]any{}
	}
	JSON(w, http.StatusOK, map[string]any{"ok": true, "invites": invites})
}

// DeleteInvite handles POST /admin/invites/:id/delete
func (h *AdminHandler) DeleteInvite(w http.ResponseWriter, r *http.Request) {
	inviteID, err := strconv.Atoi(chi.URLParam(r, "id"))
	if err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid invite ID.")
		return
	}
	tag, err := h.Pool.Exec(r.Context(), "DELETE FROM invite_codes WHERE id = $1 AND used_by IS NULL", inviteID)
	if err != nil || tag.RowsAffected() == 0 {
		ErrorJSON(w, http.StatusNotFound, "Invite not found or already used.")
		return
	}
	if actor := middleware.GetCurrentUser(r); actor != nil {
		service.WriteAudit(r.Context(), h.Pool, h.auditTrustProxy(), &actor.ID, service.AuditAdminInviteDeleted, r,
			map[string]any{"invite_id": inviteID})
	}
	OkJSON(w)
}
