package handler

import (
	"log/slog"
	"net/http"

	"schautrack/internal/middleware"
)

// AIPhotoConsent handles POST /api/ai/consent — the web's half of PATCH
// /api/v1/me ai_photo_consent. {"consent": true} records that the user agreed
// to send food photos to the provider configured NOW; false withdraws it.
//
// The provider is resolved here, never taken from the request: what is
// recorded is what the server will actually send the photo to.
func (h *EntriesHandler) AIPhotoConsent(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Consent *bool `json:"consent"`
	}
	if err := ReadJSON(r, &body); err != nil || body.Consent == nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}
	user := middleware.GetCurrentUser(r)
	var err error
	if *body.Consent {
		provider := h.AIProviderKey(r, user)
		if provider == "" {
			ErrorJSON(w, http.StatusUnprocessableEntity, "No AI provider is configured.")
			return
		}
		_, err = h.Pool.Exec(r.Context(),
			"UPDATE users SET ai_photo_consent_provider = $2, ai_photo_consent_at = NOW() WHERE id = $1",
			user.ID, provider)
	} else {
		_, err = h.Pool.Exec(r.Context(),
			"UPDATE users SET ai_photo_consent_provider = NULL, ai_photo_consent_at = NULL WHERE id = $1",
			user.ID)
	}
	if err != nil {
		slog.Error("failed to save AI photo consent", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Failed to save.")
		return
	}
	OkJSON(w)
}
