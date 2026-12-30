package handler

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

type WeightHandler struct {
	Pool   *pgxpool.Pool
	Broker *sse.Broker
}

// ToggleBodyFatEnabled handles POST /weight/toggle-body-fat. The flag only
// governs whether the UI offers the field — the upsert endpoints accept a
// body_fat regardless, so an import or an API client is never blocked by a
// preference the user has not visited.
func (h *WeightHandler) ToggleBodyFatEnabled(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled any `json:"enabled"`
	}
	if err := ReadOptionalJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "The request body is not valid JSON.")
		return
	}
	enabled := body.Enabled == true || body.Enabled == "true"
	user := middleware.GetCurrentUser(r)
	if _, err := h.Pool.Exec(r.Context(), "UPDATE users SET body_fat_enabled = $1 WHERE id = $2", enabled, user.ID); err != nil {
		slog.Error("failed to toggle body fat enabled", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Could not save setting.")
		return
	}
	JSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": enabled})
}

// parseBodyFatUpdate maps the optional body_fat field of a decoded JSON body
// onto the three states of a service.BodyFatUpdate: an absent key leaves any
// stored reading alone, an explicit null or empty string clears it, and a
// number sets it. The bool is false only when a value was supplied but is
// unusable, so the caller can answer 400 instead of silently dropping it.
//
// optionalString (entries_helpers.go) is what keeps those states apart: it
// checks the interface for nil *before* coercing, so a JSON null never becomes
// the four-character string "<nil>" that this function used to have to
// recognise. That sentinel comparison was defensive rather than wrong here —
// the explicit nil check above it already caught the null — but it also meant
// a caller sending the literal characters <nil> silently cleared the column.
// Now it is simply an unparseable body fat and earns a 400, the same call
// #338 made for the entry amount and macros.
func parseBodyFatUpdate(body map[string]any) (service.BodyFatUpdate, bool) {
	raw, present := optionalString(body, "body_fat")
	if !present {
		return service.KeepBodyFat, true
	}
	if raw == nil || *raw == "" {
		return service.BodyFatUpdate{Set: true}, true
	}
	pct, ok := service.ParseBodyFat(*raw)
	if !ok {
		return service.BodyFatUpdate{}, false
	}
	return service.BodyFatUpdate{Set: true, Value: &pct}, true
}

// weightUpsertDate resolves the date a weight upsert applies to. The SPA sends
// entry_date, older clients and the CSV importer send date, and a body with
// neither means "today" in the account's zone — not the server's.
//
// Both keys go through optionalString for the same reason parseBodyFatUpdate
// does: the fallback chain used to coerce with %v first and then test the
// result against "<nil>" to work out that the key had held a JSON null. A
// caller who sent the literal characters <nil> therefore had the reading
// quietly filed under today. It now fails isValidDate in the caller and gets
// a 400, which is what an unparseable date has always got.
//
// now is a parameter so the fallback is testable without a clock.
func weightUpsertDate(body map[string]any, now time.Time, tz string) string {
	for _, key := range []string{"entry_date", "date"} {
		if v, present := optionalString(body, key); present && v != nil && *v != "" {
			return *v
		}
	}
	return service.FormatDateInTz(now, tz)
}

// parseWeightUpdate is the weight counterpart of parseBodyFatUpdate: an absent,
// null or empty weight leaves the stored one alone, a number replaces it. The
// bool is false only when a value was supplied but is unusable.
//
// Making the key optional is what lets a body-fat-only save stop restating a
// weight it never measured. The old contract forced the dashboard to send back
// whatever weight its cache held, which silently reverted a newer one logged
// from another device.
//
// Reads through optionalString rather than coercing with %v and testing the
// result against "<nil>". That sentinel arrived with the three-state weight
// key and is the last copy of the bug this branch removes (#386): it made a
// caller who typed the literal characters <nil> indistinguishable from one who
// sent JSON null, so instead of a 400 the request silently kept the stored
// weight. A literal "<nil>" is now just an unparseable weight.
func parseWeightUpdate(body map[string]any) (service.WeightUpdate, bool) {
	raw, present := optionalString(body, "weight")
	if !present || raw == nil || *raw == "" {
		return service.KeepWeight, true
	}
	wr := service.ParseWeight(*raw)
	if !wr.Ok {
		return service.WeightUpdate{}, false
	}
	return service.SetWeight(wr.Value), true
}

// WeightDay handles GET /weight/day
func (h *WeightHandler) WeightDay(w http.ResponseWriter, r *http.Request) {
	dateStr := strings.TrimSpace(r.URL.Query().Get("date"))
	if !isValidDate(dateStr) {
		ErrorJSON(w, http.StatusBadRequest, "Invalid date")
		return
	}

	user := middleware.GetCurrentUser(r)
	targetUser := middleware.GetTargetUser(r)
	if targetUser == nil {
		targetUser = user
	}
	targetUserID := targetUser.ID
	tz := getUserTimezone(r, user)
	if targetUserID != user.ID {
		tz = targetUser.GetTimezone()
		if tz == "" {
			tz = "UTC"
		}
	}

	entry, err := service.GetWeightEntry(r.Context(), h.Pool, targetUserID, dateStr)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not load weight")
		return
	}
	lastWeight, _ := service.GetLastWeightEntry(r.Context(), h.Pool, targetUserID, dateStr)

	var entryResp any = entry
	var lastResp any = lastWeight
	if entry != nil {
		entryResp = map[string]any{
			"id": entry.ID, "entry_date": entry.Date, "weight": entry.Weight,
			"body_fat":   entry.BodyFat,
			"created_at": entry.CreatedAt, "updated_at": entry.UpdatedAt,
			"timeFormatted": service.FormatTimeInTz(entry.UpdatedAt, tz),
		}
	}

	// The unit is the owner's: a linked friend who logs in lb must not read
	// as kg on a kg viewer's dashboard.
	JSON(w, http.StatusOK, map[string]any{"ok": true, "entry": entryResp, "lastWeight": lastResp, "weightUnit": targetUser.WeightUnit})
}

// WeightUpsert handles POST /weight/upsert
func (h *WeightHandler) WeightUpsert(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	user := middleware.GetCurrentUser(r)
	userTz := getUserTimezone(r, user)

	dateStr := weightUpsertDate(body, time.Now(), userTz)
	if !isValidDate(dateStr) {
		ErrorJSON(w, http.StatusBadRequest, "Invalid date")
		return
	}

	weightUpd, ok := parseWeightUpdate(body)
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Invalid weight")
		return
	}

	bodyFat, ok := parseBodyFatUpdate(body)
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Invalid body fat")
		return
	}

	// Both omitted would be a write that changes nothing but updated_at, which
	// is never what a caller meant — answer instead of quietly touching the row.
	if !weightUpd.Set && !bodyFat.Set {
		ErrorJSON(w, http.StatusBadRequest, "Nothing to save")
		return
	}

	entry, err := service.UpsertWeightEntryPartial(r.Context(), h.Pool, user.ID, dateStr, weightUpd, bodyFat)
	if err != nil {
		if errors.Is(err, service.ErrNoWeightEntry) {
			ErrorJSON(w, http.StatusBadRequest, "Log a weight for that date first")
			return
		}
		ErrorJSON(w, http.StatusInternalServerError, "Could not save weight")
		return
	}
	if h.Broker != nil {
		h.Broker.BroadcastWeightChange(user.ID)
	}
	JSON(w, http.StatusOK, map[string]any{"ok": true, "entry": entry})
}

// WeightDelete handles POST /weight/:id/delete
func (h *WeightHandler) WeightDelete(w http.ResponseWriter, r *http.Request) {
	weightID, ok := model.ParseID(chi.URLParam(r, "id"))
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Invalid id")
		return
	}
	user := middleware.GetCurrentUser(r)
	tag, err := h.Pool.Exec(r.Context(), "DELETE FROM weight_entries WHERE id = $1 AND user_id = $2", weightID, user.ID)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to delete weight entry")
		return
	}
	if tag.RowsAffected() == 0 {
		ErrorJSON(w, http.StatusNotFound, "Weight entry not found")
		return
	}
	if h.Broker != nil {
		h.Broker.BroadcastWeightChange(user.ID)
	}
	OkJSON(w)
}
