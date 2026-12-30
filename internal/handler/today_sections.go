package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
)

// todaySectionsOf is the user's Today page setting as every client reads it:
// all sections in order, todos and notes from their feature columns.
func todaySectionsOf(u *model.User) []service.TodaySection {
	return service.NormalizeTodaySections(u.TodaySections, u.TodosEnabled, u.NotesEnabled)
}

// todaySectionsSets returns the column assignments a valid list makes: the
// stored order, and todos_enabled / notes_enabled for a list that names them,
// so the list and the feature switches stay one setting. nil list = reset:
// the column goes back to NULL (the default order, everything shown) and the
// feature switches are left as they are, since new accounts start with them
// off and a reset of the layout must not opt anybody into todos.
func todaySectionsSets(list []service.TodaySection, reset bool) (cols []string, vals []any, err error) {
	if reset {
		return []string{"today_sections"}, []any{nil}, nil
	}
	stored, err := service.StoredTodaySections(list)
	if err != nil {
		return nil, nil, err
	}
	cols, vals = []string{"today_sections"}, []any{stored}
	if v, ok := service.TodaySectionFlag(list, service.TodaySectionTodos); ok {
		cols, vals = append(cols, "todos_enabled"), append(vals, v)
	}
	if v, ok := service.TodaySectionFlag(list, service.TodaySectionNotes); ok {
		cols, vals = append(cols, "notes_enabled"), append(vals, v)
	}
	return cols, vals, nil
}

// readTodaySections loads the committed setting for the response and the event.
func readTodaySections(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, userID int) ([]service.TodaySection, error) {
	var raw []byte
	var todos, notes bool
	if err := q.QueryRow(ctx,
		"SELECT today_sections, COALESCE(todos_enabled, FALSE), COALESCE(notes_enabled, FALSE) FROM users WHERE id = $1",
		userID).Scan(&raw, &todos, &notes); err != nil {
		return nil, err
	}
	return service.NormalizeTodaySections(raw, todos, notes), nil
}

// TodaySections handles POST /settings/today-sections: {"sections": [{id, visible}, ...]}
// stores the order and visibility; {"sections": null} restores the default.
// The key is required and every element needs both fields: a body without
// them is a 400, never a silent reset or a hidden section.
func (h *SettingsHandler) TodaySections(w http.ResponseWriter, r *http.Request) {
	var body map[string]json.RawMessage
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}
	raw, present := body["sections"]
	if !present {
		ErrorJSON(w, http.StatusBadRequest, "The sections are missing.")
		return
	}
	reset := string(raw) == "null"
	var list []service.TodaySection
	if !reset {
		var elems []json.RawMessage
		if err := json.Unmarshal(raw, &elems); err != nil {
			ErrorJSON(w, http.StatusBadRequest, "The sections must be a list of {id, visible}.")
			return
		}
		parsed, prob := parseV1TodaySections(&elems)
		if prob != nil {
			for _, p := range prob.InvalidParams {
				if strings.Contains(p.Reason, "cannot be hidden") {
					ErrorJSON(w, http.StatusBadRequest, "Entries cannot be hidden.")
					return
				}
			}
			ErrorJSON(w, http.StatusBadRequest, "Unknown, repeated or incomplete Today section.")
			return
		}
		list = parsed
	}
	cols, vals, err := todaySectionsSets(list, reset)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not save the Today page.")
		return
	}

	user := middleware.GetCurrentUser(r)
	sql := "UPDATE users SET "
	for i, c := range cols {
		if i > 0 {
			sql += ", "
		}
		sql += fmt.Sprintf("%s = $%d", c, i+1)
	}
	sql += fmt.Sprintf(" WHERE id = $%d", len(vals)+1)
	if _, err := h.Pool.Exec(r.Context(), sql, append(vals, user.ID)...); err != nil {
		slog.Error("failed to save today sections", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Could not save the Today page.")
		return
	}
	sections, err := readTodaySections(r.Context(), h.Pool, user.ID)
	if err != nil {
		slog.Error("failed to reload today sections", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Could not save the Today page.")
		return
	}
	if h.Broker != nil {
		h.Broker.BroadcastSettingsChange(user.ID, map[string]any{"todaySections": sections})
	}
	OkJSON(w, map[string]any{"todaySections": sections})
}
