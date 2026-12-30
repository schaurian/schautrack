package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

type TodosHandler struct {
	Pool   *pgxpool.Pool
	Broker *sse.Broker
}

func (h *TodosHandler) ToggleEnabled(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled any `json:"enabled"`
	}
	if err := ReadOptionalJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "The request body is not valid JSON.")
		return
	}
	enabled := body.Enabled == true || body.Enabled == "true"
	user := middleware.GetCurrentUser(r)
	if _, err := h.Pool.Exec(r.Context(), "UPDATE users SET todos_enabled = $1 WHERE id = $2", enabled, user.ID); err != nil {
		slog.Error("failed to toggle todos enabled", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Could not save the setting.")
		return
	}
	JSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": enabled})
}

func (h *TodosHandler) List(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	rows, err := h.Pool.Query(r.Context(),
		"SELECT id, name, schedule, time_of_day, sort_order, created_at FROM todos WHERE user_id = $1 AND archived = FALSE ORDER BY sort_order, id",
		user.ID)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to load todos")
		return
	}
	defer rows.Close()

	var todos []map[string]any
	for rows.Next() {
		var id, sortOrder int
		var name string
		var schedule json.RawMessage
		var timeOfDay *string
		var createdAt time.Time
		// A failed scan used to append a row of zero values — an id-0,
		// empty-named todo in the response rather than an error.
		if err := rows.Scan(&id, &name, &schedule, &timeOfDay, &sortOrder, &createdAt); err != nil {
			slog.Error("scanning a todo row", "error", err)
			ErrorJSON(w, http.StatusInternalServerError, "Could not load todos")
			return
		}
		todos = append(todos, map[string]any{
			"id": id, "name": name, "schedule": json.RawMessage(schedule),
			"time_of_day": timeOfDay, "sort_order": sortOrder, "created_at": createdAt,
		})
	}
	if todos == nil {
		todos = []map[string]any{}
	}
	JSON(w, http.StatusOK, map[string]any{"ok": true, "todos": todos})
}

// nextTodoSortOrder is the SQL for a new todo's sort_order ($1 = user id):
// one past the highest active one. The active count, used before, collides
// once a todo has been deleted ([t2(2) NEW(2) t3(3)]) and lands mid-list.
const nextTodoSortOrder = "(SELECT COALESCE(MAX(sort_order), -1) + 1 FROM todos WHERE user_id = $1 AND archived = FALSE)"

// todoName validates a todo name from a decoded body: a non-blank string,
// trimmed and capped at 100 characters. Anything else — absent, null, a number — is
// not a name; formatting it with %v stored a missing name as "<nil>".
func todoName(v any) (string, bool) {
	s, ok := v.(string)
	if !ok {
		return "", false
	}
	name := truncateRunes(strings.TrimSpace(s), 100)
	return name, name != ""
}

func (h *TodosHandler) Create(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	name, ok := todoName(body["name"])
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Name is required")
		return
	}

	result := service.ValidateSchedule(body["schedule"])
	if !result.Ok {
		ErrorJSON(w, http.StatusBadRequest, result.Error)
		return
	}

	user := middleware.GetCurrentUser(r)

	timeOfDayStr, _ := body["time_of_day"].(string)
	timeOfDay := service.ValidateTimeOfDay(timeOfDayStr)

	var id int
	var scheduleOut json.RawMessage
	var timeOfDayOut *string
	var sortOrderOut int
	var createdAtOut time.Time
	err := withUserCap(r.Context(), h.Pool, service.LockTodos, user.ID, countActiveTodosSQL, service.MaxTodos,
		func(tx pgx.Tx, _ int) error {
			// A new todo goes last: one past the highest sort_order, not the
			// count, which after a delete collided mid-list (nextTodoSortOrder).
			return tx.QueryRow(r.Context(),
				"INSERT INTO todos (user_id, name, schedule, time_of_day, sort_order, created_on) VALUES ($1, $2, $3, $4, "+nextTodoSortOrder+", $5::date) RETURNING id, schedule, time_of_day, sort_order, created_at",
				user.ID, name, result.Schedule, timeOfDay, service.FormatDateInTz(time.Now(), getUserTimezone(r, user)),
			).Scan(&id, &scheduleOut, &timeOfDayOut, &sortOrderOut, &createdAtOut)
		})
	if errors.Is(err, errAtCap) {
		ErrorJSON(w, http.StatusBadRequest, fmt.Sprintf("Maximum %d todos allowed", service.MaxTodos))
		return
	}
	if err != nil {
		slog.Error("failed to create todo", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Failed to create todo")
		return
	}

	h.Broker.BroadcastTodoChange(user.ID)
	JSON(w, http.StatusOK, map[string]any{"ok": true, "todo": map[string]any{
		"id": id, "name": name, "schedule": json.RawMessage(scheduleOut),
		"time_of_day": timeOfDayOut, "sort_order": sortOrderOut, "created_at": createdAtOut,
	}})
}

func (h *TodosHandler) Update(w http.ResponseWriter, r *http.Request) {
	todoID, ok := model.ParseID(chi.URLParam(r, "id"))
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Invalid todo id")
		return
	}

	var body map[string]any
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	user := middleware.GetCurrentUser(r)
	var updates []string
	var values []any
	idx := 1

	if v, ok := body["name"]; ok {
		name, ok := todoName(v)
		if !ok {
			ErrorJSON(w, http.StatusBadRequest, "Name is required")
			return
		}
		updates = append(updates, fmt.Sprintf("name = $%d", idx))
		values = append(values, name)
		idx++
	}

	if v, ok := body["schedule"]; ok {
		result := service.ValidateSchedule(v)
		if !result.Ok {
			ErrorJSON(w, http.StatusBadRequest, result.Error)
			return
		}
		updates = append(updates, fmt.Sprintf("schedule = $%d", idx))
		values = append(values, result.Schedule)
		idx++
	}

	if v, ok := body["time_of_day"]; ok {
		s, _ := v.(string)
		timeOfDay := service.ValidateTimeOfDay(s)
		updates = append(updates, fmt.Sprintf("time_of_day = $%d", idx))
		values = append(values, timeOfDay)
		idx++
	}

	if v, ok := body["sort_order"]; ok {
		if n, ok2 := v.(float64); ok2 {
			updates = append(updates, fmt.Sprintf("sort_order = $%d", idx))
			values = append(values, int(n))
			idx++
		}
	}

	if len(updates) == 0 {
		ErrorJSON(w, http.StatusBadRequest, "No updates provided")
		return
	}

	query := fmt.Sprintf("UPDATE todos SET %s WHERE id = $%d AND user_id = $%d AND archived = FALSE RETURNING id, name, schedule, time_of_day, sort_order",
		strings.Join(updates, ", "), idx, idx+1)
	values = append(values, todoID, user.ID)

	var id int
	var name string
	var schedule json.RawMessage
	var timeOfDay *string
	var sortOrder int
	err := h.Pool.QueryRow(r.Context(), query, values...).Scan(&id, &name, &schedule, &timeOfDay, &sortOrder)
	if err != nil {
		ErrorJSON(w, http.StatusNotFound, "Todo not found")
		return
	}

	h.Broker.BroadcastTodoChange(user.ID)
	JSON(w, http.StatusOK, map[string]any{"ok": true, "todo": map[string]any{
		"id": id, "name": name, "schedule": json.RawMessage(schedule),
		"time_of_day": timeOfDay, "sort_order": sortOrder,
	}})
}

func (h *TodosHandler) Delete(w http.ResponseWriter, r *http.Request) {
	todoID, ok := model.ParseID(chi.URLParam(r, "id"))
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Invalid todo id")
		return
	}
	user := middleware.GetCurrentUser(r)
	tag, err := h.Pool.Exec(r.Context(), "UPDATE todos SET archived = TRUE WHERE id = $1 AND user_id = $2 AND archived = FALSE", todoID, user.ID)
	if err != nil || tag.RowsAffected() == 0 {
		ErrorJSON(w, http.StatusNotFound, "Todo not found")
		return
	}
	h.Broker.BroadcastTodoChange(user.ID)
	OkJSON(w)
}

func (h *TodosHandler) DayTodos(w http.ResponseWriter, r *http.Request) {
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

	var todosEnabled bool
	if err := h.Pool.QueryRow(r.Context(), "SELECT todos_enabled FROM users WHERE id = $1", targetUserID).Scan(&todosEnabled); err != nil {
		slog.Error("failed to check todos_enabled", "error", err)
	}
	if !todosEnabled {
		JSON(w, http.StatusOK, map[string]any{"ok": true, "todos": []any{}, "enabled": false})
		return
	}

	rows, err := h.Pool.Query(r.Context(),
		"SELECT id, name, schedule, time_of_day, sort_order, created_at, created_on::text FROM todos WHERE user_id = $1 AND archived = FALSE ORDER BY sort_order, id",
		targetUserID)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to load todos")
		return
	}
	defer rows.Close()

	type todoItem struct {
		ID        int
		Name      string
		Schedule  json.RawMessage
		TimeOfDay *string
		SortOrder int
		CreatedAt *time.Time
		CreatedOn *string
	}
	var scheduled []todoItem
	for rows.Next() {
		var t todoItem
		if err := rows.Scan(&t.ID, &t.Name, &t.Schedule, &t.TimeOfDay, &t.SortOrder, &t.CreatedAt, &t.CreatedOn); err != nil {
			slog.Error("scanning a scheduled todo row", "error", err)
			ErrorJSON(w, http.StatusInternalServerError, "Could not load todos")
			return
		}
		if service.IsScheduledForDate(t.Schedule, dateStr) {
			scheduled = append(scheduled, t)
		}
	}

	// Sort: with time first (chronologically), then timeless
	sort.SliceStable(scheduled, func(i, j int) bool {
		a, b := scheduled[i].TimeOfDay, scheduled[j].TimeOfDay
		if a != nil && b != nil {
			return *a < *b
		}
		if a != nil {
			return true
		}
		return false
	})

	// Fetch completions
	todoIDs := make([]int, len(scheduled))
	for i, t := range scheduled {
		todoIDs[i] = t.ID
	}
	completions := map[int]bool{}
	if len(todoIDs) > 0 {
		cRows, _ := h.Pool.Query(r.Context(), "SELECT todo_id FROM todo_completions WHERE todo_id = ANY($1) AND completion_date = $2", todoIDs, dateStr)
		if cRows != nil {
			defer cRows.Close()
			for cRows.Next() {
				var tid int
				// Best-effort, matching the tolerated Query error above: a
				// missing completion mark renders an unchecked box, which is
				// recoverable, whereas failing the whole day view is not. It
				// must not be silent, though.
				if err := cRows.Scan(&tid); err != nil {
					slog.Error("scanning a todo completion", "error", err)
					continue
				}
				completions[tid] = true
			}
		}
	}

	// Drop the todos that did not exist yet on this day (the same rule as
	// GET /api/v1/todos/day/{date}, see todoVisibleFrom).
	ownerTz := todoOwnerTz(r, user, targetUser)
	viewerTz := getUserTimezone(r, user)
	shown := scheduled[:0]
	for _, t := range scheduled {
		createdOn := todoCreatedOn(t.CreatedOn, t.CreatedAt, ownerTz)
		if service.TodoShownOn(todoVisibleFrom(createdOn, t.CreatedAt, viewerTz), dateStr, completions[t.ID]) {
			shown = append(shown, t)
		}
	}
	scheduled = shown
	todoIDs = make([]int, len(scheduled))
	for i, t := range scheduled {
		todoIDs[i] = t.ID
	}

	// Calculate streaks and missed days
	streaks := map[int]int{}
	missedSince := map[int]string{}
	if len(todoIDs) > 0 {
		datesByTodo, err := loadStreakHistory(r.Context(), h.Pool, todoIDs, dateStr)
		if err != nil {
			slog.Error("loading todo completion history", "error", err)
		} else {
			// Days before a todo existed are never "missed"; its creation
			// day is read on the owner's calendar, like the dates themselves.
			for _, t := range scheduled {
				streak, ms := service.ComputeStreak(t.Schedule, datesByTodo[t.ID], dateStr, todoCreatedOn(t.CreatedOn, t.CreatedAt, ownerTz))
				streaks[t.ID] = streak
				if ms != "" {
					missedSince[t.ID] = ms
				}
			}
		}
	}

	var result []map[string]any
	for _, t := range scheduled {
		item := map[string]any{
			"id": t.ID, "name": t.Name, "time_of_day": t.TimeOfDay,
			"completed": completions[t.ID], "streak": streaks[t.ID],
		}
		if ms, ok := missedSince[t.ID]; ok {
			item["missed_since"] = ms
		}
		result = append(result, item)
	}
	if result == nil {
		result = []map[string]any{}
	}
	JSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": true, "todos": result})
}

func (h *TodosHandler) Toggle(w http.ResponseWriter, r *http.Request) {
	todoID, ok := model.ParseID(chi.URLParam(r, "id"))
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Invalid todo id")
		return
	}

	var body struct {
		Date string `json:"date"`
	}
	if err := ReadOptionalJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "The request body is not valid JSON.")
		return
	}

	user := middleware.GetCurrentUser(r)
	dateStr := strings.TrimSpace(body.Date)
	if dateStr == "" {
		tz := getUserTimezone(r, user)
		dateStr = service.FormatDateInTz(time.Now(), tz)
	}
	if !isValidDate(dateStr) {
		ErrorJSON(w, http.StatusBadRequest, "Invalid date")
		return
	}

	completed, err := toggleTodoCompletion(r.Context(), h.Pool, user.ID, todoID, dateStr)
	if errors.Is(err, pgx.ErrNoRows) {
		ErrorJSON(w, http.StatusNotFound, "Todo not found")
		return
	}
	if err != nil {
		slog.Error("failed to toggle todo", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Failed to toggle todo")
		return
	}

	h.Broker.BroadcastTodoChange(user.ID)
	JSON(w, http.StatusOK, map[string]any{"ok": true, "completed": completed})
}

func (h *TodosHandler) Reorder(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Order []any `json:"order"`
	}
	if err := ReadJSON(r, &body); err != nil || body.Order == nil {
		ErrorJSON(w, http.StatusBadRequest, "Order must be an array of todo IDs")
		return
	}

	// A number in the list must be a whole id an int4 column can hold; anything
	// else is refused before the database sees it. A non-number is skipped, as
	// it always was, and keeps its position in the order.
	ids := make([]int, len(body.Order))
	for i, v := range body.Order {
		f, ok := v.(float64)
		if !ok {
			continue
		}
		if f != math.Trunc(f) || f < 1 || f > model.MaxID {
			ErrorJSON(w, http.StatusBadRequest, "Order must be an array of todo IDs")
			return
		}
		ids[i] = int(f)
	}

	user := middleware.GetCurrentUser(r)
	tx, err := h.Pool.Begin(r.Context())
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to reorder todos")
		return
	}
	defer tx.Rollback(r.Context())

	for i, id := range ids {
		if id == 0 {
			continue
		}
		if _, err := tx.Exec(r.Context(), "UPDATE todos SET sort_order = $1 WHERE id = $2 AND user_id = $3", i, id, user.ID); err != nil {
			slog.Error("failed to update todo sort order", "error", err)
			ErrorJSON(w, http.StatusInternalServerError, "Failed to reorder todos")
			return
		}
	}
	if err := tx.Commit(r.Context()); err != nil {
		slog.Error("failed to commit todo reorder", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Failed to reorder todos")
		return
	}

	h.Broker.BroadcastTodoChange(user.ID)
	OkJSON(w)
}

// loadStreakHistory returns, per todo, the completion dates ComputeStreak can
// read for asOf: those in [service.StreakWindowStart(asOf), asOf]. Older rows
// cannot change a streak or a missed_since, and a daily todo collects one a
// day for as long as it is used, so loading its whole history made the day
// list slower every day. Unordered: ComputeStreak only tests membership.
func loadStreakHistory(ctx context.Context, db *pgxpool.Pool, todoIDs []int, asOf string) (map[int][]string, error) {
	datesByTodo := map[int][]string{}
	from := service.StreakWindowStart(asOf)
	if len(todoIDs) == 0 || from == "" {
		return datesByTodo, nil
	}
	rows, err := db.Query(ctx,
		`SELECT todo_id, completion_date FROM todo_completions
		 WHERE todo_id = ANY($1) AND completion_date BETWEEN $2 AND $3`,
		todoIDs, from, asOf)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int
		var d string
		if err := rows.Scan(&id, &d); err != nil {
			return nil, err
		}
		datesByTodo[id] = append(datesByTodo[id], d)
	}
	return datesByTodo, rows.Err()
}

// todoOwnerTz is the zone of the account that owns the todos being read. Your
// own todos fall back to your client's zone like the rest of the dashboard; a
// linked account's never borrow the viewer's — they fall back to UTC.
func todoOwnerTz(r *http.Request, viewer, owner *model.User) string {
	if owner == nil || viewer == nil || owner.ID == viewer.ID {
		if viewer == nil {
			return "UTC"
		}
		return getUserTimezone(r, viewer)
	}
	if tz := owner.GetTimezone(); tz != "" {
		return tz
	}
	return "UTC"
}

// todoCreatedOn is a todo's creation date on its owner's calendar: the
// created_on stored at creation, in the zone the owner was in then, so a
// later move to another zone cannot shift it. A row without one (written
// before the column, or by an import or an older pod mid-deploy) falls back
// to created_at on the owner's current calendar. "" when both are missing
// (created_at is nullable), which leaves the missed-day walk unbounded.
func todoCreatedOn(createdOn *string, createdAt *time.Time, ownerTz string) string {
	if createdOn != nil && *createdOn != "" {
		return *createdOn
	}
	if createdAt == nil {
		return ""
	}
	return service.FormatDateInTz(*createdAt, ownerTz)
}

// todoVisibleFrom is the first day a todo is listed for a viewer: its
// creation day on the owner's calendar, or the day it was created on the
// viewer's own calendar when that is earlier. A linked viewer in a zone behind
// the owner's sees the owner's evening todo on their own date of that moment
// (the owner's tomorrow), where the owner's calendar alone would hide it.
// It only decides visibility: the missed-day walk keeps the owner's creation
// day, so a linked reader sees the same missed_since as the owner.
func todoVisibleFrom(ownerCreatedOn string, createdAt *time.Time, viewerTz string) string {
	if createdAt == nil || ownerCreatedOn == "" {
		return ownerCreatedOn
	}
	if v := service.FormatDateInTz(*createdAt, viewerTz); v < ownerCreatedOn {
		return v
	}
	return ownerCreatedOn
}
