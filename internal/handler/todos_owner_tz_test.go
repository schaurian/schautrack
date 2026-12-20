package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"schautrack/internal/model"
)

// TestTodoOwnerTz pins whose calendar decides a todo's creation day on the
// session day view: always the owner's. A linked viewer must never lend their
// own zone to someone else's todos, or the same todo would report a different
// missed_since depending on who looks at it.
func TestTodoOwnerTz(t *testing.T) {
	ny, tokyo := "America/New_York", "Asia/Tokyo"
	viewer := &model.User{ID: 1, Timezone: &ny}

	tests := []struct {
		name  string
		owner *model.User
		want  string
	}{
		{"own todos use the viewer's zone", viewer, ny},
		{"no target means own todos", nil, ny},
		{"linked owner's zone, not the viewer's", &model.User{ID: 2, Timezone: &tokyo}, tokyo},
		{"linked owner without a zone falls back to UTC, not the viewer's", &model.User{ID: 2}, "UTC"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/api/todos/day", nil)
			if got := todoOwnerTz(r, viewer, tt.owner); got != tt.want {
				t.Errorf("todoOwnerTz = %q, want %q", got, tt.want)
			}
		})
	}
}
