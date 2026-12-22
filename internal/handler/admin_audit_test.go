package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/config"
	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
)

// Admin writes leave an audit row on the admin: deleting a user (whose own
// rows lose their user_id), and creating or deleting an invite. Only settings
// changes were audited before, so an account could be removed without a
// trace of who did it.
func TestAdminWritesAreAudited(t *testing.T) {
	ctx, pool := inviteTestPool(t)
	adminID := seedLoginUser(t, ctx, pool, "audit-admin@handler.test", "the-real-password", "")
	targetID := seedLoginUser(t, ctx, pool, "audit-target@handler.test", "the-real-password", "")
	t.Cleanup(func() { pool.Exec(context.Background(), `DELETE FROM audit_log WHERE user_id = $1`, adminID) })

	h := &AdminHandler{Pool: pool, Cfg: &config.Config{}, Email: service.NewEmailService(&config.Config{})}
	admin := &model.User{ID: adminID, Email: "audit-admin@handler.test"}
	call := func(fn http.HandlerFunc, path, body string, params map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		rc := chi.NewRouteContext()
		for k, v := range params {
			rc.URLParams.Add(k, v)
		}
		ctx := context.WithValue(r.Context(), chi.RouteCtxKey, rc)
		r = r.WithContext(middleware.WithTestUser(ctx, admin))
		w := httptest.NewRecorder()
		fn(w, r)
		return w
	}
	audited := func(t *testing.T, action, metaKey, metaValue string) {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx,
			`SELECT count(*) FROM audit_log WHERE user_id = $1 AND action = $2 AND metadata->>$3 = $4`,
			adminID, action, metaKey, metaValue).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("audit rows for %s with %s=%s: %d, want 1", action, metaKey, metaValue, n)
		}
	}

	w := call(h.CreateInvite, "/admin/invites", `{"email":"audit-invitee@handler.test"}`, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("create invite = %d %s", w.Code, w.Body.String())
	}
	audited(t, service.AuditAdminInviteCreated, "email", "audit-invitee@handler.test")
	var inviteID int
	if err := pool.QueryRow(ctx, `SELECT id FROM invite_codes WHERE email = 'audit-invitee@handler.test'`).Scan(&inviteID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Exec(context.Background(), `DELETE FROM invite_codes WHERE id = $1`, inviteID) })

	if w := call(h.DeleteInvite, "/admin/invites/x/delete", "", map[string]string{"id": strconv.Itoa(inviteID)}); w.Code != http.StatusOK {
		t.Fatalf("delete invite = %d %s", w.Code, w.Body.String())
	}
	audited(t, service.AuditAdminInviteDeleted, "invite_id", strconv.Itoa(inviteID))

	if w := call(h.DeleteUser, "/admin/users/x/delete", "", map[string]string{"id": strconv.Itoa(targetID)}); w.Code != http.StatusOK {
		t.Fatalf("delete user = %d %s", w.Code, w.Body.String())
	}
	audited(t, service.AuditAdminUserDeleted, "target_email", "audit-target@handler.test")

	// A user that does not exist is a 404, not "deleted completely".
	if w := call(h.DeleteUser, "/admin/users/x/delete", "", map[string]string{"id": strconv.Itoa(targetID)}); w.Code != http.StatusNotFound {
		t.Fatalf("delete of an already deleted user = %d %s, want 404", w.Code, w.Body.String())
	}
}
