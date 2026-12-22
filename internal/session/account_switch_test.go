package session

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A session that already belongs to account A must not carry A's data into
// account B when B signs in over it (Regenerate copies the whole map).
func TestSetUserIDDropsPreviousAccountData(t *testing.T) {
	for _, tc := range []struct {
		name   string
		prevID any
	}{
		{"set this request (int)", 7},
		{"loaded from the store (json.Number)", json.Number("7")},
		{"decoded without UseNumber (float64)", float64(7)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sess := &Session{Data: map[string]any{
				"userId":        tc.prevID,
				"csrfToken":     "tok-of-A",
				"step_up_at":    1,
				"pendingUserId": 7,
				"oidc_state":    "s",
			}}
			sess.SetUserID(8)
			for _, k := range []string{"csrfToken", "pendingUserId", "oidc_state"} {
				if _, ok := sess.Data[k]; ok {
					t.Errorf("%s survived a switch to another account", k)
				}
			}
			if id, _ := sess.UserID(); id != 8 {
				t.Errorf("userId = %d, want 8", id)
			}
			if ts, _ := sess.GetInt("step_up_at"); ts <= 1 {
				t.Errorf("step_up_at = %d, want a fresh stamp", ts)
			}
			if sess.MaxAge != AuthMaxAge {
				t.Errorf("MaxAge = %d, want %d", sess.MaxAge, AuthMaxAge)
			}
			if !sess.dirty {
				t.Error("session not marked dirty")
			}
		})
	}
}

func TestSetUserIDKeepsDataForAnonymousOrSameUser(t *testing.T) {
	for _, tc := range []struct {
		name string
		data map[string]any
	}{
		{"anonymous", map[string]any{"csrfToken": "pre-login"}},
		{"same user", map[string]any{"userId": json.Number("8"), "csrfToken": "pre-login"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sess := &Session{Data: tc.data}
			sess.SetUserID(8)
			if got := sess.GetString("csrfToken"); got != "pre-login" {
				t.Errorf("csrfToken = %q, want the pre-login token kept", got)
			}
		})
	}
}

func TestCsrfProtectionBindsWriteToAccount(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		name     string
		userID   any // nil: anonymous session
		header   *string
		wantCode int
	}{
		{"absent header", 7, nil, http.StatusOK},
		{"matching id", 7, ptr("7"), http.StatusOK},
		{"matching id, session loaded from store", json.Number("7"), ptr("7"), http.StatusOK},
		{"other account", 7, ptr("8"), http.StatusConflict},
		{"malformed", 7, ptr("abc"), http.StatusConflict},
		{"leading zero", 7, ptr("07"), http.StatusConflict},
		{"padded", 7, ptr(" 7"), http.StatusConflict},
		{"anonymous session", nil, ptr("7"), http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := map[string]any{"csrfToken": token}
			if tc.userID != nil {
				data["userId"] = tc.userID
			}
			sess := &Session{Data: data}
			r := httptest.NewRequest(http.MethodPost, "/settings/macros", nil)
			r = r.WithContext(WithTestSession(r.Context(), sess))
			r.Header.Set("X-CSRF-Token", token)
			if tc.header != nil {
				r.Header.Set("X-Session-User", *tc.header)
			}
			reached := false
			w := httptest.NewRecorder()
			CsrfProtection(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true })).ServeHTTP(w, r)

			if tc.wantCode == http.StatusOK {
				if !reached {
					t.Fatalf("handler not reached (status %d)", w.Code)
				}
				return
			}
			if reached {
				t.Fatal("handler reached despite the account mismatch")
			}
			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", w.Code, tc.wantCode)
			}
			if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
				t.Errorf("Content-Type = %q", ct)
			}
			var body struct {
				Error          string `json:"error"`
				SessionChanged bool   `json:"sessionChanged"`
			}
			if err := json.NewDecoder(w.Body).Decode(&body); err != nil || !body.SessionChanged || body.Error == "" {
				t.Errorf("body = %+v (err %v), want sessionChanged:true and an error", body, err)
			}
		})
	}
}

// The account check runs only after the token check: a bad token is still 403.
func TestCsrfProtectionTokenCheckComesFirst(t *testing.T) {
	sess := &Session{Data: map[string]any{"csrfToken": "x", "userId": 7}}
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r = r.WithContext(WithTestSession(r.Context(), sess))
	r.Header.Set("X-CSRF-Token", "y")
	r.Header.Set("X-Session-User", "8")
	w := httptest.NewRecorder()
	CsrfProtection(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
}

func ptr(s string) *string { return &s }
