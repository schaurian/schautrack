package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"schautrack/internal/config"
	"schautrack/internal/service"
)

// passwordless strips the env user's password, so its passkeys and SSO
// identities are its only login methods.
func (e *v1Env) passwordless(userID int) {
	e.t.Helper()
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET password_hash = NULL WHERE id = $1`, userID); err != nil {
		e.t.Fatal(err)
	}
}

func (e *v1Env) addPasskey(userID int, cred string) int {
	e.t.Helper()
	if err := service.CreatePasskey(e.Ctx, e.Pool, userID, []byte(cred), []byte{0xA0}, "none", "internal", "test", 0, make([]byte, 16), false, false); err != nil {
		e.t.Fatal(err)
	}
	var id int
	if err := e.Pool.QueryRow(e.Ctx, `SELECT id FROM user_passkeys WHERE credential_id = $1`, []byte(cred)).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *v1Env) addOIDC(userID int, subject string) int {
	e.t.Helper()
	if err := service.CreateOIDCAccount(e.Ctx, e.Pool, userID, "test", subject, "x@example.org"); err != nil {
		e.t.Fatal(err)
	}
	var id int
	if err := e.Pool.QueryRow(e.Ctx, `SELECT id FROM user_oidc_accounts WHERE subject = $1`, subject).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *v1Env) loginMethodCount(userID int) int {
	e.t.Helper()
	var n int
	if err := e.Pool.QueryRow(e.Ctx, `SELECT
		(SELECT COUNT(*)::int FROM user_passkeys WHERE user_id = $1) +
		(SELECT COUNT(*)::int FROM user_oidc_accounts WHERE user_id = $1)`, userID).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *v1Env) removeRequest(path string, userID, id int) *http.Request {
	e.t.Helper()
	r := e.sessionRequest(http.MethodPost, path, strings.NewReader(fmt.Sprintf(`{"id":%d}`, id)), userID)
	r.Header.Set("Content-Type", "application/json")
	return r
}

// The count of what remains and the delete were two unlocked steps, so two
// parallel removals of a passwordless account's last two methods both saw
// the other one still there and both went through: no way left to sign in.
// Every round races a passkey delete against a passkey delete or an SSO
// unlink (the lock is shared across both kinds); exactly one may win.
func TestLastLoginMethodSurvivesParallelRemovals(t *testing.T) {
	e := newV1Env(t)
	e.passwordless(e.UserID)
	ph := &PasskeyHandler{Pool: e.Pool}
	oh := &OIDCHandler{Pool: e.Pool, Cfg: &config.Config{}}

	for round := 0; round < 30; round++ {
		mixed := round%2 == 1
		first := e.addPasskey(e.UserID, fmt.Sprintf("race-a-%d-%d", e.UserID, round))
		var reqs [2]*http.Request
		var calls [2]func(http.ResponseWriter, *http.Request)
		reqs[0], calls[0] = e.removeRequest("/api/passkeys/delete", e.UserID, first), ph.Delete
		if mixed {
			second := e.addOIDC(e.UserID, fmt.Sprintf("race-b-%d-%d", e.UserID, round))
			reqs[1], calls[1] = e.removeRequest("/auth/oidc/unlink", e.UserID, second), oh.Unlink
		} else {
			second := e.addPasskey(e.UserID, fmt.Sprintf("race-b-%d-%d", e.UserID, round))
			reqs[1], calls[1] = e.removeRequest("/api/passkeys/delete", e.UserID, second), ph.Delete
		}

		codes := hammer(2, func(i int) int {
			rec := httptest.NewRecorder()
			calls[i](rec, reqs[i])
			return rec.Code
		})
		got := countCodes(codes)
		if got[http.StatusOK] != 1 || got[http.StatusBadRequest] != 1 {
			t.Fatalf("round %d (mixed=%v): answers %v, want one 200 and one 400", round, mixed, codes)
		}
		if n := e.loginMethodCount(e.UserID); n != 1 {
			t.Fatalf("round %d (mixed=%v): %d login methods left, want 1", round, mixed, n)
		}
		if _, err := e.Pool.Exec(e.Ctx, `DELETE FROM user_passkeys WHERE user_id = $1`, e.UserID); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Pool.Exec(e.Ctx, `DELETE FROM user_oidc_accounts WHERE user_id = $1`, e.UserID); err != nil {
			t.Fatal(err)
		}
	}
}

// An id that is not the caller's removes nothing, so it must answer 404 and
// neither sign out the caller's other sessions nor write an audit row. It
// used to answer ok, end every other session and log a removal.
func TestRemovingAnUnownedLoginMethodIsNotFound(t *testing.T) {
	e := newV1Env(t)
	other, _ := e.seedUser("-other")
	otherPasskey := e.addPasskey(other, fmt.Sprintf("unowned-passkey-%d", other))
	otherOIDC := e.addOIDC(other, fmt.Sprintf("unowned-oidc-%d", other))

	peer := fmt.Sprintf("peer-%d", e.UserID)
	sess, _ := json.Marshal(map[string]any{"userId": e.UserID})
	if _, err := e.Pool.Exec(e.Ctx, `INSERT INTO "session"(sid, sess, expire) VALUES ($1, $2::json, $3)`,
		peer, string(sess), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Pool.Exec(context.Background(), `DELETE FROM "session" WHERE sid = $1`, peer) })

	ph := &PasskeyHandler{Pool: e.Pool}
	oh := &OIDCHandler{Pool: e.Pool, Cfg: &config.Config{}}
	for _, c := range []struct {
		name string
		call func(http.ResponseWriter, *http.Request)
		path string
		id   int
	}{
		{"passkey", ph.Delete, "/api/passkeys/delete", otherPasskey},
		{"sso", oh.Unlink, "/auth/oidc/unlink", otherOIDC},
		{"passkey, no such id", ph.Delete, "/api/passkeys/delete", 2147483000},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c.call(rec, e.removeRequest(c.path, e.UserID, c.id))
			if rec.Code != http.StatusNotFound {
				t.Fatalf("answered %d %s, want 404", rec.Code, rec.Body.String())
			}
			var sessions, audits int
			if err := e.Pool.QueryRow(e.Ctx, `SELECT COUNT(*)::int FROM "session" WHERE sid = $1`, peer).Scan(&sessions); err != nil {
				t.Fatal(err)
			}
			if sessions != 1 {
				t.Fatal("the caller's other session was signed out by a removal that removed nothing")
			}
			if err := e.Pool.QueryRow(e.Ctx, `SELECT COUNT(*)::int FROM audit_log WHERE user_id = $1
				AND action IN ('passkey_deleted', 'oidc_unlinked')`, e.UserID).Scan(&audits); err != nil {
				t.Fatal(err)
			}
			if audits != 0 {
				t.Fatalf("%d removal audit rows for a removal that removed nothing", audits)
			}
		})
	}
	if n := e.loginMethodCount(other); n != 2 {
		t.Fatalf("the other account has %d login methods left, want 2", n)
	}
}

// A removal that leaves another method still works, ends the other sessions
// and is audited.
func TestRemovingALoginMethodStillWorks(t *testing.T) {
	e := newV1Env(t) // has a password
	id := e.addPasskey(e.UserID, fmt.Sprintf("removable-%d", e.UserID))
	rec := httptest.NewRecorder()
	(&PasskeyHandler{Pool: e.Pool}).Delete(rec, e.removeRequest("/api/passkeys/delete", e.UserID, id))
	if rec.Code != http.StatusOK {
		t.Fatalf("answered %d %s, want 200", rec.Code, rec.Body.String())
	}
	if n := e.loginMethodCount(e.UserID); n != 0 {
		t.Fatalf("%d passkeys/SSO left, want 0 (the password remains)", n)
	}
	var audits int
	if err := e.Pool.QueryRow(e.Ctx, `SELECT COUNT(*)::int FROM audit_log WHERE user_id = $1 AND action = 'passkey_deleted'`,
		e.UserID).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != 1 {
		t.Fatalf("%d audit rows, want 1", audits)
	}
}

// Backup codes are single-use in both stored forms: the legacy bare SHA-256
// rows written before v2 and the v2 argon2id rows written now.
func TestBackupCodesAreSingleUseInBothFormats(t *testing.T) {
	e := newV1Env(t)
	v2, err := service.HashBackupCode("11112222")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("33334444"))
	legacySum := hex.EncodeToString(sum[:]) // the pre-v2 stored form
	for _, h := range []string{v2, legacySum} {
		if _, err := e.Pool.Exec(e.Ctx, `INSERT INTO totp_backup_codes (user_id, code_hash) VALUES ($1, $2)`, e.UserID, h); err != nil {
			t.Fatal(err)
		}
	}
	r := e.sessionRequest(http.MethodPost, "/auth/login", nil, e.UserID)
	for _, code := range []string{"11112222", "33334444"} {
		if verifyAndMarkBackupCode(r, e.Pool, e.UserID, "00000000") {
			t.Fatal("an unknown code was accepted")
		}
		if !verifyAndMarkBackupCode(r, e.Pool, e.UserID, code) {
			t.Fatalf("code %s was refused on first use", code)
		}
		if verifyAndMarkBackupCode(r, e.Pool, e.UserID, code) {
			t.Fatalf("code %s was accepted a second time", code)
		}
	}

	// A formatted paste of a code still matches: spaces and dashes are
	// stripped before the shape check and the verification.
	v2b, err := service.HashBackupCode("55556666")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Pool.Exec(e.Ctx, `INSERT INTO totp_backup_codes (user_id, code_hash) VALUES ($1, $2)`, e.UserID, v2b); err != nil {
		t.Fatal(err)
	}
	if !verifyAndMarkBackupCode(r, e.Pool, e.UserID, " 5555-6666 ") {
		t.Fatal("a dashed, padded paste of a valid code was refused")
	}
}
