package handler

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"schautrack/internal/database"
)

// An app re-auth bound to one account (expect_email) that comes back from the
// IdP as someone else is refused, and refused before the account rules run:
// it used to create a new account for that identity (open registration), or
// link it to another account with that verified address, and only then
// answer oidc_account_mismatch.
func TestOIDCAppReauthMismatchLeavesNothingBehind(t *testing.T) {
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	pool, err := database.NewPool(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := database.InitSchemaWithRetry(ctx, pool, 1); err != nil {
		t.Fatal(err)
	}
	emails := []string{"holder@expect.test", "other@expect.test", "fresh@expect.test"}
	cleanup := func() { pool.Exec(context.Background(), `DELETE FROM users WHERE email = ANY($1)`, emails) }
	cleanup()
	t.Cleanup(cleanup)
	for _, em := range emails[:2] {
		if _, err := pool.Exec(ctx, `INSERT INTO users (email, email_verified, email_proven) VALUES ($1, true, true)`, em); err != nil {
			t.Fatal(err)
		}
	}

	idp := newFakeIdP(t)
	e := &handoffEnv{t: t, ctx: ctx, pool: pool, idp: idp, srv: newHandoffServer(t, ctx, pool, idp, 1000)}
	expectHolder := func(q url.Values) { q.Set("expect_email", "holder@expect.test") }

	t.Run("no account is created for another identity", func(t *testing.T) {
		e.t = t
		loc := e.start(idpIdentity{"sub-fresh", "fresh@expect.test", true}, "login", testAppPkg, rfcChallenge, expectHolder)
		if !strings.Contains(loc, "oidc_account_mismatch") {
			t.Fatalf("redirect = %s, want oidc_account_mismatch", loc)
		}
		var n int
		pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE email = 'fresh@expect.test'`).Scan(&n)
		if n != 0 {
			t.Fatal("a refused re-auth created an account for the other identity")
		}
	})

	t.Run("no SSO link is added to another account", func(t *testing.T) {
		e.t = t
		loc := e.start(idpIdentity{"sub-other", "other@expect.test", true}, "login", testAppPkg, rfcChallenge, expectHolder)
		if !strings.Contains(loc, "oidc_account_mismatch") {
			t.Fatalf("redirect = %s, want oidc_account_mismatch", loc)
		}
		var n int
		pool.QueryRow(ctx, `SELECT count(*) FROM user_oidc_accounts WHERE subject = 'sub-other'`).Scan(&n)
		if n != 0 {
			t.Fatal("a refused re-auth linked the identity to another account")
		}
	})
}
