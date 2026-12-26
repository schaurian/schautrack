package handler

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"schautrack/internal/database"
)

// The confirm page's form is answered with a redirect to the app's own scheme
// (<package>:/oidc-done), and browsers check form-action against redirect
// targets. Under the site-wide form-action 'self' that redirect is blocked and
// app sign-in dead-ends on this page, so the page must widen form-action to
// exactly its own app's scheme (the equality below also rules out any other
// configured package).
func TestOIDCAppConfirmPageAllowsItsAppSchemeInFormAction(t *testing.T) {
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
	t.Cleanup(pool.Close)
	if err := database.InitSchemaWithRetry(ctx, pool, 1); err != nil {
		t.Fatal(err)
	}
	const email = "confirm-csp@oidc-app.test"
	if _, err := pool.Exec(ctx, `DELETE FROM users WHERE email = $1`, email); err != nil {
		t.Fatal(err)
	}
	var uid int
	if err := pool.QueryRow(ctx, `INSERT INTO users (email, email_verified) VALUES ($1, true) RETURNING id`, email).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Exec(context.Background(), `DELETE FROM users WHERE id = $1`, uid) })
	if _, err := pool.Exec(ctx, `INSERT INTO user_oidc_accounts (user_id, provider, subject, email) VALUES ($1, 'testidp', 'sub-confirm-csp', $2)`, uid, email); err != nil {
		t.Fatal(err)
	}

	idp := newFakeIdP(t)
	e := &handoffEnv{t: t, ctx: ctx, pool: pool, idp: idp, srv: newHandoffServer(t, ctx, pool, idp, 1000)}
	resp, page := e.begin(newClient(t), idpIdentity{"sub-confirm-csp", email, true}, "login", testAppPkg, rfcChallenge)
	if resp.StatusCode != http.StatusOK || !strings.HasSuffix(resp.Request.URL.Path, OIDCAppConfirmPath) {
		t.Fatalf("expected the confirm page, got %d at %s", resp.StatusCode, resp.Request.URL)
	}
	confirmToken(t, page) // it is the page with the form

	formAction := ""
	for _, d := range strings.Split(resp.Header.Get("Content-Security-Policy"), ";") {
		if f := strings.Fields(d); len(f) > 0 && f[0] == "form-action" {
			formAction = strings.Join(f[1:], " ")
		}
	}
	if want := "'self' " + testAppPkg + ":"; formAction != want {
		t.Errorf("confirm page form-action = %q, want %q", formAction, want)
	}
}
