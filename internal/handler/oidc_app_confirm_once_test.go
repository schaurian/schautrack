package handler

import (
	"context"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"schautrack/internal/database"
)

// The app sign-in confirm page is single use. The pending flow lives in the
// browser session, and parallel Continue POSTs on one session each loaded it
// before any saved its deletion: ten concurrent POSTs minted several codes.
// Exactly one may mint a code now.
func TestOIDCAppConfirmIsSingleUseUnderConcurrency(t *testing.T) {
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
	// Closed by t.Cleanup, registered first so it runs after the row cleanup
	// below (a deferred Close ran before it and the cleanup silently failed).
	t.Cleanup(pool.Close)
	if err := database.InitSchemaWithRetry(ctx, pool, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM users WHERE email = 'confirm-once@oidc-app.test'`); err != nil {
		t.Fatal(err)
	}
	var uid int
	if err := pool.QueryRow(ctx, `INSERT INTO users (email, email_verified) VALUES ('confirm-once@oidc-app.test', true) RETURNING id`).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Exec(context.Background(), `DELETE FROM users WHERE id = $1`, uid) })
	if _, err := pool.Exec(ctx, `INSERT INTO user_oidc_accounts (user_id, provider, subject, email) VALUES ($1, 'testidp', 'sub-confirm-once', 'confirm-once@oidc-app.test')`, uid); err != nil {
		t.Fatal(err)
	}

	idp := newFakeIdP(t)
	e := &handoffEnv{t: t, ctx: ctx, pool: pool, idp: idp, srv: newHandoffServer(t, ctx, pool, idp, 1000)}
	for round := 0; round < 3; round++ {
		before := e.codeCount()
		c := newClient(t)
		_, page := e.begin(c, idpIdentity{"sub-confirm-once", "confirm-once@oidc-app.test", true}, "login", testAppPkg, rfcChallenge)
		tok := confirmToken(t, page)

		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < 10; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				resp, err := c.PostForm(e.srv.URL+OIDCAppConfirmPath, url.Values{"token": {tok}, "action": {"continue"}})
				if err == nil {
					resp.Body.Close()
				}
			}()
		}
		close(start)
		wg.Wait()
		if minted := e.codeCount() - before; minted != 1 {
			t.Fatalf("round %d: 10 concurrent Continue POSTs minted %d codes, want exactly 1", round, minted)
		}
	}
}
