package database

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// backfillTestDB is a throwaway database: the test rewinds the users table to
// a pre-ai_key schema, which must not happen under other packages' tests.
func backfillTestDB(t *testing.T) (context.Context, *pgxpool.Pool) {
	t.Helper()
	base := os.Getenv("TEST_DATABASE_URL")
	if base == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	admin, err := NewPool(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	name := fmt.Sprintf("aikeybf_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	pool, err := NewPool(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		_, _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	})
	if err := runAllMigrations(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return ctx, pool
}

func aiKeyOf(t *testing.T, ctx context.Context, pool *pgxpool.Pool, id int) *string {
	t.Helper()
	var key *string
	if err := pool.QueryRow(ctx, `SELECT ai_key FROM users WHERE id = $1`, id).Scan(&key); err != nil {
		t.Fatal(err)
	}
	return key
}

// DATA-3: the legacy openai_api_key/claude_api_key backfill ran on every boot,
// so a personal key the user removed came back after the next restart — still
// used and billed, but invisible in Settings (ai_key_last4 stays NULL).
func TestRemovedAIKeyStaysRemovedAcrossRestarts(t *testing.T) {
	ctx, pool := backfillTestDB(t)

	// A deployment that already ran the old every-boot backfill: ai_key exists,
	// but there is no marker yet (the first boot of this version). The user
	// had removed their key, so only the legacy column still holds it.
	if _, err := pool.Exec(ctx, `DELETE FROM schema_data_migrations WHERE name = 'ai_key_legacy_backfill'`); err != nil {
		t.Fatal(err)
	}
	var removed int
	if err := pool.QueryRow(ctx, `INSERT INTO users (email, password_hash, openai_api_key, preferred_ai_provider, ai_key)
		VALUES ('removed@aikey.test', 'x', 'OLD-ENCRYPTED-KEY', 'openai', NULL) RETURNING id`).Scan(&removed); err != nil {
		t.Fatal(err)
	}
	for boot := 1; boot <= 2; boot++ {
		if err := ensureAIKeysSchema(ctx, pool); err != nil {
			t.Fatal(err)
		}
		if k := aiKeyOf(t, ctx, pool, removed); k != nil {
			t.Fatalf("boot %d: removed personal AI key resurrected from the legacy column: ai_key=%q", boot, *k)
		}
	}
}

// The backfill still does its one job: upgrading a database from before
// ai_key existed carries the legacy key over, exactly once.
func TestLegacyAIKeyBackfillRunsOnceOnUpgrade(t *testing.T) {
	ctx, pool := backfillTestDB(t)

	// Rewind to the pre-ai_key schema.
	if _, err := pool.Exec(ctx, `ALTER TABLE users DROP COLUMN ai_key, DROP COLUMN ai_key_last4`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM schema_data_migrations WHERE name = 'ai_key_legacy_backfill'`); err != nil {
		t.Fatal(err)
	}
	var legacy int
	if err := pool.QueryRow(ctx, `INSERT INTO users (email, password_hash, claude_api_key, preferred_ai_provider)
		VALUES ('legacy@aikey.test', 'x', 'CLAUDE-ENCRYPTED-KEY', 'claude') RETURNING id`).Scan(&legacy); err != nil {
		t.Fatal(err)
	}

	if err := ensureAIKeysSchema(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if k := aiKeyOf(t, ctx, pool, legacy); k == nil || *k != "CLAUDE-ENCRYPTED-KEY" {
		t.Fatalf("upgrade did not carry the legacy key into ai_key: %v", k)
	}

	// The user removes the key; the next boot must not bring it back.
	if _, err := pool.Exec(ctx, `UPDATE users SET ai_key = NULL, ai_key_last4 = NULL WHERE id = $1`, legacy); err != nil {
		t.Fatal(err)
	}
	if err := ensureAIKeysSchema(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if k := aiKeyOf(t, ctx, pool, legacy); k != nil {
		t.Fatalf("removed personal AI key resurrected after restart: ai_key=%q", *k)
	}
}
