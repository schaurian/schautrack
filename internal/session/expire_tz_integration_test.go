package session

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/database"
)

// sessionTZDB creates an empty database and returns a pool to it whose
// sessions run with TimeZone=dbTZ, as on a Postgres initdb'd on a non-UTC host.
func sessionTZDB(t *testing.T, dbTZ string) *pgxpool.Pool {
	t.Helper()
	base := os.Getenv("TEST_DATABASE_URL")
	if base == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	ctx := context.Background()
	admin, err := database.NewPool(ctx, base)
	if err != nil {
		t.Fatalf("admin pool: %v", err)
	}
	defer admin.Close()
	name := fmt.Sprintf("session_tz_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatalf("create database: %v", err)
	}

	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	q := u.Query()
	q.Set("timezone", dbTZ)
	u.RawQuery = q.Encode()
	pool, err := database.NewPool(ctx, u.String())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(func() {
		pool.Close()
		drop, err := database.NewPool(context.Background(), base)
		if err != nil {
			return
		}
		defer drop.Close()
		_, _ = drop.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	})

	var got string
	if err := pool.QueryRow(ctx, "SHOW TimeZone").Scan(&got); err != nil || got != dbTZ {
		t.Fatalf("DB session TimeZone = %q (%v), want %q", got, err, dbTZ)
	}
	return pool
}

// withProcessTZ runs the test with the process's local zone set to tz — what
// TZ=<tz> in the environment does at startup (Go reads TZ once, into
// time.Local, so setting the variable mid-test would change nothing).
func withProcessTZ(t *testing.T, tz string) {
	t.Helper()
	loc, err := time.LoadLocation(tz)
	if err != nil {
		t.Fatalf("load %s: %v", tz, err)
	}
	prev := time.Local
	time.Local = loc
	t.Cleanup(func() { time.Local = prev })
}

func expireType(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	var typ string
	if err := pool.QueryRow(context.Background(), `SELECT data_type FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'session' AND column_name = 'expire'`).Scan(&typ); err != nil {
		t.Fatalf("reading the expire column type: %v", err)
	}
	return typ
}

// roundTrip saves a fresh anonymous session (the 15-minute kind that holds a
// captcha, a pending 2FA login, an OIDC state), prunes, and loads it back. It
// must survive both.
func roundTrip(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()

	sess := s.newSession()
	sess.Set("captcha", "x7k2")
	rec := httptest.NewRecorder()
	if err := s.Save(rec, httptest.NewRequest(http.MethodGet, "/", nil), sess); err != nil {
		t.Fatalf("save: %v", err)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("save set %d cookies, want 1", len(cookies))
	}

	load := func(when string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.AddCookie(cookies[0])
		got, err := s.Load(r)
		if err != nil {
			t.Fatalf("load %s: %v", when, err)
		}
		if got.ID != sess.ID || got.GetString("captcha") != "x7k2" {
			t.Fatalf("%s, a session saved with 15 minutes left loads as a fresh empty one: "+
				"its expiry was shifted by a time zone", when)
		}
	}
	load("right after saving")

	if err := s.pruneExpired(ctx); err != nil {
		t.Fatalf("prune: %v", err)
	}
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*)::int FROM "session" WHERE sid = $1`, sess.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatal("the prune deleted a session saved a moment ago with 15 minutes left")
	}
	load("after a prune")
}

// TestSessionExpiryHoldsUnderNonUTCZones (DATA-14): "session".expire was a
// TIMESTAMP without time zone, so a non-UTC zone on either side shifted it.
// The process here runs as America/New_York (UTC-5) and the database session
// as Pacific/Kiritimati (UTC+14): pgx wrote New York wall-clock time that read
// back as UTC (expired five hours early), and the prune's NOW() was a
// Kiritimati wall-clock time fourteen hours ahead.
func TestSessionExpiryHoldsUnderNonUTCZones(t *testing.T) {
	withProcessTZ(t, "America/New_York")
	ctx := context.Background()

	t.Run("fresh database", func(t *testing.T) {
		pool := sessionTZDB(t, "Pacific/Kiritimati")
		if err := database.InitSchemaWithRetry(ctx, pool, 1); err != nil {
			t.Fatalf("migrations: %v", err)
		}
		if typ := expireType(t, pool); typ != "timestamp with time zone" {
			t.Fatalf("a new database creates expire as %q, want timestamp with time zone", typ)
		}
		roundTrip(t, &Store{pool: pool})
	})

	t.Run("existing TIMESTAMP column is migrated", func(t *testing.T) {
		pool := sessionTZDB(t, "Pacific/Kiritimati")
		// The table as every database created before this fix has it, with
		// rows a UTC process wrote: wall-clock UTC in a zone-less column.
		if _, err := pool.Exec(ctx, `
			CREATE TABLE "session" (
				"sid" VARCHAR NOT NULL,
				"sess" JSON NOT NULL,
				"expire" TIMESTAMP(6) NOT NULL,
				CONSTRAINT "session_pkey" PRIMARY KEY ("sid")
			);
			CREATE INDEX "IDX_session_expire" ON "session" ("expire")`); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		live, gone := now.Add(10*time.Minute), now.Add(-10*time.Minute)
		if _, err := pool.Exec(ctx, `INSERT INTO "session" (sid, sess, expire) VALUES
			('legacy-live', '{}', $1::timestamp), ('legacy-expired', '{}', $2::timestamp)`,
			live.Format("2006-01-02 15:04:05.999999"), gone.Format("2006-01-02 15:04:05.999999")); err != nil {
			t.Fatal(err)
		}

		for run := 1; run <= 2; run++ { // the second run must be a no-op
			if err := database.InitSchemaWithRetry(ctx, pool, 1); err != nil {
				t.Fatalf("migrations, run %d: %v", run, err)
			}
		}
		if typ := expireType(t, pool); typ != "timestamp with time zone" {
			t.Fatalf("after migrating, expire is %q, want timestamp with time zone", typ)
		}

		var kept time.Time
		if err := pool.QueryRow(ctx, `SELECT expire FROM "session" WHERE sid = 'legacy-live'`).Scan(&kept); err != nil {
			t.Fatalf("reading the migrated row: %v", err)
		}
		if d := kept.Sub(live); d > time.Millisecond || d < -time.Millisecond {
			t.Fatalf("the migrated row expires at %s, want %s: its UTC wall clock was read in another zone",
				kept.UTC(), live)
		}

		s := &Store{pool: pool}
		if err := s.pruneExpired(ctx); err != nil {
			t.Fatal(err)
		}
		var left []string
		rows, err := pool.Query(ctx, `SELECT sid FROM "session" ORDER BY sid`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var sid string
			if err := rows.Scan(&sid); err != nil {
				t.Fatal(err)
			}
			left = append(left, sid)
		}
		if len(left) != 1 || left[0] != "legacy-live" {
			t.Fatalf("after a prune the table holds %v, want only legacy-live", left)
		}

		roundTrip(t, s)
	})
}
