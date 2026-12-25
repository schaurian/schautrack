// Command loadtool seeds a load-test database and drives the SSE fan-out
// scenario of the load-test harness (scripts/loadtest, docs/load-testing.md).
//
//	loadtool seed -db <dsn> -users 2000 -group 4
//	loadtool sse  -targets http://app1:3000,http://app2:3000 -streams 2000 -writes 20 -duration 60s
//
// It is a test tool, never shipped: the Dockerfile copies only cmd/ and
// internal/. Everything it creates is addressed by a fixed, predictable
// credential (session ID loadtest-sid-<n>, token stk_loadtest…<n>), so it must
// only ever run against a throwaway database.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/alexedwards/argon2id"
	"github.com/jackc/pgx/v5"
)

// Password is every seeded user's password; the login scenario sends it.
const Password = "loadtest-password-123"

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: loadtool seed|sse [flags]")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var err error
	switch os.Args[1] {
	case "seed":
		err = seed(ctx, os.Args[2:])
	case "sse":
		err = sseRun(ctx, os.Args[2:])
	default:
		err = fmt.Errorf("unknown subcommand %q", os.Args[1])
	}
	if err != nil {
		log.Fatal(err)
	}
}

func seed(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("seed", flag.ExitOnError)
	dsn := fs.String("db", os.Getenv("DATABASE_URL"), "database URL")
	users := fs.Int("users", 2000, "users to create")
	group := fs.Int("group", 4, "users per fully linked group (1 = no links)")
	days := fs.Int("days", 30, "days of entry history per user")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *group < 1 || *group > 11 {
		return fmt.Errorf("-group must be 1..11 (MaxLinks is 10)")
	}

	// One hash for every user, made exactly the way the app makes one
	// (handler.hashPassword), so a login costs what a real one does.
	hash, err := argon2id.CreateHash(Password, argon2id.DefaultParams)
	if err != nil {
		return err
	}

	conn, err := pgx.Connect(ctx, *dsn)
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())

	start := time.Now()
	steps := []struct {
		name string
		sql  string
		args []any
	}{
		{"wipe", `DELETE FROM users WHERE email LIKE 'load-%@example.org'`, nil},
		{"users", `
			INSERT INTO users (email, password_hash, email_verified, timezone, daily_goal,
				macros_enabled, macro_goals, todos_enabled, notes_enabled,
				legal_accepted_at, health_consent_at, onboarding_completed_at)
			SELECT 'load-' || n || '@example.org', $1, true, 'UTC', 2000,
				'{"calories": true, "protein": true, "carbs": true, "fat": true}',
				'{"calories": 2000, "protein": 150, "carbs": 250, "fat": 65}',
				true, true, NOW(), NOW(), NOW()
			FROM generate_series(1, $2::int) n`, []any{hash, *users}},
		// Sessions are written straight into the store: logging 2,000 users in
		// would cost 2,000 argon2id verifications before the test even starts.
		// The login scenario measures that cost on its own.
		{"sessions", `
			INSERT INTO "session" (sid, sess, expire)
			SELECT 'loadtest-sid-' || split_part(split_part(email, '@', 1), '-', 2),
				json_build_object('userId', id, 'csrfToken', 'loadtest-csrf'),
				NOW() + interval '30 days'
			FROM users WHERE email LIKE 'load-%@example.org'
			ON CONFLICT (sid) DO UPDATE SET sess = EXCLUDED.sess, expire = EXCLUDED.expire`, nil},
		// stk_ + 43 characters, the shape of a real token; the digest is the
		// bare SHA-256 the app stores (service.HashAPIToken).
		{"tokens", `
			WITH t AS (
				SELECT id, 'stk_loadtest' || lpad(split_part(split_part(email, '@', 1), '-', 2), 35, '0') AS raw
				FROM users WHERE email LIKE 'load-%@example.org')
			INSERT INTO api_tokens (user_id, name, token_hash, prefix, scopes)
			SELECT id, 'loadtest', sha256(convert_to(raw, 'UTF8')), left(raw, 10),
				ARRAY['entries:write','weight:write','todos:write','foods:write','notes:write',
				      'plan:write','links:write','settings:write']
			FROM t`, nil},
		// Fully linked groups of -group users (1-4, 5-8, ...), every category
		// shared both ways, so one write fans out to the whole group.
		{"links", `
			WITH u AS (
				SELECT id, split_part(split_part(email, '@', 1), '-', 2)::int AS n
				FROM users WHERE email LIKE 'load-%@example.org')
			INSERT INTO account_links (requester_id, target_id, status, requester_shares, target_shares)
			SELECT a.id, b.id, 'accepted', s.v, s.v
			FROM u a JOIN u b ON (a.n - 1) / $1 = (b.n - 1) / $1 AND a.n < b.n,
			     (SELECT '{"nutrition":true,"weight":true,"todos":true,"notes":true,"savedfoods":true}'::jsonb AS v) s`,
			[]any{*group}},
		{"entries", `
			INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name, protein_g, carbs_g, fat_g)
			SELECT u.id, CURRENT_DATE - d, 300 + (k * 137 + d) % 500, 'seed meal ' || k, 20, 40, 10
			FROM users u, generate_series(0, $1::int - 1) d, generate_series(1, 3) k
			WHERE u.email LIKE 'load-%@example.org'`, []any{*days}},
		{"weights", `
			INSERT INTO weight_entries (user_id, entry_date, weight)
			SELECT u.id, CURRENT_DATE - d, 80 - d * 0.05
			FROM users u, generate_series(0, $1::int - 1) d
			WHERE u.email LIKE 'load-%@example.org'`, []any{*days}},
		{"analyze", `ANALYZE`, nil},
	}
	for _, s := range steps {
		t := time.Now()
		tag, err := conn.Exec(ctx, s.sql, s.args...)
		if err != nil {
			return fmt.Errorf("seed %s: %w", s.name, err)
		}
		fmt.Fprintf(os.Stderr, "seed %-8s %8d rows  %v\n", s.name, tag.RowsAffected(), time.Since(t).Round(time.Millisecond))
	}
	log.Printf("seeded %d users in %v", *users, time.Since(start).Round(time.Millisecond))
	return nil
}

// stream is one open SSE connection and what it has heard.
type stream struct {
	user int
	base string
}

func sseRun(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sse", flag.ExitOnError)
	targets := fs.String("targets", "http://localhost:3000", "comma-separated app base URLs; streams and writes are spread over them")
	streams := fs.Int("streams", 500, "concurrent SSE streams, one per user 1..N")
	users := fs.Int("users", 0, "users to spread the streams over (0 = -streams)")
	writes := fs.Float64("writes", 10, "entry writes per second (each fans out to the writer's link group)")
	duration := fs.Duration("duration", 60*time.Second, "measurement window after all streams are up")
	ramp := fs.Duration("ramp", 20*time.Second, "time over which the streams are opened")
	cross := fs.Bool("cross", true, "write through a different replica than the writer's own stream uses")
	if err := fs.Parse(args); err != nil {
		return err
	}
	bases := strings.Split(*targets, ",")
	if *users <= 0 {
		*users = *streams
	}

	tr := &http.Transport{MaxIdleConnsPerHost: 256, MaxConnsPerHost: 0, IdleConnTimeout: 90 * time.Second}
	client := &http.Client{Transport: tr}

	var (
		connected, failed, events, pings atomic.Int64
		latMu                            sync.Mutex
		lat                              []float64
		failMu                           sync.Mutex
		failures                         = map[string]int{}
	)
	recordFail := func(why string) {
		failed.Add(1)
		failMu.Lock()
		failures[why]++
		failMu.Unlock()
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	openStream := func(s stream) {
		defer wg.Done()
		req, _ := http.NewRequestWithContext(runCtx, http.MethodGet, s.base+"/events/entries", nil)
		req.Header.Set("Cookie", fmt.Sprintf("schautrack.sid=loadtest-sid-%d", s.user))
		req.Header.Set("Accept", "text/event-stream")
		resp, err := client.Do(req)
		if err != nil {
			if runCtx.Err() == nil {
				recordFail("connect: " + firstLine(err.Error()))
			}
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			recordFail(fmt.Sprintf("status %d", resp.StatusCode))
			return
		}
		connected.Add(1)
		defer connected.Add(-1)
		sc := bufio.NewScanner(resp.Body)
		event := ""
		for sc.Scan() {
			line := sc.Text()
			switch {
			case strings.HasPrefix(line, "event: "):
				event = line[len("event: "):]
			case strings.HasPrefix(line, "data: ") && event == "entry-change":
				var p struct {
					At int64 `json:"at"`
				}
				if json.Unmarshal([]byte(line[len("data: "):]), &p) == nil && p.At > 0 {
					d := float64(time.Now().UnixMilli() - p.At)
					latMu.Lock()
					lat = append(lat, d)
					latMu.Unlock()
				}
				events.Add(1)
			case strings.HasPrefix(line, "data: ") && event == "ping":
				pings.Add(1)
			}
		}
		if runCtx.Err() == nil {
			recordFail("stream ended early")
		}
	}

	log.Printf("opening %d streams over %v across %v", *streams, *ramp, bases)
	interval := *ramp / time.Duration(max(*streams, 1))
	for i := 0; i < *streams; i++ {
		u := i%*users + 1
		wg.Add(1)
		go openStream(stream{user: u, base: bases[u%len(bases)]})
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
	time.Sleep(2 * time.Second)
	log.Printf("streams up: %d connected, %d failed", connected.Load(), failed.Load())

	// Writers: POST /entries as a random user, through the replica that does
	// NOT hold that user's stream (when -cross and there are two), so every
	// event has to cross instances through NOTIFY.
	var wOK, wErr atomic.Int64
	var wLatMu sync.Mutex
	var wLat []float64
	expected := atomic.Int64{}
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		if *writes <= 0 {
			<-time.After(*duration)
			return
		}
		tick := time.NewTicker(time.Duration(float64(time.Second) / *writes))
		defer tick.Stop()
		end := time.After(*duration)
		var inflight sync.WaitGroup
		defer inflight.Wait()
		for {
			select {
			case <-ctx.Done():
				return
			case <-end:
				return
			case <-tick.C:
			}
			u := rand.IntN(*users) + 1 //nolint:gosec // G404: picks which test user writes; nothing secret
			b := bases[u%len(bases)]
			if *cross && len(bases) > 1 {
				b = bases[(u+1)%len(bases)]
			}
			inflight.Add(1)
			go func() {
				defer inflight.Done()
				body := []byte(`{"amount":"420","entry_name":"load test"}`)
				req, _ := http.NewRequestWithContext(ctx, http.MethodPost, b+"/entries", bytes.NewReader(body))
				req.Header.Set("Cookie", fmt.Sprintf("schautrack.sid=loadtest-sid-%d", u))
				req.Header.Set("X-CSRF-Token", "loadtest-csrf")
				req.Header.Set("Content-Type", "application/json")
				t := time.Now()
				resp, err := client.Do(req)
				if err != nil {
					wErr.Add(1)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					wErr.Add(1)
					return
				}
				wOK.Add(1)
				expected.Add(int64(streamsFor(u, *streams, *users)))
				wLatMu.Lock()
				wLat = append(wLat, float64(time.Since(t).Milliseconds()))
				wLatMu.Unlock()
			}()
		}
	}()
	<-writeDone
	time.Sleep(3 * time.Second) // let the last events arrive
	got := events.Load()
	cancel()
	wg.Wait()

	latMu.Lock()
	defer latMu.Unlock()
	failMu.Lock()
	defer failMu.Unlock()
	report := map[string]any{
		"streams_requested":   *streams,
		"stream_failures":     failed.Load(),
		"failure_reasons":     failures,
		"writes_ok":           wOK.Load(),
		"writes_failed":       wErr.Load(),
		"write_ms":            pct(wLat),
		"events_expected":     expected.Load(),
		"events_received":     got,
		"event_delivery_ms":   pct(lat),
		"pings":               pings.Load(),
		"measurement_seconds": duration.Seconds(),
	}
	out, _ := json.MarshalIndent(report, "", "  ")
	fmt.Println(string(out))
	return nil
}

// streamsFor counts the streams that should hear a write by user u: every
// stream of every user in u's link group (seed -group 4).
func streamsFor(u, streams, users int) int {
	const group = 4
	first := (u-1)/group*group + 1
	n := 0
	for g := first; g < first+group && g <= users; g++ {
		// user g holds the streams i with i%users+1 == g, i < streams
		n += (streams - (g - 1) + users - 1) / users
	}
	return n
}

func pct(v []float64) map[string]float64 {
	if len(v) == 0 {
		return nil
	}
	s := slices.Clone(v)
	slices.Sort(s)
	at := func(p float64) float64 { return s[min(len(s)-1, int(p*float64(len(s))))] }
	return map[string]float64{"n": float64(len(s)), "p50": at(0.50), "p95": at(0.95), "p99": at(0.99), "max": s[len(s)-1]}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	if len(s) > 120 {
		return s[:120]
	}
	return s
}
