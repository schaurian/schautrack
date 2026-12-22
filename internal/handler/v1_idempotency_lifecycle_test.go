package handler

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/apierr"
	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

// The claim taken by withIdempotency must be settled on every way out of the
// request. Each test below is one exit that used to leave the key claimed at
// response_status = 0 until the 24-hour sweep, so every retry got 409 "still
// in progress" — including retries of requests that had succeeded and, on
// /ai/estimate, been paid for.

// claimRows reports the env user's rows for key, as (count, response_status of
// the newest).
func (e *v1Env) claimRows(key string) (int, int) {
	e.t.Helper()
	var n, status int
	if err := e.Pool.QueryRow(context.Background(), `
		SELECT COUNT(*)::int, COALESCE(MAX(response_status), -1)
		FROM api_idempotency WHERE user_id = $1 AND idempotency_key = $2`,
		e.UserID, key).Scan(&n, &status); err != nil {
		e.t.Fatalf("reading claim rows: %v", err)
	}
	return n, status
}

// plantClaim writes an unfinished claim for an entry POST of body, aged by age —
// exactly what a request that died mid-flight leaves behind.
func (e *v1Env) plantClaim(key, body string, age time.Duration) {
	e.t.Helper()
	req := mustRequest(e.t, http.MethodPost, "/api/v1/entries", body)
	if _, err := e.Pool.Exec(e.Ctx, `
		INSERT INTO api_idempotency (user_id, idempotency_key, request_fingerprint, created_at)
		VALUES ($1, $2, $3, NOW() - $4 * INTERVAL '1 second')`,
		e.UserID, key, fingerprintRequest(req, []byte(body)), int(age/time.Second)); err != nil {
		e.t.Fatalf("planting a claim: %v", err)
	}
}

func userRequest(user *model.User, ctx context.Context, path, key, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)).
		WithContext(middleware.WithTestUser(ctx, user))
	r.Header.Set(idempotencyHeader, key)
	r.Header.Set("Content-Type", "application/json")
	return r
}

// The client gives up right after the server committed the entry. Go cancels
// r.Context() on disconnect, and storing the response on that context failed.
func TestV1IdempotencyStoresTheResponseWhenTheClientDisconnects(t *testing.T) {
	e := newV1Env(t)
	h := &V1Handler{Pool: e.Pool}
	user := &model.User{ID: e.UserID}
	const key = "timeout-retry"
	const body = `{"date":"2026-08-05","calories":450,"name":"Porridge"}`

	ctx, cancel := context.WithCancel(context.Background())
	h.withIdempotency(func(w http.ResponseWriter, r *http.Request) {
		h.CreateEntryV1(w, r)
		cancel() // the client hangs up after the entry exists
	})(httptest.NewRecorder(), userRequest(user, ctx, "/api/v1/entries", key, body))

	if n, status := e.claimRows(key); n != 1 || status != http.StatusCreated {
		t.Fatalf("after a disconnect: %d claim rows, response_status %d; want the 201 stored", n, status)
	}

	rec := httptest.NewRecorder()
	h.withIdempotency(h.CreateEntryV1)(rec, userRequest(user, context.Background(), "/api/v1/entries", key, body))
	if rec.Code != http.StatusCreated || rec.Header().Get("Idempotency-Replayed") != "true" {
		t.Errorf("retry: %d replayed=%q %s; want the stored 201 replayed",
			rec.Code, rec.Header().Get("Idempotency-Replayed"), rec.Body.String())
	}
	if n := e.entryCount(); n != 1 {
		t.Errorf("%d entries, want 1", n)
	}
}

// A request that fails after its client disconnected must still release the
// key: the release ran on the cancelled context too.
func TestV1IdempotencyReleasesTheKeyWhenAFailingClientDisconnects(t *testing.T) {
	e := newV1Env(t)
	h := &V1Handler{Pool: e.Pool}
	user := &model.User{ID: e.UserID}
	const key = "failing-disconnect"

	ctx, cancel := context.WithCancel(context.Background())
	h.withIdempotency(func(w http.ResponseWriter, r *http.Request) {
		cancel()
		apierr.Write(w, r, apierr.Unprocessable("nope"))
	})(httptest.NewRecorder(), userRequest(user, ctx, "/api/v1/entries", key, `{"calories":1}`))

	if n, _ := e.claimRows(key); n != 0 {
		t.Errorf("%d claim rows after a failed, disconnected request; the key must be released", n)
	}
}

// A panicking handler is answered 500 by ProblemRecovery, and nothing settled
// the claim.
func TestV1IdempotencyReleasesTheKeyWhenTheHandlerPanics(t *testing.T) {
	e := newV1Env(t)
	h := &V1Handler{Pool: e.Pool}
	user := &model.User{ID: e.UserID}
	const key = "panic-key"
	const body = `{"calories":1}`

	rec := httptest.NewRecorder()
	middleware.ProblemRecovery(h.withIdempotency(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	})).ServeHTTP(rec, userRequest(user, context.Background(), "/api/v1/entries", key, body))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("panic: status %d, want 500", rec.Code)
	}
	if n, _ := e.claimRows(key); n != 0 {
		t.Fatalf("%d claim rows after a panic; the key must be released", n)
	}

	ran := false
	rec = httptest.NewRecorder()
	h.withIdempotency(func(w http.ResponseWriter, _ *http.Request) {
		ran = true
		w.WriteHeader(http.StatusCreated)
	})(rec, userRequest(user, context.Background(), "/api/v1/entries", key, body))
	if !ran || rec.Code != http.StatusCreated {
		t.Errorf("retry after the panic: status %d, ran=%v; want a fresh execution", rec.Code, ran)
	}
}

// A claim whose request died with the process (deploy, OOM) is abandoned. Past
// the lease a retry executes; inside it the retry is told to wait.
func TestV1IdempotencyLeaseReclaimsOnlyAnAbandonedClaim(t *testing.T) {
	e := newV1Env(t)
	token := e.token(service.ScopeEntriesWrite)
	const body = `{"date":"2026-08-05","calories":450}`

	e.plantClaim("fresh", body, time.Minute)
	rec := e.do(call{Method: http.MethodPost, Path: "/api/v1/entries", Token: token,
		Body: body, Headers: idempotent("fresh")})
	p := requireProblem(t, rec, http.StatusConflict)
	if p.Type != "https://schautrack.com/problems/idempotency-in-flight" {
		t.Errorf("in-flight type = %q, want .../idempotency-in-flight", p.Type)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("the in-flight 409 carries no Retry-After")
	}
	if n := e.entryCount(); n != 0 {
		t.Fatalf("%d entries; a claim inside its lease must block the retry", n)
	}

	e.plantClaim("abandoned", body, idempotencyLease+time.Minute)
	rec = e.do(call{Method: http.MethodPost, Path: "/api/v1/entries", Token: token,
		Body: body, Headers: idempotent("abandoned")})
	if rec.Code != http.StatusCreated {
		t.Fatalf("retry past the lease: %d %s; want the request to execute", rec.Code, rec.Body.String())
	}
	if n, status := e.claimRows("abandoned"); n != 1 || status != http.StatusCreated {
		t.Errorf("after the reclaim: %d rows, status %d; want one row holding the 201", n, status)
	}
	if n := e.entryCount(); n != 1 {
		t.Errorf("%d entries, want 1", n)
	}
}

// Reclaiming must stay an atomic claim: of many concurrent retries of one
// abandoned key, exactly one executes.
func TestV1IdempotencyConcurrentReclaimExecutesOnce(t *testing.T) {
	e := newV1Env(t)
	token := e.token(service.ScopeEntriesWrite)
	const body = `{"date":"2026-08-05","calories":450}`
	e.plantClaim("race", body, idempotencyLease+time.Minute)

	var wg sync.WaitGroup
	codes := make([]int, 20)
	start := make(chan struct{})
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			codes[i] = e.do(call{Method: http.MethodPost, Path: "/api/v1/entries", Token: token,
				Body: body, Headers: idempotent("race")}).Code
		}(i)
	}
	close(start)
	wg.Wait()
	if n := e.entryCount(); n != 1 {
		t.Errorf("%d entries from 20 concurrent retries of one key (codes %v), want 1", n, codes)
	}
}

// A request that outlived its lease must not settle the claim that replaced
// it: storing would hand the retry's caller our response, and releasing would
// let a third request run alongside the retry.
func TestV1IdempotencyLateOriginalCannotTouchTheReclaim(t *testing.T) {
	e := newV1Env(t)
	h := &V1Handler{Pool: e.Pool}
	const key = "late"
	fp := []byte("fingerprint")

	oldID, ok, err := h.claimIdempotencyKey(e.Ctx, e.UserID, key, fp)
	if err != nil || !ok {
		t.Fatalf("first claim: ok=%v err=%v", ok, err)
	}
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE api_idempotency SET created_at = NOW() - INTERVAL '1 hour' WHERE id = $1`, oldID); err != nil {
		t.Fatal(err)
	}
	newID, ok, err := h.claimIdempotencyKey(e.Ctx, e.UserID, key, fp)
	if err != nil || !ok || newID == oldID {
		t.Fatalf("reclaim: id=%d (old %d) ok=%v err=%v", newID, oldID, ok, err)
	}

	h.storeIdempotentResponse(e.Ctx, e.UserID, key, oldID, http.StatusCreated, []byte(`{"stale":true}`), "")
	h.releaseIdempotencyClaim(e.Ctx, e.UserID, key, oldID)
	if n, status := e.claimRows(key); n != 1 || status != 0 {
		t.Fatalf("after the late original settled: %d rows, status %d; want the reclaim untouched", n, status)
	}

	h.storeIdempotentResponse(e.Ctx, e.UserID, key, newID, http.StatusCreated, []byte(`{}`), "")
	if _, status := e.claimRows(key); status != http.StatusCreated {
		t.Errorf("the reclaim's own store: status %d, want 201", status)
	}
}

// The reused-key 409 must be distinguishable from the in-flight one.
func TestV1IdempotencyReusedKeyHasItsOwnType(t *testing.T) {
	e := newV1Env(t)
	token := e.token(service.ScopeEntriesWrite)
	first := e.do(call{Method: http.MethodPost, Path: "/api/v1/entries", Token: token,
		Body: `{"calories":450}`, Headers: idempotent("k")})
	if first.Code != http.StatusCreated {
		t.Fatalf("first: %d", first.Code)
	}
	p := requireProblem(t, e.do(call{Method: http.MethodPost, Path: "/api/v1/entries", Token: token,
		Body: `{"calories":900}`, Headers: idempotent("k")}), http.StatusConflict)
	if p.Type != "https://schautrack.com/problems/idempotency-key-reused" {
		t.Errorf("type = %q, want .../idempotency-key-reused", p.Type)
	}
}

// estimateEnv mounts the real route table with a stub provider and the
// per-account AI limiter, on the env's database and real token auth.
func estimateEnv(t *testing.T, limit int) (*v1Env, *atomic.Int32, string) {
	e := newV1Env(t)
	calls := &atomic.Int32{}
	h := &V1Handler{Pool: e.Pool,
		AIEstimate: func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			n, _ := io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"ok":true,"calories":300,"read":%d}`, n)
		}}
	if limit > 0 {
		h.AILimiter = middleware.NewUserRateLimiter(limit, time.Hour, false)
	}
	r := chi.NewRouter()
	r.Mount("/api/v1", h.MountAPIV1(e.Pool))
	e.Router = r
	return e, calls, e.token(service.ScopeAIEstimate)
}

func photoBody(base64Bytes int) string {
	return `{"image":"data:image/jpeg;base64,` + strings.Repeat("A", base64Bytes) + `"}`
}

// API-2: with a key, the body was buffered under the generic 1 MB v1 cap, so
// every real photo failed — with a 400 that did not even say why.
func TestV1EstimateTakesAPhotoOver1MBWithAKey(t *testing.T) {
	e, calls, token := estimateEnv(t, 0)

	rec := e.do(call{Method: http.MethodPost, Path: "/api/v1/ai/estimate", Token: token,
		Body: photoBody(3 << 20), Headers: idempotent("photo")})
	if rec.Code != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("3 MB photo with a key: %d (provider calls %d) %s; want 200",
			rec.Code, calls.Load(), rec.Body.String())
	}

	rec = e.do(call{Method: http.MethodPost, Path: "/api/v1/ai/estimate", Token: token,
		Body: photoBody(maxAIRequestBytes), Headers: idempotent("too-big")})
	p := requireProblem(t, rec, http.StatusRequestEntityTooLarge)
	if p.Type != "https://schautrack.com/problems/body-too-large" {
		t.Errorf("type = %q, want .../body-too-large", p.Type)
	}
	if calls.Load() != 1 {
		t.Errorf("the oversize body reached the provider (calls %d)", calls.Load())
	}
}

// API-7: the per-account AI limiter ran outside withIdempotency, so collecting
// a stored estimate spent a slot, and with the bucket empty the replay got 429.
func TestV1EstimateReplayDoesNotSpendTheLimiter(t *testing.T) {
	e, calls, token := estimateEnv(t, 1)
	c := call{Method: http.MethodPost, Path: "/api/v1/ai/estimate", Token: token,
		Body: photoBody(16), Headers: idempotent("photo")}

	if first := e.do(c); first.Code != http.StatusOK {
		t.Fatalf("first: %d %s", first.Code, first.Body.String())
	}
	replay := e.do(c)
	if replay.Code != http.StatusOK || replay.Header().Get("Idempotency-Replayed") != "true" {
		t.Errorf("replay with the budget spent: %d replayed=%q %s; want the stored 200",
			replay.Code, replay.Header().Get("Idempotency-Replayed"), replay.Body.String())
	}
	if calls.Load() != 1 {
		t.Errorf("provider calls = %d, want 1", calls.Load())
	}

	// The limiter still guards every request that does work.
	fresh := e.do(call{Method: http.MethodPost, Path: "/api/v1/ai/estimate", Token: token,
		Body: photoBody(16), Headers: idempotent("another-photo")})
	if fresh.Code != http.StatusTooManyRequests {
		t.Fatalf("a new key past the budget: %d, want 429", fresh.Code)
	}
	// ...and its 429 released the key, so the same key can run once the
	// window reopens instead of answering "in progress".
	if n, _ := e.claimRows("another-photo"); n != 0 {
		t.Errorf("%d claim rows after a 429; the key must be released", n)
	}
}

// The link-request limiter had the same order.
func TestV1LinkRequestReplayDoesNotSpendTheLimiter(t *testing.T) {
	e := newV1Env(t)
	_, otherEmail := e.seedUser("-b")
	h := &V1Handler{Pool: e.Pool, LinkRequestLimiter: middleware.NewAccountRateLimiter(1, time.Hour, false)}
	r := chi.NewRouter()
	r.Mount("/api/v1", h.MountAPIV1(e.Pool))
	e.Router = r
	c := call{Method: http.MethodPost, Path: "/api/v1/link-requests", Token: e.token(service.ScopeLinksWrite),
		Body: fmt.Sprintf(`{"email":%q}`, otherEmail), Headers: idempotent("link")}

	if first := e.do(c); first.Code != http.StatusCreated {
		t.Fatalf("first: %d %s", first.Code, first.Body.String())
	}
	if replay := e.do(c); replay.Code != http.StatusCreated || replay.Header().Get("Idempotency-Replayed") != "true" {
		t.Errorf("replay with the budget spent: %d %s; want the stored 201", replay.Code, replay.Body.String())
	}
}

// API-6: an open /events stream outlived the revocation of its token.
func TestV1EventsStreamClosesWhenItsTokenIsRevoked(t *testing.T) {
	e := newV1Env(t)
	broker := sse.NewBroker(e.Pool)
	tok, raw, err := service.CreateAPIToken(e.Ctx, e.Pool, e.UserID, "sse", []string{service.ScopeEntriesRead}, nil)
	if err != nil {
		t.Fatal(err)
	}
	lines := openTokenStream(t, &V1Handler{Pool: e.Pool, Broker: broker, EventsRecheck: 100 * time.Millisecond}, raw)

	if ok, err := service.RevokeAPIToken(e.Ctx, e.Pool, e.UserID, tok.ID); !ok || err != nil {
		t.Fatalf("revoke: ok=%v err=%v", ok, err)
	}
	time.Sleep(400 * time.Millisecond) // several re-check intervals
	broker.BroadcastEntryChange(e.UserID)
	requireStreamCloses(t, lines, 3*time.Second)
}

// Expiry is known when the stream opens, so it closes the stream on time
// without waiting for a re-check (the interval here is an hour).
func TestV1EventsStreamClosesWhenItsTokenExpires(t *testing.T) {
	e := newV1Env(t)
	broker := sse.NewBroker(e.Pool)
	exp := time.Now().Add(1500 * time.Millisecond)
	_, raw, err := service.CreateAPIToken(e.Ctx, e.Pool, e.UserID, "sse-exp", []string{service.ScopeEntriesRead}, &exp)
	if err != nil {
		t.Fatal(err)
	}
	lines := openTokenStream(t, &V1Handler{Pool: e.Pool, Broker: broker, EventsRecheck: time.Hour}, raw)
	time.Sleep(time.Until(exp) + 300*time.Millisecond)
	broker.BroadcastEntryChange(e.UserID)
	requireStreamCloses(t, lines, 3*time.Second)
}

// openTokenStream connects raw to h's /api/v1/events over real token auth and
// returns the stream's lines, positioned after the ready frame.
func openTokenStream(t *testing.T, h *V1Handler, raw string) <-chan string {
	t.Helper()
	r := chi.NewRouter()
	r.Mount("/api/v1", h.MountAPIV1(h.Pool))
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /events: %d", resp.StatusCode)
	}
	lines := make(chan string, 100)
	go func() {
		s := bufio.NewScanner(resp.Body)
		for s.Scan() {
			lines <- s.Text()
		}
		close(lines)
	}()
	for l := range lines {
		if l == "event: ready" {
			return lines
		}
	}
	t.Fatal("the stream closed before its ready frame")
	return nil
}

// requireStreamCloses fails if the stream delivers an event or stays open.
func requireStreamCloses(t *testing.T, lines <-chan string, within time.Duration) {
	t.Helper()
	deadline := time.After(within)
	for {
		select {
		case l, open := <-lines:
			if !open {
				return
			}
			if strings.HasPrefix(l, "event: ") && l != "event: ping" {
				t.Fatalf("the stream of an inactive token delivered %q", l)
			}
		case <-deadline:
			t.Fatal("the stream of an inactive token is still open")
		}
	}
}
