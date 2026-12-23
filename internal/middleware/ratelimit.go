package middleware

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"schautrack/internal/apierr"
	"schautrack/internal/clientip"
)

type rateLimitEntry struct {
	count       int
	windowStart time.Time
}

type RateLimiter struct {
	mu         sync.Mutex
	entries    map[string]*rateLimitEntry
	max        int
	window     time.Duration
	maxEntries int
	trustProxy bool

	// reject writes the 429. It is a field so the /api/v1 limiter can emit
	// problem+json while the legacy limiters keep their {"error": ...} shape —
	// every response from /api/v1 must be problem+json, including the ones
	// produced before any handler runs.
	//
	// Read through rejectFn, never directly: a zero-value RateLimiter (which
	// the tests build as a struct literal) leaves this nil.
	//
	// retryAfter is how long until the caller's window resets, so the rejection
	// can say when to come back instead of leaving the client to guess.
	reject func(w http.ResponseWriter, r *http.Request, retryAfter time.Duration)

	// keyFn chooses the bucket. Nil means bucket by client IP.
	keyFn func(*http.Request) string
}

// bucketKey returns the rate-limit bucket for a request.
func (rl *RateLimiter) bucketKey(r *http.Request) string {
	if rl.keyFn != nil {
		return rl.keyFn(r)
	}
	return clientIP(r, rl.trustProxy)
}

// rejectFn returns the configured rejection writer, defaulting to the legacy
// JSON shape so a struct-literal RateLimiter still works.
func (rl *RateLimiter) rejectFn() func(http.ResponseWriter, *http.Request, time.Duration) {
	if rl.reject != nil {
		return rl.reject
	}
	return rejectJSON
}

const defaultMaxEntries = 10000

func NewRateLimiter(max int, window time.Duration, trustProxy bool) *RateLimiter {
	rl := &RateLimiter{
		entries:    make(map[string]*rateLimitEntry),
		max:        max,
		window:     window,
		maxEntries: defaultMaxEntries,
		trustProxy: trustProxy,
		reject:     rejectJSON,
	}
	go rl.cleanup(context.Background())
	return rl
}

// NewProblemRateLimiter is NewRateLimiter with RFC 9457 rejections, for use on
// the public API surface.
func NewProblemRateLimiter(max int, window time.Duration, trustProxy bool) *RateLimiter {
	rl := NewRateLimiter(max, window, trustProxy)
	rl.reject = rejectProblem
	return rl
}

func rejectProblem(w http.ResponseWriter, r *http.Request, retryAfter time.Duration) {
	setRetryAfter(w, retryAfter)
	apierr.Write(w, r, apierr.TooManyRequests(fmt.Sprintf(
		"You have made too many requests. Retry in %d seconds.", retryAfterSeconds(retryAfter))))
}

// NewPageRateLimiter is NewRateLimiter for routes a browser reaches by
// top-level navigation (the OIDC sign-in redirects): a rejection is a short
// plain-text page rather than a JSON body nobody's script will read.
func NewPageRateLimiter(max int, window time.Duration, trustProxy bool) *RateLimiter {
	rl := NewRateLimiter(max, window, trustProxy)
	rl.reject = rejectPage
	return rl
}

func rejectPage(w http.ResponseWriter, _ *http.Request, retryAfter time.Duration) {
	setRetryAfter(w, retryAfter)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusTooManyRequests)
	fmt.Fprintf(w, "Too many sign-in attempts. Please try again in %d seconds.\n", retryAfterSeconds(retryAfter))
}

func rejectJSON(w http.ResponseWriter, _ *http.Request, retryAfter time.Duration) {
	setRetryAfter(w, retryAfter)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	json.NewEncoder(w).Encode(map[string]any{
		"error": "Too many attempts. Please try again later.",
	})
}

func (rl *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := rl.bucketKey(r)

		rl.mu.Lock()
		entry, ok := rl.entries[ip]
		now := time.Now()

		if !ok || now.Sub(entry.windowStart) > rl.window {
			// Cap the number of tracked keys so memory stays bounded. At the
			// cap a new key makes room rather than being refused: refusing
			// meant that whoever filled the table (one IPv6 block is plenty)
			// locked every client it had not seen yet out for a whole window.
			if !ok && len(rl.entries) >= rl.maxEntries {
				rl.makeRoomLocked(now)
			}
			rl.entries[ip] = &rateLimitEntry{count: 1, windowStart: now}
			rl.mu.Unlock()
			next.ServeHTTP(w, r)
			return
		}

		entry.count++
		if entry.count > rl.max {
			retryAfter := rl.window - now.Sub(entry.windowStart)
			rl.mu.Unlock()
			rl.rejectFn()(w, r, retryAfter)
			return
		}
		rl.mu.Unlock()
		next.ServeHTTP(w, r)
	})
}

// makeRoomLocked frees at least one slot in a full table: it drops every
// entry whose window has elapsed and, if none had, the entry whose window
// started longest ago — the one closest to being forgotten anyway. Evicting
// a bucket can only ever let its owner through early; it never refuses
// anybody. O(n) and run only at the cap, which keeps the common path free of
// extra bookkeeping. Callers hold rl.mu.
func (rl *RateLimiter) makeRoomLocked(now time.Time) {
	var oldestKey string
	var oldest time.Time
	for k, e := range rl.entries {
		if now.Sub(e.windowStart) > rl.window {
			delete(rl.entries, k)
			continue
		}
		if oldestKey == "" || e.windowStart.Before(oldest) {
			oldestKey, oldest = k, e.windowStart
		}
	}
	if len(rl.entries) >= rl.maxEntries && oldestKey != "" {
		delete(rl.entries, oldestKey)
	}
}

// cleanup evicts entries whose window has fully elapsed, once a minute, until
// its context is cancelled.
//
// The context exists so the loop has a shutdown path and so it can be tested:
// a loop that only ever returns when the process exits cannot be driven by a
// test that has to wait for every goroutine it started to finish. The
// constructors pass context.Background(), which is the previous behaviour.
func (rl *RateLimiter) cleanup(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			rl.mu.Lock()
			now := time.Now()
			for ip, entry := range rl.entries {
				if now.Sub(entry.windowStart) > rl.window {
					delete(rl.entries, ip)
				}
			}
			rl.mu.Unlock()
		}
	}
}

// clientIP extracts the rate-limit bucket key for the client's address. It
// derives the address through the shared clientip.FromRequest, so the limiter
// and the audit logger agree on the same non-spoofable value from proxy
// headers, and then collapses IPv6 to its /64 (clientip.LimitKey): one client
// holds a whole /64 and could otherwise use a fresh address per request.
func clientIP(r *http.Request, trustProxy bool) string {
	return clientip.LimitKey(clientip.FromRequest(r, trustProxy))
}

// retryAfterSeconds rounds a wait up to whole seconds, with a floor of 1 —
// "Retry-After: 0" invites an immediate retry that is certain to fail again.
func retryAfterSeconds(d time.Duration) int {
	if d <= 0 {
		return 1
	}
	return int(math.Max(1, math.Ceil(d.Seconds())))
}

// setRetryAfter writes the RFC 9110 §10.2.3 header telling the client when the
// window reopens.
func setRetryAfter(w http.ResponseWriter, d time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(d)))
}

// NewTokenRateLimiter buckets by API token rather than by client IP.
//
// Per-IP is the wrong granularity for an API: everyone behind one CGNAT or one
// office NAT shares a bucket, so a single busy script throttles unrelated
// users, and an abusive token cannot be isolated from the address it shares.
// The token IS the identity here, so it is the right key.
//
// Mount BELOW RequireAPIToken. A request with no token falls back to its IP,
// which keeps the limiter safe if it is ever mounted above authentication.
func NewTokenRateLimiter(max int, window time.Duration, trustProxy bool) *RateLimiter {
	rl := NewProblemRateLimiter(max, window, trustProxy)
	rl.keyFn = func(r *http.Request) string {
		if t := GetAPIToken(r); t != nil {
			return "token:" + strconv.Itoa(t.ID)
		}
		return "ip:" + clientIP(r, trustProxy)
	}
	return rl
}

// NewUserRateLimiter buckets by the ACCOUNT behind an API token rather than by
// the token itself. Use it for limits that guard an expensive operation rather
// than the API surface as a whole.
//
// Per-token is the wrong granularity there: a user may hold up to
// service.MaxTokensPerUser tokens and can mint another whenever the current one
// runs out of budget, so a per-token cap on something that spends the
// operator's money is really that cap times twenty. The cost of an AI estimate
// is borne per account — the daily AI cap is per user too — so the account is
// the key that matches what is being protected.
//
// Mount BELOW RequireAPIToken. A request with no token falls back to its IP, so
// the limiter still throttles if it is ever mounted above authentication.
func NewUserRateLimiter(max int, window time.Duration, trustProxy bool) *RateLimiter {
	rl := NewProblemRateLimiter(max, window, trustProxy)
	rl.keyFn = func(r *http.Request) string {
		if t := GetAPIToken(r); t != nil {
			return "user:" + strconv.Itoa(t.UserID)
		}
		return "ip:" + clientIP(r, trustProxy)
	}
	return rl
}

// NewAccountRateLimiter buckets by ACCOUNT across both surfaces: the user
// behind an /api/v1 token, or the logged-in session user. One instance can
// therefore be mounted on a session route and its /api/v1 twin so the two
// share a single budget — two limiters would hand every account the sum.
//
// The rejection follows the surface the request came in on: problem+json when
// it carries an API token (every /api/v1 response must be RFC 9457), the
// legacy {"error": ...} shape otherwise, which is what the SPA reads.
//
// Mount BELOW the authentication middleware (RequireAPIToken / RequireLogin).
// An unauthenticated request falls back to its IP rather than sharing one
// empty key.
func NewAccountRateLimiter(max int, window time.Duration, trustProxy bool) *RateLimiter {
	rl := NewRateLimiter(max, window, trustProxy)
	rl.reject = func(w http.ResponseWriter, r *http.Request, retryAfter time.Duration) {
		if GetAPIToken(r) != nil {
			rejectProblem(w, r, retryAfter)
			return
		}
		rejectJSON(w, r, retryAfter)
	}
	rl.keyFn = func(r *http.Request) string {
		if t := GetAPIToken(r); t != nil {
			return "user:" + strconv.Itoa(t.UserID)
		}
		if u := GetCurrentUser(r); u != nil {
			return "user:" + strconv.Itoa(u.ID)
		}
		return "ip:" + clientIP(r, trustProxy)
	}
	return rl
}
