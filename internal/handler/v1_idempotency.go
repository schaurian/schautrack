package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/apierr"
)

// slogWarn logs a non-fatal problem in the idempotency bookkeeping. These are
// deliberately warnings: the client already has its response, and the worst
// consequence is that a retry re-executes, which is the pre-existing behaviour.
func slogWarn(msg string, err error) { slog.Warn(msg, "error", err) }

// Idempotency-Key support for the public API's create endpoints.
//
// PUT endpoints (weight, notes, todo completions) are idempotent by
// construction: the URL names the resource and the body states the desired
// state, so a retry is a no-op. POST is not. A script that logs a meal, times
// out waiting for the response, and retries has no safe option — retrying may
// double-log, and not retrying may lose the meal entirely.
//
// The client breaks the tie by sending a key it generates once per logical
// operation and reuses across retries. The first request executes and its
// response is stored; every retry with that key replays the stored response
// instead of creating a second entry.
//
// Every POST on the v1 surface goes through one of the two wrappers here:
// withIdempotency, which honours the header, or rejectIdempotencyKey, which
// answers 400. Neither may be omitted. An unwrapped POST accepts the header
// and does nothing with it — unlike an unknown body field, an unknown header
// is not rejected anywhere — so the caller gets a 201 that looks like
// retry-safety it does not have, and finds out only when a timeout-retry
// creates the resource twice. Silence must never read as success.
// TestEveryV1PostDecidesOnIdempotencyKey fails the build if a new POST route
// skips the choice.

const (
	// idempotencyHeader is the de facto standard name, and the one the IETF
	// draft (draft-ietf-httpapi-idempotency-key-header) settled on.
	idempotencyHeader = "Idempotency-Key"

	// idempotencyTTL is how long a key is remembered. Long enough to cover any
	// plausible retry (including a phone that reconnects hours later), short
	// enough that the table does not grow without bound.
	idempotencyTTL = 24 * time.Hour

	// idempotencyLease is how long an unfinished claim (response_status = 0)
	// blocks its key. The claim is released or completed on every exit path
	// of the handler, so a row only outlives its request when the process
	// died mid-request (a deploy, an OOM kill) or the database was
	// unreachable when the request ended. Without a lease that key answered
	// "still in progress" for the full 24-hour TTL.
	//
	// It must comfortably exceed the longest handler: the slowest is
	// POST /ai/estimate, whose provider call times out at 60 s. Reclaiming a
	// claim whose original is still running would execute the request twice.
	idempotencyLease = 5 * time.Minute

	// idempotencyFinishTimeout bounds the statements that complete or release
	// a claim. They run detached from the request's context — a client that
	// disconnects cancels r.Context(), and finishing the bookkeeping on it
	// failed with "context canceled", leaving the key wedged.
	idempotencyFinishTimeout = 5 * time.Second

	// idempotencyInFlightRetryAfter is the Retry-After on the in-flight 409.
	idempotencyInFlightRetryAfter = "2"

	maxIdempotencyKeyLen = 255
)

// The idempotency 409s carry their own problem types, idempotency-key-reused
// and idempotency-in-flight, because they ask for opposite reactions: a reused
// key will never succeed (use a new key), an in-flight one will (retry the same
// key shortly). Both used to be the generic `conflict`, which is also the type
// of a domain 409 like a duplicate name. The slugs are written as literals at
// the apierr.New calls, which is where TestProblemTypesTableMatchesEmitters
// looks for them.

// recorder captures a handler's response so it can be stored and replayed.
type recorder struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (rec *recorder) WriteHeader(status int) {
	rec.status = status
	rec.ResponseWriter.WriteHeader(status)
}

func (rec *recorder) Write(b []byte) (int, error) {
	if rec.status == 0 {
		rec.status = http.StatusOK
	}
	rec.body.Write(b)
	return rec.ResponseWriter.Write(b)
}

// withIdempotency wraps a create handler so that repeating a request with the
// same Idempotency-Key replays the original response instead of acting again.
//
// With no header the handler runs exactly as before — the feature is opt-in, so
// it cannot break a client that has never heard of it.
func (h *V1Handler) withIdempotency(next http.HandlerFunc) http.HandlerFunc {
	return h.withIdempotencyLimit(maxV1Body, next)
}

// withIdempotencyLimit is withIdempotency for a route whose body may exceed
// maxV1Body. The wrapper buffers the body to fingerprint it, so it must buffer
// under the route's own limit: POST /ai/estimate takes a 10 MB image, and
// buffering it under the generic 1 MB cap refused every real photo that came
// with a key — the one endpoint the key matters most on.
func (h *V1Handler) withIdempotencyLimit(limit int64, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get(idempotencyHeader)
		if key == "" {
			next(w, r)
			return
		}
		if p := idempotencyKeyProblem(key); p != nil {
			apierr.Write(w, r, p)
			return
		}

		// The body is needed twice: once to fingerprint the request, once by
		// the handler. Buffer it and hand the handler a fresh reader.
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil {
			// The same 413 the request gets without a key. It used to be a
			// generic 400, so the size of the body decided the status only
			// when the retry header was present.
			if isMaxBytes(err) {
				apierr.Write(w, r, apierr.New(http.StatusRequestEntityTooLarge, "body-too-large",
					"Request body too large",
					fmt.Sprintf("The request body exceeds the %d byte limit.", limit)))
				return
			}
			if isReadTimeout(err) {
				apierr.Write(w, r, apierr.RequestTimeout(
					"The request body did not arrive in time. Check the connection and retry with the same key."))
				return
			}
			apierr.Write(w, r, apierr.BadRequest("The request body could not be read."))
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))

		fingerprint := fingerprintRequest(r, body)
		user := v1User(r)

		claimID, claimed, err := h.claimIdempotencyKey(r.Context(), user.ID, key, fingerprint)
		if err != nil {
			apierr.Write(w, r, dbFail("claim idempotency key", err))
			return
		}
		if !claimed {
			h.replayIdempotent(w, r, user.ID, key, fingerprint)
			return
		}

		// From here the claim is ours, and every way out of this function
		// must settle it: store the response, or release the key. The defer
		// is what covers the exit that skips the code below — a panic, which
		// ProblemRecovery turns into a 500 further up. It does not recover:
		// the panic carries on with its own stack.
		settled := false
		defer func() {
			if !settled {
				h.releaseIdempotencyClaim(r.Context(), user.ID, key, claimID)
			}
		}()

		rec := &recorder{ResponseWriter: w}
		next(rec, r)

		// Only successful creates are worth replaying. A failed request should
		// be retryable normally — storing a 422 would pin the client to an
		// error it may have already fixed. Releasing the claim lets the retry
		// through.
		if rec.status < 200 || rec.status > 299 {
			return // the deferred release runs
		}
		settled = true
		h.storeIdempotentResponse(r.Context(), user.ID, key, claimID, rec.status, rec.body.Bytes(), w.Header().Get("Location"))
	}
}

// idempotencyKeyProblem validates a non-empty Idempotency-Key header before it
// goes anywhere near the database, and returns the 400 to answer with, or nil.
// It is its own function so FuzzIdempotencyKey can drive it without a pool.
func idempotencyKeyProblem(key string) *apierr.Problem {
	if len(key) > maxIdempotencyKeyLen {
		return apierr.BadRequest(
			"The Idempotency-Key header is too long (maximum 255 bytes).")
	}

	// The same defect #378 fixed for JSON bodies, on the one input path
	// that fix did not cover. The key goes straight into a TEXT column, and
	// Postgres TEXT holds neither invalid UTF-8 nor a NUL — either one
	// fails the INSERT with SQLSTATE 22021, which dbFail turns into a 500
	// for a request that is entirely the caller's fault.
	//
	// Headers are raw bytes, so unlike a JSON body there is no decoder in
	// front of this to reject the input first: Go hands over whatever
	// arrived on the wire. Found by the contract fuzzer, which sends
	// arbitrary bytes in every header the document declares.
	if !utf8.ValidString(key) || strings.ContainsRune(key, 0) {
		return apierr.BadRequest(
			"The Idempotency-Key header must be valid UTF-8 and cannot contain NUL characters.")
	}
	return nil
}

// claimIdempotencyKey takes the key for this request. It reports the claim's
// row id, which fences the later store or release to this claim and no other.
//
// The claim itself is INSERT ... ON CONFLICT DO NOTHING: atomic, so of two
// concurrent retries exactly one claims the key and the other observes the
// claim — neither can execute twice. Never turn this into a SELECT followed by
// an INSERT.
//
// An unfinished claim older than idempotencyLease is abandoned (its request
// died with the process), so it is deleted first, by a statement that decides
// on its own WHERE clause rather than on anything read earlier. Concurrent
// retries of an abandoned key may all run the DELETE; only one row exists to
// delete, and the INSERT that follows still admits exactly one of them.
func (h *V1Handler) claimIdempotencyKey(ctx context.Context, userID int, key string, fingerprint []byte) (int64, bool, error) {
	if _, err := h.Pool.Exec(ctx, `
		DELETE FROM api_idempotency
		WHERE user_id = $1 AND idempotency_key = $2
		  AND response_status = 0
		  AND created_at < NOW() - $3 * INTERVAL '1 second'`,
		userID, key, int(idempotencyLease/time.Second)); err != nil {
		return 0, false, err
	}

	var id int64
	err := h.Pool.QueryRow(ctx, `
		INSERT INTO api_idempotency (user_id, idempotency_key, request_fingerprint)
		VALUES ($1, $2, $3)
		ON CONFLICT (user_id, idempotency_key) DO NOTHING
		RETURNING id`, userID, key, fingerprint,
	).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}

// finishContext is the context for settling a claim: the request's values
// without its cancellation, plus a bound of its own.
func finishContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), idempotencyFinishTimeout)
}

// storeIdempotentResponse completes the claim with the response to replay.
//
// The WHERE clause names the claim by its id as well as its key, and requires
// it to be unfinished:
// if this request outlived its lease and a retry reclaimed the key, the row
// is not ours any more, and overwriting the retry's claim would hand its
// caller our response for its request.
func (h *V1Handler) storeIdempotentResponse(ctx context.Context, userID int, key string, claimID int64, status int, body []byte, location string) {
	ctx, cancel := finishContext(ctx)
	defer cancel()
	tag, err := h.Pool.Exec(ctx, `
		UPDATE api_idempotency
		SET response_status = $4, response_body = $5, response_location = $6
		WHERE user_id = $1 AND idempotency_key = $2 AND id = $3 AND response_status = 0`,
		userID, key, claimID, status, body, location)
	if err != nil {
		// The response has already gone out, so this cannot be turned into
		// an error. The claim stays unfinished until the lease runs out; after
		// that a retry re-executes, which is the behaviour a client had before
		// this feature existed.
		slogWarn("failed to store idempotent response", err)
		return
	}
	if tag.RowsAffected() == 0 {
		slog.Warn("idempotency claim was reclaimed before its response could be stored",
			"claim_id", claimID)
	}
}

// releaseIdempotencyClaim gives the key back after a request that did not
// succeed, so the retry is a fresh attempt. Fenced by id like the store.
func (h *V1Handler) releaseIdempotencyClaim(ctx context.Context, userID int, key string, claimID int64) {
	ctx, cancel := finishContext(ctx)
	defer cancel()
	if _, err := h.Pool.Exec(ctx,
		`DELETE FROM api_idempotency
		 WHERE user_id = $1 AND idempotency_key = $2 AND id = $3 AND response_status = 0`,
		userID, key, claimID); err != nil {
		slogWarn("failed to release idempotency claim", err)
	}
}

// rejectIdempotencyKey wraps a POST handler that does NOT honour the header,
// so sending one is an error rather than a no-op.
//
// The alternative — accepting and ignoring it — is the failure this whole file
// exists to prevent: the caller believes the request is replay-protected, the
// server never stored anything, and the first timeout produces a duplicate.
// A 400 costs the caller one obvious error instead of one silent duplicate.
//
// It must reject before the handler runs, not after: once the work is done,
// answering 400 would report a failure for a request that actually succeeded.
func rejectIdempotencyKey(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(idempotencyHeader) != "" {
			apierr.Write(w, r, apierr.BadRequest(
				"This endpoint does not support the Idempotency-Key header. "+
					"Retry safety is not available here; omit the header rather than "+
					"assuming it protects the request. See GET /api/v1/openapi.json for "+
					"the endpoints that accept it."))
			return
		}
		next(w, r)
	}
}

// replayIdempotent answers a request whose key was already claimed.
func (h *V1Handler) replayIdempotent(w http.ResponseWriter, r *http.Request, userID int, key string, fingerprint []byte) {
	var status int
	var storedFingerprint, storedBody []byte
	var location *string
	var createdAt time.Time

	err := h.Pool.QueryRow(r.Context(), `
		SELECT response_status, request_fingerprint, response_body, response_location, created_at
		FROM api_idempotency WHERE user_id = $1 AND idempotency_key = $2`,
		userID, key,
	).Scan(&status, &storedFingerprint, &storedBody, &location, &createdAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// The claim was released between the failed insert and this read —
			// the original request errored. Tell the client to try again.
			writeInFlight(w, r,
				"A request with this Idempotency-Key was in flight and did not complete. Retry it.")
			return
		}
		apierr.Write(w, r, dbFail("read idempotency record", err))
		return
	}

	// Same key, different request. Replaying would silently discard what the
	// client just asked for, so say so instead.
	if !bytes.Equal(storedFingerprint, fingerprint) {
		apierr.Write(w, r, apierr.New(http.StatusConflict, "idempotency-key-reused",
			"Idempotency-Key reused",
			"This Idempotency-Key was already used for a different request. Use a new key."))
		return
	}

	if status == 0 {
		// Claimed but not yet finished — the original is still running.
		writeInFlight(w, r, "A request with this Idempotency-Key is still in progress. Retry shortly.")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Idempotency-Replayed", "true")
	if location != nil && *location != "" {
		w.Header().Set("Location", *location)
	}
	w.WriteHeader(status)
	w.Write(storedBody)
}

// writeInFlight answers a retry that raced its original: the same key, still
// (or just now no longer) claimed. Retrying the same key is the right move,
// which Retry-After says in a form a client already acts on.
func writeInFlight(w http.ResponseWriter, r *http.Request, detail string) {
	w.Header().Set("Retry-After", idempotencyInFlightRetryAfter)
	apierr.Write(w, r, apierr.New(http.StatusConflict, "idempotency-in-flight",
		"Idempotency-Key in flight", detail))
}

// fingerprintRequest digests what makes a request distinct, so a recycled key
// can be told apart from a genuine retry.
func fingerprintRequest(r *http.Request, body []byte) []byte {
	sum := sha256.New()
	sum.Write([]byte(r.Method))
	sum.Write([]byte{0})
	sum.Write([]byte(r.URL.Path))
	sum.Write([]byte{0})
	sum.Write(body)
	return sum.Sum(nil)
}

// CleanExpiredIdempotencyKeys drops replay records past their TTL. Called from
// the server's periodic cleanup loop alongside the expired-token sweep.
func CleanExpiredIdempotencyKeys(pool *pgxpool.Pool) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := pool.Exec(ctx,
		`DELETE FROM api_idempotency WHERE created_at < NOW() - $1::interval`,
		idempotencyTTL.String()); err != nil {
		slogWarn("failed to prune expired idempotency keys", err)
	}
}
