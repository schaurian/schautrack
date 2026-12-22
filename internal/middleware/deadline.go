package middleware

import (
	"log/slog"
	"net/http"
	"time"
)

// UploadDeadline gives one route longer than the server-wide timeouts to
// receive its request body and to answer.
//
// The server's ReadTimeout (15 s, cmd/server newHTTPServer) is a deadline on
// the whole request, body included, counted from the first byte. That is the
// right default — a client trickling a body into an ordinary route holds a
// connection for no reason — but a photo or a backup file on a slow mobile
// uplink takes longer than that to arrive, and the read then fails half-way.
// The WriteTimeout (60 s) is armed when the headers are read, so an upload that
// outlasts it is read in full and its answer then dropped. Both deadlines are
// per-connection and replaced here, before anything reads the body.
//
// Mount it AFTER authentication, scope, rate limiting and CSRF, so only a
// caller who may use the route gets the long window, and before anything that
// reads the body (withIdempotencyLimit buffers it on /api/v1).
//
// read bounds the body upload; write bounds the whole exchange, counted from
// now, and must cover the upload plus the handler's own work.
func UploadDeadline(read, write time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			now := time.Now()
			rc := http.NewResponseController(w)
			// An error means a ResponseWriter wrapper without Unwrap hides the
			// connection; the route then keeps the server defaults. Logged, not
			// ignored, so a new wrapper that breaks this shows up in the logs.
			if err := rc.SetReadDeadline(now.Add(read)); err != nil {
				slog.Warn("upload read deadline not extended", "path", r.URL.Path, "error", err)
			}
			if err := rc.SetWriteDeadline(now.Add(write)); err != nil {
				slog.Warn("upload write deadline not extended", "path", r.URL.Path, "error", err)
			}
			next.ServeHTTP(w, r)
		})
	}
}
