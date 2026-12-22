package middleware

import "net/http"

// MaxBodySize limits the size of incoming request bodies.
// This is a defense-in-depth measure; individual handlers may enforce
// tighter limits via ReadJSON or io.LimitReader.
func MaxBodySize(bytes int64) func(http.Handler) http.Handler {
	return MaxBodySizeExcept(bytes)
}

// MaxBodySizeExcept is MaxBodySize for every path except the listed ones,
// which must enforce a limit of their own. A handler cannot raise the global
// limit by wrapping the body again — the outer reader still stops at the
// smaller size — so a route that legitimately takes more (the account import,
// whose files Export sizes) has to be left out here instead.
func MaxBodySizeExcept(bytes int64, exempt ...string) func(http.Handler) http.Handler {
	skip := make(map[string]bool, len(exempt))
	for _, p := range exempt {
		skip[p] = true
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !skip[r.URL.Path] {
				r.Body = http.MaxBytesReader(w, r.Body, bytes)
			}
			next.ServeHTTP(w, r)
		})
	}
}
