package middleware

import (
	"net/http"
	"net/url"

	"schautrack/internal/service"
)

// normalizeTimezone returns raw when it names a zone a user can hold, else the
// URL-decoded raw when that does, else "". The decoding covers legacy cookies
// from the old Node.js backend that stored values like "Europe%2FBerlin" via
// Express's default cookie encoding (encodeURIComponent).
//
// Two defects found by FuzzNormalizeTimezone:
//   - the value was decoded with url.QueryUnescape, which turns "+" into a
//     space, so a real zone such as "Etc/GMT+5" became "Etc/GMT 5" and was
//     dropped. The raw value is now tried first, and the fallback decodes with
//     url.PathUnescape, which leaves "+" alone;
//   - it accepted anything time.LoadLocation loads, which includes "Local"
//     (the server's own zone). registrationTimezone then stored "Local" as the
//     new account's zone. service.ValidTimezone refuses it, as it refuses "".
func normalizeTimezone(raw string) string {
	if service.ValidTimezone(raw) {
		return raw
	}
	if decoded, err := url.PathUnescape(raw); err == nil && decoded != raw && service.ValidTimezone(decoded) {
		return decoded
	}
	return ""
}

// RememberClientTimezone stores the client's timezone from the X-Timezone header
// into a cookie for future reference.
func RememberClientTimezone(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tz := normalizeTimezone(r.Header.Get("X-Timezone")); tz != "" {
			http.SetCookie(w, &http.Cookie{
				Name:     "timezone",
				Value:    tz,
				Path:     "/",
				MaxAge:   365 * 24 * 60 * 60,
				HttpOnly: true,
				Secure:   requestSecure(r),
				SameSite: http.SameSiteLaxMode,
			})
		}
		next.ServeHTTP(w, r)
	})
}

// requestSecure reports whether the request arrived over TLS, either directly
// or through a reverse proxy that terminated TLS.
func requestSecure(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}

// GetClientTimezone returns the timezone from the X-Timezone header or cookie.
func GetClientTimezone(r *http.Request) string {
	if tz := normalizeTimezone(r.Header.Get("X-Timezone")); tz != "" {
		return tz
	}
	if c, err := r.Cookie("timezone"); err == nil {
		if tz := normalizeTimezone(c.Value); tz != "" {
			return tz
		}
	}
	return ""
}
