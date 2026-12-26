package middleware

import (
	"net/http"
	"regexp"
	"strings"
)

// cspBase is every directive of the policy except form-action, which
// ContentSecurityPolicy appends because one page needs to widen it.
//
// What each directive is for, and why it is not tighter:
//   - style-src keeps 'unsafe-inline' for <style> ELEMENTS only: sonner, vaul,
//     react-remove-scroll-bar (Radix dialogs) and the chart component insert
//     them at runtime, some with per-render content, so a hash cannot cover
//     them and a nonce would need per-response HTML templating. The two
//     server-rendered pages (/api/v1/docs, the SSO app-confirm page) also
//     carry one inline <style> block each.
//   - style-src-attr 'none' takes that 'unsafe-inline' back for style="..."
//     ATTRIBUTES, which nothing here uses: React sets the style prop through
//     the CSSOM, which CSP does not govern. A browser without
//     style-src-attr falls back to style-src and keeps working.
//   - img-src needs data: (the captcha is rendered as a data: SVG
//     image) and blob: (the AI photo preview).
//   - frame-src, frame-ancestors, base-uri and object-src are 'none': the app
//     frames nothing, is framed by nothing, and has no <base> or plugins.
//     frame-ancestors and base-uri do not fall back to default-src.
//   - connect-src, worker-src, media-src and manifest-src inherit
//     default-src 'self': fetch and SSE are same-origin, and the barcode
//     library is forced to run without workers.
const cspBase = "default-src 'self'; " +
	"script-src 'self'; " +
	"style-src 'self' 'unsafe-inline'; " +
	"style-src-attr 'none'; " +
	"font-src 'self'; " +
	"img-src 'self' data: blob:; " +
	"frame-src 'none'; " +
	"frame-ancestors 'none'; " +
	"base-uri 'none'; " +
	"object-src 'none'; " +
	"form-action 'self'"

// cspScheme is a CSP scheme-source without its colon (RFC 3986 scheme).
var cspScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*$`)

// ContentSecurityPolicy returns the policy, with form-action widened to the
// given URI schemes. Only the SSO app-confirm page passes any: its form is
// answered with a redirect to the Android app's own scheme, and browsers
// check form-action against redirect targets too. A scheme that is not a
// valid scheme-source is dropped rather than spliced into the header.
func ContentSecurityPolicy(formActionSchemes ...string) string {
	var b strings.Builder
	b.WriteString(cspBase)
	for _, s := range formActionSchemes {
		if cspScheme.MatchString(s) {
			b.WriteString(" " + s + ":")
		}
	}
	return b.String()
}

// PermissionsPolicy allows the camera (barcode scanner and AI photo) for this
// origin and turns off powerful features the app never uses. Features the app
// does use and whose default is already 'self' (publickey-credentials-*,
// clipboard-write) are left at their defaults.
const PermissionsPolicy = "accelerometer=(), browsing-topics=(), camera=(self), display-capture=(), " +
	"geolocation=(), gyroscope=(), hid=(), magnetometer=(), microphone=(), midi=(), " +
	"payment=(), serial=(), usb=()"

var defaultCSP = ContentSecurityPolicy()

// SecurityHeaders sets security-related HTTP headers (CSP, HSTS, etc.).
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", defaultCSP)
		w.Header().Set("Permissions-Policy", PermissionsPolicy)
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Origin-Agent-Cluster", "?1")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-DNS-Prefetch-Control", "off")
		w.Header().Set("X-Download-Options", "noopen")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Permitted-Cross-Domain-Policies", "none")
		w.Header().Set("X-XSS-Protection", "0")
		next.ServeHTTP(w, r)
	})
}
