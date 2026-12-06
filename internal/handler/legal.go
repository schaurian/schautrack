package handler

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"strings"

	"schautrack/internal/config"
	"schautrack/internal/database"
)

func RobotsTxt(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if cfg.RobotsIndex {
			host := r.Host
			protocol := "https"
			if r.TLS == nil && r.Header.Get("X-Forwarded-Proto") == "" {
				protocol = "http"
			}
			if fwd := r.Header.Get("X-Forwarded-Proto"); fwd != "" {
				protocol = fwd
			}
			fmt.Fprintf(w, `User-agent: *
Allow: /
Disallow: /dashboard
Disallow: /settings
Disallow: /admin
Disallow: /api/

Sitemap: %s://%s/sitemap.xml
`, protocol, host)
		} else {
			fmt.Fprint(w, "User-agent: *\nDisallow: /\n")
		}
	}
}

func SitemapXml(cfg *config.Config) http.HandlerFunc {
	type page struct {
		Loc        string
		Priority   string
		Changefreq string
	}
	pages := []page{
		{"/", "1.0", "weekly"},
		{"/privacy", "0.5", "yearly"},
		{"/terms", "0.5", "yearly"},
		{"/imprint", "0.3", "yearly"},
	}

	return func(w http.ResponseWriter, r *http.Request) {
		baseURL := cfg.BaseURL
		if baseURL == "" {
			protocol := "https"
			if fwd := r.Header.Get("X-Forwarded-Proto"); fwd != "" {
				protocol = fwd
			}
			baseURL = protocol + "://" + r.Host
		}

		var sb strings.Builder
		sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
		sb.WriteString(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">` + "\n")
		for _, p := range pages {
			fmt.Fprintf(&sb, "  <url>\n    <loc>%s%s</loc>\n    <changefreq>%s</changefreq>\n    <priority>%s</priority>\n  </url>\n",
				escapeXml(baseURL), escapeXml(p.Loc), escapeXml(p.Changefreq), escapeXml(p.Priority))
		}
		sb.WriteString("</urlset>")

		w.Header().Set("Content-Type", "application/xml")
		w.Write([]byte(sb.String()))
	}
}

// AssetLinks serves GET /.well-known/assetlinks.json — the Digital Asset Links
// file that binds this domain to the published Android app so Android App Links
// verification (and TWA validation, if the app is a wrapper) can open https://
// links to this domain inside the app.
//
// The SHA-256 signing-certificate fingerprint(s) are DEPLOYMENT-SPECIFIC and
// must be supplied via ANDROID_CERT_FINGERPRINTS (comma-separated, e.g. the
// Play App Signing key and, if used, the upload key). Until at least one
// fingerprint is configured the endpoint 404s: a statement with an empty or
// placeholder fingerprint is rejected by Android's verifier anyway, and we never
// ship a fake value.
func AssetLinks(cfg *config.Config) http.HandlerFunc {
	type target struct {
		Namespace              string   `json:"namespace"`
		PackageName            string   `json:"package_name"`
		SHA256CertFingerprints []string `json:"sha256_cert_fingerprints"`
	}
	type statement struct {
		Relation []string `json:"relation"`
		Target   target   `json:"target"`
	}

	return func(w http.ResponseWriter, r *http.Request) {
		packages := androidPackages(cfg)
		if len(packages) == 0 || len(cfg.AndroidCertFingerprints) == 0 {
			http.NotFound(w, r)
			return
		}

		// One statement per package, each with every fingerprint: a staging
		// server serves both its release and its debug build (different
		// applicationIds, different signing keys).
		//
		// get_login_creds lets Credential Manager offer this domain's
		// passkeys inside the app (passkeys on Android need it next to the
		// android:apk-key-hash origin the server accepts).
		body := make([]statement, 0, len(packages))
		for _, pkg := range packages {
			body = append(body, statement{
				Relation: []string{
					"delegate_permission/common.handle_all_urls",
					"delegate_permission/common.get_login_creds",
				},
				Target: target{
					Namespace:              "android_app",
					PackageName:            pkg,
					SHA256CertFingerprints: cfg.AndroidCertFingerprints,
				},
			})
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(body); err != nil {
			http.Error(w, "failed to encode asset links", http.StatusInternalServerError)
		}
	}
}

// androidPackages returns the Android applicationIds ANDROID_PACKAGE_NAME
// names. The variable takes a comma-separated list (e.g. a staging release and
// its debug build); blanks and duplicates are dropped, order is kept.
func androidPackages(cfg *config.Config) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range strings.Split(cfg.AndroidPackageName, ",") {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// ImprintAddressSVG handles GET /imprint/address.svg
func ImprintAddressSVG(settings *database.SettingsCache) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		enableLegal := settings.GetEffectiveSetting(r.Context(), "enable_legal", os.Getenv("ENABLE_LEGAL"))
		address := settings.GetEffectiveSetting(r.Context(), "imprint_address", os.Getenv("IMPRINT_ADDRESS"))
		if enableLegal.Value == nil || *enableLegal.Value != "true" || address.Value == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "no-store")
		w.Write([]byte(textToSvg(*address.Value)))
	}
}

// ImprintEmailSVG handles GET /imprint/email.svg
func ImprintEmailSVG(settings *database.SettingsCache) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		enableLegal := settings.GetEffectiveSetting(r.Context(), "enable_legal", os.Getenv("ENABLE_LEGAL"))
		email := settings.GetEffectiveSetting(r.Context(), "imprint_email", os.Getenv("IMPRINT_EMAIL"))
		if enableLegal.Value == nil || *enableLegal.Value != "true" || email.Value == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "no-store")
		w.Write([]byte(textToSvg(*email.Value)))
	}
}

func textToSvg(text string) string {
	if text == "" {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(text, "\\n", "\n"), "\n")
	fontSize := 16
	lineHeight := 24
	height := len(lines) * lineHeight
	maxLen := 0
	for _, l := range lines {
		if len(l) > maxLen {
			maxLen = len(l)
		}
	}
	width := int(math.Max(float64(maxLen*10), 100))

	var sb strings.Builder
	fmt.Fprintf(&sb, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">`, width, height, width, height)
	sb.WriteString(`<style>text { font-family: "Space Grotesk", sans-serif; }</style>`)
	for i, line := range lines {
		fmt.Fprintf(&sb, `<text x="0" y="%d" fill="#e5e7eb" font-family="sans-serif" font-weight="500" font-size="%d">%s</text>`,
			(i+1)*lineHeight-6, fontSize, escapeXml(line))
	}
	sb.WriteString(`</svg>`)
	return sb.String()
}

func escapeXml(s string) string {
	// Escape ampersands first so the entities added for the other characters
	// are not escaped a second time.
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "'", "&apos;", `"`, "&quot;")
	return r.Replace(s)
}
