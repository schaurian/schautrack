package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"schautrack/internal/config"
)

func RobotsTxt(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if cfg.RobotsIndex {
			fmt.Fprint(w, `User-agent: *
Allow: /
Disallow: /dashboard
Disallow: /settings
Disallow: /admin
Disallow: /api/
`)
		} else {
			fmt.Fprint(w, "User-agent: *\nDisallow: /\n")
		}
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

// AppleAppSiteAssociation serves GET /.well-known/apple-app-site-association:
// the iOS app's associated domains for this host. `webcredentials` lets the
// app use this domain's passkeys (the WebAuthn RP ID is the host), `applinks`
// opens `/register?invite=…` links in the app. The App IDs (TEAMID.bundle.id)
// are deployment-specific (IOS_APP_IDS); without any the endpoint 404s, so an
// unconfigured server never claims an app it does not know.
func AppleAppSiteAssociation(cfg *config.Config) http.HandlerFunc {
	type component struct {
		Path    string            `json:"/"`
		Query   map[string]string `json:"?"`
		Comment string            `json:"comment"`
	}
	type detail struct {
		AppIDs     []string    `json:"appIDs"`
		Components []component `json:"components"`
	}
	type body struct {
		Applinks struct {
			Details []detail `json:"details"`
		} `json:"applinks"`
		Webcredentials struct {
			Apps []string `json:"apps"`
		} `json:"webcredentials"`
	}

	return func(w http.ResponseWriter, r *http.Request) {
		if len(cfg.IOSAppIDs) == 0 {
			http.NotFound(w, r)
			return
		}
		var b body
		b.Applinks.Details = []detail{{
			AppIDs: cfg.IOSAppIDs,
			Components: []component{{
				Path:    "/register",
				Query:   map[string]string{"invite": "?*"},
				Comment: "invite links open sign-up in the app",
			}},
		}}
		b.Webcredentials.Apps = cfg.IOSAppIDs

		// Apple fetches this without a file extension and requires JSON.
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		if r.Method == http.MethodHead {
			return
		}
		if err := json.NewEncoder(w).Encode(b); err != nil {
			http.Error(w, "failed to encode apple-app-site-association", http.StatusInternalServerError)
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
