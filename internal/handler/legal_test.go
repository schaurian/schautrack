package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"schautrack/internal/config"
)

// The app has no public marketing pages, so robots.txt never advertises a
// sitemap, and it is disallow-all unless the operator opts into indexing.
func TestRobotsTxtHasNoSitemap(t *testing.T) {
	for _, index := range []bool{false, true} {
		rec := httptest.NewRecorder()
		RobotsTxt(&config.Config{RobotsIndex: index})(rec, httptest.NewRequest(http.MethodGet, "/robots.txt", nil))

		body := rec.Body.String()
		if strings.Contains(strings.ToLower(body), "sitemap") {
			t.Errorf("RobotsIndex=%v: robots.txt mentions a sitemap:\n%s", index, body)
		}
		if !index && body != "User-agent: *\nDisallow: /\n" {
			t.Errorf("default robots.txt is not disallow-all:\n%s", body)
		}
	}
}

func TestAssetLinks_UnconfiguredReturns404(t *testing.T) {
	// No fingerprint configured -> endpoint is disabled and must 404 rather
	// than serve a statement with an empty/placeholder fingerprint.
	cfg := &config.Config{AndroidPackageName: "to.schauer.schautrack"}
	h := AssetLinks(cfg)

	r := httptest.NewRequest(http.MethodGet, "/.well-known/assetlinks.json", nil)
	w := httptest.NewRecorder()
	h(w, r)

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
}

func TestAssetLinks_ConfiguredServesValidStatement(t *testing.T) {
	fp := "14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5"
	cfg := &config.Config{
		AndroidPackageName:      "to.schauer.schautrack",
		AndroidCertFingerprints: []string{fp},
	}
	h := AssetLinks(cfg)

	r := httptest.NewRequest(http.MethodGet, "/.well-known/assetlinks.json", nil)
	w := httptest.NewRecorder()
	h(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}

	// Must be a valid Digital Asset Links array with the expected shape.
	var stmts []struct {
		Relation []string `json:"relation"`
		Target   struct {
			Namespace              string   `json:"namespace"`
			PackageName            string   `json:"package_name"`
			SHA256CertFingerprints []string `json:"sha256_cert_fingerprints"`
		} `json:"target"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &stmts); err != nil {
		t.Fatalf("response is not valid JSON: %v\nbody: %s", err, w.Body.String())
	}
	if len(stmts) != 1 {
		t.Fatalf("statements = %d, want 1", len(stmts))
	}

	s := stmts[0]
	// handle_all_urls for App Links; get_login_creds so Credential Manager
	// offers this domain's passkeys inside the app.
	wantRel := []string{"delegate_permission/common.handle_all_urls", "delegate_permission/common.get_login_creds"}
	if strings.Join(s.Relation, ",") != strings.Join(wantRel, ",") {
		t.Errorf("relation = %v, want %v", s.Relation, wantRel)
	}
	if s.Target.Namespace != "android_app" {
		t.Errorf("namespace = %q, want android_app", s.Target.Namespace)
	}
	if s.Target.PackageName != "to.schauer.schautrack" {
		t.Errorf("package_name = %q, want to.schauer.schautrack", s.Target.PackageName)
	}
	if len(s.Target.SHA256CertFingerprints) != 1 || s.Target.SHA256CertFingerprints[0] != fp {
		t.Errorf("sha256_cert_fingerprints = %v, want [%s]", s.Target.SHA256CertFingerprints, fp)
	}
}

func TestAppleAppSiteAssociation_UnconfiguredReturns404(t *testing.T) {
	w := httptest.NewRecorder()
	AppleAppSiteAssociation(&config.Config{})(w, httptest.NewRequest(http.MethodGet, "/.well-known/apple-app-site-association", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
}

func TestAppleAppSiteAssociation_ConfiguredServesAppsAndInviteLinks(t *testing.T) {
	ids := []string{"KAZMSNYV43.to.schauer.schautrack", "KAZMSNYV43.to.schauer.schautrack.staging.debug"}
	w := httptest.NewRecorder()
	AppleAppSiteAssociation(&config.Config{IOSAppIDs: ids})(w, httptest.NewRequest(http.MethodGet, "/.well-known/apple-app-site-association", nil))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "public, max-age=3600" {
		t.Errorf("Cache-Control = %q", cc)
	}
	want := `{"applinks":{"details":[{"appIDs":["KAZMSNYV43.to.schauer.schautrack","KAZMSNYV43.to.schauer.schautrack.staging.debug"],` +
		`"components":[{"/":"/register","?":{"invite":"?*"},"comment":"invite links open sign-up in the app"}]}]},` +
		`"webcredentials":{"apps":["KAZMSNYV43.to.schauer.schautrack","KAZMSNYV43.to.schauer.schautrack.staging.debug"]}}`
	if got := strings.TrimSpace(w.Body.String()); got != want {
		t.Errorf("body =\n%s\nwant\n%s", got, want)
	}
}

func TestAppleAppSiteAssociation_HeadHasHeadersAndNoBody(t *testing.T) {
	w := httptest.NewRecorder()
	AppleAppSiteAssociation(&config.Config{IOSAppIDs: []string{"KAZMSNYV43.to.schauer.schautrack"}})(w, httptest.NewRequest(http.MethodHead, "/.well-known/apple-app-site-association", nil))
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" || w.Body.Len() != 0 {
		t.Fatalf("HEAD: status %d, type %q, body %d bytes", w.Code, w.Header().Get("Content-Type"), w.Body.Len())
	}
}

// ANDROID_PACKAGE_NAME is a comma list: one statement per package, each with
// every fingerprint (a staging server serves its release and debug builds).
func TestAssetLinks_PackageListGetsOneStatementEach(t *testing.T) {
	fps := []string{
		"14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5",
		"00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F",
	}
	cfg := &config.Config{
		AndroidPackageName:      " to.schauer.schautrack.staging, to.schauer.schautrack.staging.debug,,to.schauer.schautrack.staging",
		AndroidCertFingerprints: fps,
	}
	w := httptest.NewRecorder()
	AssetLinks(cfg)(w, httptest.NewRequest(http.MethodGet, "/.well-known/assetlinks.json", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var stmts []struct {
		Relation []string `json:"relation"`
		Target   struct {
			PackageName            string   `json:"package_name"`
			SHA256CertFingerprints []string `json:"sha256_cert_fingerprints"`
		} `json:"target"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &stmts); err != nil {
		t.Fatal(err)
	}
	var pkgs []string
	for _, s := range stmts {
		pkgs = append(pkgs, s.Target.PackageName)
		if strings.Join(s.Target.SHA256CertFingerprints, ",") != strings.Join(fps, ",") {
			t.Errorf("%s fingerprints = %v, want %v", s.Target.PackageName, s.Target.SHA256CertFingerprints, fps)
		}
		if len(s.Relation) != 2 {
			t.Errorf("%s relation = %v, want both relations", s.Target.PackageName, s.Relation)
		}
	}
	if got, want := strings.Join(pkgs, ","), "to.schauer.schautrack.staging,to.schauer.schautrack.staging.debug"; got != want {
		t.Errorf("packages = %s, want %s (trimmed, blanks and duplicates dropped)", got, want)
	}
}
