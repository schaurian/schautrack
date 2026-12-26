package config

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
)

type Config struct {
	DatabaseURL  string
	Port         string
	AdminEmail   string
	BuildVersion string

	// SEO
	RobotsIndex bool
	BaseURL     string

	// Android App Links (Digital Asset Links)
	AndroidPackageName      string
	AndroidCertFingerprints []string

	// iOS associated domains (apple-app-site-association): TEAMID.bundle.id
	IOSAppIDs []string

	// Support
	SupportEmail string

	// AI
	AIProvider         string
	AIKey              string
	AIKeyEncryptSecret string
	AIEndpoint         string
	AIModel            string
	AIDailyLimit       int

	// Features
	EnableBarcode      bool
	EnableRegistration string
	UpdateCheckEnabled bool

	// Release source (update check + "Report an Issue" links)
	UpdateProvider string // "github" | "gitlab"
	UpdateRepo     string // "owner/repo"
	UpdateBaseURL  string // optional host override for self-hosted GitHub/GitLab

	// Rate limiting
	RateLimitAuth     int
	RateLimitStrict   int
	RateLimitAPI      int
	RateLimitAPIToken int
	RateLimitBarcode  int
	// RateLimitLinkRequest is per ACCOUNT per hour, shared by the app's link
	// form and POST /api/v1/link-requests (each answer reveals whether an
	// email has an account).
	RateLimitLinkRequest int
	TrustProxy           bool

	// SMTP
	SMTPHost   string
	SMTPPort   int
	SMTPUser   string
	SMTPPass   string
	SMTPFrom   string
	SMTPSecure bool

	// OIDC (single provider)
	OIDC              *OIDCConfig
	OIDCRequireInvite bool
	OIDCRedirectURL   string

	// Passkeys
	PasskeysRPID      string
	PasskeysRPName    string
	PasskeysRPOrigins []string

	// PprofAddr, when set, serves net/http/pprof on its own listener at this
	// loopback address (PPROF_ADDR, e.g. 127.0.0.1:6060). Empty = off.
	PprofAddr string

	// DBPoolMaxConns sizes the pgxpool per replica (DB_POOL_MAX_CONNS);
	// 0 means database.DefaultMaxConns.
	DBPoolMaxConns int

	// PasswordHashConcurrency caps concurrent argon2id runs
	// (PASSWORD_HASH_CONCURRENCY); 0 means GOMAXPROCS.
	PasswordHashConcurrency int
}

type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	Label        string // button text
	Slug         string // stable key for DB + logo lookup (derived from issuer hostname)
	LogoURL      string // "/oidc-logos/<slug>.svg" if slug matches a known brand, else ""
}

func Load() (*Config, error) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		return nil, fmt.Errorf("FATAL: DATABASE_URL environment variable is required")
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = "3000"
	}

	aiDailyLimit, _ := strconv.Atoi(os.Getenv("AI_DAILY_LIMIT"))
	passwordHashConcurrency, _ := strconv.Atoi(os.Getenv("PASSWORD_HASH_CONCURRENCY"))
	// Parsed as 32-bit: pgxpool stores MaxConns as int32.
	dbPoolMaxConns64, _ := strconv.ParseInt(os.Getenv("DB_POOL_MAX_CONNS"), 10, 32)
	dbPoolMaxConns := int(dbPoolMaxConns64)

	rateLimitAuth, _ := strconv.Atoi(os.Getenv("RATE_LIMIT_AUTH"))
	if rateLimitAuth == 0 {
		rateLimitAuth = 10
	}

	rateLimitStrict, _ := strconv.Atoi(os.Getenv("RATE_LIMIT_STRICT"))
	if rateLimitStrict == 0 {
		rateLimitStrict = 5
	}

	// Requests per IP per minute on /api/v1. Set well above the auth limiters:
	// a script syncing a day of entries makes dozens of calls in a burst, which
	// is normal behaviour for an API and abuse for a login form.
	rateLimitAPI, _ := strconv.Atoi(os.Getenv("RATE_LIMIT_API"))
	if rateLimitAPI == 0 {
		rateLimitAPI = 120
	}

	// Per-token ceiling. Lower than the per-IP one on purpose: the IP limiter
	// has to accommodate several tokens sharing an address, while a single
	// token has no such excuse.
	rateLimitAPIToken, _ := strconv.Atoi(os.Getenv("RATE_LIMIT_API_TOKEN"))
	if rateLimitAPIToken == 0 {
		rateLimitAPIToken = 60
	}

	// The barcode limiter was the only one in the app with no environment
	// variable (#366), so an operator whose users hit "too many requests" on
	// scanning had no way to raise it short of rebuilding. 30/min matches the
	// literal it replaces, and 0/unset means the default, exactly like the
	// four above.
	rateLimitBarcode, _ := strconv.Atoi(os.Getenv("RATE_LIMIT_BARCODE"))
	if rateLimitBarcode == 0 {
		rateLimitBarcode = 30
	}

	// Link requests are an account-existence oracle ("no account for that
	// email"), so they are metered per account per hour. 10 comfortably covers
	// MaxLinks (10) plus typos; 0/unset means the default, like the others.
	rateLimitLinkRequest, _ := strconv.Atoi(os.Getenv("RATE_LIMIT_LINK_REQUEST"))
	if rateLimitLinkRequest == 0 {
		rateLimitLinkRequest = 10
	}

	iosAppIDs, err := parseIOSAppIDs(os.Getenv("IOS_APP_IDS"))
	if err != nil {
		return nil, err
	}

	smtpPort, _ := strconv.Atoi(os.Getenv("SMTP_PORT"))
	if smtpPort == 0 {
		smtpPort = 587
	}

	return &Config{
		DatabaseURL:  dbURL,
		Port:         port,
		AdminEmail:   os.Getenv("ADMIN_EMAIL"),
		BuildVersion: envOr("BUILD_VERSION", "dev"),

		PprofAddr:               strings.TrimSpace(os.Getenv("PPROF_ADDR")),
		PasswordHashConcurrency: max(passwordHashConcurrency, 0),
		DBPoolMaxConns:          max(dbPoolMaxConns, 0),

		RobotsIndex: os.Getenv("ROBOTS_INDEX") == "true",
		BaseURL:     os.Getenv("BASE_URL"),

		AndroidPackageName:      envOr("ANDROID_PACKAGE_NAME", "to.schauer.schautrack"),
		AndroidCertFingerprints: parseCSV(os.Getenv("ANDROID_CERT_FINGERPRINTS")),
		IOSAppIDs:               iosAppIDs,

		SupportEmail: os.Getenv("SUPPORT_EMAIL"),

		AIProvider:         os.Getenv("AI_PROVIDER"),
		AIKey:              os.Getenv("AI_KEY"),
		AIKeyEncryptSecret: os.Getenv("AI_KEY_ENCRYPTION_SECRET"),
		AIEndpoint:         os.Getenv("AI_ENDPOINT"),
		AIModel:            os.Getenv("AI_MODEL"),
		AIDailyLimit:       aiDailyLimit,

		EnableBarcode:      !IsFalse(os.Getenv("ENABLE_BARCODE")),
		EnableRegistration: os.Getenv("ENABLE_REGISTRATION"),
		UpdateCheckEnabled: !IsFalse(os.Getenv("UPDATE_CHECK_ENABLED")),

		UpdateProvider: envOr("UPDATE_PROVIDER", "github"),
		UpdateRepo:     envOr("UPDATE_REPO", "schaurian/schautrack"),
		UpdateBaseURL:  os.Getenv("UPDATE_BASE_URL"),

		RateLimitAuth:        rateLimitAuth,
		RateLimitStrict:      rateLimitStrict,
		RateLimitAPI:         rateLimitAPI,
		RateLimitAPIToken:    rateLimitAPIToken,
		RateLimitBarcode:     rateLimitBarcode,
		RateLimitLinkRequest: rateLimitLinkRequest,
		TrustProxy:           os.Getenv("TRUST_PROXY") != "false", // default true for k8s/docker

		SMTPHost:   os.Getenv("SMTP_HOST"),
		SMTPPort:   smtpPort,
		SMTPUser:   os.Getenv("SMTP_USER"),
		SMTPPass:   os.Getenv("SMTP_PASS"),
		SMTPFrom:   os.Getenv("SMTP_FROM"),
		SMTPSecure: os.Getenv("SMTP_SECURE") == "true",

		OIDC:              parseOIDCConfig(),
		OIDCRequireInvite: os.Getenv("OIDC_REQUIRE_INVITE") == "true",
		OIDCRedirectURL:   os.Getenv("OIDC_REDIRECT_URL"),

		PasskeysRPID:      os.Getenv("PASSKEYS_RP_ID"),
		PasskeysRPName:    envOr("PASSKEYS_RP_NAME", "Schautrack"),
		PasskeysRPOrigins: parseCSV(os.Getenv("PASSKEYS_RP_ORIGINS")),
	}, nil
}

func (c *Config) IsSmtpConfigured() bool {
	return c.SMTPHost != "" && c.SMTPFrom != ""
}

// iosAppIDPattern is an App ID as Apple writes it: a 10-character team ID, a
// dot, and a reverse-DNS bundle id of at least two labels.
var iosAppIDPattern = regexp.MustCompile(`^[A-Z0-9]{10}\.[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)

// parseIOSAppIDs reads IOS_APP_IDS (comma-separated TEAMID.bundle.id). A
// malformed entry is a startup error, not a silently broken association file.
func parseIOSAppIDs(s string) ([]string, error) {
	ids := parseCSV(s)
	for _, id := range ids {
		if !iosAppIDPattern.MatchString(id) {
			return nil, fmt.Errorf("FATAL: IOS_APP_IDS entry %q is not TEAMID.bundle.id", id)
		}
	}
	return ids, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func parseCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// bundledLogoSlugs names the SVG files shipped under public/oidc-logos/.
// Order matters: matched left-to-right via substring against the issuer URL.
var bundledLogoSlugs = []string{
	"google", "microsoft", "github", "gitlab", "apple",
	"authentik", "keycloak", "authelia", "zitadel",
}

// deriveSlugAndLogo picks a stable slug from the issuer URL.
// If the hostname (or path) contains a known brand, the slug is that brand
// and a bundled SVG URL is returned. Otherwise the slug falls back to the
// hostname and no logo is shown.
func deriveSlugAndLogo(issuer string) (slug, logoURL string) {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return "oidc", ""
	}
	host := strings.ToLower(u.Host)
	// Microsoft's well-known issuer is "login.microsoftonline.com" — map it to the "microsoft" bundle.
	haystack := host + u.Path
	for _, s := range bundledLogoSlugs {
		if strings.Contains(haystack, s) {
			return s, "/oidc-logos/" + s + ".svg"
		}
	}
	return host, ""
}

func parseOIDCConfig() *OIDCConfig {
	issuer := strings.TrimSpace(os.Getenv("OIDC_ISSUER"))
	clientID := os.Getenv("OIDC_CLIENT_ID")
	clientSecret := os.Getenv("OIDC_CLIENT_SECRET")
	if issuer == "" || clientID == "" || clientSecret == "" {
		return nil
	}
	slug, logoURL := deriveSlugAndLogo(issuer)
	label := os.Getenv("OIDC_LABEL")
	if label == "" {
		if slug != "" && slug != "oidc" {
			label = strings.ToUpper(slug[:1]) + slug[1:]
		} else {
			label = "SSO"
		}
	}
	return &OIDCConfig{
		Issuer:       issuer,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Label:        label,
		Slug:         slug,
		LogoURL:      logoURL,
	}
}

func (c *Config) PasskeysEnabled() bool {
	return c.PasskeysRPID != ""
}

func (c *Config) OIDCEnabled() bool {
	return c.OIDC != nil
}

// IsFalse reports whether a boolean setting's value switches it off: false,
// 0, no, off or disabled, in any case and with surrounding space. Every other
// value — unset included — leaves a default-on feature on. Comparing against
// "false" alone left ENABLE_BARCODE=FALSE (or 0, or off) enabled.
func IsFalse(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "false", "0", "no", "off", "disabled":
		return true
	}
	return false
}
