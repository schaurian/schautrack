package config

import (
	"errors"
	"fmt"
	"math"
	"net/mail"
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

	// Every integer setting goes through envInt, which refuses a value that is
	// not a whole number instead of quietly falling back. Before, a typo such
	// as AI_DAILY_LIMIT=ten parsed as 0 — "unlimited" — and RATE_LIMIT_AUTH=1O
	// (letter O) as the default, with nothing in the log to say so. All bad
	// values are collected so one restart reports every one of them.
	var errs []error
	intSetting := func(name string, def int) int {
		n, err := envInt(name, def)
		if err != nil {
			errs = append(errs, err)
		}
		return n
	}

	// 0 or unset = unlimited, so the default is 0.
	aiDailyLimit := intSetting("AI_DAILY_LIMIT", 0)

	// 0 or unset leaves the choice to the consumer: GOMAXPROCS for the hash
	// gate, database.DefaultMaxConns for the pool.
	passwordHashConcurrency := intSetting("PASSWORD_HASH_CONCURRENCY", 0)
	dbPoolMaxConns := intSetting("DB_POOL_MAX_CONNS", 0)
	// pgxpool stores MaxConns as int32.
	if dbPoolMaxConns > math.MaxInt32 {
		errs = append(errs, fmt.Errorf("DB_POOL_MAX_CONNS=%d is too large (at most %d)", dbPoolMaxConns, math.MaxInt32))
	}

	// For the rate limits, 0 or unset means the default.
	rateLimitAuth := intSetting("RATE_LIMIT_AUTH", 10)
	rateLimitStrict := intSetting("RATE_LIMIT_STRICT", 5)

	// Requests per IP per minute on /api/v1. Set well above the auth limiters:
	// a script syncing a day of entries makes dozens of calls in a burst, which
	// is normal behaviour for an API and abuse for a login form.
	rateLimitAPI := intSetting("RATE_LIMIT_API", 120)

	// Per-token ceiling. Lower than the per-IP one on purpose: the IP limiter
	// has to accommodate several tokens sharing an address, while a single
	// token has no such excuse.
	rateLimitAPIToken := intSetting("RATE_LIMIT_API_TOKEN", 60)

	// The barcode limiter was the only one in the app with no environment
	// variable (#366), so an operator whose users hit "too many requests" on
	// scanning had no way to raise it short of rebuilding. 30/min matches the
	// literal it replaces, and 0/unset means the default, exactly like the
	// four above.
	rateLimitBarcode := intSetting("RATE_LIMIT_BARCODE", 30)

	// Link requests are an account-existence oracle ("no account for that
	// email"), so they are metered per account per hour. 10 comfortably covers
	// MaxLinks (10) plus typos; 0/unset means the default, like the others.
	rateLimitLinkRequest := intSetting("RATE_LIMIT_LINK_REQUEST", 10)

	smtpPort := intSetting("SMTP_PORT", 587)
	if smtpPort > 65535 {
		errs = append(errs, fmt.Errorf("SMTP_PORT=%d is not a port number (1-65535)", smtpPort))
	}

	if err := validateSMTPFrom(os.Getenv("SMTP_FROM")); err != nil {
		errs = append(errs, err)
	}
	if err := validateRPID(os.Getenv("PASSKEYS_RP_ID")); err != nil {
		errs = append(errs, err)
	}

	iosAppIDs, err := parseIOSAppIDs(os.Getenv("IOS_APP_IDS"))
	if err != nil {
		errs = append(errs, err)
	}

	if len(errs) > 0 {
		return nil, fmt.Errorf("FATAL: invalid configuration: %w", errors.Join(errs...))
	}

	return &Config{
		DatabaseURL:  dbURL,
		Port:         port,
		AdminEmail:   os.Getenv("ADMIN_EMAIL"),
		BuildVersion: envOr("BUILD_VERSION", "dev"),

		PprofAddr:               strings.TrimSpace(os.Getenv("PPROF_ADDR")),
		PasswordHashConcurrency: passwordHashConcurrency,
		DBPoolMaxConns:          dbPoolMaxConns,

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
			return nil, fmt.Errorf("IOS_APP_IDS entry %q is not TEAMID.bundle.id", id)
		}
	}
	return ids, nil
}

// envInt reads a whole-number setting. Unset, empty or 0 gives def; anything
// that is not a non-negative integer is an error naming the variable, so a
// typo stops startup instead of silently becoming the default (or, for
// AI_DAILY_LIMIT, "unlimited").
func envInt(name string, def int) (int, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return def, fmt.Errorf("%s=%q is not a whole number (0 or more)", name, v)
	}
	if n == 0 {
		return def, nil
	}
	return n, nil
}

// validateSMTPFrom requires a bare address. The value is sent verbatim as the
// SMTP envelope sender (MAIL FROM), where the display-name form
// "Schautrack <noreply@example.com>" is a syntax error: the server rejects
// every message, and the operator finds out when the first sign-up cannot get
// its verification code. The admin panel already refuses that form
// (handler.validEmail); this is the same rule for the environment.
func validateSMTPFrom(v string) error {
	if v == "" {
		return nil
	}
	addr, err := mail.ParseAddress(v)
	if err != nil || addr.Name != "" || addr.Address != v {
		return fmt.Errorf("SMTP_FROM=%q must be a bare email address such as noreply@example.com (no display name or angle brackets)", v)
	}
	return nil
}

// validateRPID requires PASSKEYS_RP_ID to be a bare host name. The WebAuthn
// RP ID is a domain, and a scheme, port or path in it ("https://example.com",
// "example.com:8443") makes every passkey ceremony fail in the browser with a
// SecurityError that does not name the setting. The admin panel's validRPID
// enforces the stricter hostname grammar; this catches the mistakes people
// actually make when copying a URL.
func validateRPID(v string) error {
	if v == "" {
		return nil
	}
	if strings.ContainsAny(v, ":/ \t") {
		return fmt.Errorf("PASSKEYS_RP_ID=%q must be a bare domain such as schautrack.example.com (no scheme, port or path)", v)
	}
	return nil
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
