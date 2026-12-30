package main

import (
	"context"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/handler"
	"schautrack/internal/middleware"
	"schautrack/internal/release"
	"schautrack/internal/service"
	"schautrack/internal/session"
	"schautrack/internal/sse"
)

// Set via -ldflags at build time.
var version = "dev"

func main() {
	// Structured logging
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})))

	cfg, err := config.Load()
	if err != nil {
		slog.Error("config load failed", "error", err)
		os.Exit(1)
	}
	cfg.BuildVersion = version
	// Bound concurrent argon2id runs (64 MiB each); 0 = GOMAXPROCS.
	service.SetPasswordHashConcurrency(cfg.PasswordHashConcurrency)

	// Graceful shutdown context via signal.NotifyContext
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Database
	pool, err := database.NewPoolSized(ctx, cfg.DatabaseURL, cfg.DBPoolMaxConns)
	if err != nil {
		slog.Error("database connection failed", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	// Migrations. A broken/partial schema makes every query 500 while
	// /api/health only pings the DB, so probes stay green and RollingUpdate
	// (maxUnavailable:0) would swap a healthy pod for a broken one. Fail fast so
	// the old healthy pod keeps serving.
	if err := database.InitSchemaWithRetry(ctx, pool, 10); err != nil {
		slog.Error("schema init failed after all retries; aborting startup", "error", err)
		os.Exit(1)
	}

	// Restart-tier settings saved in /admin (trust_proxy, SMTP, OIDC,
	// passkeys, ...) are exported into the environment where the operator left
	// the variable unset, and the config is rebuilt from it. Everything below
	// is built from this cfg, so it must stay right here: after migrations
	// (the admin_settings table), before the first limiter or handler.
	cfg = applyAdminSettings(ctx, pool, cfg)

	secureStoredAIKeys(ctx, pool, cfg.AIKeyEncryptSecret)

	// Services
	settingsCache := database.NewSettingsCache(pool)
	sessionStore := session.NewStore(pool)
	emailService := service.NewEmailService(cfg)
	// Login, registration and step-up each get their own RATE_LIMIT_AUTH
	// budget per IP. One shared instance meant that whoever spent it on one
	// (a password-guessing run against /auth/login, a signup burst) also
	// locked everyone behind that address out of the other two.
	loginLimiter := middleware.NewRateLimiter(cfg.RateLimitAuth, 15*time.Minute, cfg.TrustProxy)
	registerLimiter := middleware.NewRateLimiter(cfg.RateLimitAuth, 15*time.Minute, cfg.TrustProxy)
	stepUpLimiter := middleware.NewRateLimiter(cfg.RateLimitAuth, 15*time.Minute, cfg.TrustProxy)
	strictLimiter := middleware.NewRateLimiter(cfg.RateLimitStrict, 5*time.Minute, cfg.TrustProxy)
	barcodeLimiter := middleware.NewRateLimiter(cfg.RateLimitBarcode, time.Minute, cfg.TrustProxy)
	// codeLimiter throttles the emailed-code endpoints that had no limiter
	// (verify-email, its resend, email-change verify). Its own instance, so
	// typing codes does not spend the login or password-reset budget. The
	// per-account attempt cap in the database (service/code_attempts.go)
	// still bounds guesses per code; this bounds requests per client.
	codeLimiter := middleware.NewRateLimiter(cfg.RateLimitAuth, 15*time.Minute, cfg.TrustProxy)

	// SSE broker. Events are fanned out through Postgres LISTEN/NOTIFY so they
	// reach subscribers held by *other* instances: with more than one replica
	// behind a load balancer, a user's stream and the write that should update
	// it routinely land on different pods.
	sseBroker := sse.NewBroker(pool)
	// Admin-setting writes are announced on the same channel, so every
	// replica drops its settings cache at once instead of serving the old
	// value for up to its one-minute TTL. If LISTEN is down the TTL still
	// bounds staleness, and a reconnect flushes the cache.
	settingsCache.SetPublisher(sseBroker.PublishSettingsInvalidation)
	sseBroker.SetSettingsInvalidator(settingsCache.Invalidate)
	go sseBroker.Listen(ctx, cfg.DatabaseURL)

	// Auth handler
	authHandler := &handler.AuthHandler{
		Pool:         pool,
		SessionStore: sessionStore,
		Email:        emailService,
		Cfg:          cfg,
		Settings:     settingsCache,
		Broker:       sseBroker,
	}

	// OIDC handler
	var oidcHandler *handler.OIDCHandler
	if cfg.OIDCEnabled() {
		var err error
		oidcHandler, err = handler.NewOIDCHandler(ctx, pool, cfg, settingsCache, sessionStore)
		if err != nil {
			slog.Warn("OIDC init failed", "error", err)
		}
	}

	// Passkey handler
	var passkeyHandler *handler.PasskeyHandler
	stepUpHandler := &handler.StepUpHandler{Pool: pool, SessionStore: sessionStore, TrustProxy: cfg.TrustProxy}
	if cfg.PasskeysEnabled() {
		wauthn, err := webauthn.New(&webauthn.Config{
			RPID:          cfg.PasskeysRPID,
			RPDisplayName: cfg.PasskeysRPName,
			// The configured web origins (default https://<RPID>) plus one
			// android:apk-key-hash: origin per ANDROID_CERT_FINGERPRINTS.
			RPOrigins: handler.PasskeyRPOrigins(cfg.PasskeysRPOrigins, cfg.PasskeysRPID, cfg.AndroidCertFingerprints),
		})
		if err != nil {
			slog.Error("WebAuthn init failed", "error", err)
		} else {
			passkeyHandler = &handler.PasskeyHandler{Pool: pool, WebAuthn: wauthn, SessionStore: sessionStore, TrustProxy: cfg.TrustProxy}
			stepUpHandler.WebAuthn = wauthn
		}
	}

	// Release source for the update check + "Report an Issue" links. A bad
	// UPDATE_PROVIDER/UPDATE_REPO must never break startup — fall back to the
	// public GitHub repo and log it.
	updateProvider, err := release.New(cfg.UpdateProvider, cfg.UpdateRepo, cfg.UpdateBaseURL)
	if err != nil {
		slog.Error("invalid release source config; falling back to github", "error", err)
		updateProvider, _ = release.New("github", "schaurian/schautrack", "")
	}

	// Router
	r := newRouter()
	// Longer read/write deadlines for the routes that take a file (AI photo
	// estimate, account import); everything else keeps newHTTPServer's.
	uploadDeadline := middleware.UploadDeadline(handler.UploadReadTimeout, handler.UploadWriteTimeout)
	// AccessLog is outermost so it observes the final committed status (including
	// Recovery's 500s) and emits one structured request log — the only source of
	// request rates, latencies and error counts this deployment has.
	r.Use(middleware.AccessLog(cfg.TrustProxy))
	r.Use(middleware.Recovery)
	// 15MB global limit. The account import sets its own, larger one
	// (handler.MaxImportBytes): Export can write a file past 15MB, and a
	// backup the server writes but will not read back is not a backup.
	r.Use(middleware.MaxBodySizeExcept(15<<20, "/settings/import"))
	r.Use(middleware.SecurityHeaders)
	// Static asset requests (Vite build output, favicons, logos, fonts) never
	// read the session or the current user, so skip the session load + full
	// 19-column users SELECT for them — a single page load fans out to ~a dozen
	// such requests. Authenticated /api/ and /events/ routes are never
	// classified static and keep the full session + user pipeline.
	r.Use(middleware.SkipStaticAssets(session.Middleware(sessionStore)))
	r.Use(middleware.SkipStaticAssets(middleware.AttachUser(pool)))
	r.Use(middleware.RememberClientTimezone)

	// robots.txt: noindex unless ROBOTS_INDEX is set. There is no sitemap — the
	// app has no public marketing pages; the project site lives elsewhere.
	r.Get("/robots.txt", handler.RobotsTxt(cfg))

	// Android App Links (Digital Asset Links). 404s until a signing-cert
	// fingerprint is configured (ANDROID_CERT_FINGERPRINTS).
	r.Get("/.well-known/assetlinks.json", handler.AssetLinks(cfg))
	r.Get("/.well-known/apple-app-site-association", handler.AppleAppSiteAssociation(cfg))
	r.Head("/.well-known/apple-app-site-association", handler.AppleAppSiteAssociation(cfg))

	// API routes
	// sessionStartLimiter throttles the unauthenticated routes that create a
	// session row for a cookie-less caller (a CSRF token, a captcha, a passkey
	// challenge). The session store skips persisting pristine sessions so a
	// scanner cannot grow the table at line rate; these routes write one row
	// each, so they need their own ceiling. Generous on purpose (RATE_LIMIT_API
	// per minute): a page load calls /api/csrf once.
	sessionStartLimiter := middleware.NewRateLimiter(cfg.RateLimitAPI, time.Minute, cfg.TrustProxy)
	// oidcStartLimiter is the same ceiling for the SSO redirects: starting a
	// sign-in and its callback each write a session row for a caller that may
	// have no cookie yet. Sized by RATE_LIMIT_API rather than RATE_LIMIT_AUTH
	// because one sign-in is two requests and a whole office can share an
	// address; the IdP is what checks the credentials. Its own instance so
	// page loads (/api/csrf) do not spend it, and plain-text rejections because
	// these are browser navigations, not fetches.
	oidcStartLimiter := middleware.NewPageRateLimiter(cfg.RateLimitAPI, time.Minute, cfg.TrustProxy)

	r.Route("/api", func(r chi.Router) {
		// /livez is the liveness probe (process alive, no dependency check);
		// /health is readiness (also pings the database). Keep them split —
		// see handler.Livez for why a DB check must never gate liveness.
		r.Get("/livez", handler.Livez)
		r.Get("/health", handler.Health(pool, cfg.BuildVersion))
		r.Get("/latest-version", handler.LatestVersion(updateProvider, cfg.UpdateCheckEnabled))
		r.With(sessionStartLimiter.Middleware).Get("/csrf", handler.CsrfToken)
		r.Get("/me", handler.Me(pool, cfg.AdminEmail, settingsCache, cfg))

		// Registration info (public)
		r.Get("/auth/registration-info", handler.RegistrationInfo(settingsCache, cfg))

		// Auth routes
		r.With(loginLimiter.Middleware, session.CsrfProtection).Post("/auth/login", authHandler.Login)
		r.With(registerLimiter.Middleware, session.CsrfProtection).Post("/auth/register", authHandler.Register)
		r.With(middleware.RequireLogin, session.CsrfProtection).Post("/auth/logout", authHandler.Logout)
		r.With(strictLimiter.Middleware, session.CsrfProtection).Post("/auth/forgot-password", authHandler.ForgotPassword)
		r.With(strictLimiter.Middleware, session.CsrfProtection).Post("/auth/reset-password", authHandler.ResetPassword)
		r.With(codeLimiter.Middleware, session.CsrfProtection).Post("/auth/verify-email", authHandler.VerifyEmail)
		r.With(codeLimiter.Middleware, session.CsrfProtection).Post("/auth/verify-email/resend", authHandler.VerifyEmailResend)
		r.With(sessionStartLimiter.Middleware).Get("/auth/captcha", authHandler.Captcha)
		r.With(strictLimiter.Middleware, session.CsrfProtection).Post("/auth/reset-2fa", authHandler.Reset2FA)
		r.Get("/auth/info", handler.AuthInfo(cfg))
		// OIDC app handoff: POST /api/auth/oidc/exchange (login limiter +
		// CSRF) and the /api/auth/oidc/login alias (oidcStartLimiter, like
		// the web route). See handler/oidc_app.go.
		if oidcHandler != nil {
			oidcHandler.MountAPIRoutes(r, loginLimiter, oidcStartLimiter)
		}

		// Step-up (sudo mode) — elevates the session for sensitive auth-method
		// changes. Rate-limited to slow brute-forcing the password+TOTP path.
		r.With(stepUpLimiter.Middleware, middleware.RequireLogin, session.CsrfProtection).Post("/auth/step-up", stepUpHandler.PasswordTOTP)
		if passkeyHandler != nil {
			// Rate-limited for symmetry with the password path. Brute-forcing a
			// passkey assertion is cryptographically infeasible, but the limiter
			// also protects against burst /begin spam that would churn server-side
			// challenges.
			r.With(stepUpLimiter.Middleware, middleware.RequireLogin, session.CsrfProtection).Post("/auth/step-up/passkey/begin", stepUpHandler.PasskeyBegin)
			r.With(stepUpLimiter.Middleware, middleware.RequireLogin, session.CsrfProtection).Post("/auth/step-up/passkey/finish", stepUpHandler.PasskeyFinish)
		}

		// Settings (requires login)
		r.With(middleware.RequireLogin).Get("/settings", handler.Settings(pool, cfg.AdminEmail, settingsCache, cfg))

		// Admin (requires admin)
		r.With(middleware.RequireLogin, middleware.RequireAdmin(cfg.AdminEmail)).Get("/admin", handler.AdminData(pool, settingsCache, cfg.AdminEmail))
	})

	// stepUp gates routes that change auth methods. The middleware short-circuits
	// with 403 + a structured body when the session lacks fresh primary auth;
	// the client renders a step-up modal and retries on success.
	stepUp := middleware.RequireStepUp(pool)

	// OIDC routes
	if oidcHandler != nil {
		r.With(oidcStartLimiter.Middleware).Get("/auth/oidc/login", oidcHandler.Login)
		r.With(oidcStartLimiter.Middleware).Get("/auth/oidc/callback", oidcHandler.Callback)
		// The app handoff's confirm page: login and link wait for the user's
		// Continue (handler/oidc_app_confirm.go). The form carries its own
		// single-use token bound to the browser session.
		r.Get(handler.OIDCAppConfirmPath, oidcHandler.AppConfirmPage)
		r.Post(handler.OIDCAppConfirmPath, oidcHandler.AppConfirm)
		// Step-up via OIDC re-auth — only path that doesn't need RequireLocalAuth
		// because it's literally for users whose only auth method is OIDC.
		r.With(middleware.RequireLogin).Get("/auth/oidc/step-up", oidcHandler.StepUpInit)
		// Linking an SSO identity adds a way to sign in: gated like passkey
		// registration. GET /auth/oidc/login never links.
		r.With(middleware.RequireLogin, middleware.RequireLocalAuth, stepUp, session.CsrfProtection).Post("/auth/oidc/link", oidcHandler.LinkInit)
		r.With(middleware.RequireLogin, middleware.RequireLocalAuth, stepUp, session.CsrfProtection).Post("/settings/oidc/unlink", oidcHandler.Unlink)
	}

	// Passkey routes
	if passkeyHandler != nil {
		r.With(sessionStartLimiter.Middleware).Post("/passkeys/login/begin", passkeyHandler.LoginBegin)
		r.With(sessionStartLimiter.Middleware).Post("/passkeys/login/finish", passkeyHandler.LoginFinish)
		// Only /begin needs step-up. /finish is authenticated by the signed
		// WebAuthn challenge issued from the session in /begin — no additional
		// re-prompt required, and skipping it avoids a second modal when the
		// user takes longer than the grace window to complete the platform's
		// passkey ceremony.
		r.With(middleware.RequireLogin, middleware.RequireLocalAuth, stepUp, session.CsrfProtection).Post("/passkeys/register/begin", passkeyHandler.RegisterBegin)
		r.With(middleware.RequireLogin, middleware.RequireLocalAuth, session.CsrfProtection).Post("/passkeys/register/finish", passkeyHandler.RegisterFinish)
		r.With(middleware.RequireLogin, middleware.RequireLocalAuth, stepUp, session.CsrfProtection).Post("/passkeys/delete", passkeyHandler.Delete)
		r.With(middleware.RequireLogin, middleware.RequireLocalAuth, session.CsrfProtection).Post("/passkeys/rename", passkeyHandler.Rename)
		r.With(middleware.RequireLogin).Get("/passkeys/list", passkeyHandler.List)
	}

	// Non-API authenticated routes
	r.With(middleware.RequireLogin, stepUp, session.CsrfProtection).Post("/delete", authHandler.DeleteAccount)

	// Email change routes
	r.With(strictLimiter.Middleware, middleware.RequireLogin, middleware.RequireLocalAuth, stepUp, session.CsrfProtection).Post("/settings/email/request", authHandler.EmailChangeRequest)
	r.With(codeLimiter.Middleware, middleware.RequireLogin, middleware.RequireLocalAuth, session.CsrfProtection).Post("/settings/email/verify", authHandler.EmailChangeVerify)
	r.With(middleware.RequireLogin, middleware.RequireLocalAuth, session.CsrfProtection).Post("/settings/email/cancel", authHandler.EmailChangeCancel)

	// Entry routes
	entriesHandler := &handler.EntriesHandler{Pool: pool, Broker: sseBroker, Cfg: cfg, Settings: settingsCache}
	r.With(middleware.RequireLogin).Get("/api/dashboard", entriesHandler.Dashboard)
	r.With(middleware.RequireLogin, middleware.RequireLinkAuth(pool, service.ShareNutrition)).Get("/overview", entriesHandler.Overview)
	r.With(middleware.RequireLogin, middleware.RequireLinkAuth(pool, service.ShareNutrition)).Get("/entries/day", entriesHandler.DayEntries)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/entries", entriesHandler.CreateEntry)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/entries/copy", entriesHandler.CopyEntries)
	r.With(middleware.RequireLogin).Get("/entries/recent", entriesHandler.RecentFoods)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/entries/{id}/update", entriesHandler.UpdateEntry)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/entries/{id}/delete", entriesHandler.DeleteEntry)
	// Export and import both move whole-account data — gate them with step-up.
	r.With(middleware.RequireLogin, stepUp, session.CsrfProtection).Post("/settings/export", entriesHandler.Export)
	// The import takes a file up to handler.MaxImportBytes: on a slow uplink
	// that outlasts the server's 15 s ReadTimeout, so the route gets an upload
	// window of its own — after the login, step-up and CSRF checks, so only a
	// caller who may import gets it.
	r.With(middleware.RequireLogin, stepUp, session.CsrfProtection, uploadDeadline).Post("/settings/import", entriesHandler.Import)

	// Weight routes
	weightHandler := &handler.WeightHandler{Pool: pool, Broker: sseBroker}
	r.With(middleware.RequireLogin, middleware.RequireLinkAuth(pool, service.ShareWeight)).Get("/weight/day", weightHandler.WeightDay)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/weight/upsert", weightHandler.WeightUpsert)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/weight/{id}/delete", weightHandler.WeightDelete)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/weight/toggle-body-fat", weightHandler.ToggleBodyFatEnabled)

	// Plan routes (weight-loss planner)
	planHandler := &handler.PlanHandler{Pool: pool, Broker: sseBroker}
	r.With(middleware.RequireLogin).Get("/api/plan", planHandler.Get)
	r.With(middleware.RequireLogin, session.CsrfProtection).Put("/api/plan/metrics", planHandler.UpdateMetrics)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/api/plan/metrics/clear", planHandler.ClearMetrics)
	r.With(middleware.RequireLogin, session.CsrfProtection).Put("/api/plan/goal", planHandler.UpsertGoal)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/api/plan/goal/apply-budget", planHandler.ApplyBudget)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/api/plan/goal/abandon", planHandler.AbandonGoal)

	// Settings routes
	settingsHandler := &handler.SettingsHandler{Pool: pool, Broker: sseBroker, AIKeyEncryptSecret: cfg.AIKeyEncryptSecret, TrustProxy: cfg.TrustProxy}
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/settings/preferences", settingsHandler.Preferences)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/settings/macros", settingsHandler.Macros)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/settings/today-sections", settingsHandler.TodaySections)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/settings/ai", settingsHandler.AISettings)
	r.With(middleware.RequireLogin, middleware.RequireLocalAuth, stepUp, session.CsrfProtection).Post("/settings/password", settingsHandler.Password)
	r.With(middleware.RequireLogin, middleware.RequireLocalAuth, session.CsrfProtection).Post("/2fa/setup", settingsHandler.TwoFactorSetup)
	r.With(middleware.RequireLogin, middleware.RequireLocalAuth, session.CsrfProtection).Post("/2fa/cancel", settingsHandler.TwoFactorCancel)
	r.With(middleware.RequireLogin, middleware.RequireLocalAuth, stepUp, session.CsrfProtection).Post("/2fa/enable", settingsHandler.TwoFactorEnable)
	r.With(middleware.RequireLogin, middleware.RequireLocalAuth, stepUp, session.CsrfProtection).Post("/2fa/disable", settingsHandler.TwoFactorDisable)
	r.With(middleware.RequireLogin, middleware.RequireLocalAuth, stepUp, session.CsrfProtection).Post("/2fa/backup-codes", settingsHandler.RegenerateBackupCodes)

	// Link routes
	//
	// A link request answers "no account for that email" distinctly — the
	// sharing feature needs it, and registration reveals the same fact — so
	// the account-wide limiter is what stops it being an address oracle. The
	// SAME instance guards POST /api/v1/link-requests below: one budget per
	// account across both surfaces, not one each. After CSRF, so a forged
	// cross-site POST cannot spend the user's budget.
	linkRequestLimiter := middleware.NewAccountRateLimiter(cfg.RateLimitLinkRequest, time.Hour, cfg.TrustProxy)
	linksHandler := &handler.LinksHandler{Pool: pool, Broker: sseBroker}
	r.With(middleware.RequireLogin, session.CsrfProtection, linkRequestLimiter.Middleware).Post("/settings/link/request", linksHandler.LinkRequest)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/settings/link/respond", linksHandler.LinkRespond)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/settings/link/remove", linksHandler.LinkRemove)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/links/{id}/label", linksHandler.LinkLabel)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/links/{id}/shares", linksHandler.SetShares)

	// SSE endpoint
	r.With(middleware.RequireLogin).Get("/events/entries", func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetCurrentUser(r)
		if user == nil {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		sseBroker.ServeHTTP(w, r.WithContext(sse.WithUserID(r.Context(), user.ID)))
	})

	// Todo routes
	todosHandler := &handler.TodosHandler{Pool: pool, Broker: sseBroker}
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/api/todos/toggle-enabled", todosHandler.ToggleEnabled)
	r.With(middleware.RequireLogin).Get("/api/todos", todosHandler.List)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/api/todos", todosHandler.Create)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/api/todos/{id}/update", todosHandler.Update)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/api/todos/{id}/delete", todosHandler.Delete)
	r.With(middleware.RequireLogin, middleware.RequireLinkAuth(pool, service.ShareTodos)).Get("/api/todos/day", todosHandler.DayTodos)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/api/todos/{id}/toggle", todosHandler.Toggle)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/api/todos/reorder", todosHandler.Reorder)

	// Saved foods routes
	savedFoodsHandler := &handler.SavedFoodsHandler{Pool: pool, Broker: sseBroker}
	r.With(middleware.RequireLogin).Get("/api/saved-foods", savedFoodsHandler.List)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/api/saved-foods", savedFoodsHandler.Create)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/api/saved-foods/{id}/update", savedFoodsHandler.Update)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/api/saved-foods/{id}/delete", savedFoodsHandler.Delete)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/api/saved-foods/{id}/track", savedFoodsHandler.Track)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/api/entries/{id}/save-as-food", savedFoodsHandler.SaveFromEntry)

	// Notes routes
	notesHandler := &handler.NotesHandler{Pool: pool, Broker: sseBroker}
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/api/notes/toggle-enabled", notesHandler.ToggleEnabled)
	r.With(middleware.RequireLogin, middleware.RequireLinkAuth(pool, service.ShareNotes)).Get("/api/notes/day", notesHandler.Get)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/api/notes", notesHandler.Save)

	// Welcome tour
	onboardingHandler := &handler.OnboardingHandler{Pool: pool}
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/api/onboarding/complete", onboardingHandler.Complete)

	// AI estimation
	aiHandler := &handler.AIHandler{Pool: pool, Cfg: cfg, Settings: settingsCache}
	// Its own limiter, per account: sharing strictLimiter meant five photo
	// estimates used up the password-reset and email-change budget of
	// everyone behind the same address, and the reverse.
	aiEstimateLimiter := middleware.NewAccountRateLimiter(cfg.RateLimitStrict, 5*time.Minute, cfg.TrustProxy)
	// A photo of up to 10 MB (~14 MB of base64) on a slow uplink outlasts the
	// server's 15 s ReadTimeout; uploadDeadline gives the route its own window.
	r.With(middleware.RequireLogin, aiEstimateLimiter.Middleware, session.CsrfProtection, uploadDeadline).Post("/api/ai/estimate", aiHandler.Estimate)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/api/ai/consent", entriesHandler.AIPhotoConsent)
	warnUncappedAIKey(ctx, cfg, settingsCache)

	// Personal access token management. Session-authenticated, NOT part of
	// /api/v1: a token must never be able to mint another token, or one leaked
	// read-only token could be escalated into a permanent full-scope one.
	// Minting is step-up gated like every other credential change; revoking
	// deliberately is not, so the kill switch is always one click away.
	apiTokensHandler := &handler.APITokensHandler{Pool: pool, TrustProxy: cfg.TrustProxy}
	r.With(middleware.RequireLogin).Get("/api/tokens", apiTokensHandler.List)
	r.With(middleware.RequireLogin, stepUp, session.CsrfProtection).Post("/api/tokens", apiTokensHandler.Create)
	r.With(middleware.RequireLogin, session.CsrfProtection).Post("/api/tokens/{id}/delete", apiTokensHandler.Revoke)

	// Public API v1 — bearer-token authenticated, RFC 9457 errors, described by
	// GET /api/v1/openapi.json. Mounted as a self-contained sub-router so the
	// whole surface has exactly one definition (see handler.MountAPIV1), which
	// is what the route-parity test checks the OpenAPI document against.
	//
	// apiV1Limiter is per-IP and separate from the auth limiters: API clients
	// make far more requests than a login form, but still need a ceiling.
	// Two limiters, deliberately. The per-IP one is the outer guard: it is the
	// only thing that can throttle an unauthenticated flood, since there is no
	// token to bucket by until the request has been authenticated. The
	// per-token one sits inside the sub-router, below RequireAPIToken, and is
	// the limit that actually matters for a legitimate client — everyone behind
	// one CGNAT would otherwise share a single bucket.
	// The barcode and AI handlers are the app's own, injected rather than
	// reimplemented: one lookup path, one billing path, no chance of the API
	// and the UI disagreeing. Whether each is on is decided per request
	// (BarcodeEnabled, AIAvailable) from the same functions the session route
	// and the dashboard use, so the admin panel's hot settings reach every
	// surface without a restart; when off, the v1 routes answer 404
	// feature-disabled.
	barcodeLookup := handler.Barcode(cfg, pool)
	v1Handler := &handler.V1Handler{
		Pool:           pool,
		Broker:         sseBroker,
		BuildVersion:   cfg.BuildVersion,
		BaseURL:        cfg.BaseURL,
		Barcode:        barcodeLookup,
		BarcodeEnabled: handler.BarcodeEnabledFunc(settingsCache),
		AIEstimate:     aiHandler.Estimate,
		AIAvailable:    handler.AIAvailableFunc(settingsCache, cfg.AIKeyEncryptSecret),
		AIUsage:        entriesHandler.AIUsageV1,
		AIProvider:     entriesHandler.AIProviderKey,
		TokenLimiter:   middleware.NewTokenRateLimiter(cfg.RateLimitAPIToken, time.Minute, cfg.TrustProxy),
		// Injecting the handlers without the limiters that guard them made the
		// API the cheap path to the expensive operations: RATE_LIMIT_API_TOKEN
		// (60/min) against 5 per 5 minutes for an estimate and 30/min for a
		// lookup on the session routes. These restore the app's own ceilings,
		// bucketed per account rather than per token — tokens are free to mint,
		// so a per-token budget is a per-token budget times MaxTokensPerUser.
		AILimiter:          middleware.NewUserRateLimiter(cfg.RateLimitStrict, 5*time.Minute, cfg.TrustProxy),
		BarcodeLimiter:     middleware.NewUserRateLimiter(cfg.RateLimitBarcode, time.Minute, cfg.TrustProxy),
		LinkRequestLimiter: linkRequestLimiter, // shared with /settings/link/request
	}
	apiV1IPLimiter := middleware.NewProblemRateLimiter(cfg.RateLimitAPI, time.Minute, cfg.TrustProxy)
	r.With(apiV1IPLimiter.Middleware).Mount("/api/v1", v1Handler.MountAPIV1(pool))

	// MCP (Model Context Protocol) for AI assistants: a thin adapter whose
	// every tool call goes through the /api/v1 route table above with the
	// caller's own bearer token, so it has v1's auth, scopes, per-token limit
	// and idempotency by construction (handler.MCPHandler). Same per-IP
	// limiter instance as /api/v1: one budget across both surfaces. No token
	// management here either — tokens cannot mint tokens.
	r.With(apiV1IPLimiter.Middleware).Handle("/api/mcp", v1Handler.MCPHandler(pool))

	// Barcode. Always mounted: RequireBarcode reads ENABLE_BARCODE / the admin
	// panel's enable_barcode per request (a hot setting), ahead of the limiter.
	r.With(middleware.RequireLogin, handler.RequireBarcode(settingsCache), barcodeLimiter.Middleware).
		Get("/api/barcode/{code}", barcodeLookup)

	// Admin routes
	adminHandler := &handler.AdminHandler{Pool: pool, Settings: settingsCache, Cfg: cfg, Email: emailService, Broker: sseBroker}
	r.With(middleware.RequireLogin, middleware.RequireAdmin(cfg.AdminEmail), session.CsrfProtection).Post("/admin/settings", adminHandler.UpdateSettings)
	// Deleting another account is irreversible, so it needs a fresh step-up
	// like the user's own /delete. Settings and invite changes are reversible
	// and audited, and stay on login + admin + CSRF.
	r.With(middleware.RequireLogin, middleware.RequireAdmin(cfg.AdminEmail), stepUp, session.CsrfProtection).Post("/admin/users/{id}/delete", adminHandler.DeleteUser)
	r.With(middleware.RequireLogin, middleware.RequireAdmin(cfg.AdminEmail), session.CsrfProtection).Post("/admin/invites", adminHandler.CreateInvite)
	r.With(middleware.RequireLogin, middleware.RequireAdmin(cfg.AdminEmail)).Get("/admin/invites", adminHandler.ListInvites)
	r.With(middleware.RequireLogin, middleware.RequireAdmin(cfg.AdminEmail), session.CsrfProtection).Post("/admin/invites/{id}/delete", adminHandler.DeleteInvite)

	// Periodic cleanup
	go func() {
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				handler.CleanExpiredTokens(pool, sseBroker)
				handler.CleanExpiredIdempotencyKeys(pool)
				handler.CleanExpiredOIDCAppCodes(pool)
			}
		}
	}()

	// SPA fallback — serve React client and public assets (must be last)
	clientDist := "client/dist"
	if info, err := os.Stat(clientDist); err == nil && info.IsDir() {
		spaHandler := spaFallback(clientDist, "public")
		// gzip/deflate the static bundle: the main JS chunk ships ~192 KB
		// instead of ~667 KB. Scoped to the file server only — chi's Compress
		// picks encodings off Accept-Encoding and gates on the response
		// Content-Type. Called with no explicit type list so it uses chi's
		// defaults, which cover text/html, text/css, text/javascript (Go's mime
		// type for .js), application/json and image/svg+xml. It never wraps the
		// streaming SSE handler, which is registered as its own /events/ route.
		r.Handle("/*", chimw.Compress(5)(spaHandler))
	}

	// Opt-in profiling on its own loopback-only listener (off by default).
	startPprof(ctx, cfg.PprofAddr)

	// Start server with BaseContext for clean shutdown propagation
	srv := newHTTPServer(ctx, ":"+cfg.Port, r)

	go func() {
		slog.Info("server started", "port", cfg.Port, "version", cfg.BuildVersion)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("server error", "error", err)
			os.Exit(1)
		}
	}()

	// Wait for shutdown signal
	<-ctx.Done()
	stop()
	slog.Info("shutting down gracefully")
	handler.MarkShuttingDown()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Error("server shutdown error", "error", err)
	}

	pool.Close()
	slog.Info("shutdown complete")
}

// newRouter returns the root router with headAsGet installed first, so every
// GET route also answers HEAD. It must be registered before any route, which is
// why it lives here and not among the r.Use calls in main.
// Server-wide timeouts. They are the default for every route; the upload
// routes extend theirs per request (middleware.UploadDeadline).
const (
	// serverReadHeaderTimeout bounds the request line and headers: the
	// slowloris guard, and the only limit before the router runs.
	serverReadHeaderTimeout = 10 * time.Second
	// serverReadTimeout bounds the whole request, body included, counted from
	// its first byte. Ample for any JSON body; too short for a photo or a
	// backup file on a slow uplink, which is why those routes extend it.
	serverReadTimeout = 15 * time.Second
	// serverWriteTimeout is an absolute per-response write deadline, armed
	// when the headers have been read. The SSE handler clears it for its own
	// connection (via http.ResponseController) so long-lived streams are not
	// force-closed.
	serverWriteTimeout = 60 * time.Second
	serverIdleTimeout  = 60 * time.Second
)

// newHTTPServer builds the app's http.Server. ctx becomes every request's
// base context, so shutdown cancels in-flight work.
func newHTTPServer(ctx context.Context, addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: serverReadHeaderTimeout,
		ReadTimeout:       serverReadTimeout,
		WriteTimeout:      serverWriteTimeout,
		IdleTimeout:       serverIdleTimeout,
		BaseContext: func(_ net.Listener) context.Context {
			return ctx
		},
	}
}

func newRouter() *chi.Mux {
	r := chi.NewRouter()
	r.Use(headAsGet)
	return r
}

// headAsGet routes a HEAD request through the GET route table. net/http drops
// the body of a HEAD response, so every GET handler already answers HEAD
// correctly once it is reached. chi's own GetHead middleware is not enough
// here: it only switches when no route matches HEAD, and the SPA catch-all
// r.Handle("/*") matches every method, so HEAD /robots.txt would land in the
// SPA fallback and 404. The request's own Method stays HEAD, so handlers (and
// spaFallback) still see it.
func headAsGet(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			if rctx := chi.RouteContext(r.Context()); rctx != nil {
				rctx.RouteMethod = http.MethodGet
			}
		}
		next.ServeHTTP(w, r)
	})
}

// warnUncappedAIKey logs once at startup when the operator has supplied a
// global AI key but no daily limit.
//
// That combination is an open tab at the provider: the global key takes
// precedence over every user's personal one, so each account on the server
// spends the operator's money, and nothing bounds the total. The rate limiters
// cap the burst, not the day. AI_DAILY_LIMIT is unset by default (the Helm
// chart sets 10; docker-compose and bare deployments get nothing), so the
// people affected are exactly the ones who never chose this.
//
// Resolved the same way handler.AIHandler resolves it — env overriding the
// admin-panel setting — so the warning cannot disagree with what is enforced.
func warnUncappedAIKey(ctx context.Context, cfg *config.Config, settings *database.SettingsCache) {
	key := settings.GetEffectiveSetting(ctx, "ai_key", cfg.AIKey)
	if key.Value == nil || *key.Value == "" {
		return
	}
	limit := settings.GetEffectiveSetting(ctx, "ai_daily_limit", os.Getenv("AI_DAILY_LIMIT"))
	if limit.Value != nil {
		if n, err := strconv.Atoi(*limit.Value); err == nil && n > 0 {
			return
		}
	}
	slog.Warn("global AI key configured with no daily limit: every account can spend the operator's AI budget without a cap — set AI_DAILY_LIMIT, or ai_daily_limit in the admin panel",
		"ai_key_source", key.Source)
}

// applyAdminSettings overlays the restart-tier admin settings stored in the
// database onto the environment (env wins, the row is the fallback) and
// returns the config rebuilt from it (handler.ReloadConfig also re-reads the
// step-up TTL). On any failure it keeps the
// env-only config it was given: a missing overlay must not stop the server.
func applyAdminSettings(ctx context.Context, pool *pgxpool.Pool, cfg *config.Config) *config.Config {
	applied, err := handler.ApplyAdminSettingsToEnv(ctx, pool)
	if err != nil {
		slog.Error("reading admin settings failed; using environment only", "error", err)
		return cfg
	}
	if len(applied) == 0 {
		return cfg
	}
	reloaded, err := handler.ReloadConfig(cfg)
	if err != nil {
		slog.Error("config reload with admin settings failed; using environment only", "error", err)
		return cfg
	}
	slog.Info("admin settings applied from the database", "keys", applied)
	return reloaded
}

// secureStoredAIKeys encrypts personal AI keys an older version stored in
// plaintext (it did so whenever AI_KEY_ENCRYPTION_SECRET was unset), and
// warns when the secret is missing or malformed: without it personal keys
// cannot be saved at all. A failure here is logged, never fatal.
func secureStoredAIKeys(ctx context.Context, pool *pgxpool.Pool, secret string) {
	if secret != "" && !service.ValidAIKeySecret(secret) {
		slog.Warn("AI_KEY_ENCRYPTION_SECRET is not 64 hex characters (generate one with `openssl rand -hex 32`); personal AI keys cannot be saved")
	}
	encrypted, remaining, err := service.EncryptPlaintextAIKeys(ctx, pool, secret)
	if err != nil {
		slog.Error("encrypting plaintext personal AI keys failed", "error", err)
		return
	}
	if encrypted > 0 {
		slog.Info("encrypted personal AI keys that were stored in plaintext", "count", encrypted)
	}
	if remaining > 0 {
		slog.Warn("personal AI keys are stored in plaintext and unusable until AI_KEY_ENCRYPTION_SECRET is set; they are encrypted on the next start with a valid secret", "count", remaining)
	}
}

// spaFallback serves static files from the client dist directory and public directory,
// falling back to index.html for SPA routing.
func spaFallback(clientDir, publicDir string) http.Handler {
	clientFS := os.DirFS(clientDir)
	clientFileServer := http.FileServer(http.FS(clientFS))

	var publicFS fs.FS
	if info, err := os.Stat(publicDir); err == nil && info.IsDir() {
		publicFS = os.DirFS(publicDir)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/events/") {
			http.NotFound(w, r)
			return
		}
		// HEAD is GET without a body: uptime monitors, link checkers and CDNs
		// probe with it, and http.ServeFile / http.FileServer already answer it
		// correctly. Anything else (POST, PUT, ...) has no static meaning here.
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.NotFound(w, r)
			return
		}

		path := strings.TrimPrefix(r.URL.Path, "/")
		if path == "" {
			path = "index.html"
		}

		// Check public/ directory first (logos, favicons)
		if publicFS != nil {
			if _, err := fs.Stat(publicFS, path); err == nil {
				w.Header().Set("Cache-Control", "public, max-age=604800")
				http.ServeFile(w, r, filepath.Join(publicDir, path))
				return
			}
		}

		// Check client/dist/ (built React assets)
		if _, err := fs.Stat(clientFS, path); err == nil {
			if strings.HasPrefix(path, "assets/") {
				// Vite fingerprints every file it emits under assets/, so a changed
				// build receives a different URL and these responses are safe to
				// cache for a year.
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else if path == "index.html" {
				w.Header().Set("Cache-Control", "no-cache")
			}
			clientFileServer.ServeHTTP(w, r)
			return
		}

		// A build asset that isn't here is gone, not a client route. Falling back
		// to index.html would answer a dynamic import with HTML and a 200, which
		// the browser reports as "Failed to fetch dynamically imported module" —
		// the real cause (a tab holding an index.html from a previous deploy that
		// references a since-replaced chunk) stays invisible. 404 says so plainly
		// and lets the client recover.
		//
		// The same holds for any other missing file (a path with an extension,
		// such as a removed /og-image.jpg or /sitemap.xml): no client route has
		// one, so the SPA shell with a 200 would only disguise the miss.
		if strings.HasPrefix(path, "assets/") || filepath.Ext(path) != "" {
			http.NotFound(w, r)
			return
		}

		// SPA fallback: serve index.html (must revalidate so clients pick up new asset hashes after deploys)
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFile(w, r, filepath.Join(clientDir, "index.html"))
	})
}
