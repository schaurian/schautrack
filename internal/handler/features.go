package handler

import (
	"context"
	"fmt"
	"net/http"
	"os"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/model"
	"schautrack/internal/service"
)

// The two optional features an operator can switch off — barcode lookup and
// AI photo estimates — are decided per request, from one function each, by
// every surface that exposes them: the session route, the v1 route, the v1
// /me flags and the dashboard flags. Deciding them at boot (as the barcode
// routes once were, from ENABLE_BARCODE alone) let the admin-panel switch,
// a hot setting, hide the button while both endpoints kept serving.

// barcodeEnabled reports whether barcode lookup is on: ENABLE_BARCODE when
// set, else the admin panel's enable_barcode, else on. A nil cache (unit
// tests) reads the environment only.
func barcodeEnabled(ctx context.Context, settings *database.SettingsCache) bool {
	env := os.Getenv("ENABLE_BARCODE")
	var value *string
	if settings != nil {
		value = settings.GetEffectiveSetting(ctx, "enable_barcode", env).Value
	} else if env != "" {
		value = &env
	}
	if value == nil {
		return true // default enabled
	}
	return !config.IsFalse(*value)
}

// BarcodeEnabledFunc is barcodeEnabled bound to settings, for
// V1Handler.BarcodeEnabled.
func BarcodeEnabledFunc(settings *database.SettingsCache) func(context.Context) bool {
	return func(ctx context.Context) bool { return barcodeEnabled(ctx, settings) }
}

// RequireBarcode guards the session route GET /api/barcode/{code}. It keeps
// the session surface's legacy error shape ({"ok": false, "error": ...}); the
// v1 route answers a problem detail instead (V1Handler.requireBarcode).
func RequireBarcode(settings *database.SettingsCache) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !barcodeEnabled(r.Context(), settings) {
				ErrorJSON(w, http.StatusNotFound, "Barcode lookup is disabled on this server.")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// userAISetup is what an AI estimate for one account would run on.
type userAISetup struct {
	Provider string
	resolvedAIConfig
}

// resolveUserAI decides whether user can run an AI estimate, and with what.
// It is the precondition half of AIHandler.Estimate, lifted out so that the
// endpoint, the v1 gate, /me's server.features.ai_estimate and the
// dashboard's hasAiEnabled all answer from one place. problem is "" when the
// estimate can run; otherwise it is the message the session route has always
// answered 400 with (the client maps those strings, so they must not change).
//
// Order and rules match the handler as it stood: the operator's provider wins
// over the user's preference; a global key wins over a personal one, which is
// only decrypted when no global key exists (resolveAIConfig); openai, claude
// and gemini need a key and a model; ollama needs an endpoint and no key.
func resolveUserAI(ctx context.Context, settings *database.SettingsCache, encryptSecret string, user *model.User) (setup userAISetup, problem string) {
	get := func(key, env string) string {
		if settings == nil {
			return os.Getenv(env)
		}
		return settingValue(settings.GetEffectiveSetting(ctx, key, os.Getenv(env)))
	}

	provider := get("ai_provider", "AI_PROVIDER")
	if provider == "" && user.PreferredAIProvider != nil {
		provider = *user.PreferredAIProvider
	}
	if provider == "" {
		return setup, "No AI provider configured."
	}
	if provider != "openai" && provider != "claude" && provider != "gemini" && provider != "ollama" {
		return setup, "Invalid provider"
	}

	globalKey := get("ai_key", "AI_KEY")
	var userKey string
	if globalKey == "" && user.AIKey != nil && *user.AIKey != "" {
		userKey = service.DecryptApiKey(*user.AIKey, encryptSecret)
	}
	cfg := resolveAIConfig(aiConfigInputs{
		GlobalKey:      globalKey,
		GlobalEndpoint: get("ai_endpoint", "AI_ENDPOINT"),
		GlobalModel:    get("ai_model", "AI_MODEL"),
		UserKey:        userKey,
		UserModel:      derefString(user.AIModel),
	})

	if provider == "ollama" {
		if cfg.Endpoint == "" {
			return setup, "Ollama requires AI_ENDPOINT to be configured."
		}
		if cfg.APIKey == "" {
			cfg.APIKey = "ollama"
			cfg.UsingGlobalKey = true
		}
	} else {
		if cfg.APIKey == "" {
			return setup, fmt.Sprintf("%s requires an API key.", provider)
		}
		if cfg.Model == "" {
			return setup, fmt.Sprintf("%s requires AI_MODEL to be configured.", provider)
		}
	}
	return userAISetup{Provider: provider, resolvedAIConfig: cfg}, ""
}

// AIAvailableFunc reports per account whether an AI estimate can run, for
// V1Handler.AIAvailable.
func AIAvailableFunc(settings *database.SettingsCache, encryptSecret string) func(*http.Request, *model.User) bool {
	return func(r *http.Request, user *model.User) bool {
		_, problem := resolveUserAI(r.Context(), settings, encryptSecret, user)
		return problem == ""
	}
}
