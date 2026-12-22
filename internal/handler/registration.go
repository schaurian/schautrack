package handler

import (
	"context"
	"log/slog"
	"strings"
	"sync"

	"schautrack/internal/config"
	"schautrack/internal/database"
)

// Registration modes returned by registrationMode.
const (
	regModeOpen   = "open"   // anyone may register, no invite required
	regModeInvite = "invite" // registration allowed only with a valid invite code
	regModeClosed = "closed" // registration fully disabled
)

// registrationMode normalizes the raw enable_registration setting value into
// one of three canonical modes. "invite" gates on an invite code. "closed"
// (the mode's own name) and every spelling config.IsFalse reads as off —
// false, 0, no, off, disabled — disable sign-up; before, only "false" did, so
// ENABLE_REGISTRATION=closed opened registration to everyone. "", "open",
// "true", "1", "yes" and "on" are open. Anything else is still open, for
// compatibility, but logged once per value so the typo is visible.
func registrationMode(value string) string {
	v := strings.ToLower(strings.TrimSpace(value))
	switch {
	case v == "invite":
		return regModeInvite
	case v == "closed" || config.IsFalse(v):
		return regModeClosed
	case v == "" || v == "open" || v == "true" || v == "1" || v == "yes" || v == "on":
		return regModeOpen
	}
	if _, seen := warnedRegistrationValues.LoadOrStore(v, true); !seen {
		slog.Warn("unrecognised enable_registration value; treating it as open registration",
			"value", value, "valid", "open, invite, closed (or false)")
	}
	return regModeOpen
}

// warnedRegistrationValues holds the unrecognised enable_registration values
// already logged, so a misconfigured instance warns once, not per request.
var warnedRegistrationValues sync.Map

// effectiveRegistrationMode resolves the active registration mode from the
// admin settings cache (env var → DB → default), normalised via
// registrationMode. This is the single source of truth used by every code
// path that gates sign-up (credential registration, the registration-info
// endpoint, and OIDC auto-provisioning).
func effectiveRegistrationMode(ctx context.Context, settings *database.SettingsCache, cfg *config.Config) string {
	result := settings.GetEffectiveSetting(ctx, "enable_registration", cfg.EnableRegistration)
	val := ""
	if result.Value != nil {
		val = *result.Value
	}
	return registrationMode(val)
}
