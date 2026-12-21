package handler

import (
	"context"
	"log/slog"
	"os"
	"sync"

	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/config"
	"schautrack/internal/session"
)

// Restart-tier admin settings are read once, at startup, by config.Load (and
// session.StepUpTTL): the rate limiters, the OIDC provider, the WebAuthn
// relying party and the mailer are all built from the config before the first
// request. They used to be read from the environment only, so a value saved in
// /admin was stored, shown back as effective, and never used — an admin who
// set trust_proxy=false on a directly exposed instance still had the rate
// limiters keyed on a client-supplied X-Forwarded-For.
//
// ApplyAdminSettingsToEnv closes that gap with the same precedence
// SettingsCache.GetEffectiveSetting uses for the hot settings: a non-empty
// environment variable wins, and the admin_settings row is the fallback. It
// exports each stored restart-tier value whose variable is unset into the
// process environment, so the caller can run config.Load again and get every
// parser, default and derived field exactly as if the operator had set the
// variable. Hot settings are never exported: they are read per request through
// GetEffectiveSetting, and an exported value would shadow later edits.

// dbOverlaid records the keys whose environment variable was filled from the
// database, so the admin panel can still tell an operator-set variable (locked,
// source "env") from one this process exported itself (editable, source "db").
var (
	dbOverlaidMu sync.RWMutex
	dbOverlaid   = map[string]bool{}
)

// ApplyAdminSettingsToEnv reads every stored admin setting and exports the
// restart-tier ones whose environment variable is empty. It returns the keys
// it exported. Call it once at startup, after migrations and before
// config.Load is used to build anything.
func ApplyAdminSettingsToEnv(ctx context.Context, pool *pgxpool.Pool) ([]string, error) {
	rows, err := pool.Query(ctx, `SELECT key, value FROM admin_settings WHERE value IS NOT NULL AND value <> ''`)
	if err != nil {
		return nil, err
	}
	stored := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			rows.Close()
			return nil, err
		}
		stored[k] = v
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return applyStoredSettings(stored, os.Getenv, os.Setenv), nil
}

// applyStoredSettings is the decision half of ApplyAdminSettingsToEnv, split
// out so it is testable without a database or the real environment.
func applyStoredSettings(stored map[string]string, getenv func(string) string, setenv func(string, string) error) []string {
	var applied []string
	for i := range adminSettings {
		s := &adminSettings[i]
		if s.Tier != "restart" {
			continue
		}
		v := stored[s.Key]
		if v == "" || getenv(s.Env) != "" {
			continue
		}
		// Every save is validated, but a row can predate its validator. A
		// value the admin panel would refuse today must not reach the config.
		if s.Validate != nil {
			if err := s.Validate(v); err != nil {
				slog.Warn("ignoring invalid stored admin setting", "key", s.Key, "error", err)
				continue
			}
		}
		if err := setenv(s.Env, v); err != nil {
			slog.Warn("could not apply stored admin setting", "key", s.Key, "error", err)
			continue
		}
		dbOverlaidMu.Lock()
		dbOverlaid[s.Key] = true
		dbOverlaidMu.Unlock()
		applied = append(applied, s.Key)
	}
	return applied
}

// ReloadConfig rebuilds the config from the environment after
// ApplyAdminSettingsToEnv, keeping prev's build version, and re-reads
// session.StepUpTTL, which that package parses from STEP_UP_TTL at init.
func ReloadConfig(prev *config.Config) (*config.Config, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}
	cfg.BuildVersion = prev.BuildVersion
	session.StepUpTTL = session.ParseStepUpTTL(os.Getenv("STEP_UP_TTL"))
	return cfg, nil
}

// operatorEnv is the value the operator put in the setting's environment
// variable, or "" when the variable is unset or was exported from the
// database by ApplyAdminSettingsToEnv. Use it wherever the admin panel decides
// whether a setting is env-controlled.
func operatorEnv(s *AdminSetting) string {
	dbOverlaidMu.RLock()
	overlaid := dbOverlaid[s.Key]
	dbOverlaidMu.RUnlock()
	if overlaid {
		return ""
	}
	return os.Getenv(s.Env)
}
