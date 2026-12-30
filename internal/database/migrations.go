package database

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func withTransaction(ctx context.Context, pool *pgxpool.Pool, fn func(tx pgx.Tx) error) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func ensureBaseSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS users (
				id SERIAL PRIMARY KEY,
				email TEXT NOT NULL UNIQUE,
				password_hash TEXT NOT NULL,
				daily_goal INTEGER,
				totp_secret TEXT,
				totp_enabled BOOLEAN DEFAULT FALSE,
				email_verified BOOLEAN DEFAULT FALSE,
				created_at TIMESTAMPTZ DEFAULT NOW()
			)`)
		if err != nil {
			return err
		}

		_, err = tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS calorie_entries (
				id SERIAL PRIMARY KEY,
				user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				entry_date DATE NOT NULL DEFAULT CURRENT_DATE,
				amount INTEGER NOT NULL,
				entry_name TEXT,
				created_at TIMESTAMPTZ DEFAULT NOW()
			)`)
		if err != nil {
			return err
		}

		_, err = tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS "session" (
				"sid" VARCHAR NOT NULL,
				"sess" JSON NOT NULL,
				"expire" TIMESTAMPTZ(6) NOT NULL,
				CONSTRAINT "session_pkey" PRIMARY KEY ("sid")
			)`)
		if err != nil {
			return err
		}
		return createIndexes(ctx, tx, `CREATE INDEX IF NOT EXISTS "IDX_session_expire" ON "session" ("expire")`)
	})
}

// ensureSessionExpireTimestamptz converts "session".expire from TIMESTAMP
// (without time zone) to TIMESTAMPTZ on databases created before it was one.
//
// As a bare TIMESTAMP the column held a wall-clock time with no zone, and both
// ends read it in their own: pgx wrote the process's local time, and the prune
// compared it with NOW() rendered in the DB session's TimeZone. Under a
// non-UTC TZ on either side, a fresh 15-minute session read as expired or was
// pruned at the next tick. A TIMESTAMPTZ is an instant, so both sides agree.
//
// Existing rows were written by a UTC process (the image sets no TZ), so their
// wall-clock values are read AS UTC: "expire AT TIME ZONE 'UTC'" does that
// regardless of the migrating session's TimeZone. Only a column that is still
// a plain TIMESTAMP is altered (the rewrite takes ACCESS EXCLUSIVE), so every
// later boot costs one catalog lookup.
func ensureSessionExpireTimestamptz(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		return execIf(ctx, tx, `
			SELECT EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = current_schema() AND table_name = 'session'
					AND column_name = 'expire' AND data_type = 'timestamp without time zone'
			)`, `
			ALTER TABLE "session"
				ALTER COLUMN "expire" TYPE TIMESTAMPTZ(6) USING "expire" AT TIME ZONE 'UTC'`)
	})
}

func ensureAccountLinksSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS account_links (
				id SERIAL PRIMARY KEY,
				requester_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				target_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				status TEXT NOT NULL CHECK (status IN ('pending', 'accepted')),
				created_at TIMESTAMPTZ DEFAULT NOW(),
				updated_at TIMESTAMPTZ DEFAULT NOW(),
				CONSTRAINT account_links_not_self CHECK (requester_id <> target_id)
			)`)
		if err != nil {
			return err
		}
		if err := addColumns(ctx, tx, "account_links",
			"label TEXT",
			"requester_label TEXT",
			"target_label TEXT",
			"requester_shares JSONB NOT NULL DEFAULT '{}'::jsonb",
			"target_shares    JSONB NOT NULL DEFAULT '{}'::jsonb"); err != nil {
			return err
		}
		if err := createIndexes(ctx, tx,
			`CREATE UNIQUE INDEX IF NOT EXISTS account_links_pair_idx
				ON account_links (LEAST(requester_id, target_id), GREATEST(requester_id, target_id))`,
			`CREATE INDEX IF NOT EXISTS account_links_requester_idx ON account_links (requester_id)`,
			`CREATE INDEX IF NOT EXISTS account_links_target_idx ON account_links (target_id)`,
			`CREATE INDEX IF NOT EXISTS account_links_status_idx ON account_links (status)`); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			UPDATE account_links
				SET requester_label = COALESCE(requester_label, label),
					target_label = COALESCE(target_label, label)
				WHERE (requester_label IS NULL OR target_label IS NULL) AND label IS NOT NULL`)
		return err
	})
}

func ensureWeightEntriesSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS weight_entries (
				id SERIAL PRIMARY KEY,
				user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				entry_date DATE NOT NULL,
				weight NUMERIC(6, 2) NOT NULL,
				created_at TIMESTAMPTZ DEFAULT NOW(),
				updated_at TIMESTAMPTZ DEFAULT NOW(),
				CONSTRAINT weight_entries_positive CHECK (weight > 0)
			)`)
		if err != nil {
			return err
		}
		return createIndexes(ctx, tx,
			`CREATE UNIQUE INDEX IF NOT EXISTS weight_unique_per_day_idx ON weight_entries (user_id, entry_date)`)
	})
}

func ensureUserPrefsSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		if err := addColumns(ctx, tx, "users",
			"timezone TEXT",
			"weight_unit TEXT",
			"timezone_manual BOOLEAN DEFAULT FALSE",
			"language TEXT"); err != nil {
			return err
		}
		if err := execIf(ctx, tx, `
			SELECT NOT EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = current_schema() AND table_name = 'users'
					AND column_name = 'weight_unit' AND column_default = '''kg''::text'
			)`, `ALTER TABLE users ALTER COLUMN weight_unit SET DEFAULT 'kg'`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE users SET weight_unit = 'kg' WHERE weight_unit IS NULL`)
		return err
	})
}

func ensureCalorieEntriesSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		if err := addColumns(ctx, tx, "calorie_entries",
			"entry_name TEXT",
			"created_at TIMESTAMPTZ NOT NULL DEFAULT now()"); err != nil {
			return err
		}
		// The (user_id, entry_date) index is calorie_entries_user_date_totals_idx,
		// built concurrently by ensureHotPathIndexes; this step used to create
		// calorie_entries_user_date_idx, which that one replaces.
		amount := struct{ name, col string }{"calorie_entries_amount_range", "amount"}
		if err := clampBeforeConstraint(ctx, tx, "calorie_entries", amount.name, amount.col, -9999, 9999); err != nil {
			return err
		}
		return addConstraint(ctx, tx, "calorie_entries", amount.name,
			"CHECK (amount >= -9999 AND amount <= 9999)")
	})
}

func ensurePasswordResetSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS password_reset_tokens (
				id SERIAL PRIMARY KEY,
				user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				token TEXT NOT NULL,
				expires_at TIMESTAMPTZ NOT NULL,
				used BOOLEAN DEFAULT FALSE,
				created_at TIMESTAMPTZ DEFAULT NOW()
			)`)
		if err != nil {
			return err
		}
		err = createIndexes(ctx, tx,
			`CREATE INDEX IF NOT EXISTS password_reset_tokens_user_idx ON password_reset_tokens (user_id)`,
			`CREATE INDEX IF NOT EXISTS password_reset_tokens_expires_idx ON password_reset_tokens (expires_at)`,
			`CREATE UNIQUE INDEX IF NOT EXISTS password_reset_tokens_token_idx ON password_reset_tokens (token)`)
		return err
	})
}

func ensureEmailVerificationSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		err := addColumns(ctx, tx, "users",
			"created_at TIMESTAMPTZ DEFAULT NOW()",
			"email_verified BOOLEAN DEFAULT FALSE")
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS email_verification_tokens (
				id SERIAL PRIMARY KEY,
				user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				token TEXT NOT NULL,
				expires_at TIMESTAMPTZ NOT NULL,
				used BOOLEAN DEFAULT FALSE,
				created_at TIMESTAMPTZ DEFAULT NOW()
			)`)
		if err != nil {
			return err
		}
		err = createIndexes(ctx, tx,
			`CREATE INDEX IF NOT EXISTS email_verification_tokens_user_idx ON email_verification_tokens (user_id)`,
			`CREATE INDEX IF NOT EXISTS email_verification_tokens_expires_idx ON email_verification_tokens (expires_at)`,
			`CREATE UNIQUE INDEX IF NOT EXISTS email_verification_tokens_token_idx ON email_verification_tokens (token)`)
		if err != nil {
			return err
		}
		err = addColumns(ctx, tx, "email_verification_tokens", "new_email TEXT")
		if err != nil {
			return err
		}

		// One-time DATA backfill: grandfather in existing users that predate
		// email verification (they have no pending token). This MUST run at most
		// once — re-running it on every boot flips email_verified=TRUE for any
		// user whose only tokens have since expired or been cleaned up by the
		// 15-min sweep, silently verifying emails nobody confirmed (an email-
		// verification bypass). A persistent marker row guards it. The DDL above
		// still runs every boot; only this UPDATE is gated.
		//
		// schema_data_migrations is created and read only here; migrations run
		// sequentially under the migration advisory lock, so there is no
		// concurrent-CREATE race.
		_, err = tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS schema_data_migrations (
				name TEXT PRIMARY KEY,
				applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
			)`)
		if err != nil {
			return err
		}
		var backfillDone bool
		err = tx.QueryRow(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM schema_data_migrations WHERE name = 'email_verified_backfill'
			)`).Scan(&backfillDone)
		if err != nil {
			return err
		}
		if backfillDone {
			return nil
		}
		_, err = tx.Exec(ctx, `
			UPDATE users SET email_verified = TRUE
			WHERE email_verified = FALSE
				AND id NOT IN (
					SELECT DISTINCT user_id FROM email_verification_tokens
					WHERE used = FALSE AND expires_at > NOW()
				)`)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO schema_data_migrations (name) VALUES ('email_verified_backfill')
			ON CONFLICT (name) DO NOTHING`)
		return err
	})
}

func ensureAdminSettingsSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS admin_settings (
				key TEXT PRIMARY KEY,
				value TEXT,
				updated_at TIMESTAMPTZ DEFAULT NOW()
			)`)
		if err != nil {
			return err
		}
		// Migrate registration_mode → enable_registration
		_, err = tx.Exec(ctx, `
			INSERT INTO admin_settings (key, value, updated_at)
			SELECT 'enable_registration',
				CASE WHEN value = 'invite' THEN 'false' ELSE 'true' END,
				updated_at
			FROM admin_settings WHERE key = 'registration_mode'
			ON CONFLICT (key) DO NOTHING`)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM admin_settings WHERE key = 'registration_mode'`)
		return err
	})
}

func ensureAIKeysSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		// Whether ai_key predates this run. The column and the backfill below
		// have always been added together, so an existing column means the
		// backfill already ran on the boot that created it.
		var aiKeyExisted bool
		err := tx.QueryRow(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'ai_key'
			)`).Scan(&aiKeyExisted)
		if err != nil {
			return err
		}
		err = addColumns(ctx, tx, "users",
			"openai_api_key TEXT",
			"claude_api_key TEXT",
			"preferred_ai_provider TEXT DEFAULT 'openai'",
			"ai_key TEXT",
			"ai_endpoint TEXT",
			"ai_model TEXT",
			"ai_daily_limit INTEGER",
			"ai_key_last4 TEXT")
		if err != nil {
			return err
		}
		// One-time DATA backfill of the pre-2026-02 per-provider keys into
		// ai_key, run only by the boot that creates the column (the pattern
		// ensureOnboardingSchema uses). It used to run on every boot, so a key
		// the user had removed (ai_key = NULL) was copied back from the legacy
		// column at the next restart: still used and billed, but invisible in
		// Settings because ai_key_last4 stays NULL. The legacy columns are
		// kept; nothing reads or writes them any more.
		if aiKeyExisted {
			return nil
		}
		_, err = tx.Exec(ctx, `
			UPDATE users
			SET ai_key = CASE
				WHEN preferred_ai_provider = 'claude' THEN claude_api_key
				ELSE openai_api_key
			END
			WHERE (openai_api_key IS NOT NULL OR claude_api_key IS NOT NULL)
				AND ai_key IS NULL`)
		return err
	})
}

func ensureAIUsageSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS ai_usage (
				id SERIAL PRIMARY KEY,
				user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				usage_date DATE NOT NULL DEFAULT CURRENT_DATE,
				request_count INTEGER NOT NULL DEFAULT 0,
				CONSTRAINT ai_usage_unique UNIQUE (user_id, usage_date)
			)`)
		if err != nil {
			return err
		}
		return createIndexes(ctx, tx,
			`CREATE INDEX IF NOT EXISTS ai_usage_user_date_idx ON ai_usage (user_id, usage_date)`)
	})
}

func ensureMacroSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		if err := addColumns(ctx, tx, "users",
			"macros_enabled JSONB DEFAULT '{}'",
			"macro_goals JSONB DEFAULT '{}'",
			"goal_threshold INTEGER DEFAULT 10"); err != nil {
			return err
		}
		if err := addColumns(ctx, tx, "calorie_entries",
			"protein_g INTEGER",
			"carbs_g INTEGER",
			"fat_g INTEGER",
			"fiber_g INTEGER",
			"sugar_g INTEGER"); err != nil {
			return err
		}

		// Add CHECK constraints for macro columns (idempotent: skip if already exists)
		macroChecks := []struct{ name, col string }{
			{"calorie_entries_protein_g_range", "protein_g"},
			{"calorie_entries_carbs_g_range", "carbs_g"},
			{"calorie_entries_fat_g_range", "fat_g"},
			{"calorie_entries_fiber_g_range", "fiber_g"},
			{"calorie_entries_sugar_g_range", "sugar_g"},
		}
		for _, c := range macroChecks {
			if err := clampBeforeConstraint(ctx, tx, "calorie_entries", c.name, c.col, 0, 999); err != nil {
				return err
			}
			if err := addConstraint(ctx, tx, "calorie_entries", c.name,
				fmt.Sprintf("CHECK (%s >= 0 AND %s <= 999)", c.col, c.col)); err != nil {
				return err
			}
		}
		return nil
	})
}

// repairMacroSettingsJSON turns a macros_enabled or macro_goals that is not a
// JSON object back into '{}'. An account import used to store both columns as
// JSON null when the file lacked them, and every jsonb_set on such a row fails
// with "cannot set path in scalar" — including the calorie-goal migration
// below, which then kept the server from starting at all. A non-object has no
// settings to lose: the app reads every key through the object accessors, so
// '{}' is exactly what such a row already meant.
func repairMacroSettingsJSON(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE users
				SET macros_enabled = CASE WHEN jsonb_typeof(macros_enabled) = 'object'
						THEN macros_enabled ELSE '{}'::jsonb END,
					macro_goals = CASE WHEN jsonb_typeof(macro_goals) = 'object'
						THEN macro_goals ELSE '{}'::jsonb END
				WHERE jsonb_typeof(macros_enabled) <> 'object'
					OR jsonb_typeof(macro_goals) <> 'object'`)
		return err
	})
}

// migrateCalorieGoalToMacroGoals moves the legacy users.daily_goal into
// macro_goals.calories, the calorie goal's home, and clears the column. A row
// that has both keeps macro_goals.calories (service.GetCalorieGoal reads it
// first, so that is the goal the person sees) and loses the stale column,
// which would otherwise come back the moment the goal is cleared.
//
// The jsonb_typeof guard keeps a non-object macro_goals (repaired by the step
// before this one) from failing jsonb_set and with it every boot.
func migrateCalorieGoalToMacroGoals(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE users
				SET macro_goals = jsonb_set(COALESCE(macro_goals, '{}'::jsonb), '{calories}', to_jsonb(daily_goal)),
					daily_goal = NULL
				WHERE daily_goal IS NOT NULL
					AND jsonb_typeof(COALESCE(macro_goals, '{}'::jsonb)) = 'object'
					AND NOT (COALESCE(macro_goals, '{}'::jsonb) ? 'calories')`)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			UPDATE users SET daily_goal = NULL
				WHERE daily_goal IS NOT NULL
					AND jsonb_typeof(macro_goals) = 'object'
					AND macro_goals ? 'calories'`)
		return err
	})
}

func migrateAutoCalcCalories(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE users
				SET macros_enabled = macros_enabled || '{"auto_calc_calories": true}'::jsonb
				WHERE macros_enabled->>'protein' = 'true'
					AND macros_enabled->>'carbs' = 'true'
					AND macros_enabled->>'fat' = 'true'
					AND NOT (macros_enabled ? 'auto_calc_calories')`)
		return err
	})
}

func ensureTodosSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		// Rename from activities -> todos if upgrading
		var exists bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_name = 'activities' AND table_schema = 'public')`).Scan(&exists)
		if err != nil {
			return err
		}
		if exists {
			if _, err := tx.Exec(ctx, `ALTER TABLE activities RENAME TO todos`); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `ALTER TABLE activity_completions RENAME TO todo_completions`); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `ALTER TABLE todo_completions RENAME COLUMN activity_id TO todo_id`); err != nil {
				return err
			}
		}

		// Rename user column if upgrading
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_name = 'users' AND column_name = 'activities_enabled')`).Scan(&exists)
		if err != nil {
			return err
		}
		if exists {
			if _, err := tx.Exec(ctx, `ALTER TABLE users RENAME COLUMN activities_enabled TO todos_enabled`); err != nil {
				return err
			}
		}

		err = addColumns(ctx, tx, "users", "todos_enabled BOOLEAN DEFAULT FALSE")
		if err != nil {
			return err
		}

		_, err = tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS todos (
				id SERIAL PRIMARY KEY,
				user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				name TEXT NOT NULL,
				schedule JSONB NOT NULL DEFAULT '{"type":"daily"}',
				time_of_day TEXT,
				sort_order INTEGER DEFAULT 0,
				archived BOOLEAN DEFAULT FALSE,
				created_at TIMESTAMPTZ DEFAULT NOW()
			)`)
		if err != nil {
			return err
		}
		err = createIndexes(ctx, tx, `CREATE INDEX IF NOT EXISTS todos_user_idx ON todos (user_id)`)
		if err != nil {
			return err
		}

		err = addColumns(ctx, tx, "todos", "time_of_day TEXT")
		if err != nil {
			return err
		}

		_, err = tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS todo_completions (
				id SERIAL PRIMARY KEY,
				todo_id INTEGER NOT NULL REFERENCES todos(id) ON DELETE CASCADE,
				user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				completion_date DATE NOT NULL,
				created_at TIMESTAMPTZ DEFAULT NOW()
			)`)
		if err != nil {
			return err
		}
		err = createIndexes(ctx, tx,
			`CREATE UNIQUE INDEX IF NOT EXISTS todo_completions_unique_idx ON todo_completions (todo_id, completion_date)`,
			`CREATE INDEX IF NOT EXISTS todo_completions_user_date_idx ON todo_completions (user_id, completion_date)`)
		if err != nil {
			return err
		}

		// Add FK if missing (for databases created before this migration)
		_, err = tx.Exec(ctx, `
			DO $$ BEGIN
				IF NOT EXISTS (
					SELECT 1 FROM information_schema.table_constraints
					WHERE constraint_name = 'todo_completions_user_id_fkey'
					AND table_name = 'todo_completions'
				) THEN
					ALTER TABLE todo_completions
						ADD CONSTRAINT todo_completions_user_id_fkey
						FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;
				END IF;
			END $$`)
		return err
	})
}

func ensureInviteSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS invite_codes (
				id SERIAL PRIMARY KEY,
				code TEXT UNIQUE NOT NULL,
				email TEXT,
				created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
				used_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
				used_at TIMESTAMPTZ,
				expires_at TIMESTAMPTZ,
				created_at TIMESTAMPTZ DEFAULT NOW()
			);
			-- code TEXT UNIQUE already creates the invite_codes_code_key index;
			-- the old extra plain index on the same column was pure overhead.
			DROP INDEX IF EXISTS invite_codes_code_idx`)
		return err
	})
}

func ensureBackupCodesSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS totp_backup_codes (
				id SERIAL PRIMARY KEY,
				user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				code_hash TEXT NOT NULL,
				used BOOLEAN DEFAULT FALSE,
				created_at TIMESTAMPTZ DEFAULT NOW()
			)`)
		if err != nil {
			return err
		}
		return createIndexes(ctx, tx,
			`CREATE INDEX IF NOT EXISTS totp_backup_codes_user_idx ON totp_backup_codes (user_id)`)
	})
}

func ensureDailyNotesSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		err := addColumns(ctx, tx, "users", "notes_enabled BOOLEAN DEFAULT FALSE")
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS daily_notes (
				id SERIAL PRIMARY KEY,
				user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				note_date DATE NOT NULL,
				content TEXT NOT NULL DEFAULT '',
				created_at TIMESTAMPTZ DEFAULT NOW(),
				updated_at TIMESTAMPTZ DEFAULT NOW()
			)`)
		if err != nil {
			return err
		}
		return createIndexes(ctx, tx,
			`CREATE UNIQUE INDEX IF NOT EXISTS daily_notes_user_date_idx ON daily_notes (user_id, note_date)`)
	})
}

// InitSchemaWithRetry runs all migrations with exponential backoff.
func InitSchemaWithRetry(ctx context.Context, pool *pgxpool.Pool, maxRetries int) error {
	return retrySchemaInit(maxRetries, time.Second, func() error {
		return runAllMigrations(ctx, pool)
	})
}

// retrySchemaInit runs `run` up to maxRetries times with exponential backoff.
// It returns nil on the first success, or the LAST error once all attempts are
// exhausted. Returning that error (instead of nil) lets the caller fail fast:
// serving traffic against a partial/missing schema causes every query to 500,
// while /api/health only pings the DB — so probes stay green and a broken pod
// would replace a healthy one under RollingUpdate maxUnavailable:0.
func retrySchemaInit(maxRetries int, initialDelay time.Duration, run func() error) error {
	if maxRetries == 0 {
		maxRetries = 10
	}

	var lastErr error
	for attempt := 1; attempt <= maxRetries; attempt++ {
		lastErr = run()
		if lastErr == nil {
			slog.Info("schema initialization successful")
			return nil
		}

		delay := time.Duration(float64(initialDelay) * math.Pow(2, float64(attempt-1)))
		slog.Error("schema init failed", "attempt", attempt, "max_attempts", maxRetries, "error", lastErr)
		if attempt < maxRetries {
			slog.Warn("retrying schema init", "delay", delay)
			time.Sleep(delay)
		} else {
			slog.Error("schema initialization failed after all retries; aborting startup", "attempts", maxRetries, "error", lastErr)
		}
	}
	return lastErr
}

func ensureOIDCAccountsSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS user_oidc_accounts (
				id SERIAL PRIMARY KEY,
				user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				provider TEXT NOT NULL,
				subject TEXT NOT NULL,
				email TEXT,
				created_at TIMESTAMPTZ DEFAULT NOW(),
				UNIQUE(provider, subject)
			)`)
		if err != nil {
			return err
		}
		// Allow OIDC-only users without a password
		return execIf(ctx, tx, `
			SELECT EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = current_schema() AND table_name = 'users'
					AND column_name = 'password_hash' AND is_nullable = 'NO'
			)`, `ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL`)
	})
}

func ensurePasskeysSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS user_passkeys (
				id SERIAL PRIMARY KEY,
				user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				credential_id BYTEA NOT NULL UNIQUE,
				public_key BYTEA NOT NULL,
				attestation_type TEXT,
				transports TEXT,
				name TEXT NOT NULL,
				sign_count INTEGER DEFAULT 0,
				aaguid BYTEA,
				created_at TIMESTAMPTZ DEFAULT NOW(),
				last_used_at TIMESTAMPTZ
			)`); err != nil {
			return err
		}
		// Backup Eligible / Backup State flags (WebAuthn L3). Stored at registration
		// and re-applied to the Credential at login so go-webauthn's flag-consistency
		// check passes (otherwise login fails with "Backup Eligible flag inconsistency").
		return addColumns(ctx, tx, "user_passkeys",
			"backup_eligible BOOLEAN NOT NULL DEFAULT FALSE",
			"backup_state    BOOLEAN NOT NULL DEFAULT FALSE")
	})
}

func ensureSavedFoodsSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS saved_foods (
				id SERIAL PRIMARY KEY,
				user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				name TEXT NOT NULL,
				emoji TEXT,
				amount INTEGER,
				protein_g INTEGER,
				carbs_g INTEGER,
				fat_g INTEGER,
				fiber_g INTEGER,
				sugar_g INTEGER,
				use_count INTEGER NOT NULL DEFAULT 0,
				last_used_at TIMESTAMPTZ,
				created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
				updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
			)`); err != nil {
			return err
		}

		checks := []struct{ name, expr string }{
			{"saved_foods_amount_range", "amount IS NULL OR (amount >= -9999 AND amount <= 9999)"},
			{"saved_foods_protein_range", "protein_g IS NULL OR (protein_g >= 0 AND protein_g <= 999)"},
			{"saved_foods_carbs_range", "carbs_g IS NULL OR (carbs_g >= 0 AND carbs_g <= 999)"},
			{"saved_foods_fat_range", "fat_g IS NULL OR (fat_g >= 0 AND fat_g <= 999)"},
			{"saved_foods_fiber_range", "fiber_g IS NULL OR (fiber_g >= 0 AND fiber_g <= 999)"},
			{"saved_foods_sugar_range", "sugar_g IS NULL OR (sugar_g >= 0 AND sugar_g <= 999)"},
		}
		for _, c := range checks {
			if err := addConstraint(ctx, tx, "saved_foods", c.name, "CHECK ("+c.expr+")"); err != nil {
				return err
			}
		}

		if err := createIndexes(ctx, tx,
			`CREATE UNIQUE INDEX IF NOT EXISTS saved_foods_user_name_idx
				ON saved_foods (user_id, lower(name))`,
			`CREATE INDEX IF NOT EXISTS saved_foods_rank_idx
				ON saved_foods (user_id, use_count DESC, last_used_at DESC NULLS LAST)`); err != nil {
			return err
		}

		// saved_foods.shared and its partial index were created by an earlier
		// version of this block and read by no code, ever — a feature someone
		// started and stopped. Sharing quick-adds is now a per-link category on
		// account_links, so a boolean of that name sitting beside it is a trap
		// for the next reader rather than a spare part.
		//
		// Ordered AFTER the create and the indexes, not folded into them: on an
		// existing database the column is already there, so removing it from
		// the CREATE above achieves nothing on its own, and dropping it before
		// the index statements would let a re-run recreate the index against a
		// column that no longer exists. The index goes with the column
		// automatically.
		shared, err := columnExists(ctx, tx, "saved_foods", "shared")
		if err != nil || !shared {
			return err
		}
		_, err = tx.Exec(ctx, `ALTER TABLE saved_foods DROP COLUMN IF EXISTS shared`)
		return err
	})
}

func ensureAPITokensSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		// token_hash is the SHA-256 of the raw token and is UNIQUE: that index
		// is both the authentication lookup path (equality on 32 bytes) and the
		// guarantee that a revoked secret can never be re-minted.
		//
		// Rows are kept after revocation rather than deleted, so revoked_at is
		// nullable and every query filters on it explicitly.
		if _, err := tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS api_tokens (
				id           SERIAL PRIMARY KEY,
				user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				name         TEXT NOT NULL,
				token_hash   BYTEA NOT NULL UNIQUE,
				prefix       TEXT NOT NULL,
				scopes       TEXT[] NOT NULL,
				expires_at   TIMESTAMPTZ,
				last_used_at TIMESTAMPTZ,
				created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
				revoked_at   TIMESTAMPTZ
			)`); err != nil {
			return err
		}
		if err := addConstraint(ctx, tx, "api_tokens", "api_tokens_scopes_not_empty",
			"CHECK (cardinality(scopes) > 0)"); err != nil {
			return err
		}
		// Partial index over live tokens only — the management list and the
		// per-user cap both filter on exactly this predicate.
		return createIndexes(ctx, tx, `
			CREATE INDEX IF NOT EXISTS api_tokens_user_active_idx
				ON api_tokens (user_id, created_at DESC) WHERE revoked_at IS NULL`)
	})
}

func ensureAPIIdempotencySchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		// Replay cache for Idempotency-Key on the public API's create
		// endpoints. Without it, a client whose POST times out has no safe
		// move: retrying may double-log a meal, not retrying may lose it.
		//
		// request_fingerprint is a digest of the method, path, and body. A key
		// reused with a DIFFERENT request is a client bug (a recycled key), and
		// replaying the first response would silently discard the second
		// request — so that case is rejected rather than replayed.
		//
		// response_status = 0 marks "in flight": the row is claimed before the
		// handler runs, so two concurrent retries cannot both execute.
		if _, err := tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS api_idempotency (
				id                  BIGSERIAL PRIMARY KEY,
				user_id             INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				idempotency_key     TEXT NOT NULL,
				request_fingerprint BYTEA NOT NULL,
				response_status     INTEGER NOT NULL DEFAULT 0,
				response_body       BYTEA,
				response_location   TEXT,
				created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
			)`); err != nil {
			return err
		}
		return createIndexes(ctx, tx,
			`CREATE UNIQUE INDEX IF NOT EXISTS api_idempotency_user_key_idx
				ON api_idempotency (user_id, idempotency_key)`,
			// Supports the retention sweep that drops expired rows.
			`CREATE INDEX IF NOT EXISTS api_idempotency_created_idx ON api_idempotency (created_at)`)
	})
}

func ensureAuditLogSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		// user_id is nullable + ON DELETE SET NULL so audit history survives
		// account deletion (you still want to know "user X deleted their
		// account" after the row is gone). action is a stable short code
		// (e.g. "password_changed"); metadata is freeform jsonb for context
		// like the old/new email on email change.
		if _, err := tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS audit_log (
				id          BIGSERIAL PRIMARY KEY,
				user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
				action      TEXT NOT NULL,
				ip          TEXT,
				user_agent  TEXT,
				metadata    JSONB,
				created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
			)`); err != nil {
			return err
		}
		return createIndexes(ctx, tx,
			`CREATE INDEX IF NOT EXISTS audit_log_user_created_idx ON audit_log (user_id, created_at DESC)`,
			`CREATE INDEX IF NOT EXISTS audit_log_action_created_idx ON audit_log (action, created_at DESC)`)
	})
}

func ensureBodyProfileSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		if err := addColumns(ctx, tx, "users",
			"height_cm      NUMERIC(5,1)",
			"birth_year     SMALLINT",
			"sex            TEXT",
			"activity_level TEXT"); err != nil {
			return err
		}
		checks := []struct{ name, expr string }{
			{"users_height_cm_range", "height_cm IS NULL OR (height_cm >= 50 AND height_cm <= 300)"},
			{"users_birth_year_range", "birth_year IS NULL OR (birth_year >= 1900 AND birth_year <= 2200)"},
			{"users_sex_valid", "sex IS NULL OR sex IN ('male','female','other')"},
			{"users_activity_valid", "activity_level IS NULL OR activity_level IN ('sedentary','light','moderate','active','very_active')"},
		}
		for _, c := range checks {
			if err := addConstraint(ctx, tx, "users", c.name, "CHECK ("+c.expr+")"); err != nil {
				return err
			}
		}
		return nil
	})
}

func ensureWeightGoalsSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS weight_goals (
				id               SERIAL PRIMARY KEY,
				user_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				start_weight     NUMERIC(6,2) NOT NULL,
				start_date       DATE NOT NULL,
				target_weight    NUMERIC(6,2) NOT NULL,
				pace_mode        TEXT NOT NULL CHECK (pace_mode IN ('rate','date')),
				rate_kg_per_week NUMERIC(4,2),
				target_date      DATE,
				activity_level   TEXT,
				status           TEXT NOT NULL DEFAULT 'active'
					CHECK (status IN ('active','achieved','abandoned')),
				achieved_at      TIMESTAMPTZ,
				created_at       TIMESTAMPTZ DEFAULT NOW(),
				updated_at       TIMESTAMPTZ DEFAULT NOW(),
				CONSTRAINT weight_goals_positive CHECK (start_weight > 0 AND target_weight > 0)
			)`); err != nil {
			return err
		}
		return createIndexes(ctx, tx,
			`CREATE UNIQUE INDEX IF NOT EXISTS weight_goals_one_active_idx
				ON weight_goals (user_id) WHERE status = 'active'`,
			`CREATE INDEX IF NOT EXISTS weight_goals_user_idx ON weight_goals (user_id)`)
	})
}

// ensureBodyFatSchema adds the optional body-fat percentage to the per-day
// weight reading, plus the per-user opt-in that surfaces it in the UI.
//
// It is a column on weight_entries rather than its own table because a body-fat
// reading comes off the same scale, on the same day, as the weight it belongs
// to: the column inherits the one-row-per-day unique index, the delete
// semantics, export/import, SSE and link-sharing without any new plumbing.
//
// The 75% ceiling is deliberately loose (the highest values ever recorded are
// around 70%); service.ParseBodyFat enforces the same range so an out-of-bounds
// value is a clean 400 rather than a 500 from this constraint.
func ensureBodyFatSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		if err := addColumns(ctx, tx, "weight_entries", "body_fat NUMERIC(4,1)"); err != nil {
			return err
		}
		if err := addColumns(ctx, tx, "users", "body_fat_enabled BOOLEAN DEFAULT FALSE"); err != nil {
			return err
		}
		return addConstraint(ctx, tx, "weight_entries", "weight_entries_body_fat_range",
			"CHECK (body_fat IS NULL OR (body_fat > 0 AND body_fat <= 75))")
	})
}

// ensureConsentSchema records WHEN a user accepted the terms and gave the
// explicit Art. 9(2)(a) GDPR consent for health-data processing. Art. 7(1)
// requires the controller to be able to demonstrate consent, so the fact and
// time of consent are persisted rather than being a transient checkbox.
// Nullable: rows predating this migration (and self-hosted instances without
// ENABLE_LEGAL) simply have no recorded consent.
//
// The terms/privacy pages and the registration consent step have since been
// removed, so nothing writes these columns any more. They are kept (not
// dropped) so the consent already recorded for existing accounts survives.
func ensureConsentSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		return addColumns(ctx, tx, "users",
			"legal_accepted_at TIMESTAMPTZ",
			"health_consent_at TIMESTAMPTZ")
	})
}

// ensureOnboardingSchema records WHEN a user dismissed the welcome tour. NULL
// means "never seen it", which is what makes the tour open by itself on the
// first login.
//
// The backfill is deliberately conditional on the column not existing yet.
// Adding a nullable column would otherwise leave every pre-existing account at
// NULL, so an upgrade would pop the tour in front of users who have been
// tracking for months. Guarding on the column's absence makes the backfill run
// exactly once, on the deploy that introduces the feature; accounts created
// afterwards keep their NULL and do get the tour.
func ensureOnboardingSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		exists, err := columnExists(ctx, tx, "users", "onboarding_completed_at")
		if err != nil {
			return err
		}
		if err := addColumns(ctx, tx, "users", "onboarding_completed_at TIMESTAMPTZ"); err != nil {
			return err
		}
		if exists {
			return nil
		}
		_, err = tx.Exec(ctx, `UPDATE users SET onboarding_completed_at = NOW()`)
		return err
	})
}

// ensureLastLoginSchema adds users.last_login_at, stamped by the handlers on
// every completed sign-in (handler.recordLogin) and shown in the admin user
// list. Nullable and additive, so a rolling deploy is safe: old pods simply
// never write it.
//
// There is no backfill, on purpose. Nothing recorded login times before this
// column existed — the "session" table has no creation time (its expire is
// pushed forward on activity, so it measures last activity, not login), and
// the audit log's "login" action was declared but never written. Pre-existing
// accounts therefore stay NULL, which the admin UI shows as "no login recorded
// since this was introduced" rather than claiming the user never logged in.
func ensureLastLoginSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		return addColumns(ctx, tx, "users", "last_login_at TIMESTAMPTZ")
	})
}

// ensureOIDCAppCodesSchema creates the one-time codes of the OIDC app
// handoff (service/oidc_app_codes.go). Only the SHA-256 of a code is stored;
// a code lives 60 seconds and is redeemed at most once (used_at). The
// expires_at index serves the cleanup tick.
func ensureOIDCAppCodesSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS oidc_app_codes (
				code_hash BYTEA PRIMARY KEY,
				user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
				identity JSONB,
				challenge TEXT NOT NULL,
				app_state TEXT NOT NULL DEFAULT '',
				purpose TEXT NOT NULL CHECK (purpose IN ('login', 'step-up', 'link')),
				expires_at TIMESTAMPTZ NOT NULL,
				used_at TIMESTAMPTZ
			)`); err != nil {
			return err
		}
		// The app's state (OIDC app handoff, review finding 22), for a
		// table created before it existed.
		if err := addColumns(ctx, tx, "oidc_app_codes", "app_state TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
		return createIndexes(ctx, tx, `
			CREATE INDEX IF NOT EXISTS idx_oidc_app_codes_expires_at ON oidc_app_codes (expires_at)`)
	})
}

// ensureOIDCAppConfirmsSchema creates oidc_app_confirms: the confirm tokens
// of the app sign-in handoff that have been used (handler.claimAppConfirm).
// The pending flow lives in the browser session, and parallel POSTs on one
// session each load it before any of them saves its deletion, so the session
// alone cannot make the Continue button single-use. One row per used token
// (its SHA-256), kept until the flow would have expired anyway. New table
// only, so a rolling deploy is safe.
func ensureOIDCAppConfirmsSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS oidc_app_confirms (
				token_hash BYTEA PRIMARY KEY,
				expires_at TIMESTAMPTZ NOT NULL
			)`)
		return err
	})
}

// ensureResetTokenPurposeSchema adds password_reset_tokens.purpose. Password
// reset and 2FA reset codes share the table; without the column each flow
// accepted the other's code, and requesting a password reset deleted a
// pending 2FA-reset code. Existing rows default to 'password'. A 2FA-reset
// code issued by an old pod during a rolling deploy is therefore not accepted
// by the new one; it expires in 15 minutes and can be requested again.
func ensureResetTokenPurposeSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		return addColumns(ctx, tx, "password_reset_tokens", "purpose TEXT NOT NULL DEFAULT 'password'")
	})
}

// ensureAIPhotoConsentSchema records which AI provider a user agreed to send
// food photos to, and when (Art. 7(1) GDPR: consent must be demonstrable).
// The provider is stored, not just a flag: agreeing to send photos to one
// company does not cover another, so the clients ask again when the operator
// or the user switches provider (EntriesHandler.AIUsageV1, dashboard
// aiPhotoConsent). There is deliberately no backfill: every existing account
// must be asked once.
func ensureAIPhotoConsentSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		return addColumns(ctx, tx, "users",
			"ai_photo_consent_provider TEXT",
			"ai_photo_consent_at TIMESTAMPTZ")
	})
}

// ensureWeekStartSchema adds users.week_start: the first day of the week the
// person picked ("monday", "sunday" or "saturday"), or NULL for Automatic —
// the client then derives it from the browser's locale. Nullable and
// additive, so a rolling deploy is safe; the CHECK keeps a stray value out of
// a column every client switches on.
func ensureWeekStartSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		if err := addColumns(ctx, tx, "users", "week_start TEXT"); err != nil {
			return err
		}
		return addConstraint(ctx, tx, "users", "users_week_start_check",
			"CHECK (week_start IN ('monday', 'sunday', 'saturday'))")
	})
}

// ensureTodaySectionsSchema adds users.today_sections: the Today page's
// sections in the order the person picked, with a visible flag each, as a JSON
// array (service.NormalizeTodaySections reads it). NULL is the default order,
// so existing accounts need no backfill. Nullable and additive, so a rolling
// deploy is safe: an old pod never reads it.
func ensureTodaySectionsSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		return addColumns(ctx, tx, "users", "today_sections JSONB")
	})
}

// ensureAuthCodeAttemptsSchema creates auth_code_attempts: the per-account,
// per-purpose counter of wrong one-time-code guesses (email verification,
// email change, password and 2FA reset, login 2FA). It lives in the database,
// not the session, so parallel requests on one cookie, or many fresh cookies,
// cannot each start from zero (service/code_attempts.go). New table only, so a
// rolling deploy is safe: old pods simply never touch it.
func ensureAuthCodeAttemptsSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS auth_code_attempts (
				user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				purpose TEXT NOT NULL,
				attempts INTEGER NOT NULL DEFAULT 0,
				window_start TIMESTAMPTZ NOT NULL DEFAULT NOW(),
				PRIMARY KEY (user_id, purpose)
			)`)
		return err
	})
}

// ensureEmailProvenSchema adds users.email_proven: TRUE only once the account
// holder has shown they receive mail at users.email (an emailed code was
// entered, or an SSO provider asserted email_verified when it created the
// account). email_verified alone is not that: without SMTP a sign-up is
// marked verified with no proof, and old accounts were grandfathered in.
// SSO sign-in auto-links an identity to an existing account only when this is
// TRUE (handler/oidc.go), so nobody can pre-register someone else's address
// and wait for their first SSO login. Existing rows start FALSE on purpose:
// there is no record of which of them were proven. Additive with a default,
// so a rolling deploy is safe.
func ensureEmailProvenSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		// addColumns, not a bare ADD COLUMN IF NOT EXISTS: that takes ACCESS
		// EXCLUSIVE on users on every boot before finding the column there
		// (see ddl.go; TestRerunMigrationsBlockNoWriter).
		return addColumns(ctx, tx, "users", "email_proven BOOLEAN NOT NULL DEFAULT FALSE")
	})
}

// ensureTOTPLastStepSchema adds users.totp_last_step: the 30-second time step
// of the last TOTP code accepted for the account (service.ConsumeTOTP). A code
// is only accepted for a newer step, so one code cannot be used twice.
// Nullable and additive, so a rolling deploy is safe; an old pod just never
// writes it.
func ensureTOTPLastStepSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		return addColumns(ctx, tx, "users", "totp_last_step BIGINT")
	})
}

// ensureTodoCreatedOnSchema adds todos.created_on: the day a todo was created
// on its owner's calendar, in the zone the owner was in at the time. The day
// lists start a todo on that day; derived from created_at and the owner's
// current zone instead, a move east pushed it a day later and the todo
// vanished from the day it was created. Nullable and additive, so a rolling
// deploy is safe: a row an old pod writes without it falls back to the
// derived day (handler.todoCreatedOn).
//
// Existing rows are backfilled once, when the column is added, from
// created_at on the owner's current calendar — the day they were already
// shown from, now frozen against later moves. A zone Postgres does not know
// reads as UTC, so one odd value cannot fail the migration.
func ensureTodoCreatedOnSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		exists, err := columnExists(ctx, tx, "todos", "created_on")
		if err != nil || exists {
			return err
		}
		if err := addColumns(ctx, tx, "todos", "created_on DATE"); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			UPDATE todos t
			SET created_on = (t.created_at AT TIME ZONE COALESCE(
				(SELECT z.name FROM pg_timezone_names z WHERE z.name = u.timezone LIMIT 1), 'UTC'))::date
			FROM users u
			WHERE u.id = t.user_id AND t.created_on IS NULL AND t.created_at IS NOT NULL`)
		return err
	})
}

// ensureOFFProductsSchema creates off_products: a cache of OpenFoodFacts
// barcode lookups (handler/barcode.go). Every user of an instance shares one
// OpenFoodFacts read budget (15 product reads per minute per IP), because the
// lookup is proxied through the server; the cache keeps rescans and popular
// products off it. product holds the product JSON as OpenFoodFacts sent it,
// NULL for a code it does not know.
//
// Its own table on purpose: the rows are a derivative of an ODbL database, so
// they must stay separable from anything under another licence. New table
// only, so a rolling deploy is safe: old pods simply never touch it.
func ensureOFFProductsSchema(ctx context.Context, pool *pgxpool.Pool) error {
	return withTransaction(ctx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS off_products (
				code TEXT PRIMARY KEY,
				product JSONB,
				fetched_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
			)`)
		return err
	})
}

// ensureHotPathIndexes adds the indexes the read hot paths need on tables that
// already hold production data, so it builds them CONCURRENTLY (see
// createIndexesConcurrently) and deliberately runs outside a transaction.
//
//   - calorie_entries_user_date_totals_idx covers the per-day rollup (sum of
//     amount and of each macro, per user per date) that the dashboard strip, the
//     linked friends' strips, /overview and GET /api/v1/days run on every load:
//     with the summed columns INCLUDEd it is an index-only scan, where the plain
//     (user_id, entry_date) index it replaces fetched one heap page per entry
//     (entries are written day by day, so one user's rows are scattered over
//     the table). Same leading keys, so every other lookup by user and date is
//     served by it too, and the old index is dropped once it exists.
//   - session_user_id_idx serves "sign this account out everywhere"
//     (invalidateUserSessions, account deletion, the email-change flow), which
//     otherwise parses every session row's JSON in a sequential scan. Partial:
//     sessions without a userId (a captcha or CSRF token before login) are not
//     indexed. The expression is text, not ::int, so a malformed userId can
//     never make a session write fail on the index.
func ensureHotPathIndexes(ctx context.Context, pool *pgxpool.Pool) error {
	if err := createIndexesConcurrently(ctx, pool,
		`CREATE INDEX CONCURRENTLY IF NOT EXISTS calorie_entries_user_date_totals_idx
			ON calorie_entries (user_id, entry_date)
			INCLUDE (amount, protein_g, carbs_g, fat_g, fiber_g, sugar_g)`,
		`CREATE INDEX CONCURRENTLY IF NOT EXISTS session_user_id_idx
			ON "session" ((sess::jsonb ->> 'userId'))
			WHERE (sess::jsonb ->> 'userId') IS NOT NULL`); err != nil {
		return err
	}
	return dropIndexesConcurrently(ctx, pool, "calorie_entries_user_date_idx")
}

// migrationLockKey is the application-scoped pg_advisory_lock key that
// serializes schema migrations across replicas. Multiple pods starting at
// once (rolling deploy, scale-up) would otherwise race conflicting DDL:
// concurrent CREATE TABLE IF NOT EXISTS fails with "duplicate key value
// violates unique constraint pg_type_typname_nsp_index", and concurrent
// ALTER TABLE users deadlocks. The value is arbitrary but must stay stable
// forever — during a rolling deploy old and new pods run side by side and
// must agree on the key. It spells "schautra" ("schautrack" truncated to
// eight bytes) in ASCII.
const migrationLockKey int64 = 0x7363686175747261

// migrationLockPollMin and migrationLockPollMax bound the backoff between
// attempts to take the migration lock while another replica holds it.
const (
	migrationLockPollMin = 50 * time.Millisecond
	migrationLockPollMax = time.Second
)

// onMigrationLockBusy is a test seam: called once, when the first attempt to
// take the migration lock finds it held by someone else.
var onMigrationLockBusy = func() {}

// acquireMigrationLock takes the session-level migration advisory lock on
// conn, polling pg_try_advisory_lock with backoff while another session holds
// it.
//
// It must NOT block in pg_advisory_lock. A waiter blocked in that call sits
// inside a running statement, which holds a snapshot for as long as it waits.
// The holder's ensureHotPathIndexes runs CREATE INDEX CONCURRENTLY, and CIC
// waits for every transaction in the database whose snapshot predates its
// own — including that waiter, which in turn waits for the holder to finish
// migrating and unlock. Postgres sees no cycle (the holder's lock session is
// idle, the CIC runs on another connection), so both sides sit there until
// their contexts expire: "migration hot_path_indexes: timeout" on one side,
// "acquire migration advisory lock: timeout" on the other. Two replicas
// booting together hit exactly that. A try-lock returns at once, and between
// attempts the session holds no snapshot, so a CIC never waits on a waiter
// for longer than one try.
func acquireMigrationLock(ctx context.Context, conn *pgx.Conn) error {
	delay := migrationLockPollMin
	for first := true; ; first = false {
		var got bool
		if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, migrationLockKey).Scan(&got); err != nil {
			return err
		}
		if got {
			return nil
		}
		if first {
			onMigrationLockBusy()
		}
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
		delay = min(2*delay, migrationLockPollMax)
	}
}

type migrationStep struct {
	name string
	fn   func(context.Context, *pgxpool.Pool) error
}

// migrationSteps returns every schema and data migration in execution order.
// Order matters:
//   - "base" creates users, calorie_entries, and "session"; every migration
//     below either REFERENCES users or ALTERs one of these tables.
//   - the trailing data migrations read columns created by "macros"
//     (macro_goals, macros_enabled), so they must run after it.
func migrationSteps() []migrationStep {
	return []migrationStep{
		{"base", ensureBaseSchema},
		{"session_expire_tz", ensureSessionExpireTimestamptz},
		{"account_links", ensureAccountLinksSchema},
		{"weight_entries", ensureWeightEntriesSchema},
		{"user_prefs", ensureUserPrefsSchema},
		{"calorie_entries", ensureCalorieEntriesSchema},
		{"password_reset", ensurePasswordResetSchema},
		{"email_verification", ensureEmailVerificationSchema},
		{"admin_settings", ensureAdminSettingsSchema},
		{"ai_keys", ensureAIKeysSchema},
		{"ai_usage", ensureAIUsageSchema},
		{"macros", ensureMacroSchema},
		{"oidc_accounts", ensureOIDCAccountsSchema},
		{"passkeys", ensurePasskeysSchema},
		{"audit_log", ensureAuditLogSchema},
		{"api_tokens", ensureAPITokensSchema},
		{"api_idempotency", ensureAPIIdempotencySchema},
		{"saved_foods", ensureSavedFoodsSchema},
		{"body_profile", ensureBodyProfileSchema},
		{"weight_goals", ensureWeightGoalsSchema},
		{"consent", ensureConsentSchema},
		{"onboarding", ensureOnboardingSchema},
		{"todos", ensureTodosSchema},
		{"daily_notes", ensureDailyNotesSchema},
		{"backup_codes", ensureBackupCodesSchema},
		{"invite", ensureInviteSchema},
		{"body_fat", ensureBodyFatSchema},
		{"last_login", ensureLastLoginSchema},
		{"oidc_app_codes", ensureOIDCAppCodesSchema},
		{"oidc_app_confirms", ensureOIDCAppConfirmsSchema},
		{"reset_token_purpose", ensureResetTokenPurposeSchema},
		{"ai_photo_consent", ensureAIPhotoConsentSchema},
		{"week_start", ensureWeekStartSchema},
		{"today_sections", ensureTodaySectionsSchema},
		{"auth_code_attempts", ensureAuthCodeAttemptsSchema},
		{"email_proven", ensureEmailProvenSchema},
		{"totp_last_step", ensureTOTPLastStepSchema},
		{"todo_created_on", ensureTodoCreatedOnSchema},
		{"off_products", ensureOFFProductsSchema},
		// After "macros": the covering index INCLUDEs the macro columns.
		{"hot_path_indexes", ensureHotPathIndexes},
		// Data migrations (depend on columns created by "macros")
		{"macro_settings_json_repair", repairMacroSettingsJSON},
		{"calorie_goal_to_macro_goals", migrateCalorieGoalToMacroGoals},
		{"auto_calc_calories", migrateAutoCalcCalories},
	}
}

func runAllMigrations(ctx context.Context, pool *pgxpool.Pool) error {
	// Advisory locks are session-scoped: lock and unlock must happen on the
	// same underlying connection, so hold a dedicated one for the whole run.
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire connection for migration lock: %w", err)
	}

	// A replica that loses the race waits here while the winner migrates, then
	// re-runs the (idempotent) migrations itself against the finished schema.
	if err := acquireMigrationLock(ctx, conn.Conn()); err != nil {
		conn.Release()
		return fmt.Errorf("acquire migration advisory lock: %w", err)
	}
	defer func() {
		// Unlock on a fresh context so a canceled ctx can't skip the unlock.
		unlockCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := conn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1)`, migrationLockKey); err != nil {
			// A pooled connection still holding the lock would block every
			// replica's migrations until this process exits. Close it so the
			// server releases the lock; Release then destroys it instead of
			// returning it to the pool.
			slog.Error("failed to release migration advisory lock, closing connection", "error", err)
			conn.Conn().Close(unlockCtx)
		}
		conn.Release()
	}()

	// Migrations run SEQUENTIALLY, on purpose. They used to run in parallel
	// goroutines, but five of them ALTER TABLE users in separate transactions,
	// and ensureOIDCAccountsSchema first takes SHARE ROW EXCLUSIVE on users
	// (CREATE TABLE ... REFERENCES users) and then upgrades to ACCESS
	// EXCLUSIVE (ALTER TABLE users) — a lock-upgrade deadlock against any
	// queued ACCESS EXCLUSIVE from a sibling goroutine. The parallelism saved
	// negligible startup time.
	for _, m := range migrationSteps() {
		if err := m.fn(ctx, pool); err != nil {
			return fmt.Errorf("migration %s: %w", m.name, err)
		}
	}
	return nil
}
