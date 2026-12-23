package service

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/model"
)

const weightGoalColumns = `id, user_id, start_weight, start_date, target_weight, pace_mode,
	rate_kg_per_week, target_date, activity_level, status, achieved_at, created_at, updated_at`

// dateArgOrNil normalizes a *string into a value pgx can encode into a DATE
// column: the dereferenced "2006-01-02" string, or nil for NULL. pgx's date
// codec encodes a string but NOT a *string (it errors with
// "dateStringCodec: cannot encode *string"), which is why passing g.TargetDate
// directly breaks every by-date goal insert.
func dateArgOrNil(s *string) any {
	if s == nil {
		return nil
	}
	return *s
}

func scanWeightGoal(row pgx.Row) (*model.WeightGoal, error) {
	var g model.WeightGoal
	err := row.Scan(
		&g.ID, &g.UserID, &g.StartWeight, &g.StartDate, &g.TargetWeight, &g.PaceMode,
		&g.RateKgPerWeek, &g.TargetDate, &g.ActivityLevel, &g.Status, &g.AchievedAt, &g.CreatedAt, &g.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// GetActiveGoal returns the user's active weight goal, or nil if none exists.
func GetActiveGoal(ctx context.Context, pool *pgxpool.Pool, userID int) (*model.WeightGoal, error) {
	row := pool.QueryRow(ctx,
		"SELECT "+weightGoalColumns+" FROM weight_goals WHERE user_id = $1 AND status = 'active' LIMIT 1",
		userID)
	g, err := scanWeightGoal(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return g, nil
}

// UpsertActiveGoal abandons any existing active goal for the user and inserts
// a new one, guaranteeing the one-active-goal-per-user invariant.
func UpsertActiveGoal(ctx context.Context, pool *pgxpool.Pool, g *model.WeightGoal) (*model.WeightGoal, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	// Two saves at once (a double-tap, two tabs) used to both find no other
	// active goal to abandon under READ COMMITTED, both insert, and the second
	// one failed on weight_goals_one_active_idx with a 500. Serialised, the
	// second save abandons the first one's goal and replaces it.
	if err := LockUser(ctx, tx, LockWeightGoal, g.UserID); err != nil {
		return nil, err
	}

	if _, err := tx.Exec(ctx,
		"UPDATE weight_goals SET status = 'abandoned', updated_at = NOW() WHERE user_id = $1 AND status = 'active'",
		g.UserID); err != nil {
		return nil, err
	}

	row := tx.QueryRow(ctx, `
		INSERT INTO weight_goals (user_id, start_weight, start_date, target_weight, pace_mode, rate_kg_per_week, target_date, activity_level, status)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'active')
		RETURNING `+weightGoalColumns,
		g.UserID, g.StartWeight, g.StartDate, g.TargetWeight, g.PaceMode, g.RateKgPerWeek, dateArgOrNil(g.TargetDate), g.ActivityLevel)
	saved, err := scanWeightGoal(row)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return saved, nil
}

// AbandonActiveGoal marks the user's active goal (if any) as abandoned.
func AbandonActiveGoal(ctx context.Context, pool *pgxpool.Pool, userID int) error {
	_, err := pool.Exec(ctx,
		"UPDATE weight_goals SET status = 'abandoned', updated_at = NOW() WHERE user_id = $1 AND status = 'active'",
		userID)
	return err
}

// MarkGoalAchieved marks a goal as achieved — only while it is still active.
// GET /plan loads the goal, then calls this; a save or abandon on another
// device in between has already retired that goal, and flipping it to
// achieved would resurrect a goal its owner gave up on.
func MarkGoalAchieved(ctx context.Context, pool *pgxpool.Pool, goalID int) error {
	_, err := pool.Exec(ctx,
		"UPDATE weight_goals SET status = 'achieved', achieved_at = NOW() WHERE id = $1 AND status = 'active'",
		goalID)
	return err
}

// UpdateBodyMetrics writes the user's body-profile fields used by the planner.
// Each field is nil-safe/partial-update-friendly via COALESCE: a nil argument
// leaves the existing column value untouched instead of clobbering it to NULL.
func UpdateBodyMetrics(ctx context.Context, pool *pgxpool.Pool, userID int, heightCm *float64, birthYear *int, sex, activity *string) error {
	_, err := pool.Exec(ctx,
		`UPDATE users SET
			height_cm = COALESCE($2, height_cm),
			birth_year = COALESCE($3, birth_year),
			sex = COALESCE($4, sex),
			activity_level = COALESCE($5, activity_level)
		WHERE id = $1`,
		userID, heightCm, birthYear, sex, activity)
	return err
}

// ClearBodyMetrics erases all body-profile fields. This is the withdrawal
// path for the Art. 9(2)(a) GDPR health-data consent covering body metrics:
// UpdateBodyMetrics deliberately COALESCEs nils away (partial updates), so
// without this dedicated call a user could never actually delete the data
// short of deleting the whole account (Art. 7(3): withdrawing consent must be
// as easy as giving it).
func ClearBodyMetrics(ctx context.Context, pool *pgxpool.Pool, userID int) error {
	_, err := pool.Exec(ctx,
		`UPDATE users SET height_cm = NULL, birth_year = NULL, sex = NULL, activity_level = NULL WHERE id = $1`,
		userID)
	return err
}

// GetWeightSeries returns the user's logged weight entries from sinceDate to
// untilDate inclusive, ordered ascending.
func GetWeightSeries(ctx context.Context, pool *pgxpool.Pool, userID int, sinceDate, untilDate string) ([]WeightPoint, error) {
	rows, err := pool.Query(ctx,
		"SELECT entry_date, weight, body_fat FROM weight_entries WHERE user_id = $1 AND entry_date BETWEEN $2 AND $3 ORDER BY entry_date",
		userID, sinceDate, untilDate)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var pts []WeightPoint
	for rows.Next() {
		var dateStr string
		var weight float64
		var bodyFat *float64
		if err := rows.Scan(&dateStr, &weight, &bodyFat); err != nil {
			continue
		}
		d, err := time.Parse("2006-01-02", dateStr)
		if err != nil {
			continue
		}
		pts = append(pts, WeightPoint{Date: d, Weight: weight, BodyFat: bodyFat})
	}
	return pts, rows.Err()
}
