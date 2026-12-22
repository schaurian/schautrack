package database

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"
)

// TestRangeChecksSurviveLegacyOutOfRangeRows (DATA-13): the amount and macro
// CHECKs were added straight away, so a database holding a row out of range
// (the Node backend's auto-calc had no cap: 300 g protein + 999 g fat is
// 10191 kcal) failed the migration with SQLSTATE 23514 and the pod
// crash-looped. The rows must be clamped into range and the CHECKs added.
func TestRangeChecksSurviveLegacyOutOfRangeRows(t *testing.T) {
	base := os.Getenv("TEST_DATABASE_URL")
	if base == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// A database of its own: the test drops constraints, which must not
	// leak into the shared one other tests migrate.
	admin, err := NewPool(ctx, base)
	if err != nil {
		t.Fatalf("admin pool: %v", err)
	}
	defer admin.Close()
	name := fmt.Sprintf("range_check_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)") })
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	pool, err := NewPool(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	if err := runAllMigrations(ctx, pool); err != nil {
		t.Fatalf("first migration: %v", err)
	}
	// Rewind to the schema before the CHECKs existed.
	if _, err := pool.Exec(ctx, `ALTER TABLE calorie_entries
		DROP CONSTRAINT calorie_entries_amount_range,
		DROP CONSTRAINT calorie_entries_protein_g_range,
		DROP CONSTRAINT calorie_entries_fat_g_range`); err != nil {
		t.Fatal(err)
	}
	var userID int
	if err := pool.QueryRow(ctx, `INSERT INTO users (email, password_hash)
		VALUES ('legacy@range.test', 'x') RETURNING id`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	var over, under, fine int
	for _, row := range []struct {
		id                   *int
		amount, protein, fat int
	}{
		{&over, 10191, 300, 1200},
		{&under, -12000, 0, -5},
		{&fine, 500, 20, 10},
	} {
		if err := pool.QueryRow(ctx, `INSERT INTO calorie_entries (user_id, entry_date, amount, protein_g, fat_g)
			VALUES ($1, '2026-01-10', $2, $3, $4) RETURNING id`, userID, row.amount, row.protein, row.fat).Scan(row.id); err != nil {
			t.Fatal(err)
		}
	}

	for run := 1; run <= 2; run++ { // the second run must be a no-op
		if err := runAllMigrations(ctx, pool); err != nil {
			t.Fatalf("migration run %d on legacy out-of-range rows: %v", run, err)
		}
	}

	check := func(id, amount, protein, fat int) {
		t.Helper()
		var a, p, f int
		if err := pool.QueryRow(ctx, `SELECT amount, protein_g, fat_g FROM calorie_entries WHERE id = $1`, id).
			Scan(&a, &p, &f); err != nil {
			t.Fatal(err)
		}
		if a != amount || p != protein || f != fat {
			t.Errorf("entry %d = (%d kcal, %d g protein, %d g fat), want (%d, %d, %d)", id, a, p, f, amount, protein, fat)
		}
	}
	check(over, 9999, 300, 999)
	check(under, -9999, 0, 0)
	check(fine, 500, 20, 10)

	for _, c := range []string{"calorie_entries_amount_range", "calorie_entries_protein_g_range", "calorie_entries_fat_g_range"} {
		var validated bool
		if err := pool.QueryRow(ctx, `SELECT convalidated FROM pg_constraint
			WHERE conname = $1 AND conrelid = 'calorie_entries'::regclass`, c).Scan(&validated); err != nil {
			t.Fatalf("constraint %s missing after the migration: %v", c, err)
		}
		if !validated {
			t.Errorf("constraint %s is NOT VALID", c)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO calorie_entries (user_id, entry_date, amount) VALUES ($1, '2026-01-11', 10000)`, userID); err == nil {
		t.Error("an amount of 10000 was accepted: the amount CHECK is not enforced")
	}
}
