package service

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/database"
)

const testAIKeySecret = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

func TestValidAIKeySecret(t *testing.T) {
	for _, tc := range []struct {
		secret string
		want   bool
	}{
		{testAIKeySecret, true},
		{"", false},
		{"please-change-me", false},
		{strings.Repeat("ab", 16), false}, // 16 bytes: AES-128, not what EncryptApiKey needs
		{strings.Repeat("zz", 32), false},
	} {
		if got := ValidAIKeySecret(tc.secret); got != tc.want {
			t.Errorf("ValidAIKeySecret(%q) = %v, want %v", tc.secret, got, tc.want)
		}
	}
}

func TestIsEncryptedAPIKey(t *testing.T) {
	if ct := EncryptApiKey("sk-proj-abc123", testAIKeySecret); !IsEncryptedAPIKey(ct) {
		t.Errorf("EncryptApiKey output %q not recognised as encrypted", ct)
	}
	for _, plain := range []string{"sk-proj-abc123", "sk-ant-api03-xyz", "AIzaSyD-gemini", "a:b:c", "ollama:local:key", "AAAAAAAAAAAAAAAA:AAAA:AAAA", ""} {
		if IsEncryptedAPIKey(plain) {
			t.Errorf("plaintext %q recognised as encrypted", plain)
		}
	}
}

// freshTestDB creates a throwaway database: EncryptPlaintextAIKeys rewrites
// every user's key, so it must not run against the database other packages'
// tests share.
func freshTestDB(t *testing.T) (context.Context, *pgxpool.Pool) {
	t.Helper()
	base := os.Getenv("TEST_DATABASE_URL")
	if base == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	admin, err := database.NewPool(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	name := fmt.Sprintf("aikeys_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	pool, err := database.NewPool(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		_, _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	})
	if err := database.InitSchemaWithRetry(ctx, pool, 1); err != nil {
		t.Fatal(err)
	}
	return ctx, pool
}

// Keys an older version stored in plaintext (no secret configured) must be
// encrypted in place once a secret exists, so those users get a working key
// back; keys already encrypted (with this or another secret) stay untouched.
func TestEncryptPlaintextAIKeys(t *testing.T) {
	ctx, pool := freshTestDB(t)

	otherSecretCT := EncryptApiKey("sk-other", strings.Repeat("ab", 32))
	sameSecretCT := EncryptApiKey("sk-same", testAIKeySecret)
	ids := map[string]int{}
	for name, key := range map[string]string{"plain": "sk-sweep-PLAINTEXT-1234", "other": otherSecretCT, "same": sameSecretCT} {
		var id int
		if err := pool.QueryRow(ctx, `INSERT INTO users (email, password_hash, ai_key) VALUES ($1, 'x', $2) RETURNING id`,
			name+"@aikeys.test", key).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	stored := func(name string) string {
		var v string
		if err := pool.QueryRow(ctx, `SELECT ai_key FROM users WHERE id = $1`, ids[name]).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}

	// Without a usable secret nothing changes; the plaintext row is reported.
	for _, secret := range []string{"", "please-change-me"} {
		enc, remaining, err := EncryptPlaintextAIKeys(ctx, pool, secret)
		if err != nil || enc != 0 || remaining != 1 {
			t.Fatalf("secret %q: encrypted=%d remaining=%d err=%v, want 0, 1, nil", secret, enc, remaining, err)
		}
	}
	if stored("plain") != "sk-sweep-PLAINTEXT-1234" {
		t.Fatal("a plaintext key changed without a secret")
	}

	enc, remaining, err := EncryptPlaintextAIKeys(ctx, pool, testAIKeySecret)
	if err != nil || enc != 1 || remaining != 0 {
		t.Fatalf("encrypted=%d remaining=%d err=%v, want 1, 0, nil", enc, remaining, err)
	}
	if got := stored("plain"); got == "sk-sweep-PLAINTEXT-1234" || DecryptApiKey(got, testAIKeySecret) != "sk-sweep-PLAINTEXT-1234" {
		t.Errorf("plaintext key is now %q, want ciphertext that decrypts to the original", got)
	}
	if stored("other") != otherSecretCT || stored("same") != sameSecretCT {
		t.Error("an already-encrypted key was rewritten")
	}

	// A second start finds nothing to do.
	if enc, remaining, err := EncryptPlaintextAIKeys(ctx, pool, testAIKeySecret); err != nil || enc != 0 || remaining != 0 {
		t.Fatalf("second run: encrypted=%d remaining=%d err=%v, want 0, 0, nil", enc, remaining, err)
	}
}
