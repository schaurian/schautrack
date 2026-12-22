package service

import (
	"context"
	"encoding/base64"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Personal AI keys live in users.ai_key, encrypted with AES-256-GCM under
// AI_KEY_ENCRYPTION_SECRET. Until 2026-12 a server without a usable secret
// stored the key in plaintext instead: the save reported success, the key sat
// readable in the database, and every estimate then failed because
// DecryptApiKey cannot read a plaintext value. Now a key is only ever stored
// encrypted (SettingsHandler.AISettings refuses otherwise), and the plaintext
// rows written before are encrypted in place once a secret is configured
// (EncryptPlaintextAIKeys), so those users get a working key back instead of
// having to re-enter it.

// ValidAIKeySecret reports whether secretHex can encrypt keys: exactly 32
// bytes of hex, which is what `openssl rand -hex 32` prints.
func ValidAIKeySecret(secretHex string) bool {
	key, err := hexDecode(secretHex)
	return err == nil && len(key) == 32
}

// IsEncryptedAPIKey reports whether stored has the "iv:tag:ciphertext" shape
// EncryptApiKey writes (a 12-byte GCM nonce and a 16-byte tag). A plaintext
// provider key never does: none contains two colons separating base64 parts
// of exactly those lengths.
func IsEncryptedAPIKey(stored string) bool {
	parts := strings.SplitN(stored, ":", 3)
	if len(parts) != 3 {
		return false
	}
	iv, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil || len(iv) != 12 {
		return false
	}
	tag, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil || len(tag) != 16 {
		return false
	}
	_, err = base64.StdEncoding.DecodeString(parts[2])
	return err == nil
}

// EncryptPlaintextAIKeys encrypts, in place, every personal AI key stored in
// plaintext. It returns how many rows it rewrote. With no usable secret it
// changes nothing and returns how many plaintext rows remain, so the caller
// can warn. Each UPDATE is conditional on the value it read, so a key the
// user re-saves concurrently is never overwritten with the old one.
func EncryptPlaintextAIKeys(ctx context.Context, pool *pgxpool.Pool, secretHex string) (encrypted, remaining int, err error) {
	rows, err := pool.Query(ctx, `SELECT id, ai_key FROM users WHERE ai_key IS NOT NULL AND ai_key <> ''`)
	if err != nil {
		return 0, 0, err
	}
	type row struct {
		id  int
		key string
	}
	var plain []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.key); err != nil {
			rows.Close()
			return 0, 0, err
		}
		if !IsEncryptedAPIKey(r.key) {
			plain = append(plain, r)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	if !ValidAIKeySecret(secretHex) {
		return 0, len(plain), nil
	}
	for _, r := range plain {
		ct := EncryptApiKey(r.key, secretHex)
		if ct == "" {
			remaining++
			continue
		}
		tag, err := pool.Exec(ctx, `UPDATE users SET ai_key = $1 WHERE id = $2 AND ai_key = $3`, ct, r.id, r.key)
		if err != nil {
			return encrypted, len(plain) - encrypted, err
		}
		encrypted += int(tag.RowsAffected())
	}
	return encrypted, remaining, nil
}
