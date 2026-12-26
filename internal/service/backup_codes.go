package service

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/alexedwards/argon2id"
)

const BackupCodeCount = 8

// GenerateBackupCodes generates 8 random 8-digit codes.
func GenerateBackupCodes() []string {
	codes := make([]string, BackupCodeCount)
	for i := range codes {
		n, _ := rand.Int(rand.Reader, big.NewInt(90000000))
		codes[i] = fmt.Sprintf("%08d", n.Int64()+10000000)
	}
	return codes
}

// NormalizeBackupCode strips the spaces, tabs and dashes a user may type or
// paste around or inside a backup code ("1234 5678", "1234-5678") and reports
// whether what is left has the shape GenerateBackupCodes produces: exactly
// eight ASCII digits. Anything else cannot match a stored code, so the caller
// skips the argon2id verification for it; in particular a mistyped six-digit
// TOTP code never costs a hash.
func NormalizeBackupCode(code string) (string, bool) {
	var b strings.Builder
	for _, r := range code {
		switch {
		case r == ' ' || r == '\t' || r == '-' || r == '\n' || r == '\r':
			continue
		case r >= '0' && r <= '9':
			if b.Len() == 8 {
				return "", false
			}
			b.WriteRune(r)
		default:
			return "", false
		}
	}
	if b.Len() != 8 {
		return "", false
	}
	return b.String(), true
}

// backupCodeV2Prefix marks a stored backup code hashed with argon2id and a
// per-code random salt. A stored value without it is a legacy bare SHA-256.
const backupCodeV2Prefix = "v2:"

// backupCodeParams is argon2id at OWASP's 19 MiB / 2 passes / 1 lane profile.
//
// Why a salted slow KDF and not an HMAC with a server key: a backup code has
// only 90 million values, so its stored form must be costly to search even
// for someone who has the database. An HMAC key would need a secret that
// every instance has, kept outside the database, and that never changes —
// AI_KEY_ENCRYPTION_SECRET is optional, and rotating whatever key was chosen
// would silently invalidate every user's codes, which are the recovery path
// for a lost authenticator. A per-code salt needs no configuration and
// cannot be rotated away; argon2id makes each guess cost ~20 ms of CPU and
// 19 MiB of memory per stored code, instead of a nanosecond-scale SHA-256.
//
// Lighter than the password parameters on purpose: verification hashes the
// submitted code once per unused code (up to BackupCodeCount), and only after
// the password step has already succeeded.
var backupCodeParams = &argon2id.Params{
	Memory:      19 * 1024,
	Iterations:  2,
	Parallelism: 1,
	SaltLength:  16,
	KeyLength:   32,
}

// HashBackupCode returns the stored form of a backup code: "v2:" followed by
// an argon2id PHC string with its own random salt.
func HashBackupCode(code string) (string, error) {
	h, err := WithPasswordHashSlot(func() (string, error) { return argon2id.CreateHash(code, backupCodeParams) })
	if err != nil {
		return "", err
	}
	return backupCodeV2Prefix + h, nil
}

// legacyBackupCodeHash is the pre-v2 stored form, a bare SHA-256 in hex.
// Codes stored that way keep working until the user regenerates them.
func legacyBackupCodeHash(code string) string {
	h := sha256.Sum256([]byte(code))
	return hex.EncodeToString(h[:])
}

// VerifyBackupCode reports whether code matches a stored hash of either form.
func VerifyBackupCode(code, stored string) bool {
	if phc, ok := strings.CutPrefix(stored, backupCodeV2Prefix); ok {
		match, err := WithPasswordHashSlot(func() (bool, error) { return argon2id.ComparePasswordAndHash(code, phc) })
		return err == nil && match
	}
	return subtle.ConstantTimeCompare([]byte(legacyBackupCodeHash(code)), []byte(stored)) == 1
}

// HashBackupCodes hashes each code with HashBackupCode. Callers hash before
// opening a transaction: eight argon2id runs are not worth holding a
// connection for.
func HashBackupCodes(codes []string) ([]string, error) {
	hashes := make([]string, len(codes))
	for i, c := range codes {
		h, err := HashBackupCode(c)
		if err != nil {
			return nil, err
		}
		hashes[i] = h
	}
	return hashes, nil
}
