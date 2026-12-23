package service

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// New codes are stored as "v2:" + argon2id with a per-code salt, never as the
// bare SHA-256 a leaked table could be reversed from by enumeration.
func TestHashBackupCodeIsSaltedV2(t *testing.T) {
	a, err := HashBackupCode("12345678")
	if err != nil {
		t.Fatal(err)
	}
	b, err := HashBackupCode("12345678")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(a, "v2:$argon2id$") {
		t.Fatalf("stored form %q, want v2:$argon2id$…", a)
	}
	if a == b {
		t.Fatal("two hashes of the same code are equal: no per-code salt")
	}
	sum := sha256.Sum256([]byte("12345678"))
	if strings.Contains(a, hex.EncodeToString(sum[:])) {
		t.Fatal("the v2 form contains the bare SHA-256 digest")
	}
	for _, h := range []string{a, b} {
		if !VerifyBackupCode("12345678", h) {
			t.Fatalf("VerifyBackupCode rejected its own code against %q", h)
		}
		if VerifyBackupCode("12345679", h) {
			t.Fatalf("VerifyBackupCode accepted a different code against %q", h)
		}
	}
}

// Codes stored before v2 are bare SHA-256 hex and must keep working until the
// user regenerates them.
func TestVerifyBackupCodeAcceptsLegacyDigests(t *testing.T) {
	sum := sha256.Sum256([]byte("87654321"))
	legacy := hex.EncodeToString(sum[:])
	if !VerifyBackupCode("87654321", legacy) {
		t.Fatal("a legacy SHA-256 digest no longer verifies")
	}
	if VerifyBackupCode("87654320", legacy) {
		t.Fatal("a legacy digest accepted a different code")
	}
	// A v2 value with a damaged PHC body must fail, never fall through to the
	// legacy comparison.
	if VerifyBackupCode("87654321", "v2:"+legacy) {
		t.Fatal("a v2-prefixed SHA-256 digest was accepted")
	}
}

func TestHashBackupCodesHashesEach(t *testing.T) {
	codes := GenerateBackupCodes()
	hashes, err := HashBackupCodes(codes)
	if err != nil {
		t.Fatal(err)
	}
	if len(hashes) != len(codes) {
		t.Fatalf("%d hashes for %d codes", len(hashes), len(codes))
	}
	for i := range codes {
		if !VerifyBackupCode(codes[i], hashes[i]) {
			t.Fatalf("code %d does not verify against its own hash", i)
		}
	}
}
