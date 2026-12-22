package service

import (
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func TestMatchTOTPStep(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXP"
	now := time.Unix(1_800_000_015, 0) // 15 s into step 60_000_000
	step := now.Unix() / 30
	for delta := int64(-1); delta <= 1; delta++ {
		code, err := totp.GenerateCode(secret, time.Unix((step+delta)*30, 0))
		if err != nil {
			t.Fatal(err)
		}
		got, ok := MatchTOTPStep(secret, code, now)
		if !ok || got != step+delta {
			t.Errorf("code for step %+d: MatchTOTPStep = %d, %v; want %d, true", delta, got, ok, step+delta)
		}
	}
	far, _ := totp.GenerateCode(secret, time.Unix((step+2)*30, 0))
	if _, ok := MatchTOTPStep(secret, far, now); ok {
		t.Error("a code two steps ahead was accepted; the skew is one step")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if _, ok := MatchTOTPStep(secret, bad, now); ok {
			t.Errorf("MatchTOTPStep accepted %q", bad)
		}
	}
}

// totp.Validate trimmed the code; the step-aware check must too, or a pasted
// code with a trailing space or newline fails (and spends an attempt).
func TestMatchTOTPStepIgnoresSurroundingWhitespace(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXP"
	now := time.Unix(1_800_000_015, 0)
	code, err := totp.GenerateCode(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{" " + code, code + " ", code + "\n", "\t" + code + "\r\n"} {
		if _, ok := MatchTOTPStep(secret, in, now); !ok {
			t.Errorf("MatchTOTPStep(%q) refused a valid code with surrounding whitespace", in)
		}
	}
}
