package service

import "testing"

func TestNormalizeBackupCode(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"12345678", "12345678", true},
		{" 1234-5678 ", "12345678", true},
		{"1234 5678\n", "12345678", true},
		{"123456", "", false},    // a TOTP code
		{" 123 456 ", "", false}, // a spaced TOTP code
		{"123456789", "", false}, // too long
		{"1234567x", "", false},  // not a digit
		{"１２３４５６７８", "", false},  // non-ASCII digits
	}
	for _, c := range cases {
		got, ok := NormalizeBackupCode(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("NormalizeBackupCode(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
	for _, code := range GenerateBackupCodes() {
		if got, ok := NormalizeBackupCode(code); !ok || got != code {
			t.Errorf("a generated code %q does not pass the shape check", code)
		}
	}
}
