package handler

import "testing"

func TestLinkViewLabel(t *testing.T) {
	str := func(s string) *string { return &s }
	cases := []struct {
		name, email string
		label       *string
		want        string
	}{
		{"label wins", "kim@example.org", str("Kim"), "Kim"},
		{"no label: local part", "parity-test-b@example.com", nil, "parity-test-b"},
		{"blank label: local part", "kim@example.org", str("   "), "kim"},
		{"empty label: local part", "kim@example.org", str(""), "kim"},
		{"no @ keeps the value", "kim", nil, "kim"},
		{"leading @ keeps the value", "@example.org", nil, "@example.org"},
	}
	for _, c := range cases {
		if got := linkViewLabel(c.email, c.label); got != c.want {
			t.Errorf("%s: linkViewLabel(%q) = %q, want %q", c.name, c.email, got, c.want)
		}
	}
}
