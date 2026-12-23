package service

import (
	"regexp"
	"strings"
	"testing"
)

func TestMaskEmail(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"nina@example.org", "n***@example.org"},
		{"n@example.org", "n***@example.org"},
		{"ülrich@beispiel.de", "ü***@beispiel.de"}, // rune-safe: never half a character
		{"a@b@example.org", "a***@example.org"},
		{"@example.org", "***"},
		{"no-at-sign", "***"},
		{"", "***"},
	} {
		if got := MaskEmail(tc.in); got != tc.want {
			t.Errorf("MaskEmail(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Every locale renders the notice with the masked address, without a link,
// and names support only when SUPPORT_EMAIL is set.
func TestEmailChangedNoticeRendersInEveryLocale(t *testing.T) {
	link := regexp.MustCompile(`(?i)https?://|href=|<a\b`)
	for lang := range supportedEmailLangs {
		for _, support := range []string{"help@example.org", ""} {
			r, err := renderEmail("email_changed_notice", lang, map[string]any{"NewEmail": MaskEmail("nina@example.org"), "SupportEmail": support})
			if err != nil {
				t.Fatalf("%s: %v", lang, err)
			}
			if r.Subject == "" || strings.ContainsAny(r.Subject, "\r\n") {
				t.Errorf("%s: subject %q", lang, r.Subject)
			}
			for part, body := range map[string]string{"text": r.Text, "html": r.HTML} {
				if !strings.Contains(body, "n***@example.org") {
					t.Errorf("%s %s: no masked address in %q", lang, part, body)
				}
				if strings.Contains(body, "nina@") {
					t.Errorf("%s %s: unmasked address in %q", lang, part, body)
				}
				if link.MatchString(body) {
					t.Errorf("%s %s: carries a link: %q", lang, part, body)
				}
				if got := strings.Contains(body, "help@example.org"); got != (support != "") {
					t.Errorf("%s %s (support=%q): names support = %v", lang, part, support, got)
				}
			}
		}
	}
	en, _ := renderEmail("email_changed_notice", "en", map[string]any{"NewEmail": "n***@example.org"})
	de, _ := renderEmail("email_changed_notice", "de", map[string]any{"NewEmail": "n***@example.org"})
	if en.Subject == de.Subject {
		t.Errorf("de subject is not translated: %q", de.Subject)
	}
}
