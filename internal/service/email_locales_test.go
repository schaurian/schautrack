package service

import (
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// emailLocales is every language the web app ships; each one gets the full
// set of transactional emails, or a user reading the app in that language
// receives an English email instead.
var emailLocales = []string{"en", "de", "es", "fr", "it", "nl", "pl", "pt"}

var templateAction = regexp.MustCompile(`\{\{[^}]*\}\}`)

// TestEmailTemplatesHaveTheSameFilesInEveryLocale: renderEmail falls back to
// English per *language*, not per file, so a template one locale lacks is an
// error at send time, not a fallback.
func TestEmailTemplatesHaveTheSameFilesInEveryLocale(t *testing.T) {
	want := emailTemplateFiles(t, "en")
	if len(want) == 0 {
		t.Fatal("no English email templates found; the embed path moved")
	}
	for _, lang := range emailLocales[1:] {
		if got := emailTemplateFiles(t, lang); !slices.Equal(got, want) {
			t.Errorf("%s templates = %v, want the same files as en %v", lang, got, want)
		}
	}
}

// TestEmailTemplatesKeepEveryPlaceholder: a translation that drops {{.Code}}
// sends a reset email without the code; one that drops an {{if}} branch
// changes what the user is told.
func TestEmailTemplatesKeepEveryPlaceholder(t *testing.T) {
	for _, file := range emailTemplateFiles(t, "en") {
		want := templateActions(t, "en", file)
		for _, lang := range emailLocales[1:] {
			if got := templateActions(t, lang, file); !slices.Equal(got, want) {
				t.Errorf("%s/%s actions = %v, want %v (as in en)", lang, file, got, want)
			}
		}
	}
}

// emailRegister is the form of address each language's emails must not use,
// because the web app and the app address the user the other way. A German
// user who is "du" on every screen and "Sie" in the password reset mail reads
// two different products. The patterns are case-sensitive where the language
// is (German "Sie" vs "sie" = they). RE2's \b is ASCII-only ("êtes" would
// match "tes"), hence wordOf.
var emailRegister = map[string]struct {
	forbidden *regexp.Regexp
	want      string
}{
	"de": {wordOf(`Sie|Ihr|Ihre|Ihren|Ihrem|Ihrer|Ihres|Ihnen`), "du (as the web app)"},
	"fr": {wordOf(`(?i:tu|ton|ta|tes|toi)`), "vous (as the web app)"},
	"pt": {wordOf(`(?i:e-mail)`), `"email" (as the web app)`},
}

// wordOf matches the alternatives as whole words in any script.
func wordOf(alternatives string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^\p{L}])(?:` + alternatives + `)(?:$|[^\p{L}])`)
}

func TestEmailTemplatesMatchTheAppsFormOfAddress(t *testing.T) {
	for lang, rule := range emailRegister {
		for _, file := range emailTemplateFiles(t, lang) {
			body := readEmailTemplate(t, lang, file)
			if m := rule.forbidden.FindString(templateAction.ReplaceAllString(body, "")); m != "" {
				t.Errorf("%s/%s uses %q; write %s", lang, file, m, rule.want)
			}
		}
	}
}

func emailTemplateFiles(t *testing.T, lang string) []string {
	t.Helper()
	entries, err := fs.ReadDir(emailTemplatesFS, path.Join("emailtemplates", lang))
	if err != nil {
		t.Fatalf("read %s templates: %v", lang, err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	return names
}

func readEmailTemplate(t *testing.T, lang, file string) string {
	t.Helper()
	b, err := fs.ReadFile(emailTemplatesFS, path.Join("emailtemplates", lang, file))
	if err != nil {
		t.Fatalf("read %s/%s: %v", lang, file, err)
	}
	return string(b)
}

// templateActions lists the template actions in order, whitespace-normalised.
func templateActions(t *testing.T, lang, file string) []string {
	t.Helper()
	var out []string
	for _, a := range templateAction.FindAllString(readEmailTemplate(t, lang, file), -1) {
		out = append(out, strings.Join(strings.Fields(a), " "))
	}
	return out
}
