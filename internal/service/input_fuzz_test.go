package service

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// FuzzVerifyCaptcha drives the captcha answer check with arbitrary session
// tokens and answers.
//
// The token is built the way GenerateCaptcha builds it — the visual answer,
// then "|" and the arithmetic answer — from fuzzed parts, so malformed and
// legacy (no "|") tokens are covered too. CAPTCHA_BYPASS is cleared: the
// target is the real comparison, not the E2E escape hatch.
//
// Properties asserted:
//
//   - never panics;
//   - accepted exactly when the trimmed answer is non-empty and case-folds to
//     the trimmed visual answer, or equals the arithmetic answer, or
//     case-folds to its spelled-out word. The oracle uses strings.EqualFold
//     on purpose: VerifyCaptcha folds with Unicode rules, so U+212A (Kelvin)
//     matches "K", and an oracle built on ToUpper would report that as a
//     false crasher;
//   - a blank or whitespace-only answer is never accepted, whatever the token
//     (a "|7" token used to accept "  ").
func FuzzVerifyCaptcha(f *testing.F) {
	f.Setenv("CAPTCHA_BYPASS", "")
	seeds := []struct {
		svg    string
		alt    int
		hasAlt bool
		answer string
	}{
		{"CDEFH", 7, true, "cdefh"},
		{"CDEFH", 7, true, " CDEFH "},
		{"CDEFH", 7, true, "7"},
		{"CDEFH", 7, true, "Seven"},
		{"CDEFH", 7, true, "seven "},
		{"CDEFH", 7, true, "8"},
		{"CDEFH", 7, true, ""},
		{"KLMNP", 3, true, "KLMNP"},  // Kelvin sign folds to K
		{"CDEFH", 0, false, "cdefh"}, // legacy visual-only token
		{"CDEFH", 0, false, "0"},
		{"CDEFH", 25, true, "25"}, // beyond numberWords: digits only
		{"CDEFH", -3, true, "-3"},
		// Regression: an empty visual half accepted a whitespace-only answer.
		{"", 7, true, "  "},
		{"   ", 7, true, "\t"},
		{"", 0, false, " "},
		{"CDEFH|7", 7, true, "CDEFH|7"},
	}
	for _, s := range seeds {
		f.Add(s.svg, s.alt, s.hasAlt, s.answer)
	}

	f.Fuzz(func(t *testing.T, svg string, alt int, hasAlt bool, answer string) {
		token := svg
		altStr := ""
		if hasAlt {
			altStr = strconv.Itoa(alt)
			token = svg + "|" + altStr
		}
		got := VerifyCaptcha(token, answer)

		u := strings.TrimSpace(answer)
		// The visual half is everything before the first "|".
		visual := token
		if i := strings.IndexByte(token, '|'); i >= 0 {
			visual = token[:i]
			altStr = token[i+1:]
		} else {
			altStr = ""
		}
		want := false
		if u != "" && token != "" {
			if strings.EqualFold(strings.TrimSpace(visual), u) {
				want = true
			}
			if altStr != "" {
				a := strings.TrimSpace(altStr)
				if u == a {
					want = true
				}
				if n, err := strconv.Atoi(a); err == nil && strings.EqualFold(u, numberWord(n)) {
					want = true
				}
			}
		}
		if got != want {
			t.Fatalf("VerifyCaptcha(%q, %q) = %v, want %v", token, answer, got, want)
		}
		if got && u == "" {
			t.Fatalf("VerifyCaptcha(%q, %q) accepted a blank answer", token, answer)
		}
	})
}

var hhmmRe = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)

// FuzzValidateTimeOfDay drives the todo time-of-day parser.
//
// The result is stored as a todo's time_of_day and sorted as text, so it has
// to be canonical.
//
// Properties asserted:
//
//   - never panics;
//   - a non-nil result is exactly "HH:MM" with HH < 24 and MM < 60;
//   - the result is a fixed point: validating it again returns it unchanged;
//   - a non-nil result keeps the input's numbers: it parses back to the same
//     hour and minute the trimmed input spelt.
func FuzzValidateTimeOfDay(f *testing.F) {
	for _, s := range []string{
		"08:30", "8:30", "23:59", "00:00", " 7:05 ", "24:00", "12:60", "1:2",
		"", "   ", "noon", "08:30:00", "-1:30", "+8:30", "08:3a", "١٢:٣٠", "08：30",
		"999:00", "08:30\n", "\t08:30",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		got := ValidateTimeOfDay(raw)
		if got == nil {
			return
		}
		if !hhmmRe.MatchString(*got) {
			t.Fatalf("ValidateTimeOfDay(%q) = %q, not a canonical HH:MM", raw, *got)
		}
		again := ValidateTimeOfDay(*got)
		if again == nil || *again != *got {
			t.Fatalf("ValidateTimeOfDay(%q) = %q, but validating that again gives %v", raw, *got, again)
		}
		h, m, ok := strings.Cut(strings.TrimSpace(raw), ":")
		if !ok {
			t.Fatalf("ValidateTimeOfDay(%q) = %q from an input with no colon", raw, *got)
		}
		hi, err1 := strconv.Atoi(h)
		mi, err2 := strconv.Atoi(m)
		if err1 != nil || err2 != nil || *got != strconv.Itoa(100 + hi)[1:]+":"+strconv.Itoa(100 + mi)[1:] {
			t.Fatalf("ValidateTimeOfDay(%q) = %q, which is not the time the input spelt", raw, *got)
		}
	})
}

// FuzzTimezoneHelpers drives the zone helpers with arbitrary zone names, the
// way they arrive from a header, a cookie, a registration form or an import
// file.
//
// Properties asserted (none depends on which zones the host's tzdata has):
//
//   - never panics;
//   - ValidTimezone never accepts "" or "Local" (the server's own zone), nor a
//     name that could step outside the zoneinfo directory;
//   - FormatDateInTz always yields a real YYYY-MM-DD date and FormatTimeInTz
//     a real HH:MM, valid zone or not;
//   - NowInTz, FormatDateInTz and FormatTimeInTz agree with each other;
//   - for a name LoadLocation refuses, all three fall back to UTC.
func FuzzTimezoneHelpers(f *testing.F) {
	seeds := []string{
		"UTC", "Etc/UTC", "Europe/Berlin", "America/Argentina/Buenos_Aires",
		"Etc/GMT+5", "Etc/GMT-14", "Pacific/Kiritimati", "Asia/Kathmandu",
		"", "Local", " UTC", "UTC ", "utc", "Europe%2FBerlin", "../../etc/passwd",
		"/etc/localtime", "Europe/../UTC", "\x00", "Europe/Berlin\n",
		strings.Repeat("A/", 200),
	}
	for i, s := range seeds {
		f.Add(s, int64(i)*86_399_999)
	}
	// Bound the instant to the app's date range (1900..2200) so the year
	// always formats as four digits.
	lo := time.Date(1900, 1, 2, 0, 0, 0, 0, time.UTC).Unix()
	hi := time.Date(2200, 12, 30, 0, 0, 0, 0, time.UTC).Unix()

	f.Fuzz(func(t *testing.T, tz string, sec int64) {
		span := hi - lo
		off := sec % span
		if off < 0 {
			off += span
		}
		at := time.Unix(lo+off, 0)

		valid := ValidTimezone(tz)
		if valid && (tz == "" || tz == "Local" || strings.Contains(tz, "..") || strings.HasPrefix(tz, "/")) {
			t.Fatalf("ValidTimezone(%q) = true", tz)
		}

		date := FormatDateInTz(at, tz)
		if d, err := time.Parse("2006-01-02", date); err != nil || d.Format("2006-01-02") != date {
			t.Fatalf("FormatDateInTz(%v, %q) = %q, not a date", at, tz, date)
		}
		clock := FormatTimeInTz(at, tz)
		if !hhmmRe.MatchString(clock) {
			t.Fatalf("FormatTimeInTz(%v, %q) = %q, not HH:MM", at, tz, clock)
		}
		local := NowInTz(at, tz)
		if local.Format("2006-01-02") != date || local.Format("15:04") != clock {
			t.Fatalf("NowInTz(%v, %q) = %v disagrees with FormatDateInTz %q / FormatTimeInTz %q",
				at, tz, local, date, clock)
		}
		if !local.Equal(at) {
			t.Fatalf("NowInTz(%v, %q) = %v names a different instant", at, tz, local)
		}
		if _, err := time.LoadLocation(tz); err != nil {
			if date != at.UTC().Format("2006-01-02") || clock != at.UTC().Format("15:04") {
				t.Fatalf("zone %q does not load, but the helpers did not fall back to UTC: %q %q",
					tz, date, clock)
			}
		}
	})
}
