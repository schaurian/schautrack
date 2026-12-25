package middleware

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"schautrack/internal/service"
)

func TestNormalizeTimezone(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"", ""},
		{"UTC", "UTC"},
		{"Europe/Berlin", "Europe/Berlin"},
		{"Europe%2FBerlin", "Europe/Berlin"}, // legacy URL-encoded cookies
		{"America%2FArgentina%2FBuenos_Aires", "America/Argentina/Buenos_Aires"},
		{"Not/A/Zone", ""},
		{"Europe%ZZBerlin", ""},        // invalid percent-encoding falls through to LoadLocation, which fails
		{"Etc/GMT+5", "Etc/GMT+5"},     // "+" is part of the name, not an encoded space
		{"Etc%2FGMT%2B5", "Etc/GMT+5"}, // the same zone from a legacy encoded cookie
		{"Local", ""},                  // the server's own zone, never a user's
	}
	for _, c := range cases {
		got := normalizeTimezone(c.in)
		if got != c.want {
			t.Errorf("normalizeTimezone(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestRememberClientTimezoneSetsSecureCookieForSecureRequests(t *testing.T) {
	cases := []struct {
		name       string
		forwarded  string
		tls        bool
		wantSecure bool
	}{
		{"plain HTTP", "", false, false},
		{"TLS", "", true, true},
		{"TLS at proxy", "https", false, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("X-Timezone", "Europe/Berlin")
			req.Header.Set("X-Forwarded-Proto", tc.forwarded)
			if tc.tls {
				req.TLS = &tls.ConnectionState{}
			}
			rec := httptest.NewRecorder()

			RememberClientTimezone(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(rec, req)

			cookies := rec.Result().Cookies()
			if len(cookies) != 1 {
				t.Fatalf("cookie count = %d, want 1", len(cookies))
			}
			if got := cookies[0].Secure; got != tc.wantSecure {
				t.Errorf("Secure = %t, want %t", got, tc.wantSecure)
			}
		})
	}
}

// FuzzNormalizeTimezone drives the X-Timezone header / timezone cookie
// normaliser with arbitrary values.
//
// Properties asserted (none depends on which zones the host's tzdata has):
//
//   - never panics;
//   - a non-empty result is a zone service.ValidTimezone accepts — never
//     "Local", never "" — because registrationTimezone stores it as the new
//     account's zone without checking again;
//   - a value that already is a valid zone comes back unchanged ("Etc/GMT+5"
//     used to lose its "+" to url.QueryUnescape and be dropped);
//   - the result is a fixed point: normalising it again returns it.
func FuzzNormalizeTimezone(f *testing.F) {
	for _, s := range []string{
		"", "UTC", "Europe/Berlin", "Europe%2FBerlin", "Etc/GMT+5", "Etc%2FGMT%2B5",
		"Etc/GMT-14", "Local", "Local%20", "%4Cocal", "Not/A/Zone", "Europe%ZZBerlin",
		"..%2F..%2Fetc%2Fpasswd", "%2Fetc%2Flocaltime", "UTC%00", "+", "%2B",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		got := normalizeTimezone(raw)
		if got != "" && !service.ValidTimezone(got) {
			t.Fatalf("normalizeTimezone(%q) = %q, which ValidTimezone rejects", raw, got)
		}
		if service.ValidTimezone(raw) && got != raw {
			t.Fatalf("normalizeTimezone(%q) = %q, want the valid zone unchanged", raw, got)
		}
		if got != "" && normalizeTimezone(got) != got {
			t.Fatalf("normalizeTimezone(%q) = %q, but normalising that gives %q", raw, got, normalizeTimezone(got))
		}
	})
}
