package handler

import (
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Test 2: the fingerprint → android:apk-key-hash: derivation, on two fixed
// vectors whose base64url forms were computed independently (Python's
// base64.urlsafe_b64encode, padding stripped).
func TestAndroidAPKKeyHashOrigin(t *testing.T) {
	tests := []struct{ fp, want string }{
		{
			"00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F",
			"android:apk-key-hash:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
		},
		{
			// lower case is the same certificate
			"14:6d:e9:83:c5:73:06:50:d8:ee:b9:95:2f:34:fc:64:16:a0:83:42:e6:1d:be:a8:8a:04:96:b2:3f:cf:44:e5",
			"android:apk-key-hash:FG3pg8VzBlDY7rmVLzT8ZBagg0LmHb6oigSWsj_PROU",
		},
	}
	for _, tt := range tests {
		got, err := AndroidAPKKeyHashOrigin(tt.fp)
		if err != nil || got != tt.want {
			t.Errorf("AndroidAPKKeyHashOrigin(%s) = %q, %v; want %q", tt.fp, got, err, tt.want)
		}
	}
	for _, bad := range []string{"", "AB:CD", "ZZ:" + strings.Repeat("00:", 31)[:92], strings.Repeat("AB:", 33)[:98]} {
		if got, err := AndroidAPKKeyHashOrigin(bad); err == nil {
			t.Errorf("AndroidAPKKeyHashOrigin(%q) = %q, want an error", bad, got)
		}
	}
}

func TestPasskeyRPOrigins(t *testing.T) {
	fps := []string{
		"00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F",
		"not-a-fingerprint",
	}
	got := strings.Join(PasskeyRPOrigins(nil, "schautrack.example", fps), " ")
	want := "https://schautrack.example android:apk-key-hash:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	if got != want {
		t.Errorf("default origins = %q, want %q", got, want)
	}
	configured := []string{"https://a.example", "https://b.example"}
	got = strings.Join(PasskeyRPOrigins(configured, "a.example", fps[:1]), " ")
	want = "https://a.example https://b.example android:apk-key-hash:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	if got != want {
		t.Errorf("configured origins = %q, want %q", got, want)
	}
	if len(configured) != 2 {
		t.Errorf("PasskeyRPOrigins modified its input: %v", configured)
	}
}

// The derived origin must actually satisfy go-webauthn's origin check for a
// ceremony reported by the app — and a different app's key must not.
func TestPasskeyRPOrigins_AcceptedByWebAuthn(t *testing.T) {
	fp := "14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5"
	w, err := webauthn.New(&webauthn.Config{
		RPID:          "schautrack.example",
		RPDisplayName: "Schautrack",
		RPOrigins:     PasskeyRPOrigins(nil, "schautrack.example", []string{fp}),
	})
	if err != nil {
		t.Fatalf("webauthn.New rejected the origin list: %v", err)
	}
	verify := func(origin string) error {
		cd := protocol.CollectedClientData{Type: protocol.AssertCeremony, Challenge: "c", Origin: origin}
		return cd.Verify("c", protocol.AssertCeremony, w.Config.RPOrigins, w.Config.RPOpaqueOrigins,
			w.Config.RPTopOrigins, w.Config.RPTopOriginVerificationMode, false)
	}
	for _, ok := range []string{"android:apk-key-hash:FG3pg8VzBlDY7rmVLzT8ZBagg0LmHb6oigSWsj_PROU", "https://schautrack.example"} {
		if err := verify(ok); err != nil {
			t.Errorf("origin %q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"android:apk-key-hash:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", // another signing key
		"android:apk-key-hash:FG3pg8VzBlDY7rmVLzT8ZBagg0LmHb6oigSWsj_PRO",  // truncated
		"https://evil.example",
	} {
		if err := verify(bad); err == nil {
			t.Errorf("origin %q accepted, want rejected", bad)
		}
	}
}

// Test 3: the admin passkeys_rp_origins validator accepts an
// android:apk-key-hash: origin of exactly 43 base64url characters and still
// rejects every other non-http(s) value.
func TestValidOriginList_AndroidAPKKeyHash(t *testing.T) {
	good := "android:apk-key-hash:FG3pg8VzBlDY7rmVLzT8ZBagg0LmHb6oigSWsj_PROU"
	for _, v := range []string{good, "https://schautrack.example," + good, good + ", http://localhost:3000"} {
		if err := validOriginList(v); err != nil {
			t.Errorf("validOriginList(%q) = %v, want nil", v, err)
		}
	}
	for _, v := range []string{
		"android:apk-key-hash:short",
		good + "A",                   // 44 characters
		good[:len(good)-1] + "=",     // padding
		good[:len(good)-1] + "+",     // standard, not url-safe, alphabet
		"android:apk-key-hash:",      // empty
		"android:other:" + good[21:], // different prefix
		"ftp://x",
		"https://schautrack.example/",
	} {
		if err := validOriginList(v); err == nil {
			t.Errorf("validOriginList(%q) = nil, want an error", v)
		}
	}
}
