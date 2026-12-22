package config

import "testing"

// DATA-34: boolean settings compared against "false" alone, so FALSE, 0 and
// off left a default-on feature on.
func TestIsFalse(t *testing.T) {
	for _, v := range []string{"false", "FALSE", "False", " false ", "0", "no", "off", "OFF", "disabled"} {
		if !IsFalse(v) {
			t.Errorf("IsFalse(%q) = false, want true", v)
		}
	}
	for _, v := range []string{"", "true", "1", "yes", "on", "garbage"} {
		if IsFalse(v) {
			t.Errorf("IsFalse(%q) = true, want false", v)
		}
	}
}

func TestLoadReadsBarcodeOffSpellings(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://x@localhost/x")
	for _, v := range []string{"FALSE", "0", "off"} {
		t.Setenv("ENABLE_BARCODE", v)
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.EnableBarcode {
			t.Errorf("ENABLE_BARCODE=%q: EnableBarcode = true", v)
		}
	}
}
