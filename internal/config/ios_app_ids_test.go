package config

import "testing"

func TestParseIOSAppIDs(t *testing.T) {
	ids, err := parseIOSAppIDs(" KAZMSNYV43.to.schauer.schautrack , KAZMSNYV43.to.schauer.schautrack.staging.debug")
	if err != nil || len(ids) != 2 || ids[1] != "KAZMSNYV43.to.schauer.schautrack.staging.debug" {
		t.Fatalf("valid list: ids %v, err %v", ids, err)
	}
	if ids, err := parseIOSAppIDs(""); err != nil || ids != nil {
		t.Fatalf("empty: ids %v, err %v", ids, err)
	}
	for _, bad := range []string{
		"to.schauer.schautrack",              // no team id
		"kazmsnyv43.to.schauer.schautrack",   // team id is upper-case
		"KAZMSNYV4.to.schauer.schautrack",    // 9-character team id
		"KAZMSNYV43.schautrack",              // one-label bundle id
		"KAZMSNYV43.to.schauer.schau track",  // space
		"KAZMSNYV43.to.schauer.schautrack.*", // wildcard
	} {
		if _, err := parseIOSAppIDs(bad); err == nil {
			t.Errorf("%q: accepted, want an error", bad)
		}
	}
}
