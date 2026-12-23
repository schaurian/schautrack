package service

import (
	"encoding/json"
	"testing"
)

// The web client unlinks an SSO identity by the `id` it reads from
// GET /api/settings' oidcAccounts (client/src/pages/Settings/OIDCSettings.tsx).
// Untagged, the struct marshalled as "ID", the client sent no id, and every
// unlink was refused with 400. e2e/oidc.spec.ts drives the same path.
func TestOIDCAccountJSONKeys(t *testing.T) {
	b, err := json.Marshal(OIDCAccount{ID: 7, UserID: 3, Provider: "p", Subject: "s", Email: "e@x"})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"id": 7.0, "userId": 3.0, "provider": "p", "subject": "s", "email": "e@x"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v (json: %s)", k, got[k], v, b)
		}
	}
	if len(got) != len(want) {
		t.Errorf("unexpected keys in %s", b)
	}
}
