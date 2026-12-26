package service

import (
	"encoding/json"
	"reflect"
	"testing"
)

// GET /api/settings' oidcAccounts carries two spellings of every key, and this
// pins both.
//
// Lower-case: the web client unlinks an SSO identity by the `id` it reads
// (client/src/pages/Settings/OIDCSettings.tsx). Untagged, the struct marshalled
// as "ID", the client sent no id, and every unlink was refused with 400.
// e2e/oidc.spec.ts drives the same path.
//
// Capitalized: the keys every server up to v2.11.4 sent. Installed Android apps
// 0.8.0-0.9.1 decode each account with a required "ID" and crash on the Account
// screen without it. This half stays until those app versions have aged out.
func TestOIDCAccountJSONKeys(t *testing.T) {
	acct := OIDCAccount{ID: 7, UserID: 3, Provider: "p", Subject: "s", Email: "e@x", CreatedAt: "2026-01-02"}
	want := map[string]any{
		"id": 7.0, "userId": 3.0, "provider": "p", "subject": "s", "email": "e@x", "createdAt": "2026-01-02",
		"ID": 7.0, "UserID": 3.0, "Provider": "p", "Subject": "s", "Email": "e@x", "CreatedAt": "2026-01-02",
	}
	// The handler marshals a slice inside a map; a pointer must not differ.
	for name, v := range map[string]any{
		"value":            acct,
		"pointer":          &acct,
		"in-handler-shape": map[string]any{"oidcAccounts": []OIDCAccount{acct}},
	} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if list, ok := got["oidcAccounts"].([]any); ok {
			got = list[0].(map[string]any)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %s, want keys and values %v", name, b, want)
		}
	}
}

// Servers up to v2.11.4 always sent "CreatedAt", empty or not (ListOIDCAccounts
// leaves it unset); the lower-case key stays omitempty as #900 shipped it.
func TestOIDCAccountJSONEmptyCreatedAt(t *testing.T) {
	b, err := json.Marshal(OIDCAccount{ID: 1})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if v, ok := got["CreatedAt"]; !ok || v != "" {
		t.Errorf(`"CreatedAt" = %v (present %v), want "" present: %s`, v, ok, b)
	}
	if _, ok := got["createdAt"]; ok {
		t.Errorf(`"createdAt" present on an empty value: %s`, b)
	}
}
