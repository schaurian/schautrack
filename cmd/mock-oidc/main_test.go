package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// The stub must satisfy the same client the server uses: discovery, the code
// flow with state and nonce, and an ID token go-oidc verifies, carrying the
// identity set through the control endpoint.
func TestMockOIDCRoundTrip(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &provider{clientID: "schautrack-e2e", redirectPrefix: "http://localhost:3000/auth/oidc/callback", key: key, codes: map[string]grant{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET /authorize", p.authorize)
	mux.HandleFunc("POST /token", p.token)
	mux.HandleFunc("GET /jwks", p.jwks)
	mux.HandleFunc("POST /control/identity", p.setIdentity)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p.issuer = srv.URL

	resp, err := http.Post(srv.URL+"/control/identity", "application/json",
		strings.NewReader(`{"sub":"s-1","email":"who@test.local","email_verified":true}`))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("control: %v %v", err, resp)
	}
	resp.Body.Close()

	ctx := context.Background()
	prov, err := oidc.NewProvider(ctx, srv.URL)
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	cfg := oauth2.Config{ClientID: "schautrack-e2e", ClientSecret: "x", Endpoint: prov.Endpoint(),
		RedirectURL: "http://localhost:3000/auth/oidc/callback", Scopes: []string{oidc.ScopeOpenID, "email"}}

	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err = noFollow.Get(cfg.AuthCodeURL("st-1", oidc.Nonce("n-1")))
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize: %v %v", err, resp)
	}
	resp.Body.Close()
	back, _ := url.Parse(resp.Header.Get("Location"))
	if back.Query().Get("state") != "st-1" || back.Query().Get("code") == "" {
		t.Fatalf("authorize redirect = %s", back)
	}

	// Only the registered callback gets a code.
	evil := cfg
	evil.RedirectURL = "https://evil.example/cb"
	resp, err = noFollow.Get(evil.AuthCodeURL("st-2", oidc.Nonce("n-2")))
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("authorize to an unregistered redirect_uri = %v %v, want 400", err, resp)
	}
	resp.Body.Close()

	tok, err := cfg.Exchange(ctx, back.Query().Get("code"))
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := prov.Verifier(&oidc.Config{ClientID: "schautrack-e2e"}).Verify(ctx, raw)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	var claims identity
	if err := idt.Claims(&claims); err != nil || idt.Nonce != "n-1" || claims != (identity{"s-1", "who@test.local", true}) {
		t.Fatalf("id token = nonce %q claims %+v (%v)", idt.Nonce, claims, err)
	}
	if _, err := cfg.Exchange(ctx, back.Query().Get("code")); err == nil {
		t.Fatal("a code was redeemed twice")
	}
}
