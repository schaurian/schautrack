package main

import (
	"os"
	"strings"
	"testing"
)

// The overlay of stored admin settings only helps if main applies it after
// the migrations (which create admin_settings) and before anything is built
// from cfg. Moved below the limiters, trust_proxy=false from /admin would be
// read and then ignored again. Like the other main.go guards it reads the
// source, because the server is assembled inside main().
func TestMainAppliesAdminSettingsBeforeBuildingFromConfig(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	body := src[strings.Index(src, "func main()"):]
	apply := strings.Index(body, "cfg = applyAdminSettings(ctx, pool, cfg)")
	if apply < 0 {
		t.Fatal("main() no longer calls cfg = applyAdminSettings(ctx, pool, cfg)")
	}
	if schema := strings.Index(body, "database.InitSchemaWithRetry("); schema < 0 || schema > apply {
		t.Error("applyAdminSettings must run after the migrations that create admin_settings")
	}
	for _, built := range []string{"middleware.NewRateLimiter(", "service.NewEmailService(", "handler.NewOIDCHandler(", "webauthn.New(", "newRouter()", "chi.NewRouter()"} {
		if i := strings.Index(body, built); i >= 0 && i < apply {
			t.Errorf("%s is built from cfg before applyAdminSettings runs", built)
		}
	}
}
