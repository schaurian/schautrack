package main

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// TestUploadRoutesExtendTheirDeadlines reads main.go (the router is assembled
// inside main()) and fails when a route that takes a file loses its
// uploadDeadline. Without it a photo or backup on a slow uplink outlasts the
// server's 15 s ReadTimeout and fails half-way through the body, which the
// handler can only report as a timeout (handler/upload_deadline_test.go).
//
// uploadDeadline must come after the auth/CSRF middleware on the line, so a
// caller who may not use the route never gets the long window.
func TestUploadRoutesExtendTheirDeadlines(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	routes := []string{`Post("/api/ai/estimate"`, `Post("/settings/import"`}
	found := map[string]bool{}
	for i, line := range strings.Split(string(src), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		for _, route := range routes {
			if !strings.Contains(line, route) {
				continue
			}
			found[route] = true
			at := strings.Index(line, "uploadDeadline")
			if at < 0 {
				t.Errorf("main.go:%d: %s is registered without uploadDeadline", i+1, route)
				continue
			}
			if csrf := strings.Index(line, "session.CsrfProtection"); csrf < 0 || csrf > at {
				t.Errorf("main.go:%d: %s must run uploadDeadline after session.CsrfProtection", i+1, route)
			}
		}
	}
	for _, route := range routes {
		if !found[route] {
			t.Errorf("route %s not found in main.go; the scan no longer matches the source", route)
		}
	}
	if !strings.Contains(string(src), "uploadDeadline := middleware.UploadDeadline(handler.UploadReadTimeout, handler.UploadWriteTimeout)") {
		t.Error("uploadDeadline must be middleware.UploadDeadline with the handler's upload timeouts")
	}
	if !strings.Contains(string(src), "srv := newHTTPServer(") {
		t.Error("main must build its server with newHTTPServer, whose timeouts this file checks")
	}
}

// TestHTTPServerTimeouts pins the server-wide defaults. The header timeout is
// the slowloris guard and must exist on its own (a zero falls back to
// ReadTimeout); the whole-request ReadTimeout stays short for ordinary routes,
// since only the upload routes need longer and they extend it per request.
func TestHTTPServerTimeouts(t *testing.T) {
	srv := newHTTPServer(context.Background(), ":0", http.NotFoundHandler())
	if srv.ReadHeaderTimeout <= 0 || srv.ReadHeaderTimeout > srv.ReadTimeout {
		t.Errorf("ReadHeaderTimeout = %v, want > 0 and <= ReadTimeout (%v)", srv.ReadHeaderTimeout, srv.ReadTimeout)
	}
	if srv.ReadTimeout != 15*time.Second {
		t.Errorf("ReadTimeout = %v, want 15s for ordinary routes", srv.ReadTimeout)
	}
	if srv.WriteTimeout != 60*time.Second || srv.IdleTimeout != 60*time.Second {
		t.Errorf("WriteTimeout/IdleTimeout = %v/%v, want 60s/60s", srv.WriteTimeout, srv.IdleTimeout)
	}
}
