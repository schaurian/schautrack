package main

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Profiling is off unless PPROF_ADDR is set.
func TestPprofOffByDefault(t *testing.T) {
	srv, err := newPprofServer("")
	if err != nil || srv != nil {
		t.Fatalf("newPprofServer(\"\") = %v, %v; want no server and no error", srv, err)
	}
}

// A profile leaks memory contents and stacks, so the listener must never be
// reachable from outside the pod: anything but a loopback address is refused.
func TestPprofRefusesNonLoopbackAddresses(t *testing.T) {
	for _, addr := range []string{":6060", "0.0.0.0:6060", "[::]:6060", "10.0.0.5:6060", "schautrack:6060", "6060"} {
		if srv, err := newPprofServer(addr); err == nil || srv != nil {
			t.Errorf("newPprofServer(%q) = %v, %v; want an error", addr, srv, err)
		}
	}
	for _, addr := range []string{"127.0.0.1:6060", "[::1]:6060", "localhost:6060"} {
		if srv, err := newPprofServer(addr); err != nil || srv == nil {
			t.Errorf("newPprofServer(%q) = %v, %v; want a server", addr, srv, err)
		}
	}
}

// The profiling server's own mux serves the profiles.
func TestPprofServerServesProfiles(t *testing.T) {
	srv, err := newPprofServer("127.0.0.1:6060")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/debug/pprof/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "goroutine") {
		t.Fatalf("GET /debug/pprof/ = %d, want the pprof index", rec.Code)
	}
}

// Importing net/http/pprof registers its handlers on http.DefaultServeMux as
// a side effect. That is harmless only while nothing serves DefaultServeMux,
// so no production code may use it, directly or through a nil handler.
func TestNothingServesDefaultServeMux(t *testing.T) {
	bad := regexp.MustCompile(`DefaultServeMux|\bhttp\.Handle(Func)?\(|ListenAndServe(TLS)?\([^)]*,\s*nil\)|Handler:\s*nil\b`)
	for _, root := range []string{".", "../../internal"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for i, line := range strings.Split(string(src), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "//") {
					continue
				}
				if bad.MatchString(line) {
					t.Errorf("%s:%d serves http.DefaultServeMux, where net/http/pprof registers itself: %s", path, i+1, strings.TrimSpace(line))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
