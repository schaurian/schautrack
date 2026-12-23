package handler

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// blackholePool builds a pool whose server accepts TCP connections and then
// never says a word — what a stopped or partitioned database looks like from
// the app when packets are dropped instead of refused. The DSN has no
// connect_timeout, so the only thing that can end a Ping is its context.
func blackholePool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})

	cfg, err := pgxpool.ParseConfig(fmt.Sprintf("postgres://user:pass@%s/db?sslmode=disable", ln.Addr()))
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("new pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// TestHealthAnswers503WhenPingHangs: with a database that never answers,
// GET /api/health must give up after healthPingTimeout and say 503, instead of
// hanging for as long as the caller is willing to wait. It goes through the
// real Health and the real constant, so lengthening the timeout past the bound
// or dropping it fails here.
func TestHealthAnswers503WhenPingHangs(t *testing.T) {
	pool := blackholePool(t)

	// The request context never ends on its own (like a probe client with a
	// generous timeout). Cancelled in cleanup before pool.Close runs (cleanups
	// are LIFO), so a mutated handler cannot wedge the pool teardown.
	reqCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	h := Health(pool, "test")
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/health", nil).WithContext(reqCtx)

	bound := healthPingTimeout + 2*time.Second
	start := time.Now()
	done := make(chan struct{})
	go func() {
		h(w, r)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(bound):
		t.Fatalf("/api/health still hanging after %v against an unresponsive database; want a 503 within healthPingTimeout (%v)", bound, healthPingTimeout)
	}
	if elapsed := time.Since(start); elapsed < healthPingTimeout/2 {
		t.Fatalf("answered after %v — the blackhole database should have held the ping until its deadline (%v); the test is not exercising the hang", elapsed, healthPingTimeout)
	}
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
}

// TestHealthPingTimeoutBelowProbeTimeouts: the ping deadline only helps if the
// prober is still listening when the 503 arrives. Every health check that
// calls /api/health — the chart's readinessProbe, the image HEALTHCHECK and
// the compose healthchecks — must allow strictly more than healthPingTimeout.
// The chart's readinessProbe must set timeoutSeconds explicitly: the kubelet
// default is 1s, below the ping deadline.
func TestHealthPingTimeoutBelowProbeTimeouts(t *testing.T) {
	root := filepath.Join("..", "..")
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return string(b)
	}
	check := func(where string, d time.Duration) {
		if d <= healthPingTimeout {
			t.Errorf("%s: health check timeout %v must exceed healthPingTimeout %v", where, d, healthPingTimeout)
		}
	}

	// Chart: the top-level readinessProbe block.
	values := read("helm/schautrack/values.yaml")
	i := strings.Index(values, "\nreadinessProbe:\n")
	if i < 0 {
		t.Fatal("values.yaml: no top-level readinessProbe")
	}
	block := values[i+1:]
	if j := regexp.MustCompile(`\n[A-Za-z]`).FindStringIndex(block[1:]); j != nil {
		block = block[:j[0]+1]
	}
	if !strings.Contains(block, "/api/health") {
		t.Fatal("values.yaml: readinessProbe no longer probes /api/health; revisit this test")
	}
	m := regexp.MustCompile(`(?m)^\s+timeoutSeconds:\s*(\d+)\s*$`).FindStringSubmatch(block)
	if m == nil {
		t.Errorf("values.yaml: readinessProbe has no timeoutSeconds; the kubelet default (1s) is below healthPingTimeout %v", healthPingTimeout)
	} else {
		n, _ := strconv.Atoi(m[1])
		check("helm readinessProbe", time.Duration(n)*time.Second)
	}

	// Dockerfile HEALTHCHECK.
	df := read("Dockerfile")
	if m := regexp.MustCompile(`HEALTHCHECK[^\n]*--timeout=(\d+s)`).FindStringSubmatch(df); m == nil {
		t.Error("Dockerfile: HEALTHCHECK without --timeout")
	} else {
		d, _ := time.ParseDuration(m[1])
		check("Dockerfile HEALTHCHECK", d)
	}

	// Compose files: each healthcheck whose test hits /api/health.
	hc := regexp.MustCompile(`(?m)^\s+test:\s*\[[^\]]*/api/health[^\]]*\]\s*\n(?:\s+\w+:[^\n]*\n)*?\s+timeout:\s*(\d+s)`)
	for _, f := range []string{"compose.yml", "compose.dev.yml", "compose.test.yml"} {
		ms := hc.FindAllStringSubmatch(read(f), -1)
		if len(ms) == 0 {
			t.Errorf("%s: no /api/health healthcheck with a timeout found", f)
		}
		for _, m := range ms {
			d, _ := time.ParseDuration(m[1])
			check(f, d)
		}
	}
}
