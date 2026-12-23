package config

import (
	"encoding/json"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func readRepoFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(repoRootPath(name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}

// TestChartStartupProbeOutlastsMigrationRetries ties the chart's startup probe
// to the code it has to wait for. cmd/server runs InitSchemaWithRetry before it
// listens, and retrySchemaInit sleeps initialDelay*2^(n-1) after each failed
// attempt but the last. Without a startup window longer than that backoff,
// liveness (10 s delay, 30 s period, 3 failures, ~100 s) killed the container
// while it was still retrying against a database that was not up yet.
func TestChartStartupProbeOutlastsMigrationRetries(t *testing.T) {
	main := readRepoFile(t, "cmd/server/main.go")
	m := regexp.MustCompile(`database\.InitSchemaWithRetry\(ctx, pool, (\d+)\)`).FindStringSubmatch(main)
	if m == nil {
		t.Fatal("cmd/server/main.go no longer calls InitSchemaWithRetry(ctx, pool, N); update this test")
	}
	retries, _ := strconv.Atoi(m[1])
	if !strings.Contains(readRepoFile(t, "internal/database/migrations.go"),
		"retrySchemaInit(maxRetries, time.Second,") {
		t.Fatal("InitSchemaWithRetry's initial backoff is no longer time.Second; update this test")
	}
	var backoff time.Duration
	for attempt := 1; attempt < retries; attempt++ {
		backoff += time.Second << (attempt - 1)
	}

	block := topLevelBlock(t, readRepoFile(t, "helm/schautrack/values.yaml"), "startupProbe")
	if p := probePath.FindStringSubmatch(block); p == nil || p[1] != "/api/livez" {
		t.Errorf("startupProbe must probe /api/livez (the listener, never the database); block:\n%s", block)
	}
	field := func(name string, def int) int {
		f := regexp.MustCompile(`(?m)^\s+` + name + `:\s*(\d+)\s*$`).FindStringSubmatch(block)
		if f == nil {
			return def
		}
		n, _ := strconv.Atoi(f[1])
		return n
	}
	// Kubernetes defaults: initialDelaySeconds 0, periodSeconds 10, failureThreshold 3.
	window := time.Duration(field("initialDelaySeconds", 0)+field("periodSeconds", 10)*field("failureThreshold", 3)) * time.Second
	if window <= backoff {
		t.Errorf("startupProbe window %v does not outlast the %v of migration backoff (%d retries); "+
			"liveness would kill a pod that is still retrying", window, backoff, retries)
	}
}

// TestRenovateImagePinnedByDigest: the Renovate job holds RENOVATE_TOKEN, a PAT
// that can push to the repo. A floating tag lets whoever controls the tag run
// code with it; a digest pins the exact image. The tag stays in the reference
// so Renovate can still offer (and digest-pin) the next version.
func TestRenovateImagePinnedByDigest(t *testing.T) {
	wf := readRepoFile(t, ".github/workflows/renovate.yml")
	m := regexp.MustCompile(`(?m)^\s+image:\s*(\S+)`).FindStringSubmatch(wf)
	if m == nil {
		t.Fatal("renovate.yml has no container image")
	}
	if !regexp.MustCompile(`^renovate/renovate:[0-9][\w.-]*@sha256:[0-9a-f]{64}$`).MatchString(m[1]) {
		t.Errorf("renovate.yml image %q is not pinned as renovate/renovate:<tag>@sha256:<digest>", m[1])
	}
}

// TestClientRuntimeDependencies keeps the build toolchain out of the client's
// production dependencies (where `npm audit --omit=dev` counts it) and keeps the
// second `cn` implementation gone: components.json points shadcn at
// @/lib/utils, so that is the only class-name helper.
func TestClientRuntimeDependencies(t *testing.T) {
	var pkg struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal([]byte(readRepoFile(t, "client/package.json")), &pkg); err != nil {
		t.Fatalf("parse client/package.json: %v", err)
	}
	if len(pkg.Dependencies) == 0 {
		t.Fatal("client/package.json has no dependencies; this test is not reading the real file")
	}
	for _, name := range []string{"tailwindcss", "@tailwindcss/vite"} {
		if _, ok := pkg.Dependencies[name]; ok {
			t.Errorf("%s is a build tool; it belongs in devDependencies, not dependencies", name)
		}
		if _, ok := pkg.DevDependencies[name]; !ok {
			t.Errorf("%s is missing from devDependencies", name)
		}
	}
	if _, ok := pkg.Dependencies["cn"]; ok {
		t.Error(`the npm package "cn" is back; use cn from @/lib/utils (components.json "utils" alias)`)
	}
}
