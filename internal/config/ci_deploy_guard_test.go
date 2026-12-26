package config

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// topLevelBlock returns the lines of a top-level YAML key's block (the key line
// and every indented or blank line after it, up to the next top-level line).
// Plain text, because the module carries no YAML parser and this needs none.
func topLevelBlock(t *testing.T, doc, key string) string {
	t.Helper()
	lines := strings.Split(doc, "\n")
	for i, l := range lines {
		if l != key+":" {
			continue
		}
		end := i + 1
		for end < len(lines) && (lines[end] == "" || strings.HasPrefix(lines[end], " ")) {
			end++
		}
		return strings.Join(lines[i:end], "\n")
	}
	t.Fatalf("no top-level %q block", key)
	return ""
}

var probePath = regexp.MustCompile(`(?m)^\s+path:\s*(\S+)\s*$`)

// TestChartLivenessProbeSkipsTheDatabase pins the chart's default probes.
// /api/health pings the database; as a liveness probe that turns a database
// blip (a CloudNativePG failover) into the kubelet restarting every replica at
// once. Liveness must be /api/livez (process only) and the database check
// stays on readiness, which de-lists a pod without restarting it.
func TestChartLivenessProbeSkipsTheDatabase(t *testing.T) {
	b, err := os.ReadFile(repoRootPath("helm/schautrack/values.yaml"))
	if err != nil {
		t.Fatalf("read values.yaml: %v", err)
	}
	values := string(b)
	for key, want := range map[string]string{
		"livenessProbe":  "/api/livez",
		"readinessProbe": "/api/health",
	} {
		m := probePath.FindStringSubmatch(topLevelBlock(t, values, key))
		if m == nil {
			t.Errorf("%s: no httpGet path in the chart default", key)
			continue
		}
		if m[1] != want {
			t.Errorf("%s path = %s, want %s", key, m[1], want)
		}
	}
}

// TestReleaseChainWaitsOnEveryGate: compute-version starts the publish chain
// (image, chart, tag, release). Every gate must be in its `needs`, or a red
// gate still publishes — as `contract` and `vuln` did until 2026-12-22.
func TestReleaseChainWaitsOnEveryGate(t *testing.T) {
	b, err := os.ReadFile(repoRootPath(".github/workflows/build.yml"))
	if err != nil {
		t.Fatalf("read build.yml: %v", err)
	}
	wf := string(b)
	start := strings.Index(wf, "\n  compute-version:\n")
	if start < 0 {
		t.Fatal("build.yml has no compute-version job")
	}
	job := wf[start+1:]
	if next := regexp.MustCompile(`\n  [a-z][a-z0-9-]*:\n`).FindStringIndex(job[1:]); next != nil {
		job = job[:next[0]+1]
	}
	m := regexp.MustCompile(`(?m)^    needs:\s*\[([^\]]*)\]`).FindStringSubmatch(job)
	if m == nil {
		t.Fatal("compute-version has no `needs: [...]` list")
	}
	have := map[string]bool{}
	for _, n := range strings.Split(m[1], ",") {
		have[strings.TrimSpace(n)] = true
	}
	for _, gate := range []string{"test", "lint", "e2e", "contract", "vuln"} {
		if !have[gate] {
			t.Errorf("compute-version does not need %q: a red %s would still publish", gate, gate)
		}
	}
}

// TestScriptsPointAtDocsThatExist: a script's "see docs/…" pointer that names a
// moved file sends the reader nowhere (android-shots.sh named
// docs/screenshots.md after it became docs/screenshots/README.md).
func TestScriptsPointAtDocsThatExist(t *testing.T) {
	entries, err := os.ReadDir(repoRootPath("scripts"))
	if err != nil {
		t.Fatalf("read scripts/: %v", err)
	}
	ref := regexp.MustCompile(`docs/[A-Za-z0-9_./-]+\.md`)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(repoRootPath("scripts/" + e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		for _, p := range ref.FindAllString(string(b), -1) {
			if _, err := os.Stat(repoRootPath(p)); err != nil {
				t.Errorf("scripts/%s points at %s, which does not exist", e.Name(), p)
			}
		}
	}
}

// TestCodeQLMemoryIsCapped: without an explicit `ram`, CodeQL sizes its heap
// from the host it sees. A self-hosted runner container whose cgroup has no
// limit of its own (w0: memory.max=max, 32 GB host, 3.5 GB slice) then gets
// the job killed mid-analysis, reported as a lost runner. Both CodeQL steps
// must carry a `ram` that fits the smallest runner (ARC's 3 GiB pod).
func TestCodeQLMemoryIsCapped(t *testing.T) {
	b, err := os.ReadFile(repoRootPath(".github/workflows/codeql.yml"))
	if err != nil {
		t.Fatalf("read codeql.yml: %v", err)
	}
	ramLine := regexp.MustCompile(`^\s+ram:\s*(\d+)\s*$`)
	for _, step := range []string{"github/codeql-action/init@", "github/codeql-action/analyze@"} {
		lines := strings.Split(string(b), "\n")
		found := false
		for i, l := range lines {
			if !strings.Contains(l, "uses: "+step) {
				continue
			}
			for _, w := range lines[i+1:] {
				if strings.Contains(w, "- name:") || strings.Contains(w, "uses:") {
					break
				}
				if m := ramLine.FindStringSubmatch(w); m != nil {
					found = true
					if mb, _ := strconv.Atoi(m[1]); mb > 2560 {
						t.Errorf("%s ram: %s MB, want at most 2560 (ARC pods have 3 GiB)", step, m[1])
					}
				}
			}
		}
		if !found {
			t.Errorf("%s has no ram input; CodeQL would size itself from the host", step)
		}
	}
}
