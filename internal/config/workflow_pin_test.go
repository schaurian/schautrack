package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// workflowFiles returns every workflow, name → contents.
func workflowFiles(t *testing.T) map[string]string {
	t.Helper()
	paths, err := filepath.Glob(repoRootPath(".github/workflows/*.yml"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no workflows found (%v)", err)
	}
	out := map[string]string{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(p)] = string(b)
	}
	return out
}

// TestWorkflowContainerImagesPinnedByDigest: job containers and service
// containers (`image:`) run inside jobs that hold the workflow token and, for
// the test job, the code under test. Same rule as uses: lines — a digest, with
// the tag kept for Renovate.
func TestWorkflowContainerImagesPinnedByDigest(t *testing.T) {
	re := regexp.MustCompile(`(?m)^\s+image:\s*(\S+)`)
	for name, wf := range workflowFiles(t) {
		for _, m := range re.FindAllStringSubmatch(wf, -1) {
			if strings.Contains(m[1], "${{") {
				continue
			}
			if !digestPinned.MatchString(m[1]) {
				t.Errorf("%s: image %q is not pinned as <image>:<tag>@sha256:<digest>", name, m[1])
			}
		}
	}
}

// TestWorkflowLevelPermissionsAreReadOnly: a workflow-level grant is inherited
// by every job, including the next one somebody adds. Write scopes belong on
// the job that needs them.
func TestWorkflowLevelPermissionsAreReadOnly(t *testing.T) {
	for name, wf := range workflowFiles(t) {
		lines := strings.Split(wf, "\n")
		for i, l := range lines {
			if !strings.HasPrefix(l, "permissions:") {
				continue
			}
			if v := strings.TrimSpace(strings.TrimPrefix(l, "permissions:")); v != "" {
				if v != "{}" && v != "read-all" {
					t.Errorf("%s: workflow-level permissions: %s", name, v)
				}
				continue
			}
			for _, sub := range lines[i+1:] {
				if sub != "" && !strings.HasPrefix(sub, " ") && !strings.HasPrefix(sub, "#") {
					break
				}
				if strings.HasSuffix(strings.TrimSpace(strings.SplitN(sub, "#", 2)[0]), ": write") {
					t.Errorf("%s: workflow-level %q; move the write scope to the job that needs it", name, strings.TrimSpace(sub))
				}
			}
		}
	}
}
