package config

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// buildPaths returns the `paths:` list under the given top-level trigger
// (`push` or `pull_request`) of .github/workflows/build.yml.
func buildPaths(t *testing.T, src, trigger string) []string {
	t.Helper()
	lines := strings.Split(src, "\n")
	inTrigger, inPaths := false, false
	var out []string
	for _, l := range lines {
		switch {
		case l == "  "+trigger+":":
			inTrigger = true
			continue
		case inTrigger && strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "   "):
			return out // next trigger
		case inTrigger && l == "    paths:":
			inPaths = true
			continue
		case inPaths && strings.HasPrefix(l, "      - "):
			out = append(out, strings.Trim(strings.TrimPrefix(l, "      - "), `'"`))
		case inPaths && strings.HasPrefix(strings.TrimSpace(l), "#"):
			// comment inside the list
		case inPaths && strings.HasPrefix(l, "    ") && !strings.HasPrefix(l, "      "):
			inPaths = false
		}
	}
	return out
}

// INFRA-11: build.yml's path filters decide whether a change gets CI at all,
// and main has no required checks. Files that `go test`, vitest, golangci-lint
// or the image build read from outside the filtered directories were missing,
// so a README-only PR that broke TestReadmeEnvTableHasNoPhantomVars, or an
// edited docs/api-v1.md that broke TestGeneratedArtifactsAreCurrent, ran no CI,
// merged green and turned main red for the next author.
func TestBuildWorkflowPathFiltersCoverTestInputs(t *testing.T) {
	b, err := os.ReadFile(repoRootPath(".github/workflows/build.yml"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	push := buildPaths(t, src, "push")
	pr := buildPaths(t, src, "pull_request")
	if len(push) < 10 {
		t.Fatalf("parsed only %d push paths; the parser no longer matches build.yml", len(push))
	}
	if !reflect.DeepEqual(push, pr) {
		t.Errorf("push and pull_request path filters differ:\npush: %v\npr:   %v", push, pr)
	}
	for _, want := range []string{
		"README.md",        // internal/config/readme_env_test.go
		"docs/api-v1.md",   // internal/openapi/generated_test.go
		"api/openapi.json", // same
		"testdata/**",      // mathparser_test.go and the client parity suite
		".golangci.yml",    // the lint job
		".dockerignore",    // the image build
		"go.mod",
		"Dockerfile",
	} {
		found := false
		for _, p := range push {
			if p == want {
				found = true
			}
		}
		if !found {
			t.Errorf("build.yml push paths lack %q, so a change to it alone runs no CI", want)
		}
	}
}

// TestDockerignoreExcludesNestedEnvFiles: `COPY client/ ./` copies the whole
// client tree and `npm run build` then lets Vite read any .env* file in it, so
// a developer's client/.env.local would be baked into the published bundle.
// The patterns must match at any depth (`**/`), not only at the context root.
// .worktrees and .claude are local-only state that only bloats the context.
func TestDockerignoreExcludesNestedEnvFiles(t *testing.T) {
	b, err := os.ReadFile(repoRootPath(".dockerignore"))
	if err != nil {
		t.Fatalf("read .dockerignore: %v", err)
	}
	have := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		have[strings.TrimSpace(l)] = true
	}
	for _, want := range []string{"**/.env", "**/.env.*", ".worktrees", ".claude"} {
		if !have[want] {
			t.Errorf(".dockerignore lacks %q", want)
		}
	}
}
