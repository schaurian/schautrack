package config

import (
	"regexp"
	"testing"
)

var digestPinned = regexp.MustCompile(`^[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}$`)

// TestDockerfileStagesPinnedByDigest: every stage of the image, the two
// builders included, is pinned by tag AND digest. A tag can be re-pushed; the
// builders run npm ci and go build with the repo's code and their output is
// what ships, so a swapped builder image is as bad as a swapped base. The tag
// stays in the reference so Renovate can offer (and re-pin) the next version.
func TestDockerfileStagesPinnedByDigest(t *testing.T) {
	froms := regexp.MustCompile(`(?m)^FROM\s+(\S+)`).FindAllStringSubmatch(readRepoFile(t, "Dockerfile"), -1)
	if len(froms) < 3 {
		t.Fatalf("Dockerfile has %d FROM lines, want the client, server and runtime stages", len(froms))
	}
	for _, m := range froms {
		if !digestPinned.MatchString(m[1]) {
			t.Errorf("Dockerfile stage %q is not pinned as <image>:<tag>@sha256:<digest>", m[1])
		}
	}
}
