package scripts

import (
	"os/exec"
	"strings"
	"testing"
)

// commitWithBody is commitFile with a commit body, for footer cases.
func commitWithBody(t *testing.T, dir, path, subject, body string) {
	t.Helper()
	commitFile(t, dir, path, subject)
	runGit(t, dir, "commit", "-q", "--amend", "-m", subject, "-m", body)
}

// INFRA-14: a Conventional Commits `BREAKING CHANGE:` footer is a major bump
// on any type. next-version.sh read subjects only, so `refactor: remove
// IMPRINT_NAME` (6689c7f2), which carries that footer, shipped as a patch.
func TestNextVersionBreakingChangeFooter(t *testing.T) {
	tests := []struct {
		name, subject, body, want string
	}{
		{"BREAKING CHANGE footer is major", "refactor: remove IMPRINT_NAME", "The imprint page is gone.\n\nBREAKING CHANGE: IMPRINT_NAME is no longer read.", "2.0.0"},
		{"BREAKING-CHANGE footer is major", "fix: drop v0 alias", "BREAKING-CHANGE: /v0 is gone.", "2.0.0"},
		{"a mention mid-line is not a footer", "fix: wording", "Mentions BREAKING CHANGE: in prose only.", "1.2.4"},
		{"body lines never decide the type", "fix: squash", "* feat: something from the branch\nfeat(ai): a line without the bullet", "1.2.4"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := newTaggedRepo(t, "v1.2.3")
			commitWithBody(t, dir, "internal/change.txt", tt.subject, tt.body)
			if got := runNextVersion(t, dir); got != tt.want {
				t.Errorf("%q + body %q: next-version.sh printed %q, want %q", tt.subject, tt.body, got, tt.want)
			}
		})
	}
}

// INFRA-15: re-running a release whose tag was already pushed must re-derive
// that version, not cut the next patch of the same commit.
func TestNextVersionReusesTheTagOnHead(t *testing.T) {
	t.Run("annotated release tag on HEAD", func(t *testing.T) {
		dir := newTaggedRepo(t, "v1.2.3")
		commitFile(t, dir, "internal/change.txt", "feat: new thing")
		runGit(t, dir, "tag", "-a", "v1.3.0", "-m", "Release v1.3.0")
		if got := runNextVersion(t, dir); got != "1.3.0" {
			t.Errorf("HEAD tagged v1.3.0: next-version.sh printed %q, want 1.3.0 (a re-run must not cut 1.3.1)", got)
		}
	})
	t.Run("an app tag on HEAD does not count", func(t *testing.T) {
		dir := newTaggedRepo(t, "v1.2.3")
		commitFile(t, dir, "internal/change.txt", "feat: new thing")
		runGit(t, dir, "tag", "android-v9.9.9")
		if got := runNextVersion(t, dir); got != "1.3.0" {
			t.Errorf("HEAD tagged android-v9.9.9: next-version.sh printed %q, want 1.3.0", got)
		}
	})
	t.Run("the next commit after a release bumps again", func(t *testing.T) {
		dir := newTaggedRepo(t, "v1.2.3")
		commitFile(t, dir, "internal/change.txt", "fix: after release")
		if got := runNextVersion(t, dir); got != "1.2.4" {
			t.Errorf("one fix after v1.2.3: next-version.sh printed %q, want 1.2.4", got)
		}
	})
}

// INFRA-13: `latest` must only move forward. A v* tag push (or a re-run of an
// old release) rebuilds an old version and used to repoint :latest at it.
func TestLatestTagGuard(t *testing.T) {
	script := mustAbs("latest-tag-guard.sh")
	tags := "v2.9.0\nv2.10.4\nv2.11.1\nandroid-v9.0.0\nios-v3.0.0\nv3.0.0-rc1\n"
	tests := []struct {
		candidate string
		want      bool
	}{
		{"v2.11.2", true},  // a fresh release: its tag does not exist yet
		{"v2.11.1", true},  // rebuilding the newest release
		{"v2.9.0", false},  // rebuilding an old one
		{"v2.10.4", false}, // version-sorted, not string-sorted
		{"v3.0.0", true},   // app and pre-release tags are ignored
	}
	for _, tt := range tests {
		cmd := exec.Command("sh", script, tt.candidate)
		cmd.Stdin = strings.NewReader(tags)
		err := cmd.Run()
		if got := err == nil; got != tt.want {
			t.Errorf("latest-tag-guard %s = %v (%v), want %v", tt.candidate, got, err, tt.want)
		}
	}
}
