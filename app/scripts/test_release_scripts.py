"""Tests for bump-version.sh and generate-changelog.sh (run: python3 -m unittest app/scripts/test_release_scripts.py).

Android and iOS release on separate tag lines (android-vX.Y.Z, ios-vX.Y.Z), picked by
TAG_PREFIX. The default must stay Android's, because android-release.yml calls both
scripts without it. Neither line may ever read or produce a plain v* tag (the backend's).

The iOS release runs both scripts under macOS's /bin/bash 3.2 (w7). Point RELEASE_SCRIPTS_BASH
at a 3.2 bash to run this suite under it (on w7: RELEASE_SCRIPTS_BASH=/bin/bash); CI on Linux
has only bash 5, so test_no_bash4_only_constructs is the guard there.
"""

import json
import os
import pathlib
import re
import subprocess
import tempfile
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parent
BASH = os.environ.get("RELEASE_SCRIPTS_BASH", "bash")

# Bash 4+ features that macOS's /bin/bash 3.2 lacks (it fails with "command not found" or a
# syntax error at release time, on the only machine that runs the iOS release).
BASH4_ONLY = re.compile(
    r"\b(mapfile|readarray|coproc)\b"      # builtins added in bash 4
    r"|\b(declare|local|typeset) +-[a-zA-Z]*A"  # associative arrays
    r"|\$\{[^}]*(,,?|\^\^?)\}"             # ${var,,} / ${var^^} case conversion
    r"|\|&"                                   # |& pipe of stderr
    r"|;;&|;&"                                # case fall-through
    r"|\[-[0-9]+\]"                          # negative array index
    r"|\bwait +-n\b"
)


class ReleaseScriptsTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = pathlib.Path(self._tmp.name)
        self.git("init", "-q", "-b", "main")
        self.commit("app/a.txt", "feat: first app feature")
        self.git("tag", "android-v0.9.0")
        self.git("tag", "v2.11.0")  # the backend's line, a decoy for both platforms
        self.commit("app/b.txt", "fix: an app fix")
        self.git("tag", "ios-v0.1.0")
        self.commit("app/c.txt", "feat: second app feature")
        self.commit("internal/d.go", "feat!: a backend-only breaking change")

    def tearDown(self):
        self._tmp.cleanup()

    def git(self, *args):
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
        subprocess.run(["git", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
                       cwd=self.repo, check=True, env=env, capture_output=True)

    def commit(self, path, message):
        f = self.repo / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(message)
        self.git("add", path)
        self.git("commit", "-q", "-m", message)

    def run_script(self, name, *args, prefix=None):
        env = {k: v for k, v in os.environ.items() if k != "TAG_PREFIX"}
        if prefix is not None:
            env["TAG_PREFIX"] = prefix
        return subprocess.run([BASH, str(SCRIPTS / name), *args], cwd=self.repo, env=env,
                              capture_output=True, text=True)

    def test_default_is_the_android_line(self):
        out = self.run_script("bump-version.sh")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout, "android-v0.10.0\n")

    def test_ios_line_counts_from_its_own_tag(self):
        out = self.run_script("bump-version.sh", prefix="ios-v")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout, "ios-v0.2.0\n")

    def test_ios_starts_at_0_1_0_without_a_tag(self):
        self.git("tag", "-d", "ios-v0.1.0")
        out = self.run_script("bump-version.sh", prefix="ios-v")
        self.assertEqual(out.stdout, "ios-v0.1.0\n")

    def test_no_app_commits_since_the_tag(self):
        # An empty commit list must not trip set -u ("${empty[@]}" is unbound in bash 3.2).
        self.git("tag", "-f", "ios-v0.1.0")
        out = self.run_script("bump-version.sh", prefix="ios-v")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout, "ios-v0.1.1\n")

    def test_no_bash4_only_constructs(self):
        for name in ("bump-version.sh", "generate-changelog.sh"):
            for n, line in enumerate((SCRIPTS / name).read_text().splitlines(), 1):
                code = line.split("#", 1)[0] if line.lstrip().startswith("#") else line
                self.assertIsNone(BASH4_ONLY.search(code), f"{name}:{n} is bash 4+ only: {line}")

    def test_backend_prefix_is_refused(self):
        out = self.run_script("bump-version.sh", prefix="v")
        self.assertNotEqual(out.returncode, 0)
        self.assertEqual(out.stdout, "")

    def test_changelog_ranges_follow_the_prefix(self):
        android = self.run_script("generate-changelog.sh", "android-v0.10.0").stdout
        ios = self.run_script("generate-changelog.sh", "ios-v0.2.0", prefix="ios-v").stdout
        self.assertIn("fix: an app fix", android)
        self.assertNotIn("fix: an app fix", ios)
        self.assertIn("feat: second app feature", ios)
        self.assertNotIn("backend-only", android + ios)
        self.assertTrue(ios.startswith("## ios-v0.2.0\n"))


class VersionPropertiesTest(unittest.TestCase):
    """release_version.py: the committed app/version.properties that F-Droid builds from.

    android-v0.9.1 is tagged on a commit without the file, like the real last release, so its
    code is the legacy floor 1804663047 (Play production's code for it).
    """

    LEGACY = 1804663047

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = pathlib.Path(self._tmp.name)
        self.git("init", "-q", "-b", "main")
        self.commit("app/a.txt", "feat: before version.properties")
        self.git("tag", "android-v0.9.1")
        self.write_props("0.9.1", self.LEGACY)
        self.git("add", "app/version.properties")
        self.git("commit", "-q", "-m", "chore: version.properties")

    def tearDown(self):
        self._tmp.cleanup()

    git = ReleaseScriptsTest.git
    commit = ReleaseScriptsTest.commit

    def write_props(self, name, code):
        p = self.repo / "app/version.properties"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"# test\nversionName={name}\nversionCode={code}\n")

    def changelog(self, code, text="- A change\n"):
        p = self.repo / f"app/fastlane/metadata/android/en-US/changelogs/{code}.txt"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def run_py(self, *args):
        return subprocess.run(["python3", str(SCRIPTS / "release_version.py"), *args], cwd=self.repo,
                              capture_output=True, text=True)

    def assert_fails(self, out, needle):
        self.assertNotEqual(out.returncode, 0, out.stdout)
        self.assertIn(needle, out.stderr)

    def test_scheme_is_above_the_legacy_code_and_below_plays_ceiling(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("release_version", SCRIPTS / "release_version.py")
        rv = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rv)
        self.assertEqual(rv.code_for("0.10.0"), 1810010000)
        self.assertGreater(rv.code_for("0.9.2"), self.LEGACY)
        self.assertLess(rv.code_for("0.10.0"), rv.code_for("0.10.1"))
        self.assertLess(rv.code_for("0.999.999"), rv.code_for("1.0.0"))
        for bad in ("0.1000.0", "0.0.1000", "290.0.0", "1.2", "v1.2.3"):
            with self.assertRaises(rv.VersionError, msg=bad):
                rv.code_for(bad)

    def test_unchanged_last_release_passes_but_cannot_be_released(self):
        self.assertEqual(self.run_py("check").returncode, 0)
        self.assert_fails(self.run_py("check", "--release"), "still names the released 0.9.1")

    def test_last_release_with_another_code_fails(self):
        self.write_props("0.9.1", self.LEGACY + 1)
        self.assert_fails(self.run_py("check"), "is not that release's 1804663047")

    def test_bump_writes_the_derived_code_and_its_changelog(self):
        self.commit("app/b.txt", "feat(app): quick add (#12)")
        out = self.run_py("bump")
        self.assertEqual(out.returncode, 0, out.stderr)
        props = (self.repo / "app/version.properties").read_text()
        self.assertIn("versionName=0.10.0\n", props)
        self.assertIn("versionCode=1810010000\n", props)
        self.assertTrue(props.startswith("# test\n"), "comments are kept")
        log = self.repo / "app/fastlane/metadata/android/en-US/changelogs/1810010000.txt"
        self.assertEqual(log.read_text(), "- Quick add\n")
        self.assertEqual(self.run_py("check").returncode, 0)
        gh = self.repo / "gh-output"
        out = self.run_py("check", "--release", "--github-output", str(gh))
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(gh.read_text(), "version=android-v0.10.0\nversion_name=0.10.0\ncode=1810010000\n")

    def test_code_must_be_above_the_last_release(self):
        # The last release carries a code above what 0.10.1 derives to.
        self.write_props("0.10.0", 1810020000)
        self.git("add", "app/version.properties")
        self.git("commit", "-q", "-m", "chore: release 0.10.0")
        self.git("tag", "android-v0.10.0")
        self.write_props("0.10.1", 1810010001)
        self.changelog(1810010001)
        self.assert_fails(self.run_py("check"), "is not above the last release's 1810020000")

    def test_code_below_the_legacy_floor_fails(self):
        # A legacy-tag release that would go back under Play's current code (0.9.1 -> 0.9.2 with
        # an old time-based code) is refused by the scheme check before it reaches Play.
        self.write_props("0.9.2", self.LEGACY - 1)
        self.changelog(self.LEGACY - 1)
        self.assert_fails(self.run_py("check"), "does not match 0.9.2")

    def test_name_must_be_above_the_last_release(self):
        self.write_props("0.9.0", 1810009000)
        self.changelog(1810009000)
        self.assert_fails(self.run_py("check"), "is not above the last release 0.9.1")

    def test_changelog_must_exist_and_fit_fdroids_limit(self):
        self.write_props("0.9.2", 1810009002)
        self.assert_fails(self.run_py("check"), "changelogs/1810009002.txt is missing")
        self.changelog(1810009002, "x" * 501)
        self.assert_fails(self.run_py("check"), "has 501 characters")
        self.changelog(1810009002, "x" * 500)
        self.assertEqual(self.run_py("check").returncode, 0)

    def test_existing_tag_cannot_be_released_again(self):
        self.write_props("0.9.2", 1810009002)
        self.changelog(1810009002)
        self.git("tag", "android-v0.9.2", "android-v0.9.1")  # exists, but not on HEAD's history line
        self.assertEqual(self.run_py("check").returncode, 0)
        self.assert_fails(self.run_py("check", "--release"), "tag android-v0.9.2 already exists")

    def test_bump_keeps_an_edited_changelog(self):
        self.commit("app/b.txt", "fix: a fix")
        self.changelog(1810009002, "- Hand-written\n")
        self.assertEqual(self.run_py("bump").returncode, 0)
        log = self.repo / "app/fastlane/metadata/android/en-US/changelogs/1810009002.txt"
        self.assertEqual(log.read_text(), "- Hand-written\n")

    def metadata(self, name, code):
        p = self.repo / "output-metadata.json"
        p.write_text(json.dumps({"version": 3, "elements": [
            {"type": "SINGLE", "versionCode": code, "versionName": name, "outputFile": "x.apk"}]}))
        return str(p)

    def test_built_apk_must_carry_the_committed_version(self):
        self.assertEqual(self.run_py("built", self.metadata("0.9.1", self.LEGACY)).returncode, 0)
        # What Gradle produced when it ignored the file (the old `?: 1` / "1.0.0" fallback).
        self.assert_fails(self.run_py("built", self.metadata("1.0.0", 1)), "Gradle did not read the file")

    def test_no_reachable_tag_fails_closed(self):
        self.git("tag", "-d", "android-v0.9.1")
        self.assert_fails(self.run_py("check"), "no android-v* tag is reachable")


if __name__ == "__main__":
    unittest.main()
