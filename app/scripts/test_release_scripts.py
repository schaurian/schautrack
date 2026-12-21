"""Tests for bump-version.sh and generate-changelog.sh (run: python3 -m unittest app/scripts/test_release_scripts.py).

Android and iOS release on separate tag lines (android-vX.Y.Z, ios-vX.Y.Z), picked by
TAG_PREFIX. The default must stay Android's, because android-release.yml calls both
scripts without it. Neither line may ever read or produce a plain v* tag (the backend's).
"""

import os
import pathlib
import subprocess
import tempfile
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parent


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
        return subprocess.run(["bash", str(SCRIPTS / name), *args], cwd=self.repo, env=env,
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


if __name__ == "__main__":
    unittest.main()
