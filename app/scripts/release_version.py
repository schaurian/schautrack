#!/usr/bin/env python3
"""The Android app's committed version (app/version.properties): bump it, and check it.

F-Droid builds the android-vX.Y.Z tag from source with no environment, so versionName and
versionCode have to be in the tree at that commit. They live in app/version.properties, which
androidApp/build.gradle.kts reads (VERSION_NAME / VERSION_CODE still override it, for the
staging upload) and which android-release.yml only reads and verifies: a release never writes
to main. The bump goes through an ordinary PR instead:

    python3 app/scripts/release_version.py bump     # writes version.properties + changelog
    # edit the changelog draft, open a PR, merge it, then dispatch android-release.yml

versionCode scheme: 1_810_000_000 + major*1_000_000 + minor*1_000 + patch, so 0.10.0 is
1810010000. It is derived from the name, so it is the same on every machine, and it grows
with semver. It starts above every code Play has seen: the old scheme was time-based
(1.8e9 + 10-second ticks since 2025-07-01) and android-v0.9.1, the last release built with it,
is 1804663047 on Play production. That scheme would have reached 1810000000 only in 2028.
Play's ceiling is 2_100_000_000, i.e. major < 290; minor and patch stay below 1000.

Subcommands:
  check              every CI run: version.properties is either the last release unchanged,
                     or a valid bump above it with its fastlane changelog.
  check --release    android-release.yml: as above, and the bump must be pending (the tag
                     android-v<versionName> does not exist yet). With --github-output FILE it
                     writes version=, version_name= and code= there.
  built FILE         after a Gradle build: the APK's output-metadata.json carries the
                     versionCode and versionName of version.properties (Gradle read the file).
  bump               computes the next version with bump-version.sh and writes
                     version.properties and changelogs/<versionCode>.txt (a draft).

The last release is the newest android-v* tag reachable from HEAD (git describe, like
bump-version.sh). Its code is read from version.properties at that tag; tags from before this
file existed count as LEGACY_LAST_CODE. No reachable tag is an error, never a pass: a shallow
clone must not make the check vacuous.
"""

import argparse
import json
import pathlib
import re
import subprocess
import sys

PREFIX = "android-v"
BASE = 1_810_000_000
PLAY_MAX = 2_100_000_000
# versionCode of android-v0.9.1 on Play production, the last release with the time-based scheme.
LEGACY_LAST_CODE = 1_804_663_047
CHANGELOG_MAX_CHARS = 500  # F-Droid's limit for changelogs/<versionCode>.txt
PROPS = "app/version.properties"
CHANGELOGS = "app/fastlane/metadata/android/en-US/changelogs"
SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


class VersionError(Exception):
    pass


def git(root, *args, check=True):
    out = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)
    if check and out.returncode != 0:
        raise VersionError(f"git {' '.join(args)} failed: {out.stderr.strip()}")
    return out


def parse_semver(name):
    m = SEMVER.match(name or "")
    if not m:
        raise VersionError(f"versionName {name!r} is not MAJOR.MINOR.PATCH")
    return tuple(int(p) for p in m.groups())


def code_for(name):
    major, minor, patch = parse_semver(name)
    if minor >= 1000 or patch >= 1000:
        raise VersionError(f"{name}: minor and patch must stay below 1000 for the versionCode scheme")
    code = BASE + major * 1_000_000 + minor * 1_000 + patch
    if code >= PLAY_MAX:
        raise VersionError(f"{name}: versionCode {code} reaches Play's ceiling {PLAY_MAX}")
    return code


def parse_props(text):
    props = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        props[key.strip()] = value.strip()
    return props


def read_current(root):
    path = root / PROPS
    if not path.is_file():
        raise VersionError(f"{PROPS} is missing")
    props = parse_props(path.read_text())
    name = props.get("versionName")
    try:
        code = int(props.get("versionCode", ""))
    except ValueError:
        raise VersionError(f"{PROPS}: versionCode {props.get('versionCode')!r} is not an integer")
    parse_semver(name)
    return name, code


def last_release(root):
    """(tag, name, code) of the newest android-v* tag reachable from HEAD."""
    out = git(root, "describe", "--tags", "--match", f"{PREFIX}[0-9]*.[0-9]*.[0-9]*", "--abbrev=0",
              check=False)
    tag = out.stdout.strip()
    if out.returncode != 0 or not tag:
        raise VersionError(f"no {PREFIX}* tag is reachable from HEAD; a shallow clone or one "
                           "without tags cannot be checked (fetch-depth: 0)")
    shown = git(root, "show", f"{tag}:{PROPS}", check=False)
    if shown.returncode == 0:
        props = parse_props(shown.stdout)
        code = int(props["versionCode"])
    else:
        code = LEGACY_LAST_CODE
    return tag, tag[len(PREFIX):], code


def changelog_path(root, code):
    return root / CHANGELOGS / f"{code}.txt"


def check(root, release=False):
    name, code = read_current(root)
    tag, last_name, last_code = last_release(root)
    if name == last_name:
        if code != last_code:
            raise VersionError(f"{PROPS} names the released {last_name} but its versionCode {code} "
                               f"is not that release's {last_code}")
        if release:
            raise VersionError(f"{PROPS} still names the released {last_name}: run "
                               "`python3 app/scripts/release_version.py bump` and merge that PR first")
        return name, code
    if parse_semver(name) <= parse_semver(last_name):
        raise VersionError(f"versionName {name} is not above the last release {last_name}")
    expected = code_for(name)
    if code != expected:
        raise VersionError(f"versionCode {code} does not match {name}: expected {expected}")
    if code <= last_code:
        raise VersionError(f"versionCode {code} is not above the last release's {last_code} ({tag})")
    log = changelog_path(root, code)
    if not log.is_file():
        raise VersionError(f"{log.relative_to(root)} is missing (F-Droid reads changelogs/<versionCode>.txt)")
    chars = len(log.read_text(encoding="utf-8").strip())
    if chars == 0 or chars > CHANGELOG_MAX_CHARS:
        raise VersionError(f"{log.relative_to(root)} has {chars} characters; it needs 1 to {CHANGELOG_MAX_CHARS}")
    if release and git(root, "rev-parse", "-q", "--verify", f"refs/tags/{PREFIX}{name}", check=False).returncode == 0:
        raise VersionError(f"tag {PREFIX}{name} already exists")
    return name, code


def changelog_draft(root, last_tag):
    subjects = git(root, "log", "--format=%s", f"{last_tag}..HEAD", "--", "android", "app").stdout.splitlines()
    lines = []
    for s in subjects:
        if re.match(r"^(chore|ci|test|tests|docs|build|refactor|style)(\([^)]*\))?!?:", s, re.I):
            continue  # not user-facing; the draft lists feat/fix/perf and unprefixed subjects
        s = re.sub(r"^[a-zA-Z]+(\([^)]*\))?!?:\s*", "", s).strip()
        s = re.sub(r"\s*\(#\d+\)$", "", s)
        if s:
            lines.append(f"- {s[:1].upper()}{s[1:]}")
    text = ""
    for line in lines or ["- Bug fixes and improvements"]:
        if len(text) + len(line) + 1 > CHANGELOG_MAX_CHARS:
            break
        text += line + "\n"
    return text


def bump(root):
    out = subprocess.run(["bash", str(pathlib.Path(__file__).resolve().parent / "bump-version.sh")],
                         cwd=root, capture_output=True, text=True)
    if out.returncode != 0:
        raise VersionError(f"bump-version.sh failed: {out.stderr.strip()}")
    name = out.stdout.strip()[len(PREFIX):]
    code = code_for(name)
    tag, _, last_code = last_release(root)
    if code <= last_code:
        raise VersionError(f"versionCode {code} for {name} is not above {last_code} ({tag})")
    path = root / PROPS
    text = path.read_text()
    text = re.sub(r"(?m)^versionName=.*$", f"versionName={name}", text)
    text = re.sub(r"(?m)^versionCode=.*$", f"versionCode={code}", text)
    path.write_text(text)
    log = changelog_path(root, code)
    log.parent.mkdir(parents=True, exist_ok=True)
    if not log.exists():  # a second run keeps a changelog that was already edited
        log.write_text(changelog_draft(root, tag), encoding="utf-8")
    return name, code, log


def check_built(root, metadata_path):
    """The built APK (AGP's output-metadata.json) carries the committed version."""
    name, code = read_current(root)
    elements = json.loads(pathlib.Path(metadata_path).read_text()).get("elements") or []
    if not elements:
        raise VersionError(f"{metadata_path} lists no APK")
    for e in elements:
        if (e.get("versionCode"), e.get("versionName")) != (code, name):
            raise VersionError(f"{metadata_path}: the APK is {e.get('versionName')} / {e.get('versionCode')}, "
                               f"but {PROPS} says {name} / {code}; Gradle did not read the file")
    return name, code


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--release", action="store_true")
    c.add_argument("--github-output")
    b = sub.add_parser("built")
    b.add_argument("metadata")
    sub.add_parser("bump")
    args = ap.parse_args(argv)
    root = pathlib.Path(git(pathlib.Path.cwd(), "rev-parse", "--show-toplevel").stdout.strip())
    try:
        if args.cmd == "bump":
            name, code, log = bump(root)
            print(f"{PREFIX}{name} versionCode={code}; edit {log.relative_to(root)} "
                  f"(max {CHANGELOG_MAX_CHARS} characters), then open the release PR")
            return 0
        if args.cmd == "built":
            name, code = check_built(root, args.metadata)
        else:
            name, code = check(root, release=args.release)
    except VersionError as e:
        print(f"::error::{e}", file=sys.stderr)
        return 1
    print(f"{PREFIX}{name} versionCode={code}")
    if getattr(args, "github_output", None):
        with open(args.github_output, "a") as f:
            f.write(f"version={PREFIX}{name}\nversion_name={name}\ncode={code}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
