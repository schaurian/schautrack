#!/usr/bin/env bash
set -euo pipefail

# Determine the app's next semver from Conventional Commits since its last
# release tag, counting only commits that touch the app (android/, app/ since
# the KMP move). This repo is a monorepo: plain v* tags belong to the backend
# (build.yml), so they must never be read or produced here.
#
# TAG_PREFIX picks the platform's tag line: android-v (default) or ios-v. Each
# platform versions on its own, from its own last tag. Prints e.g.
# "android-v0.8.0", or "ios-v0.1.0" with TAG_PREFIX=ios-v.

prefix="${TAG_PREFIX:-android-v}"
case "$prefix" in
  android-v|ios-v) ;;
  *) echo "TAG_PREFIX must be android-v or ios-v, not '$prefix'" >&2; exit 1 ;;
esac

last_tag=$(git describe --tags --match "${prefix}[0-9]*.[0-9]*.[0-9]*" --abbrev=0 2>/dev/null || true)
if [[ -z "$last_tag" ]]; then
  last_tag="${prefix}0.0.0"
  range=""
else
  range="${last_tag}..HEAD"
fi

major=0
minor=0
patch=0

# Runs under macOS's /bin/bash 3.2 (the iOS release on w7): no mapfile, no
# associative arrays, and no "${empty[@]}" under set -u. Read the log line by line.
log_args=(--format="%s%n%b")
if [[ -n "$range" ]]; then
  log_args+=("$range")
fi

lines=0
while IFS= read -r line || [[ -n "$line" ]]; do
  lines=$((lines + 1))
  lower=$(printf '%s' "$line" | tr '[:upper:]' '[:lower:]')
  if [[ "$lower" == *"breaking change"* ]] || [[ "$lower" =~ ^[a-z]+!\: ]]; then
    major=1
    break
  elif [[ "$lower" =~ ^feat(\(.+\))?\: ]]; then
    minor=1
  elif [[ "$lower" =~ ^fix(\(.+\))?\: ]]; then
    if [[ $minor -eq 0 ]]; then
      patch=1
    fi
  fi
done < <(git log "${log_args[@]}" -- android app)

if [[ $lines -gt 0 && $major -eq 0 && $minor -eq 0 && $patch -eq 0 ]]; then
  patch=1
fi

IFS='.' read -r cur_major cur_minor cur_patch <<<"${last_tag#"$prefix"}"

if [[ $major -eq 1 ]]; then
  cur_major=$((cur_major + 1))
  cur_minor=0
  cur_patch=0
elif [[ $minor -eq 1 ]]; then
  cur_minor=$((cur_minor + 1))
  cur_patch=0
else
  cur_patch=$((cur_patch + 1))
fi

next_version="${prefix}${cur_major}.${cur_minor}.${cur_patch}"
printf '%s\n' "$next_version"
