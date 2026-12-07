#!/usr/bin/env bash
set -euo pipefail

# Determine the Android app's next semver from Conventional Commits since its
# last android-v* tag, counting only commits that touch the app (android/, app/ since the KMP move). This repo is
# a monorepo: plain v* tags belong to the backend (build.yml), so they must
# never be read or produced here. Prints e.g. "android-v0.8.0".

last_tag=$(git describe --tags --match "android-v[0-9]*.[0-9]*.[0-9]*" --abbrev=0 2>/dev/null || true)
if [[ -z "$last_tag" ]]; then
  last_tag="android-v0.0.0"
  range=""
else
  range="${last_tag}..HEAD"
fi

major=0
minor=0
patch=0

if [[ -n "$range" ]]; then
  mapfile -t commits < <(git log --format="%s%n%b" "$range" -- android app)
else
  mapfile -t commits < <(git log --format="%s%n%b" -- android app)
fi

for line in "${commits[@]}"; do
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
done

if [[ ${#commits[@]} -gt 0 && $major -eq 0 && $minor -eq 0 && $patch -eq 0 ]]; then
  patch=1
fi

IFS='.' read -r cur_major cur_minor cur_patch <<<"${last_tag#android-v}"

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

next_version="android-v${cur_major}.${cur_minor}.${cur_patch}"
printf '%s\n' "$next_version"
