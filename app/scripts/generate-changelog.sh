#!/usr/bin/env bash
set -euo pipefail

# Changelog for the app since its last release tag. TAG_PREFIX picks the tag
# line, as in bump-version.sh: android-v (default) or ios-v.
version_tag="${1:-}"
prefix="${TAG_PREFIX:-android-v}"
last_tag=$(git describe --tags --match "${prefix}[0-9]*.[0-9]*.[0-9]*" --abbrev=0 2>/dev/null || true)

if [[ -n "$last_tag" ]]; then
  range="${last_tag}..HEAD"
else
  range=""
fi

{
  if [[ -n "$version_tag" ]]; then
    printf "## %s\n\n" "$version_tag"
  fi

  printf "### Changes\n"
  printf "\n"

  if [[ -n "$range" ]]; then
    git log --format='- %s (%h)' "$range" -- android app
  else
    git log --format='- %s (%h)' -- android app
  fi
} | sed '/^$/N;/^\n$/D'
