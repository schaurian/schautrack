#!/bin/sh
# Decide whether an image built as version $1 may take the moving `latest` tag.
#
#   git ls-remote --tags --refs <repo> | sed -n 's#.*refs/tags/##p' \
#     | sh scripts/latest-tag-guard.sh v2.11.1
#
# Reads tag names on stdin, one per line. Exits 0 when $1 is not older than
# any backend release tag (vX.Y.Z), 1 when a newer one exists. Tags of the
# other namespaces (android-v*, ios-v*) are ignored, and so is anything that
# is not a plain X.Y.Z, so a stray tag cannot pin `latest`.
#
# Why: build.yml tags `latest` on release runs and on v* tag pushes. A tag push
# rebuilds THAT version, and re-running an old release run rebuilds its old
# version; both used to move `latest` backwards, which downgrades every compose
# install (compose.yml pulls :latest) on its next pull.
set -eu

candidate=${1:?usage: latest-tag-guard.sh vX.Y.Z < tags}
case "$candidate" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "latest-tag-guard: '$candidate' is not vX.Y.Z" >&2; exit 2 ;;
esac

newest=$( { grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' || true; echo "$candidate"; } | sort -V | tail -n 1)
[ "$newest" = "$candidate" ]
