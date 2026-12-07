#!/usr/bin/env bash
# Prune old versions of ghcr.io/$OWNER/$PACKAGE without ever breaking an image
# that is still tagged.
#
# A tagged multi-arch image (e.g. 2.9.1) is an OCI index whose per-arch
# manifests are separate, UNTAGGED package versions. Deleting "untagged
# versions" blindly deletes those children and leaves the tag pointing at
# nothing. So, before anything is deleted:
#
#   1. list every version (fail on any API error: no partial listing);
#   2. fetch the manifest of EVERY tagged version and collect its child
#      digests, recursively for nested indexes (fail on any fetch error);
#   3. decide keep/delete for each version:
#        - a version with any tag outside the prunable kinds (semver, latest,
#          main, v*, ...) is kept: only sha-<hex>, staging-<n> and bare
#          8-hex tags are ever prunable;
#        - anything a running deployment reports (RUNNING_URLS) is kept;
#        - the newest KEEP_SHA sha-* and KEEP_STAGING staging-* are kept;
#        - bare 8-hex (old PR builds) younger than KEEP_HEX_DAYS are kept;
#        - a version whose digest is a child of any tagged version is kept,
#          even when that parent is pruned in this run: its children go next
#          run, once nothing tagged references them;
#        - untagged versions younger than UNTAGGED_MIN_AGE_HOURS are kept
#          (in-flight builds push children before the index).
#   4. delete: tagged first, then untagged. Only when DRY_RUN is exactly
#      "false"; any other value only logs WOULD-DELETE.
#
# Every decision is one greppable line: KEEP|DELETE|WOULD-DELETE <id> <digest>
# tags=<tags> reason=<reason>.
set -euo pipefail

: "${OWNER:?}" "${PACKAGE:?}" "${GH_TOKEN:?}"
DRY_RUN="${DRY_RUN:-true}"
KEEP_SHA="${KEEP_SHA:-10}"
KEEP_STAGING="${KEEP_STAGING:-10}"
KEEP_HEX_DAYS="${KEEP_HEX_DAYS:-7}"
UNTAGGED_MIN_AGE_HOURS="${UNTAGGED_MIN_AGE_HOURS:-24}"
RUNNING_URLS="${RUNNING_URLS:-}"

API="/users/${OWNER}/packages/container/${PACKAGE}/versions"
WORK="$(mktemp -d)"
trap 'rm -rf -- "${WORK:?}"' EXIT

if [ "$DRY_RUN" = "false" ]; then
  echo "=== LIVE run: versions marked DELETE will be deleted ==="
else
  echo "=== DRY RUN (DRY_RUN=${DRY_RUN}): nothing is deleted ==="
fi

# 1. Full listing. gh exits non-zero on any page error, and set -e stops us.
gh api --paginate "${API}?per_page=100" --jq '.[]' > "$WORK/stream.json"
jq -s '.' "$WORK/stream.json" > "$WORK/versions.json"
TOTAL=$(jq length "$WORK/versions.json")
echo "Listed ${TOTAL} versions"
if ! jq -e 'any(.[]; .metadata.container.tags | index("latest"))' "$WORK/versions.json" >/dev/null; then
  echo "ABORT: no version carries 'latest'; the listing looks incomplete" >&2
  exit 1
fi

# Tags that running deployments report from /api/health ("version").
RUNNING="[]"
for url in $RUNNING_URLS; do
  v=$(curl -fsS --max-time 20 "$url" | jq -r '.version // empty')
  if [ -z "$v" ]; then
    echo "ABORT: ${url} reported no version" >&2
    exit 1
  fi
  echo "Running: ${url} -> ${v}"
  RUNNING=$(jq -c --arg v "$v" '. + [$v]' <<<"$RUNNING")
done

# 2. Children of every tagged version, by digest (not by tag: a tag can move).
REG_TOKEN=$(curl -fsS -u "${OWNER}:${GH_TOKEN}" \
  "https://ghcr.io/token?service=ghcr.io&scope=repository:${OWNER}/${PACKAGE}:pull" | jq -r '.token')
[ -n "$REG_TOKEN" ] && [ "$REG_TOKEN" != "null" ] || { echo "ABORT: no registry token" >&2; exit 1; }
ACCEPT='application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'

: > "$WORK/children.tsv"   # child_digest <TAB> parent tags
resolve() {               # resolve <digest> <parent-label>
  local digest="$1" label="$2" body
  body=$(curl -fsS --max-time 30 --retry 3 \
    -H "Authorization: Bearer ${REG_TOKEN}" -H "Accept: ${ACCEPT}" \
    "https://ghcr.io/v2/${OWNER}/${PACKAGE}/manifests/${digest}")
  jq -r --arg l "$label" '.manifests[]? | "\(.digest)\t\($l)\t\(.mediaType)"' <<<"$body" |
  while IFS=$'\t' read -r child l mt; do
    printf '%s\t%s\n' "$child" "$l" >> "$WORK/children.tsv"
    case "$mt" in
      *index*|*manifest.list*) resolve "$child" "$l" ;;
    esac
  done
}
TAGGED=$(jq -r '.[] | select(.metadata.container.tags | length > 0) | "\(.name)\t\(.metadata.container.tags | join(","))"' "$WORK/versions.json")
N=0
while IFS=$'\t' read -r digest tags; do
  resolve "$digest" "$tags"
  N=$((N + 1))
done <<<"$TAGGED"
# A file, not --argjson: ~1000 digests would pass the 128 KiB argument limit.
jq -Rn '[inputs | split("\t") | {(.[0]): .[1]}] | add // {}' "$WORK/children.tsv" > "$WORK/protected.json"
echo "Resolved ${N} tagged versions; $(jq length "$WORK/protected.json") child digests protected"

# 3. Decisions.
now=$(date -u +%s)
HEX_CUTOFF=$(date -u -d "@$((now - KEEP_HEX_DAYS * 86400))" +%Y-%m-%dT%H:%M:%SZ)
UNTAGGED_CUTOFF=$(date -u -d "@$((now - UNTAGGED_MIN_AGE_HOURS * 3600))" +%Y-%m-%dT%H:%M:%SZ)
jq -r \
  --argjson keepSha "$KEEP_SHA" --argjson keepStaging "$KEEP_STAGING" \
  --arg hexCutoff "$HEX_CUTOFF" --arg untaggedCutoff "$UNTAGGED_CUTOFF" \
  --argjson running "$RUNNING" --slurpfile protectedFile "$WORK/protected.json" '
  def tags: .metadata.container.tags;
  def prunable: test("^sha-[0-9a-f]+$") or test("^staging-[0-9]+$") or test("^[0-9a-f]{8}$");
  $protectedFile[0] as $protected
  | ([.[] | select(tags | any(test("^sha-[0-9a-f]+$")))] | sort_by(.updated_at) | reverse | .[:$keepSha] | map(.id)) as $shaKeep
  | ([.[] | select(tags | any(test("^staging-[0-9]+$")))] | sort_by(.updated_at) | reverse | .[:$keepStaging] | map(.id)) as $stgKeep
  | .[] | .id as $id
  | (if (tags | length) > 0 and any(tags[]; prunable | not) then ["KEEP", "tag:" + ([tags[] | select(prunable | not)] | join(","))]
     elif any(tags[]; . as $t | any($running[]; . == $t)) then ["KEEP", "running"]
     elif $protected[.name] then ["KEEP", "child-of:" + $protected[.name]]
     elif (tags | length) == 0 then
       (if .updated_at >= $untaggedCutoff then ["KEEP", "untagged-young"] else ["DELETE", "untagged-unreferenced"] end)
     elif any($shaKeep[]; . == $id) then ["KEEP", "newest-sha"]
     elif any($stgKeep[]; . == $id) then ["KEEP", "newest-staging"]
     elif (tags | all(test("^[0-9a-f]{8}$"))) and .updated_at >= $hexCutoff then ["KEEP", "hex-young"]
     else ["DELETE", "pruned"] end) as $d
  | [$d[0], (.id | tostring), .name, (if (tags | length) == 0 then "-" else (tags | join(",")) end), $d[1]] | @tsv
' "$WORK/versions.json" > "$WORK/plan.tsv"

# 4. The only place a DELETE is ever sent.
FAILED=0
delete_version() {        # delete_version <id> <digest> <tags> <reason>
  if [ "$DRY_RUN" = "false" ]; then
    if gh api --method DELETE "${API}/$1" >/dev/null; then
      echo "DELETE $1 $2 tags=$3 reason=$4"
    else
      echo "FAILED $1 $2 tags=$3 reason=$4"
      FAILED=$((FAILED + 1))
    fi
  else
    echo "WOULD-DELETE $1 $2 tags=$3 reason=$4"
  fi
}

while IFS=$'\t' read -r action id digest tags reason; do
  if [ "$action" = "KEEP" ]; then echo "KEEP $id $digest tags=$tags reason=$reason"; fi
done < "$WORK/plan.tsv"
# Fields are tab-separated and never empty (untagged = "-"): read collapses
# empty tab fields. Tagged deletions before untagged ones, so an index never outlives its
# children even for a moment.
while IFS=$'\t' read -r action id digest tags reason; do
  if [ "$action" = "DELETE" ] && [ "$tags" != "-" ]; then delete_version "$id" "$digest" "$tags" "$reason"; fi
done < "$WORK/plan.tsv"
while IFS=$'\t' read -r action id digest tags reason; do
  if [ "$action" = "DELETE" ] && [ "$tags" = "-" ]; then delete_version "$id" "$digest" "$tags" "$reason"; fi
done < "$WORK/plan.tsv"

echo "=== Summary ==="
cut -f1,5 "$WORK/plan.tsv" | sed 's/:.*//' | sort | uniq -c
echo "failed=${FAILED}"
[ "$FAILED" -eq 0 ]
